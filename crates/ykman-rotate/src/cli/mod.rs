//! Command-line interface, interactive wizard, and execution dispatch for `ykman-rotate`.

pub mod args;
pub mod output;
pub mod secret_input;
pub mod wizard;

use std::fs;
use std::path::PathBuf;

use jiff::Timestamp;
use zeroize::Zeroizing;

use crate::cli::args::{
    CertCommand, Cli, Command, DeviceCommand, PivAuthArgs, RollbackArgs, SecretArgs,
};
use crate::cli::secret_input::SecretInputReader;
use crate::core::hardware::HardwareOps;
use crate::core::rollback::{RollbackOptions, commit, rollback};
use crate::core::rotate_cert::{CertRotateMode, CertRotateOptions, finish_csr, rotate_cert};
use crate::core::rotate_device::{
    DeviceSwapOptions, register_device, resolve_device_record, swap_devices,
};
use crate::core::rotate_secret::{SecretRotateOptions, rotate_secret};
use crate::core::status::evaluate_status;
use crate::core::store::{
    AppDataSecretStore, RotateState, SecretStore, load_state, save_state_atomic, state_path,
};
use crate::error::RotateError;

fn now_rfc3339() -> String {
    Timestamp::now().to_string()
}

fn resolve_target_serial(
    hw: &mut dyn HardwareOps,
    state: &RotateState,
    device_arg: Option<&str>,
) -> Result<u32, RotateError> {
    if let Some(query) = device_arg {
        if let Some(rec) = resolve_device_record(state, query) {
            return Ok(rec.serial);
        }
        return query.parse::<u32>().map_err(|_| {
            RotateError::Usage(format!(
                "Device '{query}' is not registered and is not a valid serial number"
            ))
        });
    }

    let connected = hw.list_connected_serials()?;
    match connected.as_slice() {
        [] => Err(RotateError::Hardware("No YubiKey connected".into())),
        [single] => Ok(*single),
        many => Err(RotateError::Usage(format!(
            "Multiple YubiKeys connected ({many:?}); specify --device <serial>"
        ))),
    }
}

fn selected_rollback_needs_piv_auth(state: &RotateState, rotation_id: Option<&str>) -> bool {
    let rec = if let Some(id) = rotation_id {
        state.rotations.iter().find(|r| r.id == id)
    } else {
        state.rotations.iter().rev().find(|r| {
            matches!(
                r.status,
                crate::core::store::RotationStatus::Pending
                    | crate::core::store::RotationStatus::PendingCsr
            )
        })
    };
    matches!(
        rec.map(|r| r.target.as_str()),
        Some("piv-cert" | "piv-mgmt-key")
    )
}

fn resolve_piv_auth(
    hw: &mut dyn HardwareOps,
    reader: &mut SecretInputReader,
    secrets: &dyn SecretStore,
    serial: u32,
    auth: &PivAuthArgs,
    non_interactive: bool,
) -> Result<(Option<Zeroizing<String>>, Option<Zeroizing<String>>), RotateError> {
    let any_pin_src = auth.pin_from_keyring || auth.pin_stdin || auth.pin_env.is_some();
    let any_mgmt_src =
        auth.mgmt_key_from_keyring || auth.mgmt_key_stdin || auth.mgmt_key_env.is_some();

    let (prompt_pin, prompt_mgmt) = if !non_interactive && !any_pin_src && !any_mgmt_src {
        match hw.piv_mgmt_key_info(serial) {
            Ok(info) if info.pin_protected => (Some("PIV PIN"), None),
            Ok(_) => (None, Some("PIV management key")),
            Err(_) => (None, None),
        }
    } else {
        (None, None)
    };

    let pin = if auth.pin_from_keyring {
        secrets.get_current(serial, crate::core::hardware::SecretTarget::PivPin)?
    } else {
        reader.resolve_optional(auth.pin_stdin, auth.pin_env.as_deref(), "PIV PIN", prompt_pin)?
    };
    let mgmt_key = if auth.mgmt_key_from_keyring {
        secrets.get_current(serial, crate::core::hardware::SecretTarget::PivMgmtKey)?
    } else {
        reader.resolve_optional(
            auth.mgmt_key_stdin,
            auth.mgmt_key_env.as_deref(),
            "PIV management key",
            prompt_mgmt,
        )?
    };
    Ok((pin, mgmt_key))
}

/// Validates and previews a `commit` operation without mutating hardware, secrets, or state.
pub fn preview_commit(
    state: &RotateState,
    rotation_id: Option<&str>,
    all: bool,
    cleanup_retired_slot: bool,
) -> Result<crate::core::rollback::CommitResult, RotateError> {
    if rotation_id.is_some() && all {
        return Err(RotateError::Usage(
            "Cannot specify both a rotation ID and --all".into(),
        ));
    }
    if rotation_id.is_none() && !all {
        return Err(RotateError::Usage(
            "Specify a rotation ID or --all to commit".into(),
        ));
    }

    let indices: Vec<usize> = if let Some(id) = rotation_id {
        let idx = state
            .rotations
            .iter()
            .position(|r| r.id == id)
            .ok_or_else(|| RotateError::Usage(format!("Rotation '{id}' not found")))?;
        let status = state.rotations[idx].status;
        if status != crate::core::store::RotationStatus::Pending {
            return Err(RotateError::Usage(format!(
                "Rotation '{id}' has status {status} and cannot be committed"
            )));
        }
        vec![idx]
    } else {
        state
            .rotations
            .iter()
            .enumerate()
            .filter_map(|(idx, r)| {
                (r.status == crate::core::store::RotationStatus::Pending).then_some(idx)
            })
            .collect()
    };

    let committed_ids = indices
        .iter()
        .map(|&idx| state.rotations[idx].id.clone())
        .collect();
    let cleaned_retired_slots = if cleanup_retired_slot {
        indices
            .iter()
            .filter_map(|&idx| state.rotations[idx].retired_slot)
            .collect()
    } else {
        Vec::new()
    };

    Ok(crate::core::rollback::CommitResult {
        committed_ids,
        cleaned_retired_slots,
    })
}

/// Validates and previews a `cert finish` operation without mutating hardware or state.
pub fn preview_finish_csr(
    state: &RotateState,
    rotation_id: &str,
) -> Result<crate::core::rotate_cert::CertRotateResult, RotateError> {
    let rec = state
        .rotations
        .iter()
        .find(|r| r.id == rotation_id)
        .ok_or_else(|| RotateError::Usage(format!("Rotation '{rotation_id}' not found")))?;
    let slot = rec.slot.ok_or_else(|| {
        RotateError::StateCorrupt(format!("Rotation '{rotation_id}' is missing a PIV slot"))
    })?;
    if rec.status != crate::core::store::RotationStatus::PendingCsr {
        return Err(RotateError::Usage(format!(
            "Rotation '{rotation_id}' has status {} (expected pending-csr)",
            rec.status
        )));
    }
    Ok(crate::core::rotate_cert::CertRotateResult {
        rotation_id: Some(rec.id.clone()),
        serial: rec.serial,
        slot,
        status: Some(rec.status),
        rollbackable: rec.rollbackable,
        retired_slot: rec.retired_slot,
        csr_pem: None,
        dry_run: true,
        message: format!(
            "Dry run: would install signed certificate for rotation '{rotation_id}' on device {} slot {}",
            rec.serial,
            slot.as_str()
        ),
    })
}

#[cfg(feature = "hardware")]
fn create_hardware_ops() -> Result<crate::hw::yubikit_ops::YubiKitHardwareOps, RotateError> {
    Ok(crate::hw::yubikit_ops::YubiKitHardwareOps::new())
}

/// Dispatches a parsed [`Cli`] command and prints human or `--json` output.
pub fn run(cli: Cli) -> Result<(), RotateError> {
    let json = cli.json;
    let dry_run = cli.dry_run;
    let non_interactive = cli.non_interactive;
    let device_arg = cli.device.clone();

    let command = match cli.command {
        Some(cmd) => cmd,
        None => wizard::run_wizard(&cli)?,
    };

    let path: PathBuf = state_path()?;
    let mut state = load_state(&path)?;
    let mut reader = SecretInputReader::new(non_interactive);

    match command {
        Command::Status => {
            let report = evaluate_status(&state, &now_rfc3339())?;
            output::print_status_report(&report, json)?;
        }
        Command::Device {
            command: DeviceCommand::List,
        } => {
            output::print_device_list(&state.devices, json)?;
        }
        other => {
            #[cfg(not(feature = "hardware"))]
            {
                let _ = (&other, &mut state, &mut reader, dry_run, device_arg);
                return Err(RotateError::Hardware(
                    "Hardware support is disabled in this build (compiled without `hardware` feature)"
                        .into(),
                ));
            }
            #[cfg(feature = "hardware")]
            {
                let mut hw = create_hardware_ops()?;
                let mut secrets = AppDataSecretStore::new()?;
                dispatch_with_hw(
                    other,
                    &mut hw,
                    &mut state,
                    &mut secrets,
                    &mut reader,
                    &path,
                    device_arg.as_deref(),
                    dry_run,
                    json,
                    non_interactive,
                )?;
            }
        }
    }

    Ok(())
}

#[cfg(feature = "hardware")]
fn dispatch_with_hw(
    command: Command,
    hw: &mut dyn HardwareOps,
    state: &mut RotateState,
    secrets: &mut dyn SecretStore,
    reader: &mut SecretInputReader,
    state_file: &std::path::Path,
    device_arg: Option<&str>,
    dry_run: bool,
    json: bool,
    non_interactive: bool,
) -> Result<(), RotateError> {
    let now = now_rfc3339();

    match command {
        Command::Secret(args) => {
            let serial = resolve_target_serial(hw, state, device_arg)?;
            let opts =
                build_secret_options(hw, secrets, reader, serial, args, dry_run, non_interactive, now)?;
            let res = rotate_secret(hw, state, secrets, opts)?;
            if !dry_run {
                save_state_atomic(state_file, state)?;
            }
            output::print_secret_result(&res, json)?;
        }
        Command::Cert { command: cert_cmd } => {
            dispatch_cert(
                cert_cmd,
                hw,
                state,
                secrets,
                reader,
                state_file,
                device_arg,
                dry_run,
                json,
                non_interactive,
                now,
            )?;
        }
        Command::Device {
            command: DeviceCommand::Register(args),
        } => {
            let serial = resolve_target_serial(hw, state, device_arg)?;
            let rec = register_device(hw, state, serial, args.label, args.role, now)?;
            if !dry_run {
                save_state_atomic(state_file, state)?;
            }
            output::print_device_record(&rec, json)?;
        }
        Command::Device {
            command: DeviceCommand::Swap(args),
        } => {
            let res = swap_devices(
                hw,
                state,
                DeviceSwapOptions {
                    from: args.from,
                    to: args.to,
                    mirror_config: args.mirror_config,
                    mirror_piv_certs: args.mirror_piv_certs,
                    dry_run,
                    now_rfc3339: now,
                },
            )?;
            if !dry_run {
                save_state_atomic(state_file, state)?;
            }
            output::print_device_swap(&res, json)?;
        }
        Command::Rollback(args) => {
            dispatch_rollback(
                args,
                hw,
                state,
                secrets,
                reader,
                state_file,
                device_arg,
                dry_run,
                json,
                non_interactive,
                now,
            )?;
        }
        Command::Commit(args) => {
            let res = if dry_run {
                preview_commit(
                    state,
                    args.id.as_deref(),
                    args.all,
                    args.cleanup_retired_slot,
                )?
            } else {
                let hw_opt = if args.cleanup_retired_slot {
                    Some(&mut *hw)
                } else {
                    None
                };
                let res = commit(
                    hw_opt,
                    state,
                    secrets,
                    args.id.as_deref(),
                    args.all,
                    args.cleanup_retired_slot,
                    now,
                )?;
                save_state_atomic(state_file, state)?;
                res
            };
            output::print_commit_result(&res, json)?;
        }
        Command::Status
        | Command::Device {
            command: DeviceCommand::List,
        } => unreachable!("handled before hardware initialization"),
    }

    Ok(())
}

fn build_secret_options(
    hw: &mut dyn HardwareOps,
    secrets: &dyn SecretStore,
    reader: &mut SecretInputReader,
    serial: u32,
    args: SecretArgs,
    dry_run: bool,
    non_interactive: bool,
    now_rfc3339: String,
) -> Result<SecretRotateOptions, RotateError> {
    use crate::core::hardware::SecretTarget;

    let current_src_present =
        args.current_from_keyring || args.current_stdin || args.current_env.is_some();
    let pin_src_present = args.pin_from_keyring || args.pin_stdin || args.pin_env.is_some();

    let (should_prompt_current, should_prompt_pin) = if non_interactive || current_src_present {
        (false, false)
    } else {
        match args.target {
            SecretTarget::PivPin | SecretTarget::PivPuk => (true, false),
            SecretTarget::PivMgmtKey => {
                if pin_src_present {
                    (false, false)
                } else {
                    match hw.piv_mgmt_key_info(serial) {
                        Ok(info) if info.pin_protected => (false, true),
                        _ => (true, false),
                    }
                }
            }
            SecretTarget::FidoPin => {
                let pin_set = hw.snapshot(serial).map(|s| s.fido_pin_set).unwrap_or(true);
                (pin_set, false)
            }
            SecretTarget::OathPassword => {
                let has_key = hw.oath_has_key(serial).unwrap_or(true);
                (has_key, false)
            }
        }
    };

    let current = if args.current_from_keyring {
        None
    } else {
        let prompt_label = format!("Current {}", args.target);
        let prompt = should_prompt_current.then_some(prompt_label.as_str());
        reader.resolve_optional(
            args.current_stdin,
            args.current_env.as_deref(),
            &format!("current {}", args.target),
            prompt,
        )?
    };

    let new_secret = if args.generate {
        None
    } else {
        let prompt = if !args.new_stdin && args.new_env.is_none() && !non_interactive {
            Some("New secret")
        } else {
            None
        };
        reader.resolve_optional(
            args.new_stdin,
            args.new_env.as_deref(),
            &format!("new {}", args.target),
            prompt,
        )?
    };

    let piv_pin_for_protected = if args.pin_from_keyring {
        secrets.get_current(serial, SecretTarget::PivPin)?
    } else {
        let prompt = should_prompt_pin.then_some("PIV PIN");
        reader.resolve_optional(args.pin_stdin, args.pin_env.as_deref(), "PIV PIN", prompt)?
    };

    Ok(SecretRotateOptions {
        serial,
        target: args.target,
        current,
        current_from_keyring: args.current_from_keyring,
        new_secret,
        generate: args.generate,
        force: args.force,
        dry_run,
        mgmt_key_type: args.mgmt_key_type,
        mgmt_key_touch: args.mgmt_key_touch,
        piv_pin_for_protected,
        now_rfc3339,
    })
}

#[cfg(feature = "hardware")]
fn dispatch_cert(
    cert_cmd: CertCommand,
    hw: &mut dyn HardwareOps,
    state: &mut RotateState,
    secrets: &mut dyn SecretStore,
    reader: &mut SecretInputReader,
    state_file: &std::path::Path,
    device_arg: Option<&str>,
    dry_run: bool,
    json: bool,
    non_interactive: bool,
    now: String,
) -> Result<(), RotateError> {
    if let CertCommand::Finish(ref args) = cert_cmd
        && dry_run
    {
        let res = preview_finish_csr(state, &args.rotation_id)?;
        output::print_cert_result(&res, json)?;
        return Ok(());
    }
    let serial = resolve_target_serial(hw, state, device_arg)?;
    let res = match cert_cmd {
        CertCommand::SelfSigned(args) => {
            let (pin, mgmt_key) = if dry_run {
                (None, None)
            } else {
                resolve_piv_auth(hw, reader, secrets, serial, &args.auth, non_interactive)?
            };
            rotate_cert(
                hw,
                state,
                secrets,
                CertRotateOptions {
                    serial,
                    slot: args.slot,
                    mode: CertRotateMode::SelfSigned {
                        subject: args.subject,
                        valid_days: args.valid_days,
                        algorithm: args.algorithm,
                    },
                    pin,
                    mgmt_key,
                    allow_irreversible: args.allow_irreversible,
                    dry_run,
                    now_rfc3339: now,
                },
            )?
        }
        CertCommand::Csr(args) => {
            let (pin, mgmt_key) = if dry_run {
                (None, None)
            } else {
                resolve_piv_auth(hw, reader, secrets, serial, &args.auth, non_interactive)?
            };
            rotate_cert(
                hw,
                state,
                secrets,
                CertRotateOptions {
                    serial,
                    slot: args.slot,
                    mode: CertRotateMode::Csr {
                        subject: args.subject,
                        algorithm: args.algorithm,
                        out_path: args.out,
                    },
                    pin,
                    mgmt_key,
                    allow_irreversible: args.allow_irreversible,
                    dry_run,
                    now_rfc3339: now,
                },
            )?
        }
        CertCommand::Finish(args) => {
            let (pin, mgmt_key) =
                resolve_piv_auth(hw, reader, secrets, serial, &args.auth, non_interactive)?;
            let cert_pem = fs::read_to_string(&args.cert)?;
            finish_csr(hw, state, &args.rotation_id, &cert_pem, mgmt_key, pin, now)?
        }
        CertCommand::Import(args) => {
            let (pin, mgmt_key) = if dry_run {
                (None, None)
            } else {
                resolve_piv_auth(hw, reader, secrets, serial, &args.auth, non_interactive)?
            };
            let file_password = reader.resolve_optional(
                args.file_password_stdin,
                args.file_password_env.as_deref(),
                "import file password",
                None,
            )?;
            rotate_cert(
                hw,
                state,
                secrets,
                CertRotateOptions {
                    serial,
                    slot: args.slot,
                    mode: CertRotateMode::Import {
                        input_path: args.input,
                        file_password,
                    },
                    pin,
                    mgmt_key,
                    allow_irreversible: args.allow_irreversible,
                    dry_run,
                    now_rfc3339: now,
                },
            )?
        }
    };

    if !dry_run {
        save_state_atomic(state_file, state)?;
    }
    output::print_cert_result(&res, json)?;
    Ok(())
}

#[cfg(feature = "hardware")]
fn dispatch_rollback(
    args: RollbackArgs,
    hw: &mut dyn HardwareOps,
    state: &mut RotateState,
    secrets: &mut dyn SecretStore,
    reader: &mut SecretInputReader,
    state_file: &std::path::Path,
    device_arg: Option<&str>,
    dry_run: bool,
    json: bool,
    non_interactive: bool,
    now: String,
) -> Result<(), RotateError> {
    let (piv_pin, piv_mgmt_key) =
        if !dry_run && selected_rollback_needs_piv_auth(state, args.id.as_deref()) {
            let serial = resolve_target_serial(hw, state, device_arg).ok();
            if let Some(s) = serial {
                resolve_piv_auth(hw, reader, secrets, s, &args.auth, non_interactive)?
            } else {
                let pin = reader.resolve_optional(
                    args.auth.pin_stdin,
                    args.auth.pin_env.as_deref(),
                    "PIV PIN",
                    None,
                )?;
                let mgmt_key = reader.resolve_optional(
                    args.auth.mgmt_key_stdin,
                    args.auth.mgmt_key_env.as_deref(),
                    "PIV management key",
                    None,
                )?;
                (pin, mgmt_key)
            }
        } else {
            (None, None)
        };

    let res = rollback(
        hw,
        state,
        secrets,
        RollbackOptions {
            rotation_id: args.id,
            force: args.force,
            dry_run,
            piv_pin,
            piv_mgmt_key,
            now_rfc3339: now,
        },
    )?;
    if !dry_run {
        save_state_atomic(state_file, state)?;
    }
    output::print_rollback_result(&res, json)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::hardware::PivSlot;
    use crate::core::store::{RotationRecord, RotationStatus};

    fn sample_state() -> RotateState {
        RotateState {
            rotations: vec![
                RotationRecord {
                    id: "rot-pending".into(),
                    created_at: "2026-12-22T00:00:00Z".into(),
                    updated_at: "2026-12-22T00:00:00Z".into(),
                    serial: 12345678,
                    target: "piv-cert".into(),
                    slot: Some(PivSlot::Auth9a),
                    status: RotationStatus::Pending,
                    rollbackable: true,
                    retired_slot: Some(0x82),
                    csr_path: None,
                    previous_active_serial: None,
                    mirrored_usb_prev: None,
                    mirrored_nfc_prev: None,
                },
                RotationRecord {
                    id: "rot-csr".into(),
                    created_at: "2026-12-22T00:00:00Z".into(),
                    updated_at: "2026-12-22T00:00:00Z".into(),
                    serial: 12345678,
                    target: "piv-cert".into(),
                    slot: Some(PivSlot::Sig9c),
                    status: RotationStatus::PendingCsr,
                    rollbackable: true,
                    retired_slot: Some(0x83),
                    csr_path: Some("req.csr".into()),
                    previous_active_serial: None,
                    mirrored_usb_prev: None,
                    mirrored_nfc_prev: None,
                },
            ],
            ..RotateState::default()
        }
    }

    #[test]
    fn test_preview_commit_does_not_mutate_state() {
        let state = sample_state();
        let res = preview_commit(&state, Some("rot-pending"), false, true).unwrap();
        assert_eq!(res.committed_ids, vec!["rot-pending"]);
        assert_eq!(res.cleaned_retired_slots, vec![0x82]);
        assert_eq!(state.rotations[0].status, RotationStatus::Pending);

        let all_res = preview_commit(&state, None, true, false).unwrap();
        assert_eq!(all_res.committed_ids, vec!["rot-pending"]);
        assert!(all_res.cleaned_retired_slots.is_empty());
    }

    #[test]
    fn test_preview_finish_csr_does_not_mutate_state_and_checks_status() {
        let state = sample_state();
        let res = preview_finish_csr(&state, "rot-csr").unwrap();
        assert!(res.dry_run);
        assert_eq!(res.rotation_id.as_deref(), Some("rot-csr"));
        assert_eq!(res.slot, PivSlot::Sig9c);
        assert_eq!(res.status, Some(RotationStatus::PendingCsr));
        assert_eq!(state.rotations[1].status, RotationStatus::PendingCsr);

        let err = preview_finish_csr(&state, "rot-pending").unwrap_err();
        assert_eq!(err.exit_code(), 2);
    }

    #[test]
    fn test_selected_rollback_needs_piv_auth() {
        let mut state = sample_state();
        assert!(selected_rollback_needs_piv_auth(&state, Some("rot-pending")));
        assert!(selected_rollback_needs_piv_auth(&state, None));

        state.rotations.push(RotationRecord {
            id: "rot-fido".into(),
            created_at: "2026-12-22T00:00:00Z".into(),
            updated_at: "2026-12-22T00:00:00Z".into(),
            serial: 12345678,
            target: "fido-pin".into(),
            slot: None,
            status: RotationStatus::Pending,
            rollbackable: true,
            retired_slot: None,
            csr_path: None,
            previous_active_serial: None,
            mirrored_usb_prev: None,
            mirrored_nfc_prev: None,
        });
        assert!(!selected_rollback_needs_piv_auth(&state, Some("rot-fido")));
        assert!(!selected_rollback_needs_piv_auth(&state, None));
    }

    #[test]
    fn test_build_secret_options_non_interactive_does_not_prompt() {
        let mut hw = crate::core::hardware::MockHardwareOps::default();
        let secrets = crate::core::store::InMemorySecretStore::new();
        let mut reader = SecretInputReader::new(true);
        let args = SecretArgs {
            target: crate::core::hardware::SecretTarget::PivPin,
            current_stdin: false,
            current_env: None,
            current_from_keyring: false,
            new_stdin: false,
            new_env: None,
            generate: true,
            pin_stdin: false,
            pin_env: None,
            pin_from_keyring: false,
            mgmt_key_type: None,
            mgmt_key_touch: None,
            force: false,
        };
        let opts = build_secret_options(
            &mut hw,
            &secrets,
            &mut reader,
            12345678,
            args,
            true,
            true,
            "2026-12-22T00:00:00Z".into(),
        )
        .unwrap();
        assert!(opts.current.is_none());
        assert!(opts.generate);
    }

    #[test]
    fn test_build_secret_options_pin_from_keyring_loads_piv_pin() {
        use crate::core::hardware::SecretTarget;
        let mut hw = crate::core::hardware::MockHardwareOps::default();
        let mut secrets = crate::core::store::InMemorySecretStore::new();
        secrets
            .set_current(
                12345678,
                SecretTarget::PivPin,
                &Zeroizing::new("654321".into()),
            )
            .unwrap();
        let mut reader = SecretInputReader::new(false);
        let args = SecretArgs {
            target: SecretTarget::PivMgmtKey,
            current_stdin: false,
            current_env: None,
            current_from_keyring: false,
            new_stdin: false,
            new_env: None,
            generate: true,
            pin_stdin: false,
            pin_env: None,
            pin_from_keyring: true,
            mgmt_key_type: None,
            mgmt_key_touch: None,
            force: false,
        };
        let opts = build_secret_options(
            &mut hw,
            &secrets,
            &mut reader,
            12345678,
            args,
            true,
            false,
            "2026-12-22T00:00:00Z".into(),
        )
        .unwrap();
        assert!(opts.current.is_none());
        assert_eq!(
            opts.piv_pin_for_protected.as_deref().map(String::as_str),
            Some("654321")
        );
    }
}
