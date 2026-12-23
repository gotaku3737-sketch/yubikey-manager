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

fn resolve_piv_auth(
    reader: &mut SecretInputReader,
    secrets: &dyn SecretStore,
    serial: u32,
    auth: &PivAuthArgs,
) -> Result<(Option<Zeroizing<String>>, Option<Zeroizing<String>>), RotateError> {
    let pin = if auth.pin_from_keyring {
        secrets.get_current(serial, crate::core::hardware::SecretTarget::PivPin)?
    } else {
        reader.resolve_optional(auth.pin_stdin, auth.pin_env.as_deref(), "PIV PIN", None)?
    };
    let mgmt_key = if auth.mgmt_key_from_keyring {
        secrets.get_current(serial, crate::core::hardware::SecretTarget::PivMgmtKey)?
    } else {
        reader.resolve_optional(
            auth.mgmt_key_stdin,
            auth.mgmt_key_env.as_deref(),
            "PIV management key",
            None,
        )?
    };
    Ok((pin, mgmt_key))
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
            let opts = build_secret_options(reader, serial, args, dry_run, non_interactive, now)?;
            let res = rotate_secret(hw, state, secrets, opts)?;
            if !dry_run {
                save_state_atomic(state_file, state)?;
            }
            output::print_secret_result(&res, json)?;
        }
        Command::Cert { command: cert_cmd } => {
            dispatch_cert(cert_cmd, hw, state, secrets, reader, state_file, device_arg, dry_run, json, now)?;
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
            dispatch_rollback(args, hw, state, secrets, reader, state_file, device_arg, dry_run, json, now)?;
        }
        Command::Commit(args) => {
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
            if !dry_run {
                save_state_atomic(state_file, state)?;
            }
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
    reader: &mut SecretInputReader,
    serial: u32,
    args: SecretArgs,
    dry_run: bool,
    non_interactive: bool,
    now_rfc3339: String,
) -> Result<SecretRotateOptions, RotateError> {
    let current = if args.current_from_keyring {
        None
    } else {
        reader.resolve_optional(
            args.current_stdin,
            args.current_env.as_deref(),
            &format!("current {}", args.target),
            None,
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
        None
    } else {
        reader.resolve_optional(args.pin_stdin, args.pin_env.as_deref(), "PIV PIN", None)?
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
    now: String,
) -> Result<(), RotateError> {
    let serial = resolve_target_serial(hw, state, device_arg)?;
    let res = match cert_cmd {
        CertCommand::SelfSigned(args) => {
            let (pin, mgmt_key) = resolve_piv_auth(reader, secrets, serial, &args.auth)?;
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
            let (pin, mgmt_key) = resolve_piv_auth(reader, secrets, serial, &args.auth)?;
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
            let (pin, mgmt_key) = resolve_piv_auth(reader, secrets, serial, &args.auth)?;
            let cert_pem = fs::read_to_string(&args.cert)?;
            finish_csr(hw, state, &args.rotation_id, &cert_pem, mgmt_key, pin, now)?
        }
        CertCommand::Import(args) => {
            let (pin, mgmt_key) = resolve_piv_auth(reader, secrets, serial, &args.auth)?;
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
    now: String,
) -> Result<(), RotateError> {
    let serial = resolve_target_serial(hw, state, device_arg).ok();
    let (piv_pin, piv_mgmt_key) = if let Some(s) = serial {
        resolve_piv_auth(reader, secrets, s, &args.auth)?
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
