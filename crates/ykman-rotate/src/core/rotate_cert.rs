//! PIV certificate and key rotation engine with 5.7+ retired-slot backup.

use std::fs::OpenOptions;
use std::path::{Path, PathBuf};

use serde::Serialize;
use zeroize::Zeroizing;

use crate::core::hardware::{CertAlgorithm, HardwareOps, PivKeySpec, PivSlot};
use crate::core::store::{
    RotateState, RotationRecord, RotationStatus, SecretStore, has_uncommitted_rotation,
};
use crate::error::RotateError;

const CERT_TARGET: &str = "piv-cert";
const RETIRED_SLOT_START: u8 = 0x82;
const RETIRED_SLOT_END: u8 = 0x95;
const FW_RETIRED_MOVE_MIN: (u8, u8, u8) = (5, 7, 0);

/// Mode for rotating a PIV certificate and key.
#[derive(Debug, Clone)]
pub enum CertRotateMode {
    SelfSigned {
        subject: Option<String>,
        valid_days: u32,
        algorithm: Option<CertAlgorithm>,
    },
    Csr {
        subject: Option<String>,
        algorithm: Option<CertAlgorithm>,
        out_path: Option<PathBuf>,
    },
    Import {
        input_path: PathBuf,
        file_password: Option<Zeroizing<String>>,
    },
}

/// Options controlling a single PIV certificate/key rotation.
#[derive(Debug, Clone)]
pub struct CertRotateOptions {
    pub serial: u32,
    pub slot: PivSlot,
    pub mode: CertRotateMode,
    pub pin: Option<Zeroizing<String>>,
    pub mgmt_key: Option<Zeroizing<String>>,
    pub allow_irreversible: bool,
    pub dry_run: bool,
    pub now_rfc3339: String,
}

/// Result returned by `rotate_cert` and `finish_csr`.
#[derive(Debug, Clone, Serialize)]
pub struct CertRotateResult {
    pub rotation_id: Option<String>,
    pub serial: u32,
    pub slot: PivSlot,
    pub status: Option<RotationStatus>,
    pub rollbackable: bool,
    pub retired_slot: Option<u8>,
    pub csr_pem: Option<String>,
    pub dry_run: bool,
    pub message: String,
}

fn generate_cert_rotation_id(slot: PivSlot) -> Result<String, RotateError> {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes)
        .map_err(|err| RotateError::Hardware(format!("OS randomness failure: {err}")))?;
    Ok(format!("rot-{CERT_TARGET}-{}-{}", slot.as_str(), hex::encode(bytes)))
}

fn resolve_piv_auth<'a>(
    hw: &mut dyn HardwareOps,
    serial: u32,
    mgmt_key: &'a Option<Zeroizing<String>>,
    pin: &'a Option<Zeroizing<String>>,
    require_auth: bool,
) -> Result<(Option<&'a Zeroizing<String>>, Option<&'a Zeroizing<String>>), RotateError> {
    let info = hw.piv_mgmt_key_info(serial)?;
    if mgmt_key.is_none() && info.pin_protected && pin.is_some() {
        return Ok((None, pin.as_ref()));
    }
    if mgmt_key.is_some() {
        return Ok((mgmt_key.as_ref(), pin.as_ref()));
    }
    if require_auth {
        let msg = if info.pin_protected {
            "PIV PIN or management key is required for PIN-protected management key"
        } else {
            "PIV management key is required"
        };
        return Err(RotateError::MissingInput(msg.to_string()));
    }
    Ok((None, pin.as_ref()))
}

fn default_subject(slot: PivSlot) -> String {
    format!("CN=YubiKey-PIV-{}", slot.as_str().to_ascii_uppercase())
}

/// Scans retired PIV key slots `0x82..=0x95` and returns the first unoccupied slot byte.
pub fn select_free_retired_slot(occupied: &[u8]) -> Option<u8> {
    (RETIRED_SLOT_START..=RETIRED_SLOT_END).find(|slot| !occupied.contains(slot))
}

fn validate_csr_out_path(path: &Path) -> Result<(), RotateError> {
    if path.is_dir() {
        return Err(RotateError::Io(std::io::Error::new(
            std::io::ErrorKind::IsADirectory,
            format!("CSR output path '{}' is a directory", path.display()),
        )));
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let meta = std::fs::metadata(parent).map_err(|err| {
        RotateError::Io(std::io::Error::new(
            err.kind(),
            format!(
                "CSR output directory '{}' is not accessible: {err}",
                parent.display()
            ),
        ))
    })?;
    if !meta.is_dir() {
        return Err(RotateError::Io(std::io::Error::new(
            std::io::ErrorKind::NotADirectory,
            format!(
                "CSR output parent '{}' is not a directory",
                parent.display()
            ),
        )));
    }
    let mut nonce = [0u8; 4];
    getrandom::fill(&mut nonce)
        .map_err(|err| RotateError::Hardware(format!("OS randomness failure: {err}")))?;
    let probe = parent.join(format!(
        ".ykman-rotate-csr-probe-{}-{}",
        std::process::id(),
        hex::encode(nonce)
    ));
    match OpenOptions::new().write(true).create_new(true).open(&probe) {
        Ok(file) => {
            drop(file);
            let _ = std::fs::remove_file(&probe);
            Ok(())
        }
        Err(err) => Err(RotateError::Io(std::io::Error::new(
            err.kind(),
            format!(
                "CSR output directory '{}' is not writable: {err}",
                parent.display()
            ),
        ))),
    }
}

/// Rotates a PIV certificate/key pair in `opts.slot`.
pub fn rotate_cert(
    hw: &mut dyn HardwareOps,
    state: &mut RotateState,
    secrets: &mut dyn SecretStore,
    opts: CertRotateOptions,
) -> Result<CertRotateResult, RotateError> {
    if has_uncommitted_rotation(state, opts.serial, CERT_TARGET, Some(opts.slot)) {
        return Err(RotateError::SafetyGuardBlocked(format!(
            "An uncommitted {CERT_TARGET} rotation already exists for device {} slot {}; commit or rollback first",
            opts.serial,
            opts.slot.as_str()
        )));
    }

    let (auth_mgmt_key, auth_pin) =
        resolve_piv_auth(hw, opts.serial, &opts.mgmt_key, &opts.pin, !opts.dry_run)?;

    let snapshot = hw.snapshot(opts.serial)?;
    let existing_summary = snapshot
        .piv_certs
        .iter()
        .find(|c| c.slot == opts.slot)
        .cloned();
    let existing_cert_pem = hw.piv_export_cert_pem(opts.serial, opts.slot)?;

    let (retired_slot, rollbackable) = if existing_cert_pem.is_some() {
        if snapshot.firmware >= FW_RETIRED_MOVE_MIN {
            let occupied = hw.piv_occupied_retired_slots(opts.serial)?;
            if let Some(free) = select_free_retired_slot(&occupied) {
                (Some(free), true)
            } else if opts.allow_irreversible {
                (None, false)
            } else {
                return Err(RotateError::SafetyGuardBlocked(format!(
                    "All retired PIV slots (0x{RETIRED_SLOT_START:02X}..=0x{RETIRED_SLOT_END:02X}) are occupied on device {}; pass --allow-irreversible to overwrite slot {}",
                    opts.serial,
                    opts.slot.as_str()
                )));
            }
        } else if opts.allow_irreversible {
            (None, false)
        } else {
            let (maj, min, pat) = snapshot.firmware;
            return Err(RotateError::SafetyGuardBlocked(format!(
                "Firmware {maj}.{min}.{pat} does not support moving old key to a retired slot (requires >= 5.7.0); pass --allow-irreversible to overwrite slot {}",
                opts.slot.as_str()
            )));
        }
    } else {
        (None, false)
    };

    if opts.dry_run {
        return Ok(CertRotateResult {
            rotation_id: None,
            serial: opts.serial,
            slot: opts.slot,
            status: None,
            rollbackable,
            retired_slot,
            csr_pem: None,
            dry_run: true,
            message: format!(
                "Dry run: would rotate PIV slot {} on device {}",
                opts.slot.as_str(),
                opts.serial
            ),
        });
    }

    // Pre-validate CSR output path and import file contents before staging or mutating hardware.
    let import_data = match &opts.mode {
        CertRotateMode::Csr {
            out_path: Some(path),
            ..
        } => {
            validate_csr_out_path(path)?;
            None
        }
        CertRotateMode::Import {
            input_path,
            file_password,
        } => {
            let data = Zeroizing::new(std::fs::read(input_path)?);
            hw.piv_validate_import(&data, file_password.as_ref(), None)?;
            Some(data)
        }
        _ => None,
    };

    let rotation_id = generate_cert_rotation_id(opts.slot)?;
    let rollback_staged = if let Some(old_pem) = existing_cert_pem {
        secrets.set_rollback(&rotation_id, &Zeroizing::new(old_pem))?;
        true
    } else {
        false
    };

    let mut moved_to_retired: Option<u8> = None;
    let mut slot_mutated = false;

    let hw_result = (|| -> Result<(RotationStatus, Option<String>, Option<String>), RotateError> {
        if let Some(dst_retired) = retired_slot {
            hw.piv_move_key(
                opts.serial,
                opts.slot.slot_id(),
                dst_retired,
                auth_mgmt_key,
                auth_pin,
            )?;
            moved_to_retired = Some(dst_retired);
        }

        match opts.mode {
            CertRotateMode::SelfSigned {
                subject,
                valid_days,
                algorithm,
            } => {
                let spec = PivKeySpec {
                    algorithm: algorithm
                        .or_else(|| existing_summary.as_ref().map(|c| c.algorithm))
                        .unwrap_or(CertAlgorithm::EccP256),
                    touch_policy: None,
                    pin_policy: None,
                };
                let subj = subject
                    .or_else(|| existing_summary.as_ref().map(|c| c.subject.clone()))
                    .unwrap_or_else(|| default_subject(opts.slot));
                hw.piv_generate_key(opts.serial, opts.slot, &spec, auth_mgmt_key, auth_pin)?;
                slot_mutated = true;
                hw.piv_generate_self_signed_cert(
                    opts.serial,
                    opts.slot,
                    &subj,
                    valid_days,
                    auth_mgmt_key,
                    auth_pin,
                    &opts.now_rfc3339,
                )?;
                Ok((RotationStatus::Pending, None, None))
            }
            CertRotateMode::Csr {
                subject,
                algorithm,
                out_path,
            } => {
                let spec = PivKeySpec {
                    algorithm: algorithm
                        .or_else(|| existing_summary.as_ref().map(|c| c.algorithm))
                        .unwrap_or(CertAlgorithm::EccP256),
                    touch_policy: None,
                    pin_policy: None,
                };
                let subj = subject
                    .or_else(|| existing_summary.as_ref().map(|c| c.subject.clone()))
                    .unwrap_or_else(|| default_subject(opts.slot));
                hw.piv_generate_key(opts.serial, opts.slot, &spec, auth_mgmt_key, auth_pin)?;
                slot_mutated = true;
                let pem =
                    hw.piv_generate_csr(opts.serial, opts.slot, &subj, auth_mgmt_key, auth_pin)?;
                let path_str = if let Some(path) = out_path {
                    std::fs::write(&path, &pem)?;
                    Some(path.display().to_string())
                } else {
                    None
                };
                Ok((RotationStatus::PendingCsr, Some(pem), path_str))
            }
            CertRotateMode::Import { file_password, .. } => {
                let data = import_data.expect("import_data loaded for Import mode");
                hw.piv_import_key_and_cert(
                    opts.serial,
                    opts.slot,
                    &data,
                    file_password.as_ref(),
                    None,
                    auth_mgmt_key,
                    auth_pin,
                )?;
                slot_mutated = true;
                Ok((RotationStatus::Pending, None, None))
            }
        }
    })();

    let (status, csr_pem, csr_path) = match hw_result {
        Ok(res) => res,
        Err(err) => {
            if let Some(dst_retired) = moved_to_retired {
                if !slot_mutated
                    && let Ok(()) = hw.piv_move_key(
                        opts.serial,
                        dst_retired,
                        opts.slot.slot_id(),
                        auth_mgmt_key,
                        auth_pin,
                    )
                {
                    if rollback_staged {
                        let _ = secrets.delete_rollback(&rotation_id);
                    }
                    return Err(err);
                }

                // Either the active slot was already mutated or moving the archived key back failed.
                // Keep the staged rollback entry and record a recoverable journal entry referencing `dst_retired`.
                state.rotations.push(RotationRecord {
                    id: rotation_id.clone(),
                    created_at: opts.now_rfc3339.clone(),
                    updated_at: opts.now_rfc3339,
                    serial: opts.serial,
                    target: CERT_TARGET.to_string(),
                    slot: Some(opts.slot),
                    status: RotationStatus::Pending,
                    rollbackable: rollback_staged,
                    retired_slot: Some(dst_retired),
                    csr_path: None,
                    previous_active_serial: None,
                    mirrored_usb_prev: None,
                    mirrored_nfc_prev: None,
                });
                return Err(RotateError::Hardware(format!(
                    "{err}; previous key preserved in retired slot 0x{dst_retired:02X} (rotation '{rotation_id}' recorded for rollback)"
                )));
            }

            if rollback_staged {
                let _ = secrets.delete_rollback(&rotation_id);
            }
            return Err(err);
        }
    };

    state.rotations.push(RotationRecord {
        id: rotation_id.clone(),
        created_at: opts.now_rfc3339.clone(),
        updated_at: opts.now_rfc3339,
        serial: opts.serial,
        target: CERT_TARGET.to_string(),
        slot: Some(opts.slot),
        status,
        rollbackable,
        retired_slot,
        csr_path,
        previous_active_serial: None,
        mirrored_usb_prev: None,
        mirrored_nfc_prev: None,
    });

    Ok(CertRotateResult {
        rotation_id: Some(rotation_id),
        serial: opts.serial,
        slot: opts.slot,
        status: Some(status),
        rollbackable,
        retired_slot,
        csr_pem,
        dry_run: false,
        message: match status {
            RotationStatus::PendingCsr => format!(
                "Generated CSR for PIV slot {} on device {} (awaiting signed certificate)",
                opts.slot.as_str(),
                opts.serial
            ),
            _ => format!(
                "Rotated PIV slot {} on device {} (pending confirmation)",
                opts.slot.as_str(),
                opts.serial
            ),
        },
    })
}

/// Completes a two-step CSR rotation by installing the CA-signed certificate PEM and transitioning to `Pending`.
pub fn finish_csr(
    hw: &mut dyn HardwareOps,
    state: &mut RotateState,
    rotation_id: &str,
    cert_pem: &str,
    mgmt_key: Option<Zeroizing<String>>,
    pin: Option<Zeroizing<String>>,
    now_rfc3339: String,
) -> Result<CertRotateResult, RotateError> {
    let idx = state
        .rotations
        .iter()
        .position(|r| r.id == rotation_id)
        .ok_or_else(|| RotateError::Usage(format!("Rotation '{rotation_id}' not found")))?;

    let (serial, slot, status, rollbackable, retired_slot) = {
        let rec = &state.rotations[idx];
        let slot = rec.slot.ok_or_else(|| {
            RotateError::StateCorrupt(format!(
                "Rotation '{rotation_id}' is missing a PIV slot"
            ))
        })?;
        (
            rec.serial,
            slot,
            rec.status,
            rec.rollbackable,
            rec.retired_slot,
        )
    };

    if status != RotationStatus::PendingCsr {
        return Err(RotateError::SafetyGuardBlocked(format!(
            "Rotation '{rotation_id}' is in status '{}', expected 'pending-csr'",
            status.as_str()
        )));
    }

    let (auth_mgmt_key, auth_pin) = resolve_piv_auth(hw, serial, &mgmt_key, &pin, true)?;
    hw.piv_put_cert_pem(serial, slot, cert_pem, auth_mgmt_key, auth_pin)?;

    let rec = &mut state.rotations[idx];
    rec.status = RotationStatus::Pending;
    rec.updated_at = now_rfc3339;

    Ok(CertRotateResult {
        rotation_id: Some(rotation_id.to_string()),
        serial,
        slot,
        status: Some(RotationStatus::Pending),
        rollbackable,
        retired_slot,
        csr_pem: None,
        dry_run: false,
        message: format!(
            "Installed signed certificate for PIV slot {} on device {} (pending confirmation)",
            slot.as_str(),
            serial
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::hardware::{CertSummary, MockDevice, MockHardwareOps, MgmtKeyType, PivMgmtKeyInfo};
    use crate::core::store::{InMemorySecretStore, RotationRecord};

    const SERIAL: u32 = 12345678;
    const NOW: &str = "2026-12-22T12:00:00Z";
    const DEFAULT_MGMT_KEY: &str = "010203040506070801020304050607080102030405060708";
    const OLD_CERT_PEM: &str =
        "-----BEGIN CERTIFICATE-----\nOLD-CERT-DATA\n-----END CERTIFICATE-----\n";
    const CA_CERT_PEM: &str =
        "-----BEGIN CERTIFICATE-----\nCA-SIGNED-CERT\n-----END CERTIFICATE-----\n";

    fn setup_device_with_cert(firmware: (u8, u8, u8), slot: PivSlot) -> MockHardwareOps {
        let mut dev = MockDevice::new(SERIAL, firmware);
        dev.piv_keys.insert(slot.slot_id());
        dev.piv_key_algorithms.insert(slot, CertAlgorithm::EccP256);
        dev.piv_certs.insert(
            slot,
            (
                CertSummary {
                    slot,
                    subject: "CN=OldCert".into(),
                    not_after_rfc3339: "2027-01-01T00:00:00Z".into(),
                    algorithm: CertAlgorithm::EccP256,
                },
                OLD_CERT_PEM.to_string(),
            ),
        );
        let mut hw = MockHardwareOps::new();
        hw.insert_device(dev);
        hw
    }

    #[test]
    fn test_self_signed_fw_5_7_moves_old_key_to_retired_slot_and_backs_up_cert() {
        let mut hw = setup_device_with_cert((5, 7, 1), PivSlot::Auth9a);
        let mut state = RotateState::default();
        let mut secrets = InMemorySecretStore::new();

        let opts = CertRotateOptions {
            serial: SERIAL,
            slot: PivSlot::Auth9a,
            mode: CertRotateMode::SelfSigned {
                subject: Some("CN=NewCert".into()),
                valid_days: 365,
                algorithm: Some(CertAlgorithm::EccP384),
            },
            pin: None,
            mgmt_key: Some(Zeroizing::new(DEFAULT_MGMT_KEY.into())),
            allow_irreversible: false,
            dry_run: false,
            now_rfc3339: NOW.into(),
        };

        let res = rotate_cert(&mut hw, &mut state, &mut secrets, opts).unwrap();
        let rot_id = res.rotation_id.expect("rotation_id should be present");
        assert_eq!(res.status, Some(RotationStatus::Pending));
        assert!(res.rollbackable);
        assert_eq!(res.retired_slot, Some(0x82));
        assert!(!res.dry_run);

        // Old key moved to retired slot 0x82.
        assert_eq!(hw.piv_occupied_retired_slots(SERIAL).unwrap(), vec![0x82]);

        // Old cert PEM backed up in rollback secret store.
        let backed_up = secrets.get_rollback(&rot_id).unwrap().unwrap();
        assert_eq!(backed_up.as_str(), OLD_CERT_PEM);

        // Journal record matches.
        assert_eq!(state.rotations.len(), 1);
        let rec = &state.rotations[0];
        assert_eq!(rec.id, rot_id);
        assert_eq!(rec.target, "piv-cert");
        assert_eq!(rec.slot, Some(PivSlot::Auth9a));
        assert_eq!(rec.status, RotationStatus::Pending);
        assert!(rec.rollbackable);
        assert_eq!(rec.retired_slot, Some(0x82));
    }

    #[test]
    fn test_self_signed_fw_pre_5_7_blocks_without_allow_irreversible() {
        let mut hw = setup_device_with_cert((5, 4, 3), PivSlot::Auth9a);
        let mut state = RotateState::default();
        let mut secrets = InMemorySecretStore::new();

        let opts = CertRotateOptions {
            serial: SERIAL,
            slot: PivSlot::Auth9a,
            mode: CertRotateMode::SelfSigned {
                subject: Some("CN=NewCert".into()),
                valid_days: 365,
                algorithm: None,
            },
            pin: None,
            mgmt_key: Some(Zeroizing::new(DEFAULT_MGMT_KEY.into())),
            allow_irreversible: false,
            dry_run: false,
            now_rfc3339: NOW.into(),
        };

        let err = rotate_cert(&mut hw, &mut state, &mut secrets, opts).unwrap_err();
        assert!(matches!(err, RotateError::SafetyGuardBlocked(_)));
        assert_eq!(err.exit_code(), 3);
        assert!(state.rotations.is_empty());
        assert_eq!(
            hw.piv_export_cert_pem(SERIAL, PivSlot::Auth9a)
                .unwrap()
                .as_deref(),
            Some(OLD_CERT_PEM)
        );
    }

    #[test]
    fn test_self_signed_fw_pre_5_7_proceeds_with_allow_irreversible_non_rollbackable() {
        let mut hw = setup_device_with_cert((5, 4, 3), PivSlot::Auth9a);
        let mut state = RotateState::default();
        let mut secrets = InMemorySecretStore::new();

        let opts = CertRotateOptions {
            serial: SERIAL,
            slot: PivSlot::Auth9a,
            mode: CertRotateMode::SelfSigned {
                subject: Some("CN=NewCert".into()),
                valid_days: 365,
                algorithm: None,
            },
            pin: None,
            mgmt_key: Some(Zeroizing::new(DEFAULT_MGMT_KEY.into())),
            allow_irreversible: true,
            dry_run: false,
            now_rfc3339: NOW.into(),
        };

        let res = rotate_cert(&mut hw, &mut state, &mut secrets, opts).unwrap();
        let rot_id = res.rotation_id.expect("rotation_id should be present");
        assert_eq!(res.status, Some(RotationStatus::Pending));
        assert!(!res.rollbackable);
        assert_eq!(res.retired_slot, None);
        assert_eq!(
            secrets.get_rollback(&rot_id).unwrap().as_deref().map(String::as_str),
            Some(OLD_CERT_PEM)
        );
        assert_eq!(state.rotations.len(), 1);
        assert!(!state.rotations[0].rollbackable);
    }

    #[test]
    fn test_all_retired_slots_occupied_blocks_unless_allow_irreversible() {
        let mut hw = setup_device_with_cert((5, 7, 1), PivSlot::Auth9a);
        let dev = hw.device_mut(SERIAL).unwrap();
        for slot in 0x82..=0x95 {
            dev.piv_keys.insert(slot);
        }

        let all_occupied: Vec<u8> = (0x82..=0x95).collect();
        assert_eq!(select_free_retired_slot(&all_occupied), None);

        let mut state = RotateState::default();
        let mut secrets = InMemorySecretStore::new();

        let blocked_opts = CertRotateOptions {
            serial: SERIAL,
            slot: PivSlot::Auth9a,
            mode: CertRotateMode::SelfSigned {
                subject: Some("CN=NewCert".into()),
                valid_days: 365,
                algorithm: None,
            },
            pin: None,
            mgmt_key: Some(Zeroizing::new(DEFAULT_MGMT_KEY.into())),
            allow_irreversible: false,
            dry_run: false,
            now_rfc3339: NOW.into(),
        };
        let err = rotate_cert(&mut hw, &mut state, &mut secrets, blocked_opts).unwrap_err();
        assert!(matches!(err, RotateError::SafetyGuardBlocked(_)));
        assert_eq!(err.exit_code(), 3);

        let override_opts = CertRotateOptions {
            serial: SERIAL,
            slot: PivSlot::Auth9a,
            mode: CertRotateMode::SelfSigned {
                subject: Some("CN=NewCert".into()),
                valid_days: 365,
                algorithm: None,
            },
            pin: None,
            mgmt_key: Some(Zeroizing::new(DEFAULT_MGMT_KEY.into())),
            allow_irreversible: true,
            dry_run: false,
            now_rfc3339: NOW.into(),
        };
        let res = rotate_cert(&mut hw, &mut state, &mut secrets, override_opts).unwrap();
        assert!(!res.rollbackable);
        assert_eq!(res.retired_slot, None);
    }

    #[test]
    fn test_csr_two_step_pending_csr_then_finish_transitions_to_pending() {
        let mut hw = setup_device_with_cert((5, 7, 1), PivSlot::Sig9c);
        let mut state = RotateState::default();
        let mut secrets = InMemorySecretStore::new();
        let dir = tempfile::tempdir().unwrap();
        let csr_out = dir.path().join("sig9c.csr");

        let opts = CertRotateOptions {
            serial: SERIAL,
            slot: PivSlot::Sig9c,
            mode: CertRotateMode::Csr {
                subject: Some("CN=CsrCert".into()),
                algorithm: Some(CertAlgorithm::EccP256),
                out_path: Some(csr_out.clone()),
            },
            pin: None,
            mgmt_key: Some(Zeroizing::new(DEFAULT_MGMT_KEY.into())),
            allow_irreversible: false,
            dry_run: false,
            now_rfc3339: NOW.into(),
        };

        let step1 = rotate_cert(&mut hw, &mut state, &mut secrets, opts).unwrap();
        let rot_id = step1.rotation_id.expect("rotation_id should be present");
        assert_eq!(step1.status, Some(RotationStatus::PendingCsr));
        assert!(step1.rollbackable);
        assert_eq!(step1.retired_slot, Some(0x82));
        let csr_pem = step1.csr_pem.expect("csr_pem should be returned");
        assert!(csr_pem.contains("BEGIN CERTIFICATE REQUEST"));
        assert_eq!(std::fs::read_to_string(&csr_out).unwrap(), csr_pem);
        assert_eq!(state.rotations[0].status, RotationStatus::PendingCsr);
        assert_eq!(
            state.rotations[0].csr_path.as_deref(),
            Some(csr_out.to_str().unwrap())
        );

        let later = "2026-12-23T12:00:00Z";
        let step2 = finish_csr(
            &mut hw,
            &mut state,
            &rot_id,
            CA_CERT_PEM,
            Some(Zeroizing::new(DEFAULT_MGMT_KEY.into())),
            None,
            later.into(),
        )
        .unwrap();
        assert_eq!(step2.status, Some(RotationStatus::Pending));
        assert_eq!(step2.slot, PivSlot::Sig9c);
        assert_eq!(state.rotations[0].status, RotationStatus::Pending);
        assert_eq!(state.rotations[0].updated_at, later);
        assert_eq!(
            hw.piv_export_cert_pem(SERIAL, PivSlot::Sig9c)
                .unwrap()
                .as_deref(),
            Some(CA_CERT_PEM)
        );
    }

    #[test]
    fn test_import_mode_archives_and_imports() {
        let mut hw = setup_device_with_cert((5, 7, 1), PivSlot::KeyMgmt9d);
        let mut state = RotateState::default();
        let mut secrets = InMemorySecretStore::new();
        let dir = tempfile::tempdir().unwrap();
        let import_path = dir.path().join("imported.pem");
        let imported_pem =
            "-----BEGIN CERTIFICATE-----\nIMPORTED-CERT\n-----END CERTIFICATE-----\n";
        std::fs::write(&import_path, imported_pem).unwrap();

        let opts = CertRotateOptions {
            serial: SERIAL,
            slot: PivSlot::KeyMgmt9d,
            mode: CertRotateMode::Import {
                input_path: import_path,
                file_password: None,
            },
            pin: None,
            mgmt_key: Some(Zeroizing::new(DEFAULT_MGMT_KEY.into())),
            allow_irreversible: false,
            dry_run: false,
            now_rfc3339: NOW.into(),
        };

        let res = rotate_cert(&mut hw, &mut state, &mut secrets, opts).unwrap();
        let rot_id = res.rotation_id.expect("rotation_id should be present");
        assert_eq!(res.status, Some(RotationStatus::Pending));
        assert!(res.rollbackable);
        assert_eq!(res.retired_slot, Some(0x82));
        assert_eq!(
            secrets.get_rollback(&rot_id).unwrap().as_deref().map(String::as_str),
            Some(OLD_CERT_PEM)
        );
        assert_eq!(
            hw.piv_export_cert_pem(SERIAL, PivSlot::KeyMgmt9d)
                .unwrap()
                .as_deref(),
            Some(imported_pem)
        );
    }

    #[test]
    fn test_cert_rotation_unlocks_pin_protected_mgmt_key() {
        let mut hw = setup_device_with_cert((5, 7, 1), PivSlot::Auth9a);
        hw.device_mut(SERIAL).unwrap().piv_mgmt_key_info = PivMgmtKeyInfo {
            key_type: MgmtKeyType::Aes256,
            touch_required: false,
            pin_protected: true,
        };
        let mut state = RotateState::default();
        let mut secrets = InMemorySecretStore::new();

        let opts = CertRotateOptions {
            serial: SERIAL,
            slot: PivSlot::Auth9a,
            mode: CertRotateMode::SelfSigned {
                subject: Some("CN=PinProtected".into()),
                valid_days: 365,
                algorithm: None,
            },
            pin: Some(Zeroizing::new("123456".into())),
            mgmt_key: None,
            allow_irreversible: false,
            dry_run: false,
            now_rfc3339: NOW.into(),
        };

        let res = rotate_cert(&mut hw, &mut state, &mut secrets, opts).unwrap();
        assert_eq!(res.status, Some(RotationStatus::Pending));
        assert!(res.rollbackable);
        assert_eq!(res.retired_slot, Some(0x82));
    }

    #[test]
    fn test_cert_rotation_blocks_overlapping_pending_slot() {
        let mut hw = setup_device_with_cert((5, 7, 1), PivSlot::Auth9a);
        let mut state = RotateState::default();
        state.rotations.push(RotationRecord {
            id: "pending-9a".into(),
            created_at: NOW.into(),
            updated_at: NOW.into(),
            serial: SERIAL,
            target: "piv-cert".into(),
            slot: Some(PivSlot::Auth9a),
            status: RotationStatus::Pending,
            rollbackable: true,
            retired_slot: Some(0x82),
            csr_path: None,
            previous_active_serial: None,
            mirrored_usb_prev: None,
            mirrored_nfc_prev: None,
        });
        let mut secrets = InMemorySecretStore::new();

        let opts = CertRotateOptions {
            serial: SERIAL,
            slot: PivSlot::Auth9a,
            mode: CertRotateMode::SelfSigned {
                subject: Some("CN=Overlap".into()),
                valid_days: 365,
                algorithm: None,
            },
            pin: None,
            mgmt_key: Some(Zeroizing::new(DEFAULT_MGMT_KEY.into())),
            allow_irreversible: false,
            dry_run: false,
            now_rfc3339: NOW.into(),
        };

        let err = rotate_cert(&mut hw, &mut state, &mut secrets, opts).unwrap_err();
        assert!(matches!(err, RotateError::SafetyGuardBlocked(_)));
        assert_eq!(err.exit_code(), 3);
        assert_eq!(state.rotations.len(), 1);
    }

    struct FailingRollbackStore;

    impl SecretStore for FailingRollbackStore {
        fn get_current(
            &self,
            _serial: u32,
            _target: crate::core::hardware::SecretTarget,
        ) -> Result<Option<Zeroizing<String>>, RotateError> {
            Ok(None)
        }

        fn set_current(
            &mut self,
            _serial: u32,
            _target: crate::core::hardware::SecretTarget,
            _secret: &Zeroizing<String>,
        ) -> Result<(), RotateError> {
            Ok(())
        }

        fn get_rollback(&self, _rotation_id: &str) -> Result<Option<Zeroizing<String>>, RotateError> {
            Ok(None)
        }

        fn set_rollback(
            &mut self,
            _rotation_id: &str,
            _secret: &Zeroizing<String>,
        ) -> Result<(), RotateError> {
            Err(RotateError::Keyring("keyring write failed".into()))
        }

        fn delete_rollback(&mut self, _rotation_id: &str) -> Result<(), RotateError> {
            Ok(())
        }

        fn get_oath_fallback(
            &self,
            _device_id: &str,
        ) -> Result<Option<Zeroizing<String>>, RotateError> {
            Ok(None)
        }
    }

    #[test]
    fn test_rollback_backup_failure_aborts_before_hardware_mutation() {
        let mut hw = setup_device_with_cert((5, 7, 1), PivSlot::Auth9a);
        let mut state = RotateState::default();
        let mut secrets = FailingRollbackStore;

        let opts = CertRotateOptions {
            serial: SERIAL,
            slot: PivSlot::Auth9a,
            mode: CertRotateMode::SelfSigned {
                subject: Some("CN=ShouldNotRotate".into()),
                valid_days: 365,
                algorithm: None,
            },
            pin: None,
            mgmt_key: Some(Zeroizing::new(DEFAULT_MGMT_KEY.into())),
            allow_irreversible: false,
            dry_run: false,
            now_rfc3339: NOW.into(),
        };

        let err = rotate_cert(&mut hw, &mut state, &mut secrets, opts).unwrap_err();
        assert!(matches!(err, RotateError::Keyring(_)));
        assert_eq!(err.exit_code(), 1);

        // Hardware key was not moved, cert was not overwritten, and no state record was added.
        assert!(hw.piv_occupied_retired_slots(SERIAL).unwrap().is_empty());
        assert_eq!(
            hw.piv_export_cert_pem(SERIAL, PivSlot::Auth9a)
                .unwrap()
                .as_deref(),
            Some(OLD_CERT_PEM)
        );
        assert!(state.rotations.is_empty());
    }

    struct FaultInjectingHw {
        inner: MockHardwareOps,
        fail_generate_key: bool,
        fail_self_signed: bool,
        fail_move_back: bool,
        fail_validate_import: bool,
    }

    impl HardwareOps for FaultInjectingHw {
        fn list_connected_serials(&mut self) -> Result<Vec<u32>, RotateError> {
            self.inner.list_connected_serials()
        }
        fn snapshot(&mut self, serial: u32) -> Result<crate::core::hardware::DeviceSnapshot, RotateError> {
            self.inner.snapshot(serial)
        }
        fn piv_pin_retries(&mut self, serial: u32) -> Result<u32, RotateError> {
            self.inner.piv_pin_retries(serial)
        }
        fn piv_puk_retries(&mut self, serial: u32) -> Result<u32, RotateError> {
            self.inner.piv_puk_retries(serial)
        }
        fn piv_mgmt_key_info(&mut self, serial: u32) -> Result<PivMgmtKeyInfo, RotateError> {
            self.inner.piv_mgmt_key_info(serial)
        }
        fn piv_change_pin(&mut self, serial: u32, old_pin: &Zeroizing<String>, new_pin: &Zeroizing<String>) -> Result<(), RotateError> {
            self.inner.piv_change_pin(serial, old_pin, new_pin)
        }
        fn piv_change_puk(&mut self, serial: u32, old_puk: &Zeroizing<String>, new_puk: &Zeroizing<String>) -> Result<(), RotateError> {
            self.inner.piv_change_puk(serial, old_puk, new_puk)
        }
        fn piv_set_mgmt_key(&mut self, serial: u32, auth_mgmt_key: Option<&Zeroizing<String>>, auth_pin: Option<&Zeroizing<String>>, new_key: &Zeroizing<String>, key_type: MgmtKeyType, touch_required: bool, store_pin_protected: bool) -> Result<(), RotateError> {
            self.inner.piv_set_mgmt_key(serial, auth_mgmt_key, auth_pin, new_key, key_type, touch_required, store_pin_protected)
        }
        fn piv_export_cert_pem(&mut self, serial: u32, slot: PivSlot) -> Result<Option<String>, RotateError> {
            self.inner.piv_export_cert_pem(serial, slot)
        }
        fn piv_occupied_retired_slots(&mut self, serial: u32) -> Result<Vec<u8>, RotateError> {
            self.inner.piv_occupied_retired_slots(serial)
        }
        fn piv_move_key(&mut self, serial: u32, from_slot: u8, to_slot: u8, mgmt_key: Option<&Zeroizing<String>>, pin: Option<&Zeroizing<String>>) -> Result<(), RotateError> {
            if self.fail_move_back && (0x82..=0x95).contains(&from_slot) {
                return Err(RotateError::Hardware("move-back failed".into()));
            }
            self.inner.piv_move_key(serial, from_slot, to_slot, mgmt_key, pin)
        }
        fn piv_delete_key(&mut self, serial: u32, slot: u8, mgmt_key: Option<&Zeroizing<String>>, pin: Option<&Zeroizing<String>>) -> Result<(), RotateError> {
            self.inner.piv_delete_key(serial, slot, mgmt_key, pin)
        }
        fn piv_generate_key(&mut self, serial: u32, slot: PivSlot, spec: &PivKeySpec, mgmt_key: Option<&Zeroizing<String>>, pin: Option<&Zeroizing<String>>) -> Result<(), RotateError> {
            if self.fail_generate_key {
                return Err(RotateError::Hardware("keygen failed".into()));
            }
            self.inner.piv_generate_key(serial, slot, spec, mgmt_key, pin)
        }
        fn piv_generate_self_signed_cert(&mut self, serial: u32, slot: PivSlot, subject: &str, valid_days: u32, mgmt_key: Option<&Zeroizing<String>>, pin: Option<&Zeroizing<String>>, now_rfc3339: &str) -> Result<String, RotateError> {
            if self.fail_self_signed {
                return Err(RotateError::Hardware("self-signed failed".into()));
            }
            self.inner.piv_generate_self_signed_cert(serial, slot, subject, valid_days, mgmt_key, pin, now_rfc3339)
        }
        fn piv_generate_csr(&mut self, serial: u32, slot: PivSlot, subject: &str, mgmt_key: Option<&Zeroizing<String>>, pin: Option<&Zeroizing<String>>) -> Result<String, RotateError> {
            self.inner.piv_generate_csr(serial, slot, subject, mgmt_key, pin)
        }
        fn piv_put_cert_pem(&mut self, serial: u32, slot: PivSlot, cert_pem: &str, mgmt_key: Option<&Zeroizing<String>>, pin: Option<&Zeroizing<String>>) -> Result<(), RotateError> {
            self.inner.piv_put_cert_pem(serial, slot, cert_pem, mgmt_key, pin)
        }
        fn piv_validate_import(&self, data: &[u8], file_password: Option<&Zeroizing<String>>, spec: Option<&PivKeySpec>) -> Result<(), RotateError> {
            if self.fail_validate_import {
                return Err(RotateError::Usage("invalid import bundle".into()));
            }
            self.inner.piv_validate_import(data, file_password, spec)
        }
        fn piv_import_key_and_cert(&mut self, serial: u32, slot: PivSlot, data: &[u8], file_password: Option<&Zeroizing<String>>, spec: Option<&PivKeySpec>, mgmt_key: Option<&Zeroizing<String>>, pin: Option<&Zeroizing<String>>) -> Result<(), RotateError> {
            self.inner.piv_import_key_and_cert(serial, slot, data, file_password, spec, mgmt_key, pin)
        }
        fn fido_pin_retries(&mut self, serial: u32) -> Result<u32, RotateError> {
            self.inner.fido_pin_retries(serial)
        }
        fn fido_set_pin(&mut self, serial: u32, new_pin: &Zeroizing<String>) -> Result<(), RotateError> {
            self.inner.fido_set_pin(serial, new_pin)
        }
        fn fido_change_pin(&mut self, serial: u32, old_pin: &Zeroizing<String>, new_pin: &Zeroizing<String>) -> Result<(), RotateError> {
            self.inner.fido_change_pin(serial, old_pin, new_pin)
        }
        fn oath_device_id(&mut self, serial: u32) -> Result<String, RotateError> {
            self.inner.oath_device_id(serial)
        }
        fn oath_has_key(&mut self, serial: u32) -> Result<bool, RotateError> {
            self.inner.oath_has_key(serial)
        }
        fn oath_validate_key(&mut self, serial: u32, password: &Zeroizing<String>) -> Result<bool, RotateError> {
            self.inner.oath_validate_key(serial, password)
        }
        fn oath_set_key(&mut self, serial: u32, current_password: Option<&Zeroizing<String>>, new_password: &Zeroizing<String>) -> Result<(), RotateError> {
            self.inner.oath_set_key(serial, current_password, new_password)
        }
        fn oath_unset_key(&mut self, serial: u32, current_password: &Zeroizing<String>) -> Result<(), RotateError> {
            self.inner.oath_unset_key(serial, current_password)
        }
        fn oath_list_accounts(&mut self, serial: u32, password: Option<&Zeroizing<String>>) -> Result<Vec<String>, RotateError> {
            self.inner.oath_list_accounts(serial, password)
        }
        fn mgmt_set_enabled_apps(&mut self, serial: u32, usb_enabled: &[String], nfc_enabled: &[String]) -> Result<(), RotateError> {
            self.inner.mgmt_set_enabled_apps(serial, usb_enabled, nfc_enabled)
        }
    }

    #[test]
    fn test_rotate_cert_restores_key_when_generate_key_fails_after_move() {
        let mut hw = FaultInjectingHw {
            inner: setup_device_with_cert((5, 7, 1), PivSlot::Auth9a),
            fail_generate_key: true,
            fail_self_signed: false,
            fail_move_back: false,
            fail_validate_import: false,
        };
        let mut state = RotateState::default();
        let mut secrets = InMemorySecretStore::new();

        let opts = CertRotateOptions {
            serial: SERIAL,
            slot: PivSlot::Auth9a,
            mode: CertRotateMode::SelfSigned {
                subject: Some("CN=FailGen".into()),
                valid_days: 365,
                algorithm: None,
            },
            pin: None,
            mgmt_key: Some(Zeroizing::new(DEFAULT_MGMT_KEY.into())),
            allow_irreversible: false,
            dry_run: false,
            now_rfc3339: NOW.into(),
        };

        let err = rotate_cert(&mut hw, &mut state, &mut secrets, opts).unwrap_err();
        assert!(err.to_string().contains("keygen failed"));
        assert!(hw.piv_occupied_retired_slots(SERIAL).unwrap().is_empty());
        assert!(
            hw.inner
                .device(SERIAL)
                .unwrap()
                .piv_keys
                .contains(&PivSlot::Auth9a.slot_id())
        );
        assert!(state.rotations.is_empty());
    }

    #[test]
    fn test_rotate_cert_preserves_backup_and_records_recovery_when_slot_mutated() {
        let mut hw = FaultInjectingHw {
            inner: setup_device_with_cert((5, 7, 1), PivSlot::Auth9a),
            fail_generate_key: false,
            fail_self_signed: true,
            fail_move_back: false,
            fail_validate_import: false,
        };
        let mut state = RotateState::default();
        let mut secrets = InMemorySecretStore::new();

        let opts = CertRotateOptions {
            serial: SERIAL,
            slot: PivSlot::Auth9a,
            mode: CertRotateMode::SelfSigned {
                subject: Some("CN=FailCert".into()),
                valid_days: 365,
                algorithm: None,
            },
            pin: None,
            mgmt_key: Some(Zeroizing::new(DEFAULT_MGMT_KEY.into())),
            allow_irreversible: false,
            dry_run: false,
            now_rfc3339: NOW.into(),
        };

        let err = rotate_cert(&mut hw, &mut state, &mut secrets, opts).unwrap_err();
        assert!(err.to_string().contains("0x82"));
        assert_eq!(state.rotations.len(), 1);
        let rec = &state.rotations[0];
        assert_eq!(rec.retired_slot, Some(0x82));
        assert!(rec.rollbackable);
        assert_eq!(rec.status, RotationStatus::Pending);
        assert_eq!(
            secrets.get_rollback(&rec.id).unwrap().as_deref().map(String::as_str),
            Some(OLD_CERT_PEM)
        );
    }

    #[test]
    fn test_rotate_cert_preserves_backup_when_move_back_fails() {
        let mut hw = FaultInjectingHw {
            inner: setup_device_with_cert((5, 7, 1), PivSlot::Auth9a),
            fail_generate_key: true,
            fail_self_signed: false,
            fail_move_back: true,
            fail_validate_import: false,
        };
        let mut state = RotateState::default();
        let mut secrets = InMemorySecretStore::new();

        let opts = CertRotateOptions {
            serial: SERIAL,
            slot: PivSlot::Auth9a,
            mode: CertRotateMode::SelfSigned {
                subject: Some("CN=FailMoveBack".into()),
                valid_days: 365,
                algorithm: None,
            },
            pin: None,
            mgmt_key: Some(Zeroizing::new(DEFAULT_MGMT_KEY.into())),
            allow_irreversible: false,
            dry_run: false,
            now_rfc3339: NOW.into(),
        };

        let err = rotate_cert(&mut hw, &mut state, &mut secrets, opts).unwrap_err();
        assert!(err.to_string().contains("0x82"));
        assert_eq!(state.rotations.len(), 1);
        assert_eq!(state.rotations[0].retired_slot, Some(0x82));
        assert!(
            secrets
                .get_rollback(&state.rotations[0].id)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn test_rotate_cert_prevalidates_csr_out_dir_and_import_before_move() {
        let mut hw = setup_device_with_cert((5, 7, 1), PivSlot::Sig9c);
        let mut state = RotateState::default();
        let mut secrets = InMemorySecretStore::new();
        let dir = tempfile::tempdir().unwrap();
        let bad_csr_path = dir.path().join("missing-dir").join("sig9c.csr");

        let csr_opts = CertRotateOptions {
            serial: SERIAL,
            slot: PivSlot::Sig9c,
            mode: CertRotateMode::Csr {
                subject: Some("CN=BadOut".into()),
                algorithm: None,
                out_path: Some(bad_csr_path),
            },
            pin: None,
            mgmt_key: Some(Zeroizing::new(DEFAULT_MGMT_KEY.into())),
            allow_irreversible: false,
            dry_run: false,
            now_rfc3339: NOW.into(),
        };
        assert!(rotate_cert(&mut hw, &mut state, &mut secrets, csr_opts).is_err());
        assert!(hw.piv_occupied_retired_slots(SERIAL).unwrap().is_empty());

        let import_path = dir.path().join("bad.p12");
        std::fs::write(&import_path, b"not-a-valid-bundle").unwrap();
        let mut validating_hw = FaultInjectingHw {
            inner: hw,
            fail_generate_key: false,
            fail_self_signed: false,
            fail_move_back: false,
            fail_validate_import: true,
        };
        let import_opts = CertRotateOptions {
            serial: SERIAL,
            slot: PivSlot::Sig9c,
            mode: CertRotateMode::Import {
                input_path: import_path,
                file_password: None,
            },
            pin: None,
            mgmt_key: Some(Zeroizing::new(DEFAULT_MGMT_KEY.into())),
            allow_irreversible: false,
            dry_run: false,
            now_rfc3339: NOW.into(),
        };
        assert!(rotate_cert(&mut validating_hw, &mut state, &mut secrets, import_opts).is_err());
        assert!(validating_hw.piv_occupied_retired_slots(SERIAL).unwrap().is_empty());
        assert!(state.rotations.is_empty());
    }
}
