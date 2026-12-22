//! Unified rollback and commit/purge engine across secrets, PIV certificates, and device swaps.

use std::str::FromStr;

use serde::Serialize;
use zeroize::Zeroizing;

use crate::core::hardware::{HardwareOps, PivSlot, SecretTarget};
use crate::core::store::{DeviceRole, RotateState, RotationRecord, RotationStatus, SecretStore};
use crate::error::RotateError;

/// Options controlling a unified rollback operation.
#[derive(Debug, Clone)]
pub struct RollbackOptions {
    pub rotation_id: Option<String>,
    pub force: bool,
    pub dry_run: bool,
    pub piv_pin: Option<Zeroizing<String>>,
    pub piv_mgmt_key: Option<Zeroizing<String>>,
    pub now_rfc3339: String,
}

/// Summary returned by `rollback`.
#[derive(Debug, Clone, Serialize)]
pub struct RollbackResult {
    pub rotation_id: String,
    pub target: String,
    pub dry_run: bool,
    pub message: String,
}

/// Summary returned by `commit`.
#[derive(Debug, Clone, Serialize)]
pub struct CommitResult {
    pub committed_ids: Vec<String>,
    pub cleaned_retired_slots: Vec<u8>,
}

fn select_rollback_index(
    state: &RotateState,
    rotation_id: Option<&str>,
) -> Result<usize, RotateError> {
    if let Some(id) = rotation_id {
        let idx = state
            .rotations
            .iter()
            .position(|r| r.id == id)
            .ok_or_else(|| RotateError::RollbackUnavailable(format!("Rotation '{id}' not found")))?;
        return Ok(idx);
    }

    state
        .rotations
        .iter()
        .rposition(|r| {
            matches!(
                r.status,
                RotationStatus::Pending | RotationStatus::PendingCsr
            )
        })
        .ok_or_else(|| {
            RotateError::RollbackUnavailable("No pending rotation available to roll back".into())
        })
}

fn resolve_piv_auth<'a>(
    hw: &mut dyn HardwareOps,
    serial: u32,
    mgmt_key: &'a Option<Zeroizing<String>>,
    pin: &'a Option<Zeroizing<String>>,
) -> Result<(Option<&'a Zeroizing<String>>, Option<&'a Zeroizing<String>>), RotateError> {
    let info = hw.piv_mgmt_key_info(serial)?;
    if mgmt_key.is_none() && info.pin_protected && pin.is_some() {
        return Ok((None, pin.as_ref()));
    }
    if mgmt_key.is_some() {
        return Ok((mgmt_key.as_ref(), pin.as_ref()));
    }
    let msg = if info.pin_protected {
        "PIV PIN or management key is required for PIN-protected management key"
    } else {
        "PIV management key is required"
    };
    Err(RotateError::MissingInput(msg.to_string()))
}

fn rollback_secret(
    hw: &mut dyn HardwareOps,
    secrets: &mut dyn SecretStore,
    record: &RotationRecord,
    target: SecretTarget,
    opts: &RollbackOptions,
) -> Result<RollbackResult, RotateError> {
    let old_secret = secrets.get_rollback(&record.id)?.ok_or_else(|| {
        RotateError::RollbackUnavailable(format!(
            "Missing rollback secret payload for rotation '{}'",
            record.id
        ))
    })?;

    if opts.dry_run {
        return Ok(RollbackResult {
            rotation_id: record.id.clone(),
            target: record.target.clone(),
            dry_run: true,
            message: format!(
                "Dry run: would roll back {} rotation '{}' on device {}",
                record.target, record.id, record.serial
            ),
        });
    }

    let current_secret = secrets.get_current(record.serial, target)?;

    match target {
        SecretTarget::PivPin => {
            let curr = current_secret.as_ref().ok_or_else(|| {
                RotateError::RollbackUnavailable(format!(
                    "Current {} missing from secret store; cannot roll back rotation '{}'",
                    target.as_str(),
                    record.id
                ))
            })?;
            hw.piv_change_pin(record.serial, curr, &old_secret)?;
        }
        SecretTarget::PivPuk => {
            let curr = current_secret.as_ref().ok_or_else(|| {
                RotateError::RollbackUnavailable(format!(
                    "Current {} missing from secret store; cannot roll back rotation '{}'",
                    target.as_str(),
                    record.id
                ))
            })?;
            hw.piv_change_puk(record.serial, curr, &old_secret)?;
        }
        SecretTarget::PivMgmtKey => {
            let info = hw.piv_mgmt_key_info(record.serial)?;
            if !info.pin_protected && current_secret.is_none() {
                return Err(RotateError::RollbackUnavailable(format!(
                    "Current {} missing from secret store; cannot roll back rotation '{}'",
                    target.as_str(),
                    record.id
                )));
            }
            hw.piv_set_mgmt_key(
                record.serial,
                current_secret.as_ref(),
                opts.piv_pin.as_ref(),
                &old_secret,
                info.key_type,
                info.touch_required,
                info.pin_protected,
            )?;
        }
        SecretTarget::FidoPin => {
            let curr = current_secret.as_ref().ok_or_else(|| {
                RotateError::RollbackUnavailable(format!(
                    "Current {} missing from secret store; cannot roll back rotation '{}'",
                    target.as_str(),
                    record.id
                ))
            })?;
            hw.fido_change_pin(record.serial, curr, &old_secret)?;
        }
        SecretTarget::OathPassword => {
            hw.oath_set_key(record.serial, current_secret.as_ref(), &old_secret)?;
        }
    }

    secrets.set_current(record.serial, target, &old_secret)?;
    secrets.delete_rollback(&record.id)?;

    Ok(RollbackResult {
        rotation_id: record.id.clone(),
        target: record.target.clone(),
        dry_run: false,
        message: format!(
            "Rolled back {} rotation '{}' on device {}",
            record.target, record.id, record.serial
        ),
    })
}

fn rollback_piv_cert(
    hw: &mut dyn HardwareOps,
    secrets: &mut dyn SecretStore,
    record: &RotationRecord,
    opts: &RollbackOptions,
) -> Result<RollbackResult, RotateError> {
    let slot: PivSlot = record.slot.ok_or_else(|| {
        RotateError::RollbackUnavailable(format!(
            "Rotation '{}' is missing target PIV slot",
            record.id
        ))
    })?;
    let retired_slot = record.retired_slot.ok_or_else(|| {
        RotateError::RollbackUnavailable(format!(
            "Rotation '{}' has no retired slot backup and cannot be rolled back",
            record.id
        ))
    })?;
    let old_pem = secrets.get_rollback(&record.id)?.ok_or_else(|| {
        RotateError::RollbackUnavailable(format!(
            "Missing rollback certificate payload for rotation '{}'",
            record.id
        ))
    })?;

    if opts.dry_run {
        return Ok(RollbackResult {
            rotation_id: record.id.clone(),
            target: record.target.clone(),
            dry_run: true,
            message: format!(
                "Dry run: would restore PIV slot {} from retired slot 0x{retired_slot:02X} on device {}",
                slot.as_str(),
                record.serial
            ),
        });
    }

    let (auth_mgmt_key, auth_pin) =
        resolve_piv_auth(hw, record.serial, &opts.piv_mgmt_key, &opts.piv_pin)?;

    hw.piv_move_key(
        record.serial,
        retired_slot,
        slot.slot_id(),
        auth_mgmt_key,
        auth_pin,
    )?;
    hw.piv_put_cert_pem(record.serial, slot, &old_pem, auth_mgmt_key, auth_pin)?;
    secrets.delete_rollback(&record.id)?;

    Ok(RollbackResult {
        rotation_id: record.id.clone(),
        target: record.target.clone(),
        dry_run: false,
        message: format!(
            "Rolled back PIV cert rotation '{}' for slot {} on device {}",
            record.id,
            slot.as_str(),
            record.serial
        ),
    })
}

fn rollback_device_swap(
    hw: &mut dyn HardwareOps,
    state: &mut RotateState,
    record: &RotationRecord,
    opts: &RollbackOptions,
) -> Result<RollbackResult, RotateError> {
    let prev_active_serial = record.previous_active_serial.ok_or_else(|| {
        RotateError::RollbackUnavailable(format!(
            "Device swap rotation '{}' is missing previous active serial",
            record.id
        ))
    })?;

    if opts.dry_run {
        return Ok(RollbackResult {
            rotation_id: record.id.clone(),
            target: record.target.clone(),
            dry_run: true,
            message: format!(
                "Dry run: would roll back device swap '{}' (active {} -> {})",
                record.id, record.serial, prev_active_serial
            ),
        });
    }

    if record.mirrored_usb_prev.is_some() || record.mirrored_nfc_prev.is_some() {
        let current_snap = hw.snapshot(record.serial)?;
        let usb = record
            .mirrored_usb_prev
            .as_deref()
            .unwrap_or(&current_snap.usb_enabled);
        let nfc = record
            .mirrored_nfc_prev
            .as_deref()
            .unwrap_or(&current_snap.nfc_enabled);
        hw.mgmt_set_enabled_apps(record.serial, usb, nfc)?;
        let restored_snap = hw.snapshot(record.serial)?;
        if let Some(to_dev) = state.devices.iter_mut().find(|d| d.serial == record.serial) {
            to_dev.snapshot = restored_snap;
            to_dev.last_seen_at = opts.now_rfc3339.clone();
        }
    }

    if let Some(prev_dev) = state
        .devices
        .iter_mut()
        .find(|d| d.serial == prev_active_serial)
    {
        prev_dev.role = DeviceRole::Active;
    }
    if let Some(to_dev) = state.devices.iter_mut().find(|d| d.serial == record.serial) {
        to_dev.role = DeviceRole::Standby;
    }

    Ok(RollbackResult {
        rotation_id: record.id.clone(),
        target: record.target.clone(),
        dry_run: false,
        message: format!(
            "Rolled back device swap '{}': active is now {}, standby is now {}",
            record.id, prev_active_serial, record.serial
        ),
    })
}

/// Reverts a pending (or pending-CSR) rotation on hardware, secret store, and state.
pub fn rollback(
    hw: &mut dyn HardwareOps,
    state: &mut RotateState,
    secrets: &mut dyn SecretStore,
    opts: RollbackOptions,
) -> Result<RollbackResult, RotateError> {
    let idx = select_rollback_index(state, opts.rotation_id.as_deref())?;
    let record = state.rotations[idx].clone();

    if !matches!(
        record.status,
        RotationStatus::Pending | RotationStatus::PendingCsr
    ) {
        return Err(RotateError::RollbackUnavailable(format!(
            "Rotation '{}' has status {} and cannot be rolled back",
            record.id, record.status
        )));
    }
    if !record.rollbackable {
        return Err(RotateError::RollbackUnavailable(format!(
            "Rotation '{}' is marked non-rollbackable",
            record.id
        )));
    }

    let result = match record.target.as_str() {
        "piv-cert" => rollback_piv_cert(hw, secrets, &record, &opts)?,
        "device-swap" => rollback_device_swap(hw, state, &record, &opts)?,
        other => {
            let target = SecretTarget::from_str(other).map_err(|_| {
                RotateError::RollbackUnavailable(format!(
                    "Unsupported rotation target '{other}' for rollback"
                ))
            })?;
            rollback_secret(hw, secrets, &record, target, &opts)?
        }
    };

    if !opts.dry_run {
        let entry = &mut state.rotations[idx];
        entry.status = RotationStatus::RolledBack;
        entry.updated_at = opts.now_rfc3339;
        entry.rollbackable = false;
    }

    Ok(result)
}

/// Confirms one or all pending rotations, erasing rollback payloads while preserving current secrets.
pub fn commit(
    mut hw: Option<&mut dyn HardwareOps>,
    state: &mut RotateState,
    secrets: &mut dyn SecretStore,
    rotation_id: Option<&str>,
    all: bool,
    cleanup_retired_slot: bool,
    now_rfc3339: String,
) -> Result<CommitResult, RotateError> {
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
        if status != RotationStatus::Pending {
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
            .filter_map(|(idx, r)| (r.status == RotationStatus::Pending).then_some(idx))
            .collect()
    };

    let mut committed_ids = Vec::with_capacity(indices.len());
    let mut cleaned_retired_slots = Vec::new();

    for idx in indices {
        let id = state.rotations[idx].id.clone();
        let serial = state.rotations[idx].serial;
        let retired_slot = state.rotations[idx].retired_slot;

        if cleanup_retired_slot && let Some(slot) = retired_slot {
            let hw_ref = hw.as_deref_mut().ok_or_else(|| {
                RotateError::Hardware(
                    "Hardware connection required to clean retired PIV slot".into(),
                )
            })?;
            let mgmt_key = secrets.get_current(serial, SecretTarget::PivMgmtKey)?;
            let pin = secrets.get_current(serial, SecretTarget::PivPin)?;
            hw_ref.piv_delete_key(serial, slot, mgmt_key.as_ref(), pin.as_ref())?;
            cleaned_retired_slots.push(slot);
        }

        // Erase rollback secret only; preserve current secret entry.
        secrets.delete_rollback(&id)?;

        let entry = &mut state.rotations[idx];
        entry.status = RotationStatus::Committed;
        entry.updated_at = now_rfc3339.clone();
        entry.rollbackable = false;
        committed_ids.push(id);
    }

    Ok(CommitResult {
        committed_ids,
        cleaned_retired_slots,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::hardware::{
        CertAlgorithm, CertSummary, MockDevice, MockHardwareOps, PivSlot, SecretTarget,
    };
    use crate::core::rotate_cert::{CertRotateMode, CertRotateOptions, rotate_cert};
    use crate::core::rotate_device::{DeviceSwapOptions, register_device, swap_devices};
    use crate::core::rotate_secret::{SecretRotateOptions, rotate_secret};
    use crate::core::store::{DeviceRole, InMemorySecretStore, RotationStatus};

    const SERIAL: u32 = 12345678;
    const STANDBY_SERIAL: u32 = 87654321;
    const NOW: &str = "2026-12-22T12:00:00Z";
    const LATER: &str = "2026-12-22T12:05:00Z";
    const DEFAULT_MGMT_KEY: &str = "010203040506070801020304050607080102030405060708";
    const OLD_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\nOLD\n-----END CERTIFICATE-----\n";

    fn setup_secret_hw() -> MockHardwareOps {
        let mut hw = MockHardwareOps::new();
        hw.insert_device(MockDevice::new(SERIAL, (5, 7, 1)));
        hw
    }

    fn setup_cert_hw(firmware: (u8, u8, u8)) -> MockHardwareOps {
        let mut hw = MockHardwareOps::new();
        let mut dev = MockDevice::new(SERIAL, firmware);
        dev.piv_keys.insert(PivSlot::Auth9a.slot_id());
        dev.piv_key_algorithms
            .insert(PivSlot::Auth9a, CertAlgorithm::EccP256);
        dev.piv_certs.insert(
            PivSlot::Auth9a,
            (
                CertSummary {
                    slot: PivSlot::Auth9a,
                    subject: "CN=Old".into(),
                    not_after_rfc3339: "2027-06-01T00:00:00Z".into(),
                    algorithm: CertAlgorithm::EccP256,
                },
                OLD_CERT_PEM.into(),
            ),
        );
        hw.insert_device(dev);
        hw
    }

    fn rotate_pin(
        hw: &mut MockHardwareOps,
        state: &mut RotateState,
        secrets: &mut InMemorySecretStore,
    ) -> String {
        let res = rotate_secret(
            hw,
            state,
            secrets,
            SecretRotateOptions {
                serial: SERIAL,
                target: SecretTarget::PivPin,
                current: Some(Zeroizing::new("123456".into())),
                current_from_keyring: false,
                new_secret: Some(Zeroizing::new("654321".into())),
                generate: false,
                force: false,
                dry_run: false,
                mgmt_key_type: None,
                mgmt_key_touch: None,
                piv_pin_for_protected: None,
                now_rfc3339: NOW.into(),
            },
        )
        .unwrap();
        res.rotation_id.unwrap()
    }

    #[test]
    fn test_rollback_secret_restores_hw_and_current_and_deletes_rollback_entry() {
        let mut hw = setup_secret_hw();
        let mut state = RotateState::default();
        let mut secrets = InMemorySecretStore::new();

        let rot_id = rotate_pin(&mut hw, &mut state, &mut secrets);
        assert_eq!(hw.device(SERIAL).unwrap().piv_pin.as_str(), "654321");

        let res = rollback(
            &mut hw,
            &mut state,
            &mut secrets,
            RollbackOptions {
                rotation_id: None,
                force: false,
                dry_run: false,
                piv_pin: None,
                piv_mgmt_key: None,
                now_rfc3339: LATER.into(),
            },
        )
        .unwrap();

        assert_eq!(res.rotation_id, rot_id);
        assert_eq!(res.target, "piv-pin");
        assert!(!res.dry_run);
        assert_eq!(hw.device(SERIAL).unwrap().piv_pin.as_str(), "123456");
        assert_eq!(
            secrets
                .get_current(SERIAL, SecretTarget::PivPin)
                .unwrap()
                .as_deref()
                .map(String::as_str),
            Some("123456")
        );
        assert!(secrets.get_rollback(&rot_id).unwrap().is_none());
        let rec = state.rotations.iter().find(|r| r.id == rot_id).unwrap();
        assert_eq!(rec.status, RotationStatus::RolledBack);
        assert!(!rec.rollbackable);
    }

    #[test]
    fn test_rollback_missing_secret_payload_returns_exit_4() {
        let mut hw = setup_secret_hw();
        let mut state = RotateState::default();
        let mut secrets = InMemorySecretStore::new();

        let rot_id = rotate_pin(&mut hw, &mut state, &mut secrets);
        secrets.delete_rollback(&rot_id).unwrap();

        let err = rollback(
            &mut hw,
            &mut state,
            &mut secrets,
            RollbackOptions {
                rotation_id: Some(rot_id),
                force: false,
                dry_run: false,
                piv_pin: None,
                piv_mgmt_key: None,
                now_rfc3339: LATER.into(),
            },
        )
        .unwrap_err();

        assert!(matches!(err, RotateError::RollbackUnavailable(_)));
        assert_eq!(err.exit_code(), 4);
    }

    #[test]
    fn test_rollback_piv_cert_moves_retired_key_back_and_restores_cert() {
        let mut hw = setup_cert_hw((5, 7, 1));
        let mut state = RotateState::default();
        let mut secrets = InMemorySecretStore::new();

        let rot = rotate_cert(
            &mut hw,
            &mut state,
            &mut secrets,
            CertRotateOptions {
                serial: SERIAL,
                slot: PivSlot::Auth9a,
                mode: CertRotateMode::SelfSigned {
                    subject: Some("CN=New".into()),
                    valid_days: 365,
                    algorithm: Some(CertAlgorithm::EccP256),
                },
                pin: None,
                mgmt_key: Some(Zeroizing::new(DEFAULT_MGMT_KEY.into())),
                allow_irreversible: false,
                dry_run: false,
                now_rfc3339: NOW.into(),
            },
        )
        .unwrap();

        let rot_id = rot.rotation_id.unwrap();
        let retired = rot.retired_slot.unwrap();
        assert!(hw.device(SERIAL).unwrap().piv_keys.contains(&retired));

        let res = rollback(
            &mut hw,
            &mut state,
            &mut secrets,
            RollbackOptions {
                rotation_id: Some(rot_id.clone()),
                force: false,
                dry_run: false,
                piv_pin: None,
                piv_mgmt_key: Some(Zeroizing::new(DEFAULT_MGMT_KEY.into())),
                now_rfc3339: LATER.into(),
            },
        )
        .unwrap();

        assert_eq!(res.rotation_id, rot_id);
        assert_eq!(res.target, "piv-cert");
        assert!(!hw.device(SERIAL).unwrap().piv_keys.contains(&retired));
        assert!(
            hw.device(SERIAL)
                .unwrap()
                .piv_keys
                .contains(&PivSlot::Auth9a.slot_id())
        );
        assert_eq!(
            hw.piv_export_cert_pem(SERIAL, PivSlot::Auth9a)
                .unwrap()
                .as_deref(),
            Some(OLD_CERT_PEM)
        );
        assert!(secrets.get_rollback(&rot_id).unwrap().is_none());
        assert_eq!(
            state.rotations.iter().find(|r| r.id == rot_id).unwrap().status,
            RotationStatus::RolledBack
        );
    }

    #[test]
    fn test_rollback_pending_csr_without_retired_slot_returns_exit_4() {
        let mut hw = setup_cert_hw((5, 4, 3));
        let mut state = RotateState::default();
        let mut secrets = InMemorySecretStore::new();

        let rot = rotate_cert(
            &mut hw,
            &mut state,
            &mut secrets,
            CertRotateOptions {
                serial: SERIAL,
                slot: PivSlot::Auth9a,
                mode: CertRotateMode::Csr {
                    subject: Some("CN=New".into()),
                    algorithm: Some(CertAlgorithm::EccP256),
                    out_path: None,
                },
                pin: None,
                mgmt_key: Some(Zeroizing::new(DEFAULT_MGMT_KEY.into())),
                allow_irreversible: true,
                dry_run: false,
                now_rfc3339: NOW.into(),
            },
        )
        .unwrap();

        let rot_id = rot.rotation_id.unwrap();
        assert_eq!(rot.status, Some(RotationStatus::PendingCsr));
        assert!(rot.retired_slot.is_none());

        let err = rollback(
            &mut hw,
            &mut state,
            &mut secrets,
            RollbackOptions {
                rotation_id: Some(rot_id),
                force: false,
                dry_run: false,
                piv_pin: None,
                piv_mgmt_key: Some(Zeroizing::new(DEFAULT_MGMT_KEY.into())),
                now_rfc3339: LATER.into(),
            },
        )
        .unwrap_err();

        assert!(matches!(err, RotateError::RollbackUnavailable(_)));
        assert_eq!(err.exit_code(), 4);
    }

    #[test]
    fn test_rollback_device_swap_flips_roles_and_restores_mirrored_config() {
        let mut hw = MockHardwareOps::new();
        let mut primary = MockDevice::new(SERIAL, (5, 7, 1));
        primary.usb_enabled = vec!["PIV".into(), "FIDO2".into(), "OATH".into()];
        primary.nfc_enabled = vec!["PIV".into(), "FIDO2".into()];
        let mut standby = MockDevice::new(STANDBY_SERIAL, (5, 7, 1));
        standby.usb_enabled = vec!["FIDO2".into()];
        standby.nfc_enabled = vec!["FIDO2".into()];
        hw.insert_device(primary);
        hw.insert_device(standby);

        let mut state = RotateState::default();
        let mut secrets = InMemorySecretStore::new();

        register_device(
            &mut hw,
            &mut state,
            SERIAL,
            Some("primary".into()),
            DeviceRole::Active,
            NOW.into(),
        )
        .unwrap();
        register_device(
            &mut hw,
            &mut state,
            STANDBY_SERIAL,
            Some("standby".into()),
            DeviceRole::Standby,
            NOW.into(),
        )
        .unwrap();

        let swap = swap_devices(
            &mut hw,
            &mut state,
            DeviceSwapOptions {
                from: "primary".into(),
                to: "standby".into(),
                mirror_config: true,
                mirror_piv_certs: false,
                dry_run: false,
                now_rfc3339: NOW.into(),
            },
        )
        .unwrap();

        assert_eq!(
            hw.device(STANDBY_SERIAL).unwrap().usb_enabled,
            vec!["PIV", "FIDO2", "OATH"]
        );

        let rot_id = swap.rotation_id.unwrap();
        let res = rollback(
            &mut hw,
            &mut state,
            &mut secrets,
            RollbackOptions {
                rotation_id: Some(rot_id.clone()),
                force: false,
                dry_run: false,
                piv_pin: None,
                piv_mgmt_key: None,
                now_rfc3339: LATER.into(),
            },
        )
        .unwrap();

        assert_eq!(res.rotation_id, rot_id);
        assert_eq!(res.target, "device-swap");
        assert_eq!(
            hw.device(STANDBY_SERIAL).unwrap().usb_enabled,
            vec!["FIDO2"]
        );
        assert_eq!(
            hw.device(STANDBY_SERIAL).unwrap().nfc_enabled,
            vec!["FIDO2"]
        );
        assert_eq!(
            state.devices.iter().find(|d| d.serial == SERIAL).unwrap().role,
            DeviceRole::Active
        );
        assert_eq!(
            state
                .devices
                .iter()
                .find(|d| d.serial == STANDBY_SERIAL)
                .unwrap()
                .role,
            DeviceRole::Standby
        );
        assert_eq!(
            state.rotations.iter().find(|r| r.id == rot_id).unwrap().status,
            RotationStatus::RolledBack
        );
    }

    #[test]
    fn test_commit_erases_rollback_secret_but_retains_current_secret() {
        let mut hw = setup_secret_hw();
        let mut state = RotateState::default();
        let mut secrets = InMemorySecretStore::new();

        let rot_id = rotate_pin(&mut hw, &mut state, &mut secrets);
        assert!(secrets.get_rollback(&rot_id).unwrap().is_some());

        let res = commit(
            Some(&mut hw),
            &mut state,
            &mut secrets,
            Some(&rot_id),
            false,
            false,
            LATER.into(),
        )
        .unwrap();

        assert_eq!(res.committed_ids, vec![rot_id.clone()]);
        assert!(res.cleaned_retired_slots.is_empty());
        assert!(secrets.get_rollback(&rot_id).unwrap().is_none());
        assert_eq!(
            secrets
                .get_current(SERIAL, SecretTarget::PivPin)
                .unwrap()
                .as_deref()
                .map(String::as_str),
            Some("654321")
        );
        let rec = state.rotations.iter().find(|r| r.id == rot_id).unwrap();
        assert_eq!(rec.status, RotationStatus::Committed);
        assert!(!rec.rollbackable);
    }

    #[test]
    fn test_commit_keeps_retired_slot_by_default_and_cleans_with_flag() {
        // Default: keep retired slot.
        let mut hw1 = setup_cert_hw((5, 7, 1));
        let mut state1 = RotateState::default();
        let mut secrets1 = InMemorySecretStore::new();
        secrets1
            .set_current(
                SERIAL,
                SecretTarget::PivMgmtKey,
                &Zeroizing::new(DEFAULT_MGMT_KEY.into()),
            )
            .unwrap();

        let rot1 = rotate_cert(
            &mut hw1,
            &mut state1,
            &mut secrets1,
            CertRotateOptions {
                serial: SERIAL,
                slot: PivSlot::Auth9a,
                mode: CertRotateMode::SelfSigned {
                    subject: Some("CN=New".into()),
                    valid_days: 365,
                    algorithm: Some(CertAlgorithm::EccP256),
                },
                pin: None,
                mgmt_key: Some(Zeroizing::new(DEFAULT_MGMT_KEY.into())),
                allow_irreversible: false,
                dry_run: false,
                now_rfc3339: NOW.into(),
            },
        )
        .unwrap();
        let retired1 = rot1.retired_slot.unwrap();
        let res1 = commit(
            Some(&mut hw1),
            &mut state1,
            &mut secrets1,
            rot1.rotation_id.as_deref(),
            false,
            false,
            LATER.into(),
        )
        .unwrap();
        assert!(res1.cleaned_retired_slots.is_empty());
        assert!(hw1.device(SERIAL).unwrap().piv_keys.contains(&retired1));

        // With cleanup_retired_slot = true: delete retired slot.
        let mut hw2 = setup_cert_hw((5, 7, 1));
        let mut state2 = RotateState::default();
        let mut secrets2 = InMemorySecretStore::new();
        secrets2
            .set_current(
                SERIAL,
                SecretTarget::PivMgmtKey,
                &Zeroizing::new(DEFAULT_MGMT_KEY.into()),
            )
            .unwrap();

        let rot2 = rotate_cert(
            &mut hw2,
            &mut state2,
            &mut secrets2,
            CertRotateOptions {
                serial: SERIAL,
                slot: PivSlot::Auth9a,
                mode: CertRotateMode::SelfSigned {
                    subject: Some("CN=New".into()),
                    valid_days: 365,
                    algorithm: Some(CertAlgorithm::EccP256),
                },
                pin: None,
                mgmt_key: Some(Zeroizing::new(DEFAULT_MGMT_KEY.into())),
                allow_irreversible: false,
                dry_run: false,
                now_rfc3339: NOW.into(),
            },
        )
        .unwrap();
        let retired2 = rot2.retired_slot.unwrap();
        let res2 = commit(
            Some(&mut hw2),
            &mut state2,
            &mut secrets2,
            rot2.rotation_id.as_deref(),
            false,
            true,
            LATER.into(),
        )
        .unwrap();
        assert_eq!(res2.cleaned_retired_slots, vec![retired2]);
        assert!(!hw2.device(SERIAL).unwrap().piv_keys.contains(&retired2));
    }
}
