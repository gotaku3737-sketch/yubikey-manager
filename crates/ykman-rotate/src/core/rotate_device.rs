//! Physical YubiKey registry, parity diff computation, and non-destructive device swap engine.

use serde::{Deserialize, Serialize};

use crate::core::hardware::{DeviceSnapshot, HardwareOps, PivSlot};
use crate::core::store::{DeviceRecord, DeviceRole, RotateState, RotationRecord, RotationStatus};
use crate::error::RotateError;

/// Non-secret parity gaps between a source (`from`) and destination (`to`) YubiKey.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParityDiff {
    pub usb_missing_on_to: Vec<String>,
    pub nfc_missing_on_to: Vec<String>,
    pub piv_slots_missing_on_to: Vec<PivSlot>,
    pub oath_accounts_missing_on_to: Vec<String>,
    pub fido_pin_mismatch: bool,
    pub manual_checklist: Vec<String>,
}

/// Options controlling a physical YubiKey swap operation.
#[derive(Debug, Clone)]
pub struct DeviceSwapOptions {
    pub from: String,
    pub to: String,
    pub mirror_config: bool,
    pub mirror_piv_certs: bool,
    pub dry_run: bool,
    pub now_rfc3339: String,
}

/// Result returned by `swap_devices`.
#[derive(Debug, Clone, Serialize)]
pub struct DeviceSwapResult {
    pub rotation_id: Option<String>,
    pub from_serial: u32,
    pub to_serial: u32,
    pub from_offline: bool,
    pub diff: ParityDiff,
    pub mirrored_config: bool,
    pub mirrored_piv_certs: Vec<PivSlot>,
    pub dry_run: bool,
}

const DEVICE_SWAP_TARGET: &str = "device-swap";

fn generate_swap_rotation_id() -> Result<String, RotateError> {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes)
        .map_err(|err| RotateError::Hardware(format!("OS randomness failure: {err}")))?;
    Ok(format!("rot-{DEVICE_SWAP_TARGET}-{}", hex::encode(bytes)))
}

fn resolve_serial(state: &RotateState, query: &str, role_name: &str) -> Result<u32, RotateError> {
    if let Some(rec) = resolve_device_record(state, query) {
        return Ok(rec.serial);
    }
    query.parse::<u32>().map_err(|_| {
        RotateError::MissingInput(format!(
            "{role_name} device '{query}' is not registered and is not a valid serial number"
        ))
    })
}

fn missing_strings_ci(from: &[String], to: &[String]) -> Vec<String> {
    let mut missing = Vec::new();
    for item in from {
        let on_to = to.iter().any(|t| t.eq_ignore_ascii_case(item));
        let already_listed = missing
            .iter()
            .any(|m: &String| m.eq_ignore_ascii_case(item));
        if !on_to && !already_listed {
            missing.push(item.clone());
        }
    }
    missing
}

/// Looks up a registered device record by decimal serial number or exact label.
pub fn resolve_device_record<'a>(state: &'a RotateState, query: &str) -> Option<&'a DeviceRecord> {
    let parsed_serial = query.parse::<u32>().ok();
    state.devices.iter().find(|rec| {
        parsed_serial == Some(rec.serial) || rec.label.as_deref() == Some(query)
    })
}

/// Registers or updates a physical YubiKey in `state` using a live hardware snapshot.
pub fn register_device(
    hw: &mut dyn HardwareOps,
    state: &mut RotateState,
    serial: u32,
    label: Option<String>,
    role: DeviceRole,
    now_rfc3339: String,
) -> Result<DeviceRecord, RotateError> {
    let snapshot = hw.snapshot(serial)?;
    if let Some(existing) = state.devices.iter_mut().find(|d| d.serial == serial) {
        if let Some(new_label) = label {
            existing.label = Some(new_label);
        }
        existing.role = role;
        existing.last_seen_at = now_rfc3339;
        existing.snapshot = snapshot;
        return Ok(existing.clone());
    }

    let record = DeviceRecord {
        serial,
        label,
        role,
        last_seen_at: now_rfc3339,
        snapshot,
    };
    state.devices.push(record.clone());
    Ok(record)
}

/// Computes non-secret parity differences between `from` and `to` device snapshots.
pub fn compute_parity_diff(from: &DeviceSnapshot, to: &DeviceSnapshot) -> ParityDiff {
    let usb_missing_on_to = missing_strings_ci(&from.usb_enabled, &to.usb_enabled);
    let nfc_missing_on_to = missing_strings_ci(&from.nfc_enabled, &to.nfc_enabled);

    let mut piv_slots_missing_on_to = Vec::new();
    for cert in &from.piv_certs {
        let on_to = to.piv_certs.iter().any(|c| c.slot == cert.slot);
        if !on_to && !piv_slots_missing_on_to.contains(&cert.slot) {
            piv_slots_missing_on_to.push(cert.slot);
        }
    }

    let mut oath_accounts_missing_on_to = Vec::new();
    for acct in &from.oath_accounts {
        if !to.oath_accounts.contains(acct) && !oath_accounts_missing_on_to.contains(acct) {
            oath_accounts_missing_on_to.push(acct.clone());
        }
    }

    let fido_pin_mismatch = from.fido_pin_set != to.fido_pin_set;

    let mut manual_checklist = Vec::new();
    if !usb_missing_on_to.is_empty() {
        manual_checklist.push(format!(
            "Enable USB applications on destination: {}",
            usb_missing_on_to.join(", ")
        ));
    }
    if !nfc_missing_on_to.is_empty() {
        manual_checklist.push(format!(
            "Enable NFC applications on destination: {}",
            nfc_missing_on_to.join(", ")
        ));
    }
    if !piv_slots_missing_on_to.is_empty() {
        let slots: Vec<&str> = piv_slots_missing_on_to.iter().map(|s| s.as_str()).collect();
        manual_checklist.push(format!(
            "Re-enroll or generate PIV keys/certificates for slots: {}",
            slots.join(", ")
        ));
    }
    if !oath_accounts_missing_on_to.is_empty() {
        manual_checklist.push(format!(
            "Re-enroll OATH accounts on destination: {}",
            oath_accounts_missing_on_to.join(", ")
        ));
    }
    if fido_pin_mismatch {
        if from.fido_pin_set {
            manual_checklist.push("Set a FIDO2 PIN on destination to match source".into());
        } else {
            manual_checklist.push(
                "Destination has a FIDO2 PIN set while source does not; verify intended policy"
                    .into(),
            );
        }
    }
    manual_checklist.push(
        "Re-register hardware-bound credentials (FIDO2 passkeys/resident keys, OpenPGP keys) that cannot be cloned"
            .into(),
    );

    ParityDiff {
        usb_missing_on_to,
        nfc_missing_on_to,
        piv_slots_missing_on_to,
        oath_accounts_missing_on_to,
        fido_pin_mismatch,
        manual_checklist,
    }
}

/// Swaps the active role from `opts.from` to `opts.to` without ever wiping `opts.from`.
pub fn swap_devices(
    hw: &mut dyn HardwareOps,
    state: &mut RotateState,
    opts: DeviceSwapOptions,
) -> Result<DeviceSwapResult, RotateError> {
    let from_serial = resolve_serial(state, &opts.from, "Source")?;
    let to_serial = resolve_serial(state, &opts.to, "Destination")?;

    if from_serial == to_serial {
        return Err(RotateError::Usage(
            "Source and destination devices must be different".into(),
        ));
    }

    let connected = hw.list_connected_serials()?;
    let to_snapshot = hw.snapshot(to_serial)?;

    let (from_offline, from_snapshot) = if connected.contains(&from_serial) {
        (false, hw.snapshot(from_serial)?)
    } else {
        let saved = state
            .devices
            .iter()
            .find(|d| d.serial == from_serial)
            .map(|d| d.snapshot.clone())
            .ok_or_else(|| {
                RotateError::MissingInput(format!(
                    "Source device {from_serial} is offline and has no saved snapshot in rotation state"
                ))
            })?;
        (true, saved)
    };

    let diff = compute_parity_diff(&from_snapshot, &to_snapshot);

    if opts.dry_run {
        return Ok(DeviceSwapResult {
            rotation_id: None,
            from_serial,
            to_serial,
            from_offline,
            diff,
            mirrored_config: false,
            mirrored_piv_certs: Vec::new(),
            dry_run: true,
        });
    }

    // Never wipe or mutate `from_serial`.
    let (mirrored_config, mirrored_usb_prev, mirrored_nfc_prev) = if opts.mirror_config {
        let prev_usb = to_snapshot.usb_enabled.clone();
        let prev_nfc = to_snapshot.nfc_enabled.clone();
        hw.mgmt_set_enabled_apps(
            to_serial,
            &from_snapshot.usb_enabled,
            &from_snapshot.nfc_enabled,
        )?;
        (true, Some(prev_usb), Some(prev_nfc))
    } else {
        (false, None, None)
    };

    let mut mirrored_piv_certs = Vec::new();
    if opts.mirror_piv_certs && !from_offline {
        for slot in &diff.piv_slots_missing_on_to {
            if let Some(pem) = hw.piv_export_cert_pem(from_serial, *slot)? {
                hw.piv_put_cert_pem(to_serial, *slot, &pem, None, None)?;
                mirrored_piv_certs.push(*slot);
            }
        }
    }

    let updated_to_snapshot = if mirrored_config || !mirrored_piv_certs.is_empty() {
        hw.snapshot(to_serial)?
    } else {
        to_snapshot
    };

    if let Some(from_rec) = state.devices.iter_mut().find(|d| d.serial == from_serial) {
        from_rec.role = DeviceRole::Previous;
        if !from_offline {
            from_rec.last_seen_at = opts.now_rfc3339.clone();
            from_rec.snapshot = from_snapshot;
        }
    } else {
        state.devices.push(DeviceRecord {
            serial: from_serial,
            label: None,
            role: DeviceRole::Previous,
            last_seen_at: opts.now_rfc3339.clone(),
            snapshot: from_snapshot,
        });
    }

    if let Some(to_rec) = state.devices.iter_mut().find(|d| d.serial == to_serial) {
        to_rec.role = DeviceRole::Active;
        to_rec.last_seen_at = opts.now_rfc3339.clone();
        to_rec.snapshot = updated_to_snapshot;
    } else {
        state.devices.push(DeviceRecord {
            serial: to_serial,
            label: None,
            role: DeviceRole::Active,
            last_seen_at: opts.now_rfc3339.clone(),
            snapshot: updated_to_snapshot,
        });
    }

    let rotation_id = generate_swap_rotation_id()?;
    state.rotations.push(RotationRecord {
        id: rotation_id.clone(),
        created_at: opts.now_rfc3339.clone(),
        updated_at: opts.now_rfc3339,
        serial: to_serial,
        target: DEVICE_SWAP_TARGET.into(),
        slot: None,
        status: RotationStatus::Pending,
        rollbackable: true,
        retired_slot: None,
        csr_path: None,
        previous_active_serial: Some(from_serial),
        mirrored_usb_prev,
        mirrored_nfc_prev,
    });

    Ok(DeviceSwapResult {
        rotation_id: Some(rotation_id),
        from_serial,
        to_serial,
        from_offline,
        diff,
        mirrored_config,
        mirrored_piv_certs,
        dry_run: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::hardware::{CertAlgorithm, CertSummary, MockDevice, MockHardwareOps};

    const NOW: &str = "2026-12-22T12:00:00Z";
    const LATER: &str = "2026-12-22T13:00:00Z";

    fn sample_cert(slot: PivSlot) -> CertSummary {
        CertSummary {
            slot,
            subject: format!("CN=Test-{}", slot.as_str()),
            not_after_rfc3339: "2027-12-22T00:00:00Z".into(),
            algorithm: CertAlgorithm::EccP256,
        }
    }

    #[test]
    fn test_register_and_list_devices_updates_existing_serial() {
        let mut hw = MockHardwareOps::new();
        hw.insert_device(MockDevice::new(11111111, (5, 7, 1)));
        let mut state = RotateState::default();

        let rec1 = register_device(
            &mut hw,
            &mut state,
            11111111,
            Some("primary".into()),
            DeviceRole::Active,
            NOW.into(),
        )
        .unwrap();
        assert_eq!(rec1.serial, 11111111);
        assert_eq!(rec1.label.as_deref(), Some("primary"));
        assert_eq!(rec1.role, DeviceRole::Active);
        assert_eq!(state.devices.len(), 1);
        assert_eq!(
            resolve_device_record(&state, "11111111").map(|d| d.serial),
            Some(11111111)
        );
        assert_eq!(
            resolve_device_record(&state, "primary").map(|d| d.serial),
            Some(11111111)
        );

        let rec2 = register_device(
            &mut hw,
            &mut state,
            11111111,
            Some("backup-key".into()),
            DeviceRole::Standby,
            LATER.into(),
        )
        .unwrap();
        assert_eq!(rec2.serial, 11111111);
        assert_eq!(rec2.label.as_deref(), Some("backup-key"));
        assert_eq!(rec2.role, DeviceRole::Standby);
        assert_eq!(rec2.last_seen_at, LATER);
        assert_eq!(state.devices.len(), 1);
        assert!(resolve_device_record(&state, "primary").is_none());
        assert_eq!(
            resolve_device_record(&state, "backup-key").map(|d| d.serial),
            Some(11111111)
        );
    }

    #[test]
    fn test_compute_parity_diff_detects_missing_apps_piv_oath_and_fido_pin() {
        let from = DeviceSnapshot {
            serial: 1001,
            firmware: (5, 7, 1),
            usb_enabled: vec!["PIV".into(), "FIDO2".into(), "OATH".into(), "OpenPGP".into()],
            nfc_enabled: vec!["PIV".into(), "OATH".into()],
            piv_certs: vec![sample_cert(PivSlot::Auth9a), sample_cert(PivSlot::Sig9c)],
            oath_accounts: vec!["GitHub:alice".into(), "AWS:root".into()],
            fido_pin_set: true,
        };
        let to = DeviceSnapshot {
            serial: 1002,
            firmware: (5, 7, 1),
            usb_enabled: vec!["PIV".into(), "FIDO2".into()],
            nfc_enabled: vec!["PIV".into()],
            piv_certs: vec![sample_cert(PivSlot::Auth9a)],
            oath_accounts: vec!["GitHub:alice".into()],
            fido_pin_set: false,
        };

        let diff = compute_parity_diff(&from, &to);
        assert_eq!(diff.usb_missing_on_to, vec!["OATH", "OpenPGP"]);
        assert_eq!(diff.nfc_missing_on_to, vec!["OATH"]);
        assert_eq!(diff.piv_slots_missing_on_to, vec![PivSlot::Sig9c]);
        assert_eq!(diff.oath_accounts_missing_on_to, vec!["AWS:root"]);
        assert!(diff.fido_pin_mismatch);
        assert!(!diff.manual_checklist.is_empty());
    }

    #[test]
    fn test_swap_devices_live_updates_roles_without_wiping_from() {
        let mut hw = MockHardwareOps::new();
        let mut from_dev = MockDevice::new(11111111, (5, 7, 1));
        from_dev.oath_accounts = vec!["GitHub:alice".into()];
        from_dev.piv_certs.insert(
            PivSlot::Auth9a,
            (
                sample_cert(PivSlot::Auth9a),
                "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n".into(),
            ),
        );
        let to_dev = MockDevice::new(22222222, (5, 7, 1));
        hw.insert_device(from_dev);
        hw.insert_device(to_dev);

        let mut state = RotateState::default();
        register_device(
            &mut hw,
            &mut state,
            11111111,
            Some("old".into()),
            DeviceRole::Active,
            NOW.into(),
        )
        .unwrap();
        register_device(
            &mut hw,
            &mut state,
            22222222,
            Some("new".into()),
            DeviceRole::Standby,
            NOW.into(),
        )
        .unwrap();

        let result = swap_devices(
            &mut hw,
            &mut state,
            DeviceSwapOptions {
                from: "old".into(),
                to: "new".into(),
                mirror_config: false,
                mirror_piv_certs: false,
                dry_run: false,
                now_rfc3339: LATER.into(),
            },
        )
        .unwrap();

        assert!(!result.dry_run);
        assert!(!result.from_offline);
        assert_eq!(result.from_serial, 11111111);
        assert_eq!(result.to_serial, 22222222);
        assert!(result.rotation_id.is_some());
        assert!(!result.mirrored_config);
        assert!(result.mirrored_piv_certs.is_empty());

        // Roles updated properly.
        assert_eq!(
            resolve_device_record(&state, "11111111").unwrap().role,
            DeviceRole::Previous
        );
        assert_eq!(
            resolve_device_record(&state, "22222222").unwrap().role,
            DeviceRole::Active
        );

        // Source device (`from`) is NEVER wiped.
        let from_after = hw.device(11111111).unwrap();
        assert_eq!(from_after.oath_accounts, vec!["GitHub:alice"]);
        assert!(from_after.piv_certs.contains_key(&PivSlot::Auth9a));
        assert_eq!(from_after.usb_enabled, vec!["PIV", "FIDO2", "OATH"]);

        // Rotation record recorded with previous_active_serial.
        let rec = state.rotations.last().unwrap();
        assert_eq!(rec.id, result.rotation_id.unwrap());
        assert_eq!(rec.serial, 22222222);
        assert_eq!(rec.target, "device-swap");
        assert_eq!(rec.previous_active_serial, Some(11111111));
        assert_eq!(rec.status, RotationStatus::Pending);
        assert!(rec.rollbackable);
    }

    #[test]
    fn test_swap_devices_offline_from_uses_saved_snapshot() {
        let mut hw = MockHardwareOps::new();
        let mut from_dev = MockDevice::new(11111111, (5, 7, 1));
        from_dev.oath_accounts = vec!["Acme:vpn".into()];
        from_dev.usb_enabled = vec!["PIV".into(), "FIDO2".into(), "OpenPGP".into()];
        hw.insert_device(from_dev);

        let mut to_dev = MockDevice::new(22222222, (5, 7, 1));
        to_dev.usb_enabled = vec!["PIV".into()];
        hw.insert_device(to_dev);

        let mut state = RotateState::default();
        register_device(
            &mut hw,
            &mut state,
            11111111,
            Some("lost-key".into()),
            DeviceRole::Active,
            NOW.into(),
        )
        .unwrap();
        register_device(
            &mut hw,
            &mut state,
            22222222,
            Some("spare".into()),
            DeviceRole::Standby,
            NOW.into(),
        )
        .unwrap();

        // Simulate `from` being disconnected by building a new MockHardwareOps with only `to`.
        let mut offline_hw = MockHardwareOps::new();
        let mut spare_only = MockDevice::new(22222222, (5, 7, 1));
        spare_only.usb_enabled = vec!["PIV".into()];
        offline_hw.insert_device(spare_only);

        let result = swap_devices(
            &mut offline_hw,
            &mut state,
            DeviceSwapOptions {
                from: "lost-key".into(),
                to: "spare".into(),
                mirror_config: false,
                mirror_piv_certs: false,
                dry_run: false,
                now_rfc3339: LATER.into(),
            },
        )
        .unwrap();

        assert!(result.from_offline);
        assert_eq!(result.diff.oath_accounts_missing_on_to, vec!["Acme:vpn"]);
        assert_eq!(result.diff.usb_missing_on_to, vec!["FIDO2", "OpenPGP"]);
        assert_eq!(
            resolve_device_record(&state, "11111111").unwrap().role,
            DeviceRole::Previous
        );
        assert_eq!(
            resolve_device_record(&state, "22222222").unwrap().role,
            DeviceRole::Active
        );
    }

    #[test]
    fn test_swap_devices_offline_from_without_snapshot_fails_exit_2() {
        let mut hw = MockHardwareOps::new();
        hw.insert_device(MockDevice::new(22222222, (5, 7, 1)));

        let mut state = RotateState::default();
        register_device(
            &mut hw,
            &mut state,
            22222222,
            Some("spare".into()),
            DeviceRole::Standby,
            NOW.into(),
        )
        .unwrap();

        let err = swap_devices(
            &mut hw,
            &mut state,
            DeviceSwapOptions {
                from: "99999999".into(),
                to: "spare".into(),
                mirror_config: false,
                mirror_piv_certs: false,
                dry_run: false,
                now_rfc3339: LATER.into(),
            },
        )
        .unwrap_err();

        assert_eq!(err.exit_code(), 2);
        assert!(matches!(err, RotateError::MissingInput(_)));
    }

    #[test]
    fn test_swap_devices_mirror_config_records_previous_apps_for_rollback() {
        let mut hw = MockHardwareOps::new();
        let mut from_dev = MockDevice::new(11111111, (5, 7, 1));
        from_dev.usb_enabled = vec!["PIV".into(), "FIDO2".into(), "OpenPGP".into()];
        from_dev.nfc_enabled = vec!["PIV".into(), "OATH".into()];
        hw.insert_device(from_dev);

        let mut to_dev = MockDevice::new(22222222, (5, 7, 1));
        to_dev.usb_enabled = vec!["PIV".into()];
        to_dev.nfc_enabled = vec!["FIDO2".into()];
        hw.insert_device(to_dev);

        let mut state = RotateState::default();
        register_device(
            &mut hw,
            &mut state,
            11111111,
            Some("old".into()),
            DeviceRole::Active,
            NOW.into(),
        )
        .unwrap();
        register_device(
            &mut hw,
            &mut state,
            22222222,
            Some("new".into()),
            DeviceRole::Standby,
            NOW.into(),
        )
        .unwrap();

        let result = swap_devices(
            &mut hw,
            &mut state,
            DeviceSwapOptions {
                from: "11111111".into(),
                to: "22222222".into(),
                mirror_config: true,
                mirror_piv_certs: false,
                dry_run: false,
                now_rfc3339: LATER.into(),
            },
        )
        .unwrap();

        assert!(result.mirrored_config);
        let to_after = hw.device(22222222).unwrap();
        assert_eq!(to_after.usb_enabled, vec!["PIV", "FIDO2", "OpenPGP"]);
        assert_eq!(to_after.nfc_enabled, vec!["PIV", "OATH"]);

        let rec = state.rotations.last().unwrap();
        assert_eq!(rec.mirrored_usb_prev, Some(vec!["PIV".into()]));
        assert_eq!(rec.mirrored_nfc_prev, Some(vec!["FIDO2".into()]));
    }

    #[test]
    fn test_swap_devices_dry_run_makes_no_mutations() {
        let mut hw = MockHardwareOps::new();
        let mut from_dev = MockDevice::new(11111111, (5, 7, 1));
        from_dev.usb_enabled = vec!["PIV".into(), "FIDO2".into(), "OpenPGP".into()];
        hw.insert_device(from_dev);

        let mut to_dev = MockDevice::new(22222222, (5, 7, 1));
        to_dev.usb_enabled = vec!["PIV".into()];
        hw.insert_device(to_dev);

        let mut state = RotateState::default();
        register_device(
            &mut hw,
            &mut state,
            11111111,
            Some("old".into()),
            DeviceRole::Active,
            NOW.into(),
        )
        .unwrap();
        register_device(
            &mut hw,
            &mut state,
            22222222,
            Some("new".into()),
            DeviceRole::Standby,
            NOW.into(),
        )
        .unwrap();

        let state_before = state.clone();

        let result = swap_devices(
            &mut hw,
            &mut state,
            DeviceSwapOptions {
                from: "old".into(),
                to: "new".into(),
                mirror_config: true,
                mirror_piv_certs: true,
                dry_run: true,
                now_rfc3339: LATER.into(),
            },
        )
        .unwrap();

        assert!(result.dry_run);
        assert!(result.rotation_id.is_none());
        assert!(!result.mirrored_config);
        assert!(result.mirrored_piv_certs.is_empty());
        assert_eq!(result.diff.usb_missing_on_to, vec!["FIDO2", "OpenPGP"]);

        // Neither state nor hardware changed.
        assert_eq!(state, state_before);
        assert_eq!(hw.device(22222222).unwrap().usb_enabled, vec!["PIV"]);
    }
}
