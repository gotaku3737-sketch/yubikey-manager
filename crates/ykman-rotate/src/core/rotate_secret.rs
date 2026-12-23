//! Secret generator and safe secret rotation engine.

use serde::Serialize;
use zeroize::Zeroizing;

use crate::core::hardware::{HardwareOps, MgmtKeyType, PivMgmtKeyInfo, SecretTarget};
use crate::core::store::{
    RotateState, RotationRecord, RotationStatus, SecretStore, has_uncommitted_rotation,
};
use crate::error::RotateError;

const DIGITS: &[u8] = b"0123456789";
const ALPHANUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/// Options controlling a single secret rotation operation.
#[derive(Debug, Clone)]
pub struct SecretRotateOptions {
    pub serial: u32,
    pub target: SecretTarget,
    pub current: Option<Zeroizing<String>>,
    pub current_from_keyring: bool,
    pub new_secret: Option<Zeroizing<String>>,
    pub generate: bool,
    pub force: bool,
    pub dry_run: bool,
    pub mgmt_key_type: Option<MgmtKeyType>,
    pub mgmt_key_touch: Option<bool>,
    pub piv_pin_for_protected: Option<Zeroizing<String>>,
    pub now_rfc3339: String,
}

/// Result returned by `rotate_secret`.
///
/// `generated_secret` is deliberately skipped during serialization so plaintext
/// secrets are never emitted to `--json` stdout.
#[derive(Debug, Clone, Serialize)]
pub struct SecretRotateResult {
    pub rotation_id: Option<String>,
    pub serial: u32,
    pub target: SecretTarget,
    pub dry_run: bool,
    #[serde(skip)]
    pub generated_secret: Option<Zeroizing<String>>,
    pub retries_remaining: Option<u32>,
    pub message: String,
}

fn fill_random(buf: &mut [u8]) -> Result<(), RotateError> {
    getrandom::fill(buf)
        .map_err(|err| RotateError::Hardware(format!("OS randomness failure: {err}")))
}

fn generate_from_charset(charset: &[u8], len: usize) -> Result<Zeroizing<String>, RotateError> {
    let mut out = Zeroizing::new(String::with_capacity(len));
    let n = charset.len();
    // Reject bytes >= limit to eliminate modulo bias.
    let limit = (256 / n) * n;
    let mut raw = Zeroizing::new(vec![0u8; len]);

    while out.len() < len {
        fill_random(&mut raw)?;
        for &b in raw.iter() {
            if out.len() == len {
                break;
            }
            if usize::from(b) < limit {
                out.push(charset[usize::from(b) % n] as char);
            }
        }
    }
    Ok(out)
}

fn generate_rotation_id(target: SecretTarget) -> Result<String, RotateError> {
    let mut bytes = [0u8; 8];
    fill_random(&mut bytes)?;
    Ok(format!("rot-{}-{}", target.as_str(), hex::encode(bytes)))
}

/// Generates a cryptographically random secret matching the constraints of `target`.
pub fn generate_secret(
    target: SecretTarget,
    mgmt_key_type: Option<MgmtKeyType>,
) -> Result<Zeroizing<String>, RotateError> {
    match target {
        SecretTarget::PivPin | SecretTarget::PivPuk => generate_from_charset(DIGITS, 8),
        SecretTarget::FidoPin => generate_from_charset(ALPHANUM, 12),
        SecretTarget::OathPassword => generate_from_charset(ALPHANUM, 24),
        SecretTarget::PivMgmtKey => {
            let key_type = mgmt_key_type.unwrap_or(MgmtKeyType::Aes256);
            let mut raw = Zeroizing::new(vec![0u8; key_type.key_len()]);
            fill_random(&mut raw)?;
            Ok(Zeroizing::new(hex::encode(raw.as_slice())))
        }
    }
}

fn check_retry_guard(
    hw: &mut dyn HardwareOps,
    serial: u32,
    target: SecretTarget,
    force: bool,
) -> Result<Option<u32>, RotateError> {
    let retries = match target {
        SecretTarget::PivPin => Some(hw.piv_pin_retries(serial)?),
        SecretTarget::PivPuk => Some(hw.piv_puk_retries(serial)?),
        SecretTarget::FidoPin => Some(hw.fido_pin_retries(serial)?),
        SecretTarget::PivMgmtKey | SecretTarget::OathPassword => None,
    };

    if let Some(remaining) = retries
        && remaining <= 1
        && !force
    {
        return Err(RotateError::SafetyGuardBlocked(format!(
            "Only {remaining} retry remaining for {} on device {serial}; pass --force to override",
            target.as_str()
        )));
    }

    Ok(retries)
}

fn resolve_current_secret(
    hw: &mut dyn HardwareOps,
    secrets: &dyn SecretStore,
    opts: &SecretRotateOptions,
    oath_has_key: bool,
) -> Result<Option<Zeroizing<String>>, RotateError> {
    if opts.current.is_some() {
        return Ok(opts.current.clone());
    }
    if opts.current_from_keyring {
        if let Some(stored) = secrets.get_current(opts.serial, opts.target)? {
            return Ok(Some(stored));
        }
        if opts.target == SecretTarget::OathPassword && oath_has_key {
            let device_id = hw.oath_device_id(opts.serial)?;
            return secrets.get_oath_fallback(&device_id);
        }
    }
    Ok(None)
}

fn resolve_mgmt_key_settings(
    hw: &mut dyn HardwareOps,
    opts: &SecretRotateOptions,
) -> Result<Option<PivMgmtKeyInfo>, RotateError> {
    if opts.target != SecretTarget::PivMgmtKey {
        return Ok(None);
    }
    let current = hw.piv_mgmt_key_info(opts.serial)?;
    Ok(Some(PivMgmtKeyInfo {
        key_type: opts.mgmt_key_type.unwrap_or(current.key_type),
        touch_required: opts.mgmt_key_touch.unwrap_or(current.touch_required),
        pin_protected: current.pin_protected || opts.piv_pin_for_protected.is_some(),
    }))
}

fn require_current(
    current: &Option<Zeroizing<String>>,
    target: SecretTarget,
) -> Result<&Zeroizing<String>, RotateError> {
    current.as_ref().ok_or_else(|| {
        RotateError::MissingInput(format!("Current {} is required to rotate", target.as_str()))
    })
}

/// Executes a guarded secret rotation against `hw`, recording rollback and state updates.
pub fn rotate_secret(
    hw: &mut dyn HardwareOps,
    state: &mut RotateState,
    secrets: &mut dyn SecretStore,
    opts: SecretRotateOptions,
) -> Result<SecretRotateResult, RotateError> {
    // 1. Overlapping uncommitted rotation check.
    if has_uncommitted_rotation(state, opts.serial, opts.target.as_str(), None) {
        return Err(RotateError::SafetyGuardBlocked(format!(
            "An uncommitted {} rotation already exists for device {serial}; commit or rollback first",
            opts.target.as_str(),
            serial = opts.serial
        )));
    }

    // 2. Query target state before retry guard so unset FIDO2 PINs do not hit `PinNotSet`.
    let (fido_pin_set, oath_has_key) = match opts.target {
        SecretTarget::FidoPin => (hw.snapshot(opts.serial)?.fido_pin_set, false),
        SecretTarget::OathPassword => (false, hw.oath_has_key(opts.serial)?),
        _ => (false, false),
    };

    // 3. Retry counter guard (blocks when <= 1 unless --force; skipped when FIDO2 PIN is unset).
    let retries_remaining = if opts.target == SecretTarget::FidoPin && !fido_pin_set {
        None
    } else {
        check_retry_guard(hw, opts.serial, opts.target, opts.force)?
    };

    // 4. Resolve current and new secret, and read target metadata.
    let mgmt_info = resolve_mgmt_key_settings(hw, &opts)?;
    let current_secret = resolve_current_secret(hw, secrets, &opts, oath_has_key)?;

    match opts.target {
        SecretTarget::PivPin | SecretTarget::PivPuk => {
            require_current(&current_secret, opts.target)?;
        }
        SecretTarget::PivMgmtKey => {
            let info = mgmt_info.expect("mgmt_info resolved for PivMgmtKey");
            if info.pin_protected {
                if opts.piv_pin_for_protected.is_none() && current_secret.is_none() {
                    return Err(RotateError::MissingInput(
                        "PIV PIN or current management key is required for PIN-protected management key rotation"
                            .to_string(),
                    ));
                }
            } else {
                require_current(&current_secret, opts.target)?;
            }
        }
        SecretTarget::FidoPin => {
            if fido_pin_set {
                require_current(&current_secret, opts.target)?;
            }
        }
        SecretTarget::OathPassword => {
            if oath_has_key {
                require_current(&current_secret, opts.target)?;
            }
        }
    }

    if opts.new_secret.is_some() && opts.generate {
        return Err(RotateError::Usage(
            "Cannot specify both a new secret and --generate".to_string(),
        ));
    }

    let (new_secret, generated_secret) = if let Some(provided) = opts.new_secret {
        (provided, None)
    } else if opts.generate {
        let key_type = mgmt_info.map(|i| i.key_type);
        let generated = generate_secret(opts.target, key_type)?;
        (generated.clone(), Some(generated))
    } else {
        return Err(RotateError::MissingInput(format!(
            "A new {} or --generate is required",
            opts.target.as_str()
        )));
    };

    // 5. Dry run: return without mutating hardware, state, or secret store.
    if opts.dry_run {
        return Ok(SecretRotateResult {
            rotation_id: None,
            serial: opts.serial,
            target: opts.target,
            dry_run: true,
            generated_secret,
            retries_remaining,
            message: format!(
                "Dry run: would rotate {} on device {}",
                opts.target.as_str(),
                opts.serial
            ),
        });
    }

    // 6. Unlock keyring and stage rollback payload before mutating hardware.
    let rotation_id = generate_rotation_id(opts.target)?;
    secrets.ensure_unlocked()?;
    let rollbackable = if let Some(prev) = &current_secret {
        secrets.set_rollback(&rotation_id, prev)?;
        true
    } else {
        false
    };

    // 7. Execute hardware mutation; clean up staged rollback entry on failure.
    let hw_result = match opts.target {
        SecretTarget::PivPin => {
            let old_pin = require_current(&current_secret, opts.target)?;
            hw.piv_change_pin(opts.serial, old_pin, &new_secret)
        }
        SecretTarget::PivPuk => {
            let old_puk = require_current(&current_secret, opts.target)?;
            hw.piv_change_puk(opts.serial, old_puk, &new_secret)
        }
        SecretTarget::PivMgmtKey => {
            let info = mgmt_info.expect("mgmt_info resolved for PivMgmtKey");
            hw.piv_set_mgmt_key(
                opts.serial,
                current_secret.as_ref(),
                opts.piv_pin_for_protected.as_ref(),
                &new_secret,
                info.key_type,
                info.touch_required,
                info.pin_protected,
            )
        }
        SecretTarget::FidoPin => {
            if fido_pin_set {
                let old_pin = require_current(&current_secret, opts.target)?;
                hw.fido_change_pin(opts.serial, old_pin, &new_secret)
            } else {
                hw.fido_set_pin(opts.serial, &new_secret)
            }
        }
        SecretTarget::OathPassword => {
            hw.oath_set_key(opts.serial, current_secret.as_ref(), &new_secret)
        }
    };
    if let Err(err) = hw_result {
        if rollbackable {
            let _ = secrets.delete_rollback(&rotation_id);
        }
        return Err(err);
    }

    // 8. Update current secret and append Pending record.
    secrets.set_current(opts.serial, opts.target, &new_secret)?;

    state.rotations.push(RotationRecord {
        id: rotation_id.clone(),
        created_at: opts.now_rfc3339.clone(),
        updated_at: opts.now_rfc3339,
        serial: opts.serial,
        target: opts.target.as_str().to_string(),
        slot: None,
        status: RotationStatus::Pending,
        rollbackable,
        retired_slot: None,
        csr_path: None,
        previous_active_serial: None,
        mirrored_usb_prev: None,
        mirrored_nfc_prev: None,
    });

    Ok(SecretRotateResult {
        rotation_id: Some(rotation_id),
        serial: opts.serial,
        target: opts.target,
        dry_run: false,
        generated_secret,
        retries_remaining,
        message: format!(
            "Rotated {} on device {} (pending confirmation)",
            opts.target.as_str(),
            opts.serial
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::hardware::{MockDevice, MockHardwareOps, PivMgmtKeyInfo};
    use crate::core::store::{InMemorySecretStore, RotationRecord, RotationStatus};

    const SERIAL: u32 = 12345678;
    const NOW: &str = "2026-12-22T12:00:00Z";
    const DEFAULT_MGMT_KEY: &str = "010203040506070801020304050607080102030405060708";

    fn base_opts(target: SecretTarget) -> SecretRotateOptions {
        SecretRotateOptions {
            serial: SERIAL,
            target,
            current: None,
            current_from_keyring: false,
            new_secret: None,
            generate: false,
            force: false,
            dry_run: false,
            mgmt_key_type: None,
            mgmt_key_touch: None,
            piv_pin_for_protected: None,
            now_rfc3339: NOW.to_string(),
        }
    }

    fn setup_hw() -> MockHardwareOps {
        let mut dev = MockDevice::new(SERIAL, (5, 7, 1));
        dev.fido_pin = Some(Zeroizing::new("112233".to_string()));
        dev.oath_password = Some(Zeroizing::new("old-oath-pass".to_string()));
        let mut hw = MockHardwareOps::new();
        hw.insert_device(dev);
        hw
    }

    #[test]
    fn test_generate_secret_lengths_and_charsets_for_all_targets() {
        let piv_pin = generate_secret(SecretTarget::PivPin, None).unwrap();
        assert_eq!(piv_pin.len(), 8);
        assert!(piv_pin.chars().all(|c| c.is_ascii_digit()));

        let piv_puk = generate_secret(SecretTarget::PivPuk, None).unwrap();
        assert_eq!(piv_puk.len(), 8);
        assert!(piv_puk.chars().all(|c| c.is_ascii_digit()));

        let fido_pin = generate_secret(SecretTarget::FidoPin, None).unwrap();
        assert_eq!(fido_pin.len(), 12);
        assert!(fido_pin.chars().all(|c| c.is_ascii_alphanumeric()));

        let oath_pw = generate_secret(SecretTarget::OathPassword, None).unwrap();
        assert_eq!(oath_pw.len(), 24);
        assert!(oath_pw.chars().all(|c| c.is_ascii_alphanumeric()));

        for key_type in [
            MgmtKeyType::Tdes,
            MgmtKeyType::Aes128,
            MgmtKeyType::Aes192,
            MgmtKeyType::Aes256,
        ] {
            let key = generate_secret(SecretTarget::PivMgmtKey, Some(key_type)).unwrap();
            assert_eq!(key.len(), key_type.hex_len());
            assert!(key.chars().all(|c| c.is_ascii_hexdigit()));
        }
    }

    #[test]
    fn test_rotate_secret_all_five_targets_updates_hw_and_stores_rollback_and_current() {
        let mut hw = setup_hw();
        let mut state = RotateState::default();
        let mut secrets = InMemorySecretStore::new();

        let cases = [
            (SecretTarget::PivPin, "123456", "654321"),
            (SecretTarget::PivPuk, "12345678", "87654321"),
            (
                SecretTarget::PivMgmtKey,
                DEFAULT_MGMT_KEY,
                "aabbccddeeff00112233445566778899aabbccddeeff0011",
            ),
            (SecretTarget::FidoPin, "112233", "445566"),
            (SecretTarget::OathPassword, "old-oath-pass", "new-oath-pass"),
        ];

        for (target, old_val, new_val) in cases {
            let mut opts = base_opts(target);
            opts.current = Some(Zeroizing::new(old_val.to_string()));
            opts.new_secret = Some(Zeroizing::new(new_val.to_string()));

            let res = rotate_secret(&mut hw, &mut state, &mut secrets, opts).unwrap();
            assert!(!res.dry_run);
            let rot_id = res.rotation_id.expect("rotation_id should be present");
            assert!(res.generated_secret.is_none());

            // Verify secret store has rollback and updated current.
            assert_eq!(
                secrets
                    .get_rollback(&rot_id)
                    .unwrap()
                    .as_deref()
                    .map(String::as_str),
                Some(old_val)
            );
            assert_eq!(
                secrets
                    .get_current(SERIAL, target)
                    .unwrap()
                    .as_deref()
                    .map(String::as_str),
                Some(new_val)
            );

            // Verify journal record is Pending and rollbackable.
            let rec = state
                .rotations
                .iter()
                .find(|r| r.id == rot_id)
                .expect("rotation record must exist");
            assert_eq!(rec.serial, SERIAL);
            assert_eq!(rec.target, target.as_str());
            assert_eq!(rec.slot, None);
            assert_eq!(rec.status, RotationStatus::Pending);
            assert!(rec.rollbackable);
        }

        // Verify mock hardware state reflects all five updates.
        let dev = hw.device(SERIAL).unwrap();
        assert_eq!(dev.piv_pin.as_str(), "654321");
        assert_eq!(dev.piv_puk.as_str(), "87654321");
        assert_eq!(
            dev.piv_mgmt_key.as_str(),
            "aabbccddeeff00112233445566778899aabbccddeeff0011"
        );
        assert_eq!(
            dev.fido_pin.as_deref().map(String::as_str),
            Some("445566")
        );
        assert_eq!(
            dev.oath_password.as_deref().map(String::as_str),
            Some("new-oath-pass")
        );
    }

    #[test]
    fn test_rotate_secret_blocks_when_retries_le_one_without_force() {
        let mut hw = setup_hw();
        hw.device_mut(SERIAL).unwrap().piv_pin_retries = 1;
        let mut state = RotateState::default();
        let mut secrets = InMemorySecretStore::new();

        let mut opts = base_opts(SecretTarget::PivPin);
        opts.current = Some(Zeroizing::new("123456".to_string()));
        opts.new_secret = Some(Zeroizing::new("654321".to_string()));

        let err = rotate_secret(&mut hw, &mut state, &mut secrets, opts).unwrap_err();
        assert!(matches!(err, RotateError::SafetyGuardBlocked(_)));
        assert_eq!(err.exit_code(), 3);

        // No mutation should have occurred.
        assert_eq!(hw.device(SERIAL).unwrap().piv_pin.as_str(), "123456");
        assert!(state.rotations.is_empty());
        assert!(
            secrets
                .get_current(SERIAL, SecretTarget::PivPin)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn test_rotate_secret_allows_when_retries_le_one_with_force() {
        let mut hw = setup_hw();
        hw.device_mut(SERIAL).unwrap().piv_pin_retries = 1;
        let mut state = RotateState::default();
        let mut secrets = InMemorySecretStore::new();

        let mut opts = base_opts(SecretTarget::PivPin);
        opts.current = Some(Zeroizing::new("123456".to_string()));
        opts.new_secret = Some(Zeroizing::new("654321".to_string()));
        opts.force = true;

        let res = rotate_secret(&mut hw, &mut state, &mut secrets, opts).unwrap();
        assert!(res.rotation_id.is_some());
        assert_eq!(hw.device(SERIAL).unwrap().piv_pin.as_str(), "654321");
        assert_eq!(state.rotations.len(), 1);
    }

    #[test]
    fn test_rotate_secret_blocks_overlapping_uncommitted_rotation() {
        let mut hw = setup_hw();
        let mut state = RotateState::default();
        state.rotations.push(RotationRecord {
            id: "existing-pending".to_string(),
            created_at: NOW.to_string(),
            updated_at: NOW.to_string(),
            serial: SERIAL,
            target: SecretTarget::PivPin.as_str().to_string(),
            slot: None,
            status: RotationStatus::Pending,
            rollbackable: true,
            retired_slot: None,
            csr_path: None,
            previous_active_serial: None,
            mirrored_usb_prev: None,
            mirrored_nfc_prev: None,
        });
        let mut secrets = InMemorySecretStore::new();

        let mut opts = base_opts(SecretTarget::PivPin);
        opts.current = Some(Zeroizing::new("123456".to_string()));
        opts.new_secret = Some(Zeroizing::new("654321".to_string()));

        let err = rotate_secret(&mut hw, &mut state, &mut secrets, opts).unwrap_err();
        assert!(matches!(err, RotateError::SafetyGuardBlocked(_)));
        assert_eq!(err.exit_code(), 3);
        assert_eq!(hw.device(SERIAL).unwrap().piv_pin.as_str(), "123456");
        assert_eq!(state.rotations.len(), 1);
    }

    #[test]
    fn test_rotate_secret_dry_run_makes_no_mutations() {
        let mut hw = setup_hw();
        let mut state = RotateState::default();
        let mut secrets = InMemorySecretStore::new();

        let mut opts = base_opts(SecretTarget::PivPin);
        opts.current = Some(Zeroizing::new("123456".to_string()));
        opts.generate = true;
        opts.dry_run = true;

        let res = rotate_secret(&mut hw, &mut state, &mut secrets, opts).unwrap();
        assert!(res.dry_run);
        assert!(res.rotation_id.is_none());
        assert_eq!(hw.device(SERIAL).unwrap().piv_pin.as_str(), "123456");
        assert!(state.rotations.is_empty());
        assert!(
            secrets
                .get_current(SERIAL, SecretTarget::PivPin)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn test_generated_secret_omitted_from_serde_json() {
        let mut hw = setup_hw();
        let mut state = RotateState::default();
        let mut secrets = InMemorySecretStore::new();

        let mut opts = base_opts(SecretTarget::OathPassword);
        opts.current = Some(Zeroizing::new("old-oath-pass".to_string()));
        opts.generate = true;

        let res = rotate_secret(&mut hw, &mut state, &mut secrets, opts).unwrap();
        let generated = res
            .generated_secret
            .as_ref()
            .expect("generated_secret should be populated");
        assert_eq!(generated.len(), 24);

        let json = serde_json::to_string(&res).unwrap();
        assert!(!json.contains("generated_secret"));
        assert!(!json.contains(generated.as_str()));
    }

    #[test]
    fn test_piv_mgmt_key_preserves_type_touch_and_supports_pin_protected() {
        let mut hw = setup_hw();
        let dev = hw.device_mut(SERIAL).unwrap();
        let old_aes256 = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        dev.piv_mgmt_key = Zeroizing::new(old_aes256.to_string());
        dev.piv_mgmt_key_info = PivMgmtKeyInfo {
            key_type: MgmtKeyType::Aes256,
            touch_required: true,
            pin_protected: true,
        };

        let mut state = RotateState::default();
        let mut secrets = InMemorySecretStore::new();

        let mut opts = base_opts(SecretTarget::PivMgmtKey);
        opts.piv_pin_for_protected = Some(Zeroizing::new("123456".to_string()));
        opts.generate = true;

        let res = rotate_secret(&mut hw, &mut state, &mut secrets, opts).unwrap();
        let generated = res.generated_secret.unwrap();
        assert_eq!(generated.len(), MgmtKeyType::Aes256.hex_len());

        let info = hw.piv_mgmt_key_info(SERIAL).unwrap();
        assert_eq!(info.key_type, MgmtKeyType::Aes256);
        assert!(info.touch_required);
        assert!(info.pin_protected);
        assert_eq!(
            hw.device(SERIAL).unwrap().piv_mgmt_key.as_str(),
            generated.as_str().to_ascii_lowercase()
        );
    }

    #[test]
    fn test_oath_fallback_uses_oath_device_id_and_raw_key_prefix() {
        let mut hw = setup_hw();
        hw.device_mut(SERIAL).unwrap().oath_device_id = "oath-dev-abc".into();
        let raw_fallback = "oath-raw-key:00112233445566778899aabbccddeeff";
        hw.device_mut(SERIAL).unwrap().oath_password = Some(Zeroizing::new(raw_fallback.into()));

        let mut state = RotateState::default();
        let mut secrets = InMemorySecretStore::new();
        secrets.insert_oath_fallback("oath-dev-abc", &Zeroizing::new(raw_fallback.into()));
        // Ensure lookup does not accidentally use decimal serial.
        secrets.insert_oath_fallback(&SERIAL.to_string(), &Zeroizing::new("wrong-key".into()));

        let mut opts = base_opts(SecretTarget::OathPassword);
        opts.current_from_keyring = true;
        opts.new_secret = Some(Zeroizing::new("rotated-oath-pw".into()));

        let res = rotate_secret(&mut hw, &mut state, &mut secrets, opts).unwrap();
        let rot_id = res.rotation_id.unwrap();
        assert_eq!(
            hw.device(SERIAL).unwrap().oath_password.as_deref().map(String::as_str),
            Some("rotated-oath-pw")
        );
        assert_eq!(
            secrets.get_rollback(&rot_id).unwrap().as_deref().map(String::as_str),
            Some(raw_fallback)
        );
    }

    struct LockedSecretStore {
        fail_unlock: bool,
        fail_set_rollback: bool,
    }

    impl SecretStore for LockedSecretStore {
        fn ensure_unlocked(&mut self) -> Result<(), RotateError> {
            if self.fail_unlock {
                return Err(RotateError::Keyring("keyring locked".into()));
            }
            Ok(())
        }
        fn get_current(&self, _serial: u32, _target: SecretTarget) -> Result<Option<Zeroizing<String>>, RotateError> {
            Ok(None)
        }
        fn set_current(&mut self, _serial: u32, _target: SecretTarget, _secret: &Zeroizing<String>) -> Result<(), RotateError> {
            Ok(())
        }
        fn get_rollback(&self, _rotation_id: &str) -> Result<Option<Zeroizing<String>>, RotateError> {
            Ok(None)
        }
        fn set_rollback(&mut self, _rotation_id: &str, _secret: &Zeroizing<String>) -> Result<(), RotateError> {
            if self.fail_set_rollback {
                return Err(RotateError::Keyring("rollback write failed".into()));
            }
            Ok(())
        }
        fn delete_rollback(&mut self, _rotation_id: &str) -> Result<(), RotateError> {
            Ok(())
        }
        fn get_oath_fallback(&self, _device_id: &str) -> Result<Option<Zeroizing<String>>, RotateError> {
            Ok(None)
        }
    }

    #[test]
    fn test_rotate_secret_aborts_before_hw_mutation_when_keyring_locked_or_stage_fails() {
        // Case 1: initial setup (no current secret) fails on ensure_unlocked before hw mutation.
        let mut hw = MockHardwareOps::new();
        hw.insert_device(MockDevice::new(SERIAL, (5, 7, 1)));
        let mut state = RotateState::default();
        let mut locked = LockedSecretStore {
            fail_unlock: true,
            fail_set_rollback: false,
        };
        let mut opts = base_opts(SecretTarget::FidoPin);
        opts.generate = true;
        let err = rotate_secret(&mut hw, &mut state, &mut locked, opts).unwrap_err();
        assert!(matches!(err, RotateError::Keyring(_)));
        assert!(hw.device(SERIAL).unwrap().fido_pin.is_none());
        assert!(state.rotations.is_empty());

        // Case 2: rotation with current secret fails on set_rollback before hw mutation.
        let mut hw2 = setup_hw();
        let mut fail_stage = LockedSecretStore {
            fail_unlock: false,
            fail_set_rollback: true,
        };
        let mut opts2 = base_opts(SecretTarget::PivPin);
        opts2.current = Some(Zeroizing::new("123456".into()));
        opts2.new_secret = Some(Zeroizing::new("654321".into()));
        let err2 = rotate_secret(&mut hw2, &mut state, &mut fail_stage, opts2).unwrap_err();
        assert!(matches!(err2, RotateError::Keyring(_)));
        assert_eq!(hw2.device(SERIAL).unwrap().piv_pin.as_str(), "123456");
        assert!(state.rotations.is_empty());
    }

    #[test]
    fn test_rotate_secret_cleans_staged_rollback_on_hw_failure() {
        let mut hw = setup_hw();
        let mut state = RotateState::default();
        let mut secrets = InMemorySecretStore::new();
        let mut opts = base_opts(SecretTarget::PivPin);
        opts.current = Some(Zeroizing::new("wrong-pin".into()));
        opts.new_secret = Some(Zeroizing::new("654321".into()));

        let err = rotate_secret(&mut hw, &mut state, &mut secrets, opts).unwrap_err();
        assert!(matches!(err, RotateError::Hardware(_)));
        assert_eq!(hw.device(SERIAL).unwrap().piv_pin.as_str(), "123456");
        assert!(state.rotations.is_empty());
    }

    struct PinNotSetFidoHw(MockHardwareOps);

    impl HardwareOps for PinNotSetFidoHw {
        fn list_connected_serials(&mut self) -> Result<Vec<u32>, RotateError> {
            self.0.list_connected_serials()
        }
        fn snapshot(&mut self, serial: u32) -> Result<crate::core::hardware::DeviceSnapshot, RotateError> {
            self.0.snapshot(serial)
        }
        fn piv_pin_retries(&mut self, serial: u32) -> Result<u32, RotateError> {
            self.0.piv_pin_retries(serial)
        }
        fn piv_puk_retries(&mut self, serial: u32) -> Result<u32, RotateError> {
            self.0.piv_puk_retries(serial)
        }
        fn piv_mgmt_key_info(&mut self, serial: u32) -> Result<PivMgmtKeyInfo, RotateError> {
            self.0.piv_mgmt_key_info(serial)
        }
        fn piv_change_pin(&mut self, serial: u32, old_pin: &Zeroizing<String>, new_pin: &Zeroizing<String>) -> Result<(), RotateError> {
            self.0.piv_change_pin(serial, old_pin, new_pin)
        }
        fn piv_change_puk(&mut self, serial: u32, old_puk: &Zeroizing<String>, new_puk: &Zeroizing<String>) -> Result<(), RotateError> {
            self.0.piv_change_puk(serial, old_puk, new_puk)
        }
        fn piv_set_mgmt_key(&mut self, serial: u32, auth_mgmt_key: Option<&Zeroizing<String>>, auth_pin: Option<&Zeroizing<String>>, new_key: &Zeroizing<String>, key_type: MgmtKeyType, touch_required: bool, store_pin_protected: bool) -> Result<(), RotateError> {
            self.0.piv_set_mgmt_key(serial, auth_mgmt_key, auth_pin, new_key, key_type, touch_required, store_pin_protected)
        }
        fn piv_export_cert_pem(&mut self, serial: u32, slot: crate::core::hardware::PivSlot) -> Result<Option<String>, RotateError> {
            self.0.piv_export_cert_pem(serial, slot)
        }
        fn piv_occupied_retired_slots(&mut self, serial: u32) -> Result<Vec<u8>, RotateError> {
            self.0.piv_occupied_retired_slots(serial)
        }
        fn piv_move_key(&mut self, serial: u32, from_slot: u8, to_slot: u8, mgmt_key: Option<&Zeroizing<String>>, pin: Option<&Zeroizing<String>>) -> Result<(), RotateError> {
            self.0.piv_move_key(serial, from_slot, to_slot, mgmt_key, pin)
        }
        fn piv_delete_key(&mut self, serial: u32, slot: u8, mgmt_key: Option<&Zeroizing<String>>, pin: Option<&Zeroizing<String>>) -> Result<(), RotateError> {
            self.0.piv_delete_key(serial, slot, mgmt_key, pin)
        }
        fn piv_generate_key(&mut self, serial: u32, slot: crate::core::hardware::PivSlot, spec: &crate::core::hardware::PivKeySpec, mgmt_key: Option<&Zeroizing<String>>, pin: Option<&Zeroizing<String>>) -> Result<(), RotateError> {
            self.0.piv_generate_key(serial, slot, spec, mgmt_key, pin)
        }
        fn piv_generate_self_signed_cert(&mut self, serial: u32, slot: crate::core::hardware::PivSlot, subject: &str, valid_days: u32, mgmt_key: Option<&Zeroizing<String>>, pin: Option<&Zeroizing<String>>, now_rfc3339: &str) -> Result<String, RotateError> {
            self.0.piv_generate_self_signed_cert(serial, slot, subject, valid_days, mgmt_key, pin, now_rfc3339)
        }
        fn piv_generate_csr(&mut self, serial: u32, slot: crate::core::hardware::PivSlot, subject: &str, mgmt_key: Option<&Zeroizing<String>>, pin: Option<&Zeroizing<String>>) -> Result<String, RotateError> {
            self.0.piv_generate_csr(serial, slot, subject, mgmt_key, pin)
        }
        fn piv_put_cert_pem(&mut self, serial: u32, slot: crate::core::hardware::PivSlot, cert_pem: &str, mgmt_key: Option<&Zeroizing<String>>, pin: Option<&Zeroizing<String>>) -> Result<(), RotateError> {
            self.0.piv_put_cert_pem(serial, slot, cert_pem, mgmt_key, pin)
        }
        fn piv_import_key_and_cert(&mut self, serial: u32, slot: crate::core::hardware::PivSlot, data: &[u8], file_password: Option<&Zeroizing<String>>, spec: Option<&crate::core::hardware::PivKeySpec>, mgmt_key: Option<&Zeroizing<String>>, pin: Option<&Zeroizing<String>>) -> Result<(), RotateError> {
            self.0.piv_import_key_and_cert(serial, slot, data, file_password, spec, mgmt_key, pin)
        }
        fn fido_pin_retries(&mut self, _serial: u32) -> Result<u32, RotateError> {
            Err(RotateError::Hardware("FIDO2 PIN is not set".into()))
        }
        fn fido_set_pin(&mut self, serial: u32, new_pin: &Zeroizing<String>) -> Result<(), RotateError> {
            self.0.fido_set_pin(serial, new_pin)
        }
        fn fido_change_pin(&mut self, serial: u32, old_pin: &Zeroizing<String>, new_pin: &Zeroizing<String>) -> Result<(), RotateError> {
            self.0.fido_change_pin(serial, old_pin, new_pin)
        }
        fn oath_device_id(&mut self, serial: u32) -> Result<String, RotateError> {
            self.0.oath_device_id(serial)
        }
        fn oath_has_key(&mut self, serial: u32) -> Result<bool, RotateError> {
            self.0.oath_has_key(serial)
        }
        fn oath_validate_key(&mut self, serial: u32, password: &Zeroizing<String>) -> Result<bool, RotateError> {
            self.0.oath_validate_key(serial, password)
        }
        fn oath_set_key(&mut self, serial: u32, current_password: Option<&Zeroizing<String>>, new_password: &Zeroizing<String>) -> Result<(), RotateError> {
            self.0.oath_set_key(serial, current_password, new_password)
        }
        fn oath_unset_key(&mut self, serial: u32, current_password: &Zeroizing<String>) -> Result<(), RotateError> {
            self.0.oath_unset_key(serial, current_password)
        }
        fn oath_list_accounts(&mut self, serial: u32, password: Option<&Zeroizing<String>>) -> Result<Vec<String>, RotateError> {
            self.0.oath_list_accounts(serial, password)
        }
        fn mgmt_set_enabled_apps(&mut self, serial: u32, usb_enabled: &[String], nfc_enabled: &[String]) -> Result<(), RotateError> {
            self.0.mgmt_set_enabled_apps(serial, usb_enabled, nfc_enabled)
        }
    }

    #[test]
    fn test_initial_fido_pin_setup_skips_retry_guard_when_pin_not_set() {
        let mut inner = MockHardwareOps::new();
        inner.insert_device(MockDevice::new(SERIAL, (5, 7, 1)));
        let mut hw = PinNotSetFidoHw(inner);
        let mut state = RotateState::default();
        let mut secrets = InMemorySecretStore::new();

        let mut opts = base_opts(SecretTarget::FidoPin);
        opts.new_secret = Some(Zeroizing::new("123456".into()));
        let res = rotate_secret(&mut hw, &mut state, &mut secrets, opts).unwrap();
        assert!(res.retries_remaining.is_none());
        assert_eq!(
            hw.0.device(SERIAL).unwrap().fido_pin.as_deref().map(String::as_str),
            Some("123456")
        );
        assert!(!state.rotations[0].rollbackable);
    }
}
