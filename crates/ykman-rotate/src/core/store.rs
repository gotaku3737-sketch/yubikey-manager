//! Persistent rotation state (`rotate-state.json`) and keyring-encrypted secret storage.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use ykman::appdata::{AppData, AppDataError};
use zeroize::Zeroizing;

use crate::core::hardware::{DeviceSnapshot, OATH_RAW_KEY_PREFIX, PivSlot, SecretTarget};
use crate::error::RotateError;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Role of a registered YubiKey in the rotation lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DeviceRole {
    Active,
    Standby,
    Previous,
    Retired,
}

impl DeviceRole {
    /// Returns the canonical kebab-case identifier for this role.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Standby => "standby",
            Self::Previous => "previous",
            Self::Retired => "retired",
        }
    }
}

impl fmt::Display for DeviceRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for DeviceRole {
    type Err = RotateError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "active" => Ok(Self::Active),
            "standby" => Ok(Self::Standby),
            "previous" => Ok(Self::Previous),
            "retired" => Ok(Self::Retired),
            _ => Err(RotateError::Usage(format!("Unknown device role: {s}"))),
        }
    }
}

/// Persisted metadata and last known non-secret snapshot for a registered YubiKey.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRecord {
    pub serial: u32,
    pub label: Option<String>,
    pub role: DeviceRole,
    pub last_seen_at: String,
    pub snapshot: DeviceSnapshot,
}

/// Lifecycle status of a rotation operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RotationStatus {
    PendingCsr,
    Pending,
    Committed,
    RolledBack,
}

impl RotationStatus {
    /// Returns the canonical kebab-case identifier for this status.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PendingCsr => "pending-csr",
            Self::Pending => "pending",
            Self::Committed => "committed",
            Self::RolledBack => "rolled-back",
        }
    }
}

impl fmt::Display for RotationStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Non-secret journal record for a single rotation operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotationRecord {
    pub id: String,
    pub created_at: String,
    pub updated_at: String,
    pub serial: u32,
    pub target: String,
    pub slot: Option<PivSlot>,
    pub status: RotationStatus,
    pub rollbackable: bool,
    pub retired_slot: Option<u8>,
    pub csr_path: Option<String>,
    pub previous_active_serial: Option<u32>,
    pub mirrored_usb_prev: Option<Vec<String>>,
    pub mirrored_nfc_prev: Option<Vec<String>>,
}

/// Configurable expiry and credential-age policy thresholds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyConfig {
    pub cert_warn_days: u32,
    pub pin_max_age_days: Option<u32>,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            cert_warn_days: 30,
            pin_max_age_days: None,
        }
    }
}

/// Top-level non-secret persistent state stored in `rotate-state.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RotateState {
    pub devices: Vec<DeviceRecord>,
    pub rotations: Vec<RotationRecord>,
    pub policy: PolicyConfig,
}

/// Encrypted secret storage boundary for current credentials, rollback payloads, and OATH fallback keys.
pub trait SecretStore {
    /// Ensures the underlying secret storage (e.g. OS keyring) is unlocked before mutating hardware.
    fn ensure_unlocked(&mut self) -> Result<(), RotateError> {
        Ok(())
    }

    /// Retrieves the stored current secret for `(serial, target)`.
    fn get_current(
        &self,
        serial: u32,
        target: SecretTarget,
    ) -> Result<Option<Zeroizing<String>>, RotateError>;

    /// Stores or updates the current secret for `(serial, target)`.
    fn set_current(
        &mut self,
        serial: u32,
        target: SecretTarget,
        secret: &Zeroizing<String>,
    ) -> Result<(), RotateError>;

    /// Retrieves the rollback payload associated with `rotation_id`.
    fn get_rollback(&self, rotation_id: &str) -> Result<Option<Zeroizing<String>>, RotateError>;

    /// Stores the rollback payload associated with `rotation_id`.
    fn set_rollback(
        &mut self,
        rotation_id: &str,
        secret: &Zeroizing<String>,
    ) -> Result<(), RotateError>;

    /// Deletes the rollback payload associated with `rotation_id`.
    fn delete_rollback(&mut self, rotation_id: &str) -> Result<(), RotateError>;

    /// Reads an existing OATH access key from the legacy `oath_keys` store (read-only).
    fn get_oath_fallback(&self, device_id: &str) -> Result<Option<Zeroizing<String>>, RotateError>;
}

fn current_key(serial: u32, target: SecretTarget) -> String {
    format!("{serial}:{}", target.as_str())
}

fn map_appdata_error(err: AppDataError) -> RotateError {
    match err {
        AppDataError::CreateDir { source, .. }
        | AppDataError::SetPermissions { source, .. }
        | AppDataError::Write { source, .. }
        | AppDataError::Rename { source, .. } => RotateError::Io(source),
        AppDataError::NoDataDir => RotateError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "No safe application data directory is available",
        )),
        AppDataError::Serialize(e) => {
            RotateError::StateCorrupt(format!("Failed to serialize app data: {e}"))
        }
        other => RotateError::Keyring(other.to_string()),
    }
}

fn lock_appdata<'a>(
    store: &'a Mutex<AppData>,
) -> Result<std::sync::MutexGuard<'a, AppData>, RotateError> {
    store
        .lock()
        .map_err(|_| RotateError::Keyring("Secret store mutex poisoned".into()))
}

fn read_optional_appdata_secret(
    store: &Mutex<AppData>,
    key: &str,
) -> Result<Option<Zeroizing<String>>, RotateError> {
    let mut guard = lock_appdata(store)?;
    if !guard.contains(key) {
        return Ok(None);
    }
    match guard.get_secret(key) {
        Ok(val) => Ok(Some(Zeroizing::new(val))),
        Err(AppDataError::NoEntry(_)) => Ok(None),
        Err(err) => Err(map_appdata_error(err)),
    }
}

/// Keyring-encrypted `SecretStore` backed by `ykman::appdata::AppData`.
pub struct AppDataSecretStore {
    current: Mutex<AppData>,
    rollback: Mutex<AppData>,
    oath_keys: Mutex<AppData>,
}

impl fmt::Debug for AppDataSecretStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppDataSecretStore").finish_non_exhaustive()
    }
}

impl AppDataSecretStore {
    /// Opens `rotate-current`, `rotate-rollback`, and read-only `oath_keys` stores.
    pub fn new() -> Result<Self, RotateError> {
        let current = AppData::new("rotate-current").map_err(map_appdata_error)?;
        let rollback = AppData::new("rotate-rollback").map_err(map_appdata_error)?;
        let oath_keys = AppData::new("oath_keys").map_err(map_appdata_error)?;
        Ok(Self {
            current: Mutex::new(current),
            rollback: Mutex::new(rollback),
            oath_keys: Mutex::new(oath_keys),
        })
    }
}

impl SecretStore for AppDataSecretStore {
    fn ensure_unlocked(&mut self) -> Result<(), RotateError> {
        lock_appdata(&self.current)?
            .ensure_unlocked()
            .map_err(map_appdata_error)?;
        lock_appdata(&self.rollback)?
            .ensure_unlocked()
            .map_err(map_appdata_error)?;
        Ok(())
    }

    fn get_current(
        &self,
        serial: u32,
        target: SecretTarget,
    ) -> Result<Option<Zeroizing<String>>, RotateError> {
        let key = current_key(serial, target);
        read_optional_appdata_secret(&self.current, &key)
    }

    fn set_current(
        &mut self,
        serial: u32,
        target: SecretTarget,
        secret: &Zeroizing<String>,
    ) -> Result<(), RotateError> {
        let key = current_key(serial, target);
        let mut guard = lock_appdata(&self.current)?;
        guard
            .put_secret(&key, secret.as_str())
            .map_err(map_appdata_error)
    }

    fn get_rollback(&self, rotation_id: &str) -> Result<Option<Zeroizing<String>>, RotateError> {
        read_optional_appdata_secret(&self.rollback, rotation_id)
    }

    fn set_rollback(
        &mut self,
        rotation_id: &str,
        secret: &Zeroizing<String>,
    ) -> Result<(), RotateError> {
        let mut guard = lock_appdata(&self.rollback)?;
        guard
            .put_secret(rotation_id, secret.as_str())
            .map_err(map_appdata_error)
    }

    fn delete_rollback(&mut self, rotation_id: &str) -> Result<(), RotateError> {
        let mut guard = lock_appdata(&self.rollback)?;
        if guard.contains(rotation_id) {
            guard.remove(rotation_id).map_err(map_appdata_error)?;
        }
        Ok(())
    }

    fn get_oath_fallback(&self, device_id: &str) -> Result<Option<Zeroizing<String>>, RotateError> {
        // Strictly read-only access to the existing `oath_keys` AppData store.
        // `oath_keys` stores raw 16-byte `OathAccessKey` values as hex strings, so tag them
        // with `OATH_RAW_KEY_PREFIX` without modifying the underlying store.
        let value = read_optional_appdata_secret(&self.oath_keys, device_id)?;
        Ok(value.map(|hex_key| {
            if hex_key.starts_with(OATH_RAW_KEY_PREFIX) {
                hex_key
            } else {
                Zeroizing::new(format!("{OATH_RAW_KEY_PREFIX}{}", hex_key.as_str()))
            }
        }))
    }
}

/// In-memory `SecretStore` implementation for deterministic unit tests.
#[derive(Default)]
pub struct InMemorySecretStore {
    current: BTreeMap<String, Zeroizing<String>>,
    rollback: BTreeMap<String, Zeroizing<String>>,
    oath_fallback: BTreeMap<String, Zeroizing<String>>,
}

impl fmt::Debug for InMemorySecretStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemorySecretStore")
            .field("current_count", &self.current.len())
            .field("rollback_count", &self.rollback.len())
            .field("oath_fallback_count", &self.oath_fallback.len())
            .finish()
    }
}

impl InMemorySecretStore {
    /// Creates an empty in-memory secret store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Populates a read-only OATH fallback entry for testing.
    pub fn insert_oath_fallback(&mut self, device_id: &str, secret: &Zeroizing<String>) {
        self.oath_fallback
            .insert(device_id.to_string(), secret.clone());
    }
}

impl SecretStore for InMemorySecretStore {
    fn get_current(
        &self,
        serial: u32,
        target: SecretTarget,
    ) -> Result<Option<Zeroizing<String>>, RotateError> {
        Ok(self.current.get(&current_key(serial, target)).cloned())
    }

    fn set_current(
        &mut self,
        serial: u32,
        target: SecretTarget,
        secret: &Zeroizing<String>,
    ) -> Result<(), RotateError> {
        self.current
            .insert(current_key(serial, target), secret.clone());
        Ok(())
    }

    fn get_rollback(&self, rotation_id: &str) -> Result<Option<Zeroizing<String>>, RotateError> {
        Ok(self.rollback.get(rotation_id).cloned())
    }

    fn set_rollback(
        &mut self,
        rotation_id: &str,
        secret: &Zeroizing<String>,
    ) -> Result<(), RotateError> {
        self.rollback
            .insert(rotation_id.to_string(), secret.clone());
        Ok(())
    }

    fn delete_rollback(&mut self, rotation_id: &str) -> Result<(), RotateError> {
        self.rollback.remove(rotation_id);
        Ok(())
    }

    fn get_oath_fallback(&self, device_id: &str) -> Result<Option<Zeroizing<String>>, RotateError> {
        Ok(self.oath_fallback.get(device_id).cloned())
    }
}

/// Returns the default path to `rotate-state.json` under `<dirs::data_dir()>/ykman/`.
pub fn state_path() -> Result<PathBuf, RotateError> {
    dirs::data_dir()
        .map(|p| p.join("ykman").join("rotate-state.json"))
        .ok_or_else(|| {
            RotateError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "No safe application data directory is available",
            ))
        })
}

/// Loads `RotateState` from `path`, returning an empty default state if the file does not exist.
pub fn load_state(path: &Path) -> Result<RotateState, RotateError> {
    match fs::read_to_string(path) {
        Ok(contents) => serde_json::from_str(&contents).map_err(|err| {
            RotateError::StateCorrupt(format!(
                "Failed to parse rotation state at {}: {err}",
                path.display()
            ))
        }),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(RotateState::default()),
        Err(err) => Err(RotateError::Io(err)),
    }
}

/// Atomically writes `state` to `path` via a same-directory temp file with `0o600` permissions on POSIX.
pub fn save_state_atomic(path: &Path, state: &RotateState) -> Result<(), RotateError> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(dir)?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("rotate-state.json");
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = dir.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

    let json = serde_json::to_string_pretty(state)
        .map_err(|err| RotateError::StateCorrupt(format!("Failed to serialize state: {err}")))?;

    let write_res = (|| -> Result<(), std::io::Error> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(json.as_bytes())?;
        file.sync_all()?;
        drop(file);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
        }
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(RotateError::Io(err));
    }
    Ok(())
}

/// Returns `true` if `state` contains an uncommitted (`Pending` or `PendingCsr`) rotation for `(serial, target, slot)`.
pub fn has_uncommitted_rotation(
    state: &RotateState,
    serial: u32,
    target: &str,
    slot: Option<PivSlot>,
) -> bool {
    state.rotations.iter().any(|r| {
        matches!(
            r.status,
            RotationStatus::Pending | RotationStatus::PendingCsr
        ) && r.serial == serial
            && r.target == target
            && r.slot == slot
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_snapshot(serial: u32) -> DeviceSnapshot {
        DeviceSnapshot {
            serial,
            firmware: (5, 7, 1),
            usb_enabled: vec!["PIV".into(), "FIDO2".into()],
            nfc_enabled: vec!["PIV".into()],
            piv_certs: vec![],
            oath_accounts: vec!["GitHub:alice".into()],
            fido_pin_set: true,
        }
    }

    fn sample_rotation(
        id: &str,
        serial: u32,
        target: &str,
        slot: Option<PivSlot>,
        status: RotationStatus,
    ) -> RotationRecord {
        RotationRecord {
            id: id.into(),
            created_at: "2026-12-22T00:00:00Z".into(),
            updated_at: "2026-12-22T00:00:00Z".into(),
            serial,
            target: target.into(),
            slot,
            status,
            rollbackable: true,
            retired_slot: None,
            csr_path: None,
            previous_active_serial: None,
            mirrored_usb_prev: None,
            mirrored_nfc_prev: None,
        }
    }

    #[test]
    fn test_load_state_missing_returns_default() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rotate-state.json");
        let state = load_state(&path).unwrap();
        assert!(state.devices.is_empty());
        assert!(state.rotations.is_empty());
        assert_eq!(state.policy.cert_warn_days, 30);
        assert_eq!(state.policy.pin_max_age_days, None);
    }

    #[test]
    fn test_load_state_corrupt_json_returns_state_corrupt_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rotate-state.json");
        std::fs::write(&path, "{not valid json").unwrap();

        let err = load_state(&path).unwrap_err();
        assert!(matches!(err, RotateError::StateCorrupt(_)));
        assert_eq!(err.exit_code(), 1);
    }

    #[test]
    fn test_save_and_load_state_atomic_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("rotate-state.json");

        let state = RotateState {
            devices: vec![DeviceRecord {
                serial: 12345678,
                label: Some("primary".into()),
                role: DeviceRole::Active,
                last_seen_at: "2026-12-22T12:00:00Z".into(),
                snapshot: sample_snapshot(12345678),
            }],
            rotations: vec![sample_rotation(
                "rot-1",
                12345678,
                "piv-pin",
                None,
                RotationStatus::Pending,
            )],
            policy: PolicyConfig {
                cert_warn_days: 45,
                pin_max_age_days: Some(180),
            },
        };

        save_state_atomic(&path, &state).unwrap();
        let loaded = load_state(&path).unwrap();
        assert_eq!(loaded, state);

        // Overwrite existing state file atomically.
        let mut updated = state;
        updated.policy.cert_warn_days = 14;
        save_state_atomic(&path, &updated).unwrap();
        let reloaded = load_state(&path).unwrap();
        assert_eq!(reloaded, updated);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn test_in_memory_secret_store_current_rollback_and_oath_fallback() {
        let mut store = InMemorySecretStore::new();
        let serial = 87654321;

        assert!(
            store
                .get_current(serial, SecretTarget::PivPin)
                .unwrap()
                .is_none()
        );
        let pin = Zeroizing::new("654321".to_string());
        store
            .set_current(serial, SecretTarget::PivPin, &pin)
            .unwrap();
        assert_eq!(
            store
                .get_current(serial, SecretTarget::PivPin)
                .unwrap()
                .as_deref()
                .map(String::as_str),
            Some("654321")
        );

        assert!(store.get_rollback("rot-1").unwrap().is_none());
        let old_pin = Zeroizing::new("123456".to_string());
        store.set_rollback("rot-1", &old_pin).unwrap();
        assert_eq!(
            store
                .get_rollback("rot-1")
                .unwrap()
                .as_deref()
                .map(String::as_str),
            Some("123456")
        );

        store.delete_rollback("rot-1").unwrap();
        assert!(store.get_rollback("rot-1").unwrap().is_none());

        assert!(store.get_oath_fallback("dev-1").unwrap().is_none());
        let oath_key = Zeroizing::new("deadbeef".to_string());
        store.insert_oath_fallback("dev-1", &oath_key);
        assert_eq!(
            store
                .get_oath_fallback("dev-1")
                .unwrap()
                .as_deref()
                .map(String::as_str),
            Some("deadbeef")
        );
    }

    #[test]
    fn test_has_uncommitted_rotation_blocks_pending_and_pending_csr_only() {
        let state = RotateState {
            devices: vec![],
            rotations: vec![
                sample_rotation("r1", 111, "piv-pin", None, RotationStatus::Committed),
                sample_rotation("r2", 111, "piv-puk", None, RotationStatus::RolledBack),
                sample_rotation("r3", 111, "fido-pin", None, RotationStatus::Pending),
                sample_rotation(
                    "r4",
                    111,
                    "piv-cert",
                    Some(PivSlot::Auth9a),
                    RotationStatus::PendingCsr,
                ),
            ],
            policy: PolicyConfig::default(),
        };

        assert!(!has_uncommitted_rotation(&state, 111, "piv-pin", None));
        assert!(!has_uncommitted_rotation(&state, 111, "piv-puk", None));
        assert!(has_uncommitted_rotation(&state, 111, "fido-pin", None));
        assert!(!has_uncommitted_rotation(&state, 222, "fido-pin", None));
        assert!(has_uncommitted_rotation(
            &state,
            111,
            "piv-cert",
            Some(PivSlot::Auth9a)
        ));
        assert!(!has_uncommitted_rotation(
            &state,
            111,
            "piv-cert",
            Some(PivSlot::Sig9c)
        ));
    }

    #[test]
    fn test_state_path_ends_with_ykman_rotate_state_json() {
        if let Ok(path) = state_path() {
            assert!(path.ends_with(Path::new("ykman").join("rotate-state.json")));
        }
    }
}
