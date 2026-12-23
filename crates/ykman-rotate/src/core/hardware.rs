//! Hardware abstraction trait, snapshot/metadata value types, and mock implementation.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::RotateError;

/// Credential target supported by secret rotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SecretTarget {
    PivPin,
    PivPuk,
    PivMgmtKey,
    FidoPin,
    OathPassword,
}

impl SecretTarget {
    /// Returns the canonical kebab-case identifier for this target.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PivPin => "piv-pin",
            Self::PivPuk => "piv-puk",
            Self::PivMgmtKey => "piv-mgmt-key",
            Self::FidoPin => "fido-pin",
            Self::OathPassword => "oath-password",
        }
    }
}

impl fmt::Display for SecretTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SecretTarget {
    type Err = RotateError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "piv-pin" => Ok(Self::PivPin),
            "piv-puk" => Ok(Self::PivPuk),
            "piv-mgmt-key" => Ok(Self::PivMgmtKey),
            "fido-pin" => Ok(Self::FidoPin),
            "oath-password" => Ok(Self::OathPassword),
            _ => Err(RotateError::Usage(format!("Unknown secret target: {s}"))),
        }
    }
}

/// Active PIV certificate/key slot supported by certificate rotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PivSlot {
    Auth9a,
    Sig9c,
    KeyMgmt9d,
    CardAuth9e,
}

impl PivSlot {
    /// Returns the PIV slot APDU byte identifier (`0x9A`, `0x9C`, `0x9D`, `0x9E`).
    pub fn slot_id(self) -> u8 {
        match self {
            Self::Auth9a => 0x9A,
            Self::Sig9c => 0x9C,
            Self::KeyMgmt9d => 0x9D,
            Self::CardAuth9e => 0x9E,
        }
    }

    /// Returns the short canonical slot name (`"9a"`, `"9c"`, `"9d"`, `"9e"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auth9a => "9a",
            Self::Sig9c => "9c",
            Self::KeyMgmt9d => "9d",
            Self::CardAuth9e => "9e",
        }
    }
}

impl fmt::Display for PivSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PivSlot {
    type Err = RotateError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "9a" | "auth9a" | "authentication" => Ok(Self::Auth9a),
            "9c" | "sig9c" | "signature" => Ok(Self::Sig9c),
            "9d" | "keymgmt9d" | "key-management" => Ok(Self::KeyMgmt9d),
            "9e" | "cardauth9e" | "card-auth" => Ok(Self::CardAuth9e),
            _ => Err(RotateError::Usage(format!("Unknown PIV slot: {s}"))),
        }
    }
}

/// PIV management key algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MgmtKeyType {
    Tdes,
    Aes128,
    Aes192,
    Aes256,
}

impl MgmtKeyType {
    /// Returns the key length in raw bytes.
    pub fn key_len(self) -> usize {
        match self {
            Self::Tdes => 24,
            Self::Aes128 => 16,
            Self::Aes192 => 24,
            Self::Aes256 => 32,
        }
    }

    /// Returns the key length in hex characters.
    pub fn hex_len(self) -> usize {
        self.key_len() * 2
    }

    /// Returns the canonical algorithm name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tdes => "tdes",
            Self::Aes128 => "aes128",
            Self::Aes192 => "aes192",
            Self::Aes256 => "aes256",
        }
    }
}

impl fmt::Display for MgmtKeyType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for MgmtKeyType {
    type Err = RotateError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "tdes" | "3des" => Ok(Self::Tdes),
            "aes128" | "aes-128" => Ok(Self::Aes128),
            "aes192" | "aes-192" => Ok(Self::Aes192),
            "aes256" | "aes-256" => Ok(Self::Aes256),
            _ => Err(RotateError::Usage(format!(
                "Unknown management key type: {s}"
            ))),
        }
    }
}

/// Asymmetric algorithm for PIV key generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CertAlgorithm {
    EccP256,
    EccP384,
    Rsa2048,
    Rsa3072,
    Rsa4096,
    Ed25519,
}

impl CertAlgorithm {
    /// Returns the canonical algorithm name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EccP256 => "eccp256",
            Self::EccP384 => "eccp384",
            Self::Rsa2048 => "rsa2048",
            Self::Rsa3072 => "rsa3072",
            Self::Rsa4096 => "rsa4096",
            Self::Ed25519 => "ed25519",
        }
    }
}

impl fmt::Display for CertAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CertAlgorithm {
    type Err = RotateError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "eccp256" | "p256" | "ecdsa-p256" => Ok(Self::EccP256),
            "eccp384" | "p384" | "ecdsa-p384" => Ok(Self::EccP384),
            "rsa2048" => Ok(Self::Rsa2048),
            "rsa3072" => Ok(Self::Rsa3072),
            "rsa4096" => Ok(Self::Rsa4096),
            "ed25519" => Ok(Self::Ed25519),
            _ => Err(RotateError::Usage(format!(
                "Unknown certificate algorithm: {s}"
            ))),
        }
    }
}

/// Parameters for generating or importing a PIV slot key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PivKeySpec {
    pub algorithm: CertAlgorithm,
    pub touch_policy: Option<String>,
    pub pin_policy: Option<String>,
}

/// Summary of an installed PIV certificate (non-secret metadata).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertSummary {
    pub slot: PivSlot,
    pub subject: String,
    pub not_after_rfc3339: String,
    pub algorithm: CertAlgorithm,
}

/// Non-secret capability and state snapshot of a YubiKey.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceSnapshot {
    pub serial: u32,
    pub firmware: (u8, u8, u8),
    pub usb_enabled: Vec<String>,
    pub nfc_enabled: Vec<String>,
    pub piv_certs: Vec<CertSummary>,
    pub oath_accounts: Vec<String>,
    pub fido_pin_set: bool,
}

/// Non-secret metadata about the PIV management key configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PivMgmtKeyInfo {
    pub key_type: MgmtKeyType,
    pub touch_required: bool,
    pub pin_protected: bool,
}

/// Prefix marking a raw hex-encoded 16-byte `OathAccessKey` from the legacy `oath_keys` store.
pub const OATH_RAW_KEY_PREFIX: &str = "oath-raw-key:";

/// Hardware operations boundary isolating core rotation logic from physical USB/NFC I/O.
pub trait HardwareOps {
    /// Lists serial numbers of currently connected YubiKeys.
    fn list_connected_serials(&mut self) -> Result<Vec<u32>, RotateError>;

    /// Reads a non-secret snapshot of the device's capabilities, certs, and OATH accounts.
    fn snapshot(&mut self, serial: u32) -> Result<DeviceSnapshot, RotateError>;

    // --- PIV ---

    /// Returns remaining PIV PIN verification retries.
    fn piv_pin_retries(&mut self, serial: u32) -> Result<u32, RotateError>;

    /// Returns remaining PIV PUK verification retries.
    fn piv_puk_retries(&mut self, serial: u32) -> Result<u32, RotateError>;

    /// Returns PIV management key algorithm, touch policy, and PIN-protection status.
    fn piv_mgmt_key_info(&mut self, serial: u32) -> Result<PivMgmtKeyInfo, RotateError>;

    /// Changes the PIV PIN using the current PIN.
    fn piv_change_pin(
        &mut self,
        serial: u32,
        old_pin: &Zeroizing<String>,
        new_pin: &Zeroizing<String>,
    ) -> Result<(), RotateError>;

    /// Changes the PIV PUK using the current PUK.
    fn piv_change_puk(
        &mut self,
        serial: u32,
        old_puk: &Zeroizing<String>,
        new_puk: &Zeroizing<String>,
    ) -> Result<(), RotateError>;

    /// Sets a new PIV management key, authenticating via raw management key or PIV PIN (for PIN-protected keys).
    fn piv_set_mgmt_key(
        &mut self,
        serial: u32,
        auth_mgmt_key: Option<&Zeroizing<String>>,
        auth_pin: Option<&Zeroizing<String>>,
        new_key: &Zeroizing<String>,
        key_type: MgmtKeyType,
        touch_required: bool,
        store_pin_protected: bool,
    ) -> Result<(), RotateError>;

    /// Exports the PEM certificate stored in `slot`, or `None` if the slot is empty.
    fn piv_export_cert_pem(
        &mut self,
        serial: u32,
        slot: PivSlot,
    ) -> Result<Option<String>, RotateError>;

    /// Lists occupied retired PIV key slots in `0x82..=0x95`.
    fn piv_occupied_retired_slots(&mut self, serial: u32) -> Result<Vec<u8>, RotateError>;

    /// Moves a private key between PIV slots (requires firmware >= 5.7.0).
    fn piv_move_key(
        &mut self,
        serial: u32,
        from_slot: u8,
        to_slot: u8,
        mgmt_key: Option<&Zeroizing<String>>,
        pin: Option<&Zeroizing<String>>,
    ) -> Result<(), RotateError>;

    /// Deletes a private key from a PIV slot (requires firmware >= 5.7.0).
    fn piv_delete_key(
        &mut self,
        serial: u32,
        slot: u8,
        mgmt_key: Option<&Zeroizing<String>>,
        pin: Option<&Zeroizing<String>>,
    ) -> Result<(), RotateError>;

    /// Generates a new asymmetric key pair in `slot`.
    fn piv_generate_key(
        &mut self,
        serial: u32,
        slot: PivSlot,
        spec: &PivKeySpec,
        mgmt_key: Option<&Zeroizing<String>>,
        pin: Option<&Zeroizing<String>>,
    ) -> Result<(), RotateError>;

    /// Generates and stores a self-signed X.509 certificate for the key in `slot`, returning its PEM.
    fn piv_generate_self_signed_cert(
        &mut self,
        serial: u32,
        slot: PivSlot,
        subject: &str,
        valid_days: u32,
        mgmt_key: Option<&Zeroizing<String>>,
        pin: Option<&Zeroizing<String>>,
        now_rfc3339: &str,
    ) -> Result<String, RotateError>;

    /// Generates a PKCS#10 CSR signed by the key in `slot`, returning its PEM.
    fn piv_generate_csr(
        &mut self,
        serial: u32,
        slot: PivSlot,
        subject: &str,
        mgmt_key: Option<&Zeroizing<String>>,
        pin: Option<&Zeroizing<String>>,
    ) -> Result<String, RotateError>;

    /// Writes a PEM-encoded X.509 certificate into `slot`.
    fn piv_put_cert_pem(
        &mut self,
        serial: u32,
        slot: PivSlot,
        cert_pem: &str,
        mgmt_key: Option<&Zeroizing<String>>,
        pin: Option<&Zeroizing<String>>,
    ) -> Result<(), RotateError>;

    /// Validates an import bundle (PEM or PKCS#12) before mutating hardware state.
    fn piv_validate_import(
        &self,
        data: &[u8],
        _file_password: Option<&Zeroizing<String>>,
        _spec: Option<&PivKeySpec>,
    ) -> Result<(), RotateError> {
        if data.is_empty() {
            return Err(RotateError::Usage("Empty key/certificate import data".into()));
        }
        Ok(())
    }

    /// Imports a private key and certificate from PEM or PKCS#12 bytes into `slot`.
    fn piv_import_key_and_cert(
        &mut self,
        serial: u32,
        slot: PivSlot,
        data: &[u8],
        file_password: Option<&Zeroizing<String>>,
        spec: Option<&PivKeySpec>,
        mgmt_key: Option<&Zeroizing<String>>,
        pin: Option<&Zeroizing<String>>,
    ) -> Result<(), RotateError>;

    // --- FIDO2 ---

    /// Returns remaining FIDO2 PIN verification retries.
    fn fido_pin_retries(&mut self, serial: u32) -> Result<u32, RotateError>;

    /// Sets an initial FIDO2 PIN when none is currently configured.
    fn fido_set_pin(&mut self, serial: u32, new_pin: &Zeroizing<String>) -> Result<(), RotateError>;

    /// Changes an existing FIDO2 PIN.
    fn fido_change_pin(
        &mut self,
        serial: u32,
        old_pin: &Zeroizing<String>,
        new_pin: &Zeroizing<String>,
    ) -> Result<(), RotateError>;

    // --- OATH ---

    /// Returns the OATH application device ID used as the lookup key in the legacy `oath_keys` store.
    fn oath_device_id(&mut self, serial: u32) -> Result<String, RotateError>;

    /// Returns whether the OATH application has a password configured.
    fn oath_has_key(&mut self, serial: u32) -> Result<bool, RotateError>;

    /// Validates an OATH password without modifying state.
    fn oath_validate_key(
        &mut self,
        serial: u32,
        password: &Zeroizing<String>,
    ) -> Result<bool, RotateError>;

    /// Sets or changes the OATH password.
    fn oath_set_key(
        &mut self,
        serial: u32,
        current_password: Option<&Zeroizing<String>>,
        new_password: &Zeroizing<String>,
    ) -> Result<(), RotateError>;

    /// Removes the OATH password.
    fn oath_unset_key(
        &mut self,
        serial: u32,
        current_password: &Zeroizing<String>,
    ) -> Result<(), RotateError>;

    /// Lists OATH credential names stored on the device.
    fn oath_list_accounts(
        &mut self,
        serial: u32,
        password: Option<&Zeroizing<String>>,
    ) -> Result<Vec<String>, RotateError>;

    // --- Management ---

    /// Configures enabled USB and NFC applications on the device.
    fn mgmt_set_enabled_apps(
        &mut self,
        serial: u32,
        usb_enabled: &[String],
        nfc_enabled: &[String],
    ) -> Result<(), RotateError>;
}

#[cfg(any(test, feature = "test-util"))]
mod mock {
    use std::collections::{BTreeMap, BTreeSet};

    use jiff::{SignedDuration, Timestamp};

    use super::*;

    /// In-memory mock YubiKey state used by `MockHardwareOps`.
    #[derive(Debug, Clone)]
    pub struct MockDevice {
        pub serial: u32,
        pub firmware: (u8, u8, u8),
        pub usb_enabled: Vec<String>,
        pub nfc_enabled: Vec<String>,
        pub piv_pin: Zeroizing<String>,
        pub piv_puk: Zeroizing<String>,
        pub piv_pin_retries: u32,
        pub piv_puk_retries: u32,
        pub piv_mgmt_key: Zeroizing<String>,
        pub piv_mgmt_key_info: PivMgmtKeyInfo,
        pub piv_certs: BTreeMap<PivSlot, (CertSummary, String)>,
        pub piv_keys: BTreeSet<u8>,
        pub piv_key_algorithms: BTreeMap<PivSlot, CertAlgorithm>,
        pub fido_pin: Option<Zeroizing<String>>,
        pub fido_pin_retries: u32,
        pub oath_device_id: String,
        pub oath_password: Option<Zeroizing<String>>,
        pub oath_accounts: Vec<String>,
    }

    impl MockDevice {
        /// Creates a pre-populated mock YubiKey with default credentials (`123456`, `12345678`, TDES default key).
        pub fn new(serial: u32, firmware: (u8, u8, u8)) -> Self {
            Self {
                serial,
                firmware,
                usb_enabled: vec!["PIV".into(), "FIDO2".into(), "OATH".into()],
                nfc_enabled: vec!["PIV".into(), "FIDO2".into(), "OATH".into()],
                piv_pin: Zeroizing::new("123456".into()),
                piv_puk: Zeroizing::new("12345678".into()),
                piv_pin_retries: 3,
                piv_puk_retries: 3,
                piv_mgmt_key: Zeroizing::new(
                    "010203040506070801020304050607080102030405060708".into(),
                ),
                piv_mgmt_key_info: PivMgmtKeyInfo {
                    key_type: MgmtKeyType::Tdes,
                    touch_required: false,
                    pin_protected: false,
                },
                piv_certs: BTreeMap::new(),
                piv_keys: BTreeSet::new(),
                piv_key_algorithms: BTreeMap::new(),
                fido_pin: None,
                fido_pin_retries: 8,
                oath_device_id: format!("oath-{serial}"),
                oath_password: None,
                oath_accounts: Vec::new(),
            }
        }
    }

    /// Deterministic in-memory `HardwareOps` implementation for unit tests.
    #[derive(Debug, Default)]
    pub struct MockHardwareOps {
        devices: BTreeMap<u32, MockDevice>,
    }

    impl MockHardwareOps {
        /// Creates an empty `MockHardwareOps` registry.
        pub fn new() -> Self {
            Self::default()
        }

        /// Inserts or replaces a mock device.
        pub fn insert_device(&mut self, device: MockDevice) {
            self.devices.insert(device.serial, device);
        }

        /// Returns a reference to a mock device by serial.
        pub fn device(&self, serial: u32) -> Option<&MockDevice> {
            self.devices.get(&serial)
        }

        /// Returns a mutable reference to a mock device by serial.
        pub fn device_mut(&mut self, serial: u32) -> Option<&mut MockDevice> {
            self.devices.get_mut(&serial)
        }

        fn get_device(&self, serial: u32) -> Result<&MockDevice, RotateError> {
            self.devices
                .get(&serial)
                .ok_or_else(|| RotateError::Hardware(format!("Device {serial} not connected")))
        }

        fn get_device_mut(&mut self, serial: u32) -> Result<&mut MockDevice, RotateError> {
            self.devices
                .get_mut(&serial)
                .ok_or_else(|| RotateError::Hardware(format!("Device {serial} not connected")))
        }

        fn verify_piv_auth(
            &mut self,
            serial: u32,
            mgmt_key: Option<&Zeroizing<String>>,
            pin: Option<&Zeroizing<String>>,
        ) -> Result<(), RotateError> {
            let dev = self.get_device_mut(serial)?;
            if dev.piv_mgmt_key_info.pin_protected
                && let Some(p) = pin
            {
                if dev.piv_pin_retries == 0 {
                    return Err(RotateError::Hardware("PIV PIN is blocked".into()));
                }
                if p.as_str() != dev.piv_pin.as_str() {
                    dev.piv_pin_retries -= 1;
                    return Err(RotateError::Hardware("Invalid PIV PIN".into()));
                }
                return Ok(());
            }
            if let Some(k) = mgmt_key {
                if k.eq_ignore_ascii_case(&dev.piv_mgmt_key) {
                    return Ok(());
                }
                return Err(RotateError::Hardware("Invalid PIV management key".into()));
            }
            Err(RotateError::Hardware(
                "PIV management key authentication required".into(),
            ))
        }
    }

    impl HardwareOps for MockHardwareOps {
        fn list_connected_serials(&mut self) -> Result<Vec<u32>, RotateError> {
            Ok(self.devices.keys().copied().collect())
        }

        fn snapshot(&mut self, serial: u32) -> Result<DeviceSnapshot, RotateError> {
            let dev = self.get_device(serial)?;
            Ok(DeviceSnapshot {
                serial: dev.serial,
                firmware: dev.firmware,
                usb_enabled: dev.usb_enabled.clone(),
                nfc_enabled: dev.nfc_enabled.clone(),
                piv_certs: dev
                    .piv_certs
                    .values()
                    .map(|(summary, _)| summary.clone())
                    .collect(),
                oath_accounts: dev.oath_accounts.clone(),
                fido_pin_set: dev.fido_pin.is_some(),
            })
        }

        fn piv_pin_retries(&mut self, serial: u32) -> Result<u32, RotateError> {
            Ok(self.get_device(serial)?.piv_pin_retries)
        }

        fn piv_puk_retries(&mut self, serial: u32) -> Result<u32, RotateError> {
            Ok(self.get_device(serial)?.piv_puk_retries)
        }

        fn piv_mgmt_key_info(&mut self, serial: u32) -> Result<PivMgmtKeyInfo, RotateError> {
            Ok(self.get_device(serial)?.piv_mgmt_key_info)
        }

        fn piv_change_pin(
            &mut self,
            serial: u32,
            old_pin: &Zeroizing<String>,
            new_pin: &Zeroizing<String>,
        ) -> Result<(), RotateError> {
            if !(6..=8).contains(&new_pin.len()) {
                return Err(RotateError::Usage(
                    "PIV PIN must be between 6 and 8 characters".into(),
                ));
            }
            let dev = self.get_device_mut(serial)?;
            if dev.piv_pin_retries == 0 {
                return Err(RotateError::Hardware("PIV PIN is blocked".into()));
            }
            if dev.piv_pin.as_str() != old_pin.as_str() {
                dev.piv_pin_retries -= 1;
                return Err(RotateError::Hardware("Invalid PIV PIN".into()));
            }
            dev.piv_pin = new_pin.clone();
            dev.piv_pin_retries = 3;
            Ok(())
        }

        fn piv_change_puk(
            &mut self,
            serial: u32,
            old_puk: &Zeroizing<String>,
            new_puk: &Zeroizing<String>,
        ) -> Result<(), RotateError> {
            if !(6..=8).contains(&new_puk.len()) {
                return Err(RotateError::Usage(
                    "PIV PUK must be between 6 and 8 characters".into(),
                ));
            }
            let dev = self.get_device_mut(serial)?;
            if dev.piv_puk_retries == 0 {
                return Err(RotateError::Hardware("PIV PUK is blocked".into()));
            }
            if dev.piv_puk.as_str() != old_puk.as_str() {
                dev.piv_puk_retries -= 1;
                return Err(RotateError::Hardware("Invalid PIV PUK".into()));
            }
            dev.piv_puk = new_puk.clone();
            dev.piv_puk_retries = 3;
            Ok(())
        }

        fn piv_set_mgmt_key(
            &mut self,
            serial: u32,
            auth_mgmt_key: Option<&Zeroizing<String>>,
            auth_pin: Option<&Zeroizing<String>>,
            new_key: &Zeroizing<String>,
            key_type: MgmtKeyType,
            touch_required: bool,
            store_pin_protected: bool,
        ) -> Result<(), RotateError> {
            if new_key.len() != key_type.hex_len() || !new_key.chars().all(|c| c.is_ascii_hexdigit())
            {
                return Err(RotateError::Usage(format!(
                    "Management key for {key_type} must be {} hex characters",
                    key_type.hex_len()
                )));
            }
            self.verify_piv_auth(serial, auth_mgmt_key, auth_pin)?;
            let dev = self.get_device_mut(serial)?;
            if store_pin_protected {
                let pin = auth_pin.ok_or_else(|| {
                    RotateError::MissingInput(
                        "PIV PIN required to store PIN-protected management key".into(),
                    )
                })?;
                if dev.piv_pin_retries == 0 {
                    return Err(RotateError::Hardware("PIV PIN is blocked".into()));
                }
                if pin.as_str() != dev.piv_pin.as_str() {
                    dev.piv_pin_retries -= 1;
                    return Err(RotateError::Hardware("Invalid PIV PIN".into()));
                }
            }
            dev.piv_mgmt_key = Zeroizing::new(new_key.to_ascii_lowercase());
            dev.piv_mgmt_key_info = PivMgmtKeyInfo {
                key_type,
                touch_required,
                pin_protected: store_pin_protected,
            };
            Ok(())
        }

        fn piv_export_cert_pem(
            &mut self,
            serial: u32,
            slot: PivSlot,
        ) -> Result<Option<String>, RotateError> {
            Ok(self
                .get_device(serial)?
                .piv_certs
                .get(&slot)
                .map(|(_, pem)| pem.clone()))
        }

        fn piv_occupied_retired_slots(&mut self, serial: u32) -> Result<Vec<u8>, RotateError> {
            Ok(self
                .get_device(serial)?
                .piv_keys
                .iter()
                .copied()
                .filter(|id| (0x82..=0x95).contains(id))
                .collect())
        }

        fn piv_move_key(
            &mut self,
            serial: u32,
            from_slot: u8,
            to_slot: u8,
            mgmt_key: Option<&Zeroizing<String>>,
            pin: Option<&Zeroizing<String>>,
        ) -> Result<(), RotateError> {
            if self.get_device(serial)?.firmware < (5, 7, 0) {
                return Err(RotateError::Hardware(
                    "move_key requires YubiKey firmware >= 5.7.0".into(),
                ));
            }
            self.verify_piv_auth(serial, mgmt_key, pin)?;
            let dev = self.get_device_mut(serial)?;
            if !dev.piv_keys.contains(&from_slot) {
                return Err(RotateError::Hardware(format!(
                    "No private key present in slot 0x{from_slot:02X}"
                )));
            }
            if dev.piv_keys.contains(&to_slot) {
                return Err(RotateError::Hardware(format!(
                    "Destination slot 0x{to_slot:02X} already contains a private key"
                )));
            }
            dev.piv_keys.remove(&from_slot);
            dev.piv_keys.insert(to_slot);
            Ok(())
        }

        fn piv_delete_key(
            &mut self,
            serial: u32,
            slot: u8,
            mgmt_key: Option<&Zeroizing<String>>,
            pin: Option<&Zeroizing<String>>,
        ) -> Result<(), RotateError> {
            if self.get_device(serial)?.firmware < (5, 7, 0) {
                return Err(RotateError::Hardware(
                    "delete_key requires YubiKey firmware >= 5.7.0".into(),
                ));
            }
            self.verify_piv_auth(serial, mgmt_key, pin)?;
            let dev = self.get_device_mut(serial)?;
            dev.piv_keys.remove(&slot);
            Ok(())
        }

        fn piv_generate_key(
            &mut self,
            serial: u32,
            slot: PivSlot,
            spec: &PivKeySpec,
            mgmt_key: Option<&Zeroizing<String>>,
            pin: Option<&Zeroizing<String>>,
        ) -> Result<(), RotateError> {
            self.verify_piv_auth(serial, mgmt_key, pin)?;
            let dev = self.get_device_mut(serial)?;
            dev.piv_keys.insert(slot.slot_id());
            dev.piv_key_algorithms.insert(slot, spec.algorithm);
            Ok(())
        }

        fn piv_generate_self_signed_cert(
            &mut self,
            serial: u32,
            slot: PivSlot,
            subject: &str,
            valid_days: u32,
            mgmt_key: Option<&Zeroizing<String>>,
            pin: Option<&Zeroizing<String>>,
            now_rfc3339: &str,
        ) -> Result<String, RotateError> {
            self.verify_piv_auth(serial, mgmt_key, pin)?;
            let dev = self.get_device_mut(serial)?;
            if !dev.piv_keys.contains(&slot.slot_id()) {
                return Err(RotateError::Hardware(format!(
                    "No private key in slot {}",
                    slot.as_str()
                )));
            }
            let algorithm = dev
                .piv_key_algorithms
                .get(&slot)
                .copied()
                .unwrap_or(CertAlgorithm::EccP256);
            let now = Timestamp::from_str(now_rfc3339).map_err(|e| {
                RotateError::Usage(format!("Invalid RFC3339 timestamp '{now_rfc3339}': {e}"))
            })?;
            let not_after = now
                .checked_add(SignedDuration::from_hours(i64::from(valid_days) * 24))
                .map_err(|e| RotateError::Usage(format!("Timestamp overflow: {e}")))?
                .to_string();
            let pem = format!(
                "-----BEGIN CERTIFICATE-----\nMOCK-CERT-{serial}-{}-{subject}\n-----END CERTIFICATE-----\n",
                slot.as_str()
            );
            dev.piv_certs.insert(
                slot,
                (
                    CertSummary {
                        slot,
                        subject: subject.to_string(),
                        not_after_rfc3339: not_after,
                        algorithm,
                    },
                    pem.clone(),
                ),
            );
            Ok(pem)
        }

        fn piv_generate_csr(
            &mut self,
            serial: u32,
            slot: PivSlot,
            subject: &str,
            mgmt_key: Option<&Zeroizing<String>>,
            pin: Option<&Zeroizing<String>>,
        ) -> Result<String, RotateError> {
            self.verify_piv_auth(serial, mgmt_key, pin)?;
            let dev = self.get_device(serial)?;
            if !dev.piv_keys.contains(&slot.slot_id()) {
                return Err(RotateError::Hardware(format!(
                    "No private key in slot {}",
                    slot.as_str()
                )));
            }
            Ok(format!(
                "-----BEGIN CERTIFICATE REQUEST-----\nMOCK-CSR-{serial}-{}-{subject}\n-----END CERTIFICATE REQUEST-----\n",
                slot.as_str()
            ))
        }

        fn piv_put_cert_pem(
            &mut self,
            serial: u32,
            slot: PivSlot,
            cert_pem: &str,
            mgmt_key: Option<&Zeroizing<String>>,
            pin: Option<&Zeroizing<String>>,
        ) -> Result<(), RotateError> {
            self.verify_piv_auth(serial, mgmt_key, pin)?;
            let dev = self.get_device_mut(serial)?;
            let algorithm = dev
                .piv_key_algorithms
                .get(&slot)
                .copied()
                .unwrap_or(CertAlgorithm::EccP256);
            let existing = dev.piv_certs.get(&slot).map(|(s, _)| s.clone());
            let summary = existing.unwrap_or(CertSummary {
                slot,
                subject: "CN=Installed".into(),
                not_after_rfc3339: "2030-01-01T00:00:00Z".into(),
                algorithm,
            });
            dev.piv_certs.insert(slot, (summary, cert_pem.to_string()));
            Ok(())
        }

        fn piv_import_key_and_cert(
            &mut self,
            serial: u32,
            slot: PivSlot,
            data: &[u8],
            _file_password: Option<&Zeroizing<String>>,
            spec: Option<&PivKeySpec>,
            mgmt_key: Option<&Zeroizing<String>>,
            pin: Option<&Zeroizing<String>>,
        ) -> Result<(), RotateError> {
            if data.is_empty() {
                return Err(RotateError::Usage("Empty key/certificate import data".into()));
            }
            self.verify_piv_auth(serial, mgmt_key, pin)?;
            let dev = self.get_device_mut(serial)?;
            let algorithm = spec
                .map(|s| s.algorithm)
                .unwrap_or(CertAlgorithm::EccP256);
            dev.piv_keys.insert(slot.slot_id());
            dev.piv_key_algorithms.insert(slot, algorithm);
            let pem = String::from_utf8_lossy(data).into_owned();
            dev.piv_certs.insert(
                slot,
                (
                    CertSummary {
                        slot,
                        subject: "CN=Imported".into(),
                        not_after_rfc3339: "2030-01-01T00:00:00Z".into(),
                        algorithm,
                    },
                    pem,
                ),
            );
            Ok(())
        }

        fn fido_pin_retries(&mut self, serial: u32) -> Result<u32, RotateError> {
            Ok(self.get_device(serial)?.fido_pin_retries)
        }

        fn fido_set_pin(
            &mut self,
            serial: u32,
            new_pin: &Zeroizing<String>,
        ) -> Result<(), RotateError> {
            if new_pin.len() < 4 {
                return Err(RotateError::Usage(
                    "FIDO2 PIN must be at least 4 characters".into(),
                ));
            }
            let dev = self.get_device_mut(serial)?;
            if dev.fido_pin.is_some() {
                return Err(RotateError::Hardware("FIDO2 PIN is already set".into()));
            }
            dev.fido_pin = Some(new_pin.clone());
            dev.fido_pin_retries = 8;
            Ok(())
        }

        fn fido_change_pin(
            &mut self,
            serial: u32,
            old_pin: &Zeroizing<String>,
            new_pin: &Zeroizing<String>,
        ) -> Result<(), RotateError> {
            if new_pin.len() < 4 {
                return Err(RotateError::Usage(
                    "FIDO2 PIN must be at least 4 characters".into(),
                ));
            }
            let dev = self.get_device_mut(serial)?;
            if dev.fido_pin_retries == 0 {
                return Err(RotateError::Hardware("FIDO2 PIN is blocked".into()));
            }
            let Some(current) = &dev.fido_pin else {
                return Err(RotateError::Hardware("FIDO2 PIN is not set".into()));
            };
            if current.as_str() != old_pin.as_str() {
                dev.fido_pin_retries -= 1;
                return Err(RotateError::Hardware("Invalid FIDO2 PIN".into()));
            }
            dev.fido_pin = Some(new_pin.clone());
            dev.fido_pin_retries = 8;
            Ok(())
        }

        fn oath_device_id(&mut self, serial: u32) -> Result<String, RotateError> {
            Ok(self.get_device(serial)?.oath_device_id.clone())
        }

        fn oath_has_key(&mut self, serial: u32) -> Result<bool, RotateError> {
            Ok(self.get_device(serial)?.oath_password.is_some())
        }

        fn oath_validate_key(
            &mut self,
            serial: u32,
            password: &Zeroizing<String>,
        ) -> Result<bool, RotateError> {
            let dev = self.get_device(serial)?;
            Ok(dev
                .oath_password
                .as_ref()
                .is_some_and(|cur| cur.as_str() == password.as_str()))
        }

        fn oath_set_key(
            &mut self,
            serial: u32,
            current_password: Option<&Zeroizing<String>>,
            new_password: &Zeroizing<String>,
        ) -> Result<(), RotateError> {
            if new_password.is_empty() {
                return Err(RotateError::Usage(
                    "OATH password cannot be empty".into(),
                ));
            }
            let dev = self.get_device_mut(serial)?;
            if let Some(cur) = &dev.oath_password {
                let Some(provided) = current_password else {
                    return Err(RotateError::MissingInput(
                        "Current OATH password required".into(),
                    ));
                };
                if cur.as_str() != provided.as_str() {
                    return Err(RotateError::Hardware("Invalid OATH password".into()));
                }
            }
            dev.oath_password = Some(new_password.clone());
            Ok(())
        }

        fn oath_unset_key(
            &mut self,
            serial: u32,
            current_password: &Zeroizing<String>,
        ) -> Result<(), RotateError> {
            let dev = self.get_device_mut(serial)?;
            if let Some(cur) = &dev.oath_password
                && cur.as_str() != current_password.as_str()
            {
                return Err(RotateError::Hardware("Invalid OATH password".into()));
            }
            dev.oath_password = None;
            Ok(())
        }

        fn oath_list_accounts(
            &mut self,
            serial: u32,
            password: Option<&Zeroizing<String>>,
        ) -> Result<Vec<String>, RotateError> {
            let dev = self.get_device(serial)?;
            if let Some(cur) = &dev.oath_password {
                let Some(provided) = password else {
                    return Err(RotateError::Hardware(
                        "OATH password required to list accounts".into(),
                    ));
                };
                if cur.as_str() != provided.as_str() {
                    return Err(RotateError::Hardware("Invalid OATH password".into()));
                }
            }
            Ok(dev.oath_accounts.clone())
        }

        fn mgmt_set_enabled_apps(
            &mut self,
            serial: u32,
            usb_enabled: &[String],
            nfc_enabled: &[String],
        ) -> Result<(), RotateError> {
            let dev = self.get_device_mut(serial)?;
            dev.usb_enabled = usb_enabled.to_vec();
            dev.nfc_enabled = nfc_enabled.to_vec();
            Ok(())
        }
    }
}

#[cfg(any(test, feature = "test-util"))]
pub use mock::{MockDevice, MockHardwareOps};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mock_hardware_piv_and_fido_roundtrip() {
        let mut dev = MockDevice::new(12345678, (5, 7, 1));
        dev.piv_keys.insert(PivSlot::Auth9a.slot_id());

        let mut hw = MockHardwareOps::new();
        hw.insert_device(dev);

        assert_eq!(hw.list_connected_serials().unwrap(), vec![12345678]);

        let snap = hw.snapshot(12345678).unwrap();
        assert_eq!(snap.serial, 12345678);
        assert_eq!(snap.firmware, (5, 7, 1));
        assert!(!snap.fido_pin_set);

        assert_eq!(hw.piv_pin_retries(12345678).unwrap(), 3);
        assert_eq!(hw.piv_puk_retries(12345678).unwrap(), 3);
        assert_eq!(hw.fido_pin_retries(12345678).unwrap(), 8);

        let old_pin = Zeroizing::new("123456".to_string());
        let new_pin = Zeroizing::new("654321".to_string());
        hw.piv_change_pin(12345678, &old_pin, &new_pin).unwrap();
        assert_eq!(hw.piv_pin_retries(12345678).unwrap(), 3);

        let fido_pin1 = Zeroizing::new("112233".to_string());
        let fido_pin2 = Zeroizing::new("445566".to_string());
        hw.fido_set_pin(12345678, &fido_pin1).unwrap();
        assert!(hw.snapshot(12345678).unwrap().fido_pin_set);
        hw.fido_change_pin(12345678, &fido_pin1, &fido_pin2).unwrap();

        let mgmt_key = Zeroizing::new(
            "010203040506070801020304050607080102030405060708".to_string(),
        );
        hw.piv_move_key(12345678, PivSlot::Auth9a.slot_id(), 0x82, Some(&mgmt_key), None)
            .unwrap();
        assert_eq!(hw.piv_occupied_retired_slots(12345678).unwrap(), vec![0x82]);

        let oath_pw = Zeroizing::new("oath-pass-1".to_string());
        assert!(!hw.oath_has_key(12345678).unwrap());
        hw.oath_set_key(12345678, None, &oath_pw).unwrap();
        assert!(hw.oath_has_key(12345678).unwrap());
        assert!(hw.oath_validate_key(12345678, &oath_pw).unwrap());
        hw.oath_unset_key(12345678, &oath_pw).unwrap();
        assert!(!hw.oath_has_key(12345678).unwrap());

        hw.mgmt_set_enabled_apps(12345678, &["PIV".into()], &["OATH".into()])
            .unwrap();
        let snap2 = hw.snapshot(12345678).unwrap();
        assert_eq!(snap2.usb_enabled, vec!["PIV".to_string()]);
        assert_eq!(snap2.nfc_enabled, vec!["OATH".to_string()]);

        let json = serde_json::to_string(&snap2).unwrap();
        let decoded: DeviceSnapshot = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, snap2);
    }

    #[test]
    fn test_mock_piv_move_key_rejects_occupied_destination() {
        let mut dev = MockDevice::new(12345678, (5, 7, 1));
        dev.piv_keys.insert(PivSlot::Auth9a.slot_id());
        dev.piv_keys.insert(0x82);
        let mut hw = MockHardwareOps::new();
        hw.insert_device(dev);

        let mgmt_key = Zeroizing::new(
            "010203040506070801020304050607080102030405060708".to_string(),
        );
        let err = hw
            .piv_move_key(12345678, 0x82, PivSlot::Auth9a.slot_id(), Some(&mgmt_key), None)
            .unwrap_err();
        assert!(matches!(err, RotateError::Hardware(_)));
        assert!(hw.device(12345678).unwrap().piv_keys.contains(&0x82));
        assert!(
            hw.device(12345678)
                .unwrap()
                .piv_keys
                .contains(&PivSlot::Auth9a.slot_id())
        );
    }
}
