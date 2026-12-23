//! Concrete [`HardwareOps`] implementation using `yubikit`, `ykman`, and `x509-cert`.

use std::collections::HashMap;
use std::str::FromStr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use jiff::Timestamp;
use x509_cert::Certificate;
use x509_cert::builder::profile::BuilderProfile;
use x509_cert::builder::{Builder, CertificateBuilder, RequestBuilder};
use x509_cert::der::pem::LineEnding;
use x509_cert::der::{Decode, Encode, EncodePem};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::SubjectPublicKeyInfoOwned;
use x509_cert::time::{Time, Validity};
use ykman::device::{DeviceSource, get_device_source};
use ykman::pki::{load_certificate, load_private_key, pem_encode};
use yubikit::core::{Transport, Version};
use yubikit::ctap::CtapSession;
use yubikit::ctap2::{ClientPin, Ctap2Pin, Ctap2Session};
use yubikit::device::YubiKeyDevice;
use yubikit::keys::{PrivateKey, PublicKey};
use yubikit::management::{Capability, DeviceConfig, ManagementSession};
use yubikit::oath::OathSession;
use yubikit::piv::{
    DEFAULT_MANAGEMENT_KEY, HashAlgorithm, KeyType, ManagementKey, ManagementKeyType, PinPolicy,
    PivPin, PivSession, PivSignature, PivSigner, Slot, TouchPolicy,
};
use yubikit::piv_util::{
    TAG_PIVMAN_KEY, get_pivman_data, get_pivman_protected_data, has_stored_key, pivman_set_mgm_key,
};
use yubikit::smartcard::SmartCardConnection;
use zeroize::Zeroizing;

use crate::core::hardware::{
    CertAlgorithm, CertSummary, DeviceSnapshot, HardwareOps, MgmtKeyType, OATH_RAW_KEY_PREFIX,
    PivKeySpec, PivMgmtKeyInfo, PivSlot,
};
use crate::error::RotateError;

/// Concrete [`HardwareOps`] implementation backed by `ykman::device::get_device_source`
/// and `yubikit` protocol sessions.
pub struct YubiKitHardwareOps {
    source: Box<dyn DeviceSource>,
}

impl Default for YubiKitHardwareOps {
    fn default() -> Self {
        Self::new()
    }
}

impl YubiKitHardwareOps {
    /// Creates a new `YubiKitHardwareOps` using the platform's best [`DeviceSource`].
    pub fn new() -> Self {
        Self {
            source: get_device_source(),
        }
    }

    /// Creates a `YubiKitHardwareOps` backed by an explicit [`DeviceSource`].
    pub fn with_source(source: Box<dyn DeviceSource>) -> Self {
        Self { source }
    }

    fn find_device(&mut self, serial: u32) -> Result<Box<dyn YubiKeyDevice>, RotateError> {
        let devices = self
            .source
            .list_devices()
            .map_err(|e| RotateError::Hardware(format!("Failed to list devices: {e}")))?;
        devices
            .into_iter()
            .find(|dev| dev.info().serial == Some(serial))
            .ok_or_else(|| RotateError::Hardware(format!("YubiKey {serial} not connected")))
    }

    fn open_piv(
        &mut self,
        serial: u32,
    ) -> Result<PivSession<Box<dyn SmartCardConnection + Send>>, RotateError> {
        let dev = self.find_device(serial)?;
        let conn = dev
            .open_smartcard()
            .map_err(|e| RotateError::Hardware(format!("Failed to open smartcard: {e}")))?;
        PivSession::new(conn)
            .map_err(|(e, _)| RotateError::Hardware(format!("Failed to open PIV session: {e}")))
    }

    fn open_oath(
        &mut self,
        serial: u32,
    ) -> Result<OathSession<Box<dyn SmartCardConnection + Send>>, RotateError> {
        let dev = self.find_device(serial)?;
        let conn = dev
            .open_smartcard()
            .map_err(|e| RotateError::Hardware(format!("Failed to open smartcard: {e}")))?;
        OathSession::new(conn)
            .map_err(|(e, _)| RotateError::Hardware(format!("Failed to open OATH session: {e}")))
    }

    fn open_client_pin(
        &mut self,
        serial: u32,
    ) -> Result<ClientPin<Box<dyn yubikit::fido::FidoConnection + Send>>, RotateError> {
        let dev = self.find_device(serial)?;
        let conn = dev
            .open_fido()
            .map_err(|e| RotateError::Hardware(format!("Failed to open FIDO connection: {e}")))?;
        let ctap = CtapSession::new_fido(conn)
            .map_err(|(e, _)| RotateError::Hardware(format!("Failed to open CTAP session: {e}")))?;
        let ctap2 = Ctap2Session::new(ctap)
            .map_err(|(e, _)| RotateError::Hardware(format!("Failed to open CTAP2 session: {e}")))?;
        ClientPin::new(ctap2)
            .map_err(|(e, _)| RotateError::Hardware(format!("Failed to initialize ClientPin: {e}")))
    }
}

/// Converts a [`PivSlot`] to a `yubikit::piv::Slot`.
pub fn piv_slot_to_yubikit(slot: PivSlot) -> Slot {
    match slot {
        PivSlot::Auth9a => Slot::Authentication,
        PivSlot::Sig9c => Slot::Signature,
        PivSlot::KeyMgmt9d => Slot::KeyManagement,
        PivSlot::CardAuth9e => Slot::CardAuth,
    }
}

/// Converts a `yubikit::piv::Slot` to a [`PivSlot`] if it is an active rotation slot.
pub fn piv_slot_from_yubikit(slot: Slot) -> Option<PivSlot> {
    match slot {
        Slot::Authentication => Some(PivSlot::Auth9a),
        Slot::Signature => Some(PivSlot::Sig9c),
        Slot::KeyManagement => Some(PivSlot::KeyMgmt9d),
        Slot::CardAuth => Some(PivSlot::CardAuth9e),
        _ => None,
    }
}

/// Converts a raw PIV slot byte (`0x9A`, `0x9C`, `0x9D`, `0x9E`, or retired `0x82..=0x95`)
/// to a `yubikit::piv::Slot`.
pub fn slot_from_u8(id: u8) -> Result<Slot, RotateError> {
    Slot::from_u8(id)
        .filter(|s| *s != Slot::Attestation)
        .ok_or_else(|| RotateError::Usage(format!("Unsupported PIV slot: 0x{id:02X}")))
}

/// Converts a [`MgmtKeyType`] to a `yubikit::piv::ManagementKeyType`.
pub fn mgmt_key_type_to_yubikit(kt: MgmtKeyType) -> ManagementKeyType {
    match kt {
        MgmtKeyType::Tdes => ManagementKeyType::Tdes,
        MgmtKeyType::Aes128 => ManagementKeyType::Aes128,
        MgmtKeyType::Aes192 => ManagementKeyType::Aes192,
        MgmtKeyType::Aes256 => ManagementKeyType::Aes256,
    }
}

/// Converts a `yubikit::piv::ManagementKeyType` to a [`MgmtKeyType`].
pub fn mgmt_key_type_from_yubikit(kt: ManagementKeyType) -> MgmtKeyType {
    match kt {
        ManagementKeyType::Tdes => MgmtKeyType::Tdes,
        ManagementKeyType::Aes128 => MgmtKeyType::Aes128,
        ManagementKeyType::Aes192 => MgmtKeyType::Aes192,
        ManagementKeyType::Aes256 => MgmtKeyType::Aes256,
        _ => MgmtKeyType::Tdes,
    }
}

/// Converts a [`CertAlgorithm`] to a `yubikit::piv::KeyType`.
pub fn cert_algorithm_to_key_type(alg: CertAlgorithm) -> KeyType {
    match alg {
        CertAlgorithm::EccP256 => KeyType::EccP256,
        CertAlgorithm::EccP384 => KeyType::EccP384,
        CertAlgorithm::Rsa2048 => KeyType::Rsa2048,
        CertAlgorithm::Rsa3072 => KeyType::Rsa3072,
        CertAlgorithm::Rsa4096 => KeyType::Rsa4096,
        CertAlgorithm::Ed25519 => KeyType::Ed25519,
    }
}

/// Converts a `yubikit::piv::KeyType` to a [`CertAlgorithm`] if supported.
pub fn cert_algorithm_from_key_type(kt: KeyType) -> Option<CertAlgorithm> {
    match kt {
        KeyType::EccP256 => Some(CertAlgorithm::EccP256),
        KeyType::EccP384 => Some(CertAlgorithm::EccP384),
        KeyType::Rsa2048 => Some(CertAlgorithm::Rsa2048),
        KeyType::Rsa3072 => Some(CertAlgorithm::Rsa3072),
        KeyType::Rsa4096 => Some(CertAlgorithm::Rsa4096),
        KeyType::Ed25519 => Some(CertAlgorithm::Ed25519),
        _ => None,
    }
}

/// Parses an optional touch policy string into a `yubikit::piv::TouchPolicy`.
pub fn parse_touch_policy(value: Option<&str>) -> Result<TouchPolicy, RotateError> {
    match value.map(|s| s.to_ascii_lowercase()).as_deref() {
        None | Some("default") => Ok(TouchPolicy::Default),
        Some("never") => Ok(TouchPolicy::Never),
        Some("always") => Ok(TouchPolicy::Always),
        Some("cached") => Ok(TouchPolicy::Cached),
        Some(other) => Err(RotateError::Usage(format!(
            "Unknown PIV touch policy: {other}"
        ))),
    }
}

/// Parses an optional PIN policy string into a `yubikit::piv::PinPolicy`.
pub fn parse_pin_policy(value: Option<&str>) -> Result<PinPolicy, RotateError> {
    match value.map(|s| s.to_ascii_lowercase()).as_deref() {
        None | Some("default") => Ok(PinPolicy::Default),
        Some("never") => Ok(PinPolicy::Never),
        Some("once") => Ok(PinPolicy::Once),
        Some("always") => Ok(PinPolicy::Always),
        Some("match-once") | Some("matchonce") => Ok(PinPolicy::MatchOnce),
        Some("match-always") | Some("matchalways") => Ok(PinPolicy::MatchAlways),
        Some(other) => Err(RotateError::Usage(format!(
            "Unknown PIV PIN policy: {other}"
        ))),
    }
}

/// Parses a capability name into a `yubikit::management::Capability`.
pub fn parse_capability(name: &str) -> Result<Capability, RotateError> {
    match name.to_ascii_lowercase().as_str() {
        "otp" | "yubico otp" => Ok(Capability::OTP),
        "u2f" | "fido u2f" => Ok(Capability::U2F),
        "fido2" => Ok(Capability::FIDO2),
        "oath" => Ok(Capability::OATH),
        "piv" => Ok(Capability::PIV),
        "openpgp" => Ok(Capability::OPENPGP),
        "hsmauth" | "yubihsm auth" => Ok(Capability::HSMAUTH),
        "fidoccid" | "fido over usb ccid" => Ok(Capability::FIDOCCID),
        _ => Err(RotateError::Usage(format!(
            "Unknown YubiKey application capability: {name}"
        ))),
    }
}

/// Returns canonical application names for all bits set in `cap`.
pub fn capability_names(cap: Capability) -> Vec<String> {
    let known = [
        (Capability::OTP, "OTP"),
        (Capability::U2F, "U2F"),
        (Capability::FIDO2, "FIDO2"),
        (Capability::OATH, "OATH"),
        (Capability::PIV, "PIV"),
        (Capability::OPENPGP, "OPENPGP"),
        (Capability::HSMAUTH, "HSMAUTH"),
        (Capability::FIDOCCID, "FIDOCCID"),
    ];
    known
        .into_iter()
        .filter(|(bit, _)| cap.contains(*bit))
        .map(|(_, name)| name.to_string())
        .collect()
}

fn capabilities_from_names(names: &[String]) -> Result<Capability, RotateError> {
    let mut cap = Capability::NONE;
    for name in names {
        cap |= parse_capability(name)?;
    }
    Ok(cap)
}

fn hash_alg_for_key_type(key_type: KeyType) -> HashAlgorithm {
    match key_type {
        KeyType::EccP384 => HashAlgorithm::Sha384,
        _ => HashAlgorithm::Sha256,
    }
}

fn random_serial_number() -> Result<SerialNumber, RotateError> {
    let mut buf = [0u8; 16];
    getrandom::fill(&mut buf)
        .map_err(|e| RotateError::Hardware(format!("RNG error generating serial number: {e}")))?;
    buf[0] &= 0x7F;
    if buf[0] == 0 {
        buf[0] = 0x01;
    }
    SerialNumber::new(&buf)
        .map_err(|e| RotateError::Hardware(format!("Invalid certificate serial number: {e}")))
}

fn parse_validity(now_rfc3339: &str, valid_days: u32) -> Result<Validity, RotateError> {
    let now = Timestamp::from_str(now_rfc3339)
        .map_err(|e| RotateError::Usage(format!("Invalid timestamp '{now_rfc3339}': {e}")))?;
    let secs = u64::try_from(now.as_second())
        .map_err(|_| RotateError::Usage(format!("Timestamp before Unix epoch: {now_rfc3339}")))?;
    let not_before_sys: SystemTime = UNIX_EPOCH + Duration::from_secs(secs);
    let not_after_sys: SystemTime = not_before_sys + Duration::from_secs(u64::from(valid_days) * 86_400);
    let not_before = Time::try_from(not_before_sys)
        .map_err(|e| RotateError::Hardware(format!("Invalid notBefore time: {e}")))?;
    let not_after = Time::try_from(not_after_sys)
        .map_err(|e| RotateError::Hardware(format!("Invalid notAfter time: {e}")))?;
    Ok(Validity::new(not_before, not_after))
}

struct SelfSignedProfile(Name);

impl BuilderProfile for SelfSignedProfile {
    fn get_issuer(&self, subject: &Name) -> Name {
        subject.clone()
    }

    fn get_subject(&self) -> Name {
        self.0.clone()
    }

    fn build_extensions(
        &self,
        spki: x509_cert::spki::SubjectPublicKeyInfoRef<'_>,
        _: x509_cert::spki::SubjectPublicKeyInfoRef<'_>,
        tbs: &x509_cert::TbsCertificate,
    ) -> x509_cert::builder::Result<Vec<x509_cert::ext::Extension>> {
        use x509_cert::ext::ToExtension;
        use x509_cert::ext::pkix::{BasicConstraints, KeyUsage, KeyUsages, SubjectKeyIdentifier};

        let subject = tbs.subject();
        let mut extensions =
            vec![SubjectKeyIdentifier::try_from(spki)?.to_extension(subject, &[])?];
        extensions.push(
            BasicConstraints {
                ca: true,
                path_len_constraint: None,
            }
            .to_extension(subject, &extensions)?,
        );
        extensions.push(
            KeyUsage(KeyUsages::KeyCertSign | KeyUsages::CRLSign)
                .to_extension(subject, &extensions)?,
        );
        Ok(extensions)
    }
}

/// Builds a self-signed X.509 certificate signed by the key in `slot` and returns `(DER, PEM)`.
pub fn build_self_signed_cert(
    session: &mut PivSession<impl SmartCardConnection>,
    slot: Slot,
    subject: &str,
    valid_days: u32,
    now_rfc3339: &str,
) -> Result<(Vec<u8>, String), RotateError> {
    let metadata = session
        .get_slot_metadata(slot)
        .map_err(|e| RotateError::Hardware(format!("Failed to read slot metadata: {e}")))?;
    let key_type = metadata.key_type;
    let spki_der = metadata
        .public_key
        .to_spki()
        .map_err(|e| RotateError::Hardware(format!("Failed to encode slot SPKI DER: {e}")))?;
    let spki = SubjectPublicKeyInfoOwned::from_der(&spki_der)
        .map_err(|e| RotateError::Hardware(format!("Invalid slot SPKI DER: {e}")))?;
    let subject_name = Name::from_str(subject)
        .map_err(|e| RotateError::Usage(format!("Invalid X.509 subject DN '{subject}': {e}")))?;
    let serial = random_serial_number()?;
    let validity = parse_validity(now_rfc3339, valid_days)?;
    let hash_alg = hash_alg_for_key_type(key_type);

    let cert = {
        let signer = PivSigner::new(session, slot, key_type, hash_alg, &spki_der);
        let builder = CertificateBuilder::new(SelfSignedProfile(subject_name), serial, validity, spki)
            .map_err(|e| RotateError::Hardware(format!("Failed to initialize cert builder: {e}")))?;
        builder
            .build::<_, PivSignature>(&signer)
            .map_err(|e| RotateError::Hardware(format!("Failed to sign certificate: {e}")))?
    };

    let der = cert
        .to_der()
        .map_err(|e| RotateError::Hardware(format!("Failed to encode certificate DER: {e}")))?;
    let pem = cert
        .to_pem(LineEnding::LF)
        .map_err(|e| RotateError::Hardware(format!("Failed to encode certificate PEM: {e}")))?;
    Ok((der, pem))
}

/// Builds a PKCS#10 CSR signed by the key in `slot` and returns its PEM encoding.
pub fn build_csr_pem(
    session: &mut PivSession<impl SmartCardConnection>,
    slot: Slot,
    subject: &str,
) -> Result<String, RotateError> {
    let metadata = session
        .get_slot_metadata(slot)
        .map_err(|e| RotateError::Hardware(format!("Failed to read slot metadata: {e}")))?;
    let key_type = metadata.key_type;
    let spki_der = metadata
        .public_key
        .to_spki()
        .map_err(|e| RotateError::Hardware(format!("Failed to encode slot SPKI DER: {e}")))?;
    let subject_name = Name::from_str(subject)
        .map_err(|e| RotateError::Usage(format!("Invalid X.509 subject DN '{subject}': {e}")))?;
    let hash_alg = hash_alg_for_key_type(key_type);

    let csr = {
        let signer = PivSigner::new(session, slot, key_type, hash_alg, &spki_der);
        let builder = RequestBuilder::new(subject_name)
            .map_err(|e| RotateError::Hardware(format!("Failed to initialize CSR builder: {e}")))?;
        builder
            .build::<_, PivSignature>(&signer)
            .map_err(|e| RotateError::Hardware(format!("Failed to sign CSR: {e}")))?
    };

    csr.to_pem(LineEnding::LF)
        .map_err(|e| RotateError::Hardware(format!("Failed to encode CSR PEM: {e}")))
}

/// Decodes a hex-encoded PIV management key into zeroizing bytes without echoing invalid input.
fn decode_mgmt_key_hex(key_hex: &Zeroizing<String>) -> Result<Zeroizing<Vec<u8>>, RotateError> {
    let bytes = hex::decode(key_hex.as_str())
        .map_err(|_| RotateError::Usage("Invalid hex management key".to_string()))?;
    Ok(Zeroizing::new(bytes))
}

fn is_slot_empty_error(err: &yubikit::piv::PivError) -> bool {
    matches!(
        err,
        yubikit::piv::PivError::Connection(yubikit::smartcard::SmartCardError::Apdu { sw, .. })
            if matches!(
                yubikit::smartcard::Sw::from_u16(*sw),
                Some(
                    yubikit::smartcard::Sw::ReferenceDataNotFound
                        | yubikit::smartcard::Sw::FileNotFound
                )
            )
    )
}

fn parse_import_bundle(
    data: &[u8],
    file_password: Option<&Zeroizing<String>>,
    spec: Option<&PivKeySpec>,
) -> Result<(PrivateKey, Vec<u8>, PinPolicy, TouchPolicy), RotateError> {
    let pw = file_password.map(|p| p.as_str());
    let key_der = Zeroizing::new(
        load_private_key(data, pw)
            .map_err(|e| RotateError::Usage(format!("Failed to load private key: {e}")))?,
    );
    let cert_der = load_certificate(data, pw)
        .map_err(|e| RotateError::Usage(format!("Failed to load certificate: {e}")))?;
    let private_key = PrivateKey::from_pkcs8(&key_der)
        .map_err(|_| RotateError::Usage("Could not parse PKCS#8 private key".into()))?;
    let pin_policy = parse_pin_policy(spec.and_then(|s| s.pin_policy.as_deref()))?;
    let touch_policy = parse_touch_policy(spec.and_then(|s| s.touch_policy.as_deref()))?;
    Ok((private_key, cert_der, pin_policy, touch_policy))
}

fn decode_raw_oath_key(secret: &Zeroizing<String>) -> Result<Option<yubikit::oath::OathAccessKey>, RotateError> {
    let Some(hex_key) = secret.strip_prefix(OATH_RAW_KEY_PREFIX) else {
        return Ok(None);
    };
    let raw = Zeroizing::new(
        hex::decode(hex_key)
            .map_err(|_| RotateError::Usage("Invalid hex OATH fallback key".to_string()))?,
    );
    let key = yubikit::oath::OathAccessKey::new(&raw)
        .map_err(|e| RotateError::Usage(format!("Invalid OATH fallback key: {e}")))?;
    Ok(Some(key))
}

fn resolve_oath_access_key(
    session: &OathSession<impl SmartCardConnection>,
    secret: &Zeroizing<String>,
) -> Result<yubikit::oath::OathAccessKey, RotateError> {
    if let Some(raw_key) = decode_raw_oath_key(secret)? {
        Ok(raw_key)
    } else {
        Ok(session.derive_key(secret.as_str()))
    }
}

fn build_enabled_capabilities_map(
    supported: &HashMap<Transport, Capability>,
    current_enabled: &HashMap<Transport, Capability>,
    usb_enabled: &[String],
    nfc_enabled: &[String],
) -> Result<HashMap<Transport, Capability>, RotateError> {
    if usb_enabled.is_empty() {
        return Err(RotateError::Usage(
            "Refusing to write empty USB application capabilities".to_string(),
        ));
    }
    let supports_usb = supported
        .get(&Transport::Usb)
        .is_some_and(|c| *c != Capability::NONE)
        || current_enabled.contains_key(&Transport::Usb);
    let supports_nfc = supported
        .get(&Transport::Nfc)
        .is_some_and(|c| *c != Capability::NONE)
        || current_enabled.contains_key(&Transport::Nfc);

    let mut enabled_capabilities = HashMap::new();
    if supports_usb {
        let usb_cap = capabilities_from_names(usb_enabled)?;
        if usb_cap == Capability::NONE {
            return Err(RotateError::Usage(
                "Refusing to write empty USB capability mask".to_string(),
            ));
        }
        enabled_capabilities.insert(Transport::Usb, usb_cap);
    }
    if supports_nfc {
        let nfc_cap = capabilities_from_names(nfc_enabled)?;
        enabled_capabilities.insert(Transport::Nfc, nfc_cap);
    }
    Ok(enabled_capabilities)
}

/// Authenticates the PIV management key and optionally verifies the PIN.
/// Returns `true` if the PIN was verified during authentication.
fn authenticate_piv(
    session: &mut PivSession<impl SmartCardConnection>,
    mgmt_key: Option<&Zeroizing<String>>,
    pin: Option<&Zeroizing<String>>,
) -> Result<bool, RotateError> {
    if let Some(key_hex) = mgmt_key {
        let raw = decode_mgmt_key_hex(key_hex)?;
        let key = ManagementKey::new(session.management_key_type(), &raw)
            .map_err(|e| RotateError::Hardware(format!("Invalid management key: {e}")))?;
        session
            .authenticate(&key)
            .map_err(|e| RotateError::Hardware(format!("PIV management key auth failed: {e}")))?;
        return Ok(false);
    }

    let pivman = get_pivman_data(session)
        .map_err(|e| RotateError::Hardware(format!("Failed to read pivman data: {e}")))?;
    if has_stored_key(&pivman) {
        let pin_str = pin.ok_or_else(|| {
            RotateError::MissingInput("PIV PIN required for PIN-protected management key".into())
        })?;
        let piv_pin = PivPin::new(pin_str.as_str())
            .map_err(|e| RotateError::Usage(format!("Invalid PIV PIN format: {e}")))?;
        session
            .verify_pin(&piv_pin)
            .map_err(|e| RotateError::Hardware(format!("PIV PIN verification failed: {e}")))?;
        let prot = get_pivman_protected_data(session).map_err(|e| {
            RotateError::Hardware(format!("Failed to read protected pivman data: {e}"))
        })?;
        let (_, key_bytes) = prot
            .iter()
            .rfind(|(tag, _)| *tag == TAG_PIVMAN_KEY)
            .ok_or_else(|| {
                RotateError::Hardware(
                    "Management key is marked PIN-protected but missing from protected object"
                        .into(),
                )
            })?;
        let key = ManagementKey::new(session.management_key_type(), key_bytes)
            .map_err(|e| RotateError::Hardware(format!("Invalid stored management key: {e}")))?;
        session
            .authenticate(&key)
            .map_err(|e| RotateError::Hardware(format!("PIV management key auth failed: {e}")))?;
        return Ok(true);
    }

    if let Ok(default_key) =
        ManagementKey::new(session.management_key_type(), DEFAULT_MANAGEMENT_KEY)
        && session.authenticate(&default_key).is_ok()
    {
        return Ok(false);
    }

    Err(RotateError::MissingInput(
        "PIV management key authentication required".into(),
    ))
}

fn ensure_piv_pin(
    session: &mut PivSession<impl SmartCardConnection>,
    pin: Option<&Zeroizing<String>>,
    already_verified: bool,
) -> Result<(), RotateError> {
    if already_verified {
        return Ok(());
    }
    if let Some(pin_str) = pin {
        let piv_pin = PivPin::new(pin_str.as_str())
            .map_err(|e| RotateError::Usage(format!("Invalid PIV PIN format: {e}")))?;
        session
            .verify_pin(&piv_pin)
            .map_err(|e| RotateError::Hardware(format!("PIV PIN verification failed: {e}")))?;
    }
    Ok(())
}

fn summarize_cert(slot: PivSlot, cert_der: &[u8]) -> Option<CertSummary> {
    let cert = Certificate::from_der(cert_der).ok()?;
    let tbs = cert.tbs_certificate();
    let subject = tbs.subject().to_string();
    let not_after = tbs.validity().not_after;
    let not_after_rfc3339 = Timestamp::from_second(
        not_after
            .to_system_time()
            .duration_since(UNIX_EPOCH)
            .ok()?
            .as_secs() as i64,
    )
    .ok()?
    .to_string();
    let spki_der = tbs.subject_public_key_info().to_der().ok()?;
    let algorithm = PublicKey::from_spki(&spki_der)
        .ok()
        .and_then(|pk| KeyType::from_public_key(&pk).ok())
        .and_then(cert_algorithm_from_key_type)
        .unwrap_or(CertAlgorithm::EccP256);

    Some(CertSummary {
        slot,
        subject,
        not_after_rfc3339,
        algorithm,
    })
}

impl HardwareOps for YubiKitHardwareOps {
    fn list_connected_serials(&mut self) -> Result<Vec<u32>, RotateError> {
        let devices = self
            .source
            .list_devices()
            .map_err(|e| RotateError::Hardware(format!("Failed to list devices: {e}")))?;
        Ok(devices
            .into_iter()
            .filter_map(|dev| dev.info().serial)
            .collect())
    }

    fn snapshot(&mut self, serial: u32) -> Result<DeviceSnapshot, RotateError> {
        let dev = self.find_device(serial)?;
        let info = dev.info();
        let firmware = (info.version.0, info.version.1, info.version.2);
        let usb_cap = info
            .config
            .enabled_capabilities
            .get(&Transport::Usb)
            .copied()
            .unwrap_or(Capability::NONE);
        let nfc_cap = info
            .config
            .enabled_capabilities
            .get(&Transport::Nfc)
            .copied()
            .unwrap_or(Capability::NONE);
        let usb_enabled = capability_names(usb_cap);
        let nfc_enabled = capability_names(nfc_cap);

        let mut piv_certs = Vec::new();
        if usb_cap.contains(Capability::PIV)
            && let Ok(conn) = dev.open_smartcard()
            && let Ok(mut piv) = PivSession::new(conn)
        {
            for slot in [
                PivSlot::Auth9a,
                PivSlot::Sig9c,
                PivSlot::KeyMgmt9d,
                PivSlot::CardAuth9e,
            ] {
                if let Ok(der) = piv.get_certificate(piv_slot_to_yubikit(slot))
                    && let Some(summary) = summarize_cert(slot, &der)
                {
                    piv_certs.push(summary);
                }
            }
        }

        let mut oath_accounts = Vec::new();
        if usb_cap.contains(Capability::OATH)
            && let Ok(conn) = dev.open_smartcard()
            && let Ok(mut oath) = OathSession::new(conn)
            && !oath.locked()
            && let Ok(creds) = oath.list_credentials()
        {
            oath_accounts = creds.into_iter().map(|c| c.name).collect();
        }

        let mut fido_pin_set = false;
        if usb_cap.contains(Capability::FIDO2)
            && let Ok(conn) = dev.open_fido()
            && let Ok(ctap) = CtapSession::new_fido(conn)
            && let Ok(mut ctap2) = Ctap2Session::new(ctap)
            && let Ok(ctap_info) = ctap2.get_info()
        {
            fido_pin_set = ctap_info.options.get("clientPin") == Some(&true);
        }

        Ok(DeviceSnapshot {
            serial,
            firmware,
            usb_enabled,
            nfc_enabled,
            piv_certs,
            oath_accounts,
            fido_pin_set,
        })
    }

    fn piv_pin_retries(&mut self, serial: u32) -> Result<u32, RotateError> {
        let mut session = self.open_piv(serial)?;
        session
            .get_pin_attempts()
            .map_err(|e| RotateError::Hardware(format!("Failed to read PIV PIN retries: {e}")))
    }

    fn piv_puk_retries(&mut self, serial: u32) -> Result<u32, RotateError> {
        let mut session = self.open_piv(serial)?;
        if session.version() >= Version(5, 3, 0) {
            let meta = session.get_puk_metadata().map_err(|e| {
                RotateError::Hardware(format!("Failed to read PIV PUK metadata: {e}"))
            })?;
            Ok(meta.attempts_remaining)
        } else {
            session.get_pin_attempts_at_ref(0x81).map_err(|e| {
                RotateError::Hardware(format!("Failed to read PIV PUK retries: {e}"))
            })
        }
    }

    fn piv_mgmt_key_info(&mut self, serial: u32) -> Result<PivMgmtKeyInfo, RotateError> {
        let mut session = self.open_piv(serial)?;
        let pivman = get_pivman_data(&mut session)
            .map_err(|e| RotateError::Hardware(format!("Failed to read pivman data: {e}")))?;
        let pin_protected = has_stored_key(&pivman);

        if session.version() >= Version(5, 3, 0) {
            let meta = session.get_management_key_metadata().map_err(|e| {
                RotateError::Hardware(format!("Failed to read management key metadata: {e}"))
            })?;
            Ok(PivMgmtKeyInfo {
                key_type: mgmt_key_type_from_yubikit(meta.key_type),
                touch_required: matches!(meta.touch_policy, TouchPolicy::Always | TouchPolicy::Cached),
                pin_protected,
            })
        } else {
            Ok(PivMgmtKeyInfo {
                key_type: mgmt_key_type_from_yubikit(session.management_key_type()),
                touch_required: false,
                pin_protected,
            })
        }
    }

    fn piv_change_pin(
        &mut self,
        serial: u32,
        old_pin: &Zeroizing<String>,
        new_pin: &Zeroizing<String>,
    ) -> Result<(), RotateError> {
        let old_p = PivPin::new(old_pin.as_str())
            .map_err(|e| RotateError::Usage(format!("Invalid current PIV PIN: {e}")))?;
        let new_p = PivPin::new(new_pin.as_str())
            .map_err(|e| RotateError::Usage(format!("Invalid new PIV PIN: {e}")))?;
        let mut session = self.open_piv(serial)?;
        session
            .change_pin(&old_p, &new_p)
            .map_err(|e| RotateError::Hardware(format!("Failed to change PIV PIN: {e}")))
    }

    fn piv_change_puk(
        &mut self,
        serial: u32,
        old_puk: &Zeroizing<String>,
        new_puk: &Zeroizing<String>,
    ) -> Result<(), RotateError> {
        let old_p = PivPin::new(old_puk.as_str())
            .map_err(|e| RotateError::Usage(format!("Invalid current PIV PUK: {e}")))?;
        let new_p = PivPin::new(new_puk.as_str())
            .map_err(|e| RotateError::Usage(format!("Invalid new PIV PUK: {e}")))?;
        let mut session = self.open_piv(serial)?;
        session
            .change_puk(&old_p, &new_p)
            .map_err(|e| RotateError::Hardware(format!("Failed to change PIV PUK: {e}")))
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
        let new_key_bytes = decode_mgmt_key_hex(new_key)?;
        if new_key_bytes.len() != key_type.key_len() {
            return Err(RotateError::Usage(format!(
                "Management key for {key_type} must be {} hex characters",
                key_type.hex_len()
            )));
        }

        let mut session = self.open_piv(serial)?;
        let pin_verified = authenticate_piv(&mut session, auth_mgmt_key, auth_pin)?;
        if store_pin_protected {
            if !pin_verified && auth_pin.is_none() {
                return Err(RotateError::MissingInput(
                    "PIV PIN required to store PIN-protected management key".into(),
                ));
            }
            ensure_piv_pin(&mut session, auth_pin, pin_verified)?;
        }

        pivman_set_mgm_key(
            &mut session,
            mgmt_key_type_to_yubikit(key_type),
            &new_key_bytes,
            touch_required,
            store_pin_protected,
        )
        .map_err(|e| RotateError::Hardware(format!("Failed to set PIV management key: {e}")))
    }

    fn piv_export_cert_pem(
        &mut self,
        serial: u32,
        slot: PivSlot,
    ) -> Result<Option<String>, RotateError> {
        let mut session = self.open_piv(serial)?;
        match session.get_certificate(piv_slot_to_yubikit(slot)) {
            Ok(der) => Ok(Some(pem_encode("CERTIFICATE", &der))),
            Err(yubikit::piv::PivError::Connection(
                yubikit::smartcard::SmartCardError::Apdu { sw, .. },
            )) if sw == yubikit::smartcard::Sw::FileNotFound as u16 => Ok(None),
            Err(e) => Err(RotateError::Hardware(format!(
                "Failed to read certificate from slot {slot}: {e}"
            ))),
        }
    }

    fn piv_occupied_retired_slots(&mut self, serial: u32) -> Result<Vec<u8>, RotateError> {
        let mut session = self.open_piv(serial)?;
        let mut occupied = Vec::new();
        for id in 0x82u8..=0x95u8 {
            let slot = slot_from_u8(id)?;
            let has_key = if session.version() >= Version(5, 3, 0) {
                match session.get_slot_metadata(slot) {
                    Ok(_) => true,
                    Err(err) if is_slot_empty_error(&err) => false,
                    Err(err) => {
                        return Err(RotateError::Hardware(format!(
                            "Failed to inspect retired PIV slot 0x{id:02X}: {err}"
                        )));
                    }
                }
            } else {
                match session.get_certificate(slot) {
                    Ok(_) => true,
                    Err(err) if is_slot_empty_error(&err) => false,
                    Err(err) => {
                        return Err(RotateError::Hardware(format!(
                            "Failed to read retired PIV slot 0x{id:02X}: {err}"
                        )));
                    }
                }
            };
            if has_key {
                occupied.push(id);
            }
        }
        Ok(occupied)
    }

    fn piv_move_key(
        &mut self,
        serial: u32,
        from_slot: u8,
        to_slot: u8,
        mgmt_key: Option<&Zeroizing<String>>,
        pin: Option<&Zeroizing<String>>,
    ) -> Result<(), RotateError> {
        let from = slot_from_u8(from_slot)?;
        let to = slot_from_u8(to_slot)?;
        let mut session = self.open_piv(serial)?;
        if session.version() < Version(5, 7, 0) {
            return Err(RotateError::Hardware(
                "move_key requires YubiKey firmware >= 5.7.0".into(),
            ));
        }
        authenticate_piv(&mut session, mgmt_key, pin)?;
        session
            .move_key(from, to)
            .map_err(|e| RotateError::Hardware(format!("Failed to move PIV key: {e}")))
    }

    fn piv_delete_key(
        &mut self,
        serial: u32,
        slot: u8,
        mgmt_key: Option<&Zeroizing<String>>,
        pin: Option<&Zeroizing<String>>,
    ) -> Result<(), RotateError> {
        let target = slot_from_u8(slot)?;
        let mut session = self.open_piv(serial)?;
        if session.version() < Version(5, 7, 0) {
            return Err(RotateError::Hardware(
                "delete_key requires YubiKey firmware >= 5.7.0".into(),
            ));
        }
        authenticate_piv(&mut session, mgmt_key, pin)?;
        session
            .delete_key(target)
            .map_err(|e| RotateError::Hardware(format!("Failed to delete PIV key: {e}")))
    }

    fn piv_generate_key(
        &mut self,
        serial: u32,
        slot: PivSlot,
        spec: &PivKeySpec,
        mgmt_key: Option<&Zeroizing<String>>,
        pin: Option<&Zeroizing<String>>,
    ) -> Result<(), RotateError> {
        let key_type = cert_algorithm_to_key_type(spec.algorithm);
        let pin_policy = parse_pin_policy(spec.pin_policy.as_deref())?;
        let touch_policy = parse_touch_policy(spec.touch_policy.as_deref())?;
        let mut session = self.open_piv(serial)?;
        authenticate_piv(&mut session, mgmt_key, pin)?;
        session
            .generate_key(
                piv_slot_to_yubikit(slot),
                key_type,
                pin_policy,
                touch_policy,
            )
            .map_err(|e| RotateError::Hardware(format!("Failed to generate PIV key: {e}")))?;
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
        let mut session = self.open_piv(serial)?;
        let pin_verified = authenticate_piv(&mut session, mgmt_key, pin)?;
        ensure_piv_pin(&mut session, pin, pin_verified)?;
        let yk_slot = piv_slot_to_yubikit(slot);
        let (der, pem) = build_self_signed_cert(&mut session, yk_slot, subject, valid_days, now_rfc3339)?;
        session
            .put_certificate(yk_slot, &der, false)
            .map_err(|e| RotateError::Hardware(format!("Failed to store certificate: {e}")))?;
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
        let mut session = self.open_piv(serial)?;
        let pin_verified = if mgmt_key.is_some() {
            authenticate_piv(&mut session, mgmt_key, pin)?
        } else {
            false
        };
        ensure_piv_pin(&mut session, pin, pin_verified)?;
        build_csr_pem(&mut session, piv_slot_to_yubikit(slot), subject)
    }

    fn piv_put_cert_pem(
        &mut self,
        serial: u32,
        slot: PivSlot,
        cert_pem: &str,
        mgmt_key: Option<&Zeroizing<String>>,
        pin: Option<&Zeroizing<String>>,
    ) -> Result<(), RotateError> {
        let der = load_certificate(cert_pem.as_bytes(), None)
            .map_err(|e| RotateError::Usage(format!("Invalid certificate PEM: {e}")))?;
        let mut session = self.open_piv(serial)?;
        authenticate_piv(&mut session, mgmt_key, pin)?;
        session
            .put_certificate(piv_slot_to_yubikit(slot), &der, false)
            .map_err(|e| RotateError::Hardware(format!("Failed to store certificate: {e}")))
    }

    fn piv_validate_import(
        &self,
        data: &[u8],
        file_password: Option<&Zeroizing<String>>,
        spec: Option<&PivKeySpec>,
    ) -> Result<(), RotateError> {
        let _ = parse_import_bundle(data, file_password, spec)?;
        Ok(())
    }

    fn piv_import_key_and_cert(
        &mut self,
        serial: u32,
        slot: PivSlot,
        data: &[u8],
        file_password: Option<&Zeroizing<String>>,
        spec: Option<&PivKeySpec>,
        mgmt_key: Option<&Zeroizing<String>>,
        pin: Option<&Zeroizing<String>>,
    ) -> Result<(), RotateError> {
        let (private_key, cert_der, pin_policy, touch_policy) =
            parse_import_bundle(data, file_password, spec)?;

        let mut session = self.open_piv(serial)?;
        let pin_verified = authenticate_piv(&mut session, mgmt_key, pin)?;
        ensure_piv_pin(&mut session, pin, pin_verified)?;
        let yk_slot = piv_slot_to_yubikit(slot);
        session
            .put_key(yk_slot, &private_key, pin_policy, touch_policy)
            .map_err(|e| RotateError::Hardware(format!("Failed to import private key: {e}")))?;
        session
            .put_certificate(yk_slot, &cert_der, false)
            .map_err(|e| RotateError::Hardware(format!("Failed to import certificate: {e}")))
    }

    fn fido_pin_retries(&mut self, serial: u32) -> Result<u32, RotateError> {
        let mut client_pin = self.open_client_pin(serial)?;
        match client_pin.get_pin_retries() {
            Ok((retries, _)) => Ok(retries),
            Err(yubikit::ctap2::Ctap2Error::StatusError(yubikit::ctap2::CtapStatus::PinNotSet)) => {
                Err(RotateError::Hardware("FIDO2 PIN is not set".into()))
            }
            Err(e) => Err(RotateError::Hardware(format!(
                "Failed to read FIDO2 PIN retries: {e}"
            ))),
        }
    }

    fn fido_set_pin(&mut self, serial: u32, new_pin: &Zeroizing<String>) -> Result<(), RotateError> {
        let pin = Ctap2Pin::new(new_pin.as_str())
            .map_err(|e| RotateError::Usage(format!("Invalid FIDO2 PIN: {e}")))?;
        let mut client_pin = self.open_client_pin(serial)?;
        client_pin
            .set_pin(&pin)
            .map_err(|e| RotateError::Hardware(format!("Failed to set FIDO2 PIN: {e}")))
    }

    fn fido_change_pin(
        &mut self,
        serial: u32,
        old_pin: &Zeroizing<String>,
        new_pin: &Zeroizing<String>,
    ) -> Result<(), RotateError> {
        let old_p = Ctap2Pin::new(old_pin.as_str())
            .map_err(|e| RotateError::Usage(format!("Invalid current FIDO2 PIN: {e}")))?;
        let new_p = Ctap2Pin::new(new_pin.as_str())
            .map_err(|e| RotateError::Usage(format!("Invalid new FIDO2 PIN: {e}")))?;
        let mut client_pin = self.open_client_pin(serial)?;
        client_pin
            .change_pin(&old_p, &new_p)
            .map_err(|e| RotateError::Hardware(format!("Failed to change FIDO2 PIN: {e}")))
    }

    fn oath_device_id(&mut self, serial: u32) -> Result<String, RotateError> {
        let session = self.open_oath(serial)?;
        Ok(session.device_id().to_string())
    }

    fn oath_has_key(&mut self, serial: u32) -> Result<bool, RotateError> {
        let session = self.open_oath(serial)?;
        Ok(session.has_key())
    }

    fn oath_validate_key(
        &mut self,
        serial: u32,
        password: &Zeroizing<String>,
    ) -> Result<bool, RotateError> {
        let mut session = self.open_oath(serial)?;
        let key = resolve_oath_access_key(&session, password)?;
        match session.validate(&key) {
            Ok(()) => Ok(true),
            Err(yubikit::oath::OathError::WrongMac) => Ok(false),
            Err(e) => Err(RotateError::Hardware(format!(
                "Failed to validate OATH password: {e}"
            ))),
        }
    }

    fn oath_set_key(
        &mut self,
        serial: u32,
        current_password: Option<&Zeroizing<String>>,
        new_password: &Zeroizing<String>,
    ) -> Result<(), RotateError> {
        let mut session = self.open_oath(serial)?;
        if session.locked() {
            let current = current_password.ok_or_else(|| {
                RotateError::MissingInput("Current OATH password required".into())
            })?;
            let current_key = resolve_oath_access_key(&session, current)?;
            session.validate(&current_key).map_err(|e| {
                RotateError::Hardware(format!("Current OATH password validation failed: {e}"))
            })?;
        }
        let new_key = resolve_oath_access_key(&session, new_password)?;
        session
            .set_key(&new_key)
            .map_err(|e| RotateError::Hardware(format!("Failed to set OATH password: {e}")))
    }

    fn oath_unset_key(
        &mut self,
        serial: u32,
        current_password: &Zeroizing<String>,
    ) -> Result<(), RotateError> {
        let mut session = self.open_oath(serial)?;
        if session.locked() {
            let current_key = resolve_oath_access_key(&session, current_password)?;
            session.validate(&current_key).map_err(|e| {
                RotateError::Hardware(format!("Current OATH password validation failed: {e}"))
            })?;
        }
        session
            .unset_key()
            .map_err(|e| RotateError::Hardware(format!("Failed to remove OATH password: {e}")))
    }

    fn oath_list_accounts(
        &mut self,
        serial: u32,
        password: Option<&Zeroizing<String>>,
    ) -> Result<Vec<String>, RotateError> {
        let mut session = self.open_oath(serial)?;
        if session.locked() {
            let pw = password.ok_or_else(|| {
                RotateError::MissingInput("OATH password required to list accounts".into())
            })?;
            let key = resolve_oath_access_key(&session, pw)?;
            session.validate(&key).map_err(|e| {
                RotateError::Hardware(format!("OATH password validation failed: {e}"))
            })?;
        }
        let creds = session
            .list_credentials()
            .map_err(|e| RotateError::Hardware(format!("Failed to list OATH accounts: {e}")))?;
        Ok(creds.into_iter().map(|c| c.name).collect())
    }

    fn mgmt_set_enabled_apps(
        &mut self,
        serial: u32,
        usb_enabled: &[String],
        nfc_enabled: &[String],
    ) -> Result<(), RotateError> {
        let dev = self.find_device(serial)?;
        let info = dev.info();
        let enabled_capabilities = build_enabled_capabilities_map(
            &info.supported_capabilities,
            &info.config.enabled_capabilities,
            usb_enabled,
            nfc_enabled,
        )?;
        if enabled_capabilities.is_empty() {
            return Err(RotateError::Hardware(format!(
                "Device {serial} does not report writable USB/NFC capabilities"
            )));
        }
        let config = DeviceConfig {
            enabled_capabilities,
            auto_eject_timeout: None,
            challenge_response_timeout: None,
            device_flags: None,
            nfc_restricted: None,
        };
        let conn = dev
            .open_smartcard()
            .map_err(|e| RotateError::Hardware(format!("Failed to open smartcard: {e}")))?;
        let mut mgmt = ManagementSession::new(conn).map_err(|(e, _)| {
            RotateError::Hardware(format!("Failed to open management session: {e}"))
        })?;
        mgmt.write_device_config(&config, true, None, None)
            .map_err(|e| RotateError::Hardware(format!("Failed to write device config: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_piv_slot_and_key_type_conversions() {
        for (ours, theirs) in [
            (PivSlot::Auth9a, Slot::Authentication),
            (PivSlot::Sig9c, Slot::Signature),
            (PivSlot::KeyMgmt9d, Slot::KeyManagement),
            (PivSlot::CardAuth9e, Slot::CardAuth),
        ] {
            assert_eq!(piv_slot_to_yubikit(ours), theirs);
            assert_eq!(piv_slot_from_yubikit(theirs), Some(ours));
            assert_eq!(slot_from_u8(ours.slot_id()).unwrap(), theirs);
        }

        for id in 0x82u8..=0x95u8 {
            let slot = slot_from_u8(id).expect("retired slot byte should be valid");
            assert_eq!(slot as u8, id);
            assert_eq!(piv_slot_from_yubikit(slot), None);
        }
        assert!(slot_from_u8(0xF9).is_err());
        assert!(slot_from_u8(0x00).is_err());

        for (ours, theirs) in [
            (MgmtKeyType::Tdes, ManagementKeyType::Tdes),
            (MgmtKeyType::Aes128, ManagementKeyType::Aes128),
            (MgmtKeyType::Aes192, ManagementKeyType::Aes192),
            (MgmtKeyType::Aes256, ManagementKeyType::Aes256),
        ] {
            assert_eq!(mgmt_key_type_to_yubikit(ours), theirs);
            assert_eq!(mgmt_key_type_from_yubikit(theirs), ours);
        }

        for (ours, theirs) in [
            (CertAlgorithm::EccP256, KeyType::EccP256),
            (CertAlgorithm::EccP384, KeyType::EccP384),
            (CertAlgorithm::Rsa2048, KeyType::Rsa2048),
            (CertAlgorithm::Rsa3072, KeyType::Rsa3072),
            (CertAlgorithm::Rsa4096, KeyType::Rsa4096),
            (CertAlgorithm::Ed25519, KeyType::Ed25519),
        ] {
            assert_eq!(cert_algorithm_to_key_type(ours), theirs);
            assert_eq!(cert_algorithm_from_key_type(theirs), Some(ours));
        }

        assert_eq!(parse_touch_policy(None).unwrap(), TouchPolicy::Default);
        assert_eq!(
            parse_touch_policy(Some("always")).unwrap(),
            TouchPolicy::Always
        );
        assert!(parse_touch_policy(Some("bogus")).is_err());

        assert_eq!(parse_pin_policy(None).unwrap(), PinPolicy::Default);
        assert_eq!(parse_pin_policy(Some("once")).unwrap(), PinPolicy::Once);
        assert!(parse_pin_policy(Some("bogus")).is_err());

        assert_eq!(
            capability_names(Capability::PIV | Capability::FIDO2 | Capability::OATH),
            vec!["FIDO2", "OATH", "PIV"]
        );
        assert_eq!(parse_capability("piv").unwrap(), Capability::PIV);
        assert!(parse_capability("unknown-app").is_err());
    }

    #[test]
    fn test_decode_mgmt_key_hex_scrubs_invalid_characters() {
        let bad = Zeroizing::new("zz0102".to_string());
        let err = decode_mgmt_key_hex(&bad).unwrap_err();
        assert_eq!(err.to_string(), "Usage error: Invalid hex management key");
        assert!(!err.to_string().contains('z'));
    }

    #[test]
    fn test_is_slot_empty_error_only_matches_not_found_status_words() {
        use yubikit::piv::PivError;
        use yubikit::smartcard::{SmartCardError, Sw};

        let ref_not_found = PivError::Connection(SmartCardError::Apdu {
            sw: Sw::ReferenceDataNotFound as u16,
            data: vec![],
        });
        let file_not_found = PivError::Connection(SmartCardError::Apdu {
            sw: Sw::FileNotFound as u16,
            data: vec![],
        });
        let auth_err = PivError::Connection(SmartCardError::Apdu {
            sw: 0x6982,
            data: vec![],
        });
        assert!(is_slot_empty_error(&ref_not_found));
        assert!(is_slot_empty_error(&file_not_found));
        assert!(!is_slot_empty_error(&auth_err));
        assert!(!is_slot_empty_error(&PivError::InvalidData("bad".into())));
    }

    #[test]
    fn test_decode_raw_oath_key_handles_prefix_and_plaintext() {
        let plain = Zeroizing::new("my-password".to_string());
        assert!(decode_raw_oath_key(&plain).unwrap().is_none());

        let raw_hex = Zeroizing::new(format!(
            "{OATH_RAW_KEY_PREFIX}00112233445566778899aabbccddeeff"
        ));
        let key = decode_raw_oath_key(&raw_hex).unwrap().expect("raw key");
        assert_eq!(
            key.expose_secret(),
            &[
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff
            ]
        );

        let bad_hex = Zeroizing::new(format!("{OATH_RAW_KEY_PREFIX}zzzz"));
        let err = decode_raw_oath_key(&bad_hex).unwrap_err();
        assert!(!err.to_string().contains('z'));
    }

    #[test]
    fn test_build_enabled_capabilities_map_skips_absent_nfc_and_rejects_empty_usb() {
        let mut supported = HashMap::new();
        supported.insert(Transport::Usb, Capability::PIV | Capability::FIDO2);
        let mut current = HashMap::new();
        current.insert(Transport::Usb, Capability::PIV);

        let map = build_enabled_capabilities_map(
            &supported,
            &current,
            &["PIV".into(), "FIDO2".into()],
            &["PIV".into()],
        )
        .unwrap();
        assert_eq!(
            map.get(&Transport::Usb).copied(),
            Some(Capability::PIV | Capability::FIDO2)
        );
        assert!(!map.contains_key(&Transport::Nfc));

        assert!(build_enabled_capabilities_map(&supported, &current, &[], &[]).is_err());
    }

    #[test]
    #[ignore = "requires a physical YubiKey connected over USB or NFC"]
    fn test_real_device_snapshot_read_only() {
        let mut ops = YubiKitHardwareOps::new();
        let serials = ops
            .list_connected_serials()
            .expect("list_connected_serials failed");
        let serial = *serials.first().expect("no YubiKey connected");
        let snapshot = ops.snapshot(serial).expect("snapshot failed");
        assert_eq!(snapshot.serial, serial);
        assert!(snapshot.firmware.0 >= 4);
    }
}
