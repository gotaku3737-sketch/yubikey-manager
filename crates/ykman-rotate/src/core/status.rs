//! Read-only status report and policy warning evaluator.

use std::collections::BTreeMap;
use std::str::FromStr;

use jiff::Timestamp;
use serde::Serialize;

use crate::core::hardware::{PivSlot, SecretTarget};
use crate::core::store::{
    DeviceRecord, PolicyConfig, RotateState, RotationRecord, RotationStatus,
};
use crate::error::RotateError;

const SECONDS_PER_DAY: i64 = 86_400;

/// Warning emitted when a stored PIV certificate is expired or nearing expiry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CertExpiryWarning {
    pub serial: u32,
    pub slot: PivSlot,
    pub subject: String,
    pub days_remaining: i64,
}

/// Warning emitted when a rotated secret exceeds `policy.pin_max_age_days`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SecretAgeWarning {
    pub serial: u32,
    pub target: String,
    pub age_days: i64,
}

/// Aggregated non-secret status and policy report for registered devices and rotations.
#[derive(Debug, Clone, Serialize)]
pub struct StatusReport {
    pub devices: Vec<DeviceRecord>,
    pub pending_rotations: Vec<RotationRecord>,
    pub cert_warnings: Vec<CertExpiryWarning>,
    pub secret_warnings: Vec<SecretAgeWarning>,
    pub policy: PolicyConfig,
}

fn parse_timestamp(raw: &str, context: &str) -> Result<Timestamp, RotateError> {
    raw.parse::<Timestamp>()
        .map_err(|err| RotateError::Usage(format!("Invalid RFC3339 timestamp for {context} ('{raw}'): {err}")))
}

/// Evaluates pending rotations, certificate expiry warnings, and secret max-age warnings.
pub fn evaluate_status(state: &RotateState, now_rfc3339: &str) -> Result<StatusReport, RotateError> {
    let now = parse_timestamp(now_rfc3339, "now")?;

    let pending_rotations: Vec<RotationRecord> = state
        .rotations
        .iter()
        .filter(|r| {
            matches!(
                r.status,
                RotationStatus::Pending | RotationStatus::PendingCsr
            )
        })
        .cloned()
        .collect();

    let mut cert_warnings = Vec::new();
    let warn_threshold = i64::from(state.policy.cert_warn_days);
    for device in &state.devices {
        for cert in &device.snapshot.piv_certs {
            let not_after = parse_timestamp(&cert.not_after_rfc3339, "certificate not_after")?;
            let days_remaining = (not_after.as_second() - now.as_second()) / SECONDS_PER_DAY;
            if days_remaining <= warn_threshold {
                cert_warnings.push(CertExpiryWarning {
                    serial: device.serial,
                    slot: cert.slot,
                    subject: cert.subject.clone(),
                    days_remaining,
                });
            }
        }
    }

    let mut secret_warnings = Vec::new();
    if let Some(max_age_days) = state.policy.pin_max_age_days {
        let max_age = i64::from(max_age_days);
        let mut latest_by_target: BTreeMap<(u32, String), Timestamp> = BTreeMap::new();
        for rec in &state.rotations {
            if !matches!(rec.status, RotationStatus::Committed | RotationStatus::Pending) {
                continue;
            }
            if SecretTarget::from_str(&rec.target).is_err() {
                continue;
            }
            let ts = parse_timestamp(&rec.created_at, "rotation created_at")?;
            let key = (rec.serial, rec.target.clone());
            latest_by_target
                .entry(key)
                .and_modify(|existing| {
                    if ts > *existing {
                        *existing = ts;
                    }
                })
                .or_insert(ts);
        }

        for ((serial, target), ts) in latest_by_target {
            let age_days = (now.as_second() - ts.as_second()) / SECONDS_PER_DAY;
            if age_days >= max_age {
                secret_warnings.push(SecretAgeWarning {
                    serial,
                    target,
                    age_days,
                });
            }
        }
    }

    Ok(StatusReport {
        devices: state.devices.clone(),
        pending_rotations,
        cert_warnings,
        secret_warnings,
        policy: state.policy.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::hardware::{CertAlgorithm, CertSummary, DeviceSnapshot};
    use crate::core::store::{DeviceRole, RotationStatus};

    #[test]
    fn test_evaluate_status_flags_cert_expiry_and_pin_max_age_and_pending() {
        let state = RotateState {
            devices: vec![DeviceRecord {
                serial: 12345678,
                label: Some("primary".into()),
                role: DeviceRole::Active,
                last_seen_at: "2026-12-22T00:00:00Z".into(),
                snapshot: DeviceSnapshot {
                    serial: 12345678,
                    firmware: (5, 7, 1),
                    usb_enabled: vec!["PIV".into()],
                    nfc_enabled: vec!["PIV".into()],
                    piv_certs: vec![
                        CertSummary {
                            slot: PivSlot::Auth9a,
                            subject: "CN=ExpiringSoon".into(),
                            not_after_rfc3339: "2027-01-01T00:00:00Z".into(),
                            algorithm: CertAlgorithm::EccP256,
                        },
                        CertSummary {
                            slot: PivSlot::Sig9c,
                            subject: "CN=Healthy".into(),
                            not_after_rfc3339: "2028-01-01T00:00:00Z".into(),
                            algorithm: CertAlgorithm::EccP256,
                        },
                    ],
                    oath_accounts: vec![],
                    fido_pin_set: true,
                },
            }],
            rotations: vec![
                RotationRecord {
                    id: "rot-old-pin".into(),
                    created_at: "2026-06-01T00:00:00Z".into(),
                    updated_at: "2026-06-01T00:00:00Z".into(),
                    serial: 12345678,
                    target: "piv-pin".into(),
                    slot: None,
                    status: RotationStatus::Committed,
                    rollbackable: false,
                    retired_slot: None,
                    csr_path: None,
                    previous_active_serial: None,
                    mirrored_usb_prev: None,
                    mirrored_nfc_prev: None,
                },
                RotationRecord {
                    id: "rot-pending-cert".into(),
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
            ],
            policy: PolicyConfig {
                cert_warn_days: 30,
                pin_max_age_days: Some(90),
            },
        };

        let report = evaluate_status(&state, "2026-12-22T00:00:00Z").unwrap();
        assert_eq!(report.devices.len(), 1);
        assert_eq!(report.pending_rotations.len(), 1);
        assert_eq!(report.pending_rotations[0].id, "rot-pending-cert");

        assert_eq!(report.cert_warnings.len(), 1);
        assert_eq!(report.cert_warnings[0].serial, 12345678);
        assert_eq!(report.cert_warnings[0].slot, PivSlot::Auth9a);
        assert_eq!(report.cert_warnings[0].subject, "CN=ExpiringSoon");
        assert_eq!(report.cert_warnings[0].days_remaining, 10);

        assert_eq!(report.secret_warnings.len(), 1);
        assert_eq!(report.secret_warnings[0].serial, 12345678);
        assert_eq!(report.secret_warnings[0].target, "piv-pin");
        assert!(report.secret_warnings[0].age_days >= 200);
    }

    #[test]
    fn test_evaluate_status_uses_created_at_not_updated_at_for_secret_age() {
        let state = RotateState {
            devices: vec![],
            rotations: vec![RotationRecord {
                id: "rot-committed-later".into(),
                created_at: "2026-06-01T00:00:00Z".into(),
                updated_at: "2026-12-20T00:00:00Z".into(),
                serial: 12345678,
                target: "piv-pin".into(),
                slot: None,
                status: RotationStatus::Committed,
                rollbackable: false,
                retired_slot: None,
                csr_path: None,
                previous_active_serial: None,
                mirrored_usb_prev: None,
                mirrored_nfc_prev: None,
            }],
            policy: PolicyConfig {
                cert_warn_days: 30,
                pin_max_age_days: Some(90),
            },
        };

        let report = evaluate_status(&state, "2026-12-22T00:00:00Z").unwrap();
        assert_eq!(report.secret_warnings.len(), 1);
        assert!(report.secret_warnings[0].age_days >= 200);
    }
}
