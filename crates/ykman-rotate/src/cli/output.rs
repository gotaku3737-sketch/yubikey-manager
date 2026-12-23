//! Human-readable and `--json` envelope output rendering.
//!
//! In `--json` mode, responses always use `{ "ok": bool, "data": ..., "error": ... }`
//! and never include plaintext generated secrets. In interactive human mode, a newly
//! generated secret is printed **once** with a clear reminder to save it immediately.

use std::io::IsTerminal;

use serde::Serialize;

use crate::core::rollback::{CommitResult, RollbackResult};
use crate::core::rotate_cert::CertRotateResult;
use crate::core::rotate_device::DeviceSwapResult;
use crate::core::rotate_secret::SecretRotateResult;
use crate::core::status::StatusReport;
use crate::core::store::DeviceRecord;
use crate::error::RotateError;

/// Standard JSON output envelope for `--json` mode.
#[derive(Debug, Serialize)]
pub struct JsonEnvelope<'a, T: Serialize> {
    pub ok: bool,
    pub data: Option<&'a T>,
    pub error: Option<JsonError<'a>>,
}

/// Structured error payload inside [`JsonEnvelope`].
#[derive(Debug, Serialize)]
pub struct JsonError<'a> {
    pub code: i32,
    pub message: &'a str,
}

/// Prints a successful JSON envelope to stdout.
pub fn print_json_ok<T: Serialize>(data: &T) -> Result<(), RotateError> {
    let envelope = JsonEnvelope {
        ok: true,
        data: Some(data),
        error: None,
    };
    let text = serde_json::to_string_pretty(&envelope)
        .map_err(|err| RotateError::StateCorrupt(format!("Failed to serialize JSON output: {err}")))?;
    println!("{text}");
    Ok(())
}

/// Prints an error JSON envelope to stdout.
pub fn print_json_err(err: &RotateError) {
    let msg = err.to_string();
    let envelope: JsonEnvelope<'_, ()> = JsonEnvelope {
        ok: false,
        data: None,
        error: Some(JsonError {
            code: err.exit_code(),
            message: &msg,
        }),
    };
    if let Ok(text) = serde_json::to_string_pretty(&envelope) {
        println!("{text}");
    }
}

/// Renders a [`SecretRotateResult`].
///
/// `generated_secret` is **never** emitted in `--json` mode and is printed once
/// only in interactive TTY human mode.
pub fn print_secret_result(res: &SecretRotateResult, json: bool) -> Result<(), RotateError> {
    if json {
        return print_json_ok(res);
    }
    let stdout = std::io::stdout();
    let is_tty = stdout.is_terminal();
    let mut handle = stdout.lock();
    write_secret_result(&mut handle, res, is_tty)
}

/// Writes the human-readable rendering of a [`SecretRotateResult`] to `out`.
pub fn write_secret_result(
    out: &mut impl std::io::Write,
    res: &SecretRotateResult,
    is_tty: bool,
) -> Result<(), RotateError> {
    writeln!(out, "{}", res.message)?;
    if let Some(id) = &res.rotation_id {
        writeln!(out, "Rotation ID: {id}")?;
        writeln!(
            out,
            "Status: pending (run `ykman-rotate commit {id}` or `ykman-rotate rollback {id}`)"
        )?;
    }
    if let Some(retries) = res.retries_remaining {
        writeln!(out, "Retries remaining: {retries}")?;
    }
    if !res.dry_run
        && let Some(secret) = &res.generated_secret
    {
        if is_tty {
            writeln!(
                out,
                "Generated secret (shown once — save it now): {}",
                secret.as_str()
            )?;
        } else {
            writeln!(
                out,
                "Generated secret was stored in your OS keyring (not printed to non-TTY stdout)."
            )?;
        }
    }
    Ok(())
}

/// Renders a [`CertRotateResult`].
pub fn print_cert_result(res: &CertRotateResult, json: bool) -> Result<(), RotateError> {
    if json {
        return print_json_ok(res);
    }

    println!("{}", res.message);
    if let Some(id) = &res.rotation_id {
        println!("Rotation ID: {id}");
    }
    if let Some(status) = res.status {
        println!("Status: {status}");
    }
    if let Some(retired) = res.retired_slot {
        println!("Backup retired slot: 0x{retired:02X}");
    }
    println!("Rollbackable: {}", res.rollbackable);
    if let Some(csr) = &res.csr_pem {
        println!("\n{csr}");
    }
    Ok(())
}

/// Renders a [`DeviceRecord`].
pub fn print_device_record(rec: &DeviceRecord, json: bool) -> Result<(), RotateError> {
    if json {
        return print_json_ok(rec);
    }
    let label = rec.label.as_deref().unwrap_or("-");
    let (maj, min, pat) = rec.snapshot.firmware;
    println!(
        "Registered device {} (label: {label}, role: {}, firmware: {maj}.{min}.{pat})",
        rec.serial, rec.role
    );
    Ok(())
}

/// Renders a list of registered [`DeviceRecord`] entries.
pub fn print_device_list(devices: &[DeviceRecord], json: bool) -> Result<(), RotateError> {
    if json {
        return print_json_ok(&devices);
    }
    if devices.is_empty() {
        println!("No devices registered.");
        return Ok(());
    }
    for rec in devices {
        let label = rec.label.as_deref().unwrap_or("-");
        let (maj, min, pat) = rec.snapshot.firmware;
        println!(
            "{}  role={}  label={}  fw={maj}.{min}.{pat}  last_seen={}",
            rec.serial, rec.role, label, rec.last_seen_at
        );
    }
    Ok(())
}

/// Renders a [`DeviceSwapResult`].
pub fn print_device_swap(res: &DeviceSwapResult, json: bool) -> Result<(), RotateError> {
    if json {
        return print_json_ok(res);
    }
    if res.dry_run {
        println!(
            "Dry run: would swap active role from {} to {}",
            res.from_serial, res.to_serial
        );
    } else {
        println!(
            "Swapped active role from {} to {}",
            res.from_serial, res.to_serial
        );
    }
    if let Some(id) = &res.rotation_id {
        println!("Rotation ID: {id}");
    }
    if res.from_offline {
        println!("Note: source device {} was offline; used cached snapshot.", res.from_serial);
    }
    if res.mirrored_config {
        println!("Mirrored missing USB/NFC application configuration to destination.");
    }
    if !res.mirrored_piv_certs.is_empty() {
        let slots: Vec<&str> = res.mirrored_piv_certs.iter().map(|s| s.as_str()).collect();
        println!("Mirrored PIV certificates for slots: {}", slots.join(", "));
    }
    if !res.diff.manual_checklist.is_empty() {
        println!("Manual checklist:");
        for item in &res.diff.manual_checklist {
            println!("  - {item}");
        }
    }
    Ok(())
}

/// Renders a [`RollbackResult`].
pub fn print_rollback_result(res: &RollbackResult, json: bool) -> Result<(), RotateError> {
    if json {
        return print_json_ok(res);
    }
    println!("{}", res.message);
    Ok(())
}

/// Renders a [`CommitResult`].
pub fn print_commit_result(res: &CommitResult, json: bool) -> Result<(), RotateError> {
    if json {
        return print_json_ok(res);
    }
    if res.committed_ids.is_empty() {
        println!("No pending rotations to commit.");
    } else {
        println!("Committed rotations: {}", res.committed_ids.join(", "));
    }
    if !res.cleaned_retired_slots.is_empty() {
        let slots: Vec<String> = res
            .cleaned_retired_slots
            .iter()
            .map(|s| format!("0x{s:02X}"))
            .collect();
        println!("Cleaned retired slots: {}", slots.join(", "));
    }
    Ok(())
}

/// Renders a [`StatusReport`].
pub fn print_status_report(report: &StatusReport, json: bool) -> Result<(), RotateError> {
    if json {
        return print_json_ok(report);
    }

    println!("Devices: {}", report.devices.len());
    for rec in &report.devices {
        let label = rec.label.as_deref().unwrap_or("-");
        let (maj, min, pat) = rec.snapshot.firmware;
        println!(
            "  - {} (role: {}, label: {}, fw: {maj}.{min}.{pat})",
            rec.serial, rec.role, label
        );
    }

    println!("Pending rotations: {}", report.pending_rotations.len());
    for rot in &report.pending_rotations {
        println!(
            "  - {} (device: {}, target: {}, status: {}, rollbackable: {})",
            rot.id, rot.serial, rot.target, rot.status, rot.rollbackable
        );
    }

    if !report.cert_warnings.is_empty() {
        println!("Certificate expiry warnings:");
        for w in &report.cert_warnings {
            println!(
                "  - device {} slot {} ({}): {} days remaining",
                w.serial, w.slot, w.subject, w.days_remaining
            );
        }
    }

    if !report.secret_warnings.is_empty() {
        println!("Secret age warnings:");
        for w in &report.secret_warnings {
            println!(
                "  - device {} target {}: {} days old",
                w.serial, w.target, w.age_days
            );
        }
    }
    Ok(())
}
