//! Clap argument definitions for `ykman-rotate`.
//!
//! No plaintext secret value flags exist on the command line; secrets are supplied
//! via stdin, environment variables, OS keyring references, or interactive prompts.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

use crate::core::hardware::{CertAlgorithm, MgmtKeyType, PivSlot, SecretTarget};
use crate::core::store::DeviceRole;

/// Safe, reversible rotation tool for YubiKey credentials, PIV certificates, and device assignments.
#[derive(Debug, Parser)]
#[command(name = "ykman-rotate", version, about, long_about = None)]
pub struct Cli {
    /// Target YubiKey serial number (or registered label for `device swap`).
    #[arg(long, global = true)]
    pub device: Option<String>,

    /// Emit machine-readable JSON envelope `{ "ok", "data", "error" }` on stdout.
    #[arg(long, global = true)]
    pub json: bool,

    /// Preview planned operations without mutating hardware or persistent state.
    #[arg(long, global = true)]
    pub dry_run: bool,

    /// Never prompt interactively; fail with exit code 2 if required input is missing.
    #[arg(long, global = true)]
    pub non_interactive: bool,

    #[command(subcommand)]
    pub command: Option<Command>,
}

/// Top-level subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Rotate a YubiKey credential (`piv-pin`, `piv-puk`, `piv-mgmt-key`, `fido-pin`, `oath-password`).
    Secret(SecretArgs),

    /// Rotate a PIV certificate and key pair (`self-signed`, `csr`, `finish`, `import`).
    Cert {
        #[command(subcommand)]
        command: CertCommand,
    },

    /// Register, list, or swap physical YubiKey assignments.
    Device {
        #[command(subcommand)]
        command: DeviceCommand,
    },

    /// Roll back a pending (or pending-CSR) rotation.
    Rollback(RollbackArgs),

    /// Commit one or all pending rotations and purge rollback payloads.
    Commit(CommitArgs),

    /// Show registered devices, pending rotations, and expiry/age warnings.
    Status,
}

/// Arguments for `ykman-rotate secret <target>`.
#[derive(Debug, Args)]
pub struct SecretArgs {
    /// Credential target (`piv-pin`, `piv-puk`, `piv-mgmt-key`, `fido-pin`, `oath-password`).
    pub target: SecretTarget,

    /// Read the current secret from stdin (trailing CR/LF trimmed).
    #[arg(long, conflicts_with_all = ["current_env", "current_from_keyring"])]
    pub current_stdin: bool,

    /// Read the current secret from the named environment variable.
    #[arg(long, value_name = "VAR", conflicts_with_all = ["current_stdin", "current_from_keyring"])]
    pub current_env: Option<String>,

    /// Look up the current secret from the OS keyring store.
    #[arg(long, conflicts_with_all = ["current_stdin", "current_env"])]
    pub current_from_keyring: bool,

    /// Read the new secret from stdin (trailing CR/LF trimmed).
    #[arg(long, conflicts_with_all = ["new_env", "generate"])]
    pub new_stdin: bool,

    /// Read the new secret from the named environment variable.
    #[arg(long, value_name = "VAR", conflicts_with_all = ["new_stdin", "generate"])]
    pub new_env: Option<String>,

    /// Generate a cryptographically random new secret.
    #[arg(long, conflicts_with_all = ["new_stdin", "new_env"])]
    pub generate: bool,

    /// Read the PIV PIN from stdin when needed for PIN-protected management key rotation.
    #[arg(long, conflicts_with_all = ["pin_env", "pin_from_keyring"])]
    pub pin_stdin: bool,

    /// Read the PIV PIN from the named environment variable when needed.
    #[arg(long, value_name = "VAR", conflicts_with_all = ["pin_stdin", "pin_from_keyring"])]
    pub pin_env: Option<String>,

    /// Look up the PIV PIN from the OS keyring store when needed.
    #[arg(long, conflicts_with_all = ["pin_stdin", "pin_env"])]
    pub pin_from_keyring: bool,

    /// Target management key algorithm (`tdes`, `aes128`, `aes192`, `aes256`).
    #[arg(long, value_name = "TYPE")]
    pub mgmt_key_type: Option<MgmtKeyType>,

    /// Require physical touch when using the rotated PIV management key.
    #[arg(long)]
    pub mgmt_key_touch: Option<bool>,

    /// Override retry-counter safety guard (when <= 1 retry remains).
    #[arg(long)]
    pub force: bool,
}

/// Shared PIV authentication input flags (no plaintext secret values on argv).
#[derive(Debug, Args, Default)]
pub struct PivAuthArgs {
    /// Read the PIV PIN from stdin (trailing CR/LF trimmed).
    #[arg(long, conflicts_with_all = ["pin_env", "pin_from_keyring"])]
    pub pin_stdin: bool,

    /// Read the PIV PIN from the named environment variable.
    #[arg(long, value_name = "VAR", conflicts_with_all = ["pin_stdin", "pin_from_keyring"])]
    pub pin_env: Option<String>,

    /// Look up the PIV PIN from the OS keyring store.
    #[arg(long, conflicts_with_all = ["pin_stdin", "pin_env"])]
    pub pin_from_keyring: bool,

    /// Read the PIV management key from stdin (trailing CR/LF trimmed).
    #[arg(long, conflicts_with_all = ["mgmt_key_env", "mgmt_key_from_keyring"])]
    pub mgmt_key_stdin: bool,

    /// Read the PIV management key from the named environment variable.
    #[arg(long, value_name = "VAR", conflicts_with_all = ["mgmt_key_stdin", "mgmt_key_from_keyring"])]
    pub mgmt_key_env: Option<String>,

    /// Look up the PIV management key from the OS keyring store.
    #[arg(long, conflicts_with_all = ["mgmt_key_stdin", "mgmt_key_env"])]
    pub mgmt_key_from_keyring: bool,
}

/// Subcommands for `ykman-rotate cert`.
#[derive(Debug, Subcommand)]
pub enum CertCommand {
    /// Generate a new key pair and self-signed certificate in a PIV slot.
    SelfSigned(CertSelfSignedArgs),

    /// Generate a new key pair and CSR for CA signing (two-step rotation).
    Csr(CertCsrArgs),

    /// Complete a pending CSR rotation by installing the CA-signed certificate PEM.
    Finish(CertFinishArgs),

    /// Import a key and certificate file (PEM or PKCS#12) into a PIV slot.
    Import(CertImportArgs),
}

/// Arguments for `ykman-rotate cert self-signed`.
#[derive(Debug, Args)]
pub struct CertSelfSignedArgs {
    /// Target PIV slot (`9a`, `9c`, `9d`, `9e`).
    #[arg(long)]
    pub slot: PivSlot,

    /// X.509 subject DN (e.g. `CN=alice@example.com`).
    #[arg(long)]
    pub subject: Option<String>,

    /// Certificate validity period in days.
    #[arg(long, default_value_t = 365)]
    pub valid_days: u32,

    /// Key algorithm (`eccp256`, `eccp384`, `rsa2048`, `rsa3072`, `rsa4096`, `ed25519`).
    #[arg(long)]
    pub algorithm: Option<CertAlgorithm>,

    /// Allow overwriting an existing slot without a retired-slot backup (firmware < 5.7 or full retired slots).
    #[arg(long)]
    pub allow_irreversible: bool,

    #[command(flatten)]
    pub auth: PivAuthArgs,
}

/// Arguments for `ykman-rotate cert csr`.
#[derive(Debug, Args)]
pub struct CertCsrArgs {
    /// Target PIV slot (`9a`, `9c`, `9d`, `9e`).
    #[arg(long)]
    pub slot: PivSlot,

    /// X.509 subject DN (e.g. `CN=alice@example.com`).
    #[arg(long)]
    pub subject: Option<String>,

    /// Key algorithm (`eccp256`, `eccp384`, `rsa2048`, `rsa3072`, `rsa4096`, `ed25519`).
    #[arg(long)]
    pub algorithm: Option<CertAlgorithm>,

    /// Optional output path for the generated PEM CSR.
    #[arg(long)]
    pub out: Option<PathBuf>,

    /// Allow overwriting an existing slot without a retired-slot backup.
    #[arg(long)]
    pub allow_irreversible: bool,

    #[command(flatten)]
    pub auth: PivAuthArgs,
}

/// Arguments for `ykman-rotate cert finish`.
#[derive(Debug, Args)]
pub struct CertFinishArgs {
    /// Rotation ID returned by `cert csr`.
    #[arg(long)]
    pub rotation_id: String,

    /// Path to the CA-signed certificate PEM file.
    #[arg(long)]
    pub cert: PathBuf,

    #[command(flatten)]
    pub auth: PivAuthArgs,
}

/// Arguments for `ykman-rotate cert import`.
#[derive(Debug, Args)]
pub struct CertImportArgs {
    /// Target PIV slot (`9a`, `9c`, `9d`, `9e`).
    #[arg(long)]
    pub slot: PivSlot,

    /// Path to the PEM or PKCS#12 file to import.
    #[arg(long)]
    pub input: PathBuf,

    /// Read the import file password from stdin (trailing CR/LF trimmed).
    #[arg(long, conflicts_with = "file_password_env")]
    pub file_password_stdin: bool,

    /// Read the import file password from the named environment variable.
    #[arg(long, value_name = "VAR", conflicts_with = "file_password_stdin")]
    pub file_password_env: Option<String>,

    /// Allow overwriting an existing slot without a retired-slot backup.
    #[arg(long)]
    pub allow_irreversible: bool,

    #[command(flatten)]
    pub auth: PivAuthArgs,
}

/// Subcommands for `ykman-rotate device`.
#[derive(Debug, Subcommand)]
pub enum DeviceCommand {
    /// Register or refresh a connected YubiKey in `rotate-state.json`.
    Register(DeviceRegisterArgs),

    /// List registered YubiKeys.
    List,

    /// Non-destructively swap the active role from one YubiKey to another.
    Swap(DeviceSwapArgs),
}

/// Arguments for `ykman-rotate device register`.
#[derive(Debug, Args)]
pub struct DeviceRegisterArgs {
    /// Friendly label for the registered YubiKey.
    #[arg(long)]
    pub label: Option<String>,

    /// Assigned role (`active`, `standby`, `previous`, `retired`).
    #[arg(long, default_value = "standby")]
    pub role: DeviceRole,
}

/// Arguments for `ykman-rotate device swap`.
#[derive(Debug, Args)]
pub struct DeviceSwapArgs {
    /// Source YubiKey serial number or registered label.
    #[arg(long)]
    pub from: String,

    /// Destination YubiKey serial number or registered label.
    #[arg(long)]
    pub to: String,

    /// Mirror missing USB/NFC application enablement flags from source to destination.
    #[arg(long)]
    pub mirror_config: bool,

    /// Mirror public PIV certificates where keys already exist on destination.
    #[arg(long)]
    pub mirror_piv_certs: bool,

    #[command(flatten)]
    pub auth: PivAuthArgs,
}

/// Arguments for `ykman-rotate rollback [id]`.
#[derive(Debug, Args)]
pub struct RollbackArgs {
    /// Optional rotation ID (defaults to the most recent pending rotation).
    pub id: Option<String>,

    /// Override retry-counter or irreversible guards during rollback.
    #[arg(long)]
    pub force: bool,

    #[command(flatten)]
    pub auth: PivAuthArgs,
}

/// Arguments for `ykman-rotate commit [id|--all]`.
#[derive(Debug, Args)]
pub struct CommitArgs {
    /// Rotation ID to commit.
    #[arg(conflicts_with = "all")]
    pub id: Option<String>,

    /// Commit all pending rotations.
    #[arg(long, conflicts_with = "id")]
    pub all: bool,

    /// Clear retired PIV backup slot certificates/keys when committing certificate rotations.
    #[arg(long)]
    pub cleanup_retired_slot: bool,
}
