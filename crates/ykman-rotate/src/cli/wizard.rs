//! Default interactive wizard when `ykman-rotate` is invoked without a subcommand.

use std::io::{self, BufRead, IsTerminal, Write};
use std::path::PathBuf;
use std::str::FromStr;

use crate::cli::args::{
    CertCommand, CertImportArgs, CertSelfSignedArgs, Cli, Command, CommitArgs, DeviceCommand,
    DeviceRegisterArgs, DeviceSwapArgs, PivAuthArgs, RollbackArgs, SecretArgs,
};
use crate::core::hardware::{PivSlot, SecretTarget};
use crate::core::store::DeviceRole;
use crate::error::RotateError;

fn prompt_line(label: &str) -> Result<String, RotateError> {
    print!("{label}: ");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    Ok(line.trim().to_string())
}

fn prompt_yes_no(label: &str, default_yes: bool) -> Result<bool, RotateError> {
    let ans = prompt_line(label)?;
    if ans.is_empty() {
        return Ok(default_yes);
    }
    Ok(ans.eq_ignore_ascii_case("y") || ans.eq_ignore_ascii_case("yes"))
}

fn prompt_piv_auth_source() -> Result<PivAuthArgs, RotateError> {
    let use_keyring = prompt_yes_no("Use PIV credentials from OS keyring? [y/N]", false)?;
    Ok(PivAuthArgs {
        pin_from_keyring: use_keyring,
        mgmt_key_from_keyring: use_keyring,
        ..PivAuthArgs::default()
    })
}

/// Prompts the user interactively to build a [`Cli`] command selection.
///
/// Refuses with [`RotateError::MissingInput`] (exit code `2`) when `--non-interactive`
/// is set or stdin is not a terminal.
pub fn run_wizard(base: &Cli) -> Result<Command, RotateError> {
    if base.non_interactive {
        return Err(RotateError::MissingInput(
            "No subcommand provided in --non-interactive mode".into(),
        ));
    }
    if !io::stdin().is_terminal() {
        return Err(RotateError::MissingInput(
            "Interactive wizard requires a TTY; specify a subcommand instead".into(),
        ));
    }

    println!("ykman-rotate interactive wizard");
    println!("  1) Rotate a secret (PIN, PUK, management key, FIDO PIN, OATH password)");
    println!("  2) Rotate a PIV certificate (self-signed or import)");
    println!("  3) Manage devices (register, list, swap)");
    println!("  4) Roll back a pending rotation");
    println!("  5) Commit pending rotation(s)");
    println!("  6) Show status");

    let choice = prompt_line("Select an option [1-6]")?;
    match choice.as_str() {
        "1" => {
            let target_str = prompt_line(
                "Target (piv-pin, piv-puk, piv-mgmt-key, fido-pin, oath-password)",
            )?;
            let target = SecretTarget::from_str(&target_str)?;
            let pin_from_keyring = if target == SecretTarget::PivMgmtKey {
                prompt_yes_no(
                    "Use PIV PIN from OS keyring for PIN-protected management key? [y/N]",
                    false,
                )?
            } else {
                false
            };
            let current_from_keyring = if pin_from_keyring {
                false
            } else {
                prompt_yes_no("Use current secret from OS keyring? [y/N]", false)?
            };
            let generate = prompt_yes_no("Generate a new random secret? [Y/n]", true)?;
            Ok(Command::Secret(SecretArgs {
                target,
                current_stdin: false,
                current_env: None,
                current_from_keyring,
                new_stdin: false,
                new_env: None,
                generate,
                pin_stdin: false,
                pin_env: None,
                pin_from_keyring,
                mgmt_key_type: None,
                mgmt_key_touch: None,
                force: false,
            }))
        }
        "2" => {
            let mode = prompt_line("Mode (self-signed or import)")?;
            let slot_str = prompt_line("PIV slot (9a, 9c, 9d, 9e)")?;
            let slot = PivSlot::from_str(&slot_str)?;
            match mode.as_str() {
                "self-signed" => {
                    let subject = prompt_line("Subject DN (blank for default)")?;
                    let subject = if subject.is_empty() {
                        None
                    } else {
                        Some(subject)
                    };
                    let auth = prompt_piv_auth_source()?;
                    Ok(Command::Cert {
                        command: CertCommand::SelfSigned(CertSelfSignedArgs {
                            slot,
                            subject,
                            valid_days: 365,
                            algorithm: None,
                            allow_irreversible: false,
                            auth,
                        }),
                    })
                }
                "import" => {
                    let path = prompt_line("Path to PEM/PKCS#12 file")?;
                    let auth = prompt_piv_auth_source()?;
                    Ok(Command::Cert {
                        command: CertCommand::Import(CertImportArgs {
                            slot,
                            input: PathBuf::from(path),
                            file_password_stdin: false,
                            file_password_env: None,
                            allow_irreversible: false,
                            auth,
                        }),
                    })
                }
                other => Err(RotateError::Usage(format!(
                    "Unsupported wizard cert mode: {other}"
                ))),
            }
        }
        "3" => {
            let action = prompt_line("Device action (register, list, swap)")?;
            match action.as_str() {
                "register" => {
                    let label = prompt_line("Label (optional)")?;
                    let role_str = prompt_line("Role (active, standby, previous, retired) [standby]")?;
                    let role = if role_str.is_empty() {
                        DeviceRole::Standby
                    } else {
                        DeviceRole::from_str(&role_str)?
                    };
                    Ok(Command::Device {
                        command: DeviceCommand::Register(DeviceRegisterArgs {
                            label: if label.is_empty() { None } else { Some(label) },
                            role,
                        }),
                    })
                }
                "list" => Ok(Command::Device {
                    command: DeviceCommand::List,
                }),
                "swap" => {
                    let from = prompt_line("Source device (serial or label)")?;
                    let to = prompt_line("Destination device (serial or label)")?;
                    Ok(Command::Device {
                        command: DeviceCommand::Swap(DeviceSwapArgs {
                            from,
                            to,
                            mirror_config: false,
                            mirror_piv_certs: false,
                            auth: PivAuthArgs::default(),
                        }),
                    })
                }
                other => Err(RotateError::Usage(format!(
                    "Unsupported wizard device action: {other}"
                ))),
            }
        }
        "4" => {
            let id = prompt_line("Rotation ID (blank for most recent pending)")?;
            let auth = prompt_piv_auth_source()?;
            Ok(Command::Rollback(RollbackArgs {
                id: if id.is_empty() { None } else { Some(id) },
                force: false,
                auth,
            }))
        }
        "5" => {
            let id = prompt_line("Rotation ID (blank to commit all pending)")?;
            if id.is_empty() {
                Ok(Command::Commit(CommitArgs {
                    id: None,
                    all: true,
                    cleanup_retired_slot: false,
                }))
            } else {
                Ok(Command::Commit(CommitArgs {
                    id: Some(id),
                    all: false,
                    cleanup_retired_slot: false,
                }))
            }
        }
        "6" => Ok(Command::Status),
        other => Err(RotateError::Usage(format!(
            "Invalid wizard selection: {other}"
        ))),
    }
}
