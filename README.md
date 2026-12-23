# yubikey-manager (`ykman` + `ykman-rotate`)

This repository is a fork of Yubico's [`yubikey-manager`](https://github.com/Yubico/yubikey-manager) that adds **`ykman-rotate`**, a safe, reversible credential, PIV certificate, and physical YubiKey rotation CLI and library.

- For the upstream `ykman` CLI documentation, see [README.adoc](README.adoc).
- For full `ykman-rotate` documentation, see [crates/ykman-rotate/README.md](crates/ykman-rotate/README.md).

## Quick Start: `ykman-rotate`

### Install

```sh
cargo install --path crates/ykman-rotate
```

### Interactive Wizard

```sh
ykman-rotate
```

### Common Commands

```sh
# Check registered devices, pending rotations, and expiry/age warnings
ykman-rotate status

# Rotate a credential with a generated value
ykman-rotate secret piv-pin --current-from-keyring --generate

# Rotate a PIV certificate (backs up old key/cert to a retired slot on FW >= 5.7.0)
ykman-rotate cert self-signed --slot 9a --subject "CN=alice@example.com" --pin-from-keyring

# Register and non-destructively swap YubiKeys
ykman-rotate device register --label primary --role active
ykman-rotate device register --label backup --role standby
ykman-rotate device swap --from primary --to backup

# Revert or finalize pending rotations
ykman-rotate rollback
ykman-rotate commit --all
```

### Automation / Agent Mode

```sh
ykman-rotate --json --non-interactive status
ykman-rotate --json --non-interactive --dry-run secret piv-pin --current-from-keyring --generate
```

Plaintext secrets are never accepted as CLI argument values and are never emitted in `--json` output.

### Exit Codes

- `0` — Success
- `1` — General / hardware / I/O / keyring error
- `2` — Usage error or missing input in `--non-interactive` mode
- `3` — Safety guard blocked
- `4` — Rollback unavailable
