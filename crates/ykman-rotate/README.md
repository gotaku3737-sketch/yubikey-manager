# ykman-rotate

Guided and scriptable credential, PIV certificate, and physical YubiKey rotation tool built on `yubikit` and `ykman`.

## Key Features

- **Zero plaintext secrets on disk or argv**: Secrets are supplied via stdin, environment variables, OS keyring references, or interactive prompts (`rpassword`). No plaintext secret value flags exist.
- **Reversible rotation lifecycle**: Rotations enter `pending` (or `pending-csr`) state with encrypted rollback payloads in your OS keyring (or retired PIV slots `0x82..=0x95` on firmware >= 5.7.0). Confirm with `commit` or revert with `rollback`.
- **Safety guards**: Blocks secret rotation when `<= 1` retry remains (unless `--force`), blocks overlapping uncommitted rotations on the same target/slot, and blocks destructive PIV overwrites when no retired backup slot is available (unless `--allow-irreversible`).
- **Agent & automation friendly**: Supports `--json` envelope output (`{ "ok", "data", "error" }`), `--dry-run`, `--non-interactive`, and `--generate`.

## Installation

```sh
cargo install --path crates/ykman-rotate
```

## Interactive Wizard

Run with no subcommand in a terminal to launch the guided wizard:

```sh
ykman-rotate
```

Passing `--non-interactive` with no subcommand exits with code `2`.

## Subcommands

### Secrets

Targets: `piv-pin`, `piv-puk`, `piv-mgmt-key`, `fido-pin`, `oath-password`.

```sh
# Generate a random PIV PIN using current PIN from keyring
ykman-rotate secret piv-pin --current-from-keyring --generate

# Rotate PIV management key from environment variables (dry run)
ykman-rotate --dry-run secret piv-mgmt-key \
  --current-env OLD_MGMT_KEY \
  --new-env NEW_MGMT_KEY \
  --mgmt-key-type aes256

# Read current FIDO PIN from stdin and generate a new one
printf '%s\n' "$CURRENT_PIN" | ykman-rotate secret fido-pin --current-stdin --generate
```

### PIV Certificates

Slots: `9a`, `9c`, `9d`, `9e`.

```sh
# Self-signed certificate rotation (backs up old key/cert to a retired slot on FW >= 5.7)
ykman-rotate cert self-signed --slot 9a --subject "CN=alice@example.com" --valid-days 365 --pin-from-keyring

# Two-step CSR rotation
ykman-rotate cert csr --slot 9a --subject "CN=alice@example.com" --out req.csr --pin-from-keyring
ykman-rotate cert finish --rotation-id <id> --cert signed.pem --pin-from-keyring

# Import PEM or PKCS#12
ykman-rotate cert import --slot 9d --input key.p12 --file-password-env P12_PASS --mgmt-key-from-keyring
```

### Physical YubiKey Management & Swap

```sh
ykman-rotate device register --label primary --role active
ykman-rotate device register --label backup --role standby
ykman-rotate device list
ykman-rotate device swap --from primary --to backup --mirror-config
```

`device swap` never wipes the source YubiKey.

### Rollback, Commit, and Status

```sh
ykman-rotate status
ykman-rotate rollback           # rolls back the most recent pending rotation
ykman-rotate rollback <id>
ykman-rotate commit <id>
ykman-rotate commit --all
ykman-rotate commit <id> --cleanup-retired-slot
```

## Agent / Automation Mode

Combine `--json`, `--dry-run`, `--non-interactive`, and `--generate` for deterministic scripting:

```sh
ykman-rotate --json --non-interactive status
ykman-rotate --json --non-interactive --dry-run secret piv-pin --current-from-keyring --generate
```

In `--json` mode:

- stdout always contains `{ "ok": bool, "data": ..., "error": ... }`.
- `generated_secret` is **never** printed to stdout. In interactive TTY mode, a generated secret is printed once with a reminder to save it immediately.

## Secret Input Flags

No plaintext secret value flags (such as `--pin` or `--new-pin`) are accepted. Supported sources:

- Current secret: `--current-stdin`, `--current-env <VAR>`, `--current-from-keyring`
- New secret: `--new-stdin`, `--new-env <VAR>`, `--generate`
- PIV PIN: `--pin-stdin`, `--pin-env <VAR>`, `--pin-from-keyring`
- PIV management key: `--mgmt-key-stdin`, `--mgmt-key-env <VAR>`, `--mgmt-key-from-keyring`
- Import file password: `--file-password-stdin`, `--file-password-env <VAR>`

## Rollback / Commit Lifecycle

1. Every rotation starts in `pending` (or `pending-csr` for `cert csr`).
2. Test the rotated credential, certificate, or swapped YubiKey.
3. Run `ykman-rotate rollback [id]` if anything fails, or `ykman-rotate commit [id|--all]` to purge rollback payloads and finalize the change.

## Exit Codes

| Code | Meaning |
|------|---------|
| `0` | Success |
| `1` | General, I/O, corrupt state, keyring, or hardware error |
| `2` | Usage error or missing required input in `--non-interactive` mode |
| `3` | Safety guard blocked the operation (low retries, uncommitted rotation, or irreversible overwrite) |
| `4` | Rollback unavailable (no matching pending rotation or missing rollback payload) |
