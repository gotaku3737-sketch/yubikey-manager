# `ykman-rotate` Design Specification

**Date:** 2026-12-22
**Status:** Draft (pending review & approval)
**Location:** `crates/ykman-rotate` (new workspace member in `yubikey-manager` v6.0)

## Intent & Why

Managing YubiKey rotation today requires memorizing multiple low-level `ykman` commands across PIV, FIDO2, and OATH, manually tracking which credentials changed, and having no built-in safety net if a rotation breaks access.

`ykman-rotate` makes it simple for an **individual** (user-first) and safe for an **AI agent or script** (agent-second) to rotate YubiKey credentials one-by-one:
- PINs, passwords, and management keys (PIV PIN/PUK/management key, FIDO2 PIN, OATH password)
- PIV keys and certificates (`9a`, `9c`, `9d`, `9e`)
- Physical YubiKey swaps between primary and backup keys

Every rotation supports rolling back to the previous state if something goes wrong, and a `commit` step cleans up temporary rollback secrets once the user or agent verifies access works.

Because this repository is now its own fork/subproject built on top of `yubikey-manager` v6.0, `ykman-rotate` lives as a standalone Rust workspace crate reusing `yubikit` and `ykman` directly.

## Goals, Non-Goals, and Anti-Goals

### Goals
- **Guided, user-first UX:** Running `ykman-rotate` with no subcommand launches a simple interactive wizard that checks connected hardware, shows pending rollbacks or due items, and walks through rotating one item at a time.
- **Composable direct subcommands:** Every workflow is available directly (`secret`, `cert`, `device`, `rollback`, `commit`, `status`) so users and agents can rotate a single module without running all three.
- **Agent-second non-interactive interface:** Global `--json`, `--dry-run`, and `--non-interactive` flags, deterministic exit codes, and secret inputs via `--generate`, OS keyring (`ykman::appdata`), stdin, or environment variables—never requiring plaintext secrets in CLI `argv`.
- **Safe, reversible rotations:**
  - Secrets: OS keyring-encrypted rollback journal reusing `ykman::appdata` Fernet encryption.
  - PIV certificates: On YubiKey firmware `>= 5.7.0`, automatically archive the old private key into a free retired slot (`82`–`95`) via `move_key` and back up the old certificate PEM so rollback restores both key and certificate.
  - Physical YubiKey swaps: Registry-based role swap (`active` / `standby` / `previous`) with parity diffing and optional mirroring of USB/NFC config and PIV certs—never wiping the old key.
  - `commit` / `purge`: Explicitly marks verified rotations as committed and deletes stored rollback secrets.
- **Pre-flight safety guards:** Inspect PIN/PUK retry counters before mutating and refuse if remaining retries are `<= 1` unless `--force` is passed.
- **Status & scheduling:** Track rotation history, device registry, and configurable certificate-expiry / PIN-age thresholds (default: 30-day certificate expiry warning, optional PIN rotation cadence) so `status` highlights what is due for both humans and agents.

### Non-Goals (v1)
- OpenPGP (User/Admin PINs), OTP (static password / challenge-response), YubiHSM Auth, and Security Domain (SCP) rotations (deferred to future versions).
- Automated ACME / SCEP / CA server network integration (the CSR workflow outputs a PEM CSR and later imports the CA-signed PEM/DER certificate).
- Extracting hardware-bound private keys, FIDO2 resident credentials, or OATH secrets from a YubiKey (impossible by hardware design).
- Automatic wiping or factory-resetting of a retired/old YubiKey during a physical swap.

### Anti-Goals
- Never write plaintext PINs, passwords, management keys, or private keys to disk, logs, or JSON stdout.
- Never hang on interactive TTY prompts when `--non-interactive` is set.
- Never silently overwrite an un-restorable PIV private key on pre-5.7 firmware without explicit user confirmation (or `--allow-irreversible`).
- Never risk locking a YubiKey by attempting PIN/PUK changes when remaining retries are critically low (`<= 1`).

## Constraints

- **Workspace & Toolchain:** New Rust workspace member `crates/ykman-rotate` producing the `ykman-rotate` binary. Rust Edition 2024, MSRV `1.89` (matching root `Cargo.toml`).
- **Existing Dependencies Only:** Reuses internal workspace crates (`yubikit`, `ykman`) and existing `[workspace.dependencies]` (`clap`, `rpassword`, `serde`, `serde_json`, `jiff`, `getrandom`, `zeroize`, `x509-cert`, `anyhow`, `thiserror`, `log`, `assert_cmd`, `predicates`, `tempfile`).
- **Hardware APIs & Firmware Limits:**
  - `yubikit::piv::PivSession`: `change_pin`, `change_puk`, `set_management_key`, `generate_key`, `put_certificate`, and `move_key` (requires YubiKey firmware `>= 5.7.0` and at least one free retired slot in `0x82`–`0x95`).
  - `yubikit::ctap2::client_pin::ClientPin`: `get_pin_retries`, `set_pin`, `change_pin`.
  - `yubikit::oath::OathSession`: `has_key`, `locked`, `derive_key`, `validate`, `set_key`, `unset_key`, `list_credentials`.
  - `yubikit::management`: device info and USB/NFC capability toggles.
- **Persistent Encrypted Storage:** Reuses `ykman::appdata` (JSON under the XDG data dir with Fernet `AES-128-CBC + HMAC-SHA256` encryption keyed by the OS keyring: macOS Keychain, Linux Secret Service, Windows Credential Manager).

## Approaches Considered

1. **Approach 1 (Selected): Self-contained `crates/ykman-rotate` calling `yubikit` + `ykman` directly behind a mockable `HardwareOps` trait**
   - Clean layering into `core/` (rotation engine, rollback journal, policy/status evaluator, parity diffing), `hw/` (concrete `yubikit`/`ykman` implementation), and `cli/` (wizard + `clap` subcommands).
   - **Pros:** Clean subproject modularity, single smartcard session for atomic pre-flight + mutation, no subprocess secret-passing hacks, and 100% unit-testable in memory via `MockHardwareOps` without physical hardware.
   - **Cons:** Duplicates a small amount of CLI prompt/formatting boilerplate compared to `ykman-cli`.

2. **Approach 2 (Rejected): Subprocess orchestrator wrapping the `ykman` binary**
   - Shells out to `ykman` CLI subcommands for hardware operations while storing state in Rust.
   - **Trade-off:** Brittle stdout/stderr parsing, awkward/risky secret piping to child processes, inability to hold one smartcard session across pre-flight and mutation, and runtime dependency on `ykman` being on `PATH`.

3. **Approach 3 (Rejected): Extract shared CLI helpers into a `crates/ykman-cli-common` crate**
   - Refactors `ykman-cli` to share prompt, context, and rendering helpers with `ykman-rotate`.
   - **Trade-off:** Avoids duplicating minor CLI helpers, but couples the new rotation subproject tightly to `ykman-cli`'s internal command structure for minimal benefit.

## Architecture & Module Layout

```text
crates/ykman-rotate/
├── Cargo.toml
└── src/
    ├── main.rs               # CLI entry point, global flags, exit code mapping
    ├── core/
    │   ├── mod.rs
    │   ├── hardware.rs       # HardwareOps trait + value types (snapshots, slot info, retries)
    │   ├── store.rs          # state.json (metadata/history/policy) + keyring-encrypted secrets.json
    │   ├── rotate_secret.rs  # PIV PIN/PUK/mgmt-key, FIDO2 PIN, OATH password rotation
    │   ├── rotate_cert.rs    # PIV cert rotation (self-signed, 2-step CSR, PEM/PKCS#12 import)
    │   ├── rotate_device.rs  # Device registry (register/list/swap) + parity diffing
    │   ├── rollback.rs       # Unified rollback + commit/purge
    │   └── status.rs         # Due-date, cert expiry, pending rollback & registry evaluation
    ├── hw/
    │   ├── mod.rs
    │   └── yubikit_ops.rs    # HardwareOps impl using ykman + yubikit
    └── cli/
        ├── mod.rs
        ├── args.rs           # clap subcommand and flag definitions
        ├── wizard.rs         # Default interactive wizard (`ykman-rotate`)
        ├── secret_input.rs   # Masked prompt / --generate / stdin / env / keyring resolver
        └── output.rs         # Human tables & --json envelope renderer
```

### Exit Codes
| Code | Meaning |
|------|---------|
| `0` | Success (including `--dry-run` when pre-flight passes) |
| `1` | General or hardware error |
| `2` | Usage error or missing required input under `--non-interactive` |
| `3` | Safety guard blocked (e.g., retry count `<= 1` without `--force`, or pre-5.7 irreversible PIV rotation without confirmation/`--allow-irreversible`) |
| `4` | Rollback unavailable (no matching rotation, already committed/rolled back, or missing encrypted secret) |

### Global Flags
- `--device <SERIAL|LABEL>`: Target a specific YubiKey by serial number or registered label.
- `--json`: Emit structured JSON on stdout (no ANSI colors, no secret values).
- `--dry-run`: Run discovery, pre-flight checks, parity diffs, and print the planned actions without mutating hardware or persistent state.
- `--non-interactive`: Never prompt on stdin/TTY; fail with exit code `2` (or `3` for confirmation guards) if required input or acknowledgement is missing.

### Persistent State (`core/store.rs`)
Stored under `<dirs::data_dir()>/ykman/` (leaving `crates/ykman/src/appdata.rs` untouched):
- **`rotate-state.json` (plain JSON, atomic write):**
  - `devices`: list of registered keys (`serial`, `label`, `role`: `active | standby | previous | retired`, `last_seen_at`, `snapshot`).
  - `rotations`: ordered history (`id`, `created_at`, `updated_at`, `serial`, `target`, `status`: `pending_csr | pending | committed | rolled_back`, `rollbackable`, target-specific metadata such as `slot`, `retired_slot`, `csr_path`, `previous_active_serial`).
  - `policy`: `{ cert_warn_days: 30, pin_max_age_days: null }`.
- **`rotate-current.json` (Fernet-encrypted via `AppData::new("rotate-current")`):**
  - Keyed by `(serial, target)`.
  - Stores the active current secret for PIV PIN/PUK/management key, FIDO2 PIN, and OATH password so `--current-from-keyring` works uniformly across all three modules.
  - For `oath-password`, falls back to `ykman`'s existing `AppData::new("oath_keys")` if no entry exists in `rotate-current.json`.
  - Retained across `commit` so future rotations and agent workflows can reuse it via `--current-from-keyring`.
- **`rotate-rollback.json` (Fernet-encrypted via `AppData::new("rotate-rollback")`):**
  - Keyed by `rotation_id`.
  - Holds only active rollback payloads needed until `commit` or `rollback`: previous secret value (for secret rotations) and backed-up old certificate PEM (for PIV cert rotations).
  - Entries are deleted immediately upon `rollback` completion or `commit` (while `rotate-current.json` keeps only the active secret).

### Secret Rotation (`core/rotate_secret.rs`)
Supported targets: `piv-pin`, `piv-puk`, `piv-mgmt-key`, `fido-pin`, `oath-password`.

1. **Pre-flight:** Resolve device, open single session, verify target support and read retry counter where available (PIV PIN/PUK, FIDO2 PIN). Refuse with exit code `3` if an uncommitted (`pending` / `pending_csr`) rotation already exists for the same `(serial, target)` (caller must `commit` or `rollback` first). If remaining retries `<= 1` and `--force` is not set, abort with exit code `3`.
2. **Input resolution:**
   - Current secret: masked interactive prompt (`rpassword`), `--current-stdin`, `--current-env <VAR>`, or `--current-from-keyring` (reads `rotate-current.json`, falling back to `oath_keys` for OATH).
   - New secret: masked interactive prompt (confirmed twice), `--generate` (CSPRNG via `getrandom` respecting module rules, wrapped in `zeroize::Zeroizing`), `--new-stdin`, or `--new-env <VAR>`.
   - Plaintext secret flags (like `--new-pin <VALUE>`) are intentionally omitted so secrets do not leak into shell history or process listings.
   - **PIV management key options:** Preserves the current key type (`TDES`/`AES128`/`AES192`/`AES256`) and `require_touch` policy by default, with optional `--key-type` and `--touch` flags to change them. Supports PIN-protected management keys via `yubikit::piv_util` (`get_pivman_data` / `pivman_set_mgm_key`).
3. **Execute & Verify:** Apply the change on hardware, perform a post-change verification check where supported without wasting retries on failure, store the previous secret in `rotate-rollback.json` (`pending` entry), and update `rotate-current.json` with the new secret.
4. **Output:** In interactive user mode, display any `--generate`d secret **once** on the terminal; in `--json` / `--non-interactive` mode, never print secret values to JSON stdout or logs (they are safely retained in `rotate-current.json`). Show the `rotation_id` and remind the user to verify access and run `ykman-rotate commit <id>` (or `rollback <id>` if needed).

### PIV Certificate & Key Rotation (`core/rotate_cert.rs`)
Supported slots: `9a`, `9c`, `9d`, `9e`.

- **Authentication inputs:** Accepts `--pin-stdin` / `--pin-env <VAR>` / `--pin-from-keyring` and `--mgmt-key-stdin` / `--mgmt-key-env <VAR>` / `--mgmt-key-from-keyring` (prompting interactively when omitted in user mode; unlocks PIN-protected management keys automatically when the PIV PIN is supplied).

1. **Pre-flight & Backup:**
   - Refuse with exit code `3` if an uncommitted (`pending` / `pending_csr`) rotation already exists for the same `(serial, slot)`.
   - Read current slot metadata and export existing certificate PEM (if present).
   - Check firmware version and retired slot availability (`82`–`95`).
   - If firmware `>= 5.7.0` and a retired slot is free: move the existing private key to that retired slot via `move_key` and mark `rollbackable: true` with `retired_slot`.
   - If firmware `< 5.7.0` or all retired slots are occupied: block with exit code `3` unless confirmed interactively or `--allow-irreversible` is passed (old cert PEM is still archived, `rollbackable: false`).
2. **Modes:**
   - `self-signed` (1-step): Generate a new key in the slot (defaulting to previous algorithm or explicit `--algorithm`), build a self-signed X.509 certificate reusing the previous subject (or explicit `--subject` / `--valid-days`), write cert to slot, and record `pending`.
   - `csr` (2-step): Generate a new key in the slot, output PEM CSR to `--out <path>` (or stdout), and record `pending_csr`. Later, `ykman-rotate cert finish <rotation-id> --cert <signed.pem>` imports the CA-signed cert into the slot and transitions the entry to `pending` (rollback-ready).
   - `import`: Parse PEM or PKCS#12 via `ykman::pki` (prompting or using `--file-password-env`/`--file-password-stdin` if encrypted), import key and certificate into the slot, and record `pending`.

### Physical YubiKey Swap (`core/rotate_device.rs`)
- `device register [--label <NAME>] [--role <ROLE>]`: Saves serial, label, role, and non-secret capability snapshot.
- `device list`: Lists registered and currently connected YubiKeys with role, firmware, and last-seen time.
- `device swap --from <SERIAL|LABEL> --to <SERIAL|LABEL> [--mirror-config] [--mirror-piv-certs]`:
  - If `--from` is connected, refreshes its snapshot live; if `--from` is offline (e.g., single USB port or lost key), uses its saved snapshot from `rotate-state.json` (fails with exit code `2` if offline with no saved snapshot). `--to` must be connected when mirroring config/certs.
  - Computes a parity diff showing what matches and what differs.
  - Optionally mirrors USB/NFC enabled apps (`--mirror-config`) and/or public PIV certificates (`--mirror-piv-certs` — note: public certs only, never private keys).
  - Prints an actionable manual re-enrollment checklist for hardware-bound FIDO2 and OATH credentials.
  - Updates registry roles: `to` becomes `active`, `from` becomes `previous` (never wipes `from`). Records a `pending` swap rotation entry so `rollback` flips roles (and optional config changes) back immediately.

### Rollback & Commit (`core/rollback.rs`)
- `rollback [rotation-id]` (defaults to most recent `pending` or `pending_csr` rotation):
  - **Secret rotation:** Decrypts the previous secret from `rotate-rollback.json` (and the active secret from `rotate-current.json`), checks retry count safety (`<= 1` blocks unless `--force`), changes the secret back on hardware, restores the previous secret in `rotate-current.json`, marks entry `rolled_back`, and deletes its entry from `rotate-rollback.json`.
  - **PIV cert rotation:** If `rollbackable` with `retired_slot`, removes/overwrites the new key in the target slot, moves the archived key back from `retired_slot` via `move_key`, restores the backed-up old cert PEM, marks `rolled_back`, and deletes its entry from `rotate-rollback.json`. If `pending_csr` with no retired slot, reports exit code `4` (cannot restore private key).
  - **Device swap:** Flips `active` back to `previous_active_serial` in `rotate-state.json` (and restores previous USB/NFC config if `--mirror-config` was applied and the device is connected), marks `rolled_back`.
- `commit [rotation-id | --all]` / `purge`:
  - Marks `pending` rotation(s) as `committed` and deletes their *old* rollback payload from `rotate-rollback.json` (leaving the active current secret in `rotate-current.json`).
  - Leaves archived PIV retired slots intact by default (important for decrypting historical data in `9d`); only deletes the retired slot key when `--cleanup-retired-slot` is explicitly passed.

### Status & Scheduling (`core/status.rs`)
`ykman-rotate status` evaluates and reports:
- Registered & connected YubiKeys with roles (`active`, `standby`, `previous`, `retired`).
- Uncommitted `pending` / `pending_csr` rotations awaiting verification, `commit`, or `rollback`.
- Certificate expiry warnings for PIV slots expiring within `policy.cert_warn_days` (default: `30`).
- Secret age warnings when `policy.pin_max_age_days` is configured and exceeded.

## Testing Strategy

- **Unit tests (no physical hardware):** In-memory `MockHardwareOps` implementation in `crates/ykman-rotate` covering:
  - Secret rotation & rollback for all 5 targets, retry-count guard (`<= 1` vs `--force`), and generated secret constraints.
  - PIV cert rotation across `self-signed`, `csr` → `finish` → `rollback`, and `import`; YubiKey 5.7+ retired-slot selection/archive/restore vs pre-5.7 block & `--allow-irreversible`.
  - Device registry lifecycle, parity diff generation, and swap/rollback role flipping.
  - `commit` secret erasure and `status` due-date/expiry threshold calculations.
- **CLI integration tests:** `assert_cmd` + `predicates` verifying `--help`, `--json` output shape, `--non-interactive` exit code `2` on missing inputs, and `--dry-run` making zero mutations.
- **Hardware smoke tests (optional):** `#[ignore]` integration tests for validating against a physical YubiKey.

## Engineering Calls Made During Spec Review

1. **Offline `--from` allowed during `device swap`:** Uses the saved snapshot from `rotate-state.json` when `--from` isn't plugged in (fails with exit code `2` if no snapshot exists), while refreshing live when connected.
2. **No overlapping uncommitted rotations on the same `(serial, target/slot)`:** Starting a second rotation while a `pending` or `pending_csr` entry is open fails with exit code `3` so rollback stays unambiguous.
3. **PIV management key & `cert` auth defaults:** `secret piv-mgmt-key` preserves the existing key type and `require_touch` policy unless overridden with `--key-type` / `--touch`; `cert` subcommands accept `--pin-*` / `--mgmt-key-*` inputs and unlock PIN-protected management keys automatically when the PIV PIN is given.
4. **Keep `crates/ykman/src/appdata.rs` untouched:** Store `rotate-state.json`, `rotate-current.json`, and `rotate-rollback.json` under the existing `<dirs::data_dir()>/ykman/` path instead of modifying `crates/ykman`.

## Left to the Builder

- Exact internal function signatures and error enum variants within each module.
- Terminal formatting details (ASCII table styling, color palette, wizard prompt wording).
- Exact X.509 certificate extension defaults beyond subject, validity window, and standard key-usage bits for self-signed certs and CSRs.
- Whether `hw` uses a Cargo feature flag (e.g., default `hardware` mirroring `crates/ykman`).
