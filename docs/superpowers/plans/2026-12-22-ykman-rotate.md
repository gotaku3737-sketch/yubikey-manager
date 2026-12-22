# `ykman-rotate` Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build `ykman-rotate`, a standalone Rust CLI crate in this workspace that lets individuals (interactive wizard) and agents (`--json`, `--dry-run`, `--non-interactive`) rotate YubiKey secrets, PIV certificates/keys, and physical YubiKey assignments one-by-one with OS keyring-encrypted rollback and `commit`/`purge`, documented in `crates/ykman-rotate/README.md` and the root `README.md`.

**Architecture:** `crates/ykman-rotate` cleanly separates `core/` (rotation engine, rollback journal, policy/status evaluator, parity diffing behind `HardwareOps` and `SecretStore` traits), `hw/` (concrete `yubikit` + `ykman` implementation behind a default `hardware` feature), and `cli/` (`clap` subcommands, default interactive wizard, masked/stdin/env/keyring secret resolver, human & JSON renderers). All core logic is 100% unit-testable with an in-memory `MockHardwareOps` and `InMemorySecretStore`.

**Tech Stack:** Rust Edition 2024 (MSRV 1.89), `yubikit`, `ykman`, `clap`, `rpassword`, `serde`, `serde_json`, `jiff`, `getrandom`, `zeroize`, `x509-cert`, `anyhow`, `thiserror`, `log`, `assert_cmd`, `predicates`, `tempfile`.

**Spec:** [docs/superpowers/specs/2026-12-22-ykman-rotate-design.md](../specs/2026-12-22-ykman-rotate-design.md)

## Global Constraints

- New Rust workspace member `crates/ykman-rotate` producing binary `ykman-rotate`; Rust Edition 2024, MSRV `1.89`.
- Reuse only internal workspace crates (`yubikit`, `ykman`) and existing `[workspace.dependencies]` in root `Cargo.toml` (no new external crates).
- Leave `crates/ykman/src/appdata.rs` untouched; store `rotate-state.json`, `rotate-current.json` (`AppData::new("rotate-current")`), and `rotate-rollback.json` (`AppData::new("rotate-rollback")`) under `<dirs::data_dir()>/ykman/`.
- Never write plaintext PINs, passwords, management keys, or private keys to disk, logs, or `--json` stdout; never expose plaintext secret CLI flags in `argv`.
- Deterministic exit codes: `0` success (including passing `--dry-run`), `1` general/hardware error, `2` usage or missing non-interactive input, `3` safety guard blocked, `4` rollback unavailable.
- Include clear usage documentation in both `crates/ykman-rotate/README.md` and root `README.md`.

## Review Focus

1. **Missing/corrupt `rotate-state.json` or missing keyring rollback entry** -> returns clear error (`exit_code` `1` for corrupt state, `4` for missing rollback secret) with no panic and no silent overwrite/wipe. *(Pinned in Task 2 & Task 6)*
2. **All 20 retired PIV slots (`0x82`–`0x95`) occupied on firmware `>= 5.7.0`** -> blocked with exit code `3` unless `--allow-irreversible` is passed (still archives old cert PEM and marks `rollbackable: false`). *(Pinned in Task 4)*
3. **`--generate` with `--json` / `--non-interactive`** -> generated secret is saved in `rotate-current.json` and never appears in `--json` stdout, logs, or `rotate-state.json`. *(Pinned in Task 3 & Task 8)*
4. **Offline `--from` key with no saved snapshot during `device swap`** -> fails with exit code `2` without mutating `--to` or `rotate-state.json`. *(Pinned in Task 5)*
5. **PIN-protected PIV management key during `cert` rotation or `secret piv-mgmt-key`** -> automatically unlocked via PIV PIN + `yubikit::piv_util` (`get_pivman_data` / `pivman_set_mgm_key`) rather than requiring a raw management key. *(Pinned in Task 3, Task 4 & Task 7)*

---

## File Structure

- `Cargo.toml` — add `"crates/ykman-rotate"` to `[workspace].members`.
- `crates/ykman-rotate/Cargo.toml` — crate manifest reusing `[workspace.dependencies]`, `default = ["hardware"]`.
- `crates/ykman-rotate/src/lib.rs` — exports `error`, `core`, `cli`, and `#[cfg(feature = "hardware")] pub mod hw`.
- `crates/ykman-rotate/src/error.rs` — `RotateError` enum + `exit_code(&self) -> i32`.
- `crates/ykman-rotate/src/core/mod.rs` — re-exports core modules.
- `crates/ykman-rotate/src/core/hardware.rs` — `HardwareOps` trait, hardware snapshot/slot/retry types, and `MockHardwareOps` (`#[cfg(test)]` or `test-util`).
- `crates/ykman-rotate/src/core/store.rs` — `State`, `DeviceRecord`, `DeviceRole`, `RotationRecord`, `RotationStatus`, `PolicyConfig`, `SecretStore` trait, `AppDataSecretStore`, `InMemorySecretStore`, atomic `rotate-state.json` load/save.
- `crates/ykman-rotate/src/core/rotate_secret.rs` — CSPRNG secret generator + rotation logic for `piv-pin`, `piv-puk`, `piv-mgmt-key`, `fido-pin`, `oath-password`.
- `crates/ykman-rotate/src/core/rotate_cert.rs` — PIV cert rotation for `9a`/`9c`/`9d`/`9e` (`self-signed`, 2-step `csr` + `finish`, `import`).
- `crates/ykman-rotate/src/core/rotate_device.rs` — device registry (`register`, `list`), parity diffing, and `swap`.
- `crates/ykman-rotate/src/core/rollback.rs` — unified `rollback` and `commit` / `purge` (with optional `--cleanup-retired-slot`).
- `crates/ykman-rotate/src/core/status.rs` — `evaluate_status` computing pending rollbacks, cert expiry warnings, and PIN/password age warnings.
- `crates/ykman-rotate/src/hw/mod.rs` — re-exports `yubikit_ops`.
- `crates/ykman-rotate/src/hw/yubikit_ops.rs` — concrete `HardwareOps` impl using `ykman` + `yubikit` + `x509-cert`.
- `crates/ykman-rotate/src/cli/mod.rs` — command dispatch.
- `crates/ykman-rotate/src/cli/args.rs` — `clap` CLI definition & global flags.
- `crates/ykman-rotate/src/cli/secret_input.rs` — secret resolution (`rpassword`, `--generate`, stdin, env, keyring).
- `crates/ykman-rotate/src/cli/output.rs` — human table and `--json` envelope rendering.
- `crates/ykman-rotate/src/cli/wizard.rs` — default interactive wizard (`ykman-rotate` with no subcommand).
- `crates/ykman-rotate/src/main.rs` — entry point mapping `RotateError::exit_code()`.
- `crates/ykman-rotate/tests/cli.rs` — `assert_cmd` integration tests.
- `crates/ykman-rotate/README.md` — subproject README with install, examples, agent mode, and exit codes.
- `README.md` — root README introducing this fork and linking/summarizing `ykman-rotate`.

---

### Task 1: Crate Scaffolding, Error Codes & `HardwareOps` Trait

**Files:**
- Modify: `Cargo.toml:1-3`
- Create: `crates/ykman-rotate/Cargo.toml`
- Create: `crates/ykman-rotate/src/lib.rs`
- Create: `crates/ykman-rotate/src/error.rs`
- Create: `crates/ykman-rotate/src/core/mod.rs`
- Create: `crates/ykman-rotate/src/core/hardware.rs`

**Interfaces:**
- Produces:
  - `RotateError` with `pub fn exit_code(&self) -> i32` (`Hardware`/`Io`/`StateCorrupt`/`Keyring` -> `1`, `Usage`/`MissingInput` -> `2`, `SafetyGuardBlocked` -> `3`, `RollbackUnavailable` -> `4`).
  - `pub enum SecretTarget { PivPin, PivPuk, PivMgmtKey, FidoPin, OathPassword }`
  - `pub enum PivSlot { Auth9a, Sig9c, KeyMgmt9d, CardAuth9e }`
  - `pub enum MgmtKeyType { Tdes, Aes128, Aes192, Aes256 }`
  - `pub enum CertAlgorithm { EccP256, EccP384, Rsa2048, Rsa3072, Rsa4096, Ed25519 }`
  - `pub struct PivKeySpec { pub algorithm: CertAlgorithm, pub touch_policy: Option<String>, pub pin_policy: Option<String> }`
  - `pub struct CertSummary { pub slot: PivSlot, pub subject: String, pub not_after_rfc3339: String, pub algorithm: CertAlgorithm }`
  - `pub struct DeviceSnapshot { pub serial: u32, pub firmware: (u8, u8, u8), pub usb_enabled: Vec<String>, pub nfc_enabled: Vec<String>, pub piv_certs: Vec<CertSummary>, pub oath_accounts: Vec<String>, pub fido_pin_set: bool }`
  - `pub struct PivMgmtKeyInfo { pub key_type: MgmtKeyType, pub touch_required: bool, pub pin_protected: bool }`
  - `pub trait HardwareOps`: device listing/snapshot, PIV (`piv_pin_retries`, `piv_puk_retries`, `piv_mgmt_key_info`, `piv_change_pin`, `piv_change_puk`, `piv_set_mgmt_key`, `piv_export_cert_pem`, `piv_occupied_retired_slots`, `piv_move_key`, `piv_delete_key`, `piv_generate_key`, `piv_generate_self_signed_cert`, `piv_generate_csr`, `piv_put_cert_pem`, `piv_import_key_and_cert`), FIDO2 (`fido_pin_retries`, `fido_set_pin`, `fido_change_pin`), OATH (`oath_has_key`, `oath_validate_key`, `oath_set_key`, `oath_unset_key`, `oath_list_accounts`), and Management (`mgmt_set_enabled_apps`).
  - `pub struct MockHardwareOps` (under `#[cfg(any(test, feature = "test-util"))]`) implementing `HardwareOps` in memory for deterministic unit testing.

- [ ] **Step 1: Add `"crates/ykman-rotate"` to root `Cargo.toml` and create `crates/ykman-rotate/Cargo.toml` + minimal `lib.rs`/`error.rs`/`core/mod.rs`/`core/hardware.rs` with failing unit test**
  - Test `test_exit_codes_match_spec` asserting each `RotateError` variant maps to `1`, `2`, `3`, or `4`.
  - Test `test_mock_hardware_piv_and_fido_roundtrip` asserting `MockHardwareOps` tracks serial, firmware, retry counters, and retired slot occupancy.

- [ ] **Step 2: Run test to verify it fails (before implementing bodies)**
  - Run: `cargo test -p ykman-rotate --no-default-features`
  - Expected: FAIL (`unimplemented!()` or missing items).

- [ ] **Step 3: Implement `RotateError`, `HardwareOps` types/trait, and `MockHardwareOps`**
  - Keep all secret parameters wrapped in `zeroize::Zeroizing<String>` (or `Zeroizing<Vec<u8>>`).
  - Derive `Debug, Clone, PartialEq, Eq, Serialize, Deserialize` on non-secret metadata types (`DeviceSnapshot`, `CertSummary`, `SecretTarget`, `PivSlot`, `MgmtKeyType`, `CertAlgorithm`).

- [ ] **Step 4: Run test to verify it passes**
  - Run: `cargo test -p ykman-rotate --no-default-features`
  - Expected: PASS (0 failures).

- [ ] **Step 5: Commit**
  - `git add Cargo.toml crates/ykman-rotate/Cargo.toml crates/ykman-rotate/src/lib.rs crates/ykman-rotate/src/error.rs crates/ykman-rotate/src/core/mod.rs crates/ykman-rotate/src/core/hardware.rs`
  - `git commit -m "feat(rotate): scaffold ykman-rotate crate and HardwareOps trait"`

---

### Task 2: Persistent State & Keyring-Encrypted Secret Store

**Files:**
- Create: `crates/ykman-rotate/src/core/store.rs`

**Interfaces:**
- Consumes: `RotateError`, `DeviceSnapshot`, `SecretTarget`, `PivSlot` from Task 1; `ykman::appdata::AppData` for `AppDataSecretStore`.
- Produces:
  - `pub enum DeviceRole { Active, Standby, Previous, Retired }`
  - `pub struct DeviceRecord { pub serial: u32, pub label: Option<String>, pub role: DeviceRole, pub last_seen_at: String, pub snapshot: DeviceSnapshot }`
  - `pub enum RotationStatus { PendingCsr, Pending, Committed, RolledBack }`
  - `pub struct RotationRecord { pub id: String, pub created_at: String, pub updated_at: String, pub serial: u32, pub target: String, pub slot: Option<PivSlot>, pub status: RotationStatus, pub rollbackable: bool, pub retired_slot: Option<u8>, pub csr_path: Option<String>, pub previous_active_serial: Option<u32>, pub mirrored_usb_prev: Option<Vec<String>>, pub mirrored_nfc_prev: Option<Vec<String>> }`
  - `pub struct PolicyConfig { pub cert_warn_days: u32, pub pin_max_age_days: Option<u32> }` (default: `cert_warn_days: 30, pin_max_age_days: None`).
  - `pub struct RotateState { pub devices: Vec<DeviceRecord>, pub rotations: Vec<RotationRecord>, pub policy: PolicyConfig }`
  - `pub trait SecretStore`: `get_current(&self, serial: u32, target: SecretTarget) -> Result<Option<Zeroizing<String>>, RotateError>`, `set_current(...)`, `get_rollback(&self, rotation_id: &str) -> Result<Option<Zeroizing<String>>, RotateError>`, `set_rollback(...)`, `delete_rollback(&mut self, rotation_id: &str) -> Result<(), RotateError>`, `get_oath_fallback(&self, device_id: &str) -> Result<Option<Zeroizing<String>>, RotateError>`.
  - `pub struct AppDataSecretStore` (backed by `AppData::new("rotate-current")`, `AppData::new("rotate-rollback")`, and read-only fallback `AppData::new("oath_keys")`).
  - `pub struct InMemorySecretStore` (for unit tests).
  - `pub fn state_path() -> Result<PathBuf, RotateError>` (`<dirs::data_dir()>/ykman/rotate-state.json`).
  - `pub fn load_state(path: &Path) -> Result<RotateState, RotateError>` (returns default empty `RotateState` if file does not exist; returns `RotateError::StateCorrupt` with exit code `1` if invalid JSON).
  - `pub fn save_state_atomic(path: &Path, state: &RotateState) -> Result<(), RotateError>` (write temp file in same dir with `0o600` on POSIX, then rename).
  - `pub fn has_uncommitted_rotation(state: &RotateState, serial: u32, target: &str, slot: Option<PivSlot>) -> bool`.

- [ ] **Step 1: Write failing tests in `crates/ykman-rotate/src/core/store.rs`**
  - `test_load_state_missing_returns_default`
  - `test_load_state_corrupt_json_returns_state_corrupt_error` *(Review Focus #1)*
  - `test_save_and_load_state_atomic_roundtrip` (uses `tempfile::tempdir()`)
  - `test_in_memory_secret_store_current_rollback_and_oath_fallback`
  - `test_has_uncommitted_rotation_blocks_pending_and_pending_csr_only`

- [ ] **Step 2: Run test to verify it fails**
  - Run: `cargo test -p ykman-rotate --no-default-features store`
  - Expected: FAIL.

- [ ] **Step 3: Implement `store.rs`**
  - Keys in `rotate-current.json`: `format!("{serial}:{}", target.as_str())`.
  - Do not modify `crates/ykman/src/appdata.rs`.

- [ ] **Step 4: Run test to verify it passes**
  - Run: `cargo test -p ykman-rotate --no-default-features store`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `git add crates/ykman-rotate/src/core/store.rs`
  - `git commit -m "feat(rotate): add atomic state store and encrypted SecretStore"`

---

### Task 3: Secret Generator & Secret Rotation Engine

**Files:**
- Create: `crates/ykman-rotate/src/core/rotate_secret.rs`

**Interfaces:**
- Consumes: `HardwareOps`, `SecretTarget`, `MgmtKeyType` (Task 1); `RotateState`, `SecretStore`, `has_uncommitted_rotation` (Task 2).
- Produces:
  - `pub struct SecretRotateOptions { pub serial: u32, pub target: SecretTarget, pub current: Option<Zeroizing<String>>, pub current_from_keyring: bool, pub new_secret: Option<Zeroizing<String>>, pub generate: bool, pub force: bool, pub dry_run: bool, pub mgmt_key_type: Option<MgmtKeyType>, pub mgmt_key_touch: Option<bool>, pub piv_pin_for_protected: Option<Zeroizing<String>>, pub now_rfc3339: String }`
  - `pub struct SecretRotateResult { pub rotation_id: Option<String>, pub serial: u32, pub target: SecretTarget, pub dry_run: bool, pub generated_secret: Option<Zeroizing<String>>, pub retries_remaining: Option<u32>, pub message: String }` (note: `Serialize` impl **never** includes `generated_secret` — `#[serde(skip)]`!).
  - `pub fn generate_secret(target: SecretTarget, mgmt_key_type: Option<MgmtKeyType>) -> Result<Zeroizing<String>, RotateError>` (uses `getrandom`: 8-digit numeric for PIV PIN/PUK, 12-char alphanumeric for FIDO2 PIN, 24-char alphanumeric for OATH password, exact hex byte length for `TDES`/`AES128`/`AES192`/`AES256`).
  - `pub fn rotate_secret(hw: &mut dyn HardwareOps, state: &mut RotateState, secrets: &mut dyn SecretStore, opts: SecretRotateOptions) -> Result<SecretRotateResult, RotateError>`.

- [ ] **Step 1: Write failing tests in `crates/ykman-rotate/src/core/rotate_secret.rs`**
  - `test_generate_secret_lengths_and_charsets_for_all_targets`
  - `test_rotate_secret_all_five_targets_updates_hw_and_stores_rollback_and_current`
  - `test_rotate_secret_blocks_when_retries_le_one_without_force` (asserts exit code `3`, no mutation)
  - `test_rotate_secret_allows_when_retries_le_one_with_force`
  - `test_rotate_secret_blocks_overlapping_uncommitted_rotation` (exit code `3`)
  - `test_rotate_secret_dry_run_makes_no_mutations`
  - `test_generated_secret_omitted_from_serde_json` *(Review Focus #3)*
  - `test_piv_mgmt_key_preserves_type_touch_and_supports_pin_protected` *(Review Focus #5)*

- [ ] **Step 2: Run test to verify it fails**
  - Run: `cargo test -p ykman-rotate --no-default-features rotate_secret`
  - Expected: FAIL.

- [ ] **Step 3: Implement `rotate_secret.rs`**
  - Pre-flight order: overlapping rotation check -> retry counter check (`<= 1` unless `opts.force`) -> resolve current/new secret -> if `dry_run`, return without calling mutating `HardwareOps` or writing `state`/`secrets`.
  - On success: store previous secret in `rotate-rollback`, update `rotate-current` with new secret, append `RotationStatus::Pending` entry to `state.rotations`.

- [ ] **Step 4: Run test to verify it passes**
  - Run: `cargo test -p ykman-rotate --no-default-features rotate_secret`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `git add crates/ykman-rotate/src/core/rotate_secret.rs`
  - `git commit -m "feat(rotate): add secret rotation engine with retry and overlap guards"`

---

### Task 4: PIV Certificate & Key Rotation Engine

**Files:**
- Create: `crates/ykman-rotate/src/core/rotate_cert.rs`

**Interfaces:**
- Consumes: `HardwareOps`, `PivSlot`, `CertAlgorithm` (Task 1); `RotateState`, `SecretStore`, `RotationStatus`, `has_uncommitted_rotation` (Task 2).
- Produces:
  - `pub enum CertRotateMode { SelfSigned { subject: Option<String>, valid_days: u32, algorithm: Option<CertAlgorithm> }, Csr { subject: Option<String>, algorithm: Option<CertAlgorithm>, out_path: Option<PathBuf> }, Import { input_path: PathBuf, file_password: Option<Zeroizing<String>> } }`
  - `pub struct CertRotateOptions { pub serial: u32, pub slot: PivSlot, pub mode: CertRotateMode, pub pin: Option<Zeroizing<String>>, pub mgmt_key: Option<Zeroizing<String>>, pub allow_irreversible: bool, pub dry_run: bool, pub now_rfc3339: String }`
  - `pub struct CertRotateResult { pub rotation_id: Option<String>, pub serial: u32, pub slot: PivSlot, pub status: Option<RotationStatus>, pub rollbackable: bool, pub retired_slot: Option<u8>, pub csr_pem: Option<String>, pub dry_run: bool, pub message: String }`
  - `pub fn select_free_retired_slot(occupied: &[u8]) -> Option<u8>` (scans `0x82..=0x95`).
  - `pub fn rotate_cert(hw: &mut dyn HardwareOps, state: &mut RotateState, secrets: &mut dyn SecretStore, opts: CertRotateOptions) -> Result<CertRotateResult, RotateError>`.
  - `pub fn finish_csr(hw: &mut dyn HardwareOps, state: &mut RotateState, rotation_id: &str, cert_pem: &str, mgmt_key: Option<Zeroizing<String>>, pin: Option<Zeroizing<String>>, now_rfc3339: String) -> Result<CertRotateResult, RotateError>`.

- [ ] **Step 1: Write failing tests in `crates/ykman-rotate/src/core/rotate_cert.rs`**
  - `test_self_signed_fw_5_7_moves_old_key_to_retired_slot_and_backs_up_cert`
  - `test_self_signed_fw_pre_5_7_blocks_without_allow_irreversible` (exit code `3`)
  - `test_self_signed_fw_pre_5_7_proceeds_with_allow_irreversible_non_rollbackable`
  - `test_all_retired_slots_occupied_blocks_unless_allow_irreversible` *(Review Focus #2)*
  - `test_csr_two_step_pending_csr_then_finish_transitions_to_pending`
  - `test_import_mode_archives_and_imports`
  - `test_cert_rotation_unlocks_pin_protected_mgmt_key` *(Review Focus #5)*
  - `test_cert_rotation_blocks_overlapping_pending_slot` (exit code `3`)

- [ ] **Step 2: Run test to verify it fails**
  - Run: `cargo test -p ykman-rotate --no-default-features rotate_cert`
  - Expected: FAIL.

- [ ] **Step 3: Implement `rotate_cert.rs`**
  - If `pin` is supplied and `mgmt_key` is `None` and `piv_mgmt_key_info().pin_protected` is true, pass PIN to unlock the protected management key through `HardwareOps`.
  - Archive old cert PEM in `rotate-rollback` under `rotation_id` (if a cert existed in the slot).

- [ ] **Step 4: Run test to verify it passes**
  - Run: `cargo test -p ykman-rotate --no-default-features rotate_cert`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `git add crates/ykman-rotate/src/core/rotate_cert.rs`
  - `git commit -m "feat(rotate): add PIV cert rotation with 5.7+ retired-slot backup"`

---

### Task 5: Physical YubiKey Registry, Parity Diff & Swap Engine

**Files:**
- Create: `crates/ykman-rotate/src/core/rotate_device.rs`

**Interfaces:**
- Consumes: `HardwareOps`, `DeviceSnapshot`, `PivSlot` (Task 1); `RotateState`, `DeviceRecord`, `DeviceRole`, `RotationRecord`, `RotationStatus` (Task 2).
- Produces:
  - `pub struct ParityDiff { pub usb_missing_on_to: Vec<String>, pub nfc_missing_on_to: Vec<String>, pub piv_slots_missing_on_to: Vec<PivSlot>, pub oath_accounts_missing_on_to: Vec<String>, pub fido_pin_mismatch: bool, pub manual_checklist: Vec<String> }`
  - `pub struct DeviceSwapOptions { pub from: String, pub to: String, pub mirror_config: bool, pub mirror_piv_certs: bool, pub dry_run: bool, pub now_rfc3339: String }`
  - `pub struct DeviceSwapResult { pub rotation_id: Option<String>, pub from_serial: u32, pub to_serial: u32, pub from_offline: bool, pub diff: ParityDiff, pub mirrored_config: bool, pub mirrored_piv_certs: Vec<PivSlot>, pub dry_run: bool }`
  - `pub fn resolve_device_record<'a>(state: &'a RotateState, query: &str) -> Option<&'a DeviceRecord>` (matches decimal serial or label).
  - `pub fn register_device(hw: &mut dyn HardwareOps, state: &mut RotateState, serial: u32, label: Option<String>, role: DeviceRole, now_rfc3339: String) -> Result<DeviceRecord, RotateError>`.
  - `pub fn compute_parity_diff(from: &DeviceSnapshot, to: &DeviceSnapshot) -> ParityDiff`.
  - `pub fn swap_devices(hw: &mut dyn HardwareOps, state: &mut RotateState, opts: DeviceSwapOptions) -> Result<DeviceSwapResult, RotateError>`.

- [ ] **Step 1: Write failing tests in `crates/ykman-rotate/src/core/rotate_device.rs`**
  - `test_register_and_list_devices_updates_existing_serial`
  - `test_compute_parity_diff_detects_missing_apps_piv_oath_and_fido_pin`
  - `test_swap_devices_live_updates_roles_without_wiping_from`
  - `test_swap_devices_offline_from_uses_saved_snapshot`
  - `test_swap_devices_offline_from_without_snapshot_fails_exit_2` *(Review Focus #4)*
  - `test_swap_devices_mirror_config_records_previous_apps_for_rollback`
  - `test_swap_devices_dry_run_makes_no_mutations`

- [ ] **Step 2: Run test to verify it fails**
  - Run: `cargo test -p ykman-rotate --no-default-features rotate_device`
  - Expected: FAIL.

- [ ] **Step 3: Implement `rotate_device.rs`**
  - Never wipe `from`. When `mirror_config` is true, save `mirrored_usb_prev` and `mirrored_nfc_prev` in the `RotationRecord`.

- [ ] **Step 4: Run test to verify it passes**
  - Run: `cargo test -p ykman-rotate --no-default-features rotate_device`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `git add crates/ykman-rotate/src/core/rotate_device.rs`
  - `git commit -m "feat(rotate): add device registry, parity diff, and non-destructive swap"`

---

### Task 6: Unified Rollback, Commit/Purge & Status/Policy Engine

**Files:**
- Create: `crates/ykman-rotate/src/core/rollback.rs`
- Create: `crates/ykman-rotate/src/core/status.rs`

**Interfaces:**
- Consumes: `HardwareOps`, `SecretTarget`, `PivSlot` (Task 1); `RotateState`, `SecretStore`, `RotationStatus`, `DeviceRole` (Task 2).
- Produces:
  - `pub struct RollbackOptions { pub rotation_id: Option<String>, pub force: bool, pub dry_run: bool, pub piv_pin: Option<Zeroizing<String>>, pub piv_mgmt_key: Option<Zeroizing<String>>, pub now_rfc3339: String }`
  - `pub struct RollbackResult { pub rotation_id: String, pub target: String, pub dry_run: bool, pub message: String }`
  - `pub struct CommitResult { pub committed_ids: Vec<String>, pub cleaned_retired_slots: Vec<u8> }`
  - `pub fn rollback(hw: &mut dyn HardwareOps, state: &mut RotateState, secrets: &mut dyn SecretStore, opts: RollbackOptions) -> Result<RollbackResult, RotateError>`.
  - `pub fn commit(hw: Option<&mut dyn HardwareOps>, state: &mut RotateState, secrets: &mut dyn SecretStore, rotation_id: Option<&str>, all: bool, cleanup_retired_slot: bool, now_rfc3339: String) -> Result<CommitResult, RotateError>`.
  - `pub struct CertExpiryWarning { pub serial: u32, pub slot: PivSlot, pub subject: String, pub days_remaining: i64 }`
  - `pub struct SecretAgeWarning { pub serial: u32, pub target: String, pub age_days: i64 }`
  - `pub struct StatusReport { pub devices: Vec<DeviceRecord>, pub pending_rotations: Vec<RotationRecord>, pub cert_warnings: Vec<CertExpiryWarning>, pub secret_warnings: Vec<SecretAgeWarning>, pub policy: PolicyConfig }`
  - `pub fn evaluate_status(state: &RotateState, now_rfc3339: &str) -> Result<StatusReport, RotateError>`.

- [ ] **Step 1: Write failing tests in `rollback.rs` and `status.rs`**
  - `test_rollback_secret_restores_hw_and_current_and_deletes_rollback_entry`
  - `test_rollback_missing_secret_payload_returns_exit_4` *(Review Focus #1)*
  - `test_rollback_piv_cert_moves_retired_key_back_and_restores_cert`
  - `test_rollback_pending_csr_without_retired_slot_returns_exit_4`
  - `test_rollback_device_swap_flips_roles_and_restores_mirrored_config`
  - `test_commit_erases_rollback_secret_but_retains_current_secret`
  - `test_commit_keeps_retired_slot_by_default_and_cleans_with_flag`
  - `test_evaluate_status_flags_cert_expiry_and_pin_max_age_and_pending`

- [ ] **Step 2: Run test to verify it fails**
  - Run: `cargo test -p ykman-rotate --no-default-features "rollback|status"`
  - Expected: FAIL.

- [ ] **Step 3: Implement `rollback.rs` and `status.rs`**
  - Parse RFC3339 timestamps with `jiff::Timestamp`.
  - When `rotation_id` is `None` in `rollback`, select the latest `Pending` or `PendingCsr` entry; error with `RotateError::RollbackUnavailable` (exit `4`) if none exists.

- [ ] **Step 4: Run test to verify it passes**
  - Run: `cargo test -p ykman-rotate --no-default-features "rollback|status"`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `git add crates/ykman-rotate/src/core/rollback.rs crates/ykman-rotate/src/core/status.rs`
  - `git commit -m "feat(rotate): add unified rollback, commit/purge, and status evaluator"`

---

### Task 7: Concrete `yubikit` + `ykman` Hardware Adapter

**Files:**
- Create: `crates/ykman-rotate/src/hw/mod.rs`
- Create: `crates/ykman-rotate/src/hw/yubikit_ops.rs`
- Modify: `crates/ykman-rotate/src/lib.rs` (expose `#[cfg(feature = "hardware")] pub mod hw;`)

**Interfaces:**
- Consumes: `HardwareOps` and all value types (Task 1); `ykman::device::get_device_source`, `ykman::pki`, `yubikit::piv::PivSession`, `yubikit::piv_util::{get_pivman_data, pivman_set_mgm_key}`, `yubikit::ctap2::client_pin::ClientPin`, `yubikit::oath::OathSession`, `yubikit::management`, `x509-cert`.
- Produces:
  - `pub struct YubiKitHardwareOps` implementing `HardwareOps`.
  - Helper functions for X.509 self-signed certificate and PKCS#10 CSR building using `x509-cert`, plus PEM/PKCS#12 import using `ykman::pki`.

- [ ] **Step 1: Write `#[ignore]` hardware smoke tests in `yubikit_ops.rs` and unit tests for X.509/slot-mapping helpers**
  - Unit test `test_piv_slot_and_key_type_conversions` (covers `9a`/`9c`/`9d`/`9e`, `0x82..=0x95`, `TDES`/`AES128`/`AES192`/`AES256`).
  - `#[ignore]` smoke test `test_real_device_snapshot_read_only`.

- [ ] **Step 2: Run compile/test check**
  - Run: `cargo test -p ykman-rotate --features hardware yubikit_ops`
  - Expected: PASS once implemented (initially FAIL before Step 3).

- [ ] **Step 3: Implement `YubiKitHardwareOps`**
  - Reuse `ykman::device::get_device_source` for USB/NFC enumeration.
  - Use `yubikit::piv_util::{get_pivman_data, pivman_set_mgm_key}` when detecting/updating PIN-protected PIV management keys *(Review Focus #5)*.
  - Convert all `yubikit`/`ykman` errors cleanly to `RotateError::Hardware(String)`.

- [ ] **Step 4: Run compile & unit tests**
  - Run: `cargo test -p ykman-rotate`
  - Expected: PASS (0 failures, 0 warnings).

- [ ] **Step 5: Commit**
  - `git add crates/ykman-rotate/src/hw/ crates/ykman-rotate/src/lib.rs`
  - `git commit -m "feat(rotate): implement YubiKitHardwareOps adapter"`

---

### Task 8: CLI, Interactive Wizard, Integration Tests & README Docs

**Files:**
- Create: `crates/ykman-rotate/src/cli/mod.rs`
- Create: `crates/ykman-rotate/src/cli/args.rs`
- Create: `crates/ykman-rotate/src/cli/secret_input.rs`
- Create: `crates/ykman-rotate/src/cli/output.rs`
- Create: `crates/ykman-rotate/src/cli/wizard.rs`
- Create: `crates/ykman-rotate/src/main.rs`
- Create: `crates/ykman-rotate/tests/cli.rs`
- Create: `crates/ykman-rotate/README.md`
- Modify: `README.md` (create root `README.md` or update if present — note this repo currently has `README.adoc`, so create `README.md` as explicitly requested by the user summarizing the fork and `ykman-rotate` usage with links to `README.adoc` and `crates/ykman-rotate/README.md`).

**Interfaces:**
- Consumes: All core functions from Tasks 2–6 and `YubiKitHardwareOps` from Task 7.
- Produces: Complete `ykman-rotate` binary with:
  - Default interactive wizard when invoked with no subcommand (refuses with exit `2` if `--non-interactive`).
  - Subcommands: `secret <target>`, `cert <self-signed|csr|finish|import>`, `device <register|list|swap>`, `rollback [id]`, `commit [id|--all]`, `status`.
  - Global flags: `--device`, `--json`, `--dry-run`, `--non-interactive`.
  - Secret input flags: `--current-stdin`, `--current-env`, `--current-from-keyring`, `--new-stdin`, `--new-env`, `--generate`, `--pin-stdin`, `--pin-env`, `--pin-from-keyring`, `--mgmt-key-stdin`, `--mgmt-key-env`, `--mgmt-key-from-keyring`, `--file-password-stdin`, `--file-password-env` (no plaintext secret value flags).

- [ ] **Step 1: Write failing CLI integration tests in `crates/ykman-rotate/tests/cli.rs`**
  - `test_help_lists_all_subcommands` (`secret`, `cert`, `device`, `rollback`, `commit`, `status`)
  - `test_non_interactive_no_subcommand_exits_2`
  - `test_status_json_output_is_valid_json_with_expected_keys` (uses isolated `XDG_DATA_HOME` via `tempfile`)
  - `test_no_plaintext_secret_flags_in_help` (`--new-pin` and `--pin ` value flags absent) *(Review Focus #3)*

- [ ] **Step 2: Run test to verify it fails**
  - Run: `cargo test -p ykman-rotate --test cli`
  - Expected: FAIL.

- [ ] **Step 3: Implement `cli/`, `main.rs`, `crates/ykman-rotate/README.md`, and root `README.md`**
  - In `secret_input.rs`: read stdin once with trailing `\r\n` trimmed, wrap immediately in `Zeroizing<String>`; prompt interactively with `rpassword::prompt_password` only when `!non_interactive`.
  - In `output.rs`: render clean human output by default, or `{ "ok": bool, "data": ..., "error": ... }` envelope when `--json`. Never print `generated_secret` in `--json` mode; print it **once** in interactive TTY mode with a clear reminder.
  - Document installation (`cargo install --path crates/ykman-rotate`), interactive wizard, direct subcommands, agent mode (`--json`, `--dry-run`, `--non-interactive`, `--generate`), rollback/commit lifecycle, and exit codes in `crates/ykman-rotate/README.md` and root `README.md` (linking `README.adoc` for upstream `ykman` CLI docs).

- [ ] **Step 4: Run full crate test suite & verify build**
  - Run: `cargo test -p ykman-rotate`
  - Expected: PASS (all unit + CLI integration tests green).

- [ ] **Step 5: Commit**
  - `git add crates/ykman-rotate/src/cli/ crates/ykman-rotate/src/main.rs crates/ykman-rotate/tests/cli.rs crates/ykman-rotate/README.md README.md`
  - `git commit -m "feat(rotate): add ykman-rotate CLI, wizard, integration tests, and READMEs"`
