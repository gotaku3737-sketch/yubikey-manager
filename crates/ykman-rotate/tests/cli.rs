use assert_cmd::Command;
use predicates::prelude::*;
use serde_json::Value;

fn rotate_cmd() -> Command {
    Command::cargo_bin("ykman-rotate").expect("ykman-rotate binary should exist")
}

#[test]
fn test_help_lists_all_subcommands() {
    let mut cmd = rotate_cmd();
    cmd.arg("--help");
    cmd.assert()
        .success()
        .stdout(predicate::str::contains("secret"))
        .stdout(predicate::str::contains("cert"))
        .stdout(predicate::str::contains("device"))
        .stdout(predicate::str::contains("rollback"))
        .stdout(predicate::str::contains("commit"))
        .stdout(predicate::str::contains("status"));
}

#[test]
fn test_non_interactive_no_subcommand_exits_2() {
    let mut cmd = rotate_cmd();
    cmd.arg("--non-interactive");
    cmd.assert().code(2);
}

#[test]
fn test_status_json_output_is_valid_json_with_expected_keys() {
    let tmp = tempfile::tempdir().expect("create tempdir");
    let mut cmd = rotate_cmd();
    cmd.env("XDG_DATA_HOME", tmp.path())
        .env("HOME", tmp.path())
        .args(["--json", "status"]);

    let output = cmd.output().expect("run ykman-rotate status --json");
    assert!(
        output.status.success(),
        "expected exit 0, got {:?}\nstderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );

    let parsed: Value =
        serde_json::from_slice(&output.stdout).expect("stdout must be valid JSON");
    assert_eq!(parsed.get("ok").and_then(Value::as_bool), Some(true));
    assert!(parsed.get("error").is_some_and(Value::is_null));

    let data = parsed
        .get("data")
        .and_then(Value::as_object)
        .expect("data must be an object");
    assert!(data.contains_key("devices"));
    assert!(data.contains_key("pending_rotations"));
    assert!(data.contains_key("cert_warnings"));
    assert!(data.contains_key("secret_warnings"));
    assert!(data.contains_key("policy"));
}

#[test]
fn test_no_plaintext_secret_flags_in_help() {
    for args in [
        vec!["--help"],
        vec!["secret", "--help"],
        vec!["cert", "--help"],
        vec!["cert", "self-signed", "--help"],
        vec!["cert", "csr", "--help"],
        vec!["cert", "finish", "--help"],
        vec!["cert", "import", "--help"],
        vec!["rollback", "--help"],
    ] {
        let mut cmd = rotate_cmd();
        cmd.args(&args);
        cmd.assert()
            .success()
            .stdout(predicate::str::contains("--new-pin").not())
            .stdout(predicate::str::contains("--pin ").not());
    }
}
