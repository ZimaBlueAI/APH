//! End-to-end output contracts. Do not read a developer's real session data.
use aph_core::{parse_json, JsonValue};
use std::path::PathBuf;
use std::process::Command;

fn session() -> Command {
    let home = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("empty-home");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_aph"));
    for key in [
        "HOME",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "XDG_DATA_HOME",
        "CODEX_HOME",
    ] {
        cmd.env(key, &home);
    }
    cmd.arg("session");
    cmd
}

#[test]
fn json_polling_emits_exactly_one_clean_object_per_round() {
    let output = session()
        .args([
            "--agent",
            "cursor,trae,qodor,qoder,orca,codew,dsh,opencode",
            "--format",
            "json",
            "--watch",
            "1",
            "--count",
            "2",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    let text = String::from_utf8(output.stdout).unwrap();
    assert_eq!(text.lines().count(), 2);
    for line in text.lines() {
        let obj = parse_json(line).unwrap();
        let Some(JsonValue::Array(agents)) = obj.get("agents") else {
            panic!("missing agents")
        };
        let names: Vec<_> = agents
            .iter()
            .map(|a| a.get("agent").unwrap().as_str().unwrap())
            .collect();
        assert_eq!(
            names,
            [
                "codewhale",
                "cursor",
                "deepseek-harness",
                "opencode",
                "orca",
                "qoder",
                "trae"
            ]
        );
    }
}

#[test]
fn hook_and_text_output_are_pipe_safe() {
    let hook = session()
        .args(["--agent", "orca", "--format", "antigravity"])
        .output()
        .unwrap();
    assert!(hook.status.success() && hook.stderr.is_empty());
    let obj = parse_json(std::str::from_utf8(&hook.stdout).unwrap()).unwrap();
    assert!(matches!(obj.get("injectSteps"), Some(JsonValue::Array(_))));
    for args in [
        vec!["--agent", "orca"],
        vec!["scan", "--agent", "orca", "--no-color"],
        vec!["leaks", "--agent", "orca"],
    ] {
        let output = session().args(args).output().unwrap();
        assert!(output.status.success() && output.stderr.is_empty());
        assert!(!output.stdout.contains(&0x1b));
        assert!(!output.stdout.is_empty());
    }
}

#[test]
fn invalid_interval_fails_before_any_snapshot() {
    let output = session().args(["--watch", "0"]).output().unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8(output.stderr)
        .unwrap()
        .contains("--watch"));
}
