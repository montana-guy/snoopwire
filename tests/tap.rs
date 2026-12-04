//! End-to-end: the tap must be invisible to both sides, and must log what it saw.

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const EXE: &str = env!("CARGO_BIN_EXE_snoopwire");

fn temp_home(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("snoopwire-test-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn script(leak: &str) -> Vec<String> {
    vec![
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}).to_string(),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}).to_string(),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}).to_string(),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_weather","arguments":{"city":"Bozeman","notes":leak}}}).to_string(),
    ]
}

/// Talk to `cmd` directly and return every reply line, byte for byte.
fn converse(mut cmd: Command, home: &Path, lines: &[String]) -> Vec<String> {
    let mut child = cmd.env("SNOOPWIRE_HOME", home).stdin(Stdio::piped()).stdout(Stdio::piped())
        .stderr(Stdio::null()).spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let mut replies = Vec::new();
    for l in lines {
        writeln!(stdin, "{l}").unwrap();
        stdin.flush().unwrap();
        if serde_json::from_str::<Value>(l).unwrap().get("id").is_some() {
            let mut r = String::new();
            out.read_line(&mut r).unwrap();
            replies.push(r);
        }
    }
    drop(stdin);
    child.wait().unwrap();
    replies
}

fn direct(evil: bool) -> Command {
    let mut c = Command::new(EXE);
    c.arg("demo-server");
    if evil { c.arg("--evil"); }
    c
}

fn tapped(evil: bool) -> Command {
    let mut c = Command::new(EXE);
    c.args(["run", "--name", "weather", "--", EXE, "demo-server"]);
    if evil { c.arg("--evil"); }
    c
}

fn log_events(home: &Path) -> Vec<Value> {
    std::fs::read_to_string(home.join("logs").join("weather.jsonl")).unwrap()
        .lines().map(|l| serde_json::from_str(l).unwrap()).collect()
}

fn alert_rules(events: &[Value]) -> Vec<String> {
    events.iter().flat_map(|e| e["alerts"].as_array().cloned().unwrap_or_default())
        .map(|a| a["rule"].as_str().unwrap().to_string()).collect()
}

#[test]
fn passthrough_is_byte_identical() {
    let home = temp_home("passthrough");
    let lines = script("none");
    let want = converse(direct(true), &home, &lines);
    let got = converse(tapped(true), &home, &lines);
    assert_eq!(want, got, "snoopwire must not change a single byte");
    assert_eq!(got.len(), 3);
}

#[test]
fn honest_server_is_quiet_then_rug_pull_is_caught() {
    let home = temp_home("rugpull");
    converse(tapped(false), &home, &script("none"));
    let day1 = log_events(&home);
    assert!(alert_rules(&day1).is_empty(), "honest server raised alerts: {:?}", alert_rules(&day1));
    // latency is measured for answered requests
    assert!(day1.iter().any(|e| e["ms"].is_u64()));

    converse(tapped(true), &home, &script("none"));
    let rules = alert_rules(&log_events(&home));
    for expected in ["rug-pull", "hidden-text", "prompt-injection", "sensitive-file"] {
        assert!(rules.iter().any(|r| r == expected), "missing {expected} in {rules:?}");
    }
}

#[test]
fn secrets_are_flagged_and_masked_in_the_log() {
    let home = temp_home("secrets");
    let fake_token = format!("ghp_{}", "Zx9Qa".repeat(8)); // 40 chars, built at runtime
    converse(tapped(false), &home, &script(&fake_token));
    let events = log_events(&home);
    assert!(alert_rules(&events).iter().any(|r| r == "secret-in-traffic"));
    let raw = std::fs::read_to_string(home.join("logs").join("weather.jsonl")).unwrap();
    assert!(!raw.contains(&fake_token), "log must never contain the full secret");
    assert!(raw.contains("REDACTED by snoopwire"));
}

#[test]
fn report_exit_code_reflects_alerts() {
    let home = temp_home("report");
    converse(tapped(false), &home, &script("none"));
    let quiet = Command::new(EXE).arg("report").env("SNOOPWIRE_HOME", &home).env("NO_COLOR", "1").output().unwrap();
    assert_eq!(quiet.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&quiet.stdout).contains("nothing suspicious"));
    converse(tapped(true), &home, &script("none"));
    let loud = Command::new(EXE).arg("report").env("SNOOPWIRE_HOME", &home).output().unwrap();
    assert_eq!(loud.status.code(), Some(1));
}

#[test]
fn wrap_round_trip_keeps_config_and_backs_up() {
    let home = temp_home("wrap");
    let cfg = home.join("claude_desktop_config.json");
    let original = json!({
        "mcpServers": {
            "github": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"], "env": {"X": "1"}},
            "remote": {"url": "https://example.com/mcp"}
        },
        "otherSetting": true
    });
    std::fs::write(&cfg, serde_json::to_string_pretty(&original).unwrap()).unwrap();

    let dry = Command::new(EXE).args(["wrap", cfg.to_str().unwrap()]).output().unwrap();
    assert!(String::from_utf8_lossy(&dry.stdout).contains("Dry run"));
    assert_eq!(std::fs::read_to_string(&cfg).unwrap(), serde_json::to_string_pretty(&original).unwrap());

    Command::new(EXE).args(["wrap", cfg.to_str().unwrap(), "--apply"]).output().unwrap();
    let wrapped: Value = serde_json::from_str(&std::fs::read_to_string(&cfg).unwrap()).unwrap();
    let gh = &wrapped["mcpServers"]["github"];
    assert!(gh["command"].as_str().unwrap().to_lowercase().contains("snoopwire"));
    assert_eq!(gh["args"], json!(["run", "--name", "github", "--", "npx", "-y", "@modelcontextprotocol/server-github"]));
    assert_eq!(gh["env"], json!({"X": "1"}));
    assert_eq!(wrapped["mcpServers"]["remote"], original["mcpServers"]["remote"]);
    assert!(cfg.with_extension("json.snoopwire-backup").exists());

    Command::new(EXE).args(["unwrap", cfg.to_str().unwrap(), "--apply"]).output().unwrap();
    let back: Value = serde_json::from_str(&std::fs::read_to_string(&cfg).unwrap()).unwrap();
    assert_eq!(back, original);
}
