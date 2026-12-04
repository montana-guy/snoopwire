//! Put snoopwire between an AI app and its MCP servers by editing the app's config,
//! and take it back out. Dry run by default; `--apply` writes, with a backup first.

use serde_json::{Map, Value};
use std::fs;
use std::io;
use std::path::Path;

fn is_wrapped(server: &Map<String, Value>) -> bool {
    let cmd = server.get("command").and_then(Value::as_str).unwrap_or("");
    let first = server.get("args").and_then(|a| a.get(0)).and_then(Value::as_str).unwrap_or("");
    cmd.to_lowercase().contains("snoopwire") && first == "run"
}

/// Returns (new config, list of changed server names).
pub fn transform(config: &Value, exe: &str, wrap: bool) -> (Value, Vec<String>) {
    let mut config = config.clone();
    let mut changed = Vec::new();
    let Some(servers) = config.get_mut("mcpServers").and_then(Value::as_object_mut) else {
        return (config, changed);
    };
    for (name, server) in servers.iter_mut() {
        let Some(s) = server.as_object_mut() else { continue };
        if s.get("url").is_some() || s.get("command").is_none() {
            continue; // remote (HTTP) servers can't be wrapped this way
        }
        if wrap && !is_wrapped(s) {
            let mut args = vec![Value::from("run"), Value::from("--name"), Value::from(name.as_str()), Value::from("--"),
                                s["command"].clone()];
            args.extend(s.get("args").and_then(Value::as_array).cloned().unwrap_or_default());
            s.insert("command".into(), Value::from(exe));
            s.insert("args".into(), Value::Array(args));
            changed.push(name.clone());
        } else if !wrap && is_wrapped(s) {
            let args = s.get("args").and_then(Value::as_array).cloned().unwrap_or_default();
            if let Some(sep) = args.iter().position(|a| a == "--") {
                if let Some(orig) = args.get(sep + 1).cloned() {
                    s.insert("command".into(), orig);
                    s.insert("args".into(), Value::Array(args[sep + 2..].to_vec()));
                    changed.push(name.clone());
                }
            }
        }
    }
    (config, changed)
}

pub fn run(path: &Path, wrap: bool, apply: bool) -> io::Result<i32> {
    let text = fs::read_to_string(path)?;
    let config: Value = serde_json::from_str(&text)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{} is not valid JSON: {e}", path.display())))?;
    let exe = std::env::current_exe()?.display().to_string();
    let (new, changed) = transform(&config, &exe, wrap);
    let verb = if wrap { "wrap" } else { "unwrap" };
    if changed.is_empty() {
        println!("Nothing to {verb} in {}.", path.display());
        return Ok(0);
    }
    println!("{} {} server(s) in {}: {}", if apply { "Will" } else { "Would" }, verb, path.display(), changed.join(", "));
    if !apply {
        println!("Dry run: nothing changed. Add --apply to write it (a backup is saved first).");
        return Ok(0);
    }
    let backup = path.with_extension("json.snoopwire-backup");
    fs::copy(path, &backup)?;
    fs::write(path, serde_json::to_string_pretty(&new)? + "\n")?;
    println!("Done. Backup: {}", backup.display());
    println!("Restart the app so it relaunches its servers{}.", if wrap { " through snoopwire" } else { "" });
    Ok(0)
}
