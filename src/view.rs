//! Reading the tap: a live feed (`watch`) and a summary (`report`).

use crate::log::logs_dir;
use chrono::{Local, TimeZone};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Seek, SeekFrom};
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

fn color() -> bool {
    std::env::var_os("NO_COLOR").is_none()
}

fn c(code: &str, s: &str) -> String {
    if color() { format!("\x1b[{code}m{s}\x1b[0m") } else { s.to_string() }
}

pub fn kb(bytes: u64) -> String {
    if bytes < 1024 { format!("{bytes} B") } else { format!("{:.1} KB", bytes as f64 / 1024.0) }
}

/// Rough token count: ~4 bytes of JSON per token. Good enough to spot context hogs.
pub fn tokens(bytes: u64) -> String {
    let t = bytes / 4;
    if t >= 1000 { format!("≈{:.1}k tok", t as f64 / 1000.0) } else { format!("≈{t} tok") }
}

fn log_files(server: Option<&str>) -> Vec<PathBuf> {
    let Ok(rd) = fs::read_dir(logs_dir()) else { return vec![] };
    let mut v: Vec<PathBuf> = rd
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|e| e == "jsonl"))
        .filter(|p| server.is_none_or(|s| p.file_stem().is_some_and(|n| n.to_string_lossy() == crate::rules::safe(s))))
        .collect();
    v.sort();
    v
}

pub fn format_event(ev: &Value) -> String {
    let ts = ev["ts"].as_i64().unwrap_or(0);
    let time = Local.timestamp_millis_opt(ts).single().map(|t| t.format("%H:%M:%S").to_string()).unwrap_or_default();
    let server = ev["server"].as_str().unwrap_or("?");
    let to_server = ev["dir"] == "to_server";
    let arrow = if to_server { c("36", "→") } else { c("35", "←") };
    let label = ev["label"].as_str().unwrap_or("");
    let bytes = ev["bytes"].as_u64().unwrap_or(0);
    let mut extra = Vec::new();
    if let Some(ms) = ev["ms"].as_u64() {
        extra.push(c(if ms > 3000 { "33" } else { "2" }, &format!("{ms} ms")));
    }
    extra.push(c("2", &kb(bytes)));
    if !to_server && bytes > 4096 {
        extra.push(c("33", &tokens(bytes)));
    }
    let mut out = format!("{}  {:<12} {} {:<44} {}", c("2", &time), c("1", server), arrow, label, extra.join("  "));
    for a in ev["alerts"].as_array().into_iter().flatten() {
        let high = a["level"] == "HIGH";
        let tag = if high { c("1;31", "⚠ HIGH") } else { c("33", "⚠ WARN") };
        out.push_str(&format!("\n          {tag} {} {}", c("2", a["rule"].as_str().unwrap_or("")),
            a["detail"].as_str().unwrap_or("")));
    }
    out
}

/// Print log events after the first `skip`; returns how many events the file holds now.
pub fn print_new_events(path: &std::path::Path, skip: usize) -> io::Result<usize> {
    let mut n = 0;
    for line in BufReader::new(File::open(path)?).lines() {
        let line = line?;
        n += 1;
        if n > skip {
            if let Ok(ev) = serde_json::from_str::<Value>(&line) {
                println!("{}", format_event(&ev));
            }
        }
    }
    Ok(n)
}

/// Live feed of every server's traffic, like `tail -f` with colors.
pub fn watch(server: Option<&str>, from_start: bool) -> io::Result<()> {
    println!("{} watching {} (Ctrl+C to stop)\n", c("1;35", "snoopwire"),
        server.map(|s| format!("`{s}`")).unwrap_or_else(|| "all MCP servers".into()));
    let mut offsets: HashMap<PathBuf, u64> = HashMap::new();
    let mut first = true;
    loop {
        for path in log_files(server) {
            let len = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            let start = *offsets.entry(path.clone()).or_insert(if first && !from_start { len } else { 0 });
            if len <= start {
                continue;
            }
            let mut f = File::open(&path)?;
            f.seek(SeekFrom::Start(start))?;
            let mut read = 0u64;
            for line in BufReader::new(f).lines() {
                let line = line?;
                read += line.len() as u64 + 1;
                if let Ok(ev) = serde_json::from_str::<Value>(&line) {
                    println!("{}", format_event(&ev));
                }
            }
            offsets.insert(path, start + read);
        }
        first = false;
        thread::sleep(Duration::from_millis(250));
    }
}

#[derive(Default)]
struct Stats {
    requests: u64,
    calls: BTreeMap<String, u64>,
    bytes_to_agent: u64,
    latencies: Vec<u64>,
    alerts: BTreeSet<(String, String, String)>,
}

pub fn report(server: Option<&str>) -> io::Result<i32> {
    let mut per: BTreeMap<String, Stats> = BTreeMap::new();
    for path in log_files(server) {
        for line in BufReader::new(File::open(&path)?).lines() {
            let Ok(ev) = serde_json::from_str::<Value>(&line?) else { continue };
            let s = per.entry(ev["server"].as_str().unwrap_or("?").to_string()).or_default();
            let label = ev["label"].as_str().unwrap_or("");
            if ev["dir"] == "to_server" {
                s.requests += 1;
                if let Some(tool) = label.strip_prefix("tools/call ") {
                    *s.calls.entry(tool.to_string()).or_default() += 1;
                }
            } else {
                s.bytes_to_agent += ev["bytes"].as_u64().unwrap_or(0);
                if let Some(ms) = ev["ms"].as_u64() {
                    s.latencies.push(ms);
                }
            }
            for a in ev["alerts"].as_array().into_iter().flatten() {
                s.alerts.insert((a["level"].as_str().unwrap_or("").into(),
                    a["rule"].as_str().unwrap_or("").into(), a["detail"].as_str().unwrap_or("").into()));
            }
        }
    }
    if per.is_empty() {
        println!("No traffic recorded yet. Wrap a server with `snoopwire run --name NAME -- <command>`.");
        return Ok(0);
    }
    let mut highs = 0;
    println!("\n  {}  {}\n", c("1;35", "snoopwire report"), c("2", &logs_dir().display().to_string()));
    for (name, s) in &per {
        let avg = if s.latencies.is_empty() { 0 } else { s.latencies.iter().sum::<u64>() / s.latencies.len() as u64 };
        println!("  {}  {} requests · {} tool calls · {} sent to your AI ({}) · avg {avg} ms",
            c("1", name), s.requests, s.calls.values().sum::<u64>(), kb(s.bytes_to_agent), tokens(s.bytes_to_agent));
        let mut top: Vec<_> = s.calls.iter().collect();
        top.sort_by(|a, b| b.1.cmp(a.1));
        if !top.is_empty() {
            let list: Vec<String> = top.iter().take(5).map(|(t, n)| format!("{t} ×{n}")).collect();
            println!("     {} {}", c("2", "tools:"), list.join(", "));
        }
        for (level, rule, detail) in &s.alerts {
            if level == "HIGH" { highs += 1; }
            let tag = if level == "HIGH" { c("1;31", "⚠ HIGH") } else { c("33", "⚠ WARN") };
            println!("     {tag} {} {detail}", c("2", rule));
        }
        if s.alerts.is_empty() {
            println!("     {}", c("1;32", "✓ nothing suspicious"));
        }
        println!();
    }
    Ok(if highs > 0 { 1 } else { 0 })
}
