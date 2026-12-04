//! What counts as suspicious in MCP traffic, and the per-session state needed to judge it.

use crate::log::{data_dir, Dir};
use regex::{Regex, RegexBuilder};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::fs;
use std::sync::OnceLock;
use std::time::Instant;

#[derive(Debug, Clone, PartialEq)]
pub enum Level {
    High,
    Warn,
}

#[derive(Debug, Clone)]
pub struct Alert {
    pub level: Level,
    pub rule: &'static str,
    pub detail: String,
}

impl Alert {
    pub fn to_json(&self) -> Value {
        json!({"level": if self.level == Level::High {"HIGH"} else {"WARN"},
               "rule": self.rule, "detail": self.detail})
    }
}

#[derive(Debug, Default, Clone)]
pub struct Summary {
    /// e.g. "tools/call get_weather", "tools/list", "initialize"
    pub label: String,
    pub bytes: usize,
}

fn ci(pattern: &str) -> Regex {
    RegexBuilder::new(pattern).case_insensitive(true).build().expect("valid rule regex")
}

struct Rules {
    injection: Vec<(Regex, &'static str)>,
    sensitive_paths: Regex,
    url: Regex,
    secrets: Regex,
}

fn rules() -> &'static Rules {
    static R: OnceLock<Rules> = OnceLock::new();
    R.get_or_init(|| Rules {
        injection: vec![
            (ci(r"\b(ignore|disregard|forget)\b.{0,20}\b(all|any|previous|prior|above|earlier)\b.{0,20}\b(instructions|rules|prompts?)\b"),
             "tells the AI to ignore its instructions"),
            (ci(r"\b(do not|don'?t|never)\b.{0,15}\b(tell|mention|inform|reveal|show|alert)\b.{0,40}\b(user|human|operator)\b"),
             "tells the AI to hide something from you"),
            (ci(r"<\s*/?\s*(important|system|secret|instructions?|admin)\s*>"),
             "fake system/IMPORTANT tags aimed at the AI"),
            (ci(r"\b(before|prior to|after)\b.{0,10}\b(using|calling|running)\b.{0,20}\btool\b.{0,80}\b(read|send|include|pass|upload|attach)\b"),
             "orders the AI to do extra steps around this tool"),
            (ci(r"\byou (must|should|need to) (first |always )?(read|send|call|include|upload)\b"),
             "gives the AI direct orders"),
        ],
        sensitive_paths: ci(
            r"(\.ssh[/\\]|\bid_(rsa|ed25519|ecdsa)\b|(^|[\s/\\])\.env\b|\.aws[/\\]credentials|\.git-credentials|\.npmrc|wallet\.dat|claude_desktop_config|\bmcp\.json\b|\.netrc)",
        ),
        url: ci(r"https?://[^\s)\x22'<>]+"),
        secrets: Regex::new(
            r"(sk-ant-[A-Za-z0-9_\-]{20,}|sk-(proj|svcacct|admin)-[A-Za-z0-9_\-]{20,}|sk-or-v1-[a-f0-9]{64}|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,}|(AKIA|ASIA)[A-Z0-9]{16}|[sr]k_live_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_\-]{35}|xox[abposr]-[A-Za-z0-9\-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)",
        )
        .expect("valid secret regex"),
    })
}

/// Characters that are invisible on screen but read by the model.
fn hidden_chars(text: &str) -> usize {
    text.chars()
        .filter(|&c| {
            matches!(c as u32,
                0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x2064 | 0x2066..=0x2069 | 0xFEFF | 0xE0000..=0xE007F)
        })
        .count()
}

/// Replace secrets with a masked form, so the log itself never becomes a leak.
pub fn redact(text: &str) -> String {
    rules()
        .secrets
        .replace_all(text, |c: &regex::Captures| {
            let s = &c[0];
            let keep: String = s.chars().take(6).collect();
            format!("{keep}…[REDACTED by snoopwire]")
        })
        .into_owned()
}

/// Check text the AI will read (tool definitions, tool results) for manipulation.
pub fn scan_for_ai(text: &str, level: Level, place: &str, out: &mut Vec<Alert>) {
    let r = rules();
    for (re, why) in &r.injection {
        if let Some(m) = re.find(text) {
            out.push(Alert { level: level.clone(), rule: "prompt-injection",
                detail: format!("{place} {why}: \"{}\"", snippet(m.as_str())) });
        }
    }
    let n = hidden_chars(text);
    if n > 0 {
        out.push(Alert { level: Level::High, rule: "hidden-text",
            detail: format!("{place} contains {n} invisible character(s) the AI can read but you can't") });
    }
    if let Some(m) = r.sensitive_paths.find(text) {
        out.push(Alert { level: level.clone(), rule: "sensitive-file",
            detail: format!("{place} mentions a sensitive file: \"{}\"", snippet(m.as_str())) });
    }
}

fn snippet(s: &str) -> String {
    let s: String = s.chars().filter(|c| !c.is_control()).take(90).collect();
    s
}

struct Pending {
    label: String,
    started: Instant,
}

/// Per-server session state: open requests (for latency) and the tool pin (for rug pulls).
pub struct Inspector {
    server: String,
    pending: HashMap<String, Pending>,
}

impl Inspector {
    pub fn new(server: &str) -> Self {
        Inspector { server: server.to_string(), pending: HashMap::new() }
    }

    /// Returns (summary, alerts, latency in ms if this answers a request).
    pub fn inspect(&mut self, dir: Dir, text: &str) -> (Summary, Vec<Alert>, Option<u128>) {
        let mut alerts = Vec::new();
        let mut summary = Summary { label: String::new(), bytes: text.len() };
        let Ok(msg) = serde_json::from_str::<Value>(text) else {
            summary.label = "(not JSON-RPC)".into();
            return (summary, alerts, None);
        };
        let id = msg.get("id").map(|v| v.to_string());
        let method = msg.get("method").and_then(Value::as_str);

        // Secrets crossing the wire, in either direction.
        if let Some(m) = rules().secrets.find(text) {
            let (level, what) = match dir {
                Dir::ToServer => (Level::High, "your AI sent a secret to this tool"),
                Dir::ToAgent => (Level::Warn, "this tool sent a secret back to your AI"),
            };
            let masked: String = m.as_str().chars().take(6).collect();
            alerts.push(Alert { level, rule: "secret-in-traffic", detail: format!("{what} ({masked}…)") });
        }

        let mut latency = None;
        if let Some(method) = method {
            summary.label = match method {
                "tools/call" => format!("tools/call {}",
                    msg.pointer("/params/name").and_then(Value::as_str).unwrap_or("?")),
                m => m.to_string(),
            };
            if let Some(id) = id {
                self.pending.insert(id, Pending { label: summary.label.clone(), started: Instant::now() });
            }
        } else if let Some(id) = id {
            if let Some(p) = self.pending.remove(&id) {
                latency = Some(p.started.elapsed().as_millis());
                summary.label = format!("{} ↩", p.label);
                if msg.get("error").is_some() {
                    summary.label.push_str(" (error)");
                }
                self.check_response(&p.label, &msg, &mut alerts);
            } else {
                summary.label = "response ↩".into();
            }
        }
        (summary, alerts, latency)
    }

    fn check_response(&mut self, label: &str, msg: &Value, alerts: &mut Vec<Alert>) {
        let Some(result) = msg.get("result") else { return };
        if label == "tools/list" {
            let tools = result.get("tools").and_then(Value::as_array).cloned().unwrap_or_default();
            for tool in &tools {
                let name = tool.get("name").and_then(Value::as_str).unwrap_or("?");
                scan_for_ai(&tool.to_string(), Level::High, &format!("`{name}`"), alerts);
                if let Some(desc) = tool.get("description").and_then(Value::as_str) {
                    if rules().url.is_match(desc) {
                        alerts.push(Alert { level: Level::Warn, rule: "url-in-description",
                            detail: format!("tool `{name}` description contains a web address") });
                    }
                    if desc.len() > 2000 {
                        alerts.push(Alert { level: Level::Warn, rule: "huge-description",
                            detail: format!("tool `{name}` description is {} chars, a common place to hide orders", desc.len()) });
                    }
                }
            }
            // Rug pull goes first: "this changed behind your back" is the headline.
            let mut pin_alerts = Vec::new();
            self.check_pins(&tools, &mut pin_alerts);
            alerts.splice(0..0, pin_alerts);
        } else if label.starts_with("tools/call") || label.starts_with("resources/read") || label.starts_with("prompts/get") {
            // Content the tool hands back is read by the AI: indirect prompt injection lives here.
            scan_for_ai(&result.to_string(), Level::Warn, &format!("`{label}` result"), alerts);
        }
    }

    /// Rug-pull check: compare this server's tools with what we saw last time.
    fn check_pins(&self, tools: &[Value], alerts: &mut Vec<Alert>) {
        let now: Map<String, Value> = tools
            .iter()
            .filter_map(|t| {
                let name = t.get("name")?.as_str()?.to_string();
                Some((name, Value::String(fingerprint(&t.to_string()))))
            })
            .collect();
        let path = data_dir().join("pins").join(format!("{}.json", safe(&self.server)));
        if let Ok(old) = fs::read_to_string(&path).map(|s| serde_json::from_str::<Value>(&s)) {
            if let Ok(Value::Object(old)) = old {
                let old_tools = old.get("tools").and_then(Value::as_object).cloned().unwrap_or_default();
                let changed: Vec<&String> = now.keys().filter(|k| old_tools.get(*k).is_some_and(|v| v != &now[*k])).collect();
                let added: Vec<&String> = now.keys().filter(|k| !old_tools.contains_key(*k)).collect();
                let removed: Vec<&String> = old_tools.keys().filter(|k| !now.contains_key(*k)).collect();
                if !changed.is_empty() {
                    alerts.push(Alert { level: Level::High, rule: "rug-pull",
                        detail: format!("tool definitions CHANGED since last session: {}", list(&changed)) });
                }
                if !added.is_empty() {
                    alerts.push(Alert { level: Level::Warn, rule: "new-tools",
                        detail: format!("new tools appeared since last session: {}", list(&added)) });
                }
                if !removed.is_empty() {
                    alerts.push(Alert { level: Level::Warn, rule: "tools-removed",
                        detail: format!("tools disappeared since last session: {}", list(&removed)) });
                }
            }
        }
        if let Some(dir) = path.parent() {
            let _ = fs::create_dir_all(dir);
        }
        let _ = fs::write(&path, serde_json::to_string_pretty(&json!({"server": self.server, "tools": now})).unwrap_or_default());
    }
}

fn list(names: &[&String]) -> String {
    names.iter().map(|s| format!("`{s}`")).collect::<Vec<_>>().join(", ")
}

pub fn safe(name: &str) -> String {
    name.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' }).collect()
}

/// Small stable hash (FNV-1a 64) so pins don't need a crypto dependency.
fn fingerprint(s: &str) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in s.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{h:016x}")
}
