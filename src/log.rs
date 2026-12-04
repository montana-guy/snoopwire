//! Where snoopwire keeps its notes: one JSON-lines file per server, secrets masked.

use crate::rules::{redact, safe, Alert, Level, Summary};
use serde_json::json;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_LOGGED_BODY: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Dir {
    /// agent (Claude, Cursor…) → MCP server
    ToServer,
    /// MCP server → agent
    ToAgent,
}

impl Dir {
    pub fn as_str(self) -> &'static str {
        match self {
            Dir::ToServer => "to_server",
            Dir::ToAgent => "to_agent",
        }
    }
}

/// `~/.snoopwire`, or `$SNOOPWIRE_HOME` if set.
pub fn data_dir() -> PathBuf {
    if let Some(p) = std::env::var_os("SNOOPWIRE_HOME") {
        return PathBuf::from(p);
    }
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join(".snoopwire")
}

pub fn logs_dir() -> PathBuf {
    data_dir().join("logs")
}

pub fn now_ms() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0)
}

pub struct Logger {
    file: File,
    server: String,
}

impl Logger {
    pub fn open(server: &str) -> io::Result<Self> {
        let dir = logs_dir();
        fs::create_dir_all(&dir)?;
        let file = OpenOptions::new().create(true).append(true).open(dir.join(format!("{}.jsonl", safe(server))))?;
        Ok(Logger { file, server: server.to_string() })
    }

    pub fn write(&mut self, dir: Dir, text: &str, s: &Summary, alerts: &[Alert], ms: Option<u128>) -> io::Result<()> {
        let mut body = redact(text);
        if body.len() > MAX_LOGGED_BODY {
            let mut cut = MAX_LOGGED_BODY;
            while !body.is_char_boundary(cut) {
                cut -= 1;
            }
            body.truncate(cut);
            body.push_str("…[truncated]");
        }
        let line = json!({
            "ts": now_ms() as u64,
            "server": self.server,
            "dir": dir.as_str(),
            "label": s.label,
            "bytes": s.bytes,
            "ms": ms.map(|m| m as u64),
            "alerts": alerts.iter().map(Alert::to_json).collect::<Vec<_>>(),
            "msg": body,
        });
        writeln!(self.file, "{line}")?;
        self.file.flush()?;
        // Agents capture a server's stderr in their own logs, so loud alerts land there too.
        for a in alerts.iter().filter(|a| a.level == Level::High) {
            eprintln!("[snoopwire] HIGH {} on {}: {}", a.rule, self.server, a.detail);
        }
        Ok(())
    }
}
