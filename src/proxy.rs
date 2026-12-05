//! The tap: start the real MCP server, pass every line through untouched, log a copy.

use crate::log::{Dir, Logger};
use crate::rules::Inspector;
use std::io::{self, BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;

/// On Windows, `npx` is really `npx.cmd`, which `Command::new("npx")` can't find.
/// Resolve bare names against PATH with the usual extensions.
pub fn resolve_program(program: &str) -> PathBuf {
    let p = PathBuf::from(program);
    if !cfg!(windows) || p.extension().is_some() || p.components().count() > 1 {
        return p;
    }
    let path = std::env::var_os("PATH").unwrap_or_default();
    for dir in std::env::split_paths(&path) {
        for ext in ["exe", "cmd", "bat", "com"] {
            let candidate = dir.join(format!("{program}.{ext}"));
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    p
}

pub fn run(name: &str, program: &str, args: &[String]) -> io::Result<i32> {
    let logger = Arc::new(Mutex::new(Logger::open(name)?));
    let inspector = Arc::new(Mutex::new(Inspector::new(name)));

    let mut child = Command::new(resolve_program(program))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit()) // server logs go straight to the agent, as before
        .spawn()
        .map_err(|e| io::Error::new(e.kind(), format!("snoopwire: could not start `{program}`: {e}")))?;

    let mut child_in = child.stdin.take().expect("piped stdin");
    let child_out = child.stdout.take().expect("piped stdout");

    // agent -> server
    let (lg, insp) = (logger.clone(), inspector.clone());
    let upstream = thread::spawn(move || {
        let mut stdin = io::stdin().lock();
        let mut line = Vec::new();
        loop {
            line.clear();
            match stdin.read_until(b'\n', &mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    // Log before forwarding: once the server has the line, the whole
                    // session can finish and exit before this thread gets to run again.
                    observe(&lg, &insp, Dir::ToServer, &line);
                    if child_in.write_all(&line).and_then(|_| child_in.flush()).is_err() {
                        break;
                    }
                }
            }
        }
        // agent hung up: close the server's input so it can exit
    });

    // server -> agent
    let (lg, insp) = (logger.clone(), inspector.clone());
    let downstream = thread::spawn(move || {
        let mut reader = BufReader::new(child_out);
        let mut stdout = io::stdout().lock();
        let mut line = Vec::new();
        loop {
            line.clear();
            match reader.read_until(b'\n', &mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    observe(&lg, &insp, Dir::ToAgent, &line);
                    if stdout.write_all(&line).and_then(|_| stdout.flush()).is_err() {
                        break;
                    }
                }
            }
        }
    });

    let _ = downstream.join();
    let status = child.wait()?;
    // Don't wait on the stdin pump: it may be blocked reading an agent that's already gone.
    drop(upstream);
    Ok(status.code().unwrap_or(1))
}

/// Log a copy of the line. Never let logging break the pass-through.
fn observe(logger: &Arc<Mutex<Logger>>, insp: &Arc<Mutex<Inspector>>, dir: Dir, raw: &[u8]) {
    let text = String::from_utf8_lossy(raw);
    let text = text.trim_end();
    if text.is_empty() {
        return;
    }
    let (summary, alerts, latency) = match insp.lock() {
        Ok(mut i) => i.inspect(dir, text),
        Err(_) => return,
    };
    if let Ok(mut l) = logger.lock() {
        let _ = l.write(dir, text, &summary, &alerts, latency);
    }
}
