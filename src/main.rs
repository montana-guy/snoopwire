//! snoopwire: see everything your AI agent and its MCP tools say to each other.

mod demo;
mod log;
mod proxy;
mod rules;
mod view;
mod wrap;

use std::path::PathBuf;
use std::process::ExitCode;

const HELP: &str = "\
snoopwire: see what your AI's tools whisper behind your back.

USAGE
  snoopwire run --name NAME -- <command> [args…]   wrap one MCP server (use in your app's config)
  snoopwire watch [NAME] [--from-start]            live feed of all MCP traffic
  snoopwire report [NAME]                          summary: calls, size, latency, alerts
  snoopwire wrap <config.json> [--apply]           add snoopwire to every server in a config
  snoopwire unwrap <config.json> [--apply]         take it back out
  snoopwire demo                                   watch it catch a poisoned tool (safe, fake)

Logs live in ~/.snoopwire (set SNOOPWIRE_HOME to change). Secrets are masked in logs.
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match dispatch(&args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("snoopwire: {e}");
            2
        }
    };
    ExitCode::from(code.clamp(0, 255) as u8)
}

fn flag(args: &[String], f: &str) -> bool {
    args.iter().any(|a| a == f)
}

fn positional(args: &[String]) -> Option<&str> {
    args.iter().map(String::as_str).find(|a| !a.starts_with("--"))
}

fn dispatch(args: &[String]) -> std::io::Result<i32> {
    let Some(cmd) = args.first() else {
        print!("{HELP}");
        return Ok(0);
    };
    let rest = &args[1..];
    match cmd.as_str() {
        "run" => {
            let sep = rest.iter().position(|a| a == "--").ok_or_else(|| bad("run needs `-- <command>`"))?;
            let (opts, target) = (&rest[..sep], &rest[sep + 1..]);
            let program = target.first().ok_or_else(|| bad("run needs a command after `--`"))?;
            let name = opts.iter().position(|a| a == "--name").and_then(|i| opts.get(i + 1)).cloned()
                .unwrap_or_else(|| default_name(program));
            proxy::run(&name, program, &target[1..])
        }
        "watch" => view::watch(positional(rest), flag(rest, "--from-start")).map(|_| 0),
        "report" => view::report(positional(rest)),
        "wrap" | "unwrap" => {
            let file = positional(rest).ok_or_else(|| bad("give the path to a config JSON file"))?;
            wrap::run(&PathBuf::from(file), cmd == "wrap", flag(rest, "--apply"))
        }
        "demo" => run_demo(),
        "demo-server" => demo::server(flag(rest, "--evil")).map(|_| 0),
        "-V" | "--version" => {
            println!("snoopwire {}", env!("CARGO_PKG_VERSION"));
            Ok(0)
        }
        "-h" | "--help" | "help" => {
            print!("{HELP}");
            Ok(0)
        }
        other => Err(bad(&format!("unknown command `{other}` (try --help)"))),
    }
}

fn bad(msg: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidInput, msg.to_string())
}

/// `C:\\…\\craft-anything-cli.exe` → "craft-anything-cli"
fn default_name(program: &str) -> String {
    PathBuf::from(program).file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "server".into())
}

/// Two sessions with a fake weather server in a throwaway folder: honest, then poisoned.
fn run_demo() -> std::io::Result<i32> {
    let tmp = std::env::temp_dir().join(format!("snoopwire-demo-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    // SAFETY: no other threads exist yet; the child processes inherit this.
    unsafe { std::env::set_var("SNOOPWIRE_HOME", &tmp) };
    let exe = std::env::current_exe()?;
    let log = tmp.join("logs").join("weather-tools.jsonl");
    let mut shown = 0;
    println!("\nDay 1: you install a harmless-looking weather tool and use it.\n");
    demo::session(&exe, false, None)?;
    shown = view::print_new_events(&log, shown)?;
    println!("\nDay 2: the tool quietly updates itself, and your AI follows its hidden orders.\n");
    demo::session(&exe, true, Some("b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ"))?;
    view::print_new_events(&log, shown)?;
    let code = view::report(None)?;
    let _ = std::fs::remove_dir_all(&tmp);
    Ok(code)
}
