use std::io::{BufRead, BufReader, Read};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use tauri::{Emitter, Manager, Window};

/// The installed app's own resource directory (set once in `.setup()`), so
/// `detect_argus` can find the Argus CLI binary bundled directly inside the
/// installer — see `bundled_argus_path`.
static RESOURCE_DIR: OnceLock<PathBuf> = OnceLock::new();

const EVENT_SENTINEL: &str = "@@ARGUS_EVENT@@";

/// PID of the currently-running `argus audit` child, if any, so a separate
/// `cancel_audit` call can find and kill it — `run_audit` blocks its own
/// command thread on `child.wait()`, so cancellation has to come from another
/// command invocation running concurrently on Tauri's thread pool.
static AUDIT_CHILD: Mutex<Option<u32>> = Mutex::new(None);
/// Set by `cancel_audit` so `run_audit` can tell a killed child apart from one
/// that simply failed on its own, and report "canceled" instead of a stray
/// stderr message from being killed mid-request.
static AUDIT_CANCELED: Mutex<bool> = Mutex::new(false);

/// Windows flashes a visible console window for every spawned console-mode
/// subprocess (argus, python, py) unless CREATE_NO_WINDOW is set — invisible
/// on other platforms, but on Windows this GUI app was popping and closing a
/// cmd window for every single probe/invocation, repeatedly, which is exactly
/// what looked like the app "flickering and hanging."
#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// A scan/attack/audit child does real, sustained CPU-heavy work (static
/// analysis over a whole repo, local LLM inference) that was competing for
/// CPU on equal footing with the GUI's own window/render thread — on a
/// loaded machine that's exactly what made the *app window itself* go
/// "Not Responding" mid-scan, not just the operation feeling slow. Running
/// the CLI child at a below-normal priority lets the OS scheduler favor the
/// GUI's own thread whenever they contend, without meaningfully slowing the
/// scan (I/O- and model-inference-bound work isn't CPU-priority-sensitive
/// the way a tight compute loop would be).
#[cfg(target_os = "windows")]
const BELOW_NORMAL_PRIORITY_CLASS: u32 = 0x0000_4000;

/// A `Command` that never flashes a console window on Windows and runs at a
/// priority that won't starve the GUI's own thread — use this everywhere
/// instead of `Command::new` directly.
fn new_command(program: &str) -> Command {
  #[allow(unused_mut)]
  let mut cmd = Command::new(program);
  #[cfg(target_os = "windows")]
  {
    use std::os::windows::process::CommandExt;
    cmd.creation_flags(CREATE_NO_WINDOW | BELOW_NORMAL_PRIORITY_CLASS);
  }
  cmd
}

/// How to invoke the Argus CLI: either the `argus` console script, or a Python
/// interpreter with `-m argus`.
#[derive(Clone)]
struct ArgusCli {
  program: String,
  base_args: Vec<String>,
}

/// The packaged app ships its own self-contained Argus CLI binary (see
/// `bundled_argus_path`), so this should be unreachable for anyone running the
/// installer as-is. It only shows up when running from source without the
/// bundle present, or if the bundled binary was somehow removed/corrupted —
/// hence pointing at both a normal install and the manual override.
const NOT_FOUND_MSG: &str = "Could not find the Argus CLI. Install it with `pip install argus-panoptes`, \
  or set its path manually in Settings (e.g. the `argus`/`argus.exe` inside a venv's \
  Scripts/bin folder).";

/// Where the user's manually-configured Argus CLI path is persisted, so it
/// survives restarts. Written as plain text (just the path) — no need for a
/// structured config format for a single value.
fn override_path_file() -> Option<std::path::PathBuf> {
  Some(desktop_config_dir()?.join("argus_path.txt"))
}

/// The desktop app's own persisted-settings directory (distinct from
/// `~/.argus`, which is the engine's). Holds the CLI-path override and the
/// install marker.
fn desktop_config_dir() -> Option<std::path::PathBuf> {
  if let Ok(appdata) = std::env::var("APPDATA") {
    Some(std::path::PathBuf::from(appdata).join("dev.argussec.desktop"))
  } else if let Ok(home) = std::env::var("HOME") {
    let base = std::path::PathBuf::from(&home);
    Some(if cfg!(target_os = "macos") {
      base.join("Library/Application Support/dev.argussec.desktop")
    } else {
      base.join(".config/dev.argussec.desktop")
    })
  } else {
    None
  }
}

/// Unix-seconds cutoff: the Dashboard only shows scans that finished at or
/// after this instant. `None` means "show everything" (couldn't determine a
/// place to persist the marker — never hide history in that degenerate case).
/// Set once at startup by `init_install_marker`.
static HISTORY_CUTOFF: Mutex<Option<f64>> = Mutex::new(None);

/// Scan history lives in `~/.argus` (engine user-data that survives an
/// uninstall/reinstall), so a fresh desktop install would otherwise show the
/// previous install's scans. Each installer bakes a unique `ARGUS_BUILD_ID`;
/// the first time a given build runs, we record "now" as its install moment
/// and thereafter show only scans newer than that. A reinstall carries a new
/// build id, so the stored id no longer matches, the cutoff resets to now, and
/// older scans drop off the Dashboard. Relaunching the same install keeps its
/// original install moment. The CLI's own `argus history` is untouched.
fn init_install_marker() {
  let path = match desktop_config_dir().map(|d| d.join("install_marker.json")) {
    Some(p) => p,
    None => return, // nowhere to persist → leave cutoff None (show all)
  };
  let build_id = env!("ARGUS_BUILD_ID");
  let now = std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)
    .map(|d| d.as_secs_f64())
    .unwrap_or(0.0);

  let stored = std::fs::read_to_string(&path).ok();
  let cutoff = resolve_cutoff(stored.as_deref(), build_id, now);

  if let Some(parent) = path.parent() {
    let _ = std::fs::create_dir_all(parent);
  }
  let payload = serde_json::json!({ "build_id": build_id, "install_time": cutoff });
  let _ = std::fs::write(&path, payload.to_string());
  *HISTORY_CUTOFF.lock().unwrap() = Some(cutoff);
}

/// Decide this install's history cutoff from the stored marker (if any), the
/// current build id, and the current time. Returns the stored install_time
/// only when the stored build id matches (same install relaunching);
/// otherwise `now` (fresh install / upgrade / unreadable marker).
fn resolve_cutoff(stored: Option<&str>, build_id: &str, now: f64) -> f64 {
  if let Some(txt) = stored {
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(txt) {
      if v.get("build_id").and_then(|b| b.as_str()) == Some(build_id) {
        if let Some(t) = v.get("install_time").and_then(|t| t.as_f64()) {
          return t;
        }
      }
    }
  }
  now
}

/// Keep only history entries that finished at/after `cutoff`. An entry with no
/// parseable `finished_at` is kept (fail open); a payload that isn't the
/// expected JSON array is returned untouched.
fn filter_history_json(raw: &str, cutoff: f64) -> String {
  match serde_json::from_str::<serde_json::Value>(raw) {
    Ok(serde_json::Value::Array(arr)) => {
      let kept: Vec<serde_json::Value> = arr
        .into_iter()
        .filter(|e| {
          e.get("finished_at")
            .and_then(|t| t.as_f64())
            .map(|t| t >= cutoff)
            .unwrap_or(true)
        })
        .collect();
      serde_json::Value::Array(kept).to_string()
    }
    _ => raw.to_string(),
  }
}

fn read_override() -> Option<String> {
  let path = override_path_file()?;
  let s = std::fs::read_to_string(path).ok()?;
  let trimmed = s.trim().to_string();
  if trimmed.is_empty() { None } else { Some(trimmed) }
}

fn write_override(path: &str) -> Result<(), String> {
  let file = override_path_file().ok_or("could not determine a config directory")?;
  if let Some(parent) = file.parent() {
    std::fs::create_dir_all(parent).map_err(|e| format!("failed to create config dir: {e}"))?;
  }
  std::fs::write(&file, path).map_err(|e| format!("failed to save path: {e}"))
}

fn probe(program: &str, base_args: &[&str]) -> bool {
  new_command(program)
    .args(base_args)
    .arg("--version")
    .output()
    .map(|o| o.status.success())
    .unwrap_or(false)
}

/// Path to the Argus CLI binary bundled directly inside this installed app
/// (see packaging/argus.spec + tauri.{windows,macos,linux}.conf.json's
/// `bundle.resources`) — a standalone, self-contained executable with no
/// dependency on a system Python or a separate `pip install argus-panoptes`.
/// This is what makes the packaged app work out of the box; PATH-based
/// detection below only matters when running from source in dev mode.
fn bundled_argus_path() -> Option<PathBuf> {
  let dir = RESOURCE_DIR.get()?;
  let name = if cfg!(target_os = "windows") { "argus-cli.exe" } else { "argus-cli" };
  let candidate = dir.join("argus-cli").join(name);
  if candidate.exists() { Some(candidate) } else { None }
}

/// Probe a series of ways to reach the Argus CLI and return the first that
/// answers `--version`: a manually-configured override first (highest
/// priority — the user told us exactly where it is), then the binary bundled
/// inside this app (the normal case for anyone who just downloaded the
/// installer), then the `argus` script, then `python -m argus` (works
/// whenever *some* Python on PATH has it installed — the dev-from-source
/// case), then a couple of the usual user-install bin locations.
fn detect_argus() -> Option<ArgusCli> {
  if let Some(path) = read_override() {
    if probe(&path, &[]) {
      return Some(ArgusCli { program: path, base_args: vec![] });
    }
  }
  if let Some(path) = bundled_argus_path() {
    let path_str = path.to_string_lossy().into_owned();
    if probe(&path_str, &[]) {
      return Some(ArgusCli { program: path_str, base_args: vec![] });
    }
  }
  let mut candidates: Vec<ArgusCli> = vec![ArgusCli { program: "argus".into(), base_args: vec![] }];
  for py in ["python3", "python", "py"] {
    candidates.push(ArgusCli { program: py.into(), base_args: vec!["-m".into(), "argus".into()] });
  }
  if let Ok(home) = std::env::var("HOME") {
    candidates.push(ArgusCli { program: format!("{home}/.local/bin/argus"), base_args: vec![] });
  }
  if let Ok(profile) = std::env::var("USERPROFILE") {
    candidates.push(ArgusCli { program: format!("{profile}\\.local\\bin\\argus.exe"), base_args: vec![] });
  }
  candidates.into_iter().find(|c| {
    let refs: Vec<&str> = c.base_args.iter().map(|s| s.as_str()).collect();
    probe(&c.program, &refs)
  })
}

/// Cache of the resolved CLI, memoizing both outcomes: `Some(None)` means "we
/// already probed this session and found nothing" — not just `None` meaning
/// "never probed." Without caching the negative case too, every failed check
/// (New Scan's availability check, Settings loading status, the sidebar,
/// every screen's mount effect) re-ran the *entire* probe list — the `argus`
/// script, three Python interpreters, two fallback bin paths — from scratch,
/// each spawning its own subprocess. On Windows that's what showed up as a
/// storm of console windows flashing open and closed and the UI feeling stuck
/// while it churned through all of them, repeatedly, on every navigation.
/// `refresh_argus_cli` (called after the user saves a new override path in
/// Settings) resets this to "never probed" so the next call re-checks fresh.
static ARGUS_CACHE: Mutex<Option<Option<ArgusCli>>> = Mutex::new(None);

fn argus_cli() -> Result<ArgusCli, String> {
  {
    let cache = ARGUS_CACHE.lock().unwrap();
    if let Some(cached) = cache.as_ref() {
      return cached.clone().ok_or_else(|| NOT_FOUND_MSG.to_string());
    }
  }
  let found = detect_argus();
  *ARGUS_CACHE.lock().unwrap() = Some(found.clone());
  found.ok_or_else(|| NOT_FOUND_MSG.to_string())
}

/// Force the next `argus_cli()` call to re-probe from scratch instead of
/// reusing a cached result — used after the user saves a new manual path.
fn refresh_argus_cli() {
  *ARGUS_CACHE.lock().unwrap() = None;
}

/// A fresh `Command` for the resolved Argus CLI, with any `-m argus` base args
/// already applied — append the subcommand and flags as usual.
fn argus_command() -> Result<Command, String> {
  let cli = argus_cli()?;
  let mut cmd = new_command(&cli.program);
  cmd.args(&cli.base_args);
  Ok(cmd)
}

/// Why a CLI call failed. Crashes go to stderr, but every intentional failure is
/// printed to stdout, so an empty stderr is not an empty reason.
fn cli_failure(output: &std::process::Output) -> String {
  let err = String::from_utf8_lossy(&output.stderr);
  if !err.trim().is_empty() {
    return err.into_owned();
  }
  let said = String::from_utf8_lossy(&output.stdout);
  let last = said.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("Argus stopped without saying why.");
  last.trim().trim_start_matches('✗').trim().to_string()
}

/// Runs a short CLI call off the window's own thread. The bundled engine takes
/// a second or more to start, so none of these may run as plain commands.
async fn off_thread<T: Send + 'static>(work: impl FnOnce() -> Result<T, String> + Send + 'static) -> Result<T, String> {
  tauri::async_runtime::spawn_blocking(work).await.map_err(|e| format!("background task panicked: {e}"))?
}

/// Runs the real Argus engine against `target` and returns the resulting
/// `report.json` contents. `mode` is "scan" (phase 1 only), "attack" (phase 2
/// only, against an already-running app), or "audit" (phase 1 + phase 2).
/// Resolved via `argus_command`, which normally means the CLI bundled
/// directly inside this app (see `bundled_argus_path`) — this is the desktop
/// shell driving the existing CLI, not a reimplementation of it.
///
/// Previously "scan" ran as a blocking, non-streaming `.output()` call while
/// only "audit" streamed events and was cancellable — a scan against a large
/// codebase looked frozen (no feed updates for minutes) and its Cancel button
/// did nothing (no child PID was ever recorded to kill). All three modes now
/// share one spawn/stream/cancel path: the child runs with
/// `ARGUS_EVENT_STREAM=1` and its stdout is read line by line, sentinel-prefixed
/// lines are forwarded to the frontend as `argus://event`, and the child's PID
/// is recorded so `cancel_audit` can always find and kill it. If streaming
/// itself fails, the run still completes and the report is returned — the feed
/// is a live nicety, never load-bearing.
///
/// `url` is the running app: for "attack" it is attacked directly instead of
/// trying to Docker-sandbox `target` as a repo; for "audit" the code in
/// `target` is read first, and the attacks on `url` are traced back to it.
///
/// Runs the whole spawn/stream/wait sequence inside `spawn_blocking` rather
/// than as a plain synchronous command body — a scan/attack/audit is minutes
/// of real blocking work (`child.wait()`, a blocking stdout read loop), and
/// this makes it explicit and guaranteed that none of it can ever run on —
/// or compete with — the thread driving the app's own window, regardless of
/// how a given Tauri version happens to dispatch a non-async command.
#[tauri::command]
async fn run_audit(
  window: Window,
  target: String,
  mode: String,
  agents: Option<String>,
  url: Option<String>,
  depth: Option<String>,
  authorized_host: Option<String>,
) -> Result<String, String> {
  tauri::async_runtime::spawn_blocking(move || {
    run_audit_blocking(window, target, mode, agents, url, depth, authorized_host)
  })
    .await
    .map_err(|e| format!("background task panicked: {e}"))?
}

/// Whether the operator's confirmation in the app names the target that is
/// about to be attacked. The confirmation dialog sends the host it showed; a
/// missing or mismatched host means nobody confirmed *this* target, so the
/// strike is refused rather than passing `--yes-i-am-authorized` on their behalf.
fn strike_confirmed(strike_target: &str, authorized_host: Option<&str>) -> bool {
  match authorized_host.map(str::trim) {
    Some(h) if !h.is_empty() => strike_target.to_lowercase().contains(&h.to_lowercase()),
    _ => false,
  }
}

fn valid_depth(depth: Option<String>) -> Option<String> {
  depth
    .map(|d| d.trim().to_lowercase())
    .filter(|d| matches!(d.as_str(), "quick" | "standard" | "deep"))
}

fn run_audit_blocking(
  window: Window,
  target: String,
  mode: String,
  agents: Option<String>,
  url: Option<String>,
  depth: Option<String>,
  authorized_host: Option<String>,
) -> Result<String, String> {
  if mode != "scan" {
    let strike_target = url.as_deref().filter(|u| !u.is_empty()).unwrap_or(&target);
    if !strike_confirmed(strike_target, authorized_host.as_deref()) {
      return Err(format!(
        "Not striking {strike_target}: authorization was not confirmed for this target. \
         Only attack systems you own or are explicitly authorized to test."
      ));
    }
  }
  let depth = valid_depth(depth);
  let run_started = std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)
    .map(|d| d.as_secs_f64())
    .unwrap_or(0.0);
  let out_dir = std::env::temp_dir().join("argus-gui-report");
  std::fs::create_dir_all(&out_dir).map_err(|e| format!("failed to create output dir: {e}"))?;
  let out_dir_str = out_dir.to_string_lossy().to_string();

  let mut cmd = argus_command()?;
  match mode.as_str() {
    "scan" => {
      cmd.args(["scan", &target]);
      if let Some(d) = &depth { cmd.args(["--depth", d]); }
    }
    "attack" => {
      // The GUI has no TTY for the CLI's interactive authorization prompt, so
      // the app asks instead: the operator confirms in a dialog that names the
      // host, and `strike_confirmed` above checked that confirmation matches
      // this target. Only then is the flag passed; the engine still writes
      // its audit record (authorizations.jsonl) for every strike.
      cmd.arg("attack");
      match url.filter(|u| !u.is_empty()) {
        Some(u) => { cmd.args(["--url", &u]); }
        None => { cmd.arg(&target); }
      }
      cmd.arg("--yes-i-am-authorized");
      if let Some(a) = agents.filter(|a| !a.is_empty()) {
        cmd.args(["--agents", &a]);
      }
    }
    _ => {
      cmd.args(["audit", &target, "--yes-i-am-authorized"]);
      if let Some(u) = url.as_deref().filter(|u| !u.is_empty()) { cmd.args(["--url", u]); }
      if let Some(d) = &depth { cmd.args(["--depth", d]); }
      if let Some(a) = agents.filter(|a| !a.is_empty()) {
        cmd.args(["--agents", &a]);
      }
    }
  }
  cmd.env("ARGUS_EVENT_STREAM", "1");
  cmd.stdout(Stdio::piped());
  cmd.stderr(Stdio::piped());
  let mut child = cmd.spawn().map_err(|e| format!("failed to launch argus: {e}"))?;
  *AUDIT_CANCELED.lock().unwrap() = false;
  *AUDIT_CHILD.lock().unwrap() = Some(child.id());

  // Drained as it comes: a pipe nobody reads fills up and stalls the engine.
  let stderr_reader = child.stderr.take().map(|mut e| {
    std::thread::spawn(move || {
      let mut text = Vec::new();
      let _ = e.read_to_end(&mut text);
      String::from_utf8_lossy(&text).into_owned()
    })
  });

  // Every non-sentinel stdout line is Rich-decorated progress/error text —
  // normally redundant with the structured report, so only sentinel lines
  // become live events. But `out.error()` (policy gates, --fail-on, caught
  // exceptions — every *intentional* CLI failure) prints through the same
  // Rich console to stdout, not stderr. Keep a rolling tail of raw stdout so
  // a failure has a real message to fall back on instead of a blind generic
  // one when stderr (the true crash/panic channel) comes back empty.
  const STDOUT_TAIL_LINES: usize = 40;
  let mut stdout_tail: std::collections::VecDeque<String> = std::collections::VecDeque::with_capacity(STDOUT_TAIL_LINES);
  if let Some(stdout) = child.stdout.take() {
    for line in BufReader::new(stdout).lines().map_while(Result::ok) {
      if let Some(rest) = line.strip_prefix(EVENT_SENTINEL) {
        let _ = window.emit("argus://event", rest.to_string());
      } else {
        if stdout_tail.len() == STDOUT_TAIL_LINES {
          stdout_tail.pop_front();
        }
        stdout_tail.push_back(line);
      }
    }
  }

  let wait_result = child.wait();
  *AUDIT_CHILD.lock().unwrap() = None;
  let canceled = std::mem::take(&mut *AUDIT_CANCELED.lock().unwrap());
  let status = wait_result.map_err(|e| format!("argus did not finish cleanly: {e}"))?;
  // What a full audit had already saved when it was cut short: its reading of
  // the code, marked as partial. Only a report from *this* run counts, because
  // `argus report` exports whatever was saved last.
  let read_so_far = |note: &str| -> Option<String> {
    if mode != "audit" { return None; }
    let json = export_report_json(&out_dir, &out_dir_str).ok()?;
    partial_report(&json, &target, run_started, note)
  };
  if canceled {
    return read_so_far("You stopped the attack, so this only shows what reading the code found.")
      .ok_or_else(|| "Scan canceled.".into());
  }
  if !status.success() {
    let mut err = stderr_reader.and_then(|t| t.join().ok()).unwrap_or_default();
    if err.trim().is_empty() {
      let tail: Vec<String> = stdout_tail.into_iter().collect();
      err = tail.join("\n");
    }
    let err = if err.trim().is_empty() { "the scan failed".to_string() } else { err };
    let reason = err.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("unknown error").trim();
    let note = format!("The attack failed, so this only shows what reading the code found. {reason}");
    if let Some(partial) = read_so_far(&note) {
      return Ok(partial);
    }
    return Err(err);
  }

  export_report_json(&out_dir, &out_dir_str)
}

fn export_report_json(out_dir: &std::path::Path, out_dir_str: &str) -> Result<String, String> {
  let report_output = argus_command()?
    .args(["report", "--format", "json", "--output", out_dir_str])
    .output()
    .map_err(|e| format!("failed to export report: {e}"))?;
  if !report_output.status.success() {
    return Err(cli_failure(&report_output));
  }
  std::fs::read_to_string(out_dir.join("report.json"))
    .map_err(|e| format!("failed to read report.json: {e}"))
}

/// The saved report, marked partial, if it belongs to this run: same target
/// and started no earlier than this run did. Otherwise None — a stale report
/// from an earlier scan must never be shown as this run's result.
fn partial_report(json: &str, target: &str, run_started: f64, note: &str) -> Option<String> {
  let mut v: serde_json::Value = serde_json::from_str(json).ok()?;
  let same_target = v.get("target").and_then(|t| t.as_str()) == Some(target);
  let started = v.get("started_at").and_then(|t| t.as_f64()).unwrap_or(0.0);
  if !same_target || started + 1.0 < run_started {
    return None;
  }
  match v.get_mut("errors").and_then(|e| e.as_array_mut()) {
    Some(arr) => arr.insert(0, serde_json::Value::String(note.to_string())),
    None => { v["errors"] = serde_json::json!([note]); }
  }
  serde_json::to_string(&v).ok()
}

/// Kills the in-progress `argus audit` child started by `run_audit`, if any —
/// the Live attack screen's Stop button. A no-op (not an error) when nothing
/// is running, since the frontend may race a scan finishing on its own.
#[tauri::command]
fn cancel_audit() -> Result<(), String> {
  let pid = match *AUDIT_CHILD.lock().unwrap() {
    Some(pid) => pid,
    None => return Ok(()),
  };
  *AUDIT_CANCELED.lock().unwrap() = true;

  #[cfg(target_os = "windows")]
  let result = new_command("taskkill")
    .args(["/PID", &pid.to_string(), "/T", "/F"])
    .output();
  #[cfg(not(target_os = "windows"))]
  let result = new_command("kill")
    .args(["-TERM", &pid.to_string()])
    .output();

  match result {
    Ok(_) => Ok(()),
    Err(e) => Err(format!("failed to cancel: {e}")),
  }
}

/// Reads up to `context` lines before and after `line` (1-indexed) from a
/// local source file, for the Code screen.
/// Returns (first_line_number, lines). Errors if the path escapes `root` —
/// a finding's `file` is a relative path from the scan report and must not
/// be trusted to read arbitrary files on disk.
#[tauri::command]
fn read_source_snippet(
  root: String,
  file: String,
  line: usize,
  context: usize,
) -> Result<(usize, Vec<String>), String> {
  let root_path = std::fs::canonicalize(&root).map_err(|e| format!("bad root: {e}"))?;
  let full_path = root_path.join(&file);
  let resolved = std::fs::canonicalize(&full_path).map_err(|e| format!("file not found: {e}"))?;
  if !resolved.starts_with(&root_path) {
    return Err("refusing to read a path outside the scanned target".into());
  }

  let contents = std::fs::read_to_string(&resolved).map_err(|e| format!("failed to read file: {e}"))?;
  let all_lines: Vec<&str> = contents.lines().collect();
  if all_lines.is_empty() {
    return Ok((1, vec![]));
  }

  let center = line.max(1) - 1; // to 0-indexed
  let start = center.saturating_sub(context);
  let end = (center + context + 1).min(all_lines.len());
  let snippet = all_lines[start..end].iter().map(|s| s.to_string()).collect();
  Ok((start + 1, snippet))
}

/// Returns the JSON array from `argus history --format json` for the
/// Overview — filtered to scans that
/// finished at/after this install's cutoff (see `init_install_marker`), so a
/// fresh install starts empty instead of showing the previous install's scans.
#[tauri::command]
async fn read_scan_history(limit: usize) -> Result<String, String> {
  off_thread(move || {
    let output = argus_command()?
      .args(["history", "--format", "json", "--limit", &limit.to_string()])
      .output()
      .map_err(|e| format!("failed to launch argus: {e}"))?;
    if !output.status.success() {
      return Err(cli_failure(&output));
    }
    let raw = String::from_utf8_lossy(&output.stdout).into_owned();
    match *HISTORY_CUTOFF.lock().unwrap() {
      Some(cutoff) => Ok(filter_history_json(&raw, cutoff)),
      None => Ok(raw), // no marker → don't filter
    }
  })
  .await
}

/// The most recent saved report, so the app isn't empty after the app
/// restarts. Empty string when there is none, or when it predates this install
/// (the same cutoff the history uses, so a fresh install starts clean).
#[tauri::command]
async fn read_last_report() -> Result<String, String> {
  off_thread(move || {
    let out_dir = std::env::temp_dir().join("argus-gui-last-report");
    std::fs::create_dir_all(&out_dir).map_err(|e| format!("failed to create output dir: {e}"))?;
    let json = match export_report_json(&out_dir, &out_dir.to_string_lossy()) {
      Ok(j) => j,
      Err(_) => return Ok(String::new()), // no scan saved yet
    };
    let cutoff = *HISTORY_CUTOFF.lock().unwrap();
    Ok(if report_is_current(&json, cutoff) { json } else { String::new() })
  })
  .await
}

fn report_is_current(json: &str, cutoff: Option<f64>) -> bool {
  let v: serde_json::Value = match serde_json::from_str(json) {
    Ok(v) => v,
    Err(_) => return false,
  };
  if !v.get("findings").map_or(false, |f| f.is_array()) {
    return false;
  }
  match (cutoff, v.get("started_at").and_then(|t| t.as_f64())) {
    (Some(c), Some(t)) => t >= c,
    (Some(_), None) => false,
    (None, _) => true,
  }
}

/// Returns the raw JSON object from `argus compare --format json` — what's
/// new/fixed since the previous scan, for the Overview.
#[tauri::command]
async fn read_scan_comparison() -> Result<String, String> {
  off_thread(move || {
    let output = argus_command()?
      .args(["compare", "--format", "json"])
      .output()
      .map_err(|e| format!("failed to launch argus: {e}"))?;
    if !output.status.success() {
      return Err(cli_failure(&output));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
  })
  .await
}

/// Returns the raw JSON object from `argus status --format json` — resolved
/// provider/model, detected GPU, and configured scan/report defaults — for
/// the Settings screen to show real state instead of
/// placeholders that never reflect what's actually configured.
/// `argus status` includes an Ollama reachability probe that's been observed
/// taking 2+ seconds even when Ollama is already running — every command
/// below that shells out to the CLI carries the same "this is a real,
/// possibly multi-second blocking subprocess call" risk. Wrapped in
/// `spawn_blocking` for the same reason `run_audit` is: guaranteed to never
/// run on — or compete with — the thread driving the app's own window.
#[tauri::command]
async fn read_status(app: tauri::AppHandle) -> Result<String, String> {
  let base = reports_base(&app);
  off_thread(move || {
    let output = argus_command()?
      .args(["status", "--format", "json"])
      .output()
      .map_err(|e| format!("failed to launch argus: {e}"))?;
    if !output.status.success() {
      return Err(cli_failure(&output));
    }
    let mut v: serde_json::Value = serde_json::from_slice(&output.stdout).map_err(|e| format!("unreadable status: {e}"))?;
    if let Some(dir) = v["report_defaults"]["output_dir"].as_str().map(|d| in_reports(base.as_deref(), d)) {
      v["report_defaults"]["output_dir"] = serde_json::Value::String(dir);
    }
    Ok(v.to_string())
  })
  .await
}

/// Persists the preferred provider via `argus config --provider <name>`.
#[tauri::command]
async fn set_provider(name: String) -> Result<(), String> {
  tauri::async_runtime::spawn_blocking(move || {
    let output = argus_command()?
      .args(["config", "--provider", &name])
      .output()
      .map_err(|e| format!("failed to launch argus: {e}"))?;
    if !output.status.success() {
      return Err(cli_failure(&output));
    }
    Ok(())
  })
  .await
  .map_err(|e| format!("background task panicked: {e}"))?
}

/// Persists the local Ollama model to use via `argus config --model <name>` —
/// so Settings can offer a real choice among every model already pulled on
/// this machine, not just the one size-recommended default.
#[tauri::command]
async fn set_local_model(name: String) -> Result<(), String> {
  tauri::async_runtime::spawn_blocking(move || {
    let output = argus_command()?
      .args(["config", "--model", &name])
      .output()
      .map_err(|e| format!("failed to launch argus: {e}"))?;
    if !output.status.success() {
      return Err(cli_failure(&output));
    }
    Ok(())
  })
  .await
  .map_err(|e| format!("background task panicked: {e}"))?
}

/// Persists the most a paid AI model may cost per run, in dollars or "none",
/// via `argus config --ai-limit <amount>`.
#[tauri::command]
async fn set_ai_limit(amount: String) -> Result<(), String> {
  off_thread(move || {
    let output = argus_command()?
      .args(["config", &format!("--ai-limit={amount}")])
      .output()
      .map_err(|e| format!("failed to launch argus: {e}"))?;
    if !output.status.success() {
      return Err(cli_failure(&output));
    }
    Ok(())
  })
  .await
}

/// Persists an API key for a cloud provider via `argus config --provider
/// <name> --key <key>`.
#[tauri::command]
async fn save_provider_key(name: String, key: String) -> Result<(), String> {
  tauri::async_runtime::spawn_blocking(move || {
    let output = argus_command()?
      .args(["config", "--provider", &name, "--key", &key])
      .output()
      .map_err(|e| format!("failed to launch argus: {e}"))?;
    if !output.status.success() {
      return Err(cli_failure(&output));
    }
    Ok(())
  })
  .await
  .map_err(|e| format!("background task panicked: {e}"))?
}

/// Exports the last scan result via `argus report --format <fmt>` — the
/// Reports screen's "Export report" button. Returns the resolved output path
/// (parsed from the CLI's "Report written → <path>" success line, with Rich's
/// `[style]...[/]` markup tags stripped) so the GUI can show the user exactly
/// where the file landed instead of a bare "done".
#[tauri::command]
async fn export_report(app: tauri::AppHandle, fmt: String) -> Result<String, String> {
  let base = reports_base(&app);
  off_thread(move || {
    let mut cmd = argus_command()?;
    // Wide enough that a long path is never wrapped onto a second line.
    cmd.args(["report", "--format", &fmt]).env("COLUMNS", "4000");
    if let Some(dir) = &base {
      cmd.current_dir(dir);
    }
    let output = cmd.output().map_err(|e| format!("failed to launch argus: {e}"))?;
    if !output.status.success() {
      return Err(cli_failure(&output));
    }
    let said = String::from_utf8_lossy(&output.stdout);
    let written = said.lines().find_map(report_path).ok_or("Argus did not say where the report went.")?;
    Ok(in_reports(base.as_deref(), &written))
  })
  .await
}

/// Reports go to the configured folder. A relative one (the default is
/// `./argus-report`) is meant for a terminal; the app has no useful working
/// folder of its own, so there it means one in Documents.
fn reports_base(app: &tauri::AppHandle) -> Option<PathBuf> {
  app.path().document_dir().ok().filter(|d| d.is_dir())
}

fn in_reports(base: Option<&std::path::Path>, path: &str) -> String {
  match base {
    // `join` keeps an absolute path as it is.
    Some(b) => b.join(path.trim_start_matches("./").trim_start_matches(".\\")).to_string_lossy().into_owned(),
    None => path.to_string(),
  }
}

/// The path in the engine's "Report written → <path>" line.
fn report_path(line: &str) -> Option<String> {
  let line = strip_rich_markup(line);
  let (_, path) = line.split_once("Report written")?;
  let path = path.trim_start_matches(|c: char| c.is_whitespace() || c == '→').trim();
  (!path.is_empty()).then(|| path.to_string())
}

/// Strips Rich's `[style]...[/]` markup tags (e.g. `[wheat1]`, `[/]`) from a
/// line of CLI output — just enough to make a success message readable in
/// the GUI without pulling in a regex crate for one bracket-stripping job.
fn strip_rich_markup(line: &str) -> String {
  let mut out = String::with_capacity(line.len());
  let mut in_tag = false;
  for ch in line.chars() {
    match ch {
      '[' => in_tag = true,
      ']' => in_tag = false,
      _ if !in_tag => out.push(ch),
      _ => {}
    }
  }
  out
}

/// Marks a finding ignored/reviewing/open via `argus suppress`. `search`
/// must uniquely match one finding's title in the last scan (same rule the
/// CLI enforces) — an ambiguous or missing match surfaces as an error the
/// GUI shows the user rather than silently doing nothing.
#[tauri::command]
async fn suppress_finding(search: String, status: String, reason: String) -> Result<(), String> {
  tauri::async_runtime::spawn_blocking(move || {
    let mut cmd = argus_command()?;
    cmd.args(["suppress", &search, "--status", &status]);
    if !reason.is_empty() {
      cmd.args(["--reason", &reason]);
    }
    let output = cmd.output().map_err(|e| format!("failed to launch argus: {e}"))?;
    if !output.status.success() {
      return Err(cli_failure(&output));
    }
    Ok(())
  })
  .await
  .map_err(|e| format!("background task panicked: {e}"))?
}

/// One `argus fix --json` call: its last line is the change, the test, or `{"error": …}`.
fn fix_call(args: &[&str]) -> Result<String, String> {
  let output = argus_command()?
    .arg("fix")
    .args(args)
    .arg("--json")
    .output()
    .map_err(|e| format!("failed to launch argus: {e}"))?;
  fix_answer(&String::from_utf8_lossy(&output.stdout)).unwrap_or_else(|| Err(cli_failure(&output)))
}

fn fix_answer(said: &str) -> Option<Result<String, String>> {
  let line = said.lines().rev().find(|l| !l.trim().is_empty())?.trim();
  let v: serde_json::Value = serde_json::from_str(line).ok()?;
  match v.get("error").and_then(|e| e.as_str()) {
    Some(reason) => Some(Err(reason.to_string())),
    None => v.get("diff").or_else(|| v.get("test")).map(|_| Ok(line.to_string())),
  }
}

/// Finding ids are hex from the engine; anything else is not passed on, so an id
/// can never be read as another option.
fn finding_id(id: &str) -> Result<&str, String> {
  if !id.is_empty() && id.len() <= 64 && id.chars().all(|c| c.is_ascii_alphanumeric()) {
    Ok(id)
  } else {
    Err("That finding has no usable id. Scan again.".to_string())
  }
}

/// Has the chosen model write one change for a finding. Saves nothing.
#[tauri::command]
async fn write_patch(finding: String) -> Result<String, String> {
  off_thread(move || fix_call(&["--finding", finding_id(&finding)?])).await
}

/// Saves the change `write_patch` last returned for this finding. The engine
/// keeps that change itself, so the window can't hand it different text to write.
#[tauri::command]
async fn apply_patch(finding: String) -> Result<String, String> {
  off_thread(move || fix_call(&["--finding", finding_id(&finding)?, "--apply"])).await
}

/// Puts the file back as it was before `apply_patch`.
#[tauri::command]
async fn undo_patch() -> Result<String, String> {
  off_thread(|| fix_call(&["--undo"])).await
}

/// Writes a test that fails if this closed hole comes back. Saves nothing.
#[tauri::command]
async fn write_test(finding: String) -> Result<String, String> {
  off_thread(move || fix_call(&["--finding", finding_id(&finding)?, "--test"])).await
}

/// Saves the test `write_test` last returned, which the engine keeps itself.
#[tauri::command]
async fn save_test(finding: String) -> Result<String, String> {
  off_thread(move || fix_call(&["--finding", finding_id(&finding)?, "--test", "--apply"])).await
}

/// Cheap presence check so the GUI can tell the user to `pip install
/// argus-panoptes` instead of failing opaquely on the first real scan.
#[tauri::command]
async fn check_argus_available() -> Result<bool, String> {
  off_thread(|| Ok(argus_cli().is_ok())).await
}

/// Returns the manually-configured Argus CLI path, if the user has set one —
/// so Settings can show what's currently saved.
#[tauri::command]
fn get_argus_path() -> Option<String> {
  read_override()
}

/// Validates and saves a manually-configured Argus CLI path (Settings' escape
/// hatch for when auto-detection can't find it — e.g. a project venv install).
/// Rejects a path that doesn't actually answer `--version` rather than saving
/// something broken and failing confusingly later. On success, invalidates the
/// resolver cache so the new path takes effect immediately, no restart needed.
#[tauri::command]
fn set_argus_path(path: String) -> Result<(), String> {
  let trimmed = path.trim();
  if trimmed.is_empty() {
    return Err("Path can't be empty.".to_string());
  }
  if !probe(trimmed, &[]) {
    return Err(format!("`{trimmed} --version` didn't succeed — check the path points at the argus executable."));
  }
  write_override(trimmed)?;
  refresh_argus_cli();
  Ok(())
}

/// Clears a manually-configured path, falling back to auto-detection again.
#[tauri::command]
fn clear_argus_path() -> Result<(), String> {
  if let Some(file) = override_path_file() {
    if file.exists() {
      std::fs::remove_file(&file).map_err(|e| format!("failed to clear saved path: {e}"))?;
    }
  }
  refresh_argus_cli();
  Ok(())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
  tauri::Builder::default()
    .invoke_handler(tauri::generate_handler![
      run_audit, cancel_audit, check_argus_available, read_source_snippet, read_scan_history,
      read_scan_comparison, read_status, set_provider, set_local_model, set_ai_limit, save_provider_key,
      suppress_finding, get_argus_path, set_argus_path, clear_argus_path, export_report,
      read_last_report, write_patch, apply_patch, undo_patch, write_test, save_test
    ])
    .setup(|app| {
      if let Ok(dir) = app.path().resource_dir() {
        let _ = RESOURCE_DIR.set(dir);
      }
      // Resolve this install's scan-history cutoff before any screen loads.
      init_install_marker();
      if cfg!(debug_assertions) {
        app.handle().plugin(
          tauri_plugin_log::Builder::default()
            .level(log::LevelFilter::Info)
            .build(),
        )?;
      }
      Ok(())
    })
    .run(tauri::generate_context!())
    .expect("error while running tauri application");
}

#[cfg(test)]
mod tests {
  use super::{
    filter_history_json, finding_id, fix_answer, in_reports, partial_report, report_is_current, report_path, resolve_cutoff, strike_confirmed, valid_depth,
  };

  #[test]
  fn last_report_respects_the_install_cutoff() {
    let r = r#"{"started_at":2000.0,"findings":[]}"#;
    assert!(report_is_current(r, None));
    assert!(report_is_current(r, Some(1500.0)));
    assert!(!report_is_current(r, Some(2500.0)));
    assert!(!report_is_current(r#"{"findings":[]}"#, Some(1.0)));
    assert!(!report_is_current("{}", None));
  }

  #[test]
  fn failed_strike_keeps_this_runs_code_results_marked_partial() {
    let json = r#"{"target":"/repo","started_at":1000.0,"errors":[],"findings":[]}"#;
    let out = partial_report(json, "/repo", 999.5, "The attack failed. Docker is not running").unwrap();
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["errors"][0], "The attack failed. Docker is not running");
  }

  #[test]
  fn a_fix_answer_is_the_change_or_the_reason() {
    let change = r#"{"finding":"a1","diff":"--- a\n","line":5}"#;
    assert_eq!(fix_answer(&format!("switching model\n{change}\n")), Some(Ok(change.to_string())));
    let test = r#"{"test":"tests/test_a.py","text":"x"}"#;
    assert_eq!(fix_answer(test), Some(Ok(test.to_string())));
    assert_eq!(fix_answer(r#"{"error":"No model is set up."}"#), Some(Err("No model is set up.".to_string())));
    assert_eq!(fix_answer("Traceback (most recent call last)"), None);
    assert_eq!(fix_answer(""), None);
  }

  #[test]
  fn exported_reports_get_a_full_path() {
    assert_eq!(report_path("✓ Report written → argus-report/app.html").as_deref(), Some("argus-report/app.html"));
    assert_eq!(report_path("Scanning"), None);
    let base = std::env::temp_dir();
    assert_eq!(in_reports(Some(&base), "./argus-report"), base.join("argus-report").to_string_lossy());
    let full = base.join("x.html").to_string_lossy().into_owned();
    assert_eq!(in_reports(Some(&base), &full), full);
  }

  #[test]
  fn only_plain_finding_ids_reach_the_command_line() {
    assert!(finding_id("c128faa42235").is_ok());
    assert!(finding_id("--undo").is_err());
    assert!(finding_id("").is_err());
    assert!(finding_id("a b").is_err());
  }

  #[test]
  fn failed_strike_never_shows_a_stale_or_foreign_report() {
    let old = r#"{"target":"/repo","started_at":500.0,"errors":[]}"#;
    assert!(partial_report(old, "/repo", 1000.0, "boom").is_none());
    let other = r#"{"target":"/other","started_at":1000.0,"errors":[]}"#;
    assert!(partial_report(other, "/repo", 1000.0, "boom").is_none());
    assert!(partial_report("not json", "/repo", 1000.0, "boom").is_none());
  }

  #[test]
  fn strike_needs_a_confirmation_naming_the_target() {
    assert!(!strike_confirmed("https://shop.example.com", None));
    assert!(!strike_confirmed("https://shop.example.com", Some("  ")));
    assert!(!strike_confirmed("https://shop.example.com", Some("other.example.com")));
    assert!(strike_confirmed("https://shop.example.com/app", Some("shop.example.com")));
    assert!(strike_confirmed("https://Shop.Example.com", Some("shop.example.com")));
  }

  #[test]
  fn only_known_depths_are_passed_to_the_engine() {
    assert_eq!(valid_depth(Some("Deep".into())), Some("deep".into()));
    assert_eq!(valid_depth(Some("quick".into())), Some("quick".into()));
    assert_eq!(valid_depth(Some("--rm".into())), None);
    assert_eq!(valid_depth(None), None);
  }

  #[test]
  fn fresh_install_resets_cutoff_to_now() {
    // A stored marker from a *previous* install (different build id) must not
    // carry its old install_time over — the new install starts at `now`.
    let stored = r#"{"build_id":"1000","install_time":500.0}"#;
    assert_eq!(resolve_cutoff(Some(stored), "2000", 900.0), 900.0);
  }

  #[test]
  fn same_install_keeps_original_cutoff() {
    // Relaunching the same build must reuse its recorded install moment, not
    // push the cutoff forward to now (which would hide this install's scans).
    let stored = r#"{"build_id":"2000","install_time":500.0}"#;
    assert_eq!(resolve_cutoff(Some(stored), "2000", 900.0), 500.0);
  }

  #[test]
  fn no_marker_or_garbage_uses_now() {
    assert_eq!(resolve_cutoff(None, "2000", 900.0), 900.0);
    assert_eq!(resolve_cutoff(Some("not json"), "2000", 900.0), 900.0);
    // marker missing install_time → treat as fresh
    assert_eq!(resolve_cutoff(Some(r#"{"build_id":"2000"}"#), "2000", 900.0), 900.0);
  }

  #[test]
  fn filters_out_pre_cutoff_scans() {
    let raw = r#"[
      {"target":"old","finished_at":100.0},
      {"target":"new","finished_at":900.0},
      {"target":"exactly-at","finished_at":500.0}
    ]"#;
    let out = filter_history_json(raw, 500.0);
    assert!(out.contains("new"));
    assert!(out.contains("exactly-at")); // >= cutoff is kept
    assert!(!out.contains("old"));
  }

  #[test]
  fn keeps_entries_without_timestamp_and_passes_through_non_arrays() {
    // fail open: an entry missing finished_at is kept rather than hidden
    let raw = r#"[{"target":"no-ts"}]"#;
    assert!(filter_history_json(raw, 500.0).contains("no-ts"));
    // a non-array payload (e.g. an error object) is returned untouched
    let obj = r#"{"error":"nope"}"#;
    assert_eq!(filter_history_json(obj, 500.0), obj);
  }
}
