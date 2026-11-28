//! Talking to the local relay, and starting it when nothing is listening (cli/src/relay/lifecycle.ts).

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::{Context, anyhow, bail};
use browse_core::{ToolCallRequest, ToolOutput, ToolSpec};
use serde_json::Value;

use crate::http;
use crate::relay_api;

static TOKEN_CACHE: Mutex<Option<(PathBuf, String)>> = Mutex::new(None);
/// The last endpoint whose `/version` was verified as a genuine mybrowser relay in this process.
/// Prevents leaking `Authorization: Bearer <token>` to a foreign program on the port while avoiding
/// repeated `/version` round-trips across subsequent MCP tool calls on the same verified relay.
static VERIFIED_ENDPOINT: Mutex<Option<String>> = Mutex::new(None);

fn cached_token() -> String {
    let token_path = relay_api::paths().relay_token();
    if let Some((cached_path, token)) = TOKEN_CACHE.lock().unwrap_or_else(|p| p.into_inner()).as_ref()
        && *cached_path == token_path
    {
        return token.clone();
    }
    let token = relay_api::token().unwrap_or_default();
    if !token.is_empty() {
        *TOKEN_CACHE.lock().unwrap_or_else(|p| p.into_inner()) = Some((token_path, token.clone()));
    }
    token
}

fn invalidate_session() {
    *TOKEN_CACHE.lock().unwrap_or_else(|p| p.into_inner()) = None;
    *VERIFIED_ENDPOINT.lock().unwrap_or_else(|p| p.into_inner()) = None;
}

fn is_verified(endpoint: &str) -> bool {
    VERIFIED_ENDPOINT.lock().unwrap_or_else(|p| p.into_inner()).as_deref() == Some(endpoint)
}

fn mark_verified(endpoint: String) {
    *VERIFIED_ENDPOINT.lock().unwrap_or_else(|p| p.into_inner()) = Some(endpoint);
}

pub enum Probe {
    Running(Value),
    Absent,
    /// Something answered that isn't a browse relay.
    Foreign(String),
}

/// What one `/version` answer means.
pub(crate) enum Answer {
    Browse(Value),
    Starting,
    Other,
}

fn answer(status: u16, body: &[u8]) -> Answer {
    match serde_json::from_slice::<Value>(body) {
        Ok(version) if status == 200 && browse_relay::protocol::is_browse_version(&version) => Answer::Browse(version),
        // A browse relay still starting answers 503 with this code; any other 503 is another program holding the port.
        Ok(version) if status == 503 && version["code"].as_str() == Some("relay-starting") => Answer::Starting,
        _ => Answer::Other,
    }
}

/// One open `/version` answer at `endpoint`, with transport errors left for the caller to judge. A stop keeps this
/// apart from a complete reply: a relay that reset or stalled may still be shutting down, unlike one that answered.
pub(crate) fn answer_at(endpoint: &str, timeout: Duration) -> Result<Answer, http::Error> {
    let response = http::request(endpoint, "GET", "/version", &[], None, Some(timeout))?;
    Ok(answer(response.status, &response.body))
}

/// One endpoint and what answers its open `/version` there. A stop keeps both, so its token and its wait stay on
/// the relay it verified.
pub(crate) fn probe_endpoint() -> (String, Probe) {
    let endpoint = relay_api::endpoint();
    let probe = probe_at(&endpoint);
    (endpoint, probe)
}

pub fn probe() -> Probe {
    probe_endpoint().1
}

/// What answers a relay's open `/version` at `endpoint`. A handover passes the endpoint `/shutdown` went to: resolving
/// it again after the old relay deletes relay.json falls back to the default port, where another program may answer.
pub fn probe_at(endpoint: &str) -> Probe {
    match answer_at(endpoint, Duration::from_secs(5)) {
        Err(http::Error::Unreachable(_)) => Probe::Absent,
        Err(error) => Probe::Foreign(format!("{endpoint} didn't answer /version: {error}")),
        Ok(Answer::Browse(version)) => Probe::Running(version),
        Ok(Answer::Starting) => Probe::Absent,
        Ok(Answer::Other) => Probe::Foreign(format!(
            "port {} is in use by another program, so the browse relay can't start there. Stop that program, or pick another port for browse with MYBROWSER_PORT (set it where your agent starts, then restart the agent)",
            endpoint.rsplit(':').next().unwrap_or("")
        )),
    }
}

/// The running relay's /version, starting one when none is listening.
pub fn ensure() -> anyhow::Result<Value> {
    let (endpoint, found) = probe_endpoint();
    match found {
        Probe::Running(version) => {
            mark_verified(endpoint);
            return Ok(version);
        }
        // Another program's server on the default port: a relay that may choose its port takes a free fallback one.
        Probe::Foreign(message) if browse_relay::port::pinned() => bail!(message),
        Probe::Foreign(_) | Probe::Absent => {}
    }
    if matches!(std::env::var("MYBROWSER_AUTOSTART").as_deref(), Ok("0" | "false")) {
        bail!("automatic relay startup is disabled; no relay is running at {}", relay_api::endpoint());
    }
    start()?;
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let (endpoint, found) = probe_endpoint();
        match found {
            Probe::Running(version) => {
                mark_verified(endpoint);
                return Ok(version);
            }
            Probe::Foreign(message) if Instant::now() > deadline => bail!(message),
            _ if Instant::now() > deadline => bail!("browse relay did not start at {}", relay_api::endpoint()),
            _ => std::thread::sleep(Duration::from_millis(50)),
        }
    }
}

/// The relay pid from its `/version`, when it is safe to signal: a positive `i32` and not this process. Parsing
/// through `i32` first keeps a bogus huge pid from wrapping into a negative kill target.
pub(crate) fn stop_pid(version: &Value) -> Option<u32> {
    let pid = version.get("pid").and_then(Value::as_u64).and_then(|pid| i32::try_from(pid).ok()).filter(|pid| *pid > 0)?;
    let pid = u32::try_from(pid).ok()?;
    (pid != std::process::id()).then_some(pid)
}

/// Stops a running relay and waits until it's done: the tab registry and shutdown log are written before relay.json
/// goes. Agent tabs stay open and the next relay takes them back.
pub fn stop() -> anyhow::Result<bool> {
    let (endpoint, found) = probe_endpoint();
    let version = match found {
        Probe::Running(version) => version,
        _ => return Ok(false),
    };
    let instance = version.get("instanceId").and_then(Value::as_str).unwrap_or_default().to_owned();
    let pid = stop_pid(&version);
    let paths = relay_api::paths();
    let configured = browse_relay::port::configured_port();
    // The relay removes relay.json after its final tab write and shutdown log (serve.rs). While it still names this
    // instance, the files it writes as it exits may still come, so uninstall can't delete browse's folders yet.
    let recorded = browse_relay::port::read_relay_state(&paths, configured).is_some_and(|state| state.instance_id == instance);
    let auth = format!("Bearer {}", relay_api::token().unwrap_or_default());
    match http::request(&endpoint, "POST", "/shutdown", &[("Authorization", auth.as_str())], Some(b"{}"), Some(Duration::from_secs(10))) {
        Ok(response) if (200..300).contains(&response.status) => {}
        // It stopped before answering: wait for it to finish with its files below.
        Err(http::Error::Unreachable(_)) => {}
        Ok(response) => bail!("the browse relay didn't stop: {}", String::from_utf8_lossy(&response.body).trim()),
        Err(error) => bail!("the browse relay didn't stop: {error}"),
    }
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let answering = matches!(probe_at(&endpoint), Probe::Running(v) if v.get("instanceId").and_then(Value::as_str) == Some(instance.as_str()));
        // relay.json is the relay's last write (serve.rs), so while it still names this instance the relay may still be
        // writing the tab registry and shutdown log. Without one, only its process going tells us it's done. A pid
        // reused by another process can hold the wait up, but only until the deadline below.
        let writing = recorded && browse_relay::port::read_relay_state(&paths, configured).is_some_and(|state| state.instance_id == instance);
        let alive = pid.is_some_and(browse_relay::process_alive);
        let waiting = if recorded { writing && (pid.is_none() || alive) } else { alive };
        if !answering && !waiting {
            http::clear_pool();
            invalidate_session();
            return Ok(true);
        }
        if Instant::now() > deadline {
            bail!("the browse relay accepted the shutdown but is still running");
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Restarts a running relay so it picks up changed settings (where it listens). Returns false when it couldn't.
pub fn restart() -> anyhow::Result<bool> {
    match stop() {
        Ok(true) => ensure().map(|_| true),
        Ok(false) => Ok(true),
        Err(_) => Ok(false),
    }
}

/// This executable's path, even after an update replaced the file it was started from.
pub fn current_exe() -> anyhow::Result<std::path::PathBuf> {
    let exe = std::env::current_exe().context("can't locate the browse executable")?;
    let text = exe.to_string_lossy();
    Ok(text.strip_suffix(" (deleted)").map(Into::into).unwrap_or(exe))
}

const ENV_NAMES: &[&str] = &[
    "PATH", "HOME", "USER", "LOGNAME", "SHELL", "TMPDIR", "TEMP", "TMP", "LANG", "LANGUAGE", "TZ", "XDG_DATA_HOME",
    "XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME", "XDG_BIN_HOME", "XDG_RUNTIME_DIR", "DISPLAY", "WAYLAND_DISPLAY",
    "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR", "SYSTEMROOT", "SYSTEMDRIVE",
    "WINDIR", "COMSPEC", "PATHEXT", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "PROGRAMFILES",
    "PROGRAMFILES(X86)", "HOMEDRIVE", "HOMEPATH", "USERNAME",
];

/// Starts `browse serve` detached from this install's executable: for a global install, the binary the launcher runs
/// now, which an update may have moved to another platform package.
pub fn start() -> anyhow::Result<()> {
    match crate::update::install().executable() {
        Some(executable) => start_from(&executable),
        None => start_from(&current_exe()?),
    }
}

/// Starts `<executable> serve` detached, with only the environment it needs (never the agent's API keys).
pub fn start_from(executable: &std::path::Path) -> anyhow::Result<()> {
    let mut command = Command::new(executable);
    command.arg("serve").env_clear().stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    for (name, value) in std::env::vars_os() {
        let upper = name.to_string_lossy().to_uppercase();
        // The package managers' own settings, for a global install's updates.
        let npm = ["NPM_CONFIG_", "BUN_", "PNPM_", "YARN_", "VOLTA_", "COREPACK_"].iter().any(|p| upper.starts_with(p)) || upper == "NODE_EXTRA_CA_CERTS";
        if ENV_NAMES.contains(&upper.as_str()) || upper.starts_with("MYBROWSER_") || upper.starts_with("LC_") || npm {
            command.env(name, value);
        }
    }
    // Started by browse, not a person in a terminal: it may restart itself onto an update (serve.rs).
    command.env("MYBROWSER_MANAGED_RELAY", "1");
    detach(&mut command);
    spawn(&mut command).context("failed to start the browse relay")?;
    Ok(())
}

#[cfg(unix)]
fn detach(command: &mut Command) {
    use std::os::unix::process::CommandExt;
    // Its own process group, so a terminal's Ctrl+C or an agent's exit doesn't take the relay with it.
    command.process_group(0);
}

#[cfg(unix)]
fn spawn(command: &mut Command) -> std::io::Result<std::process::Child> {
    command.spawn()
}

#[cfg(windows)]
fn detach(command: &mut Command) {
    detach_flags(command, true);
}

/// Leave the caller's job when it allows it, otherwise stay inside it: a job that forbids breakaway refuses the spawn
/// with ERROR_ACCESS_DENIED, and a relay that outlives its caller only until that caller's job ends beats no relay.
/// Retries on any error, like cli/src/relay/windows-launch.ts; the retry's error is the one reported.
#[cfg(windows)]
fn spawn(command: &mut Command) -> std::io::Result<std::process::Child> {
    match command.spawn() {
        Ok(child) => Ok(child),
        Err(_) => {
            detach_flags(command, false);
            command.spawn()
        }
    }
}

#[cfg(windows)]
fn detach_flags(command: &mut Command, breakaway: bool) {
    use std::os::windows::process::CommandExt;
    const DETACHED_PROCESS: u32 = 0x8;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x200;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
    let mut flags = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW;
    if breakaway {
        flags |= CREATE_BREAKAWAY_FROM_JOB;
    }
    // Calling this again overwrites the flags, so the retry drops only breakaway.
    command.creation_flags(flags);
}

fn send(method: &str, path: &str, extra: &[(&str, &str)], body: Option<&[u8]>, timeout: Option<Duration>) -> Result<http::Response, http::Error> {
    let auth = format!("Bearer {}", cached_token());
    let mut headers = Vec::with_capacity(1 + extra.len());
    headers.push(("Authorization", auth.as_str()));
    headers.extend_from_slice(extra);
    http::request(&relay_api::endpoint(), method, path, &headers, body, timeout)
}

/// An authorized request to the relay. Verifies `/version` once per endpoint (so the bearer token is never sent to a
/// foreign server), then sends subsequent calls directly over the pooled keep-alive socket with zero `/version`
/// round-trips. Re-verifies via `ensure()` if the relay becomes unreachable, rotates its token, or restarts (503).
fn authorized(method: &str, path: &str, extra: &[(&str, &str)], body: Option<&[u8]>, timeout: Option<Duration>) -> anyhow::Result<Value> {
    let mut ensured = false;
    if !is_verified(&relay_api::endpoint()) {
        ensure()?;
        ensured = true;
    }
    let mut refreshed_token = false;
    let mut restarting = 0;
    loop {
        let response = match send(method, path, extra, body, timeout) {
            Err(http::Error::Unreachable(_)) if !ensured => {
                ensured = true;
                http::clear_pool();
                invalidate_session();
                ensure()?;
                continue;
            }
            other => other,
        }
        .map_err(|error| anyhow!("the browse relay at {} failed: {error}", relay_api::endpoint()))?;
        if response.status == 401 && !refreshed_token {
            refreshed_token = true;
            invalidate_session();
            ensure()?;
            continue;
        }
        let value: Value = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
        let waiting = response.status == 503 && matches!(value["code"].as_str(), Some("relay-starting" | "relay-restarting"));
        if waiting && restarting < 30 {
            restarting += 1;
            std::thread::sleep(Duration::from_millis(100));
            invalidate_session();
            ensure()?;
            continue;
        }
        if !(200..300).contains(&response.status) {
            let message = value
                .get("error")
                .and_then(|e| e.get("message").or(Some(e)))
                .and_then(Value::as_str)
                .map(str::to_owned)
                .unwrap_or_else(|| String::from_utf8_lossy(&response.body).into_owned());
            bail!("relay answered {}: {}", response.status, message.trim());
        }
        return Ok(value);
    }
}

/// Headers naming the MCP client and its requested tool surface (`plain`, `execute`, `all`).
fn surface_headers<'a>(client: Option<&'a str>, mode: Option<&'a str>) -> Vec<(&'static str, &'a str)> {
    let mut headers = Vec::new();
    if let Some(name) = client {
        headers.push((browse_core::CLIENT_HEADER, name));
    }
    if let Some(mode) = mode {
        headers.push((browse_core::TOOLS_HEADER, mode));
    }
    headers
}

/// The tools the relay offers a caller (every tool for the CLI when `client` and `mode` are both None).
pub fn tools(client: Option<&str>, mode: Option<&str>) -> anyhow::Result<Vec<ToolSpec>> {
    Ok(serde_json::from_value(authorized("GET", "/tools", &surface_headers(client, mode), None, Some(Duration::from_secs(30)))?)?)
}

pub fn call(request: &ToolCallRequest, client: Option<&str>) -> anyhow::Result<ToolOutput> {
    call_keyed(request, client, None)
}

/// [call], with a key for the call (browse_core::CALL_HEADER) that [cancel] can stop it by.
pub fn call_keyed(request: &ToolCallRequest, client: Option<&str>, key: Option<&str>) -> anyhow::Result<ToolOutput> {
    let body = serde_json::to_vec(request)?;
    let mut headers = surface_headers(client, None);
    if let Some(key) = key {
        headers.push((browse_core::CALL_HEADER, key));
    }
    Ok(serde_json::from_value(authorized("POST", "/tools/call", &headers, Some(&body), None)?)?)
}

/// Stops the call [call_keyed] started with `key`, or the call when it starts, if it hasn't yet.
pub fn cancel(key: &str) -> anyhow::Result<()> {
    let body = serde_json::to_vec(&serde_json::json!({ "call": key }))?;
    authorized("POST", "/tools/cancel", &[], Some(&body), Some(Duration::from_secs(10)))?;
    Ok(())
}

/// The MCP instructions for `mode`: the running relay's, else this build's, without starting a relay.
pub fn instructions(client: &str, mode: Option<&str>) -> String {
    let running = match probe() {
        Probe::Running(_) => authorized("GET", "/instructions", &surface_headers(Some(client), mode), None, Some(Duration::from_secs(10))).ok(),
        _ => None,
    };
    running.and_then(|v| v["instructions"].as_str().map(str::to_string)).unwrap_or_else(|| browse_relay::surface::instructions(mode).to_string())
}

/// The extension's state (`connected`, `pairingState`, `nextStep`, browsers, tabs) when a relay is running.
/// `waiting` tells the relay an install is waiting for the extension to come.
pub fn extension_status(waiting: bool) -> Option<Value> {
    let Probe::Running(_) = probe() else { return None };
    let extra: &[(&str, &str)] = if waiting { &[("X-Browse-Install", "waiting")] } else { &[] };
    authorized("GET", "/extension/status", extra, None, Some(Duration::from_secs(10))).ok()
}

/// `POST /drivers/<action>` (connect, disconnect) on the running relay (started when none is): the HTTP status and the
/// JSON answer, errors included, so the caller can tell a busy browser from a refused one.
pub fn drivers(action: &str, body: &Value) -> anyhow::Result<(u16, Value)> {
    ensure()?;
    let bytes = serde_json::to_vec(body)?;
    let response = send("POST", &format!("/drivers/{action}"), &[], Some(&bytes), Some(Duration::from_secs(90)))
        .map_err(|error| anyhow!("the browse relay at {} failed: {error}", relay_api::endpoint()))?;
    Ok((response.status, serde_json::from_slice(&response.body).unwrap_or(Value::Null)))
}

/// `POST /tabs/show` on the running relay: brings a tab with a handoff waiting to the front (`tab` None: the only
/// one). The HTTP status and the JSON answer, errors included. None when no relay is running: then nothing waits.
pub fn show_tab(tab: Option<&str>) -> anyhow::Result<Option<(u16, Value)>> {
    let Probe::Running(_) = probe() else { return Ok(None) };
    let tab = tab.map(|tab| tab.parse::<i64>().map_or_else(|_| Value::from(tab), Value::from));
    let bytes = serde_json::to_vec(&serde_json::json!({ "tab": tab }))?;
    let response = send("POST", "/tabs/show", &[], Some(&bytes), Some(Duration::from_secs(15)))
        .map_err(|error| anyhow!("the browse relay at {} failed: {error}", relay_api::endpoint()))?;
    Ok(Some((response.status, serde_json::from_slice(&response.body).unwrap_or(Value::Null))))
}

/// Drops a revoked browser's connection right away.
pub fn drop_browser(key: &str) {
    if let Probe::Running(_) = probe() {
        let body = serde_json::json!({ "key": key }).to_string();
        let _ = authorized("POST", "/extension/revoke", &[], Some(body.as_bytes()), Some(Duration::from_secs(10)));
    }
}

/// The tools this build links in, for listing them without a relay.
pub fn local_tools() -> Vec<std::sync::Arc<dyn browse_core::Tool>> {
    let mut tools = browse_relay::tools();
    tools.extend(browse_page::tools());
    tools.extend(browse_capture::tools());
    let execute = browse_script::tools(&tools);
    tools.extend(execute);
    tools
}

pub fn local_specs() -> Vec<ToolSpec> {
    local_tools().iter().map(|tool| tool.spec()).collect()
}

/// A running relay's tools for `client`/`mode` (authoritative), else this build's, without starting a relay.
pub fn specs(client: Option<&str>, mode: Option<&str>) -> Vec<ToolSpec> {
    // Without a relay no browser says which Labs features are on: they're off.
    let local = || browse_relay::surface::labs(browse_relay::surface::tools(mode, client.is_some(), local_specs()), |_| false);
    match probe() {
        Probe::Running(_) => tools(client, mode).unwrap_or_else(|_| local()),
        _ => local(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RUST_BROWSE: &[u8] = br#"{"version":"0.1.5","buildId":"9e8d7c6b","instanceId":"0f4a2c11-8b7e-4b4d-9c1e-1a2b3c4d5e6f","startedAt":"2026-11-17T09:30:00.000Z","pid":5150,"managed":true,"shutdownProtocol":2,"runtime":"rust"}"#;

    #[test]
    fn relay_version_reply_is_recognised() {
        assert!(matches!(answer(200, RUST_BROWSE), Answer::Browse(_)));
    }

    #[test]
    fn only_a_starting_relay_reads_as_absent() {
        // This build's answer, and the TypeScript relay's from the first relay commit (cli/src/relay.ts, 3eb1f8e).
        assert!(matches!(answer(503, br#"{"error":"browse relay is starting","code":"relay-starting"}"#), Answer::Starting));
        assert!(matches!(answer(503, br#"{"error":"OpenCode Browser relay is starting","code":"relay-starting"}"#), Answer::Starting));
        // Another program's 503 is foreign: it holds the port, so an unpinned relay moves on rather than waiting.
        assert!(matches!(answer(503, br#"{"error":"unavailable"}"#), Answer::Other));
    }
}

