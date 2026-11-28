//! `mybrowser mcp [--mode execute|plain|all]`: harness-agnostic stdio MCP server (newline-delimited JSON-RPC 2.0)
//! that forwards to the relay. Speaks both protocol eras (`initialize` and `2026-07-28` `server/discover` + SEP-2640
//! Skills). Tool surface is controlled explicitly via `--mode` (or `MYBROWSER_TOOLS` in this process's env), never by
//! sniffing the client's name.

use std::collections::HashMap;
use std::io::{BufRead, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use anyhow::{Context, bail};
use browse_core::{Content, ToolCallRequest, ToolOutput};
use browse_relay::surface::Surface;
use serde_json::{Value, json};

use crate::{VERSION, relay, update};

const MODERN: &str = "2026-07-28";
const PROTOCOLS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
const META_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const META_CLIENT: &str = "io.modelcontextprotocol/clientInfo";
const META_SERVER: &str = "io.modelcontextprotocol/serverInfo";
const META_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";
const SKILLS: &str = "io.modelcontextprotocol/skills";
const SKILL_URI: &str = "skill://mybrowser/SKILL.md";
const SKILL_DESCRIPTION: &str = "How to drive the user's real browser with mybrowser's tools: tabs, snapshot refs, verifying each step, handing logins/challenges to the user and closing tabs. Read it before using mybrowser's tools.";

#[derive(Default)]
struct Running {
    count: Mutex<usize>,
    idle: Condvar,
    calls: Mutex<HashMap<String, Pending>>,
}

struct Pending {
    key: String,
    cancelled: bool,
}

fn parse_mode(args: &[String]) -> anyhow::Result<Option<String>> {
    let mut mode: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        i += 1;
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f, Some(v)),
            _ => (arg, None),
        };
        match flag {
            "--mode" => {
                let raw = match inline {
                    Some(v) => v.to_owned(),
                    None => {
                        let v = args.get(i).filter(|v| !v.starts_with('-')).cloned().context("--mode needs a value: execute, plain or all")?;
                        i += 1;
                        v
                    }
                };
                let parsed = Surface::parse(&raw).with_context(|| format!("--mode must be execute, plain or all, not {raw:?}"))?;
                mode = Some(parsed.name().to_owned());
            }
            other => bail!("Unknown option {other} for mcp. Use `mybrowser mcp [--mode execute|plain|all]`."),
        }
    }
    if mode.is_none()
        && let Ok(env_val) = std::env::var("MYBROWSER_TOOLS")
        && let Some(parsed) = Surface::parse(&env_val)
    {
        mode = Some(parsed.name().to_owned());
    }
    Ok(mode)
}

pub fn run(args: &[String]) -> anyhow::Result<()> {
    let mode = parse_mode(args)?;
    let out = Arc::new(Mutex::new(std::io::stdout()));
    let running = Arc::new(Running::default());
    let noted = Arc::new(AtomicBool::new(false));
    let mut client = String::new();
    let mut modern = false;
    let mut skills = false;
    let mut line = String::new();
    let mut stdin = std::io::stdin().lock();
    loop {
        line.clear();
        if stdin.read_line(&mut line)? == 0 {
            break;
        }
        let Ok(message) = serde_json::from_str::<Value>(line.trim()) else {
            if !line.trim().is_empty() {
                write(&out, &json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32700, "message": "Parse error"}}));
            }
            continue;
        };
        let Some(id) = message.get("id").cloned() else {
            if message.get("method").and_then(Value::as_str) == Some("notifications/cancelled")
                && let Some(request) = message.pointer("/params/requestId")
            {
                cancel(&running, request);
            }
            continue;
        };
        let method = message.get("method").and_then(Value::as_str).unwrap_or_default();
        let params = message.get("params").cloned().unwrap_or(Value::Null);
        if let Some(meta) = params.get("_meta") {
            if let Some(name) = meta.get(META_CLIENT).and_then(|info| info.get("name")).and_then(Value::as_str) {
                client = name.to_string();
            }
            if meta.get(META_VERSION).and_then(Value::as_str) == Some(MODERN) || method == "server/discover" {
                modern = true;
            }
            if let Some(capabilities) = meta.get(META_CAPABILITIES) {
                skills = declares_skills(capabilities);
            }
        }
        match method {
            "initialize" => {
                modern = false;
                let asked = params.get("protocolVersion").and_then(Value::as_str).unwrap_or_default();
                let version = PROTOCOLS.iter().find(|v| **v == asked).unwrap_or(&PROTOCOLS[0]);
                client = params.pointer("/clientInfo/name").and_then(Value::as_str).unwrap_or_default().to_string();
                skills = params.get("capabilities").is_some_and(declares_skills);
                let mut result = json!({
                    "protocolVersion": version,
                    "capabilities": capabilities(json!({"listChanged": false}), skills),
                    "serverInfo": {"name": "mybrowser", "version": VERSION},
                });
                if !skills {
                    result["instructions"] = json!(relay::instructions(&client, mode.as_deref()));
                }
                reply(&out, id, result);
            }
            "server/discover" => {
                modern = true;
                let mut result = json!({
                    "resultType": "complete",
                    "supportedVersions": [MODERN, PROTOCOLS[0], PROTOCOLS[1], PROTOCOLS[2], PROTOCOLS[3]],
                    "capabilities": capabilities(json!({}), skills),
                    "ttlMs": 0,
                    "cacheScope": "private",
                    "_meta": { META_SERVER: {"name": "mybrowser", "version": VERSION} },
                });
                if !skills {
                    result["instructions"] = json!(relay::instructions(&client, mode.as_deref()));
                }
                reply(&out, id, result);
            }
            "ping" => reply(&out, id, if modern { json!({ "resultType": "complete" }) } else { json!({}) }),
            "tools/list" => {
                let tools = relay::specs(Some(&client), mode.as_deref());
                reply(&out, id, if modern { listed(json!({ "tools": tools })) } else { json!({ "tools": tools }) });
            }
            "tools/call" => {
                let (out, running, noted, client) = (out.clone(), running.clone(), noted.clone(), client.clone());
                *running.count.lock().unwrap() += 1;
                let key = format!("{:016x}{:016x}", crate::session::random_u64(), crate::session::random_u64());
                running.calls.lock().unwrap().insert(id.to_string(), Pending { key: key.clone(), cancelled: false });
                std::thread::spawn(move || {
                    let mut result = call(&params, &client, &key);
                    let cancelled = running.calls.lock().unwrap().remove(&id.to_string()).is_some_and(|p| p.cancelled);
                    if let Some((summary, command)) = update::pending_notice()
                        && params.get("name").and_then(Value::as_str) != Some("status")
                        && !noted.swap(true, Ordering::SeqCst)
                    {
                        result.content.push(Content::Text {
                            text: format!("Note: mybrowser has an update: {summary}. Tell the user they can run `{command}`, or ask you to run it for them."),
                        });
                    }
                    if !cancelled {
                        let mut value = serde_json::to_value(result).unwrap_or(Value::Null);
                        if modern && let Value::Object(object) = &mut value {
                            object.insert("resultType".into(), json!("complete"));
                        }
                        reply(&out, id, value);
                    }
                    let mut count = running.count.lock().unwrap();
                    *count -= 1;
                    running.idle.notify_all();
                });
            }
            "resources/list" => {
                let resources = if skills { json!([{ "uri": SKILL_URI, "name": "mybrowser", "description": SKILL_DESCRIPTION, "mimeType": "text/markdown" }]) } else { json!([]) };
                reply(&out, id, if modern { listed(json!({ "resources": resources })) } else { json!({ "resources": resources }) });
            }
            "resources/read" => match params.get("uri").and_then(Value::as_str) {
                Some(SKILL_URI) if skills => {
                    let result = json!({ "contents": [{ "uri": SKILL_URI, "mimeType": "text/markdown", "text": skill_file(&client, mode.as_deref()) }] });
                    reply(&out, id, if modern { cached(result) } else { result });
                }
                uri => unknown(&out, id, uri),
            },
            "skills/list" if skills => reply(&out, id, listed(json!({ "skills": [skill_entry(&client, mode.as_deref())] }))),
            "skills/get" if skills => match params.get("uri").and_then(Value::as_str) {
                Some(SKILL_URI) => reply(&out, id, cached(json!({ "skill": skill_entry(&client, mode.as_deref()) }))),
                uri => unknown(&out, id, uri),
            },
            "prompts/list" => reply(&out, id, if modern { listed(json!({ "prompts": [] })) } else { json!({ "prompts": [] }) }),
            _ => write(&out, &json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32601, "message": format!("Method not found: {method}")}})),
        }
    }
    let count = running.count.lock().unwrap();
    let _ = running.idle.wait_timeout_while(count, Duration::from_secs(2), |n| *n > 0);
    Ok(())
}

fn declares_skills(capabilities: &Value) -> bool {
    capabilities.get("extensions").and_then(|extensions| extensions.get(SKILLS)).is_some_and(|skills| !skills.is_null())
}

fn capabilities(tools: Value, skills: bool) -> Value {
    if skills { json!({ "tools": tools, "resources": {}, "extensions": { SKILLS: {} } }) } else { json!({ "tools": tools }) }
}

fn skill_file(client: &str, mode: Option<&str>) -> String {
    format!("---\nname: mybrowser\ndescription: {SKILL_DESCRIPTION}\n---\n\n{}\n", relay::instructions(client, mode).trim_end())
}

fn skill_entry(client: &str, mode: Option<&str>) -> Value {
    use sha2::{Digest, Sha256};
    let file = skill_file(client, mode);
    let digest: String = Sha256::digest(file.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
    json!({
        "uri": SKILL_URI,
        "frontmatter": { "name": "mybrowser", "description": SKILL_DESCRIPTION },
        "resources": [{ "uri": SKILL_URI, "digest": format!("sha256:{digest}"), "size": file.len() }],
    })
}

fn unknown(out: &Mutex<std::io::Stdout>, id: Value, uri: Option<&str>) {
    let message = match uri {
        Some(uri) => format!("Unknown resource: {uri}; mybrowser serves {SKILL_URI}"),
        None => "uri is required".to_string(),
    };
    write(out, &json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32602, "message": message}}));
}

fn cached(value: Value) -> Value {
    listed(value)
}

fn listed(mut value: Value) -> Value {
    if let Value::Object(object) = &mut value {
        object.insert("resultType".into(), json!("complete"));
        object.insert("ttlMs".into(), json!(0));
        object.insert("cacheScope".into(), json!("private"));
    }
    value
}

fn cancel(running: &Running, request: &Value) {
    let key = {
        let mut calls = running.calls.lock().unwrap();
        let Some(pending) = calls.get_mut(&request.to_string()) else { return };
        pending.cancelled = true;
        pending.key.clone()
    };
    std::thread::spawn(move || {
        let _ = relay::cancel(&key);
    });
}

fn call(params: &Value, client: &str, key: &str) -> ToolOutput {
    let name = params.get("name").and_then(Value::as_str).unwrap_or_default().to_owned();
    let arguments = params.get("arguments").cloned().filter(Value::is_object).unwrap_or_else(|| json!({}));
    relay::call_keyed(&ToolCallRequest { name: name.clone(), arguments }, Some(client), Some(key))
        .unwrap_or_else(|error| ToolOutput::error(format!("{name} failed: {error:#}")))
}

fn reply(out: &Mutex<std::io::Stdout>, id: Value, result: Value) {
    write(out, &json!({ "jsonrpc": "2.0", "id": id, "result": result }));
}

fn write(out: &Mutex<std::io::Stdout>, message: &Value) {
    let mut text = message.to_string();
    text.push('\n');
    let mut out = out.lock().unwrap();
    let _ = out.write_all(text.as_bytes()).and_then(|_| out.flush());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modern_lists_carry_the_era_fields() {
        let value = listed(json!({ "tools": [] }));
        assert_eq!(value["resultType"], "complete");
        assert_eq!(value["ttlMs"], 0);
        assert_eq!(value["cacheScope"], "private");
    }

    #[test]
    fn parses_mode_flag() {
        assert_eq!(parse_mode(&["--mode".into(), "plain".into()]).unwrap().as_deref(), Some("plain"));
        assert_eq!(parse_mode(&["--mode=all".into()]).unwrap().as_deref(), Some("all"));
        assert_eq!(parse_mode(&["--mode=EXECUTE".into()]).unwrap().as_deref(), Some("execute"));
        assert!(parse_mode(&["--mode".into(), "bogus".into()]).is_err());
        assert!(parse_mode(&["--unknown".into()]).is_err());
    }
}
