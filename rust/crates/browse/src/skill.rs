//! Harness-agnostic integration helpers:
//! - `mybrowser skill [--mode cli|execute|plain|all]` emits a portable `SKILL.md` usable by any coding agent.
//! - `mybrowser mcp-config [--mode execute|plain|all] [--format json|toml]` prints ready-to-paste MCP config snippets.

use anyhow::{Context, bail};
use browse_relay::surface::Surface;
use serde_json::json;

use crate::relay;

const CLI_SKILL: &str = "\
---
name: mybrowser
description: Drive the user's real, logged-in browser from any shell-capable coding agent via the `mybrowser` CLI. Covers tabs, snapshot refs, human-like interaction, verification, and user handoffs for logins/2FA/challenges.
---

# mybrowser (CLI mode)

`mybrowser` drives the user's real browser (Chrome-family via the MyBrowser extension, or Firefox-family via WebDriver BiDi) with real sessions, extensions, and human-like pointer/keyboard timing so sites see normal browser behavior.

## Core loop: inspect -> act -> verify

1. **Open a tab** (background tab, returns its numeric `tab` id):
   ```sh
   mybrowser navigate https://example.com --output-format json
   ```
   Or name a reusable tab:
   ```sh
   mybrowser tabs new --id app-dev --url http://localhost:3000 --output-format json
   ```
2. **Inspect before acting** (returns compact outline with refs like `e12`):
   ```sh
   mybrowser snapshot --tab <id>
   ```
3. **Act on refs** (refs expire when the page changes — snapshot again after transitions):
   ```sh
   mybrowser click e12 --tab <id>
   mybrowser fill e5 \"search term\" --tab <id>
   mybrowser press Enter --tab <id>
   ```
   For multi-step flows, run a single sandboxed script so transient UI stays open:
   ```sh
   mybrowser execute --tab <id> --file script.js
   ```
4. **Verify every step** with a fresh `snapshot`, `screenshot`, or `eval`. A click returning is not proof.
5. **Clean up** when finished:
   ```sh
   mybrowser tabs close --tab <id>
   ```

## Bot-detection & human handoff rules

- Keep human-like input enabled on public websites (it is on by default).
- Avoid enabling `console` or `network` capture unnecessarily on bot-sensitive sites; stop them as soon as you're done.
- For logins, 2FA, passkeys, captchas, or payment confirmations, **never attempt to bypass or solve a captcha** — hand the tab to the user and wait:
  ```sh
  mybrowser handoff \"Please sign in and click Continue\" --tab <id>
  ```
- Never retry-loop a blocked page; report the block to the user.
- Use `--output-format json` whenever parsing command output programmatically.
- Run `mybrowser tools` or `mybrowser <tool> --help` to see all available tools and options.
";

pub fn skill_command(args: &[String]) -> anyhow::Result<i32> {
    let mut mode = "cli".to_owned();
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
                mode = match inline {
                    Some(v) => v.to_ascii_lowercase(),
                    None => {
                        let v = args.get(i).filter(|v| !v.starts_with('-')).cloned().context("--mode needs a value: cli, execute, plain or all")?;
                        i += 1;
                        v.to_ascii_lowercase()
                    }
                };
            }
            other => bail!("Unknown option {other} for skill. Use `mybrowser skill [--mode cli|execute|plain|all]`."),
        }
    }
    match mode.as_str() {
        "cli" => print!("{CLI_SKILL}"),
        "execute" | "plain" | "all" => {
            let body = browse_relay::surface::instructions(Some(&mode));
            print!(
                "---\nname: mybrowser\ndescription: Drive the user's real browser via mybrowser MCP ({mode} mode): tabs, snapshot refs, verifying each step, and handing logins/challenges to the user.\n---\n\n{}\n",
                body.trim_end()
            );
        }
        other => bail!("Unknown --mode {other:?}; choose cli, execute, plain or all"),
    }
    Ok(0)
}

pub fn mcp_config_command(args: &[String]) -> anyhow::Result<i32> {
    let mut mode = "execute".to_owned();
    let mut format = "json".to_owned();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        i += 1;
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f, Some(v)),
            _ => (arg, None),
        };
        let mut take = |name: &str| -> anyhow::Result<String> {
            match inline {
                Some(v) => Ok(v.to_owned()),
                None => {
                    let v = args.get(i).filter(|v| !v.starts_with('-')).cloned().with_context(|| format!("{name} needs a value"))?;
                    i += 1;
                    Ok(v)
                }
            }
        };
        match flag {
            "--mode" => {
                let raw = take("--mode")?;
                let parsed = Surface::parse(&raw).with_context(|| format!("--mode must be execute, plain or all, not {raw:?}"))?;
                mode = parsed.name().to_owned();
            }
            "--format" => {
                let raw = take("--format")?.to_ascii_lowercase();
                if !matches!(raw.as_str(), "json" | "toml") {
                    bail!("--format must be json or toml, not {raw:?}");
                }
                format = raw;
            }
            other => bail!("Unknown option {other} for mcp-config. Use `mybrowser mcp-config [--mode execute|plain|all] [--format json|toml]`."),
        }
    }
    let command = relay::current_exe().map(|p| p.display().to_string()).unwrap_or_else(|_| "mybrowser".into());
    let mcp_args = if mode == "execute" { vec!["mcp".to_owned()] } else { vec!["mcp".to_owned(), "--mode".to_owned(), mode] };
    if format == "toml" {
        let args_toml = mcp_args.iter().map(|a| format!("{a:?}")).collect::<Vec<_>>().join(", ");
        println!("[mcp_servers.mybrowser]\ncommand = {command:?}\nargs = [{args_toml}]");
    } else {
        let entry = json!({
            "mcpServers": {
                "mybrowser": {
                    "command": command,
                    "args": mcp_args,
                }
            }
        });
        println!("{}", serde_json::to_string_pretty(&entry)?);
    }
    Ok(0)
}
