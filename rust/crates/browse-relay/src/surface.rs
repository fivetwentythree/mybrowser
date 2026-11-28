//! Harness-agnostic tool surface selection.
//!
//! No client-name sniffing: every MCP client gets the same predictable surface unless it explicitly requests one via
//! `mybrowser mcp --mode plain|execute|all` (forwarded in `X-MyBrowser-Tools`) or `MYBROWSER_TOOLS=plain|execute|all`.
//! - `execute` (default for MCP): lean 3-tool surface (`execute`, `status`, `tabs`) for minimal prompt context bloat.
//! - `plain`: atomic browser tools (`navigate`, `snapshot`, `click`, `fill`, ...) without `execute`.
//! - `all`: every tool including `execute`.
//! Direct CLI callers (no client/mode header) always see every tool.

use browse_core::ToolSpec;

const INSTRUCTIONS: &str = include_str!("instructions.md");
const EXECUTE_INSTRUCTIONS: &str = include_str!("instructions-execute.md");
const EXECUTE: &str = "execute";
/// Lean MCP surface: `execute` for browser scripts, plus `status` and `tabs` to inspect and clean up.
const EXECUTE_SURFACE: &[&str] = &[EXECUTE, "status", "tabs"];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Surface {
    Plain,
    Execute,
    All,
}

impl Surface {
    pub fn parse(raw: &str) -> Option<Surface> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "plain" => Some(Surface::Plain),
            "execute" => Some(Surface::Execute),
            "all" => Some(Surface::All),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Surface::Plain => "plain",
            Surface::Execute => "execute",
            Surface::All => "all",
        }
    }
}

/// Resolves the surface for an MCP client: explicit per-client mode wins, then relay `MYBROWSER_TOOLS`, else `Execute`.
pub fn resolve(requested: Option<&str>) -> Surface {
    choose(requested, std::env::var("MYBROWSER_TOOLS").ok().as_deref())
}

fn choose(requested: Option<&str>, env_override: Option<&str>) -> Surface {
    if let Some(surface) = requested.and_then(Surface::parse) {
        return surface;
    }
    if let Some(surface) = env_override.and_then(Surface::parse) {
        return surface;
    }
    Surface::Execute
}

/// The tools a caller sees. CLI callers (`is_mcp == false` and no explicit `requested` mode) see every tool.
pub fn tools(requested: Option<&str>, is_mcp: bool, specs: Vec<ToolSpec>) -> Vec<ToolSpec> {
    let surface = if is_mcp || requested.is_some() { resolve(requested) } else { Surface::All };
    match surface {
        Surface::All => specs,
        Surface::Plain => specs.into_iter().filter(|s| s.name != EXECUTE).collect(),
        Surface::Execute => EXECUTE_SURFACE.iter().filter_map(|name| specs.iter().find(|s| s.name == *name).cloned()).collect(),
    }
}

/// Leaves out the tools of Labs features that are off (`on` says which are on).
pub fn labs(specs: Vec<ToolSpec>, on: impl Fn(&str) -> bool) -> Vec<ToolSpec> {
    specs.into_iter().filter(|spec| !crate::settings::LABS.contains(&spec.name.as_str()) || on(&spec.name)).collect()
}

/// The MCP server instructions for a requested mode.
pub fn instructions(requested: Option<&str>) -> &'static str {
    match resolve(requested) {
        Surface::Plain => INSTRUCTIONS,
        Surface::Execute | Surface::All => EXECUTE_INSTRUCTIONS,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn spec(name: &str) -> ToolSpec {
        ToolSpec { name: name.into(), description: String::new(), input_schema: json!({}), output_schema: None }
    }

    #[test]
    fn labs_tools_are_listed_only_when_on() {
        let all = || ["navigate", "pdf"].map(spec).to_vec();
        let names = |list: Vec<ToolSpec>| list.into_iter().map(|s| s.name).collect::<Vec<_>>();
        assert_eq!(names(labs(all(), |_| false)), ["navigate"]);
        assert_eq!(names(labs(all(), |lab| lab == "pdf")), ["navigate", "pdf"]);
    }

    #[test]
    fn surface_is_harness_agnostic_and_per_client() {
        assert_eq!(choose(None, None), Surface::Execute);
        assert_eq!(choose(Some("plain"), None), Surface::Plain);
        assert_eq!(choose(Some("ALL"), Some("execute")), Surface::All);
        assert_eq!(choose(None, Some("plain")), Surface::Plain);

        let all = || ["status", "tabs", "navigate", "click", "execute", "settings"].map(spec).to_vec();
        let names = |list: Vec<ToolSpec>| list.into_iter().map(|s| s.name).collect::<Vec<_>>();
        assert_eq!(names(tools(Some("plain"), true, all())), ["status", "tabs", "navigate", "click", "settings"]);
        assert_eq!(names(tools(Some("execute"), true, all())), ["execute", "status", "tabs"]);
        assert_eq!(names(tools(Some("all"), true, all())).len(), 6);
        assert_eq!(names(tools(None, false, all())).len(), 6, "the CLI sees every tool");
        assert!(instructions(Some("plain")).contains("navigate"));
        assert!(instructions(Some("execute")).contains("execute"));
    }
}
