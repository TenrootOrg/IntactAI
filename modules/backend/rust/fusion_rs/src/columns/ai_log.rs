//! What an AI application was asked, what it read and what its tools did, with the names of OpenTelemetry: the logs of
//! gateways, agents and MCP servers each have names of their own, and the rules for `product: llm` read these.
use crate::value::{lower, strip, Row, Str, Val};
use crate::{lazy_re, pyre::I};

lazy_re!(SHELL_TOOL, r"(?:^|[_.\-/])(?:bash|shell|sh|terminal|exec|execute|cmd|powershell|command|run_?in_?terminal|run_?command|execute_?command)(?:_?tool)?$", I);
lazy_re!(WINDOWS, r"\b(?:powershell|pwsh|cmd)(?:\.exe)?\b|[A-Z]:\\|\.exe\b", I);

/// The arguments of a call as JSON text: one column, or a column for each
fn arguments<'a>(cells: &[(&'a Str, &'a Val)], roots: &[&str]) -> Option<(String, String)> {
    for root in roots {
        if let Some((_, v)) = cells.iter().find(|(k, _)| &***k == *root) {
            let t = v.to_text();
            if t.starts_with('{') {
                let command = crate::json::loads(&t, &mut Default::default()).ok().and_then(|v| match v {
                    Val::Dict(d) => ["command", "cmd"].iter().find_map(|k| d.get(k).and_then(Val::as_str).map(String::from)),
                    _ => None,
                });
                return Some((t.into_owned(), command.unwrap_or_default()));
            }
        }
        let start = format!("{root}.");
        let mut args = Row::new();
        cells.iter().filter_map(|(k, v)| k.strip_prefix(start.as_str()).map(|k| (k, *v))).for_each(|(k, v)| args.set(k.to_string(), v.clone()));
        if !args.is_empty() {
            let command = ["command", "cmd"].iter().find_map(|k| args.get(k).and_then(Val::as_str)).unwrap_or("").to_string();
            let mut t = String::new();
            crate::json::dumps(&Val::Dict(args), &mut t);
            return Some((t, command));
        }
    }
    None
}

/// The call of a tool; a command that it ran is there for the rules about programs too (sigma/inner.rs reads what the shell starts).
fn called(out: &mut Row, tool: &str, args: String, command: &str) {
    out.set_default("gen_ai.tool.name".to_string(), tool.into());
    out.set_default("gen_ai.tool.call.arguments".to_string(), args.into());
    if !command.is_empty() && SHELL_TOOL.is_match(tool) {
        let (shell, line) = if WINDOWS.is_match(command) { ("C:\\Windows\\System32\\cmd.exe", "cmd.exe /c ") } else { ("/bin/bash", "bash -c ") };
        out.set_default("Image".to_string(), shell.into());
        out.set_default("CommandLine".to_string(), format!("{line}{command}").into());
    }
}

fn set(out: &mut Row, k: &str, v: String) {
    if !strip(&v).is_empty() {
        out.set_default(k.to_string(), v.into());
    }
}

pub fn facts<'a>(cells: impl Iterator<Item = (&'a Str, &'a Val)>) -> Row {
    let mut out = Row::new();
    let cells: Vec<(&Str, &Val)> = cells.collect();
    let get = |names: &[&str]| names.iter().find_map(|n| cells.iter().find(|(k, v)| &***k == *n && !v.blank()).map(|(_, v)| v.to_text().into_owned())).unwrap_or_default();
    // No AI log has none of these; most rows end here.
    if !cells.iter().any(|(k, _)| matches!(&***k, "tool_name" | "toolName" | "role" | "message.role" | "prompt" | "messages" | "request.messages" | "completion" | "source" | "method" | "tool")) {
        return out;
    }
    let ai = || cells.iter().any(|(k, _)| matches!(&***k, "model" | "agent" | "agent_id" | "agent_name" | "session_id" | "sessionId" | "conversation_id" | "trace_id" | "request.model"));
    let call = get(&["method"]) == "tools/call";
    let tool = if call { get(&["params.name"]) } else { get(&["tool_name", "toolName"]) };
    let tool = if tool.is_empty() && ai() { get(&["tool"]) } else { tool };
    if !tool.is_empty() {
        if let Some((args, command)) = arguments(&cells, &["params.arguments", "tool_input", "toolInput", "tool_args", "arguments", "args", "input", "parameters"]) {
            called(&mut out, &tool, args, &command);
        }
        set(&mut out, "gen_ai.tool.call.result", get(&["tool_response", "toolResponse", "tool_result", "tool_output", "tool_response.stdout", "tool_response.content", "tool_response.output"]));
    }
    let kind = lower(&get(&["source", "role", "message.role"]));
    let mut said = get(&["message", "content", "message.content", "text"]);
    // The parts of a message: what was said, the call of a tool, what the tool gave back
    if said.starts_with("[{") {
        if let Ok(Val::List(parts)) = crate::json::loads(&said, &mut Default::default()) {
            said.clear();
            for part in parts.iter().filter_map(|p| if let Val::Dict(d) = p { Some(d) } else { None }) {
                match part.text("type").as_str() {
                    "tool_use" => if let Some(Val::Dict(input)) = part.get("input") {
                        let mut t = String::new();
                        crate::json::dumps(&Val::Dict(input.clone()), &mut t);
                        called(&mut out, &part.text("name"), t, &input.text("command"));
                    },
                    "tool_result" => set(&mut out, "gen_ai.tool.call.result", part.get("content").map(|v| v.to_text().into_owned()).unwrap_or_default()),
                    _ => { said.push_str(&part.text("text")); said.push('\n'); }
                }
            }
        }
    }
    match kind.as_str() {
        "user_prompt" | "user" | "human" => set(&mut out, "gen_ai.prompt", said),
        "model_response" | "assistant" => set(&mut out, "gen_ai.completion", said),
        "retrieved_document" | "retrieval" | "tool_result" | "tool" => set(&mut out, "gen_ai.tool.call.result", said),
        _ => {}
    }
    let messages = get(&["messages", "request.messages"]);
    if messages.starts_with('[') && messages.contains("\"role\"") {
        set(&mut out, "gen_ai.input.messages", messages);
    }
    let (asked, answer) = (get(&["prompt"]), get(&["completion", "response"]));
    if !asked.is_empty() && (ai() || !answer.is_empty()) {
        set(&mut out, "gen_ai.prompt", asked);
        set(&mut out, "gen_ai.completion", answer);
    }
    out
}
