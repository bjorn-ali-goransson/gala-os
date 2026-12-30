//! `gala mcp`: the `gala` commands as tools of a Model Context Protocol
//! server (ROADMAP MCP step 2; ARCHITECTURE "The gala command"). MCP is
//! JSON-RPC 2.0 over standard input and output, one message a line
//! (MCP's stdio transport); the protocol is modelcontextprotocol.io's
//! specification.
//!
//! This is the protocol and nothing else: [`Server::handle`] takes a line
//! and answers one (or none, for a notification). Running a command is the
//! [`Host`]'s: the program runs the words a tool call becomes through the
//! same parser and code as its own command line, with the output kept
//! instead of printed. So a tool is its command, and the table in
//! `crate::commands` is the one description of both.
//!
//! Offered now: `gala_tools` (the categories, and a category's tools with
//! their schemas) and the commands that only read. The commands that
//! change the machine are described by `gala_tools` but not offered: they
//! come with the confirmation gala asks for itself (ROADMAP MCP step 4).

use crate::commands::{self, COMMANDS, Category, Command, Effect, Kind};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write;
use galapkg::json::{self, Json};

/// The protocol versions this server speaks, newest first.
pub const VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

/// The core tool that describes the rest.
pub const TOOLS_TOOL: &str = "gala_tools";

/// The longest output a tool call returns; past it the text is cut and
/// says so.
pub const MAX_OUTPUT: usize = 256 * 1024;

/// JSON-RPC's error codes.
pub const PARSE_ERROR: i32 = -32700;
pub const INVALID_REQUEST: i32 = -32600;
pub const METHOD_NOT_FOUND: i32 = -32601;
pub const INVALID_PARAMS: i32 = -32602;

/// A command run for a tool.
pub struct Outcome {
    pub code: u32,
    /// What it wrote to standard output.
    pub out: String,
    /// What it wrote to standard error.
    pub err: String,
}

/// What the server needs of the program.
pub trait Host {
    /// Runs `gala <words>` as the command line would, its output kept.
    fn run(&mut self, words: &[String]) -> Outcome;
    /// A line for the server's log (standard error).
    fn log(&mut self, line: &str);
}

/// A server's state: one per connection.
#[derive(Default)]
pub struct Server {
    /// The version agreed in `initialize`.
    pub version: Option<&'static str>,
    /// The client's name, from `initialize`.
    pub client: String,
}

// ---- JSON out ----------------------------------------------------------

/// `s` as a JSON string (RFC 8259: `"` and `\` escaped, control
/// characters as escapes), so a message never holds a raw newline.
pub fn string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn quoted(s: &str) -> String {
    let mut o = String::new();
    string(&mut o, s);
    o
}

/// A value read back as JSON text (an id is echoed as it came).
fn write_value(out: &mut String, v: &Json) {
    match v {
        Json::Null => out.push_str("null"),
        Json::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Json::Number(n) => out.push_str(n),
        Json::Str(s) => string(out, s),
        Json::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(out, item);
            }
            out.push(']');
        }
        Json::Object(members) => {
            out.push('{');
            for (i, (k, item)) in members.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                string(out, k);
                out.push(':');
                write_value(out, item);
            }
            out.push('}');
        }
    }
}

fn answer(id: &Json, result: &str) -> String {
    let mut o = String::from("{\"jsonrpc\":\"2.0\",\"id\":");
    write_value(&mut o, id);
    let _ = write!(o, ",\"result\":{result}}}");
    o
}

fn error(id: &Json, code: i32, message: &str) -> String {
    let mut o = String::from("{\"jsonrpc\":\"2.0\",\"id\":");
    write_value(&mut o, id);
    let _ = write!(o, ",\"error\":{{\"code\":{code},\"message\":{}}}}}", quoted(message));
    o
}

// ---- The tools ---------------------------------------------------------

/// A command's tool name: `gala_` and its words (`gala_gaps_show`,
/// `gala_linux_install`).
pub fn tool_name(k: &Command) -> String {
    let mut n = String::from("gala");
    for w in k.words {
        n.push('_');
        n.push_str(&w.replace('-', "_"));
    }
    n
}

/// An argument's property name (`product_code` for `--product-code`).
fn property(a: &commands::Arg) -> String {
    a.name.replace('-', "_")
}

/// The command tool `name` stands for.
pub fn tool(name: &str) -> Option<&'static Command> {
    COMMANDS.iter().find(|k| k.tool && tool_name(k) == name)
}

/// Whether the server offers command `k` now: the ones that only read
/// (ROADMAP MCP step 4 brings the rest, with confirmation).
pub fn offered(k: &Command) -> bool {
    k.tool && k.effect == Effect::Reads
}

/// Command `k`'s input schema (JSON Schema, an object of its arguments).
pub fn input_schema(k: &Command) -> String {
    let mut o = String::from("{\"type\":\"object\",\"properties\":{");
    for (i, a) in k.args.iter().enumerate() {
        if i > 0 {
            o.push(',');
        }
        string(&mut o, &property(a));
        let ty = match a.kind {
            Kind::Number => "{\"type\":\"integer\"".to_string(),
            Kind::Flag => "{\"type\":\"boolean\"".to_string(),
            Kind::Choice(set) => {
                let list: Vec<String> = set.iter().map(|s| quoted(s)).collect();
                format!("{{\"type\":\"string\",\"enum\":[{}]", list.join(","))
            }
            _ if a.pass => "{\"type\":\"array\",\"items\":{\"type\":\"string\"}".to_string(),
            _ => "{\"type\":\"string\"".to_string(),
        };
        let _ = write!(o, ":{ty},\"description\":{}}}", quoted(a.about));
    }
    o.push_str("},\"required\":[");
    let required: Vec<String> =
        k.args.iter().filter(|a| a.required).map(|a| quoted(&property(a))).collect();
    o.push_str(&required.join(","));
    o.push_str("],\"additionalProperties\":false}");
    o
}

/// A tool's description: the summary, more, and what it does.
fn description(k: &Command) -> String {
    let mut d = format!("gala {}: {}.", k.usage(), k.summary);
    if !k.more.is_empty() {
        d.push(' ');
        d.push_str(k.more);
    }
    d
}

/// MCP's tool annotations for command `k`.
fn annotations(k: &Command) -> String {
    let mut o = format!("{{\"title\":{}", quoted(&format!("gala {}", k.name())));
    let _ = write!(o, ",\"readOnlyHint\":{}", k.effect == Effect::Reads);
    if k.effect != Effect::Reads {
        let _ = write!(o, ",\"destructiveHint\":{}", k.effect == Effect::Destroys);
    }
    let _ = write!(o, ",\"openWorldHint\":{}}}", k.open_world);
    o
}

/// Command `k` as an entry of `tools/list`.
fn tool_entry(k: &Command) -> String {
    format!(
        "{{\"name\":{},\"title\":{},\"description\":{},\"inputSchema\":{},\"annotations\":{}}}",
        quoted(&tool_name(k)),
        quoted(&format!("gala {}", k.name())),
        quoted(&description(k)),
        input_schema(k),
        annotations(k),
    )
}

fn tools_tool_entry() -> String {
    let names: Vec<String> = Category::ALL
        .iter()
        .filter(|c| COMMANDS.iter().any(|k| k.tool && k.category == **c))
        .map(|c| quoted(c.name()))
        .collect();
    format!(
        "{{\"name\":\"{TOOLS_TOOL}\",\"title\":\"gala's tools\",\"description\":{},\
         \"inputSchema\":{{\"type\":\"object\",\"properties\":{{\"category\":{{\"type\":\"string\",\"enum\":[{}],\"description\":\"a category: its tools, each with its description, input schema, hints and whether this server offers it now\"}}}},\"additionalProperties\":false}},\
         \"annotations\":{{\"title\":\"gala's tools\",\"readOnlyHint\":true,\"openWorldHint\":false}}}}",
        quoted(
            "The tools gala has, by category. With no category: the categories, each with its summary and how many tools it has. With a category: its tools. The tools that only read are offered now; the ones that change the machine are described but not offered yet."
        ),
        names.join(","),
    )
}

/// `gala_tools`'s answer (JSON text).
fn tools_text(category: Option<Category>) -> String {
    let mut o = String::new();
    match category {
        None => {
            o.push_str("{\"categories\":[");
            let mut first = true;
            for c in Category::ALL {
                let all = COMMANDS.iter().filter(|k| k.tool && k.category == c).count();
                if all == 0 {
                    continue;
                }
                let now = COMMANDS.iter().filter(|k| offered(k) && k.category == c).count();
                if !first {
                    o.push(',');
                }
                first = false;
                let _ = write!(
                    o,
                    "{{\"name\":{},\"summary\":{},\"tools\":{all},\"offered\":{now}}}",
                    quoted(c.name()),
                    quoted(c.summary())
                );
            }
            o.push_str("]}");
        }
        Some(c) => {
            let _ = write!(o, "{{\"category\":{},\"tools\":[", quoted(c.name()));
            let mut first = true;
            for k in COMMANDS.iter().filter(|k| k.tool && k.category == c) {
                if !first {
                    o.push(',');
                }
                first = false;
                let entry = tool_entry(k);
                // The entry with `offered` added before its closing brace.
                let _ = write!(o, "{},\"offered\":{}}}", &entry[..entry.len() - 1], offered(k));
            }
            o.push_str("]}");
        }
    }
    o
}

/// A tool call's result: text content, and whether it is an error.
fn call_result(text: &str, is_error: bool) -> String {
    format!(
        "{{\"content\":[{{\"type\":\"text\",\"text\":{}}}],\"isError\":{is_error}}}",
        quoted(text)
    )
}

/// The words (argv[1..]) that tool call arguments `args` make for
/// command `k`: its words, then its arguments as its command line takes
/// them. The command's own parser checks them again, so the tool and the
/// command line cannot accept different things.
pub fn words(k: &Command, args: Option<&Json>) -> Result<Vec<String>, String> {
    let empty = Vec::new();
    let members = match args {
        None | Some(Json::Null) => &empty,
        Some(Json::Object(m)) => m,
        Some(_) => return Err("the arguments are an object".into()),
    };
    for (name, _) in members {
        if !k.args.iter().any(|a| property(a) == *name) {
            return Err(format!("no argument \"{name}\" (gala help {})", k.name()));
        }
    }
    let get = |a: &commands::Arg| members.iter().find(|(n, _)| *n == property(a)).map(|(_, v)| v);
    let mut out: Vec<String> = k.words.iter().map(|w| w.to_string()).collect();
    let mut options: Vec<String> = Vec::new();
    for a in k.args {
        let name = property(a);
        let Some(v) = get(a).filter(|v| **v != Json::Null) else {
            if a.required {
                return Err(format!("missing \"{name}\""));
            }
            continue;
        };
        let scalar = |v: &Json| -> Result<String, String> {
            match (a.kind, v) {
                (Kind::Number, Json::Number(n)) => Ok(n.clone()),
                (Kind::Number, _) => Err(format!("\"{name}\" is an integer")),
                (_, Json::Str(s)) => Ok(s.clone()),
                _ => Err(format!("\"{name}\" is a string")),
            }
        };
        match a.kind {
            Kind::Flag => match v {
                Json::Bool(true) => options.push(format!("--{}", a.name)),
                Json::Bool(false) => {}
                _ => return Err(format!("\"{name}\" is true or false")),
            },
            Kind::Value => {
                options.push(format!("--{}", a.name));
                options.push(scalar(v)?);
            }
            _ if a.pass => match v {
                Json::Array(items) => {
                    for item in items {
                        out.push(scalar(item)?);
                    }
                }
                _ => return Err(format!("\"{name}\" is an array of strings")),
            },
            _ => out.push(scalar(v)?),
        }
    }
    // Options go before a pass-through argument's words.
    if k.args.iter().any(|a| a.pass) {
        let at = k.words.len()
            + k.args.iter().filter(|a| !a.kind.is_option() && !a.pass && get(a).is_some()).count();
        let tail = out.split_off(at.min(out.len()));
        out.extend(options);
        out.extend(tail);
    } else {
        out.extend(options);
    }
    Ok(out)
}

/// The text of a command's outcome, for a tool's result.
fn outcome_text(o: &Outcome) -> String {
    let mut t = String::new();
    t.push_str(&o.out);
    if !o.err.is_empty() {
        if !t.is_empty() && !t.ends_with('\n') {
            t.push('\n');
        }
        t.push_str(&o.err);
    }
    if o.code != 0 {
        if !t.is_empty() && !t.ends_with('\n') {
            t.push('\n');
        }
        let _ = write!(t, "[gala exited with code {}: {}]", o.code, commands::exit_meaning(o.code));
    }
    if t.len() > MAX_OUTPUT {
        let mut cut = MAX_OUTPUT;
        while !t.is_char_boundary(cut) {
            cut -= 1;
        }
        let total = t.len();
        t.truncate(cut);
        let _ = write!(t, "\n[cut: {total} bytes, the first {cut} shown]");
    }
    t
}

impl Server {
    pub fn new() -> Server {
        Server::default()
    }

    /// Answers message `line`: the answer's line, or `None` (a
    /// notification, an empty line).
    pub fn handle(&mut self, line: &str, host: &mut dyn Host) -> Option<String> {
        let line = line.trim_matches(|c| c == ' ' || c == '\t' || c == '\r');
        if line.is_empty() {
            return None;
        }
        let msg = match json::parse(line) {
            Ok(m) => m,
            Err(e) => {
                host.log(&format!("not JSON: {e}"));
                return Some(error(&Json::Null, PARSE_ERROR, &format!("Parse error: {e}")));
            }
        };
        let Json::Object(_) = msg else {
            host.log("not a request object (a batch, or a bare value)");
            return Some(error(
                &Json::Null,
                INVALID_REQUEST,
                "Invalid Request: a message is one JSON object",
            ));
        };
        let id = msg.get("id");
        if id.is_some_and(|v| !matches!(v, Json::Number(_) | Json::Str(_))) {
            host.log("an id that is neither a number nor a string");
            return Some(error(
                &Json::Null,
                INVALID_REQUEST,
                "Invalid Request: an id is a string or a number",
            ));
        }
        let reply_id = id.cloned().unwrap_or(Json::Null);
        if msg.get("jsonrpc").and_then(Json::as_str) != Some("2.0") {
            host.log("not JSON-RPC 2.0");
            return Some(error(&reply_id, INVALID_REQUEST, "Invalid Request: jsonrpc is \"2.0\""));
        }
        let Some(method) = msg.get("method").and_then(Json::as_str) else {
            // A response: the server sends no requests yet, so it answers
            // nothing we asked; JSON-RPC never answers a response.
            host.log("a message with no method (a response to nothing this server asked)");
            return None;
        };
        let params = msg.get("params");
        let Some(id) = id else {
            // A notification: never answered.
            host.log(&format!("notification {method}"));
            return None;
        };
        host.log(&format!("request {method}"));
        Some(match method {
            "initialize" => self.initialize(id, params, host),
            "ping" => answer(id, "{}"),
            "tools/list" => self.list(id),
            "tools/call" => self.call(id, params, host),
            _ => {
                host.log(&format!("no method {method}"));
                error(id, METHOD_NOT_FOUND, &format!("Method not found: {method}"))
            }
        })
    }

    fn initialize(&mut self, id: &Json, params: Option<&Json>, host: &mut dyn Host) -> String {
        let asked = params.and_then(|p| p.get("protocolVersion")).and_then(Json::as_str);
        let version = VERSIONS.iter().find(|v| Some(**v) == asked).copied().unwrap_or(VERSIONS[0]);
        self.version = Some(version);
        self.client = params
            .and_then(|p| p.get("clientInfo"))
            .and_then(|c| c.get("name"))
            .and_then(Json::as_str)
            .unwrap_or("")
            .into();
        host.log(&format!(
            "initialized: client \"{}\", version {version} (asked: {})",
            self.client,
            asked.unwrap_or("none")
        ));
        let result = format!(
            "{{\"protocolVersion\":\"{version}\",\"capabilities\":{{\"tools\":{{\"listChanged\":false}}}},\
             \"serverInfo\":{{\"name\":\"gala\",\"title\":\"gala\",\"version\":\"{}\"}},\
             \"instructions\":{}}}",
            env!("CARGO_PKG_VERSION"),
            quoted(
                "gala's own commands (the `gala` command line's) as tools. gala_tools lists the categories, and a category's tools. The tools that only read are offered; those that change the machine are not yet."
            ),
        );
        answer(id, &result)
    }

    fn list(&self, id: &Json) -> String {
        let mut tools = alloc::vec![tools_tool_entry()];
        tools.extend(COMMANDS.iter().filter(|k| offered(k)).map(tool_entry));
        answer(id, &format!("{{\"tools\":[{}]}}", tools.join(",")))
    }

    fn call(&mut self, id: &Json, params: Option<&Json>, host: &mut dyn Host) -> String {
        let Some(name) = params.and_then(|p| p.get("name")).and_then(Json::as_str) else {
            return error(id, INVALID_PARAMS, "Invalid params: tools/call names a tool");
        };
        let args = params.and_then(|p| p.get("arguments"));
        if name == TOOLS_TOOL {
            let category = match args.and_then(|a| a.get("category")) {
                None | Some(Json::Null) => None,
                Some(Json::Str(c)) => match Category::from_name(c).filter(|c| *c != Category::Gala)
                {
                    Some(c) => Some(c),
                    None => {
                        return answer(
                            id,
                            &call_result(
                                &format!(
                                    "no category \"{c}\" ({TOOLS_TOOL} with no argument lists them)"
                                ),
                                true,
                            ),
                        );
                    }
                },
                Some(_) => return answer(id, &call_result("\"category\" is a string", true)),
            };
            return answer(id, &call_result(&tools_text(category), false));
        }
        let Some(k) = tool(name) else {
            host.log(&format!("no tool {name}"));
            return error(id, INVALID_PARAMS, &format!("Unknown tool: {name}"));
        };
        if !offered(k) {
            host.log(&format!("tool {name} not offered (it changes the machine)"));
            return error(
                id,
                INVALID_PARAMS,
                &format!(
                    "Unknown tool: {name} changes the machine, and this server offers only the tools that read (gala_tools describes it)"
                ),
            );
        }
        let words = match words(k, args) {
            Ok(w) => w,
            Err(e) => {
                host.log(&format!("tool {name}: {e}"));
                return answer(id, &call_result(&format!("{e} (gala {})", k.usage()), true));
            }
        };
        let o = host.run(&words);
        answer(id, &call_result(&outcome_text(&o), o.code != 0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    /// A host that records what it runs and answers with a fixed outcome.
    #[derive(Default)]
    struct Fake {
        ran: Vec<Vec<String>>,
        code: u32,
        out: String,
        err: String,
        logged: Vec<String>,
    }

    impl Host for Fake {
        fn run(&mut self, words: &[String]) -> Outcome {
            self.ran.push(words.to_vec());
            Outcome { code: self.code, out: self.out.clone(), err: self.err.clone() }
        }
        fn log(&mut self, line: &str) {
            self.logged.push(line.into());
        }
    }

    fn ask(s: &mut Server, h: &mut Fake, line: &str) -> Json {
        let a = s.handle(line, h).expect("an answer");
        assert!(!a.contains('\n'), "one line: {a}");
        json::parse(&a).unwrap_or_else(|e| panic!("{e}: {a}"))
    }

    fn result_text(j: &Json) -> (String, bool) {
        let r = j.get("result").expect("a result");
        let text = match r.get("content") {
            Some(Json::Array(c)) => c[0].get("text").and_then(Json::as_str).unwrap().into(),
            _ => panic!("content"),
        };
        (text, r.get("isError") == Some(&Json::Bool(true)))
    }

    fn code(j: &Json) -> String {
        match j.get("error").and_then(|e| e.get("code")) {
            Some(Json::Number(n)) => n.clone(),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn initialize_agrees_a_version() {
        let (mut s, mut h) = (Server::new(), Fake::default());
        let a = ask(
            &mut s,
            &mut h,
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#,
        );
        let r = a.get("result").unwrap();
        assert_eq!(r.get("protocolVersion").and_then(Json::as_str), Some("2025-06-18"));
        assert_eq!(
            r.get("serverInfo").and_then(|i| i.get("name")).and_then(Json::as_str),
            Some("gala")
        );
        assert!(r.get("capabilities").and_then(|c| c.get("tools")).is_some());
        assert_eq!(a.get("id"), Some(&Json::Number("1".into())));
        // A version it does not know: its newest.
        let a = ask(
            &mut s,
            &mut h,
            r#"{"jsonrpc":"2.0","id":"x","method":"initialize","params":{"protocolVersion":"1999-01-01"}}"#,
        );
        assert_eq!(
            a.get("result").and_then(|r| r.get("protocolVersion")).and_then(Json::as_str),
            Some(VERSIONS[0])
        );
        assert_eq!(a.get("id"), Some(&Json::Str("x".into())));
        assert!(
            s.handle(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#, &mut h).is_none()
        );
    }

    #[test]
    fn the_list_holds_the_reading_tools_only() {
        let (mut s, mut h) = (Server::new(), Fake::default());
        let a = ask(&mut s, &mut h, r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#);
        let Some(Json::Array(tools)) = a.get("result").and_then(|r| r.get("tools")) else {
            panic!()
        };
        let names: Vec<&str> =
            tools.iter().filter_map(|t| t.get("name").and_then(Json::as_str)).collect();
        assert_eq!(names[0], TOOLS_TOOL);
        for n in ["gala_ps", "gala_windows", "gala_gaps_show", "gala_stats", "gala_gpu"] {
            assert!(names.contains(&n), "{n}: {names:?}");
        }
        for n in ["gala_kill", "gala_close", "gala_start", "gala_help", "gala_mcp", "gala_setup"] {
            assert!(!names.contains(&n), "{n}");
        }
        for t in tools {
            let name = t.get("name").and_then(Json::as_str).unwrap();
            assert!(
                name.len() <= 64 && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_'),
                "{name}"
            );
            assert_eq!(
                t.get("inputSchema").and_then(|s| s.get("type")).and_then(Json::as_str),
                Some("object")
            );
            assert_eq!(
                t.get("annotations").and_then(|a| a.get("readOnlyHint")),
                Some(&Json::Bool(true))
            );
        }
    }

    #[test]
    fn every_schema_is_json() {
        for k in COMMANDS {
            json::parse(&input_schema(k)).unwrap_or_else(|e| panic!("{}: {e}", k.name()));
            json::parse(&tool_entry(k)).unwrap_or_else(|e| panic!("{}: {e}", k.name()));
        }
        json::parse(&tools_tool_entry()).unwrap();
        json::parse(&tools_text(None)).unwrap();
        for c in Category::ALL {
            json::parse(&tools_text(Some(c))).unwrap();
        }
    }

    #[test]
    fn a_call_runs_its_command() {
        let (mut s, mut h) =
            (Server::new(), Fake { out: "PID NAME\r\n1 gala.exe\r\n".into(), ..Fake::default() });
        let a = ask(
            &mut s,
            &mut h,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"gala_ps","arguments":{"copy":true}}}"#,
        );
        assert_eq!(h.ran, vec![vec!["ps".to_string(), "--copy".into()]]);
        let (text, is_error) = result_text(&a);
        assert_eq!((text.as_str(), is_error), ("PID NAME\r\n1 gala.exe\r\n", false));
        h.ran.clear();
        ask(
            &mut s,
            &mut h,
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"gala_gaps_show","arguments":{"id":7,"json":false}}}"#,
        );
        assert_eq!(h.ran, vec![vec!["gaps".to_string(), "show".into(), "7".into()]]);
    }

    #[test]
    fn a_failed_command_is_a_tool_error() {
        let (mut s, mut h) = (
            Server::new(),
            Fake { code: 3, err: "gala: no graphical shell here\r\n".into(), ..Fake::default() },
        );
        let a = ask(
            &mut s,
            &mut h,
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"gala_windows","arguments":{}}}"#,
        );
        let (text, is_error) = result_text(&a);
        assert!(is_error);
        assert!(
            text.contains("no graphical shell")
                && text.contains("exited with code 3: not supported here"),
            "{text}"
        );
    }

    #[test]
    fn wrong_arguments_are_a_tool_error_and_run_nothing() {
        let (mut s, mut h) = (Server::new(), Fake::default());
        for args in [r#"{"copy":"yes"}"#, r#"{"nonsense":1}"#, r#"[1]"#] {
            let line = format!(
                r#"{{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{{"name":"gala_ps","arguments":{args}}}}}"#
            );
            let (text, is_error) = result_text(&ask(&mut s, &mut h, &line));
            assert!(is_error, "{args}: {text}");
        }
        let (text, is_error) = result_text(&ask(
            &mut s,
            &mut h,
            r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"gala_gaps_show","arguments":{}}}"#,
        ));
        assert!(is_error && text.contains("missing \"id\""), "{text}");
        assert!(h.ran.is_empty());
    }

    #[test]
    fn unknown_and_unoffered_tools_are_refused() {
        let (mut s, mut h) = (Server::new(), Fake::default());
        let a = ask(
            &mut s,
            &mut h,
            r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"gala_frobnicate"}}"#,
        );
        assert_eq!(code(&a), "-32602");
        let a = ask(
            &mut s,
            &mut h,
            r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"gala_kill","arguments":{"target":"1"}}}"#,
        );
        assert_eq!(code(&a), "-32602");
        assert!(h.ran.is_empty(), "nothing ran");
    }

    #[test]
    fn broken_messages() {
        let (mut s, mut h) = (Server::new(), Fake::default());
        let a = ask(&mut s, &mut h, "{not json");
        assert_eq!((code(&a).as_str(), a.get("id")), ("-32700", Some(&Json::Null)));
        assert_eq!(code(&ask(&mut s, &mut h, "[1,2]")), "-32600");
        assert_eq!(
            code(&ask(&mut s, &mut h, r#"{"jsonrpc":"1.0","id":1,"method":"ping"}"#)),
            "-32600"
        );
        assert_eq!(
            code(&ask(&mut s, &mut h, r#"{"jsonrpc":"2.0","id":{},"method":"ping"}"#)),
            "-32600"
        );
        assert_eq!(
            code(&ask(&mut s, &mut h, r#"{"jsonrpc":"2.0","id":1,"method":"resources/list"}"#)),
            "-32601"
        );
        assert_eq!(
            code(&ask(&mut s, &mut h, r#"{"jsonrpc":"2.0","id":1,"method":"tools/call"}"#)),
            "-32602"
        );
        assert!(
            ask(&mut s, &mut h, r#"{"jsonrpc":"2.0","id":9,"method":"ping"}"#)
                .get("result")
                .is_some()
        );
        assert!(s.handle("   \r", &mut h).is_none());
        assert!(s.handle(r#"{"jsonrpc":"2.0","method":"no/such/notification"}"#, &mut h).is_none());
        assert!(!h.logged.is_empty());
    }

    #[test]
    fn gala_tools_by_category() {
        let (mut s, mut h) = (Server::new(), Fake::default());
        let (text, is_error) = result_text(&ask(
            &mut s,
            &mut h,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"gala_tools"}}"#,
        ));
        assert!(!is_error);
        let j = json::parse(&text).unwrap();
        let Some(Json::Array(cats)) = j.get("categories") else { panic!("{text}") };
        let names: Vec<&str> =
            cats.iter().filter_map(|c| c.get("name").and_then(Json::as_str)).collect();
        assert!(
            names.contains(&"desktop") && names.contains(&"processes") && !names.contains(&"gala"),
            "{names:?}"
        );
        let (text, _) = result_text(&ask(
            &mut s,
            &mut h,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"gala_tools","arguments":{"category":"processes"}}}"#,
        ));
        let j = json::parse(&text).unwrap();
        let Some(Json::Array(tools)) = j.get("tools") else { panic!("{text}") };
        let kill = tools
            .iter()
            .find(|t| t.get("name").and_then(Json::as_str) == Some("gala_kill"))
            .unwrap();
        assert_eq!(kill.get("offered"), Some(&Json::Bool(false)));
        assert_eq!(
            kill.get("annotations").and_then(|a| a.get("destructiveHint")),
            Some(&Json::Bool(true))
        );
        let (_, is_error) = result_text(&ask(
            &mut s,
            &mut h,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"gala_tools","arguments":{"category":"nope"}}}"#,
        ));
        assert!(is_error);
    }

    #[test]
    fn arguments_become_the_command_line() {
        let k = commands::by_name("start").unwrap();
        let args = json::parse(r#"{"program":"app.exe","arguments":["--v","a b"]}"#).unwrap();
        assert_eq!(words(k, Some(&args)).unwrap(), vec!["start", "app.exe", "--v", "a b"]);
        let k = commands::by_name("search").unwrap();
        let args = json::parse(r#"{"source":"C:\\src","text":"7zip"}"#).unwrap();
        assert_eq!(words(k, Some(&args)).unwrap(), vec!["search", "7zip", "--source", "C:\\src"]);
        let k = commands::by_name("uninstall").unwrap();
        let args = json::parse(r#"{"product_code":"{X}"}"#).unwrap();
        assert_eq!(words(k, Some(&args)).unwrap(), vec!["uninstall", "--product-code", "{X}"]);
    }

    #[test]
    fn strings_are_escaped() {
        let s = quoted("a\"b\\c\nd\u{1}é");
        assert_eq!(s, "\"a\\\"b\\\\c\\nd\\u0001é\"");
        assert_eq!(json::parse(&s).unwrap(), Json::Str("a\"b\\c\nd\u{1}é".into()));
        let long = Outcome { code: 0, out: "x".repeat(MAX_OUTPUT + 10), err: String::new() };
        assert!(outcome_text(&long).contains("[cut:"));
    }
}
