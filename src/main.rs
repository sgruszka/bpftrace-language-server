#![allow(clippy::single_char_add_str)]
#![allow(clippy::let_and_return)]

use json::{self, JsonValue, object};

use std::{
    collections::{HashMap, HashSet},
    io::{self, Read, Write},
    path::PathBuf,
    sync::{Arc, LazyLock, Mutex, RwLock, mpsc},
    thread,
    time::{Duration, Instant},
};

mod args;
mod btf_rd;
mod c_parser;
mod cmd_mod;
mod completion;
mod docs;
mod formatting;
pub mod r#gen;
mod hover;
pub mod imports;
pub mod modules;
pub mod parser;
mod probes;

#[macro_use]
pub mod log_mod;

use log_mod::{DEFIN, DIAGN, NOTIF, PROTO, REFER};

const PKG_VERSION: &str = env!("CARGO_PKG_VERSION");
const PKG_NAME: &str = env!("CARGO_PKG_NAME");

pub const JSON_RPC_VERSION: &str = "2.0";

// #[derive(Debug)]
pub struct TextDocument {
    text: String,
    version: u64,
    syntax_tree: Option<tree_sitter::Tree>,
    is_open: bool,
}

impl TextDocument {
    fn new(text: String, version: u64, is_open: bool) -> Self {
        let syntax_tree = parser::parse(&text);
        Self { text, version, syntax_tree, is_open }
    }
}

pub struct DocumentsData {
    map: HashMap<String, Arc<TextDocument>>,
    workspace_dirs: Vec<PathBuf>,
}

impl DocumentsData {
    fn new() -> Self {
        Self { map: HashMap::new(), workspace_dirs: Vec::new() }
    }
}

pub struct DocumentsState(LazyLock<RwLock<DocumentsData>>);

pub static DOCUMENTS_STATE: DocumentsState =
    DocumentsState(LazyLock::new(|| RwLock::new(DocumentsData::new())));

impl DocumentsState {
    fn get(&self, uri: &str) -> Option<Arc<TextDocument>> {
        let read_guard = self.0.read().unwrap();
        read_guard.map.get(uri).cloned()
    }

    fn set(&self, uri: String, text: String, version: u64) {
        let mut write_guard = self.0.write().unwrap();
        let text_doc = Arc::new(TextDocument::new(text, version, true));
        write_guard.map.insert(uri, text_doc);
    }

    fn close(&self, uri: &str) {
        self.0.write().unwrap().map.remove(uri);
    }
}

pub static WARNINGS_TO_CLIENT: WarningsToClient =
    WarningsToClient(LazyLock::new(|| Mutex::new(Warnings::default())));

#[derive(Default)]
struct Warnings {
    sent_mask: u32,
    messages: Vec<String>,
}

pub struct WarningsToClient(LazyLock<Mutex<Warnings>>);
pub enum WarningType {
    NoBpftrace = 0,
    NoRoot = 1,
    NoBtf = 2,
    NoDwarf = 3,
    NoFmt = 4,
}

impl WarningsToClient {
    fn push(&self, warn_id: WarningType, msg: String) {
        let Ok(mut warnings) = self.0.lock() else {
            return;
        };

        let bit_nr = 1u32 << (warn_id as u32);
        if warnings.sent_mask & bit_nr != 0 {
            return;
        }

        warnings.sent_mask |= bit_nr;
        warnings.messages.push(msg);
    }

    fn pop(&self) -> Option<Vec<String>> {
        let Ok(mut warnings) = self.0.lock() else {
            return None;
        };

        let mut out = Vec::new();
        out.append(&mut warnings.messages);

        Some(out)
    }
}

pub fn unpack_text_document_info(content: JsonValue) -> (String, usize, usize) {
    let uri = content["params"]["textDocument"]["uri"].to_string();

    let position = &content["params"]["position"];

    let line_nr = position["line"].as_usize().unwrap_or_default();
    let char_nr = position["character"].as_usize().unwrap_or_default();

    (uri, line_nr, char_nr)
}

pub fn from_utf16_position(text: &str, line_nr: usize, char_nr: usize) -> usize {
    let raw_line = text.split('\n').nth(line_nr).unwrap_or_default();
    let line_str = raw_line.strip_suffix('\r').unwrap_or(raw_line);

    let mut utf16_column = 0;
    let mut byte_column = 0;

    for (byte_index, ch) in line_str.char_indices() {
        if char_nr < utf16_column + ch.len_utf16() {
            break;
        }
        utf16_column += ch.len_utf16();
        byte_column = byte_index + ch.len_utf8();
        if char_nr == utf16_column {
            break;
        }
    }

    byte_column
}

pub fn to_utf16_position(text: &str, pos: tree_sitter::Point) -> tree_sitter::Point {
    let raw_line = text.split('\n').nth(pos.row).unwrap_or_default();
    let line_str = raw_line.strip_suffix('\r').unwrap_or(raw_line);

    let mut byte_column = pos.column.min(line_str.len());
    while !line_str.is_char_boundary(byte_column) {
        byte_column -= 1;
    }

    let utf16_column = line_str[..byte_column].encode_utf16().count();
    tree_sitter::Point::new(pos.row, utf16_column)
}

pub fn byte_to_position(text: &str, offset: usize) -> tree_sitter::Point {
    let prefix = &text[..offset];
    let row = prefix.bytes().filter(|byte| *byte == b'\n').count();
    let column = prefix.rsplit('\n').next().unwrap_or_default().len();
    tree_sitter::Point::new(row, column)
}

#[macro_export]
macro_rules! get_document_state {
    ($text_doc:ident, $line_nr:ident, $char_nr:ident, $none:expr, $log:ident) => {{
        let Some(tree) = &$text_doc.syntax_tree else {
            return $none;
        };

        let text = &$text_doc.text;

        let log_str = match $log {
            log_mod::COMPL => "Completion",
            log_mod::HOVER => "Hover",
            log_mod::DEFIN => "Definition",
            log_mod::REFER => "References",
            _ => "",
        };

        let line_str = text.lines().nth($line_nr).unwrap_or_default();
        log_dbg!(
            $log,
            "{} for line {}: '{}', char at {}: '{}'",
            log_str,
            $line_nr,
            line_str,
            $char_nr,
            line_str.get($char_nr..).and_then(|suffix| suffix.chars().next()).unwrap_or_default()
        );

        let (loc, node) = parser::find_syntax_location(text, tree, $line_nr, $char_nr);
        log_dbg!($log, "{}: found syntax location: {:?}", log_str, loc);

        (text, loc, node, line_str)
    }};
}

#[derive(Debug)]
enum LspRequestId {
    IdInteger(i32),
    IdString(String),
}

fn json_id(id: LspRequestId) -> JsonValue {
    match id {
        LspRequestId::IdString(s) => JsonValue::from(s.as_str()),
        LspRequestId::IdInteger(i) => JsonValue::from(i),
    }
}

#[derive(Debug)]
enum LspMessageType {
    Request(LspRequestId),
    Response,
    Notification,
}

enum NotificationAction {
    None,
    Exit,
    Init,
    SendDiagnostics(String),
}

struct LspClientMessage {
    msg_type: LspMessageType,
    method: String,
    content: JsonValue,
    start_time: Instant,
}

struct LspServerMessage {
    content: JsonValue,
    start_time: Instant,
}

struct DiagnosticsResutls {
    uri: String,
    version: u64,
    diagnostics: JsonValue,
}

struct DiagnosticsRequest {
    uri: String,
    version: u64,
    start_time: Instant,
}

enum MpscMessage {
    ClientMessage(LspClientMessage),
    InputError,
}

enum OutputCommand {
    SendToClient(LspServerMessage),
    Exit,
}

enum RecvMessageError {
    Io(io::Error),
    InvalidUtf8,
}

impl From<io::Error> for RecvMessageError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

enum DiagnosticsCommand {
    DiagRequest(DiagnosticsRequest),
    Exit,
}

fn handle_notification(method: String, content: JsonValue) -> NotificationAction {
    match &method[..] {
        "textDocument/didOpen" => {
            let text_document = &content["params"]["textDocument"];
            let uri = text_document["uri"].to_string();
            let text = text_document["text"].to_string();
            let version = text_document["version"].as_u64().unwrap_or_default();

            DOCUMENTS_STATE.set(uri.clone(), text, version);

            log_dbg!(NOTIF, "Open: textDocument: {}", text_document);
            return NotificationAction::SendDiagnostics(uri);
        }
        "textDocument/didChange" => {
            let text_document = &content["params"]["textDocument"];
            let uri = text_document["uri"].to_string();
            let version = text_document["version"].as_u64().unwrap_or_default();

            let changes = &content["params"]["contentChanges"];
            let text = changes[0]["text"].to_string();

            // let text_doc = Arc::new(TextDocument { text, version });
            DOCUMENTS_STATE.set(uri.clone(), text, version);

            log_dbg!(NOTIF, "Change: textDocument: {}", text_document);
            return NotificationAction::SendDiagnostics(uri);
        }
        "textDocument/didSave" => {
            let text_document = &content["params"]["textDocument"];
            let uri = text_document["uri"].to_string();
            return NotificationAction::SendDiagnostics(uri);
        }
        "textDocument/didClose" => {
            let uri = content["params"]["textDocument"]["uri"].to_string();
            DOCUMENTS_STATE.close(&uri);
            log_dbg!(NOTIF, "Close: textDocument: {}", uri);
        }
        "initialized" => {
            log_dbg!(NOTIF, "Client initalized");
            return NotificationAction::Init;
        }
        "exit" => {
            log_dbg!(NOTIF, "Client exiting");
            return NotificationAction::Exit;
        }
        _ => log_dbg!(NOTIF, "Unhandled {} notification with content {}", method, content),
    }

    NotificationAction::None
}

fn workspace_dirs(params: &JsonValue) -> Vec<PathBuf> {
    let mut dirs: Vec<_> = if params["workspaceFolders"].is_array() {
        params["workspaceFolders"]
            .members()
            .filter_map(|folder| folder["uri"].as_str().and_then(imports::uri_to_path))
            .collect()
    } else {
        params["rootUri"].as_str().and_then(imports::uri_to_path).into_iter().collect()
    };
    dirs.sort();
    dirs.dedup();
    dirs
}

fn encode_initalize_result(content: &JsonValue) -> JsonValue {
    let dirs = workspace_dirs(&content["params"]);
    log_dbg!(PROTO, "Workspace directories: {dirs:?}");
    DOCUMENTS_STATE.0.write().unwrap().workspace_dirs = dirs;

    let capabilities = object! {
        "textDocumentSync": 1,
        "hoverProvider": true,
        "definitionProvider": true,
        "referencesProvider": true,
        // "codeActionProvider": true,
        "completionProvider": {
            "triggerCharacters": [":", ".", ">", "$", "@", "/", "#"],
            "resolveProvider": true,
        },
        "documentFormattingProvider": true,
    };

    let server_info = object! {
        name: PKG_NAME,
        version: PKG_VERSION,
    };

    let data = object! {
        "result": {
            "capabilities": capabilities,
            "serverInfo": server_info,
        },
    };

    data
}

fn encode_shutdown() -> JsonValue {
    let data = object! {
        "result": null,
    };

    data
}

fn show_message_notification(msg_type: u32, msg: &str) -> JsonValue {
    let params = object! {
        "type": msg_type,
        "message": msg,
    };

    let data = object! {
        "jsonrpc": JSON_RPC_VERSION,
        "method": "window/showMessage",
        "params": params,
    };

    data
}

fn encode_no_definition() -> JsonValue {
    object! { "result": JsonValue::Null }
}

fn encode_source_location(src: &imports::SourceRange) -> JsonValue {
    let start = to_utf16_position(src.text, src.start);
    let end = to_utf16_position(src.text, src.end);
    object! {
        "uri": src.uri,
        "range": {
            "start": { "line": start.row, "character": start.column },
            "end": { "line": end.row, "character": end.column },
        },
    }
}

fn encode_definition_for_range(src: &imports::SourceRange) -> JsonValue {
    let location = encode_source_location(src);
    log_dbg!(DEFIN, "Found definition: {}", location);
    object! { "result": location }
}

fn encode_definition_for_node(src: &imports::SourceNode) -> JsonValue {
    encode_definition_for_range(&imports::SourceRange::from(*src))
}

fn encode_definition(content: JsonValue) -> JsonValue {
    let (uri, line_nr, char_nr) = unpack_text_document_info(content);

    let Some(text_doc) = DOCUMENTS_STATE.get(&uri) else {
        return encode_no_definition();
    };

    let char_nr = from_utf16_position(&text_doc.text, line_nr, char_nr);

    let (text, loc, main_node, _line_str) =
        get_document_state!(text_doc, line_nr, char_nr, encode_no_definition(), DEFIN);

    if matches!(loc, parser::SyntaxLocation::SourceFile | parser::SyntaxLocation::CDefinition)
        && let Some(define) = parser::is_location_c_define_name(&main_node, text, line_nr, char_nr)
    {
        let src = imports::SourceNode { uri: &uri, text, node: main_node };
        return encode_definition_for_range(&imports::SourceRange::from_bytes(src, &define.range));
    }

    let mut def_node = None;

    if let Some(param) =
        parser::is_location_macro_expression_parameter(text, &main_node, line_nr, char_nr)
    {
        def_node = Some(param);
    } else if let Some(ident) = parser::is_location_macro_use(text, &main_node, line_nr, char_nr)
        .or_else(|| parser::is_location_c_define_use(text, &main_node, line_nr, char_nr))
    {
        let name = ident.utf8_text(text.as_bytes()).unwrap_or_default();
        log_dbg!(DEFIN, "Definition for identifier: {}", name);

        let src = imports::SourceNode { uri: &uri, text, node: ident };
        let imports = imports::collect_imported_documents(&uri);
        if parser::is_macro_use(&ident, text)
            && let Some(def) = imports::find_macro_definition(&src, &imports)
        {
            return encode_definition_for_node(&def);
        }
        if parser::is_c_define_use(&ident, text) {
            let graphs = imports::collect_import_graphs(&uri, &text_doc, Some(imports), false);
            if let Some(def) = imports::find_c_define_definition(&src, &graphs) {
                return encode_definition_for_range(&imports::SourceRange::from_bytes(
                    def.src,
                    &def.define.range,
                ));
            }
        }
    }

    if let Some(var) = parser::is_location_map_variable(text, &main_node, line_nr, char_nr) {
        let src = imports::SourceNode { uri: &uri, text, node: main_node };
        let imports = if main_node.kind() == "macro_definition" {
            HashMap::new()
        } else {
            imports::collect_imported_documents(&uri)
        };
        if let Some(def) = imports::find_map_variable_definition(&src, &var, &imports) {
            return encode_definition_for_node(&def);
        }
    }

    if let Some(var) = parser::is_location_scratch_variable(&main_node, line_nr, char_nr)
        && let Some(def) = parser::find_scratch_variable_definition(text, &main_node, &var)
    {
        def_node = Some(def);
    }

    if let Some(def) = def_node {
        encode_definition_for_node(&imports::SourceNode { uri: &uri, text, node: def })
    } else {
        encode_no_definition()
    }
}

fn encode_no_references() -> JsonValue {
    object! { "result": JsonValue::Null }
}

fn encode_references_for_nodes(ref_nodes: Vec<imports::SourceNode>) -> JsonValue {
    encode_references_for_ranges(ref_nodes.into_iter().map(imports::SourceRange::from))
}

fn encode_references_for_ranges<'t>(
    refs: impl IntoIterator<Item = imports::SourceRange<'t>>,
) -> JsonValue {
    let mut location = JsonValue::new_array();

    let mut seen = HashSet::new();
    for src in refs {
        if !seen.insert((src.uri, src.start, src.end)) {
            continue;
        }
        let _ = location.push(encode_source_location(&src));
    }

    if location.is_empty() {
        return encode_no_references();
    }

    let data = object! {
        "result": location,
    };

    data
}

fn encode_references(content: JsonValue) -> JsonValue {
    let incl_decl = content["params"]["context"]["includeDeclaration"].as_bool().unwrap_or(true);

    let (uri, line_nr, char_nr) = unpack_text_document_info(content);

    let Some(text_doc) = DOCUMENTS_STATE.get(&uri) else {
        return encode_no_references();
    };

    let char_nr = from_utf16_position(&text_doc.text, line_nr, char_nr);

    let (text, loc, main_node, _line_str) =
        get_document_state!(text_doc, line_nr, char_nr, encode_no_references(), REFER);

    let src = imports::SourceNode { uri: &uri, text, node: main_node };
    if matches!(loc, parser::SyntaxLocation::SourceFile | parser::SyntaxLocation::CDefinition)
        && let Some(define) = parser::is_location_c_define_name(&main_node, text, line_nr, char_nr)
    {
        let graphs = imports::collect_import_graphs(&uri, &text_doc, None, true);
        let refs = imports::find_c_define_references(
            &src,
            define.name,
            Some(&define.name_range),
            &graphs,
            incl_decl,
        );
        return encode_references_for_ranges(refs);
    }

    let map_var = parser::is_location_map_variable(text, &main_node, line_nr, char_nr);
    if let Some(var) = map_var
        && main_node.kind() != "macro_definition"
    {
        let graphs = imports::collect_import_graphs(&uri, &text_doc, None, true);
        let src = imports::SourceNode { node: var, ..src };
        let refs = imports::find_global_map_references(&src, &graphs, incl_decl);
        return encode_references_for_nodes(refs);
    }

    let refs = if let Some(var) = map_var {
        parser::find_map_variable_references(text, &main_node, &var, incl_decl)
    } else if let Some(var) = parser::is_location_scratch_variable(&main_node, line_nr, char_nr) {
        parser::find_scratch_variable_references(text, &main_node, &var, incl_decl)
    } else if let Some(param) =
        parser::is_location_macro_expression_parameter(text, &main_node, line_nr, char_nr)
    {
        parser::find_macro_expression_parameter_references(text, &main_node, &param, incl_decl)
    } else {
        None
    };
    if let Some(refs) = refs {
        return encode_references_for_nodes(
            refs.into_iter().map(|node| imports::SourceNode { node, ..src }).collect(),
        );
    }

    let macro_node = if main_node.kind() == "macro_definition" {
        parser::is_location_macro_name(&main_node, line_nr, char_nr)
    } else {
        None
    }
    .or_else(|| parser::is_location_macro_use(text, &main_node, line_nr, char_nr));

    if let Some(node) =
        macro_node.or_else(|| parser::is_location_c_define_use(text, &main_node, line_nr, char_nr))
    {
        let name = node.utf8_text(text.as_bytes()).unwrap_or_default();
        log_dbg!(REFER, "References for identifier: {}", name);
        let graphs = imports::collect_import_graphs(&uri, &text_doc, None, true);
        let src = imports::SourceNode { node, ..src };
        let refs = if macro_node.is_some() {
            imports::find_macro_references(&src, &graphs, incl_decl)
        } else {
            Vec::new()
        };
        if parser::is_c_define_use(&node, text) {
            let define_refs =
                imports::find_c_define_references(&src, name, None, &graphs, incl_decl);
            return encode_references_for_ranges(
                refs.into_iter().map(imports::SourceRange::from).chain(define_refs),
            );
        }
        return encode_references_for_nodes(refs);
    }

    encode_no_references()
}

// TODO implement correct codeAction and enable codeActionProvider
// fn encode_code_action(content: JsonValue) -> JsonValue {
//     log_err!("Received codeAction with data {}", content);
//     let uri = &content["params"]["textDocument"]["uri"].to_string();
//
//     let range = &content["params"]["range"];
//     let start = &range["start"];
//     let end = &range["end"];
//
//     let (start_line, _start_char) = (
//         start["line"].as_u64().unrap_or_default(),
//         start["character"].as_u64().unrap_or_default(),
//     );
//
//     let (end_line, _end_char) = (
//         end["line"].as_u64().unrap_or_default(),
//         end["character"].as_u64().unrap_or_default(),
//     );
//
//     let text_edit = object! {
//         "range": {
//             "start": { "line": start_line, "character": 0,},
//             "end": { "line": end_line, "character": 0, }
//         },
//
//          "newText": format!("{}: ", start_line),
//     };
//
//     let code_action = object! {
//         "title": "Add line number at the beginning\r\n",
//         "edit": {
//             "changes": {
//                 [uri]: [text_edit],
//             },
//         }
//     };
//
//     let data = object! {
//         "result": [code_action],
//     };
//
//     data
// }

fn parser_diagnostic_message(text: &str, node: &tree_sitter::Node) -> String {
    if node.is_missing() {
        return if node.is_named() {
            format!("PARSE ERROR: Expected {}", node.kind().replace('_', " "))
        } else {
            format!("PARSE ERROR: Expected '{}'", node.kind())
        };
    }

    // Keep excerpts on one line and bound their size by characters, including Unicode input.
    let mut chars = node
        .utf8_text(text.as_bytes())
        .unwrap_or_default()
        .split_whitespace()
        .flat_map(|word| std::iter::once(' ').chain(word.chars()))
        .skip(1);
    let mut excerpt: String = chars.by_ref().take(60).collect();
    if chars.next().is_some() {
        excerpt.push_str("...");
    }

    if excerpt.is_empty() {
        "PARSE ERROR: Syntax error".to_string()
    } else {
        format!("PARSE ERROR: Syntax error near '{}'", excerpt.escape_debug())
    }
}

fn do_parser_diagnostics(text: &str, root_node: &tree_sitter::Node) -> JsonValue {
    let error_nodes = parser::find_errors(text, root_node);

    let mut diagnostics = JsonValue::new_array();
    for node in error_nodes {
        let start = to_utf16_position(text, node.start_position());
        let end = to_utf16_position(text, node.end_position());

        let line_nr = start.row;
        let char_nr = start.column;

        let end_line_nr = end.row;
        let end_char_nr = end.column;

        let diag = object! {
            "range": {
                "start": { "line": line_nr, "character": char_nr },
                "end": { "line": end_line_nr, "character": end_char_nr },
            },
            "severity": 1,
            "source": "parser",
            "message": parser_diagnostic_message(text, &node),
        };

        let _ = diagnostics.push(diag);
    }
    diagnostics
}

// Parse single line errors:
// stdin:6:60-69: ERROR: str() expects an integer or a pointer type as first argument (struct _tracepoint_syscalls_sys_exit_bpf provided)
fn bpftrace_diag_single_line_error(
    text: &str,
    line_nr: usize,
    tokens: &[&str],
) -> Option<JsonValue> {
    if tokens.len() < 4 {
        return None;
    }

    let line_nr = line_nr.saturating_sub(1);
    let chars: Vec<&str> = tokens[2].split("-").collect();

    let start_char_nr = chars.first()?.parse::<usize>().ok()?.saturating_sub(1);
    let end_char_nr = chars.get(1)?.parse::<usize>().ok()?.saturating_sub(1);

    let start = to_utf16_position(text, tree_sitter::Point::new(line_nr, start_char_nr));
    let end = to_utf16_position(text, tree_sitter::Point::new(line_nr, end_char_nr));

    let to_severity = |e: &str| -> u32 {
        match e.trim() {
            "ERROR" => 1,
            _ => 2,
        }
    };

    let tail = if tokens.len() > 4 { tokens[4..].join(":") } else { "".to_string() };

    let diag = object! {
        "range": { "start": { "line": start.row, "character": start.column}, "end": {"line": end.row, "character": end.column, }, },
        "severity": to_severity(tokens[3]),
        // "source": "bpftrace -d",
        "message": format!("{}:{}", tokens[3], tail),
    };

    Some(diag)
}

// Parse errors with lines range like this:
// stdin:2-4: ERROR: Invalid probe type: kkprobe
fn bpftrace_diag_multi_line_error(tokens: &[&str]) -> Option<JsonValue> {
    if tokens.len() < 3 {
        return None;
    }

    let start_and_end: Vec<&str> = tokens[1].split("-").collect();

    let line_nr = start_and_end.first()?.parse::<usize>().ok()?.saturating_sub(1);
    let end_line_nr = start_and_end.get(1)?.parse::<usize>().ok()?.saturating_sub(1);

    let to_severity = |e: &str| -> u32 {
        match e.trim() {
            "ERROR" => 1,
            _ => 2,
        }
    };

    let tail = if tokens.len() > 3 { tokens[3..].join(":") } else { "".to_string() };

    let diag = object! {
        "range": { "start": { "line": line_nr, "character": 0}, "end": {"line": end_line_nr, "character": 0, }, },
        "severity": to_severity(tokens[2]),
        // "source": "bpftrace -d",
        "message": format!("{}:{}", tokens[2], tail),
    };

    Some(diag)
}

// Parse definitions errors:
// definitions.h:10:18: error: expected ';' at end of declaration list
fn bpftrace_diag_definitions_error(tokens: &[&str]) -> Option<JsonValue> {
    if tokens.len() < 3 {
        return None;
    }

    let mut line_nr = tokens[1].parse::<usize>().ok()?;
    if line_nr > 1 {
        line_nr -= 1;
    }

    let end_char_nr = tokens[2].parse::<usize>().ok()?;
    let start_char_nr = if end_char_nr > 0 { end_char_nr - 1 } else { end_char_nr };

    let msg = if tokens.len() > 4 { tokens[4..].join(":") } else { "".to_string() };

    let diag = object! {
        "range": { "start": { "line": line_nr, "character": start_char_nr}, "end": {"line": line_nr, "character": end_char_nr, }, },
        "severity": 1,
        // "source": "bpftrace -d",
        "message": format!("ERROR:{}", msg),
    };

    Some(diag)
}

fn do_bpftrace_diagnostics(text: &str) -> JsonValue {
    let Ok(output) = cmd_mod::bpftrace_dry_run_command(text) else {
        return JsonValue::new_array();
    };
    let Ok(stderr) = String::from_utf8(output.stderr) else {
        return JsonValue::new_array();
    };

    parse_bpftrace_diagnostics(text, &stderr)
}

fn parse_bpftrace_diagnostics(text: &str, stderr: &str) -> JsonValue {
    let mut diagnostics = JsonValue::new_array();

    log_vdbg!(DIAGN, "Parsing bpftrace dry-run lines:");

    for line in stderr.lines() {
        let tokens: Vec<&str> = line.split(":").collect();
        log_vdbg!(DIAGN, "{}", line);

        if tokens.len() < 3 {
            continue;
        }

        let diag_res = if tokens[0] == "stdin" {
            let stdin_diag_err = if let Ok(line_nr) = tokens[1].parse::<usize>() {
                bpftrace_diag_single_line_error(text, line_nr, &tokens)
            } else {
                bpftrace_diag_multi_line_error(&tokens)
            };
            stdin_diag_err
        } else if tokens[0] == "definitions.h" {
            bpftrace_diag_definitions_error(&tokens)
        } else {
            continue;
        };

        if let Some(diag) = diag_res {
            let _ = diagnostics.push(diag);
        }
    }

    diagnostics
}

fn send_diag_command(uri: String, version: u64, diag_tx: &mpsc::Sender<DiagnosticsCommand>) {
    let start_time = Instant::now();

    log_dbg!(DIAGN, "Send diagnostics command for uri {} version {}", uri, version,);

    let diag_req = DiagnosticsRequest { uri, version, start_time };

    let _ = diag_tx.send(DiagnosticsCommand::DiagRequest(diag_req));
}

fn do_diagnostics(uri: String, diag_tx: &mpsc::Sender<DiagnosticsCommand>) -> Option<JsonValue> {
    let Some(text_doc) = DOCUMENTS_STATE.get(&uri) else {
        log_dbg!(DIAGN, "No text document for {}", uri);
        return None;
    };

    if text_doc.text.trim().is_empty() {
        log_dbg!(DIAGN, "No diagnostics for empty text {}", text_doc.text);
        return None;
    }

    let version = text_doc.version;

    // If there are parser errors publish those
    if let Some(tree) = &text_doc.syntax_tree
        && cfg!(feature = "parser_diagnostics")
        && tree.root_node().has_error()
    {
        let diagnostics = do_parser_diagnostics(&text_doc.text, &tree.root_node());
        let diag_results = DiagnosticsResutls { uri, version, diagnostics };

        return publish_diagnostics(diag_results);
    }

    // Otherwise send command to diffrent thread to do bpftrace --dry-run for diagnostics
    send_diag_command(uri, version, diag_tx);
    None
}

fn send_diag_exit(diag_tx: &mpsc::Sender<DiagnosticsCommand>) {
    let _ = diag_tx.send(DiagnosticsCommand::Exit);
}

fn publish_diagnostics(diag_results: DiagnosticsResutls) -> Option<JsonValue> {
    let uri = &diag_results.uri;
    log_dbg!(DIAGN, "Got diagnostics results for uri: {} version {}", uri, diag_results.version);

    let text_doc = DOCUMENTS_STATE.get(uri)?;

    if !text_doc.is_open {
        return None;
    }

    if text_doc.version != diag_results.version {
        log_dbg!(
            DIAGN,
            "Text document versions do not match: {} vs {}",
            text_doc.version,
            diag_results.version
        );
        return None;
    }

    log_vdbg!(DIAGN, "Text: \n{}\n", &text_doc.text);

    let params = object! {
        "uri": uri.to_string(),
        "version": text_doc.version,
        "diagnostics": diag_results.diagnostics,
    };

    let data = object! {
        "jsonrpc": JSON_RPC_VERSION,
        "method": "textDocument/publishDiagnostics",
        "params": params,
    };

    Some(data)
}

fn encode_message(id: LspRequestId, method: &str, content: JsonValue) -> JsonValue {
    let mut data = match method {
        "initialize" => encode_initalize_result(&content),
        "shutdown" => encode_shutdown(),
        "textDocument/hover" => hover::encode_hover(content),
        "textDocument/definition" => encode_definition(content),
        "textDocument/references" => encode_references(content),
        // "textDocument/codeAction" => encode_code_action(content),
        "textDocument/completion" => completion::encode_completion(content),
        "textDocument/formatting" => formatting::encode_formatting(content),
        "completionItem/resolve" => completion::encode_completion_resolve(content),
        unhandled_method => {
            log_dbg!(PROTO, "No handler for method: {}", unhandled_method);
            object! {
                "error": {
                    "code": -32601,
                    "message": format!("Method not found: {}", unhandled_method),
                }
            }
        }
    };

    data["jsonrpc"] = JSON_RPC_VERSION.into();
    data["id"] = json_id(id);

    data
}

fn encode_parse_error() -> JsonValue {
    object! {
        "jsonrpc": JSON_RPC_VERSION,
        "id": JsonValue::Null,
        "error": {
            "code": -32700,
            "message": "Parse error",
        }
    }
}

fn encode_invalid_request(id: LspRequestId) -> JsonValue {
    object! {
        "jsonrpc": JSON_RPC_VERSION,
        "id": json_id(id),
        "error": {
            "code": -32600,
            "message": "Server has shut down",
        }
    }
}

fn decode_message(content: JsonValue) -> (LspMessageType, String, JsonValue) {
    let method = &content["method"];
    //let client_info = &content["params"]["clientInfo"];
    //log_dbg!(PROTO, "client Info {}", client_info);

    let msg_type;
    let is_response = content.has_key("result") || content.has_key("error");

    if let Some(id) = content["id"].as_i32() {
        if is_response {
            msg_type = LspMessageType::Response;
        } else {
            msg_type = LspMessageType::Request(LspRequestId::IdInteger(id));
        }
    } else if let Some(id) = content["id"].as_str() {
        if is_response {
            msg_type = LspMessageType::Response;
        } else {
            msg_type = LspMessageType::Request(LspRequestId::IdString(id.to_string()));
        }
    } else {
        msg_type = LspMessageType::Notification;
    }

    log_dbg!(PROTO, "Received {} {:?}", method, msg_type);

    (msg_type, method.to_string(), content)
}

fn recv_message() -> Result<String, RecvMessageError> {
    log_vdbg!(PROTO, "Waiting for the next message");
    let mut line1 = String::new();
    io::stdin().read_line(&mut line1)?;

    let mut opt_line2 = String::new();
    io::stdin().read_line(&mut opt_line2)?;

    // Find Content-Length... line, there can be optional Conent-Type... line as first or second line
    if !opt_line2.trim().is_empty() {
        // Skip empty line
        let mut empty_line = String::new();
        io::stdin().read_line(&mut empty_line)?;
    }

    let header = if line1.starts_with("Content-Length: ") {
        line1
    } else if opt_line2.starts_with("Content-Length: ") {
        opt_line2
    } else {
        log_err!("Content-Lenght not found");
        return Err(io::Error::from(io::ErrorKind::InvalidData).into());
    };

    let start_idx = "Content-Length: ".len();
    let parse_result = header[start_idx..].trim().parse::<usize>();
    let len = match parse_result {
        Ok(val) => val,
        Err(_) => {
            log_err!("Failed to parse length");
            return Err(io::Error::from(io::ErrorKind::InvalidData).into());
        }
    };

    // TODO
    // if len > 64*1024*1024 {
    //    return Err()
    // }

    let mut buf: Vec<u8> = vec![0; len];
    let mut n_read = 0;
    let mut idx = 0;

    while n_read < len {
        match io::stdin().read(&mut buf[idx..]) {
            Ok(n) => {
                log_dbg!(PROTO, "Read n bytes {} buf.len() {}", n, buf.len());

                if n == 0 {
                    log_err!("Truncated data, got only {} of {}", n_read, len);
                    return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
                }

                n_read += n;
                idx = n_read;
            }
            Err(e) => {
                log_err!("Read error {}", e);
                return Err(e.into());
            }
        }
    }

    match String::from_utf8(buf) {
        Ok(s) => {
            log_vdbg!(PROTO, "Read message: '{}'", s);
            Ok(s)
        }
        Err(e) => {
            log_err!("Failed to convert message body to UTF-8: {}", e);
            Err(RecvMessageError::InvalidUtf8)
        }
    }
}

fn send_out_message(
    output_tx: &mpsc::Sender<OutputCommand>,
    content: JsonValue,
    start_time: Instant,
) {
    let msg = LspServerMessage { content, start_time };
    if let Err(err) = output_tx.send(OutputCommand::SendToClient(msg)) {
        log_err!("Output channel send error {}", err);
    }
}

fn thread_output(output_rx: mpsc::Receiver<OutputCommand>) {
    let mut stdout = io::stdout().lock();
    while let Ok(command) = output_rx.recv() {
        let lsp_server_message = match command {
            OutputCommand::SendToClient(msg) => msg,
            OutputCommand::Exit => break,
        };

        let body = lsp_server_message.content.dump();
        let msg = format!("Content-Length: {}\r\n\r\n{}\r\n", body.len() + 2, body);

        let result = stdout.write_all(msg.as_bytes()).and_then(|()| stdout.flush());

        let time_diff = lsp_server_message.start_time.elapsed();
        log_dbg!(PROTO, "Processing time {:?}", time_diff);

        match result {
            Ok(()) => log_dbg!(PROTO, "Send all {} bytes", msg.len()),
            Err(err) => log_err!("Failed to write to stdout with error {}", err),
        }
    }
}

fn thread_input(mpsc_tx: mpsc::Sender<MpscMessage>, output_tx: mpsc::Sender<OutputCommand>) {
    loop {
        let msg = match recv_message() {
            Ok(ok_msg) => ok_msg,
            Err(RecvMessageError::InvalidUtf8) => {
                log_err!("Invalid UTF-8 in complete message body");
                send_out_message(&output_tx, encode_parse_error(), Instant::now());
                continue;
            }
            Err(RecvMessageError::Io(e)) => {
                log_err!("Read error {}", e);
                let res = mpsc_tx.send(MpscMessage::InputError);
                if let Err(err) = res {
                    log_err!("MPSC send error {}", err);
                }
                break;
            }
        };

        let start_time = Instant::now();

        let msg_content = match json::parse(&msg) {
            Ok(content) => content,
            Err(err) => {
                log_err!("JSON parse error: {}", err);
                send_out_message(&output_tx, encode_parse_error(), start_time);
                continue;
            }
        };

        let (msg_type, method, content) = decode_message(msg_content);

        let do_exit = match &msg_type {
            LspMessageType::Notification => method == "exit",
            _ => false,
        };

        let lsp_client_msg = LspClientMessage { msg_type, method, content, start_time };

        let res = mpsc_tx.send(MpscMessage::ClientMessage(lsp_client_msg));
        if let Err(err) = res {
            log_err!("MPSC send error {}", err);
            break;
        }

        if do_exit {
            log_dbg!(PROTO, "Received exit notification, stopping input thread");
            break;
        }
    }
}

fn thread_diagnostics(
    output_tx: mpsc::Sender<OutputCommand>,
    diag_rx: mpsc::Receiver<DiagnosticsCommand>,
) {
    loop {
        match diag_rx.recv() {
            Ok(diag_msg) => match diag_msg {
                DiagnosticsCommand::DiagRequest(diag_req) => {
                    let uri = diag_req.uri;
                    let version = diag_req.version;

                    // Skip diagnostics if file is edited
                    // TODO: check if 300ms is more or less good heuristics
                    thread::sleep(Duration::from_millis(300));

                    // didClose can remove the document while diagnostics are pending.
                    let Some(text_doc) = DOCUMENTS_STATE.get(&uri).filter(|doc| doc.is_open) else {
                        log_dbg!(DIAGN, "Skip diagnostics for closed document {uri}");
                        continue;
                    };

                    if text_doc.version != diag_req.version {
                        log_dbg!(
                            DIAGN,
                            "Skip diagnostics for old version {}, version is {}",
                            diag_req.version,
                            text_doc.version
                        );
                        continue;
                    }

                    let diagnostics = do_bpftrace_diagnostics(&text_doc.text);

                    let diag_results = DiagnosticsResutls { uri, version, diagnostics };
                    if let Some(message) = publish_diagnostics(diag_results) {
                        log_dbg!(DIAGN, "Send diagnostics: {}", message);
                        send_out_message(&output_tx, message, diag_req.start_time);
                    }
                }
                DiagnosticsCommand::Exit => {
                    log_dbg!(DIAGN, "Exit diagnostics thread");
                    break;
                }
            },
            Err(e) => {
                log_err!("Diagnostics MPSC error {}", e);
                break;
            }
        }
    }
}

xflags::xflags! {
    cmd args {
        optional --log-file path: String
        optional --cmd command: String
    }
}

fn main() {
    let args = Args::from_env_or_exit();

    if let Err(e) = log_mod::create_logger(args.log_file) {
        eprintln!("Failed to create logger, error {e}");
    }

    log_dbg!(PROTO, "{} {} start", PKG_NAME, PKG_VERSION);

    let start = Instant::now();

    let (mpsc_tx, mpsc_rx) = mpsc::channel::<MpscMessage>();

    let (output_tx, output_rx) = mpsc::channel::<OutputCommand>();
    let input_output_tx = output_tx.clone();

    let output_handle = thread::spawn(move || thread_output(output_rx));
    let input_handle = thread::spawn(move || thread_input(mpsc_tx, input_output_tx));
    thread::spawn(parser::init);

    let (diag_tx, diag_rx) = mpsc::channel::<DiagnosticsCommand>();
    let mut diag_handle = None;

    match cmd_mod::init_bpftrace(args.cmd) {
        Ok(_) => {
            let perms_handle = thread::spawn(|| {
                if let Err(e) = cmd_mod::setup_bpftrace_root_permissions() {
                    WARNINGS_TO_CLIENT.push(WarningType::NoRoot, e);
                }
            });

            thread::spawn(probes::init_available_traces);

            let diag_output_tx = output_tx.clone();
            diag_handle = Some(thread::spawn(move || thread_diagnostics(diag_output_tx, diag_rx)));

            thread::spawn(move || {
                let _ = perms_handle.join();

                thread::spawn(args::init_rawtracepoints_args);
                args::init_tracepoints_args();
            });
        }
        Err(e) => WARNINGS_TO_CLIENT.push(WarningType::NoBpftrace, e),
    }

    log_dbg!(PROTO, "{} {} initalized after {:?}", PKG_NAME, PKG_VERSION, start.elapsed());

    let mut initialized = false;
    let mut after_shutdown = false;

    loop {
        let lsp_client_msg = match mpsc_rx.recv() {
            Ok(mpsc_msg) => match mpsc_msg {
                MpscMessage::ClientMessage(client_msg) => client_msg,
                MpscMessage::InputError => {
                    log_err!("Input error, exiting");
                    break;
                }
            },
            Err(err) => {
                log_err!("MPSC RX error {}", err);
                break;
            }
        };

        let LspClientMessage { msg_type, method, content, start_time } = lsp_client_msg;

        match msg_type {
            LspMessageType::Request(id) => {
                let msg = if after_shutdown {
                    encode_invalid_request(id)
                } else {
                    if method == "shutdown" {
                        after_shutdown = true;
                    }
                    encode_message(id, &method, content)
                };
                log_vdbg!(PROTO, "Answer:\n{}", msg);
                send_out_message(&output_tx, msg, start_time);
            }
            LspMessageType::Notification => {
                if after_shutdown {
                    if method == "exit" {
                        break;
                    }
                } else {
                    let notif_action = handle_notification(method, content);
                    match notif_action {
                        NotificationAction::SendDiagnostics(uri) => {
                            if let Some(content) = do_diagnostics(uri, &diag_tx) {
                                log_dbg!(DIAGN, "Send diagnostics: {}", content);
                                send_out_message(&output_tx, content, start_time);
                            }
                        }
                        NotificationAction::Init => {
                            initialized = true;
                        }
                        NotificationAction::Exit => {
                            break;
                        }
                        NotificationAction::None => {}
                    }
                }
            }
            LspMessageType::Response => (),
        }

        if initialized
            && !after_shutdown
            && let Some(mut warn_msgs) = WARNINGS_TO_CLIENT.pop()
        {
            while let Some(msg) = warn_msgs.pop() {
                let content = show_message_notification(2, &msg);
                log_dbg!(PROTO, "Send show message: {}", content);
                // TODO: mark time when warning was created
                send_out_message(&output_tx, content, Instant::now());
            }
        }
    }

    if let Err(err) = input_handle.join() {
        log_err!("Input thread join error: {:?}", err);
    }

    send_diag_exit(&diag_tx);
    if let Some(handle) = diag_handle
        && let Err(err) = handle.join()
    {
        log_err!("Diagnostics thread join error: {:?}", err);
    }

    if let Err(err) = output_tx.send(OutputCommand::Exit) {
        log_err!("Output channel send error {}", err);
    }
    drop(output_tx);
    if let Err(err) = output_handle.join() {
        log_err!("Output thread join error: {:?}", err);
    }
}

#[cfg(test)]
pub mod test_support {
    use json::{JsonValue, object};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::DOCUMENTS_STATE;

    static URI_COUNTER: AtomicUsize = AtomicUsize::new(0);

    pub fn document_content_setup(text: &str, line_nr: usize, char_nr: usize) -> JsonValue {
        let uri =
            format!("file:///completion_test{}.bt", URI_COUNTER.fetch_add(1, Ordering::Relaxed));

        DOCUMENTS_STATE.set(uri.to_string(), text.to_string(), 1);

        object! {
            "params": {
                "textDocument": {
                    "uri": uri,
                },
                "position": {
                    "line": line_nr,
                    "character": char_nr,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    static URI_COUNTER: AtomicUsize = AtomicUsize::new(0);

    #[test]
    fn test_workspace_dirs_from_root_uri() {
        let params = object! { "rootUri": "file:///tmp/bpftrace%20scripts" };

        assert_eq!(workspace_dirs(&params), [PathBuf::from("/tmp/bpftrace scripts")]);
    }

    #[test]
    fn test_workspace_dirs_from_workspace_folders() {
        let params = object! {
            "rootUri": "file:///tmp/root",
            "workspaceFolders": [
                { "uri": "file:///tmp/scripts-a", "name": "a" },
                { "uri": "file:///tmp/scripts-b", "name": "b" },
            ],
        };

        assert_eq!(
            workspace_dirs(&params),
            [PathBuf::from("/tmp/scripts-a"), PathBuf::from("/tmp/scripts-b")]
        );
    }

    #[test]
    fn test_encode_source_location_from_bytes() {
        let text = r#"
#define VALUE "é"
"#;
        let tree = parser::parse(text).unwrap();
        let src = imports::SourceNode { uri: "file:///test.bt", text, node: tree.root_node() };
        let defs = parser::find_source_file_c_defines(&src.node, text);
        let range = imports::SourceRange::from_bytes(src, &defs[0].range);
        let loc = encode_source_location(&range);

        assert_eq!(loc["uri"], src.uri);
        assert_eq!(loc["range"]["start"]["line"], 1);
        assert_eq!(loc["range"]["start"]["character"], 0);
        assert_eq!(loc["range"]["end"]["line"], 1);
        assert_eq!(loc["range"]["end"]["character"], 17);
    }

    fn document_content_setup(text: &str, line_nr: usize, char_nr: usize) -> JsonValue {
        let uri = format!("file:///main_test{}.bt", URI_COUNTER.fetch_add(1, Ordering::Relaxed));

        DOCUMENTS_STATE.set(uri.to_string(), text.to_string(), 1);

        object! {
            "params": {
                "textDocument": {
                    "uri": uri,
                },
                "position": {
                    "line": line_nr,
                    "character": char_nr,
                }
            }
        }
    }

    #[test]
    fn test_parser_diagnostic_describes_missing_token() {
        let text = r#"BEGIN {
  @x = 1;
"#;
        let content = document_content_setup(text, 0, 0);
        let uri = content["params"]["textDocument"]["uri"].as_str().unwrap();
        let document = DOCUMENTS_STATE.get(uri).unwrap();
        let tree = document.syntax_tree.as_ref().unwrap();
        let diagnostics = do_parser_diagnostics(text, &tree.root_node());

        assert!(diagnostics.members().any(|diagnostic| {
            diagnostic["message"].as_str().unwrap().contains("PARSE ERROR: Expected '}'")
        }));
    }

    #[test]
    fn test_parser_diagnostic_includes_invalid_input() {
        let text = r#"BEGIN {
  🐝
}"#;
        let content = document_content_setup(text, 0, 0);
        let uri = content["params"]["textDocument"]["uri"].as_str().unwrap();
        let document = DOCUMENTS_STATE.get(uri).unwrap();
        let tree = document.syntax_tree.as_ref().unwrap();
        let diagnostics = do_parser_diagnostics(text, &tree.root_node());

        assert!(diagnostics.members().any(|diagnostic| {
            let message = diagnostic["message"].as_str().unwrap();
            message.contains("PARSE ERROR: Syntax error near") && message.contains('🐝')
        }));
    }

    #[test]
    fn test_decode_message() {
        let msg = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"capabilities":{"general":{"positionEncodings":["utf-16"]}}}}"#;

        let (msg_type, method, _content) = decode_message(json::parse(msg).unwrap());
        assert!(matches!(msg_type, LspMessageType::Request(LspRequestId::IdInteger(1))));

        assert!(method == "initialize");
    }

    #[test]
    fn test_decode_null_result_response() {
        for msg in [
            r#"{"jsonrpc":"2.0","id":-1,"result":null}"#,
            r#"{"jsonrpc":"2.0","id":"req-1","result":null}"#,
        ] {
            let (msg_type, _, _) = decode_message(json::parse(msg).unwrap());
            assert!(matches!(msg_type, LspMessageType::Response));
        }
    }

    #[test]
    fn test_unknown_method_returns_method_not_found_error() {
        let resp = encode_message(
            LspRequestId::IdString("request-1".to_string()),
            "unknown/method",
            JsonValue::Null,
        );

        assert_eq!(resp["jsonrpc"].as_str(), Some(JSON_RPC_VERSION));
        assert_eq!(resp["id"].as_str(), Some("request-1"));
        assert_eq!(resp["error"]["code"].as_i32(), Some(-32601));
        assert_eq!(resp["error"]["message"].as_str(), Some("Method not found: unknown/method"));
    }

    #[test]
    fn test_bpftrace_diagnostic_on_first_line() {
        let text = "BEGIN { @x = ; }";
        let stderr = "stdin:1:14-15: ERROR: syntax error, unexpected ;";
        let diagnostics = parse_bpftrace_diagnostics(text, stderr);

        assert_eq!(diagnostics.len(), 1);
        assert_eq!(
            diagnostics[0]["range"],
            object! {
                "start": { "line": 0, "character": 13 },
                "end": { "line": 0, "character": 14 },
            }
        );
    }

    #[test]
    fn test_bpftrace_diagnostic_rejects_truncated_output() {
        for stderr in [
            "",
            "stdin",
            "stdin:1",
            "stdin:1:1-2",
            "stdin:2-4",
            "definitions.h",
            "definitions.h:10",
        ] {
            assert!(
                parse_bpftrace_diagnostics("x", stderr).is_empty(),
                "accepted truncated stderr {stderr:?}"
            );
        }
    }

    #[test]
    fn test_bpftrace_diagnostic_rejects_invalid_column_ranges() {
        for stderr in [
            "stdin:1:: ERROR: invalid expression",
            "stdin:1:14: ERROR: invalid expression",
            "stdin:1:-15: ERROR: invalid expression",
            "stdin:1:14-: ERROR: invalid expression",
            "stdin:1:bad-15: ERROR: invalid expression",
            "stdin:1:14-bad: ERROR: invalid expression",
            "stdin:1:999999999999999999999999999999-15: ERROR: invalid expression",
            "stdin:1:14-999999999999999999999999999999: ERROR: invalid expression",
        ] {
            assert!(
                parse_bpftrace_diagnostics("BEGIN { @x = ; }", stderr).is_empty(),
                "accepted invalid column range in {stderr:?}"
            );
        }
    }

    #[test]
    fn test_bpftrace_diagnostic_rejects_invalid_line_ranges() {
        for stderr in [
            "stdin:: ERROR: Invalid probe type",
            "stdin:2: ERROR: Invalid probe type",
            "stdin:-4: ERROR: Invalid probe type",
            "stdin:2-: ERROR: Invalid probe type",
            "stdin:bad-4: ERROR: Invalid probe type",
            "stdin:2-bad: ERROR: Invalid probe type",
            "stdin:999999999999999999999999999999-4: ERROR: Invalid probe type",
            "stdin:2-999999999999999999999999999999: ERROR: Invalid probe type",
        ] {
            assert!(
                parse_bpftrace_diagnostics("", stderr).is_empty(),
                "accepted invalid line range in {stderr:?}"
            );
        }
    }

    #[test]
    fn test_bpftrace_diagnostic_multiline_ranges() {
        for (stderr, start_line, end_line) in [
            ("stdin:2-4: ERROR: Invalid probe type: kkprobe", 1, 3),
            ("stdin:1-4: ERROR: Invalid probe type: kkprobe", 0, 3),
            ("stdin:1-1: ERROR: Invalid probe type: kkprobe", 0, 0),
        ] {
            let diagnostics = parse_bpftrace_diagnostics("", stderr);

            assert_eq!(diagnostics.len(), 1);
            assert_eq!(
                diagnostics[0],
                object! {
                    "range": {
                        "start": { "line": start_line, "character": 0 },
                        "end": { "line": end_line, "character": 0 },
                    },
                    "severity": 1,
                    "message": " ERROR: Invalid probe type: kkprobe",
                },
                "incorrect diagnostic for {stderr:?}"
            );
        }
    }

    #[test]
    fn test_bpftrace_diagnostic_rejects_invalid_definition_coordinates() {
        for stderr in [
            "definitions.h::18: error: invalid declaration",
            "definitions.h:bad:18: error: invalid declaration",
            "definitions.h:-1:18: error: invalid declaration",
            "definitions.h:999999999999999999999999999999:18: error: invalid declaration",
            "definitions.h:10:: error: invalid declaration",
            "definitions.h:10:bad: error: invalid declaration",
            "definitions.h:10:-1: error: invalid declaration",
            "definitions.h:10:999999999999999999999999999999: error: invalid declaration",
        ] {
            assert!(
                parse_bpftrace_diagnostics("", stderr).is_empty(),
                "accepted invalid definition coordinates in {stderr:?}"
            );
        }
    }

    #[test]
    fn test_bpftrace_diagnostic_warnings() {
        for (stderr, message) in [
            (
                "stdin:1:1-6: WARNING: deprecated syntax: example",
                " WARNING: deprecated syntax: example",
            ),
            (
                "stdin:1-2: WARNING: deprecated syntax: example",
                " WARNING: deprecated syntax: example",
            ),
        ] {
            let diagnostics = parse_bpftrace_diagnostics("BEGIN {}\nEND {}", stderr);

            assert_eq!(diagnostics.len(), 1);
            assert_eq!(diagnostics[0]["severity"], 2);
            assert_eq!(diagnostics[0]["message"], message);
        }
    }

    #[test]
    fn test_goto_macro_definition() {
        let text = r#"
macro print1(x) {
  print(x);
}
macro print2(x, y) {
  print1(x + y)
}
"#;
        let json_content = document_content_setup(text, 5, 4);

        let result = encode_definition(json_content);
        let start = &result["result"]["range"]["start"];
        assert_eq!(start["line"], 1);
        assert_eq!(start["character"], 0);

        let end = &result["result"]["range"]["end"];
        assert_eq!(end["line"], 3);
        assert_eq!(end["character"], 1);
    }

    #[test]
    fn test_goto_bare_macro_overload() {
        let text = r#"
macro foo(x) { x }
macro foo() { 1 }

begin {
  print(foo);
}
"#;
        let result = encode_definition(document_content_setup(text, 5, 8));

        assert_eq!(result["result"]["range"]["start"]["line"], 2);
    }

    #[test]
    fn test_goto_macro_expression_parameter() {
        let text = r#"
macro ident() { 1 }
macro uuu(@map, ident, $x) {
  ident
}
"#;
        let result = encode_definition(document_content_setup(text, 3, 3));
        let start = &result["result"]["range"]["start"];

        assert_eq!(start["line"], 2);
        assert_eq!(start["character"], 16);
    }

    #[test]
    fn test_goto_bare_macro_without_zero_argument_definition() {
        let text = r#"
macro foo(x) { x }

begin {
  print(foo);
}
"#;
        let result = encode_definition(document_content_setup(text, 4, 8));

        assert!(result["result"].is_null());
    }

    #[test]
    fn test_goto_single_macro_with_mismatched_argument() {
        let text = r#"
macro foo(@x) {
  @x
}

begin {
  foo($x);
}
"#;
        let result = encode_definition(document_content_setup(text, 6, 3));

        assert_eq!(result["result"]["range"]["start"]["line"], 1);
        assert_eq!(result["result"]["range"]["start"]["character"], 0);
    }

    #[test]
    fn test_goto_macro_scratch_overload() {
        let text = r#"
macro foo(@x) {
  @x
}

macro foo($x) {
  $x
}

begin {
  foo((/* variable */ $x));
}
"#;
        let result = encode_definition(document_content_setup(text, 10, 3));

        assert_eq!(result["result"]["range"]["start"]["line"], 5);
        assert_eq!(result["result"]["range"]["start"]["character"], 0);
    }

    #[test]
    fn test_goto_macro_overload_by_argument_count() {
        let text = r#"
macro foo(x) {
  x
}

macro foo() {
  1
}

begin {
  foo();
}
"#;
        let result = encode_definition(document_content_setup(text, 10, 3));

        assert_eq!(result["result"]["range"]["start"]["line"], 5);
        assert_eq!(result["result"]["range"]["start"]["character"], 0);
    }

    #[test]
    fn test_goto_macro_without_matching_overload() {
        let text = r#"
macro foo($x) {
  $x
}

macro foo(@x) {
  @x
}

begin {
  foo(1);
}
"#;
        let result = encode_definition(document_content_setup(text, 10, 3));

        assert!(result["result"].is_null());
    }

    #[test]
    fn test_goto_map_inside_index() {
        let text = r#"
begin {
  @outer[0] = 1;
  @inner = 0;
  print(@outer[@inner]);
}
"#;
        let result = encode_definition(document_content_setup(text, 4, 16));

        assert_eq!(result["result"]["range"]["start"]["line"], 3);
        assert_eq!(result["result"]["range"]["start"]["character"], 2);
    }

    #[test]
    fn test_goto_macro_inside_map_index() {
        let text = r#"
macro key() {
  1
}

begin {
  @outer[0] = 1;
  print(@outer[key()]);
}
"#;
        let result = encode_definition(document_content_setup(text, 7, 16));

        assert_eq!(result["result"]["range"]["start"]["line"], 1);
        assert_eq!(result["result"]["range"]["start"]["character"], 0);
    }

    #[test]
    fn test_reference_map_inside_index() {
        let text = r#"
begin {
  @outer[0] = 1;
  @inner = 0;
  print(@outer[@inner]);
}
"#;
        let result = encode_references(document_content_setup(text, 4, 16));

        assert_eq!(result["result"].len(), 2);
        assert_eq!(result["result"][0]["range"]["start"]["line"], 3);
        assert_eq!(result["result"][0]["range"]["start"]["character"], 2);
        assert_eq!(result["result"][1]["range"]["start"]["line"], 4);
        assert_eq!(result["result"][1]["range"]["start"]["character"], 15);
    }

    #[test]
    fn test_reference_macro_inside_map_index() {
        let text = r#"
macro key() {
  1
}

begin {
  @outer[0] = 1;
  print(@outer[key()]);
}
"#;
        let mut content = document_content_setup(text, 7, 16);
        content["params"]["context"] = object! { "includeDeclaration": false };
        let result = encode_references(content);

        assert_eq!(result["result"].len(), 1);
        assert_eq!(result["result"][0]["range"]["start"]["line"], 7);
        assert_eq!(result["result"][0]["range"]["start"]["character"], 15);
    }

    #[test]
    fn test_goto_whitespace_before_map_index() {
        let text = r#"
begin {
  @m[0] = 1;
  print(@m /* map */ [1]);
}
"#;
        let result = encode_definition(document_content_setup(text, 3, 10));

        assert!(result["result"].is_null());
    }

    #[test]
    fn test_goto_scratch_variable_after_nested_assignment() {
        let text = r#"
begin {
  let $value = 1;
  if (pid) {
    $value = 2;
    print($value);
  }
}
"#;
        let result = encode_definition(document_content_setup(text, 5, 10));

        assert_eq!(result["result"]["range"]["start"]["line"], 2);
        assert_eq!(result["result"]["range"]["start"]["character"], 6);
    }

    #[test]
    fn test_goto_scratch_macro_parameter() {
        let text = r#"
macro increment($value) {
  $value++;
}
"#;
        let result = encode_definition(document_content_setup(text, 2, 2));

        assert_eq!(result["result"]["range"]["start"]["line"], 1);
        assert_eq!(result["result"]["range"]["start"]["character"], 16);
    }

    #[test]
    fn test_goto_scratch_loop_variable() {
        let text = r#"
begin {
  for ($i : 1..10) {
    print($i);
  }
}
"#;
        let result = encode_definition(document_content_setup(text, 3, 10));

        assert_eq!(result["result"]["range"]["start"]["line"], 2);
        assert_eq!(result["result"]["range"]["start"]["character"], 7);
    }

    #[test]
    fn test_reference_scratch_variable_in_local_block() {
        let text = r#"
begin {
  if (pid) {
    $value = 1;
    print($value);
  } else {
    $value = 2;
    print($value);
  }
}
end {
  $value = 3;
  print($value);
}
"#;
        let result = encode_references(document_content_setup(text, 4, 10));

        assert_eq!(result["result"].len(), 2);
        assert_eq!(result["result"][0]["range"]["start"]["line"], 3);
        assert_eq!(result["result"][1]["range"]["start"]["line"], 4);
    }

    #[test]
    fn test_reference_scratch_macro_parameter() {
        let text = r#"
macro increment($value) {
  $value++;
}
begin {
  $value = 1;
  increment($value);
}
"#;
        let result = encode_references(document_content_setup(text, 1, 16));

        assert_eq!(result["result"].len(), 2);
        assert_eq!(result["result"][0]["range"]["start"]["line"], 1);
        assert_eq!(result["result"][1]["range"]["start"]["line"], 2);
    }

    #[test]
    fn test_goto_map_variable() {
        let text = r#"
fentry:rt2x00lib:rt2x00lib_config {
  @start[tid] = nsecs();
}

fexit:rt2x00lib:rt2x00lib_config {
  $duration = nsecs() - @start[tid];
  printf("%s took %u\n", probe(), $duration);
  delete(@start, tid);
}
"#;
        let json_content = document_content_setup(text, 8, 12);

        let result = encode_definition(json_content);
        let start = &result["result"]["range"]["start"];
        assert_eq!(start["line"], 2);
        assert_eq!(start["character"], 2);

        let end = &result["result"]["range"]["end"];
        assert_eq!(end["line"], 2);
        assert_eq!(end["character"], 13);
    }

    #[test]
    fn test_goto_map_declaration() {
        let text = r#"
let @hits = hash(1024);

begin {
  print(@hits);
}
"#;
        let result = encode_definition(document_content_setup(text, 4, 9));

        let range = &result["result"]["range"];
        assert_eq!(range["start"]["line"], 1);
        assert_eq!(range["start"]["character"], 4);
        assert_eq!(range["end"]["character"], 9);
    }

    #[test]
    fn test_goto_map_variable_with_space_before_index() {
        let text = r#"
begin {
  @m [1] = 0;
  print(@m[2]);
}"#;
        let json_content = document_content_setup(text, 3, 8);
        let result = encode_definition(json_content);

        let start = &result["result"]["range"]["start"];
        assert_eq!(start["line"], 2);
        assert_eq!(start["character"], 2);
    }

    #[test]
    fn test_goto_map_variable_with_comment_before_index() {
        let text = r#"
begin {
  @m /* ignored [index] */ [1] = 0;
  print(@m[2]);
}"#;
        let json_content = document_content_setup(text, 3, 8);
        let result = encode_definition(json_content);

        let start = &result["result"]["range"]["start"];
        assert_eq!(start["line"], 2);
        assert_eq!(start["character"], 2);
    }

    #[test]
    fn test_goto_anonymous_map_with_comment_before_index() {
        let text = r#"
begin {
  @ /* ignored [index] */ [1] = 0;
  print(@[2]);
}"#;
        let json_content = document_content_setup(text, 3, 8);
        let result = encode_definition(json_content);

        let start = &result["result"]["range"]["start"];
        assert_eq!(start["line"], 2);
        assert_eq!(start["character"], 2);
    }

    #[test]
    fn test_reference_file_scope_map_with_same_named_macro_parameter() {
        let text = r#"
macro bump(@hits) {
  @hits[0] += 1;
}

begin {
  @hits[0] = 10;
  bump(@hits);
  print(@hits[0]);
}
"#;
        let result = encode_references(document_content_setup(text, 8, 9));
        let refs = &result["result"];

        assert_eq!(refs.len(), 3);
        assert_eq!(refs[0]["range"]["start"]["line"], 6);
        assert_eq!(refs[1]["range"]["start"]["line"], 7);
        assert_eq!(refs[2]["range"]["start"]["line"], 8);
    }

    #[test]
    fn test_reference_map_variable_with_spaces_and_comments() {
        let text = r#"
begin {
  @m[1] = 0;
  @m [2] = 1;
  print(@m /* ignored [index] */ [3]);
  print(@m
    [4]);
  @m2[1] = 0;
}"#;
        let json_content = document_content_setup(text, 4, 8);
        let result = encode_references(json_content);

        assert_eq!(result["result"].len(), 4);
        assert_eq!(result["result"][0]["range"]["start"]["line"], 2);
        assert_eq!(result["result"][1]["range"]["start"]["line"], 3);
        assert_eq!(result["result"][2]["range"]["start"]["line"], 4);
        assert_eq!(result["result"][3]["range"]["start"]["line"], 5);
    }

    #[test]
    fn test_reference_macro_definition() {
        let text = r#"
macro foo(x) {
  print(x);
}
macro boo(x, y) {
  foo(x + y);
  foo(x - y);
  foo(x * y);
  foo(x / y);
}
"#;
        let mut content = document_content_setup(text, 1, 7);
        content["params"]["context"] = object! { "includeDeclaration": false };

        let result = encode_references(content);
        assert_eq!(result["result"].len(), 4);

        let start = &result["result"][0]["range"]["start"];
        assert_eq!(start["line"], 5);
        assert_eq!(start["character"], 2);

        let end = &result["result"][0]["range"]["end"];
        assert_eq!(end["line"], 5);
        assert_eq!(end["character"], 5);

        let start = &result["result"][3]["range"]["start"];
        assert_eq!(start["line"], 8);
        assert_eq!(start["character"], 2);

        let end = &result["result"][3]["range"]["end"];
        assert_eq!(end["line"], 8);
        assert_eq!(end["character"], 5);
    }

    #[test]
    fn test_reference_macro_call_inside_macro() {
        let text = r#"
macro foo() { 1 }
macro bar() {
  foo()
}
"#;
        let result = encode_references(document_content_setup(text, 3, 3));
        let refs = &result["result"];

        assert_eq!(refs.len(), 2);
        assert_eq!(refs[0]["range"]["start"]["line"], 1);
        assert_eq!(refs[1]["range"]["start"]["line"], 3);
    }

    #[test]
    fn test_reference_bare_macro_inside_macro() {
        let text = r#"
macro foo() { 1 }
macro bar() {
  foo
}
"#;
        let result = encode_references(document_content_setup(text, 3, 3));
        let refs = &result["result"];

        assert_eq!(refs.len(), 2);
        assert_eq!(refs[0]["range"]["start"]["line"], 1);
        assert_eq!(refs[1]["range"]["start"]["line"], 3);
    }

    #[test]
    fn test_reference_bare_macro_overload() {
        let text = r#"
macro foo(x) { x }
macro foo() { 1 }

begin {
  print(foo);
  print(foo());
  print(foo(2));
}
"#;
        let result = encode_references(document_content_setup(text, 5, 8));
        let refs = &result["result"];

        assert_eq!(refs.len(), 3);
        assert_eq!(refs[0]["range"]["start"]["line"], 2);
        assert_eq!(refs[1]["range"]["start"]["line"], 5);
        assert_eq!(refs[2]["range"]["start"]["line"], 6);
    }

    #[test]
    fn test_reference_macro_excludes_shadowing_parameter() {
        let text = r#"
macro foo() { 1 }
macro identity(foo) { foo }

begin {
  print(foo);
}
"#;
        let mut content = document_content_setup(text, 1, 7);
        content["params"]["context"] = object! { "includeDeclaration": false };
        let result = encode_references(content);
        let refs = &result["result"];

        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0]["range"]["start"]["line"], 5);
    }

    #[test]
    fn test_reference_macro_excludes_namespaced_call() {
        let text = r#"
macro get_prandom_u32() { 1 }

begin {
  print(get_prandom_u32());
  print(helper::get_prandom_u32());
}
"#;
        let mut content = document_content_setup(text, 1, 7);
        content["params"]["context"] = object! { "includeDeclaration": false };
        let result = encode_references(content);
        let refs = &result["result"];

        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0]["range"]["start"]["line"], 4);
    }

    #[test]
    fn test_reference_macro_expression_parameter_excludes_explicit_call() {
        let text = r#"
macro ident() { 1 }
macro uuu(@map, ident, $x) {
  print(ident);
  print(ident());
  print(ident + 1);
}
"#;
        let mut content = document_content_setup(text, 3, 9);
        content["params"]["context"] = object! { "includeDeclaration": false };
        let result = encode_references(content);
        let refs = &result["result"];

        assert_eq!(refs.len(), 2);
        assert_eq!(refs[0]["range"]["start"]["line"], 3);
        assert_eq!(refs[1]["range"]["start"]["line"], 5);
    }

    #[test]
    fn test_reference_macro_excludes_bare_type_operand() {
        let text = r#"
#include <stdint.h>
macro uint32_t() { 1 }

begin {
  print(sizeof(uint32_t));
  print(uint32_t());
}
"#;
        let mut content = document_content_setup(text, 2, 7);
        content["params"]["context"] = object! { "includeDeclaration": false };
        let result = encode_references(content);
        let refs = &result["result"];

        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0]["range"]["start"]["line"], 6);
    }

    #[test]
    fn test_reference_single_macro_with_mismatched_arguments() {
        let text = r#"
macro foo(@x) {
  @x
}

begin {
  foo($value);
  foo(1);
}
"#;
        let mut content = document_content_setup(text, 1, 7);
        content["params"]["context"] = object! { "includeDeclaration": false };
        let result = encode_references(content);

        assert_eq!(result["result"].len(), 2);
        assert_eq!(result["result"][0]["range"]["start"]["line"], 6);
        assert_eq!(result["result"][1]["range"]["start"]["line"], 7);
    }

    #[test]
    fn test_reference_macro_overload_from_definition() {
        let text = r#"
macro foo(@x) {
  @x
}

macro foo($x) {
  $x
}

macro foo(x) {
  x
}

begin {
  foo(@values);
  foo((/* scratch */ $value));
  foo(1);
  foo($value, 1);
}
"#;
        let mut content = document_content_setup(text, 5, 7);
        content["params"]["context"] = object! { "includeDeclaration": false };
        let result = encode_references(content);

        assert_eq!(result["result"].len(), 1);
        assert_eq!(result["result"][0]["range"]["start"]["line"], 15);
        assert_eq!(result["result"][0]["range"]["start"]["character"], 2);
    }

    #[test]
    fn test_reference_macro_overload_from_call() {
        let text = r#"
macro foo(@x) {
  @x
}

macro foo($x) {
  $x
}

begin {
  foo(@values);
  foo($value);
  foo(($other));
}
"#;
        let mut content = document_content_setup(text, 11, 3);
        content["params"]["context"] = object! { "includeDeclaration": true };
        let result = encode_references(content);
        let refs = &result["result"];

        assert_eq!(refs.len(), 3);
        assert_eq!(refs[0]["range"]["start"]["line"], 5);
        assert_eq!(refs[0]["range"]["start"]["character"], 6);
        assert_eq!(refs[0]["range"]["end"]["character"], 9);
        assert_eq!(refs[1]["range"]["start"]["line"], 11);
        assert_eq!(refs[2]["range"]["start"]["line"], 12);
    }

    #[test]
    fn test_reference_macro_overload_by_argument_count() {
        let text = r#"
macro foo(x, y) {
  x + y
}

macro foo(x) {
  x
}

begin {
  foo(1, 2);
  foo(1);
  foo(1, 2, 3);
}
"#;
        let mut content = document_content_setup(text, 1, 7);
        content["params"]["context"] = object! { "includeDeclaration": false };
        let result = encode_references(content);

        assert_eq!(result["result"].len(), 1);
        assert_eq!(result["result"][0]["range"]["start"]["line"], 10);
    }

    #[test]
    fn test_reference_macro_without_matching_overload() {
        let text = r#"
macro foo($x) {
  $x
}

macro foo(@x) {
  @x
}

begin {
  foo(1);
}
"#;
        let result = encode_references(document_content_setup(text, 10, 3));

        assert!(result["result"].is_null());
    }

    #[test]
    fn test_reference_map_variable() {
        let text = r#"
fentry:rt2x00lib:rt2x00lib_config {
  @start[tid] = nsecs();
}

fexit:rt2x00lib:rt2x00lib_config {
  $duration = nsecs() - @start[tid];
  printf("%s took %u\n", probe(), $duration);
  delete(@start, tid);
}
"#;
        let json_content = document_content_setup(text, 8, 12);

        let result = encode_references(json_content);
        assert_eq!(result["result"].len(), 3);

        let start = &result["result"][0]["range"]["start"];
        assert_eq!(start["line"], 2);
        assert_eq!(start["character"], 2);

        let end = &result["result"][0]["range"]["end"];
        assert_eq!(end["line"], 2);
        assert_eq!(end["character"], 13);

        let start = &result["result"][1]["range"]["start"];
        assert_eq!(start["line"], 6);
        assert_eq!(start["character"], 24);

        let end = &result["result"][1]["range"]["end"];
        assert_eq!(end["line"], 6);
        assert_eq!(end["character"], 35);
    }
}
