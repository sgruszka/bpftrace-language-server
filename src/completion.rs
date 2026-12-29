use json::{self, JsonValue, object};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, OnceLock};
use tree_sitter::{Node, Point};

use crate::args;
use crate::btf_rd::{Btf, BtfResolvedType, BtfVariable};
use crate::btf_rd::{
    btf_item_to_str, btf_iterate_function_args, btf_resolve_container_members, btf_resolve_variable,
};
use crate::cmd_mod::{
    BpftraceProperty, bpftrace_has_property, bpftrace_list_probes, bpftrace_major_minor_version,
};
use crate::docs;
use crate::r#gen::completion::{
    bpftrace_config_variables, bpftrace_probe_providers, bpftrace_stdlib_helpers,
};
use crate::imports::{self, SourceNode};
use crate::log_mod::{self, COMPL};
use crate::parser::{self, SyntaxLocation};
use crate::probes::{
    Probes, available_traces, is_rawtracepoint_probe, is_tracepoint_probe, is_uprobe, is_usdt,
    probe_sim_btf, probe_use_btf,
};
use crate::{
    DOCUMENTS_STATE, TextDocument, from_utf16_position, get_document_state,
    unpack_text_document_info,
};
use crate::{log_dbg, log_err, log_vdbg};

#[allow(unused)]
#[derive(PartialEq, Clone, Copy)]
enum CompletionItemKind {
    Text = 1,
    Method = 2,
    Function = 3,
    Constructor = 4,
    Field = 5,
    Variable = 6,
    Class = 7,
    Interface = 8,
    Module = 9,
    Property = 10,
    Unit = 11,
    Value = 12,
    Enum = 13,
    Keyword = 14,
    Snippet = 15,
    Color = 16,
    File = 17,
    Reference = 18,
    Folder = 19,
    EnumMember = 20,
    Constant = 21,
    Struct = 22,
    Event = 23,
    Operator = 24,
    TypeParameter = 25,
}

impl From<CompletionItemKind> for JsonValue {
    fn from(kind: CompletionItemKind) -> JsonValue {
        JsonValue::from(kind as u8)
    }
}

static FENTRY_KFUNC_NAME: OnceLock<&'static str> = OnceLock::new();

fn add_items_from_btf_member(btf: Arc<Btf>, member: &BtfVariable, items: &mut JsonValue) {
    let member_type = btf_resolve_variable(&btf, member);
    // Anonymous member with named or inserted struct/union
    if member.name.is_empty()
        && let Some(member_type) = member_type.as_ref()
    {
        if let Some(actual_type) = &member_type.actual_type {
            for m in actual_type.members.iter() {
                add_items_from_btf_member(btf.clone(), m, items);
            }
        } else {
            log_err!(
                "No actual_type for anonymous container, type_id {} actual_type_id {}",
                member_type.type_id,
                member_type.actual_type_id
            );
        }
    } else {
        let item_info = docs::get_details_for_btf_field(&btf, member, member_type.as_ref());
        let completion = object! {
            "label": item_info.name,
            "kind": CompletionItemKind::Field,
            "detail": item_info.detail,
            "documentation": {
                "kind": "markdown",
                "value": item_info.docs,
            },
        };
        let _ = items.push(completion);
    }
}

fn items_from_resolved_btf(btf: Arc<Btf>, btf_tuple: &(BtfVariable, BtfResolvedType)) -> JsonValue {
    let mut items = JsonValue::new_array();

    let (_res_var, res_type) = btf_tuple;

    let Some(actual_type) = &res_type.actual_type else {
        return items;
    };

    for m in actual_type.members.iter() {
        add_items_from_btf_member(btf.clone(), m, &mut items);
    }

    items
}

fn items_from_probe_args(probe_args_iter: impl Iterator<Item = String>, probe: &str) -> JsonValue {
    let mut items = JsonValue::new_array();

    for arg in probe_args_iter {
        let Some(item_info) = docs::get_details_for_probe_arg(&arg, probe) else {
            continue;
        };
        let completion = object! {
            "label": item_info.name,
            "kind": CompletionItemKind::Field,
            "detail": item_info.detail,
            "documentation": {
                "kind": "markdown",
                "value": item_info.docs,
            },
        };
        let _ = items.push(completion);
    }
    items
}

fn encode_completion_for_field_expression(
    probes: Probes,
    field_expr: Vec<&str>,
) -> Option<JsonValue> {
    if field_expr.is_empty() {
        return None;
    }
    let mut items = JsonValue::new_array();

    let probes_vec = &probes.probes_vec;
    let probe = probes_vec.first()?;

    if field_expr[0] == "args" && !probes.properties.has_args {
        return None;
    }

    if field_expr[0] == "retval" && !probes.properties.has_retval {
        return None;
    }

    if probes.btf_probe_args.is_none() {
        let probe_args = args::find_common_args_by_cmd(&[probe.to_string()]).unwrap_or_default();
        let probe_args_iter = probe_args.into_iter();

        if (field_expr.len() == 1 || field_expr.len() == 2) && field_expr[0] == "args" {
            items = items_from_probe_args(probe_args_iter, probe)
        } else if let Some((btf, res_var, res_type)) =
            btf_resolve_container_members(probe_args_iter, field_expr)
        {
            items = items_from_resolved_btf(btf, &(res_var, res_type))
        }
    } else if let Some((btf, resolved_func)) = probes.btf_probe_args
        && let Some(next_items) = btf_iterate_function_args(&btf, &resolved_func, field_expr)
    {
        items = items_from_resolved_btf(btf, &next_items)
    }

    let data = object! {
        "result": {
            "isIncomplete": false,
            "items": items,
        }
    };

    Some(data)
}

// Complete args. i.e. kfunc:xe:__fini_dbm { printf("%s\n", str(args.drm->driver->name)) }
fn encode_completion_for_args_or_retval(probes: Probes, fields: &str) -> Option<JsonValue> {
    let fields_vec = parser::chain_str_to_tokens(fields);
    encode_completion_for_field_expression(probes, fields_vec)
}

fn add_block_keywords(items: &mut JsonValue, version: (u16, u16)) {
    let keywords = [
        ("break", None),
        ("continue", None),
        ("else", None),
        ("for", Some((0, 21))),
        ("if", None),
        ("import", Some((0, 25))),
        ("let", Some((0, 22))),
        ("offsetof", None),
        ("return", None),
        ("sizeof", None),
        ("unroll", None),
        ("while", None),
    ];

    for (kw, min_version) in keywords {
        if min_version.is_some_and(|minimum| version < minimum) {
            continue;
        }

        let item = object! {
            "label": kw.to_owned(),
            "kind": CompletionItemKind::Keyword,
            // "detail": "TODO",
            // "documentation": "need better documentation",
        };

        let _ = items.push(item);
    }
}

fn add_block_variables(
    src: &SourceNode,
    pos: Point,
    items: &mut JsonValue,
    var_kind: parser::VariableKind,
    skip_params: &[Node],
) {
    let text = src.text;
    let imports = if matches!(var_kind, parser::VariableKind::Map) {
        imports::collect_imported_documents(src.uri)
    } else {
        HashMap::new()
    };
    let variables = match var_kind {
        parser::VariableKind::Map => imports::find_global_map_variables(src, &imports),
        parser::VariableKind::Scratch => {
            parser::find_variables(&src.node, text, pos.row, pos.column, var_kind)
                .into_iter()
                .map(|(name, node)| (name, SourceNode { node, ..*src }))
                .collect()
        }
    };
    log_dbg!(COMPL, "Completion: found {} variables", variables.len());

    let param_names: Vec<_> =
        skip_params.iter().filter_map(|param| param.utf8_text(text.as_bytes()).ok()).collect();

    for (name, def) in variables {
        let var_name = parser::map_variable_name(&name).unwrap_or(&name);
        if param_names.contains(&var_name) {
            continue;
        }

        let file_name = docs::source_file_name(def.uri);
        let Some(item_info) = docs::get_details_for_variable(&name, &def.node, def.text, file_name)
        else {
            continue;
        };

        let mut item = object! {
            "label": item_info.name,
            "kind": CompletionItemKind::Variable,
            "detail": item_info.detail,
        };
        if !item_info.docs.is_empty() {
            item["documentation"] = item_info.docs.into();
        }

        let _ = items.push(item);
    }
}

fn add_macro_parameters(vars: &[Node], text: &str, file_name: &str, items: &mut JsonValue) {
    log_dbg!(COMPL, "Completion: macro parameters {vars:?}");

    for var_node in vars {
        let Ok(name) = var_node.utf8_text(text.as_bytes()) else {
            continue;
        };
        if var_node.kind() == "identifier" && parser::is_bare_builtin(name) {
            continue;
        }

        let Some(item_info) = docs::get_details_for_variable(name, var_node, text, file_name)
        else {
            continue;
        };

        // A bare name in the macro body resolves to the parameter.
        if let JsonValue::Array(entries) = items {
            entries.retain(|item| item["label"] != item_info.name.as_str());
        }

        let mut item = object! {
            "label": item_info.name,
            "kind": CompletionItemKind::Variable,
            "detail": item_info.detail,
        };
        if !item_info.docs.is_empty() {
            item["documentation"] = item_info.docs.into();
        }

        let _ = items.push(item);
    }
}

fn add_source_file_macros(src: &SourceNode, items: &mut JsonValue) {
    let macros = parser::find_source_file_macros(&src.node, src.text);
    let file_name = docs::source_file_name(src.uri);
    log_dbg!(COMPL, "Completion: found macros in {}: {macros:?}", src.uri);

    for entry in macros {
        for definition in entry.definitions() {
            let Some(item_info) =
                docs::get_details_for_macro(&definition.node, src.text, file_name)
            else {
                continue;
            };

            let item = object! {
                "label": item_info.name,
                "kind": CompletionItemKind::Function,
                "detail": item_info.detail,
                "documentation": item_info.docs,
            };

            let _ = items.push(item);
        }
    }
}

fn add_macros(
    src: &SourceNode,
    imports: &HashMap<String, Arc<TextDocument>>,
    items: &mut JsonValue,
) {
    add_source_file_macros(src, items);

    for src in imports::imported_sources(imports) {
        add_source_file_macros(&src, items);
    }
}

fn add_c_defines(
    src: &SourceNode,
    imports: HashMap<String, Arc<TextDocument>>,
    items: &mut JsonValue,
) {
    let Some(doc) = DOCUMENTS_STATE.get(src.uri) else {
        return;
    };
    let graphs = imports::collect_import_graphs(src.uri, &doc, Some(imports), false);
    for def in imports::find_c_defines(src, &graphs) {
        let Some(item_info) = docs::get_details_for_c_define(&def) else {
            continue;
        };
        let item = object! {
            "label": item_info.name,
            "kind": CompletionItemKind::Constant,
            "detail": item_info.detail,
            "documentation": item_info.docs,
        };
        let _ = items.push(item);
    }
}

fn add_retval(probes: &Probes, items: &mut JsonValue) {
    let item_info = docs::get_details_by_btf(probes, vec!["retval"])
        .unwrap_or_else(|| docs::ItemInfo::builtin_variable("retval"));

    let retval_item = object! {
        "label": item_info.name,
        "kind" : CompletionItemKind::Variable,
        "detail": item_info.detail,
        "documentation" : {
            "kind": "markdown",
            "value": item_info.docs,
        },
    };
    let _ = items.push(retval_item);
}

fn add_args(probes: &Probes, items: &mut JsonValue) {
    let item_info = if probes.properties.use_btf {
        docs::get_details_by_btf(probes, vec!["args"])
    } else {
        docs::get_details_by_cmd(probes, vec!["args"])
    }
    .unwrap_or_else(|| docs::ItemInfo::builtin_variable("args"));

    let completion_args = object! {
        "label": item_info.name,
        "kind" : CompletionItemKind::Variable,
        "detail" : item_info.detail,
        "documentation" : {
            "kind": "markdown",
            "value": item_info.docs,
        },
    };

    let _ = items.push(completion_args);
}

fn add_arg_n(probes: &Probes, items: &mut JsonValue) {
    let Some((btf, resolved_func)) = probes.btf_probe_args.as_ref() else {
        return;
    };

    // TODO: add documentation

    for (i, var) in resolved_func.args.iter().enumerate() {
        let detail = if let Some(res_type) = btf_resolve_variable(btf, var) {
            let arg_i_type = btf_item_to_str(&res_type, None);
            let cast = format!("(({})arg{})", arg_i_type, i);

            let snippet = object! {
                "label": format!("arg{}", i),
                "kind" : CompletionItemKind::Snippet,
                "detail" : cast.clone(),
                "insertText": cast,
            };
            let _ = items.push(snippet);

            let mut arg_var = var.clone();
            arg_var.name = format!("arg{}", i);
            btf_item_to_str(&res_type, Some(&arg_var))
        } else {
            var.name.clone()
        };

        let arg_i = object! {
            "label": format!("arg{}", i),
            "kind" : CompletionItemKind::Keyword,
            "detail" : detail,
        //     "documentation" : {
        //         "kind": "markdown",
        //         "value": docs,
        //     },
        };

        let _ = items.push(arg_i);
    }
}

// Special args and retval builtin
fn add_args_and_retval_keywords(probes: &Probes, items: &mut JsonValue) {
    if probes.probes_vec.is_empty() {
        return;
    }

    if probes.properties.has_retval {
        add_retval(probes, items);
    }

    if probes.properties.has_args {
        add_args(probes, items);
    }

    if probes.properties.has_arg_n {
        add_arg_n(probes, items);
    }
}

fn add_completion_items_for_block(
    src: &SourceNode,
    line_nr: usize,
    char_nr: usize,
    probes_opt: Option<Probes>,
    items: &mut JsonValue,
) {
    let text = src.text;
    let node = &src.node;
    let file_name = docs::source_file_name(src.uri);
    let macro_def = node.parent().filter(|parent| parent.kind() == "macro_definition");
    if let Some((var_type, var_node)) = parser::is_location_variable(text, node, line_nr, char_nr) {
        let params = if let Some(macro_def) = macro_def.as_ref() {
            let kind = match var_type {
                parser::VariableKind::Map => parser::MacroArgumentKind::Map,
                parser::VariableKind::Scratch => parser::MacroArgumentKind::Scratch,
            };
            let params = parser::macro_parameters_collect(macro_def, kind);
            add_macro_parameters(&params, text, file_name, items);
            params
        } else {
            Vec::new()
        };
        // Hygienic macros can access maps only through their parameters.
        if macro_def.is_some() && matches!(var_type, parser::VariableKind::Map) {
            return;
        }
        let pos = Point { row: line_nr, column: char_nr };
        let src = SourceNode { node: var_node, ..*src };
        add_block_variables(&src, pos, items, var_type, &params);
    } else {
        if let Some(probes) = probes_opt {
            add_args_and_retval_keywords(&probes, items);
        }
        let version = bpftrace_major_minor_version();
        bpftrace_stdlib_helpers(items, version);
        add_block_keywords(items, version);
        let imports = imports::collect_imported_documents(src.uri);
        add_macros(src, &imports, items);
        add_c_defines(src, imports, items);

        if let Some(macro_def) = macro_def.as_ref()
            && parser::is_location_simple_call(text, node, line_nr, char_nr).is_none()
        {
            let params =
                parser::macro_parameters_collect(macro_def, parser::MacroArgumentKind::Expression);
            add_macro_parameters(&params, text, file_name, items);
        }
    }
}

fn encode_completion_for_action(
    src: &SourceNode,
    line_nr: usize,
    char_nr: usize,
    probes: Probes,
) -> Option<JsonValue> {
    log_dbg!(COMPL, "Complete for action block");

    // TODO preload btf module
    let mut items = JsonValue::new_array();

    add_completion_items_for_block(src, line_nr, char_nr, Some(probes), &mut items);

    let data = object! {
        "result": {
            "isIncomplete": true,
            "items": items,
        }
    };

    Some(data)
}

fn encode_completion_for_macro(
    src: &SourceNode,
    line_nr: usize,
    char_nr: usize,
) -> Option<JsonValue> {
    log_dbg!(COMPL, "Complete for macro");

    let mut items = JsonValue::new_array();

    add_completion_items_for_block(src, line_nr, char_nr, None, &mut items);

    let data = object! {
        "result": {
            "isIncomplete": true,
            "items": items,
        }
    };

    Some(data)
}

fn encode_completion_for_probe_list(
    prefix: &str,
    line_str: &str,
    short_prefix: Option<&str>,
) -> Option<JsonValue> {
    log_dbg!(COMPL, "Check completion for prefix '{}' with short name {:?}", prefix, short_prefix);

    // TOOD separate traces for each type i.e. kprobe, tracepoint
    let Some(available_traces) = available_traces() else {
        return Some(encode_no_completion());
    };

    let mut items = JsonValue::new_array();

    let max_count = 10_000;
    let mut count = max_count;
    let mut duplicates: HashMap<String, u32> = HashMap::new();

    let mut line_tokens: Vec<&str> = line_str.split(":").collect();

    if let Some(short_name) = short_prefix {
        assert!(line_str.trim().starts_with(short_name));
        line_tokens[0] = prefix;
    }

    if line_tokens[0] == "kfunc"
        || line_tokens[0] == "kretfunc"
        || line_tokens[0] == "fentry"
        || line_tokens[0] == "fexit"
    {
        let fentry_kfunc_name = FENTRY_KFUNC_NAME
            .get_or_init(|| if available_traces.contains("\nfentry") { "fentry" } else { "kfunc" });
        line_tokens[0] = fentry_kfunc_name;
    } else if line_tokens[0] == "kretprobe" {
        line_tokens[0] = "kprobe";
    }

    let search_line = line_tokens.join(":");
    log_dbg!(COMPL, "Searching for line '{}'", search_line);

    for trace_line in available_traces.lines() {
        if trace_line.trim().starts_with(search_line.trim()) {
            //TODO: save matched tokens ans skip duplicate lines here
            // log_vdbg!(COMPL, "Found available traces line '{}'", trace_line);

            let trace_tokens: Vec<&str> = trace_line.split(":").collect();

            let mut match_tokens = 0;
            for i in 0..std::cmp::min(trace_tokens.len(), line_tokens.len()) {
                if trace_tokens[i] != line_tokens[i] {
                    break;
                }
                match_tokens += 1;
            }

            if trace_tokens.len() > match_tokens {
                let label = trace_tokens[match_tokens];

                match duplicates.get(label) {
                    None => duplicates.insert(label.to_string(), 1),
                    Some(_) => continue,
                };

                let item = if match_tokens + 1 == trace_tokens.len() {
                    // We could be using Function for fentry, kprobe, ...
                    // but this can give annoying client behavior - adding extra '()'
                    // Using InsertText does not prevent this annoyance
                    object! {
                        "label": label,
                        "kind": CompletionItemKind::Event,
                        "data": trace_line,
                    }
                } else {
                    object! {
                        "label": label,
                        "kind": CompletionItemKind::Module,
                    }
                };

                log_vdbg!(COMPL, "Adding complete item: {}", item);

                let _ = items.push(item);
                count -= 1;
                if count < 0 {
                    break;
                }
            }
        }
    }

    let data = object! {
        "result": {
            "isIncomplete": count < 0,
            "items": items,
        }
    };

    Some(data)
}

fn encode_completion_for_file_path(path: &str, base: &Path, for_import: bool) -> Option<JsonValue> {
    let (head, tail) = path.rsplit_once('/').unwrap_or(("", path));
    let head = if head.is_empty() && path.starts_with('/') { "/" } else { head };
    let dir = base.join(head);

    log_dbg!(COMPL, "Listing files in '{}' with '{}'", dir.display(), tail);

    let entries = fs::read_dir(&dir).ok()?;
    let mut items = JsonValue::new_array();

    for entry in entries {
        let Ok(path) = entry.map(|e| e.path()) else {
            continue;
        };

        let Some(base_name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };

        // TODO symlinks,
        if path.is_dir() || (path.is_file() && (!for_import || base_name.ends_with(".bt"))) {
            // TOOD check if file is executable ?

            let item = if path.is_dir() {
                object! {
                    "label": format!("{}/", base_name),
                    "kind": CompletionItemKind::Folder
                }
            } else {
                object! {
                    "label" : base_name,
                    "kind": CompletionItemKind::File
                }
            };

            let _ = items.push(item);
        }
    }

    let data = object! {
        "result": {
            "isIncomplete": true,
            "items": items,
        }
    };

    Some(data)
}

fn encode_completion_for_import_path(uri: &str, node: &Node, line_head: &str) -> Option<JsonValue> {
    let start = node.start_position().column;
    if line_head.len() >= node.end_position().column {
        return None;
    }
    let path = line_head.get(start..)?.strip_prefix('"')?;
    let file = imports::uri_to_path(uri)?;
    encode_completion_for_file_path(path, file.parent()?, true)
}

static INCLUDE_DIRS: LazyLock<Vec<PathBuf>> = LazyLock::new(|| {
    let mut dirs = Vec::new();
    if let Ok(release) = fs::read_to_string("/proc/sys/kernel/osrelease") {
        let dir = Path::new("/lib/modules").join(release.trim());
        let mut src = dir.join("source");
        let mut obj = dir.join("build");
        // Either directory can contain both source and generated headers.
        if !src.is_dir() {
            src = obj.clone();
        }
        if !obj.is_dir() {
            obj = src.clone();
        }

        let arch = match std::env::consts::ARCH {
            "x86_64" => "x86",
            "aarch64" => "arm64",
            "powerpc64" => "powerpc",
            "s390x" => "s390",
            "mips64" | "mips64r6" => "mips",
            "loongarch64" => "loongarch",
            "riscv64" => "riscv",
            arch => arch,
        };
        let arch = std::env::var("ARCH").unwrap_or_else(|_| arch.to_owned());
        let arch_dir = format!("arch/{arch}/include");

        dirs.extend([
            src.join(&arch_dir),
            obj.join(&arch_dir).join("generated"),
            src.join("include"),
            obj.join("include"),
            src.join(&arch_dir).join("uapi"),
            obj.join(&arch_dir).join("generated/uapi"),
            src.join("include/uapi"),
            obj.join("include/uapi"),
            obj.join("include/generated/uapi"),
        ]);
    }
    dirs.extend([
        PathBuf::from("/usr/local/include"),
        PathBuf::from("/usr/include"),
        PathBuf::from(format!("/usr/include/{}-linux-gnu", std::env::consts::ARCH)),
    ]);
    dirs
});

fn encode_completion_for_system_include_path(path: &str) -> JsonValue {
    let mut items = JsonValue::new_array();
    let mut seen = HashSet::new();

    for dir in INCLUDE_DIRS.iter() {
        if let Some(data) = encode_completion_for_file_path(path, dir, false) {
            for item in data["result"]["items"].members() {
                if seen.insert(item["label"].to_string()) {
                    let _ = items.push(item.clone());
                }
            }
        }
    }

    object! { "result": { "isIncomplete": true, "items": items } }
}

fn encode_completion_for_user_space_functions(line_tokens: Vec<&str>) -> Option<JsonValue> {
    assert!(line_tokens.len() > 2);

    let num_tokens = if line_tokens.len() > 3 { 3 } else { 2 };
    let probe_match = line_tokens[0..num_tokens].join(":") + ":*";
    log_dbg!(COMPL, "Looking for completion items for '{}'", probe_match);

    let matched_probes = bpftrace_list_probes(&probe_match, true)?;
    let mut duplicates: HashMap<String, u32> = HashMap::new();

    let mut items = JsonValue::new_array();

    for probe_line in matched_probes.lines() {
        let probe_tokens: Vec<&str> = probe_line.split(":").collect();

        let mut match_tokens = 0;
        for i in 0..std::cmp::min(probe_tokens.len(), line_tokens.len()) {
            if probe_tokens[i] != line_tokens[i] {
                break;
            }
            match_tokens += 1;
        }

        if probe_tokens.len() <= match_tokens {
            continue;
        }
        let label = probe_tokens[match_tokens];

        match duplicates.get(label) {
            None => duplicates.insert(label.to_string(), 1),
            Some(_) => continue,
        };

        let mut item = object! {
            "label": label,
        };

        if match_tokens + 1 == probe_tokens.len() {
            item["kind"] = CompletionItemKind::Event.into();
            item["data"] = probe_line.trim().into();
        } else {
            item["kind"] = CompletionItemKind::Module.into();
        }

        log_vdbg!(COMPL, "Adding complete item: {}", item);

        let _ = items.push(item);
    }

    let data = object! {
        "result": {
            "isIncomplete": false,
            "items": items,
        }
    };

    Some(data)
}

fn encode_completion_for_user_probes(
    prefix: &str,
    line_str: &str,
    short_prefix: Option<&str>,
) -> Option<JsonValue> {
    log_dbg!(COMPL, "Check completion for prefix '{}' with short name {:?}", prefix, short_prefix);

    let line_tokens: Vec<&str> = line_str.split(":").collect();
    log_dbg!(COMPL, "line_tokens {:?} len {}", line_tokens, line_tokens.len());

    if line_tokens.len() == 2 {
        return encode_completion_for_file_path(line_tokens[1], Path::new("."), false);
    } else if line_tokens.len() >= 3 {
        return encode_completion_for_user_space_functions(line_tokens);
    }

    None
}

struct ScriptCompletion {
    c_def: bool,
    config: bool,
    import: bool,
    in_body: bool,
}

fn add_empty_line_keywords(items: &mut JsonValue, version: (u16, u16), compl: &ScriptCompletion) {
    let keywords = [
        ("struct", (0, 0), compl.c_def),
        ("union", (0, 0), compl.c_def),
        ("enum", (0, 0), compl.c_def),
        ("config", (0, 20), compl.config),
        ("import", (0, 25), compl.import),
        ("macro", (0, 24), compl.in_body),
        ("let", (0, 24), compl.in_body), // Top-level map declarations.
    ];

    for (kw, min_version, allowed) in keywords {
        if !allowed || version < min_version {
            continue;
        }

        let item = object! {
            "label": kw.to_owned(),
            "kind": CompletionItemKind::Keyword,
            // "detail": "TODO",
            // "documentation": "need better documentation",
        };

        let _ = items.push(item);
    }
}

fn add_map_declarations(items: &mut JsonValue) {
    let item = object! {
        "label": r#"hash"#,
        "kind" : CompletionItemKind::Function
    };
    let _ = items.push(item);

    let item = object! {
        "label": r#"lruhash"#,
        "kind" : CompletionItemKind::Function
    };
    let _ = items.push(item);

    let item = object! {
        "label": r#"percpuhash"#,
        "kind" : CompletionItemKind::Function
    };
    let _ = items.push(item);

    let item = object! {
        "label": r#"percpulruhash"#,
        "kind" : CompletionItemKind::Function
    };
    let _ = items.push(item);
}

fn add_small_case_builtins(items: &mut JsonValue) {
    let item = object! {
        "label": r#"begin"#,
        "kind" : 8,
        "detail": "probe provider",
        "documentation" : {
            "kind": "markdown",
            "value": r#"Built-in event

Special built-in event provided by the bpftrace runtime.
`begin` is triggered before all other probes are attached.
"#,
        },
    };
    let _ = items.push(item);

    let item = object! {
        "label": r#"end"#,
        "kind" : 8,
        "detail": "probe provider",
        "documentation" : {
            "kind": "markdown",
            "value": r#"Built-in event

Special built-in event provided by the bpftrace runtime.
`end` is triggered after all other probes are detached.
Each of these probes can be used any number of times, and they will be executed in the same order they are declared.

#### Notes
Specifying an `end` probe doesn’t override the printing of 'non-empty' maps at exit.
To prevent printing all used maps need be cleared in the `end` probe:

#### Example
```
end {
    clear(@map1);
    clear(@map2);
}
```

"#,
        },
    };
    let _ = items.push(item);
}

fn encode_completion_for_new_line(line_str: &str, compl: &ScriptCompletion) -> JsonValue {
    let mut items = JsonValue::new_array();

    let line = line_str.trim();

    // Do not complete when entering macro name
    if line.starts_with("macro") {
        return encode_no_completion();
    // I.e. let @map = percpuhash()
    } else if compl.in_body && line.starts_with("let") && line.contains("=") {
        add_map_declarations(&mut items);
    // Do not complete after space or some special symbol/number, only for single word
    } else if line.is_empty() || line.chars().all(|c| c.is_alphabetic()) {
        let version = bpftrace_major_minor_version();
        if compl.in_body {
            bpftrace_probe_providers(&mut items, version);
        }
        add_empty_line_keywords(&mut items, version, compl);
        if compl.in_body && bpftrace_has_property(BpftraceProperty::CaseInsensitive) {
            add_small_case_builtins(&mut items);
        }
    }

    let data = object! {
        "result": {
            "isIncomplete": true,
            "items": items,
        }
    };

    data
}

fn encode_no_completion() -> JsonValue {
    let items = JsonValue::new_array();
    let empty_data = object! {
        "result": {
            "isIncomplete": false,
            "items": items,
        }
    };

    empty_data
}

fn encode_completion_for_probe_provider(
    line_str: &str,
    providers: Vec<(&str, Option<&str>)>,
    encode_completion: impl Fn(&str, &str, Option<&str>) -> Option<JsonValue>,
) -> Option<JsonValue> {
    if !line_str.trim().is_empty() {
        for prefix in providers.iter() {
            if !line_str.trim().starts_with(prefix.0) {
                continue;
            }
            if let Some(data) = encode_completion(prefix.0, line_str, None) {
                return Some(data);
            }
        }

        for prefix in providers.iter() {
            let Some(short_prefix) = prefix.1 else {
                continue;
            };

            if line_str.trim().len() <= short_prefix.len()
                || line_str.trim().chars().nth(short_prefix.len()) != Some(':')
            {
                continue;
            }

            if !line_str.trim().starts_with(short_prefix) {
                continue;
            }

            if let Some(data) = encode_completion(prefix.0, line_str, prefix.1) {
                return Some(data);
            }
        }
    }

    None
}

fn encode_completion_for_line(
    line_str: &str,
    node: &Node,
    line_nr: usize,
    char_nr: usize,
) -> JsonValue {
    let (can_config, can_import) = parser::preamble_keyword_availability(node, line_nr, char_nr);
    let compl = ScriptCompletion {
        c_def: parser::in_c_preamble(node, line_nr, char_nr),
        config: can_config,
        import: can_import,
        in_body: parser::in_script_body(node, line_nr, char_nr),
    };
    if !compl.in_body {
        return encode_completion_for_new_line(line_str, &compl);
    }

    let mut providers = vec![
        ("test", None),
        ("bench", None),
        ("self", None),
        ("interval", Some("i")),
        ("profile", Some("p")),
        ("iter", Some("it")),
        ("hardware", Some("h")),
        ("software", Some("s")),
        ("rawtracepoint", Some("rt")),
        ("tracepoint", Some("t")),
        ("kprobe", Some("k")),
        ("kretprobe", Some("kr")),
        ("kfunc", None),
        ("kretfunc", None),
    ];

    if bpftrace_has_property(BpftraceProperty::FentryFexit) {
        let fentry = ("fentry", Some("f"));
        let fexit = ("fexit", Some("fr"));

        providers.push(fentry);
        providers.push(fexit);
    }

    if let Some(data) =
        encode_completion_for_probe_provider(line_str, providers, encode_completion_for_probe_list)
    {
        return data;
    }

    let providers = vec![("uprobe", Some("u")), ("uretprobe", Some("ur")), ("usdt", Some("U"))];

    if let Some(data) =
        encode_completion_for_probe_provider(line_str, providers, encode_completion_for_user_probes)
    {
        return data;
    }

    encode_completion_for_new_line(line_str, &compl)
}

fn encode_completion_for_map_declaration(src: &SourceNode) -> JsonValue {
    let mut items = JsonValue::new_array();
    let imports = imports::collect_imported_documents(src.uri);
    add_c_defines(src, imports, &mut items);

    object! { "result": { "isIncomplete": true, "items": items } }
}

fn encode_completion_for_config_block() -> JsonValue {
    let mut items = JsonValue::new_array();

    bpftrace_config_variables(&mut items, bpftrace_major_minor_version());

    object! {
        "result": {
            "isIncomplete": false,
            "items": items,
        }
    }
}

fn encode_completion_for_c_preproc(line_str: &str, cursor_col: usize) -> Option<JsonValue> {
    let line = line_str.get(..cursor_col)?.trim_start_matches([' ', '\t']);
    let prefix = line.strip_prefix('#')?.trim_start_matches([' ', '\t']);

    if let Some(path) = prefix.strip_prefix("include").map(str::trim_start) {
        if let Some(path) = path.strip_prefix('"')
            && !path.contains('"')
        {
            return encode_completion_for_file_path(path, Path::new("."), false);
        }

        if let Some(path) = path.strip_prefix('<')
            && !path.contains('>')
        {
            return Some(encode_completion_for_system_include_path(path));
        }
    }

    let start = cursor_col - line.len();

    if line_str[start..].starts_with("#!") || !prefix.bytes().all(|c| c.is_ascii_alphabetic()) {
        return None;
    }

    let mut items = JsonValue::new_array();

    let keywords = ["include", "define", "if", "ifdef", "ifndef", "elif", "else", "endif"];
    for kw in keywords.into_iter().filter(|kw| kw.starts_with(prefix)) {
        let _ = items.push(object! {
            "label": format!("#{kw}"),
            "kind": CompletionItemKind::Keyword,
        });
    }

    Some(object! { "result": { "isIncomplete": true, "items": items } })
}

#[allow(clippy::collapsible_else_if)]
pub fn encode_completion(content: JsonValue) -> JsonValue {
    let (uri, line_nr, cursor_col) = unpack_text_document_info(content);

    let Some(text_doc) = DOCUMENTS_STATE.get(&uri) else {
        return encode_no_completion();
    };

    let cursor_col = from_utf16_position(&text_doc.text, line_nr, cursor_col);
    let line_str = text_doc.text.lines().nth(line_nr).unwrap_or_default();
    let line_head = &line_str[..cursor_col];

    // Use the preceding character's byte offset for syntax lookup.
    let char_nr = line_head.char_indices().next_back().map_or(0, |(col, _)| col);

    let (text, loc, node, _) =
        get_document_state!(text_doc, line_nr, char_nr, encode_no_completion(), COMPL);

    if loc == SyntaxLocation::Action || loc == SyntaxLocation::Predicate {
        let probes_vec = parser::find_probes_for_node(&node, text);
        log_dbg!(COMPL, "Action completion for probes vec {:?}", probes_vec);

        let probes = Probes::new(probes_vec);

        if let Some(args) = parser::is_location_args_keyword(&node, line_nr, char_nr)
            .and_then(|node| node.utf8_text(text.as_bytes()).ok())
        {
            log_dbg!(COMPL, "Completion for args: '{}'", args);
            if let Some(data) = encode_completion_for_field_expression(probes, vec![args]) {
                return data;
            }
        } else if let Some(retval) = parser::is_location_retval_identifier(&node, line_nr, char_nr)
            .and_then(|node| node.utf8_text(text.as_bytes()).ok())
        {
            log_dbg!(COMPL, "Completion for retval: '{}'", retval);
            if let Some(data) = encode_completion_for_field_expression(probes, vec![retval]) {
                return data;
            }
        // TODO: make this work better for when there are parse errors
        // } else if let Some((field_expr, last_field)) =
        //     parser::is_location_field_expression(&node, line_nr, char_nr)
        // {
        //     let vec = parser::field_expr_to_vec(text, &field_expr, &last_field);
        //     log_dbg!(COMPL, "Completion for field expression: '{:?}'", vec);
        //     if let Some(data) = encode_completion_for_field_expression(probes, vec) {
        //         return data;
        //     }
        //     // We do not handle errors on syntax tree well yet, fallback to to manual
        //     // string parsing if not detect field expression
        } else if let Some(args) = parser::is_args_or_retval(line_head) {
            log_dbg!(COMPL, "Completion for args_or_retval: '{:?}'", args);
            if let Some(data) = encode_completion_for_args_or_retval(probes, &args) {
                return data;
            }
        } else {
            let src = SourceNode { uri: &uri, text, node };
            if let Some(data) = encode_completion_for_action(&src, line_nr, char_nr, probes) {
                return data;
            }
        }
    }

    if loc == SyntaxLocation::SourceFile
        && node.has_error()
        && let Some(args) = parser::is_args_or_retval(line_head)
    {
        log_dbg!(COMPL, "Parse error completion for args_or_retval: '{:?}'", args);
        if let Some(error_node) = parser::find_error_location(text, &node, line_nr, char_nr) {
            let probes_vec = parser::find_probes_vec_for_error(&error_node, text);
            log_dbg!(COMPL, "Parse error completion for probes vec {:?}", probes_vec);
            let probes = Probes::new(probes_vec);

            if let Some(data) = encode_completion_for_args_or_retval(probes, &args) {
                return data;
            }
        }
    }

    if loc == SyntaxLocation::MacroDefinition
        && let Some(data) =
            parser::is_location_macro_body(&node, line_nr, char_nr).and_then(|block_node| {
                let src = SourceNode { uri: &uri, text, node: block_node };
                encode_completion_for_macro(&src, line_nr, char_nr)
            })
    {
        return data;
    }

    if loc == SyntaxLocation::MapDeclaration
        && parser::is_location_c_define_use(text, &node, line_nr, char_nr).is_some()
    {
        log_dbg!(COMPL, "Completion for map declaration");
        let src = SourceNode { uri: &uri, text, node };
        return encode_completion_for_map_declaration(&src);
    }

    if loc == SyntaxLocation::ConfigBlock {
        log_dbg!(COMPL, "Completion for config block");
        return encode_completion_for_config_block();
    }

    if matches!(loc, SyntaxLocation::SourceFile | SyntaxLocation::CDefinition)
        && parser::in_c_preamble(&node, line_nr, char_nr)
    {
        log_dbg!(COMPL, "Completion for C preproc: {line_str}");
        if let Some(compl) = encode_completion_for_c_preproc(line_str, cursor_col) {
            return compl;
        }
    }

    if loc == SyntaxLocation::ProbesList
        || (loc == SyntaxLocation::SourceFile
            && !parser::is_location_preamble_item(&node, text, line_nr, char_nr))
    {
        log_dbg!(COMPL, "Complete for line head: '{line_head}'");
        return encode_completion_for_line(line_head, &node, line_nr, char_nr);
    }

    if loc == SyntaxLocation::String
        && parser::is_location_import_statement(&node, line_nr, char_nr).is_some()
        && let Some(data) = encode_completion_for_import_path(&uri, &node, line_head)
    {
        return data;
    }

    encode_no_completion()
}

pub fn encode_completion_resolve(content: JsonValue) -> JsonValue {
    let mut params = content["params"].clone();
    log_dbg!(COMPL, "Completion resolve for '{}' with data '{}'", params["label"], params["data"]);

    if !params.is_null()
        && let Some(probe) = params["data"].as_str()
    {
        if probe_use_btf(probe) || probe_sim_btf(probe) {
            if let Some((_btf, resolved_func)) = args::find_kfunc_args_by_btf(probe) {
                params["detail"] = probe.into();
                params["documentation"] = object! {
                    "kind": "markdown",
                    "value": format!("```c\n{}\n```", resolved_func.full_name),
                };
            }
        } else if is_tracepoint_probe(probe) || is_rawtracepoint_probe(probe) || is_usdt(probe) {
            if let Some(args) = args::find_common_args_by_cmd(&[probe.to_string()]) {
                let docs = docs::args_to_block(&args, false);
                params["detail"] = probe.into();
                params["documentation"] = docs.into();
            }
        } else if is_uprobe(probe)
            /* TODO || is_uretprobe(probe) */
            && let Some(func_name) = params["label"].as_str()
            && let Some(args) = args::find_common_args_by_cmd(&[probe.to_string()])
        {
            let proto = docs::args_to_func_proto(func_name, &args);
            params["detail"] = probe.into();
            params["documentation"] = object! {
                "kind": "markdown",
                "value": format!("```c\n{}\n```", proto),
            };
        }
    }

    let data = object! {
        "result": params,
    };

    data
}

#[allow(clippy::len_zero)]
#[allow(dead_code, unused_imports)]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::cmd_mod::{
        bpftrace_command, bpftrace_list_probes_verbose, init_bpftrace,
        setup_bpftrace_root_permissions,
    };
    use crate::probes::kprobe_to_kfunc;
    use crate::test_support::document_content_setup;
    use std::process::Command;
    use std::sync::{LazyLock, Mutex};

    static PROBES_ARGS_MAP: LazyLock<Mutex<HashMap<String, String>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));

    fn preload_probes_args(probes_vec: &[&str]) {
        assert_eq!(setup_bpftrace_root_permissions(), Ok(()));

        let probes_str = probes_vec.join(",");

        let Some(all_probes_args) = bpftrace_list_probes_verbose(&probes_str) else {
            println!("bpfrace did not provide arguments for probes '{}'", probes_str);
            return;
        };

        if all_probes_args.is_empty() {
            println!("Empty arguments for probe {}", probes_str);
            return;
        }

        let mut probe = String::new();
        let mut probe_args = String::new();

        for line in all_probes_args.lines() {
            if line.starts_with(" ") {
                probe_args.push_str(line);
                probe_args.push('\n');
            } else {
                if !probe.is_empty() {
                    let mut probes_args_map = PROBES_ARGS_MAP.lock().unwrap();
                    probes_args_map.insert(probe, probe_args);
                }
                probe = line.to_string();
                probe_args = line.to_string();
                probe_args.push('\n');
            }
        }

        if !probe.is_empty() {
            let mut probes_args_map = PROBES_ARGS_MAP.lock().unwrap();
            probes_args_map.insert(probe, probe_args);
        }
    }

    fn find_probe_args_by_command(probe: &str) -> String {
        if probe.is_empty() {
            return "".to_string();
        }

        // Use kfunc for getting arguments, kprobe/kretprobe does not work
        // TODO: above can not to be true on newer bpftrace versions
        let probe = if probe_sim_btf(probe) { kprobe_to_kfunc(probe) } else { probe.to_string() };

        let mut probes_args_map = PROBES_ARGS_MAP.lock().unwrap();

        let mut probe_args = "".to_string();
        if let Some(args) = probes_args_map.get(&probe) {
            probe_args = args.to_string();
        } else if let Ok(output) = bpftrace_command(&["-l", "-v", &probe]) {
            if let Ok(stdout_probe_args) = String::from_utf8(output.stdout) {
                probe_args = stdout_probe_args.clone();
            }
            if let Ok(stderr_probe_args) = String::from_utf8(output.stderr) {
                probe_args.push_str(&stderr_probe_args);
            }

            if probe_args.is_empty() {
                log_err!("No arguments for probe {}", probe);
            } else {
                probes_args_map.insert(probe.clone(), probe_args.clone());
                log_dbg!(COMPL, "Found arguments using command line\n{}", probe_args);
            }
        }

        probe_args
    }

    fn compare_btf_and_cmd(s: &str) {
        let args_by_cmd = find_probe_args_by_command(s);
        let args_by_btf = args::find_kfunc_args_by_btf(s);

        let Some((btf, resolved_btf)) = args_by_btf else {
            println!("{s}");
            panic!();
        };

        // for (i, c) in resolved_btf.args.iter().enumerate() {
        //     println!("{i}: '{}'", c.name /* btf_item_to_str(c, ).trim()*/);
        // }

        let mut n = 0;
        for (i, arg) in args_by_cmd.lines().enumerate() {
            if i == 0 {
                // fentry vs kfunc, the rest after colon must be the same
                assert!(arg.split_once(":").map(|x| x.1) == s.split_once(":").map(|x| x.1));
                continue;
            }

            if arg.ends_with("retval") {
                continue;
            }

            assert!(resolved_btf.args.len() > i - 1);

            let btf_var = &resolved_btf.args[i - 1];
            let btf_type = btf_resolve_variable(&btf, btf_var).unwrap();
            let a = arg.trim().replace("* ", "*");
            assert_eq!(a, btf_item_to_str(&btf_type, Some(btf_var)));
            n += 1;
        }

        assert!(resolved_btf.args.len() == n);
    }

    fn check_completion_resutls_negative(result: &JsonValue, values: Vec<&str>) {
        let labels: Vec<_> =
            result["result"]["items"].members().map(|item| item["label"].to_string()).collect();

        for val in values.iter() {
            assert!(
                !labels.contains(&val.to_string()),
                "'{val}' present in completion results: {:?}",
                labels
            );
        }
    }

    fn check_completion_resutls(result: JsonValue, values: Vec<&str>) {
        let labels: Vec<_> =
            result["result"]["items"].members().map(|item| item["label"].to_string()).collect();

        for val in values.iter() {
            assert!(
                labels.contains(&val.to_string()),
                "'{val}' missed in completion results: {:?}",
                labels
            );
        }
    }

    #[cfg(all(test, feature = "live_system_tests"))]
    #[test]
    fn test_find_probe_args() {
        let mut probes_vec = vec!["kfunc:vmlinux:posixtimer_free_timer", "kfunc:vmlinux:vfs_open"];

        probes_vec.push("kfunc:vmlinux:acpi_unregister_gsi");
        probes_vec.push("kfunc:vmlinux:acpi_register_gsi");

        preload_probes_args(&probes_vec);
        for p in probes_vec {
            compare_btf_and_cmd(p);
        }
    }

    #[test]
    fn test_preprocessor_completion_at_hash() {
        let text = r#"
#
begin {}
"#;
        let result = encode_completion(document_content_setup(text, 1, 1));
        let labels: Vec<_> =
            result["result"]["items"].members().filter_map(|item| item["label"].as_str()).collect();

        assert_eq!(
            labels,
            ["#include", "#define", "#if", "#ifdef", "#ifndef", "#elif", "#else", "#endif"]
        );
    }

    #[test]
    fn test_preprocessor_completion_before_hash() {
        let text = r#"
#
begin {}
"#;
        let result = encode_completion(document_content_setup(text, 1, 0));

        check_completion_resutls_negative(&result, vec!["#include"]);
    }

    #[test]
    fn test_preprocessor_completion_for_quoted_include_path() {
        let text = r#"
#include "src/
begin {}
"#;
        let result = encode_completion(document_content_setup(text, 1, 14));

        check_completion_resutls(result, vec!["parser.rs"]);
    }

    #[test]
    fn test_preprocessor_completion_after_quoted_include_path() {
        let text = r#"
#include "src/parser.rs"
begin {}
"#;
        let result = encode_completion(document_content_setup(text, 1, 24));

        assert!(result["result"]["items"].is_empty());
    }

    #[test]
    fn test_preprocessor_completion_for_system_include_path() {
        let dir = std::env::current_dir().unwrap().join("src");
        let prefix = format!("#include <{}/", dir.display());
        let text = format!(
            r#"
{prefix}
begin {{}}
"#
        );
        let result =
            encode_completion(document_content_setup(&text, 1, prefix.encode_utf16().count()));

        assert_eq!(
            result["result"]["items"].members().filter(|item| item["label"] == "parser.rs").count(),
            1
        );
    }

    #[test]
    fn test_preprocessor_completion_after_system_include_path() {
        let text = r#"
#include <linux/bpf.h>
begin {}
"#;
        let result = encode_completion(document_content_setup(text, 1, 22));

        assert!(result["result"]["items"].is_empty());
    }

    #[test]
    fn test_preprocessor_completion_for_partial_directive_before_config() {
        let text = r#"
#define LIMIT 32
  # inc <stdint.h>
config = { stack_mode = raw; }
begin {}
"#;
        let result = encode_completion(document_content_setup(text, 2, 7));
        let items = &result["result"]["items"];
        let item = items.members().find(|item| item["label"] == "#include").unwrap();

        assert_eq!(items.len(), 1);
        assert!(item["textEdit"].is_null());
    }

    #[test]
    fn test_preprocessor_completion_inside_c_struct() {
        let text = r#"
struct Sample {
#if
  int value;
};
begin {}
"#;
        let result = encode_completion(document_content_setup(text, 2, 3));
        let labels: Vec<_> =
            result["result"]["items"].members().filter_map(|item| item["label"].as_str()).collect();

        assert_eq!(labels, ["#if", "#ifdef", "#ifndef"]);
    }

    #[test]
    fn test_preprocessor_completion_inside_c_union() {
        let text = r#"
union Sample {
#inc
  int value;
};
begin {}
"#;
        let result = encode_completion(document_content_setup(text, 2, 4));
        let labels: Vec<_> =
            result["result"]["items"].members().filter_map(|item| item["label"].as_str()).collect();

        assert_eq!(labels, ["#include"]);
    }

    #[test]
    fn test_preprocessor_completion_inside_c_enum() {
        let text = r#"
enum Sample {
#def
  SAMPLE,
};
begin {}
"#;
        let result = encode_completion(document_content_setup(text, 2, 4));
        let labels: Vec<_> =
            result["result"]["items"].members().filter_map(|item| item["label"].as_str()).collect();

        assert_eq!(labels, ["#define"]);
    }

    #[test]
    fn test_preprocessor_completion_after_config() {
        let text = r#"
config = { stack_mode = raw; }
#inc
begin {}
"#;
        let result = encode_completion(document_content_setup(text, 2, 4));

        assert!(result["result"]["items"].is_empty());
    }

    #[test]
    fn test_preprocessor_completion_after_incomplete_config() {
        let text = r#"
config = {
  // unstable_dw_ustack = warn;
  max_bpf_progs = 1024;
  show_debug_info
}

  #

tracepoint:kmem:kfree,
tracepoint:kmem:kmalloc {
  @ = count()
}
"#;
        let result = encode_completion(document_content_setup(text, 7, 3));

        assert!(result["result"]["items"].is_empty());
    }

    #[test]
    fn test_preprocessor_completion_after_incomplete_import() {
        let text = r#"
import
#
begin {}
"#;
        let result = encode_completion(document_content_setup(text, 2, 1));

        assert!(result["result"]["items"].is_empty());
    }

    #[test]
    fn test_preprocessor_completion_after_probe() {
        let text = r#"
begin {}
#def
"#;
        let result = encode_completion(document_content_setup(text, 2, 4));

        assert!(result["result"]["items"].is_empty());
    }

    #[test]
    fn test_preprocessor_completion_in_recovered_preamble_after_probe() {
        let text = r#"
begin {}
#include <stdint.h>
begin {}
"#;
        let result = encode_completion(document_content_setup(text, 2, 4));

        assert!(result["result"]["items"].is_empty());
    }

    #[test]
    fn test_c_define_completion() {
        let text = r#"
#define MAX 64

begin {
  print(MA);
}
"#;
        let result = encode_completion(document_content_setup(text, 4, 10));

        let item = result["result"]["items"].members().find(|item| item["label"] == "MAX").unwrap();
        assert_eq!(item["detail"], "C macro");
        assert!(item["documentation"].as_str().unwrap().contains("#define MAX 64"));
    }

    #[test]
    fn test_c_define_completion_in_map_declaration() {
        let text = r#"
#define MAX 64
let @m = hash(MA);
"#;
        let result = encode_completion(document_content_setup(text, 2, 16));

        let item = result["result"]["items"].members().find(|item| item["label"] == "MAX").unwrap();
        assert!(item["documentation"].as_str().unwrap().contains("#define MAX 64"));
    }

    #[test]
    fn test_macro_completion_definition() {
        let text = r#"
macro foo(@x) {
  print(@x);
}
begin {
  fo;
}"#;
        let json_content = document_content_setup(text, 5, 4);
        let result = encode_completion(json_content);

        let item = result["result"]["items"].members().find(|item| item["label"] == "foo").unwrap();
        let detail = item["detail"].as_str().unwrap();
        let documentation = item["documentation"].as_str().unwrap();
        assert_eq!(detail, "bpftrace macro");
        println!("{documentation:?}");
        assert!(documentation.contains(r"Definition at completion_test"));
        assert!(documentation.contains(r".bt:2"));
        assert!(documentation.contains(r"macro foo(@x)"));
        assert!(!documentation.contains(r"print(@x)"));
    }

    #[test]
    fn test_macro_completion_overloads() {
        let text = r#"
macro foo(@x) {
  print(@x);
}

macro foo($x) {
  print($x);
}

begin {
  fo;
}
"#;
        let result = encode_completion(document_content_setup(text, 10, 3));
        let items = result["result"]["items"]
            .members()
            .filter(|item| item["label"] == "foo")
            .collect::<Vec<_>>();

        assert_eq!(items.len(), 2);
        assert!(items[0]["documentation"].as_str().unwrap().contains("macro foo(@x)"));
        assert!(items[1]["documentation"].as_str().unwrap().contains("macro foo($x)"));
    }

    #[test]
    fn test_variable_completion_definitions() {
        for (body, label, definition) in [
            ("$x = 1", "$x", "$x = 1"),
            ("$skb = (struct skb *) arg0", "$skb", "$skb = (struct skb *) arg0"),
            ("let $x: uint8 = 222", "$x", "let $x: uint8 = 222"),
            ("$x = $y + $z", "$x", "$x = $y + $z"),
            ("@map[pid] = true", "@map[]", "@map[pid] = true"),
            ("$x = 1; $x = 2", "$x", "$x = 1"),
        ] {
            let marker = if label.starts_with('$') { "$cursor" } else { "@cursor" };
            let text = format!("begin {{ {body}; {marker}; }}");
            let column = text.find(marker).unwrap() + 1;
            let content = document_content_setup(&text, 0, column);
            let result = encode_completion(content);
            let item =
                result["result"]["items"].members().find(|item| item["label"] == label).unwrap();
            let detail = if label.starts_with('$') { "scratch variable" } else { "map variable" };
            assert_eq!(item["detail"], detail);
            assert!(item["documentation"].as_str().unwrap().contains(definition));
        }

        let text = "begin { for $i : 0..10 { $cursor; } }";
        let content = document_content_setup(text, 0, text.find("$cursor").unwrap() + 1);
        let uri = content["params"]["textDocument"]["uri"].as_str().unwrap();
        let file_name = uri.rsplit('/').next().unwrap();
        let expected = format!("Definition at {file_name}:1");
        let result = encode_completion(content);
        let item = result["result"]["items"].members().find(|item| item["label"] == "$i").unwrap();
        assert!(item["documentation"].as_str().unwrap().contains(&expected));
    }

    #[test]
    fn test_completion_prefers_macro_scratch_parameter_and_keeps_locals() {
        let text = r#"
macro increment($x) {
  $x = $x + 1;
  let $local = $x + 2;
  print($local);
}
"#;
        let result = encode_completion(document_content_setup(text, 4, 9));
        let items = &result["result"]["items"];
        let mut params = items.members().filter(|item| item["label"] == "$x");
        let param = params.next().unwrap();

        assert_eq!(param["detail"], "macro scratch variable parameter");
        assert!(param["documentation"].as_str().unwrap().contains(".bt:2"));
        assert!(params.next().is_none());
        assert!(items.members().any(|item| item["label"] == "$local"));
    }

    #[test]
    fn test_completion_prefers_macro_map_parameter_over_indexed_map() {
        let text = r#"
macro show(@hits) {
  print(@hits[0]);
}

begin {
  @hits[0] = 10;
  @other[0] = 20;
  show(@other);
}
"#;
        let result = encode_completion(document_content_setup(text, 2, 9));
        let items = &result["result"]["items"];
        let mut maps = items.members().filter(|item| {
            item["label"].as_str().and_then(parser::map_variable_name) == Some("@hits")
        });
        let param = maps.next().unwrap();

        assert_eq!(param["label"], "@hits");
        assert_eq!(param["detail"], "macro map variable parameter");
        assert!(param["documentation"].as_str().unwrap().contains(".bt:2"));
        assert!(maps.next().is_none());
    }

    #[test]
    fn test_completion_for_same_named_macro_and_expression_parameter() {
        let text = r#"
macro value() { 1 }

macro show(value) {
  print(value);
}
"#;
        let result = encode_completion(document_content_setup(text, 4, 9));
        let items = &result["result"]["items"];
        let values: Vec<_> = items.members().filter(|item| item["label"] == "value").collect();
        assert_eq!(values.len(), 1);

        let param =
            values.iter().find(|item| item["kind"] == CompletionItemKind::Variable as u8).unwrap();
        assert_eq!(param["detail"], "macro expression parameter");
        assert!(param["documentation"].as_str().unwrap().contains(".bt:4"));
    }

    #[test]
    fn test_completion_for_explicit_call_with_same_named_macro_parameter() {
        let text = r#"
macro value() { 1 }

macro add(value) {
  value() + value
}
"#;
        let result = encode_completion(document_content_setup(text, 4, 3));
        let items = &result["result"]["items"];
        let mut values = items.members().filter(|item| item["label"] == "value");
        let func = values.next().unwrap();

        assert!(func["detail"].as_str().unwrap().contains("bpftrace macro"));
        assert!(values.next().is_none());
    }

    #[test]
    fn test_scratch_variable_completion_in_predicate() {
        let text = "interval:s:1 / $x / { $x = 1; }";
        let char_nr = text.find("$x").unwrap() + "$x".len();
        let json_content = document_content_setup(text, 0, char_nr);

        let result = encode_completion(json_content);

        // Scratch variables from the action are not in scope in the predicate.
        assert_eq!(result["result"]["items"], JsonValue::new_array());
    }

    #[test]
    fn test_action_completion_for_do_sys_open() {
        let text = "kprobe:do_sys_open { ";
        let json_content = document_content_setup(text, 0, text.len() - 1);

        let result = encode_completion(json_content);
        assert!(result["result"]["items"].len() > 0);

        for (name, detail) in [
            ("bswap", "synchronous function"),
            ("printf", "asynchronous function"),
            ("count", "map value function"),
        ] {
            let item =
                result["result"]["items"].members().find(|item| item["label"] == name).unwrap();
            assert_eq!(item["detail"], detail);
        }

        let functions = vec![
            "bswap", "buf", "printf", "print", "str", "signal", "strncmp", "cpu", "curtask",
            "exit", "count", "avg", "kptr", "uptr",
        ];
        check_completion_resutls(result, functions);
    }

    #[test]
    fn test_probes_completion_for_new_line() {
        let json_content = document_content_setup("", 0, 0);

        let result = encode_completion(json_content);
        assert!(result["result"]["items"].len() > 0);

        let version = bpftrace_major_minor_version();
        let items = &result["result"]["items"];
        assert_eq!(items.members().any(|item| item["label"] == "config"), version >= (0, 20));
        assert_eq!(items.members().any(|item| item["label"] == "import"), version >= (0, 25));
        for item in
            items.members().filter(|item| item["kind"] == CompletionItemKind::Interface as u8)
        {
            assert_eq!(item["detail"], "probe provider");
        }

        let prefixes = vec![
            "struct",
            "union",
            "enum",
            "iter",
            "hardware",
            "tracepoint",
            "kprobe",
            "kretprobe",
            "software",
            "rawtracepoint",
            "kfunc",
            "kretfunc",
        ];
        check_completion_resutls(result, prefixes);
    }

    #[test]
    fn test_empty_line_completion_between_config_and_import() {
        let text = r#"
config = { stack_mode = raw; }

import "helpers.bt";
begin {}
"#;
        let result = encode_completion(document_content_setup(text, 2, 0));
        let items = &result["result"]["items"];

        assert_eq!(
            items.members().any(|item| item["label"] == "import"),
            bpftrace_major_minor_version() >= (0, 25)
        );
        check_completion_resutls_negative(
            &result,
            vec!["config", "macro", "let", "kprobe", "struct", "union", "enum"],
        );
    }

    #[test]
    fn test_empty_line_completion_between_c_definitions_and_import() {
        let text = r#"
#define LIMIT 32

import "helpers.bt";
begin {}
"#;
        let result = encode_completion(document_content_setup(text, 2, 0));
        let items = &result["result"]["items"];
        let version = bpftrace_major_minor_version();

        assert_eq!(items.members().any(|item| item["label"] == "config"), version >= (0, 20));
        assert_eq!(items.members().any(|item| item["label"] == "import"), version >= (0, 25));
        check_completion_resutls_negative(&result, vec!["macro", "let", "kprobe"]);
        check_completion_resutls(result, vec!["struct", "union", "enum"]);
    }

    #[test]
    fn test_empty_line_completion_at_script_section_boundary() {
        let text = r#"
#define LIMIT 32

begin {}
"#;
        let result = encode_completion(document_content_setup(text, 2, 0));
        let items = &result["result"]["items"];
        let version = bpftrace_major_minor_version();

        assert_eq!(items.members().any(|item| item["label"] == "config"), version >= (0, 20));
        assert_eq!(items.members().any(|item| item["label"] == "import"), version >= (0, 25));
        assert_eq!(items.members().any(|item| item["label"] == "macro"), version >= (0, 24));
        assert_eq!(items.members().any(|item| item["label"] == "let"), version >= (0, 24));
        assert!(items.members().any(|item| item["label"] == "kprobe"));
        check_completion_resutls(result, vec!["struct", "union", "enum"]);
    }

    #[test]
    fn test_empty_line_completion_after_probe() {
        let text = r#"
begin {}

end {}
"#;
        let result = encode_completion(document_content_setup(text, 2, 0));
        let items = &result["result"]["items"];
        let version = bpftrace_major_minor_version();

        assert_eq!(items.members().any(|item| item["label"] == "macro"), version >= (0, 24));
        assert_eq!(items.members().any(|item| item["label"] == "let"), version >= (0, 24));
        assert!(items.members().any(|item| item["label"] == "kprobe"));
        check_completion_resutls_negative(
            &result,
            vec!["config", "import", "struct", "union", "enum"],
        );
    }

    #[test]
    fn test_empty_line_completion_before_c_definitions_end() {
        let text = r#"
#define LIMIT 32

#include <stdint.h>
begin {}
"#;
        let result = encode_completion(document_content_setup(text, 2, 0));

        let labels: Vec<_> =
            result["result"]["items"].members().filter_map(|item| item["label"].as_str()).collect();
        assert_eq!(labels, ["struct", "union", "enum"]);
    }

    #[test]
    fn test_c_definition_completion_for_prefix_before_config() {
        let text = r#"
str
config = { stack_mode = raw; }
begin {}
"#;
        let result = encode_completion(document_content_setup(text, 1, 3));

        check_completion_resutls(result, vec!["struct"]);
    }

    #[test]
    fn test_enum_completion_between_c_define_and_config() {
        let text = r#"
#define MY_MACRO 1
e
config = { stack_mode = bpftrace; }
begin {}
"#;
        let result = encode_completion(document_content_setup(text, 2, 1));

        check_completion_resutls(result, vec!["enum"]);
    }

    #[test]
    fn test_completion_inside_recovered_config_before_import() {
        let text = r#"
#define LIMIT 32
config = {
  m

import "helpers.bt";
begin {}
"#;
        let result = encode_completion(document_content_setup(text, 3, 3));

        assert!(result["result"]["items"].is_empty());
    }

    #[test]
    fn test_empty_line_completion_after_import() {
        let text = r#"
import "helpers.bt";

begin {}
"#;
        let result = encode_completion(document_content_setup(text, 2, 0));

        check_completion_resutls_negative(&result, vec!["struct", "union", "enum"]);
    }

    #[test]
    fn test_empty_line_completion_inside_c_struct() {
        let text = r#"
struct Sample {
  int value;

};
begin {}
"#;
        let result = encode_completion(document_content_setup(text, 3, 0));

        assert!(result["result"]["items"].is_empty());
    }

    #[test]
    fn test_empty_line_completion_inside_unfinished_config_before_import() {
        let text = r#"
config = {
  stack_mode = raw;

import "helpers.bt";
begin {}
"#;
        let result = encode_completion(document_content_setup(text, 3, 0));

        assert!(result["result"]["items"].members().any(|item| item["label"] == "max_probes"));
        check_completion_resutls_negative(
            &result,
            vec!["config", "import", "macro", "let", "kprobe"],
        );
    }

    #[test]
    fn test_empty_line_completion_inside_unfinished_config_at_eof() {
        let text = r#"
config = {
  stack_mode = raw;

"#;
        let result = encode_completion(document_content_setup(text, 3, 0));

        assert!(result["result"]["items"].members().any(|item| item["label"] == "max_probes"));
        check_completion_resutls_negative(
            &result,
            vec!["config", "import", "macro", "let", "kprobe"],
        );
    }

    #[test]
    fn test_empty_line_completion_after_comment_in_unfinished_config() {
        let text = r#"
config = {
  stack_mode = raw;
  // comment

"#;
        let result = encode_completion(document_content_setup(text, 4, 0));

        assert!(result["result"]["items"].members().any(|item| item["label"] == "max_probes"));
    }

    #[test]
    fn test_empty_line_completion_after_comment_in_unfinished_action() {
        let text = r#"
begin {
  $x = 1;
  // comment

"#;
        let result = encode_completion(document_content_setup(text, 4, 0));

        assert!(result["result"]["items"].members().any(|item| item["label"] == "print"));
        check_completion_resutls_negative(&result, vec!["kprobe"]);
    }

    #[test]
    fn test_empty_line_completion_after_string_in_unfinished_macro() {
        let text = r#"
macro foo(value) {
  print("hello");

"#;
        let result = encode_completion(document_content_setup(text, 3, 0));

        assert!(result["result"]["items"].members().any(|item| item["label"] == "value"));
        check_completion_resutls_negative(&result, vec!["kprobe"]);
    }

    #[cfg(all(test, feature = "live_system_tests"))]
    #[test]
    fn test_probes_completion_for_vmlinux() {
        assert_eq!(init_bpftrace(None), Ok(()));
        for text in vec!["kfunc:v", "kretfunc:v", "fentry:v", "fexit:v"].into_iter() {
            let json_content = document_content_setup(text, 0, text.len());

            let result = encode_completion(json_content);
            assert!(result["result"]["items"].len() > 0);

            check_completion_resutls(result, vec!["vmlinux"]);
        }
    }

    #[cfg(all(test, feature = "live_system_tests"))]
    #[test]
    fn test_probes_completion_for_modules() {
        assert_eq!(init_bpftrace(None), Ok(()));
        for text in vec!["kfunc:", "kretfunc:", "fentry:", "fexit:"].into_iter() {
            let json_content = document_content_setup(text, 0, text.len());

            let result = encode_completion(json_content);
            assert!(result["result"]["items"].len() > 0);

            let mut modules = Vec::new();

            let output = Command::new("lsmod").output().unwrap();
            let mod_list = String::from_utf8(output.stdout).unwrap();
            let mut count = 0;
            for line in mod_list.lines() {
                if count == 0 {
                    continue;
                }

                let module = line.split_whitespace().next().unwrap();
                modules.push(module);

                // encode completion limitation is 200 entries
                count += 1;
                if count > 200 {
                    break;
                }
            }

            check_completion_resutls(result, modules);
        }
    }

    #[cfg(all(test, feature = "live_system_tests"))]
    #[test]
    fn test_probes_completion_for_vfs_functions() {
        let text = "kfunc:vmlinux:vfs_";
        let json_content = document_content_setup(text, 0, text.len() - 1);

        let result = encode_completion(json_content);
        assert!(result["result"]["items"].len() > 0);

        let functions = vec![
            "vfs_open",
            "vfs_read",
            "vfs_write",
            "vfs_fstatat",
            "vfs_mknod",
            "vfs_llseek",
            "vfs_readv",
            "vfs_writev",
            "vfs_truncate",
            "vfs_unlink",
        ];
        check_completion_resutls(result, functions);
    }

    #[test]
    fn test_completion_for_uprobe_files_with_unicode() {
        let text = r#"
uprobe:src/𐐀/parser.rs
"#;
        let cursor = "uprobe:src/𐐀".encode_utf16().count();
        let result = encode_completion(document_content_setup(text, 1, cursor));

        check_completion_resutls(result, vec!["parser.rs"]);
    }

    #[cfg(all(test, feature = "live_system_tests"))]
    #[test]
    fn test_completion_for_uprobe_files() {
        assert_eq!(setup_bpftrace_root_permissions(), Ok(()));
        let text = "uprobe:target/debug/ ";

        let json_content = document_content_setup(text, 0, text.len() - 1);

        let result = encode_completion(json_content);
        assert!(result["result"]["items"].len() > 0);

        let functions = vec!["build/", "examples/", "bpftrace-language-server"];
        check_completion_resutls(result, functions);
    }

    #[cfg(all(test, feature = "live_system_tests"))]
    #[test]
    fn test_completion_for_uprobe_functions() {
        assert_eq!(setup_bpftrace_root_permissions(), Ok(()));
        let text = "uprobe:target/debug/bpftrace-language-server: ";

        let json_content = document_content_setup(text, 0, text.len() - 1);

        let result = encode_completion(json_content);
        assert!(result["result"]["items"].len() > 0);

        let functions = vec!["main", "__rust_try", "ts_language_abi_version", "ts_query_new"];
        check_completion_resutls(result, functions);
    }

    #[cfg(all(test, feature = "live_system_tests"))]
    #[test]
    fn test_completion_for_uprobe_args() {
        assert_eq!(setup_bpftrace_root_permissions(), Ok(()));
        let text = "u:target/debug/bpftrace-language-server:ts_query_new { args. ";

        let json_content = document_content_setup(text, 0, text.len() - 1);

        let result = encode_completion(json_content);
        assert!(result["result"]["items"].len() > 0);
        let item =
            result["result"]["items"].members().find(|item| item["label"] == "source_len").unwrap();
        assert_eq!(item["detail"], "C function parameter");
        assert_eq!(item["documentation"]["value"], "```c\nuint32_t source_len;\n```");

        let functions = vec!["language", "source", "source_len", "error_type"];
        check_completion_resutls(result, functions);
    }

    #[test]
    fn test_args_completion_for_hrtimer_base() {
        let text = r#"kfunc:vmlinux:posix_timer_fn { printf("%d\n", args.timer->base-> ); }"#;
        let json_content = document_content_setup(text, 0, text.len() - 5);

        let result = encode_completion(json_content);
        assert!(result["result"]["items"].len() > 0);

        let fields = vec!["cpu_base", "index", "clockid", "seq", "running", "active", "offset"];
        check_completion_resutls(result, fields);
    }

    #[test]
    fn test_args_completion_for_posix_cpu_clock_get() {
        let text = r#"fexit:vmlinux:posix_cpu_clock_get { args. }"#;
        let json_content = document_content_setup(text, 0, text.len() - 2);

        let result = encode_completion(json_content);
        assert!(result["result"]["items"].len() > 0);
        let clock =
            result["result"]["items"].members().find(|item| item["label"] == "clock").unwrap();
        assert_eq!(clock["detail"], "C function parameter");
        assert!(clock["documentation"]["value"].as_str().unwrap().contains("clock;"));

        let fields = vec!["tp", "clock"];
        check_completion_resutls(result, fields);
    }

    #[test]
    fn test_args_completion_posix_acl_alloc_retval() {
        let text = r#"fexit:vmlinux:posix_acl_alloc { retval-> }"#;
        let json_content = document_content_setup(text, 0, text.len() - 2);

        let result = encode_completion(json_content);
        assert!(result["result"]["items"].len() > 0);

        let fields = vec!["a_entries"];
        check_completion_resutls(result, fields);
    }

    #[test]
    fn test_args_completion_find_ge_pid_retval() {
        let text = r#"fexit:vmlinux:find_ge_pid { retval->rcu }"#;
        let json_content = document_content_setup(text, 0, text.len() - 2);

        let result = encode_completion(json_content);
        assert!(result["result"]["items"].len() > 0);

        let fields = vec!["func"];
        check_completion_resutls(result, fields);
    }

    #[test]
    fn test_args_completion_find_ge_pid_retval_anonymous() {
        let text = r#"fexit:vmlinux:find_ge_pid { retval->attr-> }"#;
        let json_content = document_content_setup(text, 0, text.len() - 2);

        let result = encode_completion(json_content);
        assert!(result["result"]["items"].len() > 0);

        let fields = vec!["attr_mask", "xattrs", "cgroupid", "exit_code", "coredump_mask"];
        check_completion_resutls(result, fields);
    }

    #[cfg(all(test, feature = "live_system_tests"))]
    #[test]
    fn test_args_completion_for_wildcard_tracepoint() {
        assert_eq!(setup_bpftrace_root_permissions(), Ok(()));

        let text = r#"tracepoint:syscalls:sys_enter_opena*, { args."#;
        let json_content = document_content_setup(text, 0, text.len());

        let result = encode_completion(json_content);
        assert_eq!(result["result"]["items"].len(), 4);
        let item = result["result"]["items"]
            .members()
            .find(|item| item["label"] == "__syscall_nr")
            .unwrap();
        assert_eq!(item["detail"], "C struct field");
        assert_eq!(item["documentation"]["value"], "```c\nint __syscall_nr;\n```");

        let fields = vec!["how", "mode", "usize"];
        check_completion_resutls_negative(&result, fields);

        let fields = vec!["dfd", "filename", "__syscall_nr"];
        check_completion_resutls(result, fields);
    }

    #[cfg(all(test, feature = "live_system_tests"))]
    #[test]
    fn test_modules_completion_for_short_tracepoint() {
        let text = r#"t:"#;
        let json_content = document_content_setup(text, 0, text.len());

        let result = encode_completion(json_content);
        assert!(result["result"]["items"].len() > 0);

        let fields =
            vec!["vmalloc", "syscalls", "timer", "notifier", "workqueue", "writeback", "dma"];
        check_completion_resutls(result, fields);
    }

    #[test]
    fn test_args_completion_for_two_vfs_write_probes() {
        let text = r#" fentry:vmlinux:vfs_write, fentry:vmlinux:vfs_writev { args. }"#;
        let json_content = document_content_setup(text, 0, text.len() - 2);

        let result = encode_completion(json_content);
        assert!(result["result"]["items"].len() == 2);

        let fields = vec!["file", "pos"];
        check_completion_resutls(result, fields);
    }

    #[test]
    fn test_args_completion_for_vfs_probes_when_parse_error() {
        let text = r#"
fentry:vmlinux:vfs_read,
fentry:vmlinux:vfs_readv,
fentry:vmlinux:vfs_write,
fentry:vmlinux:vfs_writev,
{
  printf("%p\n", args.
"#;
        let json_content = document_content_setup(text, 6, 22);

        let result = encode_completion(json_content);
        assert!(result["result"]["items"].len() == 2);

        let fields = vec!["file", "pos"];
        check_completion_resutls(result, fields);
    }

    #[cfg(all(test, feature = "live_system_tests"))]
    #[test]
    fn test_modules_completion_for_short_clk() {
        let text = r#"t:clk:"#;
        let json_content = document_content_setup(text, 0, text.len());

        let result = encode_completion(json_content);
        assert!(result["result"]["items"].len() > 0);

        let fields = vec![
            "clk_disable",
            "clk_disable_complete",
            "clk_enable",
            "clk_enable_complete",
            "clk_prepare",
            "clk_prepare_complete",
            "clk_set_max_rate",
            "clk_set_min_rate",
        ];
        check_completion_resutls(result, fields);
    }

    #[test]
    fn test_args_completion_for_struct_with_bitfield() {
        let text = r#"
fentry:vmlinux:async_schedule_node_domain {
  print(args.domain->
}
"#;
        let json_content = document_content_setup(text, 2, 21);

        let result = encode_completion(json_content);
        assert!(result["result"]["items"].len() == 2);

        assert_eq!(result["result"]["items"][1]["detail"].as_str(), Some("C struct bitfield"));
        assert_eq!(
            result["result"]["items"][1]["documentation"]["value"],
            "```c\nunsigned int registered:1;\n```"
        );
    }

    #[test]
    fn test_args_completion_for_union_field() {
        let text = r#"
fentry:vmlinux:posixtimer_send_sigqueue {
  print(args.tmr->it.
}
"#;
        let result = encode_completion(document_content_setup(text, 2, 21));
        let item = result["result"]["items"].members().find(|item| item["label"] == "cpu").unwrap();
        assert_eq!(item["detail"], "C union field");
        let docs = item["documentation"]["value"].as_str().unwrap();
        assert!(docs.starts_with("```c\nstruct cpu_timer cpu;\n```"));
        assert!(docs.contains("struct cpu_timer\n{"));
    }

    #[test]
    fn test_args_completion_for_struct_pointer() {
        let text = r#"
fentry:vmlinux:find_ge_pid {
  print(args.
}
"#;
        let result = encode_completion(document_content_setup(text, 2, 13));
        let item = result["result"]["items"].members().find(|item| item["label"] == "ns").unwrap();
        let docs = item["documentation"]["value"].as_str().unwrap();
        assert!(docs.starts_with("```c\nstruct pid_namespace *ns;\n```"));
        assert!(docs.contains("struct pid_namespace\n{"));
        assert!(
            docs.split_whitespace().collect::<Vec<_>>().join(" ").contains("unsigned int level;")
        );
    }

    #[test]
    fn test_args_completion_for_union_type() {
        let text = r#"
fentry:vmlinux:posixtimer_send_sigqueue {
  print(args.tmr->
}
"#;
        let result = encode_completion(document_content_setup(text, 2, 18));
        let item = result["result"]["items"].members().find(|item| item["label"] == "it").unwrap();
        let docs = item["documentation"]["value"].as_str().unwrap();
        assert!(docs.contains("union \n{"));
        assert!(
            docs.split_whitespace().collect::<Vec<_>>().join(" ").contains("struct cpu_timer cpu;")
        );
    }

    #[test]
    fn test_args_builtin_completion() {
        let text = r#"
fentry:vmlinux:find_ge_pid {
  print(ar
}
"#;
        let result = encode_completion(document_content_setup(text, 2, 10));
        let item =
            result["result"]["items"].members().find(|item| item["label"] == "args").unwrap();
        assert_eq!(item["kind"], CompletionItemKind::Variable as u8);
        assert_eq!(item["detail"], "builtin variable");
        assert!(
            item["documentation"]["value"]
                .as_str()
                .unwrap()
                .starts_with("Struct representing arguments of find_ge_pid\n\n")
        );
    }

    #[test]
    fn test_args_builtin_completion_for_multiple_probes() {
        let text = r#"
fentry:vmlinux:vfs_write, fentry:vmlinux:vfs_writev {
  print(ar
}
"#;
        let result = encode_completion(document_content_setup(text, 2, 10));
        let item =
            result["result"]["items"].members().find(|item| item["label"] == "args").unwrap();
        assert_eq!(item["detail"], "builtin variable");
        assert!(
            item["documentation"]["value"].as_str().unwrap().starts_with(
                "Struct representing common arguments of vfs_write and vfs_writev\n\n"
            )
        );
    }

    #[test]
    fn test_probe_arg_bitfield_completion() {
        let items = items_from_probe_args(
            ["unsigned int registered:1".to_owned()].into_iter(),
            "tracepoint:example:probe",
        );
        assert_eq!(items[0]["label"], "registered");
        assert_eq!(items[0]["detail"], "C struct bitfield");
        assert_eq!(items[0]["documentation"]["value"], "```c\nunsigned int registered:1;\n```");
    }

    #[test]
    fn test_probe_arg_struct_pointer_completion() {
        let items = items_from_probe_args(
            ["struct pid_namespace * ns".to_owned()].into_iter(),
            "tracepoint:example:probe",
        );
        let docs = items[0]["documentation"]["value"].as_str().unwrap();
        assert!(docs.starts_with("```c\nstruct pid_namespace * ns;\n```"));
        assert!(docs.contains("struct pid_namespace\n{"));
        assert!(
            docs.split_whitespace().collect::<Vec<_>>().join(" ").contains("unsigned int level;")
        );
    }

    #[test]
    fn test_uprobe_arg_struct_pointer_completion() {
        let items = items_from_probe_args(
            ["struct file * f".to_owned()].into_iter(),
            "uprobe:/bin/example:read_file",
        );
        assert_eq!(items[0]["detail"], "C function parameter");
        assert_eq!(items[0]["documentation"]["value"], "```c\nstruct file * f;\n```");
    }

    #[test]
    fn test_rawtracepoint_parameter_completion() {
        for probe in ["rawtracepoint:fuse:fuse_request_end", "rt:fuse:fuse_request_end"] {
            let items =
                items_from_probe_args(["struct fuse_req * req".to_owned()].into_iter(), probe);
            assert_eq!(items[0]["label"], "req");
            assert_eq!(items[0]["detail"], "C function parameter");
        }
    }

    #[test]
    fn test_kretprobe_retval_completion() {
        let text = r#"
kretprobe:vmlinux:posix_timer_fn {
  print(retv
}
"#;
        let json_content = document_content_setup(text, 2, 14);

        let result = encode_completion(json_content);
        let item =
            result["result"]["items"].members().find(|item| item["label"] == "retval").unwrap();
        assert_eq!(item["kind"], CompletionItemKind::Variable as u8);
        assert_eq!(item["detail"], "builtin variable");
        assert!(
            item["documentation"]["value"]
                .as_str()
                .unwrap()
                .starts_with("Return value of posix_timer_fn\n\n")
        );

        check_completion_resutls(result, vec!["retval"]);
    }

    #[test]
    fn test_kprobe_arg_n_completion() {
        let text = r#"
k:posix_acl_from_xattr {
  print(a
}
"#;
        let json_content = document_content_setup(text, 2, 10);

        let result = encode_completion(json_content);

        check_completion_resutls_negative(&result, vec!["arg4", "arg5", "arg9", "args", "retval"]);
        check_completion_resutls(result, vec!["arg0", "arg1", "arg2"]);
    }

    #[test]
    fn test_config_variables_completion() {
        let text = r#"config = {  }"#;
        let json_content = document_content_setup(text, 0, text.len() - 2);

        let result = encode_completion(json_content);
        assert!(result["result"]["items"].len() > 0);
        for item in result["result"]["items"].members() {
            assert_eq!(item["detail"], "config variable");
        }

        let fields = vec![
            "stack_mode",
            "missing_probes",
            "log_size",
            "license",
            "max_probes",
            "print_maps_on_exit",
        ];
        check_completion_resutls(result, fields);
    }

    #[cfg(all(test, feature = "live_system_tests"))]
    #[test]
    fn test_cma_tracepoint_page_completion() {
        assert_eq!(setup_bpftrace_root_permissions(), Ok(()));

        let text = r#"
tracepoint:cma:cma_release {
  print(args.page->
}
"#;
        let json_content = document_content_setup(text, 2, 19);

        let result = encode_completion(json_content);
        assert!(result["result"]["items"].len() > 0);

        let fields = vec![
            "pp",
            "pp_magic",
            "lru",
            "flags",
            "mapping",
            "callback_head",
            "page_type",
            "private",
            "_refcount",
        ];
        check_completion_resutls(result.clone(), fields);
    }

    #[cfg(all(test, feature = "live_system_tests"))]
    #[ignore] // Works on bpftrace version >= 0.25
    #[test]
    fn test_rawtracepoint_args_completion() {
        assert_eq!(init_bpftrace(None), Ok(()));

        let (major, minor) = bpftrace_major_minor_version();
        assert!(major >= 1 || minor >= 25);

        assert_eq!(setup_bpftrace_root_permissions(), Ok(()));

        let text = r#"rt:fuse:fuse_request_end { args."#;

        let json_content = document_content_setup(text, 0, text.len());

        let result = encode_completion(json_content);
        assert_eq!(result["result"]["items"].len(), 1);

        let fields = vec!["req"];
        check_completion_resutls(result, fields);
    }

    #[cfg(all(test, feature = "live_system_tests"))]
    #[ignore] // Works on bpftrace version >= 0.25
    #[test]
    fn test_rawtracepoint_struct_competion() {
        assert_eq!(init_bpftrace(None), Ok(()));
        assert_eq!(setup_bpftrace_root_permissions(), Ok(()));

        let (major, minor) = bpftrace_major_minor_version();
        assert!(major >= 1 || minor >= 25);

        let text = r#"
rawtracepoint:vmlinux:xhci_queue_trb {
  print(args.ring->);
}
"#;
        let json_content = document_content_setup(text, 2, 19);

        let result = encode_completion(json_content);
        assert!(result["result"]["items"].len() > 0);

        let fields = vec![
            "first_seg",
            "last_seg",
            "enqueue",
            "enq_seg",
            "dequeue",
            "td_list",
            "cycle_state",
            "stream_id",
        ];
        check_completion_resutls(result.clone(), fields);
    }

    #[cfg(all(test, feature = "live_system_tests"))]
    #[test]
    fn test_missing_right_bracket_action() {
        assert_eq!(setup_bpftrace_root_permissions(), Ok(()));

        let text = r#"t:syscalls:sys_enter_bpf { args."#;
        let json_content = document_content_setup(text, 0, text.len());
        let result = encode_completion(json_content);
        assert!(result["result"]["items"].len() > 0);

        let fields = vec!["size", "cmd", "uattr"];
        check_completion_resutls(result, fields);
    }

    #[cfg(all(test, feature = "live_system_tests"))]
    #[test]
    fn test_missing_left_bracket_action() {
        assert_eq!(setup_bpftrace_root_permissions(), Ok(()));

        let text = r#"t:syscalls:sys_enter_bpf args. }"#;
        let json_content = document_content_setup(text, 0, text.len() - 2);
        let result = encode_completion(json_content);
        assert!(result["result"]["items"].len() > 0);

        let fields = vec!["size", "cmd", "uattr"];
        check_completion_resutls(result, fields);
    }

    #[test]
    fn test_completion_inside_string() {
        let text = r#"
fentry:mac80211:ieee80211_check_fast_xmit_iface {
  printf("Frag threshold %x\n", args.sdata->local.hw.wiphy->frag_threshold)
}
    "#;
        let json_content = document_content_setup(text, 2, 15);
        let result = encode_completion(json_content);
        assert_eq!(result["result"]["items"].len(), 0);
    }
}
