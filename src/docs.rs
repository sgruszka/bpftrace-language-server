use std::path::Path;
use tree_sitter::Node;

use crate::args::find_common_args_by_cmd;
use crate::btf_rd::{Btf, BtfComposite, BtfResolvedType, BtfVariable, BtfVariableKind};
use crate::btf_rd::{
    btf_item_to_str, btf_iterate_function_args, btf_resolve_container_members, btf_resolve_variable,
};
use crate::imports::SourceDefine;
use crate::log_mod::{self, DOCUM};
use crate::parser;
use crate::probes::{
    Probes, is_rawtracepoint_probe, is_tracepoint_probe, is_uprobe, probe_use_btf,
};
use crate::{log_dbg, log_err};

#[derive(Default)]
pub struct ItemInfo {
    pub name: String,
    pub detail: String,
    pub docs: String,
}

impl ItemInfo {
    pub fn builtin_variable(name: &str) -> Self {
        Self { name: name.to_owned(), detail: "builtin variable".to_owned(), docs: String::new() }
    }
}

pub fn source_file_name(uri: &str) -> &str {
    let path = uri.strip_prefix("file://").unwrap_or(uri);
    Path::new(path).file_name().and_then(|name| name.to_str()).unwrap_or(path)
}

pub fn get_details_for_c_define(def: &SourceDefine) -> Option<ItemInfo> {
    let directive = def.src.text.get(def.define.range.clone())?;
    let name = def.define.name;
    let file_name = source_file_name(def.src.uri);
    let line = crate::byte_to_position(def.src.text, def.define.range.start).row + 1;
    Some(ItemInfo {
        name: name.to_owned(),
        detail: "C macro".to_owned(),
        docs: format!("Definition at {file_name}:{line}\n```c\n{directive}\n```"),
    })
}

pub fn get_details_for_variable(
    var_name: &str,
    node: &Node,
    text: &str,
    file_name: &str,
) -> Option<ItemInfo> {
    let is_macro_param = node.parent().is_some_and(|parent| parent.kind() == "macro_parameters");
    let kind = match (node.kind(), is_macro_param) {
        ("map_variable", true) => "macro map variable parameter",
        ("scratch_variable", true) => "macro scratch variable parameter",
        ("identifier", true) => "macro expression parameter",
        ("map_variable", false) => "map variable",
        ("scratch_variable", false) => "scratch variable",
        _ => return None,
    };
    let location = format!("Definition at {file_name}:{}", node.start_position().row + 1);
    let docs = parser::node_to_variable_definition(node, text)
        .map(|definition| format!("{location}\n```\n{definition}\n```"))
        .unwrap_or(location);
    Some(ItemInfo { name: var_name.to_owned(), detail: kind.to_owned(), docs })
}

pub fn get_details_for_macro(node: &Node, text: &str, file_name: &str) -> Option<ItemInfo> {
    if node.kind() != "macro_definition" {
        return None;
    }

    let name = node.child_by_field_name("name")?.utf8_text(text.as_bytes()).ok()?;
    let parameters = node.child_by_field_name("parameters")?;
    let mut cursor = parameters.walk();
    let parameters = parameters
        .named_children(&mut cursor)
        .filter(|parameter| !parameter.is_extra())
        .map(|parameter| parameter.utf8_text(text.as_bytes()))
        .collect::<Result<Vec<_>, _>>()
        .ok()?
        .join(", ");
    let line = node.start_position().row + 1;
    let docs = format!("Definition at {file_name}:{line}\n```\nmacro {name}({parameters})\n```");
    Some(ItemInfo { name: name.to_owned(), detail: "bpftrace macro".to_owned(), docs })
}

fn is_anonymous_type(res_type: &BtfResolvedType) -> bool {
    res_type.type_prefix == "struct " || res_type.type_prefix == "union "
}

pub fn args_to_block(args: &Vec<String>, hover: bool) -> String {
    let mut docs = String::new();

    let c_open;
    let c_close;
    if hover {
        c_open = "```c \n";
        c_close = "";
    } else {
        c_open = "```c \n";
        c_close = "\n"
    }

    docs.push_str(&format!("{}{{\n", c_open));
    for arg in args {
        docs.push_str(&format!("{:<indent$}{};\n", "", arg.trim(), indent = 2));
    }
    docs.push_str(&format!("}}{}", c_close));

    docs
}

pub fn args_to_func_proto(func_name: &str, args: &[String]) -> String {
    let mut proto = String::new();

    let first_arg = if args.len() > 1 { &args[0] } else { "" };
    proto.push_str(&format!("void {}({}", func_name, first_arg));

    for arg in args.iter().skip(1) {
        proto.push_str(&format!(", {}", arg.trim()));
    }

    proto.push_str(")\n");

    proto
}

// Structure/union members
fn members_to_lines(
    btf: &Btf,
    actual_type: &BtfComposite,
    indent: usize,
    need_field_aligment: bool,
    lines: &mut Vec<(usize, bool, bool, String, String, String)>,
) -> usize {
    let mut max_type_width = 0;
    for member in actual_type.members.iter() {
        let Some(member_type) = btf_resolve_variable(btf, member) else {
            log_err!("Failed to resolve BTF type {}", member.type_id);
            continue;
        };

        if is_anonymous_type(&member_type) {
            if let Some(sub_type) = member_type.actual_type.as_ref() {
                lines.push((
                    indent,
                    false,
                    false,
                    format!("{}{{", member_type.type_prefix),
                    "".to_string(),
                    "".to_string(),
                ));

                members_to_lines(btf, sub_type, indent + 1, false, lines);

                lines.push((
                    indent,
                    !member.name.is_empty() && need_field_aligment,
                    true,
                    "}".to_string(),
                    if member.name.is_empty() {
                        "".to_string()
                    } else {
                        format!(" {}", member.name)
                    },
                    member_type.type_suffix,
                ));

                continue;
            } else {
                log_err!(
                    "Failed to get anonymous struct/union members for id {} (actual type id {})",
                    member_type.type_id,
                    member_type.actual_type_id,
                );
                continue;
            }
        } else if need_field_aligment {
            let width = member_type.type_prefix.len() + 1;
            if width > max_type_width {
                max_type_width = width;
            }
        }

        let left_indent = indent;
        let type_name;
        let var_name;

        let type_suffix = if let Some(bits) = member.bits {
            format!(":{}", bits)
        } else {
            member_type.type_suffix
        };

        if member_type.type_prefix.ends_with("(*") {
            // Function pointer;
            type_name = member_type.type_prefix.replace("(*", "");
            var_name = format!(" (*{}", member.name);
        } else {
            type_name = member_type.type_prefix;
            var_name = format!(" {}", member.name);
        }

        lines.push((left_indent, need_field_aligment, true, type_name, var_name, type_suffix))
    }

    max_type_width
}

// Structure/union members
fn members_to_string(btf: &Btf, actual_type: &BtfComposite) -> String {
    let mut lines = Vec::new();
    let mut out_str = String::new();

    let max_type_width = members_to_lines(btf, actual_type, 1, true, &mut lines);

    for l in lines {
        let (indent, alignment, semicolon, type_name, var_name, type_suffix) = l;
        let line_str = format!(
            "{:<left_indent$}{:<width$}{}{}{}\n",
            "",
            type_name,
            var_name,
            type_suffix,
            if semicolon { ";" } else { "" },
            left_indent = indent * 8,
            width = if alignment { max_type_width } else { 0 }
        );

        out_str.push_str(&line_str);
    }

    out_str
}

fn get_args_docs(probes_vec: &[String]) -> String {
    if probes_vec.len() > 1 {
        let (_, name1) = probes_vec[0].rsplit_once(":").unwrap_or_default();
        let (_, name2) = probes_vec[1].rsplit_once(":").unwrap_or_default();
        if probes_vec.len() > 2 {
            format!("Struct representing common arguments of {}, {}, ...", name1, name2)
        } else {
            format!("Struct representing common arguments of {} and {}", name1, name2)
        }
    } else if probes_vec.len() == 1 {
        let common = if probes_vec[0].contains("*") { " common " } else { " " };
        let (_, name) = probes_vec[0].rsplit_once(":").unwrap_or_default();

        format!("Struct representing{}arguments of {}", common, name)
    } else {
        String::new()
    }
}

fn declaration_docs(declaration: &str) -> String {
    format!("```c\n{declaration};\n```")
}

pub fn get_details_for_btf_field(
    btf: &Btf,
    member: &BtfVariable,
    res_type: Option<&BtfResolvedType>,
) -> ItemInfo {
    let is_bitfield = member.bits.is_some()
        || res_type.is_some_and(|res_type| res_type.type_suffix.starts_with(':'));
    let detail = match (member.kind, is_bitfield) {
        (Some(BtfVariableKind::FunctionParameter), _) => "C function parameter",
        (Some(BtfVariableKind::UnionField), true) => "C union bitfield",
        (Some(BtfVariableKind::UnionField), false) => "C union field",
        (Some(BtfVariableKind::StructField) | None, true) => "C struct bitfield",
        (Some(BtfVariableKind::StructField) | None, false) => "C struct field",
    };
    let mut docs = res_type
        .map(|res_type| declaration_docs(&btf_item_to_str(res_type, Some(member))))
        .unwrap_or_default();
    if let Some(actual_type) = res_type.and_then(|res_type| res_type.actual_type.as_ref()) {
        append_composite_docs(&mut docs, btf, actual_type, false);
    }
    ItemInfo { name: member.name.clone(), detail: detail.to_owned(), docs }
}

pub fn get_details_for_probe_arg(arg: &str, probe: &str) -> Option<ItemInfo> {
    let arg = arg.trim();
    let (declaration, detail) = match arg.rsplit_once(':') {
        Some((declaration, bits)) if bits.trim().parse::<u32>().is_ok() => {
            (declaration.trim_end(), "C struct bitfield")
        }
        _ => (arg, "C struct field"),
    };
    let (_, name) = declaration.rsplit_once(char::is_whitespace)?;
    let detail = if probe_use_btf(probe) || is_uprobe(probe) || is_rawtracepoint_probe(probe) {
        "C function parameter"
    } else {
        detail
    };
    let mut item_info =
        ItemInfo { name: name.to_owned(), detail: detail.to_owned(), docs: declaration_docs(arg) };
    let is_kernel_probe =
        probe_use_btf(probe) || is_tracepoint_probe(probe) || is_rawtracepoint_probe(probe);
    if is_kernel_probe
        && arg.split_whitespace().any(|token| matches!(token, "struct" | "union"))
        && let Some((btf, _, res_type)) =
            btf_resolve_container_members(std::iter::once(arg.to_owned()), vec!["args", ".", name])
        && let Some(actual_type) = res_type.actual_type.as_ref()
    {
        append_composite_docs(&mut item_info.docs, &btf, actual_type, false);
    }
    Some(item_info)
}

fn append_composite_docs(docs: &mut String, btf: &Btf, actual_type: &BtfComposite, is_args: bool) {
    if is_args {
        docs.push_str("\n\n```c\nstruct {\n");
    } else {
        docs.push_str(&format!("\n\n```c\n{}\n{{\n", actual_type.type_name));
    }
    docs.push_str(&members_to_string(btf, actual_type));
    docs.push_str(if is_args { "} args;\n```" } else { "};\n```" });
}

fn unresolved_probe_details(name: &str, is_builtin: bool) -> ItemInfo {
    let detail = if is_builtin { "builtin variable" } else { "C field" };
    ItemInfo {
        name: name.to_owned(),
        detail: detail.to_owned(),
        docs: "Probe list did not resolve to any probes, no valid arguments".to_owned(),
    }
}

pub fn get_details_by_btf(probes: &Probes, field_expr: Vec<&str>) -> Option<ItemInfo> {
    log_dbg!(
        DOCUM,
        "Looking for details of field expression '{:?}' with probes '{:?}' using BTF",
        field_expr,
        probes.probes_vec
    );

    let name = *field_expr.last()?;
    let is_args = matches!(field_expr.as_slice(), ["args"]);
    let is_retval = matches!(field_expr.as_slice(), ["retval" | "retval()"]);

    if probes.probes_vec.is_empty() {
        return Some(unresolved_probe_details(name, is_args || is_retval));
    }

    let (btf, resolved_func) = probes.btf_probe_args.as_ref()?;
    let (res_var, res_type) = btf_iterate_function_args(btf, resolved_func, field_expr)?;
    let mut item_info = if is_args {
        let mut item_info = ItemInfo::builtin_variable(name);
        item_info.docs = get_args_docs(&probes.probes_vec);
        item_info
    } else if is_retval {
        let mut item_info = ItemInfo::builtin_variable(name);
        let declaration = btf_item_to_str(&res_type, Some(&res_var));
        item_info.docs =
            format!("Return value of {}\n\n{}", resolved_func.name, declaration_docs(&declaration));
        item_info
    } else {
        return Some(get_details_for_btf_field(btf, &res_var, Some(&res_type)));
    };

    if let Some(actual_type) = res_type.actual_type {
        append_composite_docs(&mut item_info.docs, btf, &actual_type, is_args);
    }

    Some(item_info)
}

pub fn get_details_by_cmd(probes: &Probes, field_expr: Vec<&str>) -> Option<ItemInfo> {
    log_dbg!(
        DOCUM,
        "Looking for details of field expression '{:?}' with probes '{:?}' using command line",
        field_expr,
        probes.probes_vec
    );

    let name = *field_expr.last()?;
    let is_args = matches!(field_expr.as_slice(), ["args"]);

    if probes.probes_vec.is_empty() {
        return Some(unresolved_probe_details(name, is_args));
    }

    let probe_args = find_common_args_by_cmd(&probes.probes_vec)?;

    log_dbg!(DOCUM, "Found probe args by command: {:?}\n", probe_args);

    if is_args {
        let mut item_info = ItemInfo::builtin_variable(name);
        item_info.docs = get_args_docs(&probes.probes_vec);
        item_info.docs.push_str("\n\n```c\nstruct {\n");
        for arg in probe_args {
            item_info.docs.push_str(&format!("{:<indent$}{};\n", "", arg.trim(), indent = 8));
        }
        item_info.docs.push_str("} args;\n```");
        return Some(item_info);
    }

    if matches!(field_expr.as_slice(), ["args", "." | "->", _]) {
        let probe = probes.probes_vec.first()?;
        if let Some(item_info) = probe_args
            .iter()
            .filter_map(|arg| get_details_for_probe_arg(arg, probe))
            .find(|arg| arg.name == name)
        {
            return Some(item_info);
        }
    }

    let (btf, res_var, res_type) =
        btf_resolve_container_members(probe_args.into_iter(), field_expr)?;
    Some(get_details_for_btf_field(&btf, &res_var, Some(&res_type)))
}
