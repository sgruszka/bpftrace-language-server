use std::{
    ops::Range,
    sync::{LazyLock, Mutex},
};

use tree_sitter::{Node, Parser, Point, Query, QueryCursor, StreamingIterator, Tree};

use crate::c_parser;
use crate::cmd_mod::bpftrace_major_minor_version;
use crate::log_mod::{self, PARSE};
use crate::{log_dbg, log_err};

struct BpftraceParser {
    parser: Mutex<Parser>,
    syntax_location: Option<Query>,
    function_calls: Option<Query>,
    identifiers: Option<Query>,
    map_variables: Option<Query>,
    scratch_variables: Option<Query>,
    error_location: Option<Query>,
    errors: Option<Query>,
    map_assignments: Option<Query>,
}

static BPFTRACE_PARSER: LazyLock<BpftraceParser> = LazyLock::new(|| {
    let language = tree_sitter_bpftrace::LANGUAGE.into();
    let mut parser = Parser::new();
    parser.set_language(&language).expect("Error loading bpftrace grammar");

    let compile = |source: &str| match Query::new(&language, source) {
        Ok(query) => Some(query),
        Err(error) => {
            log_err!("Failed to compile bpftrace query: {error}");
            None
        }
    };

    BpftraceParser {
        parser: Mutex::new(parser),
        syntax_location: compile(
            r#"
            [
                (probes_list) @probe_list
                (predicate) @predicate
                (action) @action
                (block_comment) @block_comment
                (line_comment) @line_comment
                (string_literal) @string_literal
                (macro_definition) @macro_definition
                (map_declaration) @map_declaration
                (config_block) @config_block
                (c_struct) @c_struct
                (c_union) @c_union
                (c_enum) @c_enum
            ]
            "#,
        ),
        function_calls: compile("(call_expression function: (identifier) @func_identifier)"),
        identifiers: compile("(identifier) @identifier"),
        map_variables: compile("(map_variable) @map_variable"),
        scratch_variables: compile("(scratch_variable) @scratch_variable"),
        error_location: compile("(ERROR) @ERROR"),
        errors: compile("[(ERROR) @ERROR (MISSING) @MISSING]"),
        map_assignments: compile(
            "[(assignment_statement left: (map_variable) @definition)
              (map_declaration (map_variable) @definition)]",
        ),
    }
});

pub fn init() {
    LazyLock::force(&BPFTRACE_PARSER);
}

pub fn parse(text: &str) -> Option<Tree> {
    BPFTRACE_PARSER.parser.lock().unwrap().parse(text.as_bytes(), None)
}

// Syntax tree nodes we are interested in in context of completion
#[derive(Debug, PartialEq)]
pub enum SyntaxLocation {
    SourceFile,
    Comment,
    String,
    ConfigBlock,
    ProbesList,
    Predicate,
    Action,
    MacroDefinition,
    MapDeclaration,
    CDefinition,
}

#[derive(PartialEq)]
enum Position {
    Before,
    Within,
    After,
}

fn postition_relative_to_node(node: &Node, line_nr: usize, char_nr: usize) -> Position {
    let start = node.start_position();
    let end = node.end_position();

    if line_nr < start.row {
        return Position::Before;
    }
    if line_nr > end.row {
        return Position::After;
    }
    if line_nr == start.row && char_nr < start.column {
        return Position::Before;
    }
    if line_nr == end.row && char_nr >= end.column {
        return Position::After;
    }

    Position::Within
}

fn postion_before_next_sibling(node: &Node, line_nr: usize, char_nr: usize) -> bool {
    if let Some(next_sibling) = node.next_sibling()
        && postition_relative_to_node(&next_sibling, line_nr, char_nr) == Position::Before
    {
        return true;
    }

    false
}

fn node_to_syntax_location(node: &Node) -> SyntaxLocation {
    match node.kind() {
        "block_comment" => SyntaxLocation::Comment,
        "line_comment" => SyntaxLocation::Comment,
        "string_literal" => SyntaxLocation::String,
        "config_block" => SyntaxLocation::ConfigBlock,
        "probes_list" => SyntaxLocation::ProbesList,
        "predicate" => SyntaxLocation::Predicate,
        "action" => SyntaxLocation::Action,
        "macro_definition" => SyntaxLocation::MacroDefinition,
        "map_declaration" => SyntaxLocation::MapDeclaration,
        "c_struct" => SyntaxLocation::CDefinition,
        "c_union" => SyntaxLocation::CDefinition,
        "c_enum" => SyntaxLocation::CDefinition,
        _ => SyntaxLocation::SourceFile,
    }
}

// Preserve the previous syntax location in trailing whitespace when parsing
// an incomplete construct
fn recover_incomplete_node(node: Node, line_nr: usize, char_nr: usize) -> Option<Node> {
    // The last capture may be a comment or string inside an incomplete node.
    // Walk up to the nearest enclosing syntax location with a missing token.
    std::iter::successors(Some(node), Node::parent).find(|node| {
        if node_to_syntax_location(node) == SyntaxLocation::SourceFile || !node.has_error() {
            return false;
        }

        // A macro's closing brace belongs to its body block.
        let body = node.child_by_field_name("body").unwrap_or(*node);
        let last = body.child(body.child_count().saturating_sub(1));

        last.is_some_and(|last| last.is_missing())
            && std::iter::successors(Some(*node), Node::parent).all(|parent| {
                parent.next_sibling().is_none()
                    || postion_before_next_sibling(&parent, line_nr, char_nr)
            })
    })
}

pub fn find_syntax_location<'t>(
    text: &str,
    tree: &'t Tree,
    line_nr: usize,
    char_nr: usize,
) -> (SyntaxLocation, Node<'t>) {
    let mut ret = (SyntaxLocation::SourceFile, tree.root_node());

    let Some(query) = BPFTRACE_PARSER.syntax_location.as_ref() else {
        return ret;
    };

    let mut query_cursor = QueryCursor::new();
    let mut matches = query_cursor.matches(query, tree.root_node(), text.as_bytes());

    let mut current_node: Option<Node> = None;

    'matches_loop: while let Some(m) = matches.next() {
        for cap in m.captures() {
            let node = cap.node;

            let pos = postition_relative_to_node(&node, line_nr, char_nr);

            if pos == Position::Within {
                ret = (node_to_syntax_location(&node), node);
            } else if pos == Position::Before {
                break 'matches_loop;
            }

            current_node = Some(node);
        }
    }

    if ret.0 == SyntaxLocation::SourceFile
        && let Some(node) = current_node
        && let Some(node) = recover_incomplete_node(node, line_nr, char_nr)
    {
        return (node_to_syntax_location(&node), node);
    }

    ret
}

pub fn find_global_imports(root: Node) -> Vec<Node> {
    let end = script_section_bounds(&root).body_start;
    let mut imports = Vec::new();
    global_imports_downto_pos(root, end, &mut imports);
    imports
}

pub fn find_import_paths(root: Node, text: &str) -> Vec<String> {
    find_global_imports(root)
        .into_iter()
        .filter_map(|imp| {
            let mut cursor = imp.walk();
            let node =
                imp.named_children(&mut cursor).find(|node| node.kind() == "string_literal")?;
            if node.has_error() {
                return None;
            }
            let path = node.utf8_text(text.as_bytes()).ok()?;
            Some(path.strip_prefix('"')?.strip_suffix('"')?.to_owned())
        })
        .collect()
}

fn global_imports_downto_pos<'t>(node: Node<'t>, end: Option<Point>, imports: &mut Vec<Node<'t>>) {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if end.is_some_and(|end| child.start_position() >= end) {
            break;
        }

        // Error recovery can split the preamble or wrap it in an ERROR node.
        match child.kind() {
            "import_statement" => imports.push(child),
            "preamble" | "ERROR" => global_imports_downto_pos(child, end, imports),
            _ => (),
        }
    }
}

fn position_to_node<'t>(main_node: &Node<'t>, line_nr: usize, char_nr: usize) -> Option<Node<'t>> {
    let p = Point { column: char_nr, row: line_nr };

    main_node.descendant_for_point_range(p, p)
}

fn location_within_query_match<'t>(
    text: &str,
    root_node: &Node<'t>,
    query: &Query,
    line_nr: usize,
    char_nr: usize,
) -> Option<Node<'t>> {
    let mut query_cursor = QueryCursor::new();
    let mut matches = query_cursor.matches(query, *root_node, text.as_bytes());

    'matches_loop: while let Some(m) = matches.next() {
        for cap in m.captures() {
            let node = cap.node;

            let pos = postition_relative_to_node(&node, line_nr, char_nr);

            if pos == Position::Within {
                return Some(node);
            } else if pos == Position::Before {
                break 'matches_loop;
            }
        }
    }

    None
}

pub fn is_location_call<'t>(
    text: &str,
    main_node: &'t Node,
    line_nr: usize,
    char_nr: usize,
) -> Option<Node<'t>> {
    let query = BPFTRACE_PARSER.function_calls.as_ref()?;
    location_within_query_match(text, main_node, query, line_nr, char_nr)
}

pub fn is_location_simple_call<'t>(
    text: &str,
    main_node: &'t Node,
    line_nr: usize,
    char_nr: usize,
) -> Option<Node<'t>> {
    is_location_call(text, main_node, line_nr, char_nr).filter(is_simple_callee_identifier)
}

#[allow(dead_code)]
pub fn is_location_namespaced_call<'t>(
    text: &str,
    main_node: &'t Node,
    line_nr: usize,
    char_nr: usize,
) -> Option<Node<'t>> {
    is_location_call(text, main_node, line_nr, char_nr).filter(is_namespaced_callee_identifier)
}

fn call_namespace<'t>(ident: &Node<'t>) -> Option<&'t str> {
    ident.parent()?.child_by_field_name("namespace").map(|node| node.kind())
}

pub fn is_callee_identifier(node: &Node) -> bool {
    node.parent().is_some_and(|parent| {
        parent.kind() == "call_expression" && parent.child_by_field_name("function") == Some(*node)
    })
}

pub fn is_simple_callee_identifier(node: &Node) -> bool {
    is_callee_identifier(node) && call_namespace(node).is_none()
}

pub fn is_namespaced_callee_identifier(node: &Node) -> bool {
    is_callee_identifier(node) && call_namespace(node).is_some()
}

pub fn is_bare_builtin(name: &str) -> bool {
    matches!(name, "args" | "ctx" | "kstack" | "nsecs" | "pid" | "tid" | "ustack")
        || name
            .strip_prefix("arg")
            .is_some_and(|suffix| !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit()))
}

fn is_type_node(node: &Node) -> bool {
    matches!(
        node.kind(),
        "type_specifier"
            | "struct_type"
            | "enum_type"
            | "pointer_type"
            | "array_type"
            | "integer_type"
            | "string_type"
    )
}

pub fn is_location_type<'t>(
    main_node: &'t Node,
    line_nr: usize,
    char_nr: usize,
) -> Option<Node<'t>> {
    let mut node = position_to_node(main_node, line_nr, char_nr)?;
    if node.is_extra() {
        return None;
    }

    let mut type_node = is_type_node(&node).then_some(node);
    while let Some(parent) = node.parent() {
        if is_type_node(&parent) {
            type_node = Some(parent);
            node = parent;
        } else {
            if parent.child_by_field_name("type") == Some(node) {
                type_node = Some(node);
            }
            break;
        }
    }

    type_node
}

pub fn is_location_import_statement<'t>(
    main_node: &Node<'t>,
    line_nr: usize,
    char_nr: usize,
) -> Option<Node<'t>> {
    let node = position_to_node(main_node, line_nr, char_nr)?;
    std::iter::successors(Some(node), Node::parent).find(|node| node.kind() == "import_statement")
}

fn identifier_at<'t>(main_node: &Node<'t>, line_nr: usize, char_nr: usize) -> Option<Node<'t>> {
    let node = position_to_node(main_node, line_nr, char_nr)?;
    if node.kind() == "identifier" {
        return Some(node);
    }

    // Some identifiers contain a keyword token, such as helper or kfunc.
    node.parent().filter(|parent| parent.kind() == "identifier")
}

pub fn is_location_identifier<'t>(
    main_node: &Node<'t>,
    line_nr: usize,
    char_nr: usize,
) -> Option<Node<'t>> {
    let node = identifier_at(main_node, line_nr, char_nr)?;

    // Skip field names and `offsetof` operands to avoid treating them as builtins.
    // For example, `comm` names a struct member in '$task->comm' and in 'offsetof(struct task_struct, comm)'
    let parent = node.parent()?;
    if parent.kind() == "offsetof_expression" || parent.child_by_field_name("field") == Some(node) {
        return None;
    }

    Some(node)
}

pub fn is_location_record_field<'t>(
    main_node: &'t Node,
    line_nr: usize,
    char_nr: usize,
) -> Option<Node<'t>> {
    record_field_parent(identifier_at(main_node, line_nr, char_nr)?)
}

pub fn is_location_offsetof_expression<'t>(
    main_node: &Node<'t>,
    line_nr: usize,
    char_nr: usize,
) -> Option<Node<'t>> {
    let node = position_to_node(main_node, line_nr, char_nr)?;
    std::iter::successors(Some(node), Node::parent)
        .find(|node| node.kind() == "offsetof_expression")
}

fn record_field_parent(node: Node) -> Option<Node> {
    let record = node.parent()?;
    if record.kind() != "record" {
        return None;
    }

    let mut cursor = record.walk();
    let field = record.named_children(&mut cursor).find(|child| !child.is_extra());
    (field == Some(node)).then_some(record)
}

// Check whether an identifier can represent a value in an expression.
// Accept `foo` in `print(foo)` or `$x = foo + 1`.
// Reject `comm` in `$task->comm` and `task_struct` in `(struct task_struct *)arg0`.
fn is_value_identifier(ident: &Node, parent: &Node) -> bool {
    // Ignore incomplete identifiers during editing.
    if ident.is_missing() {
        return false;
    }

    // Exclude macro declaration names, offsetof operands and union types.
    // Also skip field names such as `$task->comm` and named argument labels.
    if matches!(parent.kind(), "macro_definition" | "offsetof_expression" | "union_type")
        || ["field", "namespace", "name"]
            .into_iter()
            .any(|field| parent.child_by_field_name(field) == Some(*ident))
    {
        return false;
    }

    // Exclude record labels such as `comm` in `(comm = 1, cpu = 2)` and type names.
    let pos = ident.start_position();
    record_field_parent(*ident).is_none() && is_location_type(ident, pos.row, pos.column).is_none()
}

// Check whether an identifier can be a macro expression parameter or a use of one.
fn can_be_parameter_identifier(ident: &Node) -> bool {
    !is_callee_identifier(ident)
        && ident.parent().is_some_and(|parent| is_value_identifier(ident, &parent))
}

fn find_macro_expression_parameter<'t>(
    text: &str,
    macro_node: &Node<'t>,
    name: &str,
) -> Option<Node<'t>> {
    if macro_node.kind() != "macro_definition" {
        return None;
    }

    macro_parameters_collect(macro_node, MacroArgumentKind::Expression)
        .into_iter()
        .find(|param| param.utf8_text(text.as_bytes()).ok() == Some(name))
}

pub fn is_location_macro_expression_parameter<'t>(
    text: &str,
    main_node: &Node<'t>,
    line_nr: usize,
    char_nr: usize,
) -> Option<Node<'t>> {
    if main_node.kind() != "macro_definition" {
        return None;
    }

    let ident = identifier_at(main_node, line_nr, char_nr)?;
    if !can_be_parameter_identifier(&ident) {
        return None;
    }

    let name = ident.utf8_text(text.as_bytes()).ok()?;
    if ident.parent()?.kind() != "macro_parameters" && is_bare_builtin(name) {
        return None;
    }

    find_macro_expression_parameter(text, main_node, name)
}

pub fn find_macro_expression_parameter_references<'t>(
    text: &str,
    macro_node: &Node<'t>,
    param: &Node<'t>,
    incl_decl: bool,
) -> Option<Vec<Node<'t>>> {
    let body = macro_node.child_by_field_name("body")?;
    let query = BPFTRACE_PARSER.identifiers.as_ref()?;
    let name = param.utf8_text(text.as_bytes()).ok()?;
    let mut refs = Vec::new();
    if incl_decl {
        refs.push(*param);
    }
    if !is_bare_builtin(name) {
        let uses = find_name_in_query_matches(text, &body, query, name, None, |l, r| l == r);
        refs.extend(uses.into_iter().filter(can_be_parameter_identifier));
    }
    Some(refs)
}

fn can_be_bare_use(ident: &Node, text: &str) -> bool {
    if ident.is_missing() || is_callee_identifier(ident) {
        return false;
    }

    let Ok(name) = ident.utf8_text(text.as_bytes()) else {
        return false;
    };

    // Reserved bare builtins such as `pid` and `arg0` take precedence over macros.
    // Also exclude formal macro parameter declarations.
    if is_bare_builtin(name) || ident.parent().is_some_and(|p| p.kind() == "macro_parameters") {
        return false;
    }

    // Restrict bare identifiers to valid expression contexts.
    let Some(scope) = std::iter::successors(ident.parent(), Node::parent).find(|node| {
        matches!(node.kind(), "action" | "predicate" | "macro_definition" | "map_declaration")
    }) else {
        return false;
    };

    // A macro parameter named foo shadows a global macro or define named foo.
    find_macro_expression_parameter(text, &scope, name).is_none()
}

fn is_bare_macro_use(ident: &Node, text: &str, version: (u16, u16)) -> bool {
    if !can_be_bare_use(ident, text) {
        return false;
    }

    // Since 0.26, parentheses around a bare type operand such as sizeof((foo))
    // preserve its type lookup.
    let skip_grouping = version >= (0, 26);
    let Some(parent) = std::iter::successors(ident.parent(), Node::parent)
        .find(|parent| !skip_grouping || parent.kind() != "parenthesized_expression")
    else {
        return false;
    };

    // Exclude identifiers interpreted as type operands.
    if !is_value_identifier(ident, &parent)
        || matches!(parent.kind(), "sizeof_expression" | "typeof_expression")
    {
        return false;
    }

    // A bare operand to typeinfo can name a type.
    if parent.kind() == "arguments"
        && let Some(call) = parent.parent()
        && call.child_by_field_name("namespace").is_none()
        && let Some(func) = call.child_by_field_name("function")
        && func.utf8_text(text.as_bytes()).ok() == Some("typeinfo")
    {
        return false;
    }

    true
}

pub fn is_c_define_use(ident: &Node, text: &str) -> bool {
    if !can_be_bare_use(ident, text) {
        return false;
    }

    let Some(parent) = ident.parent() else {
        return false;
    };

    match parent.kind() {
        // Only the first operand can be a C macro expression.
        "offsetof_expression" => parent.child_by_field_name("type") == Some(*ident),

        // Tree-sitter parses sizeof(MAX) as a type_specifier.
        "type_specifier" => parent.parent().is_some_and(|p| p.kind() == "sizeof_expression"),

        _ => is_value_identifier(ident, &parent),
    }
}

pub fn is_location_macro_name<'t>(
    macro_node: &'t Node,
    line_nr: usize,
    char_nr: usize,
) -> Option<Node<'t>> {
    assert_eq!(macro_node.kind(), "macro_definition");
    let name_node = macro_node.child_by_field_name("name")?;

    let pos = postition_relative_to_node(&name_node, line_nr, char_nr);
    if pos == Position::Within {
        return Some(name_node);
    }

    None
}

pub fn is_location_macro_body<'t>(
    macro_node: &'t Node,
    line_nr: usize,
    char_nr: usize,
) -> Option<Node<'t>> {
    assert_eq!(macro_node.kind(), "macro_definition");
    let block_node = macro_node.child_by_field_name("body")?;

    let pos = postition_relative_to_node(&block_node, line_nr, char_nr);
    if pos == Position::Within
        || (pos == Position::After
            && recover_incomplete_node(*macro_node, line_nr, char_nr) == Some(*macro_node))
    {
        return Some(block_node);
    }

    None
}
pub fn is_macro_use(ident: &Node, text: &str) -> bool {
    is_simple_callee_identifier(ident)
        || is_bare_macro_use(ident, text, bpftrace_major_minor_version())
}

pub fn is_location_macro_use<'t>(
    text: &str,
    main_node: &'t Node,
    line_nr: usize,
    char_nr: usize,
) -> Option<Node<'t>> {
    identifier_at(main_node, line_nr, char_nr).filter(|ident| is_macro_use(ident, text))
}

pub fn is_location_c_define_use<'t>(
    text: &str,
    main_node: &'t Node,
    line_nr: usize,
    char_nr: usize,
) -> Option<Node<'t>> {
    identifier_at(main_node, line_nr, char_nr).filter(|ident| is_c_define_use(ident, text))
}

pub fn is_location_c_define_name<'s>(
    node: &Node,
    text: &'s str,
    line_nr: usize,
    char_nr: usize,
) -> Option<c_parser::Define<'s>> {
    let offset = text.split_inclusive('\n').take(line_nr).map(str::len).sum::<usize>() + char_nr;
    find_source_file_c_defines(node, text).into_iter().find(|def| def.name_range.contains(&offset))
}

fn is_in_macro(node: &Node) -> bool {
    std::iter::successors(node.parent(), Node::parent)
        .any(|parent| parent.kind() == "macro_definition")
}

pub fn map_variable_name(source: &str) -> Option<&str> {
    let suffix = source.strip_prefix('@')?;
    let end =
        1 + suffix.bytes().take_while(|byte| byte.is_ascii_alphanumeric() || *byte == b'_').count();
    source.get(..end)
}

pub fn is_location_map_variable<'t>(
    text: &str,
    main_node: &Node<'t>,
    line_nr: usize,
    char_nr: usize,
) -> Option<Node<'t>> {
    let found = position_to_node(main_node, line_nr, char_nr)?;
    if found.kind() != "map_variable" {
        return None;
    }

    let full_name = found.utf8_text(text.as_bytes()).ok()?;
    let name = map_variable_name(full_name)?;
    let start = found.start_position();

    // Restrict navigation to the map name. The node can also contain
    // whitespace, comments, and an index that spans multiple lines.
    if line_nr != start.row || !(start.column..start.column + name.len()).contains(&char_nr) {
        return None;
    }

    log_dbg!(PARSE, "Location for map_variable {name} full_name {full_name}");

    Some(found)
}

pub fn find_map_variable_definition<'t>(
    text: &str,
    main_node: &Node<'t>,
    var: &Node,
) -> Option<Node<'t>> {
    let name = map_variable_name(var.utf8_text(text.as_bytes()).ok()?)?;
    let matches_var = |node: &Node| {
        node.utf8_text(text.as_bytes()).ok().and_then(map_variable_name) == Some(name)
    };

    if main_node.kind() == "macro_definition" {
        let params = main_node.child_by_field_name("parameters")?;
        let mut cursor = params.walk();
        params.named_children(&mut cursor).find(matches_var)
    } else {
        find_global_map_definition(main_node, text, name)
    }
}

pub fn find_global_map_definition<'t>(node: &Node<'t>, text: &str, name: &str) -> Option<Node<'t>> {
    find_all_map_variable_assignments(text, node).into_iter().find(|var| {
        !is_in_macro(var)
            && var.utf8_text(text.as_bytes()).ok().and_then(map_variable_name) == Some(name)
    })
}

pub fn find_map_variable_references<'t>(
    text: &str,
    main_node: &Node<'t>,
    var: &Node,
    include_declaration: bool,
) -> Option<Vec<Node<'t>>> {
    let name = map_variable_name(var.utf8_text(text.as_bytes()).ok()?)?;
    if main_node.kind() != "macro_definition" {
        return find_global_map_references(main_node, text, name, include_declaration);
    }

    find_map_references(main_node, text, name, include_declaration)
}

fn find_map_references<'t>(
    scope: &Node<'t>,
    text: &str,
    name: &str,
    include_declaration: bool,
) -> Option<Vec<Node<'t>>> {
    let query = BPFTRACE_PARSER.map_variables.as_ref()?;

    let cmp = |map_full_name: &str, name: &str| map_variable_name(map_full_name) == Some(name);
    let mut refs = find_name_in_query_matches(text, scope, query, name, None, cmp);
    if scope.kind() == "source_file" {
        refs.retain(|node| !is_in_macro(node));
    }
    if !include_declaration {
        refs.retain(|node| {
            !node.parent().is_some_and(|parent| {
                matches!(parent.kind(), "map_declaration" | "macro_parameters")
            })
        });
    }
    Some(refs)
}

pub fn find_global_map_references<'t>(
    node: &Node<'t>,
    text: &str,
    name: &str,
    include_declaration: bool,
) -> Option<Vec<Node<'t>>> {
    let scope = node_to_source_file(*node)?;
    find_map_references(&scope, text, name, include_declaration)
}

fn scratch_variable_scope_range(var: Node, scope: &Node) -> Option<Range<usize>> {
    let parent = var.parent()?;
    match parent.kind() {
        "macro_parameters" => Some(scope.child_by_field_name("body")?.byte_range()),
        "for_statement" => {
            let mut cursor = parent.walk();
            let declaration = parent.named_children(&mut cursor).find(|child| !child.is_extra());
            if declaration == Some(var) {
                Some(parent.child_by_field_name("body")?.byte_range())
            } else {
                None
            }
        }
        "assignment_statement"
            if parent.child_by_field_name("left") == Some(var)
                && parent.child_by_field_name("operator")?.kind() == "=" =>
        {
            Some(parent.end_byte()..parent.parent()?.end_byte())
        }
        "declaration_statement" if parent.child_by_field_name("name") == Some(var) => {
            Some(parent.end_byte()..parent.parent()?.end_byte())
        }
        _ => None,
    }
}

pub fn is_location_scratch_variable<'t>(
    main_node: &Node<'t>,
    line_nr: usize,
    char_nr: usize,
) -> Option<Node<'t>> {
    if !matches!(main_node.kind(), "action" | "macro_definition" | "predicate") {
        return None;
    }

    let found = position_to_node(main_node, line_nr, char_nr)?;
    (found.kind() == "scratch_variable" && !found.is_missing()).then_some(found)
}

fn scratch_variable_occurrences<'t>(
    text: &str,
    main_node: &Node<'t>,
    var: &Node,
    stop_at: Option<Node<'t>>,
) -> Option<impl Iterator<Item = (Node<'t>, Node<'t>)>> {
    let name = var.utf8_text(text.as_bytes()).ok()?;
    let query = BPFTRACE_PARSER.scratch_variables.as_ref()?;
    let vars = find_name_in_query_matches(text, main_node, query, name, stop_at, |left, right| {
        left == right
    });

    let mut bindings: Vec<(Node<'t>, Range<usize>)> = Vec::new();

    Some(vars.into_iter().filter_map(move |var| {
        let start = var.start_byte();
        bindings.retain(|(_, scope)| start < scope.end);

        // Writes to an already visible variable keep the original binding.
        let def = if let Some((def, _)) =
            bindings.iter().rev().find(|(_, scope)| scope.contains(&start))
        {
            *def
        } else {
            let range = scratch_variable_scope_range(var, main_node)?;
            bindings.push((var, range));
            var
        };
        Some((var, def))
    }))
}

pub fn find_scratch_variable_definition<'t>(
    text: &str,
    main_node: &Node<'t>,
    var: &Node<'t>,
) -> Option<Node<'t>> {
    scratch_variable_occurrences(text, main_node, var, Some(*var))?
        .find_map(|(occurrence, def)| (occurrence == *var).then_some(def))
}

pub fn find_scratch_variable_references<'t>(
    text: &str,
    main_node: &Node<'t>,
    var: &Node,
    include_declaration: bool,
) -> Option<Vec<Node<'t>>> {
    let occurrences: Vec<_> = scratch_variable_occurrences(text, main_node, var, None)?.collect();
    let (_, def) = *occurrences.iter().find(|(occurrence, _)| *occurrence == *var)?;

    let decl = (!include_declaration
        && def.parent().is_some_and(|parent| {
            matches!(parent.kind(), "declaration_statement" | "for_statement" | "macro_parameters")
        }))
    .then_some(def);

    Some(
        occurrences
            .into_iter()
            .filter_map(|(occurrence, binding)| {
                (binding == def && Some(occurrence) != decl).then_some(occurrence)
            })
            .collect(),
    )
}

#[derive(Default)]
struct ScriptSectionBounds {
    preamble_end: Point,
    body_start: Option<Point>,
    config_import_start: Option<Point>,
    c_end: Point,
    has_config: bool,
}

// Stop at the first body item, even if error recovery creates a later preamble.
fn script_section_bounds(node: &Node) -> ScriptSectionBounds {
    let mut bounds = ScriptSectionBounds::default();
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        match child.kind() {
            "hashbang" | "c_preproc" | "c_preproc_block" | "c_struct" | "c_union" | "c_enum" => {
                bounds.c_end = child.end_position();
                bounds.preamble_end = child.end_position();
            }
            "config_block" | "import_statement" => {
                bounds.has_config |= child.kind() == "config_block";
                bounds.config_import_start.get_or_insert(child.start_position());
                bounds.preamble_end = child.end_position();
            }
            // Error recovery can leave only the config or import keyword.
            "config" | "import" => {
                bounds.config_import_start.get_or_insert(child.start_position());
            }
            // Error recovery can expose the macro or let keyword without its declaration.
            "action_block" | "macro_definition" | "map_declaration" | "probes_list" | "probe"
            | "action" | "macro" | "let" => {
                bounds.body_start = Some(child.start_position());
                break;
            }
            "preamble" | "ERROR" => {
                let inner = script_section_bounds(&child);
                bounds.preamble_end = bounds.preamble_end.max(inner.preamble_end);
                bounds.c_end = bounds.c_end.max(inner.c_end);
                bounds.has_config |= inner.has_config;
                bounds.config_import_start =
                    bounds.config_import_start.or(inner.config_import_start);
                if inner.body_start.is_some() {
                    bounds.body_start = inner.body_start;
                    break;
                }
                if child.kind() == "preamble" {
                    bounds.preamble_end = child.end_position();
                }
            }
            _ => (),
        }
    }
    bounds
}

pub fn in_c_preamble(node: &Node, line_nr: usize, char_nr: usize) -> bool {
    let bounds = script_section_bounds(&node_to_root(*node));
    let end = bounds.config_import_start.or(bounds.body_start);
    end.is_none_or(|end| Point::new(line_nr, char_nr) <= end)
}

pub fn in_preamble(node: &Node, line_nr: usize, char_nr: usize) -> bool {
    let bounds = script_section_bounds(&node_to_root(*node));
    bounds.body_start.is_none_or(|start| Point::new(line_nr, char_nr) <= start)
}

pub fn in_script_body(node: &Node, line_nr: usize, char_nr: usize) -> bool {
    let bounds = script_section_bounds(&node_to_root(*node));
    Point::new(line_nr, char_nr) >= bounds.preamble_end
}

pub fn preamble_keyword_availability(node: &Node, line_nr: usize, char_nr: usize) -> (bool, bool) {
    if !in_preamble(node, line_nr, char_nr) {
        return (false, false);
    }
    let bounds = script_section_bounds(&node_to_root(*node));
    let can_import = Point::new(line_nr, char_nr) >= bounds.c_end;
    (can_import && !bounds.has_config, can_import)
}

pub fn is_location_preamble_item(node: &Node, text: &str, line_nr: usize, char_nr: usize) -> bool {
    let Some(found) = position_to_node(node, line_nr, char_nr) else {
        return false;
    };
    std::iter::successors(Some(found), Node::parent).any(|child| {
        // A partially typed keyword can become an ERROR child of the preamble.
        let keyword_prefix = child.is_error()
            && child
                .utf8_text(text.as_bytes())
                .is_ok_and(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_alphabetic()));
        child.is_named()
            && !keyword_prefix
            && child.parent().is_some_and(|parent| parent.kind() == "preamble")
            && postition_relative_to_node(&child, line_nr, char_nr) == Position::Within
    })
}

pub fn is_location_probe_provider<'t>(
    probe: &'t Node,
    line_nr: usize,
    char_nr: usize,
) -> Option<Node<'t>> {
    assert_eq!(probe.kind(), "probe");
    let provider = probe.child_by_field_name("provider")?;

    let pos = postition_relative_to_node(&provider, line_nr, char_nr);
    if pos == Position::Within {
        return Some(provider);
    }

    None
}
pub fn field_expr_to_vec<'a>(
    text: &'a str,
    field_expr: &Node<'a>,
    last_field: &Node,
) -> Vec<&'a str> {
    let mut vec: Vec<&str> = Vec::new();
    let mut field_expr = *field_expr;

    // Some complications to skip whitespaces and block comments inside the expression
    loop {
        let mut op_idx: u32 = 1;
        if field_expr.child_count() > 3 {
            // TODO: introduce operator field_name in tree-sitter-bpftrace to avoid this
            for idx in 1..field_expr.child_count() {
                if let Some(n) = field_expr.child(idx)
                    && (n.kind() == "." || n.kind() == "->")
                {
                    op_idx = idx;
                    break;
                }
            }
        }

        let Some(field) = &field_expr.child_by_field_name("field") else {
            return Vec::new();
        };

        let Some(op) = &field_expr.child(op_idx) else {
            return Vec::new();
        };

        let Some(arg) = &field_expr.child_by_field_name("argument") else {
            return Vec::new();
        };

        if arg == last_field {
            vec.push(arg.utf8_text(text.as_bytes()).unwrap_or_default());
            break;
        }

        if op != last_field {
            vec.push(field.utf8_text(text.as_bytes()).ok().unwrap_or_default());
        }
        vec.push(op.kind());

        if arg.kind() != "field_expression" {
            vec.push(arg.utf8_text(text.as_bytes()).unwrap_or_default());
            break;
        } else {
            field_expr = *arg;
        }
    }

    // We parsed in reverse order
    vec.reverse();
    vec
}

pub fn is_location_field_expression<'t>(
    main_node: &'t Node,
    line_nr: usize,
    char_nr: usize,
) -> Option<(Node<'t>, Node<'t>)> {
    let node = position_to_node(main_node, line_nr, char_nr)?;

    if (node.kind() == "." || node.kind() == "->" || !node.is_error())
        && let Some(field_expr) = node.parent()
        && field_expr.kind() == "field_expression"
        // The argument (base expression i.e. args.) has its own syntax location
        && field_expr.child_by_field_name("argument") != Some(node)
    {
        return Some((field_expr, node));
    }

    // TODO: handle errors properly
    if (node.is_error() || node.kind() == "." || node.kind() == "->")
        && let Some(parent) = node.parent()
    {
        let field_expr;
        if parent.kind() == "field_expression" {
            field_expr = parent;
        } else if parent.is_error()
            && parent.prev_sibling().is_some_and(|n| n.kind() == "field_expression")
        {
            field_expr = parent.prev_sibling().unwrap();
        } else {
            return None;
        }

        // TODO: check if line_nr, char_nr, is in field_expr range
        let last_field = field_expr.child_by_field_name("field")?;
        return Some((field_expr, last_field));
    }

    None
}

pub fn is_location_args_keyword<'t>(
    main_node: &'t Node,
    line_nr: usize,
    char_nr: usize,
) -> Option<Node<'t>> {
    let node = position_to_node(main_node, line_nr, char_nr)?;
    // TODO: handle errors properly

    if node.kind() == "args_keyword" { Some(node) } else { None }
}

pub fn is_location_retval_identifier<'t>(
    main_node: &'t Node,
    line_nr: usize,
    char_nr: usize,
) -> Option<Node<'t>> {
    let node = position_to_node(main_node, line_nr, char_nr)?;
    // TODO: handle errors properly

    if node.kind() == "retval_identifier" { Some(node) } else { None }
}

pub enum VariableKind {
    Scratch,
    Map,
}

/// Return the full assignment or declaration containing a variable definition.
pub fn node_to_variable_definition(node: &Node, text: &str) -> Option<String> {
    if !matches!(node.kind(), "scratch_variable" | "map_variable") {
        return None;
    }
    let parent = node.parent()?;
    let is_definition = match parent.kind() {
        "assignment_statement" => parent.child_by_field_name("left") == Some(*node),
        "declaration_statement" => parent.child_by_field_name("name") == Some(*node),
        "map_declaration" => true,
        _ => false,
    };
    if !is_definition {
        return None;
    }
    parent.utf8_text(text.as_bytes()).ok().map(str::to_owned)
}

pub fn is_location_variable<'t>(
    text: &str,
    main_node: &'t Node,
    line_nr: usize,
    char_nr: usize,
) -> Option<(VariableKind, Node<'t>)> {
    let node = position_to_node(main_node, line_nr, char_nr)?;

    if node.kind() == "map_variable" {
        return Some((VariableKind::Map, node));
    } else if node.kind() == "scratch_variable" {
        return Some((VariableKind::Scratch, node));
    }

    if node.is_error()
        && let Ok(s) = node.utf8_text(text.as_bytes())
    {
        if s.starts_with('@') {
            return Some((VariableKind::Map, node));
        } else if s.starts_with('$') {
            return Some((VariableKind::Scratch, node));
        }
    }

    None
}

pub fn find_error_location<'t>(
    text: &str,
    root_node: &Node<'t>,
    line_nr: usize,
    char_nr: usize,
) -> Option<Node<'t>> {
    let query = BPFTRACE_PARSER.error_location.as_ref()?;
    location_within_query_match(text, root_node, query, line_nr, char_nr)
}

pub fn find_errors<'t>(text: &str, root_node: &Node<'t>) -> Vec<Node<'t>> {
    let Some(query) = BPFTRACE_PARSER.errors.as_ref() else {
        return Vec::new();
    };

    let mut query_cursor = QueryCursor::new();
    let mut matches = query_cursor.matches(query, *root_node, text.as_bytes());

    let mut results: Vec<Node> = vec![];

    while let Some(m) = matches.next() {
        for cap in m.captures() {
            let node = cap.node;
            results.push(node);
        }
    }

    results
}

pub fn find_all_map_variable_assignments<'t>(text: &str, main_node: &Node<'t>) -> Vec<Node<'t>> {
    let Some(source_file) = node_to_source_file(*main_node) else {
        return Vec::new();
    };

    let Some(query) = BPFTRACE_PARSER.map_assignments.as_ref() else {
        return Vec::new();
    };

    let mut query_cursor = QueryCursor::new();
    let mut matches = query_cursor.matches(query, source_file, text.as_bytes());

    let mut results: Vec<Node> = vec![];

    while let Some(m) = matches.next() {
        for cap in m.captures() {
            let node = cap.node;
            results.push(node);
        }
    }

    results
}

fn probes_list_to_vec(probes_list: &Node, text: &str) -> Vec<String> {
    let mut probes_vec: Vec<String> = Vec::with_capacity(probes_list.child_count() as usize);
    for i in 0..probes_list.child_count() {
        let probe = probes_list.child(i).unwrap();
        if probe.kind() != "probe" {
            continue;
        }

        let Ok(probe_text) = probe.utf8_text(text.as_bytes()) else {
            continue;
        };

        probes_vec.push(probe_text.to_string());
    }

    probes_vec
}

pub fn find_probes_for_node(node: &Node, text: &str) -> Vec<String> {
    assert!(node.kind() == "action" || node.kind() == "predicate");

    let Some(action_block) = node.parent() else {
        log_err!("Action block missing");
        return Vec::new();
    };

    if action_block.kind() != "action_block" {
        log_err!("Action block not detected, got {} instead", action_block.kind());
        return Vec::new();
    }

    // action_block is 'node.parent()', so it has at least one child
    let probes_list = action_block.child(0).unwrap();
    if probes_list.kind() != "probes_list" {
        log_err!("Probes list not detected, got {} instead", probes_list.kind());

        return Vec::new();
    }

    probes_list_to_vec(&probes_list, text)
}

fn add_scratch_variables_for_node<'t>(
    node: &Node<'t>,
    text: &str,
    results: &mut Vec<(String, Node<'t>)>,
    child_nr: u32,
) {
    if let Some(var) = node
        .child(child_nr)
        .and_then(|var| if var.kind() == "scratch_variable" { Some(var) } else { None })
        && let Ok(variable_name) = var.utf8_text(text.as_bytes())
        && !results.iter().any(|(name, _)| name == variable_name)
    {
        results.push((variable_name.to_owned(), var));
    }
}

fn add_source_file_map_variables<'t>(
    node: &Node<'t>,
    text: &str,
    results: &mut Vec<(String, Node<'t>)>,
) {
    let nodes = find_all_map_variable_assignments(text, node);

    for map_node in nodes {
        assert_eq!(map_node.kind(), "map_variable");

        if is_in_macro(&map_node) {
            continue;
        }

        let Some(name) = map_node.utf8_text(text.as_bytes()).ok().and_then(map_variable_name)
        else {
            continue;
        };

        let mut cursor = map_node.walk();
        let map_var = if let Some(indexes) =
            map_node.named_children(&mut cursor).find(|node| node.kind() == "indexes_list")
        {
            let mut cursor = indexes.walk();
            let count = indexes.named_children(&mut cursor).filter(|node| !node.is_extra()).count();
            format!("{name}[{}]", ",".repeat(count.saturating_sub(1)))
        } else {
            name.to_owned()
        };

        if !results.iter().any(|(name, _)| name == &map_var) {
            results.push((map_var, map_node));
        }
    }
}

fn add_scratch_variables_for_block<'t>(
    node: &Node<'t>,
    text: &str,
    line_nr: usize,
    char_nr: usize,
    results: &mut Vec<(String, Node<'t>)>,
) {
    assert!(node.kind() == "action" || node.kind() == "block" || node.kind() == "predicate");

    let mut cursor = node.walk();
    for node in node.children(&mut cursor) {
        let pos = postition_relative_to_node(&node, line_nr, char_nr);
        if pos == Position::Before {
            break;
        }

        let child_idx = match node.kind() {
            "assignment_statement" => 0,
            "declaration_statement" => 1,
            "for_statement" => 1,
            _ => continue,
        };

        add_scratch_variables_for_node(&node, text, results, child_idx);
    }
}

fn find_scratch_variables<'t>(
    var_node: &Node<'t>,
    text: &str,
    line_nr: usize,
    char_nr: usize,
) -> Vec<(String, Node<'t>)> {
    let mut node = *var_node;

    let mut results = Vec::new();

    loop {
        let Some(parent) = node.parent() else {
            break;
        };

        if parent.kind() == "source_file" {
            break;
        }

        node = parent;
        if node.kind() == "block" || node.kind() == "action" || node.kind() == "predicate" {
            add_scratch_variables_for_block(&node, text, line_nr, char_nr, &mut results);
        }
    }

    results
}

pub fn find_map_variables<'t>(node: &Node<'t>, text: &str) -> Vec<(String, Node<'t>)> {
    let mut results = Vec::new();
    add_source_file_map_variables(node, text, &mut results);
    results
}

/// Return names paired with variable nodes at their selected declarations or assignments.
pub fn find_variables<'t>(
    var_node: &Node<'t>,
    text: &str,
    line_nr: usize,
    char_nr: usize,
    var_type: VariableKind,
) -> Vec<(String, Node<'t>)> {
    let variables = match var_type {
        VariableKind::Map => find_map_variables(var_node, text),
        VariableKind::Scratch => find_scratch_variables(var_node, text, line_nr, char_nr),
    };

    variables
}

fn node_to_root(mut node: Node) -> Node {
    while let Some(parent) = node.parent() {
        node = parent;
    }
    node
}

fn node_to_source_file(node: Node) -> Option<Node> {
    let root = node_to_root(node);
    (root.kind() == "source_file").then_some(root)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacroArgumentKind {
    Scratch,
    Map,
    Expression,
}

#[derive(Debug, Clone)]
pub struct MacroDefinition<'t> {
    pub name: String,
    pub node: Node<'t>,
    pub parameters: Option<Vec<MacroArgumentKind>>,
}

#[derive(Debug)]
pub struct MacroOverloads<'t> {
    pub name: String,
    pub definitions: Vec<MacroDefinition<'t>>,
}

#[derive(Debug)]
pub enum MacroEntry<'t> {
    Single(MacroDefinition<'t>),
    Overloaded(MacroOverloads<'t>),
}

impl<'t> MacroEntry<'t> {
    pub fn name(&self) -> &str {
        match self {
            Self::Single(definition) => &definition.name,
            Self::Overloaded(overloads) => &overloads.name,
        }
    }

    pub fn definitions(&self) -> &[MacroDefinition<'t>] {
        match self {
            Self::Single(definition) => std::slice::from_ref(definition),
            Self::Overloaded(overloads) => &overloads.definitions,
        }
    }
}

fn macro_parameter_kinds(node: &Node) -> Option<Vec<MacroArgumentKind>> {
    let parameters = node.child_by_field_name("parameters")?;
    if parameters.has_error() || parameters.is_missing() {
        return None;
    }

    let mut cursor = parameters.walk();
    parameters
        .named_children(&mut cursor)
        .filter(|parameter| !parameter.is_extra())
        .map(|parameter| match parameter.kind() {
            "scratch_variable" => Some(MacroArgumentKind::Scratch),
            "map_variable" => Some(MacroArgumentKind::Map),
            "identifier" => Some(MacroArgumentKind::Expression),
            _ => None,
        })
        .collect()
}

pub fn macro_parameters_collect<'t>(node: &Node<'t>, kind: MacroArgumentKind) -> Vec<Node<'t>> {
    let Some(parameters) = node.child_by_field_name("parameters") else {
        return Vec::new();
    };

    if parameters.has_error() || parameters.is_missing() {
        return Vec::new();
    }

    let mut cursor = parameters.walk();
    parameters
        .named_children(&mut cursor)
        .filter(|parameter| !parameter.is_extra())
        .filter(|parameter| match parameter.kind() {
            "scratch_variable" => kind == MacroArgumentKind::Scratch,
            "map_variable" => kind == MacroArgumentKind::Map,
            "identifier" => kind == MacroArgumentKind::Expression,
            _ => false,
        })
        .collect()
}

fn arg_to_kind(node: Node) -> Option<MacroArgumentKind> {
    if node.kind() == "parenthesized_expression" {
        let mut cursor = node.walk();
        let child = node.named_children(&mut cursor).find(|child| !child.is_extra())?;

        return arg_to_kind(child);
    }

    Some(match node.kind() {
        "scratch_variable" => MacroArgumentKind::Scratch,
        "map_variable" => MacroArgumentKind::Map,
        _ => MacroArgumentKind::Expression,
    })
}

pub fn find_macro_overload<'t>(
    overloads: &MacroOverloads<'t>,
    function: &Node,
) -> Option<Node<'t>> {
    let arguments = if is_callee_identifier(function) {
        let args = function.parent()?.child_by_field_name("arguments")?;
        if args.has_error() || args.is_missing() {
            return None;
        }

        let mut cursor = args.walk();
        args.named_children(&mut cursor)
            .filter(|arg| !arg.is_extra())
            .map(arg_to_kind)
            .collect::<Option<Vec<_>>>()?
    } else {
        Vec::new()
    };

    overloads
        .definitions
        .iter()
        .find(|definition| {
            definition.parameters.as_ref().is_some_and(|parameters| {
                parameters.len() == arguments.len()
                    && parameters.iter().zip(&arguments).all(|(parameter, argument)| {
                        *parameter == MacroArgumentKind::Expression || parameter == argument
                    })
            })
        })
        .map(|definition| definition.node)
}

pub fn find_macro_use_definition<'t>(entry: &MacroEntry<'t>, usage: &Node) -> Option<Node<'t>> {
    match entry {
        MacroEntry::Single(def)
            if is_callee_identifier(usage) || def.parameters.as_deref() == Some(&[]) =>
        {
            Some(def.node)
        }
        MacroEntry::Single(_) => None,
        MacroEntry::Overloaded(overloads) => find_macro_overload(overloads, usage),
    }
}

pub fn find_source_file_macros<'t>(this_node: &Node<'t>, text: &str) -> Vec<MacroEntry<'t>> {
    let mut macros: Vec<MacroEntry<'t>> = Vec::new();

    let Some(source_file) = node_to_source_file(*this_node) else {
        return macros;
    };
    assert_eq!(source_file.kind(), "source_file");

    let mut cursor = source_file.walk();
    for node in source_file.named_children(&mut cursor) {
        if node.kind() == "macro_definition" {
            let Some(name_node) = node.child_by_field_name("name") else {
                continue;
            };
            if let Ok(macro_name) = name_node.utf8_text(text.as_bytes()) {
                let new_definition = MacroDefinition {
                    name: macro_name.to_owned(),
                    node,
                    parameters: macro_parameter_kinds(&node),
                };
                match macros.iter_mut().find(|entry| entry.name() == macro_name) {
                    Some(entry) => match entry {
                        MacroEntry::Single(definition) => {
                            *entry = MacroEntry::Overloaded(MacroOverloads {
                                name: definition.name.clone(),
                                definitions: vec![definition.clone(), new_definition],
                            });
                        }
                        MacroEntry::Overloaded(overloads) => {
                            overloads.definitions.push(new_definition);
                        }
                    },
                    None => macros.push(MacroEntry::Single(new_definition)),
                }
            }
        }
    }

    macros
}

pub fn find_source_file_c_defines<'s>(node: &Node, text: &'s str) -> Vec<c_parser::Define<'s>> {
    let Some(source_file) = node_to_source_file(*node) else {
        return Vec::new();
    };
    let mut cursor = source_file.walk();
    let Some(preamble) =
        source_file.named_children(&mut cursor).find(|child| child.kind() == "preamble")
    else {
        return Vec::new();
    };
    let Some(source) = text.get(preamble.byte_range()) else {
        return Vec::new();
    };

    let offset = preamble.start_byte();
    c_parser::find_c_defines(source)
        .into_iter()
        .map(|mut def| {
            def.range = offset + def.range.start..offset + def.range.end;
            def.name_range = offset + def.name_range.start..offset + def.name_range.end;
            def
        })
        .collect()
}

fn find_name_in_query_matches<'t, Cmp>(
    text: &str,
    root_node: &Node<'t>,
    query: &Query,
    name: &str,
    stop_at: Option<Node<'t>>,
    cmp: Cmp,
) -> Vec<Node<'t>>
where
    Cmp: Fn(&str, &str) -> bool,
{
    let mut query_cursor = QueryCursor::new();
    let mut matches = query_cursor.matches(query, *root_node, text.as_bytes());

    let mut refs = Vec::new();
    while let Some(m) = matches.next() {
        for cap in m.captures() {
            let Ok(node_name) = cap.node.utf8_text(text.as_bytes()) else {
                continue;
            };

            if cmp(node_name, name) {
                refs.push(cap.node);
                if stop_at == Some(cap.node) {
                    return refs;
                }
            }
        }
    }

    refs
}

pub fn find_source_file_calls<'t>(
    name_node: &Node<'t>,
    text: &str,
    macro_name: &str,
) -> Vec<Node<'t>> {
    let Some(source_file) = node_to_source_file(*name_node) else {
        return Vec::new();
    };
    assert_eq!(source_file.kind(), "source_file");

    let Some(query) = BPFTRACE_PARSER.function_calls.as_ref() else {
        return Vec::new();
    };

    let cmp = |a: &str, b: &str| b == a;
    // Match calls to the same namespace, including unqualified calls.
    let namespace = call_namespace(name_node);
    let mut refs = find_name_in_query_matches(text, &source_file, query, macro_name, None, cmp);
    refs.retain(|func| call_namespace(func) == namespace);
    refs
}

pub fn find_source_file_macro_uses<'t>(node: &Node<'t>, text: &str, name: &str) -> Vec<Node<'t>> {
    find_source_file_identifier_uses(node, text, name, is_macro_use)
}

pub fn find_source_file_c_define_uses<'t>(
    node: &Node<'t>,
    text: &str,
    name: &str,
) -> Vec<Node<'t>> {
    find_source_file_identifier_uses(node, text, name, is_c_define_use)
}

fn find_source_file_identifier_uses<'t>(
    node: &Node<'t>,
    text: &str,
    name: &str,
    is_use: impl Fn(&Node, &str) -> bool,
) -> Vec<Node<'t>> {
    let Some(source) = node_to_source_file(*node) else {
        return Vec::new();
    };
    let Some(query) = BPFTRACE_PARSER.identifiers.as_ref() else {
        return Vec::new();
    };

    let mut refs =
        find_name_in_query_matches(text, &source, query, name, None, |left, right| left == right);
    refs.retain(|ident| is_use(ident, text));
    refs.sort_by_key(Node::start_byte);
    refs
}

pub fn find_probes_vec_for_error(error_node: &Node, text: &str) -> Vec<String> {
    assert_eq!(error_node.kind(), "ERROR");
    let mut probes_vec: Vec<String> = Vec::new();

    let mut cursor = error_node.walk();
    for child_node in error_node.children(&mut cursor) {
        let probe;
        if child_node.kind() == "probes_list" {
            return probes_list_to_vec(&child_node, text);
        } else if child_node.kind() == "probe" {
            probe = child_node;
        } else {
            continue;
        }

        let Ok(probe_text) = probe.utf8_text(text.as_bytes()) else {
            continue;
        };

        probes_vec.push(probe_text.to_string());
    }

    probes_vec
}

pub fn find_probe_in_probes_list<'t>(
    probes_list: &Node<'t>,
    line_nr: usize,
    char_nr: usize,
) -> Option<Node<'t>> {
    assert_eq!(probes_list.kind(), "probes_list");

    let mut cursor = probes_list.walk();
    let ret = probes_list
        .children(&mut cursor)
        .filter(|probe| probe.kind() == "probe")
        .find(|&probe| postition_relative_to_node(&probe, line_nr, char_nr) == Position::Within);
    ret
}

pub fn is_args_or_retval(line_head: &str) -> Option<String> {
    let mut words = line_head.rsplit([' ', '\t', '[', '{', '(', ',']);
    let last_word = words.next()?;

    if last_word.starts_with("args.") || last_word.starts_with("args->") {
        return Some(last_word.to_string());
    }

    // Handle:
    // retval.FIELDS and retval().FIELDS
    // retval->FIELDS and retval()->FIELDS
    if last_word.starts_with("retval.") || last_word.starts_with("retval->") {
        return Some(last_word.to_string());
    } else if (last_word.starts_with(").") || last_word.starts_with(")->"))
        && let Some(word) = words.next()
        && word.starts_with("retval")
    {
        let mut ret = "retval(".to_string();
        ret.push_str(last_word);

        return Some(ret);
    }
    None
}

pub fn chain_str_to_tokens(names_chain: &str) -> Vec<&str> {
    let mut res: Vec<&str> = Vec::new();

    let mut start_idx = 0;
    let mut end_idx = 0;

    for (i, c) in names_chain.char_indices() {
        match c {
            '.' => {
                res.push(&names_chain[start_idx..i]);
                res.push(".");
                start_idx = i + 1;
            }
            '-' => {
                res.push(&names_chain[start_idx..i]);
                start_idx = i + 1;
            }
            '>' => {
                res.push("->");
                start_idx = i + 1;
            }
            _ => end_idx = i + c.len_utf8(),
        };
    }

    if start_idx < end_idx {
        res.push(&names_chain[start_idx..end_idx]);
    }

    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_chain_str_to_tokens() {
        assert!(chain_str_to_tokens("args") == vec!["args"]);
        assert!(chain_str_to_tokens("args.") == vec!["args", "."]);
        assert!(chain_str_to_tokens("xxx->yyy") == vec!["xxx", "->", "yyy"]);
        assert!(chain_str_to_tokens("a.b.c.d") == vec!["a", ".", "b", ".", "c", ".", "d"]);
        assert!(
            chain_str_to_tokens("args.f1.f2->f3") == vec!["args", ".", "f1", ".", "f2", "->", "f3"]
        );
    }

    #[test]
    fn test_chain_str_to_tokens_with_unicode() {
        let unicode_tests: &[(&str, &[&str])] = &[
            ("args.é", &["args", ".", "é"]),
            ("args.字段", &["args", ".", "字段"]),
            ("args.𐐀", &["args", ".", "𐐀"]),
            ("é.字段->𐐀", &["é", ".", "字段", "->", "𐐀"]),
            ("é", &["é"]),
            ("args.é.", &["args", ".", "é", "."]),
        ];

        for &(input, expected) in unicode_tests {
            assert_eq!(chain_str_to_tokens(input), expected, "input: {input:?}");
        }
    }

    fn setup_syntax_tree(source_code: &str) -> Tree {
        parse(source_code).unwrap()
    }

    #[test]
    fn test_find_global_imports_in_recovered_preamble() {
        let text = r#"
import "a.bt";
s
import "b.bt";
begin {}
"#;
        let tree = setup_syntax_tree(text);
        let imports = find_global_imports(tree.root_node());

        assert_eq!(imports.len(), 2);
        assert_eq!(imports[0].utf8_text(text.as_bytes()).unwrap(), "import \"a.bt\";");
        assert_eq!(imports[1].utf8_text(text.as_bytes()).unwrap(), "import \"b.bt\";");
    }

    #[test]
    fn test_find_global_imports_with_missing_semicolon() {
        let text = r#"
import "a.bt"
begin {}
"#;
        let tree = setup_syntax_tree(text);
        let imports = find_global_imports(tree.root_node());

        assert_eq!(imports.len(), 1);
        assert_eq!(imports[0].utf8_text(text.as_bytes()).unwrap(), "import \"a.bt\"");
    }

    #[test]
    fn test_find_import_paths() {
        let text = r#"
import "helpers.bt";
import "my lib";
begin {}
"#;
        let tree = setup_syntax_tree(text);

        assert_eq!(find_import_paths(tree.root_node(), text), ["helpers.bt", "my lib"]);
    }

    #[test]
    fn test_find_global_imports_excludes_import_in_unfinished_action() {
        let text = r#"
begin {
  import "helper.bpf.c";
"#;
        let tree = setup_syntax_tree(text);

        assert!(find_global_imports(tree.root_node()).is_empty());
    }

    #[test]
    fn test_find_global_imports_excludes_import_in_unfinished_macro() {
        let text = r#"
import "a.bt";
macro foo() {
  import "helper.bpf.c";
"#;
        let tree = setup_syntax_tree(text);
        let imports = find_global_imports(tree.root_node());

        assert_eq!(imports.len(), 1);
        assert_eq!(imports[0].utf8_text(text.as_bytes()).unwrap(), "import \"a.bt\";");
    }

    #[test]
    fn test_find_global_imports_excludes_import_after_probe() {
        let text = r#"
begin {}
import "a.bt";
end {}
"#;
        let tree = setup_syntax_tree(text);

        assert!(find_global_imports(tree.root_node()).is_empty());
    }

    #[test]
    fn test_script_sections_in_empty_file() {
        let tree = setup_syntax_tree("");
        let root = tree.root_node();

        assert!(in_preamble(&root, 0, 0));
        assert!(in_script_body(&root, 0, 0));
    }

    #[test]
    fn test_script_sections_with_preamble_and_body() {
        let text = r#"
#include <stdint.h>
config = { stack_mode = raw; }

begin {}
"#;
        let tree = setup_syntax_tree(text);
        let root = tree.root_node();

        assert!(in_preamble(&root, 0, 0));
        assert!(!in_script_body(&root, 0, 0));
        assert!(in_preamble(&root, 2, 12));
        assert!(!in_script_body(&root, 2, 12));
        assert!(in_preamble(&root, 3, 0));
        assert!(in_script_body(&root, 3, 0));
        assert!(!in_preamble(&root, 4, 6));
        assert!(in_script_body(&root, 4, 6));
    }

    #[test]
    fn test_script_sections_at_shared_boundary() {
        let text = r#"
config = {}begin {}
"#;
        let tree = setup_syntax_tree(text);
        let root = tree.root_node();
        let preamble = root.named_child(0).unwrap();
        let body = root.named_child(1).unwrap();
        let pos = preamble.end_position();

        assert_eq!(pos, body.start_position());
        assert!(in_preamble(&body, pos.row, pos.column));
        assert!(in_script_body(&body, pos.row, pos.column));
    }

    #[test]
    fn test_script_sections_with_only_preamble() {
        let text = r#"
#define LIMIT 32
"#;
        let tree = setup_syntax_tree(text);
        let root = tree.root_node();

        assert!(in_preamble(&root, 1, 8));
        assert!(!in_script_body(&root, 1, 8));
        assert!(in_preamble(&root, 2, 0));
        assert!(in_script_body(&root, 2, 0));
    }

    #[test]
    fn test_script_sections_with_only_body() {
        let text = r#"
begin {}
"#;
        let tree = setup_syntax_tree(text);
        let root = tree.root_node();

        assert!(in_preamble(&root, 1, 0));
        assert!(in_script_body(&root, 1, 0));
        assert!(!in_preamble(&root, 1, 6));
        assert!(in_script_body(&root, 1, 6));
    }

    #[test]
    fn test_script_sections_with_recovered_preamble_after_probe() {
        let text = r#"
begin {}
#include <stdint.h>
begin {}
"#;
        let tree = setup_syntax_tree(text);
        let (loc, root) = find_syntax_location(text, &tree, 2, 4);

        assert_eq!(loc, SyntaxLocation::SourceFile);
        assert!(!in_preamble(&root, 2, 4));
        assert!(in_script_body(&root, 2, 4));
    }

    #[test]
    fn test_script_sections_with_incomplete_probe_before_preamble() {
        let text = r#"
begin
#include <a.h>
end {}
"#;
        let tree = setup_syntax_tree(text);
        let (loc, root) = find_syntax_location(text, &tree, 2, 4);

        assert_eq!(loc, SyntaxLocation::SourceFile);
        assert!(!in_preamble(&root, 2, 4));
        assert!(in_script_body(&root, 2, 4));
        assert!(!in_c_preamble(&root, 2, 4));
    }

    #[test]
    fn test_bare_macro_in_parenthesized_type_operand_on_bpftrace_025() {
        let text = r#"
begin {
  print(sizeof(((foo))));
}
"#;
        let tree = setup_syntax_tree(text);
        let ident = is_location_identifier(&tree.root_node(), 2, 17).unwrap();

        assert!(is_bare_macro_use(&ident, text, (0, 25)));
    }

    #[test]
    fn test_namespaced_call_is_not_macro_use() {
        let text = r#"
begin {
  helper::get_prandom_u32();
}
"#;
        let tree = setup_syntax_tree(text);
        let root = tree.root_node();

        assert!(is_location_call(text, &root, 2, 11).is_some());
        let func = is_location_namespaced_call(text, &root, 2, 11).unwrap();
        assert!(is_callee_identifier(&func));
        assert!(is_namespaced_callee_identifier(&func));
        assert!(!is_simple_callee_identifier(&func));
        assert!(is_location_simple_call(text, &root, 2, 11).is_none());
        assert!(is_location_macro_use(text, &root, 2, 11).is_none());
    }

    #[test]
    fn test_bare_macro_in_parenthesized_type_operand_on_bpftrace_026() {
        let text = r#"
begin {
  print(sizeof(((foo))));
}
"#;
        let tree = setup_syntax_tree(text);
        let ident = is_location_identifier(&tree.root_node(), 2, 17).unwrap();

        assert!(!is_bare_macro_use(&ident, text, (0, 26)));
        assert!(is_c_define_use(&ident, text));
    }

    #[test]
    fn test_c_define_use_in_sizeof() {
        let text = r#"
begin {
  print(sizeof(MAX));
}
"#;
        let tree = setup_syntax_tree(text);
        let ident = identifier_at(&tree.root_node(), 2, 16).unwrap();

        assert_eq!(ident.utf8_text(text.as_bytes()).unwrap(), "MAX");
        assert!(is_c_define_use(&ident, text));
        assert!(!is_bare_macro_use(&ident, text, (0, 26)));
    }

    #[test]
    fn test_c_define_use_in_offsetof_operand() {
        let text = r#"
begin {
  print(offsetof(OBJ, x));
}
"#;
        let tree = setup_syntax_tree(text);
        let ident = identifier_at(&tree.root_node(), 2, 18).unwrap();

        assert_eq!(ident.utf8_text(text.as_bytes()).unwrap(), "OBJ");
        assert!(is_c_define_use(&ident, text));
        assert!(!is_bare_macro_use(&ident, text, (0, 26)));
    }

    #[test]
    fn test_c_define_use_excludes_offsetof_member() {
        let text = r#"
begin {
  print(offsetof(struct Foo, MAX));
}
"#;
        let tree = setup_syntax_tree(text);
        let ident = identifier_at(&tree.root_node(), 2, 30).unwrap();

        assert_eq!(ident.utf8_text(text.as_bytes()).unwrap(), "MAX");
        assert!(!is_c_define_use(&ident, text));
    }

    #[test]
    fn test_tree_sitter() {
        let tree = setup_syntax_tree("kprobe:tcp_reset { }");

        let root_node = tree.root_node();
        assert_eq!(root_node.kind(), "source_file");

        let action_block = root_node.child(0).unwrap();
        assert_eq!(action_block.kind(), "action_block");

        let probes_list = action_block.child(0).unwrap();
        let action = action_block.child(1).unwrap();
        assert_eq!(probes_list.kind(), "probes_list");
        assert_eq!(action.kind(), "action");

        let probe = probes_list.child(0).unwrap();
        assert_eq!(probe.kind(), "probe");
        assert_eq!(probe.child_count(), 3);
        assert_eq!(probe.field_name_for_child(0).unwrap(), "provider");
        assert_eq!(probe.field_name_for_child(2).unwrap(), "function");
    }

    #[test]
    fn test_block_comment_syntax_find() {
        let text = "kprobe:tcp_reset { }\n /* this is block comment */\n";
        let tree = setup_syntax_tree(text);

        let ret = find_syntax_location(text, &tree, 1, 5);
        assert_eq!(ret.0, SyntaxLocation::Comment);
    }

    #[test]
    fn test_action_block_syntax_find() {
        let text = r#"
tracepoint:syscalls:sys_enter_open,
tracepoint:syscalls:sys_enter_openat {
  printf("%-6d %-16s %s\n", pid, comm, str(args.filename));
}
        "#;
        let tree = setup_syntax_tree(text);

        let ret = find_syntax_location(text, &tree, 1, 0);
        assert_eq!(ret.0, SyntaxLocation::ProbesList);
        let ret = find_syntax_location(text, &tree, 2, 0);
        assert_eq!(ret.0, SyntaxLocation::ProbesList);

        let ret = find_syntax_location(text, &tree, 3, 0);
        assert_eq!(ret.0, SyntaxLocation::Action);
    }

    #[test]
    fn test_unfinished_action_syntax_find() {
        let text = "kprobe:tcp_reset {  ";
        let tree = setup_syntax_tree(text);

        let ret = find_syntax_location(text, &tree, 0, text.len() - 1);
        assert_eq!(ret.0, SyntaxLocation::Action);
    }

    #[test]
    fn test_unfinished_predicate_after_string() {
        let text = r#"
kprobe:vfs_read /comm == "foo"

{ print(1); }
"#;
        let tree = setup_syntax_tree(text);

        let (loc, predicate) = find_syntax_location(text, &tree, 2, 0);
        assert_eq!(loc, SyntaxLocation::Predicate);
        assert_eq!(predicate.kind(), "predicate");
    }

    #[test]
    fn test_unfinished_map_declaration_after_comment() {
        let text = r#"
let @m = hash(1024) // comment

"#;
        let tree = setup_syntax_tree(text);

        let (loc, map_decl) = find_syntax_location(text, &tree, 2, 0);
        assert_eq!(loc, SyntaxLocation::MapDeclaration);
        assert_eq!(map_decl.kind(), "map_declaration");
    }

    #[test]
    fn test_block_comment_in_action_syntax_find() {
        // TODO:
        // let text = r#"kfunc:vmlinux:posix_timer_fn { printf("%d\n", args.timer->"#;

        let text = r#"kfunc:vmlinux:posix_timer_fn { printf("%d\n", /* args.timer->*/}"#;
        let tree = setup_syntax_tree(text);

        let ret = find_syntax_location(text, &tree, 0, text.len() - 5);
        assert_eq!(ret.0, SyntaxLocation::Comment);
    }

    #[test]
    fn test_line_comment_in_action_syntax_find() {
        let text = "kfunc:vmlinux:posix_timer_fn {\n// Line comment\n}";
        let tree = setup_syntax_tree(text);

        let ret = find_syntax_location(text, &tree, 1, 0);
        assert_eq!(ret.0, SyntaxLocation::Comment);
    }

    #[test]
    fn test_oneline_probe_for_action() {
        let text = r#"kretfunc:mac80211:ieee80211_deauth { print(args) }"#;
        let tree = setup_syntax_tree(text);

        let (loc, action) = find_syntax_location(text, &tree, 0, text.len() - 2);
        assert_eq!(loc, SyntaxLocation::Action);
        assert_eq!(action.kind(), "action");

        let probes = find_probes_for_node(&action, text);
        assert_eq!(probes.len(), 1);
        assert_eq!(probes[0], "kretfunc:mac80211:ieee80211_deauth");
    }

    #[test]
    fn test_syntax_location_for_missing_semicolon() {
        let text = r#"
kfunc:vmlinux:posix_timer_fn {
  x
  printf("IN_HARDIRQ %d\n", args.timer->base->cpu_base->in_hrtirq);
  printf("IS_HARD %d\n", args.timer->is_hard);
}
"#;
        let tree = setup_syntax_tree(text);

        let (loc, action) = find_syntax_location(text, &tree, 2, 2);
        assert_eq!(loc, SyntaxLocation::Action);
        assert_eq!(action.kind(), "action");
    }

    #[test]
    fn test_multiline_probe_for_action() {
        let text = r#"
kfunc:vmlinux:posix_timer_fn {
    printf("%d \n", args.timer->base->cpu_base->in_hrtirq);
    // Commented line
    printf("%p\n", args.timer->is_hard);
}
        "#;
        let tree = setup_syntax_tree(text);

        let (loc, action) = find_syntax_location(text, &tree, 3, 0);
        assert_eq!(loc, SyntaxLocation::Action);
        assert_eq!(action.kind(), "action");

        let probes = find_probes_for_node(&action, text);
        assert_eq!(probes.len(), 1);
        assert_eq!(probes[0], "kfunc:vmlinux:posix_timer_fn");

        let func_call = is_location_simple_call(text, &action, 4, 8).unwrap();
        assert_eq!(func_call.kind(), "identifier");
        assert_eq!(func_call.utf8_text(text.as_bytes()).unwrap(), "printf");
        assert!(is_callee_identifier(&func_call));
        assert!(is_simple_callee_identifier(&func_call));
        assert!(!is_namespaced_callee_identifier(&func_call));
        assert!(is_location_namespaced_call(text, &action, 4, 8).is_none());
    }

    #[test]
    fn test_field_expression_location() {
        let text = r#"
f:vmlinux:func {
  print(args.x.y/* */->z.u
}
"#;
        let tree = setup_syntax_tree(text);

        let (loc, action) = find_syntax_location(text, &tree, 2, 25);
        assert_eq!(loc, SyntaxLocation::Action);
        assert_eq!(action.kind(), "action");

        let (field_expr, last_field) = is_location_field_expression(&action, 2, 25).unwrap();
        assert_eq!(field_expr.kind(), "field_expression");
        assert_eq!(
            field_expr_to_vec(text, &field_expr, &last_field),
            vec!["args", ".", "x", ".", "y", "->", "z", ".", "u"]
        );

        let (field_expr, last_field) = is_location_field_expression(&action, 2, 22).unwrap();
        assert_eq!(field_expr.kind(), "field_expression");
        assert_eq!(
            field_expr_to_vec(text, &field_expr, &last_field),
            vec!["args", ".", "x", ".", "y", "->"]
        );

        let (field_expr, last_field) = is_location_field_expression(&action, 2, 14).unwrap();
        assert_eq!(field_expr.kind(), "field_expression");
        assert_eq!(field_expr_to_vec(text, &field_expr, &last_field), vec!["args", ".", "x", "."]);

        assert!(is_location_field_expression(&action, 2, 11).is_none());

        let x = is_location_field_expression(&action, 2, 6);
        assert_eq!(x, None);
    }

    #[test]
    fn test_query_for_map_variables() {
        let text = r#"
begin {
  @a[1,1] = 1;
  @a[2,1] = 2;
  @b[0] = 3;
  @c = 8;
  @d[/* block comment
        */@a[1,1], 8, 5] = 3;

}
    "#;
        let tree = setup_syntax_tree(text);

        let variables = find_all_map_variable_assignments(text, &tree.root_node());
        assert_eq!(variables.len(), 5);
        for v in variables {
            assert_eq!(v.kind(), "map_variable");
        }
    }

    #[test]
    fn test_node_to_variable_definition() {
        let cases = [
            ("$x = 1", "$x"),
            ("$skb = (struct skb *) arg0", "$skb"),
            ("$x = $y + $z", "$x"),
            ("$x += 1", "$x"),
            ("let $x: uint8 = 222", "$x"),
            ("let $x: uint8", "$x"),
            ("let $x", "$x"),
            ("$skb = (struct skb *)\n  arg0", "$skb"),
            ("@map[pid] = (struct skb *) arg0", "@map"),
            ("@ = true", "@"),
        ];
        for (statement, name) in cases {
            let text = format!("begin {{ {statement}; }}");
            let tree = setup_syntax_tree(&text);
            let root = tree.root_node();
            assert!(!root.has_error(), "{statement}: {}", root.to_sexp());
            let column = text.find(name).unwrap();
            let (_, node) = is_location_variable(&text, &root, 0, column).unwrap();
            assert_eq!(node_to_variable_definition(&node, &text).as_deref(), Some(statement));
        }

        for (text, name) in [
            ("begin { $x = $y; }", "$y"),
            ("macro foo($x) { $x }", "$x"),
            ("begin { for $i : 0..10 { $i; } }", "$i"),
        ] {
            let tree = setup_syntax_tree(text);
            let root = tree.root_node();
            assert!(!root.has_error(), "{text}");
            let (_, node) = is_location_variable(text, &root, 0, text.find(name).unwrap()).unwrap();
            assert_eq!(node_to_variable_definition(&node, text), None);
            assert_eq!(node_to_variable_definition(&root, text), None);
        }
    }

    #[test]
    fn test_find_variables_for_action() {
        let text = r#"
begin {
  let $d: uint8 = 222;
  $x = 10; $y = 1;
  $z =
}
        "#;
        let tree = setup_syntax_tree(text);

        let (loc, action) = find_syntax_location(text, &tree, 4, 8);
        assert_eq!(loc, SyntaxLocation::Action);
        assert_eq!(action.kind(), "action");

        let mut variables = Vec::new();
        add_scratch_variables_for_block(&action, text, 4, 8, &mut variables);
        assert_eq!(variables.len(), 3);
        assert_eq!(variables[0].0, "$d");
        assert_eq!(variables[1].0, "$x");
        assert_eq!(variables[2].0, "$y");

        for (name, node) in &variables {
            assert_eq!(node.kind(), "scratch_variable");
            assert_eq!(node.utf8_text(text.as_bytes()).unwrap(), name);
        }
        let declaration = variables[0].1.parent().unwrap();
        assert_eq!(declaration.kind(), "declaration_statement");
        assert_eq!(
            declaration.child_by_field_name("type").unwrap().utf8_text(text.as_bytes()).unwrap(),
            "uint8"
        );
        assert_eq!(
            declaration.child_by_field_name("value").unwrap().utf8_text(text.as_bytes()).unwrap(),
            "222"
        );
        let assignment = variables[1].1.parent().unwrap();
        assert_eq!(assignment.kind(), "assignment_statement");
        assert_eq!(
            assignment.child_by_field_name("right").unwrap().utf8_text(text.as_bytes()).unwrap(),
            "10"
        );
    }

    #[test]
    fn test_find_scoped_variables_for_action() {
        let text = r#"
begin {
  $x = 10; $y = 20;
  while ($x > 0) {
    $z = 8;
    $x--;
  }
  while ($y > 0) {
    $u = 8;
    $

  }
}
    "#;
        let tree = setup_syntax_tree(text);

        let (loc, action) = find_syntax_location(text, &tree, 10, 0);
        assert_eq!(loc, SyntaxLocation::Action);
        assert_eq!(action.kind(), "action");

        let (var_type, var_node) = is_location_variable(text, &action, 9, 4).unwrap();
        let variables = find_variables(&var_node, text, 9, 4, var_type);
        assert_eq!(variables.len(), 3);
        assert_eq!(variables[0].0, "$u");
        assert_eq!(variables[1].0, "$x");
        assert_eq!(variables[2].0, "$y");
    }

    #[test]
    fn test_find_scoped_variables_in_else_if() {
        let text = r#"
begin {
  $f = 2;
  $x = 10;
  if (rand() > 10) {
    $y = 8;
  } else if (rand() > 1) {
    let $branch: int64 = 8;
    $x = 8;
    $x = 9;
    $
  } else {
    $other = 3;
  }
  $later = 4;
}
    "#;
        let tree = setup_syntax_tree(text);

        let (loc, action) = find_syntax_location(text, &tree, 10, 4);
        assert_eq!(loc, SyntaxLocation::Action);
        assert_eq!(action.kind(), "action");

        let (var_type, var_node) = is_location_variable(text, &action, 10, 4).unwrap();
        let variables = find_variables(&var_node, text, 10, 4, var_type);
        assert_eq!(
            variables.iter().map(|(name, _)| name.as_str()).collect::<Vec<_>>(),
            vec!["$branch", "$x", "$f"]
        );
    }

    #[test]
    fn test_find_scoped_variables_in_else() {
        let text = r#"
begin {
  $f = 2;
  $x = 10;
  if (rand() > 10) {
    $y = 8;
  } else if (rand() > 1) {
    $x = 8;
    if ($x > 8) {
      $ax = 8;
    } else {
      let $bx: int64 = 3;
      $x = 3;
      $b = 3;
      $
    }
  }
  $later = 4;
}
    "#;
        let tree = setup_syntax_tree(text);

        let (loc, action) = find_syntax_location(text, &tree, 14, 6);
        assert_eq!(loc, SyntaxLocation::Action);
        assert_eq!(action.kind(), "action");

        let (var_type, var_node) = is_location_variable(text, &action, 14, 6).unwrap();
        let variables = find_variables(&var_node, text, 14, 6, var_type);
        assert_eq!(
            variables.iter().map(|(name, _)| name.as_str()).collect::<Vec<_>>(),
            vec!["$bx", "$x", "$b", "$f"]
        );
    }

    #[test]
    fn test_find_range_variable() {
        let text = r#"
begin {
  for $i : 0..10 {
    $y =  
  }
}
    "#;
        let tree = setup_syntax_tree(text);

        let (loc, action) = find_syntax_location(text, &tree, 3, 10);
        assert_eq!(loc, SyntaxLocation::Action);
        assert_eq!(action.kind(), "action");

        let mut variables = Vec::new();
        add_scratch_variables_for_block(&action, text, 3, 10, &mut variables);
        assert_eq!(variables.len(), 1);
        assert_eq!(variables[0].0, "$i");
        assert_eq!(variables[0].1.kind(), "scratch_variable");
        assert_eq!(variables[0].1.utf8_text(text.as_bytes()).unwrap(), "$i");
    }

    #[test]
    fn test_find_map_variables_simple() {
        let text = r#"
begin {
  @a[1,1] = 1;
  @a[2,1] = 2;
  @b[0] = 3;
  @c = 8;
  @d[/* block comment
        */@a[1,1], 8, 5] = 3;

}
    "#;
        let tree = setup_syntax_tree(text);

        let (loc, action) = find_syntax_location(text, &tree, 8, 0);
        assert_eq!(loc, SyntaxLocation::Action);
        assert_eq!(action.kind(), "action");

        let variables = find_map_variables(&action, text);
        assert_eq!(variables.len(), 4);
        assert_eq!(variables[0].0, "@a[,]");
        assert_eq!(variables[1].0, "@b[]");
        assert_eq!(variables[2].0, "@c");
        assert_eq!(variables[3].0, "@d[,,]");

        for (_, node) in &variables {
            assert_eq!(node.kind(), "map_variable");
        }
        assert_eq!(variables[0].1.utf8_text(text.as_bytes()).unwrap(), "@a[1,1]");
        let assignment = variables[0].1.parent().unwrap();
        assert_eq!(assignment.kind(), "assignment_statement");
        assert_eq!(
            assignment.child_by_field_name("right").unwrap().utf8_text(text.as_bytes()).unwrap(),
            "1"
        );
    }

    #[test]
    fn test_find_map_variables_for_two_probes() {
        let text = r#"
tracepoint:syscalls:sys_enter_wait4
{
  @out[tid] = args.ru;
  @stamp[comm] = nsecs;
} 
tracepoint:syscalls:sys_exit_wait4
{

} 
    "#;
        let tree = setup_syntax_tree(text);

        let (loc, action) = find_syntax_location(text, &tree, 8, 0);
        assert_eq!(loc, SyntaxLocation::Action);
        assert_eq!(action.kind(), "action");

        let variables = find_map_variables(&action, text);
        assert_eq!(variables.len(), 2);
        assert_eq!(variables[0].0, "@out[]");
        assert_eq!(variables[1].0, "@stamp[]");
    }

    #[test]
    fn test_find_source_file_c_define() {
        let text = r#"
#if 1
#define VALUE 42
#endif

begin {
  print(VALUE);
}
"#;
        let tree = setup_syntax_tree(text);
        let definitions = find_source_file_c_defines(&tree.root_node(), text);

        assert_eq!(definitions.len(), 1);
        let def = &definitions[0];
        assert_eq!(def.name, "VALUE");
        assert_eq!(text.get(def.range.clone()), Some("#define VALUE 42"));
        assert_eq!(text.get(def.name_range.clone()), Some("VALUE"));
    }

    #[test]
    fn test_find_file_macros() {
        let text = r#"
macro add_one(x) {
  x + 1
}

begin {
  $x = ;
}

macro add_two(y) {
  y + 2
}

    "#;
        let tree = setup_syntax_tree(text);

        let (loc, action) = find_syntax_location(text, &tree, 6, 7);
        assert_eq!(loc, SyntaxLocation::Action);
        assert_eq!(action.kind(), "action");

        let macros = find_source_file_macros(&action, text);
        assert_eq!(macros.len(), 2);
        assert!(
            matches!(&macros[0], MacroEntry::Single(definition) if definition.name == "add_one")
        );
        assert!(
            matches!(&macros[1], MacroEntry::Single(definition) if definition.name == "add_two")
        );
    }

    #[test]
    fn test_find_file_macro_overloads() {
        let text = r#"
macro foo($x) { $x }
macro bar(x) { x }
macro foo(@x) { @x }
macro foo(x) { x }
"#;
        let tree = setup_syntax_tree(text);
        let macros = find_source_file_macros(&tree.root_node(), text);

        assert_eq!(macros.len(), 2);
        let MacroEntry::Overloaded(overloads) = &macros[0] else {
            panic!("Expected overloaded foo");
        };
        assert_eq!(overloads.name, "foo");
        assert_eq!(overloads.definitions.len(), 3);
        assert_eq!(
            overloads.definitions[0].node.utf8_text(text.as_bytes()).unwrap(),
            "macro foo($x) { $x }"
        );
        assert_eq!(
            overloads.definitions[1].node.utf8_text(text.as_bytes()).unwrap(),
            "macro foo(@x) { @x }"
        );
        assert_eq!(
            overloads.definitions[2].node.utf8_text(text.as_bytes()).unwrap(),
            "macro foo(x) { x }"
        );
        assert_eq!(overloads.definitions[0].parameters, Some(vec![MacroArgumentKind::Scratch]));
        assert_eq!(overloads.definitions[1].parameters, Some(vec![MacroArgumentKind::Map]));
        assert_eq!(overloads.definitions[2].parameters, Some(vec![MacroArgumentKind::Expression]));
        assert!(matches!(&macros[1], MacroEntry::Single(definition)
            if definition.name == "bar"
                && definition.parameters == Some(vec![MacroArgumentKind::Expression])));
    }

    #[test]
    fn test_find_file_macro_without_parameters() {
        let text = "macro foo() { 1 }";
        let tree = setup_syntax_tree(text);
        let macros = find_source_file_macros(&tree.root_node(), text);

        assert_eq!(macros.len(), 1);
        let MacroEntry::Single(definition) = &macros[0] else {
            panic!("Expected a single macro definition");
        };
        assert_eq!(definition.name, "foo");
        assert_eq!(definition.parameters, Some(Vec::new()));
    }

    #[test]
    fn test_macro_parameter_kinds_with_comments() {
        let text = "macro foo($x, /* map */ @x, value) { value }";
        let tree = setup_syntax_tree(text);
        let macros = find_source_file_macros(&tree.root_node(), text);

        assert_eq!(macros.len(), 1);
        let MacroEntry::Single(definition) = &macros[0] else {
            panic!("Expected a single macro definition");
        };
        assert_eq!(
            definition.parameters,
            Some(vec![
                MacroArgumentKind::Scratch,
                MacroArgumentKind::Map,
                MacroArgumentKind::Expression,
            ])
        );
    }
}
