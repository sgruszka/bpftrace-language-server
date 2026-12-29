use std::{
    collections::{HashMap, HashSet},
    ffi::OsString,
    fmt::Write,
    fs,
    ops::Range,
    os::unix::ffi::{OsStrExt, OsStringExt},
    path::{Component, Path, PathBuf},
    sync::Arc,
};

use crate::{
    DOCUMENTS_STATE, DocumentsData, DocumentsState, TextDocument, byte_to_position, c_parser,
    parser,
};

#[derive(Clone, Copy)]
pub struct SourceNode<'t> {
    pub uri: &'t str,
    pub text: &'t str,
    pub node: tree_sitter::Node<'t>,
}

// Source positions use Tree-sitter byte columns.
pub struct SourceRange<'t> {
    pub uri: &'t str,
    pub text: &'t str,
    pub start: tree_sitter::Point,
    pub end: tree_sitter::Point,
}

impl<'t> From<SourceNode<'t>> for SourceRange<'t> {
    fn from(src: SourceNode<'t>) -> Self {
        Self {
            uri: src.uri,
            text: src.text,
            start: src.node.start_position(),
            end: src.node.end_position(),
        }
    }
}

impl<'t> SourceRange<'t> {
    pub fn from_bytes(src: SourceNode<'t>, range: &Range<usize>) -> Self {
        Self {
            uri: src.uri,
            text: src.text,
            start: byte_to_position(src.text, range.start),
            end: byte_to_position(src.text, range.end),
        }
    }
}

pub struct SourceDefine<'t> {
    pub src: SourceNode<'t>,
    pub define: c_parser::Define<'t>,
}

fn hex_digit(byte: u8) -> Option<u8> {
    (byte as char).to_digit(16).map(|digit| digit as u8)
}

pub fn uri_to_path(uri: &str) -> Option<PathBuf> {
    let path = uri.strip_prefix("file://")?;
    let path = path.strip_prefix("localhost").unwrap_or(path);
    if !path.starts_with('/') {
        return None;
    }

    let mut bytes = path.bytes();
    let mut decoded = Vec::new();
    while let Some(byte) = bytes.next() {
        decoded.push(if byte == b'%' {
            hex_digit(bytes.next()?)? * 16 + hex_digit(bytes.next()?)?
        } else {
            byte
        });
    }

    (!decoded.contains(&0)).then(|| PathBuf::from(OsString::from_vec(decoded)))
}

fn path_to_uri(path: &Path) -> String {
    let mut uri = String::from("file://");
    for &byte in path.as_os_str().as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'-' | b'.' | b'_' | b'~') {
            uri.push(byte as char);
        } else {
            write!(uri, "%{byte:02X}").unwrap();
        }
    }
    uri
}

fn normalize_path(path: &Path) -> PathBuf {
    if let Ok(path) = fs::canonicalize(path) {
        return path;
    }

    // An open, unsaved file may not exist on disk yet.
    let mut normalized = PathBuf::new();
    for part in path.components() {
        match part {
            Component::ParentDir => {
                normalized.pop();
            }
            _ => normalized.push(part.as_os_str()),
        }
    }
    normalized
}

// String might contains escapes, take care of that.
fn decode_import_path(path: &str) -> Option<PathBuf> {
    let mut bytes = path.bytes().peekable();
    let mut decoded = Vec::new();

    while let Some(byte) = bytes.next() {
        if byte != b'\\' {
            decoded.push(byte);
            continue;
        }

        // The backslash has been consumed. Decode the escape sequence.
        let byte = match bytes.next()? {
            b'n' => b'\n',
            b't' => b'\t',
            b'r' => b'\r',
            byte @ (b'"' | b'\\') => byte,
            byte @ b'0'..=b'7' => {
                let mut value = u16::from(byte - b'0');
                for _ in 0..2 {
                    let Some(&next @ b'0'..=b'7') = bytes.peek() else {
                        break;
                    };
                    bytes.next();
                    value = value * 8 + u16::from(next - b'0');
                }
                u8::try_from(value).ok()?
            }
            b'x' | b'X' => {
                let mut value = hex_digit(bytes.next()?)?;
                if let Some(next) = bytes.peek().copied().and_then(hex_digit) {
                    bytes.next();
                    value = value * 16 + next;
                }
                value
            }
            _ => return None,
        };
        decoded.push(byte);
    }

    (!decoded.contains(&0)).then(|| PathBuf::from(OsString::from_vec(decoded)))
}

fn is_bt_file(path: &Path) -> bool {
    path.extension().is_some_and(|ext| ext == "bt") && path.is_file()
}

// Preserve the editor's URI in DOCUMENTS_STATE. An import may refer to the
// same open document through a different path, including a symbolic link.
fn find_open_doc(docs: &DocumentsData, uri: &str) -> Option<Arc<TextDocument>> {
    if let Some(doc) = docs.map.get(uri).filter(|doc| doc.is_open) {
        return Some(doc.clone());
    }

    docs.map.iter().find_map(|(key, doc)| {
        (doc.is_open
            && uri_to_path(key).is_some_and(|path| path_to_uri(&normalize_path(&path)) == uri))
        .then(|| doc.clone())
    })
}

pub fn resolve_import_paths(dir: &Path, imports: &[String]) -> Vec<PathBuf> {
    let mut files = Vec::new();

    for name in imports {
        let Some(path) = decode_import_path(name) else {
            continue;
        };
        let path = dir.join(path);

        if path.is_dir() {
            let Ok(entries) = fs::read_dir(&path) else {
                continue;
            };
            let mut entries: Vec<_> = entries
                .flatten()
                .map(|entry| entry.path())
                .filter(|path| is_bt_file(path))
                .collect();
            entries.sort();
            files.extend(entries);
        } else if path.extension().is_some_and(|ext| ext == "bt") {
            let uri = path_to_uri(&normalize_path(&path));
            if path.is_file() || find_open_doc(&DOCUMENTS_STATE.0.read().unwrap(), &uri).is_some() {
                files.push(path);
            }
        }
    }

    files
}

impl DocumentsState {
    pub fn find_workspace_scripts(&self) -> Vec<String> {
        let mut dirs = self.0.read().unwrap().workspace_dirs.clone();
        let mut files = Vec::new();

        while let Some(dir) = dirs.pop() {
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };

            for entry in entries.flatten() {
                let path = entry.path();
                // Skip symbolic links to directories to avoid recursive loops.
                if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                    dirs.push(path);
                } else if is_bt_file(&path) {
                    files.push(path_to_uri(&normalize_path(&path)));
                }
            }
        }

        files.sort_unstable();
        files.dedup();
        files
    }

    pub fn get_or_load(&self, uri: &str) -> Option<Arc<TextDocument>> {
        if let Some(doc) = self.get(uri).filter(|doc| doc.is_open) {
            return Some(doc);
        }
        let path = normalize_path(&uri_to_path(uri)?);
        let key = path_to_uri(&path);

        if let Some(doc) = find_open_doc(&self.0.read().unwrap(), &key) {
            return Some(doc);
        }

        // Read closed files again to detect changes on disk, reusing their
        // parsed tree when the text is unchanged.
        let text = if path.is_file() { fs::read_to_string(&path).ok() } else { None };
        let mut docs = self.0.write().unwrap();

        // An editor may have opened or changed the file while it was read.
        if let Some(doc) = find_open_doc(&docs, &key) {
            return Some(doc);
        }
        let Some(text) = text else {
            docs.map.remove(&key);
            return None;
        };
        if let Some(doc) = docs.map.get(&key).filter(|doc| doc.text == text) {
            return Some(doc.clone());
        }

        let doc = Arc::new(TextDocument::new(text, 0, false));
        docs.map.insert(key, doc.clone());
        Some(doc)
    }
}

pub fn collect_imported_documents(uri: &str) -> HashMap<String, Arc<TextDocument>> {
    let mut imports = HashMap::new();
    let Some(path) = uri_to_path(uri) else {
        return imports;
    };
    let Some(dir) = path.parent() else {
        return imports;
    };
    let Some(doc) = DOCUMENTS_STATE.get_or_load(uri) else {
        return imports;
    };

    let root_uri = path_to_uri(&normalize_path(&path));
    imports.insert(root_uri.clone(), doc.clone());
    let mut pending = vec![doc];

    while let Some(doc) = pending.pop() {
        let Some(tree) = &doc.syntax_tree else {
            continue;
        };
        let paths = parser::find_import_paths(tree.root_node(), &doc.text);

        // Nested imports use the same search directory as the main script.
        for path in resolve_import_paths(dir, &paths) {
            let uri = path_to_uri(&normalize_path(&path));
            if imports.contains_key(&uri) {
                continue;
            }
            if let Some(doc) = DOCUMENTS_STATE.get_or_load(&path_to_uri(&path)) {
                pending.push(doc.clone());
                imports.insert(uri, doc);
            }
        }
    }

    imports.remove(&root_uri);
    imports
}

pub fn imported_sources(imports: &HashMap<String, Arc<TextDocument>>) -> Vec<SourceNode<'_>> {
    let mut docs: Vec<_> = imports.iter().collect();
    // Approximate bpftrace's alphabetical import order.
    docs.sort_unstable_by_key(|(uri, _)| *uri);
    docs.into_iter()
        .filter_map(|(uri, doc)| {
            let tree = doc.syntax_tree.as_ref()?;
            Some(SourceNode { uri, text: &doc.text, node: tree.root_node() })
        })
        .collect()
}

pub struct ImportGraph {
    root_uri: String,
    root: Arc<TextDocument>,
    imports: HashMap<String, Arc<TextDocument>>,
}

impl ImportGraph {
    fn sources<'t>(&'t self, active: &SourceNode<'t>) -> Vec<SourceNode<'t>> {
        let mut sources = imported_sources(&self.imports);
        if let Some(tree) = &self.root.syntax_tree {
            sources.insert(
                0,
                SourceNode { uri: &self.root_uri, text: &self.root.text, node: tree.root_node() },
            );
        }
        let key = canonical_uri(active.uri);
        for source in &mut sources {
            if source.uri == key {
                source.uri = active.uri;
            }
        }
        sources
    }
}

fn canonical_uri(uri: &str) -> String {
    uri_to_path(uri)
        .map(|path| path_to_uri(&normalize_path(&path)))
        .unwrap_or_else(|| uri.to_owned())
}

pub fn collect_import_graphs(
    uri: &str,
    doc: &Arc<TextDocument>,
    forward_imports: Option<HashMap<String, Arc<TextDocument>>>,
    search_workspace: bool,
) -> Vec<ImportGraph> {
    let key = canonical_uri(uri);
    // Rebuild reverse imports from open scripts so edits and closed documents
    // are reflected in each symbol lookup.
    let mut roots: Vec<_> = DOCUMENTS_STATE
        .0
        .read()
        .unwrap()
        .map
        .iter()
        .filter(|(root_uri, doc)| doc.is_open && *root_uri != uri)
        .map(|(root_uri, doc)| (root_uri.clone(), doc.clone()))
        .collect();

    // Reference requests also need importing scripts that are not open.
    if search_workspace {
        let mut seen: HashSet<_> = roots.iter().map(|(uri, _)| canonical_uri(uri)).collect();
        seen.insert(key.clone());

        for root_uri in DOCUMENTS_STATE.find_workspace_scripts() {
            if seen.insert(root_uri.clone())
                && let Some(root) = DOCUMENTS_STATE.get_or_load(&root_uri)
            {
                roots.push((root_uri, root));
            }
        }
    }
    roots.sort_unstable_by(|a, b| a.0.cmp(&b.0));

    let mut graphs = Vec::new();
    for (root_uri, root) in roots {
        if root
            .syntax_tree
            .as_ref()
            .is_none_or(|tree| parser::find_global_imports(tree.root_node()).is_empty())
        {
            continue;
        }
        let root_key = canonical_uri(&root_uri);
        if root_key == key {
            continue;
        }
        let mut imports = collect_imported_documents(&root_uri);
        if imports.contains_key(&key) {
            // Use the active document's tree for the reference target.
            imports.insert(key.clone(), doc.clone());
            graphs.push(ImportGraph { root_uri: root_key, root, imports });
        }
    }

    if graphs.is_empty() {
        return vec![ImportGraph {
            root_uri: uri.to_owned(),
            root: doc.clone(),
            imports: forward_imports.unwrap_or_else(|| collect_imported_documents(uri)),
        }];
    }

    // An open intermediate import uses the importing script's overload set.
    // Keep roots with distinct import graphs, including cycles.
    let mut nested = HashSet::new();
    for graph in &graphs {
        for other in &graphs {
            if graph.imports.len() > other.imports.len()
                && graph.imports.contains_key(&other.root_uri)
                && other.imports.keys().all(|key| graph.imports.contains_key(key))
            {
                nested.insert(other.root_uri.clone());
            }
        }
    }
    graphs.retain(|graph| !nested.contains(&graph.root_uri));
    graphs
}

fn collect_macro_definitions<'t>(
    sources: impl IntoIterator<Item = SourceNode<'t>>,
    name: &str,
) -> Option<(parser::MacroEntry<'t>, Vec<SourceNode<'t>>)> {
    let mut defs = Vec::new();
    let mut srcs = Vec::new();
    for source in sources {
        let Some(entry) = parser::find_source_file_macros(&source.node, source.text)
            .into_iter()
            .find(|entry| entry.name() == name)
        else {
            continue;
        };

        let file_defs = match entry {
            parser::MacroEntry::Single(def) => vec![def],
            parser::MacroEntry::Overloaded(overloads) => overloads.definitions,
        };
        for def in file_defs {
            srcs.push(SourceNode { node: def.node, ..source });
            defs.push(def);
        }
    }

    // Resolve overloads only after collecting definitions from every file.
    let entry = match defs.len() {
        0 => return None,
        1 => parser::MacroEntry::Single(defs.pop()?),
        _ => parser::MacroEntry::Overloaded(parser::MacroOverloads {
            name: name.to_owned(),
            definitions: defs,
        }),
    };
    Some((entry, srcs))
}

fn find_c_defines_in_sources<'t>(
    sources: &[SourceNode<'t>],
    name: Option<&str>,
) -> Vec<SourceDefine<'t>> {
    let mut defs: Vec<SourceDefine<'t>> = Vec::new();
    for &src in sources {
        for define in parser::find_source_file_c_defines(&src.node, src.text) {
            if name.is_some_and(|name| name != define.name) {
                continue;
            }
            let def = SourceDefine { src, define };
            // Later C macro definitions override earlier ones.
            if let Some(old) = defs.iter_mut().find(|old| old.define.name == def.define.name) {
                *old = def;
            } else {
                defs.push(def);
            }
        }
    }
    defs
}

pub fn find_c_defines<'t>(
    src: &SourceNode<'t>,
    graphs: &'t [ImportGraph],
) -> Vec<SourceDefine<'t>> {
    let mut defs: Vec<SourceDefine<'t>> = Vec::new();
    for graph in graphs {
        for def in find_c_defines_in_sources(&graph.sources(src), None) {
            if !parser::is_bare_builtin(def.define.name)
                && !defs.iter().any(|old| old.define.name == def.define.name)
            {
                defs.push(def);
            }
        }
    }
    defs
}

fn macro_shadows_c_define(src: &SourceNode, entry: Option<&parser::MacroEntry>) -> bool {
    parser::is_macro_use(&src.node, src.text)
        && entry.is_some_and(|entry| parser::find_macro_use_definition(entry, &src.node).is_some())
}

pub fn find_c_define_definition<'t>(
    src: &SourceNode<'t>,
    graphs: &'t [ImportGraph],
) -> Option<SourceDefine<'t>> {
    let name = src.node.utf8_text(src.text.as_bytes()).ok()?;
    for graph in graphs {
        let sources = graph.sources(src);
        let Some(def) = find_c_defines_in_sources(&sources, Some(name)).into_iter().next() else {
            continue;
        };
        let macros = collect_macro_definitions(sources.iter().copied(), name);
        if !macro_shadows_c_define(src, macros.as_ref().map(|(entry, _)| entry)) {
            return Some(def);
        }
    }
    None
}

pub fn find_c_define_references<'t>(
    src: &SourceNode<'t>,
    name: &str,
    decl: Option<&Range<usize>>,
    graphs: &'t [ImportGraph],
    incl_decl: bool,
) -> Vec<SourceRange<'t>> {
    let mut decls = Vec::new();
    let mut refs = Vec::new();
    if incl_decl && let Some(range) = decl {
        decls.push(SourceRange::from_bytes(*src, range));
    }

    for graph in graphs {
        let sources = graph.sources(src);
        let Some(def) = find_c_defines_in_sources(&sources, Some(name)).into_iter().next() else {
            continue;
        };
        if decl.is_some_and(|range| def.src.uri != src.uri || def.define.name_range != *range) {
            continue;
        }

        let macros = collect_macro_definitions(sources.iter().copied(), name);
        let entry = macros.as_ref().map(|(entry, _)| entry);
        if decl.is_none() && macro_shadows_c_define(src, entry) {
            continue;
        }

        if incl_decl && decl.is_none() {
            decls.push(SourceRange::from_bytes(def.src, &def.define.name_range));
        }
        for source in sources {
            for node in parser::find_source_file_c_define_uses(&source.node, source.text, name) {
                let src = SourceNode { node, ..source };
                if !macro_shadows_c_define(&src, entry) {
                    refs.push(SourceRange::from(src));
                }
            }
        }
    }
    decls.extend(refs);
    decls
}

pub fn find_macro_definition<'t>(
    src: &SourceNode<'t>,
    imports: &'t HashMap<String, Arc<TextDocument>>,
) -> Option<SourceNode<'t>> {
    let name = src.node.utf8_text(src.text.as_bytes()).ok()?;
    let sources = std::iter::once(*src).chain(imported_sources(imports));
    let (entry, srcs) = collect_macro_definitions(sources, name)?;
    let def = parser::find_macro_use_definition(&entry, &src.node)?;
    srcs.into_iter().find(|source| source.node == def)
}

pub fn find_macro_references<'t>(
    src: &SourceNode<'t>,
    graphs: &'t [ImportGraph],
    include_declaration: bool,
) -> Vec<SourceNode<'t>> {
    let Ok(name) = src.node.utf8_text(src.text.as_bytes()) else {
        return Vec::new();
    };
    let callee = parser::is_simple_callee_identifier(&src.node);
    let local_func_refs = || {
        parser::find_source_file_calls(&src.node, src.text, name)
            .into_iter()
            .map(|node| SourceNode { node, ..*src })
            .collect()
    };
    if parser::is_namespaced_callee_identifier(&src.node) {
        return local_func_refs();
    }

    let decl = src.node.parent().filter(|parent| {
        parent.kind() == "macro_definition" && parent.child_by_field_name("name") == Some(src.node)
    });
    let mut found_macro = false;
    let mut decls = Vec::new();
    let mut refs = Vec::new();
    for graph in graphs {
        let sources = graph.sources(src);
        let Some((entry, defs)) = collect_macro_definitions(sources.iter().copied(), name) else {
            continue;
        };
        found_macro = true;
        let Some(def) = decl.or_else(|| parser::find_macro_use_definition(&entry, &src.node))
        else {
            continue;
        };
        if include_declaration
            && let Some(src) = defs.iter().find(|source| source.node == def)
            && let Some(node) = def.child_by_field_name("name")
        {
            decls.push(SourceNode { node, ..*src });
        }

        for source in sources {
            for node in parser::find_source_file_macro_uses(&source.node, source.text, name) {
                if parser::find_macro_use_definition(&entry, &node) == Some(def) {
                    refs.push(SourceNode { node, ..source });
                }
            }
        }
    }

    if !found_macro && callee {
        return local_func_refs();
    }
    decls.extend(refs);
    decls
}

pub fn find_global_map_references<'t>(
    src: &SourceNode<'t>,
    graphs: &'t [ImportGraph],
    include_declaration: bool,
) -> Vec<SourceNode<'t>> {
    let Some(name) =
        src.node.utf8_text(src.text.as_bytes()).ok().and_then(parser::map_variable_name)
    else {
        return Vec::new();
    };
    let mut refs = Vec::new();
    for graph in graphs {
        for source in graph.sources(src) {
            if let Some(nodes) = parser::find_global_map_references(
                &source.node,
                source.text,
                name,
                include_declaration,
            ) {
                refs.extend(nodes.into_iter().map(|node| SourceNode { node, ..source }));
            }
        }
    }
    refs
}

pub fn find_map_variable_definition<'t>(
    src: &SourceNode<'t>,
    var: &tree_sitter::Node,
    imports: &'t HashMap<String, Arc<TextDocument>>,
) -> Option<SourceNode<'t>> {
    let mut def = parser::find_map_variable_definition(src.text, &src.node, var)
        .map(|node| SourceNode { node, ..*src });
    if src.node.kind() == "macro_definition" {
        return def;
    }

    // Prefer an explicit map declaration even if it is in an imported file.
    let is_declaration = |src: &SourceNode| {
        src.node.parent().is_some_and(|parent| parent.kind() == "map_declaration")
    };
    if def.as_ref().is_some_and(is_declaration) {
        return def;
    }

    let name = parser::map_variable_name(var.utf8_text(src.text.as_bytes()).ok()?)?;
    for source in imported_sources(imports) {
        if let Some(node) = parser::find_global_map_definition(&source.node, source.text, name) {
            let candidate = SourceNode { node, ..source };
            if is_declaration(&candidate) {
                return Some(candidate);
            }
            if def.is_none() {
                def = Some(candidate);
            }
        }
    }

    def
}

pub fn find_global_map_variables<'t>(
    src: &SourceNode<'t>,
    imports: &'t HashMap<String, Arc<TextDocument>>,
) -> Vec<(String, SourceNode<'t>)> {
    let mut vars: Vec<(String, SourceNode<'t>)> = Vec::new();
    for source in std::iter::once(*src).chain(imported_sources(imports)) {
        for (name, node) in parser::find_map_variables(&source.node, source.text) {
            let candidate = SourceNode { node, ..source };
            if let Some((_, def)) = vars.iter_mut().find(|(label, _)| label == &name) {
                if node.parent().is_some_and(|parent| parent.kind() == "map_declaration")
                    && def.node.parent().is_none_or(|parent| parent.kind() != "map_declaration")
                {
                    *def = candidate;
                }
            } else {
                vars.push((name, candidate));
            }
        }
    }
    vars
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{LazyLock, RwLock};

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            static NEXT_ID: AtomicUsize = AtomicUsize::new(0);
            let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("bpftrace-language-server-imports-{}-{id}", std::process::id()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn add_file(&self, name: &str, text: &str) -> String {
            let path = self.0.join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, text).unwrap();
            path_to_uri(&normalize_path(&path))
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn test_find_workspace_scripts() {
        let dir = TestDir::new();
        let main = dir.add_file("main.bt", "");
        let helper = dir.add_file("libs/helper.bt", "");
        dir.add_file("libs/types.h", "");

        let docs = DocumentsState(LazyLock::new(|| RwLock::new(DocumentsData::new())));
        docs.0.write().unwrap().workspace_dirs = vec![dir.0.clone()];

        assert_eq!(docs.find_workspace_scripts(), [helper, main]);
    }

    #[test]
    fn test_resolve_directory_import() {
        let dir = TestDir::new();
        dir.add_file("libs/a.bt", "");
        dir.add_file("libs/types.h", "");
        dir.add_file("libs/nested/b.bt", "");

        let paths = resolve_import_paths(&dir.0, &["libs".into(), "missing.bt".into()]);

        assert_eq!(paths, [dir.0.join("libs/a.bt")]);
    }

    #[test]
    fn test_collect_imported_documents_with_cycle() {
        let dir = TestDir::new();
        let root = dir.add_file(
            "main.bt",
            r#"
import "libs";
import "./libs/a.bt";
begin {}
"#,
        );
        let a = dir.add_file(
            "libs/a.bt",
            r#"
import "b.bt";
"#,
        );
        let b = dir.add_file(
            "b.bt",
            r#"
import "main.bt";
"#,
        );

        let imports = collect_imported_documents(&root);

        assert_eq!(imports.len(), 2);
        assert!(imports.contains_key(&a));
        assert!(imports.contains_key(&b));
    }

    #[test]
    fn test_collect_imports_uses_open_document() {
        let dir = TestDir::new();
        let root = dir.add_file(
            "main.bt",
            r#"
import "helpers.bt";
begin {}
"#,
        );
        let disk_text = r#"
macro value() {
  1
}
"#;
        let helper = dir.add_file("helpers.bt", disk_text);
        let other = dir.add_file(
            "other.bt",
            r#"
macro other() {
  2
}
"#,
        );
        let text = r#"
import "other.bt";
macro value() { other() }
"#;
        DOCUMENTS_STATE.set(helper.clone(), text.to_string(), 1);

        let imports = collect_imported_documents(&root);
        assert_eq!(imports[&helper].text, text);
        assert!(imports.contains_key(&other));

        crate::handle_notification(
            "textDocument/didClose".to_string(),
            json::object! { "params": { "textDocument": { "uri": helper.clone() } } },
        );
        let imports = collect_imported_documents(&root);
        assert_eq!(imports[&helper].text, disk_text);
        assert!(!imports.contains_key(&other));
    }

    #[test]
    fn test_get_or_load_refreshes_closed_document() {
        let dir = TestDir::new();
        let uri = dir.add_file(
            "helpers.bt",
            r#"
macro value() {
  1
}
"#,
        );
        let old = DOCUMENTS_STATE.get_or_load(&uri).unwrap();
        let same = DOCUMENTS_STATE.get_or_load(&uri).unwrap();
        assert!(Arc::ptr_eq(&old, &same));

        let text = r#"
macro value() {
  2
}
"#;
        dir.add_file("helpers.bt", text);
        let new = DOCUMENTS_STATE.get_or_load(&uri).unwrap();
        assert_eq!(new.text, text);
        assert!(!Arc::ptr_eq(&old, &new));
    }

    #[test]
    fn test_import_escaped_path() {
        let dir = TestDir::new();
        let root = dir.add_file(
            "my script.bt",
            r#"
import "helper\x20#1.bt";
begin {}
"#,
        );
        let helper = dir.add_file(
            "helper #1.bt",
            r#"
macro value() {
  1
}
"#,
        );

        let imports = collect_imported_documents(&root);

        assert!(imports.contains_key(&helper));
        assert!(helper.contains("%20%23"));
    }

    #[test]
    fn test_import_symbolic_link_uses_open_document() {
        let dir = TestDir::new();
        let root = dir.add_file(
            "main.bt",
            r#"
import "helpers.bt";
import "link.bt";
begin {}
"#,
        );
        let helper = dir.add_file(
            "helpers.bt",
            r#"
macro value() {
  1
}
"#,
        );
        std::os::unix::fs::symlink(dir.0.join("helpers.bt"), dir.0.join("link.bt")).unwrap();
        let uri = path_to_uri(&dir.0.join("link.bt"));
        let text = r#"
macro value() {
  2
}
"#;
        DOCUMENTS_STATE.set(uri.clone(), text.to_string(), 1);

        let imports = collect_imported_documents(&root);
        assert_eq!(imports.len(), 1);
        assert_eq!(imports[&helper].text, text);
        DOCUMENTS_STATE.close(&uri);
    }

    #[test]
    fn test_import_open_unsaved_file() {
        let dir = TestDir::new();
        let root = dir.add_file(
            "main.bt",
            r#"
import "helpers.bt";
begin {}
"#,
        );
        let uri = path_to_uri(&dir.0.join("helpers.bt"));
        let text = r#"
macro value() {
  1
}
"#;
        DOCUMENTS_STATE.set(uri.clone(), text.to_string(), 1);

        let imports = collect_imported_documents(&root);

        assert_eq!(imports[&uri].text, text);
        DOCUMENTS_STATE.close(&uri);
    }

    #[test]
    fn test_import_path_completion_relative_directory() {
        let dir = TestDir::new();
        let text = r#"
import "libs/he";
"#;
        let root = dir.add_file("main.bt", text);
        dir.add_file("libs/helper.bt", "");
        dir.add_file("libs/README.md", "");
        dir.add_file("libs/nested/other.bt", "");
        DOCUMENTS_STATE.set(root.clone(), text.to_string(), 1);

        let result = crate::completion::encode_completion(json::object! {
            "params": {
                "textDocument": { "uri": root.clone() },
                "position": { "line": 1, "character": 15 },
            }
        });
        assert!(result["result"]["items"].members().any(|item| item["label"] == "helper.bt"));
        assert!(result["result"]["items"].members().any(|item| item["label"] == "nested/"));
        assert!(!result["result"]["items"].members().any(|item| item["label"] == "README.md"));
        DOCUMENTS_STATE.close(&root);
    }

    #[test]
    fn test_import_path_completion_absolute_directory() {
        let dir = TestDir::new();
        let prefix = format!("import \"{}/libs/", dir.0.display());
        let text = format!(
            r#"
{prefix}unused/file.bt";
"#
        );
        let root = dir.add_file("scripts/main.bt", &text);
        dir.add_file("libs/helper.bt", "");
        DOCUMENTS_STATE.set(root.clone(), text, 1);

        let result = crate::completion::encode_completion(json::object! {
            "params": {
                "textDocument": { "uri": root.clone() },
                "position": { "line": 1, "character": prefix.encode_utf16().count() },
            }
        });
        assert!(result["result"]["items"].members().any(|item| item["label"] == "helper.bt"));
        DOCUMENTS_STATE.close(&root);
    }

    #[test]
    fn test_imported_macro_completion() {
        let dir = TestDir::new();
        let text = r#"
import "helpers.bt";
begin {
  fo;
}
"#;
        let root = dir.add_file("main.bt", text);
        dir.add_file(
            "helpers.bt",
            r#"
macro foo(@map) {
  print(@map);
}
"#,
        );
        DOCUMENTS_STATE.set(root.clone(), text.to_string(), 1);

        let result = crate::completion::encode_completion(json::object! {
            "params": {
                "textDocument": { "uri": root.clone() },
                "position": { "line": 3, "character": 4 },
            }
        });
        let item = result["result"]["items"].members().find(|item| item["label"] == "foo").unwrap();
        let docs = item["documentation"].as_str().unwrap();
        assert!(docs.contains("Definition at helpers.bt:2"));
        assert!(docs.contains("macro foo(@map)"));
        DOCUMENTS_STATE.close(&root);
    }

    #[test]
    fn test_imported_macro_completion_overloads() {
        let dir = TestDir::new();
        let text = r#"
import "helpers.bt";
macro foo($x) {
  print($x);
}
macro caller() {
  fo;
}
"#;
        let root = dir.add_file("main.bt", text);
        dir.add_file(
            "helpers.bt",
            r#"
macro foo(@map) {
  print(@map);
}
"#,
        );
        DOCUMENTS_STATE.set(root.clone(), text.to_string(), 1);

        let result = crate::completion::encode_completion(json::object! {
            "params": {
                "textDocument": { "uri": root.clone() },
                "position": { "line": 6, "character": 4 },
            }
        });
        let items: Vec<_> =
            result["result"]["items"].members().filter(|item| item["label"] == "foo").collect();
        assert_eq!(items.len(), 2);
        assert!(items[0]["documentation"].as_str().unwrap().contains("macro foo($x)"));
        assert!(items[1]["documentation"].as_str().unwrap().contains("macro foo(@map)"));
        DOCUMENTS_STATE.close(&root);
    }

    #[test]
    fn test_goto_imported_macro_overload() {
        let dir = TestDir::new();
        let text = r#"
import "helpers.bt";
macro foo($x) {
  print($x);
}
begin {
  foo(@hits);
}
"#;
        let root = dir.add_file("main.bt", text);
        let helper = dir.add_file(
            "helpers.bt",
            r#"
macro foo(@map) { /* é */ print(@map); }
"#,
        );
        DOCUMENTS_STATE.set(root.clone(), text.to_string(), 1);

        let result = crate::encode_definition(json::object! {
            "params": {
                "textDocument": { "uri": root.clone() },
                "position": { "line": 6, "character": 3 },
            }
        });
        assert_eq!(result["result"]["uri"], helper);
        assert_eq!(result["result"]["range"]["start"]["line"], 1);
        assert_eq!(result["result"]["range"]["start"]["character"], 0);
        assert_eq!(result["result"]["range"]["end"]["line"], 1);
        assert_eq!(result["result"]["range"]["end"]["character"], 40);
        DOCUMENTS_STATE.close(&root);
    }

    #[test]
    fn test_hover_imported_bare_macro_overload() {
        let dir = TestDir::new();
        let text = r#"
import "helpers.bt";
begin {
  print(foo);
}
"#;
        let root = dir.add_file("main.bt", text);
        dir.add_file(
            "helpers.bt",
            r#"
import "other.bt";
macro foo(x) { x }
"#,
        );
        dir.add_file(
            "other.bt",
            r#"
macro foo() { 1 }
"#,
        );
        DOCUMENTS_STATE.set(root.clone(), text.to_string(), 1);

        let result = crate::hover::encode_hover(json::object! {
            "params": {
                "textDocument": { "uri": root.clone() },
                "position": { "line": 3, "character": 9 },
            }
        });
        let hover = result["result"]["contents"].as_str().unwrap();
        assert!(hover.contains("Definition at other.bt:2"));
        assert!(hover.contains("macro foo()"));
        DOCUMENTS_STATE.close(&root);
    }

    #[test]
    fn test_imported_macro_parameter_precedence() {
        let dir = TestDir::new();
        let text = r#"
import "helpers.bt";
macro caller(foo) {
  foo
}
"#;
        let root = dir.add_file("main.bt", text);
        dir.add_file(
            "helpers.bt",
            r#"
macro foo() { 1 }
"#,
        );
        DOCUMENTS_STATE.set(root.clone(), text.to_string(), 1);

        let content = json::object! {
            "params": {
                "textDocument": { "uri": root.clone() },
                "position": { "line": 3, "character": 3 },
            }
        };
        let result = crate::encode_definition(content.clone());
        assert_eq!(result["result"]["uri"], root);
        assert_eq!(result["result"]["range"]["start"]["line"], 2);

        let result = crate::hover::encode_hover(content);
        let hover = result["result"]["contents"].as_str().unwrap();
        assert!(hover.contains("foo - macro expression parameter"));
        DOCUMENTS_STATE.close(&root);
    }

    #[test]
    fn test_imported_macro_builtin_precedence() {
        let dir = TestDir::new();
        let text = r#"
import "helpers.bt";
kprobe:vfs_open {
  print(arg0);
}
"#;
        let root = dir.add_file("main.bt", text);
        dir.add_file(
            "helpers.bt",
            r#"
macro arg0() { 1 }
"#,
        );
        DOCUMENTS_STATE.set(root.clone(), text.to_string(), 1);

        let content = json::object! {
            "params": {
                "textDocument": { "uri": root.clone() },
                "position": { "line": 3, "character": 9 },
            }
        };
        let result = crate::encode_definition(content.clone());
        assert!(result["result"].is_null());

        let result = crate::hover::encode_hover(content);
        assert!(result["result"].is_null());
        DOCUMENTS_STATE.close(&root);
    }

    #[test]
    fn test_imported_map_completion() {
        let dir = TestDir::new();
        let text = r#"
import "helpers.bt";
begin {
  @same[0] = 2;
  print(@cursor);
}
"#;
        let root = dir.add_file("main.bt", text);
        dir.add_file(
            "helpers.bt",
            r#"
macro save(@hidden) {
  @hidden[0] = 1;
}
begin {
  @same /* comment */ [1] = 1;
  @other[1, 2] = 3;
}
"#,
        );

        DOCUMENTS_STATE.set(root.clone(), text.to_string(), 1);

        let result = crate::completion::encode_completion(json::object! {
            "params": {
                "textDocument": { "uri": root.clone() },
                "position": { "line": 4, "character": 9 },
            }
        });
        let result = &result["result"];
        let items = &result["items"];
        let item = items.members().find(|item| item["label"] == "@other[,]").unwrap();
        let docs = item["documentation"].as_str().unwrap();
        assert!(docs.contains("Definition at helpers.bt:7"));
        assert!(docs.contains("@other[1, 2] = 3"));
        assert_eq!(items.members().filter(|item| item["label"] == "@same[]").count(), 1);
        assert!(!items.members().any(|item| item["label"] == "@hidden[]"));
        DOCUMENTS_STATE.close(&root);
    }

    #[test]
    fn test_hover_imported_map_declaration() {
        let dir = TestDir::new();
        let text = r#"
import "maps.bt";
begin {
  @hits[0] = 1;
  print(@hits);
}
"#;
        let root = dir.add_file("main.bt", text);
        dir.add_file(
            "maps.bt",
            r#"
let @hits = hash(1024);
"#,
        );

        DOCUMENTS_STATE.set(root.clone(), text.to_string(), 1);

        let result = crate::hover::encode_hover(json::object! {
            "params": {
                "textDocument": { "uri": root.clone() },
                "position": { "line": 4, "character": 9 },
            }
        });
        let result = &result["result"];
        let hover = result["contents"].as_str().unwrap();
        assert!(hover.contains("Definition at maps.bt:2"));
        assert!(hover.contains("let @hits = hash(1024);"));
        DOCUMENTS_STATE.close(&root);
    }

    #[test]
    fn test_goto_nested_imported_map() {
        let dir = TestDir::new();
        let text = r#"
import "helpers.bt";
begin {
  print(@hits[0]);
}
"#;
        let root = dir.add_file("main.bt", text);
        dir.add_file(
            "helpers.bt",
            r#"
import "maps.bt";
"#,
        );
        let maps = dir.add_file(
            "maps.bt",
            r#"
begin {
  @hits[/* é */ 0] = 1;
}
"#,
        );

        DOCUMENTS_STATE.set(root.clone(), text.to_string(), 1);

        let result = crate::encode_definition(json::object! {
            "params": {
                "textDocument": { "uri": root.clone() },
                "position": { "line": 3, "character": 9 },
            }
        });
        let result = &result["result"];
        assert_eq!(result["uri"], maps);
        assert_eq!(result["range"]["start"]["line"], 2);
        assert_eq!(result["range"]["start"]["character"], 2);
        assert_eq!(result["range"]["end"]["line"], 2);
        assert_eq!(result["range"]["end"]["character"], 18);
        DOCUMENTS_STATE.close(&root);
    }

    #[test]
    fn test_imported_map_completion_in_macro() {
        let dir = TestDir::new();
        let text = r#"
import "maps.bt";
macro show(@hits) {
  print(@hits);
}
"#;
        let root = dir.add_file("main.bt", text);
        dir.add_file(
            "maps.bt",
            r#"
begin {
  @hits[0] = 1;
  @other[0] = 2;
}
"#,
        );

        DOCUMENTS_STATE.set(root.clone(), text.to_string(), 1);

        let result = crate::completion::encode_completion(json::object! {
            "params": {
                "textDocument": { "uri": root.clone() },
                "position": { "line": 3, "character": 9 },
            }
        });
        let result = &result["result"];
        let items = &result["items"];
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["label"], "@hits");
        assert!(items[0]["documentation"].as_str().unwrap().contains("Definition at main.bt:3"));
        DOCUMENTS_STATE.close(&root);
    }

    #[test]
    fn test_goto_map_parameter_with_imported_map() {
        let dir = TestDir::new();
        let text = r#"
import "maps.bt";
macro show(@hits) {
  print(@hits);
}
"#;
        let root = dir.add_file("main.bt", text);
        dir.add_file(
            "maps.bt",
            r#"
let @hits = hash(1024);
"#,
        );

        DOCUMENTS_STATE.set(root.clone(), text.to_string(), 1);

        let result = crate::encode_definition(json::object! {
            "params": {
                "textDocument": { "uri": root.clone() },
                "position": { "line": 3, "character": 9 },
            }
        });
        let result = &result["result"];
        assert_eq!(result["uri"], root);
        assert_eq!(result["range"]["start"]["line"], 2);
        assert_eq!(result["range"]["start"]["character"], 11);
        DOCUMENTS_STATE.close(&root);
    }

    #[test]
    fn test_hover_imported_map_in_open_document() {
        let dir = TestDir::new();
        let text = r#"
import "maps.bt";
begin {
  print(@hits);
}
"#;
        let root = dir.add_file("main.bt", text);
        let maps = dir.add_file(
            "maps.bt",
            r#"
begin {
  @hits = 1;
}
"#,
        );
        let open_text = r#"
begin {
  @hits = 2;
}
"#;

        DOCUMENTS_STATE.set(root.clone(), text.to_string(), 1);
        DOCUMENTS_STATE.set(maps.clone(), open_text.to_string(), 1);

        let result = crate::hover::encode_hover(json::object! {
            "params": {
                "textDocument": { "uri": root.clone() },
                "position": { "line": 3, "character": 9 },
            }
        });
        let result = &result["result"];
        let hover = result["contents"].as_str().unwrap();
        assert!(hover.contains("Definition at maps.bt:3"));
        assert!(hover.contains("@hits = 2"));
        DOCUMENTS_STATE.close(&root);
        DOCUMENTS_STATE.close(&maps);
    }

    fn references(uri: &str, line: usize, column: usize, incl_decl: bool) -> json::JsonValue {
        let result = crate::encode_references(json::object! {
            "params": {
                "textDocument": { "uri": uri },
                "position": { "line": line, "character": column },
                "context": { "includeDeclaration": incl_decl },
            }
        });
        result["result"].clone()
    }

    #[test]
    fn test_references_imported_map_exclude_declaration() {
        let dir = TestDir::new();
        let text = r#"
import "maps.bt";
begin {
  print(@hits[0]);
}
"#;
        let root = dir.add_file("main.bt", text);
        let maps = dir.add_file(
            "maps.bt",
            r#"
let @hits = hash(1024);
macro save(@hits) {
  @hits[0] = 2;
}
begin {
  @hits[/* é */ 0] = 1;
}
"#,
        );
        DOCUMENTS_STATE.set(root.clone(), text.to_string(), 1);

        let refs = references(&root, 3, 9, false);
        assert_eq!(refs.len(), 2);
        assert_eq!(refs[0]["uri"], root);
        assert_eq!(refs[0]["range"]["start"]["line"], 3);
        assert_eq!(refs[1]["uri"], maps);
        assert_eq!(refs[1]["range"]["start"]["line"], 6);
        assert_eq!(refs[1]["range"]["start"]["character"], 2);
        assert_eq!(refs[1]["range"]["end"]["character"], 18);
        DOCUMENTS_STATE.close(&root);
    }

    #[test]
    fn test_references_map_from_shared_import() {
        let dir = TestDir::new();
        let text = r#"
let @hits = hash(1024);
begin {
  @hits[0] = 1;
}
"#;
        let maps = dir.add_file("maps.bt", text);
        let main_text = r#"
import "maps.bt";
begin {
  print(@hits[0]);
}
"#;
        let a = dir.add_file("a.bt", main_text);
        let b = dir.add_file("b.bt", main_text);
        let other_text = r#"
begin {
  @hits[0] = 2;
}
"#;
        let other = dir.add_file("other.bt", other_text);
        DOCUMENTS_STATE.set(maps.clone(), text.to_string(), 1);
        DOCUMENTS_STATE.set(a.clone(), main_text.to_string(), 1);
        DOCUMENTS_STATE.set(b.clone(), main_text.to_string(), 1);
        DOCUMENTS_STATE.set(other.clone(), other_text.to_string(), 1);

        let refs = references(&maps, 1, 5, true);
        assert_eq!(refs.len(), 4);
        assert_eq!(refs.members().filter(|loc| loc["uri"] == maps).count(), 2);
        assert!(refs.members().any(|loc| loc["uri"] == maps && loc["range"]["start"]["line"] == 1));
        assert!(refs.members().any(|loc| loc["uri"] == a));
        assert!(refs.members().any(|loc| loc["uri"] == b));
        DOCUMENTS_STATE.close(&maps);
        DOCUMENTS_STATE.close(&a);
        DOCUMENTS_STATE.close(&b);
        DOCUMENTS_STATE.close(&other);
    }

    #[test]
    fn test_references_map_from_main_script() {
        let dir = TestDir::new();
        let text = r#"
import "maps.bt";
begin {
  print(@hits);
}
"#;
        let a = dir.add_file("a.bt", text);
        let b = dir.add_file("b.bt", text);
        let maps = dir.add_file(
            "maps.bt",
            r#"
begin {
  @hits = 1;
}
"#,
        );
        DOCUMENTS_STATE.set(a.clone(), text.to_string(), 1);
        DOCUMENTS_STATE.set(b.clone(), text.to_string(), 1);

        let refs = references(&a, 3, 9, true);
        assert_eq!(refs.len(), 2);
        assert_eq!(refs[0]["uri"], a);
        assert_eq!(refs[1]["uri"], maps);
        DOCUMENTS_STATE.close(&a);
        DOCUMENTS_STATE.close(&b);
    }

    #[test]
    fn test_references_imported_map_parameter() {
        let dir = TestDir::new();
        let text = r#"
macro save(@hits) {
  @hits[0] = 1;
}
"#;
        let helper = dir.add_file("helpers.bt", text);
        let root_text = r#"
import "helpers.bt";
begin {
  save(@hits);
  print(@hits);
}
"#;
        let root = dir.add_file("main.bt", root_text);
        DOCUMENTS_STATE.set(helper.clone(), text.to_string(), 1);
        DOCUMENTS_STATE.set(root.clone(), root_text.to_string(), 1);

        let refs = references(&helper, 2, 3, false);
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0]["uri"], helper);
        assert_eq!(refs[0]["range"]["start"]["line"], 2);
        DOCUMENTS_STATE.close(&helper);
        DOCUMENTS_STATE.close(&root);
    }

    #[test]
    fn test_references_imported_macro_overload() {
        let dir = TestDir::new();
        let text = r#"
import "helpers.bt";
macro foo($x) { $x }
begin {
  foo(@hits);
  foo($value);
}
"#;
        let root = dir.add_file("main.bt", text);
        let helper = dir.add_file(
            "helpers.bt",
            r#"
macro foo(@map) { @map[0] }
macro caller(@map) {
  /* é */ foo(@map)
}
"#,
        );
        DOCUMENTS_STATE.set(root.clone(), text.to_string(), 1);

        let refs = references(&root, 4, 3, true);
        assert_eq!(refs.len(), 3);
        assert_eq!(refs[0]["uri"], helper);
        assert_eq!(refs[0]["range"]["start"]["line"], 1);
        assert_eq!(refs[0]["range"]["start"]["character"], 6);
        assert_eq!(refs[1]["uri"], root);
        assert_eq!(refs[1]["range"]["start"]["line"], 4);
        assert_eq!(refs[2]["uri"], helper);
        assert_eq!(refs[2]["range"]["start"]["line"], 3);
        assert_eq!(refs[2]["range"]["start"]["character"], 10);
        assert_eq!(refs[2]["range"]["end"]["character"], 13);
        DOCUMENTS_STATE.close(&root);
    }

    #[test]
    fn test_references_macro_overload_from_shared_import() {
        let dir = TestDir::new();
        let text = r#"
macro foo(x) { x }
macro caller() { foo(1) }
"#;
        let helper = dir.add_file("helpers.bt", text);
        let a_text = r#"
import "helpers.bt";
macro foo($x) { $x }
begin {
  foo($value);
  foo(@hits);
}
"#;
        let a = dir.add_file("a.bt", a_text);
        let b_text = r#"
import "helpers.bt";
macro foo(@map) { @map[0] }
begin {
  foo($value);
  foo(@hits);
}
"#;
        let b = dir.add_file("b.bt", b_text);
        let other_text = r#"
macro foo(x) { x }
begin {
  foo(1);
}
"#;
        let other = dir.add_file("other.bt", other_text);
        DOCUMENTS_STATE.set(helper.clone(), text.to_string(), 1);
        DOCUMENTS_STATE.set(a.clone(), a_text.to_string(), 1);
        DOCUMENTS_STATE.set(b.clone(), b_text.to_string(), 1);
        DOCUMENTS_STATE.set(other.clone(), other_text.to_string(), 1);

        let refs = references(&helper, 1, 7, false);
        assert_eq!(refs.len(), 3);
        assert!(refs.members().any(|loc| loc["uri"] == a && loc["range"]["start"]["line"] == 5));
        assert!(refs.members().any(|loc| loc["uri"] == b && loc["range"]["start"]["line"] == 4));
        assert!(
            refs.members().any(|loc| loc["uri"] == helper && loc["range"]["start"]["line"] == 2)
        );
        DOCUMENTS_STATE.close(&helper);
        DOCUMENTS_STATE.close(&a);
        DOCUMENTS_STATE.close(&b);
        DOCUMENTS_STATE.close(&other);
    }

    #[test]
    fn test_references_bare_macro_from_imported_probe() {
        let dir = TestDir::new();
        let text = r#"
begin {
  print(foo);
}
"#;
        let helper = dir.add_file("helpers.bt", text);
        let root_text = r#"
import "helpers.bt";
macro foo() { 1 }
begin {
  print(foo());
}
"#;
        let root = dir.add_file("main.bt", root_text);
        DOCUMENTS_STATE.set(helper.clone(), text.to_string(), 1);
        DOCUMENTS_STATE.set(root.clone(), root_text.to_string(), 1);

        let refs = references(&helper, 2, 9, true);
        assert_eq!(refs.len(), 3);
        assert_eq!(refs[0]["uri"], root);
        assert_eq!(refs[0]["range"]["start"]["line"], 2);
        assert_eq!(refs[1]["uri"], root);
        assert_eq!(refs[1]["range"]["start"]["line"], 4);
        assert_eq!(refs[2]["uri"], helper);
        assert_eq!(refs[2]["range"]["start"]["line"], 2);
        DOCUMENTS_STATE.close(&helper);
        DOCUMENTS_STATE.close(&root);
    }

    #[test]
    fn test_references_macro_from_nested_import() {
        let dir = TestDir::new();
        let text = r#"
macro foo(@map) { @map[0] }
"#;
        let leaf = dir.add_file("leaf.bt", text);
        let mid_text = r#"
import "leaf.bt";
begin {
  foo($value);
}
"#;
        let mid = dir.add_file("mid.bt", mid_text);
        let root_text = r#"
import "mid.bt";
macro foo($x) { $x }
begin {
  foo(@hits);
}
"#;
        let root = dir.add_file("main.bt", root_text);
        DOCUMENTS_STATE.set(leaf.clone(), text.to_string(), 1);
        DOCUMENTS_STATE.set(mid.clone(), mid_text.to_string(), 1);
        DOCUMENTS_STATE.set(root.clone(), root_text.to_string(), 1);

        let refs = references(&leaf, 1, 7, false);
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0]["uri"], root);
        assert_eq!(refs[0]["range"]["start"]["line"], 4);
        DOCUMENTS_STATE.close(&leaf);
        DOCUMENTS_STATE.close(&mid);
        DOCUMENTS_STATE.close(&root);
    }

    #[test]
    fn test_references_after_import_removed() {
        let dir = TestDir::new();
        let text = r#"
begin {
  @hits = 1;
}
"#;
        let maps = dir.add_file("maps.bt", text);
        let root_text = r#"
import "maps.bt";
begin {
  print(@hits);
}
"#;
        let root = dir.add_file("main.bt", root_text);
        DOCUMENTS_STATE.set(maps.clone(), text.to_string(), 1);
        DOCUMENTS_STATE.set(root.clone(), root_text.to_string(), 1);

        let refs = references(&maps, 2, 3, true);
        assert_eq!(refs.len(), 2);

        let root_text = r#"
begin {
  @hits = 2;
}
"#;
        DOCUMENTS_STATE.set(root.clone(), root_text.to_string(), 2);
        let refs = references(&maps, 2, 3, true);
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0]["uri"], maps);
        DOCUMENTS_STATE.close(&maps);
        DOCUMENTS_STATE.close(&root);
    }

    #[test]
    fn test_imported_c_define_completion() {
        let dir = TestDir::new();
        let text = r#"
import "constants.bt";
begin {
  print(LI);
}
"#;
        let root = dir.add_file("main.bt", text);
        dir.add_file(
            "constants.bt",
            r#"
#define LIMIT 64
"#,
        );
        DOCUMENTS_STATE.set(root.clone(), text.to_string(), 1);

        let result = crate::completion::encode_completion(json::object! {
            "params": {
                "textDocument": { "uri": root.clone() },
                "position": { "line": 3, "character": 10 },
            }
        });
        let item =
            result["result"]["items"].members().find(|item| item["label"] == "LIMIT").unwrap();
        let docs = item["documentation"].as_str().unwrap();
        assert!(docs.contains("Definition at constants.bt:2"));
        assert!(docs.contains("#define LIMIT 64"));
        DOCUMENTS_STATE.close(&root);
    }

    #[test]
    fn test_hover_imported_c_define() {
        let dir = TestDir::new();
        let text = r#"
import "constants.bt";
begin {
  print(LIMIT);
}
"#;
        let root = dir.add_file("main.bt", text);
        dir.add_file(
            "constants.bt",
            r#"
#define LIMIT 64
"#,
        );
        DOCUMENTS_STATE.set(root.clone(), text.to_string(), 1);

        let result = crate::hover::encode_hover(json::object! {
            "params": {
                "textDocument": { "uri": root.clone() },
                "position": { "line": 3, "character": 9 },
            }
        });
        let hover = result["result"]["contents"].as_str().unwrap();
        assert!(hover.starts_with("LIMIT - C macro\n"));
        assert!(hover.contains("Definition at constants.bt:2"));
        assert!(hover.contains("#define LIMIT 64"));
        DOCUMENTS_STATE.close(&root);
    }

    #[test]
    fn test_goto_nested_imported_c_define() {
        let dir = TestDir::new();
        let text = r#"
import "helpers.bt";
begin {
  print(VALUE);
}
"#;
        let root = dir.add_file("main.bt", text);
        dir.add_file(
            "helpers.bt",
            r#"
import "constants.bt";
"#,
        );
        let constants = dir.add_file(
            "constants.bt",
            r#"
#define VALUE "é"
"#,
        );
        DOCUMENTS_STATE.set(root.clone(), text.to_string(), 1);

        let result = crate::encode_definition(json::object! {
            "params": {
                "textDocument": { "uri": root.clone() },
                "position": { "line": 3, "character": 9 },
            }
        });
        assert_eq!(result["result"]["uri"], constants);
        assert_eq!(result["result"]["range"]["start"]["line"], 1);
        assert_eq!(result["result"]["range"]["end"]["character"], 17);
        DOCUMENTS_STATE.close(&root);
    }

    #[test]
    fn test_references_imported_c_define() {
        let dir = TestDir::new();
        let text = r#"
import "constants.bt";
begin {
  print(LIMIT);
}
"#;
        let root = dir.add_file("main.bt", text);
        let constants = dir.add_file(
            "constants.bt",
            r#"
#define LIMIT 64
begin {
  /* é */ print(LIMIT);
}
"#,
        );
        DOCUMENTS_STATE.set(root.clone(), text.to_string(), 1);

        let refs = references(&root, 3, 9, true);
        assert_eq!(refs.len(), 3);
        assert_eq!(refs[0]["uri"], constants);
        assert_eq!(refs[0]["range"]["start"]["line"], 1);
        assert_eq!(refs[0]["range"]["start"]["character"], 8);
        assert_eq!(refs[0]["range"]["end"]["character"], 13);
        assert_eq!(refs[1]["uri"], root);
        assert_eq!(refs[2]["uri"], constants);
        assert_eq!(refs[2]["range"]["start"]["character"], 16);
        DOCUMENTS_STATE.close(&root);
    }

    #[test]
    fn test_references_from_imported_c_define_declaration() {
        let dir = TestDir::new();
        let text = r#"
#define LIMIT 64
"#;
        let constants = dir.add_file("constants.bt", text);
        let root_text = r#"
import "constants.bt";
begin {
  print(LIMIT);
}
"#;
        let root = dir.add_file("main.bt", root_text);
        DOCUMENTS_STATE.set(constants.clone(), text.to_string(), 1);
        DOCUMENTS_STATE.set(root.clone(), root_text.to_string(), 1);

        let refs = references(&constants, 1, 9, false);
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0]["uri"], root);
        assert_eq!(refs[0]["range"]["start"]["line"], 3);
        DOCUMENTS_STATE.close(&constants);
        DOCUMENTS_STATE.close(&root);
    }

    #[test]
    fn test_references_from_unopened_importing_script() {
        let dir = TestDir::new();
        let text = r#"
#define LIMIT 64
"#;
        let constants = dir.add_file("constants.bt", text);
        let root = dir.add_file(
            "main.bt",
            r#"
import "constants.bt";
begin {
  print(LIMIT);
}
"#,
        );
        let other = dir.add_file(
            "other.bt",
            r#"
#define LIMIT 32
begin {
  print(LIMIT);
}
"#,
        );
        DOCUMENTS_STATE.set(constants.clone(), text.to_string(), 1);
        DOCUMENTS_STATE.0.write().unwrap().workspace_dirs.push(dir.0.clone());

        let refs = references(&constants, 1, 9, false);

        DOCUMENTS_STATE.0.write().unwrap().workspace_dirs.retain(|path| path != &dir.0);
        DOCUMENTS_STATE.close(&constants);
        DOCUMENTS_STATE.close(&root);
        DOCUMENTS_STATE.close(&other);

        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0]["uri"], root);
        assert_eq!(refs[0]["range"]["start"]["line"], 3);
    }

    #[test]
    fn test_imported_c_define_completion_in_map_declaration() {
        let dir = TestDir::new();
        let text = r#"
import "constants.bt";
let @hits = hash(LI);
"#;
        let root = dir.add_file("main.bt", text);
        dir.add_file(
            "constants.bt",
            r#"
#define LIMIT 64
"#,
        );
        DOCUMENTS_STATE.set(root.clone(), text.to_string(), 1);

        let result = crate::completion::encode_completion(json::object! {
            "params": {
                "textDocument": { "uri": root.clone() },
                "position": { "line": 2, "character": 19 },
            }
        });
        let item =
            result["result"]["items"].members().find(|item| item["label"] == "LIMIT").unwrap();
        assert!(item["documentation"].as_str().unwrap().contains("#define LIMIT 64"));
        DOCUMENTS_STATE.close(&root);
    }

    #[test]
    fn test_hover_imported_c_define_in_sizeof() {
        let dir = TestDir::new();
        let text = r#"
import "constants.bt";
begin {
  print(sizeof(LIMIT));
}
"#;
        let root = dir.add_file("main.bt", text);
        dir.add_file(
            "constants.bt",
            r#"
#define LIMIT 64
"#,
        );
        DOCUMENTS_STATE.set(root.clone(), text.to_string(), 1);

        let result = crate::hover::encode_hover(json::object! {
            "params": {
                "textDocument": { "uri": root.clone() },
                "position": { "line": 3, "character": 16 },
            }
        });
        let hover = result["result"]["contents"].as_str().unwrap();
        assert!(hover.contains("#define LIMIT 64"));
        DOCUMENTS_STATE.close(&root);
    }
}
