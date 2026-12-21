use std::{
    collections::HashMap,
    ffi::OsString,
    fmt::Write,
    fs,
    os::unix::ffi::{OsStrExt, OsStringExt},
    path::{Component, Path, PathBuf},
    sync::Arc,
};

use crate::{DOCUMENTS_STATE, DocumentsData, DocumentsState, TextDocument, parser};

#[derive(Clone, Copy)]
pub struct SourceNode<'t> {
    pub uri: &'t str,
    pub text: &'t str,
    pub node: tree_sitter::Node<'t>,
}

fn hex_digit(byte: u8) -> Option<u8> {
    (byte as char).to_digit(16).map(|digit| digit as u8)
}

fn uri_to_path(uri: &str) -> Option<PathBuf> {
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

pub fn find_macro_definition<'t>(
    src: &SourceNode<'t>,
    imports: &'t HashMap<String, Arc<TextDocument>>,
) -> Option<SourceNode<'t>> {
    let name = src.node.utf8_text(src.text.as_bytes()).ok()?;
    let mut defs = Vec::new();
    let mut srcs = Vec::new();
    for source in std::iter::once(*src).chain(imported_sources(imports)) {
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
    let def = parser::find_macro_use_definition(&entry, &src.node)?;
    srcs.into_iter().find(|source| source.node == def)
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
                    && !def.node.parent().is_some_and(|parent| parent.kind() == "map_declaration")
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
}
