use std::{
    ops::Range,
    sync::{LazyLock, Mutex},
};

use tree_sitter::{Parser, Query, QueryCursor, StreamingIterator};

use crate::{log_err, log_mod};

struct CParser {
    parser: Mutex<Parser>,
    find_c_defines: Query,
}

static C_PARSER: LazyLock<Option<CParser>> = LazyLock::new(|| {
    let language = tree_sitter_c::LANGUAGE.into();
    let mut parser = Parser::new();
    if let Err(error) = parser.set_language(&language) {
        log_err!("Failed to load the C grammar: {error}");
        return None;
    }
    let find_c_defines = match Query::new(&language, "(preproc_def) @definition") {
        Ok(query) => query,
        Err(error) => {
            log_err!("Failed to query C macro definitions: {error}");
            return None;
        }
    };

    Some(CParser { parser: Mutex::new(parser), find_c_defines })
});

pub struct Define<'s> {
    pub name: &'s str,
    pub range: Range<usize>,
    pub name_range: Range<usize>,
}

pub fn find_c_defines(source: &str) -> Vec<Define<'_>> {
    let Some(c) = C_PARSER.as_ref() else {
        return Vec::new();
    };
    // The C grammar expects a newline after a preprocessor directive.
    let mut c_source = source.to_owned();
    c_source.push('\n');

    let tree = c.parser.lock().unwrap().parse(&c_source, None);
    let Some(tree) = tree else {
        return Vec::new();
    };

    let mut cursor = QueryCursor::new();
    let mut matches = cursor.matches(&c.find_c_defines, tree.root_node(), c_source.as_bytes());
    let mut definitions = Vec::new();
    while let Some(matched) = matches.next() {
        let definition = matched.captures()[0].node;
        if let Some(name_node) = definition.child_by_field_name("name")
            && let Some(name) = source.get(name_node.byte_range())
        {
            let start = definition.start_byte();
            let end = definition.end_byte().min(source.len());
            let end = start + source[start..end].trim_end_matches(['\r', '\n']).len();
            definitions.push(Define {
                name,
                range: start..end,
                name_range: name_node.byte_range(),
            });
        }
    }
    definitions
}
