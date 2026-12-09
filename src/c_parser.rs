use std::ops::Range;

use tree_sitter::{Parser, Query, QueryCursor, StreamingIterator};

use crate::{log_err, log_mod};

pub fn find_defines(source: &str) -> Vec<(&str, Range<usize>)> {
    // The C grammar expects a newline after a preprocessor directive.
    let mut c_source = source.to_owned();
    c_source.push('\n');

    let language = tree_sitter_c::LANGUAGE.into();
    let mut parser = Parser::new();
    if let Err(error) = parser.set_language(&language) {
        log_err!("Failed to load the C grammar: {error}");
        return Vec::new();
    }
    let Some(tree) = parser.parse(&c_source, None) else {
        return Vec::new();
    };
    let query = match Query::new(&language, "[(preproc_def) (preproc_function_def)] @definition") {
        Ok(query) => query,
        Err(error) => {
            log_err!("Failed to query C macro definitions: {error}");
            return Vec::new();
        }
    };

    let mut cursor = QueryCursor::new();
    let mut matches = cursor.matches(&query, tree.root_node(), c_source.as_bytes());
    let mut definitions = Vec::new();
    while let Some(matched) = matches.next() {
        let definition = matched.captures()[0].node;
        if let Some(name) = definition.child_by_field_name("name")
            && let Some(name) = source.get(name.byte_range())
        {
            let start = definition.start_byte();
            let end = definition.end_byte().min(source.len());
            let end = start + source[start..end].trim_end_matches(['\r', '\n']).len();
            definitions.push((name, start..end));
        }
    }
    definitions
}
