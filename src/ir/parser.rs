//! `tree-sitter` + `tree-sitter-python` adapter (research.md #4): parses Python source into
//! this crate's IR (`super::{Stmt, Expr, FunctionIr}`), never exposing raw tree-sitter nodes
//! outside this module — everything downstream (engine, SARIF) operates on the IR only,
//! per constitution Principle I.
//!
//! Only the grammar shapes the Phase 1 corpus actually uses are modeled precisely
//! (assignments, calls, attribute access, binary `+`/`*`, f-strings, list/tuple literals,
//! `if`/`raise`/`return`, `with`). Anything else parses to `Stmt::Other`/`Expr::Other` rather
//! than failing the file — `tree-sitter` itself is error-tolerant (FR-008), and this adapter
//! preserves that: an unrecognized construct is skipped, not fatal.

use std::path::{Path, PathBuf};

use super::{CallTarget, DecoratorIr, Expr, FStringPart, FunctionIr, ImportIr, SourceFile, Stmt};

#[derive(Debug)]
pub struct ParseError {
    pub message: String,
}

pub fn parse_file(path: &Path, source: &str) -> Result<SourceFile, ParseError> {
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_python::LANGUAGE.into())
        .map_err(|e| ParseError {
            message: e.to_string(),
        })?;
    let tree = parser.parse(source, None).ok_or_else(|| ParseError {
        message: "tree-sitter returned no parse tree".to_string(),
    })?;
    let root = tree.root_node();
    if root.has_error() {
        // tree-sitter still produces a best-effort tree on a syntax error; Phase 1 treats a
        // file with any parse error as unparseable for FR-008's per-file isolation, rather
        // than risk analyzing a partially-garbled tree.
        return Err(ParseError {
            message: "syntax error".to_string(),
        });
    }

    let src = source.as_bytes();
    let mut functions = Vec::new();
    let mut imports = Vec::new();
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        match child.kind() {
            "function_definition" => functions.push(parse_function(child, src)),
            "decorated_definition" => {
                let mut c2 = child.walk();
                for n in child.named_children(&mut c2) {
                    if n.kind() == "function_definition" {
                        let mut function_ir = parse_function(n, src);
                        function_ir.decorators = parse_decorators(child, src);
                        functions.push(function_ir);
                    } else if n.kind() == "class_definition" && is_servicer_class(n, src) {
                        functions.extend(parse_servicer_methods(n, src));
                    }
                }
            }
            "class_definition" => {
                if is_servicer_class(child, src) {
                    functions.extend(parse_servicer_methods(child, src));
                }
            }
            "import_statement" => imports.extend(parse_import_statement(child, src)),
            "import_from_statement" => imports.extend(parse_import_from_statement(child, src)),
            _ => {}
        }
    }

    Ok(SourceFile {
        path: PathBuf::from(path),
        functions,
        imports,
    })
}

/// Names bound by every dotted-name segment as separate components, e.g. `pkg.utils` ->
/// `["pkg", "utils"]` (Phase 3, research.md #2) — walked structurally (identifier children)
/// rather than split on the node's raw text, matching this module's existing `flatten_attribute`
/// convention.
fn dotted_name_parts(node: tree_sitter::Node, src: &[u8]) -> Vec<String> {
    let mut c = node.walk();
    node.named_children(&mut c)
        .filter(|n| n.kind() == "identifier")
        .map(|n| text(n, src).to_string())
        .collect()
}

/// Parses a top-level `import module [as alias][, module2 [as alias2], ...]` statement into one
/// `ImportIr` per imported name — each binds the *module itself* (`original_name: None`), per
/// `contracts/naming-environment-resolution.md` rule 3.
fn parse_import_statement(node: tree_sitter::Node, src: &[u8]) -> Vec<ImportIr> {
    let import_line = line(node);
    let mut out = Vec::new();
    let mut c = node.walk();
    for child in node.named_children(&mut c) {
        match child.kind() {
            "dotted_name" => {
                let parts = dotted_name_parts(child, src);
                if let Some(local) = parts.last().cloned() {
                    out.push(ImportIr {
                        local_name: local,
                        module_path: parts,
                        relative_level: 0,
                        original_name: None,
                        is_wildcard: false,
                        line: import_line,
                    });
                }
            }
            "aliased_import" => {
                if let (Some(name_node), Some(alias_node)) = (
                    child.child_by_field_name("name"),
                    child.child_by_field_name("alias"),
                ) {
                    out.push(ImportIr {
                        local_name: text(alias_node, src).to_string(),
                        module_path: dotted_name_parts(name_node, src),
                        relative_level: 0,
                        original_name: None,
                        is_wildcard: false,
                        line: import_line,
                    });
                }
            }
            _ => {}
        }
    }
    out
}

/// Parses a top-level `from module import name [as alias][, ...]` statement, including leading-
/// dot relative forms and `from module import *`, into one `ImportIr` per imported name
/// (research.md #2; `contracts/naming-environment-resolution.md`).
fn parse_import_from_statement(node: tree_sitter::Node, src: &[u8]) -> Vec<ImportIr> {
    let import_line = line(node);
    let Some(module_name_node) = node.child_by_field_name("module_name") else {
        return Vec::new();
    };
    let (module_path, relative_level) = match module_name_node.kind() {
        "relative_import" => {
            let mut level = 0usize;
            let mut parts = Vec::new();
            let mut rc = module_name_node.walk();
            for rchild in module_name_node.named_children(&mut rc) {
                match rchild.kind() {
                    "import_prefix" => {
                        level = text(rchild, src).chars().filter(|c| *c == '.').count();
                    }
                    "dotted_name" => parts = dotted_name_parts(rchild, src),
                    _ => {}
                }
            }
            (parts, level)
        }
        // Absolute: `dotted_name` directly.
        _ => (dotted_name_parts(module_name_node, src), 0),
    };

    let mut out = Vec::new();
    let mut c = node.walk();
    for child in node.named_children(&mut c) {
        if child.id() == module_name_node.id() {
            continue;
        }
        match child.kind() {
            "wildcard_import" => out.push(ImportIr {
                local_name: String::new(),
                module_path: module_path.clone(),
                relative_level,
                original_name: None,
                is_wildcard: true,
                line: import_line,
            }),
            "dotted_name" => {
                if let Some(name) = dotted_name_parts(child, src).into_iter().next() {
                    out.push(ImportIr {
                        local_name: name.clone(),
                        module_path: module_path.clone(),
                        relative_level,
                        original_name: Some(name),
                        is_wildcard: false,
                        line: import_line,
                    });
                }
            }
            "aliased_import" => {
                if let (Some(name_node), Some(alias_node)) = (
                    child.child_by_field_name("name"),
                    child.child_by_field_name("alias"),
                ) && let Some(original) = dotted_name_parts(name_node, src).into_iter().next()
                {
                    out.push(ImportIr {
                        local_name: text(alias_node, src).to_string(),
                        module_path: module_path.clone(),
                        relative_level,
                        original_name: Some(original),
                        is_wildcard: false,
                        line: import_line,
                    });
                }
            }
            _ => {}
        }
    }
    out
}

fn text<'a>(node: tree_sitter::Node, src: &'a [u8]) -> &'a str {
    std::str::from_utf8(&src[node.start_byte()..node.end_byte()]).unwrap_or("")
}

fn line(node: tree_sitter::Node) -> usize {
    node.start_position().row + 1
}

fn parse_function(node: tree_sitter::Node, src: &[u8]) -> FunctionIr {
    let name = node
        .child_by_field_name("name")
        .map(|n| text(n, src).to_string())
        .unwrap_or_default();

    let mut parameters = Vec::new();
    if let Some(params) = node.child_by_field_name("parameters") {
        let mut c = params.walk();
        for p in params.named_children(&mut c) {
            match p.kind() {
                "identifier" => parameters.push(text(p, src).to_string()),
                "default_parameter" | "typed_parameter" | "typed_default_parameter" => {
                    if let Some(n) = p.child_by_field_name("name") {
                        parameters.push(text(n, src).to_string());
                    } else if let Some(n) = p.named_child(0)
                        && n.kind() == "identifier"
                    {
                        parameters.push(text(n, src).to_string());
                    }
                }
                _ => {}
            }
        }
    }

    let body = node
        .child_by_field_name("body")
        .map(|b| parse_block(b, src))
        .unwrap_or_default();

    FunctionIr {
        name,
        parameters,
        body,
        start_line: line(node),
        decorators: Vec::new(),
        is_servicer_method: false,
    }
}

/// Returns `true` if a class name ends with `Servicer` or inherits from a base class matching `*Servicer`
/// (e.g. `PaymentServicer`, `pb2_grpc.PaymentServiceServicer`).
fn is_servicer_class(node: tree_sitter::Node, src: &[u8]) -> bool {
    if let Some(name_node) = node.child_by_field_name("name") {
        let name = text(name_node, src);
        if name.ends_with("Servicer") {
            return true;
        }
    }
    if let Some(superclasses) = node.child_by_field_name("superclasses") {
        let mut c = superclasses.walk();
        for child in superclasses.named_children(&mut c) {
            let sc_text = text(child, src);
            if sc_text.ends_with("Servicer") {
                return true;
            }
        }
    }
    false
}

/// Parses methods defined inside a `*Servicer` class into `FunctionIr`s with `is_servicer_method: true`.
fn parse_servicer_methods(node: tree_sitter::Node, src: &[u8]) -> Vec<FunctionIr> {
    let mut methods = Vec::new();
    if let Some(body) = node.child_by_field_name("body") {
        let mut c = body.walk();
        for child in body.named_children(&mut c) {
            match child.kind() {
                "function_definition" => {
                    let mut f = parse_function(child, src);
                    f.is_servicer_method = true;
                    methods.push(f);
                }
                "decorated_definition" => {
                    let mut c2 = child.walk();
                    if let Some(fn_node) = child
                        .named_children(&mut c2)
                        .find(|n| n.kind() == "function_definition")
                    {
                        let mut f = parse_function(fn_node, src);
                        f.decorators = parse_decorators(child, src);
                        f.is_servicer_method = true;
                        methods.push(f);
                    }
                }
                _ => {}
            }
        }
    }
    methods
}

/// Flattens a decorator's own callee expression to a dotted name (Phase 5, research.md #3) — the
/// decorator analog of `parse_call_target`'s `attribute`/`identifier` handling, returning a plain
/// name rather than a `CallTarget` since a decorator is never itself a taint-tracked call.
fn decorator_name(node: tree_sitter::Node, src: &[u8]) -> String {
    match node.kind() {
        "identifier" => text(node, src).to_string(),
        "attribute" => flatten_attribute(node, src).unwrap_or_default(),
        _ => text(node, src).to_string(),
    }
}

/// The first positional argument's own literal text, when it's a plain (non-interpolated)
/// string — `None` for a keyword argument, an f-string, or any other expression shape (Phase 5,
/// research.md #3: only a plain string literal is a meaningful route path).
fn first_string_literal_arg(arglist: tree_sitter::Node, src: &[u8]) -> Option<String> {
    let mut c = arglist.walk();
    let first = arglist.named_children(&mut c).next()?;
    if first.kind() != "string" {
        return None;
    }
    let mut sc = first.walk();
    let mut parts = Vec::new();
    for child in first.named_children(&mut sc) {
        match child.kind() {
            "string_content" => parts.push(text(child, src).to_string()),
            "interpolation" => return None, // an f-string isn't a plain literal
            _ => {}
        }
    }
    Some(parts.concat())
}

/// Parses a `decorated_definition`'s own `decorator` children into `DecoratorIr` (Phase 5,
/// research.md #3) — narrow by design: only a decorator's flattened callee name and first plain
/// string-literal argument are captured, nothing else (no keyword arguments, no decorator
/// chaining semantics beyond "this function has these decorators").
fn parse_decorators(node: tree_sitter::Node, src: &[u8]) -> Vec<DecoratorIr> {
    let mut out = Vec::new();
    let mut c = node.walk();
    for child in node.named_children(&mut c) {
        if child.kind() != "decorator" {
            continue;
        }
        let Some(expr) = child.named_child(0) else {
            continue;
        };
        let (name, first_string_arg) = match expr.kind() {
            "call" => {
                let callee = expr
                    .child_by_field_name("function")
                    .map(|f| decorator_name(f, src))
                    .unwrap_or_default();
                let arg = expr
                    .child_by_field_name("arguments")
                    .and_then(|a| first_string_literal_arg(a, src));
                (callee, arg)
            }
            _ => (decorator_name(expr, src), None),
        };
        out.push(DecoratorIr {
            name,
            first_string_arg,
        });
    }
    out
}

fn parse_block(block: tree_sitter::Node, src: &[u8]) -> Vec<Stmt> {
    let mut out = Vec::new();
    let mut c = block.walk();
    for stmt_node in block.named_children(&mut c) {
        if stmt_node.kind() == "comment" {
            continue;
        }
        out.push(parse_stmt(stmt_node, src));
    }
    out
}

fn parse_stmt(node: tree_sitter::Node, src: &[u8]) -> Stmt {
    let ln = line(node);
    match node.kind() {
        "expression_statement" => {
            let Some(inner) = node.named_child(0) else {
                return Stmt::Other { line: ln };
            };
            if inner.kind() == "assignment" {
                let target = inner
                    .child_by_field_name("left")
                    .filter(|n| n.kind() == "identifier");
                let value = inner.child_by_field_name("right");
                match (target, value) {
                    (Some(t), Some(v)) => Stmt::Assign {
                        target: text(t, src).to_string(),
                        value: parse_expr(v, src),
                        line: ln,
                    },
                    _ => Stmt::Other { line: ln },
                }
            } else {
                Stmt::ExprStmt {
                    expr: parse_expr(inner, src),
                    line: ln,
                }
            }
        }
        "return_statement" => Stmt::Return {
            value: node.named_child(0).map(|v| parse_expr(v, src)),
            line: ln,
        },
        "raise_statement" => Stmt::Raise { line: ln },
        "if_statement" => {
            let cond_node = node.child_by_field_name("condition");
            let mut cond_identifiers = Vec::new();
            if let Some(c) = cond_node {
                collect_identifiers(c, src, &mut cond_identifiers);
            }
            let then_branch = node
                .child_by_field_name("consequence")
                .map(|b| parse_block(b, src))
                .unwrap_or_default();
            let else_branch = node
                .child_by_field_name("alternative")
                .filter(|a| a.kind() == "else_clause")
                .and_then(|a| a.child_by_field_name("body"))
                .map(|b| parse_block(b, src))
                .unwrap_or_default();
            Stmt::If {
                cond: cond_node
                    .map(|c| parse_expr(c, src))
                    .unwrap_or(Expr::Other { line: ln }),
                cond_identifiers,
                then_branch,
                else_branch,
                line: ln,
            }
        }
        "with_statement" => parse_with(node, src, ln),
        _ => Stmt::Other { line: ln },
    }
}

fn parse_with(node: tree_sitter::Node, src: &[u8], ln: usize) -> Stmt {
    let mut c = node.walk();
    let with_item = node
        .named_children(&mut c)
        .find(|n| n.kind() == "with_clause")
        .and_then(|clause| {
            let mut c2 = clause.walk();
            clause
                .named_children(&mut c2)
                .find(|n| n.kind() == "with_item")
        });

    let (context_expr, target) = match with_item.and_then(|wi| wi.named_child(0)) {
        Some(inner) if inner.kind() == "as_pattern" => {
            // `as_pattern`'s value (the call being bound) has no field name of its own —
            // only `alias` does; it's the first named child positionally.
            let value = inner.named_child(0).map(|v| parse_expr(v, src));
            let alias = inner
                .child_by_field_name("alias")
                .map(|a| text(a, src).to_string());
            (value.unwrap_or(Expr::Other { line: ln }), alias)
        }
        Some(inner) => (parse_expr(inner, src), None),
        None => (Expr::Other { line: ln }, None),
    };

    let body = node
        .child_by_field_name("body")
        .map(|b| parse_block(b, src))
        .unwrap_or_default();

    Stmt::With {
        context_expr,
        target,
        body,
        line: ln,
    }
}

fn parse_expr(node: tree_sitter::Node, src: &[u8]) -> Expr {
    let ln = line(node);
    match node.kind() {
        "identifier" => Expr::Name {
            name: text(node, src).to_string(),
            line: ln,
        },
        "call" => {
            let target = node
                .child_by_field_name("function")
                .map(|f| parse_call_target(f, src))
                .unwrap_or(CallTarget::Name(String::new()));
            let mut args = Vec::new();
            if let Some(arglist) = node.child_by_field_name("arguments") {
                let mut c = arglist.walk();
                for a in arglist.named_children(&mut c) {
                    if a.kind() == "keyword_argument" {
                        args.push(Expr::Other { line: line(a) });
                    } else {
                        args.push(parse_expr(a, src));
                    }
                }
            }
            Expr::Call {
                target,
                args,
                line: ln,
            }
        }
        "binary_operator" => {
            let left = node.child_by_field_name("left").map(|n| parse_expr(n, src));
            let right = node
                .child_by_field_name("right")
                .map(|n| parse_expr(n, src));
            let op = node
                .child_by_field_name("operator")
                .map(|n| text(n, src).to_string())
                .unwrap_or_default();
            match (left, right) {
                (Some(l), Some(r)) => Expr::BinOp {
                    left: Box::new(l),
                    op,
                    right: Box::new(r),
                    line: ln,
                },
                _ => Expr::Other { line: ln },
            }
        }
        "string" => parse_string(node, src, ln),
        "list" | "tuple" | "set" => {
            let mut c = node.walk();
            let elements = node
                .named_children(&mut c)
                .map(|e| parse_expr(e, src))
                .collect();
            Expr::Collection { elements, line: ln }
        }
        "true" | "false" | "none" | "integer" | "float" => Expr::Literal {
            line: ln,
            text: None,
        },
        _ => Expr::Other { line: ln },
    }
}

fn parse_call_target(node: tree_sitter::Node, src: &[u8]) -> CallTarget {
    match node.kind() {
        "identifier" => CallTarget::Name(text(node, src).to_string()),
        "attribute" => match flatten_attribute(node, src) {
            Some(dotted) => CallTarget::Dotted(dotted),
            None => {
                // The chain's base isn't a plain identifier (e.g. `urlopen(url).read()`,
                // where `.read()`'s object is itself a `call`) — keep the underlying
                // expression so the engine can still recurse into it.
                let object = node.child_by_field_name("object");
                let attr = node.child_by_field_name("attribute");
                match (object, attr) {
                    (Some(o), Some(a)) => CallTarget::MethodOnExpr {
                        object: Box::new(parse_expr(o, src)),
                        attr: text(a, src).to_string(),
                    },
                    _ => CallTarget::Name(String::new()),
                }
            }
        },
        _ => CallTarget::Name(String::new()),
    }
}

/// Flattens a (possibly nested) `attribute` node — e.g. `os.path.realpath` is
/// `attribute(attribute(os, path), realpath)` in the grammar — into `"os.path.realpath"`.
/// Returns `None` if the base of the chain isn't a plain identifier (Phase 1 doesn't need to
/// model e.g. `foo()[0].bar` as a sink/sanitizer target).
fn flatten_attribute(node: tree_sitter::Node, src: &[u8]) -> Option<String> {
    let object = node.child_by_field_name("object")?;
    let attr = node.child_by_field_name("attribute")?;
    let base = match object.kind() {
        "identifier" => text(object, src).to_string(),
        "attribute" => flatten_attribute(object, src)?,
        _ => return None,
    };
    Some(format!("{base}.{}", text(attr, src)))
}

fn parse_string(node: tree_sitter::Node, src: &[u8], ln: usize) -> Expr {
    let mut c = node.walk();
    let mut parts = Vec::new();
    let mut has_interpolation = false;
    for child in node.named_children(&mut c) {
        match child.kind() {
            "string_content" => parts.push(FStringPart::Literal(text(child, src).to_string())),
            "interpolation" => {
                has_interpolation = true;
                let inner = child
                    .child_by_field_name("expression")
                    .map(|e| parse_expr(e, src))
                    .unwrap_or(Expr::Other { line: ln });
                parts.push(FStringPart::Interpolation(inner));
            }
            _ => {}
        }
    }
    if has_interpolation {
        Expr::FString { parts, line: ln }
    } else {
        let text = parts
            .iter()
            .map(|p| match p {
                FStringPart::Literal(s) => s.as_str(),
                FStringPart::Interpolation(_) => "",
            })
            .collect::<String>();
        Expr::Literal {
            line: ln,
            text: Some(text),
        }
    }
}

/// Collects every `identifier` name referenced anywhere within `node` (used for `if`-guard
/// taint-clearing — see `engine::propagate`). Deliberately structure-agnostic: it doesn't
/// matter whether the condition is `a < b`, `a or b`, or `not a.startswith(b)`, only which
/// names it touches.
fn collect_identifiers(node: tree_sitter::Node, src: &[u8], out: &mut Vec<String>) {
    if node.kind() == "identifier" {
        out.push(text(node, src).to_string());
        return;
    }
    let mut c = node.walk();
    for child in node.named_children(&mut c) {
        collect_identifiers(child, src, out);
    }
}

#[cfg(test)]
mod import_tests {
    use super::*;

    fn imports(src: &str) -> Vec<ImportIr> {
        parse_file(Path::new("t.py"), src).expect("parses").imports
    }

    #[test]
    fn absolute_from_import() {
        let imps = imports("from x import y\n");
        assert_eq!(imps.len(), 1);
        assert_eq!(imps[0].local_name, "y");
        assert_eq!(imps[0].module_path, vec!["x".to_string()]);
        assert_eq!(imps[0].relative_level, 0);
        assert_eq!(imps[0].original_name, Some("y".to_string()));
        assert!(!imps[0].is_wildcard);
    }

    #[test]
    fn dotted_module_from_import() {
        let imps = imports("from pkg.utils import helper\n");
        assert_eq!(imps.len(), 1);
        assert_eq!(
            imps[0].module_path,
            vec!["pkg".to_string(), "utils".to_string()]
        );
        assert_eq!(imps[0].original_name, Some("helper".to_string()));
    }

    #[test]
    fn aliased_from_import() {
        let imps = imports("from x import y as z\n");
        assert_eq!(imps.len(), 1);
        assert_eq!(imps[0].local_name, "z");
        assert_eq!(imps[0].original_name, Some("y".to_string()));
    }

    #[test]
    fn module_level_import_with_alias() {
        let imps = imports("import x as y\n");
        assert_eq!(imps.len(), 1);
        assert_eq!(imps[0].local_name, "y");
        assert_eq!(imps[0].module_path, vec!["x".to_string()]);
        assert_eq!(imps[0].original_name, None);
        assert_eq!(imps[0].relative_level, 0);
    }

    #[test]
    fn plain_module_level_import() {
        let imps = imports("import utils\n");
        assert_eq!(imps.len(), 1);
        assert_eq!(imps[0].local_name, "utils");
        assert_eq!(imps[0].module_path, vec!["utils".to_string()]);
        assert_eq!(imps[0].original_name, None);
    }

    #[test]
    fn relative_import_single_dot() {
        let imps = imports("from . import x\n");
        assert_eq!(imps.len(), 1);
        assert_eq!(imps[0].relative_level, 1);
        assert!(imps[0].module_path.is_empty());
        assert_eq!(imps[0].original_name, Some("x".to_string()));
    }

    #[test]
    fn relative_import_double_dot_with_module() {
        let imps = imports("from ..pkg import x\n");
        assert_eq!(imps.len(), 1);
        assert_eq!(imps[0].relative_level, 2);
        assert_eq!(imps[0].module_path, vec!["pkg".to_string()]);
    }

    #[test]
    fn wildcard_import_is_marked_and_binds_no_name() {
        let imps = imports("from x import *\n");
        assert_eq!(imps.len(), 1);
        assert!(imps[0].is_wildcard);
        assert_eq!(imps[0].module_path, vec!["x".to_string()]);
    }

    #[test]
    fn function_definitions_are_unaffected_by_import_parsing() {
        let source =
            parse_file(Path::new("t.py"), "import os\n\ndef f(x):\n    pass\n").expect("parses");
        assert_eq!(source.functions.len(), 1);
        assert_eq!(source.imports.len(), 1);
    }
}

#[cfg(test)]
mod decorator_tests {
    use super::*;

    fn decorators_of(src: &str) -> Vec<DecoratorIr> {
        parse_file(Path::new("t.py"), src)
            .expect("parses")
            .functions
            .into_iter()
            .next()
            .expect("one function")
            .decorators
    }

    #[test]
    fn decorator_with_string_argument_captures_name_and_path() {
        let decs = decorators_of("@app.route(\"/users/<id>\")\ndef f(x):\n    pass\n");
        assert_eq!(decs.len(), 1);
        assert_eq!(decs[0].name, "app.route");
        assert_eq!(decs[0].first_string_arg, Some("/users/<id>".to_string()));
    }

    #[test]
    fn decorator_with_no_arguments_has_no_first_string_arg() {
        let decs = decorators_of("@login_required\ndef f(x):\n    pass\n");
        assert_eq!(decs.len(), 1);
        assert_eq!(decs[0].name, "login_required");
        assert_eq!(decs[0].first_string_arg, None);
    }

    #[test]
    fn decorator_with_non_string_first_argument_has_none() {
        let decs = decorators_of("@app.route(some_var)\ndef f(x):\n    pass\n");
        assert_eq!(decs.len(), 1);
        assert_eq!(decs[0].name, "app.route");
        assert_eq!(decs[0].first_string_arg, None);
    }

    #[test]
    fn decorator_with_fstring_first_argument_has_none() {
        let decs = decorators_of("@app.route(f\"/users/{id}\")\ndef f(x):\n    pass\n");
        assert_eq!(decs.len(), 1);
        assert_eq!(decs[0].first_string_arg, None);
    }

    #[test]
    fn function_with_no_decorators_has_an_empty_vec() {
        let decs = decorators_of("def f(x):\n    pass\n");
        assert_eq!(decs.len(), 0);
    }

    #[test]
    fn multiple_decorators_are_all_captured() {
        let decs = decorators_of("@login_required\n@app.route(\"/x\")\ndef f(x):\n    pass\n");
        assert_eq!(decs.len(), 2);
        assert_eq!(decs[0].name, "login_required");
        assert_eq!(decs[1].name, "app.route");
        assert_eq!(decs[1].first_string_arg, Some("/x".to_string()));
    }

    #[test]
    fn servicer_class_methods_are_extracted_with_flag() {
        let code = r#"
class PaymentServicer(pb2_grpc.PaymentServiceServicer):
    def ProcessPayment(self, request, context):
        x = request.data
        return x
"#;
        let file = parse_file(Path::new("server.py"), code).expect("should parse");
        assert_eq!(file.functions.len(), 1);
        let f = &file.functions[0];
        assert_eq!(f.name, "ProcessPayment");
        assert_eq!(f.parameters, vec!["self", "request", "context"]);
        assert!(f.is_servicer_method);
    }

    #[test]
    fn non_servicer_class_methods_are_ignored() {
        let code = r#"
class RegularClass:
    def some_method(self, x):
        pass
"#;
        let file = parse_file(Path::new("regular.py"), code).expect("should parse");
        assert_eq!(file.functions.len(), 0);
    }
}
