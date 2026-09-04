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

use super::{CallTarget, Expr, FStringPart, FunctionIr, SourceFile, Stmt};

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
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        let func_node = match child.kind() {
            "function_definition" => Some(child),
            "decorated_definition" => {
                let mut c2 = child.walk();
                child
                    .named_children(&mut c2)
                    .find(|n| n.kind() == "function_definition")
            }
            _ => None,
        };
        if let Some(f) = func_node {
            functions.push(parse_function(f, src));
        }
    }

    Ok(SourceFile {
        path: PathBuf::from(path),
        functions,
    })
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
    }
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
        "true" | "false" | "none" | "integer" | "float" => Expr::Literal { line: ln },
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
        Expr::Literal { line: ln }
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
