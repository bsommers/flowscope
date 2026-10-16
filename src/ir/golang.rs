//! Go Semantic IR Parser (specs/022-multilanguage-backend-golang / Phase 11).
//!
//! Parses Go (.go) source code into Flowscope's unified semantic IR (`SourceFile`, `FunctionIr`, `Stmt`, `Expr`), supporting:
//! - Package declarations and import blocks (single and grouped `import ( ... )`).
//! - Function declarations (`func Name(...)`) and receiver methods (`func (r *Recv) Method(...)`).
//! - Short variable declarations (`:=`), var specs, assignments (`=`), calls, binary expressions (`+`), and format expressions (`fmt.Sprintf`).
//! - Web framework route detection for `net/http`, Gin, Chi, Fiber, and Echo.
//! - Inline comment suppressions (`// flowscope: ignore`, `// noqa`, `// nosec`).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use tree_sitter::{Node, Parser};

use crate::ir::parser::ParseError;
use crate::ir::{
    Binding, CallTarget, ClassFieldIr, ClassSchemaIr, Expr, FStringPart, FrameworkType,
    FunctionIr, ImportIr, InterfaceIr, RouteInfo, SourceFile, Stmt,
};

/// Parses a Go (.go) file into a `SourceFile` semantic IR representation.
pub fn parse_golang_file(path: &Path, source: &str) -> Result<SourceFile, ParseError> {
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_go::LANGUAGE.into())
        .map_err(|e| ParseError {
            message: format!("failed to initialize Go parser for {}: {e}", path.display()),
        })?;

    let tree = parser
        .parse(source.as_bytes(), None)
        .ok_or_else(|| ParseError {
            message: format!("tree-sitter failed to parse {}", path.display()),
        })?;

    let root = tree.root_node();
    if root.has_error() {
        return Err(ParseError {
            message: format!("syntax error in {}", path.display()),
        });
    }
    let src = source.as_bytes();
    let comment_suppressions = extract_go_comment_suppressions(source);

    let mut functions = Vec::new();
    let mut imports = Vec::new();
    let mut top_level_stmts = Vec::new();
    // Phase 23, Task 4 (design spec 3.4): Go's `type X interface { ... }` declarations have no
    // method bodies, so they never become `FunctionIr`s — collected separately and consulted by
    // `engine::naming::build_class_hierarchy_index` to decide implicit structural satisfaction
    // (a struct implements an interface iff it defines every one of its declared method names;
    // Go has no `implements` keyword, unlike Python's ABC bases or TS's `implements` clause,
    // both already carried on `FunctionIr::class_bases` instead).
    let mut interfaces = Vec::new();
    // Phase 23, Task 5 (design spec 3.5): each `type X struct { ... }` declaration's own field
    // schema — struct fields, unlike interface methods, need no dedicated `FunctionIr`-based
    // discovery (they have no bodies at all), so this is collected the same way `interfaces` is.
    let mut class_schemas = Vec::new();

    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        process_top_level_node(
            child,
            src,
            &mut functions,
            &mut imports,
            &mut top_level_stmts,
            &mut interfaces,
            &mut class_schemas,
        );
    }

    extract_inline_routes_and_closures(root, src, &mut functions);

    Ok(SourceFile {
        path: PathBuf::from(path),
        functions,
        imports,
        top_level_stmts,
        comment_suppressions,
        interfaces,
        class_schemas,
    })
}

fn text<'a>(node: Node<'a>, src: &'a [u8]) -> &'a str {
    node.utf8_text(src).unwrap_or("")
}

fn line(node: Node) -> usize {
    node.start_position().row + 1
}

fn extract_go_comment_suppressions(source: &str) -> HashMap<usize, Vec<String>> {
    let mut map = HashMap::new();
    for (idx, line_str) in source.lines().enumerate() {
        let line_num = idx + 1;
        let mut comment_opt = None;
        if let Some(pos) = line_str.find("//") {
            comment_opt = Some(line_str[pos + 2..].trim());
        } else if let Some(pos) = line_str.find("/*") {
            let rest = &line_str[pos + 2..];
            let content = if let Some(end_pos) = rest.find("*/") {
                &rest[..end_pos]
            } else {
                rest
            };
            comment_opt = Some(content.trim());
        }

        if let Some(comment) = comment_opt {
            let mut matched_rules = Vec::new();
            if comment.starts_with("flowscope: ignore") || comment.starts_with("flowscope:ignore") {
                let rest = comment
                    .trim_start_matches("flowscope: ignore")
                    .trim_start_matches("flowscope:ignore")
                    .trim();
                if rest.starts_with('[')
                    && let Some(end) = rest.find(']')
                {
                    let inside = &rest[1..end];
                    for item in inside.split(',') {
                        let trimmed = item.trim();
                        if !trimmed.is_empty() {
                            matched_rules.push(trimmed.to_string());
                        }
                    }
                } else {
                    matched_rules.push("*".to_string());
                }
            } else if comment.starts_with("noqa") {
                let rest = comment.trim_start_matches("noqa").trim();
                if rest.starts_with(':') {
                    let spec = rest.trim_start_matches(':').trim();
                    for item in spec.split(',') {
                        let trimmed = item.trim();
                        if !trimmed.is_empty() {
                            matched_rules.push(trimmed.to_string());
                        }
                    }
                } else if rest.is_empty() {
                    matched_rules.push("*".to_string());
                }
            } else if comment.starts_with("nosec") {
                let rest = comment.trim_start_matches("nosec").trim();
                if rest.starts_with(':') {
                    let spec = rest.trim_start_matches(':').trim();
                    for item in spec.split(',') {
                        let trimmed = item.trim();
                        if !trimmed.is_empty() {
                            matched_rules.push(trimmed.to_string());
                        }
                    }
                } else if rest.is_empty() {
                    matched_rules.push("*".to_string());
                }
            }

            if !matched_rules.is_empty() {
                map.insert(line_num, matched_rules);
            }
        }
    }
    map
}

#[allow(clippy::too_many_arguments)]
fn process_top_level_node(
    node: Node,
    src: &[u8],
    functions: &mut Vec<FunctionIr>,
    imports: &mut Vec<ImportIr>,
    top_level_stmts: &mut Vec<Stmt>,
    interfaces: &mut Vec<InterfaceIr>,
    class_schemas: &mut Vec<ClassSchemaIr>,
) {
    match node.kind() {
        "import_declaration" => {
            parse_go_imports(node, src, imports);
        }
        "function_declaration" => {
            let func_name = node
                .child_by_field_name("name")
                .map(|n| text(n, src).to_string())
                .unwrap_or_else(|| "anonymous".to_string());
            let func_ir = parse_go_function(node, src, func_name, None, Vec::new(), None, None);
            functions.push(func_ir);
        }
        "method_declaration" => {
            let func_name = node
                .child_by_field_name("name")
                .map(|n| text(n, src).to_string())
                .unwrap_or_else(|| "anonymous".to_string());
            let receiver_type = extract_receiver_type(node, src);
            let receiver_var = extract_receiver_var_name(node, src);
            let class_bases = if let Some(rcv) = &receiver_type {
                vec![rcv.clone()]
            } else {
                Vec::new()
            };
            // Phase 23, Task 4 (design spec 3.4): the struct's own name, so `resolve_class_method`
            // can find this method the same bare-unqualified-name way it already resolves a
            // Python method (Go methods keep their own unqualified name too — there's no
            // `"Struct.Method"` qualified form anywhere in Go's `FunctionIndex` keys). Distinct
            // from `class_bases` above (which, for Go, deliberately holds the receiver's own
            // type too — a pre-existing Task 2 convention this task doesn't change).
            let func_ir = parse_go_function(
                node,
                src,
                func_name,
                None,
                class_bases,
                receiver_type,
                receiver_var,
            );
            functions.push(func_ir);
        }
        "type_declaration" => {
            parse_go_type_declaration(node, src, interfaces, class_schemas);
        }
        "var_declaration" | "const_declaration" => {
            let mut c = node.walk();
            for spec in node.named_children(&mut c) {
                if spec.kind() == "var_spec" || spec.kind() == "const_spec" {
                    parse_go_var_spec(spec, src, top_level_stmts);
                }
            }
        }
        _ => {}
    }
}

fn extract_receiver_type(node: Node, src: &[u8]) -> Option<String> {
    let rcv_node = node.child_by_field_name("receiver")?;
    let mut c = rcv_node.walk();
    for param in rcv_node.named_children(&mut c) {
        if param.kind() == "parameter_declaration"
            && let Some(type_node) = param.child_by_field_name("type")
        {
            let raw_type = text(type_node, src).trim();
            let clean_type = raw_type.trim_start_matches('*').trim();
            if !clean_type.is_empty() {
                return Some(clean_type.to_string());
            }
        }
    }
    None
}

/// The receiver's own variable name (e.g. `w` in `func (w *T) M()`) — Phase 23, Task 4 (design
/// spec 3.4): Go has no fixed `self`/`this` keyword, so `engine::propagate::receiver_field_name`
/// needs each method's own actual receiver identifier to recognize `w.field` as a receiver-field
/// read/write, the same role `self`/`this` play for Python/JS.
fn extract_receiver_var_name(node: Node, src: &[u8]) -> Option<String> {
    let rcv_node = node.child_by_field_name("receiver")?;
    let mut c = rcv_node.walk();
    for param in rcv_node.named_children(&mut c) {
        if param.kind() == "parameter_declaration"
            && let Some(name_node) = param.child_by_field_name("name")
        {
            let name = text(name_node, src).trim();
            if !name.is_empty() {
                return Some(name.to_string());
            }
        }
    }
    None
}

/// Parses `type X interface { M1(...); M2(...) }` into an `InterfaceIr` (Phase 23, Task 4,
/// design spec 3.4), and `type X struct { F1 T1; F2 T2 }` into a `ClassSchemaIr` (Phase 23, Task
/// 5, design spec 3.5) — every other `type_spec` shape (type aliases, non-struct/interface named
/// types) is ignored. A struct's *methods* are still discovered generically from their own
/// receiver types (`class_name` on each `FunctionIr`), not from this declaration — only a
/// struct's own field schema needs to come from here, since fields have no bodies to parse a
/// `FunctionIr` from at all.
fn parse_go_type_declaration(
    node: Node,
    src: &[u8],
    interfaces: &mut Vec<InterfaceIr>,
    class_schemas: &mut Vec<ClassSchemaIr>,
) {
    let mut c = node.walk();
    for spec in node.named_children(&mut c) {
        if spec.kind() != "type_spec" {
            continue;
        }
        let Some(name_node) = spec.child_by_field_name("name") else {
            continue;
        };
        let Some(type_node) = spec.child_by_field_name("type") else {
            continue;
        };
        if type_node.kind() == "struct_type" {
            let mut fields = Vec::new();
            let mut sc = type_node.walk();
            for member in type_node.named_children(&mut sc) {
                if member.kind() != "field_declaration_list" {
                    continue;
                }
                let mut fc = member.walk();
                for fd in member.named_children(&mut fc) {
                    if fd.kind() != "field_declaration" {
                        continue;
                    }
                    let Some(ty_node) = fd.child_by_field_name("type") else {
                        continue;
                    };
                    let ty_text = text(ty_node, src).trim().trim_start_matches('*').to_string();
                    let mut nc = fd.walk();
                    for name_n in fd.children_by_field_name("name", &mut nc) {
                        fields.push(ClassFieldIr {
                            name: text(name_n, src).to_string(),
                            type_name: Some(ty_text.clone()),
                        });
                    }
                }
            }
            if !fields.is_empty() {
                class_schemas.push(ClassSchemaIr {
                    class_name: text(name_node, src).to_string(),
                    fields,
                });
            }
            continue;
        }
        if type_node.kind() != "interface_type" {
            continue;
        }
        let mut methods = Vec::new();
        let mut ic = type_node.walk();
        for member in type_node.named_children(&mut ic) {
            if member.kind() == "method_elem"
                && let Some(mname) = member.child_by_field_name("name")
            {
                methods.push(text(mname, src).to_string());
            }
        }
        interfaces.push(InterfaceIr {
            name: text(name_node, src).to_string(),
            methods,
        });
    }
}

fn parse_go_imports(node: Node, src: &[u8], imports: &mut Vec<ImportIr>) {
    let ln = line(node);
    let mut c = node.walk();
    for child in node.named_children(&mut c) {
        if child.kind() == "import_spec" {
            parse_single_import_spec(child, src, ln, imports);
        } else if child.kind() == "import_spec_list" {
            let mut c2 = child.walk();
            for spec in child.named_children(&mut c2) {
                if spec.kind() == "import_spec" {
                    parse_single_import_spec(spec, src, line(spec), imports);
                }
            }
        }
    }
}

fn parse_single_import_spec(node: Node, src: &[u8], ln: usize, imports: &mut Vec<ImportIr>) {
    let path_node = node.child_by_field_name("path");
    let raw_path = path_node.map(|p| text(p, src)).unwrap_or("");
    let clean_path = raw_path.trim_matches(|c| c == '"' || c == '`');
    if clean_path.is_empty() {
        return;
    }

    let parts: Vec<String> = clean_path
        .split('/')
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty())
        .collect();

    let default_name = parts.last().cloned().unwrap_or_default();
    let alias_node = node.child_by_field_name("name");
    let alias = alias_node.map(|a| text(a, src).trim());

    let (local_name, is_wildcard) = match alias {
        Some(".") => (default_name.clone(), true),
        Some("_") => (format!("_{default_name}"), false),
        Some(a) if !a.is_empty() => (a.to_string(), false),
        _ => (default_name.clone(), false),
    };

    imports.push(ImportIr {
        local_name,
        module_path: parts,
        relative_level: 0,
        original_name: Some(default_name),
        is_wildcard,
        line: ln,
    });
}

#[allow(clippy::too_many_arguments)]
fn parse_go_function(
    func_node: Node,
    src: &[u8],
    func_name: String,
    mut route_info: Option<RouteInfo>,
    class_bases: Vec<String>,
    class_name: Option<String>,
    receiver_var: Option<String>,
) -> FunctionIr {
    let start_line = line(func_node);
    let mut parameters = Vec::new();
    // Phase 23, Task 4 (design spec 3.4): positionally parallel to `parameters`, mirroring
    // `ir::parser`'s own Python convention — a Go `parameter_declaration` can name several
    // parameters under one shared type (`a, b string`), so the type is read once per
    // `parameter_declaration` and applied to every identifier it declares. Stripped of a leading
    // `*` (`*Writer` -> `"Writer"`), matching `extract_receiver_type`'s own convention, so a
    // pointer-typed interface/struct parameter still matches `ClassHierarchyIndex`/`class_name`'s
    // bare-name keys.
    let mut param_types: Vec<Option<String>> = Vec::new();

    if let Some(params_node) = func_node.child_by_field_name("parameters") {
        let mut c = params_node.walk();
        for p in params_node.named_children(&mut c) {
            if p.kind() == "parameter_declaration" {
                let ty = p.child_by_field_name("type").map(|t| {
                    text(t, src).trim().trim_start_matches('*').trim().to_string()
                });
                let mut c2 = p.walk();
                for child in p.named_children(&mut c2) {
                    if child.kind() == "identifier" {
                        parameters.push(text(child, src).to_string());
                        param_types.push(ty.clone());
                    }
                }
            }
        }
    }

    // Infer framework from parameters if route_info is not already populated
    if route_info.is_none()
        && let Some(params_node) = func_node.child_by_field_name("parameters")
    {
        let param_text = text(params_node, src);
        if param_text.contains("gin.Context") || param_text.contains("*gin.Context") {
            route_info = Some(RouteInfo {
                framework: FrameworkType::GoGin,
                path: String::new(),
                methods: vec!["ALL".to_string()],
                dependencies: Vec::new(),
            });
        } else if param_text.contains("fiber.Ctx") || param_text.contains("*fiber.Ctx") {
            route_info = Some(RouteInfo {
                framework: FrameworkType::GoFiber,
                path: String::new(),
                methods: vec!["ALL".to_string()],
                dependencies: Vec::new(),
            });
        } else if param_text.contains("echo.Context") {
            route_info = Some(RouteInfo {
                framework: FrameworkType::GoEcho,
                path: String::new(),
                methods: vec!["ALL".to_string()],
                dependencies: Vec::new(),
            });
        } else if param_text.contains("http.ResponseWriter") && param_text.contains("*http.Request")
        {
            route_info = Some(RouteInfo {
                framework: FrameworkType::GoNetHttp,
                path: String::new(),
                methods: vec!["ALL".to_string()],
                dependencies: Vec::new(),
            });
        }
    }

    let mut body = Vec::new();
    if let Some(b) = func_node.child_by_field_name("body") {
        parse_go_stmt(b, src, &mut body);
    }

    FunctionIr {
        name: func_name,
        parameters,
        param_types,
        body,
        start_line,
        decorators: Vec::new(),
        is_servicer_method: false,
        class_bases,
        route_info,
        class_name,
        receiver_var,
    }
}

fn parse_go_var_spec(spec: Node, src: &[u8], out: &mut Vec<Stmt>) {
    let ln = line(spec);
    let mut names = Vec::new();
    let mut values = Vec::new();

    let mut c = spec.walk();
    for child in spec.named_children(&mut c) {
        if child.kind() == "identifier" {
            names.push(text(child, src).to_string());
        } else if child.kind() == "expression_list" {
            let mut c2 = child.walk();
            for expr_node in child.named_children(&mut c2) {
                values.push(parse_go_expr(expr_node, src));
            }
        }
    }

    if let Some(val_node) = spec.child_by_field_name("value") {
        if val_node.kind() == "expression_list" {
            // Already handled above
        } else {
            values.push(parse_go_expr(val_node, src));
        }
    }

    for (i, name) in names.into_iter().enumerate() {
        let val = values.get(i).cloned().unwrap_or(Expr::Other { line: ln });
        out.push(Stmt::Assign {
            target: name,
            value: val,
            line: ln,
        });
    }
}

fn parse_go_stmt(node: Node, src: &[u8], out: &mut Vec<Stmt>) {
    let ln = line(node);
    match node.kind() {
        "statement_list" | "block" => {
            let mut c = node.walk();
            for s in node.named_children(&mut c) {
                parse_go_stmt(s, src, out);
            }
        }
        "short_var_declaration" => {
            let left_node = node.child_by_field_name("left");
            let right_node = node.child_by_field_name("right");
            let mut left_names = Vec::new();
            if let Some(lnode) = left_node {
                let mut c = lnode.walk();
                for child in lnode.named_children(&mut c) {
                    if child.kind() == "identifier" {
                        left_names.push(text(child, src).to_string());
                    }
                }
            }

            let mut right_exprs = Vec::new();
            if let Some(rnode) = right_node {
                let mut c = rnode.walk();
                for child in rnode.named_children(&mut c) {
                    right_exprs.push(parse_go_expr(child, src));
                }
            }

            if right_exprs.len() == 1 && left_names.len() > 1 {
                for name in left_names {
                    out.push(Stmt::Assign {
                        target: name,
                        value: right_exprs[0].clone(),
                        line: ln,
                    });
                }
            } else {
                for (i, name) in left_names.into_iter().enumerate() {
                    let val = right_exprs
                        .get(i)
                        .cloned()
                        .unwrap_or(Expr::Other { line: ln });
                    out.push(Stmt::Assign {
                        target: name,
                        value: val,
                        line: ln,
                    });
                }
            }
        }
        "assignment_statement" => {
            let left_node = node.child_by_field_name("left");
            let right_node = node.child_by_field_name("right");
            let mut left_names = Vec::new();
            if let Some(lnode) = left_node {
                let mut c = lnode.walk();
                for child in lnode.named_children(&mut c) {
                    left_names.push(text(child, src).to_string());
                }
            }

            let mut right_exprs = Vec::new();
            if let Some(rnode) = right_node {
                let mut c = rnode.walk();
                for child in rnode.named_children(&mut c) {
                    right_exprs.push(parse_go_expr(child, src));
                }
            }

            if right_exprs.len() == 1 && left_names.len() > 1 {
                for name in left_names {
                    out.push(Stmt::Assign {
                        target: name,
                        value: right_exprs[0].clone(),
                        line: ln,
                    });
                }
            } else {
                for (i, name) in left_names.into_iter().enumerate() {
                    let val = right_exprs
                        .get(i)
                        .cloned()
                        .unwrap_or(Expr::Other { line: ln });
                    out.push(Stmt::Assign {
                        target: name,
                        value: val,
                        line: ln,
                    });
                }
            }
        }
        "var_declaration" | "const_declaration" => {
            let mut c = node.walk();
            for spec in node.named_children(&mut c) {
                if spec.kind() == "var_spec" || spec.kind() == "const_spec" {
                    parse_go_var_spec(spec, src, out);
                }
            }
        }
        "inc_statement" | "dec_statement" => {
            if let Some(operand) = node.named_child(0) {
                let name = text(operand, src).to_string();
                let op = if node.kind() == "inc_statement" {
                    "+"
                } else {
                    "-"
                };
                out.push(Stmt::Assign {
                    target: name.clone(),
                    value: Expr::BinOp {
                        left: Box::new(Expr::Name { name, line: ln }),
                        op: op.to_string(),
                        right: Box::new(Expr::Literal {
                            line: ln,
                            text: None,
                        }),
                        line: ln,
                    },
                    line: ln,
                });
            }
        }
        "expression_statement" => {
            if let Some(inner) = node.named_child(0) {
                out.push(Stmt::ExprStmt {
                    expr: parse_go_expr(inner, src),
                    line: ln,
                });
            }
        }
        "return_statement" => {
            let mut return_expr = None;
            let mut c = node.walk();
            for child in node.named_children(&mut c) {
                if child.kind() == "expression_list" {
                    if let Some(first) = child.named_child(0) {
                        return_expr = Some(parse_go_expr(first, src));
                        break;
                    }
                } else {
                    return_expr = Some(parse_go_expr(child, src));
                    break;
                }
            }
            out.push(Stmt::Return {
                value: return_expr,
                line: ln,
            });
        }
        "if_statement" => {
            if let Some(init) = node.child_by_field_name("initializer") {
                parse_go_stmt(init, src, out);
            }

            let cond_node = node.child_by_field_name("condition");
            let cond_expr = cond_node
                .map(|c| parse_go_expr(c, src))
                .unwrap_or(Expr::Other { line: ln });
            let mut cond_identifiers = Vec::new();
            if let Some(cn) = cond_node {
                collect_go_identifiers(cn, src, &mut cond_identifiers);
            }

            let mut then_branch = Vec::new();
            if let Some(consequence) = node.child_by_field_name("consequence") {
                parse_go_stmt(consequence, src, &mut then_branch);
            }

            let mut else_branch = Vec::new();
            if let Some(alternative) = node.child_by_field_name("alternative") {
                parse_go_stmt(alternative, src, &mut else_branch);
            }

            out.push(Stmt::If {
                cond: cond_expr,
                cond_identifiers,
                then_branch,
                else_branch,
                line: ln,
            });
        }
        "for_statement" => {
            // A `for <range_clause> { ... }` loop (Go's element-iteration idiom — the
            // counterpart to Python comprehensions / JS `.map()`/`.forEach()` per design spec
            // 3.1) lowers to the same generic `Stmt::ForEach` IR those frontends use, so
            // `engine::propagate` needs no Go-specific handling. A plain condition/`for_clause`
            // loop (no element binding) keeps the pre-existing behavior below: splice its body
            // statements directly into the enclosing block.
            let mut rc_cursor = node.walk();
            let range_clause = node
                .named_children(&mut rc_cursor)
                .find(|c| c.kind() == "range_clause");

            if let Some(rc) = range_clause {
                let iterable = rc
                    .child_by_field_name("right")
                    .map(|r| parse_go_expr(r, src))
                    .unwrap_or(Expr::Other { line: ln });
                let names: Vec<String> = rc
                    .child_by_field_name("left")
                    .map(|l| {
                        let mut c = l.walk();
                        l.named_children(&mut c)
                            .map(|n| text(n, src).to_string())
                            .filter(|s| s != "_")
                            .collect()
                    })
                    .unwrap_or_default();

                let mut body = Vec::new();
                if let Some(b) = node.child_by_field_name("body") {
                    let mut c = b.walk();
                    for s in b.named_children(&mut c) {
                        parse_go_stmt(s, src, &mut body);
                    }
                }

                match names.len() {
                    0 => out.extend(body),
                    1 => out.push(Stmt::ForEach {
                        iterable,
                        binding: Binding::Name(names.into_iter().next().unwrap()),
                        body,
                        line: ln,
                    }),
                    _ => out.push(Stmt::ForEach {
                        iterable,
                        binding: Binding::Tuple(names.into_iter().map(Binding::Name).collect()),
                        body,
                        line: ln,
                    }),
                }
            } else if let Some(b) = node.child_by_field_name("body") {
                let mut c = b.walk();
                for s in b.named_children(&mut c) {
                    parse_go_stmt(s, src, out);
                }
            }
        }
        "defer_statement" | "go_statement" => {
            if let Some(call) = node.named_child(0) {
                out.push(Stmt::ExprStmt {
                    expr: parse_go_expr(call, src),
                    line: ln,
                });
            }
        }
        "send_statement" => {
            let ch_opt = node.child_by_field_name("channel").map(|c| text(c, src).to_string());
            let val_opt = node.child_by_field_name("value").map(|v| parse_go_expr(v, src));
            if let (Some(target), Some(value)) = (ch_opt, val_opt) {
                out.push(Stmt::Assign {
                    target,
                    value,
                    line: ln,
                });
            }
        }
        _ => {
            out.push(Stmt::Other { line: ln });
        }
    }
}

fn collect_go_identifiers(node: Node, src: &[u8], out: &mut Vec<String>) {
    if node.kind() == "identifier" || node.kind() == "field_identifier" {
        out.push(text(node, src).to_string());
    } else {
        let mut c = node.walk();
        for child in node.named_children(&mut c) {
            collect_go_identifiers(child, src, out);
        }
    }
}

pub fn parse_go_expr(node: Node, src: &[u8]) -> Expr {
    let ln = line(node);
    match node.kind() {
        "identifier" | "field_identifier" | "package_identifier" => Expr::Name {
            name: text(node, src).to_string(),
            line: ln,
        },
        "selector_expression" => {
            let full_dotted = flatten_go_selector_expression(node, src);
            if let Some(dotted) = full_dotted {
                Expr::Name {
                    name: dotted,
                    line: ln,
                }
            } else {
                let op = node
                    .child_by_field_name("operand")
                    .map(|o| parse_go_expr(o, src))
                    .unwrap_or(Expr::Other { line: ln });
                let field = node
                    .child_by_field_name("field")
                    .map(|f| parse_go_expr(f, src))
                    .unwrap_or(Expr::Other { line: ln });
                Expr::Subscript {
                    value: Box::new(op),
                    subscript: Box::new(field),
                    line: ln,
                }
            }
        }
        "index_expression" => {
            let op = node
                .child_by_field_name("operand")
                .map(|o| parse_go_expr(o, src))
                .unwrap_or(Expr::Other { line: ln });
            let index = node
                .child_by_field_name("index")
                .map(|i| parse_go_expr(i, src))
                .unwrap_or(Expr::Other { line: ln });
            Expr::Subscript {
                value: Box::new(op),
                subscript: Box::new(index),
                line: ln,
            }
        }
        "slice_expression" => {
            let op = node
                .child_by_field_name("operand")
                .map(|o| parse_go_expr(o, src))
                .unwrap_or(Expr::Other { line: ln });
            let start = node
                .child_by_field_name("start")
                .map(|s| parse_go_expr(s, src))
                .unwrap_or(Expr::Other { line: ln });
            Expr::Subscript {
                value: Box::new(op),
                subscript: Box::new(start),
                line: ln,
            }
        }
        "call_expression" => {
            let callee_node = node.child_by_field_name("function");
            let callee_text = callee_node.map(|c| text(c, src)).unwrap_or("");

            // Unpack byte/string type conversions e.g. `[]byte(s)` or `string(b)`
            if (callee_text == "[]byte" || callee_text == "string")
                && let Some(args_node) = node.child_by_field_name("arguments")
                && let Some(first_arg) = args_node.named_child(0)
            {
                return parse_go_expr(first_arg, src);
            }

            // Convert `fmt.Sprintf(format, arg1, arg2)` to `Expr::FString`
            if (callee_text == "fmt.Sprintf" || callee_text == "Sprintf")
                && let Some(args_node) = node.child_by_field_name("arguments")
            {
                let mut parts = Vec::new();
                let mut c = args_node.walk();
                let named_args: Vec<_> = args_node.named_children(&mut c).collect();
                if let Some(fmt_str) = named_args.first() {
                    let fmt_text = text(*fmt_str, src).trim_matches(|ch| ch == '"' || ch == '`');
                    parts.push(FStringPart::Literal(fmt_text.to_string()));
                }
                for arg in named_args.iter().skip(1) {
                    parts.push(FStringPart::Interpolation(parse_go_expr(*arg, src)));
                }
                return Expr::FString { parts, line: ln };
            }

            let target = match callee_node {
                Some(c) => parse_go_call_target(c, src),
                None => CallTarget::Name(String::new()),
            };

            let mut args = Vec::new();
            if let Some(arglist) = node.child_by_field_name("arguments") {
                let mut c = arglist.walk();
                for a in arglist.named_children(&mut c) {
                    args.push(parse_go_expr(a, src));
                }
            }

            Expr::Call {
                target,
                args,
                keyword_args: Vec::new(),
                line: ln,
            }
        }
        "binary_expression" => {
            let left = node
                .child_by_field_name("left")
                .map(|n| parse_go_expr(n, src));
            let right = node
                .child_by_field_name("right")
                .map(|n| parse_go_expr(n, src));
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
        "unary_expression" => {
            if let Some(operand) = node.child_by_field_name("operand") {
                parse_go_expr(operand, src)
            } else {
                Expr::Other { line: ln }
            }
        }
        "type_conversion_expression" => {
            if let Some(operand) = node.child_by_field_name("operand") {
                parse_go_expr(operand, src)
            } else {
                Expr::Other { line: ln }
            }
        }
        "interpreted_string_literal" | "raw_string_literal" => {
            let raw = text(node, src);
            let cleaned = raw.trim_matches(|c| c == '"' || c == '`');
            Expr::Literal {
                line: ln,
                text: Some(cleaned.to_string()),
            }
        }
        "int_literal" | "float_literal" | "rune_literal" | "true" | "false" | "nil" => {
            Expr::Literal {
                line: ln,
                text: None,
            }
        }
        "composite_literal" => {
            let mut elements = Vec::new();
            if let Some(body) = node.child_by_field_name("body") {
                let mut c = body.walk();
                for child in body.named_children(&mut c) {
                    elements.push(parse_go_expr(child, src));
                }
            }
            Expr::Collection { elements, line: ln }
        }
        _ => Expr::Other { line: ln },
    }
}

fn flatten_go_selector_expression(node: Node, src: &[u8]) -> Option<String> {
    let mut parts = Vec::new();
    let mut curr = node;
    loop {
        if curr.kind() == "selector_expression" {
            let field = curr.child_by_field_name("field")?;
            parts.push(text(field, src));
            curr = curr.child_by_field_name("operand")?;
        } else if curr.kind() == "identifier"
            || curr.kind() == "field_identifier"
            || curr.kind() == "package_identifier"
        {
            parts.push(text(curr, src));
            break;
        } else {
            return None;
        }
    }
    parts.reverse();
    Some(parts.join("."))
}

fn parse_go_call_target(node: Node, src: &[u8]) -> CallTarget {
    if node.kind() == "identifier" {
        CallTarget::Name(text(node, src).to_string())
    } else if node.kind() == "selector_expression" {
        if let Some(dotted) = flatten_go_selector_expression(node, src) {
            CallTarget::Dotted(dotted)
        } else {
            let op = node
                .child_by_field_name("operand")
                .map(|o| parse_go_expr(o, src))
                .unwrap_or(Expr::Other { line: line(node) });
            let field = node
                .child_by_field_name("field")
                .map(|f| text(f, src).to_string())
                .unwrap_or_default();
            CallTarget::MethodOnExpr {
                object: Box::new(op),
                attr: field,
            }
        }
    } else {
        let op = parse_go_expr(node, src);
        CallTarget::MethodOnExpr {
            object: Box::new(op),
            attr: String::new(),
        }
    }
}

fn extract_inline_routes_and_closures(node: Node, src: &[u8], functions: &mut Vec<FunctionIr>) {
    if node.kind() == "call_expression"
        && let Some(route_fn) = try_extract_route_call(node, src)
    {
        functions.push(route_fn);
    }
    let mut c = node.walk();
    for child in node.named_children(&mut c) {
        extract_inline_routes_and_closures(child, src, functions);
    }
}

fn try_extract_route_call(call_node: Node, src: &[u8]) -> Option<FunctionIr> {
    let callee = call_node.child_by_field_name("function")?;
    let callee_text = text(callee, src);

    let (framework_guess, method) = if callee_text.ends_with(".HandleFunc")
        || callee_text.ends_with(".Handle")
        || callee_text == "http.HandleFunc"
        || callee_text == "http.Handle"
    {
        (FrameworkType::GoNetHttp, "ALL".to_string())
    } else if callee_text.ends_with(".GET") || callee_text.ends_with(".Get") {
        (FrameworkType::GoNetHttp, "GET".to_string())
    } else if callee_text.ends_with(".POST") || callee_text.ends_with(".Post") {
        (FrameworkType::GoNetHttp, "POST".to_string())
    } else if callee_text.ends_with(".PUT") || callee_text.ends_with(".Put") {
        (FrameworkType::GoNetHttp, "PUT".to_string())
    } else if callee_text.ends_with(".DELETE") || callee_text.ends_with(".Delete") {
        (FrameworkType::GoNetHttp, "DELETE".to_string())
    } else if callee_text.ends_with(".PATCH") || callee_text.ends_with(".Patch") {
        (FrameworkType::GoNetHttp, "PATCH".to_string())
    } else {
        return None;
    };

    let args_node = call_node.child_by_field_name("arguments")?;
    let mut path_str = String::new();
    let mut func_literal_node = None;

    let mut c = args_node.walk();
    for arg in args_node.named_children(&mut c) {
        if arg.kind() == "interpreted_string_literal" || arg.kind() == "raw_string_literal" {
            path_str = text(arg, src)
                .trim_matches(|ch| ch == '"' || ch == '`')
                .to_string();
        } else if arg.kind() == "func_literal" {
            func_literal_node = Some(arg);
        }
    }

    let func_lit = func_literal_node?;
    let path_suffix = if path_str.is_empty() {
        "handler".to_string()
    } else {
        path_str.trim_start_matches('/').replace('/', "_")
    };
    let synthesized_name = format!("go_route_{}_{}", method.to_lowercase(), path_suffix);

    let mut fw = framework_guess;
    if let Some(params_node) = func_lit.child_by_field_name("parameters") {
        let param_text = text(params_node, src);
        if param_text.contains("gin.Context") || param_text.contains("*gin.Context") {
            fw = FrameworkType::GoGin;
        } else if param_text.contains("fiber.Ctx") || param_text.contains("*fiber.Ctx") {
            fw = FrameworkType::GoFiber;
        } else if param_text.contains("echo.Context") {
            fw = FrameworkType::GoEcho;
        } else if param_text.contains("http.ResponseWriter") || param_text.contains("*http.Request")
        {
            fw = FrameworkType::GoNetHttp;
        }
    }

    let route_info = Some(RouteInfo {
        framework: fw,
        path: path_str,
        methods: vec![method],
        dependencies: Vec::new(),
    });

    Some(parse_go_function(
        func_lit,
        src,
        synthesized_name,
        route_info,
        Vec::new(),
        None,
        None,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_golang_rejects_syntax_error() {
        let broken = "package main\nfunc main( { fmt.Println(1) }";
        let err = parse_golang_file(Path::new("broken.go"), broken)
            .expect_err("broken Go should fail syntax check");
        assert!(err.message.contains("syntax error"));
    }
}
