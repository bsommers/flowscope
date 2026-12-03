//! JavaScript and TypeScript Semantic IR Parser (specs/020-multilanguage-frontend-javascript-typescript).
//!
//! Parses JavaScript (.js, .jsx, .mjs, .cjs) and TypeScript (.ts, .tsx) source code into
//! Flowscope's unified semantic IR (`SourceFile`, `FunctionIr`, `Stmt`, `Expr`), supporting:
//! - Function declarations, function expressions, arrow functions, and class methods.
//! - Variable declarations (const/let/var), assignments, returns, conditionals, and expression statements.
//! - Template literals (mapped to `Expr::FString`), member chains, binary operations, calls, object/array literals.
//! - CommonJS `require()` and ES module `import` declarations (mapped to `ImportIr`).
//! - Express.js and Next.js route handler detection (mapped to `RouteInfo`).
//! - Inline comment suppressions (`// flowscope: ignore`, `// noqa`, `// nosec`).

use std::path::{Path, PathBuf};
use tree_sitter::{Node, Parser};

use crate::ir::parser::ParseError;
use crate::ir::{
    Binding, CallTarget, ClassFieldIr, ClassSchemaIr, DecoratorIr, Expr, FStringPart,
    FrameworkType, FunctionIr, ImportIr, InterfaceIr, RouteInfo, SourceFile, Stmt, Visibility,
};

/// Parses a JavaScript or TypeScript file into a `SourceFile` semantic IR representation.
pub fn parse_javascript_file(
    path: &Path,
    source: &str,
    is_typescript: bool,
) -> Result<SourceFile, ParseError> {
    let mut parser = Parser::new();
    let language = if is_typescript {
        if path.extension().is_some_and(|e| e == "tsx") {
            tree_sitter_typescript::LANGUAGE_TSX.into()
        } else {
            tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()
        }
    } else {
        tree_sitter_javascript::LANGUAGE.into()
    };

    parser.set_language(&language).map_err(|e| ParseError {
        message: format!(
            "failed to initialize JS/TS parser for {}: {e}",
            path.display()
        ),
    })?;

    let mut tree = parser
        .parse(source.as_bytes(), None)
        .ok_or_else(|| ParseError {
            message: format!("tree-sitter failed to parse {}", path.display()),
        })?;

    if !is_typescript && tree.root_node().has_error() {
        let mut tsx_parser = Parser::new();
        if tsx_parser
            .set_language(&tree_sitter_typescript::LANGUAGE_TSX.into())
            .is_ok()
            && let Some(tsx_tree) = tsx_parser.parse(source.as_bytes(), None)
            && !tsx_tree.root_node().has_error()
        {
            tree = tsx_tree;
        }
    }

    let root = tree.root_node();
    let src = source.as_bytes();
    let comment_suppressions = crate::ir::extract_comment_suppressions_map(root, source);

    let mut functions = Vec::new();
    let mut imports = Vec::new();
    let mut top_level_stmts = Vec::new();
    let mut interfaces = Vec::new();
    let mut class_schemas = Vec::new();

    let is_nextjs_api_route = path
        .to_str()
        .map(|p| {
            p.contains("pages/api/")
                || p.contains("pages/api\\")
                || p.contains("app/api/")
                || p.contains("app/api\\")
        })
        .unwrap_or(false);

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
            is_nextjs_api_route,
            &[],
        );
    }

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

#[allow(clippy::too_many_arguments)]
fn process_top_level_node(
    node: Node,
    src: &[u8],
    functions: &mut Vec<FunctionIr>,
    imports: &mut Vec<ImportIr>,
    top_level_stmts: &mut Vec<Stmt>,
    interfaces: &mut Vec<InterfaceIr>,
    class_schemas: &mut Vec<ClassSchemaIr>,
    is_nextjs_api_route: bool,
    outer_decorators: &[DecoratorIr],
) {
    match node.kind() {
        "import_statement" => {
            parse_es_import(node, src, imports);
        }
        "function_declaration" => {
            let func_name = node
                .child_by_field_name("name")
                .map(|n| text(n, src).to_string())
                .unwrap_or_else(|| "anonymous".to_string());
            let route_info = if is_nextjs_api_route {
                Some(RouteInfo {
                    framework: FrameworkType::NextJs,
                    path: String::new(),
                    methods: if func_name == "handler" || func_name == "default" {
                        vec!["ALL".to_string()]
                    } else {
                        vec![func_name.to_uppercase()]
                    },
                    dependencies: vec![],
                })
            } else {
                None
            };
            let mut f = parse_function(node, src, func_name, route_info);
            f.decorators.extend(outer_decorators.iter().cloned());
            functions.push(f);
        }
        "export_statement" => {
            let is_default = node
                .children(&mut node.walk())
                .any(|c| c.kind() == "default");
            let mut export_decorators = outer_decorators.to_vec();
            export_decorators.extend(parse_ts_decorators_on_node(node, src));
            if let Some(decl) = node.child_by_field_name("declaration") {
                if decl.kind() == "function_declaration" {
                    let func_name = decl
                        .child_by_field_name("name")
                        .map(|n| text(n, src).to_string())
                        .unwrap_or_else(|| {
                            if is_default {
                                "default".to_string()
                            } else {
                                "anonymous".to_string()
                            }
                        });
                    let route_info = if is_nextjs_api_route {
                        Some(RouteInfo {
                            framework: FrameworkType::NextJs,
                            path: String::new(),
                            methods: if is_default || func_name == "handler" {
                                vec!["ALL".to_string()]
                            } else {
                                vec![func_name.to_uppercase()]
                            },
                            dependencies: vec![],
                        })
                    } else {
                        None
                    };
                    let mut f = parse_function(decl, src, func_name, route_info);
                    f.decorators.extend(export_decorators);
                    functions.push(f);
                } else {
                    process_top_level_node(
                        decl,
                        src,
                        functions,
                        imports,
                        top_level_stmts,
                        interfaces,
                        class_schemas,
                        is_nextjs_api_route,
                        &export_decorators,
                    );
                }
            } else if let Some(val) = node.child_by_field_name("value")
                && (val.kind() == "arrow_function" || val.kind() == "function_expression")
            {
                let func_name = if is_default {
                    "default".to_string()
                } else {
                    "handler".to_string()
                };
                let route_info = if is_nextjs_api_route {
                    Some(RouteInfo {
                        framework: FrameworkType::NextJs,
                        path: String::new(),
                        methods: vec!["ALL".to_string()],
                        dependencies: vec![],
                    })
                } else {
                    None
                };
                let mut f = parse_function(val, src, func_name, route_info);
                f.decorators.extend(export_decorators);
                functions.push(f);
            }
        }
        "lexical_declaration" | "variable_declaration" => {
            let mut c = node.walk();
            for decl in node.named_children(&mut c) {
                if decl.kind() == "variable_declarator" {
                    let name_node = decl.child_by_field_name("name");
                    let val_node = decl.child_by_field_name("value");
                    let name_str = name_node
                        .map(|n| text(n, src).to_string())
                        .unwrap_or_default();

                    if let Some(val) = val_node {
                        if val.kind() == "arrow_function" || val.kind() == "function_expression" {
                            let route_info = if is_nextjs_api_route {
                                Some(RouteInfo {
                                    framework: FrameworkType::NextJs,
                                    path: String::new(),
                                    methods: if name_str == "handler" || name_str == "default" {
                                        vec!["ALL".to_string()]
                                    } else {
                                        vec![name_str.to_uppercase()]
                                    },
                                    dependencies: vec![],
                                })
                            } else {
                                None
                            };
                            functions.push(parse_function(val, src, name_str.clone(), route_info));
                        } else if is_require_call(val, src) {
                            parse_require_import(decl, src, imports);
                        }

                        let expr = parse_js_expr(val, src);
                        top_level_stmts.push(Stmt::Assign {
                            target: name_str,
                            value: expr,
                            line: line(decl),
                        });
                    }
                }
            }
        }
        "class_declaration" | "abstract_class_declaration" => {
            let class_name = node
                .child_by_field_name("name")
                .map(|n| normalize_ts_type_annotation(text(n, src)))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "AnonymousClass".to_string());
            // Phase 23, Task 4 (design spec 3.4): `extends Base implements IFoo, IBar` — both
            // clauses feed the same `class_bases` shape Python's `class C(Base):` already
            // produces, so `engine::naming::build_class_hierarchy_index` treats TS's nominal
            // `implements`/`extends` identically to Python's nominal inheritance, with no
            // per-language branching on the engine side.
            let class_bases = extract_ts_class_bases(node, src);
            let mut class_decorators = outer_decorators.to_vec();
            class_decorators.extend(parse_ts_decorators_on_node(node, src));
            if let Some(body) = node.child_by_field_name("body") {
                let mut c = body.walk();
                let mut pending_decorators: Vec<DecoratorIr> = Vec::new();
                for member in body.named_children(&mut c) {
                    if member.kind() == "decorator" {
                        if let Some(dec) = parse_single_ts_decorator(member, src) {
                            pending_decorators.push(dec);
                        }
                        continue;
                    }
                    if member.kind() == "method_definition"
                        || member.kind() == "abstract_method_signature"
                    {
                        let method_name = member
                            .child_by_field_name("name")
                            .map(|n| text(n, src).to_string())
                            .unwrap_or_else(|| "anonymous".to_string());
                        let full_name = format!("{class_name}.{method_name}");
                        let mut f = parse_function(member, src, full_name, None);
                        // Phase 23 (design spec 3.2): the enclosing class's own name, so
                        // `engine::propagate` recognizes `this` as this method's receiver and
                        // can resolve `obj.method()` back to it once a caller tracks `obj`'s
                        // class — the JS/TS analog of Python's `FunctionIr::class_name`.
                        f.class_name = Some(class_name.clone());
                        f.class_bases = class_bases.clone();
                        f.decorators.extend(std::mem::take(&mut pending_decorators));
                        f.decorators.extend(class_decorators.iter().cloned());
                        if f.route_info.is_none() {
                            f.route_info = infer_nestjs_route_from_decorators(&f.decorators);
                        }
                        f.visibility =
                            compute_js_visibility(member, src, &f.name, f.route_info.as_ref());
                        functions.push(f);
                    } else {
                        pending_decorators.clear();
                    }
                }
            }
            if let Some(schema) = extract_ts_class_field_schema(node, &class_name, src) {
                class_schemas.push(schema);
            }
        }
        "interface_declaration" => {
            let (schema, iface) = extract_ts_interface_schema(node, src);
            if let Some(s) = schema {
                class_schemas.push(s);
            }
            if let Some(i) = iface {
                interfaces.push(i);
            }
        }
        "type_alias_declaration" => {
            if let Some(schema) = extract_ts_type_alias_schema(node, src) {
                class_schemas.push(schema);
            }
        }
        "expression_statement" => {
            if let Some(expr_node) = node.named_child(0) {
                // Check for Express route handler registration e.g. app.get('/path', (req, res) => { ... })
                if expr_node.kind() == "call_expression"
                    && let Some(express_func) = extract_express_route(expr_node, src)
                {
                    functions.push(express_func);
                }
                let expr = parse_js_expr(expr_node, src);
                top_level_stmts.push(Stmt::ExprStmt {
                    expr,
                    line: line(node),
                });
            }
        }
        _ => {
            top_level_stmts.push(Stmt::Other { line: line(node), nested: vec![] });
        }
    }
}

/// Normalizes a TypeScript type annotation or type identifier (`: Readonly<CreateUserDto>[]` ->
/// `"CreateUserDto"`, `Base<T>` -> `"Base"`, `: string` -> `"string"`).
fn normalize_ts_type_annotation(raw: &str) -> String {
    let mut s = raw
        .trim()
        .trim_start_matches(':')
        .trim_start_matches('?')
        .trim()
        .trim_end_matches(';')
        .trim_end_matches(',')
        .trim();
    while let Some(stripped) = s.strip_suffix("[]") {
        s = stripped.trim();
    }
    loop {
        let mut unwrapped = false;
        for wrapper in ["Readonly<", "Partial<", "Required<", "Array<", "Promise<"] {
            if let Some(rest) = s.strip_prefix(wrapper)
                && let Some(inner) = rest.strip_suffix('>')
            {
                s = inner.trim();
                unwrapped = true;
                break;
            }
        }
        if !unwrapped {
            break;
        }
    }
    while let Some(stripped) = s.strip_suffix("[]") {
        s = stripped.trim();
    }
    if let Some((base, _)) = s.split_once('<') {
        s = base.trim();
    }
    if let Some((first_union, _)) = s.split_once('|') {
        s = first_union.trim();
    }
    s.to_string()
}

/// `class Foo extends Base implements IFoo, IBar { ... }` -> `["Base", "IFoo", "IBar"]` (Phase
/// 23, Task 4, design spec 3.4). `class_heritage` isn't a named field on `class_declaration` in
/// tree-sitter-typescript's grammar, so it's found by scanning `node`'s own named children; its
/// `extends_clause`/`implements_clause` children each list one or more type identifiers as their
/// own named children (`implements IFoo, IBar` -> two `type_identifier`s). Plain JS (no
/// `class_heritage` at all, or only an `extends_clause` naming an ordinary base class) degrades
/// to exactly the pre-existing behavior: an empty or single-entry `class_bases`.
fn extract_ts_class_bases(node: Node, src: &[u8]) -> Vec<String> {
    let mut bases = Vec::new();
    let mut c = node.walk();
    for child in node.named_children(&mut c) {
        if child.kind() != "class_heritage" {
            continue;
        }
        let mut hc = child.walk();
        for clause in child.named_children(&mut hc) {
            if clause.kind() == "extends_clause" || clause.kind() == "implements_clause" {
                let mut cc = clause.walk();
                for ty in clause.named_children(&mut cc) {
                    if ty.kind() == "type_arguments" {
                        continue;
                    }
                    let name = normalize_ts_type_annotation(text(ty, src));
                    if !name.is_empty() && !bases.contains(&name) {
                        bases.push(name);
                    }
                }
            }
        }
    }
    bases
}

/// Extracts declared fields from a TypeScript `class_declaration` or `abstract_class_declaration`
/// (`public_field_definition`, `field_definition`, `property_signature`, and constructor
/// parameter properties) into a `ClassSchemaIr` (`EXT-02`).
fn extract_ts_class_field_schema(
    node: Node,
    class_name: &str,
    src: &[u8],
) -> Option<ClassSchemaIr> {
    let body = node.child_by_field_name("body")?;
    let mut fields: Vec<ClassFieldIr> = Vec::new();
    let mut seen_names = std::collections::HashSet::new();

    let mut c = body.walk();
    let mut pending_field_decorator = false;
    for member in body.named_children(&mut c) {
        if member.kind() == "decorator" {
            pending_field_decorator = true;
            continue;
        }
        match member.kind() {
            "public_field_definition" | "field_definition" | "property_signature" => {
                let has_own_decorator = member
                    .named_children(&mut member.walk())
                    .any(|ch| ch.kind() == "decorator");
                let ty_opt = member
                    .child_by_field_name("type")
                    .map(|t| normalize_ts_type_annotation(text(t, src)))
                    .filter(|s| !s.is_empty());
                if let Some(name_node) = member.child_by_field_name("name") {
                    let field_name = text(name_node, src)
                        .trim()
                        .trim_end_matches('?')
                        .trim_end_matches('!')
                        .to_string();
                    if !field_name.is_empty()
                        && (ty_opt.is_some() || has_own_decorator || pending_field_decorator)
                        && seen_names.insert(field_name.clone())
                    {
                        fields.push(ClassFieldIr {
                            name: field_name,
                            type_name: ty_opt,
                        });
                    }
                }
                pending_field_decorator = false;
            }
            "method_definition" => {
                pending_field_decorator = false;
                let method_name = member
                    .child_by_field_name("name")
                    .map(|n| text(n, src))
                    .unwrap_or("");
                if method_name == "constructor"
                    && let Some(params_node) = member.child_by_field_name("parameters")
                {
                    let mut pc = params_node.walk();
                    for p in params_node.named_children(&mut pc) {
                        if p.kind() != "required_parameter" && p.kind() != "optional_parameter" {
                            continue;
                        }
                        let is_param_property = p.children(&mut p.walk()).any(|ch| {
                            matches!(
                                ch.kind(),
                                "accessibility_modifier"
                                    | "readonly"
                                    | "decorator"
                                    | "public"
                                    | "private"
                                    | "protected"
                            )
                        });
                        if !is_param_property {
                            continue;
                        }
                        let Some(pattern) = p.child_by_field_name("pattern") else {
                            continue;
                        };
                        let field_name = text(pattern, src).trim().to_string();
                        let ty_opt = p
                            .child_by_field_name("type")
                            .map(|t| normalize_ts_type_annotation(text(t, src)))
                            .filter(|s| !s.is_empty());
                        if !field_name.is_empty() && seen_names.insert(field_name.clone()) {
                            fields.push(ClassFieldIr {
                                name: field_name,
                                type_name: ty_opt,
                            });
                        }
                    }
                }
            }
            _ => {
                pending_field_decorator = false;
            }
        }
    }

    if fields.is_empty() {
        None
    } else {
        Some(ClassSchemaIr {
            class_name: class_name.to_string(),
            fields,
        })
    }
}

/// Extracts a TypeScript `interface_declaration`'s property signatures into `ClassSchemaIr` and
/// method signatures into `InterfaceIr` (`EXT-02`).
fn extract_ts_interface_schema(
    node: Node,
    src: &[u8],
) -> (Option<ClassSchemaIr>, Option<InterfaceIr>) {
    let Some(name_node) = node.child_by_field_name("name") else {
        return (None, None);
    };
    let iface_name = normalize_ts_type_annotation(text(name_node, src));
    if iface_name.is_empty() {
        return (None, None);
    }
    let Some(body) = node.child_by_field_name("body") else {
        return (None, None);
    };

    let mut fields = Vec::new();
    let mut methods = Vec::new();
    let mut c = body.walk();
    for member in body.named_children(&mut c) {
        match member.kind() {
            "property_signature" => {
                let Some(prop_name_node) = member.child_by_field_name("name") else {
                    continue;
                };
                let prop_name = text(prop_name_node, src)
                    .trim()
                    .trim_end_matches('?')
                    .to_string();
                let ty_opt = member
                    .child_by_field_name("type")
                    .map(|t| normalize_ts_type_annotation(text(t, src)))
                    .filter(|s| !s.is_empty());
                if !prop_name.is_empty() {
                    fields.push(ClassFieldIr {
                        name: prop_name,
                        type_name: ty_opt,
                    });
                }
            }
            "method_signature" => {
                if let Some(m_name_node) = member.child_by_field_name("name") {
                    let m_name = text(m_name_node, src).trim().to_string();
                    if !m_name.is_empty() {
                        methods.push(m_name);
                    }
                }
            }
            _ => {}
        }
    }

    let schema = if fields.is_empty() {
        None
    } else {
        Some(ClassSchemaIr {
            class_name: iface_name.clone(),
            fields,
        })
    };
    let iface = if methods.is_empty() {
        None
    } else {
        Some(InterfaceIr {
            name: iface_name,
            methods,
        })
    };
    (schema, iface)
}

/// Extracts an object-type `type_alias_declaration` (`type UserDto = { cmd: string }`) into a
/// `ClassSchemaIr` (`EXT-02`).
fn extract_ts_type_alias_schema(node: Node, src: &[u8]) -> Option<ClassSchemaIr> {
    let name_node = node.child_by_field_name("name")?;
    let type_name = normalize_ts_type_annotation(text(name_node, src));
    if type_name.is_empty() {
        return None;
    }
    let value_node = node.child_by_field_name("value")?;
    if value_node.kind() != "object_type" {
        return None;
    }
    let mut fields = Vec::new();
    let mut c = value_node.walk();
    for member in value_node.named_children(&mut c) {
        if member.kind() == "property_signature"
            && let Some(prop_name_node) = member.child_by_field_name("name")
        {
            let prop_name = text(prop_name_node, src)
                .trim()
                .trim_end_matches('?')
                .to_string();
            let ty_opt = member
                .child_by_field_name("type")
                .map(|t| normalize_ts_type_annotation(text(t, src)))
                .filter(|s| !s.is_empty());
            if !prop_name.is_empty() {
                fields.push(ClassFieldIr {
                    name: prop_name,
                    type_name: ty_opt,
                });
            }
        }
    }
    if fields.is_empty() {
        None
    } else {
        Some(ClassSchemaIr {
            class_name: type_name,
            fields,
        })
    }
}

fn parse_single_ts_decorator(dec_node: Node, src: &[u8]) -> Option<DecoratorIr> {
    if dec_node.kind() != "decorator" {
        return None;
    }
    let expr = dec_node.named_child(0)?;
    match expr.kind() {
        "call_expression" => {
            let callee = expr
                .child_by_field_name("function")
                .map(|f| text(f, src).trim().to_string())
                .unwrap_or_default();
            let mut first_string_arg = None;
            let mut arguments = Vec::new();
            if let Some(args_node) = expr.child_by_field_name("arguments") {
                let mut ac = args_node.walk();
                for (idx, arg) in args_node.named_children(&mut ac).enumerate() {
                    let raw = text(arg, src).trim();
                    let unquoted = raw.trim_matches(|c| c == '\'' || c == '"' || c == '`');
                    if idx == 0 && arg.kind() == "string" {
                        first_string_arg = Some(unquoted.to_string());
                    }
                    arguments.push(unquoted.to_string());
                }
            }
            Some(DecoratorIr {
                name: callee,
                first_string_arg,
                arguments,
                keyword_args: Vec::new(),
            })
        }
        _ => Some(DecoratorIr {
            name: text(expr, src).trim().to_string(),
            first_string_arg: None,
            arguments: Vec::new(),
            keyword_args: Vec::new(),
        }),
    }
}

fn parse_ts_decorators_on_node(node: Node, src: &[u8]) -> Vec<DecoratorIr> {
    let mut out = Vec::new();
    let mut c = node.walk();
    for child in node.named_children(&mut c) {
        if let Some(dec) = parse_single_ts_decorator(child, src) {
            out.push(dec);
        }
    }
    out
}

fn is_require_call(node: Node, src: &[u8]) -> bool {
    if node.kind() == "call_expression"
        && let Some(callee) = node.child_by_field_name("function")
    {
        return text(callee, src) == "require";
    }
    false
}

fn parse_require_import(declarator: Node, src: &[u8], imports: &mut Vec<ImportIr>) {
    let name_node = declarator.child_by_field_name("name");
    let val_node = declarator.child_by_field_name("value");

    let Some(name_n) = name_node else { return };
    let Some(val_n) = val_node else { return };

    let args = val_n.child_by_field_name("arguments");
    let first_arg = args.and_then(|a| a.named_child(0));
    let raw_mod = first_arg.map(|a| text(a, src)).unwrap_or("");
    let mod_path = raw_mod.trim_matches(|c| c == '\'' || c == '"');

    let (rel_level, parts) = parse_js_module_path(mod_path);

    if name_n.kind() == "identifier" {
        let local_name = text(name_n, src).to_string();
        imports.push(ImportIr {
            local_name,
            module_path: parts,
            relative_level: rel_level,
            original_name: None,
            is_wildcard: false,
            line: line(declarator),
        });
    } else if name_n.kind() == "object_pattern" {
        let mut c = name_n.walk();
        for prop in name_n.named_children(&mut c) {
            if prop.kind() == "shorthand_property_identifier_pattern"
                || prop.kind() == "shorthand_property_identifier"
                || prop.kind() == "identifier"
            {
                let prop_name = text(prop, src).to_string();
                imports.push(ImportIr {
                    local_name: prop_name.clone(),
                    module_path: parts.clone(),
                    relative_level: rel_level,
                    original_name: Some(prop_name),
                    is_wildcard: false,
                    line: line(declarator),
                });
            } else if prop.kind() == "pair_pattern" || prop.kind() == "pair" {
                let key_name = prop
                    .child_by_field_name("key")
                    .map(|k| text(k, src).to_string())
                    .unwrap_or_default();
                let val_name = prop
                    .child_by_field_name("value")
                    .map(|v| text(v, src).to_string())
                    .unwrap_or_default();
                imports.push(ImportIr {
                    local_name: val_name,
                    module_path: parts.clone(),
                    relative_level: rel_level,
                    original_name: Some(key_name),
                    is_wildcard: false,
                    line: line(declarator),
                });
            }
        }
    }
}

fn parse_es_import(node: Node, src: &[u8], imports: &mut Vec<ImportIr>) {
    let source_node = node.child_by_field_name("source");
    let raw_mod = source_node.map(|s| text(s, src)).unwrap_or("");
    let mod_path = raw_mod.trim_matches(|c| c == '\'' || c == '"');
    let (rel_level, parts) = parse_js_module_path(mod_path);

    let mut c = node.walk();
    for child in node.named_children(&mut c) {
        if child.kind() == "import_clause" {
            let mut c2 = child.walk();
            for clause_child in child.named_children(&mut c2) {
                if clause_child.kind() == "identifier" {
                    imports.push(ImportIr {
                        local_name: text(clause_child, src).to_string(),
                        module_path: parts.clone(),
                        relative_level: rel_level,
                        original_name: None,
                        is_wildcard: false,
                        line: line(node),
                    });
                } else if clause_child.kind() == "named_imports" {
                    let mut c3 = clause_child.walk();
                    for spec in clause_child.named_children(&mut c3) {
                        if spec.kind() == "import_specifier" {
                            let name = spec
                                .child_by_field_name("name")
                                .map(|n| text(n, src).to_string())
                                .unwrap_or_default();
                            let alias = spec
                                .child_by_field_name("alias")
                                .map(|a| text(a, src).to_string());
                            let local_name = alias.unwrap_or_else(|| name.clone());
                            imports.push(ImportIr {
                                local_name,
                                module_path: parts.clone(),
                                relative_level: rel_level,
                                original_name: Some(name),
                                is_wildcard: false,
                                line: line(node),
                            });
                        }
                    }
                } else if clause_child.kind() == "namespace_import" {
                    let alias = clause_child
                        .named_child(0)
                        .map(|n| text(n, src).to_string())
                        .unwrap_or_default();
                    imports.push(ImportIr {
                        local_name: alias,
                        module_path: parts.clone(),
                        relative_level: rel_level,
                        original_name: None,
                        is_wildcard: true,
                        line: line(node),
                    });
                }
            }
        }
    }
}

/// Strictly validates that `source` parses as error-free JavaScript or TypeScript (`SYNT-01`).
pub fn check_javascript_syntax(
    path: &Path,
    source: &str,
    is_typescript: bool,
) -> Result<(), ParseError> {
    let mut parser = Parser::new();
    let language = if is_typescript {
        if path.extension().is_some_and(|e| e == "tsx") {
            tree_sitter_typescript::LANGUAGE_TSX.into()
        } else {
            tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()
        }
    } else {
        tree_sitter_javascript::LANGUAGE.into()
    };
    parser.set_language(&language).map_err(|e| ParseError {
        message: format!(
            "failed to initialize JS/TS parser for {}: {e}",
            path.display()
        ),
    })?;
    let tree = parser
        .parse(source.as_bytes(), None)
        .ok_or_else(|| ParseError {
            message: format!("tree-sitter failed to parse {}", path.display()),
        })?;
    if tree.root_node().has_error() {
        return Err(ParseError {
            message: format!("syntax error in {}", path.display()),
        });
    }
    Ok(())
}

fn strip_js_ts_extension(segment: &str) -> &str {
    for ext in [".tsx", ".jsx", ".mjs", ".cjs", ".ts", ".js"] {
        if let Some(stem) = segment.strip_suffix(ext) {
            return stem;
        }
    }
    segment
}

fn parse_js_module_path(mod_str: &str) -> (usize, Vec<String>) {
    let mut level = 0;
    let mut clean_str = mod_str;
    if clean_str.starts_with("./") {
        level = 1;
        clean_str = clean_str.trim_start_matches("./");
    } else if clean_str.starts_with("../") {
        while clean_str.starts_with("../") {
            level += 1;
            clean_str = clean_str.trim_start_matches("../");
        }
    }
    let parts: Vec<String> = clean_str
        .split('/')
        .map(|s| strip_js_ts_extension(s).to_string())
        .filter(|s| !s.is_empty())
        .collect();
    (level, parts)
}

fn extract_express_route(call_node: Node, src: &[u8]) -> Option<FunctionIr> {
    let callee = call_node.child_by_field_name("function")?;
    let callee_text = text(callee, src);
    let is_express_method = callee_text.ends_with(".get")
        || callee_text.ends_with(".post")
        || callee_text.ends_with(".put")
        || callee_text.ends_with(".delete")
        || callee_text.ends_with(".patch")
        || callee_text.ends_with(".use");

    if !is_express_method {
        return None;
    }

    let method_name = callee_text
        .rsplit('.')
        .next()
        .unwrap_or("get")
        .to_uppercase();
    let args_node = call_node.child_by_field_name("arguments")?;
    let mut path_str = String::new();
    let mut callback_node = None;

    let mut c = args_node.walk();
    for arg in args_node.named_children(&mut c) {
        if arg.kind() == "string" {
            path_str = text(arg, src)
                .trim_matches(|c| c == '\'' || c == '"' || c == '`')
                .to_string();
        } else if arg.kind() == "arrow_function"
            || arg.kind() == "function_expression"
            || arg.kind() == "function"
        {
            callback_node = Some(arg);
            break;
        }
    }

    let cb = callback_node?;
    let path_suffix = if path_str.is_empty() {
        "handler".to_string()
    } else {
        path_str.trim_start_matches('/').replace('/', "_")
    };
    let func_name = format!(
        "express_route_{}_{}",
        method_name.to_lowercase(),
        path_suffix
    );

    let mut f = parse_function(cb, src, func_name, None);
    let framework = if f.parameters.first().map(|p| p.as_str()) == Some("ctx") {
        FrameworkType::Koa
    } else {
        FrameworkType::Express
    };
    f.route_info = Some(RouteInfo {
        framework,
        path: path_str,
        methods: vec![method_name],
        dependencies: vec![],
    });
    f.visibility = Visibility::Public;

    Some(f)
}

fn infer_nestjs_route_from_decorators(decorators: &[DecoratorIr]) -> Option<RouteInfo> {
    for d in decorators {
        let bare = d.name.rsplit('.').next().unwrap_or(&d.name);
        let method = match bare {
            "Get" => "GET",
            "Post" => "POST",
            "Put" => "PUT",
            "Delete" => "DELETE",
            "Patch" => "PATCH",
            "All" => "ALL",
            _ => continue,
        };
        return Some(RouteInfo {
            framework: FrameworkType::Express,
            path: d.first_string_arg.clone().unwrap_or_default(),
            methods: vec![method.to_string()],
            dependencies: vec![],
        });
    }
    None
}

fn compute_js_visibility(
    func_node: Node,
    src: &[u8],
    full_name: &str,
    route_info: Option<&RouteInfo>,
) -> Visibility {
    if route_info.is_some() {
        return Visibility::Public;
    }
    let mut c = func_node.walk();
    for ch in func_node.children(&mut c) {
        if ch.kind() == "accessibility_modifier" {
            let mod_text = text(ch, src).trim();
            if mod_text == "private" || mod_text == "protected" {
                return Visibility::Private;
            }
        }
    }
    let bare = full_name.rsplit('.').next().unwrap_or(full_name);
    if bare.starts_with('#') || bare.starts_with('_') {
        Visibility::Private
    } else {
        Visibility::Public
    }
}

fn parse_function(
    func_node: Node,
    src: &[u8],
    func_name: String,
    route_info: Option<RouteInfo>,
) -> FunctionIr {
    let start_line = line(func_node);
    let mut parameters = Vec::new();
    // Phase 23, Task 4 (design spec 3.4): positionally parallel to `parameters`. `None` for
    // every parameter in a plain (non-TypeScript) file, since JS has no type annotations at all;
    // `required_parameter`/`optional_parameter`'s `type` field is TS-only (its text includes the
    // leading `: `, stripped here).
    let mut param_types: Vec<Option<String>> = Vec::new();
    let mut decorators = parse_ts_decorators_on_node(func_node, src);
    let mut body = Vec::new();
    let is_constructor =
        func_name == "constructor" || func_name.ends_with(".constructor");

    if let Some(params_node) = func_node.child_by_field_name("parameters") {
        let mut c = params_node.walk();
        for p in params_node.named_children(&mut c) {
            if p.kind() == "decorator" {
                if let Some(dec) = parse_single_ts_decorator(p, src) {
                    decorators.push(dec);
                }
                continue;
            }
            if p.kind() == "identifier" {
                parameters.push(text(p, src).to_string());
                param_types.push(None);
            } else if p.kind() == "required_parameter" || p.kind() == "optional_parameter" {
                decorators.extend(parse_ts_decorators_on_node(p, src));
                let ty = p
                    .child_by_field_name("type")
                    .map(|t| normalize_ts_type_annotation(text(t, src)))
                    .filter(|s| !s.is_empty());
                let param_name = if let Some(pattern) = p.child_by_field_name("pattern") {
                    text(pattern, src).trim().to_string()
                } else {
                    let before_colon = text(p, src).split(':').next().unwrap_or("").trim();
                    before_colon
                        .split_whitespace()
                        .last()
                        .unwrap_or("")
                        .trim_end_matches('?')
                        .to_string()
                };
                if !param_name.is_empty() {
                    let is_param_property = is_constructor
                        && p.children(&mut p.walk()).any(|ch| {
                            matches!(
                                ch.kind(),
                                "accessibility_modifier"
                                    | "readonly"
                                    | "public"
                                    | "private"
                                    | "protected"
                            )
                        });
                    if is_param_property {
                        body.push(Stmt::Assign {
                            target: format!("this.{param_name}"),
                            value: Expr::Name {
                                name: param_name.clone(),
                                line: line(p),
                            },
                            line: line(p),
                        });
                    }
                    parameters.push(param_name);
                    param_types.push(ty);
                }
            } else if p.kind() == "assignment_pattern"
                && let Some(left) = p.child_by_field_name("left")
            {
                parameters.push(text(left, src).to_string());
                param_types.push(None);
            }
        }
    }

    let body_node = func_node.child_by_field_name("body");

    if let Some(b) = body_node {
        if b.kind() == "statement_block" {
            let mut c = b.walk();
            for stmt_node in b.named_children(&mut c) {
                parse_js_stmt(stmt_node, src, &mut body);
            }
        } else {
            // Arrow function with concise body expression e.g. `(req, res) => res.send(req.query.x)`
            let expr = parse_js_expr(b, src);
            body.push(Stmt::Return {
                value: Some(expr),
                line: line(b),
            });
        }
    }

    let visibility = compute_js_visibility(func_node, src, &func_name, route_info.as_ref());

    FunctionIr {
        name: func_name,
        parameters,
        param_types,
        body,
        start_line,
        decorators,
        is_servicer_method: false,
        class_bases: Vec::new(),
        route_info,
        class_name: None,
        // JS/TS's fixed `this` receiver convention is already what `receiver_field_name`
        // hardcodes.
        receiver_var: None,
        visibility,
    }
}

fn parse_js_stmt(node: Node, src: &[u8], out: &mut Vec<Stmt>) {
    let ln = line(node);
    match node.kind() {
        "lexical_declaration" | "variable_declaration" => {
            let mut c = node.walk();
            for decl in node.named_children(&mut c) {
                if decl.kind() == "variable_declarator" {
                    let name_node = decl.child_by_field_name("name");
                    let val_node = decl.child_by_field_name("value");

                    // Structured destructuring assignment (design spec 3.1):
                    // `const { query } = req.body`.
                    if let Some(name_n) = name_node
                        && name_n.kind() == "object_pattern"
                    {
                        let value = val_node
                            .map(|v| parse_js_expr(v, src))
                            .unwrap_or(Expr::Other { line: ln, children: vec![] });
                        out.push(Stmt::Destructure {
                            binding: js_binding_from_object_pattern(name_n, src),
                            value,
                            line: ln,
                        });
                        continue;
                    }

                    let name_str = name_node
                        .map(|n| text(n, src).to_string())
                        .unwrap_or_default();

                    // `.map()`/`.filter()`/`.forEach()` callback dataflow (design spec 3.1):
                    // `const results = payload.map(x => f(x))`.
                    if let Some(val) = val_node
                        && let Some(stmt) =
                            try_lower_collection_transform(val, src, Some(&name_str))
                    {
                        out.push(stmt);
                        continue;
                    }

                    let value = val_node
                        .map(|v| parse_js_expr(v, src))
                        .unwrap_or(Expr::Other { line: ln, children: vec![] });
                    out.push(Stmt::Assign {
                        target: name_str,
                        value,
                        line: ln,
                    });
                }
            }
        }
        "expression_statement" => {
            if let Some(inner) = node.named_child(0) {
                if inner.kind() == "assignment_expression" {
                    let left = inner
                        .child_by_field_name("left")
                        .map(|n| text(n, src).to_string())
                        .unwrap_or_default();
                    let right = inner
                        .child_by_field_name("right")
                        .map(|n| parse_js_expr(n, src))
                        .unwrap_or(Expr::Other { line: ln, children: vec![] });
                    out.push(Stmt::Assign {
                        target: left,
                        value: right,
                        line: ln,
                    });
                } else if let Some(stmt) = try_lower_collection_transform(inner, src, None) {
                    out.push(stmt);
                } else if !try_parse_promise_then_stmt(inner, src, out, ln) {
                    out.push(Stmt::ExprStmt {
                        expr: parse_js_expr(inner, src),
                        line: ln,
                    });
                }
            }
        }
        "return_statement" => {
            let val = node.named_child(0).map(|n| parse_js_expr(n, src));
            out.push(Stmt::Return {
                value: val,
                line: ln,
            });
        }
        "if_statement" => {
            let cond_node = node.child_by_field_name("condition");
            let cond_expr = cond_node
                .map(|c| parse_js_expr(c, src))
                .unwrap_or(Expr::Other { line: ln, children: vec![] });
            let mut cond_identifiers = Vec::new();
            if let Some(cn) = cond_node {
                collect_js_identifiers(cn, src, &mut cond_identifiers);
            }

            let mut then_branch = Vec::new();
            if let Some(consequence) = node.child_by_field_name("consequence") {
                if consequence.kind() == "statement_block" {
                    let mut c = consequence.walk();
                    for s in consequence.named_children(&mut c) {
                        parse_js_stmt(s, src, &mut then_branch);
                    }
                } else {
                    parse_js_stmt(consequence, src, &mut then_branch);
                }
            }

            let mut else_branch = Vec::new();
            if let Some(alternative) = node.child_by_field_name("alternative") {
                if alternative.kind() == "statement_block" {
                    let mut c = alternative.walk();
                    for s in alternative.named_children(&mut c) {
                        parse_js_stmt(s, src, &mut else_branch);
                    }
                } else {
                    parse_js_stmt(alternative, src, &mut else_branch);
                }
            }

            out.push(Stmt::If {
                cond: cond_expr,
                cond_identifiers,
                then_branch,
                else_branch,
                line: ln,
            });
        }
        "throw_statement" => {
            out.push(Stmt::Raise { line: ln });
        }
        // `try { ... } catch (e) { ... } finally { ... }` (FRONT-04): lowered to `Stmt::If` with
        // the try body as `then_branch` and the catch body as `else_branch` — a per-statement
        // scanner can't know whether the try body actually completed before an exception, so
        // (like every other fork in this engine) both outcomes are treated as reachable and
        // `engine::propagate::walk_if`'s existing union-of-branches logic applies unchanged: a
        // variable assigned tainted in the try body and *re*-assigned untainted in the catch
        // body still reads as "may be tainted" afterward (the try-succeeded path), rather than
        // the catch's unconditional overwrite silently erasing it the way flattening both bodies
        // sequentially into one block would. `finally`'s body always runs on every path, so it's
        // flattened into `out` as ordinary statements *after* the If, not part of the fork.
        "try_statement" => {
            let mut then_branch = Vec::new();
            if let Some(body) = node.child_by_field_name("body") {
                let mut c = body.walk();
                for s in body.named_children(&mut c) {
                    parse_js_stmt(s, src, &mut then_branch);
                }
            }
            let mut else_branch = Vec::new();
            if let Some(handler) = node.child_by_field_name("handler")
                && let Some(cbody) = handler.child_by_field_name("body")
            {
                let mut c = cbody.walk();
                for s in cbody.named_children(&mut c) {
                    parse_js_stmt(s, src, &mut else_branch);
                }
            }
            out.push(Stmt::If {
                cond: Expr::Other { line: ln, children: vec![] },
                cond_identifiers: vec![],
                then_branch,
                else_branch,
                line: ln,
            });
            if let Some(fin) = node.child_by_field_name("finalizer")
                && let Some(fbody) = fin.child_by_field_name("body")
            {
                let mut c = fbody.walk();
                for s in fbody.named_children(&mut c) {
                    parse_js_stmt(s, src, out);
                }
            }
        }
        // `for (const h of hosts) { ... }` / `for (const k in obj) { ... }` (FRONT-04): lowered
        // to the same `Stmt::ForEach` design-spec-3.1 shape Python's comprehensions, JS's own
        // `.map()`/`.filter()`/`.forEach()` (`try_lower_collection_transform`), and Go's `for
        // ... range` all already produce — `engine::propagate` needs no JS-specific handling.
        // `for...in` (object keys) is modeled identically to `for...of` (element values): no
        // probe in this suite exercises the "a key name, not a value, is bound" distinction, and
        // this stays a conservative over-approximation either way (the loop variable can still
        // only become tainted if the iterated collection genuinely is).
        "for_in_statement" => {
            let left_node = node.child_by_field_name("left");
            let binding = match left_node {
                Some(l) if l.kind() == "identifier" => Binding::Name(text(l, src).to_string()),
                Some(l) if l.kind() == "object_pattern" => js_binding_from_object_pattern(l, src),
                Some(l) if l.kind() == "array_pattern" => {
                    let mut c = l.walk();
                    Binding::Tuple(
                        l.named_children(&mut c)
                            .map(|n| Binding::Name(text(n, src).to_string()))
                            .collect(),
                    )
                }
                _ => Binding::Name(String::new()),
            };
            let iterable = node
                .child_by_field_name("right")
                .map(|r| parse_js_expr(r, src))
                .unwrap_or(Expr::Other { line: ln, children: vec![] });
            let mut body = Vec::new();
            if let Some(b) = node.child_by_field_name("body") {
                if b.kind() == "statement_block" {
                    let mut c = b.walk();
                    for s in b.named_children(&mut c) {
                        parse_js_stmt(s, src, &mut body);
                    }
                } else {
                    parse_js_stmt(b, src, &mut body);
                }
            }
            out.push(Stmt::ForEach {
                iterable,
                binding,
                body,
                line: ln,
            });
        }
        // `switch (<value>) { case ...: ...; default: ... }` (FRONT-04): lowered to the same
        // right-nested `Stmt::If` chain `ir::parser::build_elif_chain`/`build_match_chain` use
        // for Python's `elif`/`match` — each `case`'s own statements become that nested `If`'s
        // `then_branch`, with the next case (recursively) as its `else_branch`. `break;`
        // statements fall through to the generic `Stmt::Other` catch-all (a true no-op in this
        // simplified model, not a real early-exit), which is fine: a `case` without `break`
        // falling through to the next case's statements isn't modeled either way, but every
        // probe this suite exercises writes an explicit `break;` per case.
        "switch_statement" => {
            let Some(body) = node.child_by_field_name("body") else {
                out.push(Stmt::Other { line: ln, nested: vec![] });
                return;
            };
            let mut c = body.walk();
            let cases: Vec<Node> = body
                .named_children(&mut c)
                .filter(|n| matches!(n.kind(), "switch_case" | "switch_default"))
                .collect();
            out.push(build_js_switch_chain(&cases, 0, src, ln));
        }
        _ => {
            out.push(other_js_stmt_with_nested(node, src, ln));
        }
    }
}

/// Builds the right-nested `Stmt::If` chain for a `switch_statement`'s `switch_case`/
/// `switch_default` children (`switch_statement`'s own handling, FRONT-04).
fn build_js_switch_chain(cases: &[Node], idx: usize, src: &[u8], ln: usize) -> Stmt {
    let Some(case) = cases.get(idx) else {
        return Stmt::Other { line: ln, nested: vec![] };
    };
    let mut body = Vec::new();
    let mut cursor = case.walk();
    for stmt_node in case.children_by_field_name("body", &mut cursor) {
        parse_js_stmt(stmt_node, src, &mut body);
    }
    Stmt::If {
        cond: Expr::Other { line: ln, children: vec![] },
        cond_identifiers: vec![],
        then_branch: body,
        else_branch: vec![build_js_switch_chain(cases, idx + 1, src, ln)],
        line: ln,
    }
}

/// Generic fallback for a statement kind this frontend doesn't model precisely (FRONT-02):
/// recovers any nested `statement_block` child (e.g. an unmodeled labeled statement's own body)
/// as `Stmt::Other`'s `nested`, so `engine::propagate::walk_block` still recurses into it.
fn other_js_stmt_with_nested(node: Node, src: &[u8], ln: usize) -> Stmt {
    let mut nested = Vec::new();
    collect_js_nested_blocks(node, src, &mut nested);
    Stmt::Other { line: ln, nested }
}

/// Recursively searches the *whole* subtree (not just direct children) for a `statement_block` —
/// e.g. a labeled statement (`labeled_statement` -> `for_statement` -> `statement_block`) wraps
/// its real body more than one level deep, not as a direct child of the unrecognized outer node.
/// Stops descending once a `statement_block` is found (each of its own statements is parsed in
/// the ordinary way, which recurses into whatever's inside it), so a construct isn't
/// double-counted.
fn collect_js_nested_blocks(node: Node, src: &[u8], out: &mut Vec<Stmt>) {
    let mut c = node.walk();
    for child in node.named_children(&mut c) {
        if child.kind() == "statement_block" {
            let mut c2 = child.walk();
            for s in child.named_children(&mut c2) {
                parse_js_stmt(s, src, out);
            }
        } else {
            collect_js_nested_blocks(child, src, out);
        }
    }
}

fn try_parse_promise_then_stmt(inner: Node, src: &[u8], out: &mut Vec<Stmt>, ln: usize) -> bool {
    if inner.kind() != "call_expression" {
        return false;
    }
    let Some(callee) = inner.child_by_field_name("function") else {
        return false;
    };
    if callee.kind() != "member_expression" {
        return false;
    }
    let prop = callee.child_by_field_name("property").map(|p| text(p, src));
    if prop != Some("then") && prop != Some("catch") && prop != Some("finally") {
        return false;
    }
    let Some(obj_node) = callee.child_by_field_name("object") else {
        return false;
    };
    let raw_receiver = parse_js_expr(obj_node, src);
    let receiver_expr = match &raw_receiver {
        Expr::Call { target, args, .. } => {
            let is_promise_all = match target {
                CallTarget::Dotted(d) => d == "Promise.all" || d.ends_with(".all"),
                CallTarget::Name(n) => n == "all",
                _ => false,
            };
            if is_promise_all && let Some(Expr::Collection { elements, .. }) = args.first() {
                elements.first().cloned().unwrap_or_else(|| raw_receiver.clone())
            } else {
                raw_receiver
            }
        }
        _ => raw_receiver,
    };

    let Some(args_node) = inner.child_by_field_name("arguments") else {
        return false;
    };
    let Some(cb_node) = args_node.named_child(0) else {
        return false;
    };

    if cb_node.kind() == "arrow_function"
        || cb_node.kind() == "function_expression"
        || cb_node.kind() == "function"
    {
        let mut param_names = Vec::new();
        if let Some(params) = cb_node.child_by_field_name("parameters") {
            let mut c = params.walk();
            for p in params.named_children(&mut c) {
                if p.kind() == "identifier" {
                    param_names.push(text(p, src).to_string());
                } else if p.kind() == "array_pattern" {
                    let mut c2 = p.walk();
                    for elem in p.named_children(&mut c2) {
                        if elem.kind() == "identifier" {
                            param_names.push(text(elem, src).to_string());
                        }
                    }
                }
            }
        } else if let Some(param) = cb_node.child_by_field_name("parameter")
            && param.kind() == "identifier"
        {
            param_names.push(text(param, src).to_string());
        }

        for param_name in param_names {
            out.push(Stmt::Assign {
                target: param_name,
                value: receiver_expr.clone(),
                line: ln,
            });
        }

        if let Some(body) = cb_node.child_by_field_name("body") {
            if body.kind() == "statement_block" {
                let mut c = body.walk();
                for s in body.named_children(&mut c) {
                    parse_js_stmt(s, src, out);
                }
            } else {
                out.push(Stmt::ExprStmt {
                    expr: parse_js_expr(body, src),
                    line: ln,
                });
            }
        }
        return true;
    } else if cb_node.kind() == "identifier" {
        let cb_name = text(cb_node, src).to_string();
        out.push(Stmt::ExprStmt {
            expr: Expr::Call {
                target: CallTarget::Name(cb_name),
                args: vec![receiver_expr],
                keyword_args: Vec::new(),
                line: ln,
            },
            line: ln,
        });
        return true;
    }
    false
}

fn is_collection_transform_method(name: &str) -> bool {
    matches!(name, "map" | "filter" | "forEach")
}

/// Lowers `<iterable>.map(cb)` / `.filter(cb)` / `.forEach(cb)` into the same synthetic
/// element-binding loop (`Stmt::ForEach`, design spec 3.1 "Language-Agnostic Collection
/// Lowering") that Python's comprehension lowering (`ir::parser`) and Go's `for ... range`
/// lowering (`ir::golang`) produce — `iterable` is the receiver object, `cb`'s first parameter
/// becomes the loop's `Binding`, and `cb`'s body becomes the loop body (a top-level `return`
/// inside a block-bodied callback becomes an `Assign` to `target` when the call's own result is
/// itself bound to a variable). Returns `None` for anything that isn't this exact shape (a
/// non-transform method call, or a transform call whose argument isn't a function/arrow
/// callback), so callers fall back to ordinary `Expr::Call` parsing — including a `.map()`/
/// `.filter()`/`.forEach()` called with anything else, which stays exactly as unmodeled as
/// before this lowering existed.
fn try_lower_collection_transform(call_node: Node, src: &[u8], target: Option<&str>) -> Option<Stmt> {
    if call_node.kind() != "call_expression" {
        return None;
    }
    let ln = line(call_node);
    let callee = call_node.child_by_field_name("function")?;
    if callee.kind() != "member_expression" {
        return None;
    }
    let prop = callee.child_by_field_name("property")?;
    if !is_collection_transform_method(text(prop, src)) {
        return None;
    }
    let object_node = callee.child_by_field_name("object")?;
    let iterable = parse_js_expr(object_node, src);

    let args_node = call_node.child_by_field_name("arguments")?;
    let cb_node = args_node.named_child(0)?;
    if !matches!(
        cb_node.kind(),
        "arrow_function" | "function_expression" | "function"
    ) {
        return None;
    }

    let binding = js_callback_binding(cb_node, src);
    let body_node = cb_node.child_by_field_name("body")?;
    let mut body = Vec::new();
    lower_js_callback_body(body_node, src, target, ln, &mut body);

    Some(Stmt::ForEach {
        iterable,
        binding,
        body,
        line: ln,
    })
}

/// The callback's first parameter, as a `Binding` — a plain name for the common `x => ...` case,
/// or an object-destructured pattern for `({ query }) => ...`.
fn js_callback_binding(cb_node: Node, src: &[u8]) -> Binding {
    let param_node = cb_node
        .child_by_field_name("parameters")
        .and_then(|p| p.named_child(0))
        .or_else(|| cb_node.child_by_field_name("parameter"));
    match param_node {
        Some(p) if p.kind() == "object_pattern" => js_binding_from_object_pattern(p, src),
        Some(p) => Binding::Name(text(p, src).to_string()),
        None => Binding::Name(String::new()),
    }
}

/// Lowers a `.map()`/`.filter()`/`.forEach()` callback's body into the statement list a
/// `Stmt::ForEach`'s `body` field expects. A concise arrow body (`x => f(x)`) becomes one
/// statement; a block body (`x => { ...; return f(x); }`) has each of its statements parsed
/// normally, except a top-level `return`, which becomes an `Assign` to `target` (when the
/// transform call's own result is bound to a variable) rather than a real `Stmt::Return` — using
/// the real `Return` here would make `engine::propagate::walk_block` stop processing the rest of
/// this synthetic loop body, which is wrong: a callback's `return` only exits the callback, not
/// the caller.
fn lower_js_callback_body(
    body_node: Node,
    src: &[u8],
    target: Option<&str>,
    ln: usize,
    out: &mut Vec<Stmt>,
) {
    if body_node.kind() == "statement_block" {
        let mut c = body_node.walk();
        for stmt_node in body_node.named_children(&mut c) {
            if stmt_node.kind() == "return_statement" {
                if let Some(name) = target {
                    let val = stmt_node
                        .named_child(0)
                        .map(|n| parse_js_expr(n, src))
                        .unwrap_or(Expr::Other {
                            line: line(stmt_node),
                            children: vec![],
                        });
                    out.push(Stmt::Assign {
                        target: name.to_string(),
                        value: val,
                        line: line(stmt_node),
                    });
                }
            } else {
                parse_js_stmt(stmt_node, src, out);
            }
        }
    } else {
        let val = parse_js_expr(body_node, src);
        if let Some(name) = target {
            out.push(Stmt::Assign {
                target: name.to_string(),
                value: val,
                line: ln,
            });
        } else {
            out.push(Stmt::ExprStmt { expr: val, line: ln });
        }
    }
}

/// Converts an `object_pattern` node (`{ query }`, `{ token: t }`) into a `Binding::Fields` —
/// shared by destructuring-assignment lowering and `.map()`/etc. callback parameter lowering.
fn js_binding_from_object_pattern(node: Node, src: &[u8]) -> Binding {
    let mut fields = Vec::new();
    let mut c = node.walk();
    for prop in node.named_children(&mut c) {
        match prop.kind() {
            "shorthand_property_identifier_pattern" | "shorthand_property_identifier" => {
                let name = text(prop, src).to_string();
                fields.push((name.clone(), Binding::Name(name)));
            }
            "pair_pattern" | "pair" => {
                let key = prop
                    .child_by_field_name("key")
                    .map(|k| text(k, src).to_string())
                    .unwrap_or_default();
                let sub = match prop.child_by_field_name("value") {
                    Some(v) if v.kind() == "object_pattern" => {
                        js_binding_from_object_pattern(v, src)
                    }
                    Some(v) => Binding::Name(text(v, src).to_string()),
                    None => Binding::Name(key.clone()),
                };
                fields.push((key, sub));
            }
            _ => {}
        }
    }
    Binding::Fields(fields)
}

fn collect_js_identifiers(node: Node, src: &[u8], out: &mut Vec<String>) {
    if node.kind() == "identifier" {
        out.push(text(node, src).to_string());
    } else {
        let mut c = node.walk();
        for child in node.named_children(&mut c) {
            collect_js_identifiers(child, src, out);
        }
    }
}

fn parse_js_expr(node: Node, src: &[u8]) -> Expr {
    let ln = line(node);
    match node.kind() {
        "identifier" => Expr::Name {
            name: text(node, src).to_string(),
            line: ln,
        },
        "member_expression" => {
            let full_dotted = flatten_js_member_expression(node, src);
            if let Some(dotted) = full_dotted {
                Expr::Name {
                    name: dotted,
                    line: ln,
                }
            } else {
                let obj = node
                    .child_by_field_name("object")
                    .map(|o| parse_js_expr(o, src))
                    .unwrap_or(Expr::Other { line: ln, children: vec![] });
                let prop = node
                    .child_by_field_name("property")
                    .map(|p| parse_js_expr(p, src))
                    .unwrap_or(Expr::Other { line: ln, children: vec![] });
                Expr::Subscript {
                    value: Box::new(obj),
                    subscript: Box::new(prop),
                    line: ln,
                }
            }
        }
        "subscript_expression" => {
            let obj = node
                .child_by_field_name("object")
                .map(|o| parse_js_expr(o, src))
                .unwrap_or(Expr::Other { line: ln, children: vec![] });
            let index = node
                .child_by_field_name("index")
                .map(|i| parse_js_expr(i, src))
                .unwrap_or(Expr::Other { line: ln, children: vec![] });
            Expr::Subscript {
                value: Box::new(obj),
                subscript: Box::new(index),
                line: ln,
            }
        }
        "call_expression" => {
            let callee = node.child_by_field_name("function");
            let target = match callee {
                Some(c) => parse_js_call_target(c, src),
                None => CallTarget::Name(String::new()),
            };
            let mut args = Vec::new();
            if let Some(arglist) = node.child_by_field_name("arguments") {
                let mut c = arglist.walk();
                for a in arglist.named_children(&mut c) {
                    args.push(parse_js_expr(a, src));
                }
            }
            Expr::Call {
                target,
                args,
                keyword_args: Vec::new(),
                line: ln,
            }
        }
        // `new ClassName(args...)` (Phase 23, design spec 3.2): parsed to the exact same
        // `Expr::Call { CallTarget::Name(class_name), .. }` shape a plain call already produces
        // — `engine::propagate::bind_constructor_call` recognizes a class instantiation purely
        // by that shape plus `class_name` matching a known class, regardless of which language's
        // syntax produced it, so `new` needs no special handling anywhere past this parse step.
        // Only a plain identifier constructor (`new Handler(x)`) is modeled; a computed or
        // member-expression constructor falls back to `Expr::Other` like any other unmodeled
        // shape in this parser.
        "new_expression" => {
            let target = match node.child_by_field_name("constructor") {
                Some(c) if c.kind() == "identifier" => CallTarget::Name(text(c, src).to_string()),
                _ => return Expr::Other { line: ln, children: vec![] },
            };
            let mut args = Vec::new();
            if let Some(arglist) = node.child_by_field_name("arguments") {
                let mut c = arglist.walk();
                for a in arglist.named_children(&mut c) {
                    args.push(parse_js_expr(a, src));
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
                .map(|n| parse_js_expr(n, src));
            let right = node
                .child_by_field_name("right")
                .map(|n| parse_js_expr(n, src));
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
                _ => Expr::Other { line: ln, children: vec![] },
            }
        }
        "template_string" => {
            let mut parts = Vec::new();
            let mut c = node.walk();
            for child in node.children(&mut c) {
                if child.kind() == "template_substitution" {
                    if let Some(inner) = child.named_child(0) {
                        parts.push(FStringPart::Interpolation(parse_js_expr(inner, src)));
                    }
                } else if child.kind() == "string_fragment" || child.kind() == "escape_sequence" {
                    parts.push(FStringPart::Literal(text(child, src).to_string()));
                }
            }
            Expr::FString { parts, line: ln }
        }
        "string" => {
            let raw = text(node, src);
            let cleaned = raw.trim_matches(|c| c == '\'' || c == '"' || c == '`');
            Expr::Literal {
                line: ln,
                text: Some(cleaned.to_string()),
            }
        }
        "number" | "true" | "false" | "null" | "undefined" => Expr::Literal {
            line: ln,
            text: None,
        },
        "array" => {
            let mut elements = Vec::new();
            let mut c = node.walk();
            for child in node.named_children(&mut c) {
                elements.push(parse_js_expr(child, src));
            }
            Expr::Collection { elements, line: ln }
        }
        "object" => {
            let mut entries = Vec::new();
            let mut c = node.walk();
            for child in node.named_children(&mut c) {
                if child.kind() == "pair" {
                    let key = child
                        .child_by_field_name("key")
                        .map(|k| parse_js_expr(k, src))
                        .unwrap_or(Expr::Other { line: ln, children: vec![] });
                    let val = child
                        .child_by_field_name("value")
                        .map(|v| parse_js_expr(v, src))
                        .unwrap_or(Expr::Other { line: ln, children: vec![] });
                    entries.push((key, val));
                } else if child.kind() == "shorthand_property_identifier" {
                    let key = Expr::Name {
                        name: text(child, src).to_string(),
                        line: ln,
                    };
                    let val = key.clone();
                    entries.push((key, val));
                }
            }
            Expr::Dict { entries, line: ln }
        }
        // TypeScript unwrapping nodes
        "as_expression" | "type_assertion" | "satisfies_expression" | "non_null_expression" => {
            if let Some(inner) = node
                .child_by_field_name("expression")
                .or_else(|| node.named_child(0))
            {
                parse_js_expr(inner, src)
            } else {
                Expr::Other { line: ln, children: vec![] }
            }
        }
        "parenthesized_expression" | "await_expression" => {
            if let Some(inner) = node.named_child(0) {
                parse_js_expr(inner, src)
            } else {
                Expr::Other { line: ln, children: vec![] }
            }
        }
        // `cond ? a : b` (FRONT-04): lowered to the same `Expr::BinOp { op: "if_else", .. }`
        // shape Python's `conditional_expression` already uses — `engine::propagate::eval_taint`
        // unions a `BinOp`'s two operands' taint regardless of `op`, so both ternary branches'
        // taint reaches whatever uses the ternary's result, without a dedicated IR variant.
        "ternary_expression" => {
            let cons = node
                .child_by_field_name("consequence")
                .map(|n| parse_js_expr(n, src));
            let alt = node
                .child_by_field_name("alternative")
                .map(|n| parse_js_expr(n, src));
            match (cons, alt) {
                (Some(c), Some(a)) => Expr::BinOp {
                    left: Box::new(c),
                    op: "if_else".to_string(),
                    right: Box::new(a),
                    line: ln,
                },
                (Some(c), None) => c,
                (None, Some(a)) => a,
                _ => Expr::Other { line: ln, children: vec![] },
            }
        }
        // Arrow function / function expression used as a *value* (FRONT-04): a closure/callback
        // literal, lowered to `Expr::Lambda` — the same IR shape Python's `lambda`/nested `def`
        // and Go's `func_literal` all produce — so `engine::propagate`'s `local_closures` call
        // resolution needs no JS-specific handling at all. A concise (non-block) arrow body
        // (`h => exec(cmd)`) becomes a single `Stmt::Return` (its own doc explains why: it
        // drives both "the call's return value is used" and "a sink inside is still detected
        // even if the caller discards the return value" from the one shared engine path).
        "arrow_function" | "function_expression" => {
            let mut params = Vec::new();
            if let Some(p) = node.child_by_field_name("parameter") {
                params.push(text(p, src).to_string());
            } else if let Some(params_node) = node.child_by_field_name("parameters") {
                let mut c = params_node.walk();
                for p in params_node.named_children(&mut c) {
                    match p.kind() {
                        "identifier" => params.push(text(p, src).to_string()),
                        "required_parameter" | "optional_parameter" => {
                            if let Some(pat) = p.child_by_field_name("pattern") {
                                params.push(text(pat, src).to_string());
                            }
                        }
                        _ => {}
                    }
                }
            }
            let mut body = Vec::new();
            if let Some(b) = node.child_by_field_name("body") {
                if b.kind() == "statement_block" {
                    let mut c = b.walk();
                    for s in b.named_children(&mut c) {
                        parse_js_stmt(s, src, &mut body);
                    }
                } else {
                    body.push(Stmt::Return {
                        value: Some(parse_js_expr(b, src)),
                        line: ln,
                    });
                }
            }
            Expr::Lambda { params, body, line: ln }
        }
        _ => other_js_expr_with_children(node, src, ln),
    }
}

/// Generic fallback for an expression kind this frontend doesn't model precisely (FRONT-02):
/// recovers whatever expression-shaped named children the unrecognized Tree-sitter node has as
/// `Expr::Other`'s `children`, so `engine::propagate::eval_taint` still unions their taint.
fn other_js_expr_with_children(node: Node, src: &[u8], ln: usize) -> Expr {
    let mut children = Vec::new();
    let mut c = node.walk();
    for child in node.named_children(&mut c) {
        children.push(parse_js_expr(child, src));
    }
    Expr::Other { line: ln, children }
}

fn parse_js_call_target(node: Node, src: &[u8]) -> CallTarget {
    match node.kind() {
        "identifier" => CallTarget::Name(text(node, src).to_string()),
        "member_expression" => match flatten_js_member_expression(node, src) {
            Some(dotted) => CallTarget::Dotted(dotted),
            None => {
                let object = node.child_by_field_name("object");
                let prop = node.child_by_field_name("property");
                match (object, prop) {
                    (Some(o), Some(p)) => CallTarget::MethodOnExpr {
                        object: Box::new(parse_js_expr(o, src)),
                        attr: text(p, src).to_string(),
                    },
                    _ => CallTarget::Name(String::new()),
                }
            }
        },
        _ => CallTarget::Name(String::new()),
    }
}

fn flatten_js_member_expression(node: Node, src: &[u8]) -> Option<String> {
    let mut parts = Vec::new();
    let mut current = Some(node);
    while let Some(curr) = current {
        // `this.field` (Phase 23, design spec 3.2): `this` is its own tree-sitter node kind
        // (not `identifier`) — without this arm, `this.field` fails to flatten and instead
        // parses as an opaque `Expr::Subscript` over `Expr::Other`, making the read invisible to
        // the taint engine (the same gap Python's `self.field` had before this phase).
        if curr.kind() == "identifier" || curr.kind() == "this" {
            parts.push(text(curr, src).to_string());
            break;
        } else if curr.kind() == "member_expression" {
            let prop = curr.child_by_field_name("property")?;
            parts.push(text(prop, src).to_string());
            current = curr.child_by_field_name("object");
        } else {
            return None;
        }
    }
    parts.reverse();
    Some(parts.join("."))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_javascript_express_route() {
        let code = r#"
const express = require('express');
const app = express();

app.get('/search', (req, res) => {
    const user = req.query.user;
    const query = `SELECT * FROM users WHERE name = '${user}'`;
    db.query(query);
});
"#;
        let file = parse_javascript_file(Path::new("app.js"), code, false).expect("parses");
        assert_eq!(file.functions.len(), 1);
        let f = &file.functions[0];
        assert!(f.name.starts_with("express_route_get"));
        assert_eq!(f.parameters, vec!["req", "res"]);
        assert!(f.route_info.is_some());
        assert_eq!(
            f.route_info.as_ref().unwrap().framework,
            FrameworkType::Express
        );
        assert_eq!(f.route_info.as_ref().unwrap().path, "/search");
        assert_eq!(file.imports.len(), 1);
        assert_eq!(file.imports[0].local_name, "express");
    }

    #[test]
    fn test_parse_typescript_nextjs_api_route() {
        let code = r#"
import { NextApiRequest, NextApiResponse } from 'next';
import { exec } from 'child_process';

export default function handler(req: NextApiRequest, res: NextApiResponse) {
    const cmd = req.query.cmd as string;
    exec(cmd);
}
"#;
        let file =
            parse_javascript_file(Path::new("pages/api/run.ts"), code, true).expect("parses");
        assert_eq!(file.functions.len(), 1);
        let f = &file.functions[0];
        assert_eq!(f.name, "handler");
        assert_eq!(f.parameters, vec!["req", "res"]);
        assert!(f.route_info.is_some());
        assert_eq!(
            f.route_info.as_ref().unwrap().framework,
            FrameworkType::NextJs
        );
        assert_eq!(file.imports.len(), 3); // NextApiRequest, NextApiResponse, exec
    }

    #[test]
    fn test_check_javascript_syntax_rejects_broken_and_parse_is_lenient() {
        let broken = "function ok(x) { eval(x); }\nfunction broken( { return 1;";
        let err = check_javascript_syntax(Path::new("broken.js"), broken, false)
            .expect_err("broken JS should fail strict syntax check");
        assert!(err.message.contains("syntax error"));

        let sf = parse_javascript_file(Path::new("broken.js"), broken, false)
            .expect("parse_javascript_file should remain error-tolerant on partial edits");
        assert!(!sf.functions.is_empty());

        let flow_js = "// @flow\nfunction runFlow(cmd: string): void {\n  eval(cmd);\n}\n";
        let flow_sf = parse_javascript_file(Path::new("flow_app.js"), flow_js, false)
            .expect("// @flow JS file should parse cleanly");
        assert_eq!(flow_sf.functions.len(), 1);
        assert_eq!(flow_sf.functions[0].name, "runFlow");
    }

    #[test]
    fn test_check_typescript_syntax_rejects_syntax_error() {
        let broken = "export function f(x: string { return x;";
        let err = check_javascript_syntax(Path::new("broken.ts"), broken, true)
            .expect_err("broken TS should fail strict syntax check");
        assert!(err.message.contains("syntax error"));
    }

    #[test]
    fn test_parse_typescript_class_abstract_class_and_interface_schemas() {
        let code = r#"
export interface IExecRequest {
    command: string;
    nested?: NestedPayload;
    run(cmd: string): void;
}

export type NestedPayload = {
    subCmd: string;
};

export abstract class BaseDto<T> {
    baseField: string;
    abstract execute(): void;
}

export class CreateUserDto extends BaseDto<string> implements IExecRequest {
    @IsString()
    command: string;
    nested?: NestedPayload;

    constructor(public readonly auditTag: string) {
        super();
    }

    run(cmd: string): void {}
    execute(): void {}
}

@Controller('users')
export class UserController {
    @Post('exec')
    handle(@Body() dto: Readonly<CreateUserDto>) {
        return dto.command;
    }
}
"#;
        let file = parse_javascript_file(Path::new("controller.ts"), code, true).expect("parses");

        let iface_schema = file
            .class_schemas
            .iter()
            .find(|s| s.class_name == "IExecRequest")
            .expect("IExecRequest schema extracted");
        assert_eq!(iface_schema.fields.len(), 2);
        assert_eq!(iface_schema.fields[0].name, "command");
        assert_eq!(iface_schema.fields[0].type_name.as_deref(), Some("string"));
        assert_eq!(iface_schema.fields[1].name, "nested");
        assert_eq!(
            iface_schema.fields[1].type_name.as_deref(),
            Some("NestedPayload")
        );

        let iface_ir = file
            .interfaces
            .iter()
            .find(|i| i.name == "IExecRequest")
            .expect("IExecRequest interface methods extracted");
        assert_eq!(iface_ir.methods, vec!["run".to_string()]);

        let alias_schema = file
            .class_schemas
            .iter()
            .find(|s| s.class_name == "NestedPayload")
            .expect("NestedPayload type alias schema extracted");
        assert_eq!(alias_schema.fields.len(), 1);
        assert_eq!(alias_schema.fields[0].name, "subCmd");

        let base_schema = file
            .class_schemas
            .iter()
            .find(|s| s.class_name == "BaseDto")
            .expect("BaseDto abstract class schema extracted");
        assert_eq!(base_schema.fields.len(), 1);
        assert_eq!(base_schema.fields[0].name, "baseField");

        let dto_schema = file
            .class_schemas
            .iter()
            .find(|s| s.class_name == "CreateUserDto")
            .expect("CreateUserDto class schema extracted");
        let dto_field_names: Vec<&str> =
            dto_schema.fields.iter().map(|f| f.name.as_str()).collect();
        assert!(dto_field_names.contains(&"command"));
        assert!(dto_field_names.contains(&"nested"));
        assert!(dto_field_names.contains(&"auditTag"));

        let run_method = file
            .functions
            .iter()
            .find(|f| f.name == "CreateUserDto.run")
            .expect("CreateUserDto.run method extracted");
        assert_eq!(
            run_method.class_bases,
            vec!["BaseDto".to_string(), "IExecRequest".to_string()]
        );

        let handle_fn = file
            .functions
            .iter()
            .find(|f| f.name == "UserController.handle")
            .expect("UserController.handle method extracted");
        assert_eq!(handle_fn.parameters, vec!["dto".to_string()]);
        assert_eq!(
            handle_fn.param_types,
            vec![Some("CreateUserDto".to_string())]
        );
        let dec_names: Vec<&str> = handle_fn
            .decorators
            .iter()
            .map(|d| d.name.as_str())
            .collect();
        assert!(dec_names.contains(&"Post"));
        assert!(dec_names.contains(&"Body"));
        assert!(dec_names.contains(&"Controller"));
    }
}
