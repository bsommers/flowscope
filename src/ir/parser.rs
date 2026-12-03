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

use super::{
    Binding, CallTarget, ClassFieldIr, ClassSchemaIr, DecoratorIr, Expr, FStringPart,
    FrameworkType, FunctionIr, ImportIr, RouteInfo, SourceFile, Stmt, Visibility,
};

#[derive(Debug)]
pub struct ParseError {
    pub message: String,
}

pub fn parse_file(path: &Path, source: &str) -> Result<SourceFile, ParseError> {
    parse_file_with_mode(path, source, true)
}

/// Parses `source` into a `SourceFile` without rejecting files that contain partial Tree-sitter
/// syntax error nodes — used by interactive editor callers (`LspHandler`) so live diagnostics do
/// not disappear while typing an unclosed `(`.
pub fn parse_file_lenient(path: &Path, source: &str) -> Result<SourceFile, ParseError> {
    parse_file_with_mode(path, source, false)
}

fn parse_file_with_mode(
    path: &Path,
    source: &str,
    strict_python_syntax: bool,
) -> Result<SourceFile, ParseError> {
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        match ext {
            "js" | "jsx" | "mjs" | "cjs" => {
                return crate::ir::javascript::parse_javascript_file(path, source, false);
            }
            "ts" | "tsx" => {
                return crate::ir::javascript::parse_javascript_file(path, source, true);
            }
            "go" => {
                return crate::ir::golang::parse_golang_file(path, source);
            }
            _ => {}
        }
    }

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
    if strict_python_syntax && root.has_error() {
        // tree-sitter still produces a best-effort tree on a syntax error; Phase 1 treats a
        // file with any parse error as unparseable for FR-008's per-file isolation, rather
        // than risk analyzing a partially-garbled tree.
        return Err(ParseError {
            message: "syntax error".to_string(),
        });
    }

    let src = source.as_bytes();
    let comment_suppressions = crate::ir::extract_comment_suppressions_map(root, source);
    let mut functions = Vec::new();
    let mut imports = Vec::new();
    let mut top_level_stmts = Vec::new();
    // Phase 23, Task 5 (design spec 3.5): every class's own declared scalar field schema
    // (dataclass/Pydantic-model/plain-typed-class annotated class-body fields) — collected
    // alongside `functions` regardless of the class's own relevance to any other feature (the
    // same "every class matters, not just servicer/Django-view ones" stance Task 2 established
    // for `functions` itself).
    let mut class_schemas = Vec::new();
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        match child.kind() {
            "function_definition" => {
                let mut f = parse_function(child, src);
                let param_defaults = extract_param_defaults(child, src);
                f.route_info = infer_route_info(&f.decorators, &f.parameters, &param_defaults);
                f.visibility = compute_python_visibility(&f.name, f.route_info.as_ref());
                functions.push(f);
            }
            "decorated_definition" => {
                let mut c2 = child.walk();
                for n in child.named_children(&mut c2) {
                    if n.kind() == "function_definition" {
                        let mut function_ir = parse_function(n, src);
                        function_ir.decorators = parse_decorators(child, src);
                        let param_defaults = extract_param_defaults(n, src);
                        function_ir.route_info = infer_route_info(
                            &function_ir.decorators,
                            &function_ir.parameters,
                            &param_defaults,
                        );
                        function_ir.visibility = compute_python_visibility(
                            &function_ir.name,
                            function_ir.route_info.as_ref(),
                        );
                        functions.push(function_ir);
                    } else if n.kind() == "class_definition" {
                        // Phase 23 (design spec 3.2): every class's methods are parsed, not just
                        // gRPC servicer/Django-view classes (Phase 5/6's narrower scope) — a
                        // plain user-defined class's `self.field` mutations are exactly what
                        // this phase's field-sensitive instance summaries need to see, and
                        // `is_relevant_class` previously dropped such a class's methods
                        // entirely (recall bottleneck #3: "Class Instance Field Mutations").
                        let class_decs = parse_decorators(child, src);
                        functions.extend(parse_class_methods(n, src, &class_decs));
                        class_schemas.extend(extract_class_field_schema(n, src));
                    }
                }
            }
            "class_definition" => {
                functions.extend(parse_class_methods(child, src, &[]));
                class_schemas.extend(extract_class_field_schema(child, src));
            }
            "import_statement" => imports.extend(parse_import_statement(child, src)),
            "import_from_statement" => imports.extend(parse_import_from_statement(child, src)),
            "comment" => {}
            _ => top_level_stmts.push(parse_stmt(child, src)),
        }
    }

    Ok(SourceFile {
        path: PathBuf::from(path),
        functions,
        imports,
        top_level_stmts,
        comment_suppressions,
        // Python's ABCs are nominal (`class Foo(SomeABC):`), already fully captured by
        // `class_bases` on each method — no separate structural interface listing needed.
        interfaces: Vec::new(),
        class_schemas,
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

fn compute_python_visibility(name: &str, route_info: Option<&RouteInfo>) -> Visibility {
    if route_info.is_some() {
        return Visibility::Public;
    }
    let bare = name.rsplit('.').next().unwrap_or(name);
    if bare.starts_with('_') {
        Visibility::Private
    } else {
        Visibility::Public
    }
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
    // Phase 23, Task 4 (design spec 3.4): positionally parallel to `parameters` — each push to
    // one is matched by a push to the other, so a caller can always `zip` them. `None` for an
    // untyped parameter (`typed_parameter`'s `type` field is only present when annotated at all
    // — `default_parameter`/plain `identifier` never carry one).
    let mut param_types = Vec::new();
    if let Some(params) = node.child_by_field_name("parameters") {
        let mut c = params.walk();
        for p in params.named_children(&mut c) {
            match p.kind() {
                "identifier" => {
                    parameters.push(text(p, src).to_string());
                    param_types.push(None);
                }
                "default_parameter" | "typed_parameter" | "typed_default_parameter" => {
                    let ty = p
                        .child_by_field_name("type")
                        .map(|t| text(t, src).trim().to_string());
                    if let Some(n) = p.child_by_field_name("name") {
                        parameters.push(text(n, src).to_string());
                        param_types.push(ty);
                    } else if let Some(n) = p.named_child(0)
                        && n.kind() == "identifier"
                    {
                        parameters.push(text(n, src).to_string());
                        param_types.push(ty);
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
        param_types,
        body,
        start_line: line(node),
        decorators: Vec::new(),
        is_servicer_method: false,
        class_bases: Vec::new(),
        route_info: None,
        class_name: None,
        // Python's fixed `self` receiver convention is already what `receiver_field_name`
        // hardcodes — only Go's per-method arbitrary receiver identifier needs this set.
        receiver_var: None,
        visibility: Visibility::Public,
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

fn extract_superclasses(node: tree_sitter::Node, src: &[u8]) -> Vec<String> {
    let mut bases = Vec::new();
    if let Some(superclasses) = node.child_by_field_name("superclasses") {
        let mut c = superclasses.walk();
        for child in superclasses.named_children(&mut c) {
            let sc_text = text(child, src).trim().to_string();
            if !sc_text.is_empty() {
                bases.push(sc_text);
            }
        }
    }
    bases
}

/// Parses methods defined inside a class into `FunctionIr`s with `class_bases` and route info.
fn parse_class_methods(
    node: tree_sitter::Node,
    src: &[u8],
    class_decorators: &[DecoratorIr],
) -> Vec<FunctionIr> {
    let mut methods = Vec::new();
    let bases = extract_superclasses(node, src);
    let is_servicer = is_servicer_class(node, src);
    // Phase 23 (design spec 3.2): the class's own name, carried onto every one of its methods
    // (`FunctionIr::class_name`) — needed to recognize `self`/`this` as a method's receiver and
    // to resolve `obj.method()` back to this class once a caller tracks `obj`'s class.
    let class_name = node
        .child_by_field_name("name")
        .map(|n| text(n, src).to_string());
    if let Some(body) = node.child_by_field_name("body") {
        let mut c = body.walk();
        for child in body.named_children(&mut c) {
            match child.kind() {
                "function_definition" => {
                    let mut f = parse_function(child, src);
                    let param_defaults = extract_param_defaults(child, src);
                    f.class_bases = bases.clone();
                    f.class_name = class_name.clone();
                    f.decorators.extend(class_decorators.iter().cloned());
                    f.route_info = infer_route_info(&f.decorators, &f.parameters, &param_defaults);
                    if f.route_info.is_none() && is_django_class_view(&bases) {
                        f.route_info = infer_class_view_route(&f.name);
                    }
                    f.is_servicer_method = is_servicer;
                    f.visibility = compute_python_visibility(&f.name, f.route_info.as_ref());
                    methods.push(f);
                }
                "decorated_definition" => {
                    let mut c2 = child.walk();
                    if let Some(fn_node) = child
                        .named_children(&mut c2)
                        .find(|n| n.kind() == "function_definition")
                    {
                        let mut f = parse_function(fn_node, src);
                        f.class_bases = bases.clone();
                        f.class_name = class_name.clone();
                        f.decorators = parse_decorators(child, src);
                        f.decorators.extend(class_decorators.iter().cloned());
                        let param_defaults = extract_param_defaults(fn_node, src);
                        f.route_info =
                            infer_route_info(&f.decorators, &f.parameters, &param_defaults);
                        if f.route_info.is_none() && is_django_class_view(&bases) {
                            f.route_info = infer_class_view_route(&f.name);
                        }
                        f.is_servicer_method = is_servicer;
                        f.visibility = compute_python_visibility(&f.name, f.route_info.as_ref());
                        methods.push(f);
                    }
                }
                _ => {}
            }
        }
    }
    methods
}

/// Extracts a class's own *declared* scalar field schema (Phase 23, Task 5, design spec 3.5) —
/// Python dataclass/Pydantic-model/plain-typed-class annotated class-body fields (`field: Type`
/// / `field: Type = default`; tree-sitter's grammar parses both shapes to the same `assignment`
/// node with a `type` field, whether or not `right` is also present). Deliberately does NOT walk
/// method bodies here — a constructor-assigned `self.field = value` name is derived later,
/// engine-side, from the already-parsed `__init__` method's own body (reusing
/// `engine::propagate::collect_receiver_field_names`, the same helper a receiver-field pseudo
/// source is already discovered with elsewhere) — this only captures what the class body itself
/// annotates directly. Returns `None` (rather than an empty schema) when the class declares no
/// annotated field at all, so `SourceFile::class_schemas` only ever carries real schema data.
fn extract_class_field_schema(node: tree_sitter::Node, src: &[u8]) -> Option<ClassSchemaIr> {
    let class_name = node
        .child_by_field_name("name")
        .map(|n| text(n, src).to_string())?;
    let mut fields = Vec::new();
    if let Some(body) = node.child_by_field_name("body") {
        let mut c = body.walk();
        for child in body.named_children(&mut c) {
            if child.kind() != "expression_statement" {
                continue;
            }
            let Some(inner) = child.named_child(0) else {
                continue;
            };
            if inner.kind() != "assignment" {
                continue;
            }
            let Some(left) = inner.child_by_field_name("left") else {
                continue;
            };
            if left.kind() != "identifier" {
                continue;
            }
            let Some(ty_node) = inner.child_by_field_name("type") else {
                continue;
            };
            fields.push(ClassFieldIr {
                name: text(left, src).to_string(),
                type_name: Some(text(ty_node, src).trim().to_string()),
            });
        }
    }
    if fields.is_empty() {
        None
    } else {
        Some(ClassSchemaIr { class_name, fields })
    }
}

fn is_django_class_view(bases: &[String]) -> bool {
    bases.iter().any(|b| {
        b.contains("View") || b.contains("ViewSet") || b.contains("APIView") || b.contains("Mixin")
    })
}

fn infer_class_view_route(method_name: &str) -> Option<RouteInfo> {
    let method_upper = method_name.to_uppercase();
    if ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"].contains(&method_upper.as_str())
    {
        Some(RouteInfo {
            framework: FrameworkType::Django,
            path: format!("/{}", method_name.to_lowercase()),
            methods: vec![method_upper],
            dependencies: Vec::new(),
        })
    } else {
        None
    }
}

fn extract_param_defaults(node: tree_sitter::Node, src: &[u8]) -> Vec<(String, String)> {
    let mut param_defaults = Vec::new();
    if let Some(params) = node.child_by_field_name("parameters") {
        let mut c = params.walk();
        for p in params.named_children(&mut c) {
            match p.kind() {
                "default_parameter" | "typed_parameter" | "typed_default_parameter" => {
                    let mut param_name = String::new();
                    if let Some(n) = p.child_by_field_name("name") {
                        param_name = text(n, src).to_string();
                    } else if let Some(n) = p.named_child(0)
                        && n.kind() == "identifier"
                    {
                        param_name = text(n, src).to_string();
                    }
                    let def_val = p
                        .child_by_field_name("value")
                        .map(|v| text(v, src).to_string())
                        .unwrap_or_default();
                    if !param_name.is_empty() && !def_val.is_empty() {
                        param_defaults.push((param_name, def_val));
                    }
                }
                _ => {}
            }
        }
    }
    param_defaults
}

fn extract_identifiers_from_text(s: &str, out: &mut Vec<String>) {
    let mut current = String::new();
    for c in s.chars() {
        if c.is_alphanumeric() || c == '_' {
            current.push(c);
        } else if !current.is_empty() {
            if !out.contains(&current) {
                out.push(current.clone());
            }
            current.clear();
        }
    }
    if !current.is_empty() && !out.contains(&current) {
        out.push(current);
    }
}

fn infer_route_info(
    decorators: &[DecoratorIr],
    parameters: &[String],
    param_defaults: &[(String, String)],
) -> Option<RouteInfo> {
    // 1. Check for FastAPI decorators
    for d in decorators {
        let name_lower = d.name.to_lowercase();
        let is_fastapi = name_lower.ends_with(".get")
            || name_lower.ends_with(".post")
            || name_lower.ends_with(".put")
            || name_lower.ends_with(".delete")
            || name_lower.ends_with(".patch")
            || name_lower.ends_with(".api_route");

        if is_fastapi {
            let path = d.first_string_arg.clone().unwrap_or_default();
            let mut methods = Vec::new();
            if name_lower.ends_with(".get") {
                methods.push("GET".to_string());
            } else if name_lower.ends_with(".post") {
                methods.push("POST".to_string());
            } else if name_lower.ends_with(".put") {
                methods.push("PUT".to_string());
            } else if name_lower.ends_with(".delete") {
                methods.push("DELETE".to_string());
            } else if name_lower.ends_with(".patch") {
                methods.push("PATCH".to_string());
            }

            let mut dependencies = Vec::new();
            for (k, v) in &d.keyword_args {
                if k == "dependencies" || v.contains("Depends") || v.contains("Security") {
                    extract_identifiers_from_text(v, &mut dependencies);
                }
            }
            for (_, default_val) in param_defaults {
                if default_val.contains("Depends") || default_val.contains("Security") {
                    extract_identifiers_from_text(default_val, &mut dependencies);
                }
            }

            return Some(RouteInfo {
                framework: FrameworkType::FastApi,
                path,
                methods,
                dependencies,
            });
        }
    }

    // 2. Check for Flask route decorators
    for d in decorators {
        let name_lower = d.name.to_lowercase();
        if name_lower.ends_with(".route") {
            let path = d.first_string_arg.clone().unwrap_or_default();
            let mut methods = Vec::new();
            for (k, v) in &d.keyword_args {
                if k == "methods" {
                    for m in &["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"] {
                        if v.to_uppercase().contains(m) {
                            methods.push(m.to_string());
                        }
                    }
                }
            }
            if methods.is_empty() {
                methods.push("GET".to_string());
            }
            return Some(RouteInfo {
                framework: FrameworkType::Flask,
                path,
                methods,
                dependencies: Vec::new(),
            });
        }
    }

    // 3. Check for Django view: decorators or request param
    let is_django_decorator = decorators.iter().any(|d| {
        let n = d.name.as_str();
        n == "api_view"
            || n == "csrf_exempt"
            || n == "require_POST"
            || n == "require_GET"
            || n == "require_http_methods"
            || n == "login_required"
            || n == "permission_required"
            || n == "staff_member_required"
            || n.ends_with(".api_view")
    });

    let has_request_param = parameters
        .first()
        .map(|p| p.as_str() == "request" || p.as_str() == "req")
        .unwrap_or(false);

    if is_django_decorator || has_request_param {
        let mut methods = Vec::new();
        for d in decorators {
            if d.name == "require_POST" {
                methods.push("POST".to_string());
            } else if d.name == "require_GET" {
                methods.push("GET".to_string());
            } else if d.name == "api_view" {
                for m in &["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"] {
                    for arg in &d.arguments {
                        if arg.to_uppercase().contains(m) {
                            methods.push(m.to_string());
                        }
                    }
                }
            }
        }
        let path = decorators
            .iter()
            .find_map(|d| d.first_string_arg.clone())
            .unwrap_or_default();
        return Some(RouteInfo {
            framework: FrameworkType::Django,
            path,
            methods,
            dependencies: Vec::new(),
        });
    }

    None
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

/// Extracts plain string content if the node is a non-interpolated string literal.
fn string_content_of(node: tree_sitter::Node, src: &[u8]) -> Option<String> {
    if node.kind() != "string" {
        return None;
    }
    let mut sc = node.walk();
    let mut parts = Vec::new();
    for child in node.named_children(&mut sc) {
        match child.kind() {
            "string_content" => parts.push(text(child, src).to_string()),
            "interpolation" => return None, // an f-string isn't a plain literal
            _ => {}
        }
    }
    Some(parts.concat())
}

/// The first positional argument's own literal text, when it's a plain (non-interpolated)
/// string — `None` for a keyword argument, an f-string, or any other expression shape.
fn first_string_literal_arg(arglist: tree_sitter::Node, src: &[u8]) -> Option<String> {
    let mut c = arglist.walk();
    let first = arglist.named_children(&mut c).next()?;
    string_content_of(first, src)
}

fn parse_decorator_args(
    arglist: tree_sitter::Node,
    src: &[u8],
) -> (Option<String>, Vec<String>, Vec<(String, String)>) {
    let first_str = first_string_literal_arg(arglist, src);
    let mut positional_args = Vec::new();
    let mut keyword_args = Vec::new();

    let mut c = arglist.walk();
    for child in arglist.named_children(&mut c) {
        if child.kind() == "keyword_argument" {
            let key = child
                .child_by_field_name("name")
                .map(|n| text(n, src).to_string())
                .unwrap_or_default();
            let val = child
                .child_by_field_name("value")
                .map(|v| text(v, src).to_string())
                .unwrap_or_default();
            keyword_args.push((key, val));
        } else {
            let arg_str =
                string_content_of(child, src).unwrap_or_else(|| text(child, src).to_string());
            positional_args.push(arg_str);
        }
    }

    (first_str, positional_args, keyword_args)
}

/// Parses a `decorated_definition`'s own `decorator` children into `DecoratorIr`.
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
        let (name, first_string_arg, arguments, keyword_args) = match expr.kind() {
            "call" => {
                let callee = expr
                    .child_by_field_name("function")
                    .map(|f| decorator_name(f, src))
                    .unwrap_or_default();
                let (first_str, pos, kw) = expr
                    .child_by_field_name("arguments")
                    .map(|a| parse_decorator_args(a, src))
                    .unwrap_or((None, Vec::new(), Vec::new()));
                (callee, first_str, pos, kw)
            }
            _ => (decorator_name(expr, src), None, Vec::new(), Vec::new()),
        };
        out.push(DecoratorIr {
            name,
            first_string_arg,
            arguments,
            keyword_args,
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
        if stmt_node.kind() == "try_statement" {
            if let Some(body) = stmt_node.child_by_field_name("body") {
                out.extend(parse_block(body, src));
            }
            let mut tc = stmt_node.walk();
            for child in stmt_node.named_children(&mut tc) {
                if matches!(child.kind(), "except_clause" | "finally_clause" | "else_clause")
                    && let Some(clause_body) = child.child_by_field_name("body")
                {
                    out.extend(parse_block(clause_body, src));
                }
            }
            continue;
        }
        if stmt_node.kind() == "for_statement" {
            let binding = stmt_node
                .child_by_field_name("left")
                .map(|l| binding_from_pattern(l, src))
                .unwrap_or_else(|| Binding::Name(String::new()));
            let iterable = stmt_node
                .child_by_field_name("right")
                .map(|r| parse_expr(r, src))
                .unwrap_or(Expr::Other { line: line(stmt_node), children: vec![] });
            let body = stmt_node
                .child_by_field_name("body")
                .map(|b| parse_block(b, src))
                .unwrap_or_default();
            out.push(Stmt::ForEach {
                iterable,
                binding,
                body,
                line: line(stmt_node),
            });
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
                return Stmt::Other { line: ln, nested: vec![] };
            };
            // Phase 23 (design spec 3.1): a comprehension used purely for its side effect
            // (`[os.system(x) for x in payload]`) — lower directly, bypassing the opaque
            // `Expr::Other` fallback `parse_expr` would otherwise produce for it.
            if is_comprehension_kind(inner.kind()) {
                return parse_comprehension_stmt(inner, src, ln, None);
            }
            // `cmd += host` (FRONT-03): lowered to `cmd = cmd + host` (`Stmt::Assign` wrapping a
            // `Expr::BinOp`) rather than a dedicated IR variant — `engine::propagate::eval_taint`
            // already unions a `BinOp`'s two operands' taint regardless of `op`, so reusing that
            // shape means the previous value's own taint (e.g. `arg += " -W 1"` where `arg` was
            // already tainted) survives the compound assignment, unlike a plain overwrite would.
            if inner.kind() == "augmented_assignment"
                && let Some(t) = inner.child_by_field_name("left")
                && t.kind() == "identifier"
                && let Some(op_node) = inner.child_by_field_name("operator")
                && let Some(v) = inner.child_by_field_name("right")
            {
                let target_name = text(t, src).to_string();
                let op_text = text(op_node, src);
                let bin_op = op_text.strip_suffix('=').unwrap_or(op_text).to_string();
                return Stmt::Assign {
                    target: target_name.clone(),
                    value: Expr::BinOp {
                        left: Box::new(Expr::Name {
                            name: target_name,
                            line: ln,
                        }),
                        op: bin_op,
                        right: Box::new(parse_expr(v, src)),
                        line: ln,
                    },
                    line: ln,
                };
            }
            if inner.kind() == "assignment" {
                let target = inner.child_by_field_name("left");
                let value = inner.child_by_field_name("right");
                match (target, value) {
                    (Some(t), Some(v)) if t.kind() == "identifier" && is_comprehension_kind(v.kind()) => {
                        parse_comprehension_stmt(v, src, ln, Some(text(t, src).to_string()))
                    }
                    (Some(t), Some(v)) if t.kind() == "identifier" => Stmt::Assign {
                        target: text(t, src).to_string(),
                        value: parse_expr(v, src),
                        line: ln,
                    },
                    // `self.field = value` / `this.field = value` (Phase 23, design spec 3.2):
                    // flattened to a dotted target string via the same `flatten_attribute`
                    // helper an attribute *read* already uses (`parse_expr`'s "attribute" arm) —
                    // reusing the existing member-access IR rather than inventing a new variant.
                    // Previously fell through to `Stmt::Other` (dropped entirely), which is
                    // exactly why an instance field mutation was invisible to the engine.
                    (Some(t), Some(v)) if t.kind() == "attribute" => match flatten_attribute(t, src) {
                        Some(dotted) => Stmt::Assign {
                            target: dotted,
                            value: parse_expr(v, src),
                            line: ln,
                        },
                        None => Stmt::Other { line: ln, nested: vec![] },
                    },
                    // Structured destructuring assignment (design spec 3.1): `a, b = tainted_tuple`.
                    (Some(t), Some(v)) if t.kind() == "pattern_list" => Stmt::Destructure {
                        binding: binding_from_pattern(t, src),
                        value: parse_expr(v, src),
                        line: ln,
                    },
                    _ => Stmt::Other { line: ln, nested: vec![] },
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
            // `alternative` is a `multiple: true` field (tree-sitter-python's node-types.json):
            // an `if`/`elif`/`elif`/.../`else` chain produces one `elif_clause` child per
            // `elif`, plus an optional trailing `else_clause` — `child_by_field_name` only ever
            // returns the *first* of them, which is exactly why every `elif` branch past the
            // first was previously dropped entirely (FRONT-03). `children_by_field_name` walks
            // all of them, lowered into a right-nested `Stmt::If` chain (each `elif`'s own
            // condition/consequence becoming the next nested `If`'s `cond`/`then_branch`, with
            // the chain's final `else_clause`, if any, as the innermost `else_branch`).
            let mut alt_cursor = node.walk();
            let alternatives: Vec<tree_sitter::Node> = node
                .children_by_field_name("alternative", &mut alt_cursor)
                .collect();
            let else_branch = build_elif_chain(&alternatives, src);
            Stmt::If {
                cond: cond_node
                    .map(|c| parse_expr(c, src))
                    .unwrap_or(Expr::Other { line: ln, children: vec![] }),
                cond_identifiers,
                then_branch,
                else_branch,
                line: ln,
            }
        }
        "with_statement" => parse_with(node, src, ln),
        // `while <cond>: <body>` (FRONT-03): lowered to the same `Stmt::If` shape a no-`else`
        // `if` already uses, approximating "the body runs zero or more times" as "the body runs
        // zero or one times" — `engine::propagate::walk_if`'s existing guard-clause handling
        // (clearing `cond_identifiers` when there's no `else_branch`, then unioning that against
        // the then-branch's own exit state) already gives exactly the right conservative taint
        // result for both "loop body never ran" and "loop body ran at least once" without any
        // new engine code: a value only assigned inside the loop body is still seen as possibly
        // tainted after the loop, and the loop condition's own identifiers aren't wrongly
        // treated as cleared by a body that never executes.
        "while_statement" => {
            let cond_node = node.child_by_field_name("condition");
            let mut cond_identifiers = Vec::new();
            if let Some(c) = cond_node {
                collect_identifiers(c, src, &mut cond_identifiers);
            }
            let then_branch = node
                .child_by_field_name("body")
                .map(|b| parse_block(b, src))
                .unwrap_or_default();
            Stmt::If {
                cond: cond_node
                    .map(|c| parse_expr(c, src))
                    .unwrap_or(Expr::Other { line: ln, children: vec![] }),
                cond_identifiers,
                then_branch,
                else_branch: vec![],
                line: ln,
            }
        }
        // `match <subject>: case <pat1>: <body1> case <pat2>: <body2> ...` (FRONT-03): lowered
        // to the same right-nested `Stmt::If` chain `build_elif_chain` already produces for
        // `elif` — each `case`'s own body becomes a nested `If`'s `then_branch`, with the next
        // `case` (recursively) as its `else_branch`, so `engine::propagate` needs no
        // match-specific handling at all. `cond` is a structurally-opaque placeholder (never a
        // `BinOp`/`Call` shape `extract_sanitized_var_from_cond` recognizes, so it never
        // mistakenly clears taint) since match patterns aren't boolean conditions to begin with.
        // A bare single-identifier `case` pattern (not `_`, which binds nothing) is Python's
        // "capture pattern" (PEP 634): it always matches and binds the *whole* subject value to
        // that name, modeled as a `Stmt::Destructure` prepended to that case's own body.
        "match_statement" => {
            let subject = node
                .child_by_field_name("subject")
                .map(|s| parse_expr(s, src))
                .unwrap_or(Expr::Other { line: ln, children: vec![] });
            let mut cases: Vec<tree_sitter::Node> = Vec::new();
            if let Some(body) = node.child_by_field_name("body") {
                let mut c = body.walk();
                for child in body.named_children(&mut c) {
                    if child.kind() == "case_clause" {
                        cases.push(child);
                    }
                }
            }
            build_match_chain(&cases, 0, &subject, src, ln)
        }
        "assert_statement" => {
            let mut cond_identifiers = Vec::new();
            if let Some(c) = node.named_child(0) {
                collect_identifiers(c, src, &mut cond_identifiers);
            }
            Stmt::If {
                cond: node
                    .named_child(0)
                    .map(|c| parse_expr(c, src))
                    .unwrap_or(Expr::Other { line: ln, children: vec![] }),
                cond_identifiers,
                then_branch: vec![Stmt::Raise { line: ln }],
                else_branch: vec![],
                line: ln,
            }
        }
        // Nested `def build(): ...` (FRONT-03): lowered to the same `Stmt::Assign { value:
        // Expr::Lambda, .. }` shape a `lambda` expression produces, so `engine::propagate`'s
        // `local_closures` call-resolution (shared with lambdas and JS/Go closures) needs no
        // Python-specific handling — a later call to this name walks `body` with the call's
        // arguments bound to `params`, and still sees whatever the enclosing function's own
        // scope had tainted at definition time (real Python closure-capture semantics).
        "function_definition" => {
            let name = node
                .child_by_field_name("name")
                .map(|n| text(n, src).to_string())
                .unwrap_or_default();
            if name.is_empty() {
                return Stmt::Other { line: ln, nested: vec![] };
            }
            let mut params = Vec::new();
            if let Some(params_node) = node.child_by_field_name("parameters") {
                let mut c = params_node.walk();
                for p in params_node.named_children(&mut c) {
                    if p.kind() == "identifier" {
                        params.push(text(p, src).to_string());
                    }
                }
            }
            let body = node
                .child_by_field_name("body")
                .map(|b| parse_block(b, src))
                .unwrap_or_default();
            Stmt::Assign {
                target: name,
                value: Expr::Lambda { params, body, line: ln },
                line: ln,
            }
        }
        _ => other_stmt_with_nested(node, src, ln),
    }
}

/// Generic fallback for a statement kind this frontend doesn't model precisely (FRONT-02):
/// recovers any nested `block` child the unrecognized Tree-sitter node structurally has (e.g. an
/// unmodeled compound statement's own body) as `Stmt::Other`'s `nested`, so
/// `engine::propagate::walk_block` still recurses into it instead of a tainted value inside
/// silently vanishing. A construct with no nested block (a bare unrecognized simple statement)
/// still gets an empty `nested`, identical to this fallback's pre-Phase-6 behavior.
fn other_stmt_with_nested(node: tree_sitter::Node, src: &[u8], ln: usize) -> Stmt {
    let mut nested = Vec::new();
    collect_nested_blocks(node, src, &mut nested);
    Stmt::Other { line: ln, nested }
}

/// Recursively searches the *whole* subtree (not just direct children) for a `block` node —
/// e.g. a decorated nested `def` (`decorated_definition` -> `function_definition` -> `block`) or
/// a labeled compound statement wraps its real body two or more levels deep, not as a direct
/// child of the unrecognized outer node. Stops descending once a `block` is found (`parse_block`
/// already recurses into whatever's inside it), so a construct isn't double-counted.
fn collect_nested_blocks(node: tree_sitter::Node, src: &[u8], out: &mut Vec<Stmt>) {
    let mut c = node.walk();
    for child in node.named_children(&mut c) {
        if child.kind() == "block" {
            out.extend(parse_block(child, src));
        } else {
            collect_nested_blocks(child, src, out);
        }
    }
}

/// Builds the right-nested `Stmt::If` chain for an `if_statement`'s `elif`/`else` tail
/// (`if_statement`'s own handling, FRONT-03) — see that call site's comment for why
/// `child_by_field_name("alternative")` alone isn't enough.
fn build_elif_chain(alternatives: &[tree_sitter::Node], src: &[u8]) -> Vec<Stmt> {
    let Some((head, rest)) = alternatives.split_first() else {
        return Vec::new();
    };
    match head.kind() {
        "else_clause" => head
            .child_by_field_name("body")
            .map(|b| parse_block(b, src))
            .unwrap_or_default(),
        "elif_clause" => {
            let ln = line(*head);
            let cond_node = head.child_by_field_name("condition");
            let mut cond_identifiers = Vec::new();
            if let Some(c) = cond_node {
                collect_identifiers(c, src, &mut cond_identifiers);
            }
            let then_branch = head
                .child_by_field_name("consequence")
                .map(|b| parse_block(b, src))
                .unwrap_or_default();
            vec![Stmt::If {
                cond: cond_node
                    .map(|c| parse_expr(c, src))
                    .unwrap_or(Expr::Other { line: ln, children: vec![] }),
                cond_identifiers,
                then_branch,
                else_branch: build_elif_chain(rest, src),
                line: ln,
            }]
        }
        _ => Vec::new(),
    }
}

/// Builds the right-nested `Stmt::If` chain for a `match_statement`'s `case_clause`s
/// (`match_statement`'s own handling, FRONT-03): `cases[idx]`'s own body (plus an optional
/// capture-pattern binding) becomes that nested `If`'s `then_branch`, with the next case
/// (recursively) as its `else_branch`; no case left to try lowers to a true no-op.
fn build_match_chain(
    cases: &[tree_sitter::Node],
    idx: usize,
    subject: &Expr,
    src: &[u8],
    ln: usize,
) -> Stmt {
    let Some(case) = cases.get(idx) else {
        return Stmt::Other { line: ln, nested: vec![] };
    };
    let mut body = case
        .child_by_field_name("consequence")
        .map(|b| parse_block(b, src))
        .unwrap_or_default();
    if let Some(binding_name) = capture_binding_name(*case, src) {
        body.insert(
            0,
            Stmt::Destructure {
                binding: Binding::Name(binding_name),
                value: subject.clone(),
                line: ln,
            },
        );
    }
    Stmt::If {
        cond: Expr::Other { line: ln, children: vec![] },
        cond_identifiers: vec![],
        then_branch: body,
        else_branch: vec![build_match_chain(cases, idx + 1, subject, src, ln)],
        line: ln,
    }
}

/// A `case_clause`'s own capture-pattern binding name, if its (sole, per `case_pattern`'s
/// `node-types.json` schema) pattern is a single-segment `dotted_name` — Python's PEP 634
/// capture pattern, which always matches and binds the whole subject value. `"_"` is the
/// wildcard capture (binds nothing, discarded); a multi-segment dotted name (`Color.RED`) or any
/// other pattern kind (literal, class, sequence, ...) is a value/structural pattern with no
/// binding to recover here.
fn capture_binding_name(case: tree_sitter::Node, src: &[u8]) -> Option<String> {
    let mut c = case.walk();
    for child in case.named_children(&mut c) {
        if child.kind() != "case_pattern" {
            continue;
        }
        let inner = child.named_child(0)?;
        if inner.kind() == "dotted_name" {
            let txt = text(inner, src);
            if !txt.contains('.') && txt != "_" {
                return Some(txt.to_string());
            }
        }
        return None;
    }
    None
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
            (value.unwrap_or(Expr::Other { line: ln, children: vec![] }), alias)
        }
        Some(inner) => (parse_expr(inner, src), None),
        None => (Expr::Other { line: ln, children: vec![] }, None),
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

fn is_comprehension_kind(kind: &str) -> bool {
    matches!(
        kind,
        "list_comprehension" | "set_comprehension" | "dictionary_comprehension"
    )
}

/// Lowers a Python list/set/dictionary comprehension into a synthetic single-iteration
/// element-binding loop (`Stmt::ForEach`, design spec 3.1 "Language-Agnostic Collection
/// Lowering") — the same shape JS's `.map()`/`.filter()`/`.forEach()` lowering (`ir::javascript`)
/// and Go's `for ... range` lowering (`ir::golang`) produce, so `engine::propagate` needs no
/// comprehension-specific code at all. `assign_target` is `Some(name)` when the comprehension is
/// the right-hand side of `name = [...]`/`name = {...}` (the loop body then assigns the element
/// expression to `name` on its one synthetic iteration, so `name` itself ends up tainted exactly
/// when the source collection is); `None` for a bare comprehension statement, where the loop
/// body just evaluates the element expression for its side effect (e.g. a sink call inside it).
///
/// Only the comprehension's first `for` clause is modeled — nested/multi-`for` comprehensions
/// and `if` filter clauses aren't (the filter is simply ignored, which is conservative: the
/// element is still bound and evaluated regardless of whether the filter would have excluded
/// it). Neither shape appears in this task's target corpus.
fn parse_comprehension_stmt(
    comp_node: tree_sitter::Node,
    src: &[u8],
    ln: usize,
    assign_target: Option<String>,
) -> Stmt {
    let mut cursor = comp_node.walk();
    let for_clause = comp_node
        .named_children(&mut cursor)
        .find(|c| c.kind() == "for_in_clause");

    let (binding, iterable) = match for_clause {
        Some(fc) => {
            let binding = fc
                .child_by_field_name("left")
                .map(|l| binding_from_pattern(l, src))
                .unwrap_or_else(|| Binding::Name(String::new()));
            let iterable = fc
                .child_by_field_name("right")
                .map(|r| parse_expr(r, src))
                .unwrap_or(Expr::Other { line: ln, children: vec![] });
            (binding, iterable)
        }
        None => (Binding::Name(String::new()), Expr::Other { line: ln, children: vec![] }),
    };

    let element_expr = comp_node
        .child_by_field_name("body")
        .map(|b| {
            if comp_node.kind() == "dictionary_comprehension" && b.kind() == "pair" {
                let key = b
                    .child_by_field_name("key")
                    .map(|k| parse_expr(k, src))
                    .unwrap_or(Expr::Other { line: ln, children: vec![] });
                let value = b
                    .child_by_field_name("value")
                    .map(|v| parse_expr(v, src))
                    .unwrap_or(Expr::Other { line: ln, children: vec![] });
                Expr::Dict {
                    entries: vec![(key, value)],
                    line: ln,
                }
            } else {
                parse_expr(b, src)
            }
        })
        .unwrap_or(Expr::Other { line: ln, children: vec![] });

    let body = match assign_target {
        Some(target) => vec![Stmt::Assign {
            target,
            value: element_expr,
            line: ln,
        }],
        None => vec![Stmt::ExprStmt {
            expr: element_expr,
            line: ln,
        }],
    };

    Stmt::ForEach {
        iterable,
        binding,
        body,
        line: ln,
    }
}

/// Converts a `for_in_clause`'s `left` field (or an assignment's `pattern_list` target) into a
/// `Binding` — a plain name for a single identifier, or `Binding::Tuple` for `for k, v in ...` /
/// `a, b = ...`. Only simple identifier leaves are modeled (the corpus this task targets never
/// nests a further pattern inside one of these); anything else falls back to a best-effort
/// `Binding::Name` of its own source text.
fn binding_from_pattern(node: tree_sitter::Node, src: &[u8]) -> Binding {
    match node.kind() {
        "pattern_list" | "tuple_pattern" => {
            let mut c = node.walk();
            Binding::Tuple(
                node.named_children(&mut c)
                    .map(|n| binding_from_pattern(n, src))
                    .collect(),
            )
        }
        _ => Binding::Name(text(node, src).to_string()),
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
            let mut keyword_args = Vec::new();
            if let Some(arglist) = node.child_by_field_name("arguments") {
                let mut c = arglist.walk();
                for a in arglist.named_children(&mut c) {
                    if a.kind() == "keyword_argument" {
                        let k = a
                            .child_by_field_name("name")
                            .map(|n| text(n, src).to_string())
                            .unwrap_or_default();
                        let v = a
                            .child_by_field_name("value")
                            .map(|v| text(v, src).to_string())
                            .unwrap_or_default();
                        keyword_args.push((k, v));
                        if let Some(val) = a.child_by_field_name("value") {
                            args.push(parse_expr(val, src));
                        } else {
                            args.push(Expr::Other { line: line(a), children: vec![] });
                        }
                    } else {
                        args.push(parse_expr(a, src));
                    }
                }
            }
            Expr::Call {
                target,
                args,
                keyword_args,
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
                _ => Expr::Other { line: ln, children: vec![] },
            }
        }
        "comparison_operator" => {
            let left = node.named_child(0).map(|n| parse_expr(n, src));
            let right = node.named_child(1).map(|n| parse_expr(n, src));
            let op = if let (Some(l), Some(r)) = (node.named_child(0), node.named_child(1)) {
                let start = l.end_byte();
                let end = r.start_byte();
                std::str::from_utf8(&src[start..end])
                    .unwrap_or("")
                    .trim()
                    .to_string()
            } else {
                String::new()
            };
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
        "string" => parse_string(node, src, ln),
        "list" | "tuple" | "set" => {
            let mut c = node.walk();
            let elements = node
                .named_children(&mut c)
                .map(|e| parse_expr(e, src))
                .collect();
            Expr::Collection { elements, line: ln }
        }
        "dictionary" => {
            let mut entries = Vec::new();
            let mut c = node.walk();
            for child in node.named_children(&mut c) {
                if child.kind() == "pair"
                    && let (Some(k), Some(v)) = (
                        child.child_by_field_name("key"),
                        child.child_by_field_name("value"),
                    )
                {
                    entries.push((parse_expr(k, src), parse_expr(v, src)));
                }
            }
            Expr::Dict { entries, line: ln }
        }
        "attribute" => {
            if let Some(dotted) = flatten_attribute(node, src) {
                Expr::Name {
                    name: dotted,
                    line: ln,
                }
            } else if let Some(obj) = node.child_by_field_name("object") {
                let attr_text = node
                    .child_by_field_name("attribute")
                    .map(|a| text(a, src).to_string());
                Expr::Subscript {
                    value: Box::new(parse_expr(obj, src)),
                    subscript: Box::new(Expr::Literal {
                        line: ln,
                        text: attr_text,
                    }),
                    line: ln,
                }
            } else {
                Expr::Other { line: ln, children: vec![] }
            }
        }
        "subscript" => {
            let val = node.child_by_field_name("value");
            let sub = node.child_by_field_name("subscript");
            match (val, sub) {
                (Some(v), Some(s)) => Expr::Subscript {
                    value: Box::new(parse_expr(v, src)),
                    subscript: Box::new(parse_expr(s, src)),
                    line: ln,
                },
                (Some(v), None) => parse_expr(v, src),
                _ => Expr::Other { line: ln, children: vec![] },
            }
        }
        "true" => Expr::Literal {
            line: ln,
            text: Some("True".to_string()),
        },
        "false" => Expr::Literal {
            line: ln,
            text: Some("False".to_string()),
        },
        "none" => Expr::Literal {
            line: ln,
            text: Some("None".to_string()),
        },
        "integer" | "float" => Expr::Literal {
            line: ln,
            text: Some(text(node, src).to_string()),
        },
        "await" | "parenthesized_expression" => {
            if let Some(inner) = node.named_child(0) {
                parse_expr(inner, src)
            } else {
                Expr::Other { line: ln, children: vec![] }
            }
        }
        "conditional_expression" => {
            let body = node.named_child(0).map(|n| parse_expr(n, src));
            let alt = node.named_child(2).map(|n| parse_expr(n, src));
            match (body, alt) {
                (Some(b), Some(a)) => Expr::BinOp {
                    left: Box::new(b),
                    op: "if_else".to_string(),
                    right: Box::new(a),
                    line: ln,
                },
                (Some(b), None) => b,
                (None, Some(a)) => a,
                _ => Expr::Other { line: ln, children: vec![] },
            }
        }
        // `lambda <params>: <body>` (FRONT-03): a single-expression implicit return is lowered
        // to one `Stmt::Return` so it shares `Expr::Lambda`'s one IR shape with every other
        // frontend's closure syntax — see that variant's own doc for why.
        "lambda" => {
            let mut params = Vec::new();
            if let Some(params_node) = node.child_by_field_name("parameters") {
                let mut c = params_node.walk();
                for p in params_node.named_children(&mut c) {
                    if p.kind() == "identifier" {
                        params.push(text(p, src).to_string());
                    }
                }
            }
            let body = node
                .child_by_field_name("body")
                .map(|b| vec![Stmt::Return { value: Some(parse_expr(b, src)), line: ln }])
                .unwrap_or_default();
            Expr::Lambda { params, body, line: ln }
        }
        _ => other_expr_with_children(node, src, ln),
    }
}

/// Generic fallback for an expression kind this frontend doesn't model precisely (FRONT-02):
/// recovers whatever *expression-shaped* named children the unrecognized Tree-sitter node has
/// (e.g. a set literal's elements, a comprehension's element expression) as `Expr::Other`'s
/// `children`, so `engine::propagate::eval_taint` still unions their taint instead of a tainted
/// value passed through an unmodeled expression silently vanishing. A node with no named
/// children (or none that parse as anything taint-relevant) still gets an empty `children`,
/// identical to this fallback's pre-Phase-6 behavior.
fn other_expr_with_children(node: tree_sitter::Node, src: &[u8], ln: usize) -> Expr {
    let mut children = Vec::new();
    let mut c = node.walk();
    for child in node.named_children(&mut c) {
        children.push(parse_expr(child, src));
    }
    Expr::Other { line: ln, children }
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
                    .unwrap_or(Expr::Other { line: ln, children: vec![] });
                parts.push(FStringPart::Interpolation(inner));
            }
            _ => {}
        }
    }
    if has_interpolation {
        Expr::FString { parts, line: ln }
    } else {
        let text_val = if parts.is_empty() {
            let raw = text(node, src);
            raw.trim_matches('\'').trim_matches('"').to_string()
        } else {
            parts
                .iter()
                .map(|p| match p {
                    FStringPart::Literal(s) => s.as_str(),
                    FStringPart::Interpolation(_) => "",
                })
                .collect::<String>()
        };
        Expr::Literal {
            line: ln,
            text: Some(text_val),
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
    fn non_servicer_class_methods_are_parsed_with_no_route_info() {
        // Phase 23 (design spec 3.2, "Field-Sensitive Class Instance Summaries"): a plain
        // class's methods used to be dropped entirely here (recall bottleneck #3 — a
        // `self.field` mutation in one method was invisible to a sink in another because the
        // *method itself* was never even parsed as a function). This class isn't a gRPC
        // servicer or Django view, so it still gets neither `is_servicer_method` nor
        // `route_info` — only the previous "drop the method outright" behavior changed.
        let code = r#"
class RegularClass:
    def some_method(self, x):
        pass
"#;
        let file = parse_file(Path::new("regular.py"), code).expect("should parse");
        assert_eq!(file.functions.len(), 1);
        let f = &file.functions[0];
        assert_eq!(f.name, "some_method");
        assert_eq!(f.class_name.as_deref(), Some("RegularClass"));
        assert!(!f.is_servicer_method);
        assert!(f.route_info.is_none());
    }

    #[test]
    fn test_fastapi_route_and_dependencies_extracted() {
        let code = r#"
@router.delete("/items/{item_id}", dependencies=[Depends(require_admin)])
def delete_item(item_id: int, current_user: User = Depends(get_current_user)):
    pass
"#;
        let file = parse_file(Path::new("api.py"), code).expect("should parse");
        assert_eq!(file.functions.len(), 1);
        let f = &file.functions[0];
        let r = f.route_info.as_ref().expect("has route info");
        assert_eq!(r.framework, FrameworkType::FastApi);
        assert_eq!(r.path, "/items/{item_id}");
        assert_eq!(r.methods, vec!["DELETE"]);
        assert!(r.dependencies.contains(&"Depends".to_string()));
        assert!(r.dependencies.contains(&"require_admin".to_string()));
        assert!(r.dependencies.contains(&"get_current_user".to_string()));
    }

    #[test]
    fn test_django_view_extracted() {
        let code = r#"
@login_required
def user_view(request, user_id):
    pass
"#;
        let file = parse_file(Path::new("views.py"), code).expect("should parse");
        assert_eq!(file.functions.len(), 1);
        let f = &file.functions[0];
        let r = f.route_info.as_ref().expect("has route info");
        assert_eq!(r.framework, FrameworkType::Django);
    }

    #[test]
    fn test_flask_route_extracted() {
        let code = r#"
@app.route("/api/v1/resource", methods=["POST", "PUT"])
def handler():
    pass
"#;
        let file = parse_file(Path::new("app.py"), code).expect("should parse");
        assert_eq!(file.functions.len(), 1);
        let f = &file.functions[0];
        let r = f.route_info.as_ref().expect("has route info");
        assert_eq!(r.framework, FrameworkType::Flask);
        assert_eq!(r.path, "/api/v1/resource");
        assert_eq!(r.methods, vec!["POST", "PUT"]);
    }

    #[test]
    fn test_keyword_argument_value_parsed() {
        let code = r#"
def test_func():
    task.apply_async(args=[user_id], kwargs={"id": 123})
"#;
        let file = parse_file(Path::new("test.py"), code).expect("should parse");
        assert_eq!(file.functions.len(), 1);
        let f = &file.functions[0];
        assert_eq!(f.body.len(), 1);
        if let Stmt::ExprStmt {
            expr: Expr::Call { target, args, .. },
            ..
        } = &f.body[0]
        {
            assert_eq!(target, &CallTarget::Dotted("task.apply_async".to_string()));
            assert_eq!(args.len(), 2);
            assert!(matches!(&args[0], Expr::Collection { elements, .. } if elements.len() == 1));
        } else {
            panic!("Expected Call expression statement");
        }
    }
}
