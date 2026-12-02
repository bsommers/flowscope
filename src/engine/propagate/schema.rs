//! Class index, DTO field schema construction, recursive DTO field unpacking, and receiver
//! field AST scanners (`MOD-01`).

use std::collections::{BTreeSet, HashMap};
use std::path::Path;

use crate::engine::naming::{NamingEnvironment, Resolution};
use crate::ir::{CallTarget, Expr, FStringPart, SourceFile, Stmt};

use super::context::{
    BareClassIndex, ClassFieldSchema, ClassIndex, ClassSchemaIndex, FunctionIndex,
};

/// Builds `ClassIndex` from `function_index` — call once per whole scan (mirroring
/// `FunctionIndex` itself, which every caller here already builds once and reuses across every
/// function analyzed), not once per function.
pub fn build_class_index(function_index: &FunctionIndex) -> ClassIndex {
    let mut out: ClassIndex = HashMap::new();
    for ((file, _), fir) in function_index {
        if let Some(class_name) = &fir.class_name {
            out.entry(file.clone())
                .or_default()
                .insert(class_name.clone());
        }
    }
    out
}

/// Builds `ClassSchemaIndex` once per whole scan (mirroring `build_class_index`/
/// `naming::build_class_hierarchy_index`'s own once-per-scan rationale), from two sources per
/// file:
/// - **Declared** (Python dataclass/Pydantic-model/plain-typed-class annotated class-body
///   fields; TypeScript class/interface/type-alias fields; Go struct fields): a direct read of
///   `SourceFile::class_schemas`, which the frontend already resolved this file's own syntax for.
/// - **Constructor-assigned** (a plain class/DTO whose fields are set via `self.field = value`
///   in `__init__`/`constructor`, never class-body-annotated): found by reusing
///   `collect_receiver_field_names` on that method's own already-parsed body — the exact same
///   helper a receiver-field pseudo source is already discovered with elsewhere in this module
///   — rather than re-implementing a second constructor-body walk.
pub fn build_class_schema_index(files: &[SourceFile]) -> ClassSchemaIndex {
    let mut out: ClassSchemaIndex = HashMap::new();
    for f in files {
        let mut per_file: ClassFieldSchema = HashMap::new();
        for schema in &f.class_schemas {
            let entry = per_file.entry(schema.class_name.clone()).or_default();
            for field in &schema.fields {
                entry.push((field.name.clone(), field.type_name.clone()));
            }
        }
        for func in &f.functions {
            if let Some(class_name) = &func.class_name
                && (func.name == "__init__"
                    || func.name == "constructor"
                    || func.name.ends_with(".__init__")
                    || func.name.ends_with(".constructor"))
            {
                let mut dotted_names = BTreeSet::new();
                collect_receiver_field_names(
                    &func.body,
                    func.receiver_var.as_deref(),
                    &mut dotted_names,
                );
                let entry = per_file.entry(class_name.clone()).or_default();
                let already_known: BTreeSet<String> =
                    entry.iter().map(|(name, _)| name.clone()).collect();
                for dotted in dotted_names {
                    if let Some(field) = receiver_field_name(&dotted, func.receiver_var.as_deref())
                        && !already_known.contains(field)
                    {
                        entry.push((field.to_string(), None));
                    }
                }
            }
        }
        if !per_file.is_empty() {
            out.insert(f.path.clone(), per_file);
        }
    }
    out
}

/// A DTO-typed parameter's own schema can only be recursively unpacked this many levels deep
/// (Phase 23, Task 5) — a generous bound for any real-world nested-DTO shape, while still
/// guaranteeing termination regardless of the depth-based `visited` guard below.
pub(super) const MAX_DTO_UNPACK_DEPTH: usize = 8;

/// Slice of `(field_name, declared_field_type)` entries for one class/DTO schema (`EXT-02`).
pub type ClassFieldList = [(String, Option<String>)];

/// Resolves `class_name` (evaluated in `file`) to its `(defining_file, fields)` schema entry
/// across file boundaries via `class_schemas` and `naming` (`EXT-02`).
#[allow(dead_code)]
pub fn resolve_class_schema<'a>(
    class_name: &str,
    file: &'a Path,
    class_schemas: &'a ClassSchemaIndex,
    naming: Option<&NamingEnvironment>,
) -> Option<(&'a Path, &'a ClassFieldList)> {
    resolve_class_schema_with_bare_index(class_name, file, class_schemas, naming, None)
}

/// Resolves `class_name` to its `(defining_file, fields)` schema entry using the precomputed
/// [`BareClassIndex`] when available for O(1) bare-name fallback lookups.
pub fn resolve_class_schema_with_bare_index<'a>(
    class_name: &str,
    file: &'a Path,
    class_schemas: &'a ClassSchemaIndex,
    naming: Option<&NamingEnvironment>,
    bare_index: Option<&BareClassIndex>,
) -> Option<(&'a Path, &'a ClassFieldList)> {
    if let Some(per_file) = class_schemas.get(file)
        && let Some(fields) = per_file.get(class_name)
    {
        return Some((file, fields.as_slice()));
    }

    if let Some(env) = naming {
        if let Some((alias, rest)) = class_name.split_once('.') {
            if let Some(Resolution::Resolved {
                target_file,
                target_name: None,
            }) = env.resolve(file, alias)
            {
                return class_schemas
                    .get_key_value(target_file)
                    .and_then(|(def_path, per_file)| {
                        per_file
                            .get(rest)
                            .map(|fields| (def_path.as_path(), fields.as_slice()))
                    });
            }
        } else if let Some(Resolution::Resolved {
            target_file,
            target_name,
        }) = env.resolve(file, class_name)
        {
            let lookup_name = target_name.as_deref().unwrap_or(class_name);
            return class_schemas
                .get_key_value(target_file)
                .and_then(|(def_path, per_file)| {
                    per_file
                        .get(lookup_name)
                        .map(|fields| (def_path.as_path(), fields.as_slice()))
                });
        }
    }

    let bare_name = class_name.rsplit('.').next().unwrap_or(class_name);
    if let Some(bi) = bare_index {
        let files = bi.schema_files.get(bare_name)?;
        let mut matches: Vec<(&Path, &ClassFieldList)> = files
            .iter()
            .filter_map(|p| {
                let (def_path, per_file) = class_schemas.get_key_value(p)?;
                per_file
                    .get(bare_name)
                    .map(|fields| (def_path.as_path(), fields.as_slice()))
            })
            .collect();
        if let [only] = matches.as_slice() {
            return Some(*only);
        }
        if let Some(parent) = file.parent() {
            let same_dir: Vec<_> = matches
                .iter()
                .copied()
                .filter(|(p, _)| p.parent() == Some(parent))
                .collect();
            if let [only] = same_dir.as_slice() {
                return Some(*only);
            }
        }
        return matches.drain(..).next();
    }

    let mut matches: Vec<(&Path, &ClassFieldList)> = class_schemas
        .iter()
        .filter_map(|(path, per_file)| {
            per_file
                .get(bare_name)
                .map(|fields| (path.as_path(), fields.as_slice()))
        })
        .collect();
    matches.sort_by_key(|(p, _)| *p);
    if let [only] = matches.as_slice() {
        return Some(*only);
    }
    if let Some(parent) = file.parent() {
        let same_dir: Vec<_> = matches
            .iter()
            .copied()
            .filter(|(p, _)| p.parent() == Some(parent))
            .collect();
        if let [only] = same_dir.as_slice() {
            return Some(*only);
        }
    }
    matches.into_iter().next()
}

/// Cross-file recursive DTO field schema collector (`EXT-02`). Resolves the root DTO and any
/// nested field DTO types across file boundaries via [`resolve_class_schema_with_bare_index`].
#[allow(clippy::too_many_arguments)]
pub(super) fn collect_dto_field_names_cross_file(
    class_name: &str,
    file: &Path,
    class_schemas: &ClassSchemaIndex,
    naming: Option<&NamingEnvironment>,
    bare_index: Option<&BareClassIndex>,
    visited: &mut BTreeSet<String>,
    prefix: &str,
    depth: usize,
    out: &mut BTreeSet<String>,
) {
    if depth > MAX_DTO_UNPACK_DEPTH || !visited.insert(class_name.to_string()) {
        return;
    }
    let Some((defining_file, fields)) =
        resolve_class_schema_with_bare_index(class_name, file, class_schemas, naming, bare_index)
    else {
        return;
    };
    for (field_name, field_type) in fields {
        let full = format!("{prefix}.{field_name}");
        out.insert(full.clone());
        if let Some(ty) = field_type
            && resolve_class_schema_with_bare_index(
                ty,
                defining_file,
                class_schemas,
                naming,
                bare_index,
            )
            .is_some()
        {
            collect_dto_field_names_cross_file(
                ty,
                defining_file,
                class_schemas,
                naming,
                bare_index,
                visited,
                &full,
                depth + 1,
                out,
            );
        }
    }
}

/// Recursively collects `"<prefix>.<field>"` (and, for a field whose own declared type also
/// names a known local class in `schema`, `"<prefix>.<field>.<nested_field>"` and deeper) into
/// `out` — the DTO analog of Task 2's `collect_receiver_field_names` pseudo-source seeding, one
/// level up (a *parameter's* nested schema, not a receiver's own fields).
#[allow(dead_code)]
pub(super) fn collect_dto_field_names(
    class_name: &str,
    schema: &ClassFieldSchema,
    visited: &mut BTreeSet<String>,
    prefix: &str,
    depth: usize,
    out: &mut BTreeSet<String>,
) {
    if depth > MAX_DTO_UNPACK_DEPTH || !visited.insert(class_name.to_string()) {
        return;
    }
    let Some(fields) = schema.get(class_name) else {
        return;
    };
    for (field_name, field_type) in fields {
        let full = format!("{prefix}.{field_name}");
        out.insert(full.clone());
        if let Some(ty) = field_type
            && schema.contains_key(ty)
        {
            collect_dto_field_names(ty, schema, visited, &full, depth + 1, out);
        }
    }
}

/// `self.field`/`this.field` -> `Some("field")`; anything else (including a bare `"self"`/
/// `"this"`) -> `None`. `self`/`this` are always recognized (Python's/JS's fixed receiver
/// keyword); `receiver_var`, when supplied, additionally recognizes `<receiver_var>.field` —
/// Go's own per-method receiver identifier (`FunctionIr::receiver_var`), which has no fixed
/// keyword at all (Phase 23, Task 4, design spec 3.4).
pub(crate) fn receiver_field_name<'a>(
    name: &'a str,
    receiver_var: Option<&str>,
) -> Option<&'a str> {
    name.strip_prefix("self.")
        .or_else(|| name.strip_prefix("this."))
        .or_else(|| receiver_var.and_then(|r| name.strip_prefix(&format!("{r}."))))
}

/// Collects every `self.field`/`this.field`/`<receiver_var>.field` dotted name mentioned
/// anywhere in `stmts` — both reads (`Expr::Name`) and assignment targets (`Stmt::Assign.target`,
/// already flattened to the same dotted-string shape by the parser) — used to seed a method's
/// receiver fields as pseudo-sources (see `analyze_for_cwe`).
pub(super) fn collect_receiver_field_names(
    stmts: &[Stmt],
    receiver_var: Option<&str>,
    out: &mut BTreeSet<String>,
) {
    for stmt in stmts {
        match stmt {
            Stmt::Assign { target, value, .. } => {
                if receiver_field_name(target, receiver_var).is_some() {
                    out.insert(target.clone());
                }
                collect_receiver_field_names_expr(value, receiver_var, out);
            }
            Stmt::ExprStmt { expr, .. } => {
                collect_receiver_field_names_expr(expr, receiver_var, out)
            }
            Stmt::Return { value: Some(e), .. } => {
                collect_receiver_field_names_expr(e, receiver_var, out)
            }
            Stmt::Return { value: None, .. } | Stmt::Raise { .. } | Stmt::Other { .. } => {}
            Stmt::With {
                context_expr, body, ..
            } => {
                collect_receiver_field_names_expr(context_expr, receiver_var, out);
                collect_receiver_field_names(body, receiver_var, out);
            }
            Stmt::If {
                cond,
                then_branch,
                else_branch,
                ..
            } => {
                collect_receiver_field_names_expr(cond, receiver_var, out);
                collect_receiver_field_names(then_branch, receiver_var, out);
                collect_receiver_field_names(else_branch, receiver_var, out);
            }
            Stmt::ForEach { iterable, body, .. } => {
                collect_receiver_field_names_expr(iterable, receiver_var, out);
                collect_receiver_field_names(body, receiver_var, out);
            }
            Stmt::Destructure { value, .. } => {
                collect_receiver_field_names_expr(value, receiver_var, out)
            }
        }
    }
}

pub(super) fn collect_receiver_field_names_expr(
    expr: &Expr,
    receiver_var: Option<&str>,
    out: &mut BTreeSet<String>,
) {
    match expr {
        Expr::Name { name, .. } => {
            if receiver_field_name(name, receiver_var).is_some() {
                out.insert(name.clone());
            }
        }
        Expr::Call { target, args, .. } => {
            if let CallTarget::MethodOnExpr { object, .. } = target {
                collect_receiver_field_names_expr(object, receiver_var, out);
            }
            for a in args {
                collect_receiver_field_names_expr(a, receiver_var, out);
            }
        }
        Expr::BinOp { left, right, .. } => {
            collect_receiver_field_names_expr(left, receiver_var, out);
            collect_receiver_field_names_expr(right, receiver_var, out);
        }
        Expr::FString { parts, .. } => {
            for p in parts {
                if let FStringPart::Interpolation(e) = p {
                    collect_receiver_field_names_expr(e, receiver_var, out);
                }
            }
        }
        Expr::Collection { elements, .. } => {
            for e in elements {
                collect_receiver_field_names_expr(e, receiver_var, out);
            }
        }
        Expr::Dict { entries, .. } => {
            for (k, v) in entries {
                collect_receiver_field_names_expr(k, receiver_var, out);
                collect_receiver_field_names_expr(v, receiver_var, out);
            }
        }
        Expr::Subscript {
            value, subscript, ..
        } => {
            collect_receiver_field_names_expr(value, receiver_var, out);
            collect_receiver_field_names_expr(subscript, receiver_var, out);
        }
        Expr::Literal { .. } | Expr::Other { .. } | Expr::Lambda { .. } => {}
    }
}
