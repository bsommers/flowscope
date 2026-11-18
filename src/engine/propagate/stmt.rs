//! Statement block walker, destructuring/ForEach pattern binding, branch guard sanitization,
//! and constant-specialized block walking (`MOD-01`).

use std::collections::{BTreeSet, HashMap};

use crate::ir::{Binding, CallTarget, Expr, Stmt};

use super::context::{Ctx, ReturnHit, TaintValue, Tainted};
use super::expr::{eval_taint, maybe_bind_cli_flag_var};
use super::receiver::{bind_constructor_call, is_known_class, maybe_chain_receiver_call};
use super::sinks::{
    check_sinks_in_expr, emit_finding, is_string_building_shape, resolve_call, sink_is_return_value,
};

/// Walks one block, mutating `tainted` in place and appending any findings to `ctx.findings`.
/// Returns whether this block unconditionally exits (`raise`/`return` reached) — used by `If`
/// handling to decide how to fold branch-local taint state back into the continuation.
pub(super) fn walk_block(stmts: &[Stmt], tainted: &mut Tainted, ctx: &mut Ctx) -> bool {
    for stmt in stmts {
        match stmt {
            Stmt::Assign {
                target,
                value,
                line,
            } => {
                check_sinks_in_expr(value, tainted, ctx);
                if let Expr::Dict { entries, .. } = value {
                    for (k, v) in entries {
                        if let Expr::Literal {
                            text: Some(key_str),
                            ..
                        } = k
                        {
                            let key_name1 = format!("{target}[\"{key_str}\"]");
                            let key_name2 = format!("{target}['{key_str}']");
                            if let Some(tv) = eval_taint(v, tainted, ctx) {
                                let node = ctx.dfg.record(
                                    Some(tv.node),
                                    *line,
                                    ctx.func_name.to_string(),
                                    ctx.file.to_path_buf(),
                                    format!("propagator: assigned to '{key_name1}'"),
                                );
                                tainted.insert(
                                    key_name1.clone(),
                                    TaintValue {
                                        node,
                                        params: tv.params.clone(),
                                    },
                                );
                                tainted.insert(
                                    key_name2,
                                    TaintValue {
                                        node,
                                        params: tv.params,
                                    },
                                );
                            } else {
                                tainted.remove(&key_name1);
                                tainted.remove(&key_name2);
                            }
                        }
                    }
                }
                match eval_taint(value, tainted, ctx) {
                    Some(tv) => {
                        let node = ctx.dfg.record(
                            Some(tv.node),
                            *line,
                            ctx.func_name.to_string(),
                            ctx.file.to_path_buf(),
                            format!("propagator: assigned to '{target}'"),
                        );
                        tainted.insert(
                            target.clone(),
                            TaintValue {
                                node,
                                params: tv.params,
                            },
                        );
                    }
                    None => {
                        tainted.remove(target);
                    }
                }
                if let Expr::Call {
                    target: call_target,
                    args,
                    ..
                } = value
                {
                    let ctor_class = match call_target {
                        CallTarget::Name(class_name) if is_known_class(class_name, ctx) => {
                            Some(class_name.as_str())
                        }
                        CallTarget::Dotted(class_name) if is_known_class(class_name, ctx) => {
                            Some(class_name.as_str())
                        }
                        _ => None,
                    };
                    if let Some(class_name) = ctor_class {
                        bind_constructor_call(target, class_name, args, *line, tainted, ctx);
                    }
                }
                maybe_chain_receiver_call(value, *line, tainted, ctx);
                track_assign_facts(target, value, ctx);
            }
            Stmt::ExprStmt { expr, line } => {
                forget_mutated_const_container(expr, ctx);
                check_sinks_in_expr(expr, tainted, ctx);
                maybe_chain_receiver_call(expr, *line, tainted, ctx);
                maybe_bind_cli_flag_var(expr, *line, tainted, ctx);
            }
            Stmt::Return {
                value: Some(expr),
                line,
            } => {
                check_sinks_in_expr(expr, tainted, ctx);
                maybe_chain_receiver_call(expr, *line, tainted, ctx);
                let tv = eval_taint(expr, tainted, ctx);
                let is_str_ret = is_string_building_shape(expr)
                    || match expr {
                        Expr::Call { target, args, .. } => {
                            if let (Some(fi), Some(sums)) =
                                (ctx.world.function_index, ctx.world.summaries)
                            {
                                if let Some((callee_file, name, _, _)) = resolve_call(
                                    target,
                                    args,
                                    ctx.file,
                                    fi,
                                    ctx.world.naming,
                                    ctx.world.contracts,
                                    Some(&ctx.world.rules.custom_dispatch_methods),
                                    Some(&ctx.world.rules.custom_queue_methods),
                                ) {
                                    sums.get(&(callee_file, name, ctx.cwe_id.to_string()))
                                        .is_some_and(|s| {
                                            s.param_sink_paths.values().any(|v| !v.is_empty())
                                        })
                                } else {
                                    false
                                }
                            } else {
                                false
                            }
                        }
                        _ => false,
                    };
                if sink_is_return_value(ctx.world.rules, ctx.cwe_id)
                    && is_str_ret
                    && let Some(t) = &tv
                {
                    emit_finding(
                        ctx,
                        t.clone(),
                        *line,
                        "sink: function return value".to_string(),
                    );
                }
                if let Some(t) = tv {
                    let path = ctx.dfg.path_to(t.node);
                    ctx.return_hits.push(ReturnHit {
                        params: t.params,
                        path,
                    });
                }
                return true;
            }
            Stmt::Return { value: None, .. } | Stmt::Raise { .. } => return true,
            Stmt::With {
                context_expr,
                target,
                body,
                line,
            } => {
                check_sinks_in_expr(context_expr, tainted, ctx);
                match eval_taint(context_expr, tainted, ctx) {
                    Some(tv) => {
                        if let Some(name) = target {
                            let node = ctx.dfg.record(
                                Some(tv.node),
                                *line,
                                ctx.func_name.to_string(),
                                ctx.file.to_path_buf(),
                                format!("propagator: bound to '{name}'"),
                            );
                            tainted.insert(
                                name.clone(),
                                TaintValue {
                                    node,
                                    params: tv.params,
                                },
                            );
                        }
                    }
                    None => {
                        if let Some(name) = target {
                            tainted.remove(name);
                        }
                    }
                }
                if walk_block(body, tainted, ctx) {
                    return true;
                }
            }
            Stmt::If {
                cond,
                cond_identifiers,
                then_branch,
                else_branch,
                ..
            } => {
                if walk_if(
                    cond,
                    cond_identifiers,
                    then_branch,
                    else_branch,
                    tainted,
                    ctx,
                ) {
                    return true;
                }
            }
            Stmt::Other { .. } => {}
            Stmt::ForEach {
                iterable,
                binding,
                body,
                line,
            } => {
                check_sinks_in_expr(iterable, tainted, ctx);
                let source_taint = eval_taint(iterable, tainted, ctx);
                bind_pattern(binding, source_taint.as_ref(), *line, tainted, ctx);
                if walk_block(body, tainted, ctx) {
                    return true;
                }
            }
            Stmt::Destructure {
                binding,
                value,
                line,
            } => {
                check_sinks_in_expr(value, tainted, ctx);
                let source_taint = eval_taint(value, tainted, ctx);
                bind_pattern(binding, source_taint.as_ref(), *line, tainted, ctx);
            }
        }
    }
    false
}

/// Binds every leaf name in `binding` to `source`'s taint (or clears it if `source` is `None`)
/// — the single generic mechanism both `Stmt::ForEach` and `Stmt::Destructure` share (design
/// spec 3.1).
pub(super) fn bind_pattern(
    binding: &Binding,
    source: Option<&TaintValue>,
    line: usize,
    tainted: &mut Tainted,
    ctx: &mut Ctx,
) {
    match binding {
        Binding::Name(name) => {
            if name.is_empty() {
                return;
            }
            match source {
                Some(tv) => {
                    let node = ctx.dfg.record(
                        Some(tv.node),
                        line,
                        ctx.func_name.to_string(),
                        ctx.file.to_path_buf(),
                        format!("propagator: bound to '{name}'"),
                    );
                    tainted.insert(
                        name.clone(),
                        TaintValue {
                            node,
                            params: tv.params.clone(),
                        },
                    );
                }
                None => {
                    tainted.remove(name);
                }
            }
        }
        Binding::Tuple(items) => {
            for item in items {
                bind_pattern(item, source, line, tainted, ctx);
            }
        }
        Binding::Fields(fields) => {
            for (_field_name, sub_binding) in fields {
                bind_pattern(sub_binding, source, line, tainted, ctx);
            }
        }
    }
}

pub(super) fn extract_sanitized_var_from_cond(cond: &Expr, tainted: &Tainted) -> Option<String> {
    match cond {
        Expr::BinOp {
            left, op, right, ..
        } => {
            if op == "in" {
                if let Expr::Name { name, .. } = &**left
                    && tainted.contains_key(name)
                {
                    return Some(name.clone());
                }
                if let Expr::Name { name, .. } = &**right
                    && tainted.contains_key(name)
                {
                    return Some(name.clone());
                }
            }
        }
        Expr::Call { target, args, .. } => {
            let is_containment = match target {
                CallTarget::MethodOnExpr { attr, .. } => {
                    attr == "contains"
                        || attr == "has"
                        || attr == "includes"
                        || attr == "test"
                        || attr == "match"
                        || attr == "is_match"
                }
                CallTarget::Dotted(d) => {
                    d.ends_with(".contains")
                        || d.ends_with(".has")
                        || d.ends_with(".includes")
                        || d.starts_with("re.")
                        || d.starts_with("regexp.")
                }
                CallTarget::Name(n) => {
                    n == "contains"
                        || n == "has"
                        || n == "includes"
                        || n == "is_match"
                        || n == "match"
                }
            };
            if is_containment {
                for a in args {
                    if let Expr::Name { name, .. } = a
                        && tainted.contains_key(name)
                    {
                        return Some(name.clone());
                    }
                }
            }
        }
        _ => {}
    }
    None
}

pub(super) fn walk_if(
    cond: &Expr,
    cond_identifiers: &[String],
    then_branch: &[Stmt],
    else_branch: &[Stmt],
    tainted: &mut Tainted,
    ctx: &mut Ctx,
) -> bool {
    // Constant-condition pruning: a literal-falsy condition never runs the then-branch, a
    // literal-truthy one never runs the else-branch.
    match const_condition_truth(cond) {
        Some(false) => return walk_block(else_branch, tainted, ctx),
        Some(true) => return walk_block(then_branch, tainted, ctx),
        None => {}
    }

    let pre_if = tainted.clone();
    let then_validated = allowlist_validated_names(cond, true, ctx);
    let else_validated = allowlist_validated_names(cond, false, ctx);

    let mut then_state = pre_if.clone();
    clear_validated(&mut then_state, &then_validated, ctx);
    if let Some(sanitized_var) = extract_sanitized_var_from_cond(cond, &pre_if) {
        let mut cleared_params = BTreeSet::new();
        if let Some(tv) = then_state.get(&sanitized_var) {
            cleared_params.extend(tv.params.iter().cloned());
        }
        cleared_params.insert(sanitized_var.clone());
        then_state.retain(|name, tv| {
            !cleared_params.contains(name) && !tv.params.iter().any(|p| cleared_params.contains(p))
        });
    }

    let then_terminal = walk_block(then_branch, &mut then_state, ctx);

    let (after_if, after_terminal) = if else_branch.is_empty() {
        let mut guard_state = pre_if.clone();
        let mut cleared_params = BTreeSet::new();
        // A denylist containment check (`"169.254.169.254" in parsed.netloc`) proves nothing
        // about the value, so it must not trigger the blanket guard-clause clearing.
        let identifiers: &[String] = if is_literal_containment_check(cond) {
            &[]
        } else {
            cond_identifiers
        };
        for name in identifiers {
            if let Some(tv) = pre_if.get(name) {
                cleared_params.extend(tv.params.iter().cloned());
            }
            cleared_params.insert(name.clone());
        }
        guard_state.retain(|name, tv| {
            !cleared_params.contains(name) && !tv.params.iter().any(|p| cleared_params.contains(p))
        });
        clear_validated(&mut guard_state, &else_validated, ctx);
        if then_terminal {
            (guard_state, false)
        } else {
            (union_tainted(&guard_state, &then_state), false)
        }
    } else {
        let mut else_state = pre_if.clone();
        clear_validated(&mut else_state, &else_validated, ctx);
        let else_terminal = walk_block(else_branch, &mut else_state, ctx);
        match (then_terminal, else_terminal) {
            (true, true) => (HashMap::new(), true),
            (true, false) => (else_state, false),
            (false, true) => (then_state, false),
            (false, false) => (union_tainted(&then_state, &else_state), false),
        }
    };

    *tainted = after_if;
    after_terminal
}

/// Statically evaluates a literal condition: `False`/`None`/`0` -> `Some(false)`,
/// `True`/non-zero number -> `Some(true)`, anything else -> `None` (unknown).
fn const_condition_truth(cond: &Expr) -> Option<bool> {
    let Expr::Literal { text: Some(t), .. } = cond else {
        return None;
    };
    match t.as_str() {
        "False" | "None" => Some(false),
        "True" => Some(true),
        other => other.parse::<f64>().ok().map(|n| n != 0.0),
    }
}

/// `"literal" in value` / `"literal" not in value`: a substring/denylist probe, not an allowlist.
fn is_literal_containment_check(cond: &Expr) -> bool {
    matches!(
        cond,
        Expr::BinOp { left, op, .. }
            if (op == "in" || op == "not in") && matches!(**left, Expr::Literal { .. })
    )
}

/// Whether `expr` is a constant allowlist: an inline literal collection/dict, or a name bound to
/// a constant literal container.
fn is_const_allowlist(expr: &Expr, ctx: &Ctx) -> bool {
    match expr {
        Expr::Name { name, .. } => ctx.const_containers.contains(name),
        other => crate::ir::parser::is_const_literal_container(other),
    }
}

/// Names whose value is proven to be a member of a constant allowlist on the path where `cond`
/// evaluates to `truth`: `x in ALLOWED` (true path), `x not in ALLOWED` (false path), `and`
/// (true path: both sides hold) and `or` (false path: both sides fail). Anything else
/// (denylists, `startswith`, `==`, an `or` on its true path) proves nothing.
fn allowlist_validated_names(cond: &Expr, truth: bool, ctx: &Ctx) -> Vec<String> {
    let Expr::BinOp {
        left, op, right, ..
    } = cond
    else {
        return Vec::new();
    };
    match (op.as_str(), truth) {
        ("in", true) | ("not in", false) => {
            if let Expr::Name { name, .. } = &**left
                && is_const_allowlist(right, ctx)
            {
                return vec![name.clone()];
            }
            Vec::new()
        }
        ("and", true) | ("or", false) => {
            let mut v = allowlist_validated_names(left, truth, ctx);
            v.extend(allowlist_validated_names(right, truth, ctx));
            v
        }
        _ => Vec::new(),
    }
}

/// Resolves `name` (possibly a dotted field like `parsed.hostname`) to the root value it was
/// derived from via URL parsing, or `name` itself.
fn derived_root(name: &str, ctx: &Ctx) -> String {
    let mut cur = name.to_string();
    for _ in 0..8 {
        if let Some(root) = ctx.derived_from.get(&cur) {
            cur = root.clone();
            continue;
        }
        if let Some((base, _)) = cur.split_once('.')
            && let Some(root) = ctx.derived_from.get(base)
        {
            cur = root.clone();
            continue;
        }
        break;
    }
    cur
}

/// Clears taint on each validated name, on the root it was derived from, and on everything
/// sharing the cleared names' contributing parameters.
fn clear_validated(state: &mut Tainted, validated: &[String], ctx: &Ctx) {
    if validated.is_empty() {
        return;
    }
    let mut cleared: BTreeSet<String> = BTreeSet::new();
    for name in validated {
        let root = derived_root(name, ctx);
        for n in [name.clone(), root] {
            if let Some(tv) = state.get(&n) {
                cleared.extend(tv.params.iter().cloned());
            }
            cleared.insert(n);
        }
    }
    // Everything derived from a cleared root (`parsed`, `host`, ...) is validated with it.
    for (d, root) in &ctx.derived_from {
        if cleared.contains(root) {
            cleared.insert(d.clone());
        }
    }
    state.retain(|name, tv| {
        !cleared.contains(name) && !tv.params.iter().any(|p| cleared.contains(p))
    });
}

/// `TABLE.update(...)` / `.add(...)` / `.append(...)` etc. on a tracked constant container
/// makes it non-constant from here on.
fn forget_mutated_const_container(expr: &Expr, ctx: &mut Ctx) {
    if let Expr::Call {
        target: CallTarget::Dotted(d),
        ..
    } = expr
        && let Some((base, method)) = d.rsplit_once('.')
        && matches!(
            method,
            "update" | "add" | "append" | "extend" | "insert" | "setdefault" | "pop" | "clear"
        )
    {
        ctx.const_containers.remove(base);
    }
}

/// Records per-assignment facts the branch analysis needs: whether `target` now names a constant
/// literal container, and whether it is a URL-parse-derived view of another name.
fn track_assign_facts(target: &str, value: &Expr, ctx: &mut Ctx) {
    // Mutating a tracked container through a subscript/attribute store disqualifies it.
    let stores_into: Vec<String> = ctx
        .const_containers
        .iter()
        .filter(|c| target.starts_with(&format!("{c}[")) || target.starts_with(&format!("{c}.")))
        .cloned()
        .collect();
    for c in stores_into {
        ctx.const_containers.remove(&c);
    }
    if crate::ir::parser::is_const_literal_container(value) {
        ctx.const_containers.insert(target.to_string());
    } else {
        ctx.const_containers.remove(target);
    }

    ctx.derived_from.remove(target);
    match value {
        Expr::Call {
            target: CallTarget::Name(n) | CallTarget::Dotted(n),
            args,
            ..
        } if n == "urlparse"
            || n == "urlsplit"
            || n.ends_with(".urlparse")
            || n.ends_with(".urlsplit") =>
        {
            if let Some(Expr::Name { name, .. }) = args.first() {
                let root = derived_root(name, ctx);
                if root != target {
                    ctx.derived_from.insert(target.to_string(), root);
                }
            }
        }
        Expr::Name { name, .. } => {
            if let Some((base, field)) = name.split_once('.')
                && matches!(field, "hostname" | "netloc" | "scheme" | "port" | "path")
                && ctx.derived_from.contains_key(base)
            {
                let root = derived_root(base, ctx);
                if root != target {
                    ctx.derived_from.insert(target.to_string(), root);
                }
            }
        }
        _ => {}
    }
}

pub(super) fn union_tainted(a: &Tainted, b: &Tainted) -> Tainted {
    let mut out = a.clone();
    for (k, v) in b {
        out.entry(k.clone()).or_insert_with(|| v.clone());
    }
    out
}

pub(super) fn walk_specialized_block(
    stmts: &[Stmt],
    tainted: &mut Tainted,
    constants: &HashMap<String, bool>,
    ctx: &mut Ctx,
) -> (bool, Option<TaintValue>) {
    for stmt in stmts {
        match stmt {
            Stmt::Assign {
                target,
                value,
                line,
            } => {
                check_sinks_in_expr(value, tainted, ctx);
                if let Expr::Literal { text: Some(t), .. } = value
                    && t == "True"
                {
                    let _ = constants;
                }
                if let Some(tv) = eval_taint(value, tainted, ctx) {
                    let node = ctx.dfg.record(
                        Some(tv.node),
                        *line,
                        ctx.func_name.to_string(),
                        ctx.file.to_path_buf(),
                        format!("assignment: to '{target}'"),
                    );
                    tainted.insert(
                        target.clone(),
                        TaintValue {
                            node,
                            params: tv.params,
                        },
                    );
                } else {
                    tainted.remove(target);
                }
            }
            Stmt::ExprStmt { expr, .. } => {
                check_sinks_in_expr(expr, tainted, ctx);
            }
            Stmt::Return {
                value: Some(expr), ..
            } => {
                check_sinks_in_expr(expr, tainted, ctx);
                let tv = eval_taint(expr, tainted, ctx);
                return (true, tv);
            }
            Stmt::Return { value: None, .. } | Stmt::Raise { .. } => return (true, None),
            Stmt::If {
                cond,
                cond_identifiers: _,
                then_branch,
                else_branch,
                ..
            } => {
                let mut is_true_branch: Option<bool> = None;
                if let Expr::Name { name, .. } = cond
                    && let Some(&b) = constants.get(name)
                {
                    is_true_branch = Some(b);
                }
                match is_true_branch {
                    Some(true) => {
                        let (term, ret) =
                            walk_specialized_block(then_branch, tainted, constants, ctx);
                        if term {
                            return (true, ret);
                        }
                    }
                    Some(false) => {
                        let (term, ret) =
                            walk_specialized_block(else_branch, tainted, constants, ctx);
                        if term {
                            return (true, ret);
                        }
                    }
                    None => {
                        let mut then_state = tainted.clone();
                        let (t_term, t_ret) =
                            walk_specialized_block(then_branch, &mut then_state, constants, ctx);
                        let mut else_state = tainted.clone();
                        let (e_term, e_ret) =
                            walk_specialized_block(else_branch, &mut else_state, constants, ctx);
                        match (t_term, e_term) {
                            (true, true) => return (true, t_ret.or(e_ret)),
                            (true, false) => *tainted = else_state,
                            (false, true) => *tainted = then_state,
                            (false, false) => *tainted = union_tainted(&then_state, &else_state),
                        }
                    }
                }
            }
            _ => {}
        }
    }
    (false, None)
}
