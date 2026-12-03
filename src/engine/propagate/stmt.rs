//! Statement block walker, destructuring/ForEach pattern binding, branch guard sanitization,
//! and constant-specialized block walking (`MOD-01`).

use std::collections::{BTreeSet, HashMap};

use crate::ir::{Binding, CallTarget, Expr, Stmt};

use super::context::{Ctx, ReturnHit, TaintValue, Tainted};
use super::expr::{eval_iterable_taint, eval_taint, maybe_bind_cli_flag_var, maybe_bind_list_append};
use super::receiver::{bind_constructor_call, is_known_class, maybe_chain_receiver_call};
use super::sinks::{
    check_sinks_in_expr, emit_finding, infer_expr_type, is_string_building_shape, resolve_call,
    sink_is_return_value,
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
                if let Some(ty) = infer_expr_type(value, ctx) {
                    ctx.var_types.insert(target.clone(), ty);
                } else {
                    ctx.var_types.remove(target);
                }
                maybe_chain_receiver_call(value, *line, tainted, ctx);
                // Phase 6, FRONT-03..05: a lambda/arrow-function/closure/func-literal bound to a
                // plain name is remembered so a later call through that name can walk its body
                // (`eval_taint`'s `Expr::Call` handling) instead of silently losing any taint
                // the closure's own free-variable capture or sink call would otherwise carry.
                if let Expr::Lambda { params, body, .. } = value {
                    ctx.local_closures
                        .insert(target.clone(), (params.clone(), body.clone()));
                }
                // Phase 6, FRONT-03: remembers a list/array literal's own element expressions so
                // a later `.join(...)` on this name can still recover per-element taint (see
                // `eval_joinable_taint`) without making the bare collection itself tainted —
                // that would violate the "list sink argument stays untainted as a whole" rule.
                if let Expr::Collection { elements, .. } = value {
                    ctx.known_collections
                        .insert(target.clone(), elements.clone());
                } else {
                    ctx.known_collections.remove(target);
                }
            }
            Stmt::ExprStmt { expr, line } => {
                check_sinks_in_expr(expr, tainted, ctx);
                maybe_chain_receiver_call(expr, *line, tainted, ctx);
                maybe_bind_cli_flag_var(expr, *line, tainted, ctx);
                maybe_bind_list_append(expr, *line, tainted, ctx);
                // Phase 6, FRONT-03..05: a bare `closure();` statement discards its return value,
                // but may still call a sink inside the closure's own body — `eval_taint`'s
                // `Expr::Call` handling for a `local_closures` name is what actually walks that
                // body (via `invoke_closure`), so it must still run even though the result here
                // is unused.
                let _ = eval_taint(expr, tainted, ctx);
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
                    && (ctx.is_route_handler
                        || ctx.world.source_mode == super::context::SourceMode::AllParams)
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
                if let Some(name) = target {
                    if let Some(ty) = infer_expr_type(context_expr, ctx) {
                        ctx.var_types.insert(name.clone(), ty);
                    } else {
                        ctx.var_types.remove(name);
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
            // FRONT-02: an unrecognized statement still recurses into whatever nested block(s)
            // the frontend's catch-all fallback could structurally recover (e.g. an unmodeled
            // compound statement's body), so a tainted value flowing through it still reaches
            // its sink instead of silently vanishing. Empty `nested` (the common case, no
            // recoverable block) is a true no-op, same as before this field existed.
            Stmt::Other { nested, .. } => {
                if walk_block(nested, tainted, ctx) {
                    return true;
                }
            }
            Stmt::ForEach {
                iterable,
                binding,
                body,
                line,
            } => {
                check_sinks_in_expr(iterable, tainted, ctx);
                // `eval_iterable_taint` (not the blanket `eval_taint`): an element-binding loop
                // genuinely distributes each element to `binding` one at a time, so an inline
                // collection literal's elements should still union into the loop variable's
                // taint here, unlike at a direct sink argument.
                let source_taint = eval_iterable_taint(iterable, tainted, ctx);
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
                // A direct call to a func-literal/IIFE is never one of these containment checks.
                CallTarget::Lambda(..) => false,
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
    let pre_if = tainted.clone();

    let mut then_state = pre_if.clone();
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
        for name in cond_identifiers {
            if let Some(tv) = pre_if.get(name) {
                cleared_params.extend(tv.params.iter().cloned());
            }
            cleared_params.insert(name.clone());
        }
        guard_state.retain(|name, tv| {
            !cleared_params.contains(name) && !tv.params.iter().any(|p| cleared_params.contains(p))
        });
        if then_terminal {
            (guard_state, false)
        } else {
            (union_tainted(&guard_state, &then_state), false)
        }
    } else {
        let mut else_state = pre_if.clone();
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
