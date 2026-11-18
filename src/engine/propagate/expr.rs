//! Expression taint evaluation, call summary return composition, scalar neutralization,
//! and CLI flag source seeding (`MOD-01`).

use std::collections::{BTreeSet, HashMap};

use petgraph::graph::NodeIndex;

use crate::ir::{CallTarget, Expr, FStringPart};
use crate::rules::{Kind, Pattern, RuleSet};

use super::super::model::{CallSite, CodeFlowStep};
use super::context::{Ctx, TaintValue, Tainted};
use super::sinks::{call_dotted_name, pattern_call_matches, resolve_call};
use super::stmt::walk_specialized_block;

pub(super) fn source_is_any_parameter(rules: &RuleSet, cwe_id: &str) -> bool {
    rules
        .for_kind(cwe_id, Kind::Source)
        .any(|r| matches!(&r.pattern, Pattern::Parameter { .. }))
}

pub(super) fn is_scalar_neutralizing_call(name: &str, cwe_id: &str) -> bool {
    match cwe_id {
        "CWE-089" | "CWE-078" | "CWE-079" | "CWE-022" | "CWE-094" | "CWE-502" | "CWE-918"
        | "CWE-434" => matches!(
            name,
            "int"
                | "float"
                | "bool"
                | "len"
                | "ord"
                | "abs"
                | "round"
                | "sizeof"
                | "uuid.UUID"
                | "UUID"
                | "math.floor"
                | "math.ceil"
        ),
        _ => false,
    }
}

/// Recognizes a Python `argparse` result call — `parser.parse_args(...)` (any receiver name) or
/// a bare `parse_args(...)` — as a CLI-argument-parser taint source (Phase 23, Task 5, design
/// spec 3.5).
pub(super) fn is_cli_arg_parser_source_call(name: &str) -> bool {
    name == "parse_args" || name.ends_with(".parse_args")
}

/// Recognizes a Go `cobra` flag-binding call — `cmd.Flags().StringVar(&name, ...)` /
/// `.IntVar`/`.BoolVar`/`.Float64Var`/... under `.Flags()`/`.PersistentFlags()` (any receiver
/// variable name) — and seeds the bound variable as a fresh pseudo-source (Phase 23, Task 5,
/// design spec 3.5).
pub(super) fn maybe_bind_cli_flag_var(
    expr: &Expr,
    line: usize,
    tainted: &mut Tainted,
    ctx: &mut Ctx,
) {
    let Expr::Call {
        target: CallTarget::MethodOnExpr { object, attr },
        args,
        ..
    } = expr
    else {
        return;
    };
    if !attr.ends_with("Var") {
        return;
    }
    let Expr::Call {
        target: CallTarget::Dotted(obj_name),
        ..
    } = &**object
    else {
        return;
    };
    if !(obj_name.ends_with(".Flags")
        || obj_name == "Flags"
        || obj_name.ends_with(".PersistentFlags")
        || obj_name == "PersistentFlags")
    {
        return;
    }
    let Some(Expr::Name { name: var_name, .. }) = args.first() else {
        return;
    };
    if tainted.contains_key(var_name) {
        return;
    }
    let node = ctx.dfg.record(
        None,
        line,
        ctx.func_name.to_string(),
        ctx.file.to_path_buf(),
        format!("source: CLI flag binding '{var_name}'"),
    );
    tainted.insert(
        var_name.clone(),
        TaintValue {
            node,
            params: BTreeSet::from([var_name.clone()]),
        },
    );
}

/// Whether `expr` is currently tainted, and if so, its DFG node (used as the path's predecessor
/// when a sink fires or a new propagation step is recorded) plus the set of this function's own
/// parameters that contributed (research.md #4). Deliberately does **not** treat
/// `Expr::Collection` as tainted just because one of its elements is.
pub(super) fn eval_taint(expr: &Expr, tainted: &Tainted, ctx: &mut Ctx) -> Option<TaintValue> {
    match expr {
        Expr::Name { name, .. } => {
            if let Some(tv) = tainted.get(name) {
                Some(tv.clone())
            } else {
                let base = name.split('.').next().unwrap_or(name);
                tainted.get(base).cloned()
            }
        }
        Expr::BinOp { left, right, .. } => {
            let l = eval_taint(left, tainted, ctx);
            let r = eval_taint(right, tainted, ctx);
            match (l, r) {
                (Some(mut lv), Some(rv)) => {
                    lv.params.extend(rv.params);
                    Some(lv)
                }
                (Some(lv), None) => Some(lv),
                (None, Some(rv)) => Some(rv),
                (None, None) => None,
            }
        }
        Expr::FString { parts, .. } => {
            let mut result: Option<TaintValue> = None;
            for p in parts {
                if let FStringPart::Interpolation(e) = p
                    && let Some(tv) = eval_taint(e, tainted, ctx)
                {
                    match &mut result {
                        Some(acc) => acc.params.extend(tv.params),
                        None => result = Some(tv),
                    }
                }
            }
            result
        }
        Expr::Collection { .. } => None,
        Expr::Dict { entries, .. } => {
            let mut result: Option<TaintValue> = None;
            for (_, val) in entries {
                if let Some(tv) = eval_taint(val, tainted, ctx) {
                    match &mut result {
                        Some(acc) => acc.params.extend(tv.params),
                        None => result = Some(tv),
                    }
                }
            }
            result
        }
        Expr::Subscript {
            value, subscript, ..
        } => {
            if let Expr::Name { name: base_var, .. } = &**value
                && ctx.const_containers.contains(base_var)
                && !tainted.contains_key(base_var)
            {
                // `CONST_TABLE[key]` yields one of the table's own literal values, never `key`.
                return None;
            }
            if let Expr::Name { name: base_var, .. } = &**value
                && let Expr::Literal {
                    text: Some(key_str),
                    ..
                } = &**subscript
            {
                let key1 = format!("{base_var}[\"{key_str}\"]");
                let key2 = format!("{base_var}['{key_str}']");
                if let Some(tv) = tainted.get(&key1).or_else(|| tainted.get(&key2)) {
                    return Some(tv.clone());
                }
                if tainted
                    .keys()
                    .any(|k| k.starts_with(&format!("{base_var}[")))
                {
                    return None;
                }
            }
            if let Some(tv) = eval_taint(value, tainted, ctx) {
                return Some(tv);
            }
            eval_taint(subscript, tainted, ctx)
        }
        Expr::Call {
            target, args, line, ..
        } => {
            if is_const_container_get(target, args, tainted, ctx) {
                return None;
            }
            if let Some(name) = call_dotted_name(target) {
                if is_scalar_neutralizing_call(name, ctx.cwe_id) {
                    return None;
                }
                if ctx
                    .world
                    .rules
                    .sanitizers_for(ctx.cwe_id)
                    .any(|r| pattern_call_matches(&r.pattern, name))
                {
                    return None;
                }
                if is_cli_arg_parser_source_call(name) {
                    let node = ctx.dfg.record(
                        None,
                        *line,
                        ctx.func_name.to_string(),
                        ctx.file.to_path_buf(),
                        format!("source: CLI argument parser '{name}'"),
                    );
                    return Some(TaintValue {
                        node,
                        params: BTreeSet::from([name.to_string()]),
                    });
                }
            }

            if let (Some(fi), Some(sums)) = (ctx.world.function_index, ctx.world.summaries)
                && let Some((callee_file, name, callee, effective_args)) = resolve_call(
                    target,
                    args,
                    ctx.file,
                    fi,
                    ctx.world.naming,
                    ctx.world.contracts,
                    Some(&ctx.world.rules.custom_dispatch_methods),
                    Some(&ctx.world.rules.custom_queue_methods),
                )
            {
                let call_site = CallSite {
                    caller_function: ctx.func_name.to_string(),
                    callee_function: name,
                    line: *line,
                };
                let cwe_id = ctx.cwe_id.to_string();

                let has_bool_const = effective_args.iter().any(|a| {
                    matches!(
                        a,
                        Expr::Literal {
                            text: Some(t),
                            ..
                        } if t == "True" || t == "False"
                    )
                });
                if has_bool_const {
                    let mut local_tainted: Tainted = HashMap::new();
                    let mut local_constants: HashMap<String, bool> = HashMap::new();
                    let param_offset = if callee.is_servicer_method { 1 } else { 0 };
                    for (arg_expr, param_name) in effective_args
                        .iter()
                        .zip(callee.parameters.iter().skip(param_offset))
                    {
                        if let Some(tv) = eval_taint(arg_expr, tainted, ctx) {
                            local_tainted.insert(param_name.clone(), tv);
                        }
                        if let Expr::Literal { text: Some(t), .. } = arg_expr {
                            if t == "True" {
                                local_constants.insert(param_name.clone(), true);
                            } else if t == "False" {
                                local_constants.insert(param_name.clone(), false);
                            }
                        }
                    }
                    let (_term, ret) = walk_specialized_block(
                        &callee.body,
                        &mut local_tainted,
                        &local_constants,
                        ctx,
                    );
                    ret.as_ref()?;
                }

                let Some(summary) =
                    sums.get(&(callee_file, call_site.callee_function.clone(), cwe_id))
                else {
                    return conservative_call_default(target, args, tainted, ctx);
                };
                let mut combined_params: BTreeSet<String> = BTreeSet::new();
                let mut prefix: Option<NodeIndex> = None;
                let mut template: Option<Vec<CodeFlowStep>> = None;
                let param_offset = if callee.is_servicer_method { 1 } else { 0 };
                for (arg_expr, param_name) in effective_args
                    .iter()
                    .zip(callee.parameters.iter().skip(param_offset))
                {
                    if let Some(tv) = eval_taint(arg_expr, tainted, ctx)
                        && summary.reaches_return(param_name)
                    {
                        combined_params.extend(tv.params.clone());
                        if prefix.is_none() {
                            prefix = Some(tv.node);
                        }
                        if template.is_none() {
                            template = summary.param_return_path.get(param_name).cloned();
                        }
                    }
                }
                if let Some(prefix_node) = prefix {
                    let node = ctx.dfg.record_with_splice(
                        Some(prefix_node),
                        call_site.line,
                        call_site.caller_function.clone(),
                        ctx.file.to_path_buf(),
                        format!(
                            "propagator: return of call to '{}'",
                            call_site.callee_function
                        ),
                        template.unwrap_or_default(),
                    );
                    return Some(TaintValue {
                        node,
                        params: combined_params,
                    });
                }
                if callee.parameters.is_empty() && !summary.param_return_path.is_empty() {
                    for (src_name, path_tpl) in &summary.param_return_path {
                        combined_params.insert(src_name.clone());
                        if template.is_none() {
                            template = Some(path_tpl.clone());
                        }
                    }
                    let node = ctx.dfg.record_with_splice(
                        None,
                        call_site.line,
                        call_site.caller_function.clone(),
                        ctx.file.to_path_buf(),
                        format!(
                            "propagator: return of call to '{}'",
                            call_site.callee_function
                        ),
                        template.unwrap_or_default(),
                    );
                    return Some(TaintValue {
                        node,
                        params: combined_params,
                    });
                }
                return None;
            }

            conservative_call_default(target, args, tainted, ctx)
        }
        Expr::Literal { .. } | Expr::Other { .. } => None,
    }
}

/// `CONST.get(key, default)` where `CONST` is a constant literal container and every argument
/// after `key` (the default) is untainted: the result is one of the table's literal values or
/// the untainted default, regardless of `key`.
fn is_const_container_get(
    target: &CallTarget,
    args: &[Expr],
    tainted: &Tainted,
    ctx: &mut Ctx,
) -> bool {
    let container = match target {
        CallTarget::Dotted(d) => d.strip_suffix(".get"),
        CallTarget::MethodOnExpr { object, attr } if attr == "get" => match &**object {
            Expr::Name { name, .. } => Some(name.as_str()),
            _ => None,
        },
        _ => None,
    };
    let Some(container) = container else {
        return false;
    };
    if !ctx.const_containers.contains(container) || tainted.contains_key(container) {
        return false;
    }
    args.iter()
        .skip(1)
        .all(|a| eval_taint(a, tainted, ctx).is_none())
}

/// Phase 1's original behavior for a call that isn't a recognized sanitizer and doesn't resolve
/// to a same-file function with a known summary: conservatively assume the result is tainted if
/// any argument or method object is.
pub(super) fn conservative_call_default(
    target: &CallTarget,
    args: &[Expr],
    tainted: &Tainted,
    ctx: &mut Ctx,
) -> Option<TaintValue> {
    let mut result: Option<TaintValue> = None;
    if let CallTarget::MethodOnExpr { object, .. } = target
        && let Some(tv) = eval_taint(object, tainted, ctx)
    {
        result = Some(tv);
    }
    if let CallTarget::Dotted(dotted) = target {
        if let Some(tv) = tainted.get(dotted) {
            result = Some(tv.clone());
        } else {
            let base = dotted.split('.').next().unwrap_or(dotted);
            if let Some(tv) = tainted.get(base) {
                result = Some(tv.clone());
            }
        }
    }
    for a in args {
        if let Some(tv) = eval_taint(a, tainted, ctx) {
            match &mut result {
                Some(acc) => acc.params.extend(tv.params),
                None => result = Some(tv),
            }
        }
    }
    result
}
