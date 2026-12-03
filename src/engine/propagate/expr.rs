//! Expression taint evaluation, call summary return composition, scalar neutralization,
//! and CLI flag source seeding (`MOD-01`).

use std::collections::{BTreeSet, HashMap};

use petgraph::graph::NodeIndex;

use crate::ir::{CallTarget, Expr, FStringPart, Stmt};
use crate::rules::{Kind, Pattern, RuleSet};

use super::super::model::{CallSite, CodeFlowStep};
use super::context::{ClosureDef, Ctx, TaintValue, Tainted};
use super::sinks::{
    call_dotted_name, extract_call_chain_name, pattern_call_matches, resolve_call,
    resolve_receiver_type,
};
use super::stmt::walk_specialized_block;

pub(super) fn source_is_any_parameter(rules: &RuleSet, cwe_id: &str) -> bool {
    rules
        .for_kind(cwe_id, Kind::Source)
        .any(|r| matches!(&r.pattern, Pattern::Parameter { parameter } if parameter == "any"))
}

pub(super) fn is_scalar_neutralizing_call(name: &str, cwe_id: &str) -> bool {
    match cwe_id {
        "CWE-089" | "CWE-078" | "CWE-079" | "CWE-022" | "CWE-094" | "CWE-502" | "CWE-918"
        | "CWE-434" | "CWE-020" | "CWE-601" => matches!(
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
                | "strconv.Atoi"
                | "strconv.ParseInt"
                | "strconv.ParseUint"
                | "strconv.ParseFloat"
                | "strconv.ParseBool"
                | "Number"
                | "parseInt"
                | "parseFloat"
                | "Boolean"
        ),
        _ => false,
    }
}

/// Walks dotted prefixes of `name` longest-to-shortest (`a.b.c` -> `a.b.c`, `a.b`, `a`) so
/// seeding `req.query` or `ctx.request.body` taints child properties without over-tainting
/// bare `req` or `ctx`.
pub(super) fn lookup_dotted_taint(name: &str, tainted: &Tainted) -> Option<TaintValue> {
    if let Some(tv) = tainted.get(name) {
        return Some(tv.clone());
    }
    let mut prefix = name;
    while let Some((head, _)) = prefix.rsplit_once('.') {
        if let Some(tv) = tainted.get(head) {
            return Some(tv.clone());
        }
        prefix = head;
    }
    None
}

fn is_framework_request_type(ty: &str) -> bool {
    let bare = ty.rsplit('.').next().unwrap_or(ty);
    matches!(
        bare,
        "Request"
            | "HttpRequest"
            | "Context"
            | "Ctx"
            | "ParameterizedContext"
            | "FastifyRequest"
            | "NextApiRequest"
            | "NextRequest"
    ) || matches!(
        ty,
        "http.Request" | "gin.Context" | "echo.Context" | "fiber.Ctx"
    )
}

fn call_matches_source_rule(
    target: &CallTarget,
    full_name: &str,
    rule_call: &str,
    ctx: &Ctx,
) -> bool {
    if pattern_call_matches(
        &Pattern::Call {
            call: rule_call.to_string(),
            keyword_args: None,
            receiver_type: None,
        },
        full_name,
    ) {
        return true;
    }
    // Receiver-alias matching for typed/route request parameters (e.g. `req.FormValue` matching
    // `r.FormValue` when `req` is `*http.Request`, or `c.Query` in a Gin route handler).
    if let Some((rule_recv, rule_rest)) = rule_call.split_once('.')
        && matches!(rule_recv, "r" | "c" | "request" | "req" | "ctx")
        && let Some((actual_recv, actual_rest)) = full_name.split_once('.')
        && actual_rest == rule_rest
    {
        let has_req_type = ctx
            .var_types
            .get(actual_recv)
            .is_some_and(|ty| is_framework_request_type(ty));
        let is_route_alias = ctx.is_route_handler
            && matches!(actual_recv, "r" | "c" | "request" | "req" | "ctx");
        if has_req_type || is_route_alias {
            return true;
        }
    }
    let _ = target;
    false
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
        Expr::Call {
            target: CallTarget::Lambda(params, body),
            args,
            ..
        } => invoke_closure(params, body, args, tainted, ctx),
        Expr::Call {
            target: CallTarget::Name(name),
            args,
            ..
        } if ctx.local_closures.contains_key(name) => {
            let (params, body) = ctx
                .local_closures
                .get(name)
                .cloned()
                .expect("just checked contains_key");
            invoke_closure(&params, &body, args, tainted, ctx)
        }
        Expr::Name { name, .. } => lookup_dotted_taint(name, tainted),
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
            let full_call_name = extract_call_chain_name(target)
                .or_else(|| call_dotted_name(target).map(str::to_string));
            let attr_only = match target {
                CallTarget::MethodOnExpr { attr, .. } => Some(attr.as_str()),
                _ => None,
            };
            let resolved_recv = resolve_receiver_type(target, ctx);

            if let Some(name) = full_call_name.as_deref().or(attr_only) {
                if is_scalar_neutralizing_call(name, ctx.cwe_id) {
                    return None;
                }
                let matches_sanitizer = ctx.world.rules.sanitizers_for(ctx.cwe_id).any(|r| {
                    pattern_call_matches(&r.pattern, name)
                        || attr_only.is_some_and(|a| pattern_call_matches(&r.pattern, a))
                        || (resolved_recv.as_deref().zip(attr_only)).is_some_and(|(ty, a)| {
                            pattern_call_matches(&r.pattern, &format!("{ty}.{a}"))
                        })
                });
                if matches_sanitizer {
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
                let matched_source_call = ctx.world.rules.for_kind(ctx.cwe_id, Kind::Source).any(|r| {
                    matches!(&r.pattern, Pattern::Call { call, .. } if call_matches_source_rule(target, name, call, ctx))
                });
                if matched_source_call {
                    let node = ctx.dfg.record(
                        None,
                        *line,
                        ctx.func_name.to_string(),
                        ctx.file.to_path_buf(),
                        format!("source: call '{name}'"),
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
        Expr::Literal { .. } | Expr::Lambda { .. } => None,
        // FRONT-02: an unrecognized expression propagates the union of whatever sub-expressions
        // the frontend's catch-all fallback could still structurally recover from the Tree-sitter
        // node, instead of always being treated as untainted.
        Expr::Other { children, .. } => {
            let mut result: Option<TaintValue> = None;
            for child in children {
                if let Some(tv) = eval_taint(child, tainted, ctx) {
                    match &mut result {
                        Some(acc) => acc.params.extend(tv.params),
                        None => result = Some(tv),
                    }
                }
            }
            result
        }
    }
}

/// Invokes a closure (`Expr::Lambda`'s `params`/`body`, or `CallTarget::Lambda`'s own fields) at
/// a call site: binds each parameter to its argument's taint (closure capture of the enclosing
/// scope's own variables falls out for free, since this walks the *same* flat `tainted` map the
/// closure was defined in, exactly how Python/JS/Go closures really do see their enclosing
/// scope), then walks the body for its sinks and return value (Phase 6, FRONT-03..05).
///
/// When an argument is itself a closure (`Expr::Lambda`) — the higher-order-function shape a
/// callback parameter produces (`withHost((h) => ...)`) — the receiving parameter name is
/// *also* temporarily registered in `ctx.local_closures` for the duration of this call, so a
/// call through that parameter inside the body resolves back to the closure actually passed in,
/// not a stale/missing entry. Restored afterward so it doesn't leak into unrelated calls.
/// A generous bound for any real-world closure-calling-closure nesting, while still guaranteeing
/// termination against a (possibly mutually) recursive closure regardless of this module's own
/// `local_closures` table never clearing a name mid-invocation — see `Ctx::closure_invoke_depth`.
const MAX_CLOSURE_INVOKE_DEPTH: usize = 16;

pub(super) fn invoke_closure(
    params: &[String],
    body: &[Stmt],
    args: &[Expr],
    tainted: &Tainted,
    ctx: &mut Ctx,
) -> Option<TaintValue> {
    if ctx.closure_invoke_depth >= MAX_CLOSURE_INVOKE_DEPTH {
        return None;
    }
    ctx.closure_invoke_depth += 1;
    let result = invoke_closure_inner(params, body, args, tainted, ctx);
    ctx.closure_invoke_depth -= 1;
    result
}

fn invoke_closure_inner(
    params: &[String],
    body: &[Stmt],
    args: &[Expr],
    tainted: &Tainted,
    ctx: &mut Ctx,
) -> Option<TaintValue> {
    let mut overlay: Tainted = tainted.clone();
    let mut saved_closures: Vec<(String, Option<ClosureDef>)> = Vec::new();
    for (i, param) in params.iter().enumerate() {
        let Some(arg_expr) = args.get(i) else {
            overlay.remove(param);
            continue;
        };
        if let Expr::Lambda {
            params: inner_params,
            body: inner_body,
            ..
        } = arg_expr
        {
            saved_closures.push((param.clone(), ctx.local_closures.get(param).cloned()));
            ctx.local_closures
                .insert(param.clone(), (inner_params.clone(), inner_body.clone()));
        }
        match eval_taint(arg_expr, tainted, ctx) {
            Some(tv) => {
                overlay.insert(param.clone(), tv);
            }
            None => {
                overlay.remove(param);
            }
        }
    }
    let (_, ret) = walk_specialized_block(body, &mut overlay, &HashMap::new(), ctx);
    for (param, previous) in saved_closures {
        match previous {
            Some(entry) => {
                ctx.local_closures.insert(param, entry);
            }
            None => {
                ctx.local_closures.remove(&param);
            }
        }
    }
    ret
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
    if let CallTarget::MethodOnExpr { object, attr } = target {
        if let Some(tv) = eval_taint(object, tainted, ctx) {
            result = Some(tv);
        }
        // `"<sep>".join(<list>)` (Phase 6, FRONT-03) genuinely flattens every element into one
        // string, unlike a list/tuple literal passed directly to a sink (which must stay
        // untainted as a whole per this module's own doc) — so a `.join(...)` call specifically
        // recovers per-element taint, whether the list is an inline literal or a named variable
        // last assigned one (`ctx.known_collections`).
        if attr == "join"
            && let Some(list_arg) = args.first()
            && let Some(tv) = eval_joinable_taint(list_arg, tainted, ctx)
        {
            result = Some(match result {
                Some(mut acc) => {
                    acc.params.extend(tv.params);
                    acc
                }
                None => tv,
            });
        }
    }
    if let CallTarget::Dotted(dotted) = target
        && let Some(tv) = lookup_dotted_taint(dotted, tainted)
    {
        result = Some(tv);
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

/// Recovers per-element taint for a `.join(...)` call's list argument (Phase 6, FRONT-03) — an
/// inline list/tuple literal unions every element's own taint directly; a bare name first checks
/// the normal `Tainted` map (covers a list mutated via `.append(...)`, see
/// `maybe_bind_list_append`) and falls back to `ctx.known_collections` (covers a list that was
/// never mutated, only ever assigned once as a literal with a tainted element).
fn eval_joinable_taint(list_arg: &Expr, tainted: &Tainted, ctx: &mut Ctx) -> Option<TaintValue> {
    match list_arg {
        Expr::Collection { elements, .. } => union_element_taint(elements, tainted, ctx),
        Expr::Name { name, .. } => {
            if let Some(tv) = tainted.get(name) {
                return Some(tv.clone());
            }
            let elements = ctx.known_collections.get(name).cloned()?;
            union_element_taint(&elements, tainted, ctx)
        }
        _ => eval_taint(list_arg, tainted, ctx),
    }
}

fn union_element_taint(elements: &[Expr], tainted: &Tainted, ctx: &mut Ctx) -> Option<TaintValue> {
    let mut acc: Option<TaintValue> = None;
    for e in elements {
        if let Some(tv) = eval_taint(e, tainted, ctx) {
            match &mut acc {
                Some(a) => a.params.extend(tv.params),
                None => acc = Some(tv),
            }
        }
    }
    acc
}

/// Evaluates the taint of a `ForEach`/`range`-style loop's own iterable (Phase 6, FRONT-02/03/05)
/// — unlike a direct sink argument, an element-binding loop genuinely distributes each element
/// to the loop variable one at a time, so (unlike the blanket `Expr::Collection => None` rule
/// `eval_taint` uses for sink-argument safety, e.g. `subprocess.run([...], shell=False)`) an
/// inline literal's elements should still union into the bound loop variable's taint here.
pub(super) fn eval_iterable_taint(expr: &Expr, tainted: &Tainted, ctx: &mut Ctx) -> Option<TaintValue> {
    if let Expr::Collection { elements, .. } = expr {
        return union_element_taint(elements, tainted, ctx);
    }
    eval_taint(expr, tainted, ctx)
}

/// Recognizes Python's `<list_var>.append(<value>)` (Phase 6, FRONT-03) and marks the list
/// variable itself tainted in `tainted` when the appended value is — deliberately mutating the
/// *name* (not a structural "any element tainted" rule), so a later direct-sink reference to the
/// same name stays consistent with a normal scalar variable's semantics. Kept intentionally
/// narrow to `Expr::Name` receivers so an inline literal's `[...].append(...)` (never produced
/// by any real control-flow-relevant corpus shape) doesn't silently need a place to store state.
pub(super) fn maybe_bind_list_append(
    expr: &Expr,
    line: usize,
    tainted: &mut Tainted,
    ctx: &mut Ctx,
) {
    let Expr::Call { target, args, .. } = expr else {
        return;
    };
    // Python's own attribute-flattening (`ir::parser::flatten_attribute`) turns a plain
    // identifier-rooted `parts.append(...)` into `CallTarget::Dotted("parts.append")`, not
    // `MethodOnExpr` (reserved for a chain whose base isn't a plain identifier) — so both shapes
    // need recognizing here; JS/Go's own call-target parsing always keeps a variable-rooted
    // `.append`/`.push` as `MethodOnExpr`.
    let list_var = match target {
        CallTarget::MethodOnExpr { object, attr } if attr == "append" || attr == "push" => {
            match &**object {
                Expr::Name { name, .. } => Some(name.clone()),
                _ => None,
            }
        }
        CallTarget::Dotted(dotted) if dotted.ends_with(".append") || dotted.ends_with(".push") => {
            dotted.rsplit_once('.').map(|(base, _)| base.to_string())
        }
        _ => None,
    };
    let Some(list_var) = list_var else {
        return;
    };
    let Some(arg0) = args.first() else { return };
    let Some(tv) = eval_taint(arg0, tainted, ctx) else {
        return;
    };
    let mut params = tv.params.clone();
    if let Some(existing) = tainted.get(&list_var) {
        params.extend(existing.params.iter().cloned());
    }
    let node = ctx.dfg.record(
        Some(tv.node),
        line,
        ctx.func_name.to_string(),
        ctx.file.to_path_buf(),
        format!("propagator: appended to '{list_var}'"),
    );
    tainted.insert(list_var, TaintValue { node, params });
}
