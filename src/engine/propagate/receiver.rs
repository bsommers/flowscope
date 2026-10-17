//! Constructor binding, receiver method resolution, and CHA fan-out method chaining (`MOD-01`).

use std::collections::HashMap;
use std::path::Path;

use crate::ir::{CallTarget, Expr, FunctionIr};

use super::super::model::{CodeFlowStep, FunctionSummary};
use super::context::{Ctx, FunctionIndex, ReceiverState, TaintValue, Tainted};
use super::expr::eval_taint;
use super::sinks::record_hit_and_finding;

/// Resolves `class_name`'s `method_name` to its `FunctionIr`, defined in the same `file` (Phase
/// 23 scopes instance-state chaining to same-file classes, like `CallTarget::Dotted`'s own
/// module-alias resolution in `naming::resolve_call_target`). Tries the bare method name first
/// (Python's convention — a method keeps its own unqualified name, `FunctionIr::class_name`
/// carries the class separately) and falls back to `"ClassName.method"` (JS/TS's convention,
/// `ir::javascript`'s `class_declaration` handling) — so this one function resolves either
/// frontend's shape without either needing to know about the other.
pub(super) fn resolve_class_method<'a>(
    class_name: &str,
    method_name: &str,
    file: &Path,
    fi: &FunctionIndex<'a>,
) -> Option<&'a FunctionIr> {
    if let Some(&fir) = fi.get(&(file.to_path_buf(), method_name.to_string()))
        && fir.class_name.as_deref() == Some(class_name)
    {
        return Some(fir);
    }
    let qualified = format!("{class_name}.{method_name}");
    fi.get(&(file.to_path_buf(), qualified)).copied()
}

/// Resolves `class_name`'s constructor method — Python's `__init__` or JS/TS's `constructor`,
/// tried in that order via the same `resolve_class_method` both ordinary methods use. One
/// function, no per-language branching in the caller (`bind_constructor_call`).
pub(super) fn resolve_constructor<'a>(
    class_name: &str,
    file: &Path,
    fi: &FunctionIndex<'a>,
) -> Option<&'a FunctionIr> {
    resolve_class_method(class_name, "__init__", file, fi)
        .or_else(|| resolve_class_method(class_name, "constructor", file, fi))
}

/// `var = ClassName(args...)` (Phase 23, design spec 3.2): starts tracking `var` as a receiver
/// of class `class_name`, seeding its field state from `class_name`'s constructor summary (if
/// any exists and reaches a field via `field_mutation_paths`) exactly like
/// `chain_receiver_method_call` seeds it from an ordinary method below — a constructor is
/// composed the same way any other method is, just triggered by instantiation instead of an
/// explicit `.method()` call, and always starts a *fresh* `ReceiverState` (a previous binding of
/// the same variable name, if any, is discarded — reassignment to a new instance must not leak
/// the old instance's field taint).
pub(super) fn bind_constructor_call(
    var_name: &str,
    class_name: &str,
    args: &[Expr],
    line: usize,
    tainted: &Tainted,
    ctx: &mut Ctx,
) {
    let mut fields: Tainted = HashMap::new();
    if let (Some(fi), Some(sums)) = (ctx.world.function_index, ctx.world.summaries)
        && let Some(ctor) = resolve_constructor(class_name, ctx.file, fi)
        && let Some(summary) = sums.get(&(
            ctx.file.to_path_buf(),
            ctor.name.clone(),
            ctx.cwe_id.to_string(),
        ))
        && !summary.field_mutation_paths.is_empty()
        && let Some(prefix) = args.iter().find_map(|a| eval_taint(a, tainted, ctx))
    {
        // `ctor.name` is already `"ClassName.constructor"` under JS/TS's qualified-name
        // convention, but bare (`"__init__"`) under Python's — display consistently either way.
        let ctor_label = if ctor.name.contains('.') {
            ctor.name.clone()
        } else {
            format!("{class_name}.{}", ctor.name)
        };
        for (field, template) in &summary.field_mutation_paths {
            let node = ctx.dfg.record_with_splice(
                Some(prefix.node),
                line,
                ctx.func_name.to_string(),
                ctx.file.to_path_buf(),
                format!("propagator: call to '{ctor_label}'"),
                template.clone(),
            );
            fields.insert(
                field.clone(),
                TaintValue {
                    node,
                    params: prefix.params.clone(),
                },
            );
        }
    }
    ctx.receiver_state.insert(
        var_name.to_string(),
        ReceiverState {
            candidate_classes: vec![class_name.to_string()],
            fields,
        },
    );
}

/// Recognizes `expr` as `obj.method(...)` where `obj` is a currently-tracked receiver, and if so
/// chains it via `chain_receiver_method_call` (Phase 23, design spec 3.2).
pub(super) fn maybe_chain_receiver_call(
    expr: &Expr,
    line: usize,
    tainted: &Tainted,
    ctx: &mut Ctx,
) {
    if let Expr::Call {
        target: CallTarget::Dotted(dotted),
        args,
        ..
    } = expr
        && let Some((obj_name, method_name)) = dotted.split_once('.')
        && !method_name.contains('.')
        && ctx.receiver_state.contains_key(obj_name)
    {
        chain_receiver_method_call(obj_name, method_name, args, line, tainted, ctx);
    }
}

/// `obj.method(...)` where `obj` is a tracked receiver (Phase 23, design spec 3.2 & 3.4) — the
/// inter-method state chaining `analyze_function_with_world` needs: composes both directions
/// against `method`'s own `FunctionSummary` in one pass across every candidate class in
/// `ReceiverState::candidate_classes`.
pub(super) fn chain_receiver_method_call(
    obj_name: &str,
    method_name: &str,
    args: &[Expr],
    line: usize,
    tainted: &Tainted,
    ctx: &mut Ctx,
) {
    let Some((fi, sums)) = ctx.world.function_index.zip(ctx.world.summaries) else {
        return;
    };
    let Some(candidates) = ctx
        .receiver_state
        .get(obj_name)
        .map(|r| r.candidate_classes.clone())
    else {
        return;
    };
    let resolved: Vec<&FunctionSummary> = candidates
        .iter()
        .filter_map(|class_name| {
            let callee = resolve_class_method(class_name, method_name, ctx.file, fi)?;
            sums.get(&(
                ctx.file.to_path_buf(),
                callee.name.clone(),
                ctx.cwe_id.to_string(),
            ))
        })
        .collect();
    if resolved.is_empty() {
        return;
    }

    // Incoming: does this call observe a field of `obj` that's already tainted, and does some
    // candidate's `method` turn that field into a sink? Checked against the same pre-call field
    // state for every candidate.
    for summary in &resolved {
        for (field, sink_paths) in &summary.field_sink_paths {
            let Some(field_tv) = ctx
                .receiver_state
                .get(obj_name)
                .and_then(|r| r.fields.get(field))
                .cloned()
            else {
                continue;
            };
            for template in sink_paths.clone() {
                let mut code_flow = ctx.dfg.path_to(field_tv.node);
                code_flow.push(CodeFlowStep {
                    line,
                    message: format!("propagator: call to '{obj_name}.{method_name}'"),
                    function: ctx.func_name.to_string(),
                    file: ctx.file.to_path_buf(),
                });
                let message = template
                    .last()
                    .map(|s| {
                        s.message
                            .strip_prefix("sink: ")
                            .unwrap_or(&s.message)
                            .to_string()
                    })
                    .unwrap_or_default();
                code_flow.extend(template);
                record_hit_and_finding(ctx, field_tv.params.clone(), code_flow, message);
            }
        }
    }

    // Outgoing: does this call itself pass a tainted argument that some candidate's `method`
    // writes into one of its own fields? Every candidate's mutated fields are unioned into
    // `obj`'s tracked state (CHA over-approximation).
    if resolved.iter().any(|s| !s.field_mutation_paths.is_empty())
        && let Some(prefix) = args.iter().find_map(|a| eval_taint(a, tainted, ctx))
    {
        for summary in &resolved {
            if summary.field_mutation_paths.is_empty() {
                continue;
            }
            for (field, template) in &summary.field_mutation_paths {
                let node = ctx.dfg.record_with_splice(
                    Some(prefix.node),
                    line,
                    ctx.func_name.to_string(),
                    ctx.file.to_path_buf(),
                    format!("propagator: call to '{obj_name}.{method_name}'"),
                    template.clone(),
                );
                if let Some(state) = ctx.receiver_state.get_mut(obj_name) {
                    state.fields.insert(
                        field.clone(),
                        TaintValue {
                            node,
                            params: prefix.params.clone(),
                        },
                    );
                }
            }
        }
    }
}
