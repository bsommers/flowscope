//! Constructor binding, receiver method resolution, and CHA fan-out method chaining (`MOD-01`).

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::engine::naming::Resolution;
use crate::ir::{CallTarget, Expr, FunctionIr};

use super::super::model::{CodeFlowStep, FunctionSummary};
use super::context::{Ctx, FunctionIndex, ReceiverState, TaintValue, Tainted, WorldIndex};
use super::expr::eval_taint;
use super::sinks::record_hit_and_finding;

/// Resolves `class_name`'s `method_name` to its `FunctionIr`, defined in `file`. Tries the bare
/// method name first (Python/Go convention — a method keeps its own unqualified name,
/// `FunctionIr::class_name` carries the class separately) and falls back to `"ClassName.method"`
/// (JS/TS's convention, `ir::javascript`'s `class_declaration` handling) — so this one function
/// resolves either frontend's shape without either needing to know about the other.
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

/// Resolves `class_name`'s `method_name` across file boundaries via `world` (`EXT-02`):
/// 1. Same-file `resolve_class_method`.
/// 2. Cross-file via `world.naming` (`from mod import ClassName` or `import mod; mod.ClassName`).
/// 3. Fallback search across `world.class_index` (preferring same-directory files first).
pub(super) fn resolve_class_method_in_world<'a>(
    class_name: &str,
    method_name: &str,
    file: &Path,
    world: &WorldIndex<'a>,
) -> Option<(PathBuf, &'a FunctionIr)> {
    let fi = world.function_index?;

    if let Some(fir) = resolve_class_method(class_name, method_name, file, fi) {
        return Some((file.to_path_buf(), fir));
    }

    if let Some(env) = world.naming {
        if let Some((alias, rest)) = class_name.split_once('.') {
            if let Some(Resolution::Resolved {
                target_file,
                target_name: None,
            }) = env.resolve(file, alias)
            {
                return resolve_class_method(rest, method_name, target_file, fi)
                    .map(|fir| (target_file.clone(), fir));
            }
        } else if let Some(Resolution::Resolved {
            target_file,
            target_name,
        }) = env.resolve(file, class_name)
        {
            let target_cls = target_name.as_deref().unwrap_or(class_name);
            return resolve_class_method(target_cls, method_name, target_file, fi)
                .map(|fir| (target_file.clone(), fir));
        }
    }

    let bare_class = class_name.rsplit('.').next().unwrap_or(class_name);
    if let Some(bi) = world.bare_index {
        if let Some(files) = bi.class_files.get(bare_class) {
            let mut candidate_files: Vec<&PathBuf> = files.iter().collect();
            candidate_files.sort_by_key(|p| {
                let same_dir = p.parent() == file.parent();
                (!same_dir, *p)
            });
            for cand_file in candidate_files {
                if let Some(fir) = resolve_class_method(bare_class, method_name, cand_file, fi) {
                    return Some((cand_file.clone(), fir));
                }
            }
        }
        return None;
    }

    if let Some(ci) = world.class_index {
        let mut candidate_files: Vec<&PathBuf> = ci
            .iter()
            .filter_map(|(f, classes)| classes.contains(bare_class).then_some(f))
            .collect();
        candidate_files.sort_by_key(|p| {
            let same_dir = p.parent() == file.parent();
            (!same_dir, *p)
        });
        for cand_file in candidate_files {
            if let Some(fir) = resolve_class_method(bare_class, method_name, cand_file, fi) {
                return Some((cand_file.clone(), fir));
            }
        }
    }

    None
}

/// Resolves `class_name`'s constructor method — Python's `__init__` or JS/TS's `constructor`,
/// tried in that order via the same `resolve_class_method` both ordinary methods use.
#[allow(dead_code)]
pub(super) fn resolve_constructor<'a>(
    class_name: &str,
    file: &Path,
    fi: &FunctionIndex<'a>,
) -> Option<&'a FunctionIr> {
    resolve_class_method(class_name, "__init__", file, fi)
        .or_else(|| resolve_class_method(class_name, "constructor", file, fi))
}

/// Resolves `class_name`'s constructor (`__init__` or `constructor`) across file boundaries via
/// `world` (`EXT-02`).
pub(super) fn resolve_constructor_in_world<'a>(
    class_name: &str,
    file: &Path,
    world: &WorldIndex<'a>,
) -> Option<(PathBuf, &'a FunctionIr)> {
    resolve_class_method_in_world(class_name, "__init__", file, world)
        .or_else(|| resolve_class_method_in_world(class_name, "constructor", file, world))
}

/// Checks whether `class_name` is a known class in the current file, via `NamingEnvironment`,
/// or in `world.class_index` (`EXT-02`).
pub(super) fn is_known_class(class_name: &str, ctx: &Ctx) -> bool {
    if ctx.known_classes.is_some_and(|s| s.contains(class_name)) {
        return true;
    }
    if let Some(env) = ctx.world.naming {
        if let Some((alias, rest)) = class_name.split_once('.') {
            if let Some(Resolution::Resolved {
                target_file,
                target_name: None,
            }) = env.resolve(ctx.file, alias)
                && ctx
                    .world
                    .class_index
                    .and_then(|ci| ci.get(target_file))
                    .is_some_and(|s| s.contains(rest))
            {
                return true;
            }
        } else if let Some(Resolution::Resolved {
            target_file,
            target_name,
        }) = env.resolve(ctx.file, class_name)
        {
            let target_cls = target_name.as_deref().unwrap_or(class_name);
            if ctx
                .world
                .class_index
                .and_then(|ci| ci.get(target_file))
                .is_some_and(|s| s.contains(target_cls))
            {
                return true;
            }
        }
    }
    false
}

/// `var = ClassName(args...)` (Phase 23, design spec 3.2; extended cross-file in `EXT-02`): starts
/// tracking `var` as a receiver of class `class_name`, seeding its field state from `class_name`'s
/// constructor summary (if any exists and reaches a field via `field_mutation_paths`) exactly like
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
    let mut resolved_class_name = class_name.to_string();
    if let Some(sums) = ctx.world.summaries
        && let Some((ctor_file, ctor)) = resolve_constructor_in_world(class_name, ctx.file, ctx.world)
    {
        if let Some(cls) = &ctor.class_name {
            resolved_class_name = cls.clone();
        }
        if let Some(summary) = sums.get(&(
            ctor_file,
            ctor.name.clone(),
            ctx.cwe_id.to_string(),
        )) && !summary.field_mutation_paths.is_empty()
            && let Some(prefix) = args.iter().find_map(|a| eval_taint(a, tainted, ctx))
        {
            // `ctor.name` is already `"ClassName.constructor"` under JS/TS's qualified-name
            // convention, but bare (`"__init__"`) under Python's — display consistently either way.
            let ctor_label = if ctor.name.contains('.') {
                ctor.name.clone()
            } else {
                format!("{resolved_class_name}.{}", ctor.name)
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
    }
    let is_explicit_import = ctx
        .world
        .naming
        .and_then(|env| {
            let head = class_name.split('.').next().unwrap_or(class_name);
            env.resolve(ctx.file, head)
        })
        .is_some();
    let mut candidate_classes = vec![class_name.to_string()];
    if !is_explicit_import && resolved_class_name != class_name {
        candidate_classes.push(resolved_class_name);
    }
    ctx.receiver_state.insert(
        var_name.to_string(),
        ReceiverState {
            candidate_classes,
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

/// `obj.method(...)` where `obj` is a tracked receiver (Phase 23, design spec 3.2 & 3.4; extended
/// cross-file in `EXT-02`) — the inter-method state chaining `analyze_function_with_world` needs:
/// composes both directions against `method`'s own `FunctionSummary` in one pass across every
/// candidate class in `ReceiverState::candidate_classes`.
pub(super) fn chain_receiver_method_call(
    obj_name: &str,
    method_name: &str,
    args: &[Expr],
    line: usize,
    tainted: &Tainted,
    ctx: &mut Ctx,
) {
    let Some(sums) = ctx.world.summaries else {
        return;
    };
    let Some(candidates) = ctx
        .receiver_state
        .get(obj_name)
        .map(|r| r.candidate_classes.clone())
    else {
        return;
    };
    let resolved: Vec<(&FunctionIr, &FunctionSummary)> = candidates
        .iter()
        .filter_map(|class_name| {
            let (def_file, callee) =
                resolve_class_method_in_world(class_name, method_name, ctx.file, ctx.world)?;
            let sum = sums.get(&(
                def_file,
                callee.name.clone(),
                ctx.cwe_id.to_string(),
            ))?;
            Some((callee, sum))
        })
        .collect();
    if resolved.is_empty() {
        return;
    }

    // Direct parameter sinks: does this call pass a tainted argument to a method parameter that
    // reaches a sink in `method`'s summary?
    for (callee, summary) in &resolved {
        let skip = usize::from(callee.parameters.first().is_some_and(|p| {
            p == "self" || p == "cls" || Some(p.as_str()) == callee.receiver_var.as_deref()
        }));
        for (arg_expr, param_name) in args.iter().zip(callee.parameters.iter().skip(skip)) {
            let Some(tv) = eval_taint(arg_expr, tainted, ctx) else {
                continue;
            };
            let Some(sink_paths) = summary.param_sink_paths.get(param_name) else {
                continue;
            };
            for template in sink_paths.clone() {
                let mut code_flow = ctx.dfg.path_to(tv.node);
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
                record_hit_and_finding(ctx, tv.params.clone(), code_flow, message);
            }
        }
    }

    // Incoming: does this call observe a field of `obj` that's already tainted, and does some
    // candidate's `method` turn that field into a sink? Checked against the same pre-call field
    // state for every candidate.
    for (_callee, summary) in &resolved {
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
    if resolved.iter().any(|(_, s)| !s.field_mutation_paths.is_empty())
        && let Some(prefix) = args.iter().find_map(|a| eval_taint(a, tainted, ctx))
    {
        for (_callee, summary) in &resolved {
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
