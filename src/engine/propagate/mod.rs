//! The generic intraprocedural and interprocedural taint-propagation engine (`MOD-01`),
//! decomposed into cohesive submodules around [`WorldIndex`]:
//! - [`context`]: [`WorldIndex`], [`AnalysisContext`], [`Ctx`], [`ReceiverState`], [`SinkHit`], [`ReturnHit`], and index type aliases
//! - [`schema`]: [`build_class_index`], [`build_class_schema_index`], recursive DTO field unpacking, and receiver field scanners
//! - [`receiver`]: Constructor binding, receiver method resolution, and CHA fan-out method chaining
//! - [`stmt`]: Statement block walker, destructuring/`ForEach` pattern binding, branch guard sanitization, and specialized block walking
//! - [`expr`]: Expression taint evaluation, summary return composition, scalar neutralization, and CLI flag source seeding
//! - [`sinks`]: Sink expression checking, call resolution, CWE-specific sink guards, and finding/hit emission

pub mod context;
pub mod expr;
pub mod receiver;
pub mod schema;
pub mod sinks;
pub mod stmt;

use std::collections::{BTreeSet, HashMap};
use std::path::Path;

use crate::contracts::ApiContract;
use crate::ir::FunctionIr;
use crate::ir::dfg::Dfg;
use crate::rules::{Kind, Pattern, RuleSet};

use super::naming::{ClassHierarchyIndex, NamingEnvironment};

pub use super::model::Finding;
pub use context::*;
pub(crate) use schema::receiver_field_name;
pub use schema::{
    build_class_index, build_class_schema_index, resolve_class_schema_with_bare_index,
};

use context::{Ctx, ReceiverState, TaintValue, Tainted};
use expr::source_is_any_parameter;
use schema::{collect_dto_field_names_cross_file, collect_receiver_field_names};
use stmt::walk_block;

/// Analyzes `func` against all active CWEs in `world.rules` using the interprocedural indices
/// bundled in `world` (`MOD-01`).
pub fn analyze_function_with_world(
    file: &Path,
    func: &FunctionIr,
    world: &WorldIndex<'_>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for cwe_id in world.rules.active_cwes() {
        let (f, _hits, _return_hits, _field_mutation_paths) =
            analyze_for_cwe(file, func, cwe_id, world);
        findings.extend(f);
    }
    findings
}

/// Propagates taint across every function in `file` using the interprocedural indices bundled in
/// `world` (`MOD-01`).
pub fn propagate_taint_with_world(
    file: &FileIr,
    world: &WorldIndex<'_>,
) -> Result<Vec<Finding>, crate::engine::ScanError> {
    let mut findings = Vec::new();
    for func in &file.functions {
        findings.extend(analyze_function_with_world(&file.path, func, world));
    }
    Ok(findings)
}

/// Standalone intraprocedural entrypoint: propagates taint across every function in `file` using
/// only `rules` (all interprocedural indices `None`).
#[allow(dead_code)]
pub fn propagate_taint(
    file: &FileIr,
    rules: &RuleSet,
) -> Result<Vec<Finding>, crate::engine::ScanError> {
    let world = WorldIndex::new(rules);
    propagate_taint_with_world(file, &world)
}

/// Backwards-compatible wrapper that constructs a [`WorldIndex`] from explicit optional index
/// references and delegates to [`propagate_taint_with_world`].
#[allow(dead_code, clippy::too_many_arguments)]
pub fn propagate_taint_with_index(
    file: &FileIr,
    rules: &RuleSet,
    function_index: Option<&FunctionIndex>,
    summaries: Option<&SummaryTable>,
    naming_env: Option<&NamingEnvironment>,
    contracts: Option<&[ApiContract]>,
    class_index: Option<&ClassIndex>,
    class_hierarchy: Option<&ClassHierarchyIndex>,
    class_schemas: Option<&ClassSchemaIndex>,
) -> Result<Vec<Finding>, crate::engine::ScanError> {
    let world = WorldIndex {
        rules,
        function_index,
        summaries,
        naming: naming_env,
        contracts,
        class_hierarchy,
        class_index,
        class_schemas,
        bare_index: None,
    };
    propagate_taint_with_world(file, &world)
}

/// Backwards-compatible per-function entrypoint that constructs a [`WorldIndex`] from explicit
/// optional index references and delegates to [`analyze_function_with_world`].
#[allow(dead_code, clippy::too_many_arguments)]
pub fn analyze_function_composed(
    file: &Path,
    func: &FunctionIr,
    rules: &RuleSet,
    function_index: Option<&FunctionIndex>,
    summaries: Option<&SummaryTable>,
    naming_env: Option<&NamingEnvironment>,
    contracts: Option<&[ApiContract]>,
    class_index: Option<&ClassIndex>,
    class_hierarchy: Option<&ClassHierarchyIndex>,
    class_schemas: Option<&ClassSchemaIndex>,
) -> Vec<Finding> {
    let world = WorldIndex {
        rules,
        function_index,
        summaries,
        naming: naming_env,
        contracts,
        class_hierarchy,
        class_index,
        class_schemas,
        bare_index: None,
    };
    analyze_function_with_world(file, func, &world)
}

/// Walks `func` once for `cwe_id` to collect the raw per-parameter and per-field facts a
/// `FunctionSummary` is built from (`engine::summary`).
pub(crate) fn collect_summary_facts(
    file: &Path,
    func: &FunctionIr,
    cwe_id: &str,
    world: &WorldIndex<'_>,
) -> (Vec<SinkHit>, Vec<ReturnHit>, FieldMutationPaths) {
    let (_findings, hits, return_hits, field_mutation_paths) =
        analyze_for_cwe(file, func, cwe_id, world);
    (hits, return_hits, field_mutation_paths)
}

fn analyze_for_cwe(
    file: &Path,
    func: &FunctionIr,
    cwe_id: &str,
    world: &WorldIndex<'_>,
) -> (
    Vec<Finding>,
    Vec<SinkHit>,
    Vec<ReturnHit>,
    FieldMutationPaths,
) {
    let rules = world.rules;
    let mut dfg = Dfg::new();
    let mut tainted: Tainted = HashMap::new();
    if source_is_any_parameter(rules, cwe_id) {
        for param in &func.parameters {
            let node = dfg.record(
                None,
                func.start_line,
                func.name.clone(),
                file.to_path_buf(),
                format!("source: parameter '{param}'"),
            );
            tainted.insert(
                param.clone(),
                TaintValue {
                    node,
                    params: BTreeSet::from([param.clone()]),
                },
            );
        }
    }

    for r in rules.for_kind(cwe_id, Kind::Source) {
        match &r.pattern {
            Pattern::Parameter { parameter } => {
                if parameter.starts_with("request") {
                    if !tainted.contains_key("request") {
                        let node = dfg.record(
                            None,
                            func.start_line,
                            func.name.clone(),
                            file.to_path_buf(),
                            "source: request".to_string(),
                        );
                        tainted.insert(
                            "request".to_string(),
                            TaintValue {
                                node,
                                params: BTreeSet::from(["request".to_string()]),
                            },
                        );
                    }
                } else if parameter != "any" && !tainted.contains_key(parameter) {
                    let node = dfg.record(
                        None,
                        func.start_line,
                        func.name.clone(),
                        file.to_path_buf(),
                        format!("source: {parameter}"),
                    );
                    tainted.insert(
                        parameter.clone(),
                        TaintValue {
                            node,
                            params: BTreeSet::from([parameter.clone()]),
                        },
                    );
                }
            }
            Pattern::Call { call, .. }
                if call.starts_with("request.") && !tainted.contains_key("request") =>
            {
                let node = dfg.record(
                    None,
                    func.start_line,
                    func.name.clone(),
                    file.to_path_buf(),
                    "source: request".to_string(),
                );
                tainted.insert(
                    "request".to_string(),
                    TaintValue {
                        node,
                        params: BTreeSet::from(["request".to_string()]),
                    },
                );
            }
            _ => {}
        }
    }

    if func.class_name.is_some() {
        let mut field_names = BTreeSet::new();
        collect_receiver_field_names(&func.body, func.receiver_var.as_deref(), &mut field_names);
        for field in field_names {
            if !tainted.contains_key(&field) {
                let node = dfg.record(
                    None,
                    func.start_line,
                    func.name.clone(),
                    file.to_path_buf(),
                    format!("source: receiver field '{field}'"),
                );
                tainted.insert(
                    field.clone(),
                    TaintValue {
                        node,
                        params: BTreeSet::from([field]),
                    },
                );
            }
        }
    }

    let known_classes: Option<&BTreeSet<String>> =
        world.class_index.and_then(|ci| ci.get(file));
    let interface_impls: Option<&HashMap<String, BTreeSet<String>>> =
        world.class_hierarchy.and_then(|chi| chi.get(file));

    if let Some(class_schemas) = world.class_schemas {
        for (pname, ptype) in func.parameters.iter().zip(func.param_types.iter()) {
            let Some(ty) = ptype else { continue };
            if resolve_class_schema_with_bare_index(
                ty,
                file,
                class_schemas,
                world.naming,
                world.bare_index,
            )
            .is_none()
            {
                continue;
            }
            let mut field_names = BTreeSet::new();
            let mut visited = BTreeSet::new();
            collect_dto_field_names_cross_file(
                ty,
                file,
                class_schemas,
                world.naming,
                world.bare_index,
                &mut visited,
                pname,
                0,
                &mut field_names,
            );
            for field in field_names {
                if tainted.contains_key(&field) {
                    continue;
                }
                let node = dfg.record(
                    None,
                    func.start_line,
                    func.name.clone(),
                    file.to_path_buf(),
                    format!("source: DTO field '{field}'"),
                );
                tainted.insert(
                    field,
                    TaintValue {
                        node,
                        params: BTreeSet::from([pname.clone()]),
                    },
                );
            }
        }
    }

    let mut findings = Vec::new();
    let mut hits = Vec::new();
    let mut return_hits = Vec::new();
    let mut ctx = Ctx {
        dfg: &mut dfg,
        world,
        cwe_id,
        file,
        func_name: &func.name,
        findings: &mut findings,
        hits: &mut hits,
        return_hits: &mut return_hits,
        known_classes,
        receiver_state: HashMap::new(),
        local_closures: HashMap::new(),
        closure_invoke_depth: 0,
        known_collections: HashMap::new(),
    };

    if let Some(chi) = world.class_hierarchy {
        for (pname, ptype) in func.parameters.iter().zip(func.param_types.iter()) {
            let Some(ty) = ptype else { continue };
            let bare_ty = ty.rsplit('.').next().unwrap_or(ty.as_str());
            let mut candidates: BTreeSet<String> = BTreeSet::new();
            // 1. Explicit import resolution takes priority over same-directory classes.
            let mut resolved_via_import = false;
            if let Some(env) = world.naming
                && let Some(super::naming::Resolution::Resolved {
                    target_file,
                    target_name,
                }) = env.resolve(file, bare_ty)
            {
                resolved_via_import = true;
                let lookup_ty = target_name.as_deref().unwrap_or(bare_ty);
                if let Some(target_impls) = chi.get(target_file)
                    && let Some(cands) = target_impls.get(lookup_ty)
                {
                    candidates.extend(cands.iter().cloned());
                }
            }
            // 2. Same-file / same-directory hierarchy lookup (only if not an explicit import).
            if !resolved_via_import
                && let Some(impls) = interface_impls
                && let Some(local_cands) = impls.get(ty).or_else(|| impls.get(bare_ty))
            {
                candidates.extend(local_cands.iter().cloned());
            }
            // 3. Cross-file bare-name hierarchy fallback via precomputed BareClassIndex (or linear scan).
            if !resolved_via_import && candidates.is_empty() {
                if let Some(bi) = world.bare_index {
                    if let Some(cands) = bi.hierarchy_impls.get(bare_ty) {
                        candidates.extend(cands.iter().cloned());
                    }
                } else {
                    for per_file_impls in chi.values() {
                        if let Some(cands) = per_file_impls.get(bare_ty) {
                            candidates.extend(cands.iter().cloned());
                        }
                    }
                }
            }
            if !candidates.is_empty() {
                ctx.receiver_state
                    .entry(pname.clone())
                    .or_insert_with(|| ReceiverState {
                        candidate_classes: candidates.into_iter().collect(),
                        fields: HashMap::new(),
                    });
            }
        }
    }

    walk_block(&func.body, &mut tainted, &mut ctx);

    let mut field_mutation_paths: FieldMutationPaths = HashMap::new();
    if func.class_name.is_some() {
        for (name, tv) in &tainted {
            if let Some(field) = receiver_field_name(name, func.receiver_var.as_deref()) {
                field_mutation_paths.insert(field.to_string(), ctx.dfg.path_to(tv.node));
            }
        }
    }

    (findings, hits, return_hits, field_mutation_paths)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::naming;
    use crate::engine::summary::{DEFAULT_WORK_BUDGET, SummaryMap, compute_summaries_in_memory};
    use crate::ir::parser::parse_file;
    use crate::rules::load_rules;
    use std::path::PathBuf;

    #[test]
    fn test_propagate_taint_with_world_and_backwards_compat_wrappers() {
        let rules = load_rules(Path::new("rules/python")).expect("load python rules");

        let callee_path = PathBuf::from("pkg/callee.py");
        let caller_path = PathBuf::from("pkg/caller.py");

        let callee_ir = parse_file(
            &callee_path,
            "import os\ndef run_sink(cmd):\n    os.system(cmd)\n",
        )
        .expect("parse callee.py");

        let caller_ir = parse_file(
            &caller_path,
            "import os\nfrom callee import run_sink\n\ndef entry(user_input):\n    run_sink(user_input)\n\ndef local_only(user_input):\n    os.system(user_input)\n",
        )
        .expect("parse caller.py");

        let files = vec![callee_ir.clone(), caller_ir.clone()];
        let package_roots = vec![PathBuf::from("pkg")];
        let naming_env = naming::build(&files, &package_roots);
        let mut mem_cache = SummaryMap::new();
        let comp = compute_summaries_in_memory(
            &files,
            &naming_env,
            &rules,
            &mut mem_cache,
            DEFAULT_WORK_BUDGET,
            None,
        );

        let function_index: FunctionIndex = files
            .iter()
            .flat_map(|sf| {
                sf.functions
                    .iter()
                    .map(move |f| ((sf.path.clone(), f.name.clone()), f))
            })
            .collect();
        let class_index = build_class_index(&function_index);
        let class_hierarchy = naming::build_class_hierarchy_index(&files);
        let class_schemas = build_class_schema_index(&files);
        let bare_index = BareClassIndex::build(&class_index, &class_hierarchy, &class_schemas);

        let world: AnalysisContext<'_> = WorldIndex::new(&rules)
            .with_function_index(&function_index)
            .with_summaries(&comp.summaries)
            .with_naming(&naming_env)
            .with_contracts(None)
            .with_class_index(&class_index)
            .with_class_hierarchy(&class_hierarchy)
            .with_class_schemas(&class_schemas)
            .with_bare_index(&bare_index);

        let world_findings =
            propagate_taint_with_world(&caller_ir, &world).expect("propagate_taint_with_world");
        let index_findings = propagate_taint_with_index(
            &caller_ir,
            &rules,
            Some(&function_index),
            Some(&comp.summaries),
            Some(&naming_env),
            None,
            Some(&class_index),
            Some(&class_hierarchy),
            Some(&class_schemas),
        )
        .expect("propagate_taint_with_index");

        assert_eq!(world_findings.len(), index_findings.len());
        assert!(
            world_findings
                .iter()
                .any(|f| f.cwe_id == "CWE-078" && f.function == "entry"),
            "expected cross-file CWE-078 finding in entry()"
        );
        assert!(
            world_findings
                .iter()
                .any(|f| f.cwe_id == "CWE-078" && f.function == "local_only"),
            "expected intraprocedural CWE-078 finding in local_only()"
        );

        let entry_func = caller_ir
            .functions
            .iter()
            .find(|f| f.name == "entry")
            .unwrap();
        let composed_entry = analyze_function_composed(
            &caller_ir.path,
            entry_func,
            &rules,
            Some(&function_index),
            Some(&comp.summaries),
            Some(&naming_env),
            None,
            Some(&class_index),
            Some(&class_hierarchy),
            Some(&class_schemas),
        );
        let world_entry = analyze_function_with_world(&caller_ir.path, entry_func, &world);
        assert_eq!(composed_entry.len(), world_entry.len());

        let standalone_findings = propagate_taint(&caller_ir, &rules).expect("propagate_taint");
        assert!(
            standalone_findings
                .iter()
                .any(|f| f.cwe_id == "CWE-078" && f.function == "local_only")
        );
        assert!(
            !standalone_findings
                .iter()
                .any(|f| f.cwe_id == "CWE-078" && f.function == "entry"),
            "standalone propagate_taint without summaries should not resolve cross-file sink"
        );
    }

    #[test]
    fn test_cross_file_typescript_dto_and_interface_taint_seeding() {
        let rules = load_rules(Path::new("rules/javascript")).expect("load js/ts rules");

        let dto_ir = parse_file(
            Path::new("pkg/dto.ts"),
            r#"
export interface InnerCommand {
    rawCmd: string;
}

export class ExecPayloadDto {
    @IsString()
    cmd: string;
    inner: InnerCommand;
}
"#,
        )
        .expect("parse dto.ts");

        let controller_ir = parse_file(
            Path::new("pkg/controller.ts"),
            r#"
import { exec } from 'child_process';
import { ExecPayloadDto } from './dto';

export class ExecController {
    @Post('/run')
    runCommand(@Body() payload: ExecPayloadDto) {
        exec(payload.cmd);
        exec(payload.inner.rawCmd);
    }
}
"#,
        )
        .expect("parse controller.ts");

        let files = vec![dto_ir, controller_ir.clone()];
        let findings = propagate_in_world(&controller_ir, &files, &[PathBuf::from("pkg")], &rules);
        let cwe78: Vec<_> = findings.iter().filter(|f| f.cwe_id == "CWE-078").collect();
        assert_eq!(
            cwe78.len(),
            2,
            "expected 2 CWE-078 findings (payload.cmd and payload.inner.rawCmd), got {cwe78:?}"
        );
    }

    fn propagate_in_world(
        target: &FileIr,
        files: &[FileIr],
        roots: &[PathBuf],
        rules: &RuleSet,
    ) -> Vec<Finding> {
        use crate::engine::summary::{compute_summaries_in_memory_with_indices, PrebuiltIndices};
        let naming_env = naming::build(files, roots);
        let indices = PrebuiltIndices::build(files);
        let mut mem_cache = SummaryMap::new();
        let comp = compute_summaries_in_memory_with_indices(
            files,
            &naming_env,
            rules,
            &mut mem_cache,
            DEFAULT_WORK_BUDGET,
            None,
            &indices,
        );
        let world = WorldIndex::new(rules)
            .with_function_index(&indices.function_index)
            .with_summaries(&comp.summaries)
            .with_naming(&naming_env)
            .with_class_index(&indices.class_index)
            .with_class_hierarchy(&indices.class_hierarchy_index)
            .with_class_schemas(&indices.class_schema_index)
            .with_bare_index(&indices.bare_index);
        propagate_taint_with_world(target, &world).expect("propagate")
    }

    #[test]
    fn test_cross_file_python_dto_and_cha_method_dispatch() {
        let rules = load_rules(Path::new("rules/python")).expect("load python rules");

        let models_ir = parse_file(
            Path::new("pkg/models.py"),
            r#"
class CommandDto:
    cmd: str

class BaseRunner:
    def set_cmd(self, c: str):
        pass
    def execute(self):
        pass
"#,
        )
        .expect("parse models.py");

        let impl_ir = parse_file(
            Path::new("pkg/impl.py"),
            r#"
import os
from models import BaseRunner

class ShellRunner(BaseRunner):
    def __init__(self, initial: str):
        self.saved = initial

    def set_cmd(self, c: str):
        self.saved = c

    def execute(self):
        os.system(self.saved)
"#,
        )
        .expect("parse impl.py");

        let handler_ir = parse_file(
            Path::new("pkg/handler.py"),
            r#"
from models import CommandDto, BaseRunner
from impl import ShellRunner

def handle_via_interface(dto: CommandDto, runner: BaseRunner):
    runner.set_cmd(dto.cmd)
    runner.execute()

def handle_via_constructor(dto: CommandDto):
    r = ShellRunner(dto.cmd)
    r.execute()
"#,
        )
        .expect("parse handler.py");

        let files = vec![models_ir, impl_ir, handler_ir.clone()];
        let findings = propagate_in_world(&handler_ir, &files, &[PathBuf::from("pkg")], &rules);
        assert!(
            findings
                .iter()
                .any(|f| f.cwe_id == "CWE-078" && f.function == "handle_via_interface"),
            "expected cross-file CHA + DTO CWE-078 finding in handle_via_interface, got {findings:?}"
        );
        assert!(
            findings
                .iter()
                .any(|f| f.cwe_id == "CWE-078" && f.function == "handle_via_constructor"),
            "expected cross-file constructor + DTO CWE-078 finding in handle_via_constructor, got {findings:?}"
        );
    }

    #[test]
    fn test_imported_class_takes_precedence_over_same_directory_bare_class_name() {
        use crate::ir::parser::parse_file;

        let rules = load_rules(Path::new("rules")).expect("load rules");

        let colocated_ir = parse_file(
            Path::new("pkg/colocated.py"),
            "class Runner:\n    def run(self, cmd: str):\n        return 'safe'\n",
        )
        .expect("parse colocated.py");

        let remote_ir = parse_file(
            Path::new("remote/service.py"),
            "import os\n\nclass Runner:\n    def run(self, cmd: str):\n        os.system(cmd)\n",
        )
        .expect("parse service.py");

        let caller_ir = parse_file(
            Path::new("pkg/caller.py"),
            "from service import Runner\n\ndef entry(cmd: str):\n    r = Runner()\n    r.run(cmd)\n",
        )
        .expect("parse caller.py");

        let files = vec![colocated_ir, remote_ir, caller_ir.clone()];
        let roots = vec![PathBuf::from("pkg"), PathBuf::from("remote")];
        let findings = propagate_in_world(&caller_ir, &files, &roots, &rules);
        assert!(
            findings
                .iter()
                .any(|f| f.cwe_id == "CWE-078" && f.function == "entry"),
            "explicitly imported remote/service.py::Runner must take precedence over same-dir pkg/colocated.py::Runner"
        );
    }
}
