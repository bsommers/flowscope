//! The naming environment (Phase 3, `specs/005-cross-file-interprocedural-taint`; extended in
//! Phase 4, `specs/007-cross-module-interprocedural-taint`): resolves an `ImportIr` in one
//! scanned file to the specific scanned file (and, for a `from`-import, function) it refers to,
//! or to "unresolved" — the mechanism that lets Phase 2's per-function `FunctionSummary`
//! composition (`specs/004-intrafile-function-summaries`) cross a file boundary, and, since
//! Phase 4, a package boundary. See `specs/005.../contracts/naming-environment-resolution.md`
//! and its Phase 4 addendum, `specs/007.../contracts/multi-root-resolution-addendum.md`, for the
//! exact resolution rules this module implements.

use std::collections::BTreeSet;
use std::collections::HashMap;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

use crate::ir::{CallTarget, ImportIr, SourceFile};

use super::propagate::FunctionIndex;

/// A resolved `from`-import re-export chain (Phase 4, research.md #5) is followed at most this
/// many hops before giving up and resolving `Unresolved` — the same kind of explicit, justified
/// defensive bound Phase 2/3's SCC/fixed-point work budget already establishes (constitution
/// Principle V), sized generously above any real or held-out re-export chain depth.
const MAX_REEXPORT_DEPTH: usize = 16;

/// What an import resolves to (`data-model.md`'s `Naming Environment`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolution {
    Resolved {
        target_file: PathBuf,
        /// Absent for a module-level `import module [as alias]` binding — a subsequent
        /// `alias.func(...)` call resolves `func` by looking it up among `target_file`'s own
        /// top-level functions once the alias itself resolves (`contracts/
        /// naming-environment-resolution.md` rule 3).
        target_name: Option<String>,
    },
    /// The import's target isn't among the scanned files, matched more than one scanned file (in
    /// the same Package Root or across different ones — Phase 4) with no way to disambiguate
    /// confidently, or (for a `from`-import) named a function that doesn't exist — directly or
    /// via a followed re-export chain — in the file its module path did resolve to (FR-004,
    /// FR-006, FR-008).
    Unresolved,
}

/// A per-scan mapping from (importing file, local name) to its `Resolution`, built once after
/// every requested file has been parsed (research.md #5, Phase 3).
#[derive(Debug, Default)]
pub struct NamingEnvironment {
    resolutions: HashMap<(PathBuf, String), Resolution>,
}

impl NamingEnvironment {
    /// Looks up how `local_name`, as used in `importing_file`, resolves — `None` if `local_name`
    /// isn't an imported name in that file at all (distinct from `Some(Unresolved)`, which means
    /// it *is* an import, just one that couldn't be resolved to a scanned file).
    pub fn resolve(&self, importing_file: &Path, local_name: &str) -> Option<&Resolution> {
        self.resolutions
            .get(&(importing_file.to_path_buf(), local_name.to_string()))
    }
}

/// Builds the naming environment for one scan invocation. Must run after every requested file has
/// been parsed — resolution needs to see the whole scanned set, not just the importing file,
/// since an import can name any other file in the scan (research.md #5's two-pass structure;
/// `data-model.md`'s Validation rules).
///
/// `roots` is one Package Root per top-level path the user requested (Phase 4, research.md #1) —
/// a single-path invocation has exactly one root, in which case every rule below degenerates to
/// exactly Phase 3's own single-root behavior (FR-014, SC-006). Duplicate roots (e.g. two bare
/// files requested from the same directory) are treated as one root, never as an ambiguous match
/// against "itself twice".
pub fn build(files: &[SourceFile], roots: &[PathBuf]) -> NamingEnvironment {
    let mut unique_roots: Vec<PathBuf> = Vec::new();
    for r in roots {
        if !unique_roots.contains(r) {
            unique_roots.push(r.clone());
        }
    }

    let mut resolutions = HashMap::new();
    for f in files {
        for imp in &f.imports {
            let mut visited = HashSet::new();
            let resolution = resolve_import(f, imp, &unique_roots, files, 0, &mut visited);
            resolutions.insert((f.path.clone(), imp.local_name.clone()), resolution);
        }
    }
    NamingEnvironment { resolutions }
}

/// File -> every known interface/ABC name in that file -> the concrete classes/structs (also
/// defined in that same file) that implement it (Phase 23, Task 4, design spec 3.4 "Class
/// Hierarchy Analysis"). Per-file, mirroring `engine::propagate::ClassIndex`'s own scoping — the
/// same same-file boundary Task 2's `resolve_class_method` already established for receiver
/// chaining (`engine::propagate::chain_receiver_method_call`, which this index feeds): an
/// interface implemented across file boundaries isn't resolved (a disclosed scope limit, not an
/// oversight — see task-4-report.md).
pub type ClassHierarchyIndex = HashMap<PathBuf, HashMap<String, BTreeSet<String>>>;

/// Builds `ClassHierarchyIndex` once per whole scan (Pass 1, alongside `NamingEnvironment`
/// itself) from every scanned file's own parsed `FunctionIr`/`InterfaceIr` data — never
/// re-derived per function analyzed, mirroring `propagate::build_class_index`'s own
/// once-per-scan rationale.
///
/// Two independent sources feed the same per-file `Interface -> Vec<ConcreteType>` map:
///
/// - **Nominal** (Python `class Circle(Shape):`, TS `class Circle implements Shape`/`extends
///   Shape`): every method's own `FunctionIr::class_name` + `class_bases` already carries this —
///   both frontends parse the class's base/interface list into `class_bases` on each of its
///   methods (`ir::parser::parse_class_methods`, `ir::javascript`'s `class_declaration` handling)
///   — so this is a direct read, no re-parsing.
/// - **Structural** (Go's implicit interface satisfaction — no `implements` keyword at all): a
///   struct implements an interface iff its own method-name set is a superset of the interface's
///   declared method-name set (`SourceFile::interfaces`, `ir::golang`'s `type X interface {...}`
///   parsing). Deliberately name-only, not signature-checked — a bounded, industry-standard CHA
///   heuristic (disclosed in task-4-report.md), not a full type-checker.
pub fn build_class_hierarchy_index(files: &[SourceFile]) -> ClassHierarchyIndex {
    let mut out: ClassHierarchyIndex = HashMap::new();
    let mut global_hierarchy: HashMap<String, BTreeSet<String>> = HashMap::new();
    let mut global_methods_by_type: HashMap<String, BTreeSet<String>> = HashMap::new();

    for f in files {
        let mut per_file: HashMap<String, BTreeSet<String>> = HashMap::new();

        // Nominal: read straight off each method's own `class_name`/`class_bases`. Every class
        // also self-registers as its own implementer (`class_name -> {class_name}`) — CHA's
        // standard cone is "the declared type and everything under it," always including the
        // declared type itself, so a parameter typed as the *base* class (no polymorphism
        // involved at all) still resolves its own methods, and a call site that can only ever
        // receive the base type doesn't get a subclass's unrelated behavior misattributed to it
        // by the union. Go's structural branch below already got this "for free" (its
        // `class_bases` happens to hold the receiver's own type too, a Task 2 convention), which
        // is exactly the inconsistency this closes for Python/TS.
        for func in &f.functions {
            if let Some(class_name) = &func.class_name {
                per_file
                    .entry(class_name.clone())
                    .or_default()
                    .insert(class_name.clone());
                global_hierarchy
                    .entry(class_name.clone())
                    .or_default()
                    .insert(class_name.clone());
                let bare_method = func.name.rsplit('.').next().unwrap_or(func.name.as_str());
                global_methods_by_type
                    .entry(class_name.clone())
                    .or_default()
                    .insert(bare_method.to_string());
                for base in &func.class_bases {
                    per_file
                        .entry(base.clone())
                        .or_default()
                        .insert(class_name.clone());
                    global_hierarchy
                        .entry(base.clone())
                        .or_default()
                        .insert(class_name.clone());
                }
            }
        }

        // Structural (Go / TS): group every discovered class/struct's own method names, then check
        // each declared interface's required method set against every struct's set.
        if !f.interfaces.is_empty() {
            let mut methods_by_type: HashMap<&str, BTreeSet<&str>> = HashMap::new();
            for func in &f.functions {
                if let Some(class_name) = &func.class_name {
                    let bare_method = func.name.rsplit('.').next().unwrap_or(func.name.as_str());
                    methods_by_type
                        .entry(class_name.as_str())
                        .or_default()
                        .insert(bare_method);
                }
            }
            for iface in &f.interfaces {
                // An interface with no declared methods (e.g. Go's empty `interface{}`/`any`) is
                // trivially satisfied by everything — not a useful or actionable fan-out target,
                // so deliberately skipped rather than registering every type in the file as an
                // "implementer".
                if iface.methods.is_empty() {
                    continue;
                }
                for (type_name, methods) in &methods_by_type {
                    if iface
                        .methods
                        .iter()
                        .all(|m| methods.contains(m.as_str()))
                    {
                        per_file
                            .entry(iface.name.clone())
                            .or_default()
                            .insert((*type_name).to_string());
                        global_hierarchy
                            .entry(iface.name.clone())
                            .or_default()
                            .insert((*type_name).to_string());
                    }
                }
            }
        }

        if !per_file.is_empty() {
            out.insert(f.path.clone(), per_file);
        }
    }

    // Cross-file structural interface satisfaction across scanned files (`EXT-02`).
    if files.len() > 1 {
        for f in files {
            for iface in &f.interfaces {
                if iface.methods.is_empty() {
                    continue;
                }
                for (type_name, methods) in &global_methods_by_type {
                    if iface.methods.iter().all(|m| methods.contains(m)) {
                        global_hierarchy
                            .entry(iface.name.clone())
                            .or_default()
                            .insert(type_name.clone());
                    }
                }
            }
        }

        // Propagate cross-file implementers into any file that defines, imports, or annotates a
        // parameter with a base class / interface (`EXT-02`).
        for f in files {
            let mut referenced_types: BTreeSet<String> = BTreeSet::new();
            if let Some(existing) = out.get(&f.path) {
                referenced_types.extend(existing.keys().cloned());
            }
            for iface in &f.interfaces {
                if !iface.methods.is_empty() {
                    referenced_types.insert(iface.name.clone());
                }
            }
            for imp in &f.imports {
                if !imp.local_name.is_empty() {
                    referenced_types.insert(imp.local_name.clone());
                }
                if let Some(orig) = &imp.original_name {
                    referenced_types.insert(orig.clone());
                }
            }
            for func in &f.functions {
                for pt in func.param_types.iter().flatten() {
                    let bare = pt.rsplit('.').next().unwrap_or(pt.as_str());
                    referenced_types.insert(bare.to_string());
                }
            }

            for ty in referenced_types {
                if let Some(impls) = global_hierarchy.get(&ty)
                    && !impls.is_empty()
                {
                    out.entry(f.path.clone())
                        .or_default()
                        .entry(ty)
                        .or_default()
                        .extend(impls.iter().cloned());
                }
            }
        }
    }

    out
}

/// The longest of `roots` that is a path-prefix of `file` — the Package Root `file` belongs to
/// (Phase 4, research.md #4). Computed on demand, never stored on the IR (`data-model.md`).
pub fn owning_root<'a>(file: &Path, roots: &'a [PathBuf]) -> Option<&'a Path> {
    roots
        .iter()
        .filter(|r| file.starts_with(r))
        .max_by_key(|r| r.components().count())
        .map(PathBuf::as_path)
}

fn append_extension(base: &Path, ext: &str) -> PathBuf {
    let mut os = base.as_os_str().to_os_string();
    os.push(".");
    os.push(ext);
    PathBuf::from(os)
}

/// Resolves `module_path`, an absolute dotted path, against every root in `roots` — Rule 1 of
/// `multi-root-resolution-addendum.md`. Returns the single scanned file it matches, or `None` if
/// zero or more than one root/file combination matches (Rule 4 — never guessed).
/// Supports Python (`.py`, `__init__.py`), TypeScript/JavaScript (`.ts`, `.tsx`, `.js`, `.jsx`,
/// `.mjs`, `.cjs`, `index.*`), and Go (`.go`) module extensions (`EXT-02`), including dotted
/// module stems such as `user.dto.ts` and `cmd.util.js`.
fn resolve_module_path<'a>(
    module_path: &[String],
    roots: &[PathBuf],
    files: &'a [SourceFile],
) -> Option<&'a SourceFile> {
    let mut matches: Vec<&SourceFile> = Vec::new();
    for root in roots {
        let joined: PathBuf = module_path
            .iter()
            .fold(root.clone(), |acc, part| acc.join(part));
        let candidates = [
            append_extension(&joined, "py"),
            joined.join("__init__.py"),
            append_extension(&joined, "ts"),
            append_extension(&joined, "tsx"),
            append_extension(&joined, "js"),
            append_extension(&joined, "jsx"),
            append_extension(&joined, "mjs"),
            append_extension(&joined, "cjs"),
            joined.join("index.ts"),
            joined.join("index.tsx"),
            joined.join("index.js"),
            joined.join("index.jsx"),
            append_extension(&joined, "go"),
        ];
        for f in files {
            if candidates.contains(&f.path) && !matches.iter().any(|m| m.path == f.path) {
                matches.push(f);
            }
        }
    }
    let [only] = matches.as_slice() else {
        return None;
    };
    Some(only)
}

/// Computes the absolute dotted module path a relative import refers to (Phase 4, research.md
/// #3; `multi-root-resolution-addendum.md` Rule 2): the importing file's own root-relative
/// `__package__` (its path relative to its owning root, extension dropped, `/` replaced by `.`,
/// last segment dropped — the same computation whether or not the file is itself `__init__.py`,
/// verified against Phase 3's existing test fixtures), truncated by one additional segment per
/// relative-import level beyond 1, with the import's own `module_path` appended.
fn relative_to_absolute_module_path(
    importing_file: &SourceFile,
    imp: &ImportIr,
    roots: &[PathBuf],
) -> Option<Vec<String>> {
    let root = owning_root(&importing_file.path, roots)?;
    let rel = importing_file.path.strip_prefix(root).ok()?;
    let mut segments: Vec<String> = rel
        .with_extension("")
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    // __package__ is the file's own dotted path with its last segment dropped — true both for an
    // ordinary module (drop the module's own name) and for `__init__.py` (drop the literal
    // "__init__" segment, leaving exactly the package's own dotted name).
    segments.pop();

    let drop = imp.relative_level.saturating_sub(1);
    let keep = segments.len().saturating_sub(drop);
    let mut absolute = segments[..keep].to_vec();
    absolute.extend(imp.module_path.iter().cloned());
    Some(absolute)
}

/// Checks whether `sf` directly defines `name` as a top-level function, class, DTO schema, or
/// interface (`EXT-02`).
fn file_defines_symbol(sf: &SourceFile, name: &str) -> bool {
    sf.functions
        .iter()
        .any(|f| f.name == name || f.class_name.as_deref() == Some(name))
        || sf.class_schemas.iter().any(|s| s.class_name == name)
        || sf.interfaces.iter().any(|i| i.name == name)
}

/// Implements `multi-root-resolution-addendum.md`'s resolution rules for one `ImportIr`,
/// following a `from`-import's re-export chain (Rule 3) up to `MAX_REEXPORT_DEPTH` hops or a
/// detected cycle, whichever comes first.
fn resolve_import(
    importing_file: &SourceFile,
    imp: &ImportIr,
    roots: &[PathBuf],
    files: &[SourceFile],
    depth: usize,
    visited: &mut HashSet<(PathBuf, String)>,
) -> Resolution {
    // Rule 5 (Phase 3, unchanged): a wildcard import always resolves `Unresolved`.
    if imp.is_wildcard {
        return Resolution::Unresolved;
    }

    if depth > MAX_REEXPORT_DEPTH {
        return Resolution::Unresolved;
    }
    let key = (importing_file.path.clone(), imp.local_name.clone());
    if !visited.insert(key) {
        return Resolution::Unresolved; // a re-export cycle (FR-008) — never a coverage gap.
    }

    // Rule 1 (absolute) / Rule 2 (relative, via its equivalent absolute path) — both resolved by
    // the same multi-root search (Rule 4's ambiguity check applies identically either way).
    let absolute_module_path: Vec<String> = if imp.relative_level == 0 {
        imp.module_path.clone()
    } else {
        match relative_to_absolute_module_path(importing_file, imp, roots) {
            Some(path) => path,
            None => return Resolution::Unresolved,
        }
    };

    let Some(only) = resolve_module_path(&absolute_module_path, roots, files) else {
        return Resolution::Unresolved;
    };
    let target_file = only.path.clone();

    match &imp.original_name {
        // Rule (Phase 3, unchanged): a module-level import binds the module (file) itself.
        None => Resolution::Resolved {
            target_file,
            target_name: None,
        },
        // Rule 3 (Phase 4 + EXT-02): a `from`-import / named ES import must name an actual
        // top-level function, class, DTO schema, or interface in the resolved file, directly
        // defined or reached by following that file's own re-export of the same name.
        Some(name) => {
            if file_defines_symbol(only, name) {
                Resolution::Resolved {
                    target_file,
                    target_name: Some(name.clone()),
                }
            } else if let Some(reexport) = only.imports.iter().find(|i| &i.local_name == name) {
                resolve_import(only, reexport, roots, files, depth + 1, visited)
            } else {
                Resolution::Unresolved
            }
        }
    }
}

/// Resolves `target`, evaluated within `file`, to the specific (defining file, function name) it
/// calls — consulting the naming environment first (an imported local name, e.g.
/// `from x import y` then `y(...)`; or a module-alias attribute call, e.g. `import x` then
/// `x.y(...)`), then falling back to a same-file lookup by bare name (`data-model.md`'s "three
/// tiers, not two" note — same-file resolution unchanged from Phase 2). `None` when neither tier
/// resolves; the caller falls through to its own existing conservative default. Used both by
/// `engine::summary`'s call-graph/cache-key-callee enumeration (research.md #4) and by
/// `engine::propagate`'s taint composition (research.md #1-3).
pub fn resolve_call_target(
    target: &CallTarget,
    file: &Path,
    function_index: &FunctionIndex,
    env: &NamingEnvironment,
) -> Option<(PathBuf, String)> {
    match target {
        CallTarget::Name(name) => {
            if let Some(Resolution::Resolved {
                target_file,
                target_name: Some(fname),
            }) = env.resolve(file, name)
            {
                return Some((target_file.clone(), fname.clone()));
            }
            if function_index.contains_key(&(file.to_path_buf(), name.clone())) {
                return Some((file.to_path_buf(), name.clone()));
            }
            None
        }
        // `alias.func(...)` where `alias` is a module-level `import module [as alias]` binding
        // (`contracts/naming-environment-resolution.md` rule 3) — this IR flattens a dotted call
        // to one string (research.md #3 in `001-single-function-taint`), so the module alias is
        // the segment before the first `.`; only a single hop past it is resolved.
        CallTarget::Dotted(dotted) => {
            let (alias, rest) = dotted.split_once('.')?;
            if rest.contains('.') {
                return None;
            }
            if let Some(Resolution::Resolved {
                target_file,
                target_name: None,
            }) = env.resolve(file, alias)
            {
                return Some((target_file.clone(), rest.to_string()));
            }
            None
        }
        CallTarget::MethodOnExpr { .. } => None,
        // A direct call to a func-literal/IIFE has no named callee to resolve.
        CallTarget::Lambda(..) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::parser::parse_file;

    fn parse(path: &str, src: &str) -> SourceFile {
        parse_file(Path::new(path), src).expect("parses")
    }

    fn parse_go(path: &str, src: &str) -> SourceFile {
        crate::ir::golang::parse_golang_file(Path::new(path), src).expect("parses")
    }

    fn one_root(root: &str) -> Vec<PathBuf> {
        vec![PathBuf::from(root)]
    }

    #[test]
    fn absolute_from_import_resolves_to_scanned_file() {
        let entry = parse("root/entry.py", "from utils import helper\n");
        let utils = parse("root/utils.py", "def helper(x):\n    pass\n");
        let env = build(&[entry.clone(), utils], &one_root("root"));
        assert_eq!(
            env.resolve(Path::new("root/entry.py"), "helper"),
            Some(&Resolution::Resolved {
                target_file: PathBuf::from("root/utils.py"),
                target_name: Some("helper".to_string()),
            })
        );
    }

    #[test]
    fn dotted_module_path_resolves_to_nested_scanned_file() {
        let entry = parse("root/entry.py", "from pkg.utils import helper\n");
        let utils = parse("root/pkg/utils.py", "def helper(x):\n    pass\n");
        let env = build(&[entry.clone(), utils], &one_root("root"));
        assert_eq!(
            env.resolve(Path::new("root/entry.py"), "helper"),
            Some(&Resolution::Resolved {
                target_file: PathBuf::from("root/pkg/utils.py"),
                target_name: Some("helper".to_string()),
            })
        );
    }

    #[test]
    fn module_level_import_resolves_to_file_with_no_target_name() {
        let entry = parse("root/entry.py", "import utils\n");
        let utils = parse("root/utils.py", "def helper(x):\n    pass\n");
        let env = build(&[entry.clone(), utils], &one_root("root"));
        assert_eq!(
            env.resolve(Path::new("root/entry.py"), "utils"),
            Some(&Resolution::Resolved {
                target_file: PathBuf::from("root/utils.py"),
                target_name: None,
            })
        );
    }

    #[test]
    fn relative_import_resolves_against_importing_files_own_directory() {
        let entry = parse("root/pkg/entry.py", "from . import utils\n");
        let init = parse("root/pkg/__init__.py", "def utils(x):\n    pass\n");
        let env = build(&[entry.clone(), init], &one_root("root"));
        assert_eq!(
            env.resolve(Path::new("root/pkg/entry.py"), "utils"),
            Some(&Resolution::Resolved {
                target_file: PathBuf::from("root/pkg/__init__.py"),
                target_name: Some("utils".to_string()),
            })
        );
    }

    #[test]
    fn import_matching_zero_scanned_files_is_unresolved() {
        let entry = parse("root/entry.py", "from shlex import quote\n");
        let env = build(std::slice::from_ref(&entry), &one_root("root"));
        assert_eq!(
            env.resolve(Path::new("root/entry.py"), "quote"),
            Some(&Resolution::Unresolved)
        );
    }

    #[test]
    fn import_matching_two_scanned_files_is_unresolved_not_guessed() {
        let entry = parse("root/entry.py", "from utils import helper\n");
        let as_module = parse("root/utils.py", "def helper(x):\n    pass\n");
        let as_package = parse("root/utils/__init__.py", "def helper(x):\n    pass\n");
        let env = build(&[entry.clone(), as_module, as_package], &one_root("root"));
        assert_eq!(
            env.resolve(Path::new("root/entry.py"), "helper"),
            Some(&Resolution::Unresolved)
        );
    }

    #[test]
    fn wildcard_import_is_always_unresolved() {
        let entry = parse("root/entry.py", "from utils import *\n");
        let utils = parse("root/utils.py", "def helper(x):\n    pass\n");
        let env = build(&[entry.clone(), utils], &one_root("root"));
        assert_eq!(
            env.resolve(Path::new("root/entry.py"), ""),
            Some(&Resolution::Unresolved)
        );
    }

    #[test]
    fn from_import_naming_absent_function_is_unresolved() {
        let entry = parse("root/entry.py", "from utils import missing\n");
        let utils = parse("root/utils.py", "def helper(x):\n    pass\n");
        let env = build(&[entry.clone(), utils], &one_root("root"));
        assert_eq!(
            env.resolve(Path::new("root/entry.py"), "missing"),
            Some(&Resolution::Unresolved)
        );
    }

    #[test]
    fn non_imported_name_resolves_to_none_not_unresolved() {
        let entry = parse("root/entry.py", "from utils import helper\n");
        let utils = parse("root/utils.py", "def helper(x):\n    pass\n");
        let env = build(&[entry.clone(), utils], &one_root("root"));
        assert_eq!(
            env.resolve(Path::new("root/entry.py"), "not_an_import"),
            None
        );
    }

    fn empty_index<'a>() -> FunctionIndex<'a> {
        HashMap::new()
    }

    #[test]
    fn resolve_call_target_follows_a_from_import_bare_name() {
        let entry = parse("root/entry.py", "from utils import helper\n");
        let utils = parse("root/utils.py", "def helper(x):\n    pass\n");
        let env = build(&[entry.clone(), utils], &one_root("root"));
        let target = CallTarget::Name("helper".to_string());
        assert_eq!(
            resolve_call_target(&target, Path::new("root/entry.py"), &empty_index(), &env),
            Some((PathBuf::from("root/utils.py"), "helper".to_string()))
        );
    }

    #[test]
    fn resolve_call_target_follows_a_module_alias_attribute_call() {
        let entry = parse("root/entry.py", "import utils\n");
        let utils = parse("root/utils.py", "def helper(x):\n    pass\n");
        let env = build(&[entry.clone(), utils], &one_root("root"));
        let target = CallTarget::Dotted("utils.helper".to_string());
        assert_eq!(
            resolve_call_target(&target, Path::new("root/entry.py"), &empty_index(), &env),
            Some((PathBuf::from("root/utils.py"), "helper".to_string()))
        );
    }

    #[test]
    fn resolve_call_target_falls_back_to_same_file_lookup() {
        let entry = parse("root/entry.py", "def helper(x):\n    pass\n");
        let env = build(std::slice::from_ref(&entry), &one_root("root"));
        let func = &entry.functions[0];
        let mut fi: FunctionIndex = HashMap::new();
        fi.insert((PathBuf::from("root/entry.py"), "helper".to_string()), func);
        let target = CallTarget::Name("helper".to_string());
        assert_eq!(
            resolve_call_target(&target, Path::new("root/entry.py"), &fi, &env),
            Some((PathBuf::from("root/entry.py"), "helper".to_string()))
        );
    }

    #[test]
    fn resolve_call_target_is_none_for_an_unresolved_stdlib_dotted_call() {
        let entry = parse("root/entry.py", "import os\n");
        let env = build(std::slice::from_ref(&entry), &one_root("root"));
        let target = CallTarget::Dotted("os.system".to_string());
        assert_eq!(
            resolve_call_target(&target, Path::new("root/entry.py"), &empty_index(), &env),
            None
        );
    }

    #[test]
    fn absolute_import_matches_a_package_init_file() {
        // contracts/naming-environment-resolution.md rule 1: `<path>/__init__.py` is tried
        // alongside `<path>.py` for a package-style import naming a directory.
        let entry = parse("root/entry.py", "from pkg import helper\n");
        let init = parse("root/pkg/__init__.py", "def helper(x):\n    pass\n");
        let env = build(&[entry.clone(), init], &one_root("root"));
        assert_eq!(
            env.resolve(Path::new("root/entry.py"), "helper"),
            Some(&Resolution::Resolved {
                target_file: PathBuf::from("root/pkg/__init__.py"),
                target_name: Some("helper".to_string()),
            })
        );
    }

    // --- Phase 4 (specs/007-cross-module-interprocedural-taint) ---

    #[test]
    fn absolute_import_resolves_across_a_different_package_root() {
        // A Package Root is the *parent* of the importable package directory (a sys.path entry),
        // not the package directory itself — `utils/src` is the root, `utils` is the package.
        let entry = parse("app/src/entry.py", "from utils.helpers import run_ping\n");
        let helpers = parse("utils/src/utils/helpers.py", "def run_ping(x):\n    pass\n");
        let roots = vec![PathBuf::from("app/src"), PathBuf::from("utils/src")];
        let env = build(&[entry.clone(), helpers], &roots);
        assert_eq!(
            env.resolve(Path::new("app/src/entry.py"), "run_ping"),
            Some(&Resolution::Resolved {
                target_file: PathBuf::from("utils/src/utils/helpers.py"),
                target_name: Some("run_ping".to_string()),
            })
        );
    }

    #[test]
    fn absolute_import_matching_two_different_roots_is_unresolved() {
        let entry = parse("app/entry.py", "from utils import helper\n");
        let a = parse("root_a/utils.py", "def helper(x):\n    pass\n");
        let b = parse("root_b/utils.py", "def helper(x):\n    pass\n");
        let roots = vec![
            PathBuf::from("app"),
            PathBuf::from("root_a"),
            PathBuf::from("root_b"),
        ];
        let env = build(&[entry.clone(), a, b], &roots);
        assert_eq!(
            env.resolve(Path::new("app/entry.py"), "helper"),
            Some(&Resolution::Unresolved)
        );
    }

    #[test]
    fn single_root_is_unaffected_by_multi_root_machinery() {
        // FR-014/SC-006: with exactly one root, behavior must be identical to Phase 3's.
        let entry = parse("root/entry.py", "from utils import helper\n");
        let utils = parse("root/utils.py", "def helper(x):\n    pass\n");
        let env = build(&[entry.clone(), utils], &one_root("root"));
        assert_eq!(
            env.resolve(Path::new("root/entry.py"), "helper"),
            Some(&Resolution::Resolved {
                target_file: PathBuf::from("root/utils.py"),
                target_name: Some("helper".to_string()),
            })
        );
    }

    #[test]
    fn duplicate_roots_are_not_treated_as_ambiguous() {
        let entry = parse("root/entry.py", "from utils import helper\n");
        let utils = parse("root/utils.py", "def helper(x):\n    pass\n");
        let roots = vec![PathBuf::from("root"), PathBuf::from("root")];
        let env = build(&[entry.clone(), utils], &roots);
        assert_eq!(
            env.resolve(Path::new("root/entry.py"), "helper"),
            Some(&Resolution::Resolved {
                target_file: PathBuf::from("root/utils.py"),
                target_name: Some("helper".to_string()),
            })
        );
    }

    #[test]
    fn relative_import_crosses_into_a_sibling_root_via_shared_namespace() {
        let entry = parse(
            "app/src/mycompany/app/handlers.py",
            "from ..utils import run_ping\n",
        );
        let utils_init = parse(
            "utils/src/mycompany/utils/__init__.py",
            "def run_ping(x):\n    pass\n",
        );
        let roots = vec![PathBuf::from("app/src"), PathBuf::from("utils/src")];
        let env = build(&[entry.clone(), utils_init], &roots);
        assert_eq!(
            env.resolve(Path::new("app/src/mycompany/app/handlers.py"), "run_ping"),
            Some(&Resolution::Resolved {
                target_file: PathBuf::from("utils/src/mycompany/utils/__init__.py"),
                target_name: Some("run_ping".to_string()),
            })
        );
    }

    #[test]
    fn init_reexport_is_followed_to_the_real_definition() {
        // `libs` is the Package Root (parent of the `utils` package directory) — not `utils`
        // itself, mirroring real sys.path semantics.
        let entry = parse("app/entry.py", "from utils import run_ping\n");
        let init = parse("libs/utils/__init__.py", "from .helpers import run_ping\n");
        let helpers = parse("libs/utils/helpers.py", "def run_ping(x):\n    pass\n");
        let roots = vec![PathBuf::from("app"), PathBuf::from("libs")];
        let env = build(&[entry.clone(), init, helpers], &roots);
        assert_eq!(
            env.resolve(Path::new("app/entry.py"), "run_ping"),
            Some(&Resolution::Resolved {
                target_file: PathBuf::from("libs/utils/helpers.py"),
                target_name: Some("run_ping".to_string()),
            })
        );
    }

    #[test]
    fn two_level_reexport_chain_is_followed() {
        let entry = parse("app/entry.py", "from a import run_ping\n");
        let a_init = parse("libs/a/__init__.py", "from .b import run_ping\n");
        let b_init = parse("libs/a/b/__init__.py", "from .helpers import run_ping\n");
        let helpers = parse("libs/a/b/helpers.py", "def run_ping(x):\n    pass\n");
        let roots = vec![PathBuf::from("app"), PathBuf::from("libs")];
        let env = build(&[entry.clone(), a_init, b_init, helpers], &roots);
        assert_eq!(
            env.resolve(Path::new("app/entry.py"), "run_ping"),
            Some(&Resolution::Resolved {
                target_file: PathBuf::from("libs/a/b/helpers.py"),
                target_name: Some("run_ping".to_string()),
            })
        );
    }

    #[test]
    fn reexport_cycle_resolves_unresolved_without_looping() {
        let entry = parse("app/entry.py", "from a import thing\n");
        let a_init = parse("libs/a/__init__.py", "from .b import thing\n");
        let b_mod = parse("libs/a/b.py", "from . import thing\n"); // cycles back to a/__init__.py
        let roots = vec![PathBuf::from("app"), PathBuf::from("libs")];
        let env = build(&[entry.clone(), a_init, b_mod], &roots);
        assert_eq!(
            env.resolve(Path::new("app/entry.py"), "thing"),
            Some(&Resolution::Unresolved)
        );
    }

    // --- Phase 23, Task 4 (`ClassHierarchyIndex`) ---

    #[test]
    fn nominal_python_abc_base_registers_the_subclass_as_an_implementer() {
        let src = "\
class Shape(ABC):
    def render(self): pass

class Circle(Shape):
    def render(self): pass
";
        let f = parse("app.py", src);
        let idx = build_class_hierarchy_index(&[f]);
        let per_file = idx.get(Path::new("app.py")).expect("file has an entry");
        // `Shape` -> {`Shape`, `Circle`}: CHA's standard cone is "the declared type and
        // everything under it," always including the declared type itself — a parameter typed
        // `Shape` might genuinely hold a bare `Shape` at runtime too, not only a `Circle`.
        assert_eq!(
            per_file.get("Shape").cloned(),
            Some(BTreeSet::from(["Shape".to_string(), "Circle".to_string()]))
        );
    }

    #[test]
    fn every_class_self_registers_as_its_own_implementer() {
        // A plain class with no base/interface at all must still resolve against its own type
        // name — e.g. a parameter typed as this exact (non-abstract, never-subclassed) class,
        // referenced only by its declared type and never instantiated in that function.
        let src = "\
class Handler:
    def run(self): pass
";
        let f = parse("app.py", src);
        let idx = build_class_hierarchy_index(&[f]);
        let per_file = idx.get(Path::new("app.py")).expect("file has an entry");
        assert_eq!(
            per_file.get("Handler").cloned(),
            Some(BTreeSet::from(["Handler".to_string()]))
        );
    }

    #[test]
    fn nominal_ts_implements_registers_the_class_as_an_implementer() {
        let src = "\
interface Writer {
    write(): void;
}

class FileWriter implements Writer {
    write() {}
}
";
        let f = crate::ir::javascript::parse_javascript_file(Path::new("app.ts"), src, true)
            .expect("parses");
        let idx = build_class_hierarchy_index(&[f]);
        let per_file = idx.get(Path::new("app.ts")).expect("file has an entry");
        assert_eq!(
            per_file.get("Writer").cloned(),
            Some(BTreeSet::from(["FileWriter".to_string()]))
        );
    }

    #[test]
    fn go_structural_satisfaction_registers_a_struct_that_defines_every_method() {
        let src = "\
package main

type Writer interface {
    SetData(x string)
    Write()
}

type UnsafeWriter struct {
    raw string
}

func (w *UnsafeWriter) SetData(x string) {
    w.raw = x
}

func (w *UnsafeWriter) Write() {
}
";
        let f = parse_go("app.go", src);
        let idx = build_class_hierarchy_index(&[f]);
        let per_file = idx.get(Path::new("app.go")).expect("file has an entry");
        assert_eq!(
            per_file.get("Writer").cloned(),
            Some(BTreeSet::from(["UnsafeWriter".to_string()]))
        );
    }

    #[test]
    fn go_struct_missing_one_interface_method_is_not_registered() {
        // Structural satisfaction requires *every* declared method name — a struct with only
        // `SetData` (no `Write`) doesn't implement `Writer`.
        let src = "\
package main

type Writer interface {
    SetData(x string)
    Write()
}

type PartialWriter struct {
    raw string
}

func (p *PartialWriter) SetData(x string) {
    p.raw = x
}
";
        let f = parse_go("app.go", src);
        let idx = build_class_hierarchy_index(&[f]);
        let implementers = idx
            .get(Path::new("app.go"))
            .and_then(|per_file| per_file.get("Writer"));
        assert_eq!(implementers, None);
    }

    #[test]
    fn empty_go_interface_registers_no_implementers() {
        // `interface{}`/`any`-shaped declarations (no required methods) are trivially satisfied
        // by everything — deliberately skipped rather than registering every type in the file.
        let src = "\
package main

type Any interface {
}

type Foo struct {
    x string
}

func (f *Foo) Bar() {}
";
        let f = parse_go("app.go", src);
        let idx = build_class_hierarchy_index(&[f]);
        let per_file = idx.get(Path::new("app.go"));
        assert!(
            per_file.is_none_or(|m| !m.contains_key("Any")),
            "an interface with no required methods must not register any implementer, got {per_file:?}"
        );
    }

    #[test]
    fn ts_named_import_resolves_dto_class_and_interface_across_files() {
        let dto_file = crate::ir::javascript::parse_javascript_file(
            Path::new("src/dto.ts"),
            "export class CreateUserDto { cmd: string; }\nexport interface IRunner { run(x: string): void; }\n",
            true,
        )
        .expect("parses dto.ts");
        let impl_file = crate::ir::javascript::parse_javascript_file(
            Path::new("src/impl.ts"),
            "import { IRunner } from './dto';\nexport class ShellRunner implements IRunner { run(x: string) {} }\n",
            true,
        )
        .expect("parses impl.ts");
        let ctrl_file = crate::ir::javascript::parse_javascript_file(
            Path::new("src/controller.ts"),
            "import { CreateUserDto, IRunner } from './dto';\nexport function handle(dto: CreateUserDto, runner: IRunner) { runner.run(dto.cmd); }\n",
            true,
        )
        .expect("parses controller.ts");

        let files = vec![dto_file, impl_file, ctrl_file];
        let env = build(&files, &one_root("src"));
        assert_eq!(
            env.resolve(Path::new("src/controller.ts"), "CreateUserDto"),
            Some(&Resolution::Resolved {
                target_file: PathBuf::from("src/dto.ts"),
                target_name: Some("CreateUserDto".to_string()),
            })
        );
        assert_eq!(
            env.resolve(Path::new("src/controller.ts"), "IRunner"),
            Some(&Resolution::Resolved {
                target_file: PathBuf::from("src/dto.ts"),
                target_name: Some("IRunner".to_string()),
            })
        );

        let chi = build_class_hierarchy_index(&files);
        let ctrl_impls = chi
            .get(Path::new("src/controller.ts"))
            .and_then(|m| m.get("IRunner"));
        assert_eq!(
            ctrl_impls,
            Some(&BTreeSet::from(["ShellRunner".to_string()]))
        );
    }

    #[test]
    fn ts_and_js_dotted_module_names_resolve_correctly() {
        let dto_file = crate::ir::javascript::parse_javascript_file(
            Path::new("src/user.dto.ts"),
            "export class CreateUserDto { cmd: string; }\n",
            true,
        )
        .expect("parses user.dto.ts");
        let svc_file = crate::ir::javascript::parse_javascript_file(
            Path::new("src/user.service.ts"),
            "export class UserService { execCmd(x: string) {} }\n",
            true,
        )
        .expect("parses user.service.ts");
        let util_file = crate::ir::javascript::parse_javascript_file(
            Path::new("src/cmd.util.js"),
            "function runShell(x) { return x; }\n",
            false,
        )
        .expect("parses cmd.util.js");
        let ctrl_file = crate::ir::javascript::parse_javascript_file(
            Path::new("src/user.controller.ts"),
            "import { CreateUserDto } from './user.dto';\nimport { UserService } from './user.service';\nimport { runShell } from './cmd.util';\nexport function handle(dto: CreateUserDto, svc: UserService) { svc.execCmd(runShell(dto.cmd)); }\n",
            true,
        )
        .expect("parses user.controller.ts");

        let files = vec![dto_file, svc_file, util_file, ctrl_file];
        let env = build(&files, &one_root("src"));
        assert_eq!(
            env.resolve(Path::new("src/user.controller.ts"), "CreateUserDto"),
            Some(&Resolution::Resolved {
                target_file: PathBuf::from("src/user.dto.ts"),
                target_name: Some("CreateUserDto".to_string()),
            })
        );
        assert_eq!(
            env.resolve(Path::new("src/user.controller.ts"), "UserService"),
            Some(&Resolution::Resolved {
                target_file: PathBuf::from("src/user.service.ts"),
                target_name: Some("UserService".to_string()),
            })
        );
        assert_eq!(
            env.resolve(Path::new("src/user.controller.ts"), "runShell"),
            Some(&Resolution::Resolved {
                target_file: PathBuf::from("src/cmd.util.js"),
                target_name: Some("runShell".to_string()),
            })
        );
    }
}
