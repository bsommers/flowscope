//! The naming environment (Phase 3, `specs/005-cross-file-interprocedural-taint`): resolves an
//! `ImportIr` in one scanned file to the specific scanned file (and, for a `from`-import,
//! function) it refers to, or to "unresolved" — the mechanism that lets Phase 2's per-function
//! `FunctionSummary` composition (`specs/004-intrafile-function-summaries`) cross a file boundary.
//! See `contracts/naming-environment-resolution.md` for the exact resolution rules this module
//! implements.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::ir::{CallTarget, ImportIr, SourceFile};

use super::propagate::FunctionIndex;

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
    /// The import's target isn't among the scanned files, matched more than one scanned file
    /// with no way to disambiguate confidently, or (for a `from`-import) named a function that
    /// doesn't exist in the file its module path did resolve to (FR-004, FR-008).
    Unresolved,
}

/// A per-scan mapping from (importing file, local name) to its `Resolution`, built once after
/// every requested file has been parsed (research.md #5).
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

/// Builds the naming environment for one scan invocation (`contracts/
/// naming-environment-resolution.md`'s Inputs section: every successfully-parsed file, plus the
/// scan root). Must run after every requested file has been parsed — resolution needs to see the
/// whole scanned set, not just the importing file, since an import can name any other file in the
/// scan (research.md #5's two-pass structure; `data-model.md`'s Validation rules).
pub fn build(files: &[SourceFile], scan_root: &Path) -> NamingEnvironment {
    let mut resolutions = HashMap::new();
    for f in files {
        for imp in &f.imports {
            let resolution = resolve_import(f, imp, scan_root, files);
            resolutions.insert((f.path.clone(), imp.local_name.clone()), resolution);
        }
    }
    NamingEnvironment { resolutions }
}

/// Implements `contracts/naming-environment-resolution.md`'s resolution rules for one `ImportIr`.
fn resolve_import(
    importing_file: &SourceFile,
    imp: &ImportIr,
    scan_root: &Path,
    files: &[SourceFile],
) -> Resolution {
    // Rule 5: a wildcard import always resolves `Unresolved`, regardless of whether its module
    // itself would otherwise resolve — its bound names aren't statically enumerable.
    if imp.is_wildcard {
        return Resolution::Unresolved;
    }

    // Rule 1 (absolute, relative_level == 0): matched against the scan root. Rule 2 (relative,
    // relative_level >= 1): matched against the *importing file's own directory*, walking up one
    // additional parent per level beyond 1 — never the scan root.
    let base_dir: PathBuf = if imp.relative_level == 0 {
        scan_root.to_path_buf()
    } else {
        let mut dir = importing_file
            .path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_default();
        for _ in 1..imp.relative_level {
            dir = dir.parent().map(Path::to_path_buf).unwrap_or(dir);
        }
        dir
    };

    let joined: PathBuf = imp
        .module_path
        .iter()
        .fold(base_dir, |acc, part| acc.join(part));
    // Both candidate forms are always tried (rule 1): a plain module file, or a package
    // directory's `__init__.py`. When `module_path` is empty (a bare `from . import x`),
    // `joined` is the importing file's own directory and only the `__init__.py` candidate can
    // ever match a real file — the `.py`-suffixed candidate is a harmless no-op probe in that
    // case.
    let candidates = [joined.with_extension("py"), joined.join("__init__.py")];

    let matches: Vec<&SourceFile> = files
        .iter()
        .filter(|f| candidates.contains(&f.path))
        .collect();

    // Ambiguity rule (FR-004): more than one scanned file satisfying the same import is never
    // guessed, exactly like zero matches.
    let [only] = matches.as_slice() else {
        return Resolution::Unresolved;
    };
    let target_file = only.path.clone();

    match &imp.original_name {
        // Rule 3: a module-level import binds the module (file) itself, not one function.
        None => Resolution::Resolved {
            target_file,
            target_name: None,
        },
        // Rule 4: a `from`-import must name an actual top-level function in the resolved file.
        Some(name) => {
            if only.functions.iter().any(|f| &f.name == name) {
                Resolution::Resolved {
                    target_file,
                    target_name: Some(name.clone()),
                }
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::parser::parse_file;

    fn parse(path: &str, src: &str) -> SourceFile {
        parse_file(Path::new(path), src).expect("parses")
    }

    #[test]
    fn absolute_from_import_resolves_to_scanned_file() {
        let entry = parse("root/entry.py", "from utils import helper\n");
        let utils = parse("root/utils.py", "def helper(x):\n    pass\n");
        let env = build(&[entry.clone(), utils], Path::new("root"));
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
        let env = build(&[entry.clone(), utils], Path::new("root"));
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
        let env = build(&[entry.clone(), utils], Path::new("root"));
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
        let env = build(&[entry.clone(), init], Path::new("root"));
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
        let env = build(std::slice::from_ref(&entry), Path::new("root"));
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
        let env = build(&[entry.clone(), as_module, as_package], Path::new("root"));
        assert_eq!(
            env.resolve(Path::new("root/entry.py"), "helper"),
            Some(&Resolution::Unresolved)
        );
    }

    #[test]
    fn wildcard_import_is_always_unresolved() {
        let entry = parse("root/entry.py", "from utils import *\n");
        let utils = parse("root/utils.py", "def helper(x):\n    pass\n");
        let env = build(&[entry.clone(), utils], Path::new("root"));
        assert_eq!(
            env.resolve(Path::new("root/entry.py"), ""),
            Some(&Resolution::Unresolved)
        );
    }

    #[test]
    fn from_import_naming_absent_function_is_unresolved() {
        let entry = parse("root/entry.py", "from utils import missing\n");
        let utils = parse("root/utils.py", "def helper(x):\n    pass\n");
        let env = build(&[entry.clone(), utils], Path::new("root"));
        assert_eq!(
            env.resolve(Path::new("root/entry.py"), "missing"),
            Some(&Resolution::Unresolved)
        );
    }

    #[test]
    fn non_imported_name_resolves_to_none_not_unresolved() {
        let entry = parse("root/entry.py", "from utils import helper\n");
        let utils = parse("root/utils.py", "def helper(x):\n    pass\n");
        let env = build(&[entry.clone(), utils], Path::new("root"));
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
        let env = build(&[entry.clone(), utils], Path::new("root"));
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
        let env = build(&[entry.clone(), utils], Path::new("root"));
        let target = CallTarget::Dotted("utils.helper".to_string());
        assert_eq!(
            resolve_call_target(&target, Path::new("root/entry.py"), &empty_index(), &env),
            Some((PathBuf::from("root/utils.py"), "helper".to_string()))
        );
    }

    #[test]
    fn resolve_call_target_falls_back_to_same_file_lookup() {
        let entry = parse("root/entry.py", "def helper(x):\n    pass\n");
        let env = build(std::slice::from_ref(&entry), Path::new("root"));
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
        let env = build(std::slice::from_ref(&entry), Path::new("root"));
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
        let env = build(&[entry.clone(), init], Path::new("root"));
        assert_eq!(
            env.resolve(Path::new("root/entry.py"), "helper"),
            Some(&Resolution::Resolved {
                target_file: PathBuf::from("root/pkg/__init__.py"),
                target_name: Some("helper".to_string()),
            })
        );
    }
}
