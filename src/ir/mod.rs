//! Shared semantic IR (constitution Principle I): a per-file structure combining parsed
//! functions, their statement/expression shape, and (via `cfg`/`dfg`) the control- and
//! data-flow edges the taint engine walks. Phase 1 only needs the subset of Python's grammar
//! that appears in the corpus this feature targets (research.md #2) — assignments, calls,
//! attribute access, binary `+`, f-strings, `if`/`raise`/`return`, and `with`. Anything else
//! parses to `Stmt::Other`/`Expr::Other` rather than failing the whole file.
//!
//! Several fields below (most `line`s, `Stmt::If.cond`'s full expression,
//! `CallTarget::MethodOnExpr.attr`, the literal text inside `FStringPart::Literal`) aren't read
//! by Phase 1's specific engine pass (`engine::propagate`) — it only needs `cond_identifiers`
//! for guard-clause handling, not `cond` itself, for example. They're kept because this is
//! meant to be one shared IR later phases build on (Principle I), not redesigned per phase, and
//! every one of them reflects something the parser genuinely observed, not speculative
//! plumbing.
#![allow(dead_code)]

pub mod cfg;
pub mod dfg;
pub mod golang;
pub mod javascript;
pub mod parser;

use std::path::PathBuf;

/// One parsed source file, with every top-level (and, for now, only top-level) function.
#[derive(Debug, Clone)]
pub struct SourceFile {
    pub path: PathBuf,
    pub functions: Vec<FunctionIr>,
    /// Phase 3 (`specs/005-cross-file-interprocedural-taint`): every top-level `import`/
    /// `from ... import ...` statement, consumed by `engine::naming` to build the naming
    /// environment. Never consulted directly by the taint engine (`data-model.md`).
    pub imports: Vec<ImportIr>,
    /// Phase 7 (`specs/012-state-and-csrf-invariants`): top-level module statements outside functions.
    pub top_level_stmts: Vec<Stmt>,
    /// Inline comment suppressions: line number -> list of suppressed CWE IDs (or "*" for all).
    pub comment_suppressions: std::collections::HashMap<usize, Vec<String>>,
    /// Phase 23, Task 4 (design spec 3.4 "Class Hierarchy Analysis"): every explicit interface
    /// type this file declares *structurally* — i.e. with no nominal `implements`/base-class
    /// keyword tying an implementer to it (Go's `type X interface { ... }`). Python's ABCs and
    /// TS's `implements`/`extends` are nominal instead, already fully captured by
    /// `FunctionIr::class_bases` on each implementer's own methods, so this stays empty for
    /// those frontends — `engine::naming::build_class_hierarchy_index` only consults it to
    /// satisfy Go's implicit structural interfaces (a struct implements an interface iff it
    /// defines every one of the interface's declared method names).
    pub interfaces: Vec<InterfaceIr>,
    /// Phase 23, Task 5 (design spec 3.5 "DTO / Dataclass Recursive Unpacking"): every
    /// class/struct this file *declares* the scalar field schema of — Python dataclass/
    /// Pydantic-model/plain-typed-class annotated class-body fields (`field: Type`), and Go
    /// struct fields. Consumed by `engine::propagate::build_class_schema_index` to recognize
    /// `def handler(payload: UserInputDTO)` and seed `payload.<field>` (recursively, for a
    /// nested field whose own type also names a known local DTO) as pseudo-sources, the same
    /// role `SourceFile::interfaces` plays for Task 4's `ClassHierarchyIndex`. Distinct from a
    /// constructor-assigned `self.field = value` (already discoverable from the existing
    /// `__init__`/`constructor` `FunctionIr`'s own body — no new IR needed for that half).
    pub class_schemas: Vec<ClassSchemaIr>,
}

/// One class/struct's own declared field name plus its declared type, when annotated (Phase 23,
/// Task 5). `type_name: None` for an unannotated field (never produced by the current frontends,
/// which only ever collect a field when it *does* carry a type — kept `Option` for symmetry with
/// `FunctionIr::param_types` and to leave room for a future frontend that can't always resolve one).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ClassFieldIr {
    pub name: String,
    pub type_name: Option<String>,
}

/// A class/struct's own name plus its declared scalar fields (Phase 23, Task 5; see
/// `SourceFile::class_schemas`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ClassSchemaIr {
    pub class_name: String,
    pub fields: Vec<ClassFieldIr>,
}

/// A structurally-declared interface's name and required method-name set (Phase 23, Task 4;
/// currently populated only by `ir::golang`'s `type X interface { ... }` parsing — see
/// `SourceFile::interfaces`). Deliberately name-only, not signature-checked: CHA is a
/// name-and-arity-blind over-approximation industry-wide (disclosed scope limit, not an
/// oversight — see task-4-report.md).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct InterfaceIr {
    pub name: String,
    pub methods: Vec<String>,
}

/// Ergonomic type alias for `SourceFile` (`EXT-02`).
pub type FileIr = SourceFile;
/// Ergonomic type alias for `ClassSchemaIr` (`EXT-02`).
pub type ClassDefIr = ClassSchemaIr;
/// Ergonomic type alias for `ClassFieldIr` (`EXT-02`).
pub type ClassFieldDefIr = ClassFieldIr;
/// Ergonomic type alias for `FunctionIr` representing a class method (`EXT-02`).
pub type ClassMethodIr = FunctionIr;

/// A parsed `import` or `from ... import ...` statement (Phase 3, research.md #2) — new IR data
/// this phase introduces; previously entirely unparsed (fell into the unrecognized-top-level-
/// statement gap). See `data-model.md`'s `ImportIr` for full field semantics.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ImportIr {
    /// The name usable in this file's own code after the import — the alias if `as` was used,
    /// otherwise the imported name itself (`from x import y` -> `y`; `import x as y` -> `y`).
    pub local_name: String,
    /// The dotted module path components (`from pkg.utils import helper` -> `["pkg", "utils"]`).
    pub module_path: Vec<String>,
    /// `0` for an absolute import; `1`/`2`/... for a leading-dot relative import, resolved
    /// relative to the importing file's own directory (research.md #3), not the scan root.
    pub relative_level: usize,
    /// For `from module import name [as alias]`: the real name defined in the target module —
    /// what the naming environment actually looks up. `None` for a plain
    /// `import module [as alias]`, which binds the whole module, not one name.
    pub original_name: Option<String>,
    /// `true` for `from module import *` — always resolves to "unresolved" (research.md #2).
    pub is_wildcard: bool,
    pub line: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FrameworkType {
    FastApi,
    Django,
    Flask,
    Express,
    Koa,
    NextJs,
    GoNetHttp,
    GoGin,
    GoChi,
    GoFiber,
    GoEcho,
}

/// Explicit function/method visibility for standalone finding emission (`MODEL-04`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Visibility {
    #[default]
    Public,
    Private,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RouteInfo {
    pub framework: FrameworkType,
    pub path: String,
    pub methods: Vec<String>,
    pub dependencies: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FunctionIr {
    pub name: String,
    pub parameters: Vec<String>,
    pub body: Vec<Stmt>,
    pub start_line: usize,
    /// Phase 5 (`specs/008-cross-service-http-taint`): every decorator directly above this
    /// function's own definition, consumed by `engine::services` to recognize an HTTP route
    /// handler.
    pub decorators: Vec<DecoratorIr>,
    /// Phase 5 Part 2 (`specs/009-cross-service-grpc-taint`): `true` if this function is a
    /// method defined inside a class matching `*Servicer` naming convention.
    pub is_servicer_method: bool,
    /// Enclosing class base classes / mixins when defined inside a class.
    pub class_bases: Vec<String>,
    /// Phase 6 (`specs/011-framework-models-and-guard-invariants`): web framework route info when recognized.
    pub route_info: Option<RouteInfo>,
    /// The enclosing class's own name when this function is a method (Phase 23, design spec 3.2
    /// "Field-Sensitive Class Instance Summaries") — `None` for a plain top-level function.
    /// Distinct from `class_bases` (that function's *parents*): this is the class's own name,
    /// needed to resolve `obj.method()` back to the specific method a receiver variable's
    /// tracked class defines, and to recognize `self`/`this` as this method's own receiver.
    /// Every frontend that discovers class methods at all (Python, JS/TS) sets it identically,
    /// so `engine::propagate`'s instance-state chaining needs no per-language branching.
    pub class_name: Option<String>,
    /// Each parameter's declared type name, positionally parallel to `parameters` (`None` where
    /// no annotation exists — always `None` for every element in a plain, untyped JS file).
    /// Phase 23, Task 4 (design spec 3.4): the entry point for interface-dispatch resolution — a
    /// parameter whose declared type names a known interface/ABC (an `engine::naming::
    /// ClassHierarchyIndex` entry) is seeded as a tracked receiver the same way
    /// `bind_constructor_call` seeds a concrete `ClassName(...)` instantiation, except fanned out
    /// across every registered implementer instead of one concrete class
    /// (`engine::propagate::chain_receiver_method_call`). Stripped of a leading `*` for Go
    /// (`*Writer` -> `"Writer"`), matching `class_bases`'/`class_name`'s own bare-name
    /// convention there.
    pub param_types: Vec<Option<String>>,
    /// This method's own receiver-variable name, when it differs from the fixed `self`/`this`
    /// convention `receiver_field_name` already recognizes unconditionally — i.e. Go's `func (w
    /// *T) M()`, whose receiver identifier is arbitrary per-method, not a language keyword.
    /// `None` for Python/JS/TS methods (still exactly `self.field`/`this.field`) and for every
    /// non-method function. Phase 23, Task 4: lets `receiver_field_name` recognize a Go struct's
    /// `w.field` read/write as a receiver field without hardcoding Go's convention alongside
    /// Python's/JS's, and without renaming identifiers at parse time.
    pub receiver_var: Option<String>,
    /// Explicit visibility (`Public` vs `Private`), derived by each language frontend (`MODEL-04`).
    pub visibility: Visibility,
}

impl FunctionIr {
    /// Computes a deterministic 64-bit structural hash of this function's IR using `XxHash64`.
    pub fn structural_hash(&self) -> u64 {
        use std::hash::{Hash, Hasher};
        let mut hasher = twox_hash::XxHash64::with_seed(0);
        self.hash(&mut hasher);
        hasher.finish()
    }
}

/// A decorator directly above a function definition (Phase 5, research.md #3). See
/// `data-model.md`'s `DecoratorIr` for full field semantics.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DecoratorIr {
    /// The decorator's callee name, flattened the same way `CallTarget::Dotted` already
    /// flattens a call (e.g. `app.route`, `router.post`).
    pub name: String,
    /// The decorator's first plain string-literal argument, when present (e.g. `"/users/<id>"`)
    /// — `None` if the decorator has no arguments or its first argument isn't a plain string
    /// literal.
    pub first_string_arg: Option<String>,
    /// All positional argument representations.
    pub arguments: Vec<String>,
    /// All keyword argument representations `(name, value)`.
    pub keyword_args: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[allow(clippy::enum_variant_names)] // `ExprStmt` (expression statement) is the standard AST term.
pub enum Stmt {
    Assign {
        target: String,
        value: Expr,
        line: usize,
    },
    ExprStmt {
        expr: Expr,
        line: usize,
    },
    Return {
        value: Option<Expr>,
        line: usize,
    },
    /// `raise ...` — Phase 1 only needs to know a statement unconditionally exits the
    /// function, not the exception's shape.
    Raise {
        line: usize,
    },
    If {
        cond: Expr,
        /// Every identifier referenced anywhere in `cond`, collected at parse time (see
        /// `parser::collect_identifiers`). This is what the engine's guard-clause
        /// taint-clearing (`engine::propagate`) checks — not `cond` itself, since Phase 1
        /// doesn't evaluate conditions, only recognizes "an early exit gated on this
        /// variable" as a validating guard (BETTER_SCANNER.md #5.2 / #1.2).
        cond_identifiers: Vec<String>,
        then_branch: Vec<Stmt>,
        else_branch: Vec<Stmt>,
        line: usize,
    },
    /// `with <expr> as <name>: <body>` — modeled as a binding (like `Assign`) followed by a
    /// nested block, since that's exactly how the corpus uses it (`with open(path) as f:`).
    With {
        context_expr: Expr,
        target: Option<String>,
        body: Vec<Stmt>,
        line: usize,
    },
    /// Any statement kind Phase 1 doesn't need to model precisely (e.g. a bare `import`).
    /// Never taint-relevant on its own, but must not abort parsing of the rest of the function.
    /// `nested` (FRONT-02, Phase 6): any statement block(s) a frontend's catch-all fallback
    /// could still structurally recover from the unrecognized Tree-sitter node (e.g. an
    /// unmodeled compound statement's body) — `engine::propagate` recurses into these so a
    /// tainted value flowing through an unrecognized construct's nested block still reaches its
    /// sink, instead of the taint silently vanishing the moment parsing hits a construct this
    /// frontend doesn't model precisely. Empty for a fallback with no recoverable nested block.
    Other {
        line: usize,
        nested: Vec<Stmt>,
    },
    /// A synthetic single-iteration element-binding loop (Phase 23, design spec 3.1
    /// "Language-Agnostic Collection Lowering", Principle I): lowered once, at parse time,
    /// from a Python list/dict/set comprehension's `for` clause or a JS/TS `.map()`/`.filter()`/
    /// `.forEach()` callback or a Go `for ... range` loop — every one of those collapses to the
    /// same shape ("for each element of `iterable`, bind `binding`, run `body`"), so
    /// `engine::propagate` needs exactly one handler for element-level taint propagation
    /// regardless of source language or which of these constructs produced it. Not used for a
    /// plain condition-only loop with no element binding (still out of this task's scope; those
    /// keep whatever pre-existing per-language handling they had).
    ForEach {
        /// The collection expression being iterated — the comprehension's `for x in <iterable>`
        /// clause, `.map()`/`.filter()`/`.forEach()`'s receiver object, or a Go range clause's
        /// ranged-over expression.
        iterable: Expr,
        /// What each element is bound to for the duration of `body`.
        binding: Binding,
        /// The loop/callback body, synthesized as a single unrolled iteration (design spec 3.1:
        /// one shared IR shape regardless of source syntax) — a comprehension's element
        /// expression becomes a single `ExprStmt`/`Assign`; a `.map()`/`.forEach()` callback's
        /// real body statements are used as-is (with a top-level `return` rewritten to an
        /// `Assign` when the call's own result is itself bound to a variable).
        body: Vec<Stmt>,
        line: usize,
    },
    /// Structured destructuring assignment (Phase 23, design spec 3.1): `a, b = tainted_pair` /
    /// `const { user, token } = req.body`. Distinct from `ForEach` — this binds once rather than
    /// per element of an iteration — but shares the same `Binding` shape so both constructs'
    /// taint propagates through the identical generic mechanism (`engine::propagate::bind_pattern`)
    /// once a leaf name is reached.
    Destructure {
        binding: Binding,
        value: Expr,
        line: usize,
    },
}

/// What a synthetic element-binding loop iteration (`Stmt::ForEach`) or a destructuring
/// assignment (`Stmt::Destructure`) binds a source value to — a plain name, a tuple/array
/// positional pattern, or an object/dict field pattern. Recursive and language-agnostic
/// (Principle I): every frontend lowers its own destructuring/comprehension-binding syntax into
/// this same shape, so `engine::propagate` walks it with one generic function regardless of
/// which language produced it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Binding {
    /// A single bound name (`for x in ...`, `(x) => ...`, `const x = ...`).
    Name(String),
    /// A tuple/array positional pattern (`a, b = ...`, dict-comprehension's `for k, v in ...`) —
    /// each sub-binding is bound to the same source taint (Phase 23 is conservative here, like
    /// the rest of this engine: it doesn't track *which* position of the source value ended up
    /// in which name, only that the whole source's taint reaches every bound name).
    Tuple(Vec<Binding>),
    /// An object/dict field pattern (`const { query } = ...`) — each entry is `(field name read
    /// from the source value, sub-binding)`, e.g. `{ query }` is
    /// `[("query", Binding::Name("query"))]` and `{ token: t }` is
    /// `[("token", Binding::Name("t"))]`.
    Fields(Vec<(String, Binding)>),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Expr {
    Name {
        name: String,
        line: usize,
    },
    Call {
        target: CallTarget,
        args: Vec<Expr>,
        keyword_args: Vec<(String, String)>,
        line: usize,
    },
    /// `left <op> right` — Phase 1 only cares about `+` (string/collection concatenation) and
    /// `*` (needed for CWE-020's `[0] * requested_size` list-repetition sink shape), but keeps
    /// the operator generic rather than hardcoding two variants.
    BinOp {
        left: Box<Expr>,
        op: String,
        right: Box<Expr>,
        line: usize,
    },
    FString {
        parts: Vec<FStringPart>,
        line: usize,
    },
    /// A plain string/number/bool/None literal with no sub-expressions — never tainted.
    Literal {
        line: usize,
        /// The literal's own text, captured only for a plain (non-interpolated) string literal
        /// (Phase 5, `specs/008-cross-service-http-taint`, research.md #4) — `None` for every
        /// other literal kind (`true`/`false`/`none`/`integer`/`float`). Never consulted by the
        /// taint engine itself (a literal is never tainted regardless of its value); only
        /// `engine::services` reads it, to textually match a call's URL argument against an API
        /// Contract's declared endpoint path.
        text: Option<String>,
    },
    /// A `list`/`tuple` literal. Deliberately its own variant, not folded into `Literal`:
    /// per BETTER_SCANNER.md #5.2, a fixed argument list (`["ping", host]`) must NOT be
    /// treated as tainted as a whole just because one element is — that's exactly what
    /// distinguishes `subprocess.run([...], shell=False)` (safe) from
    /// `subprocess.run(f"...{host}", shell=True)` (vulnerable). See `is_tainted` in
    /// `engine::propagate`.
    Collection {
        elements: Vec<Expr>,
        line: usize,
    },
    /// A dictionary literal `{"key": val, ...}`.
    Dict {
        entries: Vec<(Expr, Expr)>,
        line: usize,
    },
    /// A subscript access `value[subscript]` (e.g. `data["key"]`, `items[0]`).
    Subscript {
        value: Box<Expr>,
        subscript: Box<Expr>,
        line: usize,
    },
    /// Anything else (set literals, ...). Never tainted on its own, but `children` (FRONT-02,
    /// Phase 6) carries whatever sub-expressions a frontend's catch-all fallback could still
    /// structurally recover from the unrecognized Tree-sitter node — `engine::propagate`
    /// unions their taint, so a tainted value passed through an unrecognized expression shape
    /// still reaches its sink instead of silently vanishing. Kept as its own variant (not
    /// folded into `Literal`) so a definitely-untainted literal stays distinguishable from an
    /// unmodeled shape that might still carry taint via its children.
    Other {
        line: usize,
        children: Vec<Expr>,
    },
    /// A lambda/arrow-function/closure/func-literal value (Phase 6, FRONT-03..05): `params` are
    /// its formal parameter names and `body` is its statement body (a single-expression body —
    /// Python's `lambda h: ...`, a JS concise arrow `h => ...`, nothing for a Go func literal —
    /// is lowered to a single `Stmt::Return`, unifying all three frontends' closure shapes into
    /// one IR representation `engine::propagate` walks with one shared mechanism). Never tainted
    /// merely by reference (a function value itself carries no data); `engine::propagate`
    /// recognizes a *call* to a name bound to this shape (or `CallTarget::Lambda` for an
    /// immediately-invoked literal) and walks `body` with the call's arguments bound to
    /// `params`, so a closure capturing a free variable from its defining scope, or receiving
    /// a tainted argument, still propagates taint through to its own sink calls or return value.
    Lambda {
        params: Vec<String>,
        body: Vec<Stmt>,
        line: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum FStringPart {
    Literal(String),
    Interpolation(Expr),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum CallTarget {
    /// A bare call, e.g. `eval(x)`, `open(x)`.
    Name(String),
    /// A dotted call rooted at an identifier, e.g. `os.system(x)`, `cursor.execute(x)`.
    /// Flattened to `"os.system"` / `"cursor.execute"` at parse time rather than kept as a
    /// nested attribute chain, since every sink/sanitizer pattern in `rules/python/*.yaml`
    /// matches on the flattened dotted name.
    Dotted(String),
    /// A method call on an arbitrary expression that isn't a plain identifier chain — e.g.
    /// `urllib.request.urlopen(url).read()`, where `.read()`'s object is itself a `call`.
    /// No fixture needs to match a sink/sanitizer against one of these directly, but the
    /// engine still needs `object` (boxed here) to recurse into so a sink nested inside it
    /// (`urlopen(url)`) isn't silently skipped.
    MethodOnExpr { object: Box<Expr>, attr: String },
    /// A direct call to a closure/lambda/func-literal value, not a named reference to one —
    /// Go's immediately-invoked func literal (`func(h string) string { ... }(host)`) is the
    /// only frontend shape that currently produces this (Phase 6, FRONT-05); a named closure
    /// bound via `Stmt::Assign` instead stays `CallTarget::Name` and is resolved through
    /// `engine::propagate`'s `local_closures` table at call time.
    Lambda(Vec<String>, Vec<Stmt>),
}

/// Rule target for an inline suppression directive (`DRY-01`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SuppressedRule {
    /// Suppresses all rules (`*`) on the target line.
    All,
    /// Suppresses a specific rule or CWE identifier (e.g., `"CWE-078"`).
    Specific(String),
}

impl SuppressedRule {
    pub fn as_str(&self) -> &str {
        match self {
            SuppressedRule::All => "*",
            SuppressedRule::Specific(s) => s.as_str(),
        }
    }
}

/// A parsed inline comment suppression directive extracted from a Tree-sitter CST comment node (`DRY-01`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Suppression {
    pub line: usize,
    pub rules: Vec<SuppressedRule>,
    pub is_standalone_line: bool,
}

/// Parses a single comment's text for `flowscope: ignore`, `noqa`, or `nosec` directives.
pub fn parse_suppression_directive(comment_text: &str, line: usize) -> Option<Suppression> {
    let trimmed = comment_text.trim();
    let without_prefix = trimmed
        .strip_prefix("//")
        .or_else(|| trimmed.strip_prefix("/*"))
        .or_else(|| trimmed.strip_prefix('#'))
        .unwrap_or(trimmed);
    let comment = without_prefix
        .strip_suffix("*/")
        .unwrap_or(without_prefix)
        .trim();

    let mut rules = Vec::new();

    if comment.starts_with("flowscope: ignore") || comment.starts_with("flowscope:ignore") {
        let rest = comment
            .trim_start_matches("flowscope: ignore")
            .trim_start_matches("flowscope:ignore")
            .trim();
        if rest.starts_with('[')
            && let Some(end) = rest.find(']')
        {
            let inside = &rest[1..end];
            for item in inside.split(',') {
                let item_trimmed = item.trim();
                if !item_trimmed.is_empty() {
                    rules.push(SuppressedRule::Specific(item_trimmed.to_string()));
                }
            }
        } else {
            rules.push(SuppressedRule::All);
        }
    } else if comment.starts_with("noqa") {
        let rest = comment.trim_start_matches("noqa").trim();
        if let Some(after_colon) = rest.strip_prefix(':') {
            for item in after_colon.trim().split(',') {
                let item_trimmed = item.trim();
                if !item_trimmed.is_empty() {
                    rules.push(SuppressedRule::Specific(item_trimmed.to_string()));
                }
            }
        } else if rest.is_empty() {
            rules.push(SuppressedRule::All);
        }
    } else if comment.starts_with("nosec") {
        let rest = comment.trim_start_matches("nosec").trim();
        if let Some(after_colon) = rest.strip_prefix(':') {
            for item in after_colon.trim().split(',') {
                let item_trimmed = item.trim();
                if !item_trimmed.is_empty() {
                    rules.push(SuppressedRule::Specific(item_trimmed.to_string()));
                }
            }
        } else if rest.is_empty() {
            rules.push(SuppressedRule::All);
        }
    }

    if rules.is_empty() {
        None
    } else {
        Some(Suppression {
            line,
            rules,
            is_standalone_line: false,
        })
    }
}

/// Walks the Tree-sitter CST rooted at `root` and extracts all inline suppression directives
/// from `comment`, `line_comment`, and `block_comment` nodes (`DRY-01`).
pub fn extract_suppressions_from_tree(root: tree_sitter::Node, source: &str) -> Vec<Suppression> {
    let mut suppressions = Vec::new();
    let lines: Vec<&str> = source.lines().collect();
    let mut cursor = root.walk();

    loop {
        let node = cursor.node();
        if matches!(node.kind(), "comment" | "line_comment" | "block_comment") {
            let node_text = node.utf8_text(source.as_bytes()).unwrap_or("");
            let row = node.start_position().row;
            let col = node.start_position().column;
            let line_num = row + 1;
            let is_standalone_line = lines
                .get(row)
                .and_then(|line_str| line_str.get(..col))
                .is_some_and(|prefix| prefix.trim().is_empty());

            if let Some(mut sup) = parse_suppression_directive(node_text, line_num) {
                sup.is_standalone_line = is_standalone_line;
                suppressions.push(sup);
            }
        }

        if cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                return suppressions;
            }
        }
    }
}

/// Builds the line-indexed suppression map (`line -> Vec<rule_id>`) from Tree-sitter CST comment nodes.
/// Standalone comment lines also register against `line + 1` so next-line suppression works identically
/// across Python, JavaScript/TypeScript, and Go.
pub fn extract_comment_suppressions_map(
    root: tree_sitter::Node,
    source: &str,
) -> std::collections::HashMap<usize, Vec<String>> {
    let mut map: std::collections::HashMap<usize, Vec<String>> = std::collections::HashMap::new();
    for sup in extract_suppressions_from_tree(root, source) {
        let rule_strs: Vec<String> = sup.rules.iter().map(|r| r.as_str().to_string()).collect();
        map.entry(sup.line)
            .or_default()
            .extend(rule_strs.iter().cloned());
        if sup.is_standalone_line {
            map.entry(sup.line + 1).or_default().extend(rule_strs);
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn test_python_string_literal_with_hash_ignore_is_not_suppression_but_trailing_comment_is() {
        let src = "\
url = \"https://example.com#flowscope: ignore\"
msg = \"# flowscope: ignore\"
cmd = \"https://example.com\" # flowscope: ignore[CWE-078]
";
        let sf = parser::parse_file(Path::new("test.py"), src).expect("valid python");
        assert!(
            !sf.comment_suppressions.contains_key(&1),
            "URL fragment inside string literal must not be treated as a comment suppression"
        );
        assert!(
            !sf.comment_suppressions.contains_key(&2),
            "hash directive inside string literal must not be treated as a comment suppression"
        );
        assert_eq!(
            sf.comment_suppressions.get(&3),
            Some(&vec!["CWE-078".to_string()])
        );
    }

    #[test]
    fn test_js_and_ts_url_string_literal_does_not_shadow_trailing_suppression_comment() {
        let src = "\
const a = \"https://example.com // flowscope: ignore\";
fetch(\"https://example.com?q=\" + x); // flowscope: ignore[CWE-918]
";
        for ext in ["test.js", "test.ts"] {
            let sf = parser::parse_file(Path::new(ext), src).expect("valid js/ts");
            assert!(
                !sf.comment_suppressions.contains_key(&1),
                "string literal with // flowscope: ignore must not be a suppression in {ext}"
            );
            assert_eq!(
                sf.comment_suppressions.get(&2),
                Some(&vec!["CWE-918".to_string()]),
                "trailing comment after URL string literal must be extracted in {ext}"
            );
        }
    }

    #[test]
    fn test_golang_url_string_literal_and_trailing_suppression_comment() {
        let src = "\
package main
func f() {
\tu := \"https://example.com // flowscope: ignore\"
\t_ = u
\t_ = \"https://example.com\" // flowscope: ignore[CWE-089]
}
";
        let sf = parser::parse_file(Path::new("test.go"), src).expect("valid go");
        assert!(
            !sf.comment_suppressions.contains_key(&3),
            "Go string literal containing // flowscope: ignore must not be a suppression"
        );
        assert_eq!(
            sf.comment_suppressions.get(&5),
            Some(&vec!["CWE-089".to_string()]),
            "Go trailing comment after URL literal must be extracted"
        );
    }
}

