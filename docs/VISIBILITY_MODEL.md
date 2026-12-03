# Flowscope Function & Method Visibility Model

`MODEL-04` replaces the legacy underscore-prefix heuristic (`!func_name.starts_with('_')`) with an explicit, frontend-derived `Visibility` (`Public` | `Private`) on every `FunctionIr` (`src/ir/mod.rs`), enforced uniformly by `should_emit_direct_finding` in `src/engine/propagate/sinks.rs`.

## 1. Per-Language Visibility Rules

| Language | Rule |
|---|---|
| **Python** (`src/ir/parser.rs`) | `Public` if the function is a detected framework route handler (`route_info.is_some()`). Otherwise, inspect the bare symbol name (the segment after the last `.`, so `ClassName._helper` checks `_helper`): `Private` if it starts with `_` (including `_helper` and `__private`), else `Public`. |
| **JavaScript / TypeScript** (`src/ir/javascript.rs`) | `Public` if the function is a detected route handler (`Express`, `Koa`, `NextJs`, or NestJS `@Get`/`@Post`/`@Put`/`@Delete`/`@Patch`/`@All` controller method). Otherwise `Private` if the TypeScript `accessibility_modifier` is `private` or `protected`, or the bare method/function name starts with `#` (ES private method) or `_`; else `Public`. |
| **Go** (`src/ir/golang.rs`) | `Public` if the function is a detected HTTP route handler (`net/http`, `Gin`, `Chi`, `Fiber`, `Echo`), or the bare symbol name is `main` or `init`, or the first character of the bare symbol name (after any receiver prefix) is uppercase (`char::is_uppercase`). Otherwise `Private` (unexported Go identifier). A snippet that should report on its own is exported (`Alloc`, not `alloc`) or is a detected route handler. |

## 2. Summary Composition Invariant

Marking a helper `Visibility::Private` suppresses **standalone** findings emitted directly inside that helper (`ctx.findings`), preventing intra-module false-positive noise on internal helpers. It does **not** suppress taint propagation or summary generation:

- `SinkHit` records are still collected in `ctx.hits` and folded into `FunctionSummary::param_sink_paths` / `field_sink_paths`.
- When a `Visibility::Public` caller or route handler passes tainted input into a `Visibility::Private` helper, the caller emits the full source-to-sink SARIF `codeFlows` trace spanning into the helper.
