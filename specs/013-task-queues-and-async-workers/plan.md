# Implementation Plan: Async Task Queues & Workers (Phase 7 Track B)

## 1. Architecture Overview

Phase 7 Track B integrates background task queue modeling into Flowscope's naming resolution, call graph construction, and interprocedural taint propagation.

### Key Components
1. **Parser Extension (`src/ir/parser.rs`)**:
   - Parse `keyword_argument` values into `Expr` so arguments passed as `args=[...]` or `func=...` in `apply_async` / `enqueue_call` are preserved as semantic expressions instead of `Expr::Other`.
2. **Task Queue Resolution (`src/engine/tasks.rs` or `src/engine/naming.rs`)**:
   - `resolve_task_dispatch(target, args, file, function_index, env)`:
     - Detect Celery `.delay`, `.apply_async`, `.s` method calls on local/imported functions.
     - Detect RQ `.enqueue`, `.enqueue_call` and FastAPI `.add_task` calls on queue objects.
     - Unpack `apply_async` collection arguments into positional argument list.
     - Skip callable parameter in `enqueue`/`add_task` and map trailing arguments.
3. **Call Graph Builder (`src/engine/summary.rs`)**:
   - Update `collect_calls_in_expr` to include task queue dispatch edges in the whole-scan call graph so worker task summaries are computed before caller summaries.
4. **Propagator Integration (`src/engine/propagate.rs`)**:
   - In `resolve_call`, delegate to task dispatch resolution when normal direct resolution does not match.
   - Propagate taint from dispatched arguments into worker task summaries.
   - Record code flow steps indicating task enqueuing.

## 2. Testing Strategy
- Unit tests in `src/engine/tasks.rs` / `src/engine/propagate.rs`.
- Integration test 1: Celery `.delay(...)` and cross-module task propagation (`tests/integration/us1_celery_task_queue_taint.rs`).
- Integration test 2: Celery `.apply_async(...)` with collection arguments (`tests/integration/us2_celery_apply_async_taint.rs`).
- Integration test 3: RQ and FastAPI `BackgroundTasks` propagation (`tests/integration/us3_rq_and_background_tasks_taint.rs`).
- Integration test 4: Sanitized task arguments no-finding (`tests/integration/us4_sanitized_task_queue_no_finding.rs`).
