# Tasks: specs/013-task-queues-and-async-workers

## Phase 1: Parser & Argument Handling
- [x] T001: In `src/ir/parser.rs`, parse `keyword_argument` values into semantic `Expr` instead of `Expr::Other`
- [x] T002: Add unit tests in `src/ir/parser.rs` verifying keyword argument and collection parsing

## Phase 2: Task Dispatch Resolution Engine
- [x] T003: Create `src/engine/tasks.rs` implementing Celery (`delay`, `apply_async`, `s`), RQ (`enqueue`, `enqueue_call`), and FastAPI `BackgroundTasks` (`add_task`) dispatch resolution
- [x] T004: In `src/engine/summary.rs`, update `collect_calls_in_expr` to include task dispatch edges in the call graph
- [x] T005: In `src/engine/propagate.rs`, integrate task dispatch resolution and argument unwrapping into interprocedural taint propagation
- [x] T006: Add unit tests in `src/engine/tasks.rs` for task resolution and argument mapping

## Phase 3: Integration Tests & Verification
- [x] T007: Integration test `tests/integration/us1_celery_task_queue_taint.rs`
- [x] T008: Integration test `tests/integration/us2_celery_apply_async_taint.rs`
- [x] T009: Integration test `tests/integration/us3_rq_and_background_tasks_taint.rs`
- [x] T010: Integration test `tests/integration/us4_sanitized_task_queue_no_finding.rs`
- [x] T011: Full test suite execution (`cargo test`)
- [x] T012: Python evaluation harness execution (`python3 -m pytest eval/tests`)
- [x] T013: Code formatting & clippy (`cargo fmt --check`, `cargo clippy --all-targets`)
