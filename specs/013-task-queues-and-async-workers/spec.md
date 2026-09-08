# Feature Specification: Async Task Queues & Workers (Phase 7 Track B)

**Feature Branch**: `013-task-queues-and-async-workers`

**Created**: 2026-09-08

**Status**: Planned

**Input**: User roadmap directive to implement Phase 7 Track B: Task Queues and Asynchronous Workers (Celery, RQ / Redis Queue, FastAPI BackgroundTasks).

---

## 1. Scope & Motivation

Modern production Python applications frequently offload expensive or asynchronous operations to background task queues such as **Celery** (`@app.task`, `@shared_task`), **RQ (Redis Queue)** (`queue.enqueue(...)`), and **FastAPI BackgroundTasks** (`background_tasks.add_task(...)`).

In these architectures:
1. Web request handlers act as **producers** / **dispatchers**, passing request data into task invocation methods (`task.delay(...)`, `task.apply_async(...)`, `q.enqueue(...)`, `background_tasks.add_task(...)`).
2. Asynchronous workers act as **consumers**, executing task functions where arguments flow into sensitive sinks (database queries, system commands, HTTP requests, file I/O).

Without task queue modeling, static taint analysis stops at the dispatch boundary, failing to link user-controlled input in web handlers to vulnerabilities in background workers.

This feature introduces **Asynchronous Task Queue Dispatch Resolution** to seamlessly propagate taint across producer-consumer boundaries.

---

## 2. User Scenarios & Testing

### User Story 1 - Celery Task Queue Taint Propagation (Priority: P1)
A security engineer scans a web application where a request handler enqueues a Celery task via `task.delay(...)` or `task.apply_async(...)`. The task function receives untrusted data and passes it to a sink (`os.system`, SQL execution, subprocess).

**Acceptance Scenarios**:
1. **Given** a Celery task `def run_job(cmd): os.system(cmd)` and a view calling `run_job.delay(request.GET.get("c"))`, **When** Flowscope scans the project, **Then** a `CWE-078` finding is emitted tracing taint from `request.GET` through `run_job.delay` into `run_job` and reaching `os.system`.
2. **Given** a Celery task enqueued via `run_job.apply_async(args=[request.GET.get("c")])` or `run_job.apply_async((request.GET.get("c"),))`, **When** Flowscope scans the project, **Then** a `CWE-078` finding is emitted.
3. **Given** a Celery task imported from another module via `tasks.run_job.delay(user_input)`, **When** Flowscope scans the project, **Then** the cross-module task dispatch is resolved and a finding is emitted.

---

### User Story 2 - RQ & FastAPI BackgroundTasks Propagation (Priority: P1)
A security engineer scans an application using RQ (`queue.enqueue(task, arg)`) or FastAPI `BackgroundTasks` (`background_tasks.add_task(task, arg)`).

**Acceptance Scenarios**:
1. **Given** an RQ enqueue call `q.enqueue(process_data, request.POST["payload"])` where `process_data` executes a raw SQL query, **When** Flowscope scans the project, **Then** a `CWE-089` finding is emitted.
2. **Given** a FastAPI endpoint injecting `BackgroundTasks` and calling `background_tasks.add_task(send_webhook, url)` where `send_webhook` performs an HTTP request (`requests.get(url)`), **When** Flowscope scans the project, **Then** a `CWE-918` SSRF finding is emitted.

---

### User Story 3 - Sanitized or Untainted Task Arguments (Priority: P2)
A security engineer scans code where background task arguments are sanitized or derived from safe constants.

**Acceptance Scenarios**:
1. **Given** a task invocation `run_job.delay(shlex.quote(request.GET.get("c")))`, **When** Flowscope scans the project, **Then** no finding is emitted.
2. **Given** a task invocation `run_job.delay("static_safe_string")`, **When** Flowscope scans the project, **Then** no finding is emitted.

---

## 3. Requirements

### Functional Requirements
- **FR-001**: System MUST resolve Celery `.delay(...)`, `.apply_async(...)`, and `.s(...)` calls to target task functions (intra-file and cross-module).
- **FR-002**: System MUST unpack collection arguments passed to `.apply_async(args=[...])` / `.apply_async((...))` to match positional parameters of the worker task.
- **FR-003**: System MUST resolve callable-first queue dispatches (`q.enqueue(fn, *args)`, `queue.enqueue_call(func=fn, args=[...])`, `background_tasks.add_task(fn, *args)`), linking remaining arguments to the worker task parameters.
- **FR-004**: Call graph builder MUST record task queue dispatch edges so worker task summaries are computed before caller summaries in SCC topological ordering.
- **FR-005**: Interprocedural propagator MUST emit standard SARIF v2.1.0 code flows documenting task dispatch and worker execution steps.
- **FR-006**: Parser MUST parse `keyword_argument` values inside calls so arguments like `args=[x]` in `apply_async` are available for taint analysis.

---

## 4. Success Criteria

- **SC-001**: 100% detection rate across Celery, RQ, and FastAPI BackgroundTasks taint fixtures.
- **SC-002**: 0 false positives on sanitized or untainted task queue invocations.
- **SC-003**: Sub-second execution speeds (< 50 ms across multi-file task queue test suites).
- **SC-004**: Zero clippy warnings, clean formatting, and 100% test pass rate across `cargo test` and `python3 -m pytest eval/tests`.
