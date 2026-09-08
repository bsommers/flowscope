# Data Model: Async Task Queues & Workers (Phase 7 Track B)

## 1. Task Queue Dispatch Kinds

```rust
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaskDispatchKind {
    /// Celery dispatch: `task.delay(...)`, `task.s(...)` (args map positionally 1:1)
    CeleryDirect,
    /// Celery collection dispatch: `task.apply_async(args=[...])` / `task.apply_async((...))`
    CeleryApplyAsync,
    /// Queue enqueue dispatch: `queue.enqueue(func, *args)`, `background_tasks.add_task(func, *args)`
    CallableFirstQueue,
}
```

## 2. Dispatch Resolution Record

```rust
#[derive(Debug, Clone)]
pub struct TaskDispatchResolution<'a> {
    pub target_file: PathBuf,
    pub target_name: String,
    pub target_func: &'a FunctionIr,
    pub arguments: Vec<Expr>,
}
```

## 3. Taint Propagation Flow

```
[ Web Handler / Caller ]
        │
        ▼ (produces tainted value `user_cmd`)
[ Task Dispatch Call ] e.g. `run_job.delay(user_cmd)` or `q.enqueue(run_job, user_cmd)`
        │
        ▼ (resolved via `naming` & `tasks` engine module)
[ Worker Task Entry ] `def run_job(cmd):`
        │
        ▼ (propagates through `run_job` summary)
[ Execution Sink ] `os.system(cmd)`
        │
        ▼
[ SARIF Finding ] (CWE-078 with end-to-end multi-step code flow path)
```
