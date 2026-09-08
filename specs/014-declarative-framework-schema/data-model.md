# Data Model: Declarative Framework Contract Schema (Phase 8)

## 1. Core Data Structures

### 1.1 `FrameworkModel`
A top-level schema representing a framework or library contract pack:

```yaml
name: "sqlalchemy-enterprise"
version: "1.0.0"
framework: "sqlalchemy"
description: "Security taint and sink models for SQLAlchemy 2.0 ORM and Core"

rules:
  - cwe_id: "CWE-089"
    kind: "sink"
    pattern:
      call: "sqlalchemy.text"
    description: "SQLAlchemy text clause executed directly as SQL"

  - cwe_id: "CWE-089"
    kind: "sink"
    pattern:
      call: "session.execute"
    description: "SQLAlchemy Session execution of raw SQL"

invariants:
  - cwe_id: "CWE-862"
    description: "Database modification without transaction authorization"
    target_action:
      call: "session.commit"
    required_guards:
      - decorator: "permission_required"
      - dependency: "Depends"
      - call: "auth.check_permission"

task_queues:
  dispatch_methods:
    - "enqueue_job"
    - "submit_task"
  queue_methods:
    - "queue_work"
```

### 1.2 In-Memory Rust Data Structures

```rust
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FrameworkModel {
    pub name: String,
    pub version: String,
    pub framework: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub rules: Vec<DetectionRule>,
    #[serde(default)]
    pub invariants: Vec<InvariantRule>,
    #[serde(default)]
    pub task_queues: Option<TaskQueueModel>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TaskQueueModel {
    #[serde(default)]
    pub dispatch_methods: Vec<String>,
    #[serde(default)]
    pub queue_methods: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct LoadedModel {
    pub source_path: PathBuf,
    pub model: FrameworkModel,
}
```

### 1.3 Validation Engine
- Validates that `cwe_id` adheres to `CWE-\d+` format (or recognized aliases).
- Validates that each rule contains valid patterns and descriptions.
- Validates that invariants contain non-empty `required_guards`.
- Supports validating flat rule lists as well as structured `FrameworkModel` packs.
