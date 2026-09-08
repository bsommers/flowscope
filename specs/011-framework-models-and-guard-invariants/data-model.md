# Data Model: Framework Models & Invariant Guards (Spec 011)

Documents data structure additions for web framework models and invariant guard checks.

---

## 1. IR Additions (`src/ir/mod.rs`)

```rust
#[derive(Debug, Clone)]
pub struct FunctionIr {
    pub name: String,
    pub params: Vec<String>,
    pub cfg: ControlFlowGraph,
    pub dfg: DataFlowGraph,
    pub is_servicer_method: bool,
    /// NEW: Route and framework handler metadata
    pub route_info: Option<RouteInfo>,
    /// NEW: Extracted function decorators
    pub decorators: Vec<DecoratorIr>,
}

#[derive(Debug, Clone)]
pub struct RouteInfo {
    pub framework: FrameworkType,
    pub path: String,
    pub methods: Vec<String>,
    pub dependencies: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameworkType {
    FastApi,
    Django,
    Flask,
}

#[derive(Debug, Clone)]
pub struct DecoratorIr {
    pub name: String,
    pub arguments: Vec<String>,
}
```

---

## 2. Invariant Rules Model (`src/rules/model.rs`)

```rust
#[derive(Debug, Clone, Deserialize)]
pub struct InvariantRule {
    pub cwe_id: String,
    pub target_action: Pattern,
    pub required_guards: Vec<GuardPattern>,
    pub description: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum GuardPattern {
    Decorator { decorator: String },
    Dependency { dependency: String },
    CallCheck { call: String },
}
```
