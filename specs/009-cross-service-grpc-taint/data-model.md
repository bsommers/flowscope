# Data Model: Cross-Service Interprocedural Taint via gRPC/`.proto` Contracts

Documents the additive data structures introduced in `specs/009-cross-service-grpc-taint`.

---

## 1. IR Additions (`src/ir/mod.rs`)

### `FunctionIr`
```rust
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FunctionIr {
    pub name: String,
    pub params: Vec<String>,
    pub cfg: ControlFlowGraph,
    pub dfg: DataFlowGraph,
    pub decorators: Vec<DecoratorIr>,
    /// Set to `true` if this function is a method defined inside a `*Servicer` class.
    #[serde(default)]
    pub is_servicer_method: bool,
}
```

---

## 2. Contract Additions (`src/contracts/mod.rs`)

### `GrpcMethod`
```rust
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrpcMethod {
    pub name: String,
    pub input_type: String,
    pub output_type: String,
}
```

### `GrpcService`
```rust
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrpcService {
    pub name: String,
    pub methods: Vec<GrpcMethod>,
}
```

### `ApiContract`
```rust
#[derive(Debug, Clone, Default)]
pub struct ApiContract {
    pub endpoints: Vec<Endpoint>,
    pub grpc_services: Vec<GrpcService>,
}
```
