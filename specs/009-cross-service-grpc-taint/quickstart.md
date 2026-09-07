# Quickstart: Cross-Service Interprocedural Taint via gRPC

Demonstrates cross-service taint tracking across gRPC boundaries linked by a `.proto` contract.

---

## 1. Directory Structure

```
services/
├── contract/
│   └── payment.proto
├── client_service/
│   └── client.py
└── server_service/
    └── server.py
```

### `contract/payment.proto`
```protobuf
syntax = "proto3";
package payment;

service PaymentService {
  rpc ProcessPayment (PaymentRequest) returns (PaymentResponse);
}

message PaymentRequest {
  string card_data = 1;
}

message PaymentResponse {
  bool success = 1;
}
```

### `client_service/client.py`
```python
import payment_pb2_grpc as pb2_grpc
import payment_pb2 as pb2

def handle_web_request(untrusted_payload):
    stub = pb2_grpc.PaymentServiceStub(None)
    response = stub.ProcessPayment(untrusted_payload)
    return response
```

### `server_service/server.py`
```python
import os
import payment_pb2_grpc as pb2_grpc

class PaymentServicer(pb2_grpc.PaymentServiceServicer):
    def ProcessPayment(self, request, context):
        os.system(request)  # CWE-078 Command Injection
```

---

## 2. Running the Scan

```bash
cargo run -- scan \
  services/client_service \
  services/server_service \
  --contract services/contract/payment.proto \
  --format markdown
```

### Expected Output
- Reports a `CWE-078` finding.
- Path attribution includes:
  1. `client.py:handle_web_request` (`package: client_service`)
  2. Outbound stub call `stub.ProcessPayment` (`package: client_service`)
  3. Servicer entry `server.py:ProcessPayment` (`package: server_service`)
  4. Command injection sink `os.system` (`package: server_service`)
