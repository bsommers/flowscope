//! Cross-service call recognition and resolution (Phase 5, `specs/008-cross-service-http-taint` &
//! `specs/009-cross-service-grpc-taint`, research.md #4-5; `contracts/service-boundary-resolution.md`).
//! Recognizes outbound HTTP calls and gRPC stub calls, resolving them against parsed `ApiContract`s
//! and scanned handler functions/methods.

use std::path::PathBuf;

use crate::contracts::ApiContract;
use crate::ir::{CallTarget, Expr};

use super::propagate::FunctionIndex;

/// A small, fixed set of known outbound-HTTP-call shapes (research.md #4).
const OUTBOUND_HTTP_CALL_NAMES: &[&str] = &[
    "requests.get",
    "requests.post",
    "requests.put",
    "requests.delete",
    "httpx.get",
    "httpx.post",
];

pub fn is_outbound_http_call(target: &CallTarget) -> bool {
    matches!(target, CallTarget::Dotted(name) if OUTBOUND_HTTP_CALL_NAMES.contains(&name.as_str()))
}

/// The first positional argument's own literal text, when it's a plain (non-interpolated)
/// string — `None` for an f-string, a variable, or any other shape.
fn first_arg_text(args: &[Expr]) -> Option<&str> {
    match args.first()? {
        Expr::Literal { text: Some(s), .. } => Some(s.as_str()),
        _ => None,
    }
}

/// Recognizes `target(args)` as a candidate Cross-Service Call Site (HTTP or gRPC), then resolves
/// it to the specific handler function it names — or `None` if unresolved or ambiguous.
pub fn resolve_cross_service_call(
    target: &CallTarget,
    args: &[Expr],
    contracts: &[ApiContract],
    function_index: &FunctionIndex,
) -> Option<(PathBuf, String)> {
    if is_outbound_http_call(target) {
        return resolve_http_call(args, contracts, function_index);
    }
    resolve_grpc_call(target, contracts, function_index)
}

fn resolve_http_call(
    args: &[Expr],
    contracts: &[ApiContract],
    function_index: &FunctionIndex,
) -> Option<(PathBuf, String)> {
    let url_text = first_arg_text(args)?;

    let matching_paths: Vec<&str> = contracts
        .iter()
        .flat_map(|c| &c.endpoints)
        .map(|e| e.path.as_str())
        .filter(|path| url_text.contains(path))
        .collect();
    let [path] = matching_paths.as_slice() else {
        return None; // zero or more than one contract endpoint matches
    };

    let matching_handlers: Vec<(PathBuf, String)> = function_index
        .iter()
        .filter(|(_, f)| {
            f.decorators
                .iter()
                .any(|d| d.first_string_arg.as_deref() == Some(*path))
        })
        .map(|((file, name), _)| (file.clone(), name.clone()))
        .collect();
    let [only] = matching_handlers.as_slice() else {
        return None; // zero or more than one decorated handler matches
    };
    Some(only.clone())
}

fn resolve_grpc_call(
    target: &CallTarget,
    contracts: &[ApiContract],
    function_index: &FunctionIndex,
) -> Option<(PathBuf, String)> {
    let method_name = match target {
        CallTarget::Dotted(name) => name.split('.').next_back()?,
        CallTarget::Name(name) => name.as_str(),
        CallTarget::MethodOnExpr { attr, .. } => attr.as_str(),
        // A direct call to a func-literal/IIFE is never a gRPC servicer dispatch.
        CallTarget::Lambda(..) => return None,
    };

    let matching_methods: Vec<&str> = contracts
        .iter()
        .flat_map(|c| &c.grpc_services)
        .flat_map(|s| &s.methods)
        .map(|m| m.name.as_str())
        .filter(|name| *name == method_name)
        .collect();

    let [contract_method] = matching_methods.as_slice() else {
        return None; // zero or more than one matching RPC declaration in contracts
    };

    let matching_handlers: Vec<(PathBuf, String)> = function_index
        .iter()
        .filter(|(_, f)| f.is_servicer_method && f.name == *contract_method)
        .map(|((file, name), _)| (file.clone(), name.clone()))
        .collect();

    let [only] = matching_handlers.as_slice() else {
        return None; // zero or more than one matching servicer method
    };
    Some(only.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::{Endpoint, GrpcMethod, GrpcService};
    use crate::ir::{DecoratorIr, FunctionIr, Stmt};
    use std::collections::HashMap;

    fn http_handler(decorators: Vec<DecoratorIr>) -> FunctionIr {
        FunctionIr {
            name: "handler".to_string(),
            parameters: vec!["request".to_string()],
            param_types: vec![None],
            body: vec![Stmt::Other { line: 1, nested: vec![] }],
            start_line: 1,
            decorators,
            is_servicer_method: false,
            class_bases: Vec::new(),
            route_info: None,
            class_name: None,
            receiver_var: None,
            visibility: crate::ir::Visibility::Public,
        }
    }

    fn grpc_handler(name: &str) -> FunctionIr {
        FunctionIr {
            name: name.to_string(),
            parameters: vec![
                "self".to_string(),
                "request".to_string(),
                "context".to_string(),
            ],
            param_types: vec![None, None, None],
            body: vec![Stmt::Other { line: 1, nested: vec![] }],
            start_line: 1,
            decorators: Vec::new(),
            is_servicer_method: true,
            class_bases: Vec::new(),
            route_info: None,
            class_name: None,
            receiver_var: None,
            visibility: crate::ir::Visibility::Public,
        }
    }

    fn http_contract(paths: &[&str]) -> ApiContract {
        ApiContract {
            endpoints: paths
                .iter()
                .map(|p| Endpoint {
                    path: p.to_string(),
                    method: "post".to_string(),
                    operation_id: None,
                })
                .collect(),
            grpc_services: Vec::new(),
        }
    }

    fn grpc_contract(service: &str, methods: &[&str]) -> ApiContract {
        ApiContract {
            endpoints: Vec::new(),
            grpc_services: vec![GrpcService {
                name: service.to_string(),
                methods: methods
                    .iter()
                    .map(|m| GrpcMethod {
                        name: m.to_string(),
                        input_type: "Req".to_string(),
                        output_type: "Resp".to_string(),
                    })
                    .collect(),
            }],
        }
    }

    #[test]
    fn single_matching_contract_and_http_handler_resolves() {
        let contracts = vec![http_contract(&["/api/labels"])];
        let mut fi = HashMap::new();
        let h_file = PathBuf::from("service_b/app.py");
        let h_ir = http_handler(vec![DecoratorIr {
            name: "app.route".to_string(),
            first_string_arg: Some("/api/labels".to_string()),
            arguments: vec!["/api/labels".to_string()],
            keyword_args: Vec::new(),
        }]);
        fi.insert((h_file.clone(), "handler".to_string()), &h_ir);

        let target = CallTarget::Dotted("requests.post".to_string());
        let args = vec![Expr::Literal {
            text: Some("http://service-b/api/labels".to_string()),
            line: 1,
        }];
        assert_eq!(
            resolve_cross_service_call(&target, &args, &contracts, &fi),
            Some((h_file, "handler".to_string()))
        );
    }

    #[test]
    fn single_matching_contract_and_grpc_handler_resolves() {
        let contracts = vec![grpc_contract("PaymentService", &["ProcessPayment"])];
        let mut fi = HashMap::new();
        let h_file = PathBuf::from("service_b/server.py");
        let h_ir = grpc_handler("ProcessPayment");
        fi.insert((h_file.clone(), "ProcessPayment".to_string()), &h_ir);

        let target = CallTarget::Dotted("stub.ProcessPayment".to_string());
        let args = vec![Expr::Name {
            name: "req".to_string(),
            line: 1,
        }];
        assert_eq!(
            resolve_cross_service_call(&target, &args, &contracts, &fi),
            Some((h_file, "ProcessPayment".to_string()))
        );
    }

    #[test]
    fn grpc_missing_contract_method_returns_none() {
        let contracts = vec![grpc_contract("PaymentService", &["ProcessPayment"])];
        let mut fi = HashMap::new();
        let h_file = PathBuf::from("service_b/server.py");
        let h_ir = grpc_handler("OtherMethod");
        fi.insert((h_file.clone(), "OtherMethod".to_string()), &h_ir);

        let target = CallTarget::Dotted("stub.OtherMethod".to_string());
        let args = vec![];
        assert_eq!(
            resolve_cross_service_call(&target, &args, &contracts, &fi),
            None
        );
    }

    #[test]
    fn grpc_ambiguous_handler_across_two_roots_returns_none() {
        let contracts = vec![grpc_contract("PaymentService", &["ProcessPayment"])];
        let mut fi = HashMap::new();
        let h1_file = PathBuf::from("root1/server.py");
        let h2_file = PathBuf::from("root2/server.py");
        let h1 = grpc_handler("ProcessPayment");
        let h2 = grpc_handler("ProcessPayment");
        fi.insert((h1_file, "ProcessPayment".to_string()), &h1);
        fi.insert((h2_file, "ProcessPayment".to_string()), &h2);

        let target = CallTarget::Dotted("stub.ProcessPayment".to_string());
        let args = vec![];
        assert_eq!(
            resolve_cross_service_call(&target, &args, &contracts, &fi),
            None
        );
    }

    #[test]
    fn grpc_non_servicer_method_not_resolved() {
        let contracts = vec![grpc_contract("PaymentService", &["ProcessPayment"])];
        let mut fi = HashMap::new();
        let h_file = PathBuf::from("service_b/server.py");
        let mut h_ir = grpc_handler("ProcessPayment");
        h_ir.is_servicer_method = false; // Regular function, not a servicer method
        fi.insert((h_file, "ProcessPayment".to_string()), &h_ir);

        let target = CallTarget::Dotted("stub.ProcessPayment".to_string());
        let args = vec![];
        assert_eq!(
            resolve_cross_service_call(&target, &args, &contracts, &fi),
            None
        );
    }
}
