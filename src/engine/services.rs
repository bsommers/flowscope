//! Cross-service HTTP call recognition and resolution (Phase 5, `specs/008-cross-service-http-taint`,
//! research.md #4-5; `contracts/service-boundary-resolution.md`). Recognizes an outbound HTTP
//! client call (a fixed, small set of known shapes — `requests`/`httpx`'s own call names, the
//! same `CallTarget::Dotted`-name-pattern mechanism `rules/python/*.yaml` already uses for
//! sink/sanitizer recognition) and resolves it against a parsed `ApiContract`'s declared
//! endpoints and every scanned function's decorator-tagged route path, applying the exact same
//! "zero or more than one match resolves `Unresolved`" discipline Phase 4's own multi-root
//! absolute-import search already established.

use std::path::PathBuf;

use crate::contracts::ApiContract;
use crate::ir::{CallTarget, Expr};

use super::propagate::FunctionIndex;

/// A small, fixed set of known outbound-HTTP-call shapes (research.md #4) — not a
/// user-extensible rule set like `rules/python/*.yaml`'s sink/sanitizer patterns, since these
/// name a structural "this call leaves the process over HTTP" shape, not a per-CWE detection
/// rule.
const OUTBOUND_HTTP_CALL_NAMES: &[&str] = &[
    "requests.get",
    "requests.post",
    "requests.put",
    "requests.delete",
    "httpx.get",
    "httpx.post",
];

fn is_outbound_http_call(target: &CallTarget) -> bool {
    matches!(target, CallTarget::Dotted(name) if OUTBOUND_HTTP_CALL_NAMES.contains(&name.as_str()))
}

/// The first positional argument's own literal text, when it's a plain (non-interpolated)
/// string (research.md #3a) — `None` for an f-string, a variable, or any other shape (never
/// guessed at).
fn first_arg_text(args: &[Expr]) -> Option<&str> {
    match args.first()? {
        Expr::Literal {
            text: Some(s), ..
        } => Some(s.as_str()),
        _ => None,
    }
}

/// Implements `contracts/service-boundary-resolution.md` Rules 1-4: recognizes `target(args)` as
/// a candidate Cross-Service Call Site, then resolves it to the specific decorated handler
/// function it names — or `None` when it isn't a recognized outbound-HTTP call at all, no
/// contract is available, no contract endpoint matches, more than one contract endpoint matches
/// (an ambiguous contract), no handler is decorated with the matched path, or more than one
/// handler across every scanned root is (an ambiguous handler) — never guessed in any of these
/// cases (FR-003).
pub fn resolve_cross_service_call(
    target: &CallTarget,
    args: &[Expr],
    contracts: &[ApiContract],
    function_index: &FunctionIndex,
) -> Option<(PathBuf, String)> {
    if !is_outbound_http_call(target) {
        return None;
    }
    let url_text = first_arg_text(args)?;

    let matching_paths: Vec<&str> = contracts
        .iter()
        .flat_map(|c| &c.endpoints)
        .map(|e| e.path.as_str())
        .filter(|path| url_text.contains(path))
        .collect();
    let [path] = matching_paths.as_slice() else {
        return None; // zero or more than one contract endpoint matches - never guessed.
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
        return None; // zero or more than one decorated handler matches - never guessed.
    };
    Some(only.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::Endpoint;
    use crate::ir::{DecoratorIr, FunctionIr, Stmt};
    use std::collections::HashMap;

    fn handler(decorators: Vec<DecoratorIr>) -> FunctionIr {
        FunctionIr {
            name: "handler".to_string(),
            parameters: vec!["request".to_string()],
            body: vec![Stmt::Other { line: 1 }],
            start_line: 1,
            decorators,
        }
    }

    fn contract(paths: &[&str]) -> ApiContract {
        ApiContract {
            endpoints: paths
                .iter()
                .map(|p| Endpoint {
                    path: p.to_string(),
                    method: "post".to_string(),
                    operation_id: None,
                })
                .collect(),
        }
    }

    #[test]
    fn resolves_a_single_matching_handler() {
        let h = handler(vec![DecoratorIr {
            name: "app.route".to_string(),
            first_string_arg: Some("/labels".to_string()),
        }]);
        let mut fi: FunctionIndex = HashMap::new();
        fi.insert((PathBuf::from("shipping.py"), "handler".to_string()), &h);

        let target = CallTarget::Dotted("requests.post".to_string());
        let args = vec![Expr::Literal {
            line: 1,
            text: Some("http://shipping/labels".to_string()),
        }];
        let contracts = vec![contract(&["/labels"])];

        assert_eq!(
            resolve_cross_service_call(&target, &args, &contracts, &fi),
            Some((PathBuf::from("shipping.py"), "handler".to_string()))
        );
    }

    #[test]
    fn non_http_call_is_not_recognized() {
        let fi: FunctionIndex = HashMap::new();
        let target = CallTarget::Dotted("os.system".to_string());
        let args = vec![Expr::Literal {
            line: 1,
            text: Some("/labels".to_string()),
        }];
        assert_eq!(
            resolve_cross_service_call(&target, &args, &[contract(&["/labels"])], &fi),
            None
        );
    }

    #[test]
    fn no_contract_available_is_unresolved() {
        let fi: FunctionIndex = HashMap::new();
        let target = CallTarget::Dotted("requests.post".to_string());
        let args = vec![Expr::Literal {
            line: 1,
            text: Some("http://shipping/labels".to_string()),
        }];
        assert_eq!(resolve_cross_service_call(&target, &args, &[], &fi), None);
    }

    #[test]
    fn zero_matching_handlers_is_unresolved() {
        let fi: FunctionIndex = HashMap::new();
        let target = CallTarget::Dotted("requests.post".to_string());
        let args = vec![Expr::Literal {
            line: 1,
            text: Some("http://shipping/labels".to_string()),
        }];
        assert_eq!(
            resolve_cross_service_call(&target, &args, &[contract(&["/labels"])], &fi),
            None
        );
    }

    #[test]
    fn two_handlers_for_the_same_path_is_ambiguous_and_unresolved() {
        let h1 = handler(vec![DecoratorIr {
            name: "app.route".to_string(),
            first_string_arg: Some("/labels".to_string()),
        }]);
        let h2 = handler(vec![DecoratorIr {
            name: "app.route".to_string(),
            first_string_arg: Some("/labels".to_string()),
        }]);
        let mut fi: FunctionIndex = HashMap::new();
        fi.insert((PathBuf::from("a.py"), "handler".to_string()), &h1);
        fi.insert((PathBuf::from("b.py"), "handler".to_string()), &h2);

        let target = CallTarget::Dotted("requests.post".to_string());
        let args = vec![Expr::Literal {
            line: 1,
            text: Some("http://shipping/labels".to_string()),
        }];
        assert_eq!(
            resolve_cross_service_call(&target, &args, &[contract(&["/labels"])], &fi),
            None
        );
    }

    #[test]
    fn non_literal_url_argument_is_unresolved() {
        let fi: FunctionIndex = HashMap::new();
        let target = CallTarget::Dotted("requests.post".to_string());
        let args = vec![Expr::Name {
            name: "host".to_string(),
            line: 1,
        }];
        assert_eq!(
            resolve_cross_service_call(&target, &args, &[contract(&["/labels"])], &fi),
            None
        );
    }
}
