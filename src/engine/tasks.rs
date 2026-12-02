//! Async Task Queue and Worker dispatch resolution (Phase 7 Track B, `specs/013-task-queues-and-async-workers`).
//! Resolves Celery (`delay`, `apply_async`, `s`), RQ (`enqueue`, `enqueue_call`), and
//! FastAPI `BackgroundTasks` (`add_task`) dispatches across file and module boundaries.

use std::path::{Path, PathBuf};

use crate::engine::naming::{self, NamingEnvironment};
use crate::engine::propagate::FunctionIndex;
use crate::ir::{CallTarget, Expr};

const CELERY_DISPATCH_METHODS: &[&str] = &["delay", "apply_async", "apply_async_with_retry", "s"];
const QUEUE_ENQUEUE_METHODS: &[&str] = &["enqueue", "enqueue_call", "add_task"];
const ASYNC_TASK_METHODS: &[&str] = &[
    "create_task",
    "ensure_future",
    "gather",
    "run",
    "to_thread",
    "run_until_complete",
    "run_in_executor",
];

pub fn is_celery_dispatch_method(method: &str, custom: Option<&[String]>) -> bool {
    CELERY_DISPATCH_METHODS.contains(&method)
        || custom.is_some_and(|c| c.iter().any(|m| m == method))
}

pub fn is_queue_enqueue_method(method: &str, custom: Option<&[String]>) -> bool {
    QUEUE_ENQUEUE_METHODS.contains(&method) || custom.is_some_and(|c| c.iter().any(|m| m == method))
}

pub fn is_async_task_method(method: &str) -> bool {
    ASYNC_TASK_METHODS.contains(&method)
}

/// Resolves a task dispatch call (e.g. `task.delay(arg)`, `q.enqueue(task, arg)`) to the
/// target worker function's `(file_path, function_name)` and unpacked arguments.
#[allow(dead_code)]
pub fn resolve_task_dispatch(
    target: &CallTarget,
    args: &[Expr],
    file: &Path,
    function_index: &FunctionIndex,
    env: &NamingEnvironment,
) -> Option<(PathBuf, String, Vec<Expr>)> {
    resolve_task_dispatch_custom(target, args, file, function_index, env, None, None)
}

/// Resolves a task dispatch call with optional custom framework dispatch and queue method names.
pub fn resolve_task_dispatch_custom(
    target: &CallTarget,
    args: &[Expr],
    file: &Path,
    function_index: &FunctionIndex,
    env: &NamingEnvironment,
    custom_dispatch: Option<&[String]>,
    custom_queue: Option<&[String]>,
) -> Option<(PathBuf, String, Vec<Expr>)> {
    match target {
        CallTarget::Name(name) => {
            if is_async_task_method(name) {
                return resolve_async_task(args, file, function_index, env);
            }
        }
        CallTarget::Dotted(dotted) => {
            for &method in CELERY_DISPATCH_METHODS {
                let suffix = format!(".{method}");
                if dotted.ends_with(&suffix) {
                    let base = &dotted[..dotted.len() - suffix.len()];
                    if let Some((callee_file, callee_name)) =
                        resolve_target_name(base, file, function_index, env)
                    {
                        let effective_args = unpack_celery_args(method, args);
                        return Some((callee_file, callee_name, effective_args));
                    }
                }
            }
            if let Some(custom) = custom_dispatch {
                for method in custom {
                    let suffix = format!(".{method}");
                    if dotted.ends_with(&suffix) {
                        let base = &dotted[..dotted.len() - suffix.len()];
                        if let Some((callee_file, callee_name)) =
                            resolve_target_name(base, file, function_index, env)
                        {
                            let effective_args = unpack_celery_args(method, args);
                            return Some((callee_file, callee_name, effective_args));
                        }
                    }
                }
            }

            for &method in QUEUE_ENQUEUE_METHODS {
                let suffix = format!(".{method}");
                if dotted.ends_with(&suffix) {
                    return resolve_callable_first_queue(args, file, function_index, env);
                }
            }
            if let Some(custom) = custom_queue {
                for method in custom {
                    let suffix = format!(".{method}");
                    if dotted.ends_with(&suffix) {
                        return resolve_callable_first_queue(args, file, function_index, env);
                    }
                }
            }

            for &method in ASYNC_TASK_METHODS {
                let suffix = format!(".{method}");
                if dotted.ends_with(&suffix) || dotted == method {
                    return resolve_async_task(args, file, function_index, env);
                }
            }
        }
        CallTarget::MethodOnExpr { object, attr } => {
            if is_celery_dispatch_method(attr, custom_dispatch)
                && let Expr::Name { name: base, .. } = &**object
                && let Some((callee_file, callee_name)) =
                    resolve_target_name(base, file, function_index, env)
            {
                let effective_args = unpack_celery_args(attr, args);
                return Some((callee_file, callee_name, effective_args));
            }
            if is_queue_enqueue_method(attr, custom_queue) {
                return resolve_callable_first_queue(args, file, function_index, env);
            }
            if is_async_task_method(attr) {
                return resolve_async_task(args, file, function_index, env);
            }
        }
        // A direct call to a func-literal/IIFE is never one of these named dispatch/queue/async
        // task conventions.
        CallTarget::Lambda(..) => {}
    }
    None
}

/// Resolves just the callee `(file_path, function_name)` for call-graph construction in `engine::summary`.
#[allow(dead_code)]
pub fn resolve_task_callee(
    target: &CallTarget,
    args: &[Expr],
    file: &Path,
    function_index: &FunctionIndex,
    env: &NamingEnvironment,
) -> Option<(PathBuf, String)> {
    resolve_task_callee_custom(target, args, file, function_index, env, None, None)
}

/// Resolves just the callee `(file_path, function_name)` with custom methods.
pub fn resolve_task_callee_custom(
    target: &CallTarget,
    args: &[Expr],
    file: &Path,
    function_index: &FunctionIndex,
    env: &NamingEnvironment,
    custom_dispatch: Option<&[String]>,
    custom_queue: Option<&[String]>,
) -> Option<(PathBuf, String)> {
    resolve_task_dispatch_custom(
        target,
        args,
        file,
        function_index,
        env,
        custom_dispatch,
        custom_queue,
    )
    .map(|(f, n, _)| (f, n))
}

fn resolve_target_name(
    base: &str,
    file: &Path,
    function_index: &FunctionIndex,
    env: &NamingEnvironment,
) -> Option<(PathBuf, String)> {
    if base.contains('.') {
        naming::resolve_call_target(
            &CallTarget::Dotted(base.to_string()),
            file,
            function_index,
            env,
        )
    } else {
        naming::resolve_call_target(
            &CallTarget::Name(base.to_string()),
            file,
            function_index,
            env,
        )
    }
}

fn unpack_celery_args(method: &str, args: &[Expr]) -> Vec<Expr> {
    if (method == "apply_async" || method == "apply_async_with_retry")
        && let Some(Expr::Collection { elements, .. }) = args.first()
    {
        return elements.clone();
    }
    args.to_vec()
}

fn resolve_callable_first_queue(
    args: &[Expr],
    file: &Path,
    function_index: &FunctionIndex,
    env: &NamingEnvironment,
) -> Option<(PathBuf, String, Vec<Expr>)> {
    let first_arg = args.first()?;
    if let Expr::Name { name: fn_name, .. } = first_arg {
        let (callee_file, callee_name) = resolve_target_name(fn_name, file, function_index, env)?;
        let trailing_args = if args.len() > 1 {
            if let Expr::Collection { elements, .. } = &args[1] {
                elements.clone()
            } else {
                args[1..].to_vec()
            }
        } else {
            Vec::new()
        };
        Some((callee_file, callee_name, trailing_args))
    } else {
        None
    }
}

fn resolve_async_task(
    args: &[Expr],
    file: &Path,
    function_index: &FunctionIndex,
    env: &NamingEnvironment,
) -> Option<(PathBuf, String, Vec<Expr>)> {
    for arg in args {
        match arg {
            Expr::Call {
                target,
                args: inner_args,
                ..
            } => {
                if let Some((callee_file, callee_name)) = match target {
                    CallTarget::Name(name) => resolve_target_name(name, file, function_index, env),
                    CallTarget::Dotted(dotted) => {
                        resolve_target_name(dotted, file, function_index, env)
                    }
                    _ => None,
                } {
                    return Some((callee_file, callee_name, inner_args.clone()));
                }
            }
            Expr::Collection { elements, .. } => {
                if let Some(res) = resolve_async_task(elements, file, function_index, env) {
                    return Some(res);
                }
            }
            Expr::Name { name, .. } => {
                if let Some((callee_file, callee_name)) =
                    resolve_target_name(name, file, function_index, env)
                {
                    let trailing_args = if args.len() > 1 {
                        args[1..].to_vec()
                    } else {
                        Vec::new()
                    };
                    return Some((callee_file, callee_name, trailing_args));
                }
            }
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::SourceFile;
    use crate::ir::parser::parse_file;
    use std::collections::HashMap;

    fn parse(path: &str, src: &str) -> SourceFile {
        parse_file(Path::new(path), src).expect("parses")
    }

    #[test]
    fn test_celery_delay_resolution() {
        let tasks_src = r#"
def background_job(cmd):
    pass
"#;
        let caller_src = r#"
from tasks import background_job

def view():
    background_job.delay("foo")
"#;
        let tasks_file = parse("root/tasks.py", tasks_src);
        let caller_file = parse("root/views.py", caller_src);
        let files = vec![tasks_file.clone(), caller_file.clone()];

        let mut fi = HashMap::new();
        for f in &files {
            for func in &f.functions {
                fi.insert((f.path.clone(), func.name.clone()), func);
            }
        }

        let env = naming::build(&files, &[PathBuf::from("root")]);
        let target = CallTarget::Dotted("background_job.delay".to_string());
        let args = vec![Expr::Name {
            name: "param".to_string(),
            line: 1,
        }];

        let res = resolve_task_dispatch(&target, &args, Path::new("root/views.py"), &fi, &env);
        assert!(res.is_some());
        let (callee_file, callee_name, effective_args) = res.unwrap();
        assert_eq!(callee_file, PathBuf::from("root/tasks.py"));
        assert_eq!(callee_name, "background_job");
        assert_eq!(effective_args.len(), 1);
    }

    #[test]
    fn test_rq_enqueue_resolution() {
        let tasks_src = r#"
def background_job(cmd):
    pass
"#;
        let caller_src = r#"
from tasks import background_job

def view():
    q.enqueue(background_job, "foo")
"#;
        let tasks_file = parse("root/tasks.py", tasks_src);
        let caller_file = parse("root/views.py", caller_src);
        let files = vec![tasks_file.clone(), caller_file.clone()];

        let mut fi = HashMap::new();
        for f in &files {
            for func in &f.functions {
                fi.insert((f.path.clone(), func.name.clone()), func);
            }
        }

        let env = naming::build(&files, &[PathBuf::from("root")]);
        let target = CallTarget::Dotted("q.enqueue".to_string());
        let args = vec![
            Expr::Name {
                name: "background_job".to_string(),
                line: 1,
            },
            Expr::Name {
                name: "param".to_string(),
                line: 1,
            },
        ];

        let res = resolve_task_dispatch(&target, &args, Path::new("root/views.py"), &fi, &env);
        assert!(res.is_some());
        let (callee_file, callee_name, effective_args) = res.unwrap();
        assert_eq!(callee_file, PathBuf::from("root/tasks.py"));
        assert_eq!(callee_name, "background_job");
        assert_eq!(effective_args.len(), 1);
    }

    #[test]
    fn test_celery_apply_async_collection_unpacking() {
        let tasks_src = r#"
def background_job(cmd, flag):
    pass
"#;
        let caller_src = r#"
from tasks import background_job

def view():
    background_job.apply_async(args=[user_cmd, True])
"#;
        let tasks_file = parse("root/tasks.py", tasks_src);
        let caller_file = parse("root/views.py", caller_src);
        let files = vec![tasks_file.clone(), caller_file.clone()];

        let mut fi = HashMap::new();
        for f in &files {
            for func in &f.functions {
                fi.insert((f.path.clone(), func.name.clone()), func);
            }
        }

        let env = naming::build(&files, &[PathBuf::from("root")]);
        let target = CallTarget::Dotted("background_job.apply_async".to_string());
        let args = vec![Expr::Collection {
            elements: vec![
                Expr::Name {
                    name: "user_cmd".to_string(),
                    line: 1,
                },
                Expr::Name {
                    name: "flag".to_string(),
                    line: 1,
                },
            ],
            line: 1,
        }];

        let res = resolve_task_dispatch(&target, &args, Path::new("root/views.py"), &fi, &env);
        assert!(res.is_some());
        let (callee_file, callee_name, effective_args) = res.unwrap();
        assert_eq!(callee_file, PathBuf::from("root/tasks.py"));
        assert_eq!(callee_name, "background_job");
        assert_eq!(effective_args.len(), 2);
    }

    #[test]
    fn test_fastapi_background_tasks_resolution() {
        let tasks_src = r#"
def send_email(to, body):
    pass
"#;
        let caller_src = r#"
from tasks import send_email

def view():
    background_tasks.add_task(send_email, "a@b.com", "hello")
"#;
        let tasks_file = parse("root/tasks.py", tasks_src);
        let caller_file = parse("root/views.py", caller_src);
        let files = vec![tasks_file.clone(), caller_file.clone()];

        let mut fi = HashMap::new();
        for f in &files {
            for func in &f.functions {
                fi.insert((f.path.clone(), func.name.clone()), func);
            }
        }

        let env = naming::build(&files, &[PathBuf::from("root")]);
        let target = CallTarget::Dotted("background_tasks.add_task".to_string());
        let args = vec![
            Expr::Name {
                name: "send_email".to_string(),
                line: 1,
            },
            Expr::Name {
                name: "to".to_string(),
                line: 1,
            },
            Expr::Name {
                name: "body".to_string(),
                line: 1,
            },
        ];

        let res = resolve_task_dispatch(&target, &args, Path::new("root/views.py"), &fi, &env);
        assert!(res.is_some());
        let (callee_file, callee_name, effective_args) = res.unwrap();
        assert_eq!(callee_file, PathBuf::from("root/tasks.py"));
        assert_eq!(callee_name, "send_email");
        assert_eq!(effective_args.len(), 2);
    }

    #[test]
    fn test_cross_module_dotted_celery_dispatch() {
        let tasks_src = r#"
def run_job(cmd):
    pass
"#;
        let caller_src = r#"
import tasks

def view():
    tasks.run_job.delay("cmd")
"#;
        let tasks_file = parse("root/tasks.py", tasks_src);
        let caller_file = parse("root/views.py", caller_src);
        let files = vec![tasks_file.clone(), caller_file.clone()];

        let mut fi = HashMap::new();
        for f in &files {
            for func in &f.functions {
                fi.insert((f.path.clone(), func.name.clone()), func);
            }
        }

        let env = naming::build(&files, &[PathBuf::from("root")]);
        let target = CallTarget::Dotted("tasks.run_job.delay".to_string());
        let args = vec![Expr::Name {
            name: "param".to_string(),
            line: 1,
        }];

        let res = resolve_task_dispatch(&target, &args, Path::new("root/views.py"), &fi, &env);
        assert!(res.is_some());
        let (callee_file, callee_name, effective_args) = res.unwrap();
        assert_eq!(callee_file, PathBuf::from("root/tasks.py"));
        assert_eq!(callee_name, "run_job");
        assert_eq!(effective_args.len(), 1);
    }
}
