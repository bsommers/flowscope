pub mod model;
pub mod propagate;

pub use model::{Finding, ScanError, ScanRun};
pub use propagate::analyze_function;
