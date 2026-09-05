//! Data-flow edges (research.md #4-5, constitution Principle I): records how taint actually
//! moved through a function during propagation (`engine::propagate`) as a real `petgraph`
//! graph — a node per taint-propagation step, `DATA_FLOWS_TO` edges connecting them in the
//! order data moved. This graph *is* a finding's code-flow path (`data-model.md`'s
//! `Finding.code_flow`), not a separate structure computed after the fact — Phase 1's
//! User Story 3 (SARIF `codeFlows`) reads directly from `Dfg::path_to`.
//!
//! Phase 2 (`specs/004-intrafile-function-summaries`) extends this with `spliced` steps: when a
//! call crosses into a same-file callee, the crossing node carries the callee's own
//! already-materialized path template (its `FunctionSummary`'s stored path — research.md #5), so
//! `path_to` naturally produces one continuous cross-function path without this module needing
//! to know anything about other functions' `Dfg` graphs.

use std::path::PathBuf;

use petgraph::Direction;
use petgraph::graph::{DiGraph, NodeIndex};

/// One step of a materialized source-to-sink path (`data-model.md`'s `Finding.code_flow`).
/// Owned by the `ir` layer (not `engine`) because it's the materialized form of a `Dfg` path,
/// not an engine-level concept — `engine::model` re-exports it.
#[derive(Debug, Clone, PartialEq)]
pub struct CodeFlowStep {
    pub line: usize,
    pub message: String,
    /// Which function this step occurred in (Phase 2: `data-model.md`'s extension). Every step
    /// of a Phase 1 single-function finding carries the same function name.
    pub function: String,
    /// Which file this step occurred in (Phase 3, `specs/005-cross-file-interprocedural-taint`:
    /// `data-model.md`'s extension). Every step of a Phase 1/2 single-file finding carries the
    /// same file — additive, matching how Phase 2 itself added `function` without breaking
    /// Phase 1 consumers.
    pub file: PathBuf,
}

#[derive(Debug, Clone)]
pub struct DfgNode {
    pub line: usize,
    pub description: String,
    pub function: String,
    pub file: PathBuf,
    /// Extra, already-materialized steps spliced in immediately after this node when a path is
    /// reconstructed — used to append a same-file callee's own stored path template at the
    /// point a call crosses into it (Phase 2, research.md #5). Empty for an ordinary node.
    pub spliced: Vec<CodeFlowStep>,
}

#[derive(Debug, Default)]
pub struct Dfg {
    pub graph: DiGraph<DfgNode, ()>,
}

impl Dfg {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records one taint-propagation step, wiring a `DATA_FLOWS_TO` edge from `from` when
    /// given (absent only for the very first step: a tainted parameter at function entry).
    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &mut self,
        from: Option<NodeIndex>,
        line: usize,
        function: impl Into<String>,
        file: impl Into<PathBuf>,
        description: impl Into<String>,
    ) -> NodeIndex {
        self.record_with_splice(from, line, function, file, description, Vec::new())
    }

    /// Like `record`, but also splices `extra` steps in immediately after this node whenever a
    /// path through it is materialized (Phase 2 cross-function composition, research.md #5) —
    /// used for the "crossing" step at a call site that resolves to a same-file function whose
    /// own summary supplied a path template.
    #[allow(clippy::too_many_arguments)]
    pub fn record_with_splice(
        &mut self,
        from: Option<NodeIndex>,
        line: usize,
        function: impl Into<String>,
        file: impl Into<PathBuf>,
        description: impl Into<String>,
        extra: Vec<CodeFlowStep>,
    ) -> NodeIndex {
        let node = self.graph.add_node(DfgNode {
            line,
            description: description.into(),
            function: function.into(),
            file: file.into(),
            spliced: extra,
        });
        if let Some(f) = from {
            self.graph.add_edge(f, node, ());
        }
        node
    }

    /// The ordered, fully materialized source-to-sink path ending at `end` (data-model.md: "the
    /// complete ordered sequence of locations data passed through"). Phase 1's propagation only
    /// ever gives a taint node a single predecessor, so this is a linear walk back through
    /// incoming edges, not a general shortest-path search. Any node with `spliced` steps
    /// (Phase 2) has them inserted immediately after it, producing one continuous path across
    /// function boundaries with no special handling needed by callers.
    pub fn path_to(&self, end: NodeIndex) -> Vec<CodeFlowStep> {
        let mut chain = vec![end];
        let mut current = end;
        while let Some(pred) = self
            .graph
            .neighbors_directed(current, Direction::Incoming)
            .next()
        {
            chain.push(pred);
            current = pred;
        }
        chain.reverse();

        let mut path = Vec::new();
        for idx in chain {
            let node = &self.graph[idx];
            path.push(CodeFlowStep {
                line: node.line,
                message: node.description.clone(),
                function: node.function.clone(),
                file: node.file.clone(),
            });
            path.extend(node.spliced.iter().cloned());
        }
        path
    }
}
