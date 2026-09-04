//! Data-flow edges (research.md #4-5, constitution Principle I): records how taint actually
//! moved through a function during propagation (`engine::propagate`) as a real `petgraph`
//! graph — a node per taint-propagation step, `DATA_FLOWS_TO` edges connecting them in the
//! order data moved. This graph *is* a finding's code-flow path (`data-model.md`'s
//! `Finding.code_flow`), not a separate structure computed after the fact — Phase 1's
//! User Story 3 (SARIF `codeFlows`) reads directly from `Dfg::path_to`.

use petgraph::Direction;
use petgraph::graph::{DiGraph, NodeIndex};

#[derive(Debug, Clone)]
pub struct DfgNode {
    pub line: usize,
    pub description: String,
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
    pub fn record(
        &mut self,
        from: Option<NodeIndex>,
        line: usize,
        description: impl Into<String>,
    ) -> NodeIndex {
        let node = self.graph.add_node(DfgNode {
            line,
            description: description.into(),
        });
        if let Some(f) = from {
            self.graph.add_edge(f, node, ());
        }
        node
    }

    /// The ordered source-to-sink path ending at `end` (data-model.md: "the complete ordered
    /// sequence of locations data passed through"). Phase 1's propagation only ever gives a
    /// taint node a single predecessor, so this is a linear walk back through incoming edges,
    /// not a general shortest-path search.
    pub fn path_to(&self, end: NodeIndex) -> Vec<&DfgNode> {
        let mut path = vec![&self.graph[end]];
        let mut current = end;
        while let Some(pred) = self
            .graph
            .neighbors_directed(current, Direction::Incoming)
            .next()
        {
            path.push(&self.graph[pred]);
            current = pred;
        }
        path.reverse();
        path
    }
}
