//! Control-flow graph construction over the parsed IR (research.md #4-5, constitution
//! Principle I). Builds a real `petgraph` graph per function so the architecture's shared-IR
//! promise holds structurally, not just in name.
//!
//! Phase 1's actual taint walk (`engine::propagate`) doesn't traverse this graph directly — it
//! recurses over the same `Stmt` tree this graph is built from, using the identical
//! branch-folding rule this module encodes (a branch that unconditionally raises/returns
//! contributes no fallthrough successor). For the control shapes Phase 1 supports (straight-line
//! code plus a single level of `if`/`else`, no loops), the two are equivalent; this `Cfg` exists
//! so later, more general phases (loops, cross-function reachability) have a real graph to
//! extend rather than one built for the first time under Phase 2/3's larger scope.

use petgraph::graph::{DiGraph, NodeIndex};

use super::Stmt;

#[derive(Debug, Clone)]
pub enum CfgNode {
    Entry,
    /// Index into the function's flattened statement list (`Cfg::statements`).
    Stmt(usize),
    Exit,
}

pub struct Cfg {
    pub graph: DiGraph<CfgNode, ()>,
    pub entry: NodeIndex,
    pub exit: NodeIndex,
    /// Every statement reachable in the function, in the order `build` encountered them —
    /// `CfgNode::Stmt(i)` indexes into this. Kept alongside the graph (rather than cloning
    /// `Stmt` into each node) since `Stmt` can contain nested blocks.
    pub statements: Vec<Stmt>,
}

/// Builds a CFG for one function body. Returns the graph plus the "live" exit points (nodes
/// from which control falls through to whatever follows the whole body) already wired to a
/// synthetic `Exit` node.
pub fn build(body: &[Stmt]) -> Cfg {
    let mut graph = DiGraph::new();
    let entry = graph.add_node(CfgNode::Entry);
    let exit = graph.add_node(CfgNode::Exit);
    let mut statements = Vec::new();

    let live_ends = build_block(&mut graph, &mut statements, body, vec![entry]);
    for end in live_ends {
        graph.add_edge(end, exit, ());
    }

    Cfg {
        graph,
        entry,
        exit,
        statements,
    }
}

/// Wires `stmts` into `graph` with edges from every node in `preds`, returning the set of
/// nodes representing "control reaches the end of this block normally" (empty if every path
/// through the block unconditionally exits via `raise`/`return`).
fn build_block(
    graph: &mut DiGraph<CfgNode, ()>,
    statements: &mut Vec<Stmt>,
    stmts: &[Stmt],
    preds: Vec<NodeIndex>,
) -> Vec<NodeIndex> {
    let mut current_preds = preds;
    for stmt in stmts {
        if current_preds.is_empty() {
            // Unreachable code after an unconditional raise/return earlier in this block.
            break;
        }
        match stmt {
            Stmt::If {
                then_branch,
                else_branch,
                ..
            } => {
                let idx = statements.len();
                statements.push(stmt.clone());
                let if_node = graph.add_node(CfgNode::Stmt(idx));
                for p in &current_preds {
                    graph.add_edge(*p, if_node, ());
                }

                let then_ends = build_block(graph, statements, then_branch, vec![if_node]);
                let else_ends = if else_branch.is_empty() {
                    // No `else` — falling through the condition-false path continues directly
                    // after the `if`, from the `if` node itself.
                    vec![if_node]
                } else {
                    build_block(graph, statements, else_branch, vec![if_node])
                };

                current_preds = then_ends.into_iter().chain(else_ends).collect();
            }
            Stmt::Raise { .. } | Stmt::Return { .. } => {
                let idx = statements.len();
                statements.push(stmt.clone());
                let node = graph.add_node(CfgNode::Stmt(idx));
                for p in &current_preds {
                    graph.add_edge(*p, node, ());
                }
                current_preds = Vec::new();
            }
            Stmt::With { body, .. } | Stmt::ForEach { body, .. } => {
                let idx = statements.len();
                statements.push(stmt.clone());
                let node = graph.add_node(CfgNode::Stmt(idx));
                for p in &current_preds {
                    graph.add_edge(*p, node, ());
                }
                current_preds = build_block(graph, statements, body, vec![node]);
            }
            _ => {
                let idx = statements.len();
                statements.push(stmt.clone());
                let node = graph.add_node(CfgNode::Stmt(idx));
                for p in &current_preds {
                    graph.add_edge(*p, node, ());
                }
                current_preds = vec![node];
            }
        }
    }
    current_preds
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::Expr;

    fn other(line: usize) -> Stmt {
        Stmt::Other { line, nested: vec![] }
    }

    fn lit(line: usize) -> Expr {
        Expr::Literal { line, text: None }
    }

    #[test]
    fn straight_line_body_chains_entry_through_exit() {
        let body = vec![other(1), other(2), other(3)];
        let cfg = build(&body);

        // Entry, 3 statements, Exit.
        assert_eq!(cfg.graph.node_count(), 5);
        assert_eq!(cfg.graph.edge_count(), 4);
        assert_eq!(cfg.statements.len(), 3);
    }

    #[test]
    fn guard_clause_if_raise_skips_directly_to_the_if_node() {
        // if <cond>: raise
        // other(2)   <- must be reachable only from the `if` node, not from the `raise`.
        let body = vec![
            Stmt::If {
                cond: lit(1),
                cond_identifiers: vec!["x".to_string()],
                then_branch: vec![Stmt::Raise { line: 1 }],
                else_branch: vec![],
                line: 1,
            },
            other(2),
        ];
        let cfg = build(&body);

        // Entry, if, raise, other(2), Exit.
        assert_eq!(cfg.graph.node_count(), 5);

        let other_2_idx = cfg
            .statements
            .iter()
            .position(|s| matches!(s, Stmt::Other { line: 2, .. }))
            .expect("other(2) should be in the statement list");
        let other_2_node = cfg
            .graph
            .node_indices()
            .find(|&n| matches!(cfg.graph[n], CfgNode::Stmt(i) if i == other_2_idx))
            .unwrap();

        let preds: Vec<_> = cfg
            .graph
            .neighbors_directed(other_2_node, petgraph::Direction::Incoming)
            .collect();
        assert_eq!(
            preds.len(),
            1,
            "other(2) must have exactly one predecessor: the `if` node"
        );
    }

    #[test]
    fn if_else_both_falling_through_merge_at_the_next_statement() {
        let body = vec![
            Stmt::If {
                cond: lit(1),
                cond_identifiers: vec![],
                then_branch: vec![other(2)],
                else_branch: vec![other(3)],
                line: 1,
            },
            other(4),
        ];
        let cfg = build(&body);

        let other_4_idx = cfg
            .statements
            .iter()
            .position(|s| matches!(s, Stmt::Other { line: 4, .. }))
            .unwrap();
        let other_4_node = cfg
            .graph
            .node_indices()
            .find(|&n| matches!(cfg.graph[n], CfgNode::Stmt(i) if i == other_4_idx))
            .unwrap();

        let preds: Vec<_> = cfg
            .graph
            .neighbors_directed(other_4_node, petgraph::Direction::Incoming)
            .collect();
        assert_eq!(
            preds.len(),
            2,
            "reachable from both the then- and else-branch"
        );
    }
}
