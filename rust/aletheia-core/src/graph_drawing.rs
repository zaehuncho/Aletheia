//! Deterministic layered drawing for directed graphs with sized nodes.
//!
//! Node IDs are graph-local keys. Callers can map them to addresses or other
//! program identifiers without putting those values in drawing coordinates.

mod acyclic;
mod coords;
mod layering;
mod ordering;

use crate::cancellation::{Cancellation, Cancelled};
use serde::{Deserialize, Serialize};

const MAX_NODES: usize = 10_000;
const MAX_EDGES: usize = 40_000;
const MAX_VIRTUAL_NODES: usize = 500_000;
const MAX_RANK_PIVOTS: usize = 128;
const MAX_CROSSING_SWEEPS: usize = 24;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Node {
    pub id: u32,
    pub w: u32,
    pub h: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Edge {
    pub from: u32,
    pub to: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Graph {
    pub nodes: Vec<Node>,
    pub edges: Vec<Edge>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LayoutBudget {
    pub max_nodes: usize,
    pub max_edges: usize,
    /// Long edges occupy one virtual node in each intervening rank.
    pub max_virtual_nodes: usize,
    pub max_rank_pivots: usize,
    pub max_crossing_sweeps: usize,
}

impl Default for LayoutBudget {
    fn default() -> Self {
        Self {
            max_nodes: 2_000,
            max_edges: 8_000,
            max_virtual_nodes: 200_000,
            max_rank_pivots: 32,
            max_crossing_sweeps: 12,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Point {
    pub x: i64,
    pub y: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlacedNode {
    pub id: u32,
    /// Top-left corner in layout units.
    pub x: i64,
    pub y: i64,
    pub w: u32,
    pub h: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutedEdge {
    pub from: u32,
    pub to: u32,
    /// Orthogonal polyline in the direction of the original edge.
    pub points: Vec<Point>,
    /// The original edge was a DFS back edge, including self-loops.
    pub back: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Drawing {
    pub nodes: Vec<PlacedNode>,
    pub edges: Vec<RoutedEdge>,
    pub complete: bool,
    pub diagnostics: Vec<Diagnostic>,
}

/// Draw a sized directed multigraph. Invalid, canceled, or over-budget
/// requests return no geometry so callers can fall back to a list.
pub fn layered(graph: &Graph, budget: &LayoutBudget, cancel: Cancellation<'_>) -> Drawing {
    match draw(graph, budget, cancel) {
        Ok(drawing) => drawing,
        Err(issue) => Drawing {
            nodes: Vec::new(),
            edges: Vec::new(),
            complete: false,
            diagnostics: vec![issue],
        },
    }
}

fn draw(
    graph: &Graph,
    budget: &LayoutBudget,
    cancel: Cancellation<'_>,
) -> Result<Drawing, Diagnostic> {
    cancel.check()?;
    if graph.nodes.len() > budget.max_nodes.min(MAX_NODES) {
        return Err(Diagnostic::new(
            "layout.budget.nodes",
            "Node limit exceeded.",
        ));
    }
    if graph.edges.len() > budget.max_edges.min(MAX_EDGES) {
        return Err(Diagnostic::new(
            "layout.budget.edges",
            "Edge limit exceeded.",
        ));
    }
    let mut nodes = graph.nodes.clone();
    nodes.sort_unstable_by_key(|node| node.id);
    if nodes.windows(2).any(|pair| pair[0].id == pair[1].id) {
        return Err(Diagnostic::new(
            "layout.invalid.node_id",
            "Node IDs must be unique.",
        ));
    }
    if nodes.iter().any(|node| node.w == 0 || node.h == 0) {
        return Err(Diagnostic::new(
            "layout.invalid.node_size",
            "Node dimensions must be positive.",
        ));
    }
    let index = |id| {
        nodes
            .binary_search_by_key(&id, |node| node.id)
            .map_err(|_| {
                Diagnostic::new(
                    "layout.invalid.edge_endpoint",
                    "Every edge endpoint must name a node.",
                )
            })
    };
    let mut edges = Vec::with_capacity(graph.edges.len());
    for edge in &graph.edges {
        cancel.check()?;
        edges.push([index(edge.from)?, index(edge.to)?]);
    }
    edges.sort_unstable();

    let dag = acyclic::orient(nodes.len(), &edges, cancel)?;
    let ranks = layering::ranks(&dag, budget.max_rank_pivots.min(MAX_RANK_PIVOTS), cancel)?;
    let mut proper = ordering::ProperGraph::new(
        &dag,
        ranks,
        budget.max_virtual_nodes.min(MAX_VIRTUAL_NODES),
        cancel,
    )?;
    ordering::reduce_crossings(
        &mut proper,
        budget.max_crossing_sweeps.min(MAX_CROSSING_SWEEPS),
        cancel,
    )?;
    let (nodes, edges) = coords::place(&nodes, &dag, &proper, cancel)?;
    cancel.check()?;
    Ok(Drawing {
        nodes,
        edges,
        complete: true,
        diagnostics: Vec::new(),
    })
}

impl Diagnostic {
    fn new(code: &str, message: &str) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

impl From<Cancelled> for Diagnostic {
    fn from(_: Cancelled) -> Self {
        Self::new("layout.cancelled", "Graph layout was canceled.")
    }
}

/// Union by size with path compression.
struct Components {
    parents: Vec<usize>,
    sizes: Vec<usize>,
}

impl Components {
    fn new(count: usize) -> Self {
        Self {
            parents: (0..count).collect(),
            sizes: vec![1; count],
        }
    }

    fn root(&mut self, mut node: usize) -> usize {
        while self.parents[node] != node {
            let parent = self.parents[node];
            self.parents[node] = self.parents[parent];
            node = self.parents[node];
        }
        node
    }

    fn merge(&mut self, a: usize, b: usize) -> bool {
        let (mut a, mut b) = (self.root(a), self.root(b));
        if a == b {
            return false;
        }
        if self.sizes[a] < self.sizes[b] {
            std::mem::swap(&mut a, &mut b);
        }
        self.parents[b] = a;
        self.sizes[a] += self.sizes[b];
        true
    }
}
