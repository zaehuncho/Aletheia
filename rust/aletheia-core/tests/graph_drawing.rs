use aletheia_core::{
    cancellation::Cancellation,
    graph_drawing::{Drawing, Edge, Graph, LayoutBudget, Node, PlacedNode, Point, layered},
};
use std::{cell::Cell, fs, path::Path};

fn graph(ids: impl IntoIterator<Item = u32>, edges: &[(u32, u32)]) -> Graph {
    Graph {
        nodes: ids
            .into_iter()
            .map(|id| Node {
                id,
                w: 48 + id % 5 * 9,
                h: 28 + id % 3 * 8,
            })
            .collect(),
        edges: edges.iter().map(|&(from, to)| Edge { from, to }).collect(),
    }
}

fn switch(branches: u32) -> Graph {
    let mut edges = Vec::new();
    for index in 1..=branches {
        edges.push((0, index));
        edges.push((index, branches + 1));
    }
    graph(0..=branches + 1, &edges)
}

fn bounds(node: &PlacedNode) -> (i64, i64) {
    (node.x + i64::from(node.w), node.y + i64::from(node.h))
}

fn border(point: Point, node: &PlacedNode) -> bool {
    let (right, bottom) = bounds(node);
    ((point.x == node.x || point.x == right) && (node.y..=bottom).contains(&point.y))
        || ((point.y == node.y || point.y == bottom) && (node.x..=right).contains(&point.x))
}

fn check_drawing(drawing: &Drawing, input: &Graph, check_obstacles: bool) {
    assert!(drawing.complete, "{:?}", drawing.diagnostics);
    assert_eq!(drawing.nodes.len(), input.nodes.len());
    let mut expected: Vec<_> = input
        .edges
        .iter()
        .map(|edge| (edge.from, edge.to))
        .collect();
    expected.sort_unstable();
    assert_eq!(
        drawing
            .edges
            .iter()
            .map(|edge| (edge.from, edge.to))
            .collect::<Vec<_>>(),
        expected
    );
    for (index, node) in drawing.nodes.iter().enumerate() {
        let (right, bottom) = bounds(node);
        for other in &drawing.nodes[index + 1..] {
            let (other_right, other_bottom) = bounds(other);
            assert!(
                right <= other.x
                    || other_right <= node.x
                    || bottom <= other.y
                    || other_bottom <= node.y,
                "nodes {:?} and {:?} overlap",
                node,
                other,
            );
        }
    }
    let find = |id| {
        drawing
            .nodes
            .binary_search_by_key(&id, |node| node.id)
            .unwrap()
    };
    for edge in &drawing.edges {
        assert!(edge.points.len() >= 2);
        assert!(border(edge.points[0], &drawing.nodes[find(edge.from)]));
        assert!(border(
            *edge.points.last().unwrap(),
            &drawing.nodes[find(edge.to)]
        ));
        for pair in edge.points.windows(2) {
            let (a, b) = (pair[0], pair[1]);
            assert_ne!(a, b);
            assert!(a.x == b.x || a.y == b.y, "{edge:?}");
            if check_obstacles {
                for node in &drawing.nodes {
                    let (right, bottom) = bounds(node);
                    let hits = if a.x == b.x {
                        node.x < a.x
                            && a.x < right
                            && a.y.min(b.y) < bottom
                            && node.y < a.y.max(b.y)
                    } else {
                        node.y < a.y
                            && a.y < bottom
                            && a.x.min(b.x) < right
                            && node.x < a.x.max(b.x)
                    };
                    assert!(
                        !hits,
                        "edge {} -> {} at {pair:?} enters {node:?}",
                        edge.from, edge.to
                    );
                }
            }
        }
    }
}

#[test]
fn reference_drawings_are_deterministic_and_keep_routes_outside_nodes() {
    let fixtures = [
        (
            "diamond",
            graph(1..=4, &[(1, 2), (1, 3), (2, 4), (3, 4)]),
            vec![],
        ),
        (
            "nested_loops",
            graph(
                1..=6,
                &[(1, 2), (2, 3), (3, 4), (4, 5), (4, 3), (5, 2), (5, 6)],
            ),
            vec![(4, 3), (5, 2)],
        ),
        (
            "two_entry_loop",
            graph(
                10..=14,
                &[
                    (10, 11),
                    (10, 12),
                    (11, 13),
                    (12, 13),
                    (13, 11),
                    (13, 12),
                    (13, 14),
                ],
            ),
            vec![(12, 13), (13, 11)],
        ),
        ("switch64", switch(64), vec![]),
    ];
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/graph_drawing");
    let write = std::env::var_os("ALETHEIA_WRITE_GRAPH_GOLDENS").is_some_and(|value| value == "1");
    for (name, mut input, back) in fixtures {
        let budget = LayoutBudget::default();
        let drawing = layered(&input, &budget, Cancellation::NEVER);
        check_drawing(&drawing, &input, true);
        assert_eq!(
            drawing
                .edges
                .iter()
                .filter(|edge| edge.back)
                .map(|edge| (edge.from, edge.to))
                .collect::<Vec<_>>(),
            back
        );
        let mut encoded = serde_json::to_vec(&drawing).unwrap();
        encoded.push(b'\n');
        let path = root.join(format!("{name}.json"));
        if write {
            fs::create_dir_all(&root).unwrap();
            fs::write(&path, &encoded).unwrap();
        }
        let expected = fs::read(path).unwrap();
        assert_eq!(encoded, expected, "{name}");

        input.nodes.reverse();
        input.edges.reverse();
        assert_eq!(
            drawing,
            layered(&input, &budget, Cancellation::NEVER),
            "{name}"
        );
    }
}

#[test]
fn narrow_nodes_get_distinct_routes_for_parallel_edges_and_self_loops() {
    let mut input = graph(1..=3, &[(1, 1), (1, 1), (1, 2), (1, 2), (2, 1), (2, 3)]);
    for node in &mut input.nodes {
        node.w = 1;
        node.h = 1;
    }
    let drawing = layered(&input, &LayoutBudget::default(), Cancellation::NEVER);
    check_drawing(&drawing, &input, true);
    assert!(drawing.edges[0].back && drawing.edges[1].back && drawing.edges[4].back);
    assert_ne!(drawing.edges[0].points, drawing.edges[1].points);
    assert_ne!(drawing.edges[2].points, drawing.edges[3].points);
    assert_ne!(
        drawing.edges[3].points,
        drawing.edges[4]
            .points
            .iter()
            .copied()
            .rev()
            .collect::<Vec<_>>()
    );
}

fn next_random(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

#[test]
fn default_budget_completes_a_seeded_two_thousand_node_dag() {
    const COUNT: u32 = 2_000;
    let mut seed = 0x63f8_9723_1bda_9027_u64;
    let mut edges = Vec::new();
    for from in 0..COUNT - 1 {
        for _ in 0..3 {
            let jump = next_random(&mut seed) as u32 % (COUNT - from - 1);
            edges.push((from, from + 1 + jump));
        }
    }
    let input = graph(0..COUNT, &edges);
    let start = std::time::Instant::now();
    let drawing = layered(&input, &LayoutBudget::default(), Cancellation::NEVER);
    eprintln!(
        "{} nodes, {} edges in {:?}",
        input.nodes.len(),
        input.edges.len(),
        start.elapsed()
    );
    check_drawing(&drawing, &input, false);
    assert!(drawing.edges.iter().all(|edge| !edge.back));
}

#[test]
fn randomized_small_multigraphs_have_valid_coordinates_and_routes() {
    let mut seed = 0x2054_61a3_02bd_2271_u64;
    for case in 0..96 {
        let count = 5 + case % 20;
        let mut edges = Vec::new();
        for _ in 0..count * 3 {
            let from = next_random(&mut seed) as u32 % count;
            let to = next_random(&mut seed) as u32 % count;
            edges.push((from, to));
        }
        let input = graph(0..count, &edges);
        let drawing = layered(&input, &LayoutBudget::default(), Cancellation::NEVER);
        check_drawing(&drawing, &input, true);
    }
}

#[test]
fn budgets_and_invalid_inputs_return_diagnostics_without_geometry() {
    let budget = LayoutBudget::default();
    // Invalid endpoint and dimensions would fail later if validation ran first.
    let mut oversized = graph(0..20_000, &[(0, 30_000)]);
    oversized.nodes[0].h = 0;
    let refused = |input: &Graph, budget: &LayoutBudget, code| {
        let drawing = layered(input, budget, Cancellation::NEVER);
        assert!(!drawing.complete);
        assert!(drawing.nodes.is_empty() && drawing.edges.is_empty());
        assert_eq!(drawing.diagnostics[0].code, code);
    };
    refused(&oversized, &budget, "layout.budget.nodes");
    refused(
        &oversized,
        &LayoutBudget {
            max_nodes: usize::MAX,
            ..budget
        },
        "layout.budget.nodes",
    );
    refused(
        &graph(1..=2, &[(1, 2); 2]),
        &LayoutBudget {
            max_edges: 1,
            ..budget
        },
        "layout.budget.edges",
    );
    refused(
        &graph(1..=3, &[(1, 2), (2, 3), (1, 3)]),
        &LayoutBudget {
            max_virtual_nodes: 0,
            ..budget
        },
        "layout.budget.virtual_nodes",
    );
    refused(&graph([1, 1], &[]), &budget, "layout.invalid.node_id");
    refused(
        &graph([1], &[(1, 2)]),
        &budget,
        "layout.invalid.edge_endpoint",
    );
    let mut malformed = graph([1], &[]);
    malformed.nodes[0].w = 0;
    refused(&malformed, &budget, "layout.invalid.node_size");
    check_drawing(
        &layered(&Graph::default(), &budget, Cancellation::NEVER),
        &Graph::default(),
        true,
    );
}

#[test]
fn cancellation_during_graph_traversal_returns_no_geometry() {
    let input = switch(64);
    let checks = Cell::new(0);
    let cancel = || {
        checks.set(checks.get() + 1);
        checks.get() > 160
    };
    let drawing = layered(&input, &LayoutBudget::default(), Cancellation::new(&cancel));
    assert!(!drawing.complete && drawing.nodes.is_empty() && drawing.edges.is_empty());
    assert_eq!(drawing.diagnostics[0].code, "layout.cancelled");
}
