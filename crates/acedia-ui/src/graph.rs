#![forbid(unsafe_code)]

use acedia_core::{ExplorationEdge, ExplorationNode, Id, NodeKind, Workspace};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Cell {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ExplorationLayout {
    pub cells: BTreeMap<Id, Cell>,
    pub edges: Vec<ExplorationEdge>,
    pub height: f32,
}

impl ExplorationLayout {
    pub fn cell_for(&self, id: Id) -> Cell {
        self.cells.get(&id).copied().unwrap_or(Cell {
            x: 0.0,
            y: 0.0,
            w: 0.0,
            h: 0.0,
        })
    }
}

pub fn exploration_layout(
    nodes: Vec<&ExplorationNode>,
    all_edges: &[ExplorationEdge],
    width: f32,
) -> ExplorationLayout {
    let columns = (width / 164.0).floor().clamp(1.0, 4.0) as usize;
    let column_step = ((width - 24.0) / columns as f32).max(146.0);
    let mut cells = BTreeMap::new();
    let mut depth_cache = BTreeMap::new();
    let mut height = 116.0_f32;
    let original_order: Vec<Id> = nodes.iter().map(|node| node.id).collect();
    let occupied: BTreeMap<usize, usize> = BTreeMap::new();
    let mut occupied = occupied;
    for node in &nodes {
        let mut current = node.id;
        let mut depth = 0_usize;
        let mut seen = Vec::new();
        for _ in 0..=nodes.len() {
            if let Some(cached) = depth_cache.get(&current) {
                depth += *cached;
                break;
            }
            if node.kind == NodeKind::Goal && current == node.id {
                break;
            }
            if seen.contains(&current) {
                break;
            }
            seen.push(current);
            let parent = all_edges
                .iter()
                .filter(|edge| edge.to == current && original_order.contains(&edge.from))
                .min_by_key(|edge| {
                    original_order
                        .iter()
                        .position(|id| *id == edge.from)
                        .unwrap_or(usize::MAX)
                })
                .map(|edge| edge.from);
            let Some(parent) = parent else { break };
            depth += 1;
            current = parent;
        }
        depth_cache.insert(node.id, depth);
        let ordinal = occupied.entry(depth).or_insert(0);
        let row = *ordinal;
        *ordinal += 1;
        let cell_height = 82.0_f32;
        let y = 18.0 + (depth / columns) as f32 * 132.0 + row as f32 * 96.0;
        cells.insert(
            node.id,
            Cell {
                x: 12.0 + (depth % columns) as f32 * column_step,
                y,
                w: 138.0,
                h: cell_height,
            },
        );
        height = height.max(y + cell_height + 18.0);
    }
    let ids: Vec<Id> = nodes.iter().map(|node| node.id).collect();
    let edges = all_edges
        .iter()
        .filter(|edge| ids.contains(&edge.from) && ids.contains(&edge.to))
        .cloned()
        .collect();
    ExplorationLayout {
        cells,
        edges,
        height,
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ForcePoint {
    pub x: f32,
    pub y: f32,
    pub tested: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct CoverageLayout {
    pub points: BTreeMap<Id, ForcePoint>,
    pub edges: Vec<(Id, Id)>,
}

pub(crate) const LABEL_WIDTH: f32 = 156.0;
pub(crate) const LABEL_HEIGHT: f32 = 26.0;

pub fn coverage_layout(
    workspace: &Workspace,
    task_id: Id,
    width: f32,
    height: f32,
) -> CoverageLayout {
    let Some(task) = workspace.tasks.get(&task_id) else {
        return CoverageLayout::default();
    };
    let mut assets: Vec<_> = workspace
        .assets
        .values()
        .filter(|asset| asset.company_id == task.company_id)
        .collect();
    if assets.is_empty() {
        return CoverageLayout::default();
    }
    // Uuids identify records, not display order. Sort edges the same way so
    // the force calculation is repeatable across independently built views.
    assets.sort_by_key(|a| (a.parent_id.is_some(), a.kind, a.value.as_str(), a.id));
    let positions: BTreeMap<_, _> = assets.iter().enumerate().map(|(i, a)| (a.id, i)).collect();
    let edges: Vec<_> = assets
        .iter()
        .enumerate()
        .filter_map(|(i, asset)| {
            let parent = *positions.get(&asset.parent_id?)?;
            (i != parent).then_some((i, parent))
        })
        .collect();
    let tested: std::collections::BTreeSet<_> = workspace
        .anchors
        .iter()
        .filter_map(|(node_id, asset)| {
            let node = workspace.nodes.get(node_id)?;
            (node.task_id == task_id && node.status == acedia_core::NodeStatus::Done)
                .then_some(*asset)
        })
        .collect();
    let points = coverage_positions(assets.len(), &edges, width, height);
    CoverageLayout {
        points: assets
            .iter()
            .zip(points)
            .map(|(asset, [x, y])| {
                (
                    asset.id,
                    ForcePoint {
                        x,
                        y,
                        tested: tested.contains(&asset.id),
                    },
                )
            })
            .collect(),
        edges: edges
            .into_iter()
            .map(|(a, b)| (assets[a].id, assets[b].id))
            .collect(),
    }
}

fn coverage_positions(n: usize, edges: &[(usize, usize)], w: f32, h: f32) -> Vec<[f32; 2]> {
    // Labels need real space, not just distinct centers. Use a scrollable
    // grid for pairs, crowded views or graphs too large for a quadratic pass.
    if (3..=64).contains(&n) && w >= LABEL_WIDTH && h >= LABEL_HEIGHT {
        let points = force_positions(n, edges, w, h);
        let clear = points.iter().enumerate().all(|(i, [x, y])| {
            points[..i].iter().all(|[u, v]| {
                (x - u).abs() >= LABEL_WIDTH + 8.0 || (y - v).abs() >= LABEL_HEIGHT + 8.0
            })
        });
        if clear {
            return points;
        }
    }
    let columns = ((w / (LABEL_WIDTH + 20.0)) as usize).clamp(1, n);
    let rows = n.div_ceil(columns);
    let step_x = (w / columns as f32).min(260.0);
    let step_y = (h / rows as f32).clamp(LABEL_HEIGHT + 14.0, 64.0);
    let height = h.max(rows as f32 * step_y);
    (0..n)
        .map(|i| {
            let row = i / columns;
            let count = (n - row * columns).min(columns);
            [
                0.5 * w + ((i % columns) as f32 - 0.5 * (count - 1) as f32) * step_x,
                0.5 * height + (row as f32 - 0.5 * (rows - 1) as f32) * step_y,
            ]
        })
        .collect()
}

fn force_positions(n: usize, edges: &[(usize, usize)], w: f32, h: f32) -> Vec<[f32; 2]> {
    let mut points: Vec<[f32; 2]> = (0..n)
        .map(|index| {
            let angle = index as f32 * std::f32::consts::TAU / n as f32;
            [
                w * 0.5 + w * 0.25 * angle.cos(),
                h * 0.5 + h * 0.25 * angle.sin(),
            ]
        })
        .collect();
    let area = w * h;
    let spring = (area / n as f32).sqrt() * 0.24;
    for _ in 0..96 {
        let mut forces = vec![[0.0_f32, 0.0]; n];
        for a in 0..n {
            for b in (a + 1)..n {
                let dx = points[a][0] - points[b][0];
                let dy = points[a][1] - points[b][1];
                let distance_sq = (dx * dx + dy * dy).max(16.0);
                let force = spring * spring / distance_sq;
                let distance = distance_sq.sqrt();
                let fx = dx / distance * force;
                let fy = dy / distance * force;
                forces[a][0] += fx;
                forces[a][1] += fy;
                forces[b][0] -= fx;
                forces[b][1] -= fy;
            }
        }
        for &(a, b) in edges {
            let dx = points[a][0] - points[b][0];
            let dy = points[a][1] - points[b][1];
            let distance = (dx * dx + dy * dy).sqrt().max(1.0);
            let force = distance * distance / spring;
            let fx = dx / distance * force;
            let fy = dy / distance * force;
            forces[a][0] -= fx;
            forces[a][1] -= fy;
            forces[b][0] += fx;
            forces[b][1] += fy;
        }
        for index in 0..n {
            forces[index][0] += (w * 0.5 - points[index][0]) * 0.12;
            forces[index][1] += (h * 0.5 - points[index][1]) * 0.12;
            let length = (forces[index][0].powi(2) + forces[index][1].powi(2))
                .sqrt()
                .max(0.001);
            let limited = length.min(22.0);
            points[index][0] = (points[index][0] + forces[index][0] / length * limited)
                .clamp(LABEL_WIDTH / 2.0, w - LABEL_WIDTH / 2.0);
            points[index][1] = (points[index][1] + forces[index][1] / length * limited)
                .clamp(LABEL_HEIGHT / 2.0, h - LABEL_HEIGHT / 2.0);
        }
    }
    points
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coverage_is_deterministic_and_within_the_viewport() {
        let project = Workspace::demo();
        let task = *project.tasks.keys().next().unwrap();
        let first = coverage_layout(&project, task, 600.0, 220.0);
        let second = coverage_layout(&project, task, 600.0, 220.0);
        assert_eq!(first, second);
        assert!(first.points.values().all(|point| point.x >= 20.0
            && point.x <= 580.0
            && point.y >= 20.0
            && point.y <= 200.0));
        assert!(first.points.values().any(|point| point.tested));
    }

    #[test]
    fn coverage_positions_follow_labels_not_random_ids() {
        use acedia_core::{Asset, AssetKind, ScopeRule, Task};

        let layout = |reverse: bool, width: f32| {
            let mut workspace = Workspace::default();
            let company = workspace.add_company("fixture", vec![ScopeRule::allow("localhost")]);
            let mut task = Task::new(company, "fixture", vec![]);
            task.authorized = true;
            let task = workspace.create_task(task).unwrap();
            let mut root = Asset::new(company, AssetKind::RootDomain, "localhost", None);
            root.id = Id::from_u128(if reverse { 2 } else { 1 });
            let mut endpoint = Asset::new(
                company,
                AssetKind::Endpoint,
                "http://127.0.0.1/health",
                Some(root.id),
            );
            endpoint.id = Id::from_u128(if reverse { 1 } else { 2 });
            let root = workspace.insert_asset(root).0;
            let endpoint = workspace.insert_asset(endpoint).0;
            let graph = coverage_layout(&workspace, task, width, 165.0);
            assert_eq!(graph.edges, vec![(endpoint, root)]);
            [graph.points[&root], graph.points[&endpoint]]
        };
        for width in [190.0, 758.0] {
            let [root, endpoint] = layout(false, width);
            assert_eq!([root, endpoint], layout(true, width));
            assert!(endpoint.x - root.x >= 160.0 || endpoint.y - root.y >= 32.0);
        }
    }

    #[test]
    fn coverage_ignores_empty_and_foreign_scopes() {
        let mut project = Workspace::demo();
        let task = *project.tasks.keys().next().unwrap();
        let other = project.add_company("other", vec![]);
        for asset in project.assets.values_mut() {
            asset.company_id = other;
        }
        let graph = coverage_layout(&project, task, 600.0, 165.0);
        assert!(graph.points.is_empty() && graph.edges.is_empty());
    }

    #[test]
    fn coverage_keeps_labels_apart_when_the_canvas_needs_to_scroll() {
        for count in [1, 3, 5, 65] {
            let edges: Vec<_> = (1..count).map(|child| (child, 0)).collect();
            for width in [190.0, 756.0] {
                let points = coverage_positions(count, &edges, width, 165.0);
                assert_eq!(points.len(), count);
                for (i, [x, y]) in points.iter().enumerate() {
                    assert!((LABEL_WIDTH / 2.0..=width - LABEL_WIDTH / 2.0).contains(x));
                    assert!(*y >= LABEL_HEIGHT / 2.0);
                    for [u, v] in &points[..i] {
                        assert!((x - u).abs() >= LABEL_WIDTH || (y - v).abs() >= LABEL_HEIGHT);
                    }
                }
            }
        }
    }

    #[test]
    fn exploration_keeps_only_visible_edges() {
        let project = Workspace::demo();
        let nodes: Vec<_> = project.nodes.values().collect();
        let layout = exploration_layout(nodes, &project.edges, 600.0);
        assert_eq!(layout.cells.len(), 3);
        assert_eq!(layout.edges.len(), 2);
        let mut nodes: Vec<_> = project.nodes.values().collect();
        nodes.sort_by_key(|node| (node.created_at, node.kind.label()));
        let goal = nodes
            .iter()
            .find(|node| node.kind == NodeKind::Goal)
            .unwrap();
        let intent = nodes
            .iter()
            .find(|node| node.kind == NodeKind::Intent)
            .unwrap();
        let fact = nodes
            .iter()
            .find(|node| node.kind == NodeKind::Fact)
            .unwrap();
        assert!(layout.cell_for(goal.id).x < layout.cell_for(intent.id).x);
        assert!(layout.cell_for(intent.id).x < layout.cell_for(fact.id).x);
    }
}
