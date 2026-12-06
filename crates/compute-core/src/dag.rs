//! Pure DAG validation, topological ordering, and transitive dependent lookup.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

use compute_contracts::{ShardEdge, ShardSpec};
use thiserror::Error;

/// Errors raised while validating a job's shard dependency graph.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum DagError {
    #[error("duplicate shard id `{0}`")]
    DuplicateShardId(String),
    #[error("edge references unknown shard id `{0}`")]
    UnknownShardId(String),
    #[error("shard `{0}` cannot depend on itself")]
    SelfDependency(String),
    #[error("shard dependency graph contains a cycle")]
    CycleDetected,
}

/// Validated acyclic shard dependency graph.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DagPlan {
    initial_deps: HashMap<String, u32>,
    children: HashMap<String, Vec<String>>,
    parents: HashMap<String, Vec<String>>,
    topo_order: Vec<String>,
}

impl DagPlan {
    /// Builds and validates a DAG from `shards` and `edges`.
    pub fn build(shards: &[ShardSpec], edges: &[ShardEdge]) -> Result<Self, DagError> {
        let mut shard_ids = HashSet::with_capacity(shards.len());
        let mut initial_deps: HashMap<String, u32> = HashMap::with_capacity(shards.len());
        let mut children: HashMap<String, Vec<String>> = HashMap::with_capacity(shards.len());
        let mut parents: HashMap<String, Vec<String>> = HashMap::with_capacity(shards.len());

        for shard in shards {
            if !shard_ids.insert(shard.shard_id.clone()) {
                return Err(DagError::DuplicateShardId(shard.shard_id.clone()));
            }
            initial_deps.insert(shard.shard_id.clone(), 0);
            children.insert(shard.shard_id.clone(), Vec::new());
            parents.insert(shard.shard_id.clone(), Vec::new());
        }

        let mut seen_edges = HashSet::with_capacity(edges.len());
        for edge in edges {
            if !shard_ids.contains(&edge.parent_shard_id) {
                return Err(DagError::UnknownShardId(edge.parent_shard_id.clone()));
            }
            if !shard_ids.contains(&edge.child_shard_id) {
                return Err(DagError::UnknownShardId(edge.child_shard_id.clone()));
            }
            if edge.parent_shard_id == edge.child_shard_id {
                return Err(DagError::SelfDependency(edge.parent_shard_id.clone()));
            }
            if !seen_edges.insert((edge.parent_shard_id.clone(), edge.child_shard_id.clone())) {
                continue;
            }
            if let Some(count) = initial_deps.get_mut(&edge.child_shard_id) {
                *count = count.saturating_add(1);
            }
            if let Some(list) = children.get_mut(&edge.parent_shard_id) {
                list.push(edge.child_shard_id.clone());
            }
            if let Some(list) = parents.get_mut(&edge.child_shard_id) {
                list.push(edge.parent_shard_id.clone());
            }
        }

        for list in children.values_mut() {
            list.sort();
        }
        for list in parents.values_mut() {
            list.sort();
        }

        // Kahn's algorithm with deterministic BTreeSet ordering.
        let mut indegree = initial_deps.clone();
        let mut ready: BTreeSet<String> = indegree
            .iter()
            .filter_map(|(id, &deg)| if deg == 0 { Some(id.clone()) } else { None })
            .collect();
        let mut topo_order = Vec::with_capacity(shards.len());

        while let Some(id) = ready.pop_first() {
            topo_order.push(id.clone());
            if let Some(child_list) = children.get(&id) {
                for child in child_list {
                    if let Some(deg) = indegree.get_mut(child) {
                        *deg = deg.saturating_sub(1);
                        if *deg == 0 {
                            ready.insert(child.clone());
                        }
                    }
                }
            }
        }

        if topo_order.len() != shards.len() {
            return Err(DagError::CycleDetected);
        }

        Ok(Self {
            initial_deps,
            children,
            parents,
            topo_order,
        })
    }

    /// Number of unfinished parent dependencies a shard starts with.
    pub fn initial_deps_count(&self, shard_id: &str) -> u32 {
        self.initial_deps.get(shard_id).copied().unwrap_or(0)
    }

    /// Direct children that depend on `shard_id`.
    pub fn children(&self, shard_id: &str) -> &[String] {
        self.children.get(shard_id).map_or(&[], Vec::as_slice)
    }

    /// Direct parents that `shard_id` depends on.
    pub fn parents(&self, shard_id: &str) -> &[String] {
        self.parents.get(shard_id).map_or(&[], Vec::as_slice)
    }

    /// Deterministic topological order of all shard IDs.
    pub fn topological_order(&self) -> &[String] {
        &self.topo_order
    }

    /// Returns all direct and transitive downstream dependents of `shard_id` in sorted order.
    pub fn transitive_dependents(&self, shard_id: &str) -> Vec<String> {
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        for child in self.children(shard_id) {
            if visited.insert(child.clone()) {
                queue.push_back(child.clone());
            }
        }
        while let Some(cur) = queue.pop_front() {
            for next in self.children(&cur) {
                if visited.insert(next.clone()) {
                    queue.push_back(next.clone());
                }
            }
        }
        visited.into_iter().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shard(id: &str) -> ShardSpec {
        ShardSpec {
            shard_id: id.into(),
            ..ShardSpec::default()
        }
    }

    fn edge(parent: &str, child: &str) -> ShardEdge {
        ShardEdge {
            parent_shard_id: parent.into(),
            child_shard_id: child.into(),
        }
    }

    #[test]
    fn diamond_dag_computes_deps_and_transitive_dependents() {
        let shards = [shard("a"), shard("b"), shard("c"), shard("d")];
        let edges = [
            edge("a", "b"),
            edge("a", "c"),
            edge("b", "d"),
            edge("c", "d"),
            edge("a", "b"), // duplicate edge ignored safely
        ];
        let plan = DagPlan::build(&shards, &edges).expect("valid dag");
        assert_eq!(plan.initial_deps_count("a"), 0);
        assert_eq!(plan.initial_deps_count("b"), 1);
        assert_eq!(plan.initial_deps_count("c"), 1);
        assert_eq!(plan.initial_deps_count("d"), 2);
        assert_eq!(
            plan.transitive_dependents("a"),
            vec!["b".to_string(), "c".to_string(), "d".to_string()]
        );
        assert_eq!(plan.transitive_dependents("b"), vec!["d".to_string()]);
        assert!(plan.transitive_dependents("d").is_empty());
    }

    #[test]
    fn rejects_cycles_self_loops_and_unknown_edges() {
        let shards = [shard("a"), shard("b")];
        assert_eq!(
            DagPlan::build(&shards, &[edge("a", "b"), edge("b", "a")]),
            Err(DagError::CycleDetected)
        );
        assert_eq!(
            DagPlan::build(&shards, &[edge("a", "a")]),
            Err(DagError::SelfDependency("a".into()))
        );
        assert_eq!(
            DagPlan::build(&shards, &[edge("a", "missing")]),
            Err(DagError::UnknownShardId("missing".into()))
        );
    }
}
