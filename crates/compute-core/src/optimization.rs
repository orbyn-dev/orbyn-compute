//! Fan-out and cost estimates. Placement still enforces each worker's live budget.
use crate::scheduler::select_node;
use compute_contracts::{JobSpec, RegisteredNode, ShardSpec};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Preference {
    Fastest,
    #[default]
    Balanced,
    Economy,
    IdleOnly,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Estimate {
    pub work_ms: u64,
    #[serde(default)]
    pub setup_ms: u64,
    #[serde(default)]
    pub transfer_ms: u64,
    #[serde(default)]
    pub queue_ms: u64,
    #[serde(default)]
    pub target_ms: Option<u64>,
    #[serde(default)]
    pub preference: Preference,
    #[serde(default)]
    pub max_shards: Option<u32>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Cost {
    pub shards: u32,
    pub latency_ms: u64,
    pub worker_ms: u64,
}
#[derive(Debug, Serialize)]
pub struct Recommendation {
    pub selected: Cost,
    pub alternatives: Vec<Cost>,
    pub available_slots: u32,
    pub reason: &'static str,
}

/// A machine class can be calibrated from its observed runtime relative to the
/// reference worker (1000 = same speed). No sample means equal speed.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Capacity {
    pub slots: u32,
    pub speed_milli: u32,
    pub queue_ms: u64,
    pub transfer_ms: u64,
    pub idle: bool,
}

pub fn live_capacity(nodes: &[RegisteredNode], shard: &ShardSpec) -> Vec<Capacity> {
    let job = JobSpec {
        wrapped_key_recipients: nodes.iter().map(|n| n.device_id.clone()).collect(),
        ..Default::default()
    };
    nodes
        .iter()
        .filter_map(|n| {
            select_node(&job, shard, std::slice::from_ref(n))?;
            let b = &n.budget;
            let mut slots = b
                .max_concurrent_leases
                .saturating_sub(n.capabilities.active_lease_count.unwrap_or_default())
                .min(b.free_cpu_cores / shard.constraints.min_cpu_cores.max(1));
            for (free, min) in [
                (b.free_memory_bytes, shard.constraints.min_ram_bytes),
                (b.free_storage_bytes, shard.constraints.min_storage_bytes),
                (b.free_vram_bytes, shard.constraints.min_vram_bytes),
            ] {
                if let Some(count) = free.checked_div(min) {
                    slots = slots.min(u32::try_from(count).unwrap_or(u32::MAX));
                }
            }
            if shard.constraints.gpu_required {
                slots = slots.min(1);
            }
            Some(Capacity {
                slots,
                speed_milli: 1000,
                queue_ms: 0,
                transfer_ms: 0,
                idle: n.budget.politeness_mode == compute_contracts::PolitenessMode::IdleOnly
                    && n.capabilities.user_idle
                    && !n.capabilities.on_battery,
            })
        })
        .collect()
}

/// Eligible idle slots retain their node IDs so submissions can be pinned.
/// A node's own idle-only policy drains the lease if its user returns.
pub fn idle_slots(nodes: &[RegisteredNode], shard: &ShardSpec) -> Vec<String> {
    nodes
        .iter()
        .flat_map(|n| {
            let slots = live_capacity(std::slice::from_ref(n), shard)
                .first()
                .filter(|c| c.idle)
                .map_or(0, |c| c.slots);
            std::iter::repeat_n(n.device_id.clone(), slots.min(8) as usize)
        })
        .take(8)
        .collect()
}

pub fn recommend(input: &Estimate, machines: &[Capacity]) -> Option<Recommendation> {
    if input.work_ms == 0 {
        return None;
    }
    let usable: Vec<_> = machines
        .iter()
        .filter(|m| {
            m.slots > 0 && m.speed_milli > 0 && (input.preference != Preference::IdleOnly || m.idle)
        })
        .collect();
    let available_slots = usable
        .iter()
        .fold(0u32, |acc, m| acc.saturating_add(m.slots));
    let limit = input.max_shards.unwrap_or(8).min(available_slots);
    let mut alternatives = Vec::new();
    for shards in [1u32, 2, 4, 8].into_iter().filter(|s| *s <= limit) {
        let mut slots: Vec<_> = usable
            .iter()
            .flat_map(|m| {
                let run = (u128::from(input.work_ms) * 1000)
                    .div_ceil(u128::from(m.speed_milli) * u128::from(shards));
                let busy = u64::try_from(run)
                    .unwrap_or(u64::MAX)
                    .saturating_add(input.setup_ms)
                    .saturating_add(input.transfer_ms)
                    .saturating_add(m.transfer_ms);
                let finish = busy
                    .saturating_add(input.queue_ms)
                    .saturating_add(m.queue_ms);
                std::iter::repeat_n((finish, busy), m.slots.min(shards) as usize)
            })
            .collect();
        slots.sort_unstable();
        let chosen = &slots[..shards as usize];
        alternatives.push(Cost {
            shards,
            latency_ms: chosen.last()?.0,
            worker_ms: chosen
                .iter()
                .fold(0u64, |sum, (_, ms)| sum.saturating_add(*ms)),
        });
    }
    let fastest = alternatives
        .iter()
        .min_by_key(|c| (c.latency_ms, c.worker_ms))?;
    let target = input.target_ms.unwrap_or_else(|| match input.preference {
        Preference::Economy => u64::MAX,
        Preference::Fastest => fastest.latency_ms,
        _ => fastest.latency_ms.saturating_add(fastest.latency_ms / 5),
    });
    let affordable = alternatives
        .iter()
        .filter(|c| c.latency_ms <= target)
        .min_by_key(|c| (c.worker_ms, c.latency_ms, c.shards));
    let selected = affordable.unwrap_or(fastest).clone();
    let meets = affordable.is_some();
    Some(Recommendation {
        selected,
        alternatives,
        available_slots,
        reason: if meets {
            "lowest worker time within latency target"
        } else {
            "target unreachable, fastest eligible plan"
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn trades_worker_time_for_deadline_and_enforces_limits() {
        let mut e = Estimate {
            work_ms: 120000,
            setup_ms: 5000,
            transfer_ms: 1000,
            queue_ms: 1000,
            target_ms: Some(40000),
            max_shards: None,
            preference: Preference::Balanced,
        };
        let mut m = Capacity {
            slots: 8,
            speed_milli: 1000,
            idle: false,
            transfer_ms: 0,
            queue_ms: 0,
        };
        let r = recommend(&e, &[m.clone()]).expect("eligible capacity");
        assert_eq!(
            r.selected,
            Cost {
                shards: 4,
                latency_ms: 37000,
                worker_ms: 144000
            }
        );
        e.preference = Preference::IdleOnly;
        assert!(recommend(&e, &[m.clone()]).is_none());
        m.idle = true;
        m.slots = 2;
        assert_eq!(
            recommend(&e, &[m.clone()])
                .expect("eligible capacity")
                .selected
                .shards,
            2
        );
        e.target_ms = None;
        e.preference = Preference::Economy;
        assert_eq!(
            recommend(&e, &[m.clone()])
                .expect("eligible capacity")
                .selected
                .shards,
            1
        );
        e.work_ms = u64::MAX;
        m.speed_milli = 1;
        assert_eq!(
            recommend(&e, &[m])
                .expect("eligible capacity")
                .selected
                .worker_ms,
            u64::MAX
        );
    }
}
