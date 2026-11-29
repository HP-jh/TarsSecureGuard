//! DRF placement kernel. This mirrors `internal/mesh/scheduler.go` so the
//! Rust sidecar can take over placement without inventing a second policy.
//!
//! Scope: pure function, no clock, no network. Caller passes `now_ms`; the
//! QUIC/SWIM layer is deliberately not in this file.

use std::collections::{HashMap, HashSet};

use crate::protocol::{
    Assignment, Capacity, Demand, Job, Offer, Reject, ScheduleResult,
};

fn valid_offer(o: &Offer) -> bool {
    o.node_id != ""
        && o.agent_id != ""
        && o.used.cpu <= o.capacity.cpu
        && o.used.memory_mb <= o.capacity.memory_mb
        && o.used.gpu <= o.capacity.gpu
}

fn fits(capacity: &Capacity, used: &Capacity, demand: &Demand) -> bool {
    demand.cpu <= capacity.cpu.saturating_sub(used.cpu)
        && demand.memory_mb <= capacity.memory_mb.saturating_sub(used.memory_mb)
        && demand.gpu <= capacity.gpu.saturating_sub(used.gpu)
}

fn dominant_share(used: &Capacity, capacity: &Capacity) -> (&'static str, f64) {
    let mut best = "";
    let mut share = 0.0_f64;
    if capacity.cpu > 0 {
        best = "cpu";
        share = used.cpu as f64 / capacity.cpu as f64;
    }
    if capacity.memory_mb > 0 {
        let s = used.memory_mb as f64 / capacity.memory_mb as f64;
        if best.is_empty() || s > share {
            best = "memory";
            share = s;
        }
    }
    if capacity.gpu > 0 {
        let s = used.gpu as f64 / capacity.gpu as f64;
        if best.is_empty() || s > share {
            best = "gpu";
            share = s;
        }
    }
    (best, share)
}

fn has_caps(offer: &Offer, required: &[String]) -> bool {
    if required.is_empty() {
        return true;
    }
    let set: HashSet<&str> = offer.caps.iter().map(String::as_str).collect();
    required.iter().all(|c| set.contains(c.as_str()))
}

fn deadline_order(a: &Job, b: &Job) -> std::cmp::Ordering {
    match (a.deadline_ms, b.deadline_ms) {
        (0, 0) => std::cmp::Ordering::Equal,
        (0, _) => std::cmp::Ordering::Greater, // no deadline goes last
        (_, 0) => std::cmp::Ordering::Less,
        (x, y) => x.cmp(&y),
    }
}

/// Place jobs onto offers using the same ordering and tie-breaks as Go.
///
/// Ordering: priority desc, deadline asc (0 last), id asc.
/// Candidate filter: level, required caps, remaining capacity.
/// Score: post-placement dominant resource share (min wins); tie: latency asc,
/// then level desc. This is intentionally deterministic for audit diffing.
pub fn schedule(jobs: &[Job], offers: &[Offer], now_ms: u64) -> ScheduleResult {
    let mut candidates: Vec<Offer> = offers.iter().filter(|o| valid_offer(o)).cloned().collect();

    let mut order: Vec<usize> = (0..jobs.len()).collect();
    order.sort_by(|&i, &j| {
        let a = &jobs[i];
        let b = &jobs[j];
        b.priority
            .cmp(&a.priority)
            .then_with(|| deadline_order(a, b))
            .then_with(|| a.id.cmp(&b.id))
    });

    let mut assignments: HashMap<String, Assignment> = HashMap::new();
    let mut rejects: HashMap<String, Reject> = HashMap::new();

    for idx in order {
        let job = &jobs[idx];
        if job.id.is_empty() {
            rejects.insert(
                job.id.clone(),
                Reject {
                    job_id: job.id.clone(),
                    code: "job_id".into(),
                    reason: "任务 id 不能为空".into(),
                },
            );
            continue;
        }
        if job.demand.is_zero() {
            rejects.insert(
                job.id.clone(),
                Reject {
                    job_id: job.id.clone(),
                    code: "job_demand".into(),
                    reason: "资源需求非法或为空".into(),
                },
            );
            continue;
        }
        if job.deadline_ms > 0 && now_ms > 0 && now_ms > job.deadline_ms {
            rejects.insert(
                job.id.clone(),
                Reject {
                    job_id: job.id.clone(),
                    code: "job_deadline".into(),
                    reason: "任务已过截止时间".into(),
                },
            );
            continue;
        }

        let mut best: Option<(usize, f64, &'static str)> = None;
        for (i, offer) in candidates.iter().enumerate() {
            if offer.level < job.min_level
                || !has_caps(offer, &job.required_caps)
                || !fits(&offer.capacity, &offer.used, &job.demand)
            {
                continue;
            }
            let next_used = Capacity {
                cpu: offer.used.cpu + job.demand.cpu,
                memory_mb: offer.used.memory_mb + job.demand.memory_mb,
                gpu: offer.used.gpu + job.demand.gpu,
            };
            let (dom, share) = dominant_share(&next_used, &offer.capacity);
            let better = match best {
                None => true,
                Some((bi, bs, _)) => {
                    share < bs
                        || (share == bs
                            && (offer.latency_ms < candidates[bi].latency_ms
                                || (offer.latency_ms == candidates[bi].latency_ms
                                    && offer.level > candidates[bi].level)))
                }
            };
            if better {
                best = Some((i, share, dom));
            }
        }

        let Some((bi, share, dominant)) = best else {
            rejects.insert(
                job.id.clone(),
                Reject {
                    job_id: job.id.clone(),
                    code: "no_capacity".into(),
                    reason: "没有满足等级/能力/容量的节点".into(),
                },
            );
            continue;
        };

        let chosen = &mut candidates[bi];
        chosen.used.cpu += job.demand.cpu;
        chosen.used.memory_mb += job.demand.memory_mb;
        chosen.used.gpu += job.demand.gpu;
        assignments.insert(
            job.id.clone(),
            Assignment {
                job_id: job.id.clone(),
                node_id: chosen.node_id.clone(),
                agent_id: chosen.agent_id.clone(),
                share,
                dominant: dominant.into(),
            },
        );
    }

    let mut out_a = Vec::with_capacity(assignments.len());
    let mut out_r = Vec::with_capacity(rejects.len());
    for job in jobs {
        if let Some(a) = assignments.get(&job.id) {
            out_a.push(a.clone());
        } else if let Some(r) = rejects.get(&job.id) {
            out_r.push(r.clone());
        } else {
            out_r.push(Reject {
                job_id: job.id.clone(),
                code: "internal".into(),
                reason: format!("任务 {} 未产生结果", job.id),
            });
        }
    }
    ScheduleResult {
        assignments: out_a,
        rejects: out_r,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cap(cpu: u32, mem: u32, gpu: u32) -> Capacity {
        Capacity {
            cpu,
            memory_mb: mem,
            gpu,
        }
    }

    fn demand(cpu: u32, mem: u32, gpu: u32) -> Demand {
        Demand {
            cpu,
            memory_mb: mem,
            gpu,
        }
    }

    #[test]
    fn picks_least_loaded() {
        let offers = vec![
            Offer {
                node_id: "n1".into(),
                agent_id: "a1".into(),
                level: 3,
                caps: vec![],
                capacity: cap(8, 16384, 1),
                used: cap(7, 15000, 1),
                latency_ms: 0,
            },
            Offer {
                node_id: "n2".into(),
                agent_id: "a2".into(),
                level: 3,
                caps: vec![],
                capacity: cap(8, 16384, 1),
                used: cap(1, 2000, 0),
                latency_ms: 0,
            },
        ];
        let jobs = vec![Job {
            id: "j1".into(),
            demand: demand(1, 1024, 1),
            min_level: 3,
            required_caps: vec![],
            priority: 0,
            deadline_ms: 0,
        }];
        let r = schedule(&jobs, &offers, 0);
        assert!(r.rejects.is_empty());
        assert_eq!(r.assignments[0].node_id, "n2");
    }

    #[test]
    fn rejects_capacity_and_caps() {
        let offers = vec![Offer {
            node_id: "n1".into(),
            agent_id: "a1".into(),
            level: 1,
            caps: vec![],
            capacity: cap(4, 4096, 0),
            used: cap(0, 0, 0),
            latency_ms: 0,
        }];
        let jobs = vec![
            Job {
                id: "need-gpu".into(),
                demand: demand(1, 512, 1),
                min_level: 1,
                required_caps: vec![],
                priority: 0,
                deadline_ms: 0,
            },
            Job {
                id: "need-cap".into(),
                demand: demand(1, 512, 0),
                min_level: 1,
                required_caps: vec!["vision".into()],
                priority: 0,
                deadline_ms: 0,
            },
            Job {
                id: "low-level".into(),
                demand: demand(1, 512, 0),
                min_level: 4,
                required_caps: vec![],
                priority: 0,
                deadline_ms: 0,
            },
        ];
        let r = schedule(&jobs, &offers, 0);
        assert!(r.assignments.is_empty());
        assert_eq!(r.rejects.len(), 3);
        assert!(r.rejects.iter().all(|x| x.code == "no_capacity"));
    }

    #[test]
    fn priority_wins_scarce_gpu() {
        let offers = vec![Offer {
            node_id: "gpu".into(),
            agent_id: "a".into(),
            level: 3,
            caps: vec![],
            capacity: cap(8, 8192, 1),
            used: cap(0, 0, 0),
            latency_ms: 0,
        }];
        let jobs = vec![
            Job {
                id: "low".into(),
                demand: demand(1, 512, 1),
                min_level: 3,
                required_caps: vec![],
                priority: 1,
                deadline_ms: 0,
            },
            Job {
                id: "high".into(),
                demand: demand(1, 512, 1),
                min_level: 3,
                required_caps: vec![],
                priority: 10,
                deadline_ms: 0,
            },
        ];
        let r = schedule(&jobs, &offers, 0);
        assert_eq!(r.assignments.len(), 1);
        assert_eq!(r.assignments[0].job_id, "high");
        assert_eq!(r.rejects[0].job_id, "low");
    }

    #[test]
    fn deadline_and_latency_tiebreak() {
        let now = 1_800_000_000_000_u64;
        let offers = vec![
            Offer {
                node_id: "slow".into(),
                agent_id: "a".into(),
                level: 3,
                caps: vec![],
                capacity: cap(4, 4096, 0),
                used: cap(0, 0, 0),
                latency_ms: 40,
            },
            Offer {
                node_id: "fast".into(),
                agent_id: "b".into(),
                level: 3,
                caps: vec![],
                capacity: cap(4, 4096, 0),
                used: cap(0, 0, 0),
                latency_ms: 10,
            },
        ];
        let jobs = vec![
            Job {
                id: "late".into(),
                demand: demand(1, 256, 0),
                min_level: 3,
                required_caps: vec![],
                priority: 0,
                deadline_ms: now - 60_000,
            },
            Job {
                id: "ok".into(),
                demand: demand(1, 256, 0),
                min_level: 3,
                required_caps: vec![],
                priority: 0,
                deadline_ms: now + 60_000,
            },
        ];
        let r = schedule(&jobs, &offers, now);
        assert_eq!(r.assignments.len(), 1);
        assert_eq!(r.assignments[0].job_id, "ok");
        assert_eq!(r.assignments[0].node_id, "fast");
        assert_eq!(r.rejects[0].code, "job_deadline");
    }
}
