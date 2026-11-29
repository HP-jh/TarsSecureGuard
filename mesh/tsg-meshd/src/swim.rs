//! Minimal SWIM-style membership state machine.
//!
//! This is the failure-detector core, not a full SWIM implementation: each
//! member has last-seen time, and a periodic tick promotes Alive -> Suspect ->
//! Dead. Gossip/anti-entropy and incarnation numbers come next; keeping this
//! pure makes the transition rules testable without sockets.

use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Alive,
    Suspect,
    Dead,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Member {
    pub node_id: String,
    pub addr: String,
    pub last_seen_ms: u64,
    pub status: Status,
}

pub struct Membership {
    members: HashMap<String, Member>,
    suspect_after_ms: u64,
    dead_after_ms: u64,
}

impl Membership {
    pub fn new(suspect_after_ms: u64, dead_after_ms: u64) -> Self {
        let dead_after_ms = dead_after_ms.max(suspect_after_ms + 1);
        Self {
            members: HashMap::new(),
            suspect_after_ms,
            dead_after_ms,
        }
    }

    /// Record a successful probe. A dead/suspect member is revived to Alive.
    pub fn observe(&mut self, node_id: &str, addr: &str, now_ms: u64) {
        if node_id.is_empty() {
            return;
        }
        self.members
            .entry(node_id.to_string())
            .and_modify(|m| {
                m.addr = addr.to_string();
                m.last_seen_ms = now_ms;
                m.status = Status::Alive;
            })
            .or_insert_with(|| Member {
                node_id: node_id.to_string(),
                addr: addr.to_string(),
                last_seen_ms: now_ms,
                status: Status::Alive,
            });
    }

    /// Advance status based on elapsed time since last successful probe.
    pub fn tick(&mut self, now_ms: u64) {
        for m in self.members.values_mut() {
            let elapsed = now_ms.saturating_sub(m.last_seen_ms);
            if elapsed >= self.dead_after_ms {
                m.status = Status::Dead;
            } else if elapsed >= self.suspect_after_ms {
                m.status = Status::Suspect;
            }
        }
    }

    pub fn snapshot(&self) -> Vec<Member> {
        let mut out: Vec<Member> = self.members.values().cloned().collect();
        out.sort_by(|a, b| a.node_id.cmp(&b.node_id));
        out
    }

    /// Targets worth probing: alive and suspect members (dead ones stop).
    pub fn probe_targets(&self) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = self
            .members
            .values()
            .filter(|m| m.status != Status::Dead)
            .map(|m| (m.node_id.clone(), m.addr.clone()))
            .collect();
        out.sort();
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alive_to_suspect_to_dead_and_revive() {
        let mut m = Membership::new(10, 30);
        m.observe("n1", "127.0.0.1:1", 1000);
        assert_eq!(m.snapshot()[0].status, Status::Alive);

        m.tick(1012);
        assert_eq!(m.snapshot()[0].status, Status::Suspect);

        m.tick(1040);
        assert_eq!(m.snapshot()[0].status, Status::Dead);

        m.observe("n1", "127.0.0.1:2", 1050);
        let after = &m.snapshot()[0];
        assert_eq!(after.status, Status::Alive);
        assert_eq!(after.addr, "127.0.0.1:2");
    }

    #[test]
    fn dead_members_are_not_probe_targets() {
        let mut m = Membership::new(5, 10);
        m.observe("n1", "a", 0);
        m.observe("n2", "b", 0);
        m.tick(20);
        assert!(m.probe_targets().is_empty());

        m.observe("n2", "b", 30);
        let targets = m.probe_targets();
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].0, "n2");
    }

    #[test]
    fn empty_node_id_is_ignored() {
        let mut m = Membership::new(1, 2);
        m.observe("", "a", 1);
        assert!(m.snapshot().is_empty());
    }
}
