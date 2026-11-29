//! Wire types shared by the Go control plane and the Rust data plane.
//!
//! Keep this file JSON-only: no transport assumptions. The Go implementation
//! lives in `internal/mesh/scheduler.go`; both must agree on camelCase fields
//! and stable reject codes.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct Capacity {
    pub cpu: u32,
    #[serde(rename = "memoryMB")]
    pub memory_mb: u32,
    pub gpu: u32,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct Demand {
    pub cpu: u32,
    #[serde(rename = "memoryMB")]
    pub memory_mb: u32,
    pub gpu: u32,
}

impl Demand {
    pub fn is_zero(&self) -> bool {
        self.cpu == 0 && self.memory_mb == 0 && self.gpu == 0
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Offer {
    pub node_id: String,
    pub agent_id: String,
    pub level: u8,
    #[serde(default)]
    pub caps: Vec<String>,
    pub capacity: Capacity,
    pub used: Capacity,
    #[serde(default)]
    pub latency_ms: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Job {
    pub id: String,
    pub demand: Demand,
    pub min_level: u8,
    #[serde(default)]
    pub required_caps: Vec<String>,
    #[serde(default)]
    pub priority: i32,
    /// Unix milliseconds. 0 means no deadline.
    #[serde(default)]
    pub deadline_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Assignment {
    pub job_id: String,
    pub node_id: String,
    pub agent_id: String,
    pub share: f64,
    pub dominant: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Reject {
    pub job_id: String,
    pub code: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ScheduleResult {
    pub assignments: Vec<Assignment>,
    pub rejects: Vec<Reject>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScheduleRequest {
    /// Unix milliseconds used for deadline checks. 0 means "do not check".
    #[serde(default)]
    pub now_ms: u64,
    pub jobs: Vec<Job>,
    pub offers: Vec<Offer>,
}
