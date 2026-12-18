//! On-disk record of an errand, one directory per errand under `state/errands/<id>`.

use crate::config::Config;
use crate::policy::Policy;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Proposed,
    Approved,
    Running,
    Finishing,
    Done,
    Failed,
    Declined,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingExtension {
    pub host: String,
    pub port: Option<u16>,
    pub binary: String,
    pub evidence: String,
    pub asked_at: String,
    pub question: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExtensionDecision {
    pub host: String,
    pub port: Option<u16>,
    #[serde(default)]
    pub question: String,
    #[serde(default)]
    pub evidence: String,
    pub approved: bool,
    pub decided_by: String,
    pub decided_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Errand {
    pub id: String,
    pub created_at: String,
    pub user_message: String,
    pub policy: Policy,
    pub slip_text: String,
    pub dispatcher_attempts: u32,
    pub status: Status,
    pub approved_by: Option<String>,
    pub approved_at: Option<String>,
    pub sandbox: Option<String>,
    pub started_at: Option<String>,
    pub ended_at: Option<String>,
    pub pending_extension: Option<PendingExtension>,
    pub decisions: Vec<ExtensionDecision>,
    pub supervisor_pid: Option<u32>,
    pub note: Option<String>,
    pub teardown_verified: Option<bool>,
    /// Set by the demo harness: window of the scripted assume-breach test inside the sandbox.
    pub assume_breach_window: Option<(f64, f64)>,
    #[serde(default)]
    pub worker_finished_at: Option<String>,
    #[serde(default)]
    pub worker_exit: Option<i32>,
    /// Chat session that raised the errand. Host questions are asked there. Empty for scripted runs.
    #[serde(default)]
    pub chat_session: Option<String>,
}

pub fn errand_dir(cfg: &Config, id: &str) -> PathBuf {
    cfg.errands_dir().join(id)
}

pub fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 40 && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

impl Errand {
    pub fn load(cfg: &Config, id: &str) -> Result<Errand> {
        anyhow::ensure!(valid_id(id), "bad errand id");
        let p = errand_dir(cfg, id).join("errand.json");
        let t = std::fs::read_to_string(&p).with_context(|| format!("reading {}", p.display()))?;
        serde_json::from_str(&t).with_context(|| format!("parsing {}", p.display()))
    }

    pub fn save(&self, cfg: &Config) -> Result<()> {
        let dir = errand_dir(cfg, &self.id);
        std::fs::create_dir_all(&dir)?;
        let tmp = dir.join(".errand.json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(self)?)?;
        std::fs::rename(&tmp, dir.join("errand.json"))?;
        Ok(())
    }

    pub fn sandbox_name(&self) -> String {
        format!("pslips-{}", self.id)
    }
}

/// Load, change and save an errand while holding an exclusive lock on its directory.
pub fn with_errand<T>(
    cfg: &Config,
    id: &str,
    f: impl FnOnce(&mut Errand) -> Result<T>,
) -> Result<T> {
    anyhow::ensure!(valid_id(id), "bad errand id");
    let dir = errand_dir(cfg, id);
    std::fs::create_dir_all(&dir)?;
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("errand.lock"))?;
    lock.lock()?;
    let mut e = Errand::load(cfg, id)?;
    let r = f(&mut e);
    if r.is_ok() {
        e.save(cfg)?;
    }
    drop(lock);
    r
}

/// Short unique id: time-based plus a counter from the pid, lowercase hex.
pub fn new_id() -> String {
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    format!(
        "e{:x}{:02x}",
        t.as_secs() % 0xffff_ffff,
        t.subsec_millis() % 256
    )
}
