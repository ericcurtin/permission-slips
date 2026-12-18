//! llmman's own per-request log, used as a second record that inference stayed local.

use crate::config::Config;
use crate::timeutil;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LlmmanEntry {
    pub id: String,
    pub model: String,
    pub client: String,
    pub route: String,
    pub date: String,
    pub epoch: f64,
    #[serde(default)]
    pub text: String,
}

/// Parse the text printed by `llmman log --no-pager`.
pub fn parse_log(text: &str) -> Vec<LlmmanEntry> {
    let mut out = vec![];
    let mut cur: Option<LlmmanEntry> = None;
    for line in text.lines() {
        if let Some(id) = line.strip_prefix("prompt ") {
            if let Some(e) = cur.take() {
                out.push(e);
            }
            cur = Some(LlmmanEntry {
                id: id.trim().to_string(),
                model: String::new(),
                client: String::new(),
                route: String::new(),
                date: String::new(),
                epoch: 0.0,
                text: String::new(),
            });
        } else if let Some(e) = cur.as_mut() {
            if let Some(v) = line.strip_prefix("    ") {
                if e.text.len() < 2000 {
                    e.text.push_str(v);
                    e.text.push('\n');
                }
            } else if let Some(v) = line.strip_prefix("Model:") {
                e.model = v.trim().to_string();
            } else if let Some(v) = line.strip_prefix("Client:") {
                e.client = v.trim().to_string();
            } else if let Some(v) = line.strip_prefix("Route:") {
                e.route = v.trim().to_string();
            } else if let Some(v) = line.strip_prefix("Date:") {
                e.date = v.trim().to_string();
                e.epoch = timeutil::parse_llmman_date(v.trim()).unwrap_or(0.0);
            }
        }
    }
    if let Some(e) = cur.take() {
        out.push(e);
    }
    out
}

/// Entries between two epoch times (inclusive, one second of slack either side).
pub fn window(entries: &[LlmmanEntry], from: f64, to: f64) -> Vec<LlmmanEntry> {
    entries
        .iter()
        .filter(|e| e.epoch >= from - 1.0 && e.epoch <= to + 1.0)
        .cloned()
        .collect()
}

pub fn fetch_log(cfg: &Config, since_epoch: f64) -> Result<(String, Vec<LlmmanEntry>)> {
    let key = cfg.llmman_key()?;
    let since = timeutil::epoch_to_rfc3339((since_epoch - 5.0).max(0.0));
    let home = std::fs::read_to_string(cfg.run_dir().join("llmman.home")).unwrap_or_default();
    let out = Command::new("timeout")
        .args(["-s", "KILL", "30"])
        .arg(&cfg.llmman.binary)
        .args(["log", "--no-pager", "--reverse", "--since", &since])
        .env("LLMMAN_HOST", &cfg.llmman.bind)
        .env("LLMMAN_API_KEYS", key)
        .env("LLMMAN_NO_AUTOSTART", "1")
        .env("HOME", home.trim())
        .output()
        .context("running llmman log")?;
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let entries = parse_log(&text);
    Ok((text, entries))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_real_sample() {
        let t = include_str!("../tests/data/llmman-log-sample.txt");
        let e = parse_log(t);
        assert_eq!(e.len(), 3);
        assert_eq!(e[0].model, "docker.io/ai/qwen3.8:27b");
        assert_eq!(e[0].route, "/v1/chat/completions");
        assert_eq!(e[0].client, "curl/8.21.0");
        assert!(e[0].text.contains("List the files"));
        let w = window(&e, e[0].epoch - 10.0, e[0].epoch + 10.0);
        assert_eq!(w.len(), 2);
    }
}
