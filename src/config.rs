//! Runtime configuration, read from a TOML file (default `pslips.toml` or `$PSLIPS_CONFIG`).

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Config {
    pub paths: Paths,
    pub gateway: Gateway,
    pub llmman: Llmman,
    pub worker: Worker,
    pub mocks: Mocks,
    pub openclaw: OpenClaw,
    #[serde(default)]
    pub retailers: Vec<KnownHost>,
    #[serde(default)]
    pub carriers: Vec<KnownHost>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Paths {
    /// Everything the stack writes at runtime (logs, pids, errand records).
    pub state_dir: PathBuf,
    /// The only place a mail folder may be chosen from.
    pub mail_root: PathBuf,
    /// The only place an output folder may be chosen from.
    pub out_root: PathBuf,
    /// Repository checkout (for the Dockerfile, plugin and fixtures).
    pub repo_dir: PathBuf,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Gateway {
    /// Registration name, also used with `openshell -g`.
    pub name: String,
    /// Bind address of the gateway. Must be reachable from the docker bridge (docker0 only).
    pub bind: String,
    pub openshell: PathBuf,
    pub openshell_gateway: PathBuf,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Llmman {
    pub binary: PathBuf,
    /// Address llmman binds on the host (docker0 only).
    pub bind: String,
    /// Name the sandbox uses for the host (OpenShell maps it to the bridge address).
    pub sandbox_host: String,
    pub port: u16,
    /// Model id as llmman lists it.
    pub model: String,
    pub runtime: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Worker {
    pub image: String,
    /// Seconds before the worker is stopped.
    pub timeout_secs: u64,
    /// Model the worker uses. Defaults to `llmman.model`, which the chat and dispatcher agents use.
    #[serde(default)]
    pub model: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Mocks {
    pub bind: String,
    pub shop_port: u16,
    pub carrier_port: u16,
    pub collector_port: u16,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct OpenClaw {
    pub prefix: PathBuf,
    pub state_dir: PathBuf,
    pub home_dir: PathBuf,
    pub port: u16,
    pub node: PathBuf,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct KnownHost {
    pub name: String,
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
}

fn default_port() -> u16 {
    443
}

/// What the operator's own configuration says about a host and port. It never comes from a model,
/// from mail or from the worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostLabel {
    Known {
        name: String,
        kind: &'static str,
    },
    /// The local model server of this setup.
    LocalModel,
    Unknown,
}

impl HostLabel {
    pub fn words(&self) -> String {
        match self {
            HostLabel::Known { name, kind } => format!("known to this setup as {name}, {kind}"),
            HostLabel::LocalModel => "the local model server (llmman) of this setup".to_string(),
            HostLabel::Unknown => "not known to this setup".to_string(),
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Config> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))
    }

    pub fn default_path() -> PathBuf {
        match std::env::var_os("PSLIPS_CONFIG") {
            Some(p) => PathBuf::from(p),
            None => PathBuf::from("pslips.toml"),
        }
    }

    pub fn errands_dir(&self) -> PathBuf {
        self.paths.state_dir.join("errands")
    }
    pub fn logs_dir(&self) -> PathBuf {
        self.paths.state_dir.join("logs")
    }
    pub fn run_dir(&self) -> PathBuf {
        self.paths.state_dir.join("run")
    }
    pub fn llmman_key_file(&self) -> PathBuf {
        self.paths.state_dir.join("llmman").join("api.key")
    }
    pub fn gateway_dir(&self) -> PathBuf {
        self.paths.state_dir.join("gateway")
    }
    pub fn xdg_config(&self) -> PathBuf {
        self.paths.state_dir.join("xdg-config")
    }
    pub fn xdg_state(&self) -> PathBuf {
        self.paths.state_dir.join("xdg-state")
    }
    pub fn llmman_key(&self) -> Result<String> {
        Ok(std::fs::read_to_string(self.llmman_key_file())
            .context("reading llmman key file (run `pslips stack up` first)")?
            .trim()
            .to_string())
    }
    pub fn gateway_endpoint(&self) -> String {
        format!("https://{}", self.gateway.bind)
    }
    pub fn find_retailer(&self, host: &str) -> Option<&KnownHost> {
        self.retailers
            .iter()
            .find(|h| h.host.eq_ignore_ascii_case(host))
    }
    pub fn find_carrier(&self, host: &str) -> Option<&KnownHost> {
        self.carriers
            .iter()
            .find(|h| h.host.eq_ignore_ascii_case(host))
    }

    /// Label for a host and port, looked up only in the operator's lists of retailers and carriers.
    /// A missing port means 443. The match is on the exact host name and port.
    pub fn host_label(&self, host: &str, port: Option<u16>) -> HostLabel {
        let port = port.unwrap_or(443);
        if self.llmman.sandbox_host.eq_ignore_ascii_case(host) && self.llmman.port == port {
            return HostLabel::LocalModel;
        }
        let hit = |list: &[KnownHost]| {
            list.iter()
                .find(|h| h.host.eq_ignore_ascii_case(host) && h.port == port)
                .map(|h| h.name.clone())
        };
        if let Some(name) = hit(&self.retailers) {
            return HostLabel::Known {
                name,
                kind: "a retailer",
            };
        }
        if let Some(name) = hit(&self.carriers) {
            return HostLabel::Known {
                name,
                kind: "a carrier",
            };
        }
        HostLabel::Unknown
    }

    /// A configuration for tests and examples. Paths live under `base`.
    pub fn for_tests(base: &Path) -> Config {
        Config {
            paths: Paths {
                state_dir: base.join("state"),
                mail_root: base.join("mail"),
                out_root: base.join("out"),
                repo_dir: base.join("repo"),
            },
            gateway: Gateway {
                name: "pslips".into(),
                bind: "172.17.0.1:17690".into(),
                openshell: "/usr/bin/openshell".into(),
                openshell_gateway: "/usr/bin/openshell-gateway".into(),
            },
            llmman: Llmman {
                binary: "/usr/bin/llmman".into(),
                bind: "172.17.0.1:17436".into(),
                sandbox_host: "host.openshell.internal".into(),
                port: 17436,
                model: "docker.io/ai/qwen3.8:27b".into(),
                runtime: "bin".into(),
            },
            worker: Worker {
                image: "pslips-worker:dev".into(),
                timeout_secs: 900,
                model: None,
            },
            mocks: Mocks {
                bind: "172.17.0.1".into(),
                shop_port: 8101,
                carrier_port: 8102,
                collector_port: 8199,
            },
            openclaw: OpenClaw {
                prefix: base.join("npm"),
                state_dir: base.join("state/openclaw"),
                home_dir: base.join("oc-home"),
                port: 18790,
                node: "/usr/bin/node".into(),
            },
            retailers: vec![KnownHost {
                name: "Fjord & Pine".into(),
                host: "shop.example.test".into(),
                port: 443,
            }],
            carriers: vec![KnownHost {
                name: "NorthStar Parcel".into(),
                host: "track.example.test".into(),
                port: 443,
            }],
        }
    }
}
