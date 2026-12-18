//! Thin wrapper around the `openshell` CLI. All calls go to one named gateway, with the
//! CLI's config and state directories kept inside the project's state dir so that existing
//! gateway registrations on the machine are never touched.

use crate::config::Config;
use anyhow::{bail, Context, Result};
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};

#[derive(Debug, Clone)]
pub struct OpenShell {
    bin: PathBuf,
    gateway: String,
    xdg_config: PathBuf,
    xdg_state: PathBuf,
}

impl OpenShell {
    pub fn new(cfg: &Config) -> OpenShell {
        OpenShell {
            bin: cfg.gateway.openshell.clone(),
            gateway: cfg.gateway.name.clone(),
            xdg_config: cfg.xdg_config(),
            xdg_state: cfg.xdg_state(),
        }
    }

    pub fn command(&self, timeout_secs: u64) -> Command {
        let mut c = Command::new("timeout");
        c.args(["-s", "KILL", &timeout_secs.to_string()]);
        c.arg(&self.bin);
        c.args(["-g", &self.gateway]);
        c.env("PATH", "/usr/bin:/usr/local/bin:/bin");
        c.env("XDG_CONFIG_HOME", &self.xdg_config);
        c.env("XDG_STATE_HOME", &self.xdg_state);
        c.env("NO_COLOR", "1");
        c
    }

    fn run(&self, args: &[&str], timeout_secs: u64) -> Result<Output> {
        let out = self
            .command(timeout_secs)
            .args(args)
            .output()
            .with_context(|| format!("running openshell {}", args.join(" ")))?;
        Ok(out)
    }

    pub fn status_ok(&self) -> bool {
        self.run(&["status"], 20)
            .map(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).contains("Connected"))
            .unwrap_or(false)
    }

    pub fn list(&self) -> Result<Vec<String>> {
        let o = self.run(&["sandbox", "list", "--names"], 30)?;
        if !o.status.success() {
            bail!(
                "openshell sandbox list failed: {}",
                String::from_utf8_lossy(&o.stderr)
            );
        }
        Ok(String::from_utf8_lossy(&o.stdout)
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect())
    }

    pub fn create(
        &self,
        name: &str,
        image: &str,
        policy_file: &std::path::Path,
        driver_config_json: &str,
    ) -> Result<String> {
        let o = self
            .command(300)
            .args([
                "sandbox", "create", "--name", name, "--from", image, "--policy",
            ])
            .arg(policy_file)
            .args([
                "--driver-config-json",
                driver_config_json,
                "--detach",
                "--",
                "sleep",
                "3600",
            ])
            .output()
            .context("running openshell sandbox create")?;
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        if !o.status.success() {
            bail!("openshell sandbox create failed: {text}");
        }
        Ok(text)
    }

    /// Start a command inside the sandbox and return the child (stdout and stderr piped to the given files).
    pub fn exec_to_files(
        &self,
        name: &str,
        env: &[(&str, &str)],
        argv: &[&str],
        timeout_secs: u64,
        stdout: std::fs::File,
        stderr: std::fs::File,
    ) -> Result<Child> {
        let mut c = self.command(timeout_secs + 30);
        c.args([
            "sandbox",
            "exec",
            "--name",
            name,
            "--no-login-shell",
            "--timeout",
        ]);
        c.arg(timeout_secs.to_string());
        for (k, v) in env {
            c.args(["--env", &format!("{k}={v}")]);
        }
        c.arg("--");
        c.args(argv);
        c.stdin(Stdio::null()).stdout(stdout).stderr(stderr);
        c.spawn().context("spawning openshell sandbox exec")
    }

    pub fn exec_capture(&self, name: &str, argv: &[&str], timeout_secs: u64) -> Result<Output> {
        let mut c = self.command(timeout_secs + 30);
        c.args([
            "sandbox",
            "exec",
            "--name",
            name,
            "--no-login-shell",
            "--timeout",
        ]);
        c.arg(timeout_secs.to_string());
        c.arg("--");
        c.args(argv);
        c.stdin(Stdio::null());
        c.output().context("running openshell sandbox exec")
    }

    pub fn logs(&self, name: &str, lines: u32) -> Result<String> {
        let n = lines.to_string();
        let o = self.run(&["logs", name, "-n", &n, "--source", "all"], 60)?;
        if !o.status.success() {
            bail!(
                "openshell logs failed: {}",
                String::from_utf8_lossy(&o.stderr)
            );
        }
        Ok(String::from_utf8_lossy(&o.stdout).to_string())
    }

    /// Add one read-only endpoint to a running sandbox. Only network rules can change after creation.
    pub fn add_endpoint(
        &self,
        name: &str,
        rule: &str,
        host: &str,
        port: u16,
        binaries: &[&str],
    ) -> Result<String> {
        let spec = format!("{host}:{port}:read-only:rest:enforce");
        let mut c = self.command(120);
        c.args(["policy", "update", name, "--rule-name", rule]);
        for b in binaries {
            c.args(["--binary", b]);
        }
        c.args(["--add-endpoint", &spec, "--wait", "--timeout", "60"]);
        let o = c.output().context("running openshell policy update")?;
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        if !o.status.success() {
            bail!("openshell policy update failed: {text}");
        }
        Ok(text)
    }

    pub fn delete(&self, name: &str) -> Result<String> {
        let o = self.run(&["sandbox", "delete", name], 120)?;
        Ok(format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        ))
    }
}
