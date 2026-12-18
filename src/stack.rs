//! Bring the local stack up and down: OpenShell gateway (docker driver), llmman, the mock
//! services and the project's OpenClaw instance. Each service is a detached process with a pid
//! file under `state/run`. Nothing here touches the machine's own services or registrations.

use crate::config::Config;
use crate::mock;
use crate::openshell::OpenShell;
use anyhow::{bail, Context, Result};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub struct Service {
    pub name: &'static str,
    /// A word that must appear in /proc/<pid>/cmdline before we signal the process.
    pub marker: &'static str,
}

pub const SERVICES: [Service; 6] = [
    Service {
        name: "gateway",
        marker: "openshell-gateway",
    },
    Service {
        name: "llmman",
        marker: "llmman",
    },
    Service {
        name: "shop",
        marker: "pslips",
    },
    Service {
        name: "carrier",
        marker: "pslips",
    },
    Service {
        name: "collector",
        marker: "pslips",
    },
    Service {
        name: "openclaw",
        marker: "openclaw",
    },
];

fn pid_file(cfg: &Config, name: &str) -> PathBuf {
    cfg.run_dir().join(format!("{name}.pid"))
}

fn read_pid(cfg: &Config, name: &str) -> Option<u32> {
    fs::read_to_string(pid_file(cfg, name))
        .ok()?
        .trim()
        .parse()
        .ok()
}

fn cmdline(pid: u32) -> Option<String> {
    let b = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    Some(String::from_utf8_lossy(&b).replace('\0', " "))
}

pub fn is_running(cfg: &Config, svc: &Service) -> bool {
    match read_pid(cfg, svc.name) {
        Some(pid) => cmdline(pid).is_some_and(|c| c.contains(svc.marker)),
        None => false,
    }
}

fn spawn_detached(cfg: &Config, name: &str, cmd: Command) -> Result<u32> {
    fs::create_dir_all(cfg.run_dir())?;
    fs::create_dir_all(cfg.logs_dir())?;
    let log = fs::File::create(cfg.logs_dir().join(format!("{name}.log")))?;
    let log2 = log.try_clone()?;
    let mut sc = Command::new("setsid");
    sc.arg(cmd.get_program());
    sc.args(cmd.get_args());
    for (k, v) in cmd.get_envs() {
        match v {
            Some(v) => {
                sc.env(k, v);
            }
            None => {
                sc.env_remove(k);
            }
        }
    }
    if let Some(d) = cmd.get_current_dir() {
        sc.current_dir(d);
    }
    sc.stdin(Stdio::null()).stdout(log).stderr(log2);
    let child = sc.spawn().with_context(|| format!("starting {name}"))?;
    let pid = child.id();
    fs::write(pid_file(cfg, name), pid.to_string())?;
    Ok(pid)
}

fn stop_service(cfg: &Config, svc: &Service) -> Result<bool> {
    let Some(pid) = read_pid(cfg, svc.name) else {
        return Ok(false);
    };
    let Some(cl) = cmdline(pid) else {
        let _ = fs::remove_file(pid_file(cfg, svc.name));
        return Ok(false);
    };
    if !cl.contains(svc.marker) {
        // The pid was reused by something else. Leave it alone.
        let _ = fs::remove_file(pid_file(cfg, svc.name));
        return Ok(false);
    }
    let _ = Command::new("kill").arg(pid.to_string()).status();
    for _ in 0..50 {
        if cmdline(pid).is_none() {
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    if cmdline(pid).is_some_and(|c| c.contains(svc.marker)) {
        let _ = Command::new("kill").args(["-9", &pid.to_string()]).status();
    }
    let _ = fs::remove_file(pid_file(cfg, svc.name));
    Ok(true)
}

fn gateway_env(cfg: &Config) -> Vec<(String, String)> {
    let gw = cfg.gateway_dir();
    vec![
        ("PATH".into(), "/usr/bin:/usr/local/bin:/bin".into()),
        (
            "XDG_CONFIG_HOME".into(),
            cfg.xdg_config().display().to_string(),
        ),
        (
            "XDG_STATE_HOME".into(),
            cfg.xdg_state().display().to_string(),
        ),
        (
            "OPENSHELL_GATEWAY_CONFIG".into(),
            gw.join("gateway.toml").display().to_string(),
        ),
        (
            "OPENSHELL_DB_URL".into(),
            format!("sqlite:{}", gw.join("db/openshell.db").display()),
        ),
        ("OPENSHELL_GATEWAY_NAME".into(), cfg.gateway.name.clone()),
        (
            "OPENSHELL_LOCAL_TLS_DIR".into(),
            gw.join("tls").display().to_string(),
        ),
    ]
}

pub fn gateway_toml(cfg: &Config) -> String {
    let tls = cfg.gateway_dir().join("tls");
    format!(
        r#"[openshell]
version = 2

[openshell.gateway]
compute_driver = "docker"
bind_address = "{bind}"
guest_tls_ca = "{tls}/ca.crt"

[openshell.gateway.tls]
cert_path = "{tls}/server/tls.crt"
key_path = "{tls}/server/tls.key"
client_ca_path = "{tls}/ca.crt"

[openshell.drivers.docker]
# Bridge mode: host.openshell.internal then maps to the docker bridge address, not to loopback
# (OpenShell never authorises loopback destinations).
supervisor_network_mode = "bridge"
sandbox_label = "pslips"
# Needed for the two bind mounts (mail read-only, output read-write) given per errand.
allow_driver_config = true
enable_bind_mounts = true

[openshell.drivers.docker.resource_admission]
enabled = false
"#,
        bind = cfg.gateway.bind,
        tls = tls.display()
    )
}

/// Create state directories, TLS material, gateway config and the llmman key. Safe to repeat.
pub fn init(cfg: &Config) -> Result<()> {
    for d in [
        cfg.run_dir(),
        cfg.logs_dir(),
        cfg.errands_dir(),
        cfg.xdg_config(),
        cfg.xdg_state(),
        cfg.gateway_dir().join("db"),
        cfg.paths.out_root.clone(),
        cfg.paths.state_dir.join("mocks"),
    ] {
        fs::create_dir_all(&d).with_context(|| format!("creating {}", d.display()))?;
    }
    let tls = cfg.gateway_dir().join("tls");
    if !tls.join("ca.crt").exists() {
        fs::create_dir_all(&tls)?;
        let host = cfg
            .gateway
            .bind
            .split(':')
            .next()
            .unwrap_or("172.17.0.1")
            .to_string();
        // Run with the CLI's config dir inside the state dir: this command also writes client
        // certificates into `<config dir>/openshell/gateways/openshell/mtls`.
        let st = Command::new("timeout")
            .args(["-s", "KILL", "60"])
            .arg(&cfg.gateway.openshell_gateway)
            .args(["generate-certs", "--output-dir"])
            .arg(&tls)
            .args([
                "--server-san",
                "host.openshell.internal",
                "--server-san",
                "host.docker.internal",
                "--server-san",
                &host,
            ])
            .env("PATH", "/usr/bin:/usr/local/bin:/bin")
            .env("XDG_CONFIG_HOME", cfg.xdg_config())
            .env("XDG_STATE_HOME", cfg.xdg_state())
            .env("OPENSHELL_GATEWAY_NAME", &cfg.gateway.name)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        if !st.success() {
            bail!("openshell-gateway generate-certs failed");
        }
    }
    fs::write(cfg.gateway_dir().join("gateway.toml"), gateway_toml(cfg))?;
    // Register the gateway in the project's own CLI config dir.
    let reg = cfg
        .xdg_config()
        .join("openshell/gateways")
        .join(&cfg.gateway.name);
    fs::create_dir_all(reg.join("mtls"))?;
    for (src, dst) in [
        ("ca.crt", "ca.crt"),
        ("client/tls.crt", "tls.crt"),
        ("client/tls.key", "tls.key"),
    ] {
        fs::copy(tls.join(src), reg.join("mtls").join(dst))?;
    }
    fs::write(
        reg.join("metadata.json"),
        serde_json::json!({
            "name": cfg.gateway.name,
            "gateway_endpoint": cfg.gateway_endpoint(),
            "is_remote": false,
            "gateway_port": 0,
            "auth_mode": "mtls"
        })
        .to_string(),
    )?;
    // Demo mailbox: copied fresh so every run starts from the same fixtures.
    let fixtures = cfg.paths.repo_dir.join("demo/mailbox");
    if fixtures.is_dir() {
        let inbox = cfg.paths.mail_root.join("inbox");
        fs::create_dir_all(&inbox)?;
        for ent in fs::read_dir(&fixtures)? {
            let ent = ent?;
            if ent.path().extension().is_some_and(|x| x == "eml") {
                fs::copy(ent.path(), inbox.join(ent.file_name()))?;
            }
        }
    }
    let kf = cfg.llmman_key_file();
    if !kf.exists() {
        fs::create_dir_all(kf.parent().unwrap())?;
        let mut b = [0u8; 16];
        fs::File::open("/dev/urandom")?.read_exact_compat(&mut b)?;
        let key: String = b.iter().map(|x| format!("{x:02x}")).collect();
        fs::write(&kf, format!("pslips-local-{key}"))?;
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&kf, fs::Permissions::from_mode(0o600))?;
    }
    write_openclaw_config(cfg)?;
    Ok(())
}

trait ReadExactCompat {
    fn read_exact_compat(&mut self, buf: &mut [u8]) -> std::io::Result<()>;
}
impl ReadExactCompat for fs::File {
    fn read_exact_compat(&mut self, buf: &mut [u8]) -> std::io::Result<()> {
        use std::io::Read;
        self.read_exact(buf)
    }
}

fn wait_for(what: &str, secs: u64, mut f: impl FnMut() -> bool) -> Result<()> {
    let t0 = Instant::now();
    while t0.elapsed() < Duration::from_secs(secs) {
        if f() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    bail!("timed out waiting for {what}")
}

fn ensure_image(cfg: &Config) -> Result<()> {
    let ok = Command::new("docker")
        .args(["image", "inspect", &cfg.worker.image])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?
        .success();
    if ok {
        return Ok(());
    }
    let ctx = cfg.paths.repo_dir.join("docker/worker");
    println!(
        "building worker image {} (first run only)",
        cfg.worker.image
    );
    let st = Command::new("docker")
        .args([
            "build",
            "--label",
            "pslips=1",
            "-t",
            &cfg.worker.image,
            "-f",
        ])
        .arg(ctx.join("Dockerfile"))
        .arg(&ctx)
        .status()?;
    if !st.success() {
        bail!("docker build of the worker image failed");
    }
    Ok(())
}

pub fn up(cfg: &Config, with_openclaw: bool) -> Result<()> {
    init(cfg)?;
    ensure_image(cfg)?;

    let gw = &SERVICES[0];
    if !is_running(cfg, gw) {
        let mut c = Command::new(&cfg.gateway.openshell_gateway);
        c.env_clear();
        for (k, v) in gateway_env(cfg) {
            c.env(k, v);
        }
        spawn_detached(cfg, "gateway", c)?;
    }
    let os = OpenShell::new(cfg);
    wait_for("the OpenShell gateway", 90, || os.status_ok())?;
    println!(
        "gateway {} up at {}",
        cfg.gateway.name,
        cfg.gateway_endpoint()
    );

    let lm = &SERVICES[1];
    if !is_running(cfg, lm) {
        let mut c = Command::new(&cfg.llmman.binary);
        c.arg("serve");
        c.env("PATH", "/usr/bin:/usr/local/bin:/bin");
        let home = std::env::var("HOME").unwrap_or_default();
        // `llmman log` reads its history from the daemon's HOME; remember it for the receipt builder.
        fs::write(cfg.run_dir().join("llmman.home"), &home)?;
        c.env("HOME", home);
        c.env("LLMMAN_RUNTIME", &cfg.llmman.runtime);
        c.env("LLMMAN_HOST", &cfg.llmman.bind);
        c.env("LLMMAN_API_KEYS", cfg.llmman_key()?);
        c.env("LLMMAN_KEEP_ALIVE", "4h");
        c.env("LLMMAN_CONTEXT_LENGTH", "32768");
        c.env("LLMMAN_NUM_PARALLEL", "2");
        spawn_detached(cfg, "llmman", c)?;
    }
    wait_for("llmman", 60, || {
        mock::http_request(&cfg.llmman.bind, "GET", "/api/version", "")
            .map(|r| r.0 == 200 || r.0 == 401)
            .unwrap_or(false)
    })?;
    println!(
        "llmman up at http://{} (model {}, runtime {})",
        cfg.llmman.bind, cfg.llmman.model, cfg.llmman.runtime
    );

    let exe = std::env::current_exe()?;
    for (svc, kind, port) in [
        (&SERVICES[2], "shop", cfg.mocks.shop_port),
        (&SERVICES[3], "carrier", cfg.mocks.carrier_port),
        (&SERVICES[4], "collector", cfg.mocks.collector_port),
    ] {
        if !is_running(cfg, svc) {
            let mut c = Command::new(&exe);
            c.arg("--config")
                .arg(std::env::var_os("PSLIPS_CONFIG").unwrap_or_default());
            c.args(["mock", kind]);
            spawn_detached(cfg, kind, c)?;
        }
        let addr = format!("{}:{}", cfg.mocks.bind, port);
        wait_for(kind, 20, || {
            mock::http_request(&addr, "GET", "/", "").is_ok()
        })?;
        println!("mock {kind} up at http://{addr}");
    }

    if with_openclaw {
        crate::stack::openclaw_up(cfg)?;
    }
    Ok(())
}

fn llmman_provider(cfg: &Config, host_side: bool) -> Result<serde_json::Value> {
    let base = if host_side {
        format!("http://{}/v1", cfg.llmman.bind)
    } else {
        format!("http://{}:{}/v1", cfg.llmman.sandbox_host, cfg.llmman.port)
    };
    Ok(
        serde_json::json!({ "mode": "merge", "providers": { "llmman": {
        "baseUrl": base,
        "apiKey": cfg.llmman_key()?,
        "api": "openai-completions",
        "models": [ {
            "id": cfg.llmman.model, "name": "local model", "reasoning": false, "input": ["text"],
            "contextWindow": 32768, "maxTokens": 2048,
            "cost": { "input": 0, "output": 0, "cacheRead": 0, "cacheWrite": 0 }
        } ]
    } } }),
    )
}

/// Write the project OpenClaw instance's own config: the chat agent (with the Permission Slips plugin
/// and skill) and the tool-less dispatcher agent. Both use the local llmman model.
pub fn write_openclaw_config(cfg: &Config) -> Result<()> {
    let dir = &cfg.openclaw.state_dir;
    fs::create_dir_all(dir)?;
    let ws_main = dir.join("workspace-main");
    let ws_disp = dir.join("workspace-dispatcher");
    for d in [&ws_main, &ws_disp, &cfg.openclaw.home_dir] {
        fs::create_dir_all(d)?;
    }
    let skill_dir = ws_main.join("skills/pslips");
    fs::create_dir_all(&skill_dir)?;
    fs::copy(
        cfg.paths
            .repo_dir
            .join("openclaw-plugin/skills/pslips/SKILL.md"),
        skill_dir.join("SKILL.md"),
    )?;
    fs::write(
        ws_main.join("AGENTS.md"),
        "You are the chat front desk for Permission Slips. You only help with two errands: starting a return for an order and tracking a package. Use the pslips skill and tools.\n\
\n\
Rules for what you write:\n\
- Use plain, short English. Do not use em dashes or en dashes.\n\
- Report only what the tool results say. Do not add claims of your own.\n\
- Never say that something was approved or allowed automatically. Say who decided, in the words of the tool result, for example \"approved by the user in chat\" or \"declined by the user in chat\".\n\
- Do not rewrite slips or receipts. If a tool result says the system already posted the receipt in the chat, do not repeat it.\n",
    )?;
    let model_ref = format!("llmman/{}", cfg.llmman.model);
    let deny: Vec<&str> = vec![
        "gateway",
        "group:runtime",
        "group:fs",
        "group:web",
        "group:sessions",
        "group:ui",
        "group:automation",
        "group:messaging",
        "group:nodes",
        "group:agents",
        "group:media",
        "group:memory",
        "group:openclaw",
        "session_status",
    ];
    // Dispatcher: no tools at all. It sees the user's message and the fixed form, nothing else.
    let dispatcher = serde_json::json!({
        "models": llmman_provider(cfg, true)?,
        "agents": { "defaults": { "model": { "primary": model_ref }, "workspace": ws_disp } },
        "tools": { "profile": "minimal", "deny": deny.iter().chain(["group:plugins"].iter()).collect::<Vec<_>>() }
    });
    fs::write(
        dir.join("dispatcher.json"),
        serde_json::to_vec_pretty(&dispatcher)?,
    )?;

    let main_cfg = serde_json::json!({
        "gateway": { "mode": "local", "port": cfg.openclaw.port, "bind": "loopback", "auth": { "mode": "none" } },
        "models": llmman_provider(cfg, true)?,
        "agents": {
            "defaults": { "model": { "primary": model_ref }, "workspace": ws_main, "thinkingDefault": "off" },
            "entries": { "main": {
                "name": "Permission Slips",
                "workspace": ws_main,
                "tools": { "profile": "minimal", "deny": deny, "alsoAllow": ["pslips_errand", "pslips_status", "pslips_extend"] }
            } }
        },
        "plugins": {
            "load": { "paths": [ cfg.paths.repo_dir.join("openclaw-plugin") ] },
            "entries": { "pslips": { "enabled": true, "hooks": { "timeouts": { "before_tool_call": 290000 } } } }
        }
    });
    fs::write(
        dir.join("openclaw.json"),
        serde_json::to_vec_pretty(&main_cfg)?,
    )?;
    Ok(())
}

pub fn openclaw_up(cfg: &Config) -> Result<()> {
    write_openclaw_config(cfg)?;
    let svc = &SERVICES[5];
    if is_running(cfg, svc) {
        return Ok(());
    }
    let mut c = Command::new(&cfg.openclaw.node);
    c.arg(
        cfg.openclaw
            .prefix
            .join("node_modules/openclaw/openclaw.mjs"),
    );
    c.args([
        "gateway",
        "run",
        "--port",
        &cfg.openclaw.port.to_string(),
        "--bind",
        "loopback",
    ]);
    c.env("PATH", "/usr/bin:/usr/local/bin:/bin");
    c.env("HOME", &cfg.openclaw.home_dir);
    c.env("OPENCLAW_STATE_DIR", &cfg.openclaw.state_dir);
    c.env(
        "OPENCLAW_CONFIG_PATH",
        cfg.openclaw.state_dir.join("openclaw.json"),
    );
    c.env(
        "PSLIPS_CONFIG",
        std::env::var_os("PSLIPS_CONFIG").unwrap_or_default(),
    );
    c.env("PSLIPS_BIN", std::env::current_exe()?);
    spawn_detached(cfg, "openclaw", c)?;
    let addr = format!("127.0.0.1:{}", cfg.openclaw.port);
    wait_for("the OpenClaw gateway", 120, || {
        mock::http_request(&addr, "GET", "/", "")
            .map(|r| r.0 > 0)
            .unwrap_or(false)
    })?;
    println!("openclaw gateway up at http://{addr}");
    Ok(())
}

fn docker_ids(filter: &str) -> Vec<String> {
    Command::new("docker")
        .args(["ps", "-aq", "--filter", filter])
        .output()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .split_whitespace()
                .map(String::from)
                .collect()
        })
        .unwrap_or_default()
}

pub fn down(cfg: &Config) -> Result<()> {
    let os = OpenShell::new(cfg);
    // Remove any errand sandboxes still around while the gateway can answer.
    if let Ok(list) = os.list() {
        for n in list.iter().filter(|n| n.starts_with("pslips-")) {
            let _ = os.delete(n);
            println!("deleted sandbox {n}");
        }
    }
    for svc in SERVICES.iter().rev() {
        if stop_service(cfg, svc)? {
            println!("stopped {}", svc.name);
        }
    }
    // Plain containers from the no-slip run carry the pslips- prefix.
    for id in docker_ids("name=pslips-run") {
        let _ = Command::new("docker").args(["rm", "-f", &id]).status();
        println!("removed container {id}");
    }
    // Containers the gateway made for our sandboxes (label set in the gateway config).
    for id in docker_ids("label=openshell.ai/sandbox-namespace=pslips") {
        let _ = Command::new("docker").args(["rm", "-f", &id]).status();
        println!("removed leftover sandbox container {id}");
    }
    Ok(())
}

pub fn status(cfg: &Config) -> Result<()> {
    for svc in &SERVICES {
        println!(
            "{:10} {}",
            svc.name,
            if is_running(cfg, svc) {
                "running"
            } else {
                "stopped"
            }
        );
    }
    let os = OpenShell::new(cfg);
    println!("gateway reachable: {}", os.status_ok());
    if let Ok(l) = os.list() {
        println!(
            "sandboxes: {}",
            if l.is_empty() {
                "none".to_string()
            } else {
                l.join(", ")
            }
        );
    }
    Ok(())
}

pub fn data_dir(cfg: &Config) -> PathBuf {
    cfg.paths.state_dir.join("mocks")
}

pub fn path_exists(p: &Path) -> bool {
    p.exists()
}
