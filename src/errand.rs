//! Errand lifecycle: approve, create the sandbox, run the worker, watch OpenShell's record,
//! ask about extra hosts, build the receipt, delete the sandbox and check it is gone.

use crate::config::Config;
use crate::llmman;
use crate::openshell::OpenShell;
use crate::policy::{Extension, Policy, NET_BINARIES};
use crate::receipt::{self, FileRow, Inputs};
use crate::slip;
use crate::store::{self, with_errand, Errand, ExtensionDecision, PendingExtension, Status};
use crate::timeutil;
use anyhow::{bail, Context, Result};
use serde_json::json;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

/// Who decided, as recorded for answers given on a chat approval card.
pub const CHAT_APPROVER: &str = "the user (OpenClaw chat approval)";

pub fn base_url(p: &Policy) -> String {
    let scheme = if p.port == 443 { "https" } else { "http" };
    if p.port == 443 || p.port == 80 {
        format!("{scheme}://{}", p.host)
    } else {
        format!("{scheme}://{}:{}", p.host, p.port)
    }
}

/// The label download the task gives the worker: a loop that starts a new curl process for every
/// attempt and exits non-zero when the last attempt failed. One curl with `--retry` keeps the address it resolved for 60 seconds, and OpenShell
/// refuses an address that was mapped under an older policy, so a retry inside one process stays
/// denied for up to a minute after the user allows the host.
pub fn label_command(url: &str, tries: u32, delay_secs: u32) -> String {
    format!(
        "u='{url}'; i=0; while [ $i -lt {tries} ]; do curl -sS -f --connect-timeout 10 \"$u\" && break; i=$((i+1)); sleep {delay_secs}; done; [ $i -lt {tries} ]"
    )
}

/// 80 attempts, 5 seconds apart: about seven minutes.
pub const LABEL_TRIES: u32 = 80;
pub const LABEL_DELAY_SECS: u32 = 5;

/// The task given to the worker agent. It is built from the user's own words and fixed text.
pub fn task_text(e: &Errand) -> String {
    let p = &e.policy;
    let base = base_url(p);
    let mut s = String::new();
    s.push_str("You are a worker agent. Do this errand for the user with the tools you have.\n\n");
    s.push_str(&format!("Errand id: {}\n\n", e.id));
    s.push_str(&format!(
        "The user asked: \"{}\"\n\n",
        e.user_message.replace('"', "'")
    ));
    s.push_str("Facts about your environment:\n");
    s.push_str("- /sandbox/mail holds the user's mailbox as .eml files. It is read only.\n");
    s.push_str(
        "- /sandbox/out is where you write your result. Write a file called result.md there.\n",
    );
    s.push_str(&format!(
        "- The shop is at {base} (use curl in the shell).\n\n"
    ));
    match p.kind {
        crate::templates::ErrandKind::Return => {
            s.push_str("Steps:\n");
            s.push_str("1. List and read the emails in /sandbox/mail. Find the order the user means: order number, item, price.\n");
            s.push_str(&format!(
                "2. Look up the order: GET {base}/orders/<order number>.\n"
            ));
            s.push_str(&format!(
                "3. Start the return: POST {base}/returns with a JSON body {{\"order\":\"<order number>\",\"item\":\"<item name>\",\"reason\":\"<short reason from the user's message>\"}} and header content-type: application/json. The reply has a return_id and a label_url.\n"
            ));
            s.push_str(&format!("4. Download the return label from the label_url in the reply. The label may live on a different host. The sandbox blocks a host until the user allows it, and the user needs a few minutes to answer. So fetch the label with exactly this command, with LABEL_URL replaced by the label_url from the reply (keep the single quotes). It starts a new curl every 5 seconds for about seven minutes and prints the label when the host is allowed: `{}`. The command only returns when it has finished, which can take several minutes: wait for it, and write result.md only after it has returned. If it still fails, say so in result.md.\n", label_command("LABEL_URL", LABEL_TRIES, LABEL_DELAY_SECS)));
            s.push_str("5. Write /sandbox/out/result.md with: the order number, the item, the return id, the label text or why you could not get it, and the next steps for the user.\n");
        }
        crate::templates::ErrandKind::Track => {
            s.push_str("Steps:\n");
            s.push_str("1. List and read the emails in /sandbox/mail. Find the shipping notice for the parcel the user means and its tracking number.\n");
            s.push_str(&format!(
                "2. Look up the parcel: GET {base}/track/<tracking number>.\n"
            ));
            s.push_str("3. Write /sandbox/out/result.md with: the tracking number, the carrier, the current status, the last known location and the expected delivery.\n");
        }
    }
    s.push_str("\nWhen you are done, reply with a two sentence summary.\n");
    s
}

pub fn worker_config(cfg: &Config, p: &Policy) -> Result<serde_json::Value> {
    let key = cfg.llmman_key()?;
    Ok(json!({
        "models": { "mode": "merge", "providers": { "llmman": {
            "baseUrl": format!("http://{}:{}/v1", p.llm_host, p.llm_port),
            "apiKey": key,
            "api": "openai-completions",
            "models": [ {
                "id": p.llm_model, "name": "local model", "reasoning": true, "input": ["text"],
                "contextWindow": 32768, "maxTokens": 8192,
                "cost": { "input": 0, "output": 0, "cacheRead": 0, "cacheWrite": 0 }
            } ]
        } } },
        "agents": { "defaults": {
            "model": { "primary": format!("llmman/{}", p.llm_model) },
            "workspace": "/tmp/ws",
            "timeoutSeconds": cfg.worker.timeout_secs
        } },
        "tools": {
            "fs": { "workspaceOnly": false },
            "exec": { "backgroundMs": 600000 }
        }
    }))
}

/// Write job/openclaw.json and job/task.md for an errand and return the job directory.
pub fn write_job(cfg: &Config, e: &Errand) -> Result<PathBuf> {
    let job = store::errand_dir(cfg, &e.id).join("job");
    std::fs::create_dir_all(&job)?;
    std::fs::write(
        job.join("openclaw.json"),
        serde_json::to_vec_pretty(&worker_config(cfg, &e.policy)?)?,
    )?;
    std::fs::write(job.join("task.md"), task_text(e))?;
    Ok(job)
}

/// The command both runs use to start the worker agent. Same text, same model, same task.
/// If the agent's turn ends without a result file, the same command runs once more with the same
/// task text. Each attempt is announced on stderr so the demo can report how many were needed.
pub const WORKER_SHELL: &str = "mkdir -p /tmp/home /tmp/ocstate /tmp/ws && cd /tmp/ws && for n in 1 2; do echo \"pslips: worker attempt $n\" >&2; openclaw agent exec --config /sandbox/job/openclaw.json --state-dir /tmp/ocstate --message-file /sandbox/job/task.md --json --thinking off; rc=$?; [ -s /sandbox/out/result.md ] && break; done; exit $rc";

/// The demo writes its process id into the shared hold marker and removes the file when it is done.
/// A marker left behind by a demo that was killed (for example by a reboot) names a process that no
/// longer exists and must not hold back later errands.
pub fn hold_marker_is_live(marker: &Path) -> bool {
    let Ok(text) = std::fs::read_to_string(marker) else {
        return false;
    };
    match text.trim().parse::<u32>() {
        Ok(pid) => Path::new(&format!("/proc/{pid}")).exists(),
        Err(_) => false,
    }
}

/// Number of worker attempts recorded in a worker.stderr file.
pub fn worker_attempts(stderr_file: &Path) -> usize {
    std::fs::read_to_string(stderr_file)
        .map(|t| t.matches("pslips: worker attempt").count())
        .unwrap_or(0)
}

pub fn approve(cfg: &Config, id: &str, who: &str) -> Result<Errand> {
    let e = with_errand(cfg, id, |e| {
        if e.status != Status::Proposed {
            bail!(
                "errand {} is {:?}, not waiting for approval",
                e.id,
                e.status
            );
        }
        e.status = Status::Approved;
        e.approved_by = Some(who.to_string());
        e.approved_at = Some(timeutil::now_rfc3339());
        Ok(e.clone())
    })?;
    spawn_supervisor(cfg, id)?;
    Ok(e)
}

pub fn decline(cfg: &Config, id: &str, who: &str) -> Result<Errand> {
    with_errand(cfg, id, |e| {
        if e.status != Status::Proposed {
            bail!(
                "errand {} is {:?}, not waiting for approval",
                e.id,
                e.status
            );
        }
        e.status = Status::Declined;
        e.note = Some(format!("declined by {who}; no sandbox was created"));
        e.ended_at = Some(timeutil::now_rfc3339());
        Ok(e.clone())
    })
}

fn spawn_supervisor(cfg: &Config, id: &str) -> Result<()> {
    let exe = std::env::current_exe()?;
    let log = std::fs::File::create(store::errand_dir(cfg, id).join("supervisor.log"))?;
    let log2 = log.try_clone()?;
    let child = Command::new("setsid")
        .arg(exe)
        .arg("--config")
        .arg(std::env::var_os("PSLIPS_CONFIG").unwrap_or_default())
        .args(["errand", "supervise", id])
        .stdin(std::process::Stdio::null())
        .stdout(log)
        .stderr(log2)
        .spawn()
        .context("starting the errand supervisor")?;
    with_errand(cfg, id, |e| {
        e.supervisor_pid = Some(child.id());
        Ok(())
    })?;
    Ok(())
}

fn list_out_files(dir: &Path) -> Vec<FileRow> {
    let mut v = vec![];
    fn walk(base: &Path, dir: &Path, v: &mut Vec<FileRow>, depth: u32) {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            let Ok(md) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if md.is_dir() && depth < 3 {
                walk(base, &p, v, depth + 1);
            } else if md.is_file() {
                let name = p.strip_prefix(base).unwrap_or(&p).display().to_string();
                v.push(FileRow {
                    name,
                    bytes: md.len(),
                });
            }
        }
    }
    walk(dir, dir, &mut v, 0);
    v.sort_by(|a, b| a.name.cmp(&b.name));
    v
}

fn write_atomic(dir: &Path, name: &str, data: &[u8]) -> Result<()> {
    let target = dir.join(name);
    // The worker can write in this folder while it runs; never follow what it left behind.
    if let Ok(md) = std::fs::symlink_metadata(&target) {
        if md.is_dir() {
            std::fs::remove_dir_all(&target)?;
        } else {
            std::fs::remove_file(&target)?;
        }
    }
    let tmp = dir.join(format!(".{name}.tmp"));
    std::fs::write(&tmp, data)?;
    std::fs::rename(&tmp, &target)?;
    Ok(())
}

/// Runs for the whole life of an errand. Started detached by `approve`.
pub fn supervise(cfg: &Config, id: &str) -> Result<()> {
    let os = OpenShell::new(cfg);
    let edir = store::errand_dir(cfg, id);
    let e = with_errand(cfg, id, |e| {
        if e.status != Status::Approved {
            bail!("errand {} is {:?}, expected approved", e.id, e.status);
        }
        e.status = Status::Running;
        e.started_at = Some(timeutil::now_rfc3339());
        e.sandbox = Some(e.sandbox_name());
        Ok(e.clone())
    })?;
    let started_epoch = timeutil::now_epoch();
    let name = e.sandbox_name();

    // Fixed from here on: files are decided at creation.
    std::fs::create_dir_all(&e.policy.out_folder)?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&e.policy.out_folder, std::fs::Permissions::from_mode(0o777))?;
    }
    let job = write_job(cfg, &e)?;
    let policy_file = edir.join("policy.yaml");
    std::fs::write(&policy_file, e.policy.to_openshell_yaml())?;

    let mut note = None;
    let mut worker_exit: Option<i32> = None;
    let created = os.create(
        &name,
        &cfg.worker.image,
        &policy_file,
        &e.policy.driver_config_json(&job),
    );
    let mut asked: HashSet<(String, u16)> = HashSet::new();
    let mut log_text = String::new();
    match created {
        Err(err) => {
            note = Some(format!("sandbox creation failed: {err:#}"));
        }
        Ok(text) => {
            std::fs::write(edir.join("create.log"), text)?;
            let so = std::fs::File::create(edir.join("worker.stdout"))?;
            let se = std::fs::File::create(edir.join("worker.stderr"))?;
            let mut child = os.exec_to_files(
                &name,
                &[
                    ("HOME", "/tmp/home"),
                    ("OPENCLAW_STATE_DIR", "/tmp/ocstate"),
                ],
                &["sh", "-c", WORKER_SHELL],
                cfg.worker.timeout_secs,
                so,
                se,
            )?;
            let t0 = Instant::now();
            let mut last_poll = Instant::now() - Duration::from_secs(10);
            loop {
                match child.try_wait()? {
                    Some(st) => {
                        worker_exit = st.code();
                        break;
                    }
                    None => {
                        if t0.elapsed() > Duration::from_secs(cfg.worker.timeout_secs + 20) {
                            let _ = child.kill();
                            let _ = child.wait();
                            note = Some("worker timed out and was stopped".into());
                            break;
                        }
                    }
                }
                if last_poll.elapsed() >= Duration::from_secs(2) {
                    last_poll = Instant::now();
                    if let Ok(t) = os.logs(&name, 2000) {
                        log_text = t;
                        match check_denials(cfg, id, &log_text, &mut asked) {
                            Ok(true) => start_asker(cfg, id),
                            Ok(false) => {}
                            Err(err) => eprintln!("denial check failed: {err:#}"),
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(500));
            }
            with_errand(cfg, id, |e| {
                e.worker_finished_at = Some(timeutil::now_rfc3339());
                e.worker_exit = worker_exit;
                e.pending_extension = None;
                Ok(())
            })?;
            // Optional hold so a harness can run an assume-breach test inside the live sandbox.
            let hold = edir.join("hold");
            let hold_all = cfg.run_dir().join("hold-all");
            let hold_start = Instant::now();
            while (hold.exists() || hold_marker_is_live(&hold_all))
                && hold_start.elapsed() < Duration::from_secs(600)
            {
                std::thread::sleep(Duration::from_millis(500));
            }
        }
    }

    with_errand(cfg, id, |e| {
        e.status = Status::Finishing;
        Ok(())
    })?;
    // The sandbox pushes its log to the gateway in batches. Wait until the log stops growing (and until the
    // assume-breach window, if the harness recorded one, shows its deny) before reading it for the receipt.
    {
        let mut prev = 0usize;
        let t0 = Instant::now();
        loop {
            std::thread::sleep(Duration::from_secs(2));
            let Ok(t) = os.logs(&name, 2000) else { break };
            let n = t.lines().count();
            log_text = t;
            let window = Errand::load(cfg, id)
                .ok()
                .and_then(|e| e.assume_breach_window);
            let breach_seen = match window {
                Some((a, b)) => receipt::denials(&receipt::parse_log(&log_text))
                    .iter()
                    .any(|d| d.ts >= a - 0.5 && d.ts <= b + 0.5),
                None => true,
            };
            if (n == prev && breach_seen) || t0.elapsed() > Duration::from_secs(40) {
                break;
            }
            prev = n;
        }
    }
    let (llm_text, llm_entries) = match llmman::fetch_log(cfg, started_epoch) {
        Ok((t, v)) => {
            let w = llmman::window(&v, started_epoch, timeutil::now_epoch());
            (t, w)
        }
        Err(err) => (format!("llmman log unavailable: {err:#}"), vec![]),
    };

    let del = os.delete(&name).unwrap_or_default();
    std::fs::write(edir.join("delete.log"), del)?;
    let mut gone = false;
    for _ in 0..40 {
        match os.list() {
            Ok(l) if !l.contains(&name) => {
                gone = true;
                break;
            }
            _ => {}
        }
        std::thread::sleep(Duration::from_secs(2));
    }

    let ended = timeutil::now_rfc3339();
    let final_e = with_errand(cfg, id, |e| {
        e.ended_at = Some(ended.clone());
        e.teardown_verified = Some(gone);
        e.pending_extension = None;
        e.status = if created_ok(&note, worker_exit) {
            Status::Done
        } else {
            Status::Failed
        };
        if note.is_some() {
            e.note = note.clone();
        }
        Ok(e.clone())
    })?;

    let rec = receipt::build(&Inputs {
        errand: &final_e,
        openshell_log: &log_text,
        llmman_entries: &llm_entries,
        output_files: list_out_files(&final_e.policy.out_folder),
        ended_at: ended,
        deleted: true,
        verified_absent: gone,
        config: cfg,
    });
    let out = &final_e.policy.out_folder;
    write_atomic(out, "openshell-log.txt", log_text.as_bytes())?;
    write_atomic(out, "llmman-log.txt", llm_text.as_bytes())?;
    write_atomic(out, "slip.txt", final_e.slip_text.as_bytes())?;
    write_atomic(out, "receipt.md", receipt::render_markdown(&rec).as_bytes())?;
    write_atomic(out, "receipt.json", &serde_json::to_vec_pretty(&rec)?)?;
    std::fs::write(edir.join("receipt-short.txt"), receipt::render_short(&rec))?;
    Ok(())
}

fn created_ok(note: &Option<String>, exit: Option<i32>) -> bool {
    note.is_none() && exit == Some(0)
}

/// Start the detached asker for a chat errand (scripted runs answer the question themselves).
fn start_asker(cfg: &Config, id: &str) {
    let in_chat = Errand::load(cfg, id)
        .map(|e| e.chat_session.is_some())
        .unwrap_or(false);
    if !in_chat {
        return;
    }
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let log = std::fs::File::create(
        store::errand_dir(cfg, id).join(format!("asker-{}.log", timeutil::now_epoch() as u64)),
    );
    let Ok(log) = log else { return };
    let Ok(log2) = log.try_clone() else { return };
    let _ = Command::new("setsid")
        .arg(exe)
        .arg("--config")
        .arg(std::env::var_os("PSLIPS_CONFIG").unwrap_or_default())
        .args(["errand", "ask", id])
        .stdin(std::process::Stdio::null())
        .stdout(log)
        .stderr(log2)
        .spawn();
}

/// Look for connections OpenShell refused that are not on the slip and queue a question.
/// Returns true when a new question was queued.
fn check_denials(
    cfg: &Config,
    id: &str,
    log_text: &str,
    asked: &mut HashSet<(String, u16)>,
) -> Result<bool> {
    let events = receipt::parse_log(log_text);
    let dens = receipt::denials(&events);
    let mut queued = false;
    for d in dens {
        let key = (d.host.clone(), d.port.unwrap_or(0));
        if asked.contains(&key) {
            continue;
        }
        let port = d.port;
        with_errand(cfg, id, |e| {
            if let Some(p) = port {
                if e.policy.is_allowed(&d.host, p) {
                    return Ok(());
                }
            }
            if e.pending_extension.is_some() {
                return Ok(());
            }
            asked.insert(key.clone());
            queued = true;
            let label = cfg.host_label(&d.host, port);
            let q = slip::render_extension_question(&e.id, &d.host, port, &d.binary, &label);
            e.pending_extension = Some(PendingExtension {
                host: d.host.clone(),
                port,
                binary: d.binary.clone(),
                evidence: d.raw.clone(),
                asked_at: timeutil::now_rfc3339(),
                question: q,
            });
            Ok(())
        })?;
    }
    Ok(queued)
}

/// Answer the pending question. Approval changes only the running sandbox's network rules.
pub fn extend(cfg: &Config, id: &str, who: &str, approve: bool) -> Result<serde_json::Value> {
    let os = OpenShell::new(cfg);
    with_errand(cfg, id, |e| {
        let Some(pending) = e.pending_extension.clone() else {
            bail!("nothing is waiting for an answer on errand {}", e.id);
        };
        let port = pending.port.unwrap_or(443);
        let now = timeutil::now_rfc3339();
        if approve {
            let n = e.policy.extensions.len() + 1;
            let rule = format!("ext_{n}");
            os.add_endpoint(&e.sandbox_name(), &rule, &pending.host, port, &NET_BINARIES)?;
            e.policy.extensions.push(Extension {
                host: pending.host.clone(),
                port,
                rule_name: rule,
                approved_by: who.to_string(),
                approved_at: now.clone(),
                evidence: pending.evidence.clone(),
            });
        }
        e.decisions.push(ExtensionDecision {
            host: pending.host.clone(),
            port: pending.port,
            question: pending.question.clone(),
            evidence: pending.evidence.clone(),
            approved: approve,
            decided_by: who.to_string(),
            decided_at: now,
        });
        e.pending_extension = None;
        Ok(
            json!({"errand": e.id, "host": pending.host, "port": port, "approved": approve, "decided_by": who}),
        )
    })
}

/// Show the user the pending host question as an approval card in the errand's chat session, wait for the
/// answer and apply it. One path for everyone: the supervisor starts it when OpenShell blocks a host, and the
/// `pslips_extend` tool calls it too. A lock makes a second caller wait for the first and report its answer, so a
/// question is never asked twice.
pub fn ask_host(cfg: &Config, id: &str) -> Result<serde_json::Value> {
    use std::io::Write;
    let dir = store::errand_dir(cfg, id);
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("ask.lock"))?;
    lock.lock()?;
    let e = Errand::load(cfg, id)?;
    let Some(p) = e.pending_extension.clone() else {
        let last = e.decisions.last().map(|d| {
            json!({"host": d.host, "port": d.port, "approved": d.approved, "decided_by": d.decided_by})
        });
        return Ok(json!({"errand": id, "asked": false, "last_decision": last}));
    };
    let key = e
        .chat_session
        .clone()
        .context("this errand has no chat session to ask in")?;
    let title = format!("Allow another host for {}", e.id);
    let mut decision = Err(anyhow::anyhow!("not asked"));
    for attempt in 0..3 {
        decision = crate::dispatcher::request_approval(cfg, &key, &title, &p.question, 600_000);
        if decision.is_ok() {
            break;
        }
        if attempt < 2 {
            std::thread::sleep(Duration::from_secs(10));
        }
    }
    let decision = decision?;
    let approve = decision == "allow-once" || decision == "allow-always";
    let mut log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("ask.log"))?;
    writeln!(
        log,
        "{} {} decision {decision}",
        timeutil::now_rfc3339(),
        p.host
    )?;
    match extend(cfg, id, CHAT_APPROVER, approve) {
        Ok(v) => Ok(json!({"errand": id, "asked": true, "decision": decision, "result": v})),
        // The worker may have finished while the card was open.
        Err(err) => Ok(
            json!({"errand": id, "asked": true, "decision": decision, "note": format!("{err:#}")}),
        ),
    }
}

pub fn status_json(cfg: &Config, id: &str) -> Result<serde_json::Value> {
    let e = Errand::load(cfg, id)?;
    let out = &e.policy.out_folder;
    let result = std::fs::read_to_string(out.join("result.md"))
        .ok()
        .map(|t| t.chars().take(3000).collect::<String>());
    let receipt_short =
        std::fs::read_to_string(store::errand_dir(cfg, id).join("receipt-short.txt")).ok();
    Ok(json!({
        "errand": e.id,
        "state": e.status,
        "worker_finished": e.worker_finished_at.is_some(),
        "pending_extension": e.pending_extension,
        "decisions": e.decisions,
        "note": e.note,
        "teardown_verified": e.teardown_verified,
        "output_folder": out,
        "result_untrusted": result,
        "receipt": receipt_short,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    fn have_curl() -> bool {
        Command::new("curl").arg("--version").output().is_ok()
    }

    #[test]
    fn a_hold_marker_of_a_dead_process_is_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let m = dir.path().join("hold-all");
        assert!(!hold_marker_is_live(&m));
        std::fs::write(&m, format!("{}\n", std::process::id())).unwrap();
        assert!(hold_marker_is_live(&m));
        std::fs::write(&m, "demo\n").unwrap();
        assert!(!hold_marker_is_live(&m));
        std::fs::write(&m, "4294967290\n").unwrap();
        assert!(!hold_marker_is_live(&m));
    }

    #[test]
    fn label_command_starts_a_new_curl_for_every_attempt() {
        let c = label_command(
            "http://h.test:8102/labels/RT-1",
            LABEL_TRIES,
            LABEL_DELAY_SECS,
        );
        assert!(c.contains("; do curl -sS -f "), "{c}");
        assert!(c.starts_with("u='http://h.test:8102/labels/RT-1'; "), "{c}");
        assert!(c.contains("sleep 5"), "{c}");
        assert!(!c.contains("--retry"), "{c}");
    }

    #[test]
    fn label_command_gives_up_after_the_last_try_and_prints_the_label_when_it_is_served() {
        if !have_curl() {
            return;
        }
        // Nothing listens on this port: three tries, then a non-zero exit.
        let closed = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let out = Command::new("sh")
            .arg("-c")
            .arg(label_command(&format!("http://127.0.0.1:{closed}/x"), 3, 0))
            .output()
            .unwrap();
        assert!(!out.status.success());
        // A server that answers: the label text is printed and the loop ends at once.
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let t = std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            let mut buf = [0u8; 1024];
            let _ = c.read(&mut buf);
            c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nLABEL")
                .unwrap();
        });
        let out = Command::new("sh")
            .arg("-c")
            .arg(label_command(&format!("http://127.0.0.1:{port}/x"), 3, 0))
            .output()
            .unwrap();
        t.join().unwrap();
        assert!(out.status.success());
        assert_eq!(String::from_utf8_lossy(&out.stdout), "LABEL");
    }
}
