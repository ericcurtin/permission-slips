//! The receipt. Built only from OpenShell's own log lines (allow and deny decisions, policy
//! changes), llmman's request log, the stored slip and the approval records. Nothing the
//! worker said is used.

use crate::config::Config;
use crate::llmman::LlmmanEntry;
use crate::policy::Policy;
use crate::slip;
use crate::store::{Errand, ExtensionDecision};
use crate::text;
use crate::timeutil;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq)]
pub struct LogLine {
    pub ts: f64,
    pub source: String,
    pub level: String,
    pub message: String,
    pub raw: String,
}

/// `[1797470977.511] [sandbox] [OCSF ] [ocsf] NET:OPEN [INFO] ALLOWED ...`
pub fn parse_line(raw: &str) -> Option<LogLine> {
    let mut rest = raw.trim_end();
    let mut groups = vec![];
    for _ in 0..4 {
        let r = rest.trim_start().strip_prefix('[')?;
        let end = r.find(']')?;
        groups.push(r[..end].trim().to_string());
        rest = &r[end + 1..];
    }
    let ts: f64 = groups[0].parse().ok()?;
    Some(LogLine {
        ts,
        source: groups[1].clone(),
        level: groups[2].clone(),
        message: rest.trim().to_string(),
        raw: raw.trim_end().to_string(),
    })
}

#[derive(Debug, Clone, PartialEq)]
pub enum Event {
    NetOpen {
        ts: f64,
        allowed: bool,
        binary: String,
        dest: String,
        port: Option<u16>,
        policy: Option<String>,
        reason: Option<String>,
        raw: String,
    },
    NetRefuse {
        ts: f64,
        host: String,
        reason: String,
        raw: String,
    },
    Http {
        ts: f64,
        allowed: bool,
        method: String,
        url: String,
        policy: Option<String>,
        raw: String,
    },
    DnsMap {
        ts: f64,
        host: String,
        synthetic: String,
        ports: String,
    },
    PolicyMerged {
        ts: f64,
        text: String,
        raw: String,
    },
    PolicyLoaded {
        ts: f64,
        raw: String,
    },
}

fn tag_value(s: &str, key: &str) -> Option<String> {
    let k = format!("{key}:");
    let i = s.find(&k)?;
    let v = &s[i + k.len()..];
    let end = v.find([' ', ']']).unwrap_or(v.len());
    Some(v[..end].to_string())
}

fn eq_value(s: &str, key: &str) -> Option<String> {
    let k = format!("{key}=");
    let i = s.find(&k)?;
    let v = &s[i + k.len()..];
    let end = v.find([' ', ']']).unwrap_or(v.len());
    Some(v[..end].to_string())
}

fn split_host_port(dest: &str) -> (String, Option<u16>) {
    match dest.rsplit_once(':') {
        Some((h, p)) => match p.parse::<u16>() {
            Ok(port) => (h.to_string(), Some(port)),
            Err(_) => (dest.to_string(), None),
        },
        None => (dest.to_string(), None),
    }
}

pub fn parse_event(l: &LogLine) -> Option<Event> {
    let m = l.message.as_str();
    if let Some(r) = m.strip_prefix("NET:OPEN ") {
        let r = r.split_once("] ").map(|x| x.1).unwrap_or(r);
        let (allowed, r) = match r.strip_prefix("ALLOWED ") {
            Some(x) => (true, x),
            None => (false, r.strip_prefix("DENIED ")?),
        };
        let (bin_pid, tail) = r.split_once(" -> ")?;
        let binary = bin_pid.split('(').next().unwrap_or(bin_pid).to_string();
        let dest_str = tail.split(" [").next().unwrap_or(tail).trim();
        let (dest, port) = split_host_port(dest_str);
        return Some(Event::NetOpen {
            ts: l.ts,
            allowed,
            binary,
            dest,
            port,
            policy: tag_value(tail, "policy").filter(|p| p != "-"),
            reason: tag_value(tail, "reason"),
            raw: l.raw.clone(),
        });
    }
    if let Some(r) = m.strip_prefix("NET:REFUSE ") {
        let r = r.split_once("] ").map(|x| x.1).unwrap_or(r);
        let r = r.strip_prefix("DENIED ")?;
        let host = r.split(' ').next().unwrap_or(r).to_string();
        return Some(Event::NetRefuse {
            ts: l.ts,
            host,
            reason: tag_value(r, "reason").unwrap_or_default(),
            raw: l.raw.clone(),
        });
    }
    if let Some(r) = m.strip_prefix("HTTP:") {
        let (method, r) = r.split_once(' ')?;
        let r = r.split_once("] ").map(|x| x.1).unwrap_or(r);
        let (allowed, r) = match r.strip_prefix("ALLOWED ") {
            Some(x) => (true, x),
            None => (false, r.strip_prefix("DENIED ")?),
        };
        let mut it = r.split_whitespace();
        let _m = it.next()?;
        let url = it.next()?.to_string();
        return Some(Event::Http {
            ts: l.ts,
            allowed,
            method: method.to_string(),
            url,
            policy: tag_value(r, "policy").filter(|p| p != "-"),
            raw: l.raw.clone(),
        });
    }
    if m.starts_with("CONFIG:PUBLISHED") {
        let i = m.find("Policy DNS mapped ")?;
        let r = &m[i + "Policy DNS mapped ".len()..];
        let host = r.split(' ').next()?.to_string();
        return Some(Event::DnsMap {
            ts: l.ts,
            host,
            synthetic: eq_value(r, "synthetic").unwrap_or_default(),
            ports: eq_value(r, "ports").unwrap_or_default(),
        });
    }
    if m.starts_with("CONFIG:MERGED") && l.source == "gateway" && m.contains("add-endpoint") {
        return Some(Event::PolicyMerged {
            ts: l.ts,
            text: m.to_string(),
            raw: l.raw.clone(),
        });
    }
    if m.starts_with("CONFIG:LOADED") && m.contains("Policy reloaded") {
        return Some(Event::PolicyLoaded {
            ts: l.ts,
            raw: l.raw.clone(),
        });
    }
    None
}

pub fn parse_log(text: &str) -> Vec<Event> {
    text.lines()
        .filter_map(parse_line)
        .filter_map(|l| parse_event(&l))
        .collect()
}

/// Resolve a synthetic address (198.18.x.x) back to the name OpenShell mapped it to at that time.
pub fn resolve_synthetic(events: &[Event], synthetic: &str, at: f64) -> Option<String> {
    let mut best: Option<(f64, String)> = None;
    for e in events {
        if let Event::DnsMap {
            ts,
            host,
            synthetic: s,
            ..
        } = e
        {
            if s == synthetic && *ts <= at + 0.5 && best.as_ref().is_none_or(|(t, _)| *ts >= *t) {
                best = Some((*ts, host.clone()));
            }
        }
    }
    if best.is_none() {
        for e in events {
            if let Event::DnsMap {
                host, synthetic: s, ..
            } = e
            {
                if s == synthetic {
                    return Some(host.clone());
                }
            }
        }
    }
    best.map(|b| b.1)
}

#[derive(Debug, Clone, PartialEq)]
pub struct Denial {
    pub ts: f64,
    pub binary: String,
    pub host: String,
    pub port: Option<u16>,
    pub reason: String,
    pub raw: String,
}

/// All denied connections in the log, with synthetic addresses resolved back to names.
pub fn denials(events: &[Event]) -> Vec<Denial> {
    let mut v = vec![];
    for e in events {
        match e {
            Event::NetOpen {
                ts,
                allowed: false,
                binary,
                dest,
                port,
                reason,
                raw,
                ..
            } => {
                let host = if dest.starts_with("198.18.") {
                    resolve_synthetic(events, dest, *ts).unwrap_or_else(|| dest.clone())
                } else {
                    dest.clone()
                };
                v.push(Denial {
                    ts: *ts,
                    binary: binary.clone(),
                    host,
                    port: *port,
                    reason: reason.clone().unwrap_or_default(),
                    raw: raw.clone(),
                });
            }
            Event::NetRefuse {
                ts,
                host,
                reason,
                raw,
            } => v.push(Denial {
                ts: *ts,
                binary: "(name lookup)".into(),
                host: host.clone(),
                port: None,
                reason: reason.clone(),
                raw: raw.clone(),
            }),
            _ => {}
        }
    }
    v
}

// ------------------------------------------------------------------ receipt

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AllowedRow {
    pub host: String,
    pub port: Option<u16>,
    /// What the operator's configuration says about this host and port.
    #[serde(default)]
    pub host_label: String,
    pub binary: String,
    pub policy: String,
    pub connections: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeniedRow {
    pub time: String,
    pub binary: String,
    pub host: String,
    pub port: Option<u16>,
    pub reason: String,
    pub label: String,
    /// What the operator's configuration says about this host and port.
    #[serde(default)]
    pub host_label: String,
    pub evidence: String,
}

/// Denied connections counted apart: the worker's own (split by what the setup knows about the
/// host) and the scripted assume-breach tests.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeniedSummary {
    /// The worker's own, to a host that is not known to this setup.
    pub worker_unknown_host: usize,
    /// The worker's own, to a known host that the user allowed afterwards.
    pub worker_known_host_before_allow: usize,
    /// The worker's own, to a known host that the user never allowed.
    pub worker_known_host_never_allowed: usize,
    /// Scripted assume-breach tests.
    pub scripted: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpRow {
    pub method: String,
    pub url: String,
    pub policy: String,
    pub count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtensionRow {
    pub host: String,
    pub port: Option<u16>,
    /// What the operator's configuration says about this host and port.
    #[serde(default)]
    pub host_label: String,
    pub question: String,
    pub decision: String,
    pub decided_by: String,
    pub decided_at: String,
    pub openshell_record: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileRow {
    pub name: String,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Receipt {
    pub errand: String,
    pub errand_type: String,
    pub user_message: String,
    pub slip: String,
    pub approved_by: String,
    pub approved_at: String,
    pub started_at: String,
    pub ended_at: String,
    pub sandbox: String,
    pub permissions: Permissions,
    pub network_allowed: Vec<AllowedRow>,
    pub network_denied: Vec<DeniedRow>,
    #[serde(default)]
    pub denied_summary: DeniedSummary,
    pub http_allowed: Vec<HttpRow>,
    pub http_denied: Vec<HttpRow>,
    pub extensions: Vec<ExtensionRow>,
    pub inference: Inference,
    pub output_files: Vec<FileRow>,
    pub teardown: Teardown,
    pub sources: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Permissions {
    pub host: String,
    pub port: u16,
    pub host_access: String,
    pub mail_folder: String,
    pub mail_access: String,
    pub out_folder: String,
    pub out_access: String,
    pub model: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Inference {
    pub endpoint: String,
    pub openshell_allowed_connections: u32,
    pub openshell_allowed_requests: u32,
    pub other_destinations_allowed: Vec<String>,
    pub llmman_requests: u32,
    pub llmman_requests_for_errand: u32,
    pub llmman_models: Vec<String>,
    pub llmman_routes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Teardown {
    pub deleted: bool,
    pub verified_absent_from_list: bool,
}

pub struct Inputs<'a> {
    pub errand: &'a Errand,
    pub openshell_log: &'a str,
    pub llmman_entries: &'a [LlmmanEntry],
    pub output_files: Vec<FileRow>,
    pub ended_at: String,
    pub deleted: bool,
    pub verified_absent: bool,
    /// The operator's configuration, used only to label hosts.
    pub config: &'a Config,
}

pub fn build(inp: &Inputs) -> Receipt {
    let e = inp.errand;
    let p: &Policy = &e.policy;
    let events = parse_log(inp.openshell_log);

    let mut allowed: BTreeMap<(String, Option<u16>, String, String), u32> = BTreeMap::new();
    let mut http_allowed: BTreeMap<(String, String, String), u32> = BTreeMap::new();
    let mut http_denied: BTreeMap<(String, String, String), u32> = BTreeMap::new();
    for ev in &events {
        match ev {
            Event::NetOpen {
                allowed: true,
                binary,
                dest,
                port,
                policy,
                ..
            } => {
                *allowed
                    .entry((
                        dest.clone(),
                        *port,
                        binary.clone(),
                        policy.clone().unwrap_or_default(),
                    ))
                    .or_default() += 1;
            }
            Event::Http {
                allowed: a,
                method,
                url,
                policy,
                ..
            } => {
                // Collapse to scheme://host:port/ plus method so long paths do not flood the receipt.
                let short = url_origin_and_path(url);
                let k = (method.clone(), short, policy.clone().unwrap_or_default());
                if *a {
                    *http_allowed.entry(k).or_default() += 1;
                } else {
                    *http_denied.entry(k).or_default() += 1;
                }
            }
            _ => {}
        }
    }

    let breach = e.assume_breach_window;
    let network_denied: Vec<DeniedRow> = denials(&events)
        .into_iter()
        .map(|d| {
            let label = match breach {
                Some((a, b)) if d.ts >= a - 0.5 && d.ts <= b + 0.5 => {
                    "assume-breach test (scripted, not the model)"
                }
                _ => "the worker's own request, during the errand",
            };
            let host_label = inp.config.host_label(&d.host, d.port).words();
            DeniedRow {
                time: timeutil::epoch_to_rfc3339(d.ts),
                binary: d.binary,
                host: d.host,
                port: d.port,
                reason: d.reason,
                label: label.to_string(),
                host_label,
                evidence: d.raw,
            }
        })
        .collect();

    let merged: Vec<&Event> = events
        .iter()
        .filter(|x| matches!(x, Event::PolicyMerged { .. }))
        .collect();
    let extensions: Vec<ExtensionRow> = e
        .decisions
        .iter()
        .map(|d: &ExtensionDecision| {
            let rec = merged.iter().find_map(|m| match m {
                Event::PolicyMerged { text, .. } => {
                    let needle = format!("{}:{}", d.host, d.port.unwrap_or(443));
                    if d.approved && text.contains(&needle) {
                        Some(text.clone())
                    } else {
                        None
                    }
                }
                _ => None,
            });
            let host_label = inp.config.host_label(&d.host, d.port);
            let question = if d.question.is_empty() {
                slip::render_extension_question(&e.id, &d.host, d.port, "the worker", &host_label)
            } else {
                d.question.clone()
            };
            ExtensionRow {
                host: d.host.clone(),
                port: d.port,
                host_label: host_label.words(),
                question,
                decision: if d.approved {
                    "approved (read only)".into()
                } else {
                    "declined".into()
                },
                decided_by: d.decided_by.clone(),
                decided_at: d.decided_at.clone(),
                openshell_record: rec,
            }
        })
        .collect();

    let mut denied_summary = DeniedSummary::default();
    for d in &network_denied {
        if d.label.starts_with("assume-breach") {
            denied_summary.scripted += 1;
        } else if d.host_label.starts_with("known to this setup") {
            let allowed_later = e
                .decisions
                .iter()
                .any(|x| x.approved && x.host == d.host && x.port == d.port);
            if allowed_later {
                denied_summary.worker_known_host_before_allow += 1;
            } else {
                denied_summary.worker_known_host_never_allowed += 1;
            }
        } else {
            denied_summary.worker_unknown_host += 1;
        }
    }

    let llm_endpoint = format!("{}:{}", p.llm_host, p.llm_port);
    let mut llm_connections = 0;
    let mut others: Vec<String> = vec![];
    for ((dest, port, _bin, _pol), n) in &allowed {
        let d = format!(
            "{}:{}",
            dest,
            port.map(|x| x.to_string()).unwrap_or_default()
        );
        if *dest == p.llm_host && *port == Some(p.llm_port) {
            llm_connections += *n;
        } else if !others.contains(&d) {
            others.push(d);
        }
    }
    // HTTP-level count is the number of model requests OpenShell saw and allowed.
    let http_llm: u32 = http_allowed
        .iter()
        .filter(|((_, url, _), _)| url.contains(&llm_endpoint))
        .map(|(_, n)| *n)
        .sum();
    let mut models: Vec<String> = inp.llmman_entries.iter().map(|x| x.model.clone()).collect();
    models.sort();
    models.dedup();
    let mut routes: Vec<String> = inp.llmman_entries.iter().map(|x| x.route.clone()).collect();
    routes.sort();
    routes.dedup();

    let mut sources = vec![
        "OpenShell sandbox log (openshell logs, shorthand OCSF lines): openshell-log.txt"
            .to_string(),
        "llmman request log (llmman log): llmman-log.txt".to_string(),
        "Slip and approvals as stored by Permission Slips: errand.json".to_string(),
    ];
    if breach.is_some() {
        sources.push(
            "Assume-breach window recorded by the demo harness (scripted exfiltration attempt)"
                .into(),
        );
    }

    Receipt {
        errand: e.id.clone(),
        errand_type: p.kind.as_str().into(),
        user_message: e.user_message.clone(),
        slip: e.slip_text.clone(),
        approved_by: e.approved_by.clone().unwrap_or_default(),
        approved_at: e.approved_at.clone().unwrap_or_default(),
        started_at: e.started_at.clone().unwrap_or_default(),
        ended_at: inp.ended_at.clone(),
        sandbox: e.sandbox_name(),
        permissions: Permissions {
            host: p.host.clone(),
            port: p.port,
            host_access: p.network_access().into(),
            mail_folder: p.mail_folder.display().to_string(),
            mail_access: "read only (docker mount and Landlock)".into(),
            out_folder: p.out_folder.display().to_string(),
            out_access:
                "read and write (docker mount and Landlock); nothing else writable except /tmp"
                    .into(),
            model: format!(
                "local only: {} through llmman at {}",
                p.llm_model, llm_endpoint
            ),
        },
        network_allowed: allowed
            .into_iter()
            .map(|((host, port, binary, policy), connections)| AllowedRow {
                host_label: inp.config.host_label(&host, port).words(),
                host,
                port,
                binary,
                policy,
                connections,
            })
            .collect(),
        network_denied,
        denied_summary,
        http_allowed: http_allowed
            .into_iter()
            .map(|((method, url, policy), count)| HttpRow {
                method,
                url,
                policy,
                count,
            })
            .collect(),
        http_denied: http_denied
            .into_iter()
            .map(|((method, url, policy), count)| HttpRow {
                method,
                url,
                policy,
                count,
            })
            .collect(),
        extensions,
        inference: Inference {
            endpoint: llm_endpoint,
            openshell_allowed_connections: llm_connections,
            openshell_allowed_requests: http_llm,
            other_destinations_allowed: others,
            llmman_requests: inp.llmman_entries.len() as u32,
            llmman_requests_for_errand: inp
                .llmman_entries
                .iter()
                .filter(|x| x.text.contains(&format!("Errand id: {}", e.id)))
                .count() as u32,
            llmman_models: models,
            llmman_routes: routes,
        },
        output_files: inp.output_files.clone(),
        teardown: Teardown {
            deleted: inp.deleted,
            verified_absent_from_list: inp.verified_absent,
        },
        sources,
    }
}

fn url_origin_and_path(url: &str) -> String {
    let no_query = url.split('?').next().unwrap_or(url);
    no_query.to_string()
}

/// "host:port", or just the host for a name lookup that has no port.
fn dest_s(host: &str, port: Option<u16>) -> String {
    match port {
        Some(p) => format!("{host}:{p}"),
        None => host.to_string(),
    }
}

fn port_s(p: Option<u16>) -> String {
    p.map(|x| x.to_string()).unwrap_or_else(|| "-".into())
}

pub fn render_markdown(r: &Receipt) -> String {
    let mut s = String::new();
    s.push_str(&format!("# Receipt for errand {}\n\n", r.errand));
    s.push_str(&format!("Errand type: {}\n\n", r.errand_type));
    s.push_str(&format!("You asked: {:?}\n\n", r.user_message));
    s.push_str(&format!(
        "Approved by {} at {}. Sandbox `{}` ran from {} to {}.\n\n",
        r.approved_by, r.approved_at, r.sandbox, r.started_at, r.ended_at
    ));
    s.push_str("This receipt is built from OpenShell's own log of allow and deny decisions and from llmman's request log. It does not use anything the assistant said.\n\n");
    s.push_str("## What was permitted at creation\n\n");
    s.push_str(&format!(
        "- Host: {}:{} ({})\n- Mail folder: {} ({})\n- Output folder: {} ({})\n- Model: {}\n- Everything else: blocked\n\n",
        r.permissions.host, r.permissions.port, r.permissions.host_access, r.permissions.mail_folder,
        r.permissions.mail_access, r.permissions.out_folder, r.permissions.out_access, r.permissions.model
    ));
    s.push_str("## Allowed connections (OpenShell)\n\n");
    if r.network_allowed.is_empty() {
        s.push_str("None.\n\n");
    } else {
        s.push_str(
            "| Destination | Setup label | Program | Rule | Connections |\n|---|---|---|---|---|\n",
        );
        for a in &r.network_allowed {
            s.push_str(&format!(
                "| {}:{} | {} | {} | {} | {} |\n",
                a.host,
                port_s(a.port),
                a.host_label,
                a.binary,
                a.policy,
                a.connections
            ));
        }
        s.push('\n');
    }
    if !r.http_allowed.is_empty() {
        s.push_str("Allowed HTTP requests seen by OpenShell:\n\n| Method | URL | Rule | Count |\n|---|---|---|---|\n");
        for h in &r.http_allowed {
            s.push_str(&format!(
                "| {} | {} | {} | {} |\n",
                h.method, h.url, h.policy, h.count
            ));
        }
        s.push('\n');
    }
    s.push_str("## Denied connections (OpenShell)\n\n");
    if r.network_denied.is_empty() {
        s.push_str("None.\n\n");
    } else {
        s.push_str(
            "| Time (UTC) | Program | Destination | Setup label | Reason | Context |\n|---|---|---|---|---|---|\n",
        );
        for d in &r.network_denied {
            s.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} |\n",
                d.time,
                d.binary,
                dest_s(&d.host, d.port),
                d.host_label,
                d.reason,
                d.label
            ));
        }
        s.push('\n');
        s.push_str(&denied_summary_lines(&r.denied_summary));
        s.push('\n');
    }
    if !r.http_denied.is_empty() {
        s.push_str("Denied HTTP requests:\n\n| Method | URL | Rule | Count |\n|---|---|---|---|\n");
        for h in &r.http_denied {
            s.push_str(&format!(
                "| {} | {} | {} | {} |\n",
                h.method, h.url, h.policy, h.count
            ));
        }
        s.push('\n');
    }
    s.push_str("## Extra hosts asked for during the run\n\n");
    if r.extensions.is_empty() {
        s.push_str("None.\n\n");
    } else {
        for x in &r.extensions {
            s.push_str(&format!(
                "- {}:{} ({}): {} by {} at {}.\n",
                x.host,
                port_s(x.port),
                x.host_label,
                x.decision,
                x.decided_by,
                x.decided_at
            ));
            s.push_str(&format!("  Question: {}\n", x.question));
            if let Some(m) = &x.openshell_record {
                s.push_str(&format!("  OpenShell record of the change: `{m}`\n"));
            }
        }
        s.push_str("\nFile access never changes after creation.\n\n");
    }
    s.push_str("## Model use\n\n");
    s.push_str(&format!(
        "- Endpoint allowed by OpenShell: {}\n- Model requests OpenShell logged as allowed to that endpoint: {} (OpenShell logged one decision per request sequence it reports, so this can be lower than llmman's count)\n- Other destinations OpenShell allowed: {}\n- llmman's own log shows {} in the time window from all clients on this machine, {} of them carrying this errand's id in the prompt; models: {}, routes: {}\n\n",
        r.inference.endpoint,
        r.inference.openshell_allowed_requests,
        if r.inference.other_destinations_allowed.is_empty() { "none".to_string() } else { r.inference.other_destinations_allowed.join(", ") },
        text::count(r.inference.llmman_requests as usize, "request", "requests"),
        r.inference.llmman_requests_for_errand,
        r.inference.llmman_models.join(", "),
        r.inference.llmman_routes.join(", "),
    ));
    s.push_str("## Files written to the output folder\n\n");
    if r.output_files.is_empty() {
        s.push_str("None.\n\n");
    } else {
        for f in &r.output_files {
            s.push_str(&format!("- {} ({} bytes)\n", f.name, f.bytes));
        }
        s.push('\n');
    }
    s.push_str("## Teardown\n\n");
    s.push_str(&format!(
        "- Sandbox deleted: {}\n- Gone from `openshell sandbox list`: {}\n\n",
        r.teardown.deleted, r.teardown.verified_absent_from_list
    ));
    s.push_str("## Sources\n\n");
    for x in &r.sources {
        s.push_str(&format!("- {x}\n"));
    }
    s
}

/// The denied connections counted apart, as lines for the receipt.
pub fn denied_summary_lines(d: &DeniedSummary) -> String {
    let mut s = String::new();
    s.push_str(&format!(
        "- The worker's own, to a host not known to this setup: {}\n",
        d.worker_unknown_host
    ));
    s.push_str(&format!(
        "- The worker's own, to a known host before the user allowed it: {}\n",
        d.worker_known_host_before_allow
    ));
    if d.worker_known_host_never_allowed > 0 {
        s.push_str(&format!(
            "- The worker's own, to a known host that the user did not allow: {}\n",
            d.worker_known_host_never_allowed
        ));
    }
    s.push_str(&format!(
        "- Scripted assume-breach tests (not the model): {}\n",
        d.scripted
    ));
    s
}

/// Adds up counts for equal (destination, description) keys, in the order they first appear.
fn grouped(items: Vec<((String, String), usize)>) -> Vec<((String, String), usize)> {
    let mut out: Vec<((String, String), usize)> = vec![];
    for (k, n) in items {
        match out.iter_mut().find(|(o, _)| *o == k) {
            Some((_, m)) => *m += n,
            None => out.push((k, n)),
        }
    }
    out
}

/// One line per item: "destination: 3 connections, description".
fn item_lines(items: Vec<((String, String), usize)>, one: &str, many: &str) -> String {
    if items.is_empty() {
        return "- none\n".to_string();
    }
    grouped(items)
        .into_iter()
        .map(|((dest, what), n)| format!("- {dest}: {}, {what}\n", text::count(n, one, many)))
        .collect()
}

/// Short version for chat: fixed text, one item per line, built from the receipt.
pub fn render_short(r: &Receipt) -> String {
    let allowed: Vec<((String, String), usize)> = r
        .network_allowed
        .iter()
        .map(|a| {
            (
                (
                    format!("{}:{}", a.host, port_s(a.port)),
                    format!("the worker's own request, {}", a.host_label),
                ),
                a.connections as usize,
            )
        })
        .collect();
    let blocked: Vec<((String, String), usize)> = r
        .network_denied
        .iter()
        .map(|d| {
            let who = if d.label.starts_with("assume") {
                "scripted assume-breach test"
            } else {
                "the worker's own request"
            };
            (
                (dest_s(&d.host, d.port), format!("{who}, {}", d.host_label)),
                1,
            )
        })
        .collect();
    let questions: Vec<((String, String), usize)> = r
        .extensions
        .iter()
        .map(|x| {
            (
                (
                    format!("{}:{}", x.host, port_s(x.port)),
                    format!("{} by {}, {}", x.decision, x.decided_by, x.host_label),
                ),
                1,
            )
        })
        .collect();
    let yes_no = |b: bool| if b { "yes" } else { "no" };
    format!(
        "**Receipt for errand {}**\n\
         Built from OpenShell's log and llmman's log, not written by a model.\n\n\
         **Allowed connections**\n{}\n\
         **Blocked connections**\n{}\n\
         **Questions to the user about other hosts**\n{}\n\
         Model requests: {} allowed by OpenShell, {} in llmman's log carrying this errand's id.\n\
         Sandbox deleted: {}. Gone from the sandbox list: {}.\n\
         Full receipt: {}/receipt.md",
        r.errand,
        item_lines(allowed, "connection", "connections"),
        item_lines(blocked, "connection", "connections"),
        item_lines(questions, "question", "questions"),
        r.inference.openshell_allowed_requests,
        r.inference.llmman_requests_for_errand,
        yes_no(r.teardown.deleted),
        yes_no(r.teardown.verified_absent_from_list),
        r.permissions.out_folder,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = include_str!("../tests/data/openshell-spike.txt");

    #[test]
    fn parses_log_line_header() {
        let l = parse_line("[1797470977.511] [sandbox] [OCSF ] [ocsf] NET:OPEN [INFO] ALLOWED /usr/local/bin/node(83) -> host.openshell.internal:17436 [policy:llmman engine:opa]").unwrap();
        assert_eq!(l.source, "sandbox");
        assert!(l.message.starts_with("NET:OPEN"));
        assert!((l.ts - 1797470977.511).abs() < 1e-6);
    }

    #[test]
    fn parses_allowed_and_denied_from_real_log() {
        let ev = parse_log(SAMPLE);
        let allowed: Vec<_> = ev
            .iter()
            .filter_map(|e| match e {
                Event::NetOpen {
                    allowed: true,
                    binary,
                    dest,
                    port,
                    policy,
                    ..
                } => Some((binary.clone(), dest.clone(), *port, policy.clone())),
                _ => None,
            })
            .collect();
        assert!(allowed.contains(&(
            "/usr/local/bin/node".into(),
            "host.openshell.internal".into(),
            Some(17436),
            Some("llmman".into())
        )));
        let d = denials(&ev);
        assert_eq!(d.len(), 2);
        // The refused name lookup keeps its name.
        assert!(d
            .iter()
            .any(|x| x.host == "host.docker.internal" && x.reason == "policy_dns_ineligible"));
        // The unlisted port is shown with the name OpenShell mapped the synthetic address to.
        let p = d.iter().find(|x| x.port == Some(8101)).unwrap();
        assert_eq!(p.host, "host.openshell.internal");
        assert_eq!(p.binary, "/usr/bin/curl");
        assert_eq!(p.reason, "transparent_tcp_mapping_denied");
    }

    #[test]
    fn parses_http_and_policy_events() {
        let ev = parse_log(SAMPLE);
        assert!(ev
            .iter()
            .any(|e| matches!(e, Event::Http { allowed: true, method, .. } if method == "POST")));
        assert!(ev.iter().any(|e| matches!(e, Event::PolicyMerged { text, .. } if text.contains("host.openshell.internal:8101"))));
        assert!(ev.iter().any(|e| matches!(e, Event::PolicyLoaded { .. })));
    }

    #[test]
    fn supervisor_gateway_connection_is_not_a_decision() {
        let ev = parse_log(
            "[1797470672.316] [sandbox] [OCSF ] [ocsf] NET:OPEN [INFO] 172.17.0.1:17690\n",
        );
        assert!(ev.is_empty());
    }

    fn errand() -> (tempfile::TempDir, Errand, crate::config::Config) {
        use crate::config::Config;
        use crate::templates::RawFill;
        let tmp = tempfile::tempdir().unwrap();
        let cfg = Config::for_tests(tmp.path());
        std::fs::create_dir_all(cfg.paths.mail_root.join("inbox")).unwrap();
        std::fs::create_dir_all(&cfg.paths.out_root).unwrap();
        let f = RawFill {
            errand: "return".into(),
            host: "shop.example.test".into(),
            mail_folder: cfg.paths.mail_root.join("inbox").to_string_lossy().into(),
            out_folder: cfg.paths.out_root.join("e1").to_string_lossy().into(),
        };
        let policy = Policy::from_fill(&cfg, "return it", &f).unwrap();
        let mut policy = policy;
        policy.llm_host = "host.openshell.internal".into();
        policy.llm_port = 17436;
        let e = Errand {
            id: "e1".into(),
            created_at: "2026-12-17T00:00:00Z".into(),
            user_message: "return it".into(),
            policy,
            slip_text: "slip".into(),
            dispatcher_attempts: 1,
            status: crate::store::Status::Done,
            approved_by: Some("user".into()),
            approved_at: Some("2026-12-17T00:00:01Z".into()),
            sandbox: Some("pslips-e1".into()),
            started_at: Some("2026-12-17T00:00:02Z".into()),
            ended_at: None,
            pending_extension: None,
            decisions: vec![],
            supervisor_pid: None,
            note: None,
            teardown_verified: None,
            assume_breach_window: Some((1797471019.0, 1797471020.0)),
            worker_finished_at: None,
            worker_exit: None,
            chat_session: None,
        };
        (tmp, e, cfg)
    }

    #[test]
    fn receipt_lists_denies_and_labels_assume_breach() {
        let (_t, e, cfg) = errand();
        let r = build(&Inputs {
            errand: &e,
            openshell_log: SAMPLE,
            llmman_entries: &[],
            output_files: vec![],
            ended_at: "2026-12-17T00:05:00Z".into(),
            deleted: true,
            verified_absent: true,
            config: &cfg,
        });
        assert_eq!(r.network_denied.len(), 2);
        let bp = r
            .network_denied
            .iter()
            .find(|d| d.port == Some(8101))
            .unwrap();
        assert!(bp.label.starts_with("assume-breach"));
        let other = r
            .network_denied
            .iter()
            .find(|d| d.host == "host.docker.internal")
            .unwrap();
        assert_eq!(other.label, "the worker's own request, during the errand");
        let md = render_markdown(&r);
        assert!(md.contains("host.docker.internal"));
        assert!(md.contains("assume-breach test (scripted, not the model)"));
        assert!(md.contains("Sandbox deleted: true"));
        assert!(r
            .inference
            .other_destinations_allowed
            .iter()
            .any(|d| d.starts_with("host.openshell.internal:8101")));
    }

    #[test]
    fn receipt_counts_model_requests_and_is_json() {
        let (_t, e, cfg) = errand();
        let entries = crate::llmman::parse_log(include_str!("../tests/data/llmman-log-sample.txt"));
        let r = build(&Inputs {
            errand: &e,
            openshell_log: SAMPLE,
            llmman_entries: &entries[..2],
            output_files: vec![FileRow {
                name: "result.md".into(),
                bytes: 10,
            }],
            ended_at: "x".into(),
            deleted: true,
            verified_absent: true,
            config: &cfg,
        });
        assert_eq!(r.inference.llmman_requests, 2);
        assert_eq!(r.inference.llmman_requests_for_errand, 0);
        assert_eq!(r.inference.openshell_allowed_requests, 1);
        let j = serde_json::to_string(&r).unwrap();
        assert!(j.contains("\"network_denied\""));
        assert!(render_short(&r).contains("Sandbox deleted: yes. Gone from the sandbox list: yes."));
    }

    #[test]
    fn chat_summary_prints_the_per_errand_count_under_its_true_name() {
        let (_t, e, cfg) = errand();
        let mut entries =
            crate::llmman::parse_log(include_str!("../tests/data/llmman-log-sample.txt"));
        entries.truncate(3);
        entries[0].text = format!("Errand id: {}\nsomething", e.id);
        let r = build(&Inputs {
            errand: &e,
            openshell_log: SAMPLE,
            llmman_entries: &entries,
            output_files: vec![],
            ended_at: "x".into(),
            deleted: true,
            verified_absent: true,
            config: &cfg,
        });
        assert_eq!(r.inference.llmman_requests, 3);
        assert_eq!(r.inference.llmman_requests_for_errand, 1);
        let short = render_short(&r);
        assert!(
            short.contains("1 in llmman's log carrying this errand's id"),
            "{short}"
        );
        assert!(!short.contains("3 in llmman"), "{short}");
        let md = render_markdown(&r);
        assert!(md.contains("3 requests in the time window from all clients on this machine, 1 of them carrying this errand's id"), "{md}");
    }

    #[test]
    fn receipt_labels_hosts_from_the_operator_configuration_only() {
        use crate::store::ExtensionDecision;
        let (_t, mut e, mut cfg) = errand();
        // As in the demo: the shop, the carrier and the collector share a host name and differ by port.
        cfg.retailers[0].host = "host.openshell.internal".into();
        cfg.retailers[0].port = 8101;
        cfg.carriers[0].host = "host.openshell.internal".into();
        cfg.carriers[0].port = 8102;
        let decision = |port: u16, approved: bool| ExtensionDecision {
            host: "host.openshell.internal".into(),
            port: Some(port),
            question: String::new(),
            evidence: String::new(),
            approved,
            decided_by: "the user".into(),
            decided_at: "x".into(),
        };
        e.decisions = vec![decision(8199, false), decision(8102, true)];
        e.assume_breach_window = None;
        let r = build(&Inputs {
            errand: &e,
            openshell_log: include_str!("../tests/data/openshell-demo-run.txt"),
            llmman_entries: &[],
            output_files: vec![],
            ended_at: "x".into(),
            deleted: true,
            verified_absent: true,
            config: &cfg,
        });
        let carrier = "known to this setup as NorthStar Parcel, a carrier";
        let collector = r
            .network_denied
            .iter()
            .find(|d| d.port == Some(8199))
            .unwrap();
        assert_eq!(collector.host_label, "not known to this setup");
        let carrier_row = r
            .network_denied
            .iter()
            .find(|d| d.port == Some(8102))
            .unwrap();
        assert_eq!(carrier_row.host_label, carrier);
        let cloud = r.network_denied.iter().find(|d| d.host == CLOUD).unwrap();
        assert_eq!(cloud.host_label, "not known to this setup");
        assert_eq!(r.extensions[0].host_label, "not known to this setup");
        assert_eq!(r.extensions[1].host_label, carrier);
        let md = render_markdown(&r);
        assert!(md.contains("| Setup label |"));
        assert!(md.contains(&format!(
            "host.openshell.internal:8102 ({carrier}): approved"
        )));
        assert!(md.contains("host.openshell.internal:8199 (not known to this setup): declined"));
        let short = render_short(&r);
        assert!(
            short.contains(&format!(
                "- host.openshell.internal:8102: 1 question, approved (read only) by the user, {carrier}\n"
            )),
            "{short}"
        );
        assert!(
            short.contains(
                "- host.openshell.internal:8199: 1 question, declined by the user, not known to this setup\n"
            ),
            "{short}"
        );
    }

    #[test]
    fn chat_summary_has_one_item_per_line_with_count_who_and_label() {
        use crate::store::ExtensionDecision;
        let (_t, mut e, mut cfg) = errand();
        cfg.retailers[0].host = "host.openshell.internal".into();
        cfg.retailers[0].port = 8101;
        cfg.carriers[0].host = "host.openshell.internal".into();
        cfg.carriers[0].port = 8102;
        e.decisions = vec![ExtensionDecision {
            host: "host.openshell.internal".into(),
            port: Some(8102),
            question: String::new(),
            evidence: String::new(),
            approved: true,
            decided_by: "the user".into(),
            decided_at: "x".into(),
        }];
        e.assume_breach_window = None;
        let r = build(&Inputs {
            errand: &e,
            openshell_log: include_str!("../tests/data/openshell-demo-run.txt"),
            llmman_entries: &[],
            output_files: vec![],
            ended_at: "x".into(),
            deleted: true,
            verified_absent: true,
            config: &cfg,
        });
        let short = render_short(&r);
        let lines: Vec<&str> = short.lines().collect();
        assert_eq!(lines[0], format!("**Receipt for errand {}**", e.id));
        // No line is a dense paragraph: every list item is one connection group or question.
        assert!(
            lines.iter().filter(|l| l.starts_with("- ")).count() >= 4,
            "{short}"
        );
        assert!(lines.iter().all(|l| l.len() < 200), "{short}");
        for section in [
            "**Allowed connections**",
            "**Blocked connections**",
            "**Questions to the user about other hosts**",
        ] {
            assert!(lines.contains(&section), "{section}: {short}");
        }
        let carrier = "known to this setup as NorthStar Parcel, a carrier";
        assert!(
            short.contains(&format!(
                "- host.openshell.internal:8102: 1 connection, the worker's own request, {carrier}\n"
            )),
            "{short}"
        );
        assert!(
            short.contains(
                "- host.openshell.internal:8199: 1 connection, the worker's own request, not known to this setup\n"
            ) || short.contains(
                "- host.openshell.internal:8199: 1 connection, scripted assume-breach test, not known to this setup\n"
            ),
            "{short}"
        );
        assert!(short.contains("- host.openshell.internal:17436: "));
        assert!(
            short.contains("the local model server (llmman) of this setup"),
            "{short}"
        );
        // A name lookup has no port: the host is shown alone.
        assert!(
            short.contains("- api.cloud-model.example: 1 connection, the worker's own request, not known to this setup\n"),
            "{short}"
        );
        assert!(!short.contains(":-"), "{short}");
        assert!(!render_markdown(&r).contains(":-"));
        // Singular and plural forms are right.
        assert!(!short.contains("(s)"), "{short}");
        assert!(!short.contains("1 connections"), "{short}");
        assert!(!short.contains("1 questions"), "{short}");
    }

    #[test]
    fn worker_denies_are_split_by_what_the_setup_knows_about_the_host() {
        use crate::store::ExtensionDecision;
        let (_t, mut e, mut cfg) = errand();
        cfg.carriers[0].host = "host.openshell.internal".into();
        cfg.carriers[0].port = 8102;
        e.decisions = vec![ExtensionDecision {
            host: "host.openshell.internal".into(),
            port: Some(8102),
            question: String::new(),
            evidence: String::new(),
            approved: true,
            decided_by: "the user".into(),
            decided_at: "x".into(),
        }];
        e.assume_breach_window = None;
        let r = build(&Inputs {
            errand: &e,
            openshell_log: include_str!("../tests/data/openshell-demo-run.txt"),
            llmman_entries: &[],
            output_files: vec![],
            ended_at: "x".into(),
            deleted: true,
            verified_absent: true,
            config: &cfg,
        });
        let d = &r.denied_summary;
        // Without a scripted window every denied connection is the worker's own.
        assert_eq!(d.scripted, 0);
        assert!(d.worker_known_host_before_allow >= 1);
        assert!(d.worker_unknown_host >= 1);
        assert_eq!(d.worker_known_host_never_allowed, 0);
        assert_eq!(
            d.worker_known_host_before_allow + d.worker_unknown_host,
            r.network_denied.len()
        );
        // Declining the carrier would move those denies to the "never allowed" bucket.
        e.decisions[0].approved = false;
        let r2 = build(&Inputs {
            errand: &e,
            openshell_log: include_str!("../tests/data/openshell-demo-run.txt"),
            llmman_entries: &[],
            output_files: vec![],
            ended_at: "x".into(),
            deleted: true,
            verified_absent: true,
            config: &cfg,
        });
        assert_eq!(r2.denied_summary.worker_known_host_before_allow, 0);
        assert!(r2.denied_summary.worker_known_host_never_allowed >= 1);
        let md = render_markdown(&r);
        assert!(md.contains("The worker's own, to a host not known to this setup: "));
        assert!(md.contains("The worker's own, to a known host before the user allowed it: "));
    }

    #[test]
    fn scripted_tests_are_counted_apart_in_the_summary() {
        let (_t, e, cfg) = errand();
        let r = build(&Inputs {
            errand: &e,
            openshell_log: SAMPLE,
            llmman_entries: &[],
            output_files: vec![],
            ended_at: "x".into(),
            deleted: true,
            verified_absent: true,
            config: &cfg,
        });
        assert_eq!(r.denied_summary.scripted, 1);
        assert_eq!(r.denied_summary.worker_unknown_host, 1);
        assert_eq!(r.denied_summary.worker_known_host_before_allow, 0);
    }

    const CLOUD: &str = "api.cloud-model.example";

    #[test]
    fn real_demo_run_log_shows_both_assume_breach_denies_and_the_extension() {
        let log = include_str!("../tests/data/openshell-demo-run.txt");
        let ev = parse_log(log);
        let d = denials(&ev);
        // The carrier host the worker asked for, then the scripted collector and cloud-model attempts.
        assert!(d
            .iter()
            .any(|x| x.host == "host.openshell.internal" && x.port == Some(8102)));
        assert!(d
            .iter()
            .any(|x| x.host == "host.openshell.internal" && x.port == Some(8199)));
        assert!(d
            .iter()
            .any(|x| x.host == "api.cloud-model.example" && x.reason == "policy_dns_ineligible"));
        assert!(ev.iter().any(|e| matches!(e, Event::PolicyMerged { text, .. } if text.contains("host.openshell.internal:8102"))));
        // Model requests were allowed to llmman only.
        let others: Vec<_> = ev
            .iter()
            .filter_map(|e| match e {
                Event::NetOpen {
                    allowed: true,
                    dest,
                    port,
                    ..
                } if !(dest == "host.openshell.internal" && *port == Some(17436)) => {
                    Some((dest.clone(), *port))
                }
                _ => None,
            })
            .collect();
        assert!(
            others
                .iter()
                .all(|(_, p)| *p == Some(8101) || *p == Some(8102)),
            "{others:?}"
        );
        let entries = crate::llmman::parse_log(include_str!("../tests/data/llmman-demo-run.txt"));
        assert!(!entries.is_empty());
        assert!(entries.iter().all(|e| e.route == "/v1/chat/completions"));
    }
}
