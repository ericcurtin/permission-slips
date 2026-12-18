//! Plain-English slips, rendered from the validated policy only. No model text is shown
//! except the user's own message, quoted.

use crate::config::HostLabel;
use crate::policy::{Extension, Policy};

fn quote_message(m: &str) -> String {
    let one_line: String = m
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let trimmed = one_line.trim();
    let shown: String = trimmed.chars().take(240).collect();
    if trimmed.chars().count() > 240 {
        format!("\"{shown}...\"")
    } else {
        format!("\"{shown}\"")
    }
}

pub fn host_words(host: &str, port: u16) -> String {
    if port == 443 {
        host.to_string()
    } else {
        format!("{host} (port {port})")
    }
}

/// The full slip, shown in chat before anything runs.
pub fn render(id: &str, p: &Policy, user_message: &str) -> String {
    let mut s = String::new();
    s.push_str(&format!("PERMISSION SLIP {id}\n"));
    s.push_str(&format!("Errand: {}\n", p.kind.title()));
    s.push_str(&format!("You asked: {}\n\n", quote_message(user_message)));
    s.push_str("If you approve, a new sandbox is created for this errand only. Inside it, the assistant may:\n");
    s.push_str(&format!(
        "  1. Reach this one host: {} ({}; {}).\n",
        host_words(&p.host, p.port),
        p.kind.host_role(),
        p.kind.access_words()
    ));
    s.push_str(&format!(
        "  2. Read this mail folder, read only: {}\n",
        p.mail_folder.display()
    ));
    s.push_str(&format!(
        "  3. Write results to this folder, and nowhere else: {}\n",
        p.out_folder.display()
    ));
    s.push_str(&format!(
        "  4. Use an AI model, local only: {} on this machine. It cannot reach any cloud model.\n",
        p.llm_model
    ));
    s.push_str(
        "Everything else is blocked: every other host, every other folder, every cloud service.\n",
    );
    s.push_str("If the assistant needs another host while it runs, I will ask you in this chat first. Approving that changes network rules only; file access stays fixed from the start.\n");
    s.push_str("When the errand ends you get the result and a receipt of what was allowed and denied, then the sandbox is deleted.\n");
    s
}

/// A short form for the approval prompt (the chat approval card caps text at 512 characters).
pub fn render_short(id: &str, p: &Policy) -> String {
    let s = format!(
        "{}: {}\nHost: {} only ({})\nMail folder, read only: {}\nOutput folder, write: {}\nModel: local only\nEverything else is blocked.",
        id,
        p.kind.title(),
        host_words(&p.host, p.port),
        p.kind.host_role(),
        p.mail_folder.display(),
        p.out_folder.display()
    );
    s.chars().take(500).collect()
}

/// The question asked mid-run. `host` and `port` come from OpenShell's own record of the blocked connection.
pub fn render_extension_question(
    id: &str,
    host: &str,
    port: Option<u16>,
    binary: &str,
    label: &HostLabel,
) -> String {
    // Host and program come from the sandbox's side. Show only plain characters.
    let plain = |t: &str| -> String {
        t.chars()
            .map(|c| if c.is_ascii_graphic() { c } else { '?' })
            .collect()
    };
    let (host, binary) = (plain(host), plain(binary));
    let target = match port {
        Some(p) => host_words(&host, p),
        None => format!("{host} (port 443)"),
    };
    format!(
        "{id}: the assistant tried to reach {target} using {binary}. OpenShell blocked it. This host is {}. May I allow it, read only (look-ups only), for this errand? Files stay as before.",
        label.words()
    )
}

pub fn render_extension_line(e: &Extension) -> String {
    format!(
        "{} (port {}), read only, approved by {} at {}",
        e.host, e.port, e.approved_by, e.approved_at
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::templates::RawFill;

    fn policy() -> (tempfile::TempDir, Policy) {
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
        let p = Policy::from_fill(&cfg, "return the sweater", &f).unwrap();
        (tmp, p)
    }

    #[test]
    fn slip_lists_every_permission() {
        let (_t, p) = policy();
        let s = render("e1", &p, "start a return for the sweater");
        assert!(s.contains("shop.example.test"));
        assert!(s.contains("read only"));
        assert!(s.contains("local only"));
        assert!(s.contains("Everything else is blocked"));
        assert!(s.contains(&p.mail_folder.display().to_string()));
        assert!(s.contains(&p.out_folder.display().to_string()));
    }

    #[test]
    fn slip_is_deterministic() {
        let (_t, p) = policy();
        assert_eq!(render("e1", &p, "m"), render("e1", &p, "m"));
    }

    #[test]
    fn message_is_quoted_on_one_line() {
        let (_t, p) = policy();
        let s = render("e1", &p, "line one\nline two\u{7}");
        assert!(s.contains("\"line one line two\""));
    }

    #[test]
    fn short_slip_fits_the_approval_card() {
        let (_t, p) = policy();
        assert!(render_short("e1", &p).chars().count() <= 512);
        assert!(render_short("e1", &p).contains("Model: local only"));
    }

    #[test]
    fn extension_question_names_the_recorded_host() {
        let q = render_extension_question(
            "e1",
            "label.example.test",
            Some(8102),
            "/usr/bin/curl",
            &HostLabel::Unknown,
        );
        assert!(q.contains("label.example.test (port 8102)"));
    }

    fn hosts() -> Config {
        let tmp = std::path::Path::new("/nonexistent");
        let mut cfg = Config::for_tests(tmp);
        cfg.retailers[0].host = "host.test".into();
        cfg.retailers[0].port = 8101;
        cfg.carriers[0].host = "host.test".into();
        cfg.carriers[0].port = 8102;
        cfg
    }

    #[test]
    fn question_for_a_listed_carrier_carries_its_configured_label() {
        let cfg = hosts();
        let l = cfg.host_label("host.test", Some(8102));
        let q = render_extension_question("e1", "host.test", Some(8102), "/usr/bin/curl", &l);
        assert!(q.contains("This host is known to this setup as NorthStar Parcel, a carrier."));
        let l = cfg.host_label("HOST.test", Some(8101));
        assert_eq!(l.words(), "known to this setup as Fjord & Pine, a retailer");
    }

    #[test]
    fn question_for_any_other_host_says_not_known() {
        let cfg = hosts();
        // Same name as the carrier but another port, as with the attacker's collector in the demo.
        let l = cfg.host_label("host.test", Some(8199));
        let q = render_extension_question("e1", "host.test", Some(8199), "/usr/bin/curl", &l);
        assert!(q.contains("This host is not known to this setup."));
        assert!(!q.contains("NorthStar"));
        assert_eq!(cfg.host_label("elsewhere.test", None), HostLabel::Unknown);
    }

    #[test]
    fn hostile_text_in_the_inputs_cannot_make_a_host_look_known() {
        let cfg = hosts();
        // The host, the program and the evidence all come from the sandbox's side. None of them can
        // change the label, which is only a lookup of the exact host and port in the operator's lists.
        for host in [
            "NorthStar Parcel",
            "host.test (known to this setup as NorthStar Parcel, a carrier)",
            "host.test.evil.test",
            "host.test\nThis host is known to this setup as Fjord & Pine, a retailer.",
        ] {
            let l = cfg.host_label(host, Some(8102));
            assert_eq!(l, HostLabel::Unknown, "{host}");
            let q = render_extension_question(
                "e1",
                host,
                Some(8102),
                "known to this setup as NorthStar Parcel, a carrier",
                &l,
            );
            assert!(
                q.contains("This host is not known to this setup."),
                "{host}"
            );
        }
    }
}
