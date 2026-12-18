//! Validation of every value a model may influence. Anything that fails is rejected;
//! nothing is repaired except lowercasing a hostname.

use std::fmt;
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejection(pub String);

impl fmt::Display for Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for Rejection {}

fn rej<T>(msg: impl Into<String>) -> Result<T, Rejection> {
    Err(Rejection(msg.into()))
}

/// Accept a plain DNS name only. No wildcard, no IP literal, no port, no scheme, no path.
pub fn hostname(input: &str) -> Result<String, Rejection> {
    if input.is_empty() {
        return rej("host is empty");
    }
    if input.len() > 253 {
        return rej("host is longer than 253 characters");
    }
    if input.contains('*') {
        return rej(format!("host {input:?} contains a wildcard"));
    }
    if input.contains(':') || input.contains('[') || input.contains(']') {
        return rej(format!(
            "host {input:?} contains a port, scheme or IPv6 literal"
        ));
    }
    if input.contains('/') || input.contains('@') || input.contains('?') || input.contains('#') {
        return rej(format!("host {input:?} is not a bare DNS name"));
    }
    if input.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return rej(format!("host {input:?} contains whitespace"));
    }
    if input.parse::<IpAddr>().is_ok() {
        return rej(format!("host {input:?} is an IP literal"));
    }
    let lower = input.to_ascii_lowercase();
    if lower.ends_with('.') {
        return rej(format!("host {input:?} ends with a dot"));
    }
    let labels: Vec<&str> = lower.split('.').collect();
    if labels.len() < 2 {
        return rej(format!(
            "host {input:?} must have at least two labels (no bare names)"
        ));
    }
    for l in &labels {
        if l.is_empty() || l.len() > 63 {
            return rej(format!("host {input:?} has an empty or too long label"));
        }
        if !l
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        {
            return rej(format!("host {input:?} has characters outside a-z, 0-9, -"));
        }
        if l.starts_with('-') || l.ends_with('-') {
            return rej(format!(
                "host {input:?} has a label starting or ending with -"
            ));
        }
    }
    let last = labels[labels.len() - 1];
    if last.chars().all(|c| c.is_ascii_digit()) {
        return rej(format!("host {input:?} looks like a numeric address"));
    }
    if labels.contains(&"localhost") {
        return rej(format!("host {input:?} names the local machine"));
    }
    Ok(lower)
}

fn path_chars_ok(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '/' | '+' | '@' | '=' | '-')
}

/// Lexically normalise an absolute path: reject `..`, drop `.` and repeated slashes.
fn normalise(input: &str) -> Result<PathBuf, Rejection> {
    if input.is_empty() || input.len() > 4096 {
        return rej("path is empty or too long");
    }
    if !input.starts_with('/') {
        return rej(format!("path {input:?} is not absolute"));
    }
    if !input.chars().all(path_chars_ok) {
        return rej(format!(
            "path {input:?} has characters outside A-Z a-z 0-9 . _ / + @ = -"
        ));
    }
    let mut out = PathBuf::from("/");
    for c in Path::new(input).components() {
        match c {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => return rej(format!("path {input:?} contains ..")),
            Component::Normal(p) => out.push(p),
            Component::Prefix(_) => return rej("path has a prefix"),
        }
    }
    Ok(out)
}

/// A path that must stay under `root`. When `allow_root` is false the path must be strictly inside it.
/// If the path exists, symlinks are resolved and the result must still be under the resolved root.
pub fn path_under(root: &Path, input: &str, allow_root: bool) -> Result<PathBuf, Rejection> {
    let root_n = normalise(&root.to_string_lossy())?;
    let p = normalise(input)?;
    if !p.starts_with(&root_n) {
        return rej(format!(
            "path {input:?} is outside the allowed root {}",
            root_n.display()
        ));
    }
    if !allow_root && p == root_n {
        return rej(format!(
            "path {input:?} is the root itself; choose a folder inside {}",
            root_n.display()
        ));
    }
    if let (Ok(real_root), Ok(real)) = (root_n.canonicalize(), p.canonicalize()) {
        if !real.starts_with(&real_root) {
            return rej(format!(
                "path {input:?} resolves outside the allowed root through a symlink"
            ));
        }
        return Ok(real);
    }
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_plain_names() {
        assert_eq!(hostname("shop.example.com").unwrap(), "shop.example.com");
        assert_eq!(hostname("Shop.Example.COM").unwrap(), "shop.example.com");
        assert_eq!(
            hostname("xn--bcher-kva.example").unwrap(),
            "xn--bcher-kva.example"
        );
        assert!(hostname("host.openshell.internal").is_ok());
    }

    #[test]
    fn rejects_wildcards_ips_ports_and_junk() {
        for bad in [
            "*.example.com",
            "*",
            "shop.*.com",
            "10.0.0.1",
            "127.0.0.1",
            "0.0.0.0",
            "::1",
            "[::1]",
            "2001:db8::1",
            "shop.example.com:8080",
            "https://shop.example.com",
            "shop.example.com/path",
            "user@shop.example.com",
            "shop.example.com.",
            "localhost",
            "a.localhost",
            "shop",
            "",
            "shop example.com",
            "shop.example.com\n",
            "-bad.example.com",
            "bad-.example.com",
            "a..b",
            "shop.example.123",
            "sh_op.example.com",
            "169.254.169.254",
        ] {
            assert!(hostname(bad).is_err(), "should reject {bad:?}");
        }
        let long = format!("{}.com", "a".repeat(64));
        assert!(hostname(&long).is_err());
    }

    #[test]
    fn paths_stay_under_root() {
        let root = Path::new("/srv/mail");
        assert_eq!(
            path_under(root, "/srv/mail/inbox", false).unwrap(),
            PathBuf::from("/srv/mail/inbox")
        );
        assert_eq!(
            path_under(root, "/srv/mail//inbox/./sub", false).unwrap(),
            PathBuf::from("/srv/mail/inbox/sub")
        );
        for bad in [
            "/srv/mail/../etc",
            "/srv/mail/inbox/../../etc",
            "/etc/passwd",
            "/srv/mailbox",
            "/srv",
            "inbox",
            "~/mail",
            "/srv/mail/in box",
            "/srv/mail/inbox;rm",
            "/srv/mail/$HOME",
            "",
        ] {
            assert!(
                path_under(root, bad, false).is_err(),
                "should reject {bad:?}"
            );
        }
        assert!(path_under(root, "/srv/mail", false).is_err());
        assert!(path_under(root, "/srv/mail", true).is_ok());
    }

    #[test]
    fn symlink_escape_is_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        std::fs::create_dir_all(&root).unwrap();
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("link")).unwrap();
        let p = root.join("link");
        assert!(path_under(&root, &p.to_string_lossy(), false).is_err());
    }
}
