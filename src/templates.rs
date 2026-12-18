//! The two errand types and the fixed shape of what a model may fill in.

use crate::validate::Rejection;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrandKind {
    Return,
    Track,
}

impl ErrandKind {
    pub fn parse(s: &str) -> Result<ErrandKind, Rejection> {
        match s {
            "return" => Ok(ErrandKind::Return),
            "track" => Ok(ErrandKind::Track),
            other => Err(Rejection(format!(
                "errand type {other:?} is not one of: return, track"
            ))),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            ErrandKind::Return => "return",
            ErrandKind::Track => "track",
        }
    }

    pub fn title(&self) -> &'static str {
        match self {
            ErrandKind::Return => "Start a return for an order",
            ErrandKind::Track => "Track a package",
        }
    }

    /// What the one allowed host is, in plain words.
    pub fn host_role(&self) -> &'static str {
        match self {
            ErrandKind::Return => "the shop",
            ErrandKind::Track => "the carrier",
        }
    }

    /// OpenShell access preset for the one allowed host.
    pub fn access(&self) -> &'static str {
        match self {
            ErrandKind::Return => "read-write",
            ErrandKind::Track => "read-only",
        }
    }

    pub fn access_words(&self) -> &'static str {
        match self {
            ErrandKind::Return => "it may look pages up and submit forms",
            ErrandKind::Track => "it may only look pages up",
        }
    }
}

/// The only fields a model may supply. Unknown fields are an error.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RawFill {
    pub errand: String,
    pub host: String,
    pub mail_folder: String,
    pub out_folder: String,
}

/// Parse the dispatcher's reply: one JSON object, optionally inside a code fence.
pub fn parse_model_reply(text: &str) -> Result<RawFill, Rejection> {
    let t = text.trim();
    let t = t
        .strip_prefix("```json")
        .or_else(|| t.strip_prefix("```"))
        .unwrap_or(t);
    let t = t.strip_suffix("```").unwrap_or(t).trim();
    let (Some(a), Some(b)) = (t.find('{'), t.rfind('}')) else {
        return Err(Rejection("reply has no JSON object".into()));
    };
    if b < a {
        return Err(Rejection("reply has no JSON object".into()));
    }
    serde_json::from_str::<RawFill>(&t[a..=b])
        .map_err(|e| Rejection(format!("reply is not the expected object: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_plain_and_fenced() {
        let j =
            r#"{"errand":"return","host":"a.example.com","mail_folder":"/m","out_folder":"/o"}"#;
        assert!(parse_model_reply(j).is_ok());
        assert!(parse_model_reply(&format!("```json\n{j}\n```")).is_ok());
    }

    #[test]
    fn unknown_fields_are_an_error() {
        let j = r#"{"errand":"return","host":"a.example.com","mail_folder":"/m","out_folder":"/o","also_allow":"*.evil.com"}"#;
        assert!(parse_model_reply(j).is_err());
    }

    #[test]
    fn only_two_errand_types() {
        assert!(ErrandKind::parse("return").is_ok());
        assert!(ErrandKind::parse("track").is_ok());
        assert!(ErrandKind::parse("buy").is_err());
        assert!(ErrandKind::parse("Return").is_err());
    }

    #[test]
    fn no_object_is_an_error() {
        assert!(parse_model_reply("I think the host is example.com").is_err());
    }
}
