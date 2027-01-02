//! Shared types for multi-format modules (Surge, Loon, Quantumult X, Stash)
//! and extended HTTPS MITM rules.

use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ModuleFormat {
    #[default]
    Surge,
    Loon,
    QuantumultX,
    Stash,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostListOp {
    Replace,
    Append,
    Insert,
}

#[derive(Debug, Clone)]
pub struct HostDirective {
    pub line: usize,
    pub op: HostListOp,
    pub items: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UrlAction {
    Header,
    Redirect302,
    Redirect307,
    Reject,
    Reject200,
    RejectImg,
    RejectDict,
    RejectArray,
}

impl UrlAction {
    pub fn from_name(text: &str) -> Option<Self> {
        match text.to_ascii_lowercase().as_str() {
            "header" | "transparent" => Some(Self::Header),
            "302" => Some(Self::Redirect302),
            "307" => Some(Self::Redirect307),
            "reject" | "reject-drop" | "reject-no-drop" => Some(Self::Reject),
            "reject-200" => Some(Self::Reject200),
            "reject-img" | "reject-tinygif" => Some(Self::RejectImg),
            "reject-dict" => Some(Self::RejectDict),
            "reject-array" => Some(Self::RejectArray),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Header => "header",
            Self::Redirect302 => "302",
            Self::Redirect307 => "307",
            Self::Reject => "reject",
            Self::Reject200 => "reject-200",
            Self::RejectImg => "reject-img",
            Self::RejectDict => "reject-dict",
            Self::RejectArray => "reject-array",
        }
    }

    pub fn rejects(self) -> bool {
        matches!(
            self,
            Self::Reject | Self::Reject200 | Self::RejectImg | Self::RejectDict | Self::RejectArray
        )
    }
}

#[derive(Debug, Clone)]
pub struct UrlRewriteRule {
    pub line: usize,
    pub pattern: String,
    pub head_pattern: Option<String>,
    pub replacement: String,
    pub action: UrlAction,
    pub display: String,
}

#[derive(Debug, Clone)]
pub enum HeaderEdit {
    Add(HeaderName, HeaderValue),
    Replace(HeaderName, HeaderValue),
    Del(HeaderName),
    ReplaceRegex(HeaderName, String, String),
    WholeHeadText(String, String),
}

#[derive(Debug, Clone)]
pub struct HeaderRewriteRule {
    pub line: usize,
    pub response: bool,
    pub pattern: String,
    pub edit: HeaderEdit,
    pub display: String,
}

#[derive(Debug, Clone)]
pub enum JsonOp {
    Add {
        path: Vec<String>,
        value: serde_json::Value,
    },
    Replace {
        path: Vec<String>,
        value: serde_json::Value,
    },
    Set {
        path: Vec<String>,
        value: serde_json::Value,
    },
    Del {
        path: Vec<String>,
    },
}

#[derive(Debug, Clone)]
pub enum BodyAction {
    Replace(Vec<(String, String)>),
    JsonOps(Vec<JsonOp>),
}

#[derive(Debug, Clone)]
pub struct BodyRewriteRule {
    pub line: usize,
    pub response: bool,
    pub pattern: String,
    pub action: BodyAction,
    pub display: String,
}

#[derive(Debug, Clone)]
pub enum MapLocalBody {
    Text(String),
    TinyGif,
    Base64(Vec<u8>),
}

#[derive(Debug, Clone)]
pub struct MapLocalRule {
    pub line: usize,
    pub pattern: String,
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub content_type: String,
    pub body: MapLocalBody,
    pub display: String,
}

#[derive(Debug, Clone)]
pub struct RuleLine {
    pub line: usize,
    pub translated: String,
}

#[derive(Debug, Default)]
pub struct ParsedModule {
    pub format: ModuleFormat,
    pub name: String,
    pub description: String,
    pub arguments: BTreeMap<String, String>,
    pub hosts: Vec<HostDirective>,
    pub skip_verify: bool,
    pub headers: Vec<HeaderRewriteRule>,
    pub url_rewrites: Vec<UrlRewriteRule>,
    pub body_rewrites: Vec<BodyRewriteRule>,
    pub map_locals: Vec<MapLocalRule>,
    pub rules: Vec<RuleLine>,
    pub warnings: Vec<String>,
    pub ignored_sections: Vec<(usize, String)>,
    pub script_lines: Vec<usize>,
    pub has_script_section: bool,
    pub platform_mismatch: bool,
}

impl ParsedModule {
    pub fn has_https(&self) -> bool {
        !self.hosts.is_empty()
            || !self.headers.is_empty()
            || !self.url_rewrites.is_empty()
            || !self.body_rewrites.is_empty()
            || !self.map_locals.is_empty()
    }

    pub fn has_active_items(&self) -> bool {
        !self.rules.is_empty() || self.has_https()
    }
}

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Review {
    pub format: ModuleFormat,
    pub name: String,
    pub description: String,
    pub arguments: BTreeMap<String, String>,
    pub hosts: Vec<String>,
    pub headers: Vec<String>,
    pub url_rewrites: Vec<String>,
    pub body_rewrites: Vec<String>,
    pub map_locals: Vec<String>,
    pub skip_verify_hosts: Vec<String>,
    pub rules: Vec<String>,
    pub warnings: Vec<String>,
    #[serde(rename = "needsHTTPS")]
    pub needs_https: bool,
}
