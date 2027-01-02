//! Extended HTTPS MITM handler implementing `meow_common::conn::HttpsHandler`.
//! Supports Surge/Loon/QX/Stash Header Rewrite (including regex & whole-head),
//! URL Rewrite, Body Rewrite (regex & JSON path ops), Map Local, scoped
//! `skip-server-cert-verify`, RSA-2048 leaf compatibility, and iOS memory bounds.

use crate::surge::parser::{is_protected_header, REGEX_SIZE_LIMIT};
use crate::surge::types::{
    BodyAction, BodyRewriteRule, HeaderEdit, HeaderRewriteRule, HostDirective, HostListOp, JsonOp,
    MapLocalBody, MapLocalRule, UrlAction, UrlRewriteRule,
};
use anyhow::{anyhow, ensure, Context, Result};
use boring::asn1::{Asn1Integer, Asn1Time};
use boring::bn::{BigNum, MsbOption};
use boring::hash::MessageDigest;
use boring::pkcs12::Pkcs12;
use boring::pkey::{PKey, Private};
use boring::rsa::Rsa;
use boring::ssl::{select_next_proto, AlpnError, NameType, SslAcceptor, SslMethod, SslVersion};
use boring::x509::extension::{
    BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
};
use boring::x509::{X509Name, X509};
use bytes::Bytes;
use foreign_types::ForeignType;
use http::{
    header, HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri, Version,
};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper::client::conn::http1::{self, SendRequest};
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use lru::LruCache;
use meow_common::capture::{Capture, Exchange, Stage};
use meow_common::conn::{ClientStream, HttpsHandler, HttpsPolicy, ProxyConn};
use meow_transport::tls::{ConnectTypedError, TlsConfig, TlsLayer};
use parking_lot::Mutex;
use regex::{Regex, RegexBuilder, RegexSet, RegexSetBuilder};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::io;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::{Mutex as AsyncMutex, Semaphore};

type HttpBody = http_body_util::combinators::UnsyncBoxBody<Bytes, io::Error>;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
#[cfg(target_os = "ios")]
const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(not(target_os = "ios"))]
const HEADER_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_HTTP_BUFFER: usize = 64 * 1024;

#[cfg(target_os = "ios")]
const MAX_BODY_REWRITE_BYTES: usize = 512 * 1024;
#[cfg(not(target_os = "ios"))]
const MAX_BODY_REWRITE_BYTES: usize = 4 * 1024 * 1024;

#[cfg(target_os = "ios")]
const MAX_CONCURRENT_BODY_REWRITES: usize = 4;
#[cfg(not(target_os = "ios"))]
const MAX_CONCURRENT_BODY_REWRITES: usize = 16;

const HISTORY_CAPACITY: usize = 256;
static EVENT_SEQ: AtomicU64 = AtomicU64::new(1);

// 1x1 transparent GIF (43 bytes).
const TINY_GIF: &[u8] = &[
    0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xff, 0xff, 0xff, 0x21, 0xf9, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x01, 0x44, 0x00, 0x3b,
];

fn empty_body() -> HttpBody {
    full_body(Bytes::new())
}

fn full_body(data: impl Into<Bytes>) -> HttpBody {
    Full::new(data.into())
        .map_err(|never| match never {})
        .boxed_unsync()
}

fn incoming_body(body: Incoming) -> HttpBody {
    body.map_err(io::Error::other).boxed_unsync()
}

fn dns_name(host: &str) -> &str {
    host.strip_suffix('.').unwrap_or(host)
}

fn same_https_authority(candidate: &str, routed: &str) -> bool {
    let (host, port) = candidate.split_once(':').unwrap_or((candidate, "443"));
    let (expected, expected_port) = routed.split_once(':').unwrap_or((routed, "443"));
    port == expected_port && dns_name(host).eq_ignore_ascii_case(dns_name(expected))
}

#[derive(Default, Clone)]
struct History(Arc<Mutex<VecDeque<Arc<Value>>>>);

impl History {
    fn recent(&self) -> Vec<Value> {
        self.0.lock().iter().map(|item| (**item).clone()).collect()
    }

    fn event(&self, host: &str, phase: &'static str) -> Event<'_> {
        Event {
            history: self,
            start: Instant::now(),
            fields: Some(json!({"host": sanitize_label(host), "phase": phase})),
            result: "cancelled",
        }
    }
}

fn sanitize_label(name: &str) -> String {
    if name.contains("://") || name.contains(['?', '#', '@']) {
        return "[redacted]".into();
    }
    name.chars().filter(|c| !c.is_control()).take(253).collect()
}

struct Event<'a> {
    history: &'a History,
    start: Instant,
    fields: Option<Value>,
    result: &'static str,
}

impl Event<'_> {
    fn finish(&mut self) {
        let Some(mut fields) = self.fields.take() else {
            return;
        };
        fields["result"] = self.result.into();
        fields["duration_us"] = (self.start.elapsed().as_micros() as u64).into();
        fields["time_ms"] = (SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64)
            .into();
        let mut items = self.history.0.lock();
        if items.len() == HISTORY_CAPACITY {
            items.pop_front();
        }
        fields["id"] = EVENT_SEQ.fetch_add(1, Ordering::Relaxed).into();
        items.push_back(Arc::new(fields));
    }
}

impl Drop for Event<'_> {
    fn drop(&mut self) {
        self.finish();
    }
}

/// Local MITM signing authority with shared RSA-2048 leaf key for broad iOS app compatibility.
pub struct MitmAuthority {
    cert: X509,
    key: PKey<Private>,
    leaf_key: PKey<Private>,
    leaves: Mutex<LruCache<String, (Instant, SslAcceptor)>>,
    upstream_roots: Vec<Vec<u8>>,
}

impl MitmAuthority {
    pub fn import(archive: &[u8], passphrase: &str, upstream_pem: Option<&[u8]>) -> Result<Self> {
        let identity = Pkcs12::from_der(archive)?
            .parse2(passphrase)
            .context("cannot open MITM PKCS#12")?;
        let key = identity.pkey.context("missing MITM private key")?;
        let cert = identity.cert.context("missing MITM CA certificate")?;
        ensure!(cert.public_key()?.public_eq(&key), "MITM key mismatch");
        // SAFETY: cert owns a live X509 for the duration of the call.
        ensure!(
            unsafe { boring_sys::X509_check_ca(cert.as_ptr()) } != 0,
            "MITM certificate is not a CA"
        );
        let now = Asn1Time::days_from_now(0)?;
        ensure!(
            cert.not_before() <= now && cert.not_after() > now,
            "MITM CA outside validity period"
        );

        let mut upstream_roots = Vec::new();
        if let Some(pem) = upstream_pem {
            for root in X509::stack_from_pem(pem)? {
                let der = root.to_der()?;
                ensure!(
                    der != cert.to_der()?,
                    "MITM signing CA cannot be an upstream trust anchor"
                );
                upstream_roots.push(der);
            }
            ensure!(
                !upstream_roots.is_empty(),
                "missing upstream CA certificate"
            );
        }

        let leaf_key = PKey::from_rsa(Rsa::generate(2048)?)?;
        Ok(Self {
            cert,
            key,
            leaf_key,
            leaves: Mutex::new(LruCache::new(NonZeroUsize::new(128).unwrap())),
            upstream_roots,
        })
    }

    pub fn certificate(&self) -> &boring::x509::X509Ref {
        &self.cert
    }

    async fn acceptor(self: &Arc<Self>, host: &str) -> Result<SslAcceptor> {
        let host = dns_name(host).to_ascii_lowercase();
        let now = Asn1Time::days_from_now(0)?;
        if let Some((issued, acceptor)) = self.leaves.lock().get(&host) {
            if issued.elapsed() < Duration::from_secs(12 * 3600)
                && acceptor
                    .context()
                    .certificate()
                    .is_some_and(|cert| cert.not_before() <= now && cert.not_after() > now)
            {
                return Ok(acceptor.clone());
            }
        }
        let authority = Arc::clone(self);
        let name = host.clone();
        let leaf = tokio::task::spawn_blocking(move || authority.issue(&name)).await??;
        self.leaves.lock().put(host, (Instant::now(), leaf.clone()));
        Ok(leaf)
    }

    fn issue(&self, host: &str) -> Result<SslAcceptor> {
        let mut subject = X509Name::builder()?;
        subject.append_entry_by_text("O", "ProxyCat")?;
        if host.len() <= 64 {
            subject.append_entry_by_text("CN", host)?;
        }
        let mut cert = X509::builder()?;
        cert.set_version(2)?;
        let mut serial = BigNum::new()?;
        serial.rand(128, MsbOption::ONE, false)?;
        let serial = Asn1Integer::from_bn(&serial)?;
        cert.set_serial_number(&serial)?;
        cert.set_subject_name(&subject.build())?;
        cert.set_issuer_name(self.cert.subject_name())?;
        cert.set_pubkey(&self.leaf_key)?;
        let now = Asn1Time::days_from_now(0)?;
        let limit = Asn1Time::days_from_now(30)?;
        ensure!(
            self.cert.not_before() <= now && self.cert.not_after() > now,
            "MITM CA outside validity period"
        );
        let start = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)?
            .as_secs()
            .saturating_sub(24 * 3600);
        let yesterday = Asn1Time::from_unix(start.try_into()?)?;
        cert.set_not_before(if self.cert.not_before() > yesterday {
            self.cert.not_before()
        } else {
            &yesterday
        })?;
        cert.set_not_after(if self.cert.not_after() < limit {
            self.cert.not_after()
        } else {
            &limit
        })?;
        let constraints = BasicConstraints::new().critical().build()?;
        let usage = KeyUsage::new()
            .critical()
            .digital_signature()
            .key_encipherment()
            .build()?;
        let extended = ExtendedKeyUsage::new().server_auth().build()?;
        cert.append_extension(&constraints)?;
        cert.append_extension(&usage)?;
        cert.append_extension(&extended)?;
        let san = SubjectAlternativeName::new()
            .dns(host)
            .build(&cert.x509v3_context(Some(&self.cert), None))?;
        cert.append_extension(&san)?;
        cert.sign(&self.key, MessageDigest::sha256())?;

        let mut server = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())?;
        server.set_min_proto_version(Some(SslVersion::TLS1_2))?;
        server.set_certificate(&cert.build())?;
        server.set_private_key(&self.leaf_key)?;
        server.check_private_key()?;
        server.set_alpn_select_callback(|_, client| {
            select_next_proto(b"\x08http/1.1", client).ok_or(AlpnError::ALERT_FATAL)
        });
        Ok(server.build())
    }
}

fn compile_host_glob(item: &str) -> Result<(String, bool, bool)> {
    let exclude = item.starts_with('-');
    let pattern = item.strip_prefix('-').unwrap_or(item);
    let (host, port) = if let Some((h, p)) = pattern.rsplit_once(':') {
        let port = if p == "*" {
            0
        } else {
            p.parse::<u16>().context("invalid MITM port")?
        };
        (h, port)
    } else {
        (pattern, 443)
    };
    let host = dns_name(host);
    ensure!(
        !host.is_empty()
            && !host.ends_with('.')
            && host.len() <= 253
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.*?".contains(&b)),
        "invalid MITM hostname"
    );
    let is_catch_all = host == "*" || host == "**";
    let glob = regex::escape(host)
        .replace(r"\*", "[a-z0-9._-]*")
        .replace(r"\?", "[a-z0-9._-]");
    let ports = if port == 0 {
        "[0-9]+".to_owned()
    } else {
        port.to_string()
    };
    Ok((format!(r"\A{glob}:{ports}\z"), !exclude, is_catch_all))
}

#[derive(Default)]
pub struct MitmPolicyBuilder {
    hosts: Vec<(String, bool)>,
    skip_verify_hosts: Vec<String>,
    header_rules: Vec<HeaderRewriteRule>,
    url_rules: Vec<UrlRewriteRule>,
    body_rules: Vec<BodyRewriteRule>,
    map_local_rules: Vec<MapLocalRule>,
}

impl MitmPolicyBuilder {
    pub fn add_host_assignment(&mut self, value: &str) -> Result<()> {
        let directive = HostDirective {
            line: 1,
            op: HostListOp::Replace,
            items: value
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect(),
        };
        self.add_hosts(&directive, false)?;
        Ok(())
    }

    pub fn add_hosts(
        &mut self,
        directive: &HostDirective,
        skip_verify: bool,
    ) -> Result<Vec<String>> {
        if directive.op == HostListOp::Replace {
            self.hosts.clear();
        }
        let start = self.hosts.len();
        let mut added_skip_verify = Vec::new();
        for item in &directive.items {
            ensure!(self.hosts.len() < 4096, "too many MITM hosts");
            let (regex_pat, included, is_catch_all) =
                compile_host_glob(item).with_context(|| format!("line {}", directive.line))?;
            if skip_verify && included && !is_catch_all {
                self.skip_verify_hosts.push(regex_pat.clone());
                added_skip_verify.push(item.clone());
            }
            self.hosts.push((regex_pat, included));
        }
        if directive.op == HostListOp::Insert {
            self.hosts.rotate_left(start);
        }
        Ok(added_skip_verify)
    }

    pub fn add_header(&mut self, rule: HeaderRewriteRule) -> Result<()> {
        ensure!(self.header_rules.len() < 1024, "too many header rules");
        self.header_rules.push(rule);
        Ok(())
    }

    pub fn add_url_rewrite(&mut self, rule: UrlRewriteRule) -> Result<()> {
        ensure!(self.url_rules.len() < 2048, "too many URL rewrite rules");
        self.url_rules.push(rule);
        Ok(())
    }

    pub fn add_body_rewrite(&mut self, rule: BodyRewriteRule) -> Result<()> {
        ensure!(self.body_rules.len() < 1024, "too many body rewrite rules");
        self.body_rules.push(rule);
        Ok(())
    }

    pub fn add_map_local(&mut self, rule: MapLocalRule) -> Result<()> {
        ensure!(
            self.map_local_rules.len() < 1024,
            "too many map-local rules"
        );
        self.map_local_rules.push(rule);
        Ok(())
    }

    pub fn compile(self) -> Result<MitmPolicy> {
        let (host_pats, host_included): (Vec<_>, Vec<_>) = self.hosts.into_iter().unzip();
        let hosts = RegexSetBuilder::new(host_pats)
            .case_insensitive(true)
            .unicode(false)
            .size_limit(REGEX_SIZE_LIMIT)
            .build()
            .map_err(|_| anyhow!("MITM host list exceeds regex limit"))?;

        let skip_verify_hosts = RegexSetBuilder::new(self.skip_verify_hosts)
            .case_insensitive(true)
            .unicode(false)
            .size_limit(REGEX_SIZE_LIMIT)
            .build()
            .map_err(|_| anyhow!("MITM skip-verify host list exceeds regex limit"))?;

        let header_urls =
            RegexSetBuilder::new(self.header_rules.iter().map(|r| r.pattern.as_str()))
                .size_limit(REGEX_SIZE_LIMIT)
                .build()
                .map_err(|_| anyhow!("invalid or oversized header URL regex set"))?;
        let mut headers = Vec::with_capacity(self.header_rules.len());
        for rule in self.header_rules {
            let edit = match rule.edit {
                HeaderEdit::Add(n, v) => CompiledHeaderEdit::Add(n, v),
                HeaderEdit::Replace(n, v) => CompiledHeaderEdit::Replace(n, v),
                HeaderEdit::Del(n) => CompiledHeaderEdit::Del(n),
                HeaderEdit::ReplaceRegex(n, rx, repl) => {
                    let compiled = RegexBuilder::new(&rx)
                        .size_limit(REGEX_SIZE_LIMIT)
                        .build()
                        .map_err(|_| anyhow!("Line {}: invalid header value regex", rule.line))?;
                    CompiledHeaderEdit::ReplaceRegex(n, compiled, repl)
                }
                HeaderEdit::WholeHeadText(rx, repl) => {
                    let compiled = RegexBuilder::new(&rx)
                        .multi_line(true)
                        .size_limit(REGEX_SIZE_LIMIT)
                        .build()
                        .map_err(|_| anyhow!("Line {}: invalid header text regex", rule.line))?;
                    CompiledHeaderEdit::WholeHeadText(compiled, repl)
                }
            };
            headers.push(CompiledHeaderRule {
                response: rule.response,
                edit,
            });
        }

        let url_set = RegexSetBuilder::new(self.url_rules.iter().map(|r| r.pattern.as_str()))
            .size_limit(REGEX_SIZE_LIMIT)
            .build()
            .map_err(|_| anyhow!("invalid or oversized URL rewrite regex set"))?;
        let mut url_rewrites = Vec::with_capacity(self.url_rules.len());
        for rule in self.url_rules {
            let regex = RegexBuilder::new(&rule.pattern)
                .size_limit(REGEX_SIZE_LIMIT)
                .build()
                .map_err(|_| anyhow!("Line {}: invalid URL pattern", rule.line))?;
            let head_regex = match rule.head_pattern {
                Some(h) => Some(
                    RegexBuilder::new(&h)
                        .multi_line(true)
                        .size_limit(REGEX_SIZE_LIMIT)
                        .build()
                        .map_err(|_| {
                            anyhow!("Line {}: invalid header condition regex", rule.line)
                        })?,
                ),
                None => None,
            };
            url_rewrites.push(CompiledUrlRewrite {
                regex,
                head_regex,
                replacement: rule.replacement,
                action: rule.action,
            });
        }

        let body_set = RegexSetBuilder::new(self.body_rules.iter().map(|r| r.pattern.as_str()))
            .size_limit(REGEX_SIZE_LIMIT)
            .build()
            .map_err(|_| anyhow!("invalid or oversized body rewrite regex set"))?;
        let mut body_rewrites = Vec::with_capacity(self.body_rules.len());
        for rule in self.body_rules {
            let action = match rule.action {
                BodyAction::Replace(pairs) => {
                    let mut compiled = Vec::with_capacity(pairs.len());
                    for (rx, repl) in pairs {
                        let re = RegexBuilder::new(&rx)
                            .multi_line(true)
                            .size_limit(REGEX_SIZE_LIMIT)
                            .build()
                            .map_err(|_| anyhow!("Line {}: invalid body regex", rule.line))?;
                        compiled.push((re, repl));
                    }
                    CompiledBodyAction::Replace(compiled)
                }
                BodyAction::JsonOps(ops) => CompiledBodyAction::JsonOps(ops),
            };
            body_rewrites.push(CompiledBodyRewrite {
                response: rule.response,
                action,
            });
        }

        let map_local_set =
            RegexSetBuilder::new(self.map_local_rules.iter().map(|r| r.pattern.as_str()))
                .size_limit(REGEX_SIZE_LIMIT)
                .build()
                .map_err(|_| anyhow!("invalid or oversized map-local regex set"))?;
        let mut map_locals = Vec::with_capacity(self.map_local_rules.len());
        for rule in self.map_local_rules {
            let bytes = match rule.body {
                MapLocalBody::Text(s) => Bytes::from(s.into_bytes()),
                MapLocalBody::TinyGif => Bytes::from_static(TINY_GIF),
                MapLocalBody::Base64(b) => Bytes::from(b),
            };
            let content_type = HeaderValue::from_str(&rule.content_type)
                .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream"));
            map_locals.push(CompiledMapLocal {
                status: rule.status,
                headers: rule.headers,
                content_type,
                body: bytes,
            });
        }

        Ok(MitmPolicy {
            history: History::default(),
            hosts,
            host_included,
            skip_verify_hosts,
            header_urls,
            headers,
            url_set,
            url_rewrites,
            body_set,
            body_rewrites,
            map_local_set,
            map_locals,
        })
    }

    pub fn build(self, authority: Arc<MitmAuthority>) -> Result<HttpsPolicy> {
        let policy = self.compile()?;
        Ok(Some(Arc::new(MitmProcessor {
            authority,
            policy,
            slots: Semaphore::new(32),
            body_slots: Semaphore::new(MAX_CONCURRENT_BODY_REWRITES),
        })))
    }
}

enum CompiledHeaderEdit {
    Add(HeaderName, HeaderValue),
    Replace(HeaderName, HeaderValue),
    Del(HeaderName),
    ReplaceRegex(HeaderName, Regex, String),
    WholeHeadText(Regex, String),
}

struct CompiledHeaderRule {
    response: bool,
    edit: CompiledHeaderEdit,
}

struct CompiledUrlRewrite {
    regex: Regex,
    head_regex: Option<Regex>,
    replacement: String,
    action: UrlAction,
}

enum CompiledBodyAction {
    Replace(Vec<(Regex, String)>),
    JsonOps(Vec<JsonOp>),
}

struct CompiledBodyRewrite {
    response: bool,
    action: CompiledBodyAction,
}

struct CompiledMapLocal {
    status: StatusCode,
    headers: HeaderMap,
    content_type: HeaderValue,
    body: Bytes,
}

pub struct MitmPolicy {
    history: History,
    hosts: RegexSet,
    host_included: Vec<bool>,
    skip_verify_hosts: RegexSet,
    header_urls: RegexSet,
    headers: Vec<CompiledHeaderRule>,
    url_set: RegexSet,
    url_rewrites: Vec<CompiledUrlRewrite>,
    body_set: RegexSet,
    body_rewrites: Vec<CompiledBodyRewrite>,
    map_local_set: RegexSet,
    map_locals: Vec<CompiledMapLocal>,
}

impl MitmPolicy {
    fn selected(&self, host: &str, port: u16) -> Option<bool> {
        if !meow_common::is_valid_host(host)
            || host.parse::<std::net::IpAddr>().is_ok()
            || host.contains(':')
        {
            return None;
        }
        self.hosts
            .matches(&format!("{}:{port}", dns_name(host)))
            .into_iter()
            .next()
            .map(|i| self.host_included[i])
    }

    fn matches(&self, host: &str, port: u16) -> bool {
        let selected = self.selected(host, port);
        if let Some(included) = selected {
            let mut event = self.history.event(host, "hostname");
            event.result = if included { "matched" } else { "excluded" };
        }
        selected == Some(true)
    }

    fn should_skip_verify(&self, host: &str, port: u16) -> bool {
        self.skip_verify_hosts
            .is_match(&format!("{}:{port}", dns_name(host)))
    }

    fn rewrite_request_headers(&self, url: &str, request: &mut Request<HttpBody>) -> Result<()> {
        for idx in self.header_urls.matches(url) {
            let rule = &self.headers[idx];
            if rule.response {
                continue;
            }
            let method = request.method().clone();
            let uri = request.uri().clone();
            let version = request.version();
            apply_header_edit(
                request.headers_mut(),
                &rule.edit,
                Some((&method, &uri, version)),
            )?;
        }
        check_headers(request.headers())
    }

    fn rewrite_response_headers(&self, url: &str, response: &mut Response<HttpBody>) -> Result<()> {
        for idx in self.header_urls.matches(url) {
            let rule = &self.headers[idx];
            if !rule.response {
                continue;
            }
            apply_header_edit(response.headers_mut(), &rule.edit, None)?;
        }
        check_headers(response.headers())
    }

    fn match_url_rewrite(
        &self,
        url: &str,
        request: &Request<HttpBody>,
    ) -> Option<UrlRewriteOutcome> {
        let mut head_cache: Option<String> = None;
        for idx in self.url_set.matches(url) {
            let rule = &self.url_rewrites[idx];
            if let Some(head_re) = &rule.head_regex {
                let head = head_cache.get_or_insert_with(|| {
                    format_request_head(
                        request.method(),
                        request.uri(),
                        request.version(),
                        request.headers(),
                    )
                });
                if !head_re.is_match(head) {
                    continue;
                }
            }
            let target = if rule.action.rejects() {
                String::new()
            } else {
                rule.regex
                    .replace(url, rule.replacement.as_str())
                    .into_owned()
            };
            return Some(UrlRewriteOutcome {
                action: rule.action,
                target,
            });
        }
        None
    }

    fn match_map_local(&self, url: &str) -> Option<&CompiledMapLocal> {
        self.map_local_set
            .matches(url)
            .into_iter()
            .next()
            .map(|idx| &self.map_locals[idx])
    }

    fn matching_body_rules(&self, url: &str, response: bool) -> Vec<usize> {
        self.body_set
            .matches(url)
            .into_iter()
            .filter(|&i| self.body_rewrites[i].response == response)
            .collect()
    }
}

struct UrlRewriteOutcome {
    action: UrlAction,
    target: String,
}

fn format_request_head(
    method: &Method,
    uri: &Uri,
    version: Version,
    headers: &HeaderMap,
) -> String {
    let ver = match version {
        Version::HTTP_10 => "HTTP/1.0",
        Version::HTTP_2 => "HTTP/2",
        _ => "HTTP/1.1",
    };
    let mut out = format!("{method} {uri} {ver}\r\n");
    for (k, v) in headers {
        if let Ok(val) = v.to_str() {
            out.push_str(k.as_str());
            out.push_str(": ");
            out.push_str(val);
            out.push_str("\r\n");
        }
    }
    out
}

fn apply_header_edit(
    headers: &mut HeaderMap,
    edit: &CompiledHeaderEdit,
    req_line: Option<(&Method, &Uri, Version)>,
) -> Result<()> {
    match edit {
        CompiledHeaderEdit::Del(name) => {
            headers.remove(name);
        }
        CompiledHeaderEdit::Replace(name, value) => {
            if headers.contains_key(name) {
                headers.try_insert(name, value.clone())?;
            }
        }
        CompiledHeaderEdit::Add(name, value) => {
            headers.try_append(name, value.clone())?;
        }
        CompiledHeaderEdit::ReplaceRegex(name, regex, repl) => {
            let existing: Vec<HeaderValue> = headers.get_all(name).iter().cloned().collect();
            if !existing.is_empty() {
                headers.remove(name);
                for val in existing {
                    if let Ok(text) = val.to_str() {
                        let replaced = regex.replace_all(text, repl.as_str());
                        if let Ok(new_val) = HeaderValue::from_str(&replaced) {
                            headers.try_append(name, new_val)?;
                            continue;
                        }
                    }
                    headers.try_append(name, val)?;
                }
            }
        }
        CompiledHeaderEdit::WholeHeadText(regex, repl) => {
            let unescaped_repl = repl.replace("\\r\\n", "\r\n").replace("\\n", "\r\n");
            let text = if let Some((m, u, v)) = req_line {
                format_request_head(m, u, v, headers)
            } else {
                let mut s = String::new();
                for (k, v) in headers.iter() {
                    if let Ok(val) = v.to_str() {
                        s.push_str(k.as_str());
                        s.push_str(": ");
                        s.push_str(val);
                        s.push_str("\r\n");
                    }
                }
                s
            };
            let replaced = regex.replace_all(&text, unescaped_repl.as_str());
            if replaced == text {
                return Ok(());
            }
            let mut next = HeaderMap::new();
            // Keep protected framing/routing headers intact.
            for (k, v) in headers.iter() {
                if is_protected_header(k.as_str()) {
                    next.try_append(k.clone(), v.clone())?;
                }
            }
            for (idx, line) in replaced.lines().enumerate() {
                if idx == 0 && req_line.is_some() && !line.contains(':') {
                    continue;
                }
                let Some((k, v)) = line.split_once(':') else {
                    continue;
                };
                let k = k.trim();
                if is_protected_header(k) {
                    continue;
                }
                if let (Ok(name), Ok(val)) = (
                    HeaderName::from_bytes(k.as_bytes()),
                    HeaderValue::from_str(v.trim()),
                ) {
                    next.try_append(name, val)?;
                }
            }
            *headers = next;
        }
    }
    Ok(())
}

fn check_headers(headers: &HeaderMap) -> Result<()> {
    ensure!(
        headers
            .iter()
            .map(|(k, v)| k.as_str().len() + v.len() + 4)
            .sum::<usize>()
            <= 65536,
        "rewritten headers too large"
    );
    Ok(())
}

fn apply_body_rules(text: &str, rules: &[&CompiledBodyRewrite]) -> Option<String> {
    let mut current = text.to_owned();
    let mut changed = false;
    for rule in rules {
        match &rule.action {
            CompiledBodyAction::Replace(pairs) => {
                for (regex, repl) in pairs {
                    let next = regex.replace_all(&current, repl.as_str());
                    if next != current {
                        current = next.into_owned();
                        changed = true;
                    }
                }
            }
            CompiledBodyAction::JsonOps(ops) => {
                if let Ok(mut json_val) = serde_json::from_str::<Value>(&current) {
                    let mut json_changed = false;
                    for op in ops {
                        json_changed |= apply_json_op(&mut json_val, op);
                    }
                    if json_changed {
                        if let Ok(serialized) = serde_json::to_string(&json_val) {
                            current = serialized;
                            changed = true;
                        }
                    }
                }
            }
        }
    }
    changed.then_some(current)
}

fn apply_json_op(root: &mut Value, op: &JsonOp) -> bool {
    match op {
        JsonOp::Del { path } => json_delete(root, path),
        JsonOp::Replace { path, value } => {
            json_set(root, path, value.clone(), JsonSetMode::Replace)
        }
        JsonOp::Add { path, value } => json_set(root, path, value.clone(), JsonSetMode::Add),
        JsonOp::Set { path, value } => json_set(root, path, value.clone(), JsonSetMode::Always),
    }
}

#[derive(Clone, Copy)]
enum JsonSetMode {
    Add,
    Replace,
    Always,
}

fn json_delete(root: &mut Value, path: &[String]) -> bool {
    if path.is_empty() {
        return false;
    }
    let mut cur = root;
    for seg in &path[..path.len() - 1] {
        match cur {
            Value::Object(map) => {
                let Some(next) = map.get_mut(seg) else {
                    return false;
                };
                cur = next;
            }
            _ => return false,
        }
    }
    match cur {
        Value::Object(map) => map.remove(&path[path.len() - 1]).is_some(),
        _ => false,
    }
}

fn json_set(root: &mut Value, path: &[String], value: Value, mode: JsonSetMode) -> bool {
    if path.is_empty() {
        return false;
    }
    let mut cur = root;
    for seg in &path[..path.len() - 1] {
        match cur {
            Value::Object(map) => {
                cur = map
                    .entry(seg.clone())
                    .or_insert_with(|| Value::Object(serde_json::Map::new()));
            }
            _ => return false,
        }
    }
    let Value::Object(map) = cur else {
        return false;
    };
    let leaf = &path[path.len() - 1];
    match mode {
        JsonSetMode::Add => {
            if map.get(leaf).is_some_and(|v| !v.is_null()) {
                return false;
            }
        }
        JsonSetMode::Replace => {
            if !map.contains_key(leaf) {
                return false;
            }
        }
        JsonSetMode::Always => {}
    }
    map.insert(leaf.clone(), value);
    true
}

struct MitmProcessor {
    authority: Arc<MitmAuthority>,
    policy: MitmPolicy,
    slots: Semaphore,
    body_slots: Semaphore,
}

#[async_trait::async_trait]
impl HttpsHandler for MitmProcessor {
    fn matches(&self, host: &str, port: u16) -> bool {
        self.policy.matches(host, port)
    }

    fn recent_events(&self) -> Vec<Value> {
        self.policy.history.recent()
    }

    async fn serve(
        &self,
        host: &str,
        port: u16,
        client: &mut dyn ClientStream,
        remote: Box<dyn ProxyConn>,
    ) -> io::Result<()> {
        let mut event = self.policy.history.event(host, "tls");
        let _slot = tokio::time::timeout(HANDSHAKE_TIMEOUT, self.slots.acquire())
            .await
            .inspect_err(|_| event.result = "session-limit")
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "MITM connection limit"))?
            .map_err(io::Error::other)?;
        self.process(host, port, client, remote, &mut event)
            .await
            .map_err(io::Error::other)
    }
}

impl MitmProcessor {
    async fn process(
        &self,
        host: &str,
        port: u16,
        client: &mut dyn ClientStream,
        remote: Box<dyn ProxyConn>,
        event: &mut Event<'_>,
    ) -> Result<()> {
        if self.policy.selected(host, port) != Some(true) {
            event.result = "outside-policy";
            anyhow::bail!("host outside MITM policy");
        }
        let host = dns_name(host);
        let skip_verify = self.policy.should_skip_verify(host, port);
        let (client, upstream) = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
            let acceptor = self
                .authority
                .acceptor(host)
                .await
                .inspect_err(|_| event.result = "leaf-failed")?;
            let client = tokio_boring::accept(&acceptor, client)
                .await
                .inspect_err(|_| event.result = "client-tls-failed")
                .map_err(|_| anyhow!("MITM client TLS handshake failed"))?;
            if client
                .ssl()
                .servername(NameType::HOST_NAME)
                .is_some_and(|sni| !dns_name(sni).eq_ignore_ascii_case(host))
            {
                event.result = "sni-mismatch";
                anyhow::bail!("MITM SNI mismatch");
            }
            let mut tls = TlsConfig::new(host);
            tls.alpn.push("http/1.1".to_owned());
            tls.skip_cert_verify = skip_verify;
            tls.additional_roots
                .clone_from(&self.authority.upstream_roots);
            let upstream = TlsLayer::new(&tls)
                .inspect_err(|_| event.result = "upstream-tls-failed")?
                .connect_typed(remote)
                .await
                .inspect_err(|_| event.result = "upstream-tls-failed")
                .map_err(ConnectTypedError::into_transport)
                .context("MITM upstream TLS handshake failed")?;
            Ok::<_, anyhow::Error>((client, upstream))
        })
        .await
        .inspect_err(|_| event.result = "handshake-timeout")
        .context("MITM handshake timeout")??;
        event.result = "established";
        event.finish();

        let (sender, upstream) = http1::Builder::new()
            .max_buf_size(MAX_HTTP_BUFFER)
            .handshake(TokioIo::new(upstream))
            .await?;
        let origin = Origin {
            host,
            authority: if port == 443 {
                host.to_owned()
            } else {
                format!("{host}:{port}")
            },
            policy: &self.policy,
            body_slots: &self.body_slots,
            sender: AsyncMutex::new(sender),
        };
        let service = service_fn(|req| origin.forward(req));
        let server = hyper::server::conn::http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(HEADER_TIMEOUT)
            .max_buf_size(MAX_HTTP_BUFFER)
            .serve_connection(TokioIo::new(client), service);
        tokio::pin!(server);
        tokio::select! {
            result = &mut server => result?,
            result = upstream => {
                server.as_mut().graceful_shutdown();
                let drained = server.await;
                result?;
                drained?;
            }
        }
        Ok(())
    }
}

struct Origin<'a> {
    host: &'a str,
    authority: String,
    policy: &'a MitmPolicy,
    body_slots: &'a Semaphore,
    sender: AsyncMutex<SendRequest<HttpBody>>,
}

impl Origin<'_> {
    async fn forward(&self, request: Request<Incoming>) -> Result<Response<HttpBody>> {
        ensure!(
            request.method() != Method::CONNECT
                && request.uri().authority().is_none()
                && request.uri().scheme().is_none()
                && request.uri().path().starts_with('/'),
            "expected origin-form HTTPS request"
        );
        let mut hosts = request.headers().get_all(header::HOST).iter();
        let host = hosts.next().context("missing Host")?.to_str()?;
        ensure!(
            hosts.next().is_none() && same_https_authority(host, &self.authority),
            "MITM Host mismatch"
        );
        let mut url = format!("https://{}{}", self.authority, request.uri());
        let mut request = request.map(incoming_body);
        let exchange = capture_begin(self.host, &url, &mut request);
        strip_hop_headers(request.version(), request.headers_mut())?;

        // 1. Request header rewrites run first (matching Surge/Concord order).
        self.policy.rewrite_request_headers(&url, &mut request)?;

        // 2. URL rewrite (reject, 302/307 redirect, or same-origin transparent path rewrite).
        if let Some(outcome) = self.policy.match_url_rewrite(&url, &request) {
            if let Some(mut synthetic) =
                build_url_rewrite_response(&outcome, &self.authority, &mut request, &mut url)?
            {
                if let Some(ex) = &exchange {
                    capture_observe_response(ex, Stage::Response, &mut synthetic);
                }
                return Ok(synthetic);
            }
        }

        // 3. Map Local short-circuits upstream with synthetic local response.
        if let Some(local) = self.policy.match_map_local(&url) {
            let mut resp = build_map_local_response(local)?;
            if let Some(ex) = &exchange {
                capture_observe_response(ex, Stage::Response, &mut resp);
            }
            return Ok(resp);
        }

        // 4. Request body rewrites (bounded by iOS memory limit).
        let req_body_indices = self.policy.matching_body_rules(&url, false);
        if !req_body_indices.is_empty()
            && is_identity_encoding(request.headers())
            && !is_grpc(request.headers())
        {
            let rules: Vec<&CompiledBodyRewrite> = req_body_indices
                .iter()
                .map(|&i| &self.policy.body_rewrites[i])
                .collect();
            maybe_rewrite_request_body(&mut request, &rules, self.body_slots).await?;
        }

        // 5. If response body rules match, request identity encoding from upstream.
        let resp_body_indices = self.policy.matching_body_rules(&url, true);
        if !resp_body_indices.is_empty() && !is_grpc(request.headers()) {
            request.headers_mut().insert(
                header::ACCEPT_ENCODING,
                HeaderValue::from_static("identity"),
            );
        }

        if let Some(ex) = &exchange {
            capture_observe_request(ex, Stage::UpstreamRequest, &url, &mut request);
        }

        let mut sender = self.sender.lock().await;
        sender.ready().await?;
        let mut response = sender.send_request(request).await?.map(incoming_body);
        if let Some(ex) = &exchange {
            capture_observe_response(ex, Stage::OriginResponse, &mut response);
        }

        let close_delimited = !response.body().is_end_stream()
            && !response.headers().contains_key(header::CONTENT_LENGTH)
            && !response.headers().contains_key(header::TRANSFER_ENCODING);
        let close = strip_hop_headers(response.version(), response.headers_mut())?;

        // 6. Response header rewrites.
        self.policy.rewrite_response_headers(&url, &mut response)?;

        // 7. Response body rewrites (bounded with stream-through fallback on overflow).
        if !resp_body_indices.is_empty()
            && is_identity_encoding(response.headers())
            && !is_grpc(response.headers())
        {
            let rules: Vec<&CompiledBodyRewrite> = resp_body_indices
                .iter()
                .map(|&i| &self.policy.body_rewrites[i])
                .collect();
            maybe_rewrite_response_body(&mut response, &rules, self.body_slots).await?;
        }

        if close || close_delimited {
            response
                .headers_mut()
                .insert(header::CONNECTION, HeaderValue::from_static("close"));
        }
        if let Some(ex) = &exchange {
            capture_observe_response(ex, Stage::Response, &mut response);
        }
        Ok(response)
    }
}

fn build_url_rewrite_response(
    outcome: &UrlRewriteOutcome,
    authority: &str,
    request: &mut Request<HttpBody>,
    url: &mut String,
) -> Result<Option<Response<HttpBody>>> {
    let make = |status: StatusCode,
                content_type: Option<&'static str>,
                body: Bytes|
     -> Result<Response<HttpBody>> {
        let mut builder = Response::builder()
            .status(status)
            .header(header::CONTENT_LENGTH, body.len());
        if let Some(ct) = content_type {
            builder = builder.header(header::CONTENT_TYPE, ct);
        }
        Ok(builder.body(full_body(body))?)
    };
    match outcome.action {
        UrlAction::Reject => Ok(Some(make(StatusCode::NOT_FOUND, None, Bytes::new())?)),
        UrlAction::Reject200 => Ok(Some(make(StatusCode::OK, None, Bytes::new())?)),
        UrlAction::RejectImg => Ok(Some(make(
            StatusCode::OK,
            Some("image/gif"),
            Bytes::from_static(TINY_GIF),
        )?)),
        UrlAction::RejectDict => Ok(Some(make(
            StatusCode::OK,
            Some("application/json"),
            Bytes::from_static(b"{}"),
        )?)),
        UrlAction::RejectArray => Ok(Some(make(
            StatusCode::OK,
            Some("application/json"),
            Bytes::from_static(b"[]"),
        )?)),
        UrlAction::Redirect302 | UrlAction::Redirect307 => {
            let status = if outcome.action == UrlAction::Redirect302 {
                StatusCode::FOUND
            } else {
                StatusCode::TEMPORARY_REDIRECT
            };
            let location = HeaderValue::from_str(&outcome.target)
                .context("invalid redirect Location header")?;
            let resp = Response::builder()
                .status(status)
                .header(header::LOCATION, location)
                .header(header::CONTENT_LENGTH, 0)
                .body(empty_body())?;
            Ok(Some(resp))
        }
        UrlAction::Header => {
            let prefix = format!("https://{authority}");
            if let Some(path_and_query) = outcome.target.strip_prefix(&prefix) {
                let pq = if path_and_query.is_empty() {
                    "/"
                } else {
                    path_and_query
                };
                if let Ok(new_uri) = pq.parse::<Uri>() {
                    *request.uri_mut() = new_uri;
                    *url = format!("{prefix}{pq}");
                    return Ok(None);
                }
            }
            // Cross-origin transparent rewrite falls back cleanly to 302 redirect.
            let location =
                HeaderValue::from_str(&outcome.target).context("invalid rewrite target URL")?;
            let resp = Response::builder()
                .status(StatusCode::FOUND)
                .header(header::LOCATION, location)
                .header(header::CONTENT_LENGTH, 0)
                .body(empty_body())?;
            Ok(Some(resp))
        }
    }
}

fn build_map_local_response(local: &CompiledMapLocal) -> Result<Response<HttpBody>> {
    let mut builder = Response::builder().status(local.status);
    let mut has_ct = false;
    for (k, v) in &local.headers {
        if k == header::CONTENT_TYPE {
            has_ct = true;
        }
        if !is_protected_header(k.as_str()) {
            builder = builder.header(k, v);
        }
    }
    if !has_ct {
        builder = builder.header(header::CONTENT_TYPE, local.content_type.clone());
    }
    builder = builder.header(header::CONTENT_LENGTH, local.body.len());
    Ok(builder.body(full_body(local.body.clone()))?)
}

fn is_grpc(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.to_ascii_lowercase().starts_with("application/grpc"))
}

fn is_identity_encoding(headers: &HeaderMap) -> bool {
    let mut all = headers.get_all(header::CONTENT_ENCODING).iter();
    match (all.next(), all.next()) {
        (None, _) => true,
        (Some(val), None) => val
            .to_str()
            .ok()
            .is_some_and(|s| s.trim().is_empty() || s.trim().eq_ignore_ascii_case("identity")),
        _ => false,
    }
}

fn declared_content_length(headers: &HeaderMap) -> Option<usize> {
    headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
}

async fn read_bounded(body: &mut HttpBody, limit: usize) -> io::Result<Option<Vec<u8>>> {
    let mut buf = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame?;
        if let Some(data) = frame.data_ref() {
            if buf.len().saturating_add(data.len()) > limit {
                // Restore buffered bytes + current chunk + unread tail via ReplayBody.
                buf.extend_from_slice(data);
                let tail = std::mem::replace(body, empty_body());
                *body = ReplayBody {
                    head: Some(Bytes::from(buf)),
                    tail,
                }
                .boxed_unsync();
                return Ok(None);
            }
            buf.extend_from_slice(data);
        }
    }
    Ok(Some(buf))
}

async fn maybe_rewrite_request_body(
    request: &mut Request<HttpBody>,
    rules: &[&CompiledBodyRewrite],
    body_slots: &Semaphore,
) -> Result<()> {
    if declared_content_length(request.headers()).is_some_and(|n| n > MAX_BODY_REWRITE_BYTES) {
        return Ok(());
    }
    let Ok(_permit) = body_slots.try_acquire() else {
        return Ok(());
    };
    let Some(bytes) = read_bounded(request.body_mut(), MAX_BODY_REWRITE_BYTES).await? else {
        return Ok(());
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        *request.body_mut() = full_body(bytes);
        return Ok(());
    };
    if let Some(rewritten) = apply_body_rules(text, rules) {
        let data = Bytes::from(rewritten.into_bytes());
        request.headers_mut().remove(header::TRANSFER_ENCODING);
        request.headers_mut().insert(
            header::CONTENT_LENGTH,
            HeaderValue::from_str(&data.len().to_string())?,
        );
        *request.body_mut() = full_body(data);
    } else {
        *request.body_mut() = full_body(bytes);
    }
    Ok(())
}

async fn maybe_rewrite_response_body(
    response: &mut Response<HttpBody>,
    rules: &[&CompiledBodyRewrite],
    body_slots: &Semaphore,
) -> Result<()> {
    if declared_content_length(response.headers()).is_some_and(|n| n > MAX_BODY_REWRITE_BYTES) {
        return Ok(());
    }
    let Ok(_permit) = body_slots.try_acquire() else {
        return Ok(());
    };
    let Some(bytes) = read_bounded(response.body_mut(), MAX_BODY_REWRITE_BYTES).await? else {
        return Ok(());
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        *response.body_mut() = full_body(bytes);
        return Ok(());
    };
    if let Some(rewritten) = apply_body_rules(text, rules) {
        let data = Bytes::from(rewritten.into_bytes());
        response.headers_mut().remove(header::TRANSFER_ENCODING);
        response.headers_mut().insert(
            header::CONTENT_LENGTH,
            HeaderValue::from_str(&data.len().to_string())?,
        );
        *response.body_mut() = full_body(data);
    } else {
        *response.body_mut() = full_body(bytes);
    }
    Ok(())
}

struct ReplayBody {
    head: Option<Bytes>,
    tail: HttpBody,
}

impl Body for ReplayBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        if let Some(chunk) = self.head.take() {
            if !chunk.is_empty() {
                return Poll::Ready(Some(Ok(Frame::data(chunk))));
            }
        }
        Pin::new(&mut self.tail).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.head.is_none() && self.tail.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.tail.size_hint()
    }
}

fn capture_begin(host: &str, url: &str, request: &mut Request<HttpBody>) -> Option<Arc<Exchange>> {
    let exchange = Capture::current()?.begin(host, request.method().as_str(), url)?;
    capture_observe_request(&exchange, Stage::Request, url, request);
    Some(exchange)
}

fn capture_observe_request(
    exchange: &Arc<Exchange>,
    stage: Stage,
    url: &str,
    request: &mut Request<HttpBody>,
) {
    exchange.head(
        stage,
        Some(url),
        None,
        request
            .headers()
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_bytes())),
    );
    capture_observe(exchange, stage, request.body_mut());
}

fn capture_observe_response(
    exchange: &Arc<Exchange>,
    stage: Stage,
    response: &mut Response<HttpBody>,
) {
    exchange.head(
        stage,
        None,
        Some(response.status().as_u16()),
        response
            .headers()
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_bytes())),
    );
    capture_observe(exchange, stage, response.body_mut());
}

fn capture_observe(exchange: &Arc<Exchange>, stage: Stage, body: &mut HttpBody) {
    if body.is_end_stream() {
        exchange.finish(stage);
    } else {
        let inner = std::mem::replace(body, empty_body());
        *body = ObservedBody {
            exchange: Arc::clone(exchange),
            stage,
            inner,
        }
        .boxed_unsync();
    }
}

struct ObservedBody {
    inner: HttpBody,
    exchange: Arc<Exchange>,
    stage: Stage,
}

impl Body for ObservedBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let result = std::task::ready!(Pin::new(&mut self.inner).poll_frame(cx));
        match &result {
            Some(Ok(frame)) => {
                if let Some(bytes) = frame.data_ref() {
                    self.exchange.data(self.stage, bytes);
                }
                if self.inner.is_end_stream() {
                    self.exchange.finish(self.stage);
                }
            }
            None => self.exchange.finish(self.stage),
            Some(Err(_)) => {}
        }
        Poll::Ready(result)
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
}

fn strip_hop_headers(version: Version, headers: &mut HeaderMap) -> Result<bool> {
    ensure!(
        !headers.contains_key(header::UPGRADE),
        "HTTP upgrade unsupported"
    );
    let mut nominated = Vec::new();
    let mut keep_alive = version == Version::HTTP_11;
    let mut close = false;
    for connection in headers.get_all(header::CONNECTION) {
        for item in connection
            .to_str()?
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let name: HeaderName = item.parse()?;
            close |= name == "close";
            keep_alive |= name == "keep-alive";
            ensure!(
                !matches!(
                    name,
                    header::HOST | header::CONTENT_LENGTH | header::TRANSFER_ENCODING
                ),
                "invalid connection option"
            );
            nominated.push(name);
        }
    }
    for name in nominated {
        headers.remove(name);
    }
    for name in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
    ] {
        headers.remove(name);
    }
    Ok(close || !keep_alive)
}
