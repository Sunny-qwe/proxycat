//! Multi-format module parser supporting Surge (.sgmodule), Loon (.plugin/.lpx),
//! Quantumult X (.conf/.snippet/.js header), and Stash (.stoverride YAML).

use crate::surge::parser_stash;
use crate::surge::types::{
    BodyAction, BodyRewriteRule, HeaderEdit, HeaderRewriteRule, HostDirective, HostListOp, JsonOp,
    MapLocalBody, MapLocalRule, ModuleFormat, ParsedModule, RuleLine, UrlAction, UrlRewriteRule,
};
use anyhow::{anyhow, bail, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use regex::RegexBuilder;
use std::collections::BTreeMap;

pub(crate) const MAX_SOURCE_BYTES: usize = 2 << 20;
const MAX_LINE_BYTES: usize = 64 * 1024;
const MAX_EXPANDED_BYTES: usize = 4 << 20;
pub(crate) const REGEX_SIZE_LIMIT: usize = 2 << 20;

const LOON_SECTIONS: [&str; 4] = ["rewrite", "argument", "remote rule", "plugin"];
const QX_SECTIONS: [&str; 6] = [
    "rewrite_local",
    "filter_local",
    "task_local",
    "rewrite_remote",
    "filter_remote",
    "server_remote",
];
const QX_MITM_KEYS: [&str; 6] = [
    "hostname",
    "skip_dst_ip",
    "skip_src_ip",
    "skip_validating_cert",
    "passphrase",
    "p12",
];
const QX_FILTERS: [(&str, &str); 10] = [
    ("host", "DOMAIN"),
    ("host-suffix", "DOMAIN-SUFFIX"),
    ("host-keyword", "DOMAIN-KEYWORD"),
    ("host-wildcard", "DOMAIN-WILDCARD"),
    ("ip-cidr", "IP-CIDR"),
    ("ip6-cidr", "IP-CIDR6"),
    ("geoip", "GEOIP"),
    ("ip-asn", "IP-ASN"),
    ("user-agent", "USER-AGENT"),
    ("final", "FINAL"),
];
const QX_INTERFACE_OPTS: [&str; 4] = [
    "force-cellular",
    "multi-interface",
    "multi-interface-balance",
    "via-interface",
];
const QX_SCRIPTS: [&str; 6] = [
    "script-request-header",
    "script-request-body",
    "script-response-header",
    "script-response-body",
    "script-echo-response",
    "script-analyze-echo-response",
];

pub fn parse(source: &str, values: &BTreeMap<String, String>, os: &str) -> Result<ParsedModule> {
    ensure!(
        !source.is_empty() && source.len() <= MAX_SOURCE_BYTES,
        "Expected a module up to 2 MiB"
    );
    let text = source.trim_start_matches('\u{feff}');
    let raw_lines: Vec<&str> = text.lines().collect();
    for (idx, line) in raw_lines.iter().enumerate() {
        ensure!(line.len() <= MAX_LINE_BYTES, "Line {}: too long", idx + 1);
    }

    if let Some(module) = parser_stash::try_parse_stash(text, &raw_lines, values)? {
        return finalize_module(module);
    }

    let js_bounds = js_header_comment_bounds(&raw_lines);
    let effective_lines: Vec<(usize, &str)> = match js_bounds {
        Some((open, close)) => raw_lines
            .iter()
            .enumerate()
            .filter(|&(i, _)| i > open && i < close)
            .map(|(i, l)| (i + 1, l.trim()))
            .collect(),
        None => raw_lines
            .iter()
            .enumerate()
            .map(|(i, l)| (i + 1, l.trim()))
            .collect(),
    };

    let mut module = ParsedModule::default();
    let mut defaults: BTreeMap<String, String> = BTreeMap::new();
    let mut has_sections = false;
    let mut in_argument_section = false;

    // Pass 1: detect format, metadata, platform checks, and declared arguments.
    for &(line_no, line) in &effective_lines {
        if let Some(sec) = parse_section_header(line) {
            has_sections = true;
            let lower = sec.to_ascii_lowercase();
            in_argument_section = lower == "argument";
            if LOON_SECTIONS.contains(&lower.as_str()) {
                module.format = ModuleFormat::Loon;
            } else if QX_SECTIONS.contains(&lower.as_str()) {
                module.format = ModuleFormat::QuantumultX;
            }
            continue;
        }
        if in_argument_section && !is_comment(line) {
            if let Some((name, default)) = parse_loon_argument(line) {
                defaults.entry(name).or_insert(default);
            }
            continue;
        }
        if !has_sections {
            if let Some(meta) = line.strip_prefix("#!") {
                let Some((key, value)) = meta.split_once('=') else {
                    if js_bounds.is_some() {
                        continue;
                    }
                    bail!("Line {line_no}: malformed metadata");
                };
                let key_lower = key.trim().to_ascii_lowercase();
                let value = value.trim();
                match key_lower.as_str() {
                    "name" if module.name.is_empty() => module.name = value.to_owned(),
                    "desc" if module.description.is_empty() => {
                        module.description = value.replace("\\n", "\n");
                    }
                    "system" => {
                        module.platform_mismatch |=
                            !value.split(',').any(|item| same_system(item.trim(), os));
                    }
                    "requirement" => {
                        if let Some(holds) = eval_requirement(value, os) {
                            module.platform_mismatch |= !holds;
                        }
                    }
                    "arguments" => {
                        for entry in value.split(',') {
                            let (name, default) = entry.split_once(':').unwrap_or((entry, ""));
                            let name = name.trim();
                            ensure!(
                                !name.is_empty()
                                    && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'),
                                "Line {line_no}: invalid argument name"
                            );
                            ensure!(
                                defaults
                                    .insert(name.to_owned(), default.trim().to_owned())
                                    .is_none(),
                                "Line {line_no}: duplicate argument"
                            );
                        }
                    }
                    _ => {}
                }
            } else if !is_comment(line) {
                if qx_line_kind(line).is_some() {
                    module.format = ModuleFormat::QuantumultX;
                } else if js_bounds.is_none() {
                    bail!("Line {line_no}: expected section header");
                }
            }
        }
    }

    ensure!(
        has_sections || module.format == ModuleFormat::QuantumultX,
        "Line 1: expected section header"
    );
    ensure!(
        !module.platform_mismatch,
        "This module targets another platform"
    );

    module.arguments = defaults.clone();
    let mut resolved = defaults;
    for (key, value) in values {
        let slot = resolved
            .get_mut(key.as_str())
            .context("undeclared module argument")?;
        ensure!(
            !value.contains(['\r', '\n', '\0']),
            "invalid argument value"
        );
        *slot = value.clone();
    }

    // Pass 2: parse sections and directives.
    enum Section {
        None,
        Rule,
        Mitm,
        HeaderRewrite,
        UrlRewrite,
        BodyRewrite,
        MapLocal,
        LoonRewrite,
        LoonArgument,
        QxRewrite,
        QxFilter,
        QxTask,
        Script,
        Ignored,
    }

    let mut active = Section::None;
    let mut remaining = MAX_EXPANDED_BYTES;

    for &(line_no, line) in &effective_lines {
        if let Some(sec) = parse_section_header(line) {
            let lower = sec.to_ascii_lowercase();
            active = match lower.as_str() {
                "rule" => Section::Rule,
                "mitm" => Section::Mitm,
                "header rewrite" => Section::HeaderRewrite,
                "url rewrite" => Section::UrlRewrite,
                "body rewrite" => Section::BodyRewrite,
                "map local" => Section::MapLocal,
                "rewrite" => Section::LoonRewrite,
                "argument" => Section::LoonArgument,
                "rewrite_local" => Section::QxRewrite,
                "filter_local" => Section::QxFilter,
                "task_local" => Section::QxTask,
                "script" => {
                    module.has_script_section = true;
                    Section::Script
                }
                _ => {
                    module.ignored_sections.push((line_no, sec.to_owned()));
                    Section::Ignored
                }
            };
            continue;
        }

        if matches!(active, Section::LoonArgument | Section::Ignored) {
            continue;
        }

        let Some(raw_directive) = strip_line_comments_and_requirement(line, os)? else {
            continue;
        };

        if matches!(active, Section::Script | Section::QxTask) {
            module.script_lines.push(line_no);
            continue;
        }

        let directive = expand_arguments(
            raw_directive,
            &resolved,
            module.format == ModuleFormat::Loon,
            &mut remaining,
        )
        .with_context(|| format!("Line {line_no}"))?;
        let directive = directive.trim();
        if directive.is_empty() || is_comment(directive) {
            continue;
        }

        match active {
            Section::None => {
                if let Some(kind) = qx_line_kind(directive) {
                    parse_qx_line(&mut module, kind, directive, line_no)?;
                } else if js_bounds.is_none() {
                    bail!("Line {line_no}: expected section header");
                }
            }
            Section::Rule => parse_rule_into(&mut module, directive, line_no, false)?,
            Section::Mitm => parse_mitm_line(&mut module, directive, line_no)?,
            Section::HeaderRewrite => {
                let rule = parse_surge_header_rewrite(directive, line_no)?;
                module.headers.push(rule);
            }
            Section::UrlRewrite => {
                let rule = parse_url_rewrite(directive, line_no)?;
                module.url_rewrites.push(rule);
            }
            Section::BodyRewrite => {
                parse_surge_body_rewrite(&mut module, directive, line_no)?;
            }
            Section::MapLocal => {
                parse_surge_map_local(&mut module, directive, line_no)?;
            }
            Section::LoonRewrite => {
                parse_loon_rewrite_line(&mut module, directive, line_no)?;
            }
            Section::QxRewrite => {
                parse_qx_line(&mut module, QxKind::Rewrite, directive, line_no)?;
            }
            Section::QxFilter => {
                parse_qx_line(&mut module, QxKind::Filter, directive, line_no)?;
            }
            Section::LoonArgument | Section::Script | Section::QxTask | Section::Ignored => {}
        }
    }

    finalize_module(module)
}

pub(crate) fn finalize_module(mut module: ParsedModule) -> Result<ParsedModule> {
    if !module.has_active_items() {
        if let Some(&line) = module.script_lines.first() {
            bail!("Line {line}: script execution is unavailable in this build");
        }
        if module.has_script_section {
            bail!("Script sections are unavailable in this build");
        }
        if let Some((line, name)) = module.ignored_sections.first() {
            bail!("Line {line}: unsupported Surge section [{name}]");
        }
        bail!("No active Surge rules");
    }

    if !module.script_lines.is_empty() || module.has_script_section {
        module.warnings.push(
            "Script directives were skipped because JavaScript execution is disabled in this build."
                .to_owned(),
        );
    }
    for (line, sec) in &module.ignored_sections {
        module
            .warnings
            .push(format!("Line {line}: skipped unsupported section [{sec}]"));
    }
    Ok(module)
}

fn parse_section_header(line: &str) -> Option<&str> {
    let inner = line.strip_prefix('[')?.strip_suffix(']')?.trim();
    if inner.is_empty() || inner.contains(['[', ']']) {
        return None;
    }
    Some(inner)
}

fn js_header_comment_bounds(lines: &[&str]) -> Option<(usize, usize)> {
    let open = lines.iter().position(|l| !l.trim().is_empty())?;
    if !lines.get(open)?.trim().starts_with("/*") {
        return None;
    }
    let close = lines
        .iter()
        .enumerate()
        .skip(open + 1)
        .find_map(|(i, l)| l.trim().ends_with("*/").then_some(i))?;
    let has_sec = lines
        .get(open + 1..close)?
        .iter()
        .any(|l| parse_section_header(l.trim()).is_some());
    has_sec.then_some((open, close))
}

pub(crate) fn is_comment(line: &str) -> bool {
    line.is_empty() || line.starts_with('#') || line.starts_with("//") || line.starts_with(';')
}

fn same_system(value: &str, os: &str) -> bool {
    value.eq_ignore_ascii_case(os)
        || (value.eq_ignore_ascii_case("mac") && os.eq_ignore_ascii_case("macos"))
}

fn eval_requirement(expression: &str, os: &str) -> Option<bool> {
    let expr = expression.trim().trim_matches('"');
    let rest = expr.strip_prefix("SYSTEM")?.trim_start();
    let (neg, val) = if let Some(v) = rest.strip_prefix("!=") {
        (true, v)
    } else if let Some(v) = rest.strip_prefix("==").or_else(|| rest.strip_prefix('=')) {
        (false, v)
    } else {
        return None;
    };
    let val = val.trim().trim_matches('\'').trim_matches('"');
    if val.is_empty() || !val.chars().all(|c| c.is_ascii_alphanumeric()) {
        return None;
    }
    Some(same_system(val, os) != neg)
}

fn split_inline_comment(line: &str) -> (&str, &str) {
    let mut quoted = false;
    let mut escaped = false;
    let mut space = false;
    for (i, ch) in line.char_indices() {
        if !quoted && space && (matches!(ch, '#' | ';') || line[i..].starts_with("//")) {
            return (line[..i].trim_end(), &line[i..]);
        }
        if ch == '"' && !escaped {
            quoted = !quoted;
        }
        escaped = ch == '\\' && !escaped;
        space = ch.is_whitespace();
    }
    (line, "")
}

fn strip_line_comments_and_requirement<'a>(mut line: &'a str, os: &str) -> Result<Option<&'a str>> {
    if let Some(rest) = line.strip_prefix("#!REQUIREMENT ") {
        let rest = rest.trim_start();
        let (cond, tail) = if let Some(q) = rest.strip_prefix('"') {
            q.split_once('"').context("missing conditional rule")?
        } else {
            rest.split_once(char::is_whitespace)
                .context("missing conditional rule")?
        };
        if eval_requirement(cond, os) == Some(false) {
            return Ok(None);
        }
        line = tail.trim();
    } else if is_comment(line) {
        return Ok(None);
    }
    let (body, comment) = split_inline_comment(line);
    if let Some(cond) = comment
        .strip_prefix("#!REQUIREMENT ")
        .or_else(|| comment.strip_prefix("//!REQUIREMENT "))
    {
        if eval_requirement(cond, os) == Some(false) {
            return Ok(None);
        }
    }
    let body = body.trim();
    if body.is_empty() {
        Ok(None)
    } else {
        Ok(Some(body))
    }
}

fn expand_arguments(
    input: &str,
    arguments: &BTreeMap<String, String>,
    allow_loon_braces: bool,
    remaining: &mut usize,
) -> Result<String> {
    let mut line = input;
    let mut expanded = String::with_capacity(input.len());
    while let Some((prefix, tail)) = line.split_once("{{{") {
        let (name, rest) = tail.split_once("}}}").context("unclosed argument")?;
        let value = arguments.get(name.trim()).context("undeclared argument")?;
        ensure!(
            expanded.len() + prefix.len() + value.len() <= MAX_LINE_BYTES,
            "expanded line too long"
        );
        expanded.push_str(prefix);
        expanded.push_str(value);
        line = rest;
    }
    expanded.push_str(line);

    if allow_loon_braces && !arguments.is_empty() && expanded.contains('{') {
        let mut out = String::with_capacity(expanded.len());
        let mut rest = expanded.as_str();
        while let Some(start) = rest.find('{') {
            out.push_str(&rest[..start]);
            let after = &rest[start + 1..];
            if let Some(end) = after.find('}') {
                let candidate = &after[..end];
                if let Some(val) = arguments.get(candidate) {
                    out.push_str(val);
                    rest = &after[end + 1..];
                    continue;
                }
            }
            out.push('{');
            rest = after;
        }
        out.push_str(rest);
        expanded = out;
    }

    ensure!(expanded.len() <= MAX_LINE_BYTES, "expanded line too long");
    *remaining = remaining
        .checked_sub(expanded.len())
        .context("expanded module exceeds 4 MiB")?;
    Ok(expanded)
}

fn parse_loon_argument(line: &str) -> Option<(String, String)> {
    let (name, rhs) = line.split_once('=')?;
    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    let parts: Vec<&str> = rhs.split(',').map(str::trim).collect();
    let default = match parts.as_slice() {
        [kind, val, ..]
            if matches!(
                kind.to_ascii_lowercase().as_str(),
                "switch" | "select" | "input"
            ) =>
        {
            unquote(val)
        }
        [val, ..] => unquote(val),
        [] => "",
    };
    Some((name.to_owned(), default.to_owned()))
}

pub(crate) fn unquote(s: &str) -> &str {
    let s = s.trim();
    for q in ['"', '\''] {
        if s.len() >= 2 && s.starts_with(q) && s.ends_with(q) {
            return &s[1..s.len() - 1];
        }
    }
    s
}

pub(crate) fn check_regex(pattern: &str, line_no: usize, label: &str) -> Result<()> {
    ensure!(!pattern.is_empty(), "Line {line_no}: empty {label}");
    RegexBuilder::new(pattern)
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .map_err(|_| anyhow!("Line {line_no}: invalid {label}"))?;
    Ok(())
}

pub(crate) fn is_protected_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "host"
            | "content-length"
            | "transfer-encoding"
            | "connection"
            | "upgrade"
            | "keep-alive"
            | "te"
            | "trailer"
            | "proxy-connection"
            | "proxy-authenticate"
            | "proxy-authorization"
    )
}

pub(crate) fn parse_mitm_line(module: &mut ParsedModule, line: &str, line_no: usize) -> Result<()> {
    let (key, value) = line
        .split_once('=')
        .with_context(|| format!("Line {line_no}: expected MITM assignment"))?;
    let key_lower = key.trim().to_ascii_lowercase();
    let value = value.trim();
    match key_lower.as_str() {
        "hostname" => {
            let (op, list) = if let Some(rest) = value.strip_prefix("%INSERT%") {
                (HostListOp::Insert, rest)
            } else if let Some(rest) = value.strip_prefix("%APPEND%") {
                (HostListOp::Append, rest)
            } else {
                (HostListOp::Replace, value)
            };
            let items: Vec<String> = list
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
            ensure!(
                !items.is_empty(),
                "Line {line_no}: empty MITM hostname list"
            );
            for item in &items {
                validate_host_item(item, line_no)?;
            }
            module.hosts.push(HostDirective {
                line: line_no,
                op,
                items,
            });
        }
        "hostname-disabled" => {
            let list = value
                .strip_prefix("%INSERT%")
                .or_else(|| value.strip_prefix("%APPEND%"))
                .unwrap_or(value);
            let items: Vec<String> = list
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|item| {
                    let clean = item.strip_prefix('-').unwrap_or(item);
                    format!("-{clean}")
                })
                .collect();
            for item in &items {
                validate_host_item(item, line_no)?;
            }
            if !items.is_empty() {
                module.hosts.push(HostDirective {
                    line: line_no,
                    op: HostListOp::Append,
                    items,
                });
            }
        }
        "skip-server-cert-verify" | "skip_validating_cert" => {
            if value.eq_ignore_ascii_case("true") {
                module.skip_verify = true;
            }
        }
        "h2" | "enable" | "tcp-connection" => {}
        "ca-p12" | "ca-passphrase" | "p12" | "passphrase" | "ca-keystore-name" => {
            bail!("Line {line_no}: external CA material is not allowed in modules");
        }
        _ => {
            module
                .warnings
                .push(format!("Line {line_no}: skipped [MITM] key {key_lower}"));
        }
    }
    Ok(())
}

pub(crate) fn validate_host_item(item: &str, line_no: usize) -> Result<()> {
    let pattern = item.strip_prefix('-').unwrap_or(item);
    let (host, port) = if let Some((h, p)) = pattern.rsplit_once(':') {
        let port = if p == "*" {
            0
        } else {
            p.parse::<u16>()
                .with_context(|| format!("Line {line_no}: invalid MITM port"))?
        };
        (h, port)
    } else {
        (pattern, 443)
    };
    let _ = port;
    let host = host.strip_suffix('.').unwrap_or(host);
    ensure!(
        !host.is_empty()
            && !host.ends_with('.')
            && host.len() <= 253
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.*?".contains(&b)),
        "Line {line_no}: invalid MITM hostname {item}"
    );
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QxKind {
    Mitm,
    Filter,
    Task,
    Rewrite,
}

fn qx_line_kind(line: &str) -> Option<QxKind> {
    let lower = line.to_ascii_lowercase();
    let head = lower.split(['=', ',']).next().unwrap_or_default().trim();
    if lower.contains('=') && QX_MITM_KEYS.contains(&head) {
        return Some(QxKind::Mitm);
    }
    if lower.contains(',') && QX_FILTERS.iter().any(|(name, _)| *name == head) {
        return Some(QxKind::Filter);
    }
    if lower.starts_with("event-") {
        return Some(QxKind::Task);
    }
    let mut words = line.split_whitespace();
    if words.nth(1).is_some_and(|w| w.eq_ignore_ascii_case("url")) && words.next().is_some()
        || line.contains(" url-and-header ")
    {
        return Some(QxKind::Rewrite);
    }
    None
}

fn parse_qx_line(
    module: &mut ParsedModule,
    kind: QxKind,
    line: &str,
    line_no: usize,
) -> Result<()> {
    match kind {
        QxKind::Mitm => parse_mitm_line(module, line, line_no),
        QxKind::Task => {
            module.script_lines.push(line_no);
            Ok(())
        }
        QxKind::Filter => parse_rule_into(module, line, line_no, true),
        QxKind::Rewrite => parse_qx_rewrite(module, line, line_no),
    }
}

fn parse_qx_rewrite(module: &mut ParsedModule, line: &str, line_no: usize) -> Result<()> {
    let (pattern, head, rest) = if let Some((before, after)) = line.split_once(" url-and-header ") {
        let (p, h) = before
            .trim()
            .split_once(char::is_whitespace)
            .with_context(|| format!("Line {line_no}: expected pattern and header regex"))?;
        let h = h.trim();
        check_regex(h, line_no, "header condition regex")?;
        (p.trim(), Some(h.to_owned()), after.trim())
    } else {
        let (p, after) = line
            .trim()
            .split_once(char::is_whitespace)
            .with_context(|| format!("Line {line_no}: malformed QX rewrite"))?;
        let after = after.trim_start();
        let rest = after
            .strip_prefix("url")
            .or_else(|| after.strip_prefix("URL"))
            .filter(|r| r.starts_with(char::is_whitespace))
            .with_context(|| format!("Line {line_no}: expected url or url-and-header"))?
            .trim();
        (p.trim(), None, rest)
    };
    check_regex(pattern, line_no, "URL pattern")?;

    let (action_raw, tail) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
    let action = action_raw.to_ascii_lowercase();
    let tail = tail.trim();

    if QX_SCRIPTS.contains(&action.as_str()) {
        module.script_lines.push(line_no);
        return Ok(());
    }

    if let Some(url_action) = UrlAction::from_name(&action) {
        if url_action.rejects() {
            module.url_rewrites.push(UrlRewriteRule {
                line: line_no,
                pattern: pattern.to_owned(),
                head_pattern: head,
                replacement: String::new(),
                action: url_action,
                display: format!("{pattern} - {}", url_action.name()),
            });
            return Ok(());
        }
        ensure!(
            !tail.is_empty() && !tail.contains(char::is_whitespace),
            "Line {line_no}: {} requires a single target URL",
            url_action.name()
        );
        module.url_rewrites.push(UrlRewriteRule {
            line: line_no,
            pattern: pattern.to_owned(),
            head_pattern: head,
            replacement: tail.to_owned(),
            action: url_action,
            display: format!("{pattern} {tail} {}", url_action.name()),
        });
        return Ok(());
    }

    match action.as_str() {
        "request-header" | "response-header" => {
            let (rx, repl) = split_qx_repeated(tail, &action, line_no)?;
            check_regex(&rx, line_no, "header regex")?;
            let response = action == "response-header";
            let phase = if response {
                "http-response"
            } else {
                "http-request"
            };
            module.headers.push(HeaderRewriteRule {
                line: line_no,
                response,
                pattern: pattern.to_owned(),
                edit: HeaderEdit::WholeHeadText(rx.clone(), repl.clone()),
                display: format!("{phase} {pattern} header-text-replace {rx} {repl}"),
            });
        }
        "request-body" | "response-body" => {
            let (rx, repl) = split_qx_repeated(tail, &action, line_no)?;
            check_regex(&rx, line_no, "body regex")?;
            let response = action == "response-body";
            let phase = if response {
                "http-response"
            } else {
                "http-request"
            };
            module.body_rewrites.push(BodyRewriteRule {
                line: line_no,
                response,
                pattern: pattern.to_owned(),
                action: BodyAction::Replace(vec![(rx.clone(), repl.clone())]),
                display: format!("{phase} {pattern} {rx} {repl}"),
            });
        }
        "jsonjq-request-body" | "jsonjq-response-body" => {
            let response = action == "jsonjq-response-body";
            let expr = unquote(tail);
            if let Some(ops) = parse_simple_jq(expr) {
                let phase = if response {
                    "http-response-jq"
                } else {
                    "http-request-jq"
                };
                module.body_rewrites.push(BodyRewriteRule {
                    line: line_no,
                    response,
                    pattern: pattern.to_owned(),
                    action: BodyAction::JsonOps(ops),
                    display: format!("{phase} {pattern} {expr}"),
                });
            } else {
                module.warnings.push(format!(
                    "Line {line_no}: skipped complex jq expression ({expr})"
                ));
            }
        }
        "echo-response" => {
            let (content_type, body_spec) = split_qx_repeated(tail, "echo-response", line_no)?;
            if body_spec.starts_with("http://") || body_spec.starts_with("https://") {
                module.warnings.push(format!(
                    "Line {line_no}: skipped remote echo-response URL ({body_spec})"
                ));
            } else {
                module.map_locals.push(MapLocalRule {
                    line: line_no,
                    pattern: pattern.to_owned(),
                    status: StatusCode::OK,
                    headers: HeaderMap::new(),
                    content_type: content_type.clone(),
                    body: MapLocalBody::Text(body_spec.clone()),
                    display: format!("{pattern} data-type=text content-type={content_type}"),
                });
            }
        }
        _ => {
            module
                .warnings
                .push(format!("Line {line_no}: skipped QX action {action}"));
        }
    }
    Ok(())
}

fn split_qx_repeated(rest: &str, kind: &str, line_no: usize) -> Result<(String, String)> {
    let sep = format!("{kind} ");
    let lower = rest.to_ascii_lowercase();
    let at = lower
        .match_indices(&sep)
        .find(|(pos, _)| *pos > 0)
        .map(|(pos, _)| pos)
        .with_context(|| format!("Line {line_no}: expected <value> {kind} <value>"))?;
    let first = rest[..at].trim().to_owned();
    let second = rest[at + sep.len()..].trim().to_owned();
    ensure!(!first.is_empty(), "Line {line_no}: empty first operand");
    Ok((first, second))
}

pub(crate) fn split_quoted_tokens(line: &str) -> Result<Vec<(String, usize)>> {
    let mut tokens = Vec::new();
    let mut chars = line.char_indices().peekable();
    while let Some(&(start, c)) = chars.peek() {
        if c.is_whitespace() {
            chars.next();
            continue;
        }
        let mut text = String::new();
        let mut quote: Option<char> = None;
        let mut end = line.len();
        while let Some((at, ch)) = chars.next() {
            if let Some(q) = quote {
                if q == '"' && ch == '\\' && chars.peek().is_some_and(|&(_, next)| next == '"') {
                    chars.next();
                    text.push('"');
                } else if ch == q {
                    quote = None;
                } else {
                    text.push(ch);
                }
                continue;
            }
            if ch.is_whitespace() {
                end = at;
                break;
            }
            let opens_value = at == start || line[..at].ends_with('=');
            if ch == '"' || (ch == '\'' && opens_value) {
                quote = Some(ch);
            } else {
                text.push(ch);
            }
        }
        ensure!(quote.is_none(), "unclosed quote");
        tokens.push((text, end));
    }
    Ok(tokens)
}

pub(crate) fn parse_url_rewrite(line: &str, line_no: usize) -> Result<UrlRewriteRule> {
    let tokens = split_quoted_tokens(line).with_context(|| format!("Line {line_no}"))?;
    ensure!(
        tokens.len() >= 2,
        "Line {line_no}: expected URL pattern and action"
    );
    let pattern = tokens[0].0.clone();
    check_regex(&pattern, line_no, "URL pattern")?;

    let rest: Vec<&str> = tokens[1..].iter().map(|(t, _)| t.as_str()).collect();
    let (action, replacement) = match rest.as_slice() {
        [first] => match UrlAction::from_name(first) {
            Some(act) if act.rejects() => (act, String::new()),
            _ => (UrlAction::Header, (*first).to_owned()),
        },
        [first, second] => {
            if let Some(act) = UrlAction::from_name(second) {
                let repl = if act.rejects() {
                    String::new()
                } else {
                    (*first).to_owned()
                };
                (act, repl)
            } else if let Some(act) = UrlAction::from_name(first) {
                let repl = if act.rejects() {
                    String::new()
                } else {
                    (*second).to_owned()
                };
                (act, repl)
            } else {
                bail!("Line {line_no}: unknown URL rewrite action {second}");
            }
        }
        [first, second, third] if first.eq_ignore_ascii_case("url") => {
            let act = UrlAction::from_name(second)
                .with_context(|| format!("Line {line_no}: unknown URL rewrite action {second}"))?;
            let repl = if act.rejects() {
                String::new()
            } else {
                (*third).to_owned()
            };
            (act, repl)
        }
        _ => bail!("Line {line_no}: too many fields in URL rewrite"),
    };

    if !action.rejects() {
        ensure!(
            !replacement.is_empty() && replacement != "_" && replacement != "-",
            "Line {line_no}: {} requires a replacement URL",
            action.name()
        );
    }
    let display = if action.rejects() {
        format!("{pattern} - {}", action.name())
    } else {
        format!("{pattern} {replacement} {}", action.name())
    };
    Ok(UrlRewriteRule {
        line: line_no,
        pattern,
        head_pattern: None,
        replacement,
        action,
        display,
    })
}

pub(crate) fn parse_surge_header_rewrite(line: &str, line_no: usize) -> Result<HeaderRewriteRule> {
    let tokens = split_quoted_tokens(line).with_context(|| format!("Line {line_no}"))?;
    ensure!(
        tokens.len() >= 3,
        "Line {line_no}: expected pattern, header action, and header name"
    );
    let mut idx = 0;
    let response = match tokens[0].0.to_ascii_lowercase().as_str() {
        "http-request" => {
            idx = 1;
            false
        }
        "http-response" => {
            idx = 1;
            true
        }
        _ => false,
    };
    ensure!(
        tokens.len() >= idx + 3,
        "Line {line_no}: missing header rewrite fields"
    );
    let pattern = tokens[idx].0.clone();
    check_regex(&pattern, line_no, "URL pattern")?;
    let action = tokens[idx + 1].0.to_ascii_lowercase();
    let header_token = &tokens[idx + 2];
    let name: HeaderName = header_token
        .0
        .parse()
        .with_context(|| format!("Line {line_no}: invalid header name"))?;
    ensure!(
        !is_protected_header(name.as_str()),
        "Line {line_no}: cannot rewrite routing, framing or connection headers"
    );
    let tail = line.get(header_token.1..).unwrap_or_default().trim();
    let edit = match action.as_str() {
        "header-del" => {
            ensure!(tail.is_empty(), "Line {line_no}: header-del takes no value");
            HeaderEdit::Del(name)
        }
        "header-add" => {
            ensure!(!tail.is_empty(), "Line {line_no}: header-add needs a value");
            let val = HeaderValue::from_str(unquote(tail))
                .with_context(|| format!("Line {line_no}: invalid header value"))?;
            HeaderEdit::Add(name, val)
        }
        "header-replace" => {
            ensure!(
                !tail.is_empty(),
                "Line {line_no}: header-replace needs a value"
            );
            let val = HeaderValue::from_str(unquote(tail))
                .with_context(|| format!("Line {line_no}: invalid header value"))?;
            HeaderEdit::Replace(name, val)
        }
        "header-replace-regex" => {
            ensure!(
                tokens.len() >= idx + 5,
                "Line {line_no}: header-replace-regex needs regex and replacement"
            );
            let rx = tokens[idx + 3].0.clone();
            let repl = tokens[idx + 4].0.clone();
            check_regex(&rx, line_no, "header value regex")?;
            HeaderEdit::ReplaceRegex(name, rx, repl)
        }
        _ => bail!("Line {line_no}: unsupported header operation {action}"),
    };
    Ok(HeaderRewriteRule {
        line: line_no,
        response,
        pattern,
        edit,
        display: line.to_owned(),
    })
}

fn parse_surge_body_rewrite(module: &mut ParsedModule, line: &str, line_no: usize) -> Result<()> {
    let first = line.split_whitespace().next().unwrap_or_default();
    let lower = first.to_ascii_lowercase();
    if lower == "http-request-jq" || lower == "http-response-jq" {
        let response = lower == "http-response-jq";
        let rest = line[first.len()..].trim_start();
        let (pattern, expr) = rest
            .split_once(char::is_whitespace)
            .with_context(|| format!("Line {line_no}: expected pattern and jq expression"))?;
        let pattern = unquote(pattern);
        let expr = unquote(expr.trim());
        check_regex(pattern, line_no, "URL pattern")?;
        if let Some(ops) = parse_simple_jq(expr) {
            module.body_rewrites.push(BodyRewriteRule {
                line: line_no,
                response,
                pattern: pattern.to_owned(),
                action: BodyAction::JsonOps(ops),
                display: line.to_owned(),
            });
        } else {
            module.warnings.push(format!(
                "Line {line_no}: skipped complex jq expression ({expr})"
            ));
        }
        return Ok(());
    }

    let tokens = split_quoted_tokens(line).with_context(|| format!("Line {line_no}"))?;
    ensure!(
        tokens.len() >= 4,
        "Line {line_no}: expected phase, URL pattern, search regex, and replacement"
    );
    let response = match tokens[0].0.to_ascii_lowercase().as_str() {
        "http-request" => false,
        "http-response" => true,
        other => bail!("Line {line_no}: unknown body rewrite phase {other}"),
    };
    let pattern = tokens[1].0.clone();
    check_regex(&pattern, line_no, "URL pattern")?;
    let pairs_slice = &tokens[2..];
    ensure!(
        pairs_slice.len() % 2 == 0,
        "Line {line_no}: body rewrite regex is missing its replacement"
    );
    let mut pairs = Vec::with_capacity(pairs_slice.len() / 2);
    for chunk in pairs_slice.chunks(2) {
        let rx = chunk[0].0.clone();
        check_regex(&rx, line_no, "body regex")?;
        pairs.push((rx, chunk[1].0.clone()));
    }
    module.body_rewrites.push(BodyRewriteRule {
        line: line_no,
        response,
        pattern,
        action: BodyAction::Replace(pairs),
        display: line.to_owned(),
    });
    Ok(())
}

fn parse_surge_map_local(module: &mut ParsedModule, line: &str, line_no: usize) -> Result<()> {
    let tokens = split_quoted_tokens(line).with_context(|| format!("Line {line_no}"))?;
    ensure!(
        tokens.len() >= 2,
        "Line {line_no}: expected URL pattern and map-local parameters"
    );
    let pattern = tokens[0].0.clone();
    check_regex(&pattern, line_no, "URL pattern")?;
    let mut params: BTreeMap<String, String> = BTreeMap::new();
    for (tok, _) in &tokens[1..] {
        let (k, v) = tok
            .split_once('=')
            .with_context(|| format!("Line {line_no}: expected key=value in [Map Local]"))?;
        params.insert(k.trim().to_ascii_lowercase(), v.to_owned());
    }
    let data = params.get("data").cloned().unwrap_or_default();
    let data_type = params
        .get("data-type")
        .map(String::as_str)
        .unwrap_or("file")
        .to_ascii_lowercase();
    let (body, default_ct) = match data_type.as_str() {
        "text" => (MapLocalBody::Text(data), "text/plain; charset=utf-8"),
        "json" => (MapLocalBody::Text(data), "application/json"),
        "tiny-gif" => (MapLocalBody::TinyGif, "image/gif"),
        "base64" => {
            let decoded = STANDARD
                .decode(data.as_bytes())
                .with_context(|| format!("Line {line_no}: invalid base64 data"))?;
            (MapLocalBody::Base64(decoded), "application/octet-stream")
        }
        "file" | "" => {
            module.warnings.push(format!(
                "Line {line_no}: skipped file-backed [Map Local] entry for sandbox safety"
            ));
            return Ok(());
        }
        other => bail!("Line {line_no}: unknown map-local data-type {other}"),
    };
    let status = match params.get("status-code") {
        Some(code) => {
            let n: u16 = code
                .parse()
                .with_context(|| format!("Line {line_no}: invalid status-code"))?;
            ensure!(
                (200..=599).contains(&n),
                "Line {line_no}: invalid status-code {n}"
            );
            StatusCode::from_u16(n)?
        }
        None => StatusCode::OK,
    };
    let mut headers = HeaderMap::new();
    if let Some(header_spec) = params.get("header") {
        parse_map_local_headers(header_spec, &mut headers, line_no)?;
    }
    module.map_locals.push(MapLocalRule {
        line: line_no,
        pattern,
        status,
        headers,
        content_type: default_ct.to_owned(),
        body,
        display: line.to_owned(),
    });
    Ok(())
}

pub(crate) fn parse_map_local_headers(
    spec: &str,
    headers: &mut HeaderMap,
    line_no: usize,
) -> Result<()> {
    let decoded;
    let (text, sep) = if spec.contains(':') {
        (spec, '|')
    } else {
        let bytes = STANDARD
            .decode(spec.as_bytes())
            .with_context(|| format!("Line {line_no}: invalid base64 header"))?;
        decoded = String::from_utf8_lossy(&bytes).into_owned();
        (decoded.as_str(), '\n')
    };
    for entry in text.split(sep) {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let (k, v) = entry
            .split_once(':')
            .with_context(|| format!("Line {line_no}: invalid map-local header {entry}"))?;
        let name = HeaderName::from_bytes(k.trim().as_bytes())
            .with_context(|| format!("Line {line_no}: invalid header name"))?;
        let val = HeaderValue::from_str(v.trim())
            .with_context(|| format!("Line {line_no}: invalid header value"))?;
        headers.append(name, val);
    }
    Ok(())
}

fn parse_loon_rewrite_line(module: &mut ParsedModule, line: &str, line_no: usize) -> Result<()> {
    let tokens = split_quoted_tokens(line).with_context(|| format!("Line {line_no}"))?;
    if tokens.len() < 2 {
        bail!("Line {line_no}: expected pattern and rewrite action");
    }
    let first_lower = tokens[0].0.to_ascii_lowercase();
    if matches!(first_lower.as_str(), "request" | "response")
        && tokens
            .get(1)
            .is_some_and(|(w, _)| w.eq_ignore_ascii_case("if"))
    {
        return parse_loon_v2_line(module, line, line_no);
    }

    let pattern = tokens[0].0.clone();
    check_regex(&pattern, line_no, "URL pattern")?;
    let mut at = 1;
    if matches!(tokens[1].0.as_str(), "-" | "_") && tokens.len() > 2 {
        at = 2;
    }
    let action = tokens[at].0.to_ascii_lowercase();
    let args: Vec<&str> = tokens[at + 1..].iter().map(|(t, _)| t.as_str()).collect();
    let rest = line.get(tokens[at].1..).unwrap_or_default().trim();

    if action == "reject-video" {
        module.map_locals.push(MapLocalRule {
            line: line_no,
            pattern: pattern.clone(),
            status: StatusCode::OK,
            headers: HeaderMap::new(),
            content_type: "video/mp4".to_owned(),
            body: MapLocalBody::Text(String::new()),
            display: format!("{pattern} reject-video"),
        });
        return Ok(());
    }

    if let Some(url_action) = UrlAction::from_name(&action) {
        if url_action.rejects() {
            module.url_rewrites.push(UrlRewriteRule {
                line: line_no,
                pattern: pattern.clone(),
                head_pattern: None,
                replacement: String::new(),
                action: url_action,
                display: format!("{pattern} - {}", url_action.name()),
            });
            return Ok(());
        }
        if let Some(&target) = args.first() {
            module.url_rewrites.push(UrlRewriteRule {
                line: line_no,
                pattern: pattern.clone(),
                head_pattern: None,
                replacement: target.to_owned(),
                action: url_action,
                display: format!("{pattern} {target} {}", url_action.name()),
            });
            return Ok(());
        }
    }

    if tokens.len() == 3 {
        if let Some(url_action) = UrlAction::from_name(&tokens[2].0) {
            let repl = if url_action.rejects() {
                String::new()
            } else {
                tokens[1].0.clone()
            };
            module.url_rewrites.push(UrlRewriteRule {
                line: line_no,
                pattern: pattern.clone(),
                head_pattern: None,
                replacement: repl.clone(),
                action: url_action,
                display: if url_action.rejects() {
                    format!("{pattern} - {}", url_action.name())
                } else {
                    format!("{pattern} {repl} {}", url_action.name())
                },
            });
            return Ok(());
        }
    }

    if action == "url" {
        return parse_qx_rewrite(module, line, line_no);
    }

    let (response, verb) = match action.strip_prefix("response-") {
        Some(v) => (true, v),
        None => (false, action.strip_prefix("request-").unwrap_or(&action)),
    };
    let phase = if response {
        "http-response"
    } else {
        "http-request"
    };

    match verb {
        "header-add" | "header-replace" | "header-del" | "header-replace-regex" => {
            let width = match verb {
                "header-del" => 1,
                "header-replace-regex" => 3,
                _ => 2,
            };
            ensure!(
                !args.is_empty() && args.len() % width == 0,
                "Line {line_no}: {verb} expects {width} values per header"
            );
            for chunk in args.chunks(width) {
                let name: HeaderName = chunk[0]
                    .parse()
                    .with_context(|| format!("Line {line_no}: invalid header name"))?;
                ensure!(
                    !is_protected_header(name.as_str()),
                    "Line {line_no}: cannot rewrite routing, framing or connection headers"
                );
                let edit = match verb {
                    "header-del" => HeaderEdit::Del(name.clone()),
                    "header-add" => HeaderEdit::Add(
                        name.clone(),
                        HeaderValue::from_str(chunk[1])
                            .with_context(|| format!("Line {line_no}: invalid header value"))?,
                    ),
                    "header-replace" => HeaderEdit::Replace(
                        name.clone(),
                        HeaderValue::from_str(chunk[1])
                            .with_context(|| format!("Line {line_no}: invalid header value"))?,
                    ),
                    _ => {
                        check_regex(chunk[1], line_no, "header value regex")?;
                        HeaderEdit::ReplaceRegex(
                            name.clone(),
                            chunk[1].to_owned(),
                            chunk[2].to_owned(),
                        )
                    }
                };
                module.headers.push(HeaderRewriteRule {
                    line: line_no,
                    response,
                    pattern: pattern.clone(),
                    edit,
                    display: format!("{phase} {pattern} {verb} {}", chunk.join(" ")),
                });
            }
        }
        "body-replace-regex" => {
            ensure!(
                !args.is_empty() && args.len() % 2 == 0,
                "Line {line_no}: body-replace-regex requires regex/replacement pairs"
            );
            let mut pairs = Vec::with_capacity(args.len() / 2);
            for pair in args.chunks(2) {
                check_regex(pair[0], line_no, "body regex")?;
                pairs.push((pair[0].to_owned(), pair[1].to_owned()));
            }
            module.body_rewrites.push(BodyRewriteRule {
                line: line_no,
                response,
                pattern,
                action: BodyAction::Replace(pairs),
                display: line.to_owned(),
            });
        }
        "body-json-add" | "body-json-replace" | "body-json-del" => {
            let ops = parse_json_edit_ops(verb, &args, line_no)?;
            module.body_rewrites.push(BodyRewriteRule {
                line: line_no,
                response,
                pattern,
                action: BodyAction::JsonOps(ops),
                display: line.to_owned(),
            });
        }
        "body-json-jq" => {
            let expr = unquote(rest);
            if let Some(ops) = parse_simple_jq(expr) {
                module.body_rewrites.push(BodyRewriteRule {
                    line: line_no,
                    response,
                    pattern,
                    action: BodyAction::JsonOps(ops),
                    display: line.to_owned(),
                });
            } else {
                module.warnings.push(format!(
                    "Line {line_no}: skipped complex jq expression ({expr})"
                ));
            }
        }
        "mock-response-body" => {
            let synthetic = format!("{pattern} {rest}");
            parse_surge_map_local(module, &synthetic, line_no)?;
        }
        _ => {
            module.warnings.push(format!(
                "Line {line_no}: skipped Loon rewrite action {action}"
            ));
        }
    }
    Ok(())
}

fn parse_loon_v2_line(module: &mut ParsedModule, line: &str, line_no: usize) -> Result<()> {
    let lower = line.to_ascii_lowercase();
    if lower.contains("script(") {
        module.script_lines.push(line_no);
        return Ok(());
    }
    let Some((cond_part, act_part)) = line.split_once(" then ") else {
        module
            .warnings
            .push(format!("Line {line_no}: skipped Loon v2 rewrite"));
        return Ok(());
    };
    let response = cond_part.trim_start().starts_with("response");
    let Some(pattern) = extract_loon_v2_url_regex(cond_part) else {
        module.warnings.push(format!(
            "Line {line_no}: skipped Loon v2 rewrite without URL regex"
        ));
        return Ok(());
    };
    check_regex(&pattern, line_no, "URL pattern")?;
    let act = act_part.trim();
    if act.starts_with("reject(") || act == "reject" {
        let kind = act
            .strip_prefix("reject(")
            .and_then(|s| s.strip_suffix(')'))
            .map(unquote)
            .unwrap_or("reject");
        let url_action = match kind.to_ascii_lowercase().as_str() {
            "200" | "reject-200" => UrlAction::Reject200,
            "img" | "tinygif" | "reject-img" => UrlAction::RejectImg,
            "dict" | "reject-dict" => UrlAction::RejectDict,
            "array" | "reject-array" => UrlAction::RejectArray,
            _ => UrlAction::Reject,
        };
        module.url_rewrites.push(UrlRewriteRule {
            line: line_no,
            pattern: pattern.clone(),
            head_pattern: None,
            replacement: String::new(),
            action: url_action,
            display: format!("{pattern} - {}", url_action.name()),
        });
    } else if let Some(inner) = act
        .strip_prefix("redirect(")
        .and_then(|s| s.strip_suffix(')'))
    {
        let parts: Vec<&str> = inner.split(',').map(str::trim).collect();
        let target = unquote(parts.first().copied().unwrap_or_default());
        let code = parts.get(1).copied().unwrap_or("302");
        let url_action = if code == "307" {
            UrlAction::Redirect307
        } else {
            UrlAction::Redirect302
        };
        ensure!(!target.is_empty(), "Line {line_no}: empty redirect target");
        module.url_rewrites.push(UrlRewriteRule {
            line: line_no,
            pattern: pattern.clone(),
            head_pattern: None,
            replacement: target.to_owned(),
            action: url_action,
            display: format!("{pattern} {target} {}", url_action.name()),
        });
    } else if let Some(inner) = act
        .strip_prefix("body-json-del(")
        .and_then(|s| s.strip_suffix(')'))
    {
        let paths: Vec<&str> = inner.split(',').map(unquote).collect();
        let ops = parse_json_edit_ops("body-json-del", &paths, line_no)?;
        module.body_rewrites.push(BodyRewriteRule {
            line: line_no,
            response,
            pattern,
            action: BodyAction::JsonOps(ops),
            display: line.to_owned(),
        });
    } else {
        module
            .warnings
            .push(format!("Line {line_no}: skipped Loon v2 action {act}"));
    }
    Ok(())
}

fn extract_loon_v2_url_regex(cond: &str) -> Option<String> {
    let start = cond.find('/')? + 1;
    let rest = &cond[start..];
    let mut escaped = false;
    for (i, ch) in rest.char_indices() {
        if ch == '/' && !escaped {
            return Some(rest[..i].to_owned());
        }
        escaped = ch == '\\' && !escaped;
    }
    None
}

pub(crate) fn parse_json_edit_ops(
    verb: &str,
    args: &[&str],
    line_no: usize,
) -> Result<Vec<JsonOp>> {
    let is_del = verb.ends_with("del");
    let width = if is_del { 1 } else { 2 };
    ensure!(
        !args.is_empty() && args.len() % width == 0,
        "Line {line_no}: {verb} expects {width} arguments per operation"
    );
    let mut ops = Vec::with_capacity(args.len() / width);
    for chunk in args.chunks(width) {
        let path = split_json_path(chunk[0]);
        ensure!(!path.is_empty(), "Line {line_no}: empty JSON path");
        if is_del {
            ops.push(JsonOp::Del { path });
        } else {
            let value = serde_json::from_str(chunk[1])
                .unwrap_or_else(|_| serde_json::Value::String(chunk[1].to_owned()));
            if verb.ends_with("add") {
                ops.push(JsonOp::Add { path, value });
            } else {
                ops.push(JsonOp::Replace { path, value });
            }
        }
    }
    Ok(ops)
}

pub(crate) fn split_json_path(raw: &str) -> Vec<String> {
    raw.trim()
        .trim_start_matches('$')
        .trim_start_matches('.')
        .split('.')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.trim_matches('"').trim_matches('\'').to_owned())
        .collect()
}

pub(crate) fn parse_simple_jq(expr: &str) -> Option<Vec<JsonOp>> {
    let mut ops = Vec::new();
    for segment in expr.split('|') {
        let seg = segment.trim();
        if seg.is_empty() || seg == "." {
            continue;
        }
        if let Some(inner) = seg.strip_prefix("del(").and_then(|s| s.strip_suffix(')')) {
            for item in inner.split(',') {
                let path = split_json_path(item);
                if path.is_empty() || path.iter().any(|p| p.contains('[')) {
                    return None;
                }
                ops.push(JsonOp::Del { path });
            }
        } else if let Some((lhs, rhs)) = seg.split_once('=') {
            if lhs.ends_with(['!', '<', '>', '=']) || rhs.starts_with('=') {
                return None;
            }
            let lhs = lhs.trim();
            if !lhs.starts_with('.') || lhs.contains('[') {
                return None;
            }
            let path = split_json_path(lhs);
            if path.is_empty() {
                return None;
            }
            let value: serde_json::Value = serde_json::from_str(rhs.trim()).ok()?;
            ops.push(JsonOp::Set { path, value });
        } else {
            return None;
        }
    }
    if ops.is_empty() {
        None
    } else {
        Some(ops)
    }
}

pub(crate) fn parse_rule_into(
    module: &mut ParsedModule,
    line: &str,
    line_no: usize,
    is_qx: bool,
) -> Result<()> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let upper_head = trimmed
        .split(',')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_uppercase();

    // Compound rules pass straight through to meow_config::rule_parser.
    if matches!(upper_head.as_str(), "AND" | "OR" | "NOT") {
        module.rules.push(RuleLine {
            line: line_no,
            translated: trimmed.to_owned(),
        });
        return Ok(());
    }

    let parts: Vec<&str> = trimmed.split(',').map(str::trim).collect();
    let kind = if is_qx {
        let lower = upper_head.to_ascii_lowercase();
        match QX_FILTERS.iter().find(|(k, _)| *k == lower) {
            Some((_, mapped)) => (*mapped).to_owned(),
            None => upper_head,
        }
    } else {
        upper_head
    };

    if kind == "FINAL" || kind == "MATCH" {
        module.warnings.push(format!(
            "Line {line_no}: skipped {kind} rule (profile fallback applies)"
        ));
        return Ok(());
    }
    if matches!(
        kind.as_str(),
        "RULE-SET"
            | "DOMAIN-SET"
            | "SSID"
            | "SUBNET"
            | "CELLULAR-RADIO"
            | "USER-AGENT"
            | "URL-REGEX"
    ) {
        module
            .warnings
            .push(format!("Line {line_no}: skipped unsupported rule {kind}"));
        return Ok(());
    }

    ensure!(parts.len() >= 3, "Line {line_no}: incomplete routing rule");
    let payload = parts[1];
    ensure!(!payload.is_empty(), "Line {line_no}: missing rule payload");
    let raw_policy = parts[2];
    ensure!(!raw_policy.is_empty(), "Line {line_no}: missing policy");
    let policy = match raw_policy.to_ascii_uppercase().as_str() {
        "REJECT-NO-DROP" | "REJECT-TINYGIF" | "REJECT-200" | "REJECT-IMG" => "REJECT",
        "REJECT-DROP" => "REJECT-DROP",
        "DIRECT" => "DIRECT",
        "REJECT" => "REJECT",
        _ => raw_policy,
    };

    let target = match kind.as_str() {
        "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD" | "DOMAIN-WILDCARD" | "DOMAIN-REGEX"
        | "IP-CIDR" | "IP-CIDR6" | "SRC-IP-CIDR" | "GEOIP" | "IP-ASN" | "PROCESS-NAME"
        | "DST-PORT" | "SRC-PORT" | "IN-PORT" => kind.as_str(),
        "SRC-IP" => "SRC-IP-CIDR",
        "DEST-PORT" => "DST-PORT",
        "PROTOCOL"
            if payload.eq_ignore_ascii_case("tcp") || payload.eq_ignore_ascii_case("udp") =>
        {
            "NETWORK"
        }
        _ => {
            module
                .warnings
                .push(format!("Line {line_no}: skipped unsupported rule {kind}"));
            return Ok(());
        }
    };

    let mut no_resolve = false;
    for opt in &parts[3..] {
        let opt_lower = opt
            .split('=')
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        if opt_lower == "no-resolve"
            && matches!(target, "IP-CIDR" | "IP-CIDR6" | "GEOIP" | "IP-ASN")
        {
            no_resolve = true;
        } else if is_qx && QX_INTERFACE_OPTS.contains(&opt_lower.as_str()) {
            continue;
        } else if !opt.is_empty() && !opt_lower.eq_ignore_ascii_case("extended-matching") {
            bail!("Line {line_no}: unsupported rule modifier {opt}");
        }
    }

    let suffix = if no_resolve { ",no-resolve" } else { "" };

    let translated = if target == "SRC-IP-CIDR" && !payload.contains('/') {
        let ip: std::net::IpAddr = payload
            .parse()
            .with_context(|| format!("Line {line_no}: invalid source address"))?;
        let bits = if ip.is_ipv4() { 32 } else { 128 };
        format!("{target},{ip}/{bits},{policy}")
    } else if matches!(target, "DST-PORT" | "SRC-PORT" | "IN-PORT")
        && payload.starts_with(['<', '>'])
    {
        let idx = payload
            .find(|c: char| c.is_ascii_digit())
            .with_context(|| format!("Line {line_no}: missing port"))?;
        let (cmp, val) = payload.split_at(idx);
        let port: u16 = val
            .parse()
            .with_context(|| format!("Line {line_no}: invalid port comparison"))?;
        let range = match cmp {
            "<" => format!("0-{}", port.checked_sub(1).context("empty port range")?),
            "<=" => format!("0-{port}"),
            ">" => format!("{}-65535", port.checked_add(1).context("empty port range")?),
            ">=" => format!("{port}-65535"),
            _ => bail!("Line {line_no}: invalid port comparison"),
        };
        format!("{target},{range},{policy}")
    } else {
        format!("{target},{payload},{policy}{suffix}")
    };

    module.rules.push(RuleLine {
        line: line_no,
        translated,
    });
    Ok(())
}
