//! Stash override (.stoverride YAML) module parser.

use crate::surge::parser::{
    check_regex, is_protected_header, parse_json_edit_ops, parse_rule_into, parse_simple_jq,
    validate_host_item,
};
use crate::surge::types::{
    BodyAction, BodyRewriteRule, HeaderEdit, HeaderRewriteRule, HostDirective, HostListOp,
    MapLocalBody, MapLocalRule, ModuleFormat, ParsedModule, UrlAction, UrlRewriteRule,
};
use anyhow::{bail, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

const STASH_KEYS: [&str; 7] = [
    "http",
    "script-providers",
    "cron",
    "rules",
    "tiles",
    "dns",
    "hosts",
];
const DISPLAY_KEYS: [&str; 10] = [
    "name", "desc", "icon", "category", "author", "homepage", "openUrl", "manual", "date",
    "version",
];

pub(crate) fn try_parse_stash(
    text: &str,
    lines: &[&str],
    values: &BTreeMap<String, String>,
) -> Result<Option<ParsedModule>> {
    if lines.iter().any(|l| {
        let t = l.trim();
        t.starts_with('[') && t.ends_with(']')
    }) {
        return Ok(None);
    }
    let Ok(Value::Object(root)) = serde_saphyr::from_str::<Value>(text) else {
        return Ok(None);
    };
    if !STASH_KEYS.iter().any(|k| root.contains_key(*k)) {
        return Ok(None);
    }

    let mut module = ParsedModule {
        format: ModuleFormat::Stash,
        ..ParsedModule::default()
    };
    if let Some(name) = root.get("name").map(value_to_text) {
        module.name = name.trim().to_owned();
    }
    if let Some(desc) = root.get("desc").map(value_to_text) {
        module.description = desc.trim().to_owned();
    }

    let mut defaults: BTreeMap<String, String> = BTreeMap::new();
    if let Some(Value::Object(args)) = root.get("arguments") {
        for (k, spec) in args {
            let default = match spec {
                Value::Object(map) => map
                    .get("default")
                    .filter(|v| !v.is_null())
                    .map(value_to_text)
                    .unwrap_or_default(),
                Value::Null => String::new(),
                other => value_to_text(other),
            };
            defaults.insert(k.clone(), default);
        }
    }
    module.arguments = defaults.clone();
    let mut resolved = defaults;
    for (k, v) in values {
        let slot = resolved
            .get_mut(k.as_str())
            .context("undeclared module argument")?;
        ensure!(!v.contains(['\r', '\n', '\0']), "invalid argument value");
        *slot = v.clone();
    }

    let filled: Map<String, Value> = root
        .iter()
        .filter(|(k, _)| !DISPLAY_KEYS.contains(&k.as_str()))
        .map(|(k, v)| (k.clone(), substitute_value(v, &resolved)))
        .collect();

    for (key, value) in &filled {
        match (key.as_str(), value) {
            ("http", Value::Object(http_map)) => parse_http(&mut module, http_map)?,
            ("rules", Value::Array(items)) => {
                for (i, item) in items.iter().enumerate() {
                    let rule_text = value_to_text(item);
                    parse_rule_into(&mut module, &rule_text, i + 1, false)?;
                }
            }
            ("cron", _) => {
                module.script_lines.push(1);
            }
            ("tiles" | "dns" | "hosts" | "rule-providers", _) => {
                module
                    .warnings
                    .push(format!("Skipped unsupported Stash section [{key}]"));
            }
            ("arguments" | "arguments-version" | "script-providers", _) => {}
            ("proxies" | "proxy-groups" | "proxy-providers", _) => {
                module
                    .warnings
                    .push(format!("Skipped proxy section [{key}] in module"));
            }
            _ => {
                module
                    .warnings
                    .push(format!("Skipped unsupported Stash key {key}"));
            }
        }
    }

    Ok(Some(module))
}

fn value_to_text(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn substitute_value(v: &Value, args: &BTreeMap<String, String>) -> Value {
    match v {
        Value::String(s) if s.contains("${args.") => Value::String(substitute_text(s, args)),
        Value::Array(items) => {
            Value::Array(items.iter().map(|i| substitute_value(i, args)).collect())
        }
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, val)| (k.clone(), substitute_value(val, args)))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn substitute_text(text: &str, args: &BTreeMap<String, String>) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("${args.") {
        let escaped = rest[..start].ends_with('$');
        let Some(end) = rest[start..].find('}') else {
            break;
        };
        let reference = &rest[start + 7..start + end];
        let (name, as_json) = match reference.strip_suffix("|json") {
            Some(n) => (n, true),
            None => (reference, false),
        };
        let before = &rest[..start];
        let whole = &rest[start..=start + end];
        if escaped {
            out.push_str(before.strip_suffix('$').unwrap_or(before));
            out.push_str(whole);
        } else if let Some(val) = args.get(name) {
            out.push_str(before);
            if as_json {
                out.push_str(&serde_json::to_string(val).unwrap_or_else(|_| val.clone()));
            } else {
                out.push_str(val);
            }
        } else {
            out.push_str(before);
            out.push_str(whole);
        }
        rest = &rest[start + end + 1..];
    }
    out.push_str(rest);
    out
}

fn parse_http(module: &mut ParsedModule, http_map: &Map<String, Value>) -> Result<()> {
    for (key, value) in http_map {
        match key.as_str() {
            "ca" | "ca-passphrase" => {
                bail!("External CA material is not allowed in modules");
            }
            "mitm" => {
                let Some(items) = value.as_array() else {
                    continue;
                };
                let mut hosts = Vec::new();
                for (i, item) in items.iter().enumerate() {
                    let raw = value_to_text(item);
                    let raw = raw.trim();
                    if raw.is_empty() {
                        continue;
                    }
                    let normalized = match raw.rsplit_once(':') {
                        Some((h, "*")) => format!("{h}:0"),
                        Some((_, p)) if p.parse::<u16>().is_ok() => raw.to_owned(),
                        _ => raw.to_owned(),
                    };
                    validate_host_item(&normalized, i + 1)?;
                    hosts.push(normalized);
                }
                if !hosts.is_empty() {
                    module.hosts.push(HostDirective {
                        line: 1,
                        op: HostListOp::Append,
                        items: hosts,
                    });
                }
            }
            "skip-server-cert-verify" => {
                if value.as_bool() == Some(true) {
                    module.skip_verify = true;
                }
            }
            "url-rewrite" | "rewrite" => {
                if let Some(items) = value.as_array() {
                    for (i, item) in items.iter().enumerate() {
                        parse_stash_url_rewrite(module, &value_to_text(item), i + 1)?;
                    }
                }
            }
            "header-rewrite" => {
                if let Some(items) = value.as_array() {
                    for (i, item) in items.iter().enumerate() {
                        parse_stash_header_rewrite(module, &value_to_text(item), i + 1)?;
                    }
                }
            }
            "body-rewrite" => {
                if let Some(items) = value.as_array() {
                    for (i, item) in items.iter().enumerate() {
                        parse_stash_body_rewrite(module, &value_to_text(item), i + 1)?;
                    }
                }
            }
            "mock" => {
                if let Some(items) = value.as_array() {
                    for (i, item) in items.iter().enumerate() {
                        parse_stash_mock(module, item, i + 1)?;
                    }
                }
            }
            "script" => {
                if value.as_array().is_some_and(|a| !a.is_empty()) {
                    module.script_lines.push(1);
                }
            }
            _ => {
                module
                    .warnings
                    .push(format!("Skipped unsupported Stash http.{key}"));
            }
        }
    }
    Ok(())
}

fn parse_stash_url_rewrite(module: &mut ParsedModule, line: &str, line_no: usize) -> Result<()> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    let (pattern, replacement, kind) = match fields.as_slice() {
        [p, k] => (*p, "", k.to_ascii_lowercase()),
        [p, r, k] => (*p, *r, k.to_ascii_lowercase()),
        _ => bail!("Line {line_no}: expected pattern, replacement, and type in http.url-rewrite"),
    };
    check_regex(pattern, line_no, "URL pattern")?;
    let action = UrlAction::from_name(&kind)
        .with_context(|| format!("Line {line_no}: unknown Stash rewrite type {kind}"))?;
    let repl = if action.rejects() {
        String::new()
    } else {
        ensure!(
            !replacement.is_empty() && replacement != "-",
            "Line {line_no}: {} requires a replacement URL",
            action.name()
        );
        replacement.to_owned()
    };
    let display = if action.rejects() {
        format!("{pattern} - {}", action.name())
    } else {
        format!("{pattern} {repl} {}", action.name())
    };
    module.url_rewrites.push(UrlRewriteRule {
        line: line_no,
        pattern: pattern.to_owned(),
        head_pattern: None,
        replacement: repl,
        action,
        display,
    });
    Ok(())
}

fn parse_stash_header_rewrite(module: &mut ParsedModule, line: &str, line_no: usize) -> Result<()> {
    let mut parts = line.trim().splitn(4, char::is_whitespace);
    let (Some(pattern), Some(action), Some(header_raw)) =
        (parts.next(), parts.next(), parts.next())
    else {
        bail!("Line {line_no}: expected pattern, action, and header in http.header-rewrite");
    };
    check_regex(pattern, line_no, "URL pattern")?;
    let rest = parts.next().unwrap_or_default().trim();
    let (response, verb) = if let Some(v) = action.strip_prefix("request-") {
        (false, v)
    } else if let Some(v) = action.strip_prefix("response-") {
        (true, v)
    } else {
        bail!("Line {line_no}: unknown Stash header action {action}");
    };
    let name = HeaderName::from_bytes(header_raw.as_bytes())
        .with_context(|| format!("Line {line_no}: invalid header name"))?;
    ensure!(
        !is_protected_header(name.as_str()),
        "Line {line_no}: cannot rewrite routing, framing or connection headers"
    );
    let edit = match verb {
        "add" => HeaderEdit::Add(
            name,
            HeaderValue::from_str(rest)
                .with_context(|| format!("Line {line_no}: invalid header value"))?,
        ),
        "replace" => HeaderEdit::Replace(
            name,
            HeaderValue::from_str(rest)
                .with_context(|| format!("Line {line_no}: invalid header value"))?,
        ),
        "del" => HeaderEdit::Del(name),
        "replace-regex" => {
            let (rx, repl) = rest
                .split_once(char::is_whitespace)
                .with_context(|| format!("Line {line_no}: expected regex and replacement"))?;
            check_regex(rx, line_no, "header value regex")?;
            HeaderEdit::ReplaceRegex(name, rx.to_owned(), repl.trim().to_owned())
        }
        _ => bail!("Line {line_no}: unknown Stash header action {action}"),
    };
    let phase = if response {
        "http-response"
    } else {
        "http-request"
    };
    module.headers.push(HeaderRewriteRule {
        line: line_no,
        response,
        pattern: pattern.to_owned(),
        edit,
        display: format!("{phase} {pattern} header-{verb} {header_raw} {rest}")
            .trim_end()
            .to_owned(),
    });
    Ok(())
}

fn parse_stash_body_rewrite(module: &mut ParsedModule, line: &str, line_no: usize) -> Result<()> {
    let mut parts = line.trim().splitn(3, char::is_whitespace);
    let (Some(pattern), Some(action)) = (parts.next(), parts.next()) else {
        bail!("Line {line_no}: expected pattern and action in http.body-rewrite");
    };
    check_regex(pattern, line_no, "URL pattern")?;
    let rest = parts.next().unwrap_or_default().trim();
    let (response, verb) = if let Some(v) = action.strip_prefix("request-") {
        (false, v)
    } else if let Some(v) = action.strip_prefix("response-") {
        (true, v)
    } else {
        bail!("Line {line_no}: unknown Stash body action {action}");
    };
    let args: Vec<&str> = rest.split_whitespace().collect();
    match verb {
        "replace-regex" => {
            ensure!(
                !args.is_empty() && args.len() % 2 == 0,
                "Line {line_no}: replace-regex needs regex/replacement pairs"
            );
            let mut pairs = Vec::with_capacity(args.len() / 2);
            for pair in args.chunks(2) {
                check_regex(pair[0], line_no, "body regex")?;
                pairs.push((pair[0].to_owned(), pair[1].to_owned()));
            }
            module.body_rewrites.push(BodyRewriteRule {
                line: line_no,
                response,
                pattern: pattern.to_owned(),
                action: BodyAction::Replace(pairs),
                display: line.to_owned(),
            });
        }
        "json-add" | "json-replace" | "json-del" => {
            let ops = parse_json_edit_ops(verb, &args, line_no)?;
            module.body_rewrites.push(BodyRewriteRule {
                line: line_no,
                response,
                pattern: pattern.to_owned(),
                action: BodyAction::JsonOps(ops),
                display: line.to_owned(),
            });
        }
        "jq" => {
            if let Some(ops) = parse_simple_jq(rest) {
                module.body_rewrites.push(BodyRewriteRule {
                    line: line_no,
                    response,
                    pattern: pattern.to_owned(),
                    action: BodyAction::JsonOps(ops),
                    display: line.to_owned(),
                });
            } else {
                module.warnings.push(format!(
                    "Line {line_no}: skipped complex Stash jq expression ({rest})"
                ));
            }
        }
        _ => bail!("Line {line_no}: unknown Stash body action {action}"),
    }
    Ok(())
}

fn parse_stash_mock(module: &mut ParsedModule, item: &Value, line_no: usize) -> Result<()> {
    let Some(map) = item.as_object() else {
        bail!("Line {line_no}: expected object in http.mock");
    };
    let pattern = map
        .get("match")
        .map(value_to_text)
        .filter(|s| !s.is_empty())
        .with_context(|| format!("Line {line_no}: missing match in http.mock"))?;
    check_regex(&pattern, line_no, "URL pattern")?;
    let status = match map.get("status-code").and_then(Value::as_u64) {
        Some(code) if (200..=599).contains(&code) => StatusCode::from_u16(code as u16)?,
        Some(code) => bail!("Line {line_no}: invalid mock status-code {code}"),
        None => StatusCode::OK,
    };
    let mut headers = HeaderMap::new();
    if let Some(Value::Object(hdrs)) = map.get("headers") {
        for (k, v) in hdrs {
            let name = HeaderName::from_bytes(k.as_bytes())
                .with_context(|| format!("Line {line_no}: invalid mock header name"))?;
            let val = HeaderValue::from_str(&value_to_text(v))
                .with_context(|| format!("Line {line_no}: invalid mock header value"))?;
            headers.append(name, val);
        }
    }
    let data_type = map
        .get("data-type")
        .map(value_to_text)
        .unwrap_or_else(|| "text".to_owned())
        .to_ascii_lowercase();
    let raw_body = map.get("body").map(value_to_text).unwrap_or_default();
    let (body, content_type) = match data_type.as_str() {
        "base64" => (
            MapLocalBody::Base64(
                STANDARD
                    .decode(raw_body.as_bytes())
                    .with_context(|| format!("Line {line_no}: invalid base64 mock body"))?,
            ),
            "application/octet-stream",
        ),
        "tiny-gif" => (MapLocalBody::TinyGif, "image/gif"),
        "json" => (MapLocalBody::Text(raw_body), "application/json"),
        _ => (MapLocalBody::Text(raw_body), "text/plain; charset=utf-8"),
    };
    module.map_locals.push(MapLocalRule {
        line: line_no,
        pattern: pattern.clone(),
        status,
        headers,
        content_type: content_type.to_owned(),
        body,
        display: format!(
            "{pattern} status-code={} data-type={data_type}",
            status.as_u16()
        ),
    });
    Ok(())
}
