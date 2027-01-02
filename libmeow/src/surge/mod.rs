//! A catalog only orders original module sources and records device-local
//! grants. No translated rule or generated signing identity is serialized.

pub(crate) mod mitm;
mod parser;
mod parser_stash;
mod types;

#[cfg(test)]
mod tests;

use crate::identity;
use anyhow::{bail, ensure, Context, Result};
use meow_common::{conn::HttpsPolicy, Rule};
use mitm::MitmPolicyBuilder;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashSet},
    path::Path,
    sync::Arc,
};
use types::{HostDirective, HostListOp, ParsedModule, Review};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Record {
    id: String,
    #[serde(rename = "profileID")]
    profile: Option<String>,
    enabled: bool,
    source: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    values: BTreeMap<String, String>,
    #[serde(default)]
    allow_policy: bool,
    #[serde(rename = "allowHTTPS", default)]
    allow_https: bool,
    #[serde(default)]
    ca_fingerprint: String,
}

#[derive(Default)]
struct Candidate {
    review: Review,
    policy: MitmPolicyBuilder,
    fingerprint: Option<String>,
    expanded: usize,
    origins: Vec<(String, usize)>,
}

pub(crate) struct ParsedRuleLine {
    pub module_id: String,
    pub line: usize,
    pub text: String,
    pub rule: Box<dyn Rule>,
}

fn parse(source: &str, values: &BTreeMap<String, String>) -> Result<ParsedModule> {
    parser::parse(source, values, std::env::consts::OS)
}

impl Review {
    fn apply_hosts(&mut self, directive: &HostDirective) {
        if directive.op == HostListOp::Replace {
            self.hosts.clear();
        }
        let start = self.hosts.len();
        self.hosts.extend(directive.items.iter().cloned());
        if directive.op == HostListOp::Insert {
            self.hosts.rotate_left(start);
        }
    }
}

impl Candidate {
    fn add(&mut self, module: ParsedModule, record: Option<&Record>) -> Result<()> {
        let has_https = module.has_https();
        if let Some(r) = record {
            ensure!(
                module.rules.is_empty() || r.allow_policy,
                "Routing permission required"
            );
            if has_https {
                ensure!(r.allow_https, "HTTPS permission required");
                if let Some(previous) = &self.fingerprint {
                    ensure!(
                        *previous == r.ca_fingerprint,
                        "Conflicting local certificate approvals"
                    );
                }
                self.fingerprint = Some(r.ca_fingerprint.clone());
            }
        }
        if record.is_none() {
            self.review.format = module.format;
            self.review.name = module.name;
            self.review.description = module.description;
            self.review.arguments = module.arguments;
        }
        for directive in &module.hosts {
            let skip_added = self.policy.add_hosts(directive, module.skip_verify)?;
            self.review.skip_verify_hosts.extend(skip_added);
            self.review.apply_hosts(directive);
            self.review.needs_https = true;
            for item in &directive.items {
                self.expanded += item.len();
            }
        }
        for rule in module.headers {
            self.expanded += rule.display.len();
            self.review.needs_https = true;
            self.review.headers.push(rule.display.clone());
            self.policy.add_header(rule)?;
        }
        for rule in module.url_rewrites {
            self.expanded += rule.display.len();
            self.review.needs_https = true;
            self.review.url_rewrites.push(rule.display.clone());
            self.policy.add_url_rewrite(rule)?;
        }
        for rule in module.body_rewrites {
            self.expanded += rule.display.len();
            self.review.needs_https = true;
            self.review.body_rewrites.push(rule.display.clone());
            self.policy.add_body_rewrite(rule)?;
        }
        for rule in module.map_locals {
            self.expanded += rule.display.len();
            self.review.needs_https = true;
            self.review.map_locals.push(rule.display.clone());
            self.policy.add_map_local(rule)?;
        }
        for line in module.rules {
            self.expanded += line.translated.len();
            self.origins
                .push((record.map(|r| r.id.clone()).unwrap_or_default(), line.line));
            self.review.rules.push(line.translated);
        }
        for warning in module.warnings {
            if !self.review.warnings.contains(&warning) {
                self.review.warnings.push(warning);
            }
        }
        ensure!(
            self.expanded <= 8 << 20 && self.review.rules.len() <= 4096,
            "Combined Surge policy is too large"
        );
        Ok(())
    }

    fn prefix(&self) -> Result<Vec<Box<dyn Rule>>> {
        meow_config::rule_parser::parse_rules(
            &self.review.rules,
            &meow_rules::ParserContext::empty(),
            true,
        )
    }
}

fn candidate(bytes: &[u8], profile: &str) -> Result<Candidate> {
    ensure!(bytes.len() <= 8 << 20, "Module catalog too large");
    let records: Vec<Record> = serde_json::from_slice(bytes).context("Invalid Surge catalog")?;
    ensure!(records.len() <= 128, "Too many modules");
    let mut ids = HashSet::new();
    let mut urls = HashSet::new();
    for r in &records {
        ensure!(
            ids.insert(uuid::Uuid::parse_str(&r.id)?),
            "Duplicate module ID"
        );
        if let Some(id) = &r.profile {
            uuid::Uuid::parse_str(id)?;
        }
        if !r.url.is_empty() {
            let url = url::Url::parse(&r.url)?;
            ensure!(
                url.scheme() == "https"
                    && url.host().is_some()
                    && url.username().is_empty()
                    && url.password().is_none(),
                "Expected an HTTPS module URL without credentials"
            );
            ensure!(urls.insert((&r.profile, url)), "Duplicate module source");
        }
    }
    let mut result = Candidate::default();
    let active = records.iter().filter(|r| r.enabled);
    for record in active
        .clone()
        .filter(|r| r.profile.is_none())
        .chain(active.filter(|r| {
            r.profile
                .as_ref()
                .is_some_and(|id| id.eq_ignore_ascii_case(profile))
        }))
    {
        let m = parse(&record.source, &record.values)?;
        result.add(m, Some(record))?;
    }
    Ok(result)
}

/// Only execution inputs of the applied profile belong to its approval.
/// Renaming a module and refreshing a timestamp cannot revoke a live session.
pub fn grant_digest(bytes: &[u8], profile: &str) -> Result<[u8; 32]> {
    let records: Vec<Record> = serde_json::from_slice(bytes)?;
    let mut digest = Sha256::new();
    for r in records.iter().filter(|r| {
        r.enabled
            && r.profile
                .as_ref()
                .is_none_or(|id| id.eq_ignore_ascii_case(profile))
    }) {
        let id = uuid::Uuid::parse_str(&r.id)?;
        let scope = r
            .profile
            .as_deref()
            .map(uuid::Uuid::parse_str)
            .transpose()?;
        serde_json::to_writer(
            &mut digest,
            &(
                id.as_bytes(),
                scope.as_ref().map(uuid::Uuid::as_bytes),
                &r.source,
                &r.values,
                r.allow_policy,
                r.allow_https,
                &r.ca_fingerprint,
            ),
        )?;
    }
    Ok(digest.finalize().into())
}

// Swift evaluates system trust on a particular in-memory snapshot. The
// selected UUID matters even when all modules are global. This is a snapshot
// identifier for private IPC, never a persisted grant or a trust anchor.
fn https_grant(profile: &str, modules: &[u8; 32], fingerprint: &str) -> Result<String> {
    ensure!(
        fingerprint.len() == 64 && fingerprint.bytes().all(|b| b.is_ascii_hexdigit()),
        "Invalid local certificate approval"
    );
    let mut digest = Sha256::new();
    digest.update(uuid::Uuid::parse_str(profile)?.as_bytes());
    digest.update(modules);
    digest.update(fingerprint.as_bytes());
    Ok(format!("{:x}", digest.finalize()))
}

// Reuse the same module order, argument expansion, and rule parser in offline rule tests.
pub(crate) fn parsed_rule_lines(bytes: &[u8], profile: &str) -> Result<Vec<ParsedRuleLine>> {
    if bytes.is_empty() {
        return Ok(vec![]);
    }
    let c = candidate(bytes, profile)?;
    let rules = c.prefix()?;
    Ok(c.origins
        .into_iter()
        .zip(c.review.rules)
        .zip(rules)
        .map(|(((module_id, line), text), rule)| ParsedRuleLine {
            module_id,
            line,
            text,
            rule,
        })
        .collect())
}

pub fn apply(
    root: &Path,
    bytes: &[u8],
    profile: &str,
    verified_grant: Option<&str>,
    proxies: &std::collections::HashMap<smol_str::SmolStr, Arc<dyn meow_common::Proxy>>,
    rules: &mut Vec<Box<dyn Rule>>,
) -> Result<(HttpsPolicy, [u8; 32])> {
    let c = candidate(bytes, profile)?;
    let digest = grant_digest(bytes, profile)?;
    let mut prefix = c.prefix()?;
    for r in &prefix {
        ensure!(
            proxies.contains_key(r.adapter()),
            "Missing Surge rule policy: {}",
            r.adapter()
        );
    }
    let https = if let Some(expected) = c.fingerprint {
        let required = https_grant(profile, &digest, &expected)?;
        ensure!(
            verified_grant == Some(required.as_str()),
            "HTTPS approval changed. Verify the local certificate again."
        );
        let ca = identity::mitm_authority(root)?;
        ensure!(
            expected == identity::mitm_fingerprint(&ca)?,
            "Review the local certificate before enabling HTTPS"
        );
        c.policy.build(ca)?
    } else {
        None
    };
    if !prefix.is_empty() {
        prefix.append(rules);
        *rules = prefix;
    }
    Ok((https, digest))
}

pub fn dispatch(op: &str, args: &Value, root: &Path) -> Result<Value> {
    match op {
        "surge.identity" => identity::identity(root, args["create"].as_bool() == Some(true)),
        "surge.probe" => Ok(json!(identity::probe(root)?)),
        "surge.grant" => {
            let profile = args["profileID"].as_str().context("Missing profile")?;
            let fingerprint = args["caFingerprint"]
                .as_str()
                .context("Missing local certificate approval")?;
            let bytes = serde_json::to_vec(&args["catalog"])?;
            ensure!(
                candidate(&bytes, profile)?.fingerprint.as_deref() == Some(fingerprint),
                "Review the local certificate before enabling HTTPS"
            );
            Ok(json!(https_grant(
                profile,
                &grant_digest(&bytes, profile)?,
                fingerprint
            )?))
        }
        "surge.inspect" => {
            let source = args["source"].as_str().context("Missing Surge source")?;
            let values = match args.get("values") {
                Some(v) => serde_json::from_value(v.clone())?,
                None => BTreeMap::new(),
            };
            let mut c = Candidate::default();
            c.add(parse(source, &values)?, None)?;
            c.prefix()?;
            ensure!(
                !c.review.rules.is_empty()
                    || !c.review.headers.is_empty()
                    || !c.review.hosts.is_empty()
                    || !c.review.url_rewrites.is_empty()
                    || !c.review.body_rewrites.is_empty()
                    || !c.review.map_locals.is_empty(),
                "No active Surge rules"
            );
            let _ = c.policy.compile()?;
            Ok(serde_json::to_value(c.review)?)
        }
        "surge.review" => {
            let c = candidate(
                &serde_json::to_vec(&args["catalog"])?,
                args["profileID"].as_str().unwrap_or_default(),
            )?;
            let prefix = c.prefix()?;
            if let Some(yaml) = args["yaml"].as_str() {
                let (raw, _) =
                    crate::profile::parse(yaml, &Default::default(), cfg!(target_os = "ios"))?;
                let mut targets = HashSet::from(crate::profile::BUILTIN_POLICIES);
                targets.extend(
                    raw.proxies
                        .iter()
                        .flatten()
                        .filter_map(|p| p.get("name")?.as_str()),
                );
                targets.extend(raw.proxy_groups.iter().flatten().map(|g| g.name.as_str()));
                for r in prefix {
                    ensure!(
                        targets.contains(r.adapter()),
                        "Unknown Surge policy: {}",
                        r.adapter()
                    );
                }
            }
            if c.review.needs_https {
                if root.join("Private/identity.json").exists() {
                    c.policy.build(identity::mitm_authority(root)?)?;
                } else {
                    let _ = c.policy.compile()?;
                }
            }
            Ok(serde_json::to_value(c.review)?)
        }
        _ => bail!("Unknown module operation"),
    }
}
