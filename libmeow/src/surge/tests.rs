use super::*;
use boring::asn1::{Asn1Integer, Asn1Time};
use boring::bn::{BigNum, MsbOption};
use boring::hash::MessageDigest;
use boring::pkey::PKey;
use boring::rsa::Rsa;
use boring::ssl::{SslAcceptor, SslMethod};
use boring::x509::extension::SubjectAlternativeName;
use boring::x509::{X509Name, X509};
use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1 as client_h1;
use hyper::server::conn::http1 as server_h1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use meow_transport::tls::{TlsConfig, TlsLayer};
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream};

const ID: &str = "BB4BA329-3C2C-4F94-9FEE-E8BCDB7C1C3E";

#[test]
fn inspection_keeps_defaults_across_all_argument_declarations() {
    let source = "\u{feff}#!arguments=site:old.test, extra:abc:def\n\
                  #!name=Example\n#! ArGuMeNtS = target : REJECT, optional\n\
                  [Rule]\nDOMAIN,{{{site}}},{{{target}}}\n#!arguments=ignored:1";
    let review = dispatch(
        "surge.inspect",
        &json!({"source":source,"values":{"site":"new.test"}}),
        Path::new("/"),
    )
    .unwrap();
    assert_eq!(
        review["arguments"],
        json!({"site":"old.test","target":"REJECT","extra":"abc:def","optional":""})
    );
    assert_eq!(review["rules"], json!(["DOMAIN,new.test,REJECT"]));
}

#[test]
fn invalid_or_disallowed_sources_are_rejected() {
    for input in [
        "mitm: {enable: true}",
        "[Script]\ntask = type=cron, script-path=task.js",
        "[Host]\na = b",
        "[Panel]\nDemo = title=Panel demo, content=Sample",
        "[MITM]\nhostname = %INSERT%",
        "#!system=linux\n[Rule]\nDOMAIN,example.test,DIRECT",
        "[MITM]\nca-p12 = external",
        "[Header Rewrite]\n[ header-del X-Test",
        "[Header Rewrite]\n. header-add Host test",
        "[Rule]\n# empty",
    ] {
        assert!(
            dispatch("surge.inspect", &json!({"source":input}), Path::new("/")).is_err(),
            "{input}"
        );
    }
}

#[test]
fn review_displays_only_the_effective_host_order() {
    let text = "[MITM]\nhostname = old.test\nhostname = *.test\nhostname = %INSERT% -skip.test,other.test\nhostname = %APPEND% example.test:8443";
    let result = dispatch("surge.inspect", &json!({"source":text}), Path::new("/")).unwrap();
    assert_eq!(
        result["hosts"],
        json!(["-skip.test", "other.test", "*.test", "example.test:8443"])
    );
}

#[test]
fn surge_extended_sections_and_warnings_are_supported() {
    let text = "\
#!name=Extended Surge
#!desc=Full rewrite fixture
[MITM]
hostname = %APPEND% api.example.test
hostname-disabled = private.example.test
skip-server-cert-verify = true
h2 = true
[Header Rewrite]
http-request ^https://api\\.example\\.test header-replace-regex User-Agent Foo Bar
[URL Rewrite]
^https://api\\.example\\.test/ads - reject-dict
^https://api\\.example\\.test/old https://api.example.test/new 302
[Body Rewrite]
http-response ^https://api\\.example\\.test/feed \"ad\":true \"ad\":false
http-response-jq ^https://api\\.example\\.test/v2 del(.ads) | .vip = true
[Map Local]
^https://api\\.example\\.test/mock data-type=json data=\"{\\\"ok\\\":true}\" status-code=201 header=\"X-Mock: 1\"
[Panel]
Status = title=Demo, content=Ignored
";
    let review = dispatch("surge.inspect", &json!({"source": text}), Path::new("/")).unwrap();
    assert_eq!(review["format"], "surge");
    assert_eq!(review["name"], "Extended Surge");
    assert_eq!(review["needsHTTPS"], true);
    assert_eq!(
        review["hosts"],
        json!(["api.example.test", "-private.example.test"])
    );
    assert_eq!(review["skipVerifyHosts"], json!(["api.example.test"]));
    assert_eq!(review["headers"].as_array().unwrap().len(), 1);
    assert_eq!(review["urlRewrites"].as_array().unwrap().len(), 2);
    assert_eq!(review["bodyRewrites"].as_array().unwrap().len(), 2);
    assert_eq!(review["mapLocals"].as_array().unwrap().len(), 1);
    assert!(!review["warnings"].as_array().unwrap().is_empty());
}

#[test]
fn loon_quantumult_x_and_stash_modules_parse_cleanly() {
    let loon = "\
#!name=Loon Plugin
[Argument]
host = input, ad.loon.test
[MITM]
hostname = {host}
[Rewrite]
^https://{host}/banner reject-img
^https://{host}/feed response-body-json-del data.ads
request if url ~ /^https:\\/\\/ad\\.loon\\.test\\/v2/ then reject(\"dict\")
[Rule]
DOMAIN,{host},REJECT-NO-DROP
";
    let loon_review = dispatch(
        "surge.inspect",
        &json!({"source": loon, "values": {"host": "custom.loon.test"}}),
        Path::new("/"),
    )
    .unwrap();
    assert_eq!(loon_review["format"], "loon");
    assert_eq!(loon_review["arguments"], json!({"host": "ad.loon.test"}));
    assert_eq!(loon_review["hosts"], json!(["custom.loon.test"]));
    assert_eq!(loon_review["urlRewrites"].as_array().unwrap().len(), 2);
    assert_eq!(loon_review["bodyRewrites"].as_array().unwrap().len(), 1);
    assert_eq!(
        loon_review["rules"],
        json!(["DOMAIN,custom.loon.test,REJECT"])
    );

    let qx = "\
/*
#!name=QX Dual JS
[filter_local]
host-suffix, qx-ad.test, REJECT
[rewrite_local]
^https://qx\\.test/ad url reject-dict
^https://qx\\.test/old url 307 https://qx.test/new
^https://qx\\.test/api url request-header (\\r\\n)User-Agent:[^\\r\\n]+ request-header $1User-Agent: Custom
^https://qx\\.test/api url response-body \"ads\":1 response-body \"ads\":0
^https://qx\\.test/echo url echo-response application/json echo-response {\"ok\":1}
[mitm]
hostname = qx.test
skip_validating_cert = true
*/
console.log('ignored trailing js');
";
    let qx_review = dispatch("surge.inspect", &json!({"source": qx}), Path::new("/")).unwrap();
    assert_eq!(qx_review["format"], "quantumult-x");
    assert_eq!(qx_review["hosts"], json!(["qx.test"]));
    assert_eq!(qx_review["skipVerifyHosts"], json!(["qx.test"]));
    assert_eq!(qx_review["urlRewrites"].as_array().unwrap().len(), 2);
    assert_eq!(qx_review["headers"].as_array().unwrap().len(), 1);
    assert_eq!(qx_review["bodyRewrites"].as_array().unwrap().len(), 1);
    assert_eq!(qx_review["mapLocals"].as_array().unwrap().len(), 1);
    assert_eq!(
        qx_review["rules"],
        json!(["DOMAIN-SUFFIX,qx-ad.test,REJECT"])
    );

    let qx_snippet = "\
hostname = snippet.test
^https://snippet\\.test/old url 307 https://snippet.test/new
host, tracker.snippet.test, REJECT
";
    let snippet_review = dispatch(
        "surge.inspect",
        &json!({"source": qx_snippet}),
        Path::new("/"),
    )
    .unwrap();
    assert_eq!(snippet_review["format"], "quantumult-x");
    assert_eq!(snippet_review["hosts"], json!(["snippet.test"]));
    assert_eq!(snippet_review["urlRewrites"].as_array().unwrap().len(), 1);
    assert_eq!(
        snippet_review["rules"],
        json!(["DOMAIN,tracker.snippet.test,REJECT"])
    );

    let stash = "\
name: Stash Override
desc: Ad block override
arguments:
  host:
    type: input
    default: api.stash.test
http:
  mitm:
    - ${args.host}
  url-rewrite:
    - ^https://${args.host}/ad - reject-array
  header-rewrite:
    - ^https://${args.host}/ request-add X-Stash 1
  body-rewrite:
    - ^https://${args.host}/feed response-json-del ads
  mock:
    - match: ^https://${args.host}/ping
      status-code: 200
      data-type: json
      body: '{\"pong\":true}'
rules:
  - DOMAIN,${args.host},DIRECT
";
    let stash_review = dispatch(
        "surge.inspect",
        &json!({"source": stash, "values": {"host": "edge.stash.test"}}),
        Path::new("/"),
    )
    .unwrap();
    assert_eq!(stash_review["format"], "stash");
    assert_eq!(stash_review["name"], "Stash Override");
    assert_eq!(stash_review["hosts"], json!(["edge.stash.test"]));
    assert_eq!(stash_review["urlRewrites"].as_array().unwrap().len(), 1);
    assert_eq!(stash_review["headers"].as_array().unwrap().len(), 1);
    assert_eq!(stash_review["bodyRewrites"].as_array().unwrap().len(), 1);
    assert_eq!(stash_review["mapLocals"].as_array().unwrap().len(), 1);
    assert_eq!(
        stash_review["rules"],
        json!(["DOMAIN,edge.stash.test,DIRECT"])
    );
}

#[test]
fn policy_and_scope_require_approval() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("Private")).unwrap();
    let cert = identity::identity(root.path(), true).unwrap();
    let mut m = json!({"id":ID,"source":"[MITM]\nhostname = %APPEND% -skip.example.test, *.example.test\n[Header Rewrite]\nhttp-request ^https://api header-add X-Demo yes\n[Rule]\nDOMAIN,example.test,REJECT", "enabled":true,"profileID":ID});
    let raw = meow_config::parse_raw_yaml("rules: ['MATCH,DIRECT']").unwrap();
    let cfg = meow_config::rebuild_from_raw(&raw).unwrap();
    let eval = |m: &Value, id: &str, grant: Option<&str>| {
        let mut rules = vec![];
        let (https, _) = apply(
            root.path(),
            &serde_json::to_vec(&[m]).unwrap(),
            id,
            grant,
            &cfg.proxies,
            &mut rules,
        )?;
        anyhow::Ok((rules, https))
    };
    let grant = |m: &Value, fingerprint: &Value| {
        dispatch(
            "surge.grant",
            &json!({"catalog":[m],"profileID":ID,"caFingerprint":fingerprint}),
            root.path(),
        )
    };
    assert!(eval(&m, ID, None).is_err());
    assert!(eval(&m, "", None).unwrap().0.is_empty());
    m["allowPolicy"] = json!(true);
    m["allowHTTPS"] = json!(true);
    assert!(eval(&m, ID, None).is_err());
    m["caFingerprint"] = cert["sha256"].clone();
    let wrong = json!("f".repeat(64));
    assert!(grant(&m, &wrong).is_err());
    let verified = grant(&m, &cert["sha256"]).unwrap();
    assert!(eval(&m, ID, None).is_err());
    let (rules, policy) = eval(&m, ID, verified.as_str()).unwrap();
    assert_eq!(rules[0].adapter(), "REJECT");
    let policy = policy.unwrap();
    assert!(policy.matches("api.example.test", 443));
    assert!(!policy.matches("skip.example.test", 443));
    assert!(!policy.matches("api.example.test", 80));
    m["caFingerprint"] = wrong.clone();
    let other = grant(&m, &wrong).unwrap();
    assert!(eval(&m, ID, other.as_str()).is_err());
    m["enabled"] = json!(false);
    assert!(eval(&m, ID, None).unwrap().1.is_none());
}

#[test]
fn grant_digest_canonicalizes_uuid_case() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("Private")).unwrap();
    let cert = identity::identity(root.path(), true).unwrap();
    let upper = ID;
    let lower = ID.to_ascii_lowercase();
    let make = |id: &str, profile: &str| {
        json!({
            "id": id,
            "profileID": profile,
            "enabled": true,
            "allowPolicy": true,
            "allowHTTPS": true,
            "caFingerprint": cert["sha256"],
            "source": "[MITM]\nhostname = api.example.test\n[Rule]\nDOMAIN,example.test,DIRECT"
        })
    };
    let upper_record = make(upper, upper);
    let lower_record = make(&lower, &lower);
    let upper_bytes = serde_json::to_vec(&[&upper_record]).unwrap();
    let lower_bytes = serde_json::to_vec(&[&lower_record]).unwrap();
    assert_eq!(
        grant_digest(&upper_bytes, upper).unwrap(),
        grant_digest(&lower_bytes, &lower).unwrap()
    );
    assert_eq!(
        grant_digest(&upper_bytes, &lower).unwrap(),
        grant_digest(&lower_bytes, upper).unwrap()
    );
    let grant_lower = dispatch(
        "surge.grant",
        &json!({"catalog": [&lower_record], "profileID": lower, "caFingerprint": cert["sha256"]}),
        root.path(),
    )
    .unwrap();
    let raw = meow_config::parse_raw_yaml("rules: ['MATCH,DIRECT']").unwrap();
    let cfg = meow_config::rebuild_from_raw(&raw).unwrap();
    let mut rules = vec![];
    let (policy, _) = apply(
        root.path(),
        &upper_bytes,
        upper,
        grant_lower.as_str(),
        &cfg.proxies,
        &mut rules,
    )
    .unwrap();
    assert!(policy.is_some());
}

struct DuplexProxyConn(DuplexStream);

impl AsyncRead for DuplexProxyConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for DuplexProxyConn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl meow_common::conn::ProxyConn for DuplexProxyConn {}

fn self_signed_acceptor(host: &str) -> SslAcceptor {
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut name = X509Name::builder().unwrap();
    name.append_entry_by_text("CN", host).unwrap();
    let name = name.build();
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    let mut serial = BigNum::new().unwrap();
    serial.rand(64, MsbOption::ONE, false).unwrap();
    cert.set_serial_number(&Asn1Integer::from_bn(&serial).unwrap())
        .unwrap();
    cert.set_subject_name(&name).unwrap();
    cert.set_issuer_name(&name).unwrap();
    cert.set_pubkey(&key).unwrap();
    cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    let san = SubjectAlternativeName::new()
        .dns(host)
        .build(&cert.x509v3_context(None, None))
        .unwrap();
    cert.append_extension(&san).unwrap();
    cert.sign(&key, MessageDigest::sha256()).unwrap();
    let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    builder.set_certificate(&cert.build()).unwrap();
    builder.set_private_key(&key).unwrap();
    builder.build()
}

#[test]
fn mitm_processor_executes_url_header_body_map_local_and_skip_verify_end_to_end() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("Private")).unwrap();
    let cert_info = identity::identity(root.path(), true).unwrap();
    let host = "rewrite.example.test";
    let source = format!(
        "\
[MITM]
hostname = {host}
skip-server-cert-verify = true
[Header Rewrite]
http-request ^https://{host}/(old-path|echo) header-add X-Injected from-mitm
http-response ^https://{host}/echo header-replace-regex X-Server old new
[URL Rewrite]
^https://{host}/ad - reject-dict
^https://{host}/redir https://{host}/dest 302
^https://{host}/old-path https://{host}/echo header
[Body Rewrite]
http-response ^https://{host}/echo \"ads\":true \"ads\":false
http-response-jq ^https://{host}/echo del(.banner) | .clean = true
[Map Local]
^https://{host}/local data-type=json data=\"{{\\\"local\\\":1}}\" status-code=201 header=\"X-Local: yes\"
"
    );
    let record = json!({
        "id": ID,
        "enabled": true,
        "allowHTTPS": true,
        "caFingerprint": cert_info["sha256"],
        "source": source,
    });
    let raw_catalog = serde_json::to_vec(&[&record]).unwrap();
    let grant = dispatch(
        "surge.grant",
        &json!({"catalog": [&record], "profileID": ID, "caFingerprint": cert_info["sha256"]}),
        root.path(),
    )
    .unwrap();
    let raw = meow_config::parse_raw_yaml("rules: ['MATCH,DIRECT']").unwrap();
    let cfg = meow_config::rebuild_from_raw(&raw).unwrap();
    let mut rules = vec![];
    let (policy, _) = apply(
        root.path(),
        &raw_catalog,
        ID,
        grant.as_str(),
        &cfg.proxies,
        &mut rules,
    )
    .unwrap();
    let handler = policy.expect("MITM policy");
    let ca_der = identity::mitm_authority(root.path())
        .unwrap()
        .certificate()
        .to_der()
        .unwrap();

    crate::runtime().block_on(async move {
        let (client_side, mut mitm_client) = tokio::io::duplex(64 * 1024);
        let (mitm_upstream, server_side) = tokio::io::duplex(64 * 1024);

        let upstream_acceptor = self_signed_acceptor(host);
        let upstream_task = tokio::spawn(async move {
            let tls = tokio_boring::accept(&upstream_acceptor, server_side)
                .await
                .unwrap();
            let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                let injected = req
                    .headers()
                    .get("x-injected")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_owned();
                let path = req.uri().path().to_owned();
                let payload = json!({
                    "path": path,
                    "injected": injected,
                    "ads": true,
                    "banner": "remove-me",
                })
                .to_string();
                let resp = Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/json")
                    .header("x-server", "old-edge")
                    .body(Full::new(Bytes::from(payload)))
                    .unwrap();
                Ok::<_, hyper::Error>(resp)
            });
            let _ = server_h1::Builder::new()
                .serve_connection(TokioIo::new(tls), svc)
                .await;
        });

        let mitm_task = tokio::spawn(async move {
            let _ = handler
                .serve(
                    host,
                    443,
                    &mut mitm_client,
                    Box::new(DuplexProxyConn(mitm_upstream)),
                )
                .await;
        });

        let mut tls = TlsConfig::new(host);
        tls.additional_roots.push(ca_der);
        tls.alpn.push("http/1.1".to_owned());
        let client_tls = TlsLayer::new(&tls)
            .unwrap()
            .connect_typed(client_side)
            .await
            .unwrap();
        let (mut sender, conn) = client_h1::Builder::new()
            .handshake::<_, Full<Bytes>>(TokioIo::new(client_tls))
            .await
            .unwrap();
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });

        // 1. URL rewrite: reject-dict
        let resp = sender
            .send_request(
                Request::get("/ad")
                    .header("host", host)
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"{}");

        // 2. URL rewrite: 302 redirect
        let resp = sender
            .send_request(
                Request::get("/redir")
                    .header("host", host)
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FOUND);
        assert_eq!(resp.headers()["location"], format!("https://{host}/dest"));

        // 3. Map Local
        let resp = sender
            .send_request(
                Request::get("/local")
                    .header("host", host)
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        assert_eq!(resp.headers()["x-local"], "yes");
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], br#"{"local":1}"#);

        // 4. Transparent URL rewrite (/old-path -> /echo), headers, and body regex/jq.
        let resp = sender
            .send_request(
                Request::get("/old-path")
                    .header("host", host)
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers()["x-server"], "new-edge");
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["path"], "/echo");
        assert_eq!(parsed["injected"], "from-mitm");
        assert_eq!(parsed["ads"], false);
        assert!(parsed.get("banner").is_none());
        assert_eq!(parsed["clean"], true);

        drop(sender);
        conn_task.abort();
        mitm_task.abort();
        upstream_task.abort();
    });
}
