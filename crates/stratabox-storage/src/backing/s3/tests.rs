use super::anon_http::parse_content_range_total;
use super::*;

#[test]
fn aws_official_s3_sigv4_range_get_test_vector() {
    let (amz_date, date_stamp) = format_amz_datetime(1_369_353_600);
    assert_eq!(date_stamp, "20130524");
    assert_eq!(amz_date, "20130524T000000Z");

    let signed = sign_s3_v4_request(&SigV4Params {
        method: "GET",
        raw_uri_path: "/test.txt",
        canonical_query: "",
        host_header: "examplebucket.s3.amazonaws.com",
        extra_headers: &[("range", "bytes=0-9")],
        payload_sha256: EMPTY_PAYLOAD_SHA256,
        region: "us-east-1",
        access_key: "AKIAIOSFODNN7EXAMPLE",
        secret_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        session_token: None,
        epoch_secs: 1_369_353_600,
    });

    assert_eq!(
        signed.signature,
        "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
    );
    assert_eq!(
        signed.authorization,
        "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
    );
}

#[test]
fn s3_uri_parsing_and_target_builder() {
    let mut cfg_local = S3BackendConfig::from_s3_uri("s3://my-bucket/strata/prod/")
        .unwrap()
        .with_credentials("minioadmin", "miniosecret")
        .with_path_style(true);
    cfg_local.endpoint = "http://127.0.0.1:9000".to_string();

    let backend = S3RangeBackend::new(cfg_local).unwrap();
    let (url, raw_path, host) = backend.build_target("blobs/test_slug/data.blob").unwrap();
    assert_eq!(host, "127.0.0.1:9000");
    assert_eq!(raw_path, "/my-bucket/strata/prod/blobs/test_slug/data.blob");
    assert_eq!(
        url,
        "http://127.0.0.1:9000/my-bucket/strata/prod/blobs/test_slug/data.blob"
    );

    let special_cfg = S3BackendConfig::new("http://[::1]:80", "my-bucket")
        .with_prefix("env=prod/ns:1+v2")
        .with_credentials("AKIA", "SECRET")
        .with_path_style(true);
    let special_backend = S3RangeBackend::new(special_cfg).unwrap();
    assert!(
        special_backend.endpoint.is_loopback,
        "bracketed IPv6 http://[::1]:80 must be detected as loopback"
    );
    assert_eq!(special_backend.endpoint.authority, "[::1]");
    assert!(parse_s3_endpoint_url("http://[::1]:9000").unwrap().is_loopback);
    assert!(
        !parse_s3_endpoint_url("https://[2001:db8::1]:8443")
            .unwrap()
            .is_loopback
    );

    let (sp_url, sp_raw_path, sp_host) = special_backend
        .build_target("layers/python:3.12+cpu@rev 1/meta.erofs")
        .unwrap();
    assert_eq!(sp_host, "[::1]");
    assert_eq!(
        sp_url,
        "http://[::1]/my-bucket/env%3Dprod/ns%3A1%2Bv2/layers/python%3A3.12%2Bcpu%40rev%201/meta.erofs"
    );
    let signed = special_backend.sign_headers(
        "GET",
        &sp_raw_path,
        &sp_host,
        &[],
        EMPTY_PAYLOAD_SHA256,
    );
    let canon_uri_line = signed.canonical_request.lines().nth(1).unwrap();
    assert_eq!(
        canon_uri_line,
        "/my-bucket/env%3Dprod/ns%3A1%2Bv2/layers/python%3A3.12%2Bcpu%40rev%201/meta.erofs"
    );
    assert!(
        !canon_uri_line.contains("%25"),
        "CanonicalURI must never double-encode percent escapes: {canon_uri_line}"
    );
}

#[test]
fn authenticated_head_403_and_405_fallback_to_range_zero_probe() {
    use axum::body::Body;
    use axum::extract::Path as AxumPath;
    use axum::http::{HeaderMap, Method, StatusCode};
    use axum::response::Response;
    use axum::routing::any;
    use axum::Router;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    let head_hits = Arc::new(AtomicUsize::new(0));
    let range_probe_hits = Arc::new(AtomicUsize::new(0));
    let head_hits_cl = Arc::clone(&head_hits);
    let range_hits_cl = Arc::clone(&range_probe_hits);

    let (addr_tx, addr_rx) = std::sync::mpsc::sync_channel(1);
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let srv_thread = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let _ = addr_tx.send(addr);
            let app = Router::new().route(
                "/{*path}",
                any(
                    move |method: Method, headers: HeaderMap, AxumPath(path): AxumPath<String>| {
                        let hh = Arc::clone(&head_hits_cl);
                        let rh = Arc::clone(&range_hits_cl);
                        async move {
                            let has_auth = headers
                                .get("authorization")
                                .and_then(|v| v.to_str().ok())
                                .is_some_and(|s| s.starts_with("AWS4-HMAC-SHA256 "));
                            if !has_auth {
                                return Response::builder()
                                    .status(StatusCode::UNAUTHORIZED)
                                    .body(Body::empty())
                                    .unwrap();
                            }
                            if method == Method::HEAD {
                                hh.fetch_add(1, Ordering::Relaxed);
                                let st = if path.ends_with("forbid.bin") {
                                    StatusCode::FORBIDDEN
                                } else {
                                    StatusCode::METHOD_NOT_ALLOWED
                                };
                                return Response::builder()
                                    .status(st)
                                    .body(Body::empty())
                                    .unwrap();
                            }
                            if headers.get("range").and_then(|v| v.to_str().ok())
                                == Some("bytes=0-0")
                            {
                                rh.fetch_add(1, Ordering::Relaxed);
                                if path.ends_with("missing.bin") {
                                    return Response::builder()
                                        .status(StatusCode::NOT_FOUND)
                                        .body(Body::empty())
                                        .unwrap();
                                }
                                return Response::builder()
                                    .status(StatusCode::PARTIAL_CONTENT)
                                    .header("content-range", "bytes 0-0/65536")
                                    .header("content-length", "1")
                                    .body(Body::from(vec![0xAB]))
                                    .unwrap();
                            }
                            Response::builder()
                                .status(StatusCode::BAD_REQUEST)
                                .body(Body::empty())
                                .unwrap()
                        }
                    },
                ),
            );
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = stop_rx.await;
                })
                .await;
        });
    });

    let addr = addr_rx.recv().unwrap();
    let cfg = S3BackendConfig::new(format!("http://{addr}"), "auth-bkt")
        .with_credentials("AKIA_TEST", "SECRET_TEST")
        .with_path_style(true);
    let backend = S3RangeBackend::new(cfg).unwrap();
    assert!(backend.has_credentials());

    assert_eq!(backend.head_object("forbid.bin").unwrap(), Some(65_536));
    assert_eq!(backend.head_object("method405.bin").unwrap(), Some(65_536));
    assert_eq!(backend.head_object("missing.bin").unwrap(), None);
    assert_eq!(head_hits.load(Ordering::Relaxed), 3);
    assert_eq!(range_probe_hits.load(Ordering::Relaxed), 3);

    let _ = stop_tx.send(());
    let _ = srv_thread.join();
}

#[test]
fn hf_and_http_uri_mapping_and_content_range_parser() {
    let cfg = S3BackendConfig::from_hf_uri_with_endpoint(
        "hf://datasets/stratabox/swebench-erofs",
        DEFAULT_HF_ENDPOINT,
    )
    .unwrap();
    assert!(!cfg.has_credentials());
    assert!(cfg.path_style);
    assert_eq!(
        cfg.endpoint,
        "https://huggingface.co/datasets/stratabox/swebench-erofs/resolve"
    );
    assert_eq!(cfg.bucket, "main");
    assert_eq!(cfg.prefix, "");

    let backend = S3RangeBackend::new(cfg).unwrap();
    assert!(!backend.has_credentials());
    let (url, _, _) = backend
        .build_target("layers/swebench_base/meta.erofs")
        .unwrap();
    assert_eq!(
        url,
        "https://huggingface.co/datasets/stratabox/swebench-erofs/resolve/main/layers/swebench_base/meta.erofs"
    );

    let mirror_cfg = S3BackendConfig::from_hf_uri_with_endpoint(
        "hf://datasets/stratabox/swebench-erofs@v2.1/sub/dir/",
        "https://hf-mirror.com/",
    )
    .unwrap();
    let mirror_backend = S3RangeBackend::new(mirror_cfg).unwrap();
    let (m_url, _, _) = mirror_backend
        .build_target("layers/slug/meta.erofs")
        .unwrap();
    assert_eq!(
        m_url,
        "https://hf-mirror.com/datasets/stratabox/swebench-erofs/resolve/v2.1/sub/dir/layers/slug/meta.erofs"
    );

    let model_b = S3RangeBackend::new(
        S3BackendConfig::from_hf_uri_with_endpoint("hf://org/model-a@sha123", DEFAULT_HF_ENDPOINT)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        model_b.build_target("config.json").unwrap().0,
        "https://huggingface.co/org/model-a/resolve/sha123/config.json"
    );
    let space_b = S3RangeBackend::new(
        S3BackendConfig::from_hf_uri_with_endpoint("hf://spaces/org/app", DEFAULT_HF_ENDPOINT)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        space_b.build_target("app.py").unwrap().0,
        "https://huggingface.co/spaces/org/app/resolve/main/app.py"
    );

    for bad in [
        "hf://",
        "hf://datasets",
        "hf://datasets/stratabox",
        "hf://datasets/stratabox/",
        "hf://datasets//repo",
        "hf://datasets/stratabox/repo@",
        "hf://datasets/stratabox/@main",
        "hf://only-org",
        "hf://datasets/stratabox/repo/../escape",
    ] {
        assert!(
            S3BackendConfig::from_hf_uri_with_endpoint(bad, DEFAULT_HF_ENDPOINT).is_err(),
            "expected error for malformed URI {bad:?}"
        );
    }

    let http_b = S3RangeBackend::from_uri("https://cdn.example.com/erofs/prod/").unwrap();
    assert!(!http_b.has_credentials());
    assert_eq!(
        http_b.build_target("layers/a/meta.erofs").unwrap().0,
        "https://cdn.example.com/erofs/prod/layers/a/meta.erofs"
    );
    assert!(S3BackendConfig::from_uri("https://cdn.example.com/").is_err());

    assert_eq!(
        parse_content_range_total("bytes 0-0/1048576"),
        Some(Some(1_048_576))
    );
    assert_eq!(parse_content_range_total("BYTES 0-0/*"), Some(None));
    assert_eq!(parse_content_range_total("items 0-0/10"), None);
}
