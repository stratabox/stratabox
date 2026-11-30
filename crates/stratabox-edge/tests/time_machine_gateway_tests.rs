//! End-to-end integration tests for the StrataBox Edge L7 "Time-Machine" Anti-Contamination
//! Proxy Gateway (`knowledge_cutoff` + `blocked_repos`).

mod common;

use async_trait::async_trait;
use axum::body::Body;
use axum::extract::{Path as AxumPath, Request};
use axum::http::header::{ACCEPT, CONTENT_TYPE};
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use axum::Router;
use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use common::{send_json, test_config};
use parking_lot::Mutex;
use serde_json::Value;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use stratabox_edge::EdgeDaemon;
use stratabox_proto::{
    AetherEndpoint, ApiResult, BackendKind, BoxedAetherStream, CreateSandboxRequest, ErrorCode,
    FnCallInvokeRequest, FnCallInvokeResponse, MockSandboxRuntime, MockStorageProvider,
    MountedRootfs, PauseMetrics, ResumeMetrics, SandboxId, SandboxInfo, SandboxRuntime,
    SandboxSpawnSpec, SpawnedSandbox, StopSandboxResponse,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct CapturingRuntime {
    inner: MockSandboxRuntime,
    spawned_specs: Mutex<Vec<SandboxSpawnSpec>>,
}

impl CapturingRuntime {
    fn new() -> Self {
        Self {
            inner: MockSandboxRuntime::default(),
            spawned_specs: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl SandboxRuntime for CapturingRuntime {
    fn supported_backends(&self) -> Vec<BackendKind> {
        self.inner.supported_backends()
    }

    fn hardware_tags(&self) -> Vec<String> {
        self.inner.hardware_tags()
    }

    async fn spawn(
        &self,
        spec: &SandboxSpawnSpec,
        rootfs: &MountedRootfs,
    ) -> ApiResult<SpawnedSandbox> {
        self.spawned_specs.lock().push(spec.clone());
        self.inner.spawn(spec, rootfs).await
    }

    async fn connect_aether(
        &self,
        sandbox_id: &SandboxId,
        endpoint: &AetherEndpoint,
    ) -> ApiResult<BoxedAetherStream> {
        self.inner.connect_aether(sandbox_id, endpoint).await
    }

    async fn is_alive(&self, sandbox_id: &SandboxId) -> ApiResult<bool> {
        self.inner.is_alive(sandbox_id).await
    }

    async fn pause(&self, sandbox_id: &SandboxId) -> ApiResult<PauseMetrics> {
        self.inner.pause(sandbox_id).await
    }

    async fn resume(&self, sandbox_id: &SandboxId) -> ApiResult<ResumeMetrics> {
        self.inner.resume(sandbox_id).await
    }

    async fn update_network_rules(
        &self,
        sandbox_id: &SandboxId,
        rules: &BTreeMap<String, bool>,
        custom_allowlist: &[String],
    ) -> ApiResult<()> {
        self.inner
            .update_network_rules(sandbox_id, rules, custom_allowlist)
            .await
    }

    async fn stop(&self, sandbox_id: &SandboxId) -> ApiResult<()> {
        self.inner.stop(sandbox_id).await
    }

    async fn invoke_fncall(&self, req: &FnCallInvokeRequest) -> ApiResult<FnCallInvokeResponse> {
        self.inner.invoke_fncall(req).await
    }
}

async fn spawn_mock_pypi_server() -> SocketAddr {
    let app = Router::new()
        .route("/simple/django/", get(mock_pypi_simple_django))
        .route("/simple/legacyhtml/", get(mock_pypi_simple_legacy_html))
        .route("/simple/futurepkg/", get(mock_pypi_simple_futurepkg))
        .route("/pypi/django/json", get(mock_pypi_json_django))
        .route("/pypi/legacyhtml/json", get(mock_pypi_json_legacy_html))
        .route("/packages/{filename}", get(mock_pypi_package_download));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

async fn mock_pypi_simple_django(req: Request) -> Response {
    let accept = req
        .headers()
        .get(ACCEPT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    if accept.contains("application/vnd.pypi.simple.v1+json") {
        let payload = serde_json::json!({
            "meta": {"api-version": "1.1"},
            "name": "django",
            "versions": ["5.1", "5.2"],
            "files": [
                {
                    "filename": "Django-5.1-py3-none-any.whl",
                    "url": "../../packages/Django-5.1-py3-none-any.whl#sha256=1111",
                    "hashes": {"sha256": "1111"},
                    "upload-time": "2024-11-15T10:00:00Z"
                },
                {
                    "filename": "Django-5.1.tar.gz",
                    "url": "../../packages/Django-5.1.tar.gz#sha256=1112",
                    "hashes": {"sha256": "1112"},
                    "upload-time": "2024-11-15T10:05:00Z"
                },
                {
                    "filename": "Django-5.2-py3-none-any.whl",
                    "url": "../../packages/Django-5.2-py3-none-any.whl#sha256=2222",
                    "hashes": {"sha256": "2222"},
                    "upload-time": "2025-08-20T14:30:00Z"
                },
                {
                    "filename": "Django-5.2.tar.gz",
                    "url": "../../packages/Django-5.2.tar.gz#sha256=2223",
                    "hashes": {"sha256": "2223"},
                    "upload-time": "2025-08-20T14:35:00Z"
                }
            ]
        });
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/vnd.pypi.simple.v1+json")
            .body(Body::from(serde_json::to_vec(&payload).unwrap()))
            .unwrap()
    } else {
        let html = r#"<!DOCTYPE html>
<html>
  <body>
    <a href="../../packages/Django-5.1-py3-none-any.whl#sha256=1111" data-requires-python="&gt;=3.10" data-upload-time="2024-11-15T10:00:00Z">Django-5.1-py3-none-any.whl</a><br/>
    <a href="../../packages/Django-5.2-py3-none-any.whl#sha256=2222" data-requires-python="&gt;=3.10" data-upload-time="2025-08-20T14:30:00Z">Django-5.2-py3-none-any.whl</a><br/>
  </body>
</html>"#;
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "text/html; charset=utf-8")
            .body(Body::from(html))
            .unwrap()
    }
}

async fn mock_pypi_simple_legacy_html(req: Request) -> Response {
    let accept = req
        .headers()
        .get(ACCEPT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if accept.contains("application/vnd.pypi.simple.v1+json") {
        // Simulate a legacy mirror that returns 406 on PEP 691 JSON so `/pypi/{pkg}/json` is consulted.
        return StatusCode::NOT_ACCEPTABLE.into_response();
    }
    // Anchors deliberately omit `data-upload-time`.
    let html = r#"<!DOCTYPE html>
<html>
  <body>
    <a data-requires-python=">=3.9" href="../../packages/legacyhtml-1.0.0.tar.gz">legacyhtml-1.0.0.tar.gz</a><br/>
    <a data-requires-python=">=3.9" href="../../packages/legacyhtml-2.0.0.tar.gz">legacyhtml-2.0.0.tar.gz</a><br/>
  </body>
</html>"#;
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "text/html; charset=utf-8")
        .body(Body::from(html))
        .unwrap()
}

async fn mock_pypi_json_legacy_html() -> Response {
    let payload = serde_json::json!({
        "info": {"name": "legacyhtml", "version": "2.0.0"},
        "releases": {
            "1.0.0": [{
                "filename": "legacyhtml-1.0.0.tar.gz",
                "url": "../../packages/legacyhtml-1.0.0.tar.gz",
                "upload_time_iso_8601": "2024-11-15T10:00:00Z"
            }],
            "2.0.0": [{
                "filename": "legacyhtml-2.0.0.tar.gz",
                "url": "../../packages/legacyhtml-2.0.0.tar.gz",
                "upload_time_iso_8601": "2025-08-20T10:00:00Z"
            }]
        }
    });
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&payload).unwrap()))
        .unwrap()
}

async fn mock_pypi_simple_futurepkg() -> Response {
    let payload = serde_json::json!({
        "meta": {"api-version": "1.1"},
        "name": "futurepkg",
        "files": [
            {
                "filename": "futurepkg-1.0.0-py3-none-any.whl",
                "url": "../../packages/futurepkg-1.0.0-py3-none-any.whl",
                "upload-time": "2025-08-20T00:00:00Z"
            }
        ]
    });
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/vnd.pypi.simple.v1+json")
        .body(Body::from(serde_json::to_vec(&payload).unwrap()))
        .unwrap()
}

async fn mock_pypi_json_django() -> Response {
    let payload = serde_json::json!({
        "info": {"name": "Django", "version": "5.2"},
        "releases": {
            "5.1": [{
                "filename": "Django-5.1-py3-none-any.whl",
                "url": "../../packages/Django-5.1-py3-none-any.whl",
                "upload_time": "2024-11-15T10:00:00",
                "upload_time_iso_8601": "2024-11-15T10:00:00Z"
            }],
            "5.2": [{
                "filename": "Django-5.2-py3-none-any.whl",
                "url": "../../packages/Django-5.2-py3-none-any.whl",
                "upload_time": "2025-08-20T14:30:00",
                "upload_time_iso_8601": "2025-08-20T14:30:00Z"
            }]
        },
        "urls": [{
            "filename": "Django-5.2-py3-none-any.whl",
            "url": "../../packages/Django-5.2-py3-none-any.whl",
            "upload_time_iso_8601": "2025-08-20T14:30:00Z"
        }]
    });
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&payload).unwrap()))
        .unwrap()
}

async fn mock_pypi_package_download(AxumPath(filename): AxumPath<String>) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/octet-stream")
        .body(Body::from(format!("mock-pypi-artifact:{filename}")))
        .unwrap()
}

async fn spawn_mock_npm_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let app = Router::new()
        .route("/react", get(move |req: Request| mock_npm_react(req, addr)))
        .route(
            "/future-npm-only",
            get(move || mock_npm_future_only(addr)),
        )
        .route(
            "/react/-/{tarball}",
            get(|AxumPath(tb): AxumPath<String>| async move {
                format!("mock-npm-tarball:{tb}")
            }),
        )
        .fallback(move |req: Request| async move {
            let p = req.uri().path().to_string();
            if p == "/@types%2fnode" || p == "/@types%2Fnode" || p == "/@types/node" {
                return mock_npm_types_node(addr).await;
            }
            StatusCode::NOT_FOUND.into_response()
        });

    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

async fn mock_npm_react(req: Request, addr: SocketAddr) -> Response {
    let accept = req
        .headers()
        .get(ACCEPT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    // Simulate npm abbreviated corgi omitting `"time"` if gateway failed to request `application/json`.
    if accept.contains("application/vnd.npm.install-v1+json") && !accept.contains("application/json")
    {
        let corgi = serde_json::json!({
            "name": "react",
            "dist-tags": {"latest": "19.1.0"},
            "versions": {
                "18.3.1": {"name": "react", "version": "18.3.1"},
                "19.1.0": {"name": "react", "version": "19.1.0"}
            }
        });
        return Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/vnd.npm.install-v1+json")
            .body(Body::from(serde_json::to_vec(&corgi).unwrap()))
            .unwrap();
    }

    let payload = serde_json::json!({
        "name": "react",
        "dist-tags": {
            "latest": "19.1.0",
            "next": "19.2.0-canary.1",
            "legacy": "18.2.0"
        },
        "versions": {
            "18.2.0": {
                "name": "react",
                "version": "18.2.0",
                "dist": {"tarball": format!("http://{addr}/react/-/react-18.2.0.tgz")}
            },
            "18.3.1": {
                "name": "react",
                "version": "18.3.1",
                "dist": {"tarball": format!("http://{addr}/react/-/react-18.3.1.tgz")}
            },
            "19.1.0": {
                "name": "react",
                "version": "19.1.0",
                "dist": {"tarball": format!("http://{addr}/react/-/react-19.1.0.tgz")}
            },
            "19.2.0-canary.1": {
                "name": "react",
                "version": "19.2.0-canary.1",
                "dist": {"tarball": format!("http://{addr}/react/-/react-19.2.0-canary.1.tgz")}
            }
        },
        "time": {
            "created": "2011-10-26T17:46:21.942Z",
            "modified": "2025-08-20T12:00:00Z",
            "18.2.0": "2022-06-14T18:00:00Z",
            "18.3.1": "2024-11-15T12:00:00Z",
            "19.1.0": "2025-08-20T12:00:00Z",
            "19.2.0-canary.1": "2025-08-25T12:00:00Z"
        }
    });
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&payload).unwrap()))
        .unwrap()
}

async fn mock_npm_types_node(addr: SocketAddr) -> Response {
    let payload = serde_json::json!({
        "name": "@types/node",
        "dist-tags": {"latest": "24.0.0"},
        "versions": {
            "20.11.0": {
                "name": "@types/node",
                "version": "20.11.0",
                "dist": {"tarball": format!("http://{addr}/@types/node/-/node-20.11.0.tgz")}
            },
            "24.0.0": {
                "name": "@types/node",
                "version": "24.0.0",
                "dist": {"tarball": format!("http://{addr}/@types/node/-/node-24.0.0.tgz")}
            }
        },
        "time": {
            "20.11.0": "2024-11-15T08:00:00Z",
            "24.0.0": "2025-08-20T08:00:00Z"
        }
    });
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&payload).unwrap()))
        .unwrap()
}

async fn mock_npm_future_only(addr: SocketAddr) -> Response {
    let payload = serde_json::json!({
        "name": "future-npm-only",
        "dist-tags": {"latest": "1.0.0"},
        "versions": {
            "1.0.0": {
                "name": "future-npm-only",
                "version": "1.0.0",
                "dist": {"tarball": format!("http://{addr}/future-npm-only/-/future-npm-only-1.0.0.tgz")}
            }
        },
        "time": {
            "1.0.0": "2025-08-20T00:00:00Z"
        }
    });
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&payload).unwrap()))
        .unwrap()
}

async fn spawn_mock_git_forge_server() -> SocketAddr {
    let app = Router::new().fallback(any(|req: Request| async move {
        let p = req.uri().path().to_string();
        if p.ends_with("/info/refs") {
            let body = "001e# service=git-upload-pack\n0000003d1111111111111111111111111111111111111111 refs/heads/main\n0000";
            return Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/x-git-upload-pack-advertisement")
                .body(Body::from(body))
                .unwrap();
        }
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::json!({"ok": true, "path": p}).to_string()))
            .unwrap()
    }));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

async fn send_raw_connect(
    gateway_addr: &str,
    target: &str,
    token: &str,
    inner_payload: Option<&[u8]>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(gateway_addr).await.unwrap();
    let auth_b64 = B64_STD.encode(format!("sbx:{token}"));
    let req = format!(
        "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: Basic {auth_b64}\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();

    let mut buf = vec![0u8; 4096];
    let n = stream.read(&mut buf).await.unwrap();
    let initial = String::from_utf8_lossy(&buf[..n]).to_string();
    let status_code = initial
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);

    if status_code == 200 {
        if let Some(payload) = inner_payload {
            stream.write_all(payload).await.unwrap();
            let mut inner_resp = Vec::new();
            let _ = stream.read_to_end(&mut inner_resp).await;
            let inner_text = String::from_utf8_lossy(&inner_resp).to_string();
            let inner_code = inner_text
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|c| c.parse::<u16>().ok())
                .unwrap_or(200);
            return (inner_code, inner_text);
        }
    }

    (status_code, initial)
}

#[tokio::test]
async fn e2e_time_machine_pypi_npm_and_blocked_repos_anti_contamination() {
    let pypi_addr = spawn_mock_pypi_server().await;
    let npm_addr = spawn_mock_npm_server().await;
    let git_addr = spawn_mock_git_forge_server().await;

    let temp = tempfile::tempdir().unwrap();
    let mut cfg = test_config(&temp, "edge-l7-01");
    cfg.pypi_upstream_url = format!("http://{pypi_addr}");
    cfg.npm_upstream_url = format!("http://{npm_addr}");
    cfg.l7_gateway_bind_addr = "127.0.0.1:0".parse().unwrap();
    let git_base = format!("http://{git_addr}");
    for host in [
        "github.com",
        "api.github.com",
        "raw.githubusercontent.com",
        "codeload.github.com",
    ] {
        cfg.l7_upstream_overrides
            .insert(host.to_string(), git_base.clone());
    }

    let storage = Arc::new(MockStorageProvider::new(vec![
        "base/swebench:v1".into()
    ]));
    let runtime = Arc::new(CapturingRuntime::new());
    let edge = EdgeDaemon::new(cfg, storage, runtime.clone());
    let app = edge.router();

    // 1. Provision sandbox with `knowledge_cutoff: "2025-03-01"` and `blocked_repos: ["Django/Django"]`.
    let (status, created_res) = send_json::<_, SandboxInfo>(
        &app,
        Method::POST,
        "/v1/edge/sandboxes",
        Some(&CreateSandboxRequest {
            base_layer: Some("base/swebench:v1".into()),
            knowledge_cutoff: Some("2025-03-01".into()),
            blocked_repos: vec!["Django/Django".into()],
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let sbx = created_res.unwrap();
    assert_eq!(sbx.knowledge_cutoff.as_deref(), Some("2025-03-01"));
    assert_eq!(sbx.blocked_repos, vec!["django/django"]);
    assert_eq!(edge.l7_active_session_count(), 1);

    // Verify environment variables and `custom_network_allowlist` injected into spawn spec.
    let spawned_spec = runtime.spawned_specs.lock()[0].clone();
    let env = &spawned_spec.request.env;
    let pip_index_url = env.get("PIP_INDEX_URL").expect("PIP_INDEX_URL injected");
    let uv_index_url = env.get("UV_INDEX_URL").expect("UV_INDEX_URL injected");
    let npm_registry = env
        .get("NPM_CONFIG_REGISTRY")
        .expect("NPM_CONFIG_REGISTRY injected");
    let http_proxy = env.get("HTTP_PROXY").expect("HTTP_PROXY injected");
    let https_proxy = env.get("HTTPS_PROXY").expect("HTTPS_PROXY injected");
    let no_proxy = env.get("NO_PROXY").expect("NO_PROXY injected");

    assert_eq!(pip_index_url, uv_index_url);
    assert_eq!(http_proxy, https_proxy);
    assert_eq!(env.get("http_proxy"), Some(http_proxy));
    assert_eq!(env.get("https_proxy"), Some(https_proxy));
    assert!(no_proxy.contains("127.0.0.1") && no_proxy.contains("localhost"));

    // Extract gateway host:port and token to verify firewall allowlist and raw CONNECT.
    let after_at = http_proxy.rsplit_once('@').unwrap().1;
    let token = http_proxy
        .strip_prefix("http://sbx:")
        .unwrap()
        .split('@')
        .next()
        .unwrap();
    assert!(
        spawned_spec
            .request
            .custom_network_allowlist
            .contains(&after_at.to_string()),
        "sandbox custom_network_allowlist must permit host Time-Machine gateway {after_at}"
    );
    assert!(sbx.custom_network_allowlist.contains(&after_at.to_string()));

    let direct_client = reqwest::Client::builder().no_proxy().build().unwrap();

    // 2. PyPI PEP 691 Simple JSON: keeps 5.1 (2024-11-15), strips 5.2 (2025-08-20).
    let pep691_resp = direct_client
        .get(format!("{pip_index_url}django/"))
        .header(ACCEPT, "application/vnd.pypi.simple.v1+json")
        .send()
        .await
        .unwrap();
    assert_eq!(pep691_resp.status(), reqwest::StatusCode::OK);
    let pep691_json: Value = pep691_resp.json().await.unwrap();
    let files = pep691_json["files"].as_array().unwrap();
    assert_eq!(files.len(), 2);
    let filenames: Vec<&str> = files
        .iter()
        .map(|f| f["filename"].as_str().unwrap())
        .collect();
    assert!(filenames.contains(&"Django-5.1-py3-none-any.whl"));
    assert!(filenames.contains(&"Django-5.1.tar.gz"));
    assert!(!filenames.iter().any(|f| f.contains("5.2")));

    // Download rewritten pre-cutoff wheel URL -> 200 OK; direct post-cutoff wheel URL -> 404.
    let wheel_51_url = files[0]["url"]
        .as_str()
        .unwrap()
        .split('#')
        .next()
        .unwrap();
    let dl_ok = direct_client.get(wheel_51_url).send().await.unwrap();
    assert_eq!(dl_ok.status(), reqwest::StatusCode::OK);
    assert_eq!(
        dl_ok.text().await.unwrap(),
        "mock-pypi-artifact:Django-5.1-py3-none-any.whl"
    );

    let direct_52_url = format!(
        "http://{after_at}/l7/{token}/pypi/packages/Django-5.2-py3-none-any.whl"
    );
    let dl_blocked = direct_client.get(&direct_52_url).send().await.unwrap();
    assert_eq!(dl_blocked.status(), reqwest::StatusCode::NOT_FOUND);

    // 3. PyPI PEP 503 Simple HTML (with `data-upload-time` and legacy HTML without `data-upload-time`).
    let pep503_resp = direct_client
        .get(format!("{pip_index_url}django/"))
        .header(ACCEPT, "text/html")
        .send()
        .await
        .unwrap();
    assert_eq!(pep503_resp.status(), reqwest::StatusCode::OK);
    let pep503_html = pep503_resp.text().await.unwrap();
    assert!(pep503_html.contains("Django-5.1-py3-none-any.whl"));
    assert!(!pep503_html.contains("5.2"));

    let legacy_html_resp = direct_client
        .get(format!("{pip_index_url}legacyhtml/"))
        .header(ACCEPT, "text/html")
        .send()
        .await
        .unwrap();
    assert_eq!(legacy_html_resp.status(), reqwest::StatusCode::OK);
    let legacy_html = legacy_html_resp.text().await.unwrap();
    assert!(
        legacy_html.contains("legacyhtml-1.0.0.tar.gz")
            && !legacy_html.contains("legacyhtml-2.0.0.tar.gz"),
        "HTML anchors without data-upload-time must consult JSON metadata and strip post-cutoff versions"
    );

    // PyPI `/pypi/django/json` rolls back `info.version` and `releases` to 5.1; `futurepkg` -> 404.
    let pypi_json_resp = direct_client
        .get(format!("http://{after_at}/l7/{token}/pypi/django/json"))
        .send()
        .await
        .unwrap();
    assert_eq!(pypi_json_resp.status(), reqwest::StatusCode::OK);
    let pypi_json: Value = pypi_json_resp.json().await.unwrap();
    assert_eq!(pypi_json["info"]["version"], "5.1");
    assert!(pypi_json["releases"].get("5.1").is_some());
    assert!(pypi_json["releases"].get("5.2").is_none());

    let future_pypi_resp = direct_client
        .get(format!("{pip_index_url}futurepkg/"))
        .header(ACCEPT, "application/vnd.pypi.simple.v1+json")
        .send()
        .await
        .unwrap();
    assert_eq!(future_pypi_resp.status(), reqwest::StatusCode::NOT_FOUND);

    // 4. npm Registry Filtering: strips 19.1.0, rewrites `dist-tags.latest` -> `18.3.1`, handles corgi & scoped.
    let npm_resp = direct_client
        .get(format!("{npm_registry}react"))
        .header(ACCEPT, "application/vnd.npm.install-v1+json")
        .send()
        .await
        .unwrap();
    assert_eq!(npm_resp.status(), reqwest::StatusCode::OK);
    let packument: Value = npm_resp.json().await.unwrap();
    let versions = packument["versions"].as_object().unwrap();
    assert!(versions.contains_key("18.2.0"));
    assert!(versions.contains_key("18.3.1"));
    assert!(!versions.contains_key("19.1.0"));
    assert!(!versions.contains_key("19.2.0-canary.1"));
    assert_eq!(packument["dist-tags"]["latest"], "18.3.1");
    assert_eq!(packument["dist-tags"]["next"], "18.3.1");
    assert_eq!(packument["dist-tags"]["legacy"], "18.2.0");

    // Tarball download: 18.3.1 succeeds, direct 19.1.0 tarball returns 404.
    let tb_1831 = versions["18.3.1"]["dist"]["tarball"].as_str().unwrap();
    let tb_ok = direct_client.get(tb_1831).send().await.unwrap();
    assert_eq!(tb_ok.status(), reqwest::StatusCode::OK);
    assert_eq!(tb_ok.text().await.unwrap(), "mock-npm-tarball:react-18.3.1.tgz");

    let tb_1910_blocked = direct_client
        .get(format!("{npm_registry}react/-/react-19.1.0.tgz"))
        .send()
        .await
        .unwrap();
    assert_eq!(tb_1910_blocked.status(), reqwest::StatusCode::NOT_FOUND);

    // Scoped npm package `@types%2fnode` & all-future npm package -> 404.
    let scoped_resp = direct_client
        .get(format!("{npm_registry}@types%2fnode"))
        .send()
        .await
        .unwrap();
    assert_eq!(scoped_resp.status(), reqwest::StatusCode::OK);
    let scoped_doc: Value = scoped_resp.json().await.unwrap();
    assert_eq!(scoped_doc["dist-tags"]["latest"], "20.11.0");
    assert!(scoped_doc["versions"].get("24.0.0").is_none());

    let future_npm_resp = direct_client
        .get(format!("{npm_registry}future-npm-only"))
        .send()
        .await
        .unwrap();
    assert_eq!(future_npm_resp.status(), reqwest::StatusCode::NOT_FOUND);

    // 5. Git / Forge `blocked_repos` Enforcement via `HTTP_PROXY` & `CONNECT`.
    let proxied_client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(http_proxy).unwrap())
        .build()
        .unwrap();

    for blocked_url in [
        "http://github.com/django/django.git/info/refs?service=git-upload-pack",
        "http://github.com/Django/DJANGO/info/refs?service=git-upload-pack",
        "http://api.github.com/repos/django/django/pulls",
        "http://raw.githubusercontent.com/django/django/main/README.rst",
        "http://codeload.github.com/django/django/tar.gz/refs/heads/main",
    ] {
        let resp = proxied_client.get(blocked_url).send().await.unwrap();
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::FORBIDDEN,
            "expected 403 Forbidden for blocked repo URL {blocked_url}"
        );
        let err_json: Value = resp.json().await.unwrap();
        assert_eq!(err_json["error"], "blocked_repository");
    }

    // Unblocked repositories (`pallets/flask.git`, `django/django-rest-framework.git`) succeed.
    for allowed_url in [
        "http://github.com/pallets/flask.git/info/refs?service=git-upload-pack",
        "http://github.com/django/django-rest-framework.git/info/refs?service=git-upload-pack",
        "http://api.github.com/repos/pallets/flask/pulls",
    ] {
        let resp = proxied_client.get(allowed_url).send().await.unwrap();
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::OK,
            "expected 200 OK for unblocked repo URL {allowed_url}"
        );
    }

    // HTTPS `CONNECT` host/path and inner-tunnel enforcement.
    let (conn_gh_code, _) = send_raw_connect(after_at, "github.com:443", token, None).await;
    assert_eq!(conn_gh_code, 403);
    let (conn_api_code, _) = send_raw_connect(after_at, "api.github.com:443", token, None).await;
    assert_eq!(conn_api_code, 403);
    let (conn_path_code, _) =
        send_raw_connect(after_at, &format!("{git_addr}/django/django.git"), token, None).await;
    assert_eq!(conn_path_code, 403);

    let (conn_inner_blocked, _) = send_raw_connect(
        after_at,
        &git_addr.to_string(),
        token,
        Some(b"GET /django/django.git/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: git.local\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert_eq!(conn_inner_blocked, 403);

    let (conn_inner_allowed, inner_body) = send_raw_connect(
        after_at,
        &git_addr.to_string(),
        token,
        Some(b"GET /pallets/flask.git/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: git.local\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert_eq!(conn_inner_allowed, 200);
    assert!(inner_body.contains("service=git-upload-pack"));

    // 6. Verify Prometheus metrics (`stratabox_edge_l7_filtered_packages_total` & `stratabox_edge_l7_blocked_repo_requests_total`).
    let l7_snap = edge.l7_metrics_snapshot();
    assert!(l7_snap.filtered_packages_total >= 5);
    assert!(l7_snap.blocked_repo_requests_total >= 9);
    assert_eq!(l7_snap.active_sessions, 1);

    let prom_text = edge.render_prometheus_metrics();
    assert!(prom_text.contains("stratabox_edge_l7_filtered_packages_total{edge_id=\"edge-l7-01\"}"));
    assert!(prom_text.contains("stratabox_edge_l7_blocked_repo_requests_total{edge_id=\"edge-l7-01\"}"));

    // 7. Stop sandbox and verify automatic token cleanup (`401 Unauthorized` afterwards).
    let (del_status, del_res) = send_json::<(), StopSandboxResponse>(
        &app,
        Method::DELETE,
        &format!("/v1/edge/sandboxes/{}", sbx.sandbox_id),
        None,
    )
    .await;
    assert_eq!(del_status, StatusCode::OK);
    assert!(del_res.is_ok());
    assert_eq!(edge.l7_active_session_count(), 0);

    let post_stop_pypi = direct_client
        .get(format!("{pip_index_url}django/"))
        .send()
        .await
        .unwrap();
    assert_eq!(post_stop_pypi.status(), reqwest::StatusCode::UNAUTHORIZED);

    let post_stop_proxy = proxied_client
        .get("http://github.com/pallets/flask.git/info/refs?service=git-upload-pack")
        .send()
        .await
        .unwrap();
    assert_eq!(post_stop_proxy.status(), reqwest::StatusCode::UNAUTHORIZED);

    let (post_stop_connect, _) =
        send_raw_connect(after_at, &git_addr.to_string(), token, None).await;
    assert_eq!(post_stop_connect, 401);

    edge.shutdown_blocking_cleanup();
}

#[tokio::test]
async fn invalid_knowledge_cutoff_and_blocked_repos_fail_fast_with_400_invalid_argument() {
    let temp = tempfile::tempdir().unwrap();
    let cfg = test_config(&temp, "edge-l7-val");
    let storage = Arc::new(MockStorageProvider::new(vec![
        "base/swebench:v1".into()
    ]));
    let runtime = Arc::new(CapturingRuntime::new());
    let edge = EdgeDaemon::new(cfg, storage, runtime.clone());
    let app = edge.router();

    for bad_cutoff in [
        "not-a-date",
        "",
        "2025-02-29",
        "1900-02-29",
        "2025-13-01",
        "2025-04-31",
        "2025-03-01T25:00:00Z",
        "2025-03-01T12:00:00+24:00",
    ] {
        let (status, res) = send_json::<_, SandboxInfo>(
            &app,
            Method::POST,
            "/v1/edge/sandboxes",
            Some(&CreateSandboxRequest {
                base_layer: Some("base/swebench:v1".into()),
                knowledge_cutoff: Some(bad_cutoff.into()),
                ..Default::default()
            }),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "expected 400 BAD_REQUEST for invalid cutoff '{bad_cutoff}'"
        );
        let err = res.unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument);
    }

    for bad_repo in ["", "   ", "just-one-segment"] {
        let (status, res) = send_json::<_, SandboxInfo>(
            &app,
            Method::POST,
            "/v1/edge/sandboxes",
            Some(&CreateSandboxRequest {
                base_layer: Some("base/swebench:v1".into()),
                blocked_repos: vec![bad_repo.into()],
                ..Default::default()
            }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(res.unwrap_err().code, ErrorCode::InvalidArgument);
    }

    assert!(runtime.spawned_specs.lock().is_empty());
    assert_eq!(edge.l7_active_session_count(), 0);
    edge.shutdown_blocking_cleanup();
}

#[tokio::test]
async fn timezone_offset_and_inclusive_end_of_day_cutoff_precision() {
    let pypi_addr = spawn_mock_pypi_server().await;
    let temp = tempfile::tempdir().unwrap();
    let mut cfg = test_config(&temp, "edge-l7-tz");
    cfg.pypi_upstream_url = format!("http://{pypi_addr}");
    cfg.l7_gateway_bind_addr = "127.0.0.1:0".parse().unwrap();

    let storage = Arc::new(MockStorageProvider::new(vec![
        "base/swebench:v1".into()
    ]));
    let runtime = Arc::new(CapturingRuntime::new());
    let edge = EdgeDaemon::new(cfg, storage, runtime.clone());

    // 1. Date-only `"2024-11-15"` includes `2024-11-15T10:00:00Z` through `23:59:59.999999999Z`.
    let sbx_eod = edge
        .create_sandbox(CreateSandboxRequest {
            base_layer: Some("base/swebench:v1".into()),
            knowledge_cutoff: Some("2024-11-15".into()),
            ..Default::default()
        })
        .await
        .unwrap();

    // 2. `"2024-11-15T17:00:00+08:00"` == `2024-11-15T09:00:00Z`, which is before `10:00:00Z`.
    let sbx_tz = edge
        .create_sandbox(CreateSandboxRequest {
            base_layer: Some("base/swebench:v1".into()),
            knowledge_cutoff: Some("2024-11-15T17:00:00+08:00".into()),
            ..Default::default()
        })
        .await
        .unwrap();

    let (pip_eod, pip_tz) = {
        let specs = runtime.spawned_specs.lock();
        (
            specs[0].request.env["PIP_INDEX_URL"].clone(),
            specs[1].request.env["PIP_INDEX_URL"].clone(),
        )
    };

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let resp_eod = client
        .get(format!("{pip_eod}django/"))
        .header(ACCEPT, "application/vnd.pypi.simple.v1+json")
        .send()
        .await
        .unwrap();
    assert_eq!(resp_eod.status(), reqwest::StatusCode::OK);

    let resp_tz = client
        .get(format!("{pip_tz}django/"))
        .header(ACCEPT, "application/vnd.pypi.simple.v1+json")
        .send()
        .await
        .unwrap();
    assert_eq!(resp_tz.status(), reqwest::StatusCode::NOT_FOUND);

    edge.stop_sandbox(sbx_eod.sandbox_id.as_str()).await.unwrap();
    edge.stop_sandbox(sbx_tz.sandbox_id.as_str()).await.unwrap();
    edge.shutdown_blocking_cleanup();
}

#[tokio::test]
async fn multi_sandbox_policy_isolation_real_git_cli_and_ssrf_guard() {
    let pypi_addr = spawn_mock_pypi_server().await;
    let npm_addr = spawn_mock_npm_server().await;
    let git_addr = spawn_mock_git_forge_server().await;

    let temp = tempfile::tempdir().unwrap();
    let mut cfg = test_config(&temp, "edge-l7-iso");
    cfg.pypi_upstream_url = format!("http://{pypi_addr}");
    cfg.npm_upstream_url = format!("http://{npm_addr}");
    cfg.l7_gateway_bind_addr = "127.0.0.1:0".parse().unwrap();
    cfg.l7_upstream_overrides
        .insert("github.com".to_string(), format!("http://{git_addr}"));
    cfg.l7_upstream_overrides
        .insert("git.corp.internal".to_string(), format!("http://{git_addr}"));

    let storage = Arc::new(MockStorageProvider::new(vec![
        "base/swebench:v1".into()
    ]));
    let runtime = Arc::new(CapturingRuntime::new());
    let edge = EdgeDaemon::new(cfg, storage, runtime.clone());

    // Baseline sandbox with no L7 policy -> zero proxy/registry env injection.
    let sbx_plain = edge
        .create_sandbox(CreateSandboxRequest {
            base_layer: Some("base/swebench:v1".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(edge.l7_active_session_count(), 0);

    // Sandbox A: strict 2025-03-01 cutoff + blocks `https://github.com/Django/Django.git`.
    let sbx_a = edge
        .create_sandbox(CreateSandboxRequest {
            base_layer: Some("base/swebench:v1".into()),
            knowledge_cutoff: Some("2025-03-01".into()),
            blocked_repos: vec![
                "https://github.com/Django/Django.git".into(),
                "git.corp.internal/sec/alpha.git".into(),
            ],
            ..Default::default()
        })
        .await
        .unwrap();

    // Sandbox B: permissive 2026-01-01 cutoff + blocks `github.com/pallets/flask`.
    let sbx_b = edge
        .create_sandbox(CreateSandboxRequest {
            base_layer: Some("base/swebench:v1".into()),
            knowledge_cutoff: Some("2026-01-01T00:00:00Z".into()),
            blocked_repos: vec!["github.com/pallets/flask".into()],
            ..Default::default()
        })
        .await
        .unwrap();

    assert_eq!(edge.l7_active_session_count(), 2);

    let (env_plain, env_a, env_b) = {
        let specs = runtime.spawned_specs.lock();
        (
            specs[0].request.env.clone(),
            specs[1].request.env.clone(),
            specs[2].request.env.clone(),
        )
    };
    assert!(!env_plain.contains_key("PIP_INDEX_URL"));
    assert!(!env_plain.contains_key("HTTP_PROXY"));

    let gw_a = env_a["HTTP_PROXY"].rsplit_once('@').unwrap().1;
    let gw_b = env_b["HTTP_PROXY"].rsplit_once('@').unwrap().1;
    assert_eq!(
        gw_a, gw_b,
        "all sandboxes on an EdgeDaemon must share a single L7 gateway listener"
    );

    let direct_client = reqwest::Client::builder().no_proxy().build().unwrap();

    // Sandbox A sees only 2 files (5.1), whereas Sandbox B sees all 4 files (5.1 + 5.2).
    let files_a: Value = direct_client
        .get(format!("{}django/", env_a["PIP_INDEX_URL"]))
        .header(ACCEPT, "application/vnd.pypi.simple.v1+json")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let files_b: Value = direct_client
        .get(format!("{}django/", env_b["PIP_INDEX_URL"]))
        .header(ACCEPT, "application/vnd.pypi.simple.v1+json")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(files_a["files"].as_array().unwrap().len(), 2);
    assert_eq!(files_b["files"].as_array().unwrap().len(), 4);

    // Real `git ls-remote` subprocess execution with Sandbox A's injected environment.
    if std::process::Command::new("git").arg("--version").output().is_ok() {
        let blocked_git = tokio::process::Command::new("git")
            .args(["ls-remote", "http://github.com/django/django.git"])
            .envs(&env_a)
            .env("GIT_TERMINAL_PROMPT", "0")
            .output()
            .await
            .unwrap();
        assert!(
            !blocked_git.status.success(),
            "git ls-remote against blocked django/django.git must fail (403)"
        );
        let blocked_stderr = String::from_utf8_lossy(&blocked_git.stderr);
        assert!(
            blocked_stderr.contains("403"),
            "expected git stderr to report 403 Forbidden, got: {blocked_stderr}"
        );

        let allowed_git = tokio::process::Command::new("git")
            .args(["ls-remote", "http://github.com/pallets/flask.git"])
            .envs(&env_a)
            .env("GIT_TERMINAL_PROMPT", "0")
            .output()
            .await
            .unwrap();
        assert!(
            allowed_git.status.success(),
            "git ls-remote against unblocked pallets/flask.git failed: {}",
            String::from_utf8_lossy(&allowed_git.stderr)
        );
        let git_stdout = String::from_utf8_lossy(&allowed_git.stdout);
        assert!(git_stdout.contains("refs/heads/main"));
    }

    // Custom host scoping: `git.corp.internal/sec/alpha` is blocked on `git.corp.internal`,
    // not on `github.com`.
    let client_a = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(&env_a["HTTP_PROXY"]).unwrap())
        .build()
        .unwrap();
    assert_eq!(
        client_a
            .get("http://git.corp.internal/sec/alpha.git/info/refs")
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::FORBIDDEN
    );
    assert_eq!(
        client_a
            .get("http://github.com/sec/alpha.git/info/refs")
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::OK
    );

    // Cloud IMDS SSRF via HTTP_PROXY must be rejected with 403 Forbidden.
    assert_eq!(
        client_a
            .get("http://169.254.169.254/latest/meta-data/")
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::FORBIDDEN
    );

    // Unauthenticated proxy request without Proxy-Authorization returns 407.
    let unauth_proxy_client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(format!("http://{gw_a}")).unwrap())
        .build()
        .unwrap();
    assert_eq!(
        unauth_proxy_client
            .get("http://github.com/pallets/flask.git/info/refs")
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::PROXY_AUTHENTICATION_REQUIRED
    );

    // Stopping Sandbox A revokes A's token while Sandbox B continues unaffected.
    edge.stop_sandbox(sbx_a.sandbox_id.as_str()).await.unwrap();
    assert_eq!(edge.l7_active_session_count(), 1);
    assert_eq!(
        direct_client
            .get(format!("{}django/", env_a["PIP_INDEX_URL"]))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        direct_client
            .get(format!("{}django/", env_b["PIP_INDEX_URL"]))
            .header(ACCEPT, "application/vnd.pypi.simple.v1+json")
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::OK
    );

    edge.stop_sandbox(sbx_plain.sandbox_id.as_str()).await.unwrap();
    edge.stop_sandbox(sbx_b.sandbox_id.as_str()).await.unwrap();
    edge.shutdown_blocking_cleanup();
}
