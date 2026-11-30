//! Configuration, `"s3://"` / `"hf://"` / `"http(s)://"` URI parsers, and environment-variable
//! loader for [`super::S3RangeBackend`].

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use std::time::Duration;
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::sigv4::parse_s3_endpoint_url;

/// Default Hugging Face Hub base endpoint used when `HF_ENDPOINT` is unset.
pub const DEFAULT_HF_ENDPOINT: &str = "https://huggingface.co";

/// Configuration for [`super::S3RangeBackend`] (AWS S3, MinIO, Alibaba OSS, Cloudflare R2,
/// GCS S3-interop, Hugging Face Hub `hf://`, and anonymous `http(s)://` Range servers).
#[derive(Debug, Clone)]
pub struct S3BackendConfig {
    /// Base HTTP/HTTPS endpoint URL (e.g. `"http://127.0.0.1:9000"` or `"https://s3.us-east-1.amazonaws.com"`).
    pub endpoint: String,
    /// Target S3 bucket name (or revision segment for `hf://` resolve endpoints).
    pub bucket: String,
    /// Optional key prefix inside `bucket` (normalized without leading or trailing `'/'`).
    pub prefix: String,
    /// Signing region (`"us-east-1"` default).
    pub region: String,
    /// AWS / MinIO access key ID (empty for anonymous `hf://` and `http(s)://` backends).
    pub access_key: String,
    /// AWS / MinIO secret access key (empty for anonymous `hf://` and `http(s)://` backends).
    pub secret_key: String,
    /// Optional STS temporary session token.
    pub session_token: Option<String>,
    /// Use path-style addressing (`<endpoint>/<bucket>/<key>`) when `true` (default `true` for
    /// custom/MinIO/`hf://`/`http(s)://` endpoints) or virtual-hosted style when `false`.
    pub path_style: bool,
    /// Per-request HTTP timeout.
    pub request_timeout: Duration,
}

impl S3BackendConfig {
    /// Construct a new `S3BackendConfig` with sensible defaults (`region = "us-east-1"`,
    /// `path_style = true`, 30s timeout), reading fallback credentials/region from `STRATABOX_S3_*`
    /// and `AWS_*` environment variables if present.
    pub fn new(endpoint: impl Into<String>, bucket: impl Into<String>) -> Self {
        let endpoint = endpoint.into();
        let bucket = bucket.into();
        let prefix = normalize_key_prefix(&env_first(&["STRATABOX_S3_PREFIX"]).unwrap_or_default());
        let region = env_first(&["STRATABOX_S3_REGION", "AWS_REGION", "AWS_DEFAULT_REGION"])
            .unwrap_or_else(|| "us-east-1".to_string());

        let (env_ak, env_sk) = read_env_credentials();
        let session_token = env_first(&["STRATABOX_S3_SESSION_TOKEN", "AWS_SESSION_TOKEN"]);
        let path_style = env_first(&["STRATABOX_S3_PATH_STYLE", "AWS_S3_FORCE_PATH_STYLE"])
            .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
            .unwrap_or(true);

        Self {
            endpoint,
            bucket,
            prefix,
            region,
            access_key: env_ak,
            secret_key: env_sk,
            session_token,
            path_style,
            request_timeout: Duration::from_secs(30),
        }
    }

    /// Returns `true` when `spec` uses a remote URI scheme handled by [`Self::from_uri`]
    /// (`s3://`, `hf://`, `https://`, or `http://`).
    pub fn is_supported_uri(spec: &str) -> bool {
        let trimmed = spec.trim();
        trimmed.starts_with("s3://")
            || trimmed.starts_with("hf://")
            || trimmed.starts_with("https://")
            || trimmed.starts_with("http://")
    }

    /// Returns `true` when SigV4 credentials (`access_key` or `secret_key`) are configured.
    pub fn has_credentials(&self) -> bool {
        !self.access_key.is_empty() || !self.secret_key.is_empty()
    }

    /// Parse any supported remote URI (`s3://`, `hf://`, `https://`, or `http://`).
    pub fn from_uri(uri: &str) -> ApiResult<Self> {
        let trimmed = uri.trim();
        if trimmed.starts_with("s3://") {
            Self::from_s3_uri(trimmed)
        } else if trimmed.starts_with("hf://") {
            Self::from_hf_uri(trimmed)
        } else if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
            Self::from_http_uri(trimmed)
        } else {
            Err(ApiError::invalid_argument(format!(
                "unsupported remote URI {uri:?}; expected 's3://', 'hf://', 'https://', or 'http://'"
            )))
        }
    }

    /// Parse an `"s3://<bucket>[/<prefix>]"` URI combined with `STRATABOX_S3_*` / `AWS_*`
    /// environment variables for zero-config setup.
    pub fn from_s3_uri(uri: &str) -> ApiResult<Self> {
        let rest = uri.trim().strip_prefix("s3://").ok_or_else(|| {
            ApiError::invalid_argument(format!(
                "invalid S3 URI {uri:?}; expected 's3://<bucket>[/<prefix>]'"
            ))
        })?;
        let (bucket_raw, prefix_raw) = match rest.split_once('/') {
            Some((b, p)) => (b.trim(), p),
            None => (rest.trim(), ""),
        };
        if bucket_raw.is_empty() {
            return Err(ApiError::invalid_argument(format!(
                "S3 URI {uri:?} has an empty bucket name"
            )));
        }

        let region = env_first(&["STRATABOX_S3_REGION", "AWS_REGION", "AWS_DEFAULT_REGION"])
            .unwrap_or_else(|| "us-east-1".to_string());

        let custom_endpoint = env_first(&[
            "STRATABOX_S3_ENDPOINT",
            "AWS_ENDPOINT_URL_S3",
            "AWS_ENDPOINT_URL",
        ]);
        let has_custom_endpoint = custom_endpoint.is_some();
        let endpoint =
            custom_endpoint.unwrap_or_else(|| format!("https://s3.{region}.amazonaws.com"));

        let mut cfg = Self::new(endpoint, bucket_raw);
        cfg.region = region;
        if !prefix_raw.trim_matches('/').is_empty() {
            cfg.prefix = normalize_key_prefix(prefix_raw);
        }
        if env_first(&["STRATABOX_S3_PATH_STYLE", "AWS_S3_FORCE_PATH_STYLE"]).is_none() {
            cfg.path_style = has_custom_endpoint;
        }
        Ok(cfg)
    }

    /// Parse a Hugging Face Hub URI (`hf://datasets/<org>/<repo>[@<rev>][/<prefix>]`,
    /// `hf://spaces/<org>/<repo>[@<rev>][/<prefix>]`, `hf://models/<org>/<repo>[@<rev>][/<prefix>]`,
    /// or `hf://<org>/<repo>[@<rev>][/<prefix>]`), reading `HF_ENDPOINT` (default
    /// `"https://huggingface.co"`).
    ///
    /// Ambient `AWS_*` and `STRATABOX_S3_*` credentials are intentionally ignored so anonymous
    /// Hub requests never leak SigV4 headers across cross-origin CDN/LFS redirects.
    pub fn from_hf_uri(uri: &str) -> ApiResult<Self> {
        let hf_endpoint =
            env_first(&["HF_ENDPOINT"]).unwrap_or_else(|| DEFAULT_HF_ENDPOINT.to_string());
        Self::from_hf_uri_with_endpoint(uri, &hf_endpoint)
    }

    /// Parse an `hf://` URI against an explicit Hugging Face Hub base endpoint URL.
    pub fn from_hf_uri_with_endpoint(uri: &str, hf_endpoint: &str) -> ApiResult<Self> {
        let trimmed = uri.trim();
        if trimmed.contains('?') || trimmed.contains('#') {
            return Err(ApiError::invalid_argument(format!(
                "HF URI {uri:?} must not contain query or fragment components"
            )));
        }
        let rest = trimmed.strip_prefix("hf://").ok_or_else(|| {
            ApiError::invalid_argument(format!(
                "invalid HF URI {uri:?}; expected 'hf://datasets/<org>/<repo>[@<rev>][/<prefix>]'"
            ))
        })?;
        let rest_trimmed = rest.trim_end_matches('/');
        if rest_trimmed.is_empty() {
            return Err(ApiError::invalid_argument(format!(
                "HF URI {uri:?} is missing repository path"
            )));
        }

        let hf_base = hf_endpoint.trim().trim_end_matches('/');
        parse_s3_endpoint_url(hf_base).map_err(ApiError::invalid_argument)?;

        let mut parts = rest_trimmed.split('/');
        let first = parts.next().unwrap_or("");
        let (repo_kind, org, repo_rev) = match first {
            "datasets" | "spaces" | "models" => {
                let org = parts.next().unwrap_or("");
                let repo_rev = parts.next().unwrap_or("");
                (first, org, repo_rev)
            }
            _ => {
                let repo_rev = parts.next().unwrap_or("");
                ("models", first, repo_rev)
            }
        };

        if !is_valid_hf_segment(org) || org.contains('@') {
            return Err(ApiError::invalid_argument(format!(
                "invalid or empty organization segment in HF URI {uri:?}"
            )));
        }
        if repo_rev.is_empty() {
            return Err(ApiError::invalid_argument(format!(
                "missing repository name in HF URI {uri:?}"
            )));
        }

        let (repo, rev) = match repo_rev.split_once('@') {
            Some((r, rv)) => {
                if !is_valid_hf_segment(r) || !is_valid_hf_segment(rv) || rv.contains('@') {
                    return Err(ApiError::invalid_argument(format!(
                        "invalid repository@revision segment {repo_rev:?} in HF URI {uri:?}"
                    )));
                }
                (r, rv)
            }
            None => {
                if !is_valid_hf_segment(repo_rev) {
                    return Err(ApiError::invalid_argument(format!(
                        "invalid repository segment {repo_rev:?} in HF URI {uri:?}"
                    )));
                }
                (repo_rev, "main")
            }
        };

        let remainder: Vec<&str> = parts.collect();
        if remainder.iter().any(|seg| seg.is_empty() || *seg == "." || *seg == "..") {
            return Err(ApiError::invalid_argument(format!(
                "invalid path prefix segment in HF URI {uri:?}"
            )));
        }

        let endpoint = match repo_kind {
            "datasets" => format!("{hf_base}/datasets/{org}/{repo}/resolve"),
            "spaces" => format!("{hf_base}/spaces/{org}/{repo}/resolve"),
            _ => format!("{hf_base}/{org}/{repo}/resolve"),
        };

        Ok(Self::anonymous_http(
            endpoint,
            rev.to_string(),
            normalize_key_prefix(&remainder.join("/")),
        ))
    }

    /// Parse an anonymous `"http(s)://<authority>/<seg1>[/<rest>]"` base URI into path-style
    /// `(endpoint, bucket, prefix)` with empty credentials so `build_target("<key>")` resolves to
    /// `<trimmed_uri>/<key>`.
    pub fn from_http_uri(uri: &str) -> ApiResult<Self> {
        let trimmed = uri.trim();
        if !trimmed.starts_with("https://") && !trimmed.starts_with("http://") {
            return Err(ApiError::invalid_argument(format!(
                "invalid HTTP(S) URI {uri:?}; expected 'https://<host>/<path>' or 'http://<host>/<path>'"
            )));
        }
        if trimmed.contains('?') || trimmed.contains('#') {
            return Err(ApiError::invalid_argument(format!(
                "HTTP(S) remote URI {uri:?} must not contain query or fragment components"
            )));
        }

        let parsed = parse_s3_endpoint_url(trimmed).map_err(ApiError::invalid_argument)?;
        if parsed.base_path.is_empty() {
            return Err(ApiError::invalid_argument(format!(
                "HTTP(S) remote URI {uri:?} must include at least one non-empty path segment"
            )));
        }

        let raw_segs: Vec<&str> = parsed.base_path.split('/').collect();
        if raw_segs.iter().any(|s| s.is_empty() || *s == "." || *s == "..") {
            return Err(ApiError::invalid_argument(format!(
                "invalid path segment in HTTP(S) remote URI {uri:?}"
            )));
        }

        let bucket = raw_segs[0].to_string();
        let prefix = normalize_key_prefix(&raw_segs[1..].join("/"));
        let endpoint = format!("{}://{}", parsed.scheme, parsed.authority);
        Ok(Self::anonymous_http(endpoint, bucket, prefix))
    }

    /// Build `S3BackendConfig` from `STRATABOX_S3_URI` / `STRATABOX_REMOTE_URI` (`s3://`, `hf://`,
    /// `https://`, `http://`) or `STRATABOX_S3_*` / `AWS_*` environment variables if configured.
    pub fn from_env() -> Option<ApiResult<Self>> {
        if let Some(uri) = env_first(&["STRATABOX_S3_URI", "STRATABOX_REMOTE_URI"]) {
            if Self::is_supported_uri(&uri) {
                return Some(Self::from_uri(&uri));
            }
        }
        let bucket = env_first(&["STRATABOX_S3_BUCKET", "AWS_S3_BUCKET"])?;
        let region = env_first(&["STRATABOX_S3_REGION", "AWS_REGION", "AWS_DEFAULT_REGION"])
            .unwrap_or_else(|| "us-east-1".to_string());
        let custom_endpoint = env_first(&[
            "STRATABOX_S3_ENDPOINT",
            "AWS_ENDPOINT_URL_S3",
            "AWS_ENDPOINT_URL",
        ]);
        let has_custom_endpoint = custom_endpoint.is_some();
        let endpoint =
            custom_endpoint.unwrap_or_else(|| format!("https://s3.{region}.amazonaws.com"));
        let mut cfg = Self::new(endpoint, bucket);
        cfg.region = region;
        if env_first(&["STRATABOX_S3_PATH_STYLE", "AWS_S3_FORCE_PATH_STYLE"]).is_none() {
            cfg.path_style = has_custom_endpoint;
        }
        Some(Ok(cfg))
    }

    fn anonymous_http(endpoint: String, bucket: String, prefix: String) -> Self {
        Self {
            endpoint,
            bucket,
            prefix,
            region: "us-east-1".to_string(),
            access_key: String::new(),
            secret_key: String::new(),
            session_token: None,
            path_style: true,
            request_timeout: Duration::from_secs(30),
        }
    }

    pub fn with_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = normalize_key_prefix(&prefix.into());
        self
    }

    pub fn with_region(mut self, region: impl Into<String>) -> Self {
        self.region = region.into();
        self
    }

    pub fn with_credentials(
        mut self,
        access_key: impl Into<String>,
        secret_key: impl Into<String>,
    ) -> Self {
        self.access_key = access_key.into();
        self.secret_key = secret_key.into();
        self
    }

    pub fn with_session_token(mut self, token: Option<String>) -> Self {
        self.session_token = token;
        self
    }

    pub fn with_path_style(mut self, path_style: bool) -> Self {
        self.path_style = path_style;
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }
}

fn is_valid_hf_segment(seg: &str) -> bool {
    !seg.is_empty() && seg != "." && seg != ".." && !seg.chars().any(char::is_whitespace)
}

pub(super) fn normalize_key_prefix(raw: &str) -> String {
    raw.trim()
        .trim_matches('/')
        .split('/')
        .filter(|seg| !seg.is_empty())
        .collect::<Vec<_>>()
        .join("/")
}

fn env_first(keys: &[&str]) -> Option<String> {
    for &k in keys {
        if let Ok(val) = std::env::var(k) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn read_env_credentials() -> (String, String) {
    if let Some(b64_pair) = env_first(&["STRATABOX_S3_CREDENTIALS_B64"]) {
        if let Ok(decoded) = B64.decode(&b64_pair) {
            if let Ok(text) = String::from_utf8(decoded) {
                if let Some((ak, sk)) = text.split_once(':') {
                    return (ak.trim().to_string(), sk.trim().to_string());
                }
            }
        }
    }
    let ak = env_first(&[
        "STRATABOX_S3_ACCESS_KEY",
        "STRATABOX_S3_ACCESS_KEY_ID",
        "AWS_ACCESS_KEY_ID",
    ])
    .unwrap_or_default();
    let sk = env_first(&[
        "STRATABOX_S3_SECRET_KEY",
        "STRATABOX_S3_SECRET_ACCESS_KEY",
        "AWS_SECRET_ACCESS_KEY",
    ])
    .unwrap_or_default();
    (ak, sk)
}
