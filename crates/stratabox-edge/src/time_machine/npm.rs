//! npm Registry Time-Machine packument filtering (`versions`, `time`, `dist-tags` recalculation,
//! and tarball download URL rewriting / verification).

use super::cutoff::{parse_package_timestamp, KnowledgeCutoff, UtcTimestamp};
use super::pypi::resolve_relative_http_url;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde_json::Value;
use std::collections::BTreeMap;

/// Outcome of filtering an npm package packument against `knowledge_cutoff`.
#[derive(Debug)]
pub enum NpmFilterOutcome {
    /// At least one version survived `<= cutoff` (or no `knowledge_cutoff` was active).
    Allowed {
        packument: Value,
        filtered_count: u64,
        approved_tarballs: BTreeMap<String, String>,
        approved_tarball_names: Vec<String>,
        rejected_tarball_names: Vec<String>,
    },
    /// Zero versions predate `knowledge_cutoff` (`404 Not Found`).
    AllFilteredOut {
        filtered_count: u64,
        rejected_tarball_names: Vec<String>,
    },
}

/// Filter an npm packument JSON payload, stripping all `versions[ver]` whose `time[ver] > cutoff`,
/// recalculating `dist-tags` (`latest`, etc.) to point to the newest surviving version `<= cutoff`,
/// and rewriting `dist.tarball` URLs through the L7 gateway.
pub fn filter_npm_packument(
    body: &[u8],
    cutoff: Option<&KnowledgeCutoff>,
    upstream_packument_url: &str,
    gateway_tarball_prefix: &str,
) -> Result<NpmFilterOutcome, String> {
    let mut root: Value =
        serde_json::from_slice(body).map_err(|e| format!("invalid npm packument JSON: {e}"))?;

    let time_snapshot: BTreeMap<String, String> = root
        .get("time")
        .and_then(Value::as_object)
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect()
        })
        .unwrap_or_default();

    let Some(versions_obj) = root.get_mut("versions").and_then(Value::as_object_mut) else {
        return Ok(NpmFilterOutcome::Allowed {
            packument: root,
            filtered_count: 0,
            approved_tarballs: BTreeMap::new(),
            approved_tarball_names: Vec::new(),
            rejected_tarball_names: Vec::new(),
        });
    };

    let mut surviving_versions = serde_json::Map::new();
    let mut surviving_meta: Vec<(String, UtcTimestamp, String)> = Vec::new();
    let mut filtered_count = 0u64;
    let mut approved_tarballs = BTreeMap::new();
    let mut approved_tarball_names = Vec::new();
    let mut rejected_tarball_names = Vec::new();

    for (ver, mut ver_val) in std::mem::take(versions_obj) {
        let tarball_raw = ver_val
            .get("dist")
            .and_then(|d| d.get("tarball"))
            .and_then(Value::as_str)
            .map(str::to_string);
        let tarball_fname = tarball_raw
            .as_deref()
            .map(tarball_filename_from_url)
            .unwrap_or("")
            .to_ascii_lowercase();

        let raw_time_str = time_snapshot.get(&ver).cloned();
        let parsed_ts = raw_time_str
            .as_deref()
            .and_then(|s| parse_package_timestamp(s).ok());

        let allowed = match cutoff {
            None => true,
            Some(c) => parsed_ts.is_some_and(|ts| c.allows(ts)),
        };

        if allowed {
            if let Some(ref raw_tb) = tarball_raw {
                let (rewritten, key_and_target) = rewrite_npm_tarball_url(
                    raw_tb,
                    upstream_packument_url,
                    gateway_tarball_prefix,
                );
                if let Some((k, target)) = key_and_target {
                    approved_tarballs.insert(k, target);
                }
                if let Some(dist_obj) = ver_val.get_mut("dist").and_then(Value::as_object_mut) {
                    dist_obj.insert("tarball".to_string(), Value::String(rewritten));
                }
            }
            if !tarball_fname.is_empty() {
                approved_tarball_names.push(tarball_fname);
            }
            let ts = parsed_ts.unwrap_or(UtcTimestamp::from_epoch_ns(0));
            let ts_str = raw_time_str.unwrap_or_default();
            surviving_meta.push((ver.clone(), ts, ts_str));
            surviving_versions.insert(ver, ver_val);
        } else {
            filtered_count += 1;
            if !tarball_fname.is_empty() {
                rejected_tarball_names.push(tarball_fname);
            }
        }
    }

    if cutoff.is_some() && surviving_versions.is_empty() {
        return Ok(NpmFilterOutcome::AllFilteredOut {
            filtered_count,
            rejected_tarball_names,
        });
    }

    // Determine newest surviving stable version `<= cutoff` (falling back to newest overall if all
    // surviving versions are prereleases).
    let newest_overall = surviving_meta
        .iter()
        .max_by(|a, b| (a.1, semver_sort_key(&a.0)).cmp(&(b.1, semver_sort_key(&b.0))));
    let newest_stable = surviving_meta
        .iter()
        .filter(|(v, _, _)| !is_semver_prerelease(v))
        .max_by(|a, b| (a.1, semver_sort_key(&a.0)).cmp(&(b.1, semver_sort_key(&b.0))));

    let best_latest_ver = newest_stable
        .or(newest_overall)
        .map(|(v, _, _)| v.clone());
    let newest_overall_ts_str = newest_overall
        .map(|(_, _, s)| s.clone())
        .filter(|s| !s.is_empty());

    if let Some(root_obj) = root.as_object_mut() {
        if cutoff.is_some() {
            // Prune post-cutoff entries from `time` and roll back `modified`.
            if let Some(time_obj) = root_obj.get_mut("time").and_then(Value::as_object_mut) {
                time_obj.retain(|k, _| {
                    k == "created" || k == "modified" || surviving_versions.contains_key(k)
                });
                if let Some(mod_ts) = newest_overall_ts_str {
                    time_obj.insert("modified".to_string(), Value::String(mod_ts));
                }
            }

            // Recalculate `dist-tags` so `latest` and any stripped tags point to `best_latest_ver`.
            if let Some(ref best_ver) = best_latest_ver {
                let mut new_tags = root_obj
                    .get("dist-tags")
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();

                for val in new_tags.values_mut() {
                    let target_ok = val
                        .as_str()
                        .is_some_and(|v| surviving_versions.contains_key(v));
                    if !target_ok {
                        *val = Value::String(best_ver.clone());
                    }
                }
                // Always ensure `latest` points to the newest surviving stable (or overall) version
                // when original `latest` was stripped or missing.
                let latest_valid = new_tags
                    .get("latest")
                    .and_then(Value::as_str)
                    .is_some_and(|v| surviving_versions.contains_key(v));
                if !latest_valid {
                    new_tags.insert("latest".to_string(), Value::String(best_ver.clone()));
                }
                root_obj.insert("dist-tags".to_string(), Value::Object(new_tags));

                if root_obj.contains_key("version") {
                    let effective_latest = root_obj
                        .get("dist-tags")
                        .and_then(|d| d.get("latest"))
                        .and_then(Value::as_str)
                        .unwrap_or(best_ver)
                        .to_string();
                    root_obj.insert("version".to_string(), Value::String(effective_latest));
                }
            }
        }
        root_obj.insert("versions".to_string(), Value::Object(surviving_versions));
    }

    Ok(NpmFilterOutcome::Allowed {
        packument: root,
        filtered_count,
        approved_tarballs,
        approved_tarball_names,
        rejected_tarball_names,
    })
}

fn tarball_filename_from_url(url: &str) -> &str {
    let clean = url.split(['?', '#']).next().unwrap_or(url);
    clean.rsplit('/').next().unwrap_or(clean)
}

fn rewrite_npm_tarball_url(
    raw_url: &str,
    upstream_packument_url: &str,
    gateway_tarball_prefix: &str,
) -> (String, Option<(String, String)>) {
    let resolved = resolve_relative_http_url(upstream_packument_url, raw_url);
    let fname = tarball_filename_from_url(&resolved);
    if fname.is_empty() {
        return (raw_url.to_string(), None);
    }
    let key = URL_SAFE_NO_PAD.encode(resolved.as_bytes());
    let prefix = gateway_tarball_prefix.trim_end_matches('/');
    let rewritten = format!("{prefix}/{key}/{fname}");
    (rewritten, Some((key, resolved)))
}

fn is_semver_prerelease(ver: &str) -> bool {
    let without_build = ver.split('+').next().unwrap_or(ver);
    without_build.contains('-')
}

fn semver_sort_key(ver: &str) -> (u64, u64, u64, bool, &str) {
    let without_build = ver.split('+').next().unwrap_or(ver);
    let (core, pre_opt) = match without_build.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (without_build, None),
    };
    let mut nums = core.split('.');
    let major = nums
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let minor = nums
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let patch = nums
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    // Stable (`pre_opt.is_none()` -> `true`) sorts higher than prerelease (`false`).
    (major, minor, patch, pre_opt.is_none(), pre_opt.unwrap_or(""))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn npm_packument_strips_post_cutoff_and_rewrites_dist_tags() {
        let cutoff = KnowledgeCutoff::parse("2025-03-01").unwrap();
        let raw = br#"{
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
                    "dist": {"tarball": "http://127.0.0.1:9000/react/-/react-18.2.0.tgz"}
                },
                "18.3.1": {
                    "name": "react",
                    "version": "18.3.1",
                    "dist": {"tarball": "http://127.0.0.1:9000/react/-/react-18.3.1.tgz"}
                },
                "19.1.0": {
                    "name": "react",
                    "version": "19.1.0",
                    "dist": {"tarball": "http://127.0.0.1:9000/react/-/react-19.1.0.tgz"}
                },
                "19.2.0-canary.1": {
                    "name": "react",
                    "version": "19.2.0-canary.1",
                    "dist": {"tarball": "http://127.0.0.1:9000/react/-/react-19.2.0-canary.1.tgz"}
                }
            },
            "time": {
                "created": "2011-10-26T17:46:21.942Z",
                "modified": "2025-08-20T12:00:00Z",
                "18.2.0": "2022-06-14T18:00:00Z",
                "18.3.1": "2024-11-15T12:00:00Z",
                "19.1.0": "2025-08-20T12:00:00Z",
                "19.2.0-canary.1": "2025-09-01T12:00:00Z"
            }
        }"#;

        let out = filter_npm_packument(
            raw,
            Some(&cutoff),
            "http://127.0.0.1:9000/react",
            "http://127.0.0.1:9001/l7/tok/npm-tarball",
        )
        .unwrap();

        let NpmFilterOutcome::Allowed {
            packument,
            filtered_count,
            ..
        } = out
        else {
            panic!("expected Allowed");
        };
        assert_eq!(filtered_count, 2);
        let versions = packument["versions"].as_object().unwrap();
        assert!(versions.contains_key("18.2.0"));
        assert!(versions.contains_key("18.3.1"));
        assert!(!versions.contains_key("19.1.0"));
        assert!(!versions.contains_key("19.2.0-canary.1"));
        assert_eq!(packument["dist-tags"]["latest"], "18.3.1");
        assert_eq!(packument["dist-tags"]["next"], "18.3.1");
        assert_eq!(packument["dist-tags"]["legacy"], "18.2.0");
        assert!(packument["time"].get("19.1.0").is_none());
    }
}
