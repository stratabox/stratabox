//! PEP 691 Simple Repository JSON and `/pypi/{pkg}/json` timestamp extraction and filtering.

use super::{
    filename_from_url, filename_matches_version, rewrite_pypi_artifact_url, PypiFilterOutcome,
};
use crate::time_machine::cutoff::{parse_package_timestamp, KnowledgeCutoff, UtcTimestamp};
use serde_json::Value;
use std::collections::BTreeMap;

/// Extract `(filename_lower -> UtcTimestamp)` from a PEP 691 Simple JSON payload.
pub fn extract_timestamps_from_pep691_json(body: &[u8]) -> BTreeMap<String, UtcTimestamp> {
    let mut out = BTreeMap::new();
    let Ok(root) = serde_json::from_slice::<Value>(body) else {
        return out;
    };
    let Some(files) = root.get("files").and_then(Value::as_array) else {
        return out;
    };
    for item in files {
        let filename = item.get("filename").and_then(Value::as_str).or_else(|| {
            item.get("url")
                .and_then(Value::as_str)
                .map(filename_from_url)
        });
        let ts_str = item
            .get("upload-time")
            .and_then(Value::as_str)
            .or_else(|| item.get("upload_time").and_then(Value::as_str));
        if let (Some(fname), Some(raw_ts)) = (filename, ts_str) {
            if let Ok(ts) = parse_package_timestamp(raw_ts) {
                out.insert(fname.to_ascii_lowercase(), ts);
            }
        }
    }
    out
}

/// Extract `(filename_lower -> UtcTimestamp)` from a `/pypi/{pkg}/json` payload.
pub fn extract_timestamps_from_pypi_json(body: &[u8]) -> BTreeMap<String, UtcTimestamp> {
    let mut out = BTreeMap::new();
    let Ok(root) = serde_json::from_slice::<Value>(body) else {
        return out;
    };
    if let Some(releases) = root.get("releases").and_then(Value::as_object) {
        for files_val in releases.values() {
            if let Some(arr) = files_val.as_array() {
                for item in arr {
                    record_pypi_json_file_ts(item, &mut out);
                }
            }
        }
    }
    if let Some(urls) = root.get("urls").and_then(Value::as_array) {
        for item in urls {
            record_pypi_json_file_ts(item, &mut out);
        }
    }
    out
}

fn record_pypi_json_file_ts(item: &Value, out: &mut BTreeMap<String, UtcTimestamp>) {
    let filename = item.get("filename").and_then(Value::as_str).or_else(|| {
        item.get("url")
            .and_then(Value::as_str)
            .map(filename_from_url)
    });
    let ts_str = item
        .get("upload_time_iso_8601")
        .and_then(Value::as_str)
        .or_else(|| item.get("upload-time").and_then(Value::as_str))
        .or_else(|| item.get("upload_time").and_then(Value::as_str));
    if let (Some(fname), Some(raw_ts)) = (filename, ts_str) {
        if let Ok(ts) = parse_package_timestamp(raw_ts) {
            out.insert(fname.to_ascii_lowercase(), ts);
        }
    }
}

/// Filter a PEP 691 Simple Repository JSON response (`application/vnd.pypi.simple.v1+json`).
pub fn filter_pep691_simple_json(
    body: &[u8],
    cutoff: Option<&KnowledgeCutoff>,
    fallback_timestamps: Option<&BTreeMap<String, UtcTimestamp>>,
    upstream_page_url: &str,
    gateway_artifact_prefix: &str,
) -> Result<PypiFilterOutcome, String> {
    let mut root: Value =
        serde_json::from_slice(body).map_err(|e| format!("invalid PEP 691 JSON: {e}"))?;

    let Some(files_arr) = root.get_mut("files").and_then(Value::as_array_mut) else {
        return Ok(PypiFilterOutcome::Allowed {
            body: body.to_vec(),
            filtered_count: 0,
            approved_artifacts: BTreeMap::new(),
            approved_filenames: Vec::new(),
            rejected_filenames: Vec::new(),
        });
    };

    let mut kept_files = Vec::with_capacity(files_arr.len());
    let mut filtered_count = 0u64;
    let mut approved_artifacts = BTreeMap::new();
    let mut approved_filenames = Vec::new();
    let mut rejected_filenames = Vec::new();

    for mut item in std::mem::take(files_arr) {
        let fname = item
            .get("filename")
            .and_then(Value::as_str)
            .or_else(|| {
                item.get("url")
                    .and_then(Value::as_str)
                    .map(filename_from_url)
            })
            .unwrap_or("")
            .to_string();
        let fname_lower = fname.to_ascii_lowercase();

        let allowed = match cutoff {
            None => true,
            Some(c) => {
                let direct_ts = item
                    .get("upload-time")
                    .and_then(Value::as_str)
                    .or_else(|| item.get("upload_time").and_then(Value::as_str));
                match direct_ts {
                    Some(ts_str) => c.allows_package_timestamp_str(ts_str),
                    None => fallback_timestamps
                        .and_then(|m| m.get(&fname_lower))
                        .is_some_and(|&ts| c.allows(ts)),
                }
            }
        };

        if allowed {
            if let Some(raw_url) = item.get("url").and_then(Value::as_str).map(str::to_string) {
                let (rewritten, key_and_target) =
                    rewrite_pypi_artifact_url(&raw_url, upstream_page_url, gateway_artifact_prefix);
                if let Some((k, target)) = key_and_target {
                    approved_artifacts.insert(k, target);
                }
                if let Some(obj) = item.as_object_mut() {
                    obj.insert("url".to_string(), Value::String(rewritten));
                }
            }
            if !fname_lower.is_empty() {
                approved_filenames.push(fname_lower);
            }
            kept_files.push(item);
        } else {
            filtered_count += 1;
            if !fname_lower.is_empty() {
                rejected_filenames.push(fname_lower);
            }
        }
    }

    if cutoff.is_some() && kept_files.is_empty() {
        return Ok(PypiFilterOutcome::AllFilteredOut {
            filtered_count,
            rejected_filenames,
        });
    }

    // Filter PEP 691 v1.1 `"versions"` list so post-cutoff versions do not appear in metadata.
    if cutoff.is_some() {
        if let Some(versions_arr) = root.get_mut("versions").and_then(Value::as_array_mut) {
            versions_arr.retain(|v| {
                let Some(ver_str) = v.as_str() else {
                    return false;
                };
                approved_filenames
                    .iter()
                    .any(|f| filename_matches_version(f, ver_str))
            });
        }
    }

    *root
        .get_mut("files")
        .and_then(Value::as_array_mut)
        .expect("files array verified above") = kept_files;

    let serialized =
        serde_json::to_vec(&root).map_err(|e| format!("failed serializing PEP 691 JSON: {e}"))?;
    Ok(PypiFilterOutcome::Allowed {
        body: serialized,
        filtered_count,
        approved_artifacts,
        approved_filenames,
        rejected_filenames,
    })
}

/// Filter a PyPI JSON API response (`/pypi/{pkg}/json` or `/pypi/{pkg}/{version}/json`).
pub fn filter_pypi_package_json(
    body: &[u8],
    cutoff: Option<&KnowledgeCutoff>,
    upstream_page_url: &str,
    gateway_artifact_prefix: &str,
) -> Result<PypiFilterOutcome, String> {
    let mut root: Value =
        serde_json::from_slice(body).map_err(|e| format!("invalid PyPI JSON: {e}"))?;

    let mut filtered_count = 0u64;
    let mut approved_artifacts = BTreeMap::new();
    let mut approved_filenames = Vec::new();
    let mut rejected_filenames = Vec::new();

    if root.get("releases").and_then(Value::as_object).is_some() {
        let mut newest_version: Option<(UtcTimestamp, String, Vec<Value>)> = None;
        let mut surviving_releases = serde_json::Map::new();

        if let Some(releases_obj) = root.get_mut("releases").and_then(Value::as_object_mut) {
            let entries: Vec<(String, Value)> = std::mem::take(releases_obj).into_iter().collect();
            for (ver, files_val) in entries {
                let Some(arr) = files_val.as_array() else {
                    continue;
                };
                let mut kept_for_ver = Vec::new();
                let mut max_ts_for_ver: Option<UtcTimestamp> = None;

                for mut file_obj in arr.iter().cloned() {
                    let fname = file_obj
                        .get("filename")
                        .and_then(Value::as_str)
                        .or_else(|| {
                            file_obj
                                .get("url")
                                .and_then(Value::as_str)
                                .map(filename_from_url)
                        })
                        .unwrap_or("")
                        .to_string();
                    let fname_lower = fname.to_ascii_lowercase();

                    let parsed_ts = file_obj
                        .get("upload_time_iso_8601")
                        .and_then(Value::as_str)
                        .or_else(|| file_obj.get("upload-time").and_then(Value::as_str))
                        .or_else(|| file_obj.get("upload_time").and_then(Value::as_str))
                        .and_then(|s| parse_package_timestamp(s).ok());

                    let allowed = match cutoff {
                        None => true,
                        Some(c) => parsed_ts.is_some_and(|ts| c.allows(ts)),
                    };

                    if allowed {
                        if let Some(ts) = parsed_ts {
                            max_ts_for_ver = Some(max_ts_for_ver.map_or(ts, |prev| prev.max(ts)));
                        }
                        if let Some(raw_url) = file_obj
                            .get("url")
                            .and_then(Value::as_str)
                            .map(str::to_string)
                        {
                            let (rewritten, key_and_target) = rewrite_pypi_artifact_url(
                                &raw_url,
                                upstream_page_url,
                                gateway_artifact_prefix,
                            );
                            if let Some((k, target)) = key_and_target {
                                approved_artifacts.insert(k, target);
                            }
                            if let Some(map) = file_obj.as_object_mut() {
                                map.insert("url".to_string(), Value::String(rewritten));
                            }
                        }
                        if !fname_lower.is_empty() {
                            approved_filenames.push(fname_lower);
                        }
                        kept_for_ver.push(file_obj);
                    } else {
                        filtered_count += 1;
                        if !fname_lower.is_empty() {
                            rejected_filenames.push(fname_lower);
                        }
                    }
                }

                if !kept_for_ver.is_empty() || cutoff.is_none() {
                    if let Some(ver_ts) = max_ts_for_ver {
                        let replace_newest = match &newest_version {
                            None => true,
                            Some((prev_ts, prev_ver, _)) => (ver_ts, &ver) > (*prev_ts, prev_ver),
                        };
                        if replace_newest {
                            newest_version = Some((ver_ts, ver.clone(), kept_for_ver.clone()));
                        }
                    } else if newest_version.is_none() && !kept_for_ver.is_empty() {
                        newest_version = Some((
                            UtcTimestamp::from_epoch_ns(0),
                            ver.clone(),
                            kept_for_ver.clone(),
                        ));
                    }
                    surviving_releases.insert(ver, Value::Array(kept_for_ver));
                }
            }
        }

        if cutoff.is_some() && surviving_releases.is_empty() {
            return Ok(PypiFilterOutcome::AllFilteredOut {
                filtered_count,
                rejected_filenames,
            });
        }

        if let Some(root_obj) = root.as_object_mut() {
            root_obj.insert("releases".to_string(), Value::Object(surviving_releases));
            if cutoff.is_some() {
                if let Some((_, latest_ver, latest_urls)) = newest_version {
                    if let Some(info_obj) = root_obj.get_mut("info").and_then(Value::as_object_mut)
                    {
                        info_obj.insert("version".to_string(), Value::String(latest_ver));
                    }
                    root_obj.insert("urls".to_string(), Value::Array(latest_urls));
                }
            }
        }
    } else if let Some(urls_arr) = root.get_mut("urls").and_then(Value::as_array_mut) {
        let mut kept_urls = Vec::with_capacity(urls_arr.len());
        for mut file_obj in std::mem::take(urls_arr) {
            let fname = file_obj
                .get("filename")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let fname_lower = fname.to_ascii_lowercase();
            let allowed = match cutoff {
                None => true,
                Some(c) => file_obj
                    .get("upload_time_iso_8601")
                    .and_then(Value::as_str)
                    .or_else(|| file_obj.get("upload-time").and_then(Value::as_str))
                    .or_else(|| file_obj.get("upload_time").and_then(Value::as_str))
                    .is_some_and(|s| c.allows_package_timestamp_str(s)),
            };
            if allowed {
                if let Some(raw_url) = file_obj
                    .get("url")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                {
                    let (rewritten, key_and_target) = rewrite_pypi_artifact_url(
                        &raw_url,
                        upstream_page_url,
                        gateway_artifact_prefix,
                    );
                    if let Some((k, target)) = key_and_target {
                        approved_artifacts.insert(k, target);
                    }
                    if let Some(map) = file_obj.as_object_mut() {
                        map.insert("url".to_string(), Value::String(rewritten));
                    }
                }
                if !fname_lower.is_empty() {
                    approved_filenames.push(fname_lower);
                }
                kept_urls.push(file_obj);
            } else {
                filtered_count += 1;
                if !fname_lower.is_empty() {
                    rejected_filenames.push(fname_lower);
                }
            }
        }
        if cutoff.is_some() && kept_urls.is_empty() {
            return Ok(PypiFilterOutcome::AllFilteredOut {
                filtered_count,
                rejected_filenames,
            });
        }
        *urls_arr = kept_urls;
    }

    let serialized =
        serde_json::to_vec(&root).map_err(|e| format!("failed serializing PyPI JSON: {e}"))?;
    Ok(PypiFilterOutcome::Allowed {
        body: serialized,
        filtered_count,
        approved_artifacts,
        approved_filenames,
        rejected_filenames,
    })
}
