//! Unit tests for PyPI PEP 691 JSON & PEP 503 HTML filtering.

use super::*;
use crate::time_machine::cutoff::KnowledgeCutoff;
use serde_json::Value;

#[test]
fn pep691_and_pep503_html_filter_and_json_fallback_block_post_cutoff() {
    let cutoff = KnowledgeCutoff::parse("2025-03-01").unwrap();
    let pep691 = br#"{
        "meta": {"api-version": "1.1"},
        "name": "django",
        "versions": ["5.1", "5.2"],
        "files": [
            {
                "filename": "Django-5.1-py3-none-any.whl",
                "url": "../../packages/Django-5.1-py3-none-any.whl#sha256=aaa",
                "upload-time": "2024-11-15T10:00:00Z"
            },
            {
                "filename": "Django-5.2-py3-none-any.whl",
                "url": "../../packages/Django-5.2-py3-none-any.whl#sha256=bbb",
                "upload-time": "2025-08-20T10:00:00Z"
            }
        ]
    }"#;

    let fallback_map = extract_timestamps_from_pep691_json(pep691);
    let outcome = filter_pep691_simple_json(
        pep691,
        Some(&cutoff),
        None,
        "http://127.0.0.1:9000/simple/django/",
        "http://127.0.0.1:9001/l7/tok/pypi-artifact",
    )
    .unwrap();
    let PypiFilterOutcome::Allowed {
        body,
        filtered_count,
        ..
    } = outcome
    else {
        panic!("expected Allowed");
    };
    assert_eq!(filtered_count, 1);
    let v: Value = serde_json::from_slice(&body).unwrap();
    let files = v["files"].as_array().unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0]["filename"], "Django-5.1-py3-none-any.whl");
    assert!(files[0]["url"]
        .as_str()
        .unwrap()
        .ends_with("/Django-5.1-py3-none-any.whl#sha256=aaa"));
    assert_eq!(v["versions"], serde_json::json!(["5.1"]));

    // Legacy PEP 503 HTML omitting `data-upload-time` must consult `fallback_map`.
    let legacy_html = r#"<!DOCTYPE html><html><body>
<a data-requires-python=">=3.10" href="../../packages/Django-5.1-py3-none-any.whl#sha256=aaa">Django-5.1-py3-none-any.whl</a><br/>
<a data-requires-python=">=3.10" href="../../packages/Django-5.2-py3-none-any.whl#sha256=bbb">Django-5.2-py3-none-any.whl</a><br/>
</body></html>"#;
    assert!(html_has_anchor_without_upload_time(legacy_html));
    let html_out = filter_pep503_simple_html(
        legacy_html,
        Some(&cutoff),
        Some(&fallback_map),
        "http://127.0.0.1:9000/simple/django/",
        "http://127.0.0.1:9001/l7/tok/pypi-artifact",
    );
    let PypiFilterOutcome::Allowed {
        body: html_bytes,
        filtered_count: html_filtered,
        ..
    } = html_out
    else {
        panic!("expected Allowed HTML");
    };
    assert_eq!(html_filtered, 1);
    let rendered = String::from_utf8(html_bytes).unwrap();
    assert!(rendered.contains("Django-5.1-py3-none-any.whl"));
    assert!(!rendered.contains("Django-5.2-py3-none-any.whl"));
}
