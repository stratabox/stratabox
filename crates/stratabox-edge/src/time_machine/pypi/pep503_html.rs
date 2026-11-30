//! PEP 503 Simple Repository HTML anchor scanner, `data-upload-time` filtering, and URL rewriting.

use super::{filename_from_url, rewrite_pypi_artifact_url, PypiFilterOutcome};
use crate::time_machine::cutoff::{KnowledgeCutoff, UtcTimestamp};
use std::collections::BTreeMap;

/// Returns `true` if `html` contains at least one `<a ...>` anchor lacking `data-upload-time`.
pub fn html_has_anchor_without_upload_time(html: &str) -> bool {
    let mut cursor = 0usize;
    while let Some(anchor) = next_html_anchor(html, cursor) {
        if anchor.upload_time.is_none() && anchor.href.is_some() {
            return true;
        }
        cursor = anchor.end_idx;
    }
    false
}

/// Filter a PEP 503 Simple Repository HTML page (`text/html` / `application/vnd.pypi.simple.v1+html`).
///
/// Strips any `<a ...>` element whose `data-upload-time > cutoff`, and when an anchor omits
/// `data-upload-time` under an active `knowledge_cutoff`, consults `fallback_timestamps`
/// (failing closed if no pre-cutoff metadata exists).
pub fn filter_pep503_simple_html(
    html: &str,
    cutoff: Option<&KnowledgeCutoff>,
    fallback_timestamps: Option<&BTreeMap<String, UtcTimestamp>>,
    upstream_page_url: &str,
    gateway_artifact_prefix: &str,
) -> PypiFilterOutcome {
    let mut out = String::with_capacity(html.len());
    let mut cursor = 0usize;
    let mut kept_anchors = 0usize;
    let mut filtered_count = 0u64;
    let mut approved_artifacts = BTreeMap::new();
    let mut approved_filenames = Vec::new();
    let mut rejected_filenames = Vec::new();

    while let Some(anchor) = next_html_anchor(html, cursor) {
        out.push_str(&html[cursor..anchor.start_idx]);

        let Some(ref raw_href) = anchor.href else {
            out.push_str(&html[anchor.start_idx..anchor.end_idx]);
            cursor = anchor.end_idx;
            continue;
        };

        let inner_trimmed = anchor.inner_text.trim();
        let fname = if !inner_trimmed.is_empty() && !inner_trimmed.contains('<') {
            inner_trimmed
        } else {
            filename_from_url(raw_href)
        };
        let fname_lower = fname.to_ascii_lowercase();

        let allowed = match cutoff {
            None => true,
            Some(c) => match anchor.upload_time.as_deref() {
                Some(ts_str) => c.allows_package_timestamp_str(ts_str),
                None => fallback_timestamps
                    .and_then(|m| m.get(&fname_lower))
                    .is_some_and(|&ts| c.allows(ts)),
            },
        };

        if allowed {
            kept_anchors += 1;
            let (rewritten_href, key_and_target) =
                rewrite_pypi_artifact_url(raw_href, upstream_page_url, gateway_artifact_prefix);
            if let Some((k, target)) = key_and_target {
                approved_artifacts.insert(k, target);
            }
            if !fname_lower.is_empty() {
                approved_filenames.push(fname_lower);
            }
            out.push_str(&replace_anchor_href(
                &html[anchor.start_idx..anchor.open_tag_end_idx],
                &rewritten_href,
            ));
            out.push_str(&html[anchor.open_tag_end_idx..anchor.end_idx]);
            cursor = anchor.end_idx;
        } else {
            filtered_count += 1;
            if !fname_lower.is_empty() {
                rejected_filenames.push(fname_lower);
            }
            // Also skip an immediately trailing `<br>` / `<br/>` + newline after a stripped anchor.
            cursor = skip_trailing_br(html, anchor.end_idx);
        }
    }

    out.push_str(&html[cursor..]);

    if cutoff.is_some() && kept_anchors == 0 {
        return PypiFilterOutcome::AllFilteredOut {
            filtered_count,
            rejected_filenames,
        };
    }

    PypiFilterOutcome::Allowed {
        body: out.into_bytes(),
        filtered_count,
        approved_artifacts,
        approved_filenames,
        rejected_filenames,
    }
}

#[derive(Debug)]
struct ParsedHtmlAnchor {
    start_idx: usize,
    open_tag_end_idx: usize,
    end_idx: usize,
    href: Option<String>,
    upload_time: Option<String>,
    inner_text: String,
}

fn next_html_anchor(html: &str, from: usize) -> Option<ParsedHtmlAnchor> {
    let bytes = html.as_bytes();
    let mut i = from;
    while i + 3 < bytes.len() {
        if bytes[i] == b'<'
            && (bytes[i + 1] == b'a' || bytes[i + 1] == b'A')
            && (bytes[i + 2].is_ascii_whitespace() || bytes[i + 2] == b'>')
        {
            let start_idx = i;
            let open_tag_end_idx = find_tag_close_quote_aware(bytes, i + 2)?;
            let close_start = find_anchor_close_tag(bytes, open_tag_end_idx)?;
            let end_idx = find_tag_close_quote_aware(bytes, close_start + 3)?;

            let open_tag = &html[start_idx..open_tag_end_idx];
            let href = extract_html_attr(open_tag, "href").map(unescape_basic_html_entities);
            let upload_time =
                extract_html_attr(open_tag, "data-upload-time").map(unescape_basic_html_entities);
            let inner_text = html[open_tag_end_idx..close_start].to_string();

            return Some(ParsedHtmlAnchor {
                start_idx,
                open_tag_end_idx,
                end_idx,
                href,
                upload_time,
                inner_text,
            });
        }
        i += 1;
    }
    None
}

fn find_tag_close_quote_aware(bytes: &[u8], mut idx: usize) -> Option<usize> {
    let mut quote: Option<u8> = None;
    while idx < bytes.len() {
        let b = bytes[idx];
        match quote {
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b'>' => return Some(idx + 1),
            None => {}
        }
        idx += 1;
    }
    None
}

fn find_anchor_close_tag(bytes: &[u8], mut idx: usize) -> Option<usize> {
    while idx + 3 < bytes.len() {
        if bytes[idx] == b'<'
            && bytes[idx + 1] == b'/'
            && (bytes[idx + 2] == b'a' || bytes[idx + 2] == b'A')
            && (bytes[idx + 3] == b'>' || bytes[idx + 3].is_ascii_whitespace())
        {
            return Some(idx);
        }
        idx += 1;
    }
    None
}

fn extract_html_attr(open_tag: &str, attr_name_lower: &str) -> Option<String> {
    let bytes = open_tag.as_bytes();
    let mut i = 2usize;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] == b'>' {
            break;
        }
        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'>'
        {
            i += 1;
        }
        let name = &open_tag[name_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut val = String::new();
        if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let q = bytes[i];
                i += 1;
                let val_start = i;
                while i < bytes.len() && bytes[i] != q {
                    i += 1;
                }
                val = open_tag[val_start..i].to_string();
                if i < bytes.len() {
                    i += 1;
                }
            } else {
                let val_start = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                    i += 1;
                }
                val = open_tag[val_start..i].to_string();
            }
        }
        if name.eq_ignore_ascii_case(attr_name_lower) {
            return Some(val);
        }
    }
    None
}

fn replace_anchor_href(open_tag: &str, new_href: &str) -> String {
    let bytes = open_tag.as_bytes();
    let mut i = 2usize;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] == b'>' {
            break;
        }
        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'>'
        {
            i += 1;
        }
        let name = &open_tag[name_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            let val_span_start = i;
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let q = bytes[i];
                i += 1;
                while i < bytes.len() && bytes[i] != q {
                    i += 1;
                }
                if i < bytes.len() {
                    i += 1;
                }
            } else {
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                    i += 1;
                }
            }
            let val_span_end = i;
            if name.eq_ignore_ascii_case("href") {
                return format!(
                    "{}\"{}\"{}",
                    &open_tag[..val_span_start],
                    new_href,
                    &open_tag[val_span_end..]
                );
            }
        }
    }
    open_tag.to_string()
}

fn unescape_basic_html_entities(s: String) -> String {
    if !s.contains('&') {
        return s;
    }
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
}

fn skip_trailing_br(html: &str, mut idx: usize) -> usize {
    let rest = &html[idx..];
    let trimmed = rest.trim_start_matches([' ', '\t']);
    let ws_len = rest.len() - trimmed.len();
    let lower_prefix: String = trimmed
        .chars()
        .take(8)
        .collect::<String>()
        .to_ascii_lowercase();
    for br in ["<br/>", "<br />", "<br>"] {
        if lower_prefix.starts_with(br) {
            idx += ws_len + br.len();
            break;
        }
    }
    if html[idx..].starts_with("\r\n") {
        idx += 2;
    } else if html[idx..].starts_with('\n') {
        idx += 1;
    }
    idx
}
