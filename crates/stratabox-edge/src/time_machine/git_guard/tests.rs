//! Unit tests for `BlockedRepoPolicy` and Git smart-HTTP / `CONNECT` enforcement.

use super::*;

#[test]
fn blocked_repo_matches_git_smart_http_api_raw_codeload_and_case_variants() {
    let policy = BlockedRepoPolicy::from_entries(&[
        "Django/Django".to_string(),
        "https://github.com/scikit-learn/scikit-learn.git".to_string(),
        "gitlab.internal.corp/sec/private-repo.git".to_string(),
    ])
    .unwrap();

    assert_eq!(
        policy.normalized_entries(),
        &[
            "django/django",
            "github.com/scikit-learn/scikit-learn",
            "gitlab.internal.corp/sec/private-repo"
        ]
    );

    // Blocked across smart-HTTP, API, raw, codeload, percent-encoding, and case variations.
    for (host, path, query) in [
        (
            Some("github.com"),
            "/django/django.git/info/refs",
            Some("service=git-upload-pack"),
        ),
        (Some("github.com"), "/Django/DJANGO/git-upload-pack", None),
        (Some("github.com"), "/django/django", None),
        (Some("api.github.com"), "/repos/django/django/pulls", None),
        (
            Some("api.github.com"),
            "/repos/Django/%64jango/commits/main",
            None,
        ),
        (
            Some("raw.githubusercontent.com"),
            "/django/django/main/README.rst",
            None,
        ),
        (
            Some("codeload.github.com"),
            "/django/django/tar.gz/refs/heads/main",
            None,
        ),
        (
            Some("gitlab.com"),
            "/api/v4/projects/django%2Fdjango/repository/tree",
            None,
        ),
        (
            Some("api.github.com"),
            "/search/issues",
            Some("q=repo%3Adjango%2Fdjango+fix"),
        ),
        (
            Some("api.github.com"),
            "/repos/scikit-learn/scikit-learn/issues/1",
            None,
        ),
        (
            Some("raw.githubusercontent.com"),
            "/scikit-learn/scikit-learn/main/setup.py",
            None,
        ),
        (
            Some("gitlab.internal.corp:8443"),
            "/sec/private-repo.git/info/refs",
            None,
        ),
    ] {
        assert!(
            policy.check_http_request(host, path, query).is_some(),
            "expected ({host:?}, {path}, {query:?}) to be blocked"
        );
    }

    // Unblocked sibling/prefix repos and unrelated hosts must succeed.
    for (host, path) in [
        (Some("github.com"), "/pallets/flask.git/info/refs"),
        (
            Some("github.com"),
            "/django/django-rest-framework.git/info/refs",
        ),
        (Some("api.github.com"), "/repos/pallets/flask/pulls"),
        (Some("github.com"), "/sec/private-repo.git/info/refs"),
    ] {
        assert!(
            policy.check_http_request(host, path, None).is_none(),
            "expected ({host:?}, {path}) to be allowed"
        );
    }

    // CONNECT checks.
    assert!(policy.check_connect_target("github.com:443").is_some());
    assert!(policy.check_connect_target("api.github.com:443").is_some());
    assert!(policy
        .check_connect_target("raw.githubusercontent.com:443")
        .is_some());
    assert!(policy
        .check_connect_target("codeload.github.com:443")
        .is_some());
    assert!(policy
        .check_connect_target("127.0.0.1:9999/django/django.git")
        .is_some());
    assert!(policy
        .check_connect_target("gitlab.internal.corp:443")
        .is_some());
    assert!(policy.check_connect_target("127.0.0.1:9999").is_none());
    assert!(policy.check_connect_target("example.com:443").is_none());
}
