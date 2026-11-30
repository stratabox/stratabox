use super::*;

#[test]
fn token_digest_constant_time_equality_hex_codec_and_auth_roundtrip() {
    let d1 = hash_token("stratabox-tok-alpha");
    let d2 = hash_token("stratabox-tok-alpha");
    let d3 = hash_token("stratabox-tok-bravo");
    assert_eq!(d1, d2);
    assert_ne!(d1, d3);
    assert_eq!(TokenDigest::from_hex(&d1.to_hex()), Some(d1));
    assert_eq!(TokenDigest::from_hex("short"), None);

    let iam = IamService::default();
    assert!(iam.db_path().is_none());
    let root_ctx = iam.authenticate(DEFAULT_ROOT_TOKEN).unwrap();
    assert_eq!(root_ctx.project_id, DEFAULT_ROOT_PROJECT_ID);
    assert!(iam.authenticate("wrong-token").is_err());
}

#[test]
fn db_path_resolution_precedence_and_state_dir_default() {
    let explicit = Path::new("/var/lib/stratabox/explicit.sqlite3");
    let env_os = OsStr::new("/var/lib/stratabox/from-env.sqlite3");
    assert_eq!(
        resolve_configured_db_path(Some(explicit), Some(env_os)),
        Some(explicit.to_path_buf())
    );
    assert_eq!(
        resolve_configured_db_path(None, Some(env_os)),
        Some(PathBuf::from("/var/lib/stratabox/from-env.sqlite3"))
    );
    assert_eq!(
        resolve_configured_db_path(Some(Path::new("")), Some(OsStr::new(""))),
        None
    );

    let state_dir = Path::new("/tmp/stratabox-state");
    let fallback =
        resolve_configured_db_path(None, None).unwrap_or_else(|| state_dir.join("iam.sqlite3"));
    assert_eq!(fallback, PathBuf::from("/tmp/stratabox-state/iam.sqlite3"));
}
