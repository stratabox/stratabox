//! Pure-Rust `/etc/passwd` parser for deterministic UID, GID, and home directory resolution.
//!
//! Reads `/etc/passwd` directly from the guest filesystem instead of invoking `getpwnam_r` or
//! `getpwuid_r`, avoiding NSS and musl `/var/run/nscd/socket` probing while surfacing real
//! underlying storage errors.

use super::shell::ResolvedUser;
use std::io;
use std::path::{Path, PathBuf};

pub(super) const SYSTEM_PASSWD_PATH: &str = "/etc/passwd";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PasswdRecord<'a> {
    name: &'a str,
    uid: u32,
    gid: u32,
    home: Option<&'a str>,
}

impl PasswdRecord<'_> {
    fn into_resolved_user(self) -> ResolvedUser {
        ResolvedUser {
            uid: self.uid,
            gid: self.gid,
            home: self.home.map(PathBuf::from),
            username: Some(self.name.to_string()),
        }
    }
}

fn parse_decimal_u32(field: &str) -> Option<u32> {
    if field.is_empty() || !field.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    field.parse::<u32>().ok()
}

/// Parse a single 7-field `name:passwd:uid:gid:gecos:home:shell` record, returning `None` for
/// blank lines, `#` comments, or malformed entries.
fn parse_passwd_record(line: &str) -> Option<PasswdRecord<'_>> {
    let trimmed = line.trim_start();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }

    let mut fields = line.split(':');
    let name = fields.next()?;
    let _passwd = fields.next()?;
    let uid_str = fields.next()?;
    let gid_str = fields.next()?;
    let _gecos = fields.next()?;
    let home_raw = fields.next()?;
    let _shell = fields.next()?;
    if fields.next().is_some() {
        return None;
    }

    if name.is_empty() || name.bytes().any(|b| b.is_ascii_whitespace() || b == b'\0') {
        return None;
    }

    let uid = parse_decimal_u32(uid_str)?;
    let gid = parse_decimal_u32(gid_str)?;
    let home = if home_raw.is_empty() || home_raw.contains('\0') {
        None
    } else {
        Some(home_raw)
    };

    Some(PasswdRecord {
        name,
        uid,
        gid,
        home,
    })
}

/// Look up the first matching username entry in an `/etc/passwd` text buffer.
pub(super) fn lookup_user_by_name_in_str(
    contents: &str,
    target_name: &str,
) -> Option<ResolvedUser> {
    if target_name.is_empty() {
        return None;
    }
    contents
        .lines()
        .filter_map(parse_passwd_record)
        .find(|rec| rec.name == target_name)
        .map(PasswdRecord::into_resolved_user)
}

/// Look up the first matching numeric UID entry in an `/etc/passwd` text buffer.
pub(super) fn lookup_user_by_uid_in_str(contents: &str, target_uid: u32) -> Option<ResolvedUser> {
    contents
        .lines()
        .filter_map(parse_passwd_record)
        .find(|rec| rec.uid == target_uid)
        .map(PasswdRecord::into_resolved_user)
}

/// Read `path` and look up `target_name`, returning raw OS `io::Error` values on read failure.
pub(super) fn lookup_user_by_name(
    path: &Path,
    target_name: &str,
) -> io::Result<Option<ResolvedUser>> {
    let bytes = std::fs::read(path)?;
    let contents = String::from_utf8_lossy(&bytes);
    Ok(lookup_user_by_name_in_str(&contents, target_name))
}

/// Read `path` and look up `target_uid`, returning raw OS `io::Error` values on read failure.
pub(super) fn lookup_user_by_uid(path: &Path, target_uid: u32) -> io::Result<Option<ResolvedUser>> {
    let bytes = std::fs::read(path)?;
    let contents = String::from_utf8_lossy(&bytes);
    Ok(lookup_user_by_uid_in_str(&contents, target_uid))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chronus::shell::resolve_user_from_passwd;
    use stratabox_proto::ErrorCode;

    const SAMPLE_PASSWD: &str = "\
root:x:0:0:root:/root:/bin/bash
toor:x:0:10:secondary root:/root2:/bin/sh
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
svc_nohome:x:999:998:headless service::/usr/sbin/nologin
guest::1001:1002::/home/guest:
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
";

    #[test]
    fn parses_standard_passwd_entries_by_name_and_uid() {
        let root = lookup_user_by_name_in_str(SAMPLE_PASSWD, "root").expect("root entry");
        assert_eq!(
            root,
            ResolvedUser {
                uid: 0,
                gid: 0,
                home: Some(PathBuf::from("/root")),
                username: Some("root".to_string()),
            }
        );

        let toor = lookup_user_by_name_in_str(SAMPLE_PASSWD, "toor").expect("toor entry");
        assert_eq!(toor.uid, 0);
        assert_eq!(toor.gid, 10);
        assert_eq!(toor.home, Some(PathBuf::from("/root2")));

        // UID lookup returns the first matching record in file order.
        let uid0 = lookup_user_by_uid_in_str(SAMPLE_PASSWD, 0).expect("uid 0 entry");
        assert_eq!(uid0.username.as_deref(), Some("root"));
        assert_eq!(uid0.gid, 0);

        // Empty home field maps to None rather than an empty PathBuf.
        let svc = lookup_user_by_name_in_str(SAMPLE_PASSWD, "svc_nohome").expect("svc_nohome");
        assert_eq!(
            svc,
            ResolvedUser {
                uid: 999,
                gid: 998,
                home: None,
                username: Some("svc_nohome".to_string()),
            }
        );

        // Empty password and shell fields remain valid 7-field records.
        let guest = lookup_user_by_uid_in_str(SAMPLE_PASSWD, 1001).expect("uid 1001");
        assert_eq!(guest.gid, 1002);
        assert_eq!(guest.home, Some(PathBuf::from("/home/guest")));
        assert_eq!(guest.username.as_deref(), Some("guest"));
    }

    #[test]
    fn handles_multi_kilobyte_passwd_files() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let passwd_path = tmp.path().join("passwd");
        let mut content = String::with_capacity(12 * 1024);
        content.push_str("root:x:0:0:root:/root:/bin/bash\n");
        for idx in 1000..1250u32 {
            content.push_str(&format!(
                "worker_{idx}:x:{idx}:{idx}:service account {idx}:/var/lib/worker_{idx}:/bin/sh\n"
            ));
        }
        assert!(content.len() > 8 * 1024);
        std::fs::write(&passwd_path, &content).expect("write passwd");

        let tail = lookup_user_by_name(&passwd_path, "worker_1249")
            .expect("read ok")
            .expect("worker_1249 present");
        assert_eq!(tail.uid, 1249);
        assert_eq!(tail.home, Some(PathBuf::from("/var/lib/worker_1249")));
    }

    #[test]
    fn ignores_comments_blank_lines_and_malformed_entries() {
        let noisy = "\
# leading comment
   # indented comment

   \t  
+::::::
too_few:x:1000:1000:/home/too_few
too_many:x:1000:1000:gecos:/home/too_many:/bin/sh:extra
:x:1000:1000:empty name:/home/empty:/bin/sh
  spaced:x:1000:1000:leading space:/home/spaced:/bin/sh
bad_uid:x:notanumber:1000::/home/bad:/bin/sh
signed_uid:x:+1000:1000::/home/signed:/bin/sh
overflow_uid:x:4294967296:1000::/home/overflow:/bin/sh
bad_gid:x:1000:-1::/home/badgid:/bin/sh
crlf_user:x:2001:2002:crlf entry:/home/crlf:/bin/sh\r
valid_after_noise:x:3001:3002:clean:/home/clean:/bin/bash
";

        assert!(lookup_user_by_name_in_str(noisy, "too_few").is_none());
        assert!(lookup_user_by_name_in_str(noisy, "too_many").is_none());
        assert!(lookup_user_by_name_in_str(noisy, "bad_uid").is_none());
        assert!(lookup_user_by_name_in_str(noisy, "signed_uid").is_none());
        assert!(lookup_user_by_name_in_str(noisy, "overflow_uid").is_none());
        assert!(lookup_user_by_name_in_str(noisy, "bad_gid").is_none());
        assert!(lookup_user_by_uid_in_str(noisy, 1000).is_none());

        let crlf = lookup_user_by_name_in_str(noisy, "crlf_user").expect("crlf_user");
        assert_eq!(crlf.uid, 2001);
        assert_eq!(crlf.gid, 2002);
        assert_eq!(crlf.home, Some(PathBuf::from("/home/crlf")));

        let clean =
            lookup_user_by_name_in_str(noisy, "valid_after_noise").expect("valid_after_noise");
        assert_eq!(clean.uid, 3001);
        assert_eq!(clean.gid, 3002);
        assert_eq!(clean.home, Some(PathBuf::from("/home/clean")));

        // Verify non-UTF-8 bytes in an unrelated GECOS field do not fail file-backed lookups.
        let tmp = tempfile::tempdir().expect("tempdir");
        let passwd_path = tmp.path().join("passwd_latin1");
        let mut raw_bytes = b"legacy:x:500:500:caf\xe9:/home/legacy:/bin/sh\n".to_vec();
        raw_bytes.extend_from_slice(b"modern:x:501:502:utf8:/home/modern:/bin/bash\n");
        std::fs::write(&passwd_path, raw_bytes).expect("write raw passwd");

        let modern = lookup_user_by_name(&passwd_path, "modern")
            .expect("read ok")
            .expect("modern found");
        assert_eq!(modern.uid, 501);
        assert_eq!(modern.gid, 502);
    }

    #[test]
    fn resolves_numeric_uid_and_uid_gid_specs() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let passwd_path = tmp.path().join("passwd");
        std::fs::write(&passwd_path, SAMPLE_PASSWD).expect("write sample passwd");
        let missing_path = tmp.path().join("missing_passwd");

        assert_eq!(resolve_user_from_passwd(None, &passwd_path).unwrap(), None);
        assert_eq!(
            resolve_user_from_passwd(Some("   "), &passwd_path).unwrap(),
            None
        );

        let pair = resolve_user_from_passwd(Some("1050:2050"), &missing_path)
            .unwrap()
            .expect("uid:gid pair");
        assert_eq!(
            pair,
            ResolvedUser {
                uid: 1050,
                gid: 2050,
                home: None,
                username: None,
            }
        );

        let bad_pair = resolve_user_from_passwd(Some("1050:notgid"), &passwd_path).unwrap_err();
        assert_eq!(bad_pair.code, ErrorCode::InvalidArgument);

        // Numeric UID matched in /etc/passwd populates gid, home, and username.
        let matched_uid = resolve_user_from_passwd(Some("1001"), &passwd_path)
            .unwrap()
            .expect("matched uid");
        assert_eq!(
            matched_uid,
            ResolvedUser {
                uid: 1001,
                gid: 1002,
                home: Some(PathBuf::from("/home/guest")),
                username: Some("guest".to_string()),
            }
        );

        // Numeric UID absent from /etc/passwd or when /etc/passwd is missing falls back to uid:uid.
        for path in [&passwd_path, &missing_path] {
            let unmatched = resolve_user_from_passwd(Some("4242"), path)
                .unwrap()
                .expect("unmatched numeric uid");
            assert_eq!(
                unmatched,
                ResolvedUser {
                    uid: 4242,
                    gid: 4242,
                    home: None,
                    username: None,
                }
            );
        }
    }

    #[test]
    fn falls_back_to_builtin_root_and_nobody_when_missing_or_absent() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let missing_path = tmp.path().join("does_not_exist");
        let minimal_path = tmp.path().join("minimal_passwd");
        std::fs::write(&minimal_path, "app:x:1000:1000::/app:/bin/sh\n").expect("write minimal");

        for path in [&missing_path, &minimal_path] {
            let root = resolve_user_from_passwd(Some("root"), path)
                .unwrap()
                .expect("builtin root");
            assert_eq!(
                root,
                ResolvedUser {
                    uid: 0,
                    gid: 0,
                    home: Some(PathBuf::from("/root")),
                    username: Some("root".to_string()),
                }
            );

            let nobody = resolve_user_from_passwd(Some("nobody"), path)
                .unwrap()
                .expect("builtin nobody");
            assert_eq!(
                nobody,
                ResolvedUser {
                    uid: 65534,
                    gid: 65534,
                    home: Some(PathBuf::from("/nonexistent")),
                    username: Some("nobody".to_string()),
                }
            );
        }

        // Custom /etc/passwd entries take precedence over built-in fallbacks.
        let custom_path = tmp.path().join("custom_passwd");
        std::fs::write(
            &custom_path,
            "nobody:x:99:99:Nobody:/var/empty:/sbin/nologin\n",
        )
        .expect("write custom");
        let custom_nobody = resolve_user_from_passwd(Some("nobody"), &custom_path)
            .unwrap()
            .expect("custom nobody");
        assert_eq!(custom_nobody.uid, 99);
        assert_eq!(custom_nobody.gid, 99);
        assert_eq!(custom_nobody.home, Some(PathBuf::from("/var/empty")));
    }

    #[test]
    fn rejects_unknown_named_users_with_invalid_argument() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let missing_path = tmp.path().join("missing");
        let present_path = tmp.path().join("present");
        std::fs::write(&present_path, SAMPLE_PASSWD).expect("write sample");

        for path in [&missing_path, &present_path] {
            let err = resolve_user_from_passwd(Some("nonexistent_acct"), path).unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidArgument);
            assert_eq!(err.message, "unknown user 'nonexistent_acct'");
        }
    }

    #[test]
    fn surfaces_non_not_found_io_errors_as_internal_error() {
        let tmp = tempfile::tempdir().expect("tempdir");
        // Reading a directory returns EISDIR regardless of caller privileges (including uid 0).
        let dir_as_passwd = tmp.path();

        let raw_err = lookup_user_by_name(dir_as_passwd, "root").unwrap_err();
        assert_ne!(raw_err.kind(), io::ErrorKind::NotFound);

        let api_err = resolve_user_from_passwd(Some("root"), dir_as_passwd).unwrap_err();
        assert_eq!(api_err.code, ErrorCode::Internal);
        assert!(
            api_err
                .message
                .starts_with("failed reading /etc/passwd while resolving user 'root': "),
            "unexpected error message: {}",
            api_err.message
        );

        // Numeric UID resolution treats unreadable /etc/passwd as optional metadata and falls back.
        let numeric = resolve_user_from_passwd(Some("0"), dir_as_passwd)
            .unwrap()
            .expect("numeric fallback");
        assert_eq!(numeric.uid, 0);
        assert_eq!(numeric.gid, 0);
        assert_eq!(numeric.home, None);
    }
}
