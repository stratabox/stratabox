//! Unit tests for `router` status classification and HTTP `Range` parsing.

use super::snapshot_routes::parse_http_byte_range;
use stratabox_proto::ApiError;

#[test]
fn server_error_predicate_and_range_parser_work() {
    for err in [
        ApiError::internal("boom"),
        ApiError::sandbox_failed("vm crashed"),
        ApiError::resource_exhausted("cid pool exhausted"),
        ApiError::timeout("boot timed out"),
    ] {
        assert!(
            err.status_code().is_server_error(),
            "expected 5xx for {:?}",
            err.code
        );
    }

    for err in [
        ApiError::invalid_argument("bad json"),
        ApiError::unauthorized("missing key"),
        ApiError::forbidden("denied"),
        ApiError::not_found("missing"),
        ApiError::already_exists("dup"),
        ApiError::quota_exceeded("limit"),
    ] {
        assert!(
            !err.status_code().is_server_error(),
            "expected 4xx (not 5xx) for {:?}",
            err.code
        );
    }

    assert_eq!(
        parse_http_byte_range("bytes=0-262143").unwrap(),
        (0, Some(262144))
    );
    assert_eq!(parse_http_byte_range("bytes=512-").unwrap(), (512, None));
    assert!(parse_http_byte_range("bytes=100-50").is_err());
}
