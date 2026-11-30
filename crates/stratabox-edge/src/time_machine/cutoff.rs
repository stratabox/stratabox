//! ISO-8601 / RFC3339 `knowledge_cutoff` and upstream package timestamp types delegating all
//! calendar arithmetic and timestamp parsing to `stratabox_proto::time_util`.

pub use stratabox_proto::time_util::{days_in_month, is_leap_year};
use stratabox_proto::time_util::{parse_iso8601_cutoff_epoch_ms, parse_iso8601_epoch_ns};
use stratabox_proto::{ApiError, ApiResult};

const NS_PER_MS: i128 = 1_000_000;

/// Exact UTC instant represented as nanoseconds since `1970-01-01T00:00:00Z`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UtcTimestamp {
    epoch_ns: i128,
}

impl UtcTimestamp {
    #[inline]
    pub const fn from_epoch_ns(epoch_ns: i128) -> Self {
        Self { epoch_ns }
    }

    #[inline]
    pub const fn epoch_ns(self) -> i128 {
        self.epoch_ns
    }

    #[inline]
    pub const fn epoch_ms(self) -> i64 {
        (self.epoch_ns.div_euclid(NS_PER_MS)) as i64
    }
}

/// Validated per-sandbox `knowledge_cutoff` timestamp.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnowledgeCutoff {
    raw: String,
    cutoff: UtcTimestamp,
    cutoff_ms: i64,
}

impl KnowledgeCutoff {
    /// Parse and strictly validate a `knowledge_cutoff` specification (`YYYY-MM-DD` or
    /// ISO-8601 / RFC3339 timestamp), returning `400 INVALID_ARGUMENT` on malformed inputs.
    pub fn parse(raw: &str) -> ApiResult<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(ApiError::invalid_argument(
                "knowledge_cutoff must not be empty (expected 'YYYY-MM-DD' or RFC3339 timestamp)",
            ));
        }
        let cutoff_ms = parse_iso8601_cutoff_epoch_ms(trimmed, true).map_err(|reason| {
            ApiError::invalid_argument(format!("invalid knowledge_cutoff '{raw}': {reason}"))
        })?;
        let cutoff_ns = parse_iso8601_epoch_ns(trimmed, true, false).map_err(|reason| {
            ApiError::invalid_argument(format!("invalid knowledge_cutoff '{raw}': {reason}"))
        })?;
        Ok(Self {
            raw: trimmed.to_string(),
            cutoff: UtcTimestamp::from_epoch_ns(cutoff_ns),
            cutoff_ms,
        })
    }

    #[inline]
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    #[inline]
    pub const fn timestamp(&self) -> UtcTimestamp {
        self.cutoff
    }

    #[inline]
    pub const fn epoch_ms(&self) -> i64 {
        self.cutoff_ms
    }

    #[inline]
    pub const fn epoch_ns(&self) -> i128 {
        self.cutoff.epoch_ns()
    }

    /// Returns `true` iff `ts` occurred at or before this cutoff.
    #[inline]
    pub const fn allows(&self, ts: UtcTimestamp) -> bool {
        ts.epoch_ns <= self.cutoff.epoch_ns
    }

    /// Parse an upstream package release timestamp string and check `ts <= cutoff`.
    ///
    /// Fails closed (`false`) if `raw_ts` is missing or unparseable so post-cutoff artifacts
    /// can never bypass filtering via malformed timestamps.
    pub fn allows_package_timestamp_str(&self, raw_ts: &str) -> bool {
        match parse_package_timestamp(raw_ts) {
            Ok(ts) => self.allows(ts),
            Err(_) => false,
        }
    }
}

/// Parse an upstream PyPI or npm release timestamp into [`UtcTimestamp`].
///
/// Bare `"YYYY-MM-DD"` in upstream package metadata resolves to `00:00:00Z` (start of day)
/// and leap seconds (`:60`) are clamped cleanly via `stratabox_proto::time_util`.
pub fn parse_package_timestamp(raw: &str) -> Result<UtcTimestamp, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty timestamp".to_string());
    }
    parse_iso8601_epoch_ns(trimmed, false, true).map(UtcTimestamp::from_epoch_ns)
}

#[cfg(test)]
mod tests {
    use super::*;
    use stratabox_proto::ErrorCode;

    #[test]
    fn date_only_cutoff_is_inclusive_end_of_day_utc() {
        let cutoff = KnowledgeCutoff::parse("2025-03-01").unwrap();
        assert_eq!(cutoff.epoch_ms(), 1_740_873_599_999);
        assert!(cutoff.allows_package_timestamp_str("2025-03-01T00:00:00Z"));
        assert!(cutoff.allows_package_timestamp_str("2025-03-01T23:59:59.999999Z"));
        assert!(cutoff.allows_package_timestamp_str("2025-03-02T07:59:59+08:00"));
        assert!(!cutoff.allows_package_timestamp_str("2025-03-02T00:00:00Z"));
        assert!(!cutoff.allows_package_timestamp_str("2025-03-02T08:00:00+08:00"));
    }

    #[test]
    fn full_iso8601_and_timezone_offsets_parse_accurately() {
        let utc = KnowledgeCutoff::parse("2025-03-01T12:00:00Z").unwrap();
        let plus8 = KnowledgeCutoff::parse("2025-03-01T20:00:00+08:00").unwrap();
        let minus5 = KnowledgeCutoff::parse("2025-03-01T07:00:00-05:00").unwrap();
        let basic_off = KnowledgeCutoff::parse("2025-03-01T17:30:00+0530").unwrap();

        assert_eq!(utc.epoch_ms(), 1_740_830_400_000);
        assert_eq!(plus8.epoch_ms(), utc.epoch_ms());
        assert_eq!(minus5.epoch_ms(), utc.epoch_ms());
        assert_eq!(basic_off.epoch_ms(), utc.epoch_ms());

        assert!(utc.allows_package_timestamp_str("2025-03-01T12:00:00Z"));
        assert!(!utc.allows_package_timestamp_str("2025-03-01T12:00:00.001Z"));
    }

    #[test]
    fn leap_year_and_invalid_dates_return_invalid_argument() {
        assert!(KnowledgeCutoff::parse("2024-02-29").is_ok());
        assert!(KnowledgeCutoff::parse("2000-02-29").is_ok());

        for bad in [
            "",
            "   ",
            "not-a-date",
            "2025-02-29",
            "1900-02-29",
            "2100-02-29",
            "2025-04-31",
            "2025-13-01",
            "2025-00-10",
            "2025-03-00",
            "2025-03-32",
            "2025-3-1",
            "2025/03/01",
            "2025-03-01T24:00:00Z",
            "2025-03-01T12:60:00Z",
            "2025-03-01T12:00:60Z",
            "2025-03-01T12:00:00+25:00",
            "2025-03-01T12:00:00+08:60",
            "2025-03-01T12:00:00.",
            "2025-03-01 garbage",
        ] {
            let err = KnowledgeCutoff::parse(bad).unwrap_err();
            assert_eq!(
                err.code,
                ErrorCode::InvalidArgument,
                "expected InvalidArgument for '{bad}', got {err:?}"
            );
        }
    }
}
