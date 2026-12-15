//! Zero-dependency Prometheus Exposition Format 0.0.4 text renderer and thread-safe histogram
//! shared across `stratabox-control` and `stratabox-edge`.

use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// Canonical Prometheus text exposition format 0.0.4 `Content-Type` header value.
pub const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Default HTTP request duration histogram bucket upper bounds (in seconds).
pub const DEFAULT_HTTP_LATENCY_BUCKETS: &[f64] = &[
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 15.0, 60.0, 130.0,
];

/// Default block I/O (`ublk`, `loop_fuse`, OverlayBD) operation duration bucket upper bounds (in seconds).
pub const DEFAULT_BLOCK_IO_LATENCY_BUCKETS: &[f64] = &[
    0.0001, 0.0005, 0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 5.0,
];

/// Escape a Prometheus label value per Exposition Format 0.0.4 (`\`, `"`, `\n`).
pub fn escape_label_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            _ => out.push(ch),
        }
    }
    out
}

/// Escape a `# HELP` docstring per Exposition Format 0.0.4 (`\`, `\n`).
fn escape_help(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            _ => out.push(ch),
        }
    }
    out
}

/// Format an `f64` sample value per Prometheus Exposition Format 0.0.4.
fn format_prom_f64(value: f64) -> String {
    if value.is_nan() {
        "NaN".to_string()
    } else if value == f64::INFINITY {
        "+Inf".to_string()
    } else if value == f64::NEG_INFINITY {
        "-Inf".to_string()
    } else if value == 0.0 {
        // Normalize `-0.0` to `0` for clean output.
        "0".to_string()
    } else {
        format!("{value}")
    }
}

/// Zero-dependency builder for Prometheus Exposition Format 0.0.4 text payloads.
#[derive(Debug, Default, Clone)]
pub struct PrometheusBuilder {
    buf: String,
}

impl PrometheusBuilder {
    pub fn new() -> Self {
        Self {
            buf: String::with_capacity(4096),
        }
    }

    /// Emit `# HELP <name> <help>`.
    pub fn help(&mut self, name: &str, help: &str) -> &mut Self {
        let _ = writeln!(self.buf, "# HELP {name} {}", escape_help(help));
        self
    }

    /// Emit `# TYPE <name> <kind>` (where `kind` is `"counter"`, `"gauge"`, `"histogram"`, `"summary"`, or `"untyped"`).
    pub fn metric_type(&mut self, name: &str, kind: &str) -> &mut Self {
        let _ = writeln!(self.buf, "# TYPE {name} {kind}");
        self
    }

    /// Emit a single integer counter sample line.
    pub fn counter(&mut self, name: &str, labels: &[(&str, &str)], value: u64) -> &mut Self {
        self.write_metric_prefix(name, labels);
        let _ = writeln!(self.buf, " {value}");
        self
    }

    /// Emit a single floating-point counter sample line (e.g. `paused_gib_hours_saved`).
    pub fn counter_f64(&mut self, name: &str, labels: &[(&str, &str)], value: f64) -> &mut Self {
        self.write_metric_prefix(name, labels);
        let _ = writeln!(self.buf, " {}", format_prom_f64(value));
        self
    }

    /// Emit a single floating-point gauge sample line.
    pub fn gauge(&mut self, name: &str, labels: &[(&str, &str)], value: f64) -> &mut Self {
        self.write_metric_prefix(name, labels);
        let _ = writeln!(self.buf, " {}", format_prom_f64(value));
        self
    }

    /// Emit a single unsigned integer gauge sample line without float precision loss.
    pub fn gauge_u64(&mut self, name: &str, labels: &[(&str, &str)], value: u64) -> &mut Self {
        self.write_metric_prefix(name, labels);
        let _ = writeln!(self.buf, " {value}");
        self
    }

    /// Emit a Prometheus histogram family's `_bucket`, `_sum`, and `_count` lines for one label set.
    ///
    /// `buckets` contains `(upper_bound_le, cumulative_count)` pairs for finite bounds.
    /// The `le="+Inf"` bucket is emitted automatically using `count` unless already present.
    pub fn histogram(
        &mut self,
        name: &str,
        labels: &[(&str, &str)],
        buckets: &[(f64, u64)],
        count: u64,
        sum: f64,
    ) -> &mut Self {
        let mut has_pos_inf = false;
        for &(le, bucket_count) in buckets {
            if le == f64::INFINITY {
                has_pos_inf = true;
            }
            let le_str = format_prom_f64(le);
            self.write_histogram_bucket_line(name, labels, &le_str, bucket_count);
        }
        if !has_pos_inf {
            self.write_histogram_bucket_line(name, labels, "+Inf", count);
        }
        self.write_metric_prefix(&format!("{name}_sum"), labels);
        let _ = writeln!(self.buf, " {}", format_prom_f64(sum));
        self.write_metric_prefix(&format!("{name}_count"), labels);
        let _ = writeln!(self.buf, " {count}");
        self
    }

    /// Convenience wrapper to emit a [`LatencyHistogramSnapshot`].
    pub fn histogram_snapshot(
        &mut self,
        name: &str,
        labels: &[(&str, &str)],
        snap: &LatencyHistogramSnapshot,
    ) -> &mut Self {
        self.histogram(name, labels, &snap.buckets, snap.count, snap.sum)
    }

    /// Borrow the rendered exposition text so far.
    pub fn as_str(&self) -> &str {
        &self.buf
    }

    /// Consume the builder and return the Prometheus 0.0.4 text payload.
    pub fn finish(self) -> String {
        self.buf
    }

    fn write_metric_prefix(&mut self, name: &str, labels: &[(&str, &str)]) {
        self.buf.push_str(name);
        if !labels.is_empty() {
            self.buf.push('{');
            for (idx, (k, v)) in labels.iter().enumerate() {
                if idx > 0 {
                    self.buf.push(',');
                }
                self.buf.push_str(k);
                self.buf.push_str("=\"");
                self.buf.push_str(&escape_label_value(v));
                self.buf.push('"');
            }
            self.buf.push('}');
        }
    }

    fn write_histogram_bucket_line(
        &mut self,
        name: &str,
        labels: &[(&str, &str)],
        le: &str,
        bucket_count: u64,
    ) {
        let _ = write!(self.buf, "{name}_bucket{{");
        for (idx, (k, v)) in labels.iter().enumerate() {
            if idx > 0 {
                self.buf.push(',');
            }
            self.buf.push_str(k);
            self.buf.push_str("=\"");
            self.buf.push_str(&escape_label_value(v));
            self.buf.push('"');
        }
        if !labels.is_empty() {
            self.buf.push(',');
        }
        let _ = writeln!(self.buf, "le=\"{le}\"}} {bucket_count}");
    }
}

/// Point-in-time snapshot of a [`LatencyHistogram`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct LatencyHistogramSnapshot {
    /// Cumulative `(upper_bound_le, count)` pairs for all finite bucket boundaries.
    pub buckets: Vec<(f64, u64)>,
    /// Total observed sample count (equal to `le="+Inf"`).
    pub count: u64,
    /// Sum of all observed values (in seconds).
    pub sum: f64,
}

impl LatencyHistogramSnapshot {
    /// Empty snapshot pre-populated with [`DEFAULT_HTTP_LATENCY_BUCKETS`].
    pub fn default_http() -> Self {
        LatencyHistogram::default_http().snapshot()
    }

    /// Empty snapshot pre-populated with [`DEFAULT_BLOCK_IO_LATENCY_BUCKETS`].
    pub fn default_block_io() -> Self {
        LatencyHistogram::default_block_io().snapshot()
    }
}

/// Lock-free thread-safe latency histogram suitable for concurrent Control Plane & Edge metrics.
#[derive(Debug)]
pub struct LatencyHistogram {
    bounds: Vec<f64>,
    /// Per-bucket exclusive counters (`bounds.len() + 1`; last entry counts `> bounds.last()`).
    /// Prefix-summed in [`Self::snapshot`] so cumulative buckets are guaranteed monotonic and `<= count`.
    bucket_counts: Vec<AtomicU64>,
    sum_bits: AtomicU64,
}

impl Default for LatencyHistogram {
    fn default() -> Self {
        Self::default_http()
    }
}

impl LatencyHistogram {
    /// Construct a histogram with the provided finite upper bounds (sorted and deduplicated).
    pub fn new(bounds: &[f64]) -> Self {
        let mut sorted: Vec<f64> = bounds.iter().copied().filter(|b| b.is_finite()).collect();
        sorted.sort_by(|a, b| a.total_cmp(b));
        sorted.dedup();
        let bucket_counts = (0..=sorted.len()).map(|_| AtomicU64::new(0)).collect();
        Self {
            bounds: sorted,
            bucket_counts,
            sum_bits: AtomicU64::new(0.0_f64.to_bits()),
        }
    }

    /// Construct a histogram using [`DEFAULT_HTTP_LATENCY_BUCKETS`].
    pub fn default_http() -> Self {
        Self::new(DEFAULT_HTTP_LATENCY_BUCKETS)
    }

    /// Construct a histogram using [`DEFAULT_BLOCK_IO_LATENCY_BUCKETS`].
    pub fn default_block_io() -> Self {
        Self::new(DEFAULT_BLOCK_IO_LATENCY_BUCKETS)
    }

    /// Record a latency observation in seconds (negative or non-finite values are clamped to `0.0`).
    pub fn observe(&self, seconds: f64) {
        let value = if seconds.is_finite() && seconds > 0.0 {
            seconds
        } else {
            0.0
        };
        let idx = self.bounds.partition_point(|&bound| bound < value);
        self.bucket_counts[idx].fetch_add(1, Ordering::Relaxed);
        let mut current = self.sum_bits.load(Ordering::Relaxed);
        loop {
            let next = (f64::from_bits(current) + value).to_bits();
            match self.sum_bits.compare_exchange_weak(
                current,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => current = actual,
            }
        }
    }

    /// Record a [`Duration`] observation in seconds.
    pub fn observe_duration(&self, duration: Duration) {
        self.observe(duration.as_secs_f64());
    }

    /// Return the configured finite bucket boundaries.
    pub fn bounds(&self) -> &[f64] {
        &self.bounds
    }

    /// Take a consistent cumulative snapshot (`b[0] <= b[1] <= ... <= count`).
    pub fn snapshot(&self) -> LatencyHistogramSnapshot {
        let mut buckets = Vec::with_capacity(self.bounds.len());
        let mut cumulative: u64 = 0;
        for (idx, &bound) in self.bounds.iter().enumerate() {
            cumulative = cumulative.saturating_add(self.bucket_counts[idx].load(Ordering::Relaxed));
            buckets.push((bound, cumulative));
        }
        let overflow = self.bucket_counts[self.bounds.len()].load(Ordering::Relaxed);
        let count = cumulative.saturating_add(overflow);
        let sum = f64::from_bits(self.sum_bits.load(Ordering::Relaxed));
        LatencyHistogramSnapshot {
            buckets,
            count,
            sum,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::thread;

    #[test]
    fn label_escaping_follows_prometheus_0_0_4() {
        assert_eq!(escape_label_value("a\\b\"c\nd"), "a\\\\b\\\"c\\nd");
        let mut b = PrometheusBuilder::new();
        b.help("my_metric", "Line 1\nPath C:\\foo")
            .metric_type("my_metric", "counter")
            .counter("my_metric", &[("msg", "hi \"you\"\n\\ok")], 42);
        let out = b.finish();
        assert!(out.contains("# HELP my_metric Line 1\\nPath C:\\\\foo\n"));
        assert!(out.contains("# TYPE my_metric counter\n"));
        assert!(out.contains("my_metric{msg=\"hi \\\"you\\\"\\n\\\\ok\"} 42\n"));
    }

    #[test]
    fn builder_renders_counter_gauge_and_histogram() {
        let hist = LatencyHistogram::new(&[0.01, 0.1, 1.0]);
        hist.observe(0.005);
        hist.observe(0.05);
        hist.observe(0.1);
        hist.observe(2.5);

        let snap = hist.snapshot();
        assert_eq!(snap.buckets, vec![(0.01, 1), (0.1, 3), (1.0, 3)]);
        assert_eq!(snap.count, 4);
        assert!((snap.sum - 2.655).abs() < 1e-9);

        let mut b = PrometheusBuilder::new();
        b.help("http_requests_total", "Total requests")
            .metric_type("http_requests_total", "counter")
            .counter("http_requests_total", &[("method", "GET")], 7)
            .help("cpu_ratio", "CPU ratio")
            .metric_type("cpu_ratio", "gauge")
            .gauge("cpu_ratio", &[], 0.42)
            .help("http_duration_seconds", "Duration")
            .metric_type("http_duration_seconds", "histogram")
            .histogram_snapshot("http_duration_seconds", &[("route", "/healthz")], &snap);

        let text = b.finish();
        assert!(text.contains("http_requests_total{method=\"GET\"} 7\n"));
        assert!(text.contains("cpu_ratio 0.42\n"));
        assert!(text.contains("http_duration_seconds_bucket{route=\"/healthz\",le=\"0.01\"} 1\n"));
        assert!(text.contains("http_duration_seconds_bucket{route=\"/healthz\",le=\"0.1\"} 3\n"));
        assert!(text.contains("http_duration_seconds_bucket{route=\"/healthz\",le=\"1\"} 3\n"));
        assert!(text.contains("http_duration_seconds_bucket{route=\"/healthz\",le=\"+Inf\"} 4\n"));
        assert!(text.contains("http_duration_seconds_count{route=\"/healthz\"} 4\n"));
        assert!(text.contains("http_duration_seconds_sum{route=\"/healthz\"} 2.655"));
    }

    #[test]
    fn histogram_without_labels_omits_empty_braces_and_is_thread_safe() {
        let hist = Arc::new(LatencyHistogram::new(&[0.25, 0.5]));
        let mut handles = Vec::new();
        for _ in 0..4 {
            let h = Arc::clone(&hist);
            handles.push(thread::spawn(move || {
                for _ in 0..250 {
                    h.observe(0.125);
                    h.observe(0.5);
                    h.observe(1.0);
                }
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        let snap = hist.snapshot();
        assert_eq!(snap.buckets, vec![(0.25, 1000), (0.5, 2000)]);
        assert_eq!(snap.count, 3000);
        assert!((snap.sum - 1625.0).abs() < 1e-6);

        let mut b = PrometheusBuilder::new();
        b.histogram_snapshot("bare_hist", &[], &snap);
        let text = b.finish();
        assert!(text.contains("bare_hist_bucket{le=\"0.25\"} 1000\n"));
        assert!(text.contains("bare_hist_bucket{le=\"+Inf\"} 3000\n"));
        assert!(text.contains("bare_hist_count 3000\n"));
        assert!(text.contains("bare_hist_sum 1625\n"));
    }

    #[test]
    fn default_block_io_histogram_and_snapshot_serde_roundtrip() {
        assert_eq!(DEFAULT_BLOCK_IO_LATENCY_BUCKETS.len(), 12);
        let hist = LatencyHistogram::default_block_io();
        assert_eq!(hist.bounds(), DEFAULT_BLOCK_IO_LATENCY_BUCKETS);

        let empty = LatencyHistogramSnapshot::default_block_io();
        assert_eq!(empty.buckets.len(), 12);
        assert_eq!(empty.count, 0);
        assert_eq!(empty.sum, 0.0);

        hist.observe(0.0004);
        hist.observe(0.02);
        let snap = hist.snapshot();
        let encoded = serde_json::to_string(&snap).unwrap();
        let decoded: LatencyHistogramSnapshot = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, snap);
    }
}
