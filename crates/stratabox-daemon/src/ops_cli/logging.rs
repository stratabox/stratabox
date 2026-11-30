//! `tracing` subscriber construction for human-readable `text` and structured single-line `json` logs.

use super::args::LogFormat;

/// Build a `tracing` subscriber configured with `format` (`text` or `json`) writing to `writer`.
///
/// Preserves `RUST_LOG` / [`tracing_subscriber::EnvFilter`] filtering in both modes and emits
/// single-line structured JSON objects (`timestamp`, `level`, `target`, `fields`, `span`) when
/// `format == LogFormat::Json`.
pub fn build_tracing_subscriber<W>(
    filter: tracing_subscriber::EnvFilter,
    format: LogFormat,
    writer: W,
) -> Box<dyn tracing::Subscriber + Send + Sync>
where
    W: for<'writer> tracing_subscriber::fmt::MakeWriter<'writer> + Send + Sync + 'static,
{
    match format {
        LogFormat::Text => Box::new(
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_target(false)
                .with_writer(writer)
                .finish(),
        ),
        LogFormat::Json => Box::new(
            tracing_subscriber::fmt()
                .json()
                .with_env_filter(filter)
                .with_current_span(true)
                .with_span_list(false)
                .with_writer(writer)
                .finish(),
        ),
    }
}

/// Initialize the process-global `tracing` subscriber respecting `RUST_LOG` and `--log-format`.
pub fn init_tracing_with_format(default_level: &str, format: LogFormat) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(default_level));
    match format {
        LogFormat::Text => {
            let _ = tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_target(false)
                .try_init();
        }
        LogFormat::Json => {
            let _ = tracing_subscriber::fmt()
                .json()
                .with_env_filter(filter)
                .with_current_span(true)
                .with_span_list(false)
                .try_init();
        }
    }
}
