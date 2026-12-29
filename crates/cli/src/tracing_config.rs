use std::io::{self, IsTerminal as _, Write};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, Weak, mpsc};
use tokio::sync::oneshot;

use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::format::{FormatEvent, FormatFields, Writer};
use tracing_subscriber::fmt::time::FormatTime as _;
use tracing_subscriber::fmt::{FmtContext, time};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::reload;

#[cfg_attr(feature = "otel", path = "tracing_config/otel.rs")]
#[cfg_attr(not(feature = "otel"), path = "tracing_config/noop.rs")]
mod telemetry;

// fmt formats a complete event before calling write_all. Bound both the
// number of waiting events and their size, and never report a write error
// back to fmt (its fallback would print synchronously on the caller).
const LOG_QUEUE: usize = 256;
const MAX_EVENT: usize = 64 * 1024;

enum Log {
    Event(Box<[u8]>),
    Flush(mpsc::Sender<()>),
}
type LogQueue = mpsc::SyncSender<Log>;
static FILE: OnceLock<Weak<LogQueue>> = OnceLock::new();

pub(crate) fn drain_file(done: mpsc::Sender<()>) {
    if let Some(queue) = FILE.get().and_then(Weak::upgrade) {
        let _ = queue.try_send(Log::Flush(done));
    }
}

struct LogWriter {
    queue: Weak<LogQueue>,
    dropped: Arc<AtomicUsize>,
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogWriter {
    type Writer = &'a Self;

    fn make_writer(&'a self) -> Self::Writer {
        self
    }
}

impl Write for &LogWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if let Some(queue) = self.queue.upgrade()
            && (bytes.len() > MAX_EVENT || queue.try_send(Log::Event(bytes.into())).is_err())
        {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct LogSink {
    queue: Arc<LogQueue>,
    dropped: Arc<AtomicUsize>,
    done: oneshot::Receiver<()>,
}

impl LogSink {
    // Each destination owns its thread, including the potentially blocking
    // open of a named pipe. Runtime shutdown never joins these threads.
    fn new<W: Write>(open: impl FnOnce() -> Option<W> + Send + 'static) -> Self {
        let (queue, events) = mpsc::sync_channel(LOG_QUEUE);
        let (finished, done) = oneshot::channel();
        let dropped = Arc::new(AtomicUsize::new(0));
        let sink = Self {
            queue: Arc::new(queue),
            dropped: dropped.clone(),
            done,
        };
        std::thread::spawn(move || {
            let Some(mut output) = open() else { return };
            for event in events {
                let _ = match event {
                    Log::Event(bytes) => output.write_all(&bytes),
                    Log::Flush(_done) => output.flush(),
                };
            }
            let count = dropped.load(Ordering::Relaxed);
            if count != 0 {
                let _ = writeln!(output, "warning: dropped {count} tracing events");
            }
            let _ = output.flush();
            let _ = finished.send(());
        });
        sink
    }

    // The global subscriber must not keep the sender alive at shutdown.
    fn writer(&self) -> LogWriter {
        LogWriter {
            queue: Arc::downgrade(&self.queue),
            dropped: self.dropped.clone(),
        }
    }

    async fn shutdown(self) {
        drop(self.queue);
        let _ = self.done.await;
    }
}

pub struct TracerGuard {
    stderr: LogSink,
    file: Option<LogSink>,
    traces: telemetry::TracerGuard,
    #[cfg(feature = "otel")]
    metrics: opentelemetry_sdk::metrics::SdkMeterProvider,
}

impl TracerGuard {
    pub async fn shutdown(self) {
        let exports = async {
            #[cfg(not(feature = "otel"))]
            self.traces.shutdown();
            #[cfg(feature = "otel")]
            {
                let (finished, done) = oneshot::channel();
                std::thread::spawn(move || {
                    self.traces.shutdown();
                    if let Err(error) = self.metrics.shutdown() {
                        crate::stdio::note(format!("warning: failed to flush metrics: {error}"));
                    }
                    let _ = finished.send(());
                });
                let _ = done.await;
            }
        };
        let file = async {
            if let Some(file) = self.file {
                file.shutdown().await;
            }
        };
        tokio::join!(self.stderr.shutdown(), file, exports);
    }
}

#[cfg(feature = "otel")]
fn build_meter_provider(
    registry: Option<&prometheus::Registry>,
) -> opentelemetry_sdk::metrics::SdkMeterProvider {
    let mut builder =
        opentelemetry_sdk::metrics::SdkMeterProvider::builder().with_resource(otlp_resource());
    if let Some(registry) = registry {
        let reader = opentelemetry_prometheus::exporter()
            .with_registry(registry.clone())
            .build()
            .expect("register the sole OpenTelemetry collector");
        builder = builder.with_reader(reader);
    }
    #[cfg(feature = "otel")]
    if telemetry::otlp_signal_enabled("METRICS") {
        match opentelemetry_otlp::MetricExporter::builder()
            .with_http()
            .build()
        {
            Ok(exporter) => builder = builder.with_periodic_exporter(exporter),
            Err(_) => crate::stdio::note(
                "warning: failed to build OTLP metric exporter; check OTEL configuration".into(),
            ),
        }
    }
    builder.build()
}

#[cfg(feature = "otel")]
fn otlp_resource() -> opentelemetry_sdk::Resource {
    let resource = opentelemetry_sdk::Resource::builder().build();
    // Keep the CLI's fallback name without overriding the standard resource
    // detectors' OTEL_SERVICE_NAME / OTEL_RESOURCE_ATTRIBUTES precedence.
    if resource.get(&opentelemetry::Key::new("service.name"))
        == Some(opentelemetry::Value::from("unknown_service"))
    {
        opentelemetry_sdk::Resource::builder()
            .with_service_name("hellas-node")
            .build()
    } else {
        resource
    }
}

use telemetry::install_with_otel;

type FilterHandle = reload::Handle<EnvFilter, tracing_subscriber::Registry>;

static LOG_FILTER: OnceLock<FilterHandle> = OnceLock::new();

fn base_env_filter() -> EnvFilter {
    with_default_directives(
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn")),
    )
}

fn with_default_directives(filter: EnvFilter) -> EnvFilter {
    filter
        .add_directive("hellas_request=info".parse().unwrap())
        .add_directive("noq::connection=error".parse().unwrap())
        .add_directive("noq_proto::connection=error".parse().unwrap())
        .add_directive("netlink_packet_route=error".parse().unwrap())
        .add_directive("iroh::net_report=error".parse().unwrap())
        .add_directive("iroh::address_lookup=error".parse().unwrap())
        .add_directive("iroh::socket::transports::relay=error".parse().unwrap())
}

/// Local logs contain event fields; request span attributes belong to traces.
/// The built-in compact formatter also appends ancestor span fields.
struct EventOnly;

impl<S, N> FormatEvent<S, N> for EventOnly
where
    S: tracing::Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &tracing::Event<'_>,
    ) -> std::fmt::Result {
        time::SystemTime.format_time(&mut writer)?;
        let metadata = event.metadata();
        write!(writer, " {} {}: ", metadata.level(), metadata.target())?;
        ctx.field_format().format_fields(writer.by_ref(), event)?;
        writeln!(writer)
    }
}

/// Initialise the tracing subscriber.
///
/// With `otel`, a nonempty `OTEL_EXPORTER_OTLP_ENDPOINT` enables HTTP/protobuf
/// traces and metrics; signal-specific `OTEL_EXPORTER_OTLP_{TRACES,METRICS}_ENDPOINT`
/// enables only that signal and overrides the base URL. The SDK appends `/v1/traces`
/// or `/v1/metrics` to the base URL and uses signal-specific URLs verbatim.
/// `OTEL_{TRACES,METRICS}_EXPORTER=otlp` also enables that signal with the SDK's
/// default endpoint, while `none` disables it. `OTEL_SDK_DISABLED=true` disables
/// both OTLP signals.
/// No endpoint or explicit exporter means no network telemetry by default.
/// Local scraping, when requested with `--metrics-port`, uses the same meter
/// provider independently of these OTLP switches. Both require the `otel` build.
///
/// The SDK handles common and signal-specific OTLP headers/timeouts,
/// `OTEL_SERVICE_NAME`, `OTEL_RESOURCE_ATTRIBUTES`, `OTEL_TRACES_SAMPLER` and
/// `OTEL_TRACES_SAMPLER_ARG`, and `OTEL_METRIC_EXPORT_INTERVAL`. Log events stay
/// in the local fmt/file sinks; only span metadata is exported as traces.
pub fn init_tracing(
    log_file: Option<&Path>,
    #[cfg(feature = "otel")] metrics: Option<&prometheus::Registry>,
) -> TracerGuard {
    #[cfg(feature = "otel")]
    let meter_provider = build_meter_provider(metrics);
    #[cfg(feature = "otel")]
    opentelemetry::global::set_meter_provider(meter_provider.clone());
    let (filter_layer, filter_handle) = reload::Layer::new(base_env_filter());
    let _ = LOG_FILTER.set(filter_handle);

    let stderr = LogSink::new(|| Some(io::stderr()));
    let fmt_layer = tracing_subscriber::fmt::layer()
        .event_format(EventOnly)
        .with_ansi(io::stderr().is_terminal())
        .with_writer(stderr.writer());
    let file = log_file.map(|path| {
        let path = path.to_owned();
        LogSink::new(move || {
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .inspect_err(|err| {
                    crate::stdio::note(format!(
                        "warning: --log-file {} could not be opened: {err}",
                        path.display()
                    ))
                })
                .ok()
        })
    });
    let file_layer = file.as_ref().map(|sink| {
        let _ = FILE.set(Arc::downgrade(&sink.queue));
        tracing_subscriber::fmt::layer()
            .event_format(EventOnly)
            .with_writer(sink.writer())
            .with_ansi(false)
    });

    let registry = tracing_subscriber::registry()
        .with(filter_layer)
        .with(fmt_layer)
        .with(file_layer);

    TracerGuard {
        stderr,
        file,
        traces: install_with_otel(registry),
        #[cfg(feature = "otel")]
        metrics: meter_provider,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn journal_keeps_event_fields_and_transport_errors_without_span_or_warning_noise() {
        let output = tempfile::NamedTempFile::new().unwrap();
        let subscriber = tracing_subscriber::registry()
            .with(with_default_directives(EnvFilter::new("warn")))
            .with(
                tracing_subscriber::fmt::layer()
                    .event_format(EventOnly)
                    .with_ansi(false)
                    .with_writer(output.reopen().unwrap()),
            );
        tracing::subscriber::with_default(subscriber, || {
            let _request = tracing::info_span!(
                target: "hellas_request", "http.server",
                otel.kind = "server", http.route = "/v1/chat/completions",
            )
            .entered();
            let _payment = tracing::info_span!(
                target: "hellas_request", "paid.gateway",
                hellas.provider.id = "provider-span-only",
            )
            .entered();
            tracing::info!(target: "hellas_request", credited_cumulative = 17, "paid completion");
            tracing::warn!(target: "iroh::net_report::report", "routine address warning");
            tracing::warn!(target: "iroh::address_lookup::pkarr", "routine discovery warning");
            tracing::error!(target: "iroh::net_report::report", "report failed");
            tracing::error!(target: "iroh::address_lookup::pkarr", "lookup failed");
        });
        let output = std::fs::read_to_string(output.path()).unwrap();
        assert_eq!(output.lines().count(), 3, "{output}");
        assert!(output.contains("paid completion credited_cumulative=17"));
        assert!(output.contains("ERROR iroh::net_report::report: report failed"));
        assert!(output.contains("ERROR iroh::address_lookup::pkarr: lookup failed"));
        for absent in [
            "otel.kind",
            "http.route",
            "paid.gateway",
            "provider-span-only",
            "routine",
        ] {
            assert!(!output.contains(absent), "{output}");
        }
    }
}
