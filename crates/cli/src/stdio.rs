//! CLI output. Only required results wait for a writer. Diagnostics may be lost.
use anyhow::{Context as _, Result};
use std::{io::Write as _, sync::LazyLock};
use tokio::sync::{mpsc, oneshot};

pub(crate) type Sink = Box<dyn FnOnce() -> Result<()> + Send>;
type Queue = mpsc::Sender<Box<dyn FnOnce() + Send>>;
/// How long an exit waits for its last output. A blocked sink must not hold
/// the process open.
pub(crate) const EXIT_BUDGET: std::time::Duration = std::time::Duration::from_secs(1);
static OUTPUT: LazyLock<Queue> = LazyLock::new(writer);
static DIAGNOSTICS: LazyLock<Queue> = LazyLock::new(writer);

// A pipe may never drain. The runtime must not join the thread blocked on it.
fn writer() -> Queue {
    let (send, mut jobs) = mpsc::channel::<Box<dyn FnOnce() + Send>>(16);
    let _ = std::thread::Builder::new().spawn(move || {
        while let Some(job) = jobs.blocking_recv() {
            job();
        }
    });
    send
}

/// Both queue admission and the write acknowledgement can be cancelled.
/// Skip queued work whose caller has already given up.
pub(crate) async fn show(sink: Sink) -> Result<()> {
    let (done, shown) = oneshot::channel();
    OUTPUT
        .send(Box::new(move || {
            if !done.is_closed() {
                let _ = done.send(sink());
            }
        }))
        .await
        .map_err(|_| anyhow::anyhow!("the output writer failed"))?;
    shown.await.context("the output writer failed")?
}

pub(crate) fn line(text: String) -> Sink {
    Box::new(move || {
        let mut output = std::io::stdout().lock();
        writeln!(output, "{text}")?;
        Ok(output.flush()?)
    })
}

pub(crate) fn note(text: String) {
    let _ = DIAGNOSTICS.try_send(Box::new(move || {
        let _ = writeln!(std::io::stderr(), "{text}");
    }));
}

/// The caller bounds this final drain, including time waiting for queue space.
pub(crate) async fn flush(error: Option<String>) {
    let (done, written) = oneshot::channel();
    let _ = DIAGNOSTICS
        .send(Box::new(move || {
            if let Some(error) = error {
                let _ = writeln!(std::io::stderr(), "error: {error}");
            }
            let _ = done.send(());
        }))
        .await;
    let _ = written.await;
}

/// The panic hook has no runtime, and another thread can hold the stderr lock.
pub(crate) fn fatal(text: String, trace: Option<std::backtrace::Backtrace>) {
    // Disconnection signals that both workers have released their senders.
    let (done, written) = std::sync::mpsc::channel();
    crate::tracing_config::drain_file(done.clone());
    let _ = DIAGNOSTICS.try_send(Box::new(move || {
        let _ = writeln!(std::io::stderr(), "{text}");
        if let Some(trace) = trace {
            let _ = writeln!(std::io::stderr(), "stack backtrace:\n{trace}");
        }
        drop(done);
    }));
    let _ = written.recv_timeout(EXIT_BUDGET);
}
