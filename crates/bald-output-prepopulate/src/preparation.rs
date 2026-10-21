//! Own synchronous or pending startup until input/archive preparation joins it.
use crate::Prepared;
use anyhow::{Result, anyhow};
use bald_output_io::OutputTransaction;
use bald_output_stage::staging::Staging;
use memmap2::MmapMut;
use std::path::Path;
use std::sync::{Mutex, OnceLock, mpsc};

type Started = Result<Option<Prepared>>;

pub struct LayoutPrepopulate {
    result: OnceLock<Started>,
    pending: Mutex<Option<mpsc::Receiver<Started>>>,
    consumed: bool,
}

impl LayoutPrepopulate {
    fn ready(prepared: Prepared) -> Self {
        Self {
            result: OnceLock::from(Ok(Some(prepared))),
            pending: Mutex::new(None),
            consumed: false,
        }
    }

    fn wait(&self) -> &Started {
        self.result.get_or_init(|| {
            self.pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
                .ok_or_else(|| anyhow!("output startup has no receiver"))?
                .recv()
                .map_err(|_| anyhow!("output startup task disconnected"))?
        })
    }

    fn take(&mut self) -> Started {
        self.wait();
        self.consumed = true;
        self.result.take().expect("startup result was initialized")
    }

    /// Join startup and preserve an unsupported preparation's ordinary fallback.
    /// The driver calls this before inspecting output-preparation eligibility.
    pub fn resolve(mut self) -> Result<Option<Self>> {
        self.take().map(|value| value.map(Self::ready))
    }

    pub fn start(
        staging: &Staging,
        path: &Path,
        span: (usize, usize),
        workers: usize,
        allow_tmpfs: bool,
    ) -> Result<Option<Self>> {
        Prepared::start(staging, path, span, workers, allow_tmpfs)
            .map(|value| value.map(Self::ready))
    }

    pub fn start_deferred(
        staging: &Staging,
        path: &Path,
        span: (usize, usize),
        workers: usize,
        allow_tmpfs: bool,
    ) -> Result<Option<Self>> {
        Prepared::start_deferred(staging, path, span, workers, allow_tmpfs)
            .map(|value| value.map(Self::ready))
    }

    pub fn start_sparse(
        staging: &Staging,
        path: &Path,
        len: usize,
        workers: usize,
    ) -> Result<Option<Self>> {
        Prepared::start_sparse(staging, path, len, workers).map(|value| value.map(Self::ready))
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    pub fn start_background(
        staging: &Staging,
        path: &Path,
        span: (usize, usize),
        workers: usize,
        allow_tmpfs: bool,
        deferred: bool,
    ) -> Result<Option<Self>> {
        // Staying on this pool preserves all preparation resource decisions.
        if rayon::current_thread_index().is_none()
            || rayon::current_num_threads() < 2
            || bald_execution::embedded()
        {
            return if deferred {
                Self::start_deferred
            } else {
                Self::start
            }(staging, path, span, workers, allow_tmpfs);
        }
        let (staging, path) = (staging.clone(), path.to_owned());
        Ok(Some(Self::spawn(move || {
            let start = if deferred {
                Prepared::start_deferred
            } else {
                Prepared::start
            };
            start(&staging, &path, span, workers, allow_tmpfs)
        })))
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn spawn(start: impl FnOnce() -> Started + Send + 'static) -> Self {
        let (sender, receiver) = mpsc::sync_channel(1);
        rayon::spawn_fifo(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(start))
                .unwrap_or_else(|_| Err(anyhow!("output startup task panicked")));
            let _ = sender.send(result);
        });
        Self {
            result: OnceLock::new(),
            pending: Mutex::new(Some(receiver)),
            consumed: false,
        }
    }

    fn prepared(&self) -> Option<&Prepared> {
        self.wait().as_ref().ok().and_then(Option::as_ref)
    }

    pub fn streaming_supported(&self) -> bool {
        self.prepared().is_some_and(Prepared::streaming_supported)
    }
    pub fn resume(&self) {
        if let Some(value) = self.prepared() {
            value.resume();
        }
    }
    pub fn settle_at(&self, bytes: usize) {
        if let Some(value) = self.prepared() {
            value.settle_at(bytes);
        }
    }
    pub fn hold_while_fast(&self, hold: (usize, usize)) {
        if let Some(value) = self.prepared() {
            value.hold_while_fast(hold);
        }
    }
    pub fn grow_to(&self, bytes: impl FnOnce() -> usize) {
        if let Some(value) = self.prepared() {
            value.grow_to(bytes);
        }
    }
    pub fn finish(
        mut self,
        transaction: &OutputTransaction,
    ) -> Result<Option<(std::fs::File, MmapMut, bool)>> {
        match self.take()? {
            Some(prepared) => prepared.finish(transaction),
            None => Ok(None),
        }
    }
}

impl Drop for LayoutPrepopulate {
    fn drop(&mut self) {
        // No startup task may rename a file after its link has been abandoned.
        // The completed Prepared retains the original stop/join/restore drop.
        if !self.consumed {
            self.wait();
        }
    }
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
mod tests;
