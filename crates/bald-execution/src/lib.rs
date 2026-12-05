//! Worker limits and scoped host policy for library links.

use std::cell::RefCell;
use std::io;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);
static PROCESS_MAXIMUM: AtomicUsize = AtomicUsize::new(0);
static EXPLICIT_WORKERS: AtomicUsize = AtomicUsize::new(0);

pub mod threads;

thread_local! {
    static CURRENT: RefCell<Option<Arc<State>>> = const { RefCell::new(None) };
}

struct State {
    generation: u64,
    maximum: Option<NonZeroUsize>,
    mask: u32,
    workers: Mutex<usize>,
    stopped: Condvar,
}

/// Restores the caller's policy, then waits for all of this link's workers.
/// Declare before link resources so pools are dropped before this guard.
pub struct Scope {
    state: Arc<State>,
    previous: Option<Arc<State>>,
    not_send: std::marker::PhantomData<std::rc::Rc<()>>,
}

impl Scope {
    pub fn enter(maximum: Option<NonZeroUsize>) -> io::Result<Self> {
        let generation = NEXT_GENERATION.fetch_add(1, Ordering::Relaxed);
        assert_ne!(generation, 0, "execution generation exhausted");
        let state = Arc::new(State {
            generation,
            maximum,
            mask: creation_mask()?,
            workers: Mutex::new(0),
            stopped: Condvar::new(),
        });
        let previous = CURRENT.with(|slot| slot.replace(Some(state.clone())));
        Ok(Self { state, previous, not_send: std::marker::PhantomData })
    }
}

impl Drop for Scope {
    fn drop(&mut self) {
        CURRENT.with(|slot| slot.replace(self.previous.take()));
        let mut workers = self.state.workers.lock().unwrap_or_else(|p| p.into_inner());
        while *workers != 0 {
            workers = self.state.stopped.wait(workers).unwrap_or_else(|p| p.into_inner());
        }
    }
}

/// Invocation identity propagated to workers; None outside an embedded call.
pub fn generation() -> Option<u64> {
    CURRENT.with(|slot| slot.borrow().as_ref().map(|state| state.generation))
}

pub fn embedded() -> bool {
    CURRENT.with(|slot| slot.borrow().is_some())
}

/// Set the ceiling for a one-shot library child before starting any workers.
pub fn set_process_maximum(maximum: NonZeroUsize) {
    PROCESS_MAXIMUM.store(maximum.get(), Ordering::Relaxed);
}

/// Record the worker count a user asked for (`--threads=N`, `BALD_THREADS`).
/// Helper threads that run beside the workers then fit within that request.
pub fn set_explicit_workers(workers: Option<usize>) {
    EXPLICIT_WORKERS.store(workers.unwrap_or(0), Ordering::Relaxed);
}

/// How many of `requested` background helpers to start. An explicit worker
/// count bounds the whole link's CPU use, so helpers get a quarter of it, and
/// none below four workers. At `--threads=4` more helpers only contended for
/// the same page-cache lock: 16 output-preparation helpers used 7.7-11.2 CPUs
/// and linked rustc, Clang and Firefox no faster than one did.
pub fn helpers(requested: usize) -> usize {
    match EXPLICIT_WORKERS.load(Ordering::Relaxed) {
        0 => requested,
        workers => requested.min(workers / 4),
    }
}

fn process_maximum() -> Option<NonZeroUsize> {
    NonZeroUsize::new(PROCESS_MAXIMUM.load(Ordering::Relaxed))
}

pub fn maximum() -> Option<NonZeroUsize> {
    CURRENT.with(|slot| slot.borrow().as_ref().map_or_else(process_maximum, |state| state.maximum))
}

pub fn limit(workers: usize) -> usize {
    maximum().map_or(workers, |max| if workers == 0 { max.get() } else { workers.min(max.get()) })
}

pub fn mask() -> Option<u32> {
    CURRENT.with(|slot| slot.borrow().as_ref().map(|state| state.mask))
}

/// Propagate the scope to dedicated workers; never register the host thread
/// in Rayon. A ticket also makes pool teardown observable at call completion.
pub fn builder(builder: rayon::ThreadPoolBuilder) -> rayon::ThreadPoolBuilder {
    capped_builder(builder, maximum())
}

fn capped_builder(builder: rayon::ThreadPoolBuilder, maximum: Option<NonZeroUsize>) -> rayon::ThreadPoolBuilder {
    if let Some(maximum) = maximum {
        let workers = builder.get_num_threads();
        return builder.num_threads(workers.min(maximum.get()));
    }
    builder
}

/// Even early input probes run inside a private pool, so incidental parallel
/// iterators cannot initialize or borrow the host's global Rayon pool.
pub fn install<F, R>(operation: F) -> Result<R, rayon::ThreadPoolBuildError>
where
    F: FnOnce() -> R + Send,
    R: Send,
{
    if !embedded() {
        return Ok(operation());
    }
    let pool = build(rayon::ThreadPoolBuilder::new().num_threads(1))?;
    Ok(pool.install(operation))
}

pub fn build(builder: rayon::ThreadPoolBuilder) -> Result<rayon::ThreadPool, rayon::ThreadPoolBuildError> {
    let state = CURRENT.with(|slot| slot.borrow().clone());
    let Some(state) = state else {
        return capped_builder(builder, process_maximum()).build();
    };
    let count = limit(builder.get_num_threads());
    builder
        .num_threads(count)
        .spawn_handler(move |thread| {
            let ticket = Ticket::new(state.clone());
            let mut host = std::thread::Builder::new();
            if let Some(name) = thread.name() {
                host = host.name(name.to_owned());
            }
            if let Some(stack) = thread.stack_size() {
                host = host.stack_size(stack);
            }
            host.spawn(move || {
                CURRENT.with(|slot| slot.replace(Some(ticket.0.clone())));
                thread.run();
                CURRENT.with(|slot| slot.replace(None));
                drop(ticket);
            })
            .map(|_| ())
        })
        .build()
}

struct Ticket(Arc<State>);
impl Ticket {
    fn new(state: Arc<State>) -> Self {
        *state.workers.lock().unwrap_or_else(|p| p.into_inner()) += 1;
        Self(state)
    }
}
impl Drop for Ticket {
    fn drop(&mut self) {
        let mut workers = self.0.workers.lock().unwrap_or_else(|p| p.into_inner());
        *workers -= 1;
        self.0.stopped.notify_all();
    }
}

// Let the kernel apply umask to a private probe. Unlike umask(2), this does
// not temporarily change permissions used by unrelated host threads.
fn creation_mask() -> io::Result<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let directory = tempfile::tempdir()?;
        let file =
            std::fs::OpenOptions::new().write(true).create_new(true).mode(0o777).open(directory.path().join("mode"))?;
        Ok(!file.metadata()?.permissions().mode() & 0o777)
    }
    #[cfg(not(unix))]
    {
        Ok(0)
    }
}

#[cfg(test)]
mod helper_tests {
    #[test]
    fn explicit_workers_bound_helpers() {
        super::set_explicit_workers(None);
        assert_eq!(super::helpers(16), 16);
        super::set_explicit_workers(Some(4));
        assert_eq!(super::helpers(16), 1);
        super::set_explicit_workers(Some(3));
        assert_eq!(super::helpers(16), 0);
        super::set_explicit_workers(Some(96));
        assert_eq!(super::helpers(16), 16);
        super::set_explicit_workers(None);
    }
}
