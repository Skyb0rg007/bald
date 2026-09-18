//! Bounded speculative work whose results are consumed in selection order.
use hashbrown::HashMap;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
    mpsc,
};

pub struct Pending<T> {
    entries: HashMap<usize, mpsc::Receiver<T>>,
    active: Arc<AtomicUsize>,
    limit: usize,
}

struct Running(Arc<AtomicUsize>);
impl Drop for Running {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

impl<T> Pending<T> {
    pub fn new(limit: usize) -> Self {
        Self {
            entries: HashMap::new(),
            active: Arc::new(AtomicUsize::new(0)),
            limit,
        }
    }
    pub fn contains_key(&self, index: &usize) -> bool {
        self.entries.contains_key(index)
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn available(&self) -> usize {
        self.limit
            .saturating_sub(self.active.load(Ordering::Relaxed))
    }
    pub fn insert<'scope>(
        &mut self,
        scope: &rayon::ScopeFifo<'scope>,
        index: usize,
        job: impl FnOnce() -> T + Send + 'scope,
    ) -> bool
    where
        T: Send + 'scope,
    {
        if self.available() == 0 || self.entries.contains_key(&index) {
            return false;
        }
        // Only the coordinator inserts jobs. Concurrent completion can only
        // increase available capacity, so the relaxed counter is conservative.
        self.active.fetch_add(1, Ordering::Relaxed);
        let running = Running(self.active.clone());
        let (sender, receiver) = mpsc::sync_channel(1);
        self.entries.insert(index, receiver);
        scope.spawn_fifo(move |_| {
            let _running = running;
            // A single result fits without waiting, even if never selected.
            // On panic this sole sender drops, releasing a waiting consumer.
            let _ = sender.send(job());
        });
        true
    }
    pub fn remove(&mut self, index: &usize) -> Option<T> {
        self.entries.remove(index).map(|receiver| {
            if self.limit <= 4 {
                // A two-worker process uses its caller as one pool worker.
                // Help queued parses while waiting instead of idling half the
                // pool. Outside a worker, or once only running jobs remain,
                // the channel can wait without spinning.
                loop {
                    match receiver.try_recv() {
                        Ok(value) => return value,
                        Err(mpsc::TryRecvError::Disconnected) => {
                            panic!("archive parse worker stopped")
                        }
                        Err(mpsc::TryRecvError::Empty) => {}
                    }
                    if rayon::yield_now() != Some(rayon::Yield::Executed) {
                        break;
                    }
                }
            }
            receiver.recv().expect("archive parse worker stopped")
        })
    }
}

pub fn scoped<'scope, R>(
    pool: Option<&rayon::ThreadPool>,
    operation: impl FnOnce(Option<&rayon::ScopeFifo<'scope>>) -> R,
) -> R {
    match pool {
        Some(pool) => pool.in_place_scope_fifo(|scope| operation(Some(scope))),
        None => operation(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn queue_bounds_live_work_and_keeps_selected_results_and_errors() {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(2)
            .build()
            .unwrap();
        let gate = Arc::new(std::sync::Barrier::new(3));
        let mut pending = Pending::new(2);
        scoped(Some(&pool), |scope| {
            let scope = scope.unwrap();
            let first_gate = gate.clone();
            assert!(pending.insert(scope, 10, move || {
                first_gate.wait();
                Ok(10)
            }));
            let second_gate = gate.clone();
            assert!(pending.insert(scope, 20, move || {
                second_gate.wait();
                Err("second")
            }));
            assert!(!pending.insert(scope, 30, || Ok(30)));
            assert!(!pending.insert(scope, 10, || Ok(999)));
            assert_eq!(pending.len(), 2);
            gate.wait();
            assert_eq!(pending.remove(&20), Some(Err("second")));
            assert_eq!(pending.remove(&10), Some(Ok(10)));
            assert_eq!(pending.remove(&10), None);
        });
        assert_eq!(pending.available(), 2);
        // A completed speculative error can be discarded without reporting it.
        scoped(Some(&pool), |scope| {
            assert!(pending.insert(scope.unwrap(), 40, || Err("unselected")));
        });
        assert_eq!(pending.available(), 2);
        drop(pending);
        assert_eq!(
            scoped(None, |scope| {
                assert!(scope.is_none());
                42
            }),
            42
        );
    }

    #[test]
    fn waiting_caller_executes_jobs_without_another_worker() {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(1)
            .build()
            .unwrap();
        pool.install(|| {
            let mut pending = Pending::new(2);
            scoped(Some(&pool), |scope| {
                assert!(pending.insert(scope.unwrap(), 0, || 10));
                assert!(pending.insert(scope.unwrap(), 1, || 20));
                assert_eq!(pending.remove(&1), Some(20));
                assert_eq!(pending.remove(&0), Some(10));
            });
            assert_eq!(pending.available(), 2);
        });
    }

    #[test]
    fn panicking_job_disconnects_consumer_and_scope_joins() {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(2)
            .build()
            .unwrap();
        let mut pending = Pending::<()>::new(2);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            scoped(Some(&pool), |scope| {
                assert!(pending.insert(scope.unwrap(), 0, || panic!("worker failure")));
                pending.remove(&0);
            });
        }));
        assert!(result.is_err());
        assert_eq!(pending.available(), 2);
    }
}
