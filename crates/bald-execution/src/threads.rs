//! CLI sidecar threads become scoped work on the current embedded executor.
//! Their stages run in order; parallel iterators still use the call's pool.

pub struct Threads<'scope, 'env: 'scope> {
    native: &'scope std::thread::Scope<'scope, 'env>,
}

pub fn scope<'env, F, T>(operation: F) -> T
where
    F: for<'scope> FnOnce(&Threads<'scope, 'env>) -> T,
{
    std::thread::scope(|native| operation(&Threads { native }))
}

impl<'scope, 'env> Threads<'scope, 'env> {
    pub fn spawn<F, T>(&self, operation: F) -> Join<'scope, T>
    where
        F: FnOnce() -> T + Send + 'scope,
        T: Send + 'scope,
    {
        let job = if crate::embedded() {
            Job::Inline(std::panic::catch_unwind(std::panic::AssertUnwindSafe(operation)))
        } else {
            Job::Native(self.native.spawn(operation))
        };
        Join { job: Some(job) }
    }
}

/// A spawned stage: a scoped thread, or the result of running it inline.
enum Job<'scope, T> {
    Native(std::thread::ScopedJoinHandle<'scope, T>),
    Inline(std::thread::Result<T>),
}

pub struct Join<'scope, T> {
    /// Taken by `join`; `Drop` sees what was never joined.
    job: Option<Job<'scope, T>>,
}

impl<T> Join<'_, T> {
    pub fn join(mut self) -> std::thread::Result<T> {
        match self.job.take().expect("unconsumed scoped job") {
            Job::Native(thread) => thread.join(),
            Job::Inline(result) => result,
        }
    }
}

impl<T> Drop for Join<'_, T> {
    fn drop(&mut self) {
        if let Some(Job::Inline(Err(panic))) = self.job.take()
            && !std::thread::panicking()
        {
            std::panic::resume_unwind(panic);
        }
    }
}
