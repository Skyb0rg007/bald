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
        if crate::embedded() {
            Join {
                native: None,
                inline: Some(std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                    operation,
                ))),
            }
        } else {
            Join {
                native: Some(self.native.spawn(operation)),
                inline: None,
            }
        }
    }
}

pub struct Join<'scope, T> {
    native: Option<std::thread::ScopedJoinHandle<'scope, T>>,
    inline: Option<std::thread::Result<T>>,
}

impl<T> Join<'_, T> {
    pub fn join(mut self) -> std::thread::Result<T> {
        match self.native.take() {
            Some(thread) => thread.join(),
            None => self.inline.take().expect("unconsumed scoped job"),
        }
    }
}

impl<T> Drop for Join<'_, T> {
    fn drop(&mut self) {
        if let Some(Err(panic)) = self.inline.take()
            && !std::thread::panicking()
        {
            std::panic::resume_unwind(panic);
        }
    }
}
