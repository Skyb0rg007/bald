//! Independent linker-phase jobs with a direct single-worker path.

/// Join two independent jobs. `serial` bypasses deque/latch coordination when
/// the caller has one worker; neither job may rely on yielding to the other.
/// Both jobs still run when the first panics, as with Rayon.
/// Keep joins that overlap a separate pool on their established parallel path.
#[inline]
pub fn join<A, B, X, Y>(serial: bool, first: A, second: B) -> (X, Y)
where
    A: FnOnce() -> X + Send,
    B: FnOnce() -> Y + Send,
    X: Send,
    Y: Send,
{
    if !serial {
        return rayon::join(first, second);
    }
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(first)) {
        Ok(value) => (value, second()),
        Err(error) => {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(second));
            std::panic::resume_unwind(error)
        }
    }
}

/// Placement-dependent jobs may need either serial order while retaining result positions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Order {
    Concurrent,
    SecondThenFirst,
}
#[inline]
pub fn ordered<A, B, X, Y>(serial: bool, order: Order, first: A, second: B) -> (X, Y)
where
    A: FnOnce() -> X + Send,
    B: FnOnce() -> Y + Send,
    X: Send,
    Y: Send,
{
    match order {
        Order::Concurrent => join(serial, first, second),
        Order::SecondThenFirst => {
            let second = std::panic::catch_unwind(std::panic::AssertUnwindSafe(second));
            let first = std::panic::catch_unwind(std::panic::AssertUnwindSafe(first));
            match (first, second) {
                (Err(error), _) | (Ok(_), Err(error)) => std::panic::resume_unwind(error),
                (Ok(first), Ok(second)) => (first, second),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn serial_join_runs_the_second_job_and_preserves_the_first_panic() {
        use std::sync::atomic::{AtomicBool, Ordering};
        for second_panics in [false, true] {
            let ran = AtomicBool::new(false);
            let result = std::panic::catch_unwind(|| {
                super::join::<_, _, (), ()>(
                    true,
                    || panic!("first"),
                    || {
                        ran.store(true, Ordering::Relaxed);
                        if second_panics {
                            panic!("second");
                        }
                    },
                )
            });
            assert!(ran.load(Ordering::Relaxed));
            assert_eq!(result.unwrap_err().downcast_ref::<&str>(), Some(&"first"));
        }
    }
    #[test]
    fn ordered_jobs_keep_result_positions_and_original_error_priority() {
        use std::sync::Mutex;
        let events = Mutex::new(Vec::new());
        let result = super::ordered(
            false,
            super::Order::SecondThenFirst,
            || {
                events.lock().unwrap().push(1);
                Err::<(), _>("first")
            },
            || {
                events.lock().unwrap().push(2);
                Err::<(), _>("second")
            },
        );
        assert_eq!(*events.lock().unwrap(), vec![2, 1]);
        assert_eq!(result, (Err("first"), Err("second")));
        let panic = std::panic::catch_unwind(|| {
            super::ordered::<_, _, (), ()>(
                false,
                super::Order::SecondThenFirst,
                || panic!("first"),
                || panic!("second"),
            )
        });
        assert_eq!(panic.unwrap_err().downcast_ref::<&str>(), Some(&"first"));
    }
}
