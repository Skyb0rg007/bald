/// Retain output storage alongside state recording on the existing Darwin
/// executor. A missing executor remains
/// sequential. Both operations finish before returning.
pub fn with_retention<R: Send>(
    pool: Option<&rayon::ThreadPool>,
    retain: impl FnOnce() + Send,
    record: impl FnOnce() -> R + Send,
) -> R {
    let _ = pool;
    #[cfg(target_os = "macos")]
    if let Some(pool) = pool {
        return pool.install(|| rayon::join(retain, record).1);
    }
    retain();
    record()
}
