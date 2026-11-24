//! Retained snapshots may reuse a digest already computed for a build ID.
use std::path::Path;
pub fn retain_recorded(context: &bald_input_load::InputContext<'_>, output: &Path, cache: &Path) {
    let seal = bald_input_cache_state::published_seal(context.cache_read(), output);
    #[cfg(target_os = "linux")]
    if !bald_input_cache_io::output_digest::forked()
        && let Some(expected) = bald_input_cache_state::settled_output(context.cache_read())
        && let Some(digest) = bald_input_cache_state::output_digests(context.cache_read())
            .and_then(|d| d.retained(expected.identity().size))
        && let Some(pool) = context.retention_executor()
    {
        pool.install(|| {
            let expected = expected.with_digest(Some(digest));
            let kept = super::path_beside(cache);
            if !bald_retained_build_id::refresh(output, &kept, expected) {
                bald_retained_build_id::invalidate(&kept);
                super::keep(output, &kept, seal, &[], false);
                bald_retained_build_id::remember(output, &kept, expected);
            }
        });
        return;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = context;
    super::keep(output, &super::path_beside(cache), seal, &[], false);
}
