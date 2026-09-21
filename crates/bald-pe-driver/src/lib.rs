//! PE/COFF linker-driver orchestration.
use anyhow::Result;
use bald_error::{ErrorKind, ResultExt as _};
use bald_input_load::InputContext;
use bald_pe_driver_relink::relink;
use bald_pe_driver_types::LinkRequest;
/// Windows PE backend (Phase 1): parse the COFF object inputs, link them into
/// a PE32+ executable. The entry symbol comes from `-e`/`--entry`; the GNU
/// driver's default `_start` is remapped to the usual PE CRT entry.
pub fn link<'link>(
    input_context: &InputContext<'link>,
    cache_commit: bald_input_cache_state::CacheCommit<'link>,
    request: LinkRequest<'_, '_>,
    timer: &mut bald_timing::Timer,
) -> bald_error::Result<()> {
    let side_outputs: Vec<_> = [
        &request.options.pdb,
        &request.options.out_implib,
        &request.options.output_def,
    ]
    .into_iter()
    .flatten()
    .cloned()
    .collect();
    bald_input_cache_state::mark_cache_stale(input_context.cache_recorder());
    let result = link_inner(input_context, request, timer).with_kind(ErrorKind::MalformedInput);
    if result.is_ok() {
        relink::record_outputs(input_context, cache_commit, &side_outputs);
    }
    timer.phase("pe-cleanup");
    result
}

fn link_inner<'link>(
    input_context: &InputContext<'link>,
    request: LinkRequest<'_, '_>,
    timer: &mut bald_timing::Timer,
) -> Result<()> {
    let (loaded, _compact_arena) = bald_pe_driver_load::load(input_context, &request, timer)?;
    let post_workers = request.worker_route.map(|route| {
        let bytes = loaded.objects.iter().fold(0u64, |total, object| {
            total.saturating_add(object.data.len() as u64)
        });
        route.finish_workers(bytes)
    });
    let finish = move || bald_pe_driver_finish::finish(input_context, request, loaded, timer);
    if let Some(workers) = post_workers.filter(|&workers| workers != rayon::current_num_threads()) {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(workers)
            .build()
            .map_err(|error| bald_error::categorize(ErrorKind::Environment, error))?;
        bald_pool::install_one_shot(pool, finish)
    } else {
        finish()
    }
}
