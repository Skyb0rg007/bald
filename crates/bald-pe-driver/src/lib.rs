use anyhow::Result;
use bald_error::ResultExt as _;
use bald_error_core::ErrorKind;
use bald_input_load::InputContext;
use bald_pe_driver_types::LinkRequest;
/// Link `request`'s COFF inputs into a PE image. On success the side outputs
/// (PDB, import library, .def) are recorded for later fast relinks.
pub fn link<'link>(
    input_context: &InputContext<'link>,
    cache_commit: bald_input_cache_state::CacheCommit<'link>,
    request: LinkRequest<'_, '_>,
    timer: &mut bald_timing::Timer,
) -> bald_error_core::Result<()> {
    let side_outputs =
        if input_context.cache_read().is_enabled() { request.cache_side_outputs() } else { request.side_outputs() };
    let maps: Vec<_> = request.map_files().into_iter().map(std::path::Path::to_path_buf).collect();
    let output = request.output;
    bald_input_cache_state::mark_cache_stale(input_context.cache_recorder());
    let result = link_inner(input_context, cache_commit, request, timer).with_kind(ErrorKind::MalformedInput);
    // `/lldemit` writes no image for a later link to relink.
    if result.as_ref().is_ok_and(|&linked| linked) {
        bald_pe_relink_artifact::record(input_context, cache_commit, &side_outputs, &maps, output)
            .with_kind(ErrorKind::InternalInvariant)?;
    }
    timer.phase("pe-cleanup");
    result.map(|_| ())
}

fn link_inner<'link>(
    input_context: &InputContext<'link>,
    cache_commit: bald_input_cache_state::CacheCommit<'link>,
    request: LinkRequest<'_, '_>,
    timer: &mut bald_timing::Timer,
) -> Result<bool> {
    if bald_pe_driver_entry::import_only::run(input_context, &request)? {
        return Ok(false);
    }
    let (mut loaded, _compact_arena) = bald_pe_driver_load::load(input_context, &request, timer)?;
    // `/lldemit:llvm` or `/lldemit:asm`: what LTO emitted is the output.
    if let Some(files) = loaded.lto_emitted.take() {
        for (path, bytes) in files {
            bald_output_io::write_artifact(&path, &bytes, request.output_transaction)?;
        }
        return Ok(false);
    }
    if request.retry_archive_selection {
        // The inputs this load read with the identity the cache recorded:
        // their objects are the ones the state describes.
        let cache = input_context.cache_read();
        let known = (cache.loaded())
            .and_then(|loaded| bald_input_cache_notes::retained::RetainedNotes::decode(loaded.notes, loaded.notes_off));
        let unchanged: std::collections::HashSet<String> = known.map_or_else(Default::default, |known| {
            (cache.recorded_inputs().into_iter())
                .filter(|note| !note.racy && known.content_hash(&note.path, note.size, note.time).is_some())
                .map(|note| note.path)
                .collect()
        });
        let unchanged = |path: &std::path::Path| path.to_str().is_some_and(|path| unchanged.contains(path));
        let selected = bald_pe_incr_selection::Selected::capture(
            &loaded.objects,
            &loaded.paths,
            &loaded.datas,
            &loaded.imports,
            &unchanged,
        );
        if let Some(result) =
            bald_pe_driver_relink::relink::try_selected(input_context, cache_commit, &request, timer, selected)
        {
            result?;
            return Ok(false);
        }
    }
    let post_workers = request.worker_route.map(|route| {
        let bytes = loaded.objects.iter().fold(0u64, |total, object| total.saturating_add(object.data.len() as u64));
        route.finish_workers(bytes)
    });
    let finish = move || bald_pe_driver_finish::finish(input_context, request, loaded, timer);
    if let Some(workers) = post_workers.filter(|&workers| workers != rayon::current_num_threads()) {
        let pool = bald_execution::build(rayon::ThreadPoolBuilder::new().num_threads(workers))
            .map_err(|error| bald_error::categorize(ErrorKind::Environment, error))?;
        bald_pool::install_one_shot(pool, input_context.storage().is_one_shot(), finish)
    } else {
        finish()
    }
    .map(|()| true)
}
