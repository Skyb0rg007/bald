//! Keep measured cold routing ahead of compact recovery for broad edits.
use super::{Snapshot, broad_edit, inputs, loaded_work, read_history};
use bald_args_types::Args;
use bald_cache_path_policy::{CachePaths, opened::Inputs as OpenedInputs};
use bald_input_cache_state::CacheSession;
use bald_input_format::InputFormat;
use bald_input_storage::LinkStorage;
use bald_relink_cost::{Cost, History};
use std::path::PathBuf;

pub struct ColdContinuation<'a> {
    pub(super) path: PathBuf,
    pub(super) history: History,
    pub(super) started: Snapshot,
    pub(super) inspection: Cost,
    pub(super) work: u64,
    pub(super) records: Vec<inputs::Record>,
    pub(super) opened: OpenedInputs<'a>,
}

/// Nulls and localized edits select compact proofs without policy I/O. Only
/// broad compact candidates check whether the primary policy still pays for
/// cold execution. Retain the census so execution does not inspect it twice.
#[inline]
pub fn select<'a>(
    storage: &'a LinkStorage,
    primary: &mut Option<CacheSession<'a>>,
    args: &Args<'_>,
    format: InputFormat,
    paths: Option<&CachePaths>,
) -> Option<Box<ColdContinuation<'a>>> {
    let mut continuation = None;
    bald_relink_null::prefer(storage, primary, args, format, paths, |main| {
        continuation = inspect(main, &args.common.output, paths, storage).map(Box::new);
        continuation.is_none()
    });
    continuation
}

fn inspect<'a>(
    main: &CacheSession<'_>,
    output: &std::path::Path,
    paths: Option<&CachePaths>,
    storage: &'a LinkStorage,
) -> Option<ColdContinuation<'a>> {
    let started = Snapshot::now();
    let loaded = main.loaded()?;
    let work = loaded_work(loaded)?;
    let path = bald_input_cache_io::side_file(main.cache_path(), ".relink-policy");
    let scope = History {
        executable: bald_input_cache_format::exe_identity(),
        arguments: main.arguments().args_hash(),
        ..History::default()
    };
    let mut history = read_history(&path, &scope)?;
    if !history.skipped || !history.skip_pays(work, history.probe_cost(work), 0) {
        return None;
    }
    let previous = inputs::read(&path, history.cold_inputs, loaded.index.len(), output)?;
    let (unchanged, work, records, opened) = broad_edit(loaded, Some(&previous), paths, storage)?;
    let inspection = started.elapsed();
    history.record_probe(work, inspection);
    if !history.skip_pays(work, inspection, unchanged) {
        return None;
    }
    Some(ColdContinuation {
        path,
        history,
        started,
        inspection,
        work,
        records,
        opened,
    })
}
