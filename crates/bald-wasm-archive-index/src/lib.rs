#![forbid(unsafe_code)]
use anyhow::Result;
use bald_wasm_archive::archive::Lazy;
use bald_wasm_inputs::inputs::{ArchivePool, PARSE_MIN_BYTES};
use bald_wasm_names::names::Names;
pub struct Providers<'a> {
    pub names: Names<'a>,
    pub ids: Vec<usize>,
    pub lengths: Vec<usize>,
    pub count: usize,
}
pub fn intern<'a>(lazy: &[Lazy<'a>], archive_pool: Option<&ArchivePool>) -> Providers<'a> {
    let mut names = bald_wasm_names::names::Names::default();
    // Native provider metadata already supplies a checked upper bound. Avoid
    // growing and copying both interner arrays repeatedly on large archives.
    let provider_names: usize = lazy.iter().map(|member| member.definitions.len()).sum();
    let parallel_names = archive_pool.map(|pool| &**pool).filter(|pool| {
        pool.current_num_threads() > 1
            && provider_names >= 4 * 1024
            // Medium tables repay parallel hashing only when spellings carry
            // enough bytes. Many short archive names keep the serial path.
            && (provider_names >= 32 * 1024
                || lazy.iter().flat_map(|member| &member.definitions)
                    .map(|name| name.len()).sum::<usize>() >= PARSE_MIN_BYTES)
            && lazy.iter().all(|member| member.bitcode_metadata.is_none())
    });
    let mut member_lengths = Vec::with_capacity(lazy.len());
    let member_ids = if let Some(pool) = parallel_names {
        let inputs = lazy
            .iter()
            .flat_map(|member| member.definitions.iter().copied());
        let (built, ids) =
            bald_wasm_names::names::Names::parallel_inputs(inputs, provider_names, pool);
        names = built;
        member_lengths.extend(lazy.iter().map(|member| member.definitions.len()));
        ids
    } else {
        if provider_names >= 4 * 1024 {
            names.reserve(provider_names);
        }
        let mut ids = Vec::with_capacity(provider_names);
        for member in lazy {
            let start = ids.len();
            if member.bitcode_metadata.is_none() {
                ids.extend(
                    member
                        .definitions
                        .iter()
                        .map(|&name| names.intern_input(name)),
                );
            } else {
                ids.extend(member.definitions().map(|name| names.intern(name)));
            }
            member_lengths.push(ids.len() - start);
        }
        ids
    };
    Providers {
        names,
        ids: member_ids,
        lengths: member_lengths,
        count: provider_names,
    }
}
pub fn order(
    names: &Names<'_>,
    provider_names: usize,
    lazy: &[Lazy<'_>],
    member_definitions: &[&[usize]],
) -> Result<bald_archive_providers::IdMemberOrder> {
    let extraction = if provider_names == names.symbol_count()
        && lazy.iter().all(|member| member.bitcode_metadata.is_none())
    {
        bald_archive_providers::IdMemberOrder::new_unique(names.symbol_count(), member_definitions)?
    } else {
        bald_archive_providers::IdMemberOrder::new(names.symbol_count(), member_definitions)?
    };
    Ok(extraction)
}
