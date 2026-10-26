//! Refuse costly structural growth before hashing and attempting both patchers.
use bald_input_cache_state::CacheRead;
use bald_macho_incr_state::StateView;
use bald_macho_patch_snapshot::{FileRecord, MemberKind, Snapshot};
use bald_performance_policy::macho::PRODUCTION;

pub(crate) fn large_object(data: &[u8]) -> bool {
    data.starts_with(&[0xcf, 0xfa, 0xed, 0xfe])
        && !PRODUCTION.incremental_patch_pays(data.len() as u64, data.len() as u64)
}

pub(crate) fn permits(
    cache: CacheRead<'_>,
    snapshot: &Snapshot,
    file: &FileRecord,
    data: &[u8],
) -> bool {
    let [member] = file.members.as_slice() else {
        return true;
    };
    let MemberKind::Linked(object) = &member.kind else {
        return true;
    };
    if file.archive || object.structure == 0 {
        return true;
    }
    // The plain proof hashes the complete input length into its structure:
    // every size change needs the general placer, even trailing padding.
    let Some(path) = cache.cache_path() else {
        return true;
    };
    let Ok(file) =
        bald_input_cache_io::open_regular(&bald_macho_incr_state::path_beside(path), false)
    else {
        return true;
    };
    // SAFETY: state files are replaced by rename, preserving this read-only
    // mapping. This filter can only decline; it never authorizes publication.
    let Ok(bytes) = (unsafe { memmap2::Mmap::map(&file) }) else {
        return true;
    };
    let Some(state) = StateView::parse(&bytes) else {
        return true;
    };
    if state.uuid != snapshot.uuid
        || PRODUCTION.incremental_patch_pays(data.len() as u64, state.object_bytes)
        || bald_macho_incr_data::pays(data)
    {
        return true;
    }
    // Match the general placer's performance refusal: do not spend more
    // work trying to reuse its layout after deciding to restore reserves.
    bald_input_cache_state::veto_replan(cache);
    false
}
