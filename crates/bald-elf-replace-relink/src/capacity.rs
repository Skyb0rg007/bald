//! Decline guaranteed capacity failures before decoding old placements or
//! scanning unchanged inputs. This lower bound never accepts a patch.
use bald_elf_replace_image::Image;
use bald_elf_replace_kept::Kept;
use bald_elf_replace_object::Object;
use bald_elf_replace_state::State;
use bald_elf_types::{SHF_EXECINSTR, SHF_TLS, SHF_WRITE, STB_LOCAL};
use bald_fast_relink_plan::ForeignChanges;
use bald_input_cache_state::CacheRead;
/// A broad edit cannot use re-placement without these output tables. Check
/// before mapping and hashing all changed inputs in the foreign proof.
pub(super) fn image_supported(cache: CacheRead<'_>) -> Result<(), String> {
    let file =
        cache.output_path().and_then(|path| std::fs::File::open(path).ok()).ok_or("the output cannot be opened")?;
    // SAFETY: a read-only view of the output checked by the in-place proof.
    // This inspection only declines; accepted attempts still run every proof.
    let map = unsafe { memmap2::Mmap::map(&file) }.map_err(|_| "the output cannot be mapped")?;
    supports(&map)
}
pub(super) fn supports(data: &[u8]) -> Result<(), String> {
    let image = Image::parse(data)?;
    if image.symtab.is_none() {
        return Err("the image has no symbol table".into());
    }
    if image.elf.find(b".eh_frame").is_none()
        || !image.elf.segments.iter().any(|s| s.kind == bald_elf_types::PT_GNU_EH_FRAME)
    {
        return Err("the image has no unwind tables for re-placement".into());
    }
    Ok(())
}
pub(super) fn check(
    image: &[u8],
    state: Option<&State>,
    changes: &ForeignChanges,
    (gc, kept): (bool, Option<&std::sync::Arc<Kept>>),
) -> Result<(), String> {
    let mut image = Image::parse(image)?;
    image.kept = kept.cloned();
    // Said before any input is read: on a large image that reading is
    // most of a full link.
    bald_elf_replace::collectable(&image, gc)?;
    // GC may drop any contribution, so its size is no lower bound.
    if gc {
        return Ok(());
    }
    let initial;
    let state = match state {
        Some(state) => state,
        None => {
            initial = bald_elf_replace_first::first(&image, [0; 16], image.elf.data.len() as u64, Default::default());
            &initial
        }
    };
    let room = state.data.capacity.saturating_sub(state.data.used);
    let mut required = 0u64;
    for input in &changes.files {
        // Archive membership and pinning need the full proof. A loose object
        // with only local definitions cannot reuse a pinned section address.
        let Ok(object) = Object::parse(input.data) else {
            continue;
        };
        if object.symbols.iter().any(|s| s.binding() != STB_LOCAL && s.in_section()) {
            continue;
        }
        for (i, section) in object.elf.sections.iter().enumerate() {
            if object.ignored_by_patch(i)
                || object.group_of[i].is_some()
                || section.flags & (SHF_WRITE | SHF_EXECINSTR | SHF_TLS) != SHF_WRITE
            {
                continue;
            }
            required = required.saturating_add(section.size);
            if required > room {
                return Err("the changed local data exceeds the remaining patch segment capacity".into());
            }
        }
    }
    Ok(())
}
