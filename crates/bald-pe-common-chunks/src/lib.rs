use bald_coff::CoffObject;
use bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL;
use rayon::iter::{IntoParallelRefIterator as _, ParallelIterator as _};
use rustc_hash::{FxHashMap, FxHashSet};
pub type Chunk<'a> = (&'a [u8], u64, u64, bool);

// LLD retains every common chunk that prevailed when it was read, even
// after a larger common or a real definition supersedes its public name.
pub fn collect<'a>(
    objects: &'a [CoffObject<'a>],
    placements: &[Vec<bald_pe_write_plan::Placement>],
    max_align: u64,
    strict_msvc_absolutes: bool,
) -> anyhow::Result<Vec<Chunk<'a>>> {
    // Only names some object makes COMMON matter: hashing every strong name
    // serially is expensive. Each object's relevant symbols, in order.
    let common: FxHashSet<&[u8]> = (objects.par_iter())
        .flat_map_iter(|object| {
            (object.symbols.iter())
                .filter(|s| s.storage_class == IMAGE_SYM_CLASS_EXTERNAL && s.common_size().is_some())
                .map(|s| object.symbol_name(s))
        })
        .collect();
    if common.is_empty() {
        return Ok(Vec::new());
    }
    let relevant: Vec<Vec<&bald_coff_types::Symbol>> = (objects.par_iter())
        .map(|object| {
            (object.symbols.iter())
                .filter(|s| s.storage_class == IMAGE_SYM_CLASS_EXTERNAL && common.contains(object.symbol_name(s)))
                .collect()
        })
        .collect();
    let mut chunks: Vec<(&[u8], u64, u64, bool)> = Vec::new();
    let mut active: FxHashMap<&[u8], usize> = FxHashMap::default();
    let mut strong = FxHashSet::default();
    for (oi, object) in objects.iter().enumerate() {
        for &symbol in &relevant[oi] {
            let name = object.symbol_name(symbol);
            if let Some(size) = symbol.common_size() {
                let size = u64::from(size);
                if strong.contains(name) || active.get(name).is_some_and(|&i| chunks[i].1 >= size) {
                    continue;
                }
                if let Some(old) = active.insert(name, chunks.len()) {
                    chunks[old].3 = false;
                }
                chunks.push((name, size, size.next_power_of_two().clamp(1, max_align), true));
            } else if symbol.section_number == bald_coff_types::IMAGE_SYM_ABSOLUTE
                || symbol.section_number > 0 && !placements[oi][symbol.section_number as usize - 1].dropped
            {
                strong.insert(name);
                if let Some(old) = active.remove(name) {
                    if strict_msvc_absolutes && symbol.section_number == bald_coff_types::IMAGE_SYM_ABSOLUTE {
                        return Err(bald_error::resolution(format!(
                            "duplicate symbol `{}`: absolute definition in {} follows a common definition",
                            String::from_utf8_lossy(name),
                            object.name
                        )));
                    }
                    chunks[old].3 = false;
                }
            }
        }
    }
    Ok(chunks)
}

pub fn gnu<'a>(objects: &'a [CoffObject<'a>], defined: impl Fn(&[u8]) -> bool, max_align: u64) -> Vec<Chunk<'a>> {
    let mut commons: Vec<(&[u8], u64, u64, bool)> = Vec::new();
    let mut indices: FxHashMap<&[u8], usize> = FxHashMap::default();
    for object in objects {
        for symbol in &object.symbols {
            let Some(size) = symbol.common_size() else {
                continue;
            };
            let name = object.symbol_name(symbol);
            if defined(name) {
                continue;
            }
            let size = size as u64;
            let align = size.next_power_of_two().clamp(1, max_align);
            match indices.get(name) {
                Some(&index) => {
                    commons[index].1 = commons[index].1.max(size);
                    commons[index].2 = commons[index].2.max(align);
                }
                None => {
                    indices.insert(name, commons.len());
                    commons.push((name, size, align, true));
                }
            }
        }
    }
    commons
}
