//! LLD parses binding/visibility under original names before wrapping references.
use bald_input_name::NameHashKeys;
use bald_input_types::{FileId, FileRef, GlobalId};
use bald_resolve_types::{
    Definition, Global, RANK_STRONG, RANK_UNDEF, RANK_WEAK, NameIndex, StrongReference, intern_extra, lookup_gidx,
    merge_visibility,
};

pub fn apply<'link>(
    files: &[FileRef<'link>],
    wrap: &[String],
    file_globals: &[&mut [GlobalId]],
    shards: &mut NameIndex<'_>,
    keys: &NameHashKeys,
    globals: &mut Vec<Global<'link>>,
) {
    let wrapped: rustc_hash::FxHashSet<_> = wrap.iter().map(|n| n.as_bytes()).collect();
    let undefined = Undefined::find(files, &wrapped, file_globals, globals);
    let mut original_bindings = rustc_hash::FxHashMap::default();
    for (file_index, (file, found)) in files.iter().zip(&undefined).enumerate() {
        for &offset in &found.wrapped {
            let symbol = &file.symbols[file.first_global + offset];
            let id = intern_extra(shards, globals, keys, file.sym_name(symbol));
            if symbol.binding() != 2 && globals[id.index()].rank == RANK_UNDEF {
                globals[id.index()]
                    .set_strong_ref(Some(StrongReference::File(FileId::from_usize_unchecked(file_index))));
            }
            *original_bindings.entry(file.sym_name(symbol)).or_insert(false) |= symbol.binding() != 2;
        }
    }
    let mut demands: Vec<(GlobalId, bool, usize)> = Vec::new();
    let direct: Vec<GlobalId> = undefined.iter().flat_map(|found| found.direct.iter().copied()).collect();
    for (file_index, (file, found)) in files.iter().zip(&undefined).enumerate() {
        for &offset in &found.renamed {
            let symbol = &file.symbols[file.first_global + offset];
            let target = file_globals[file_index][offset];
            let original_name = file.sym_name(symbol);
            if original_name.starts_with(b"__real_") && symbol.binding() != 2 {
                let global = &mut globals[target.index()];
                if global.rank == RANK_UNDEF {
                    global.set_strong_ref(Some(StrongReference::File(FileId::from_usize_unchecked(file_index))));
                }
            }
            let Some(original) = lookup_gidx(shards, keys, original_name) else {
                continue;
            };
            let visibility = symbol.st_other & 3;
            if visibility != 0 {
                globals[original.index()].visibility =
                    merge_visibility(globals[original.index()].visibility, visibility);
            }
            if globals[target.index()].name().strip_prefix(b"__wrap_") != Some(original_name) {
                continue;
            }
            let original = &globals[original.index()];
            let strong = if original.rank == RANK_UNDEF {
                original_bindings.get(original_name).copied().unwrap_or(false)
                    || matches!(original.strong_ref(), Some(StrongReference::Forced))
            } else {
                original.rank > RANK_WEAK
            };
            if let Some((_, binding, _)) = demands.iter_mut().find(|(id, _, _)| *id == target) {
                *binding |= strong;
            } else {
                demands.push((target, strong, file_index));
            }
        }
    }
    for (target, strong, file) in demands {
        let global = &mut globals[target.index()];
        if global.rank != RANK_UNDEF
            || direct.contains(&target)
            || matches!(global.strong_ref(), Some(StrongReference::Forced))
        {
            continue;
        }
        global.set_strong_ref(strong.then(|| StrongReference::File(FileId::from_usize_unchecked(file))));
    }
}

/// One input's undefined globals that `apply` acts on, by offset from its
/// first global, in symbol order.
struct Undefined {
    /// Those spelled as a wrapped name.
    wrapped: Vec<usize>,
    /// Those bound to a global of another name.
    renamed: Vec<usize>,
    /// The `__wrap_` globals it references strongly by their own name: the
    /// only direct references a wrapper demand can meet.
    direct: Vec<GlobalId>,
}
impl Undefined {
    /// Every input's, found in parallel; names are not changed by `apply`.
    fn find(
        files: &[FileRef],
        wrapped: &rustc_hash::FxHashSet<&[u8]>,
        file_globals: &[&mut [GlobalId]],
        globals: &[Global],
    ) -> Vec<Self> {
        use rayon::prelude::*;
        (files.par_iter().zip(file_globals))
            .map(|(file, targets)| {
                let mut found = Self { wrapped: Vec::new(), renamed: Vec::new(), direct: Vec::new() };
                for (offset, symbol) in file.symbols[file.first_global..].iter().enumerate() {
                    if !symbol.is_undef() {
                        continue;
                    }
                    let name = file.global_name(file.first_global + offset);
                    if wrapped.contains(name) {
                        found.wrapped.push(offset);
                    }
                    let target = targets[offset];
                    if globals[target.index()].name() != name {
                        found.renamed.push(offset);
                    } else if symbol.binding() != 2 && name.starts_with(b"__wrap_") {
                        found.direct.push(target);
                    }
                }
                found
            })
            .collect()
    }
}

/// Copy real-alias binding only after option roots have been installed.
pub fn transfer<'a>(
    files: &[FileRef],
    shared_references: impl Iterator<Item = (&'a [u8], bool)>,
    wrap: &[String],
    literal_roots: impl Iterator<Item = &'a [u8]>,
    shards: &NameIndex<'_>,
    keys: &NameHashKeys,
    globals: &mut [Global],
) {
    let wrapped: rustc_hash::FxHashSet<_> = wrap.iter().map(|n| n.as_bytes()).collect();
    let mut references = rustc_hash::FxHashMap::default();
    for (index, found) in real_references(files, &wrapped).into_iter().enumerate() {
        for (name, strong) in found {
            let (reference, regular) = references.entry(name).or_insert((None, 1u8));
            *regular |= 1;
            if strong {
                *reference = Some(StrongReference::File(FileId::from_usize_unchecked(index)));
            }
        }
    }
    for (name, _) in shared_references {
        if let Some(original) = name.strip_prefix(b"__real_")
            && wrapped.contains(original)
        {
            references.entry(original).or_insert((None, 0u8));
        }
    }
    // Tag existing real references once; unused option names add no entries.
    for root in literal_roots {
        if !wrapped.contains(root)
            && let Some(name) = root.strip_prefix(b"__real_")
            && wrapped.contains(name)
            && let Some((_, flags)) = references.get_mut(name)
        {
            *flags |= 2;
        }
    }
    for name in &wrapped {
        if !references.contains_key(name)
            && let Some(id) = lookup_gidx(shards, keys, name)
            && matches!(
                globals[id.index()].def,
                Definition::WeakUndef | Definition::DeferredUndef | Definition::Dynamic { .. }
            )
            && !matches!(globals[id.index()].strong_ref(), Some(StrongReference::Forced | StrongReference::Expression))
        {
            // All original-name uses were redirected to the wrapper. Without
            // a real alias or option root this is a redundant spelling, not
            // a weak import: leave it out of classification and output tables.
            globals[id.index()].set_strong_ref(None);
            globals[id.index()].def = Definition::WeakUndef;
            globals[id.index()].version_alias = true;
        }
    }
    for (name, (mut reference, flags)) in references {
        if let Some(id) = lookup_gidx(shards, keys, name) {
            let global = &mut globals[id.index()];
            // Only a literal real-alias option strengthens an actual regular
            // alias reference. DSO mentions and redirected ordinary uses do not.
            if flags == 3 && reference.is_none() && matches!(global.strong_ref(), Some(StrongReference::Forced)) {
                reference = global.strong_ref();
            }
            global.set_strong_ref(reference);
            if matches!(global.def, Definition::Section(_)) && matches!(global.rank, RANK_WEAK | RANK_STRONG) {
                global.rank = if reference.is_some() { RANK_STRONG } else { RANK_WEAK };
            }
        }
    }
}

/// Each input's undefined `__real_` references to a wrapped name, in symbol
/// order: (original name, whether the reference is strong). Inputs are
/// scanned in parallel; matches are rare, so callers merge them serially.
fn real_references<'a>(files: &[FileRef<'a>], wrapped: &rustc_hash::FxHashSet<&[u8]>) -> Vec<Vec<(&'a [u8], bool)>> {
    use rayon::prelude::*;
    let reals: Vec<Vec<u8>> = wrapped.iter().map(|name| [b"__real_".as_slice(), name].concat()).collect();
    let routes = bald_name_routes::Routes::new(reals.iter().map(|real| (real.as_slice(), 0)));
    files
        .par_iter()
        .map(|file| {
            let mut found = Vec::new();
            let globals = &file.symbols[file.first_global..];
            if file.gsym_meta.len() == globals.len() {
                // Parse-time lengths and route samples reject nearly every
                // global without reading its name.
                for (sym, meta) in globals.iter().zip(file.gsym_meta) {
                    if routes.find(meta.len, meta.h, || file.sym_name(sym)).is_some() && sym.is_undef() {
                        found
                            .push((&file.sym_name(sym)[b"__real_".len()..], sym.binding() != bald_elf_types::STB_WEAK));
                    }
                }
                return found;
            }
            for sym in globals {
                // Test the prefix in place before measuring the (long) name.
                if sym.is_undef()
                    && file.strtab.get(sym.st_name as usize..).is_none_or(|tail| tail.starts_with(b"__real_"))
                    && let Some(original) = file.sym_name(sym).strip_prefix(b"__real_")
                    && wrapped.contains(original)
                {
                    found.push((original, sym.binding() != bald_elf_types::STB_WEAK));
                }
            }
            found
        })
        .collect()
}
