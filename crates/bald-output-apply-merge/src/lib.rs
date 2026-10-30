//! Per-section state for resolving references into SHF_MERGE fragments.

use anyhow::Result;

use bald_input_types::{ObjectFile, SectionId, SymbolValue};
use bald_layout_merge_types::{FragMap, OutputSection};
use bald_layout_placement::Placement;
use bald_merge_radix::PreparedOffsetMap;
use bald_output_apply_types::{Job, RelocationLayout};

#[derive(Clone, Copy)]
pub struct GlobalSections<'a> {
    pub globals: &'a [bald_resolve_types::Global<'a>],
    pub files: &'a [&'a mut [bald_input_types::GlobalId]],
}

#[derive(Clone, Copy)]
pub struct MergeLayout<'a, 'link> {
    pub tombstone: Option<u64>,
    pub resolution: Option<GlobalSections<'a>>,
    pub files: &'a [bald_input_types::FileRef<'link>],
    pub placements: &'a [&'link mut [Placement]],
    pub merge: &'a [FragMap<'link>],
    pub outsecs: &'a [OutputSection],
}

impl<'a, 'link> MergeLayout<'a, 'link> {
    pub fn new(
        layout: &RelocationLayout<'a, 'link>,
        job: &Job,
        obj: &ObjectFile<'link>,
        resolution: &'a bald_resolve_types::Resolution<'_>,
    ) -> Self {
        let section = job.section.section().index();
        let tombstone = if obj.sections[section].sh_flags & bald_elf_types::SHF_ALLOC == 0 {
            bald_output_apply_routing::discarded::tombstone(
                obj,
                section,
                layout.dead_reloc,
                layout.lld,
            )
        } else {
            None
        };
        Self {
            resolution: Some(GlobalSections {
                globals: &resolution.globals,
                files: &resolution.file_globals,
            }),
            files: layout.files,
            tombstone,
            placements: layout.placements,
            merge: layout.merge,
            outsecs: layout.outsecs,
        }
    }
}

/// Load a relocation's value and merge-section marker in the order selected
/// for this job. Inline so `MERGE_FIRST` still produces the two benchmarked
/// loop variants with no runtime branch.
///
/// # Safety
/// `sym_idx` must index `obj.symbols`, `values`, and `symbol_flags`.
/// ```compile_fail,E0133
/// use bald_input_types::{ObjectFile, SymbolValue};
/// fn unchecked(obj: &ObjectFile, values: &[SymbolValue], merge: &[u8]) {
///     let _ = bald_output_apply_merge::symbol_value::<true>(obj, values, merge, usize::MAX);
/// }
/// ```
#[inline(always)]
pub unsafe fn symbol_value<const MERGE_FIRST: bool>(
    obj: &ObjectFile,
    values: &[SymbolValue],
    symbol_flags: &[u8],
    sym_idx: usize,
) -> Result<(u64, bool)> {
    let (value, flags) = if MERGE_FIRST {
        // SAFETY: the caller's shared symbol-index guard bounds both tables.
        let flags = unsafe { *symbol_flags.get_unchecked(sym_idx) };
        let value = if flags & bald_input_types::symbol_flags::MERGE != 0 {
            SymbolValue::ZERO
        } else {
            // SAFETY: the caller's shared symbol-index guard bounds both tables.
            unsafe { *values.get_unchecked(sym_idx) }
        };
        (value, flags)
    } else {
        // SAFETY: the caller's shared symbol-index guard bounds both tables.
        let value = unsafe { *values.get_unchecked(sym_idx) };
        // SAFETY: the caller's shared symbol-index guard bounds both tables.
        (value, unsafe { *symbol_flags.get_unchecked(sym_idx) })
    };
    let Some(value) = value.get(flags) else {
        anyhow::bail!(
            "{}: undefined symbol {} (reference survived TLS relaxation)",
            obj.name,
            String::from_utf8_lossy(obj.sym_name(&obj.symbols[sym_idx]))
        );
    };
    Ok((value, flags & bald_input_types::symbol_flags::MERGE != 0))
}

/// A cache borrowing one immutable object and layout, with one lookup mode.
/// Its map pointer and prepared radix cannot outlive that layout. Context is
/// passed explicitly to keep it in the caller's registers; reusing a cache
/// with another context requires violating `resolve`'s safety contract.
///
/// Lookup mode belongs to the cache, so an ordinary lookup cannot publish a
/// map pointer that a later prepared lookup mistakes for an installed radix.
/// ```compile_fail,E0308
/// use bald_output_apply_merge::MergeState;
/// fn change_mode(state: &mut MergeState<'_, '_, false>) {
///     let _: &mut MergeState<'_, '_, true> = state;
/// }
/// ```
/// A cache also cannot escape a temporary layout, even when the input bytes
/// themselves live longer:
/// ```compile_fail,E0515
/// use bald_input_types::ObjectFile;
/// use bald_output_apply_merge::{MergeLayout, MergeState};
/// use bald_output_apply_types::{Job, RelocationLayout};
/// fn escape<'a, 'link>(job: &'a Job, obj: &'a ObjectFile<'link>,
///                     layout: &'a MergeLayout<'a, 'link>) -> MergeState<'a, 'link, true> {
///     let maps = Vec::new();
///     let temporary = MergeLayout { merge: &maps, ..*layout };
///     MergeState::new(job, obj, &temporary)
/// }
/// ```
#[cfg_attr(doctest, doc = include_str!("../tests/context_lifetimes.md"))]
pub struct MergeState<'a, 'link, const PREPARED: bool> {
    context: std::marker::PhantomData<(&'a Job, &'a ObjectFile<'link>, &'a MergeLayout<'a, 'link>)>,
    last_shndx: CachedSection,
    last_map: *const FragMap<'link>,
    last_base: u64,
    last_sym: CachedSymbol,
    last_sym_value: u64,
    prepared: PreparedCacheSlot<'link>,
}

/// Branch-free storage for the cache installed with `last_map`.
///
/// The relocation loop already branches when its section changes; installing
/// the prepared map in that arm spares every merge relocation an `Option`
/// test. Debug builds keep an initialization witness.
struct PreparedCacheSlot<'link> {
    cache: std::mem::MaybeUninit<PreparedCache<'link>>,
    #[cfg(debug_assertions)]
    initialized: bool,
}

impl<'link> PreparedCacheSlot<'link> {
    #[inline(always)]
    fn empty() -> Self {
        Self {
            cache: std::mem::MaybeUninit::uninit(),
            #[cfg(debug_assertions)]
            initialized: false,
        }
    }

    #[inline(always)]
    fn install(&mut self, bucket: PreparedOffsetMap<'link>) {
        self.cache.write(PreparedCache::new(bucket));
        #[cfg(debug_assertions)]
        {
            self.initialized = true;
        }
    }

    #[inline(always)]
    fn installed_mut(&mut self) -> &mut PreparedCache<'link> {
        #[cfg(debug_assertions)]
        debug_assert!(self.initialized, "prepared merge cache is not installed");
        // SAFETY: the PREPARED relocation specialization installs this slot
        // in the same section-cache miss that publishes `last_map`. Every
        // path reaching prepared lookup has either taken that miss or reused
        // the resulting cached map. Debug builds retain an explicit witness.
        unsafe { self.cache.assume_init_mut() }
    }
}

#[cfg(not(debug_assertions))]
const _: [(); std::mem::size_of::<PreparedCache<'static>>()] =
    [(); std::mem::size_of::<PreparedCacheSlot<'static>>()];

/// The state installed with a prepared fragment map.
struct PreparedCache<'link> {
    bucket: PreparedOffsetMap<'link>,
    // Merge-heavy debug links repeatedly name the same short working set of
    // string offsets, but almost never twice in a row. Keep a 32-entry direct
    // memo per job. Keys use input_offset + 1, reserving zero for an empty
    // slot, and are cleared only when the merge section changes. Values stay
    // uninitialized until their nonzero key is published.
    keys: [u64; 32],
    cache_values: [std::mem::MaybeUninit<u64>; 32],
}

impl<'link> PreparedCache<'link> {
    #[inline(always)]
    fn new(bucket: PreparedOffsetMap<'link>) -> Self {
        Self {
            bucket,
            keys: [0; 32],
            cache_values: [std::mem::MaybeUninit::uninit(); 32],
        }
    }
}

/// One-word cache tags whose empty sentinel can never be taken for a real
/// section or symbol index.
#[repr(transparent)]
struct CachedSection(u32);

impl CachedSection {
    const EMPTY: Self = Self(u32::MAX);

    #[inline(always)]
    fn is(&self, section: SectionId) -> bool {
        self.0 == section.get()
    }

    #[inline(always)]
    fn set(&mut self, section: SectionId) {
        debug_assert_ne!(section.get(), u32::MAX);
        self.0 = section.get();
    }
}

#[repr(transparent)]
struct CachedSymbol(usize);

impl CachedSymbol {
    const EMPTY: Self = Self(usize::MAX);

    #[inline(always)]
    fn is(&self, symbol: usize) -> bool {
        self.0 == symbol
    }

    #[inline(always)]
    fn set(&mut self, symbol: usize) {
        debug_assert_ne!(symbol, usize::MAX);
        self.0 = symbol;
    }
}

impl<'a, 'link, const PREPARED: bool> MergeState<'a, 'link, PREPARED> {
    /// A symbol already resolved through this context's prepared merge map.
    /// Its merge marker is immutable, even when the next addend differs.
    #[inline(always)]
    pub fn cached_symbol(&self, sym_idx: usize) -> bool {
        PREPARED && self.last_sym.is(sym_idx)
    }

    #[inline(always)]
    pub fn new(
        _job: &'a Job,
        _obj: &'a ObjectFile<'link>,
        _layout: &'a MergeLayout<'a, 'link>,
    ) -> Self {
        Self {
            context: std::marker::PhantomData,
            last_shndx: CachedSection::EMPTY,
            last_map: std::ptr::null(),
            last_base: 0,
            last_sym: CachedSymbol::EMPTY,
            last_sym_value: 0,
            prepared: PreparedCacheSlot::empty(),
        }
    }

    /// Resolve `symbol + addend` through its fragment map. Always inline this
    /// into the const-generic relocation loop so `PREPARED` erases the unused
    /// cache path in ordinary links.
    ///
    /// # Safety
    /// `job`, `obj`, and `layout` must be the same immutable context supplied
    /// to `new`, on every call through this cache.
    /// `sym_idx` must identify a merge-section symbol in this object's symbol
    /// table, and its placement must name a valid map in this layout.
    /// ```compile_fail,E0133
    /// use bald_input_types::ObjectFile;
    /// use bald_output_apply_merge::{MergeLayout, MergeState};
    /// use bald_output_apply_types::{Job, RelocationLayout};
    /// fn unchecked<'a, 'link>(state: &mut MergeState<'a, 'link, true>,
    ///     job: &'a Job, obj: &'a ObjectFile<'link>, layout: &'a MergeLayout<'a, 'link>) {
    ///     let _ = state.resolve(job, obj, layout, usize::MAX, 0);
    /// }
    /// ```
    #[inline(always)]
    pub unsafe fn resolve(
        &mut self,
        job: &'a Job,
        obj: &'a ObjectFile<'link>,
        layout: &'a MergeLayout<'a, 'link>,
        sym_idx: usize,
        addend: i64,
    ) -> Result<u64> {
        // Merge references in one section overwhelmingly target the same
        // merge section (e.g. .debug_str), so cache the last FragMap and its
        // output-section base instead of re-hashing `(file, shndx)` and
        // reloading the base address on every one. Cache the section symbol's
        // value with them: repeated references avoid the ELF symbol table.
        let (fm, base, sym_value) = if PREPARED && self.last_sym.is(sym_idx) {
            debug_assert!(!self.last_map.is_null());
            // SAFETY: `last_sym` is installed only together with `last_map`,
            // which points into immutable `layout`.
            (
                unsafe { &*self.last_map },
                self.last_base,
                self.last_sym_value,
            )
        } else {
            if sym_idx >= obj.first_global
                && let Some(resolution) = layout.resolution
            {
                return global_section_value(layout, resolution, job, obj, sym_idx, addend);
            }
            let shndx = SectionId::from_u32(obj.sym_shndx(sym_idx));
            let cached = if self.last_shndx.is(shndx) {
                debug_assert!(!self.last_map.is_null());
                // SAFETY: a matching section index was installed with this
                // pointer, which points into immutable `layout`.
                (unsafe { &*self.last_map }, self.last_base)
            } else {
                let placement = &layout.placements[job.section.file().index()][shndx.index()];
                let fm = &layout.merge[placement.merge_map().index()];
                let base = layout.outsecs[fm.outsec].addr;
                self.last_shndx.set(shndx);
                self.last_map = fm;
                self.last_base = base;
                if PREPARED {
                    self.prepared.install(fm.prepare_offset_map());
                }
                (fm, base)
            };
            self.last_sym.set(sym_idx);
            self.last_sym_value = obj.symbols[sym_idx].st_value;
            (cached.0, cached.1, self.last_sym_value)
        };
        let input_offset = sym_value.wrapping_add(addend as u64);
        if let Some(value) = layout.tombstone
            && layout.outsecs[fm.outsec].flags & bald_elf_types::SHF_ALLOC != 0
            && fm.is_discarded(input_offset)
        {
            return Ok(value);
        }
        let mapped = if PREPARED {
            let prepared = self.prepared.installed_mut();
            let slot = input_offset as usize & (prepared.cache_values.len() - 1);
            let cache_key = input_offset.wrapping_add(1);
            if cache_key != 0 && prepared.keys[slot] == cache_key {
                // SAFETY: a nonzero key is published only after its value.
                unsafe { *prepared.cache_values[slot].assume_init_ref() }
            } else {
                let mapped = unsafe { fm.map_offset_prepared(prepared.bucket, input_offset) }
                    .map_err(|e| anyhow::anyhow!("{}: {e}", obj.name))?;
                prepared.cache_values[slot].write(mapped);
                prepared.keys[slot] = cache_key;
                mapped
            }
        } else {
            fm.map_offset(input_offset)
                .map_err(|e| anyhow::anyhow!("{}: {e}", obj.name))?
        };
        Ok(base + mapped)
    }
}

/// Resolve global section identity through the selected definition before S+A mapping.
#[cold]
fn global_section_value(
    layout: &MergeLayout<'_, '_>,
    resolution: GlobalSections<'_>,
    job: &Job,
    obj: &ObjectFile<'_>,
    sym: usize,
    addend: i64,
) -> Result<u64> {
    let global = resolution.files[job.section.file().index()][sym - obj.first_global];
    let bald_resolve_types::Definition::Section(reference) = resolution.globals[global.index()].def
    else {
        anyhow::bail!("merge section symbol has no selected definition");
    };
    let target = layout.files[reference.file.index()];
    let section = target
        .sym_real_section(reference.sym.index())
        .ok_or_else(|| anyhow::anyhow!("merge section symbol has no input section"))?;
    let placement = &layout.placements[reference.file.index()][section.index()];
    let map = &layout.merge[placement.merge_map().index()];
    let offset = target.symbols[reference.sym.index()]
        .st_value
        .wrapping_add(addend as u64);
    if let Some(tombstone) = layout.tombstone
        && layout.outsecs[map.outsec].flags & bald_elf_types::SHF_ALLOC != 0
        && map.is_discarded(offset)
    {
        return Ok(tombstone);
    }
    map.map_addr(layout.outsecs, offset)
}

/// Resolve PPC64's merge references, including fragment-level GC tombstones.
#[inline]
pub fn merge_value(
    job: &Job,
    obj: &ObjectFile<'_>,
    layout: &RelocationLayout<'_, '_>,
    symbol: usize,
    addend: i64,
) -> Result<u64> {
    let file = job.section.file().index();
    let shndx = obj.sym_shndx(symbol) as usize;
    let placement = &layout.placements[file][shndx];
    let map = &layout.merge[placement.merge_map().index()];
    let base = layout.outsecs[map.outsec].addr;
    let offset = obj.symbols[symbol].st_value.wrapping_add_signed(addend);
    match map.map_offset(offset) {
        Ok(mapped) => Ok(base.wrapping_add(mapped)),
        Err(error) => {
            let section = job.section.section().index();
            if obj.sections[section].sh_flags & bald_elf_types::SHF_ALLOC == 0
                && layout.outsecs[map.outsec].flags & bald_elf_types::SHF_ALLOC != 0
                && map.is_discarded(offset)
                && let Some(value) = bald_output_apply_routing::discarded::tombstone(
                    obj,
                    section,
                    layout.dead_reloc,
                    layout.lld,
                )
            {
                return Ok(value);
            }
            Err(anyhow::anyhow!("{}: {error}", obj.name))
        }
    }
}
