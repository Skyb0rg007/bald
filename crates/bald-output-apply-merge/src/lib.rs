//! Per-section state for resolving references into SHF_MERGE fragments.

use anyhow::Result;

use bald_input_types::{ObjectFile, SectionId, SymbolValue};
use bald_layout_merge_types::{FragMap, OutputSection, PreparedOffsetMap};
use bald_layout_placement::Placement;
use bald_output_apply_types::Job;

#[derive(Clone, Copy)]
pub struct MergeLayout<'a, 'link> {
    pub placements: &'a [&'link mut [Placement]],
    pub merge: &'a [FragMap<'link>],
    pub outsecs: &'a [OutputSection],
}

/// Load a relocation's value and merge-section marker in the order selected
/// for this job. Inline so `MERGE_FIRST` still produces the two benchmarked
/// loop variants with no runtime branch.
#[inline(always)]
pub fn symbol_value<const MERGE_FIRST: bool>(
    obj: &ObjectFile,
    values: &[SymbolValue],
    merge_symbols: &[bool],
    sym_idx: usize,
) -> Result<(u64, bool)> {
    let (value, is_merge) = if MERGE_FIRST {
        // SAFETY: the caller's shared symbol-index guard bounds both tables.
        let is_merge = unsafe { *merge_symbols.get_unchecked(sym_idx) };
        let value = if is_merge {
            SymbolValue::ZERO
        } else {
            // SAFETY: the caller's shared symbol-index guard bounds both tables.
            unsafe { *values.get_unchecked(sym_idx) }
        };
        (value, is_merge)
    } else {
        // SAFETY: the caller's shared symbol-index guard bounds both tables.
        let value = unsafe { *values.get_unchecked(sym_idx) };
        // SAFETY: the caller's shared symbol-index guard bounds both tables.
        (value, unsafe { *merge_symbols.get_unchecked(sym_idx) })
    };
    let Some(value) = value.get() else {
        anyhow::bail!(
            "{}: undefined symbol {} (reference survived TLS relaxation)",
            obj.name,
            String::from_utf8_lossy(obj.sym_name(&obj.symbols[sym_idx]))
        );
    };
    Ok((value, is_merge))
}

impl Default for MergeState<'_> {
    fn default() -> Self {
        Self::new()
    }
}

pub struct MergeState<'link> {
    last_shndx: CachedSection,
    last_map: *const FragMap<'link>,
    last_base: u64,
    last_sym: CachedSymbol,
    last_sym_value: u64,
    prepared: PreparedCacheSlot<'link>,
}

/// Branch-free storage for the cache installed with `last_map`.
///
/// The relocation loop already branches when its section changes. Installing
/// the prepared map in that arm makes a second `Option` test on every merge
/// relocation redundant. This slot centralizes the initialized-storage
/// contract and keeps a debug-build witness without changing release layout.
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

/// State that exists as one unit after a prepared fragment map is installed.
/// The bucket and zeroed key table can no longer drift into independent phase
/// states; values remain uninitialized until their matching key is published.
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

/// Hot cache tags retain the one-word representation and comparison emitted
/// by the old raw sentinels, while preventing an empty tag from being used as
/// a real section or symbol index outside this implementation.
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

impl<'link> MergeState<'link> {
    #[inline(always)]
    pub fn new() -> Self {
        Self {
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
    #[inline(always)]
    pub fn resolve<const PREPARED: bool>(
        &mut self,
        job: &Job,
        obj: &ObjectFile<'link>,
        layout: &MergeLayout<'_, 'link>,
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
            let shndx = SectionId::from_u32(obj.sym_shndx(sym_idx));
            let cached = if self.last_shndx.is(shndx) {
                debug_assert!(!self.last_map.is_null());
                // SAFETY: a matching section index was installed with this
                // pointer, which points into immutable `layout`.
                (unsafe { &*self.last_map }, self.last_base)
            } else {
                let placement = &layout.placements[job.section.file().index()][shndx.index()];
                let fm = &layout.merge[placement.merge_map().index()];
                let base = layout.outsecs[fm.outsec.index()].addr;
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
