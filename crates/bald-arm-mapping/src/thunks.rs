//! Function records for linker-created ARM and Thumb branch entries.
use bald_elf_abi::Sym;
use bald_elf_arm::branch::{ThunkStyle, ThunkTarget, thunk_len};
use bald_elf_types::{SHF_EXECINSTR, STT_FUNC, STT_GNU_IFUNC, STT_NOTYPE, STT_OBJECT};
use bald_input_storage::LinkStorage;
use bald_input_types::{FileRef, GlobalId};
use bald_layout_types::Layout;
use bald_resolve_types::{Definition, Resolution};
use std::sync::atomic::{AtomicU64, Ordering};

/// Veneer target addresses, sorted, each with the name its veneer takes.
pub(super) struct Targets<'link> {
    keys: Vec<u64>,
    names: Vec<Option<&'link [u8]>>,
}

impl<'link> Targets<'link> {
    pub(super) fn new(mut keys: Vec<u64>) -> Self {
        use rayon::prelude::*;
        if keys.len() >= 1 << 14 {
            keys.par_sort_unstable();
        } else {
            keys.sort_unstable();
        }
        keys.dedup();
        let names = vec![None; keys.len()];
        Self { keys, names }
    }
    fn slot(&self, address: u64) -> Option<usize> {
        self.keys.binary_search(&address).ok()
    }
    pub(super) fn get(&self, address: &u64) -> Option<&Option<&'link [u8]>> {
        self.slot(*address).map(|slot| &self.names[slot])
    }
    pub(super) fn get_mut(&mut self, address: &u64) -> Option<&mut Option<&'link [u8]>> {
        self.slot(*address).map(|slot| &mut self.names[slot])
    }
    fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

#[cold]
pub(super) fn symbols<'link>(
    layout: &Layout<'link>,
    storage: &'link LinkStorage,
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
    style: ThunkStyle,
    shndx: &[u32],
) -> Vec<(Sym, &'link [u8])> {
    if layout.relocations.veneers.is_empty() {
        return Vec::new();
    }
    let mut targets = Targets::new(
        (layout.relocations.veneers.iter())
            .filter_map(|veneer| match ThunkTarget::decode(veneer.target) {
                ThunkTarget::Branch { dest, .. } => Some(dest & !1),
                ThunkTarget::TlsDesc => None,
            })
            .collect(),
    );
    if !targets.is_empty() {
        target_names(&mut targets, layout, files, resolution);
    }
    let mut strings = Vec::new();
    let mut records = Vec::new();
    for veneer in &layout.relocations.veneers {
        let section = ((veneer.section as usize) < layout.sections.outsecs.len())
            .then_some(veneer.section as usize)
            .or_else(|| {
                layout.sections.outsecs.iter().position(|section| {
                    section.flags & SHF_EXECINSTR != 0
                        && (section.addr..section.addr + section.size).contains(&veneer.address)
                })
            });
        let Some(index) = section.and_then(|section| shndx.get(section)).copied() else { continue };
        let (st_shndx, extended) = bald_layout_placement::symbol_section(index);
        let decoded = ThunkTarget::decode(veneer.target);
        let fallback;
        let (name, thumb) = match decoded {
            ThunkTarget::TlsDesc => (b"tlsdesc".as_slice(), false),
            ThunkTarget::Branch { dest, .. } => match targets.get(&(dest & !1)) {
                Some(Some(name)) => (*name, dest & 1 != 0),
                _ => {
                    fallback = format!("0x{:x}", dest & !1);
                    (fallback.as_bytes(), dest & 1 != 0)
                }
            },
        };
        let mut entry = |at: u64, len: u64, thumb: bool, secondary: bool| {
            let start = strings.len();
            if layout.target.lld {
                strings.extend_from_slice(lld_prefix(style, thumb));
                strings.extend_from_slice(name);
            } else {
                strings.extend_from_slice(b"__");
                strings.extend_from_slice(name);
                if secondary {
                    strings.extend_from_slice(if thumb { b"_from_thumb" } else { b"_from_arm" });
                }
                strings.extend_from_slice(b"_veneer");
            }
            records.push((
                Sym {
                    st_name: extended,
                    st_info: STT_FUNC,
                    st_other: 0,
                    st_shndx,
                    st_value: at | u64::from(thumb),
                    st_size: len,
                },
                start..strings.len(),
            ));
        };
        let len = thunk_len(veneer.target, style);
        if decoded == ThunkTarget::TlsDesc {
            entry(veneer.address, len, false, false);
        } else if style.thumb_only() {
            entry(veneer.address, len, true, false);
        } else if thumb {
            entry(veneer.address, len, true, false);
            entry(veneer.address + 4, len - 4, false, true);
        } else {
            entry(veneer.address + 4, len - 4, false, false);
            entry(veneer.address, len, true, true);
        }
    }
    let strings = storage.retain(strings);
    records.into_iter().map(|(symbol, name)| (symbol, &strings[name])).collect()
}

pub(super) fn target_names<'link>(
    targets: &mut Targets<'link>,
    layout: &Layout<'link>,
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
) {
    use rayon::prelude::*;
    let function = |kind| matches!(kind, STT_FUNC | STT_GNU_IFUNC);
    // Hundreds of thousands of targets do not stay in cache; a 512 KiB bit
    // filter rejects nearly every symbol before the map is probed.
    const FILTER_BITS: u32 = 22;
    let bit = |address: u64| (address.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> (64 - FILTER_BITS)) as usize;
    let mut filter = vec![0u64; 1 << (FILTER_BITS - 6)];
    for &address in &targets.keys {
        filter[bit(address) >> 6] |= 1 << (bit(address) & 63);
    }
    let slot = |address: u64| {
        (filter[bit(address) >> 6] & (1 << (bit(address) & 63)) != 0).then(|| targets.slot(address)).flatten()
    };
    // Millions of symbols, few targets: find each match in parallel. A
    // target takes the first name in symbol order: function globals, then
    // function locals by file, then other globals. Each candidate's rank
    // says where it is in that order, and the least rank names its target.
    let globals: Vec<(usize, u64, &'link [u8])> = (resolution.globals.par_iter().enumerate())
        .filter_map(|(index, global)| {
            // The few target addresses rule out nearly every global before
            // its (scattered) input symbol is read for its type.
            let slot = slot(global.value()? & !1)?;
            let kind = match global.def {
                Definition::Section(origin) => files[origin.file.index()].symbols[origin.sym.index()].sym_type(),
                Definition::Absolute { sym_type, .. } => sym_type,
                Definition::LinkerDefined => {
                    resolution.script_symbol(GlobalId::from_usize_unchecked(index)).map_or(0, |symbol| symbol.sym_type)
                }
                Definition::Common { .. }
                | Definition::WeakUndef
                | Definition::DeferredUndef
                | Definition::Dynamic { .. }
                | Definition::DiscardedCommon { .. } => return None,
            };
            // Both oracles name a veneer after any typed or untyped target,
            // a function one taking precedence.
            let class = if function(kind) { 0 } else { 2 };
            matches!(kind, STT_NOTYPE | STT_OBJECT | STT_FUNC | STT_GNU_IFUNC).then_some((
                slot,
                (class << 62) | index as u64,
                global.name(),
            ))
        })
        .collect();
    // Original input locals remain available even under -x or a retain file.
    let locals: Vec<Vec<(usize, u64, &'link [u8])>> = (files.par_iter().enumerate())
        .map(|(file, object)| {
            (object.symbols[..object.first_global].iter().enumerate())
                .filter_map(|(index, symbol)| {
                    let slot = slot(layout.symbols.values[file][index].resolved_value() & !1)?;
                    (function(symbol.sym_type())
                        && layout.symbols.symbol_flags[file][index] & bald_input_types::symbol_flags::DISCARDED == 0)
                        .then(|| (slot, (1 << 62) | ((file as u64) << 32) | index as u64, object.sym_name(symbol)))
                })
                .collect()
        })
        .collect();
    let candidates = || globals.par_iter().chain(locals.par_iter().flatten());
    let best: Vec<AtomicU64> = (0..targets.keys.len()).into_par_iter().map(|_| AtomicU64::new(u64::MAX)).collect();
    candidates().for_each(|&(slot, rank, _)| {
        best[slot].fetch_min(rank, Ordering::Relaxed);
    });
    let names = bald_parallel_write::SharedMut::new(&mut targets.names);
    candidates().filter(|&&(slot, rank, _)| best[slot].load(Ordering::Relaxed) == rank).for_each(|&(slot, _, name)| {
        // SAFETY: ranks are distinct, so one candidate wins each slot.
        unsafe { names.write(slot, Some(name)) };
    });
    if let Some(dynamic) = &layout.dynamic.info
        && let Some(plt) = dynamic.layout.plt.entries()
    {
        let base = layout.sections.outsecs[plt.code].addr + plt.header_size;
        for (index, global) in dynamic.metadata.plt_syms.iter().enumerate() {
            let address = base + index as u64 * plt.entry_size;
            let spelling = resolution.globals[global.index()].name();
            if let Some(name) = targets.get_mut(&address) {
                name.get_or_insert(spelling);
            }
            if layout.target.arch.is_arm()
                && !layout.metadata.arm_thumb(layout.target.arch)
                && let Some(name) = targets.get_mut(&(address - 4))
            {
                name.get_or_insert(spelling);
            }
        }
    }
}

fn lld_prefix(style: ThunkStyle, thumb: bool) -> &'static [u8] {
    match style {
        ThunkStyle::ThumbMovw { pic: false } => b"__Thumbv7ABSLongThunk_",
        ThunkStyle::ThumbMovw { pic: true } => b"__ThumbV7PILongThunk_",
        ThunkStyle::ThumbV6m { pic: false } => b"__Thumbv6MABSLongThunk_",
        ThunkStyle::ThumbV6mPure { pic: false } => b"__Thumbv6MABSXOLongThunk_",
        ThunkStyle::ThumbV6m { pic: true } | ThunkStyle::ThumbV6mPure { pic: true } => b"__Thumbv6MPILongThunk_",
        ThunkStyle::Interworking if thumb => b"__ThumbV7PILongThunk_",
        ThunkStyle::Interworking => b"__ARMV7PILongThunk_",
        ThunkStyle::PreV7 if thumb => b"__Thumbv4PILongBXThunk_",
        ThunkStyle::PreV7 => b"__ARMv4PILongBXThunk_",
    }
}
