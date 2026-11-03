//! Function records for linker-created ARM and Thumb branch entries.
use bald_elf_abi::Sym;
use bald_elf_arm::branch::{FORCED, TLSDESC_TRAMPOLINE, ThunkStyle, thunk_len};
use bald_elf_types::{SHF_EXECINSTR, STT_FUNC, STT_GNU_IFUNC};
use bald_input_storage::LinkStorage;
use bald_input_types::{FileRef, GlobalId};
use bald_layout_types::Layout;
use bald_resolve_types::{Definition, Resolution};
use rustc_hash::FxHashMap;

pub(super) type Targets<'link> = FxHashMap<u64, Option<&'link [u8]>>;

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
    let mut targets = Targets::default();
    for veneer in &layout.relocations.veneers {
        if veneer.target != TLSDESC_TRAMPOLINE {
            targets.insert(veneer.target & !FORCED & !1, None);
        }
    }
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
        let target = veneer.target & !FORCED & !1;
        let fallback;
        let name = if veneer.target == TLSDESC_TRAMPOLINE {
            b"tlsdesc".as_slice()
        } else if let Some(Some(name)) = targets.get(&target) {
            *name
        } else {
            fallback = format!("0x{target:x}");
            fallback.as_bytes()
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
        if veneer.target == TLSDESC_TRAMPOLINE {
            entry(veneer.address, len, false, false);
        } else if style.thumb_only() {
            entry(veneer.address, len, true, false);
        } else if veneer.target & 1 != 0 {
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
    let function = |kind| matches!(kind, STT_FUNC | STT_GNU_IFUNC);
    for (index, global) in resolution.globals.iter().enumerate() {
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
            | Definition::DiscardedCommon { .. } => continue,
        };
        if function(kind)
            && let Some(value) = global.value()
            && let Some(name) = targets.get_mut(&(value & !1))
        {
            name.get_or_insert(global.name);
        }
    }
    // Original input locals remain available even under -x or a retain file.
    for (file, object) in files.iter().enumerate() {
        for (index, symbol) in object.symbols[..object.first_global].iter().enumerate() {
            if function(symbol.sym_type())
                && layout.symbols.symbol_flags[file][index] & bald_input_types::symbol_flags::DISCARDED == 0
                && let Some(name) = targets.get_mut(&(layout.symbols.values[file][index].resolved_value() & !1))
            {
                name.get_or_insert(object.sym_name(symbol));
            }
        }
    }
    if let Some(dynamic) = &layout.dynamic.info
        && let Some(plt) = dynamic.layout.plt.entries()
    {
        let base = layout.sections.outsecs[plt.code].addr + plt.header_size;
        for (index, global) in dynamic.metadata.plt_syms.iter().enumerate() {
            let address = base + index as u64 * plt.entry_size;
            let spelling = resolution.globals[global.index()].name;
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
        ThunkStyle::ThumbMovw { pic: true } => b"__Thumbv7PILongThunk_",
        ThunkStyle::ThumbV6m { pic: false } | ThunkStyle::ThumbV6mPure { pic: false } => b"__Thumbv6MABSLongThunk_",
        ThunkStyle::ThumbV6m { pic: true } | ThunkStyle::ThumbV6mPure { pic: true } => b"__Thumbv6MPILongThunk_",
        ThunkStyle::Interworking if thumb => b"__Thumbv7PILongThunk_",
        ThunkStyle::Interworking => b"__ARMv7PILongThunk_",
        ThunkStyle::PreV7 if thumb => b"__Thumbv4PILongBXThunk_",
        ThunkStyle::PreV7 => b"__ARMv4PILongBXThunk_",
    }
}
