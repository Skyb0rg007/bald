//! Dynamic string and symbol table emission.

use bald_elf::{
    Arch, SHN_ABS, SHN_UNDEF, STB_GLOBAL, STB_WEAK, STT_NOTYPE, STT_OBJECT, STT_TLS, plain_binding,
};
use bald_elf_abi::{Elf32RangeError, Sym, Sym32};
use bald_input_cache_state as cache;
use bald_input_types::{DynamicSymbolId, FileRef, GlobalId, SymbolSlot};
use bald_layout_merge_types::{FragMap, OutputSection, OutputSectionId};
use bald_layout_types::{DROPPED, EH_FRAME_SEC, GlobalSet, MERGE_SEC, Placement};
use bald_resolve_types::Resolution;
use rustc_hash::FxHashMap;

/// The finalized layout facts used while emitting dynamic symbols.
pub struct SymbolLayout<'a, 'link> {
    pub arch: Arch,
    pub outsecs: &'a [OutputSection],
    pub order: &'a [OutputSectionId],
    pub placements: &'a [&'link mut [Placement]],
    pub merge: &'a [FragMap<'link>],
    pub tls_vaddr: u64,
    pub shared: bool,
    pub gnu_unique: bool,
}

/// Dynamic-table facts needed specifically for `.dynsym` and `.dynstr`.
pub struct DynamicSymbols<'a> {
    pub interp_sec: Option<OutputSectionId>,
    pub dynstr_sec: OutputSectionId,
    pub dynstr: &'a [u8],
    pub dynsyms: &'a [GlobalId],
    pub dynsym_name_offs: &'a [u32],
    pub dynsym_undef_overrides: &'a FxHashMap<GlobalId, (u8, u64)>,
    pub copies: &'a [(GlobalId, u64)],
    pub plt_map: &'a FxHashMap<GlobalId, u32>,
    pub canonical_plts: &'a GlobalSet,
    pub copy_aliases: &'a [(u32, u32, u8, u64)],
    pub dynsym_sec: OutputSectionId,
}

pub fn write_symbols<'link>(
    cache_session: cache::CacheRef<'_>,
    out: &mut [u8],
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
    layout: SymbolLayout<'_, 'link>,
    dynamic: DynamicSymbols<'_>,
    interp_path: &str,
) -> Result<Vec<Sym>, Elf32RangeError> {
    let sec = |section: OutputSectionId| &layout.outsecs[section.index()];

    if let Some(is) = dynamic.interp_sec {
        let interp = sec(is);
        out[interp.offset as usize..interp.offset as usize + interp_path.len()]
            .copy_from_slice(interp_path.as_bytes());
    }

    let dynstr = sec(dynamic.dynstr_sec);
    out[dynstr.offset as usize..dynstr.offset as usize + dynamic.dynstr.len()]
        .copy_from_slice(dynamic.dynstr);

    // Output section index (in the section header table) per outsec.
    let mut sec_shndx = vec![0u16; layout.outsecs.len()];
    for (pos, &i) in layout.order.iter().enumerate() {
        sec_shndx[i.index()] = (pos + 1) as u16;
    }
    let bss_shndx = layout
        .outsecs
        .iter()
        .position(|s| s.name.as_ref() == b".bss")
        .map(|i| sec_shndx[i])
        .unwrap_or(0);
    // .dynsym: null entry, then imports. Canonical-PLT functions are UNDEF
    // with st_value = their PLT entry; COPY symbols are defined at the copy.
    let mut dynsyms: Vec<Sym> = vec![bytemuck::Zeroable::zeroed()];
    // Incremental recording: every dynsym entry defined by a regular object
    // symbol gets an (input sym -> dynsym entry) slot.
    let recording = cache::incremental_enabled(cache_session);
    let mut dynsym_slots: Vec<Vec<SymbolSlot<DynamicSymbolId>>> = if recording {
        vec![Vec::new(); files.len()]
    } else {
        Vec::new()
    };
    debug_assert_eq!(dynamic.dynsyms.len(), dynamic.dynsym_name_offs.len());
    for (&gidx, &name_off) in dynamic.dynsyms.iter().zip(dynamic.dynsym_name_offs) {
        let g = &resolution.globals[gidx.index()];
        let (st_info, shndx, size, value) = match g.def {
            bald_resolve_types::Definition::Dynamic {
                sym_type: resolved_type,
                size,
                weak,
                ..
            } => {
                let (sym_type, size) = dynamic
                    .dynsym_undef_overrides
                    .get(&gidx)
                    .copied()
                    .unwrap_or((resolved_type, size));
                let copy = dynamic.copies.iter().find(|(gi, _)| *gi == gidx);
                let plt = dynamic.plt_map.contains_key(&gidx);
                let (shndx, value, size) = match copy {
                    Some(&(_, addr)) => (bss_shndx, addr, size),
                    // A canonical PLT address is published only for imports
                    // whose address is taken in a dynamic executable.
                    None if plt && !layout.shared && dynamic.canonical_plts.contains(&gidx) => {
                        (SHN_UNDEF, g.value.resolved_value(), 0)
                    }
                    None => (SHN_UNDEF, 0, 0),
                };
                let bind = if weak { STB_WEAK } else { STB_GLOBAL };
                ((bind << 4) | sym_type, shndx, size, value)
            }
            bald_resolve_types::Definition::Section(r) => {
                let obj = &files[r.file.index()];
                let sym = &obj.symbols[r.sym.index()];
                let eff = obj.sym_shndx(r.sym.index());
                let shndx = if sym.is_abs() {
                    SHN_ABS
                } else {
                    let p = &layout.placements[r.file.index()][eff as usize];
                    if p.out_sec == DROPPED || p.out_sec == EH_FRAME_SEC {
                        SHN_ABS
                    } else if p.out_sec == MERGE_SEC {
                        let fm = &layout.merge[p.offset as usize];
                        sec_shndx[fm.outsec.index()]
                    } else {
                        sec_shndx[p.out_sec.output_index()]
                    }
                };
                let value = if sym.sym_type() == STT_TLS {
                    g.value.resolved_value() - layout.tls_vaddr
                } else {
                    g.value.resolved_value()
                };
                (
                    plain_binding(sym.st_info, layout.gnu_unique),
                    shndx,
                    sym.st_size,
                    value,
                )
            }
            bald_resolve_types::Definition::Common { size, .. } => (
                (STB_GLOBAL << 4) | STT_OBJECT,
                bss_shndx,
                size,
                g.value.resolved_value(),
            ),
            bald_resolve_types::Definition::LinkerDefined => (
                (STB_GLOBAL << 4) | STT_NOTYPE,
                SHN_ABS,
                0,
                g.value.resolved_value(),
            ),
            bald_resolve_types::Definition::Absolute(v) => {
                ((STB_GLOBAL << 4) | STT_NOTYPE, SHN_ABS, 0, v)
            }
            bald_resolve_types::Definition::WeakUndef
            | bald_resolve_types::Definition::DeferredUndef => {
                // Preserve the original GLOBAL binding for a naked strong
                // undefined symbol; genuine weak imports remain WEAK.
                let bind = if g.strong_reference().is_some() {
                    STB_GLOBAL
                } else {
                    STB_WEAK
                };
                let sym_type = dynamic
                    .dynsym_undef_overrides
                    .get(&gidx)
                    .map(|metadata| metadata.0)
                    .unwrap_or_else(|| g.unresolved_type());
                ((bind << 4) | sym_type, SHN_UNDEF, 0, 0)
            }
        };
        // Resolution already merged declaration visibility at the winner.
        let st_other = g.visibility();
        if recording && let bald_resolve_types::Definition::Section(r) = g.def {
            dynsym_slots[r.file.index()].push(SymbolSlot::new(
                r.sym,
                DynamicSymbolId::from_usize(dynsyms.len()),
            ));
        }
        dynsyms.push(Sym {
            st_name: name_off,
            st_info,
            st_other,
            st_shndx: shndx,
            st_value: value,
            st_size: size,
        });
    }
    // DSO-side aliases of copy-relocated symbols, exported at the copy.
    for &(name_off, copy_idx, sym_type, size) in dynamic.copy_aliases {
        dynsyms.push(Sym {
            st_name: name_off,
            st_info: (STB_GLOBAL << 4) | sym_type,
            st_other: 0,
            st_shndx: bss_shndx,
            st_value: dynamic.copies[copy_idx as usize].1,
            st_size: size,
        });
    }
    let dynsym = sec(dynamic.dynsym_sec);
    let narrowed_dynsyms: Vec<Sym32>;
    let bytes: &[u8] = if layout.arch.is_32bit() {
        narrowed_dynsyms = dynsyms
            .iter()
            .map(Sym32::try_from)
            .collect::<std::result::Result<_, _>>()?;
        bytemuck::cast_slice(&narrowed_dynsyms)
    } else {
        bytemuck::cast_slice(&dynsyms)
    };
    out[dynsym.offset as usize..dynsym.offset as usize + bytes.len()].copy_from_slice(bytes);
    if recording {
        cache::record_dynsym_base(cache_session, dynsym.offset);
        for (i, slots) in dynsym_slots.into_iter().enumerate() {
            if !slots.is_empty() {
                cache::record_dynsym_slots(cache_session, files[i].name, slots);
            }
        }
    }
    Ok(dynsyms)
}
