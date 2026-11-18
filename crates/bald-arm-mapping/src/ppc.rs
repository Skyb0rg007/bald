//! Metadata for PPC32 imports and PPC range-extension / IFUNC call stubs.
use bald_elf_abi::Sym;
use bald_elf_types::{Arch, STT_FUNC};
use bald_got_types::GotTarget;
use bald_input_storage::LinkStorage;
use bald_input_types::FileRef;
use bald_layout_types::Layout;
use bald_resolve_types::Resolution;

#[cold]
pub(super) fn symbols<'link>(
    layout: &Layout<'link>,
    storage: &'link LinkStorage,
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
) -> Vec<(Sym, &'link [u8])> {
    let ppc32 = layout.target.arch == Arch::Ppc32;
    if layout.relocations.veneers.is_empty()
        && layout.synthetic.iplt.keys.is_empty()
        && (!ppc32 || layout.dynamic.info.as_ref().is_none_or(|d| d.metadata.plt_syms.is_empty()))
    {
        return Vec::new();
    }
    let indices = bald_layout_segments::header_indices(&layout.sections.outsecs, &layout.sections.order);
    let mut strings = Vec::new();
    let mut records = Vec::new();
    let mut push = |section: usize, address: u64, size: u64, prefix: &[u8], name: &[u8], kind: u8| {
        let (st_shndx, extended) = bald_layout_placement::symbol_section(indices[section]);
        let start = strings.len();
        strings.extend_from_slice(prefix);
        strings.extend_from_slice(name);
        records.push((
            Sym { st_name: extended, st_info: kind, st_other: 0, st_shndx, st_value: address, st_size: size },
            start..strings.len(),
        ));
    };
    // GNU ld's `emit_stub_syms` defaults to `--emit-relocs` or PIC output.
    // Its marks are linker-defined, so untyped and unsized.
    let pic = layout.image.pie || layout.dynamic.info.as_ref().is_some_and(|d| d.metadata.shared);
    if ppc32
        && let Some(dynamic) = &layout.dynamic.info
        && let Some(plt) = dynamic.layout.plt.entries()
        && (layout.target.lld || pic || !layout.relocations.emit_relocs.is_empty())
    {
        let base = layout.sections.outsecs[plt.code].addr + plt.header_size;
        let prefix = if pic { b"00008000.got2.plt_pic32.".as_slice() } else { b"00000000.plt_call32." };
        let (kind, size) = if layout.target.lld { (STT_FUNC, plt.entry_size) } else { (bald_elf_types::STT_NOTYPE, 0) };
        for (i, id) in dynamic.metadata.plt_syms.iter().enumerate() {
            let name = resolution.globals[id.index()].name();
            push(plt.code.index(), base + i as u64 * plt.entry_size, size, prefix, name, kind);
        }
    }
    if let Some(iplt) = layout.synthetic.ifunc_sections {
        let base = layout.sections.outsecs[iplt.iplt].addr;
        let count = layout.synthetic.iplt.keys.len() as u64;
        for (i, key) in layout.synthetic.iplt.keys.iter().enumerate() {
            let name = match *key {
                GotTarget::Global(id) => resolution.globals[id.index()].name(),
                GotTarget::Local(file, sym) => files[file.index()].sym_name(&files[file.index()].symbols[sym.index()]),
            };
            let prefix = if layout.target.lld { b"__plt_".as_slice() } else { b"00000000.plt_call." };
            if ppc32 {
                push(iplt.iplt.index(), base + i as u64 * 36, 36, prefix, name, STT_FUNC);
            } else if layout.target.arch == Arch::Ppc64V1 {
                push(iplt.iplt.index(), base + i as u64 * 16, 16, prefix, name, STT_FUNC);
            } else {
                for (shift, prefix) in [
                    (0, b"__iplt_".as_slice()),
                    (bald_elf_ppc64::iplt_toc_shift(count), prefix),
                    (bald_elf_ppc64::iplt_notoc_shift(count), b"__plt_notoc_"),
                ] {
                    push(iplt.iplt.index(), base + shift + i as u64 * 16, 16, prefix, name, STT_FUNC);
                }
            }
        }
    }
    if !layout.relocations.veneers.is_empty() {
        let mut targets = super::thunks::Targets::default();
        for veneer in &layout.relocations.veneers {
            let target = if ppc32 { veneer.target } else { bald_elf_ppc64::thunk_parts(veneer.target).0 };
            targets.insert(target, None);
        }
        super::thunks::target_names(&mut targets, layout, files, resolution);
        // TOC callers branch to a function's local entry, past the prologue.
        // Only PPC64 veneer links need this additional sparse-name pass.
        if !ppc32 && layout.target.arch != Arch::Ppc64V1 {
            local_entry_names(&mut targets, layout, files, resolution);
        }
        for veneer in &layout.relocations.veneers {
            let target = if ppc32 { veneer.target } else { bald_elf_ppc64::thunk_parts(veneer.target).0 };
            let fallback = format!("0x{target:x}");
            let name = targets.get(&target).and_then(|n| *n).unwrap_or(fallback.as_bytes());
            let section = if (veneer.section as usize) < indices.len() {
                veneer.section as usize
            } else if let Some(i) =
                layout.sections.outsecs.iter().position(|s| (s.addr..s.addr + s.size).contains(&veneer.address))
            {
                i
            } else {
                continue;
            };
            let size = if ppc32 {
                32
            } else {
                let (to, kind) = bald_elf_ppc64::thunk_parts(veneer.target);
                let policy = bald_elf_ppc64::ThunkPolicy {
                    toc: layout.synthetic.ppc64_toc,
                    power10: layout.target.ppc64_power10_stubs,
                    save_restore: layout.synthetic.ppc64_save_restore,
                };
                (if let Some(len) = bald_output_plt_ppc64::copied_helper_len(to, kind, policy) {
                    len
                } else if layout.target.arch == Arch::Ppc64V1 {
                    bald_output_plt_ppc64::v1::thunk_code(veneer.address, to, 0).1
                } else {
                    bald_output_plt_ppc64::thunk_code_with_policy_in::<bald_elf_ppc64::V2>(
                        veneer.address,
                        to,
                        kind,
                        policy,
                    )
                    .1
                }) as u64
            };
            let prefix = if layout.target.lld { b"__long_branch_".as_slice() } else { b"00000000.long_branch." };
            push(section, veneer.address, size, prefix, name, STT_FUNC);
        }
    }
    let strings = storage.retain(strings);
    records.into_iter().map(|(sym, name)| (sym, &strings[name])).collect()
}

fn local_entry_names<'link>(
    targets: &mut super::thunks::Targets<'link>,
    layout: &Layout<'link>,
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
) {
    for global in &resolution.globals {
        if let bald_resolve_types::Definition::Section(origin) = global.def {
            let sym = &files[origin.file.index()].symbols[origin.sym.index()];
            if let Some(offset) = bald_elf_ppc64::local_entry_offset(sym.st_other)
                && offset != 0
                && let Some(value) = global.value()
                && let Some(name) = targets.get_mut(&value.wrapping_add(offset))
            {
                name.get_or_insert(global.name());
            }
        }
    }
    for (file, object) in files.iter().enumerate() {
        for (index, sym) in object.symbols[..object.first_global].iter().enumerate() {
            if sym.sym_type() == STT_FUNC
                && let Some(offset) = bald_elf_ppc64::local_entry_offset(sym.st_other)
                && offset != 0
                && layout.symbols.symbol_flags[file][index] & bald_input_types::symbol_flags::DISCARDED == 0
                && let Some(name) =
                    targets.get_mut(&layout.symbols.values[file][index].resolved_value().wrapping_add(offset))
            {
                name.get_or_insert(object.sym_name(sym));
            }
        }
    }
}
