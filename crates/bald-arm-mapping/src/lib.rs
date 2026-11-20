//! Mapping symbols for the 32-bit ARM code no input object describes: the
//! erratum stubs, the PLT, the IFUNC stubs and the range-extension thunks. GNU ld marks its
//! veneers and PLT the same way, so a disassembler (or a debugger setting a
//! breakpoint) decodes ARM code, Thumb code and literal words in each as
//! what they are, rather than in the state of the code before them.
mod ppc;
mod thunks;
mod wide;

use bald_aarch64_errata_types::PatchKind;
use bald_elf_arm::branch::{ThunkStyle, thunk_mapping};
use bald_elf_types::SHF_EXECINSTR;
use bald_input_types::FileRef;
use bald_layout_types::Layout;
use bald_resolve_types::Resolution;

/// PLT0 is ARM code with a literal word after its four instructions.
const PLT0: [(u64, &[u8]); 2] = [(0, b"$a"), (16, b"$d")];
/// Each entry opens with a Thumb `bx pc; nop` and goes on in ARM state.
const PLT_ENTRY: [(u64, &[u8]); 2] = [(0, b"$t"), (4, b"$a")];
/// An IFUNC stub: three ARM instructions and the slot's offset.
const IPLT_ENTRY: [(u64, &[u8]); 2] = [(0, b"$a"), (12, b"$d")];

/// Add the mapping symbols: `$a` for the ARM erratum stubs (VFP11 veneers,
/// `--fix-v4bx-interworking` glue) and `$t` for the Thumb ones (STM32L4xx
/// veneers, Cortex-A8 stubs), and the runs of each PLT entry and thunk.
/// Named thunk functions and mappings join `.symtab` last among the locals,
/// so `--emit-relocs` entries naming a global move past them. Like the
/// reference linkers, synthetic records survive -x and retain files; a
/// stripped image without retained relocations receives no records.
pub fn map_stubs<'link>(
    layout: &mut Layout<'link>,
    storage: &'link bald_input_storage::LinkStorage,
    (files, resolution): (&[FileRef<'link>], &Resolution<'link>),
    emit_symtab: bool,
) {
    if !emit_symtab {
        return;
    }
    if layout.target.arch.is_aarch64()
        || layout.target.arch.is_ppc64()
        || layout.target.arch == bald_elf_types::Arch::Ppc32
    {
        let mut symbols = if layout.target.arch == bald_elf_types::Arch::Ppc32 {
            Vec::new()
        } else {
            wide::symbols(layout, storage, files, resolution)
        };
        if !layout.target.arch.is_aarch64() {
            symbols.push(ppc::symbols(layout, storage, files, resolution));
        }
        append_symbols(layout, storage, symbols);
        return;
    }
    if !layout.target.arch.is_arm() {
        return;
    }
    let outsecs = &layout.sections.outsecs;
    // Each run: (address, name, the output section holding it if known).
    let mut runs: Vec<(u64, &'static [u8], Option<usize>)> = Vec::new();
    for patch in &layout.relocations.erratum_patches {
        let name: &'static [u8] = match patch.kind {
            PatchKind::PpcGot(_) => continue,
            PatchKind::Vfp11 | PatchKind::V4bx => b"$a",
            PatchKind::Stm32l4xx | PatchKind::Moved => b"$t",
        };
        runs.push((patch.stub, name, Some(patch.section as usize)));
    }
    let style = ThunkStyle::new(
        layout.target.arm_cpu_arch,
        layout.target.arm_m_profile,
        layout.image.pie || layout.dynamic.shared || layout.target.arm.pic_veneer,
    )
    .without_literals(layout.sections.outsecs.iter().any(|s| s.flags & 0x2000_0000 != 0));
    for veneer in &layout.relocations.veneers {
        for &(offset, name) in thunk_mapping(veneer.target, style) {
            runs.push((veneer.address + offset, name, Some(veneer.section as usize)));
        }
    }
    if let Some(plt) = outsecs.iter().position(|s| &*s.name == b".plt")
        && outsecs[plt].size >= 20
    {
        let (addr, size) = (outsecs[plt].addr, outsecs[plt].size);
        if layout.metadata.arm_thumb(layout.target.arch) {
            runs.extend([
                (addr, b"$t".as_slice(), Some(plt)),
                (addr + 12, b"$d".as_slice(), Some(plt)),
                (addr + 32, b"$t".as_slice(), Some(plt)),
            ]);
        } else {
            let stride = if layout.target.arm.long_plt { 20 } else { 16 };
            let entries = (size - 20) / stride;
            let marks = PLT0
                .iter()
                .copied()
                .chain((0..entries).flat_map(|i| PLT_ENTRY.map(|(at, name)| (20 + i * stride + at, name))));
            runs.extend(marks.map(|(at, name)| (addr + at, name, Some(plt))));
        }
    }
    if let Some(iplt) = outsecs.iter().position(|s| &*s.name == b".iplt") {
        let addr = outsecs[iplt].addr;
        if layout.metadata.arm_thumb(layout.target.arch) {
            runs.push((addr, b"$t", Some(iplt)));
        } else {
            let marks = (0..outsecs[iplt].size / 16)
                .flat_map(|i| IPLT_ENTRY.map(|(at, name)| (addr + i * 16 + at, name, Some(iplt))));
            runs.extend(marks);
        }
    }
    if runs.is_empty() && layout.relocations.veneers.is_empty() {
        return;
    }
    let shndx = bald_layout_segments::header_indices(outsecs, &layout.sections.order);
    let mut symbols = thunks::symbols(layout, storage, files, resolution, style, &shndx);
    symbols.reserve(runs.len());
    for (at, name, own) in runs {
        let own = own.filter(|&own| own < outsecs.len());
        let Some(section) = own.or_else(|| {
            outsecs.iter().position(|s| s.flags & SHF_EXECINSTR != 0 && (s.addr..s.addr + s.size).contains(&at))
        }) else {
            continue;
        };
        let (st_shndx, index) = bald_layout_placement::symbol_section(shndx[section]);
        let symbol = bald_elf_abi::Sym {
            st_name: index,
            st_info: 0, // STB_LOCAL, STT_NOTYPE
            st_other: 0,
            st_shndx,
            st_value: at,
            st_size: 0,
        };
        symbols.push((symbol, name));
    }
    append_symbols(layout, storage, vec![symbols]);
}

fn append_symbols<'link>(
    layout: &mut Layout<'link>,
    storage: &'link bald_input_storage::LinkStorage,
    chunks: Vec<Vec<(bald_elf_abi::Sym, &'link [u8])>>,
) {
    let mut chunks = chunks;
    chunks.retain(|chunk| !chunk.is_empty());
    if chunks.is_empty() {
        return;
    }
    let symtab = &layout.symbols.symtab;
    let first_global = 1 + symtab.local_chunks.iter().map(|c| c.len()).sum::<usize>() as u64;
    let added = chunks.iter().map(Vec::len).sum::<usize>() as u64;
    for table in &mut layout.relocations.emit_relocs {
        for rela in &mut table.entries {
            let sym = u64::from(rela.sym());
            if sym >= first_global {
                rela.r_info = ((sym + added) << 32) | u64::from(rela.rtype());
            }
        }
    }
    let symtab = &mut layout.symbols.symtab;
    for symbols in chunks {
        if symtab.local_idxs.len() == symtab.local_chunks.len() && !symtab.local_idxs.is_empty() {
            symtab.local_idxs.push(&[]);
        }
        // SAFETY: metadata teardown drops owned containers without reading borrowed input.
        symtab.local_chunks.push(unsafe { storage.retain_borrowed(symbols) }.as_slice());
    }
}
