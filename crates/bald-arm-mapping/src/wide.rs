//! Cold symbol metadata for AArch64 veneers and PowerPC64 call stubs.
use bald_elf_abi::Sym;
use bald_elf_types::{Arch, STT_FUNC};
use bald_input_storage::LinkStorage;
use bald_input_types::{FileRef, GlobalId};
use bald_layout_types::Layout;
use bald_resolve_types::Resolution;

/// One chunk's names and the records naming ranges of them.
type Part = (Vec<u8>, Vec<(Sym, std::ops::Range<usize>)>);

#[cold]
pub(super) fn symbols<'link>(
    layout: &Layout<'link>,
    storage: &'link LinkStorage,
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
) -> Vec<(Sym, &'link [u8])> {
    let aarch64 = layout.target.arch.is_aarch64();
    if aarch64 && layout.relocations.veneers.is_empty()
        || !aarch64 && layout.dynamic.info.as_ref().is_none_or(|d| d.metadata.plt_syms.is_empty())
    {
        return Vec::new();
    }
    if !aarch64 {
        return if layout.target.lld {
            ppc_symbols::<true>(layout, storage, resolution)
        } else {
            ppc_symbols::<false>(layout, storage, resolution)
        };
    }
    let outsecs = &layout.sections.outsecs;
    let indices = bald_layout_segments::header_indices(outsecs, &layout.sections.order);
    let mut targets = super::thunks::Targets::default();
    let mut pads = Vec::new();
    for veneer in &layout.relocations.veneers {
        targets.insert(veneer.target & !1, None);
        if veneer.target & 1 != 0 {
            pads.push((veneer.address, veneer.target & !1));
        }
    }
    super::thunks::target_names(&mut targets, layout, files, resolution);
    // A range veneer targets the pad, but keeps its function's spelling.
    for (address, target) in pads {
        let name = targets.get(&target).copied().flatten();
        if let Some(slot) = targets.get_mut(&address) {
            *slot = name;
        }
    }
    use rayon::prelude::*;
    // Millions of veneers: name chunks in parallel, then join them in order.
    let parts: Vec<Part> = (layout.relocations.veneers.par_chunks(1 << 13))
        .map(|veneers| {
            let mut strings = Vec::new();
            let mut records = Vec::new();
            let mut push = |section: usize, address: u64, size: u64, kind: u8, name: &[u8]| {
                let Some(&index) = indices.get(section) else { return };
                let (st_shndx, extended) = bald_layout_placement::symbol_section(index);
                let start = strings.len();
                strings.extend_from_slice(name);
                records.push((
                    Sym { st_name: extended, st_info: kind, st_other: 0, st_shndx, st_value: address, st_size: size },
                    start..strings.len(),
                ));
            };
            let mut name = Vec::new();
            for veneer in veneers {
                let (address, target) = (veneer.address, veneer.target & !1);
                let section = if (veneer.section as usize) < outsecs.len() {
                    veneer.section as usize
                } else if let Some(section) = outsecs.iter().position(|s| (s.addr..s.addr + s.size).contains(&address))
                {
                    section
                } else {
                    continue;
                };
                let page = (target & !0xfff).wrapping_sub(address & !0xfff) as i64 >> 12;
                let pad = veneer.target & 1 != 0;
                let far = !pad && !(-(1 << 20)..(1 << 20)).contains(&page);
                let pic = layout.image.pie || layout.dynamic.shared || layout.target.arm.pic_veneer;
                let absolute = layout.target.lld && !pic && !pad;
                let xo = (far || absolute) && outsecs[section].flags & 0x2000_0000 != 0;
                let literal = (far || absolute) && !xo;
                let data = if absolute { 8 } else { 16 + (address & 4) };
                let size = if xo {
                    bald_aarch64_encoding::thunk::xo_size(pic)
                } else if literal {
                    data + 8
                } else {
                    16
                };
                let prefix = if !layout.target.lld {
                    "__"
                } else if pad {
                    "__AArch64BTIThunk_"
                } else if xo {
                    if pic { "__AArch64LongThunk_" } else { "__AArch64AbsXOLongThunk_" }
                } else if absolute {
                    "__AArch64AbsLongThunk_"
                } else if literal {
                    "__AArch64LongThunk_"
                } else {
                    "__AArch64ADRPThunk_"
                };
                // Format the address only for an unnamed target, into one buffer.
                name.clear();
                name.extend_from_slice(prefix.as_bytes());
                match targets.get(&target).and_then(|name| *name) {
                    Some(target_name) => name.extend_from_slice(target_name),
                    // lld names a section symbol's thunk with its empty name.
                    None if layout.target.lld => {}
                    None => {
                        use std::io::Write as _;
                        let _ = write!(name, "0x{target:x}");
                    }
                }
                if !layout.target.lld {
                    name.extend_from_slice(if pad { b"_bti_veneer" } else { b"_veneer" });
                }
                push(section, address, size, STT_FUNC, &name);
                push(section, address, 0, 0, b"$x");
                if literal {
                    push(section, address + data, 0, 0, b"$d");
                }
            }
            (strings, records)
        })
        .collect();
    let mut strings = Vec::with_capacity(parts.iter().map(|(strings, _)| strings.len()).sum());
    let mut records = Vec::with_capacity(parts.iter().map(|(_, records)| records.len()).sum());
    for (part, part_records) in parts {
        let base = strings.len();
        strings.extend_from_slice(&part);
        records.extend(part_records.into_iter().map(|(symbol, name)| (symbol, base + name.start..base + name.end)));
    }
    let strings = storage.retain(strings);
    records.into_iter().map(|(symbol, name)| (symbol, &strings[name])).collect()
}

fn ppc_symbols<'link, const LLD: bool>(
    layout: &Layout<'link>,
    storage: &'link LinkStorage,
    resolution: &Resolution<'link>,
) -> Vec<(Sym, &'link [u8])> {
    let Some(dynamic) = &layout.dynamic.info else { return Vec::new() };
    let Some(plt) = dynamic.layout.plt.entries() else { return Vec::new() };
    let outsecs = &layout.sections.outsecs;
    let indices = bald_layout_segments::header_indices(outsecs, &layout.sections.order);
    let Some(&section) = indices.get(plt.code.index()) else { return Vec::new() };
    let (st_shndx, extended) = bald_layout_placement::symbol_section(section);
    let notoc = layout.target.arch != Arch::Ppc64V1;
    let lld = LLD;
    let imports = &dynamic.metadata.plt_syms;
    let template = Sym {
        st_name: extended,
        st_info: if lld { STT_FUNC } else { 0 },
        st_other: 0,
        st_shndx,
        st_value: 0,
        st_size: if lld { 16 } else { 0 },
    };
    let base = outsecs[plt.code].addr + plt.header_size;
    if LLD {
        ppc_imports::<true, false>(storage, imports, resolution, notoc, template, base, plt.entry_size)
    } else if imports.len().saturating_sub(1) <= u32::MAX as usize {
        ppc_imports::<false, true>(storage, imports, resolution, notoc, template, base, plt.entry_size)
    } else {
        ppc_imports::<false, false>(storage, imports, resolution, notoc, template, base, plt.entry_size)
    }
}

#[inline]
fn ppc_imports<'link, const LLD: bool, const SMALL: bool>(
    storage: &'link LinkStorage,
    imports: &[GlobalId],
    resolution: &Resolution<'_>,
    notoc: bool,
    template: Sym,
    base: u64,
    entry_size: u64,
) -> Vec<(Sym, &'link [u8])> {
    let lld = LLD;
    let prefix = |index| if SMALL { 18 } else { ppc_prefix_len(index, lld) };
    let bytes = if LLD || SMALL {
        imports.iter().map(|id| resolution.globals[id.index()].name().len()).sum::<usize>()
            + imports.len() * (if LLD { 6 } else { 18 } + usize::from(notoc) * 6)
    } else {
        imports
            .iter()
            .enumerate()
            .map(|(index, id)| prefix(index) + resolution.globals[id.index()].name().len() + usize::from(notoc) * 6)
            .sum()
    };
    let mut remaining = storage.with_arena(|arena| arena.slice_zeroed::<u8>(bytes));
    let shift = imports.len() as u64 * 16;
    if notoc {
        imports
            .iter()
            .enumerate()
            .flat_map(|(index, global)| {
                let spelling = resolution.globals[global.index()].name();
                let (ordinary, full) = ppc_name_with_prefix(&mut remaining, index, lld, spelling, true, prefix(index));
                let address = base + index as u64 * entry_size;
                [
                    (Sym { st_value: address, ..template }, ordinary),
                    (Sym { st_value: address + shift, ..template }, full),
                ]
            })
            .collect()
    } else {
        imports
            .iter()
            .enumerate()
            .map(|(index, global)| {
                let spelling = resolution.globals[global.index()].name();
                let (ordinary, _) = ppc_name_with_prefix(&mut remaining, index, lld, spelling, false, prefix(index));
                (Sym { st_value: base + index as u64 * entry_size, ..template }, ordinary)
            })
            .collect()
    }
}

fn ppc_prefix_len(index: usize, lld: bool) -> usize {
    if lld {
        6
    } else if index <= u32::MAX as usize {
        18
    } else {
        (usize::BITS - index.leading_zeros()).div_ceil(4) as usize + 10
    }
}

/// GNU's group ordinal has a minimum width of eight, preserving every high digit.
fn ppc_prefix(name: &mut [u8], mut index: usize, lld: bool) {
    if lld {
        name.copy_from_slice(b"__plt_");
        return;
    }
    let digits = name.len() - 10;
    name[..digits].fill(b'0');
    let mut at = digits;
    while index != 0 {
        at -= 1;
        name[at] = b"0123456789abcdef"[index & 15];
        index >>= 4;
    }
    name[digits..].copy_from_slice(b".plt_call.");
}

/// Ordinary and NOTOC names share initialized bytes; `.strtab` still emits
/// each borrowed name independently, with its own terminating NUL.
#[inline]
fn ppc_name_with_prefix<'link>(
    remaining: &mut &'link mut [u8],
    index: usize,
    lld: bool,
    spelling: &[u8],
    notoc: bool,
    prefix: usize,
) -> (&'link [u8], &'link [u8]) {
    let base = prefix + spelling.len();
    let (name, rest) = std::mem::take(remaining).split_at_mut(base + usize::from(notoc) * 6);
    *remaining = rest;
    ppc_prefix(&mut name[..prefix], index, lld);
    name[prefix..base].copy_from_slice(spelling);
    if notoc {
        name[base..].copy_from_slice(b".notoc");
    }
    (&name[..base], name)
}

#[cfg(test)]
fn ppc_name<'link>(
    remaining: &mut &'link mut [u8],
    index: usize,
    lld: bool,
    spelling: &[u8],
    notoc: bool,
) -> (&'link [u8], &'link [u8]) {
    ppc_name_with_prefix(remaining, index, lld, spelling, notoc, ppc_prefix_len(index, lld))
}

#[cfg(test)]
mod tests {
    #[test]
    fn ppc_stub_prefix_keeps_minimum_width_and_full_hex_value() {
        let mut name = [0; 2 * size_of::<usize>() + 10];
        let mut check = |index, lld, expected: &[u8]| {
            let prefix = &mut name[..super::ppc_prefix_len(index, lld)];
            super::ppc_prefix(prefix, index, lld);
            assert_eq!(prefix, expected);
        };
        for (index, expected) in [
            (0, b"00000000.plt_call.".as_slice()),
            (0x1a, b"0000001a.plt_call.".as_slice()),
            (0xffff_ffff, b"ffffffff.plt_call.".as_slice()),
        ] {
            check(index, false, expected);
        }
        #[cfg(target_pointer_width = "64")]
        {
            check(0x1_0000_0000, false, b"100000000.plt_call.");
            check(0x1234_5678_9abc_def0, false, b"123456789abcdef0.plt_call.");
            check(usize::MAX, false, b"ffffffffffffffff.plt_call.");
        }
        check(usize::MAX, true, b"__plt_");
    }

    #[test]
    fn overlapping_ppc_names_keep_exact_independent_string_table_entries() {
        let storage = bald_input_storage::LinkStorage::new();
        let mut remaining = storage.with_arena(|arena| arena.slice_zeroed::<u8>(128));
        let (base, notoc) = super::ppc_name(&mut remaining, 0x1a, false, b"foo", true);
        let (lld, same) = super::ppc_name(&mut remaining, usize::MAX, true, b"f\xff", false);
        assert_eq!(base.as_ptr(), notoc.as_ptr());
        assert_eq!(lld, same);
        #[cfg(target_pointer_width = "64")]
        {
            let (wide, full) = super::ppc_name(&mut remaining, 0x1_0000_0000, false, b"f", true);
            assert_eq!(wide, b"100000000.plt_call.f");
            assert_eq!(full, b"100000000.plt_call.f.notoc");
            assert_eq!(wide.as_ptr(), full.as_ptr());
        }
        assert_eq!(base, b"0000001a.plt_call.foo");
        assert_eq!(notoc, b"0000001a.plt_call.foo.notoc");
        let mut strtab = Vec::new();
        for name in [base, notoc, lld] {
            strtab.extend_from_slice(name);
            strtab.push(0);
        }
        assert_eq!(
            strtab,
            b"0000001a.plt_call.foo\0"
                .iter()
                .chain(b"0000001a.plt_call.foo.notoc\0")
                .chain(b"__plt_f\xff\0")
                .copied()
                .collect::<Vec<_>>()
        );
    }
}
