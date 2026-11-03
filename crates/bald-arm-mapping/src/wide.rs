//! Cold symbol metadata for AArch64 veneers and PowerPC64 call stubs.
use bald_elf_abi::Sym;
use bald_elf_types::{Arch, STT_FUNC};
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
    let aarch64 = layout.target.arch.is_aarch64();
    if aarch64 && layout.relocations.veneers.is_empty()
        || !aarch64 && layout.dynamic.info.as_ref().is_none_or(|d| d.metadata.plt_syms.is_empty())
    {
        return Vec::new();
    }
    if !aarch64 {
        return ppc_symbols(layout, storage, resolution);
    }
    let outsecs = &layout.sections.outsecs;
    let indices = bald_layout_segments::header_indices(outsecs, &layout.sections.order);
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
    let mut targets = super::thunks::Targets::default();
    for veneer in &layout.relocations.veneers {
        targets.insert(veneer.target & !1, None);
    }
    super::thunks::target_names(&mut targets, layout, files, resolution);
    for veneer in &layout.relocations.veneers {
        let (address, target) = (veneer.address, veneer.target & !1);
        let section = if (veneer.section as usize) < outsecs.len() {
            veneer.section as usize
        } else if let Some(section) = outsecs.iter().position(|s| (s.addr..s.addr + s.size).contains(&address)) {
            section
        } else {
            continue;
        };
        let page = (target & !0xfff).wrapping_sub(address & !0xfff) as i64 >> 12;
        let literal = veneer.target & 1 == 0 && !(-(1 << 20)..(1 << 20)).contains(&page);
        let data = 16 + (address & 4);
        let size = if literal { data + 8 } else { 16 };
        let fallback = format!("0x{target:x}");
        let target_name = targets.get(&target).and_then(|name| *name).unwrap_or(fallback.as_bytes());
        let prefix = if !layout.target.lld {
            "__"
        } else if literal {
            "__AArch64LongThunk_"
        } else {
            "__AArch64ADRPThunk_"
        };
        let mut name = prefix.as_bytes().to_vec();
        name.extend_from_slice(target_name);
        if !layout.target.lld {
            name.extend_from_slice(b"_veneer");
        }
        push(section, address, size, STT_FUNC, &name);
        push(section, address, 0, 0, b"$x");
        if literal {
            push(section, address + data, 0, 0, b"$d");
        }
    }
    let strings = storage.retain(strings);
    records.into_iter().map(|(symbol, name)| (symbol, &strings[name])).collect()
}

#[cold]
fn ppc_symbols<'link>(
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
    let lld = layout.target.lld;
    let imports = &dynamic.metadata.plt_syms;
    let bytes = imports
        .iter()
        .enumerate()
        .map(|(index, id)| {
            ppc_prefix_len(index, lld) + resolution.globals[id.index()].name.len() + usize::from(notoc) * 6
        })
        .sum();
    let mut remaining = storage.with_arena(|arena| arena.slice_zeroed::<u8>(bytes));
    let mut records = Vec::with_capacity(imports.len() * if notoc { 2 } else { 1 });
    let template = Sym {
        st_name: extended,
        st_info: if lld { STT_FUNC } else { 0 },
        st_other: 0,
        st_shndx,
        st_value: 0,
        st_size: if lld { 16 } else { 0 },
    };
    let base = outsecs[plt.code].addr + plt.header_size;
    let shift = imports.len() as u64 * 16;
    for (index, global) in imports.iter().enumerate() {
        let spelling = resolution.globals[global.index()].name;
        let (ordinary, full) = ppc_name(&mut remaining, index, lld, spelling, notoc);
        let address = base + index as u64 * plt.entry_size;
        records.push((Sym { st_value: address, ..template }, ordinary));
        if notoc {
            records.push((Sym { st_value: address + shift, ..template }, full));
        }
    }
    records
}

fn ppc_prefix_len(index: usize, lld: bool) -> usize {
    if lld { 6 } else { ((usize::BITS - index.leading_zeros()).div_ceil(4) as usize).max(8) + 10 }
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
fn ppc_name<'link>(
    remaining: &mut &'link mut [u8],
    index: usize,
    lld: bool,
    spelling: &[u8],
    notoc: bool,
) -> (&'link [u8], &'link [u8]) {
    let prefix = ppc_prefix_len(index, lld);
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
