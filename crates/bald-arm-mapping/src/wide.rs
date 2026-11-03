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
    let outsecs = &layout.sections.outsecs;
    let indices = bald_layout_segments::header_indices(outsecs, &layout.sections.order);
    let (record_capacity, string_capacity, name_capacity) = if aarch64 {
        (0, 0, 0)
    } else {
        let imports = &layout.dynamic.info.as_ref().expect("PLT metadata").metadata.plt_syms;
        let prefix = if layout.target.lld { 6 } else { 18 };
        let (bytes, longest) = imports.iter().fold((0, 0), |(bytes, longest), id| {
            let len = resolution.globals[id.index()].name.len();
            (bytes + prefix + len, longest.max(prefix + len))
        });
        let copies = if layout.target.arch == Arch::Ppc64V1 { 1 } else { 2 };
        (imports.len() * copies, bytes * copies + imports.len() * (copies - 1) * 6, longest + 6)
    };
    let mut strings = Vec::with_capacity(string_capacity);
    let mut records = Vec::with_capacity(record_capacity);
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
    if aarch64 {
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
    } else if let Some(dynamic) = &layout.dynamic.info
        && let Some(plt) = dynamic.layout.plt.entries()
    {
        let count = dynamic.metadata.plt_syms.len() as u64;
        let base = outsecs[plt.code].addr + plt.header_size;
        let mut name = Vec::with_capacity(name_capacity);
        for (index, global) in dynamic.metadata.plt_syms.iter().enumerate() {
            let spelling = resolution.globals[global.index()].name;
            ppc_prefix(&mut name, index, layout.target.lld);
            name.extend_from_slice(spelling);
            let (kind, size) = if layout.target.lld { (STT_FUNC, 16) } else { (0, 0) };
            let address = base + index as u64 * plt.entry_size;
            push(plt.code.index(), address, size, kind, &name);
            if layout.target.arch != Arch::Ppc64V1 {
                name.extend_from_slice(b".notoc");
                push(plt.code.index(), address + count * 16, size, kind, &name);
            }
        }
    }
    let strings = storage.retain(strings);
    records.into_iter().map(|(symbol, name)| (symbol, &strings[name])).collect()
}

/// GNU's group ordinal is padded to eight digits without truncating wider values.
fn ppc_prefix(name: &mut Vec<u8>, mut index: usize, lld: bool) {
    name.clear();
    if lld {
        name.extend_from_slice(b"__plt_");
        return;
    }
    let mut digits = [b'0'; 2 * size_of::<usize>()];
    let mut at = digits.len();
    while index != 0 {
        at -= 1;
        digits[at] = b"0123456789abcdef"[index & 15];
        index >>= 4;
    }
    name.extend_from_slice(&digits[at.min(digits.len() - 8)..]);
    name.extend_from_slice(b".plt_call.");
}

#[cfg(test)]
mod tests {
    #[test]
    fn ppc_stub_prefix_keeps_minimum_width_and_full_hex_value() {
        let mut name = Vec::new();
        for (index, expected) in [
            (0, b"00000000.plt_call.".as_slice()),
            (0x1a, b"0000001a.plt_call.".as_slice()),
            (0xffff_ffff, b"ffffffff.plt_call.".as_slice()),
        ] {
            super::ppc_prefix(&mut name, index, false);
            assert_eq!(name, expected);
        }
        #[cfg(target_pointer_width = "64")]
        {
            super::ppc_prefix(&mut name, 0x1234_5678_9abc_def0, false);
            assert_eq!(name, b"123456789abcdef0.plt_call.");
            super::ppc_prefix(&mut name, usize::MAX, false);
            assert_eq!(name, b"ffffffffffffffff.plt_call.");
        }
        super::ppc_prefix(&mut name, usize::MAX, true);
        assert_eq!(name, b"__plt_");
    }
}
