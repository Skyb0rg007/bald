//! A cold certificate that DSO load moments cannot change native ownership.
use bald_elf_types::{
    ET_REL, SHF_GROUP, SHT_GROUP, SHT_LLVM_DEPENDENT_LIBRARIES, SHT_SYMTAB, STB_GLOBAL,
};
use bald_elf64_view::{Elf64View, SymbolTable};
use bald_input_types::{GsymMeta, LazySym};
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};

#[inline(never)]
pub fn plain_native_inputs<'link, T: ExtractionInput<'link>>(
    files: &[T],
    order: &bald_resolve_scan_order::ScanOrder,
    unchecked_dsos: &[T],
) -> bool {
    // Reject ordinary dependency-bearing DSOs before inspecting any eager
    // symbol names. The certificate only helps self-contained libraries.
    if unchecked_dsos.iter().any(|file| {
        matches!(file.extraction_view(), ExtractionView::Dso(dso)
            if dso.grouped || !dso.refs.is_empty() || !dso.needed.is_empty())
    }) {
        return false;
    }
    let (mut cohort, mut last_eager) = (None, 0);
    for (index, file) in files.iter().enumerate() {
        if !file.extraction_queries_complete() || file.rank() == 0 {
            return false;
        }
        match file.extraction_view() {
            ExtractionView::Object(object) => {
                last_eager = last_eager.max(file.rank());
                if !plain_object(object) {
                    return false;
                }
            }
            ExtractionView::Summary {
                data,
                syms,
                meta,
                lazy: true,
                ..
            } => {
                if file.archive_name_len() == 0 || file.read_until() != file.rank() {
                    return false;
                }
                let this = (order.archive_start(index), file.rank());
                if let Some(old) = cohort {
                    if this != old {
                        return false;
                    }
                } else {
                    // Query once per cohort: grouped() walks to its end.
                    if order.grouped(index) {
                        return false;
                    }
                    cohort = Some(this);
                }
                if !plain_member(data, syms, meta) {
                    return false;
                }
            }
            ExtractionView::Dso(_) => {}
            ExtractionView::Summary { lazy: false, .. } => return false,
        }
    }
    // All demand is from command-line roots, earlier eager inputs, or the
    // sole archive's own closure. No later input can reopen an earlier archive.
    cohort.is_some_and(|(_, rank)| last_eager < rank)
}

/// Complete eager-object side of the ordinary strong-native certificate.
#[inline]
pub fn plain_object(object: &bald_input_types::ObjectFile<'_>) -> bool {
    object.comdat_groups.is_empty()
        && !object.section_features.has_linkonce()
        && !object.sections.iter().any(|header| {
            matches!(header.sh_type, SHT_GROUP | SHT_LLVM_DEPENDENT_LIBRARIES)
                || header.sh_flags & SHF_GROUP != 0
                || object.section_name(header).starts_with(b".gnu.lto_")
                || matches!(object.section_name(header), b".llvm.lto" | b".llvmbc")
        })
        && !object.symbols[object.first_global..].iter().any(|symbol| {
            symbol.binding() != STB_GLOBAL
                || symbol.is_common()
                || symbol.sym_type() > 2
                || object.sym_name(symbol).contains(&b'@')
        })
}

// An archive's proxy summary alone cannot rule out strong COMDAT, GNU_UNIQUE,
// or future/plugin-produced definitions. Certify only complete native ELF64LE
// relocatables, retaining the conservative path for every other shape.
#[inline]
pub fn plain_member(data: &[u8], syms: &[LazySym<'_>], meta: &[GsymMeta]) -> bool {
    syms.len() == meta.len()
        && (meta
            .first()
            .is_some_and(|row| row.flags & GsymMeta::PLAIN_NATIVE_MEMBER != 0)
            || unmarked_member(data, syms))
}

#[cold]
fn unmarked_member(data: &[u8], syms: &[LazySym<'_>]) -> bool {
    // Pre-marker cached summaries retain the same complete cold certificate.
    if syms.iter().any(|symbol| match symbol {
        LazySym::StrongDef(name) | LazySym::StrongUndef(name) => name.contains(&b'@'),
        LazySym::Def(_) | LazySym::Common(_) | LazySym::WeakUndef(_) => true,
    }) {
        return false;
    }
    let Ok(view) = Elf64View::parse(data) else {
        return false;
    };
    if view.object_type() != ET_REL {
        return false;
    }
    let names = view.section_name_table();
    let mut symbol_table = None;
    for header in view.sections() {
        if matches!(
            header.section_type(),
            SHT_GROUP | SHT_LLVM_DEPENDENT_LIBRARIES
        ) || header.flags() & SHF_GROUP != 0
        {
            return false;
        }
        let Some(name) = names.get(header.name_offset() as usize..) else {
            return false;
        };
        if name.starts_with(b".gnu.linkonce.")
            || name.starts_with(b".gnu.lto_")
            || name.starts_with(b".llvm.lto\0")
            || name.starts_with(b".llvmbc\0")
        {
            return false;
        }
        if header.section_type() == SHT_SYMTAB && symbol_table.replace(header).is_some() {
            return false;
        }
    }
    let Some(header) = symbol_table else {
        return syms.is_empty();
    };
    let Ok(table) = SymbolTable::parse(data, header) else {
        return false;
    };
    table.global_count() == syms.len()
        && table
            .globals()
            .all(|symbol| symbol.info() >> 4 == STB_GLOBAL && symbol.info() & 15 <= 2)
}

#[cfg(test)]
mod tests {
    use super::{plain_member, plain_native_inputs};
    use bald_input_types::{GsymMeta, LazySym};
    use bald_resolve_extract_types::{ExtractionInput, ExtractionView};

    fn elf(section_name: &[u8], section_type: u32, flags: u64, binding: u8) -> Vec<u8> {
        let mut names = b"\0.shstrtab\0.symtab\0".to_vec();
        let name_offset = names.len();
        names.extend_from_slice(section_name);
        names.push(0);
        let mut data = vec![0; 64 + 4 * 64 + names.len() + 48];
        data[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        data[16..18].copy_from_slice(&1u16.to_le_bytes());
        data[18..20].copy_from_slice(&62u16.to_le_bytes());
        data[20..24].copy_from_slice(&1u32.to_le_bytes());
        data[40..48].copy_from_slice(&64u64.to_le_bytes());
        data[52..54].copy_from_slice(&64u16.to_le_bytes());
        data[58..60].copy_from_slice(&64u16.to_le_bytes());
        data[60..62].copy_from_slice(&4u16.to_le_bytes());
        data[62..64].copy_from_slice(&1u16.to_le_bytes());
        let body = 64 + 4 * 64;
        data[body..body + names.len()].copy_from_slice(&names);
        let table = body + names.len();
        for (index, name, kind, offset, size, entry) in [
            (1, 1, 3, body, names.len(), 0),
            (2, 11, 2, table, 48, 24),
            (3, name_offset, section_type, 0, 0, 0),
        ] {
            let at = 64 + index * 64;
            data[at..at + 4].copy_from_slice(&(name as u32).to_le_bytes());
            data[at + 4..at + 8].copy_from_slice(&kind.to_le_bytes());
            data[at + 24..at + 32].copy_from_slice(&(offset as u64).to_le_bytes());
            data[at + 32..at + 40].copy_from_slice(&(size as u64).to_le_bytes());
            data[at + 56..at + 64].copy_from_slice(&(entry as u64).to_le_bytes());
        }
        data[64 + 2 * 64 + 44..64 + 2 * 64 + 48].copy_from_slice(&1u32.to_le_bytes());
        data[64 + 3 * 64 + 8..64 + 3 * 64 + 16].copy_from_slice(&flags.to_le_bytes());
        data[table + 24 + 4] = binding << 4;
        data
    }
    fn metadata() -> GsymMeta {
        GsymMeta {
            len: 1,
            flags: 0,
            h: 0,
            c: 0,
        }
    }

    #[test]
    fn certifies_only_complete_plain_native_summaries() {
        let data = elf(b".text", 1, 6, 1);
        assert!(plain_member(
            &data,
            &[LazySym::StrongDef(b"f")],
            &[metadata()]
        ));
        let mut marked = metadata();
        marked.flags = GsymMeta::PLAIN_NATIVE_MEMBER;
        assert!(plain_member(&data, &[LazySym::StrongDef(b"f")], &[marked]));
        assert!(!plain_member(&data, &[], &[marked]));
        assert!(plain_member(
            &data,
            &[LazySym::StrongUndef(b"f")],
            &[metadata()]
        ));
        for symbol in [
            LazySym::Def(b"f"),
            LazySym::Common(b"f"),
            LazySym::WeakUndef(b"f"),
        ] {
            assert!(!plain_member(&data, &[symbol], &[metadata()]));
        }
        assert!(!plain_member(&data, &[LazySym::StrongDef(b"f")], &[]));
        assert!(!plain_member(&data, &[], &[]));
        assert!(!plain_member(
            &data,
            &[LazySym::StrongDef(b"f@V")],
            &[metadata()]
        ));
        let mut ifunc = data.clone();
        let info = ifunc.len() - 20;
        ifunc[info] |= 10;
        assert!(!plain_member(
            &ifunc,
            &[LazySym::StrongDef(b"f")],
            &[metadata()]
        ));
    }

    #[test]
    fn rejects_group_linkonce_lto_deplibs_and_unique_ownership() {
        for (name, kind, flags, binding) in [
            (b".group".as_slice(), 17, 0, 1),
            (b".text", 1, 0x200, 1),
            (b".gnu.linkonce.t.f", 1, 6, 1),
            (b".gnu.lto_.symtab", 1, 0, 1),
            (b".llvm.lto", 1, 0, 1),
            (b".llvmbc", 1, 0, 1),
            (b".deplibs", 0x6fff_4c04, 0, 1),
            (b".text", 1, 6, 10),
        ] {
            assert!(!plain_member(
                &elf(name, kind, flags, binding),
                &[LazySym::StrongDef(b"f")],
                &[metadata()]
            ));
        }
    }

    #[test]
    fn certifies_one_real_cohort_but_not_groups_repeats_start_lib_or_multiple_archives() {
        struct Member<'a> {
            data: &'a [u8],
            name: &'a str,
            rank: u32,
            until: u32,
            archive: u32,
        }
        impl<'a> ExtractionInput<'a> for Member<'a> {
            fn rank(&self) -> u32 {
                self.rank
            }
            fn read_until(&self) -> u32 {
                self.until
            }
            fn archive_name_len(&self) -> u32 {
                self.archive
            }
            fn extraction_view(&self) -> ExtractionView<'_, 'a> {
                ExtractionView::Summary {
                    name: self.name,
                    data: self.data,
                    syms: &[],
                    meta: &[],
                    lazy: true,
                }
            }
        }
        // A known native object with no global symbol table is still a complete summary.
        let mut data = elf(b".text", 1, 6, 1);
        data[64 + 2 * 64 + 4..64 + 2 * 64 + 8].copy_from_slice(&1u32.to_le_bytes());
        let member = |name, rank, until, archive| Member {
            data: &data,
            name,
            rank,
            until,
            archive,
        };
        let check = |members: &[Member<'_>]| {
            let order = bald_resolve_scan_order::ScanOrder::new(members);
            plain_native_inputs(members, &order, members)
        };
        assert!(check(&[
            member("a.a(x)", 2, 2, 3),
            member("a.a(y)", 2, 2, 3)
        ]));
        assert!(!check(&[member("a.a(x)", 2, 4, 3)]));
        assert!(!check(&[member("x", 2, 2, 0)]));
        assert!(!check(&[member("a.a(x)", 0, 0, 3)]));
        assert!(!check(&[
            member("a.a(x)", 2, 2, 3),
            member("b.a(y)", 4, 4, 3)
        ]));
        assert!(!check(&[
            member("a.a(x)", 2, 2, 3),
            member("b.a(y)", 2, 2, 3)
        ]));
    }

    #[test]
    fn unknown_ir_foreign_encoding_and_lazy_dso_remain_conservative() {
        let mut data = elf(b".text", 1, 6, 1);
        for offset in [4, 5, 16] {
            let old = data[offset];
            data[offset] = 3;
            assert!(!plain_member(
                &data,
                &[LazySym::StrongDef(b"f")],
                &[metadata()]
            ));
            data[offset] = old;
        }
        assert!(!plain_member(b"BC\xc0\xde", &[], &[]));
        let mut retired = metadata();
        retired.flags = 64;
        assert!(!plain_member(
            &elf(b".llvm.lto", 1, 0, 1),
            &[LazySym::StrongDef(b"f")],
            &[retired]
        ));
        struct Unknown;
        impl ExtractionInput<'static> for Unknown {
            fn extraction_queries_complete(&self) -> bool {
                false
            }
            fn extraction_view(&self) -> ExtractionView<'_, 'static> {
                panic!("incomplete input must not be certified")
            }
        }
        let order = bald_resolve_scan_order::ScanOrder::new(&[] as &[Unknown]);
        assert!(!plain_native_inputs(&[Unknown], &order, &[]));
    }
    #[test]
    fn dso_preflight_covers_prior_current_and_unread_libraries() {
        use bald_dynamic::{DsoRef, DsoRefKind, SharedObject};
        use bald_input_storage::LinkStorage;
        use bald_resolve_scan_order::ScanOrder;
        enum Input<'a> {
            Member(&'a [u8], bool),
            Dso(&'a SharedObject<'a>),
        }
        impl<'a> ExtractionInput<'a> for Input<'a> {
            fn extraction_queries_complete(&self) -> bool {
                !matches!(self, Self::Member(_, false))
            }
            fn rank(&self) -> u32 {
                match self {
                    Self::Member(..) => 2,
                    Self::Dso(dso) => dso.rank,
                }
            }
            fn archive_name_len(&self) -> u32 {
                if matches!(self, Self::Member(..)) {
                    5
                } else {
                    0
                }
            }
            fn extraction_view(&self) -> ExtractionView<'_, 'a> {
                match self {
                    Self::Member(data, _) => ExtractionView::Summary {
                        name: "lib.a(x)",
                        data,
                        syms: &[],
                        meta: &[],
                        lazy: true,
                    },
                    Self::Dso(dso) => ExtractionView::Dso(dso),
                }
            }
        }
        let mut native = elf(b".text", 1, 6, 1);
        native[64 + 2 * 64 + 4..64 + 2 * 64 + 8].copy_from_slice(&1u32.to_le_bytes());
        let mut shared = native.clone();
        shared[16..18].copy_from_slice(&3u16.to_le_bytes());
        let storage = LinkStorage::new();
        let clean =
            SharedObject::parse(&storage, "lib.so".into(), "lib.so", &shared, true).unwrap();
        for position in 0..3 {
            for reason in 0..4 {
                let mut dsos = [clean.clone(), clean.clone(), clean.clone()];
                for (index, dso) in dsos.iter_mut().enumerate() {
                    dso.rank = [1, 3, 4][index];
                }
                match reason {
                    0 => {}
                    1 => dsos[position].grouped = true,
                    2 => dsos[position].needed.push(b"dependency.so"),
                    _ => dsos[position].refs.push(DsoRef {
                        symbol_index: 0,
                        variant_cc: false,
                        name: b"dependency",
                        kind: DsoRefKind::Strong,
                        sym_type: 0,
                        versioned: false,
                    }),
                }
                let files = [
                    Input::Dso(&dsos[0]),
                    Input::Member(&native, true),
                    Input::Dso(&dsos[1]),
                    Input::Dso(&dsos[2]),
                ];
                let order = ScanOrder::new(&files);
                assert_eq!(
                    crate::needed(&files, true, &order),
                    reason != 0,
                    "DSO position={position}, uncertainty={reason}"
                );
                let incomplete = [Input::Member(&native, false), Input::Dso(&dsos[1])];
                let order = ScanOrder::new(&incomplete);
                assert!(crate::needed(&incomplete, true, &order));
            }
        }
    }
}
