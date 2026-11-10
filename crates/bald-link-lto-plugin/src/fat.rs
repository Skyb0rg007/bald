//! Opt-in LLVM fat objects use the embedded IR, including lazy archive members.
use anyhow::{Result, ensure};
use bald_input_scan::{is_bitcode, scan_member_retained};
use bald_input_storage::LinkStorage;
use bald_input_types::{LtoUnit, RawInput};

/// LLVMgold may be supplied through an alias or a versioned shared object.
pub fn llvm_plugin(path: &str) -> bool {
    let path = std::path::Path::new(path);
    let named = |path: &std::path::Path| {
        path.file_name().and_then(|name| name.to_str()).is_some_and(|name| name.starts_with("LLVMgold."))
    };
    named(path) || path.canonicalize().is_ok_and(|path| named(&path))
}

pub fn extract<'link>(storage: &'link LinkStorage, raw: &mut [RawInput<'link>]) -> Result<()> {
    for unit in raw {
        let (name, bytes, lazy, archive_name_len, rank) = match unit {
            RawInput::Object(object) => {
                (object.name, object.data, false, object.origin.archive_name_len(), object.origin.rank())
            }
            RawInput::Member(member) => (member.name, member.data, true, member.archive_name_len, member.rank),
            RawInput::Lto(_) | RawInput::Dso(_) => continue,
        };
        let Some(data) = bald_input_scan::fat::bitcode(bytes) else {
            continue;
        };
        ensure!(is_bitcode(data), "{name}: .llvm.lto is not LLVM bitcode");
        let scan = scan_member_retained(storage, name, data)?;
        // SAFETY: the link arena owns both the payload and every borrowed table.
        *unit = RawInput::Lto(storage.with_arena(|arena| unsafe {
            arena.boxed_borrowed(LtoUnit {
                read_until: 0,
                has_object_only: false,
                grouped: false.into(),
                archive_offset: None,
                name,
                archive_name_len,
                rank,
                data,
                syms: scan.summary_known.then_some(scan.symbols),
                meta: scan.metadata,
                lazy,
            })
        }));
    }
    Ok(())
}

/// An unclaimed ELF LTO member, at a gap in the retained pre-plugin input list.
pub struct Pending<'link> {
    pub position: usize,
    pub unit: &'link LtoUnit<'link>,
}

/// Preserve unused GCC fat members for the native post-plugin archive rescan.
pub fn native_member<'link>(storage: &'link LinkStorage, unit: &LtoUnit<'link>) -> Result<Option<RawInput<'link>>> {
    if is_bitcode(unit.data) {
        return Ok(None);
    }
    let scan = bald_input_scan::scan_elf_member(storage, unit.name, unit.data)?;
    if scan.symbols.iter().any(|symbol| {
        matches!(
            symbol,
            bald_input_types::LazySym::StrongDef(b"__gnu_lto_slim")
                | bald_input_types::LazySym::Def(b"__gnu_lto_slim")
                | bald_input_types::LazySym::StrongUndef(b"__gnu_lto_slim")
                | bald_input_types::LazySym::WeakUndef(b"__gnu_lto_slim")
                | bald_input_types::LazySym::Common(b"__gnu_lto_slim")
        )
    }) {
        return Ok(None);
    }
    let member = bald_input_types::MemberUnit {
        grouped: unit.grouped.load(std::sync::atomic::Ordering::Relaxed).into(),
        has_deplibs: scan.has_deplibs,
        name: unit.name,
        archive_name_len: unit.archive_name_len,
        rank: unit.rank,
        read_until: unit.rank.into(),
        data: unit.data,
        syms: scan.symbols,
        meta: scan.metadata,
    };
    // SAFETY: the arena owns all input bytes and the retained symbol tables.
    Ok(Some(RawInput::Member(storage.with_arena(|arena| unsafe { arena.boxed_borrowed(member) }))))
}

/// A selected member whose IR was declined has already been loaded. Keep its
/// native fallback eager, so replay barriers cannot strand it as a lazy name.
pub fn selected_native<'link>(
    storage: &'link LinkStorage,
    unit: &'link LtoUnit<'link>,
    extracted: u32,
) -> Result<RawInput<'link>> {
    if native_member(storage, unit)?.is_none() {
        return Ok(RawInput::Lto(unit));
    }
    let object = bald_input_parse::parse_object(storage, unit.name, unit.data)?;
    object.origin = object
        .origin
        .with_archive_name_len(unit.archive_name_len)
        .with_rank(unit.rank)
        .with_extraction_order(extracted);
    Ok(RawInput::Object(object))
}
