//! Opt-in LLVM fat objects use the embedded IR, including lazy archive members.
use anyhow::{Result, ensure};
use bald_input_scan::{is_bitcode, scan_member_retained};
use bald_input_storage::LinkStorage;
use bald_input_types::{LtoUnit, RawInput};

pub fn extract<'link>(storage: &'link LinkStorage, raw: &mut [RawInput<'link>]) -> Result<()> {
    for unit in raw {
        let (object, lazy, archive_name_len, rank) = match unit {
            RawInput::Object(object) => (
                *object,
                false,
                object.origin.archive_name_len(),
                object.origin.rank(),
            ),
            RawInput::Member(member) => (
                &*bald_input_parse::parse_object(storage, member.name, member.data)?,
                true,
                member.archive_name_len,
                member.rank,
            ),
            RawInput::Lto(_) | RawInput::Dso(_) => continue,
        };
        let Some((index, _)) = object
            .sections
            .iter()
            .enumerate()
            .find(|(_, section)| object.section_name(section) == b".llvm.lto")
        else {
            continue;
        };
        let data = object.section_bytes(index)?;
        ensure!(
            is_bitcode(data),
            "{}: .llvm.lto is not LLVM bitcode",
            object.name
        );
        let scan = scan_member_retained(storage, object.name, data)?;
        // SAFETY: the link arena owns both the payload and every borrowed table.
        *unit = RawInput::Lto(storage.with_arena(|arena| unsafe {
            arena.boxed_borrowed(LtoUnit {
                grouped: false.into(),
                archive_offset: None,
                name: object.name,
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
