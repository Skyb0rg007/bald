//! Optional content/geometry overrides. Ordinary inputs allocate no map.
use anyhow::{Context, Result};
use bald_elf_abi::Shdr;
use bald_elf_types::SHF_COMPRESSED;
use bald_input_storage::LinkStorage;
use rustc_hash::FxHashMap;

type Overrides<'link> = FxHashMap<u32, (&'link [u8], u64)>;
pub struct Inputs<'link> {
    pub data: &'link [u8],
    pub headers: &'link [Shdr],
    pub names: &'link [u8],
    pub elf32: bool,
    pub lld: bool,
    pub has_rewrites: bool,
}

pub fn parse<'link>(
    storage: &'link LinkStorage,
    name: &str,
    inputs: Inputs<'link>,
) -> Result<Option<&'link Overrides<'link>>> {
    if !inputs.has_rewrites {
        return Ok(None);
    }
    let mut sections = FxHashMap::default();
    for (index, header) in inputs.headers.iter().enumerate() {
        let tail = inputs.names.get(header.sh_name as usize..).unwrap_or_default();
        // As in bfd, a legacy .zdebug section is compressed only when it
        // starts with its "ZLIB" header; an empty or raw one stays as it is.
        let legacy = tail.starts_with(b".zdebug_")
            && crate::section_data(inputs.data, inputs.headers, index, name)?
                .get(..4)
                .is_some_and(|magic| magic == b"ZLIB");
        let compressed = header.sh_flags & SHF_COMPRESSED != 0 || legacy;
        // HdrSym counts records and bytes in each object's string table.
        // Preserve those bases by concatenating records without alignment gaps.
        let stabs_alignment = if !inputs.lld && tail.starts_with(b".stabstr\0") {
            Some(1)
        } else if !inputs.lld && tail.starts_with(b".stab\0") {
            Some(4)
        } else {
            None
        };
        if !compressed && stabs_alignment.is_none() {
            continue;
        }
        let raw = crate::section_data(inputs.data, inputs.headers, index, name)?;
        let (bytes, alignment) = if compressed {
            crate::decompress_section(storage, raw, header, legacy, inputs.elf32, inputs.lld).with_context(|| {
                format!(
                    "{name}: cannot decompress section {}",
                    String::from_utf8_lossy(tail.split(|byte| *byte == 0).next().unwrap_or_default())
                )
            })?
        } else {
            (raw, stabs_alignment.unwrap_or(1))
        };
        sections.insert(index as u32, (bytes, alignment));
    }
    // SAFETY: metadata teardown never reads the borrowed input data.
    Ok((!sections.is_empty()).then(|| storage.with_arena(|arena| &*unsafe { arena.boxed_borrowed(sections) })))
}
