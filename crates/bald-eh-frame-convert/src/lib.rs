//! Cold schema conversion after the ordinary collector proves it is needed.
use anyhow::Result;
use bald_eh_frame_rewrite::{Cie, Plan, cie, fde};
use bald_error::implementation::missing;
use bald_input_types::FileRef;
use bald_layout_script_types::{EhFrames, FragKind};
use rustc_hash::FxHashMap;

#[cold]
pub fn prepare(files: &[FileRef<'_>], eh: &mut EhFrames) -> Result<()> {
    let mut cies: FxHashMap<usize, Cie> = FxHashMap::default();
    let mut plan = Plan::default();
    let mut output = 0u64;
    for (index, frag) in eh.frags.iter_mut().enumerate() {
        let object = files[frag.section.file().index()];
        let data = object.section_bytes(frag.section.section().index())?;
        let bytes = data
            .get(frag.in_off as usize..(frag.in_off + frag.len) as usize)
            .ok_or_else(|| missing("converted EH record exceeds input"))?;
        let record = match frag.kind {
            FragKind::Cie {
                relative_at: u32::MAX,
            } => {
                let parsed = cie(bytes, if object.elf32 { 4 } else { 8 }, object.big_endian)?
                    .ok_or_else(|| missing("absolute CIE has no conversion"))?;
                let record = parsed.record.clone();
                cies.insert(index, parsed);
                frag.kind = FragKind::Cie { relative_at: 0 };
                Some(record)
            }
            FragKind::Fde { cie, .. } if cies.contains_key(&cie.index()) => {
                let parent = &cies[&cie.index()];
                let record = fde(bytes, parent, object.big_endian)?;
                frag.kind = FragKind::Fde {
                    cie,
                    pc_enc: parent.encoding,
                };
                Some(record)
            }
            FragKind::Cie { .. } | FragKind::Fde { .. } => None,
        };
        frag.out_off = output;
        output = output
            .checked_add(
                record
                    .as_ref()
                    .map_or(u64::from(frag.len), |r| r.bytes.len() as u64),
            )
            .ok_or_else(|| missing("converted EH size overflows"))?;
        if let Some(record) = record {
            plan.records.push((frag.out_off, record));
        }
    }
    if !eh.frags.is_empty() {
        eh.size = output
            .checked_add(4)
            .ok_or_else(|| missing("converted EH terminator overflows"))?;
    }
    let proof = eh.header_proof.get_or_insert_with(Default::default);
    proof.exact = true;
    proof.rewrites = Some(Box::new(plan));
    Ok(())
}
