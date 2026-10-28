//! Cold placement of CIE/FDE conversions after ordinary frame collection.
use anyhow::Result;
use bald_eh_frame_rewrite::{Cie, Plan};
use bald_eh_frame_types::{EhFrames, FragKind};
use bald_input_types::FileRef;

use rustc_hash::FxHashMap;

pub fn prepare(files: &[FileRef<'_>], eh: &mut EhFrames) -> Result<()> {
    if eh.rewrites.is_some() {
        return Ok(());
    }
    let mut cies: FxHashMap<usize, Cie> = FxHashMap::default();
    let mut plan = Plan::default();
    let mut shift = 0u64;
    for (index, frag) in eh.frags.iter_mut().enumerate() {
        frag.out_off = frag.out_off.checked_add(shift).ok_or_else(|| {
            bald_error::implementation::missing("eh_frame: rewritten offset overflow")
        })?;
        let obj = files[frag.section.file().index()];
        let bytes = obj.section_bytes(frag.section.section().index())?;
        let bytes = bytes
            .get(frag.in_off as usize..frag.in_off as usize + frag.len as usize)
            .ok_or_else(|| {
                bald_error::implementation::missing("eh_frame: truncated rewritten record")
            })?;
        let record = match &mut frag.kind {
            FragKind::Cie => {
                let Some(cie) = bald_eh_frame_rewrite::cie(
                    bytes,
                    if obj.elf32 { 4 } else { 8 },
                    obj.big_endian,
                )?
                else {
                    continue;
                };
                let record = cie.record.clone();
                cies.insert(index, cie);
                record
            }
            FragKind::Fde { cie, pc_enc } => {
                let Some(cie) = cies.get(&cie.index()) else {
                    continue;
                };
                *pc_enc = cie.encoding;
                bald_eh_frame_rewrite::fde(bytes, cie, obj.big_endian)?
            }
        };
        shift = shift
            .checked_add(record.bytes.len() as u64 - u64::from(frag.len))
            .ok_or_else(|| {
                bald_error::implementation::missing("eh_frame: rewritten size overflow")
            })?;
        plan.records.push((frag.out_off, record));
    }
    eh.size = eh
        .size
        .checked_add(shift)
        .ok_or_else(|| bald_error::implementation::missing("eh_frame: rewritten size overflow"))?;
    if !plan.records.is_empty() {
        eh.rewrites = Some(Box::new(plan));
    }
    Ok(())
}
