use bald_binary_write::write_uleb128 as uleb;
use bald_macho_chain_encoding::{DiagnosticResult, unsupported};
use bald_macho_dyld::Rebase;
use bald_macho_ids::OutputSegmentId;
use bald_macho_types::{
    REBASE_OPCODE_DO_REBASE_IMM_TIMES, REBASE_OPCODE_DONE,
    REBASE_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB, REBASE_OPCODE_SET_TYPE_IMM, REBASE_TYPE_POINTER,
};
fn with_segment(opcode: u8, seg: OutputSegmentId) -> DiagnosticResult<u8> {
    let raw = seg.raw();
    if raw > 0x0f {
        return Err(unsupported(format!(
            "a pointer in segment {raw} needs a rebase or bind, but the classic dyld \
             opcodes name only segments 0 to 15; target a release with chained fixups"
        )));
    }
    Ok(opcode | raw)
}

/// Encode a rebase opcode stream for a set of pointer locations. All are
/// REBASE_TYPE_POINTER; we sort by (seg, offset) and emit one run.
pub fn encode_rebase(mut rebases: Vec<Rebase>) -> DiagnosticResult<Vec<u8>> {
    let mut out = Vec::new();
    if rebases.is_empty() {
        return Ok(out);
    }
    rebases.sort_by_key(|r| (r.seg, r.seg_off));
    out.push(REBASE_OPCODE_SET_TYPE_IMM | REBASE_TYPE_POINTER);
    let mut cur_seg = None;
    let mut cur_off = 0u64;
    for r in &rebases {
        if Some(r.seg) != cur_seg || r.seg_off != cur_off {
            out.push(with_segment(
                REBASE_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB,
                r.seg,
            )?);
            uleb(&mut out, r.seg_off);
            cur_seg = Some(r.seg);
            cur_off = r.seg_off;
        }
        // One 8-byte pointer; DO_REBASE advances the location by a pointer.
        out.push(REBASE_OPCODE_DO_REBASE_IMM_TIMES | 1);
        cur_off += 8;
    }
    out.push(REBASE_OPCODE_DONE);
    while out.len() % 8 != 0 {
        out.push(0);
    }
    Ok(out)
}
