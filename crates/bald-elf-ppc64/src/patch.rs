//! Exact rewrite windows for ordinary PPC64 ELFv2 relocations. Complex TLS
//! and prefixed optimizations keep their entire section protected for now.
use crate::{
    R_PPC64_NONE, R_PPC64_REL16, R_PPC64_REL16_HA, R_PPC64_REL16_HI, R_PPC64_REL16_LO, R_PPC64_REL24,
    R_PPC64_REL24_NOTOC, R_PPC64_REL24_P9NOTOC, R_PPC64_TOC16, R_PPC64_TOC16_DS, R_PPC64_TOC16_HA, R_PPC64_TOC16_HI,
    R_PPC64_TOC16_LO, R_PPC64_TOC16_LO_DS,
};

pub fn window(kind: u32, at: usize, len: usize) -> Option<(usize, usize)> {
    let start = at & !3;
    let size = match kind {
        R_PPC64_NONE => return None,
        // A call can replace its following nop with the r2 restore.
        R_PPC64_REL24 | R_PPC64_REL24_NOTOC | R_PPC64_REL24_P9NOTOC => 8,
        R_PPC64_REL16 | R_PPC64_REL16_HA | R_PPC64_REL16_HI | R_PPC64_REL16_LO | R_PPC64_TOC16 | R_PPC64_TOC16_DS
        | R_PPC64_TOC16_HA | R_PPC64_TOC16_HI | R_PPC64_TOC16_LO | R_PPC64_TOC16_LO_DS => 4,
        _ => return Some((0, len)),
    };
    Some((start.min(len), start.saturating_add(size).min(len)))
}
