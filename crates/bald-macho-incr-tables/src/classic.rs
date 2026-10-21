//! The classic dyld opcode streams of an image without chained fixups:
//! decoded, the changed objects' old pointers dropped and their new ones
//! added, and re-encoded as the full link encodes them.

use crate::relocate::Fixup;
use bald_binary_read::leb128::{read_sleb128, read_uleb128};
use bald_macho_dyld::{Bind, Rebase};
use bald_macho_ids::{DylibOrdinal, OutputSegmentId};
use bald_macho_incr_image::image::OutputImage;

fn uleb(bytes: &[u8], at: &mut usize) -> Option<u64> {
    read_uleb128(bytes, at).ok()
}

fn sleb(bytes: &[u8], at: &mut usize) -> Option<i64> {
    read_sleb128(bytes, at).ok()
}

/// Every rebased location, as (segment, offset).
pub fn decode_rebases(stream: &[u8]) -> Option<Vec<(u8, u64)>> {
    let mut out = Vec::new();
    let (mut at, mut segment, mut offset) = (0, 0u8, 0u64);
    while at < stream.len() {
        let byte = stream[at];
        at += 1;
        let (opcode, immediate) = (byte & 0xf0, byte & 0x0f);
        match opcode {
            0x00 => break,
            0x10 => {}
            0x20 => {
                segment = immediate;
                offset = uleb(stream, &mut at)?;
            }
            0x30 => offset = offset.wrapping_add(uleb(stream, &mut at)?),
            0x40 => offset = offset.wrapping_add(u64::from(immediate) * 8),
            0x50 => {
                for _ in 0..immediate {
                    out.push((segment, offset));
                    offset += 8;
                }
            }
            0x60 => {
                for _ in 0..uleb(stream, &mut at)? {
                    out.push((segment, offset));
                    offset += 8;
                }
            }
            0x70 => {
                out.push((segment, offset));
                offset = offset.wrapping_add(8 + uleb(stream, &mut at)?);
            }
            0x80 => {
                let (count, skip) = (uleb(stream, &mut at)?, uleb(stream, &mut at)?);
                for _ in 0..count {
                    out.push((segment, offset));
                    offset = offset.wrapping_add(8 + skip);
                }
            }
            _ => return None,
        }
    }
    Some(out)
}

/// Every bound location, with its import.
pub fn decode_binds(stream: &[u8]) -> Option<Vec<Bind>> {
    let mut out = Vec::new();
    let (mut at, mut segment, mut offset) = (0, 0u8, 0u64);
    let (mut ordinal, mut name, mut addend, mut weak) = (0i64, Vec::new(), 0i64, false);
    let mut bind =
        |segment: u8, offset: u64, ordinal: i64, name: &[u8], addend: i64, weak: bool| {
            out.push(Bind {
                seg: OutputSegmentId::from_usize_unchecked(usize::from(segment)),
                seg_off: offset,
                dylib_ordinal: DylibOrdinal::from_raw(ordinal),
                name: name.to_vec(),
                addend,
                weak,
                auth: None,
            });
        };
    while at < stream.len() {
        let byte = stream[at];
        at += 1;
        let (opcode, immediate) = (byte & 0xf0, byte & 0x0f);
        match opcode {
            0x00 => {}
            0x10 => ordinal = i64::from(immediate),
            0x20 => ordinal = i64::try_from(uleb(stream, &mut at)?).ok()?,
            0x30 => {
                ordinal = if immediate == 0 {
                    0
                } else {
                    i64::from(immediate as i8 | -16)
                }
            }
            0x40 => {
                weak = immediate & 1 != 0;
                let end = at + stream[at..].iter().position(|&byte| byte == 0)?;
                name = stream[at..end].to_vec();
                at = end + 1;
            }
            0x50 => {}
            0x60 => addend = sleb(stream, &mut at)?,
            0x70 => {
                segment = immediate;
                offset = uleb(stream, &mut at)?;
            }
            0x80 => offset = offset.wrapping_add(uleb(stream, &mut at)?),
            0x90 => {
                bind(segment, offset, ordinal, &name, addend, weak);
                offset += 8;
            }
            0xa0 => {
                bind(segment, offset, ordinal, &name, addend, weak);
                offset = offset.wrapping_add(8 + uleb(stream, &mut at)?);
            }
            0xb0 => {
                bind(segment, offset, ordinal, &name, addend, weak);
                offset = offset.wrapping_add(8 + u64::from(immediate) * 8);
            }
            0xc0 => {
                let (count, skip) = (uleb(stream, &mut at)?, uleb(stream, &mut at)?);
                for _ in 0..count {
                    bind(segment, offset, ordinal, &name, addend, weak);
                    offset = offset.wrapping_add(8 + skip);
                }
            }
            _ => return None,
        }
    }
    Some(out)
}

/// The weak-bind stream is kept as it is, so none of its locations may lie
/// in `freed`: dyld would write the coalesced address over whatever the
/// patch put there.
pub fn check_weak_binds(
    image: &OutputImage,
    weak_bind: &[u8],
    freed: &[(u64, u64)],
) -> Result<(), String> {
    if weak_bind.is_empty() {
        return Ok(());
    }
    let freed = bald_macho_incr_image::ranges::Ranges::new(freed);
    let binds = decode_binds(weak_bind).ok_or("the weak-bind stream is unreadable")?;
    if binds.iter().any(|bind| {
        (image.segments.get(bind.seg.index()))
            .is_some_and(|segment| freed.contains(segment.vmaddr + bind.seg_off))
    }) {
        return Err("a changed object's old pointer is weak-bound".into());
    }
    Ok(())
}

/// The new rebase and bind streams: the old ones without pointers in
/// `freed`, with `fixups` added.
pub fn restream(
    image: &OutputImage,
    rebase: &[u8],
    bind: &[u8],
    freed: &[(u64, u64)],
    fixups: &[(u64, Fixup)],
    strengths: &rustc_hash::FxHashMap<String, bool>,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let address =
        |segment: usize, offset: u64| image.segments.get(segment).map(|s| s.vmaddr + offset);
    let freed = bald_macho_incr_image::ranges::Ranges::new(freed);
    let kept = |segment: usize, offset: u64| {
        address(segment, offset).is_some_and(|at| !freed.contains(at))
    };
    let locate = |at: u64| -> Result<(OutputSegmentId, u64), String> {
        let (index, segment) = (image.segments.iter().enumerate())
            .find(|(_, segment)| at >= segment.vmaddr && at < segment.vmaddr + segment.vmsize)
            .ok_or("a pointer lies outside every segment")?;
        Ok((
            OutputSegmentId::from_usize_unchecked(index),
            at - segment.vmaddr,
        ))
    };
    let mut rebases: Vec<Rebase> = (decode_rebases(rebase)
        .ok_or("the rebase stream is unreadable")?
        .into_iter())
    .filter(|&(segment, offset)| kept(usize::from(segment), offset))
    .map(|(segment, offset)| Rebase {
        seg: OutputSegmentId::from_usize_unchecked(usize::from(segment)),
        seg_off: offset,
        auth: None,
    })
    .collect();
    let mut binds: Vec<Bind> = (decode_binds(bind)
        .ok_or("the bind stream is unreadable")?
        .into_iter())
    .filter(|bind| kept(bind.seg.index(), bind.seg_off))
    .collect();
    if !strengths.is_empty() {
        for bind in &mut binds {
            if let Some(&weak) = std::str::from_utf8(&bind.name)
                .ok()
                .and_then(|name| strengths.get(name))
            {
                bind.weak = weak;
            }
        }
    }
    for (at, fixup) in fixups {
        let (seg, seg_off) = locate(*at)?;
        let auth = match fixup {
            Fixup::Rebase { auth, .. } | Fixup::Bind { auth, .. } => auth,
        };
        if auth.is_some() {
            return Err("authenticated pointers require chained fixups".into());
        }
        match fixup {
            Fixup::Rebase { auth, .. } => rebases.push(Rebase {
                seg,
                seg_off,
                auth: *auth,
            }),
            Fixup::Bind {
                name,
                addend,
                ordinal,
                weak,
                auth,
            } => binds.push(Bind {
                seg,
                seg_off,
                dylib_ordinal: DylibOrdinal::from_raw(*ordinal),
                name: name.clone(),
                addend: *addend,
                weak: *weak,
                auth: *auth,
            }),
        }
    }
    Ok((
        bald_macho_dyld::encode_rebase(rebases).map_err(|error| error.to_string())?,
        bald_macho_dyld::encode_bind(&binds).map_err(|error| error.to_string())?,
    ))
}
