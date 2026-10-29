//! `.eh_frame` for a re-placing patch: the image's records moved where they
//! can grow, a changed object's live records added, the changed objects'
//! old records emptied, and the `.eh_frame_hdr` search table rebuilt.

use bald_elf_replace_elf::{Rela, u32_at, u64_at};
use rustc_hash::FxHashMap;

const PCREL: u8 = 0x10;
const OMIT: u8 = 0xff;

/// A CIE's pointer encodings.
#[derive(Clone, Copy, Debug, Default)]
pub struct Cie {
    pub fde: u8,
    pub lsda: Option<u8>,
    /// The personality pointer's offset in the section, and its encoding.
    pub personality: Option<(usize, u8)>,
    pub augmented: bool,
}

/// An FDE's fields, as offsets in its section.
#[derive(Clone, Copy, Debug)]
pub struct Fde {
    pub start: usize,
    pub end: usize,
    pub cie: usize,
    pub begin: usize,
    pub range: usize,
    pub encoding: u8,
    pub lsda: Option<(usize, u8)>,
}

/// Every CIE and FDE of a section, up to its terminator.
pub struct Frames {
    pub cies: FxHashMap<usize, (usize, Cie)>,
    pub fdes: Vec<Fde>,
    /// Where the records end: a terminator, or the section's end.
    pub end: usize,
}

fn uleb(data: &[u8], at: &mut usize) -> Option<u64> {
    let first = *data.get(*at)?;
    *at += 1;
    if first < 0x80 {
        return Some(u64::from(first));
    }
    let mut value = u64::from(first & 0x7f);
    let mut shift = 7;
    loop {
        let byte = *data.get(*at)?;
        *at += 1;
        value |= u64::from(byte & 0x7f).checked_shl(shift)?;
        if byte & 0x80 == 0 {
            return Some(value);
        }
        shift += 7;
    }
}

/// The size of a value of `encoding`, for fixed-width encodings.
fn width(encoding: u8) -> Option<usize> {
    match encoding & 0x0f {
        0x00 | 0x04 | 0x0c => Some(8),
        0x02 | 0x0a => Some(2),
        0x03 | 0x0b => Some(4),
        _ => None,
    }
}

fn skip_encoded(data: &[u8], at: &mut usize, encoding: u8) -> Option<()> {
    match encoding & 0x0f {
        0x01 | 0x09 => uleb(data, at).map(drop),
        _ => {
            *at = at.checked_add(width(encoding)?)?;
            (data.get(..*at).is_some()).then_some(())
        }
    }
}

/// The raw signed value of a fixed-width field.
fn read(data: &[u8], at: usize, encoding: u8) -> Option<i64> {
    Some(match encoding & 0x0f {
        0x03 => i64::from(u32_at(data, at)?),
        0x0b => i64::from(u32_at(data, at)? as i32),
        0x00 | 0x04 | 0x0c => u64_at(data, at)? as i64,
        _ => return None,
    })
}

fn write(data: &mut [u8], at: usize, encoding: u8, value: i64) -> Option<()> {
    let field = data.get_mut(at..at + width(encoding)?)?;
    match field.len() {
        4 => field.copy_from_slice(&(value as u32).to_le_bytes()),
        8 => field.copy_from_slice(&value.to_le_bytes()),
        _ => return None,
    }
    Some(())
}

fn parse_cie(data: &[u8], body: usize, end: usize) -> Option<Cie> {
    let data = data.get(..end)?;
    let mut at = body;
    let version = *data.get(at)?;
    at += 1;
    let augmentation_end = at + data.get(at..end)?.iter().position(|&b| b == 0)?;
    let augmentation = data.get(at..augmentation_end)?;
    at = augmentation_end + 1;
    if augmentation.contains(&b'h') {
        return None; // the obsolete "eh" augmentation carries a pointer
    }
    uleb(data, &mut at)?; // code alignment
    uleb(data, &mut at)?; // data alignment (sleb; only skipped)
    if version == 1 {
        at += 1;
    } else {
        uleb(data, &mut at)?;
    }
    let mut cie = Cie {
        fde: 0,
        ..Cie::default()
    };
    if augmentation.first() != Some(&b'z') {
        return (augmentation.is_empty() && at <= end).then_some(cie);
    }
    cie.augmented = true;
    let length = usize::try_from(uleb(data, &mut at)?).ok()?;
    let augmentation_end = at.checked_add(length)?;
    let data = data.get(..augmentation_end)?;
    for &letter in &augmentation[1..] {
        match letter {
            b'L' => {
                cie.lsda = Some(*data.get(at)?);
                at += 1;
            }
            b'P' => {
                let encoding = *data.get(at)?;
                at += 1;
                cie.personality = Some((at, encoding));
                skip_encoded(data, &mut at, encoding)?;
            }
            b'R' => {
                cie.fde = *data.get(at)?;
                at += 1;
            }
            b'S' | b'B' | b'G' => {}
            _ => return None,
        }
    }
    Some(cie)
}

/// The records of `data`, an `.eh_frame` section.
pub fn parse(data: &[u8]) -> Result<Frames, String> {
    let mut cies = FxHashMap::default();
    let mut last_cie_at = usize::MAX;
    let mut last_cie = Cie::default();
    let mut fdes = Vec::new();
    let mut at = 0;
    while at + 4 <= data.len() {
        let length = u32_at(data, at).ok_or("eh_frame truncated")? as usize;
        if length == 0 {
            return Ok(Frames {
                cies,
                fdes,
                end: at,
            });
        }
        if length == 0xffff_ffff {
            return Err("64-bit eh_frame records are not re-placed".into());
        }
        if length < 4 {
            return Err("an eh_frame record is shorter than its id".into());
        }
        // The loop proves the four-byte length exists; subtraction checks
        // both overflow and section bounds before computing the endpoint.
        if length > data.len() - at - 4 {
            return Err("an eh_frame record overruns its section".into());
        }
        let end = at + 4 + length;
        let id_at = at + 4;
        let id = u32_at(data, id_at).ok_or("eh_frame truncated")? as usize;
        if id == 0 {
            let cie = parse_cie(data, id_at + 4, end).ok_or("an unsupported CIE")?;
            cies.insert(at, (end, cie));
            (last_cie_at, last_cie) = (at, cie);
        } else {
            let cie_at = id_at.checked_sub(id).ok_or("an FDE names no CIE")?;
            if cie_at != last_cie_at {
                last_cie = cies.get(&cie_at).ok_or("an FDE precedes its CIE")?.1;
                last_cie_at = cie_at;
            }
            let cie = last_cie;
            let begin = id_at + 4;
            let w = width(cie.fde).ok_or("an FDE address encoding is not fixed-width")?;
            if length < 4 + 2 * w {
                return Err("an FDE is shorter than its address and range fields".into());
            }
            let range = begin + w;
            let mut after = range + w;
            let mut lsda = None;
            if cie.augmented {
                let length =
                    usize::try_from(uleb(&data[..end], &mut after).ok_or("eh_frame truncated")?)
                        .map_err(|_| "an FDE augmentation length exceeds usize")?;
                if length > end - after {
                    return Err("an FDE augmentation exceeds its record".into());
                }
                let aug_end = after + length;
                if let Some(encoding) = cie.lsda.filter(|&e| e != OMIT && length > 0) {
                    let mut stop = after;
                    skip_encoded(&data[..aug_end], &mut stop, encoding)
                        .ok_or("an FDE LSDA exceeds its augmentation")?;
                    lsda = Some((after, encoding));
                }
            }
            fdes.push(Fde {
                start: at,
                end,
                cie: cie_at,
                begin,
                range,
                encoding: cie.fde,
                lsda,
            });
        }
        at = end;
    }
    Ok(Frames {
        cies,
        fdes,
        end: at,
    })
}

/// `frames`' section `data` loaded at `to` instead of `from`: every
/// PC-relative field adjusted so that it names what it did.
pub fn moved(data: &[u8], frames: &Frames, from: u64, to: u64) -> Option<Vec<u8>> {
    let mut out = data.to_vec();
    let delta = from.wrapping_sub(to) as i64;
    let mut adjust = |at: usize, encoding: u8| -> Option<()> {
        if encoding & 0x70 == PCREL {
            let value = read(&out, at, encoding)?;
            write(&mut out, at, encoding, value.wrapping_add(delta))?;
        }
        Some(())
    };
    for &(_, cie) in frames.cies.values() {
        if let Some((at, encoding)) = cie.personality {
            adjust(at, encoding)?;
        }
    }
    for fde in &frames.fdes {
        adjust(fde.begin, fde.encoding)?;
        if let Some((at, encoding)) = fde.lsda {
            adjust(at, encoding)?;
        }
    }
    Some(out)
}

/// Empty an FDE's address range, so no unwinder takes it for its function.
pub fn empty(data: &mut [u8], fde: &Fde) -> Option<()> {
    write(data, fde.range, fde.encoding & 0x0f, 0)
}

/// An FDE's initial location, the section loaded at `address`.
pub fn initial_location(data: &[u8], fde: &Fde, address: u64) -> Option<u64> {
    let value = read(data, fde.begin, fde.encoding)?;
    Some(if fde.encoding & 0x70 == PCREL {
        (address + fde.begin as u64).wrapping_add(value as u64)
    } else {
        value as u64
    })
}

pub fn range_of(data: &[u8], fde: &Fde) -> Option<u64> {
    Some(read(data, fde.range, fde.encoding & 0x0f)? as u64)
}

/// A changed object's records, cut down to the live functions'.
pub struct Selected {
    pub bytes: Vec<u8>,
    /// The relocations of the kept records, at their new offsets.
    pub relocations: Vec<Rela>,
    /// The sections the kept FDEs describe and their LSDAs.
    pub functions: Vec<usize>,
    pub lsdas: Vec<usize>,
}

/// The records of an object's `.eh_frame` (`data`, relocated by
/// `relocations`) whose functions `section_of` says are live.
pub fn select(
    data: &[u8],
    relocations: &[Rela],
    section_of: &dyn Fn(&Rela) -> Option<usize>,
    live: &dyn Fn(usize) -> bool,
    pic: bool,
) -> Result<Selected, String> {
    let frames = parse(data)?;
    // `R_X86_64_NONE` relocates nothing.
    let by_offset: FxHashMap<u64, &Rela> = (relocations.iter())
        .filter(|r| r.kind != 0)
        .map(|r| (r.offset, r))
        .collect();
    let mut selected = Selected {
        bytes: Vec::new(),
        relocations: Vec::new(),
        functions: Vec::new(),
        lsdas: Vec::new(),
    };
    let mut placed_cies: FxHashMap<usize, usize> = FxHashMap::default();
    let copy = |selected: &mut Selected, start: usize, end: usize| -> usize {
        let at = selected.bytes.len();
        selected.bytes.extend_from_slice(&data[start..end]);
        for offset in start..end {
            if let Some(&&rela) = by_offset.get(&(offset as u64)) {
                selected.relocations.push(Rela {
                    offset: (at + offset - start) as u64,
                    ..rela
                });
            }
        }
        at
    };
    for fde in &frames.fdes {
        if pic && fde.encoding & 0x70 == 0 {
            return Err("absolute FDE conversion requires a full PIC layout".into());
        }
        // A full link keeps an FDE whose initial location is a constant;
        // nothing ties it to a function a patch places.
        let Some(rela) = by_offset.get(&(fde.begin as u64)) else {
            return Err("an FDE's initial location is not relocated".into());
        };
        let Some(function) = section_of(rela) else {
            continue; // an FDE of a discarded function
        };
        if !live(function) {
            continue;
        }
        let cie_end = frames.cies[&fde.cie].0;
        let cie_at = match placed_cies.get(&fde.cie) {
            Some(&at) => at,
            None => {
                let at = copy(&mut selected, fde.cie, cie_end);
                placed_cies.insert(fde.cie, at);
                at
            }
        };
        let at = copy(&mut selected, fde.start, fde.end);
        let pointer = (at + 4 - cie_at) as u32;
        selected.bytes[at + 4..at + 8].copy_from_slice(&pointer.to_le_bytes());
        selected.functions.push(function);
        if let Some((lsda_at, _)) = fde.lsda
            && let Some(lsda) = by_offset.get(&(lsda_at as u64)).and_then(|r| section_of(r))
        {
            selected.lsdas.push(lsda);
        }
    }
    Ok(selected)
}

/// `.eh_frame_hdr` for `frames`, its section loaded at `frame_address`, the
/// header itself at `address`: every FDE with a non-empty range, sorted.
pub fn header(data: &[u8], frames: &Frames, frame_address: u64, address: u64) -> Option<Vec<u8>> {
    let mut table: Vec<(u64, u64)> = frames
        .fdes
        .iter()
        .filter(|fde| range_of(data, fde).is_some_and(|range| range != 0))
        .map(|fde| {
            Some((
                initial_location(data, fde, frame_address)?,
                frame_address + fde.start as u64,
            ))
        })
        .collect::<Option<_>>()?;
    table.sort_unstable();
    let mut out = vec![1, 0x1b, 0x03, 0x3b];
    let pointer = frame_address.wrapping_sub(address + 4) as i64;
    out.extend_from_slice(&i32::try_from(pointer).ok()?.to_le_bytes());
    out.extend_from_slice(&u32::try_from(table.len()).ok()?.to_le_bytes());
    for (location, fde) in table {
        let location = i32::try_from(location.wrapping_sub(address) as i64).ok()?;
        let fde = i32::try_from(fde.wrapping_sub(address) as i64).ok()?;
        out.extend_from_slice(&location.to_le_bytes());
        out.extend_from_slice(&fde.to_le_bytes());
    }
    Some(out)
}
