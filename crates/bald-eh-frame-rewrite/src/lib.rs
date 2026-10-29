//! Cold GNU PIC conversion of absolute FDE encodings, preserving input coordinates.
use anyhow::Result;
pub mod cfi;

#[derive(Clone)]
pub struct Record {
    pub width: usize,
    /// The converted pointer's numeric format; ranges keep that format too.
    pub signed: bool,
    pub bytes: Vec<u8>,
    /// Insertions in input coordinates. Every original byte remains present.
    pub insertions: Vec<(usize, usize)>,
    /// Absolute initial-location / DW_CFA_set_loc fields, in input coordinates.
    pub fields: Vec<usize>,
}
impl Record {
    pub fn offset(&self, input: usize) -> usize {
        input
            + self
                .insertions
                .iter()
                .filter(|&&(at, _)| at <= input)
                .map(|&(_, len)| len)
                .sum::<usize>()
    }
    pub fn relative(&self, input: usize) -> bool {
        self.fields.binary_search(&input).is_ok()
    }
}
#[derive(Clone)]
pub struct Cie {
    pub record: Record,
    pub encoding: u8,
    pub augmented: bool,
    pub add_size: bool,
    pub width: usize,
}
#[derive(Clone, Default)]
pub struct Plan {
    pub records: Vec<(u64, Record)>,
}
impl Plan {
    pub fn record(&self, offset: u64) -> Option<&Record> {
        self.records
            .binary_search_by_key(&offset, |row| row.0)
            .ok()
            .map(|i| &self.records[i].1)
    }
}
fn leb(bytes: &[u8], at: &mut usize) -> Result<u64> {
    let mut value = 0u64;
    for shift in (0..70).step_by(7) {
        let byte = *bytes.get(*at).ok_or_else(|| {
            bald_error::implementation::missing("eh_frame: truncated augmentation")
        })?;
        *at += 1;
        let part = u64::from(byte & 127).checked_shl(shift).ok_or_else(|| {
            bald_error::implementation::missing("eh_frame: augmentation LEB overflow")
        })?;
        if shift == 63 && byte & 126 != 0 {
            return Err(bald_error::implementation::literal(
                "eh_frame: augmentation LEB overflow",
            ));
        }
        value |= part;
        if byte & 128 == 0 {
            return Ok(value);
        }
    }
    Err(bald_error::implementation::literal(
        "eh_frame: augmentation LEB overflow",
    ))
}
fn skip(bytes: &[u8], at: &mut usize, width: usize) -> Result<()> {
    *at = at.checked_add(width).ok_or_else(|| {
        bald_error::implementation::missing("eh_frame: augmentation offset overflow")
    })?;
    bytes
        .get(..*at)
        .ok_or_else(|| bald_error::implementation::missing("eh_frame: truncated augmentation"))?;
    Ok(())
}
fn encoded(bytes: &[u8], at: &mut usize, encoding: u8, word: usize) -> Result<()> {
    match encoding & 15 {
        0 | 8 => skip(bytes, at, word),
        2 | 10 => skip(bytes, at, 2),
        3 | 11 => skip(bytes, at, 4),
        4 | 12 => skip(bytes, at, 8),
        1 | 9 => leb(bytes, at).map(drop),
        _ => Err(bald_error::implementation::literal(
            "eh_frame: unsupported augmentation encoding",
        )),
    }
}
fn length(record: &mut Record, big: bool) -> Result<()> {
    let size = u32::try_from(record.bytes.len() - 4).map_err(|error| {
        bald_error::implementation::integer_context(error, "eh_frame: rewritten record exceeds u32")
    })?;
    record.bytes[..4].copy_from_slice(&if big {
        size.to_be_bytes()
    } else {
        size.to_le_bytes()
    });
    Ok(())
}
/// Parse a validated CIE. Ordinary PC-relative encodings return without copying.
pub fn cie(bytes: &[u8], word: usize, big: bool) -> Result<Option<Cie>> {
    let version = *bytes
        .get(8)
        .ok_or_else(|| bald_error::implementation::missing("eh_frame: truncated CIE"))?;
    let end = 9 + bytes
        .get(9..)
        .ok_or_else(|| bald_error::implementation::missing("eh_frame: truncated CIE"))?
        .iter()
        .position(|&c| c == 0)
        .ok_or_else(|| {
            bald_error::implementation::missing("eh_frame: unterminated augmentation")
        })?;
    let augmentation = &bytes[9..end];
    let augmented = augmentation.first() == Some(&b'z');
    let mut at = end + 1;
    leb(bytes, &mut at)?;
    leb(bytes, &mut at)?;
    if version == 1 {
        skip(bytes, &mut at, 1)?;
    } else {
        leb(bytes, &mut at)?;
    }
    let size_at = at;
    let data_end = if augmented {
        let size = usize::try_from(leb(bytes, &mut at)?).map_err(|error| {
            bald_error::implementation::integer_context(
                error,
                "eh_frame: augmentation size overflow",
            )
        })?;
        at.checked_add(size).ok_or_else(|| {
            bald_error::implementation::missing("eh_frame: augmentation size overflow")
        })?
    } else {
        bytes.len()
    };
    let data_start = at;
    let mut encoding = 0;
    let mut encoding_at = None;
    for &kind in &augmentation[usize::from(augmented)..] {
        match kind {
            b'R' => {
                encoding_at = Some(at);
                encoding = *bytes.get(at).ok_or_else(|| {
                    bald_error::implementation::missing("eh_frame: truncated R augmentation")
                })?;
                skip(bytes, &mut at, 1)?;
            }
            b'L' => skip(bytes, &mut at, 1)?,
            b'P' => {
                let enc = *bytes.get(at).ok_or_else(|| {
                    bald_error::implementation::missing("eh_frame: truncated P augmentation")
                })?;
                at += 1;
                encoded(bytes, &mut at, enc, word)?;
            }
            b'S' | b'B' | b'G' => {}
            _ => {
                return Err(bald_error::implementation::literal(
                    "eh_frame: unsupported augmentation in absolute conversion",
                ));
            }
        }
    }
    if augmented && (at > data_end || data_end > bytes.len()) {
        return Err(bald_error::implementation::literal(
            "eh_frame: invalid augmentation bounds",
        ));
    }
    if encoding & 0x70 != 0 || encoding == 255 {
        return Ok(None);
    }
    let width = match encoding & 15 {
        0 | 8 => word,
        2 | 10 => 2,
        3 | 11 => 4,
        4 | 12 => 8,
        _ => return Ok(None),
    };
    let relative = if encoding & 0x7f == 0 {
        (encoding & 128)
            | 0x10
            | match word {
                8 => 12,
                4 => 11,
                _ => 10,
            }
    } else {
        encoding | 0x10
    };
    let mut record = Record {
        width,
        signed: relative & 8 != 0,
        bytes: bytes.to_vec(),
        insertions: Vec::new(),
        fields: Vec::new(),
    };
    let add_size = augmentation.is_empty();
    let cfi_at = if augmented { data_end } else { at };
    if let Some(encoding_at) = encoding_at {
        record.bytes[encoding_at] = relative;
    } else {
        // An empty augmentation becomes zR; FDEs also gain a zero augmentation
        // length. Existing z-augmentations gain R at the front, so their old
        // data fields and relocations need only an insertion translation.
        if add_size {
            record.insertions = vec![(9, 2), (size_at, 2)];
            record.bytes.splice(size_at..size_at, [1, relative]);
            record.bytes.splice(9..9, *b"zR");
        } else if augmented {
            let mut size = data_end - data_start + 1;
            let mut prefix = Vec::new();
            loop {
                let low = (size & 127) as u8;
                size >>= 7;
                prefix.push(low | if size != 0 { 128 } else { 0 });
                if size == 0 {
                    break;
                }
            }
            // Valid LEBs need not be minimal. Keep their encoded width so
            // adding R never deletes bytes or creates a negative translation.
            while prefix.len() < data_start - size_at {
                let last = prefix.len() - 1;
                prefix[last] |= 128;
                prefix.push(0);
            }
            let extra = prefix.len() - (data_start - size_at) + 1;
            prefix.push(relative);
            record.bytes.splice(size_at..data_start, prefix);
            record.insertions = vec![(10, 1), (data_start, extra)];
            record.bytes.insert(10, b'R');
        } else {
            record.insertions = vec![(9, 1), (size_at, 1)];
            record.bytes.insert(size_at, relative);
            record.bytes.insert(9, b'R');
        }
    }
    record.fields = cfi::locations(bytes, cfi_at, width)?;
    while !record.bytes.len().is_multiple_of(4) {
        record.bytes.push(0);
    }
    length(&mut record, big)?;
    Ok(Some(Cie {
        record,
        encoding: relative,
        augmented,
        add_size,
        width,
    }))
}
pub fn fde(bytes: &[u8], cie: &Cie, big: bool) -> Result<Record> {
    let mut at = 8 + 2 * cie.width;
    if cie.augmented {
        let size = usize::try_from(leb(bytes, &mut at)?).map_err(|error| {
            bald_error::implementation::integer_context(
                error,
                "eh_frame: FDE augmentation size overflow",
            )
        })?;
        skip(bytes, &mut at, size)?;
    }
    let mut fields = vec![8];
    fields.extend(cfi::locations(bytes, at, cie.width)?);
    let mut record = Record {
        width: cie.width,
        signed: cie.record.signed,
        bytes: bytes.to_vec(),
        insertions: Vec::new(),
        fields,
    };
    if cie.add_size {
        record.insertions.push((at, 1));
        record.bytes.insert(at, 0);
    }
    while !record.bytes.len().is_multiple_of(4) {
        record.bytes.push(0);
    }
    length(&mut record, big)?;
    Ok(record)
}
/// Identify an input absolute PC field for the cold relocation scanner.
pub fn field(section: &[u8], offset: usize, word: usize, big: bool) -> Result<bool> {
    let read = |at: usize| -> Option<u32> {
        let raw: [u8; 4] = section.get(at..at + 4)?.try_into().ok()?;
        Some(if big {
            u32::from_be_bytes(raw)
        } else {
            u32::from_le_bytes(raw)
        })
    };
    let mut at = 0;
    while let Some(size) = read(at) {
        if size == 0 || size == u32::MAX {
            return Ok(false);
        }
        let end = at
            .checked_add(4 + size as usize)
            .ok_or_else(|| bald_error::implementation::missing("eh_frame: record size overflow"))?;
        let record = section
            .get(at..end)
            .ok_or_else(|| bald_error::implementation::missing("eh_frame: truncated record"))?;
        if offset >= at && offset < end {
            let id = read(at + 4)
                .ok_or_else(|| bald_error::implementation::missing("eh_frame: truncated CIE id"))?;
            if id == 0 {
                return Ok(cie(record, word, big)?.is_some_and(|c| c.record.relative(offset - at)));
            }
            let parent = (at + 4).checked_sub(id as usize).ok_or_else(|| {
                bald_error::implementation::missing("eh_frame: invalid CIE pointer")
            })?;
            let size = read(parent)
                .ok_or_else(|| bald_error::implementation::missing("eh_frame: missing CIE"))?
                as usize;
            let parent = section
                .get(parent..parent + 4 + size)
                .ok_or_else(|| bald_error::implementation::missing("eh_frame: truncated CIE"))?;
            return match cie(parent, word, big)? {
                Some(cie) => Ok(fde(record, &cie, big)?.relative(offset - at)),
                None => Ok(false),
            };
        }
        at = end;
    }
    Ok(false)
}

/// All absolute pointer fields converted in a section, in original coordinates.
/// Called only by the lazy absolute-relocation scanner; normal CFI never visits it.
pub fn fields(section: &[u8], word: usize, big: bool) -> Result<Vec<u64>> {
    let read = |at: usize| -> Option<u32> {
        let raw: [u8; 4] = section.get(at..at + 4)?.try_into().ok()?;
        Some(if big {
            u32::from_be_bytes(raw)
        } else {
            u32::from_le_bytes(raw)
        })
    };
    let mut cies = Vec::new();
    let mut fields = Vec::new();
    let mut at = 0usize;
    while let Some(size) = read(at) {
        if size == 0 || size == u32::MAX {
            break;
        }
        let end = at
            .checked_add(size as usize + 4)
            .ok_or_else(|| bald_error::implementation::missing("EH record bounds overflow"))?;
        let bytes = section
            .get(at..end)
            .ok_or_else(|| bald_error::implementation::missing("EH record exceeds section"))?;
        let id = read(at + 4)
            .ok_or_else(|| bald_error::implementation::missing("EH record lacks id"))?;
        if id == 0 {
            let parsed = cie(bytes, word, big)?;
            if let Some(parsed) = &parsed {
                fields.extend(
                    parsed
                        .record
                        .fields
                        .iter()
                        .map(|&field| (at + field) as u64),
                );
            }
            cies.push((at, parsed));
        } else {
            let parent = (at + 4)
                .checked_sub(id as usize)
                .ok_or_else(|| bald_error::implementation::missing("EH CIE pointer underflows"))?;
            if let Ok(index) = cies.binary_search_by_key(&parent, |row| row.0)
                && let Some(parent) = &cies[index].1
            {
                fields.extend(
                    fde(bytes, parent, big)?
                        .fields
                        .iter()
                        .map(|&field| (at + field) as u64),
                );
            }
        }
        at = end;
    }
    Ok(fields)
}

#[cfg(test)]
mod tests {
    use super::{cie, fde, field};
    fn record(mut body: Vec<u8>, big: bool) -> Vec<u8> {
        let length = body.len() as u32;
        let mut result = if big {
            length.to_be_bytes()
        } else {
            length.to_le_bytes()
        }
        .to_vec();
        result.append(&mut body);
        result
    }
    #[test]
    fn explicit_and_implicit_cies_preserve_coordinates_in_both_word_sizes_and_orders() {
        for word in [4, 8] {
            for big in [false, true] {
                for explicit in [false, true] {
                    let mut body = vec![0; 4];
                    body.push(1);
                    body.extend_from_slice(if explicit { b"zR\0" } else { b"\0" });
                    body.extend_from_slice(&[1, 0x78, 16]);
                    if explicit {
                        body.extend_from_slice(&[1, 0]);
                    }
                    body.extend_from_slice(&[0x0c, 7, 8]);
                    let original = record(body, big);
                    let plan = cie(&original, word, big).unwrap().unwrap();
                    assert_eq!(plan.encoding, if word == 8 { 0x1c } else { 0x1b });
                    let mut body = vec![0; 4 + 2 * word];
                    if explicit {
                        body.push(0);
                    }
                    let pointer = 4 + body.len() + 1;
                    body.push(1);
                    body.extend_from_slice(&vec![0; word]);
                    body.extend_from_slice(&[0x0e, 16]);
                    let fde = fde(&record(body, big), &plan, big).unwrap();
                    assert!(fde.relative(8));
                    assert!(fde.relative(pointer));
                    assert_eq!(fde.bytes[fde.offset(pointer) - 1], 1);
                    assert_eq!(fde.bytes[fde.offset(pointer) + word..][..2], [0x0e, 16]);
                    assert_eq!(fde.offset(pointer) - pointer, usize::from(!explicit));
                    assert_eq!(fde.bytes.len() % 4, 0);
                    let mut section = original.clone();
                    let at = section.len();
                    let mut input = vec![0; 8 + 2 * word];
                    input[4..8].copy_from_slice(&if big {
                        ((at + 4) as u32).to_be_bytes()
                    } else {
                        ((at + 4) as u32).to_le_bytes()
                    });
                    let size = (input.len() - 4) as u32;
                    input[..4].copy_from_slice(&if big {
                        size.to_be_bytes()
                    } else {
                        size.to_le_bytes()
                    });
                    if explicit {
                        input.push(0);
                        let size = (input.len() - 4) as u32;
                        input[..4].copy_from_slice(&if big {
                            size.to_be_bytes()
                        } else {
                            size.to_le_bytes()
                        });
                    }
                    section.extend(input);
                    assert!(field(&section, at + 8, word, big).unwrap());
                    assert!(!field(&section, at + 8 + word, word, big).unwrap());
                }
            }
        }
    }
    #[test]
    fn missing_r_in_sized_augmentation_handles_uleb_growth() {
        let mut body = vec![0; 4];
        body.extend_from_slice(b"\x01zS\0\x01\x78\x10\x7f");
        body.extend_from_slice(&[0; 127]);
        body.extend_from_slice(&[0x0e, 8]);
        let old = record(body, false);
        let plan = cie(&old, 8, false).unwrap().unwrap();
        assert_eq!(&plan.record.bytes[9..13], b"zRS\0");
        assert_eq!(&plan.record.bytes[16..19], &[0x80, 1, 0x1c]);
        assert_eq!(
            &plan.record.bytes[plan.record.offset(old.len() - 2)..][..2],
            &[0x0e, 8]
        );
    }
    #[test]
    fn valid_overlong_augmentation_lengths_preserve_their_field_width() {
        for width in [2, 3, 10] {
            let mut body = vec![0; 4];
            body.extend_from_slice(b"\x01zS\0\x01\x78\x10");
            body.push(0x81);
            body.extend(std::iter::repeat_n(0x80, width - 2));
            body.extend_from_slice(&[0, 0, 0x0e, 8]);
            let old = record(body, false);
            let plan = cie(&old, 8, false).unwrap().unwrap();
            let mut prefix = vec![0x82];
            prefix.extend(std::iter::repeat_n(0x80, width - 2));
            prefix.extend_from_slice(&[0, 0x1c]);
            assert_eq!(&plan.record.bytes[16..16 + width + 1], prefix);
            assert!(plan.record.bytes.len() >= old.len());
            assert_eq!(
                &plan.record.bytes[plan.record.offset(old.len() - 2)..][..2],
                &[0x0e, 8]
            );
        }
    }

    #[test]
    fn already_relative_records_need_no_owned_plan_and_truncation_is_checked() {
        let mut body = vec![0; 4];
        body.extend_from_slice(b"\x01zR\0\x01\x78\x10\x01\x1b");
        let old = record(body, false);
        assert!(cie(&old, 8, false).unwrap().is_none());
        assert!(cie(&old[..12], 8, false).is_err());
    }
}
