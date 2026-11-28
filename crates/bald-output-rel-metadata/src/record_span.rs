//! The last record of an input's `.eh_frame`, found without decoding every
//! record, for folding the padding that follows it into its length.

use bald_binary_read::endian::Endian;
use bald_eh_frame_read::{Entry, Error, Format, records};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct RecordSpan {
    offset: usize,
    end: usize,
    format: Format,
}

impl RecordSpan {
    pub(crate) const fn offset(self) -> usize {
        self.offset
    }

    pub(crate) const fn end(self) -> usize {
        self.end
    }

    pub(crate) const fn format(self) -> Format {
        self.format
    }
}

/// Find the last record without decoding every CIE/FDE identifier or copying
/// complete records. Exceptional encodings keep the checked iterator's errors.
pub(crate) fn last_record_span(bytes: &[u8], big: bool) -> Result<Option<RecordSpan>, Error> {
    let mut tail = bytes;
    let mut last = None;
    loop {
        let before = tail.len();
        let mut last_before = before;
        while let Some(prefix) = tail.first_chunk::<4>() {
            let length = if big { u32::from_be_bytes(*prefix) } else { u32::from_le_bytes(*prefix) };
            let total = u64::from(length) + 4;
            if !(4..0xffff_fff0).contains(&length) || total > tail.len() as u64 {
                break;
            }
            // The remaining-slice bound proves total fits usize and the slice.
            last_before = tail.len();
            tail = &tail[total as usize..];
        }
        if tail.len() != before {
            last = Some(RecordSpan {
                offset: bytes.len() - last_before,
                end: bytes.len() - tail.len(),
                format: Format::Dwarf32,
            });
        }
        if tail.is_empty() {
            return Ok(last);
        }
        // One checked step past whatever the fast scan stopped at.
        let base = bytes.len() - tail.len();
        let next = match records(tail, if big { Endian::Big } else { Endian::Little }).next() {
            Some(Ok(Entry::Record(record))) => {
                last = Some(RecordSpan {
                    offset: base + record.offset(),
                    end: base + record.end(),
                    format: record.format(),
                });
                base + record.end()
            }
            Some(Ok(Entry::Terminator { offset })) => base + offset + 4,
            Some(Err(error)) => return Err(section_error(bytes, big, error)),
            None => return Ok(last),
        };
        tail = &bytes[next..];
    }
}

/// The framing error with its offset in the whole section: everything before
/// the failing record framed, so a full scan fails at the same record.
#[cold]
fn section_error(bytes: &[u8], big: bool, local: Error) -> Error {
    records(bytes, if big { Endian::Big } else { Endian::Little }).find_map(Result::err).unwrap_or(local)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn last_span_preserves_framing_errors_and_terminal_padding() {
        for big in [false, true] {
            let mut stream = Vec::new();
            for i in 0u32..96 {
                let length = 4 + i % 19;
                stream.extend_from_slice(&if big { length.to_be_bytes() } else { length.to_le_bytes() });
                stream.extend_from_slice(&[0, 0, 0, 0]);
                stream.extend(std::iter::repeat_n(i as u8, length as usize - 4));
                if i % 11 == 0 {
                    stream.extend_from_slice(&[0; 4]);
                }
            }
            stream.extend_from_slice(&u32::MAX.to_le_bytes());
            stream.extend_from_slice(&if big { 8u64.to_be_bytes() } else { 8u64.to_le_bytes() });
            stream.extend_from_slice(&[0; 8]);
            stream.extend_from_slice(&[0; 7]);
            let expected = |bytes: &[u8]| -> Result<Option<RecordSpan>, Error> {
                let mut last = None;
                for entry in records(bytes, if big { Endian::Big } else { Endian::Little }) {
                    if let Entry::Record(r) = entry? {
                        last = Some(RecordSpan { offset: r.offset(), end: r.end(), format: r.format() });
                    }
                }
                Ok(last)
            };
            for end in 0..=stream.len() {
                assert_eq!(last_record_span(&stream[..end], big), expected(&stream[..end]), "{big}/{end}");
            }
            for malformed in [vec![1, 2, 3], 0xffff_fff0u32.to_le_bytes().to_vec(), u32::MAX.to_le_bytes().to_vec()] {
                assert_eq!(last_record_span(&malformed, big), expected(&malformed));
            }
        }
    }
}
