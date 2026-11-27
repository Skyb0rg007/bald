use bald_binary_read::leb128::Leb128Error;
use std::fmt;
// DW_EH_PE pointer encodings
const DW_EH_PE_ABSPTR: u8 = 0x00;
const DW_EH_PE_ULEB128: u8 = 0x01;
const DW_EH_PE_UDATA2: u8 = 0x02;
const DW_EH_PE_UDATA4: u8 = 0x03;
const DW_EH_PE_UDATA8: u8 = 0x04;
const DW_EH_PE_SIGNED: u8 = 0x08;
const DW_EH_PE_SLEB128: u8 = 0x09;
const DW_EH_PE_SDATA2: u8 = 0x0a;
const DW_EH_PE_SDATA4: u8 = 0x0b;
const DW_EH_PE_SDATA8: u8 = 0x0c;

/// Why a CIE's augmentation cannot be read, and the byte of the CIE where
/// reading stopped. It is eight bytes, so a parse's `Result` stays in registers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CieError {
    offset: u32,
    kind: CieErrorKind,
}

impl CieError {
    /// Offset into the CIE bytes passed in, saturating at `u32::MAX`.
    #[inline]
    pub const fn offset(&self) -> u32 {
        self.offset
    }

    #[inline]
    pub const fn kind(&self) -> CieErrorKind {
        self.kind
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum CieErrorKind {
    /// The CIE ends inside its header or augmentation.
    Truncated,
    /// A CIE version other than 1 or 3.
    UnsupportedVersion(u8),
    /// An augmentation character this parser does not know.
    UnsupportedAugmentation(u8),
    /// A personality pointer encoding this parser cannot skip.
    UnsupportedPointerEncoding(u8),
    /// A LEB128 value does not fit in 64 bits.
    Leb128Overflow,
    /// A LEB128 value has more bytes than a 64-bit value needs.
    Leb128TooLong,
    /// The FDE encoding's offset does not fit in 32 bits.
    OffsetOutOfRange,
}

impl CieErrorKind {
    /// Whether the CIE may be valid, but uses something not implemented here.
    #[inline]
    pub const fn is_unsupported(self) -> bool {
        matches!(
            self,
            Self::UnsupportedVersion(_) | Self::UnsupportedAugmentation(_) | Self::UnsupportedPointerEncoding(_)
        )
    }
}

impl fmt::Display for CieError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.kind {
            CieErrorKind::Truncated => f.write_str("eh_frame: truncated CIE"),
            CieErrorKind::UnsupportedVersion(version) => write!(f, "eh_frame: unsupported CIE version {version}"),
            CieErrorKind::UnsupportedAugmentation(c) => {
                write!(f, "eh_frame: unsupported augmentation character {:?}", c as char)
            }
            CieErrorKind::UnsupportedPointerEncoding(encoding) => {
                write!(f, "eh_frame: unsupported pointer encoding 0x{encoding:02x}")
            }
            CieErrorKind::Leb128Overflow => f.write_str("eh_frame: LEB128 value exceeds 64 bits"),
            CieErrorKind::Leb128TooLong => f.write_str("eh_frame: LEB128 value is too long"),
            CieErrorKind::OffsetOutOfRange => f.write_str("eh_frame: CIE augmentation offset exceeds u32"),
        }
    }
}

impl std::error::Error for CieError {}

type Result<T> = std::result::Result<T, CieError>;

/// A reader over part of a CIE that starts `base` bytes into it.
struct Reader<'a> {
    cursor: bald_binary_read::Cursor<'a>,
    base: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8], base: usize) -> Self {
        Reader { cursor: bald_binary_read::Cursor::new(data), base }
    }
    fn position(&self) -> usize {
        self.base + self.cursor.position()
    }
    #[cold]
    fn fail(&self, kind: CieErrorKind) -> CieError {
        CieError { offset: u32::try_from(self.position()).unwrap_or(u32::MAX), kind }
    }
    fn u8(&mut self) -> Result<u8> {
        self.cursor.read_u8().ok_or_else(|| self.fail(CieErrorKind::Truncated))
    }
    fn uleb(&mut self) -> Result<u64> {
        self.cursor.read_uleb128().map_err(|error| self.leb_error(error))
    }
    fn sleb(&mut self) -> Result<i64> {
        self.cursor.read_sleb128().map_err(|error| self.leb_error(error))
    }
    fn skip(&mut self, n: usize) -> Result<()> {
        self.cursor.skip(n).ok_or_else(|| self.fail(CieErrorKind::Truncated))
    }
    fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        self.cursor.take(n).ok_or_else(|| self.fail(CieErrorKind::Truncated))
    }
    fn skip_cstr(&mut self) -> Result<&'a [u8]> {
        let rest = self.cursor.remaining();
        let len = rest.iter().position(|&b| b == 0).ok_or_else(|| self.fail(CieErrorKind::Truncated))?;
        self.skip(len + 1)?;
        Ok(&rest[..len])
    }
    /// `absptr` is the width of DW_EH_PE_absptr: the target's word.
    fn skip_encoded_ptr(&mut self, enc: u8, absptr: usize) -> Result<()> {
        match enc & 0x0f {
            DW_EH_PE_ABSPTR | DW_EH_PE_SIGNED => self.skip(absptr),
            DW_EH_PE_UDATA8 | DW_EH_PE_SDATA8 => self.skip(8),
            DW_EH_PE_UDATA4 | DW_EH_PE_SDATA4 => self.skip(4),
            DW_EH_PE_UDATA2 | DW_EH_PE_SDATA2 => self.skip(2),
            DW_EH_PE_ULEB128 | DW_EH_PE_SLEB128 => self.uleb().map(|_| ()),
            _ => Err(self.fail(CieErrorKind::UnsupportedPointerEncoding(enc))),
        }
    }
    fn leb_error(&self, error: Leb128Error) -> CieError {
        self.fail(match error {
            Leb128Error::Truncated => CieErrorKind::Truncated,
            Leb128Error::Overflow => CieErrorKind::Leb128Overflow,
            Leb128Error::TooLong => CieErrorKind::Leb128TooLong,
        })
    }
}

/// Parse a CIE's augmentation data and return the FDE pointer encoding.
/// `absptr` is the target's word size, which an absolute pointer occupies.
pub fn parse_cie_fde_enc(cie_bytes: &[u8], absptr: usize) -> Result<u8> {
    Ok(parse_cie(cie_bytes, absptr)?.fde())
}

/// The encoding and optional byte site share one word, keeping the ordinary
/// parser's Result in registers. Explicit augmentation sites are never zero.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct CieEncoding(u64);
impl CieEncoding {
    #[inline]
    pub fn fde(self) -> u8 {
        self.0 as u8
    }
    #[cfg(test)]
    #[inline]
    fn absolute_at(self) -> Option<u32> {
        let offset = (self.0 >> 8) as u32;
        (offset != 0).then_some(offset)
    }
}
fn parse_cie(cie_bytes: &[u8], absptr: usize) -> Result<CieEncoding> {
    parse_cie_for(cie_bytes, absptr, false)
}

/// LLD stops its FDE-encoding scan at the first R augmentation.
pub fn parse_cie_for(cie_bytes: &[u8], absptr: usize, lld: bool) -> Result<CieEncoding> {
    // The ubiquitous version-1 zR prefix has two single-byte alignment LEBs
    // and exactly one augmentation byte. These checks prove every read the
    // full decoder would perform; CFA instructions remain untouched.
    if let Some(prefix) = cie_bytes.get(8..17)
        && prefix.starts_with(&[1, b'z', b'R', 0])
        && prefix[4] & 0x80 == 0
        && prefix[5] & 0x80 == 0
        && prefix[7] == 1
    {
        return Ok(CieEncoding(if prefix[8] == 0 { 16 << 8 } else { u64::from(prefix[8]) }));
    }
    parse_cie_full(cie_bytes, absptr, lld)
}
fn parse_cie_full(cie_bytes: &[u8], absptr: usize, lld: bool) -> Result<CieEncoding> {
    // Skip length (4) + CIE id (4).
    let body = cie_bytes.get(8..).ok_or(CieError { offset: 0, kind: CieErrorKind::Truncated })?;
    let mut r = Reader::new(body, 8);
    let version = r.u8()?;
    if version != 1 && version != 3 {
        return Err(CieError { offset: 8, kind: CieErrorKind::UnsupportedVersion(version) });
    }
    let aug = r.skip_cstr()?;
    r.uleb()?; // code alignment factor
    r.sleb()?; // data alignment factor
    if version == 1 {
        r.u8()?; // return address register
    } else {
        r.uleb()?;
    }
    let mut fde_enc = DW_EH_PE_ABSPTR;
    let mut absolute_at = None;
    // Without the 'z' length prefix the data follows inline, as LLD reads it.
    let sized = aug.first() == Some(&b'z');
    let mut augmentation = if sized {
        // A length beyond usize is longer than the CIE itself.
        let augmentation_len = usize::try_from(r.uleb()?).map_err(|_| r.fail(CieErrorKind::Truncated))?;
        let base = r.position();
        Reader::new(r.bytes(augmentation_len)?, base)
    } else {
        r
    };
    for &c in &aug[usize::from(sized)..] {
        match c {
            b'L' => {
                augmentation.u8()?; // LSDA encoding
            }
            b'P' => {
                let enc = augmentation.u8()?;
                augmentation.skip_encoded_ptr(enc, absptr)?; // personality pointer
            }
            b'R' => {
                let position = augmentation.position();
                fde_enc = augmentation.u8()?;
                absolute_at = if fde_enc == DW_EH_PE_ABSPTR {
                    Some(u32::try_from(position).map_err(|_| augmentation.fail(CieErrorKind::OffsetOutOfRange))?)
                } else {
                    None
                };
                if lld {
                    break;
                }
            }
            b'S' | b'B' | b'G' => {}
            c => return Err(augmentation.fail(CieErrorKind::UnsupportedAugmentation(c))),
        }
    }
    Ok(CieEncoding(u64::from(fde_enc) | (u64::from(absolute_at.unwrap_or(0)) << 8)))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn common_prefix_retains_checked_decoder_semantics() {
        for encoding in 0..=255u8 {
            for code in [0, 1, 127] {
                for data in [0, 0x40, 0x78, 0x7f] {
                    let mut cie = vec![0; 8];
                    cie.extend_from_slice(&[1, b'z', b'R', 0, code, data, 16, 1, encoding]);
                    for word in [4, 8] {
                        assert_eq!(parse_cie(&cie, word).unwrap().0, parse_cie_full(&cie, word, false).unwrap().0);
                    }
                }
            }
        }
        let mut cie = vec![0; 8];
        cie.extend_from_slice(&[1, b'z', b'R', 0, 1, 0x78, 16, 1, 0x1b]);
        for length in 0..cie.len() {
            assert!(parse_cie(&cie[..length], 8).is_err());
        }
        for body in
            [&[1, b'z', b'R', 0, 0x81, 0, 0x78, 16, 1, 0x1b][..], &[1, b'z', b'R', 0, 1, 0x80, 0, 16, 1, 0x1b][..]]
        {
            let mut cie = vec![0; 8];
            cie.extend_from_slice(body);
            assert_eq!(parse_cie(&cie, 8).unwrap().fde(), 0x1b);
        }
        cie[15] = 0; // An empty augmentation cannot borrow the CFA byte as R.
        assert!(parse_cie(&cie, 8).is_err());
    }
    #[test]
    fn lld_stops_augmentation_validation_only_after_the_encoding() {
        for sized in [false, true] {
            let mut bytes = vec![0; 8];
            bytes.push(1);
            if sized {
                bytes.push(b'z');
            }
            bytes.extend_from_slice(&[b'R', b'X', 0, 1, 0x78, 16]);
            if sized {
                bytes.push(1);
            }
            bytes.push(0x1b);
            assert_eq!(parse_cie_for(&bytes, 8, true).unwrap().fde(), 0x1b);
            assert!(parse_cie(&bytes, 8).is_err());
            bytes[if sized { 10 } else { 9 }] = b'X';
            assert!(parse_cie_for(&bytes, 8, true).is_err());
        }
    }
    #[test]
    fn absolute_encoding_site_tracks_sized_and_inline_augmentations() {
        for sized in [false, true] {
            let mut cie = vec![0; 8];
            cie.extend_from_slice(if sized {
                &[3, b'z', b'L', b'R', 0, 1, 0x78, 16, 2]
            } else {
                &[3, b'L', b'R', 0, 1, 0x78, 16]
            });
            cie.extend_from_slice(&[0xff, 0]);
            let position = cie.len() - 1;
            let encoding = parse_cie(&cie, 8).unwrap();
            assert_eq!(encoding.fde(), 0);
            assert_eq!(encoding.absolute_at(), Some(position as u32));
            cie[position] = 0x1c;
            assert!(parse_cie(&cie, 8).unwrap().absolute_at().is_none());
        }
    }
    #[test]
    fn each_failure_reports_its_kind_and_offset() {
        assert_eq!(size_of::<CieError>(), 8);
        assert_eq!(size_of::<Result<CieEncoding>>(), 16);
        let cie = |body: &[u8]| [&[0; 8][..], body].concat();
        let cases = [
            (vec![0; 7], CieErrorKind::Truncated, 0),
            (cie(&[2, 0]), CieErrorKind::UnsupportedVersion(2), 8),
            (cie(&[1, b'z']), CieErrorKind::Truncated, 9),
            (cie(&[1, b'z', b'Q', 0, 1, 0x78, 16, 0]), CieErrorKind::UnsupportedAugmentation(b'Q'), 16),
            (cie(&[1, b'z', b'P', 0, 1, 0x78, 16, 2, 0x05, 0]), CieErrorKind::UnsupportedPointerEncoding(0x05), 17),
            (cie(&[1, b'z', b'R', 0, 1, 0x78, 16, 1]), CieErrorKind::Truncated, 16),
        ];
        for (bytes, kind, offset) in cases {
            let error = parse_cie(&bytes, 8).unwrap_err();
            assert_eq!((error.kind(), error.offset()), (kind, offset), "{bytes:?}: {error}");
        }
        assert!(CieErrorKind::UnsupportedVersion(2).is_unsupported());
        assert!(!CieErrorKind::Truncated.is_unsupported());
        assert_eq!(parse_cie(&cie(&[4]), 8).unwrap_err().to_string(), "eh_frame: unsupported CIE version 4");
    }
    #[test]
    fn rejects_leb128_values_wider_than_the_destination() {
        let mut unsigned = [0x80; 10];
        unsigned[9] = 0x02;
        let error = Reader::new(&unsigned, 0).uleb().unwrap_err();
        assert_eq!(error.kind(), CieErrorKind::Leb128Overflow, "{error}");

        let mut signed = [0x80; 10];
        signed[9] = 0x01;
        let error = Reader::new(&signed, 0).sleb().unwrap_err();
        assert_eq!(error.kind(), CieErrorKind::Leb128Overflow, "{error}");
    }
}
