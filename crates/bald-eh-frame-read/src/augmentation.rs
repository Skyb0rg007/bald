//! Checked CIE augmentation decoding.
use anyhow::Result;
use bald_binary_read::leb128::Leb128Error;
use bald_error::implementation::{integer_context as integer, literal, message, missing};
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

struct Reader<'a>(bald_binary_read::Cursor<'a>);

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Reader(bald_binary_read::Cursor::new(data))
    }
    fn u8(&mut self) -> Result<u8> {
        self.0.read_u8().ok_or_else(|| missing("eh_frame: truncated"))
    }
    fn uleb(&mut self) -> Result<u64> {
        self.0.read_uleb128().map_err(|error| leb_error(error, "unsigned", "u64"))
    }
    fn sleb(&mut self) -> Result<i64> {
        self.0.read_sleb128().map_err(|error| leb_error(error, "signed", "i64"))
    }
    fn skip(&mut self, n: usize) -> Result<()> {
        self.0.skip(n).ok_or_else(|| missing("eh_frame: truncated"))
    }
    fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        self.0.take(n).ok_or_else(|| missing("eh_frame: truncated"))
    }
    fn skip_cstr(&mut self) -> Result<&'a [u8]> {
        let rest = self.0.remaining();
        let len = rest.iter().position(|&b| b == 0).ok_or_else(|| missing("eh_frame: truncated"))?;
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
            f => Err(bald_error::unsupported(format!("eh_frame: unsupported pointer encoding 0x{f:02x}"))),
        }
    }
}

fn leb_error(error: Leb128Error, kind: &str, max: &str) -> anyhow::Error {
    match error {
        Leb128Error::Truncated => literal("eh_frame: truncated"),
        Leb128Error::Overflow => message(format!("eh_frame: {kind} LEB128 exceeds {max}")),
        Leb128Error::TooLong => message(format!("eh_frame: {kind} LEB128 is too long")),
    }
}

/// Parse a CIE's augmentation data and return the FDE pointer encoding.
/// `absptr` is the target's word size, which an absolute pointer occupies.
pub fn parse_cie_fde_enc(cie_bytes: &[u8], absptr: usize) -> Result<u8> {
    Ok(parse_cie(cie_bytes, absptr)?.fde())
}

/// The encoding and optional byte site share one word, keeping the ordinary
/// parser's Result in registers. Explicit augmentation sites are never zero.
#[derive(Clone, Copy)]
pub struct CieEncoding(u64);
impl CieEncoding {
    #[inline]
    pub fn fde(self) -> u8 {
        self.0 as u8
    }
    #[inline]
    pub fn absolute_at(self) -> Option<u32> {
        let offset = (self.0 >> 8) as u32;
        (offset != 0).then_some(offset)
    }
}
pub fn parse_cie(cie_bytes: &[u8], absptr: usize) -> Result<CieEncoding> {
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
    let body = cie_bytes.get(8..).ok_or_else(|| missing("eh_frame: CIE is shorter than its header"))?;
    let mut r = Reader::new(body);
    let version = r.u8()?;
    if version != 1 && version != 3 {
        return Err(bald_error::unsupported(format!("eh_frame: unsupported CIE version {version}")));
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
    let (mut augmentation, base) = if sized {
        let augmentation_len =
            usize::try_from(r.uleb()?).map_err(|e| integer(e, "eh_frame: augmentation data length exceeds usize"))?;
        let base = 8 + r.0.position();
        (Reader::new(r.bytes(augmentation_len)?), base)
    } else {
        (r, 8)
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
                let position = base + augmentation.0.position();
                fde_enc = augmentation.u8()?;
                absolute_at = if fde_enc == DW_EH_PE_ABSPTR {
                    Some(u32::try_from(position).map_err(|e| integer(e, "CIE augmentation offset exceeds u32"))?)
                } else {
                    None
                };
                if lld {
                    break;
                }
            }
            b'S' | b'B' | b'G' => {}
            c => {
                return Err(bald_error::unsupported(format!(
                    "eh_frame: unsupported augmentation character {:?}",
                    c as char
                )));
            }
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
    fn rejects_leb128_values_wider_than_the_destination() {
        let mut unsigned = [0x80; 10];
        unsigned[9] = 0x02;
        let error = Reader::new(&unsigned).uleb().unwrap_err();
        assert!(error.to_string().contains("exceeds u64"), "{error}");

        let mut signed = [0x80; 10];
        signed[9] = 0x01;
        let error = Reader::new(&signed).sleb().unwrap_err();
        assert!(error.to_string().contains("exceeds i64"), "{error}");
    }
}
