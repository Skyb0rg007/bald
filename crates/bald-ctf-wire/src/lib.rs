//! Checked primitives for the GNU CTF wire format, independently implemented
//! from the published CTF specification. No host layout or alignment is assumed.
#![forbid(unsafe_code)]

use anyhow::{Context, Result, bail, ensure};
use bald_ctf_types::{Endian, Limits};
use miniz_oxide::inflate::TINFLStatus;
use miniz_oxide::inflate::core::{DecompressorOxide, decompress, inflate_flags};
use std::borrow::Cow;

pub const ARCHIVE_MAGIC: u64 = 0x8b47_f2a4_d762_3eeb;

/// Fallible allocation for arrays whose wire lengths have already been checked.
pub fn vector<T>(capacity: usize) -> Result<Vec<T>> {
    let mut result = Vec::new();
    result.try_reserve_exact(capacity).context("allocating decoded CTF data")?;
    Ok(result)
}

pub fn copy_bytes(bytes: &[u8]) -> Result<Vec<u8>> {
    let mut result = vector(bytes.len())?;
    result.extend_from_slice(bytes);
    Ok(result)
}

fn inflate(encoded: &[u8], expected: usize) -> Result<Vec<u8>> {
    let initial = encoded.len().saturating_mul(2).max(1).min(expected);
    let mut output = vector(initial)?;
    output.resize(initial, 0);
    let mut decoder = Box::<DecompressorOxide>::default();
    let mut input_pos = 0_usize;
    let mut output_pos = 0_usize;
    let flags = inflate_flags::TINFL_FLAG_PARSE_ZLIB_HEADER | inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF;
    loop {
        let (status, consumed, produced) = decompress(
            &mut decoder,
            encoded.get(input_pos..).context("CTF zlib input position overflow")?,
            &mut output,
            output_pos,
            flags,
        );
        input_pos = input_pos.checked_add(consumed).context("CTF zlib input position overflow")?;
        output_pos = output_pos.checked_add(produced).context("CTF zlib output position overflow")?;
        ensure!(input_pos <= encoded.len() && output_pos <= output.len(), "invalid CTF zlib progress");
        if status == TINFLStatus::Done {
            ensure!(input_pos == encoded.len(), "trailing bytes after CTF zlib stream");
            ensure!(output_pos == expected, "CTF decompressed length disagrees with header");
            output.truncate(output_pos);
            return Ok(output);
        }
        ensure!(status == TINFLStatus::HasMoreOutput, "invalid CTF zlib payload: {status:?}");
        ensure!(output.len() < expected, "CTF zlib payload exceeds declared size");
        let next = output.len().saturating_mul(2).min(expected);
        output.try_reserve_exact(next - output.len()).context("allocating expanded CTF payload")?;
        output.resize(next, 0);
    }
}

pub fn range(bytes: &[u8], start: usize, len: usize) -> Result<&[u8]> {
    let end = start.checked_add(len).context("CTF offset overflow")?;
    bytes.get(start..end).context("CTF range extends beyond input")
}

pub fn offset(value: u64) -> Result<usize> {
    usize::try_from(value).context("CTF offset does not fit address space")
}

pub struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
    endian: Endian,
}

impl<'a> Cursor<'a> {
    pub fn new(bytes: &'a [u8], endian: Endian) -> Self {
        Self { bytes, pos: 0, endian }
    }
    pub fn remaining(&self) -> usize {
        self.bytes.len() - self.pos
    }
    pub fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let value = range(self.bytes, self.pos, len)?;
        self.pos += len;
        Ok(value)
    }
    pub fn u16(&mut self) -> Result<u16> {
        let b: [u8; 2] = self.take(2)?.try_into()?;
        Ok(match self.endian {
            Endian::Little => u16::from_le_bytes(b),
            Endian::Big => u16::from_be_bytes(b),
        })
    }
    pub fn u32(&mut self) -> Result<u32> {
        let b: [u8; 4] = self.take(4)?.try_into()?;
        Ok(match self.endian {
            Endian::Little => u32::from_le_bytes(b),
            Endian::Big => u32::from_be_bytes(b),
        })
    }
    pub fn u64(&mut self) -> Result<u64> {
        let b: [u8; 8] = self.take(8)?.try_into()?;
        Ok(match self.endian {
            Endian::Little => u64::from_le_bytes(b),
            Endian::Big => u64::from_be_bytes(b),
        })
    }
}

/// String references use bit 31 to select the ELF string table.
/// The budget counts copied bytes, including repeated references.
pub struct Strings<'a> {
    internal: &'a [u8],
    external: Option<&'a [u8]>,
    remaining: usize,
}

impl<'a> Strings<'a> {
    pub fn new(internal: &'a [u8], external: Option<&'a [u8]>, limit: usize) -> Result<Self> {
        ensure!(internal.first() == Some(&0), "CTF string table must start with NUL");
        Ok(Self { internal, external, remaining: limit })
    }
    pub fn get(&mut self, reference: u32) -> Result<Vec<u8>> {
        let table = if reference & 0x8000_0000 != 0 {
            self.external.context("CTF requires an external ELF string table")?
        } else {
            self.internal
        };
        let value = nul_string(table, (reference & 0x7fff_ffff) as usize)?;
        self.copy(value)
    }
    pub fn copy(&mut self, value: &[u8]) -> Result<Vec<u8>> {
        self.remaining = self.remaining.checked_sub(value.len()).context("CTF decoded string limit exceeded")?;
        copy_bytes(value)
    }
}

pub fn nul_string(bytes: &[u8], start: usize) -> Result<&[u8]> {
    let tail = bytes.get(start..).context("CTF string offset out of bounds")?;
    let len = tail.iter().position(|&b| b == 0).context("unterminated CTF string")?;
    Ok(&tail[..len])
}

/// Header offsets are relative to the end of the uncompressed header.
pub struct Header<'a> {
    pub endian: Endian,
    pub version: u8,
    pub flags: u8,
    pub parent_label: u32,
    pub parent_name: u32,
    pub cu_name: u32,
    pub offsets: [usize; 9],
    pub payload: Cow<'a, [u8]>,
}

impl<'a> Header<'a> {
    pub fn read(bytes: &'a [u8], limits: Limits) -> Result<Self> {
        ensure!(bytes.len() <= limits.max_bytes, "CTF input byte limit exceeded");
        let preamble = range(bytes, 0, 4)?;
        let endian = match &preamble[..2] {
            [0xf2, 0xdf] => Endian::Little,
            [0xdf, 0xf2] => Endian::Big,
            _ => bail!("invalid CTF dictionary magic"),
        };
        let version = preamble[2];
        ensure!((1..=4).contains(&version), "unsupported CTF version {version}");
        // Version 2 is the rare persisted upgraded-v1 representation. Its mixed
        // historical layout is not described by the current wire specification.
        ensure!(version != 2, "unsupported CTF upgraded-v1 version 2");
        let flags = preamble[3];
        ensure!(flags & !0xf == 0, "unsupported CTF flags {flags:#x}");
        ensure!(version == 4 || flags & !1 == 0, "unsupported flags on legacy CTF dictionary");
        let header_len = match version {
            1 => 36,
            3 => 40,
            _ => 52,
        };
        let mut c = Cursor::new(range(bytes, 4, header_len - 4)?, endian);
        let parent_label = c.u32()?;
        let parent_name = c.u32()?;
        let cu_name = if version == 4 { c.u32()? } else { 0 };
        let label = c.u32()? as usize;
        let object = c.u32()? as usize;
        let function = c.u32()? as usize;
        let object_index = if version == 4 { c.u32()? as usize } else { function };
        let function_index = if version == 4 { c.u32()? as usize } else { function };
        let variable = if version >= 3 { c.u32()? as usize } else { 0 };
        let types = c.u32()? as usize;
        let strings = c.u32()? as usize;
        let string_len = c.u32()? as usize;
        let offsets = [
            label,
            object,
            function,
            if version == 4 {
                object_index
            } else if version == 1 {
                types
            } else {
                variable
            },
            if version == 4 {
                function_index
            } else if version == 1 {
                types
            } else {
                variable
            },
            if version == 1 { types } else { variable },
            types,
            strings,
            strings.checked_add(string_len).context("CTF string table end overflow")?,
        ];
        ensure!(offsets.windows(2).all(|w| w[0] <= w[1]), "CTF section offsets are not ordered");
        ensure!(
            offsets[..8].iter().all(|x| x % if version == 1 { 2 } else { 4 } == 0),
            "misaligned CTF section offset"
        );
        let expected = offsets[8];
        ensure!(expected <= limits.max_bytes.saturating_sub(header_len), "CTF expanded byte limit exceeded");
        let encoded = bytes.get(header_len..).context("truncated CTF header")?;
        let payload = if flags & 1 != 0 {
            let decoded = inflate(encoded, expected)?;
            Cow::Owned(decoded)
        } else {
            ensure!(encoded.len() == expected, "CTF payload length disagrees with header");
            Cow::Borrowed(encoded)
        };
        Ok(Self { endian, version, flags, parent_label, parent_name, cu_name, offsets, payload })
    }
    pub fn section(&self, index: usize) -> Result<&[u8]> {
        let a = *self.offsets.get(index).context("invalid CTF section index")?;
        let next = index.checked_add(1).context("invalid CTF section index")?;
        let b = *self.offsets.get(next).context("invalid CTF section index")?;
        range(&self.payload, a, b.checked_sub(a).context("unordered CTF section offsets")?)
    }
}

impl Strings<'_> {
    pub fn remaining(&self) -> usize {
        self.remaining
    }
}

/// Every variable-length array is checked against its containing section before
/// allocating. IDs from the 16-bit version are normalized to current child IDs.
pub fn type_id(raw: u32, version: u8) -> bald_ctf_types::TypeId {
    bald_ctf_types::TypeId(if version == 1 && raw & 0x8000 != 0 { (raw & 0x7fff) | 0x8000_0000 } else { raw })
}

pub fn read_types(
    bytes: &[u8],
    endian: Endian,
    version: u8,
    strings: &mut Strings<'_>,
    type_limit: usize,
    reference_limit: &mut usize,
) -> Result<Vec<bald_ctf_types::Type>> {
    use bald_ctf_types::{Enumerator, Kind, Member, Type};
    let mut c = Cursor::new(bytes, endian);
    let mut types = Vec::new();
    while c.remaining() > 0 {
        ensure!(types.len() < type_limit, "CTF type limit exceeded");
        let name = strings.get(c.u32()?)?;
        let info = if version == 1 { u32::from(c.u16()?) } else { c.u32()? };
        let raw = if version == 1 { u32::from(c.u16()?) } else { c.u32()? };
        let (code, root, n) = if version == 1 {
            ((info >> 11) as u8, info & 0x400 != 0, (info & 0x3ff) as usize)
        } else {
            ((info >> 26) as u8, info & 0x0200_0000 != 0, (info & 0x01ff_ffff) as usize)
        };
        ensure!(code <= 14, "unsupported CTF type kind {code}");
        let size_kind = matches!(code, 0 | 1 | 2 | 4 | 6 | 7 | 8 | 14);
        let sentinel = if version == 1 { 0xffff } else { u32::MAX };
        let size = if size_kind && raw == sentinel {
            (u64::from(c.u32()?) << 32) | u64::from(c.u32()?)
        } else {
            u64::from(raw)
        };
        let refs = match code {
            3 | 10..=14 => 1,
            4 => 2,
            5 => n + 1,
            6..=8 => n,
            _ => 0,
        };
        *reference_limit = reference_limit.checked_sub(refs).context("CTF reference limit exceeded")?;
        let element_size = match code {
            1 | 2 => 4,
            4 => {
                if version == 1 {
                    8
                } else {
                    12
                }
            }
            5 => {
                if version == 1 {
                    2
                } else {
                    4
                }
            }
            6 | 7 => {
                if version == 1 {
                    if size >= 8192 { 16 } else { 8 }
                } else if size >= 536_870_912 {
                    16
                } else {
                    12
                }
            }
            8 | 14 => 8,
            _ => 0,
        };
        let count = match code {
            1 | 2 | 4 | 14 => 1,
            5..=8 => n,
            _ => 0,
        };
        let needed = count.checked_mul(element_size).context("CTF type payload length overflow")?;
        ensure!(needed <= c.remaining(), "truncated CTF type kind {code} payload");
        let id = type_id(raw, version);
        let kind = match code {
            0 => {
                ensure!(n == 0, "unsupported variable-length CTF unknown type");
                Kind::Unknown
            }
            1 => Kind::Integer { size, encoding: c.u32()? },
            2 => Kind::Float { size, encoding: c.u32()? },
            3 => Kind::Pointer(id),
            4 => {
                let element = read_id(&mut c, version)?;
                let index = read_id(&mut c, version)?;
                Kind::Array { element, index, count: c.u32()? }
            }
            5 => {
                let mut args = vector(n)?;
                for _ in 0..n {
                    args.push(read_id(&mut c, version)?);
                }
                let variadic = args.last().is_some_and(|x| x.0 == 0);
                if variadic {
                    args.pop();
                }
                if n % 2 != 0 {
                    c.take(if version == 1 { 2 } else { 4 })?;
                }
                Kind::Function { returns: id, args, variadic }
            }
            6 | 7 => {
                let mut members = vector(n)?;
                for _ in 0..n {
                    let name = strings.get(c.u32()?)?;
                    let (ty, offset) = if version == 1 {
                        let ty = read_id(&mut c, version)?;
                        let low = c.u16()?;
                        let offset = if size >= 8192 {
                            (u64::from(c.u32()?) << 32) | u64::from(c.u32()?)
                        } else {
                            u64::from(low)
                        };
                        (ty, offset)
                    } else {
                        let high = c.u32()?;
                        let ty = read_id(&mut c, version)?;
                        let offset = if size >= 536_870_912 {
                            (u64::from(high) << 32) | u64::from(c.u32()?)
                        } else {
                            u64::from(high)
                        };
                        (ty, offset)
                    };
                    members.push(Member { name, ty, offset });
                }
                if code == 6 { Kind::Struct { size, members } } else { Kind::Union { size, members } }
            }
            8 => {
                let mut values = vector(n)?;
                for _ in 0..n {
                    values.push(Enumerator { name: strings.get(c.u32()?)?, value: c.u32()? as i32 });
                }
                Kind::Enum { size, values }
            }
            9 => Kind::Forward { kind: u8::try_from(raw).context("invalid CTF forward kind")? },
            10 => Kind::Typedef(id),
            11 => Kind::Volatile(id),
            12 => Kind::Const(id),
            13 => Kind::Restrict(id),
            14 => {
                ensure!(version != 1, "unsupported slice in CTF v1");
                Kind::Slice { size, base: type_id(c.u32()?, version), offset: c.u16()?, bits: c.u16()? }
            }
            _ => bail!("unsupported CTF type kind {code}"),
        };
        types.try_reserve(1).context("allocating CTF type table")?;
        types.push(Type { name, root, kind });
    }
    Ok(types)
}

pub fn read_id(c: &mut Cursor<'_>, version: u8) -> Result<bald_ctf_types::TypeId> {
    Ok(type_id(if version == 1 { u32::from(c.u16()?) } else { c.u32()? }, version))
}

#[cfg(test)]
mod tests {
    use super::Header;
    use bald_ctf_types::Endian;
    use std::borrow::Cow;

    #[test]
    fn public_section_access_rejects_overflow_and_unordered_offsets() {
        let mut h = Header {
            endian: Endian::Little,
            version: 4,
            flags: 0,
            parent_label: 0,
            parent_name: 0,
            cu_name: 0,
            offsets: [0; 9],
            payload: Cow::Borrowed(&[]),
        };
        assert!(h.section(usize::MAX).is_err());
        h.offsets[0] = 1;
        assert!(h.section(0).is_err());
    }
}
