//! AArch64 feature attributes and the required pointer-authentication schema.
pub mod elf;
pub mod notes;
use anyhow::{Result, bail, ensure};
use bald_binary_read::Cursor;
use bald_layout_records::GnuProperty;

pub const PAUTH_PROPERTY: u32 = 0xc000_0001;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoreInfo {
    pub platform: u64,
    pub schema: u64,
}
impl CoreInfo {
    pub fn property(self) -> GnuProperty {
        GnuProperty {
            kind: PAUTH_PROPERTY,
            value: self.platform as u32,
            upper: (self.platform >> 32) as u32,
            size: 16,
            extra: self.schema,
        }
    }
    pub fn from_property(property: &GnuProperty) -> Option<Self> {
        (property.kind == PAUTH_PROPERTY && property.size == 16).then_some(Self {
            platform: u64::from(property.value) | u64::from(property.upper) << 32,
            schema: property.extra,
        })
    }
}
#[derive(Default, Debug)]
pub struct Attributes {
    pub features: Option<u32>,
    pub pauth: Option<CoreInfo>,
}

/// Parse concatenated attribute blobs, including required aeabi_pauthabi.
pub fn read(data: &[u8], big: bool) -> Result<Attributes> {
    let Some(mut data) = data.strip_prefix(b"A") else {
        return Ok(Attributes::default());
    };
    let (mut all, mut blob, mut blobs) = (None::<u32>, None, 0);
    let mut core = None;
    loop {
        let next_blob = data.first() == Some(&b'A') && data.get(5..11) == Some(b"aeabi_");
        if data.is_empty() || next_blob {
            blobs += 1;
            all = Some(all.unwrap_or(u32::MAX) & blob.unwrap_or(0));
            if data.is_empty() {
                return Ok(Attributes {
                    features: all.filter(|_| blobs > 1 || blob.is_some()),
                    pauth: core,
                });
            }
            (data, blob) = (&data[1..], None);
            continue;
        }
        let length = data
            .get(..4)
            .map(|n| {
                if big {
                    u32::from_be_bytes(n.try_into().unwrap())
                } else {
                    u32::from_le_bytes(n.try_into().unwrap())
                }
            })
            .unwrap_or(0) as usize;
        ensure!(
            (4..=data.len()).contains(&length),
            "malformed AArch64 build-attribute subsection"
        );
        let (subsection, rest) = data.split_at(length);
        data = rest;
        let body = &subsection[4..];
        let Some(end) = body.iter().position(|&byte| byte == 0) else {
            bail!("unterminated AArch64 build-attribute vendor");
        };
        let (name, header) = (&body[..end], &body[end + 1..]);
        ensure!(
            header.len() >= 2,
            "truncated AArch64 build-attribute header"
        );
        match name {
            b"aeabi_feature_and_bits" => {
                if header[1] != 0 {
                    blob = Some(0);
                    continue;
                }
                let mut cursor = Cursor::new(&header[2..]);
                let mut bits = 0;
                while !cursor.is_done() {
                    let (Ok(tag), Ok(value)) = (cursor.read_uleb128(), cursor.read_uleb128())
                    else {
                        break;
                    };
                    if value == 1 && tag < 32 {
                        bits |= 1 << tag;
                    }
                }
                blob = Some(bits);
            }
            b"aeabi_pauthabi" => {
                ensure!(header[1] == 0, "aeabi_pauthabi requires ULEB128 values");
                let mut cursor = Cursor::new(&header[2..]);
                let mut values = [None; 2];
                while !cursor.is_done() {
                    let tag = cursor.read_uleb128().map_err(|_| {
                        anyhow::anyhow!("malformed AArch64 PAuth attribute integer")
                    })?;
                    let value = cursor.read_uleb128().map_err(|_| {
                        anyhow::anyhow!("malformed AArch64 PAuth attribute integer")
                    })?;
                    if (1..=2).contains(&tag) {
                        let slot = &mut values[tag as usize - 1];
                        ensure!(
                            slot.is_none_or(|old| old == value),
                            "conflicting AArch64 PAuth attribute values"
                        );
                        *slot = Some(value);
                    } else if header[0] == 0 {
                        bail!("unknown required AArch64 PAuth attribute {tag}");
                    }
                }
                let mut value = CoreInfo {
                    platform: values[0].unwrap_or(0),
                    schema: values[1].unwrap_or(0),
                };
                if value.platform != 0 || value.schema != 0 {
                    if value.platform == 0 && value.schema == 1 {
                        value.schema = 0;
                    }
                    ensure!(
                        core.is_none_or(|old| old == value),
                        "incompatible values of AArch64 PAuth core info found"
                    );
                    core = Some(value);
                }
            }
            _ if header[0] == 0 => bail!(
                "unknown required AArch64 build-attribute subsection {}",
                String::from_utf8_lossy(name)
            ),
            _ => (),
        }
    }
}

/// Append the mandatory signing-schema subsection to a merged attributes blob.
pub fn append(out: &mut Vec<u8>, core: CoreInfo, big: bool) {
    let core = if core.platform == 0 && core.schema == 0 {
        CoreInfo {
            platform: 0,
            schema: 1,
        }
    } else {
        core
    };
    let start = out.len();
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(b"aeabi_pauthabi\0\0\0");
    for (tag, mut value) in [(1, core.platform), (2, core.schema)] {
        out.push(tag);
        loop {
            let byte = value as u8 & 127;
            value >>= 7;
            out.push(byte | if value == 0 { 0 } else { 128 });
            if value == 0 {
                break;
            }
        }
    }
    let length = (out.len() - start) as u32;
    out[start..start + 4].copy_from_slice(&if big {
        length.to_be_bytes()
    } else {
        length.to_le_bytes()
    });
}

/// Merge each input's declared contract. Missing contracts are only reported
/// when explicitly requested; two present and incompatible contracts never mix.
pub fn merge(
    mut inputs: Vec<(usize, CoreInfo)>,
    names: &[(&str, bool)],
    report: bald_args_elf::CetReport,
    diagnostics: &bald_args_diagnostics::Diagnostics,
) -> Result<Option<CoreInfo>> {
    inputs.sort_unstable_by_key(|&(index, _)| index);
    let mut chosen: Option<(usize, CoreInfo)> = None;
    for &(index, value) in &inputs {
        if let Some((first, old)) = chosen {
            ensure!(
                old == value,
                "incompatible values of AArch64 PAuth core info found in {} and {}: {:?} versus {:?}",
                names[first].0,
                names[index].0,
                old,
                value
            );
        } else {
            chosen = Some((index, value));
        }
    }
    if chosen.is_some() && report != bald_args_elf::CetReport::None {
        let mut present = inputs.iter().map(|&(index, _)| index).peekable();
        for (index, &(name, code)) in names.iter().enumerate() {
            while present.peek().is_some_and(|&old| old < index) {
                present.next();
            }
            if code && present.peek() != Some(&index) {
                let message =
                    format!("{name}: missing AArch64 PAuth ABI core info (-z pauth-report)");
                if report == bald_args_elf::CetReport::Error {
                    bail!("{message}");
                }
                diagnostics.warn(format_args!("{message}"));
            }
        }
    }
    Ok(chosen.map(|(_, value)| value))
}

/// Emit architecture feature bits and the signing schema in one attributes blob.
pub fn encode(properties: &[GnuProperty], big: bool) -> Vec<u8> {
    let bits = properties
        .iter()
        .find(|p| p.kind == 0xc000_0000)
        .map_or(0, |p| p.value);
    let name = b"aeabi_feature_and_bits\0";
    let length = 4 + name.len() + 2 + 6;
    let mut out = vec![b'A'];
    out.extend_from_slice(&if big {
        (length as u32).to_be_bytes()
    } else {
        (length as u32).to_le_bytes()
    });
    out.extend_from_slice(name);
    out.extend_from_slice(&[1, 0]);
    for tag in 0..3u8 {
        out.extend_from_slice(&[tag, u8::from(bits & 1 << tag != 0)]);
    }
    if let Some(core) = properties.iter().find_map(CoreInfo::from_property) {
        append(&mut out, core, big);
    }
    out
}
