//! AArch64 PAuth ABI core information: an exact platform/schema pair.
use anyhow::Result;
use bald_args_diagnostics::Diagnostics;
use bald_args_elf::CetReport;
use bald_layout_records::GnuProperty;

pub const PROPERTY: u32 = 0xc000_0001;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoreInfo {
    pub platform: u64,
    pub version: u64,
}
impl CoreInfo {
    pub fn read(bytes: &[u8], big: bool) -> Result<Self, String> {
        if bytes.len() != 16 {
            return Err(format!(
                "GNU_PROPERTY_AARCH64_FEATURE_PAUTH entry is invalid: expected 16 bytes, but got {}",
                bytes.len()
            ));
        }
        let word = |bytes: &[u8]| {
            let bytes = bytes.try_into().unwrap();
            if big {
                u64::from_be_bytes(bytes)
            } else {
                u64::from_le_bytes(bytes)
            }
        };
        Ok(Self {
            platform: word(&bytes[..8]),
            version: word(&bytes[8..]),
        })
    }
    pub const fn valid(self) -> bool {
        self.platform != 0
    }
    pub const fn property(self) -> GnuProperty {
        GnuProperty {
            kind: PROPERTY,
            value: self.platform as u32,
            upper: (self.platform >> 32) as u32,
            size: 16,
            tail: self.version,
        }
    }
}

/// First marked object chooses the output pair. Missing marks report only if
/// some selected object is marked; present but different pairs always fail.
pub fn merge<'a>(
    inputs: impl Iterator<Item = (&'a str, Option<CoreInfo>)> + Clone,
    report: CetReport,
    diagnostics: &Diagnostics,
) -> Result<Option<CoreInfo>> {
    let Some((reference, core)) = inputs
        .clone()
        .find_map(|(name, core)| core.map(|core| (name, core)))
    else {
        return Ok(None);
    };
    let mut errors = Vec::new();
    for (name, value) in inputs {
        match value {
            None if report != CetReport::None => {
                let message = format!("{name}: -z pauth-report: file does not have AArch64 PAuth core info while '{reference}' has one");
                if report == CetReport::Warning { diagnostics.warn(format_args!("{message}")); } else { errors.push(message); }
            }
            Some(other) if core != other => errors.push(format!(
                "incompatible values of AArch64 PAuth core info found\nplatform:\n>>> {reference}: {:#018x}\n>>> {name}: {:#018x}\nversion:\n>>> {reference}: {:#018x}\n>>> {name}: {:#018x}", core.platform, other.platform, core.version, other.version)),
            _ => {}
        }
    }
    if !errors.is_empty() {
        return Err(bald_error::implementation::message(
            diagnostics.apply_error_limit(errors).join("\n"),
        ));
    }
    Ok(Some(core))
}

/// A GNU property and `aeabi_pauthabi` subsection must describe the same pair.
/// Attribute (0,1) is the attribute encoding of the invalid GNU pair (0,0).
pub fn reconcile(note: Option<CoreInfo>, attributes: Option<CoreInfo>) -> Result<Option<CoreInfo>> {
    let attributes = attributes.map(|core| {
        if core.platform == 0 && core.version == 1 {
            CoreInfo {
                platform: 0,
                version: 0,
            }
        } else {
            core
        }
    });
    if let (Some(note), Some(attributes)) = (note, attributes)
        && note != attributes
    {
        return Err(bald_error::implementation::literal(
            "GNU properties and build attributes have conflicting AArch64 PAuth data",
        ));
    }
    Ok(note.or(attributes))
}

/// Decode only the standard PAuth numeric subsection, borrowing all framing.
/// Unknown optional data stays opaque; required data must be understood.
pub fn attributes(data: &[u8], big: bool) -> Result<Option<CoreInfo>, AttributeError> {
    let Some(mut data) = data.strip_prefix(b"A") else {
        return Ok(None);
    };
    let mut result = None;
    while !data.is_empty() {
        if data.first() == Some(&b'A') && data.get(5..11) == Some(b"aeabi_") {
            data = &data[1..];
            continue;
        }
        let size = if big {
            bald_binary_read::read_u32_be(data, 0)
        } else {
            bald_binary_read::read_u32_le(data, 0)
        };
        let Some(size) = size
            .map(|size| size as usize)
            .filter(|&size| (4..=data.len()).contains(&size))
        else {
            return Err(AttributeError {
                fatal: result.is_some(),
                message: "malformed AArch64 build attributes".into(),
            });
        };
        let (section, rest) = data.split_at(size);
        data = rest;
        let vendor = &section[4..];
        let Some(end) = vendor.iter().position(|&byte| byte == 0) else {
            return Err(AttributeError {
                fatal: result.is_some(),
                message: "unterminated AArch64 build-attribute vendor".into(),
            });
        };
        let (name, body) = (&vendor[..end], &vendor[end + 1..]);
        if name != b"aeabi_pauthabi" {
            if name != b"aeabi_feature_and_bits" && body.first() == Some(&0) {
                return Err(AttributeError {
                    fatal: true,
                    message: format!(
                        "unknown required AArch64 build-attribute subsection {}",
                        String::from_utf8_lossy(name)
                    ),
                });
            }
            continue;
        }
        if body.first().is_none_or(|&flag| flag > 1) {
            return Err(attribute_error(
                "invalid AArch64 PAuth build attribute comprehension",
            ));
        }
        if body.get(1) != Some(&0) {
            return Err(attribute_error(
                "AArch64 PAuth build attributes require numeric values",
            ));
        }
        let mut cursor = bald_binary_read::Cursor::new(&body[2..]);
        let mut core = CoreInfo {
            platform: 0,
            version: 0,
        };
        let (mut platform_seen, mut version_seen) = (false, false);
        while !cursor.is_done() {
            let tag = cursor.read_uleb128().map_err(|_| {
                attribute_error("malformed or overflowing AArch64 PAuth build attributes")
            })?;
            let value = cursor.read_uleb128().map_err(|_| {
                attribute_error("malformed or overflowing AArch64 PAuth build attributes")
            })?;
            match tag {
                1 => {
                    if platform_seen && core.platform != value {
                        return Err(attribute_error(
                            "conflicting duplicate AArch64 PAuth platform attribute",
                        ));
                    }
                    core.platform = value;
                    platform_seen = true;
                }
                2 => {
                    if version_seen && core.version != value {
                        return Err(attribute_error(
                            "conflicting duplicate AArch64 PAuth schema attribute",
                        ));
                    }
                    core.version = value;
                    version_seen = true;
                }
                _ if body[0] == 0 => {
                    return Err(AttributeError {
                        fatal: true,
                        message: format!("unknown required AArch64 PAuth attribute {tag}"),
                    });
                }
                _ => {}
            }
        }
        if core.platform == 0 && core.version > 1 {
            return Err(attribute_error(
                "reserved AArch64 PAuth build attribute platform/schema pair",
            ));
        }
        if core.platform != 0 || core.version != 0 {
            if result.is_some_and(|previous| previous != core) {
                return Err(attribute_error(
                    "conflicting AArch64 PAuth build attribute subsections",
                ));
            }
            result = Some(core);
        }
    }
    Ok(result)
}

#[derive(Debug)]
pub struct AttributeError {
    pub fatal: bool,
    pub message: String,
}
fn attribute_error(message: &str) -> AttributeError {
    AttributeError {
        fatal: true,
        message: message.into(),
    }
}
impl std::fmt::Display for AttributeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.message.fmt(f)
    }
}
impl std::error::Error for AttributeError {}

/// Add the required signing-schema attributes when an output attributes blob
/// is already needed. GNU invalid (0,0) has attribute representation (0,1).
pub fn append_attributes(out: &mut Vec<u8>, mut core: CoreInfo, big: bool) {
    if core.platform == 0 && core.version == 0 {
        core.version = 1;
    }
    let start = out.len();
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(b"aeabi_pauthabi\0\0\0");
    for (tag, mut value) in [(1, core.platform), (2, core.version)] {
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
    let length = u32::try_from(out.len() - start).expect("two ULEB64 attributes fit u32");
    out[start..start + 4].copy_from_slice(&if big {
        length.to_be_bytes()
    } else {
        length.to_le_bytes()
    });
}
