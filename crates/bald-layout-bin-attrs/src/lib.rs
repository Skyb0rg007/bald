use bald_error::implementation::{literal, message as msg};
pub mod object_attributes;
use anyhow::{Context, Result};
use bald_binary_write::write_uleb128 as push_uleb;
use bald_elf_types::{
    GNU_PROPERTY_UINT32_AND_HI, GNU_PROPERTY_UINT32_AND_LO, GNU_PROPERTY_UINT32_OR_HI, GNU_PROPERTY_UINT32_OR_LO,
    GNU_PROPERTY_X86_AND_HI, GNU_PROPERTY_X86_AND_LO, GNU_PROPERTY_X86_FEATURE_1_AND, GNU_PROPERTY_X86_OR_AND_HI,
    GNU_PROPERTY_X86_OR_AND_LO, GNU_PROPERTY_X86_OR_HI, GNU_PROPERTY_X86_OR_LO,
};
use bald_input_types::{FileRef, InputSectionId};
use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
#[derive(Clone, Debug, PartialEq, Eq)]
enum RiscvAttributeValue {
    Integer(u64),
    String(Vec<u8>),
}
#[derive(Default)]
struct ParsedRiscvAttributes {
    file: BTreeMap<u64, RiscvAttributeValue>,
    saw_riscv: bool,
    unknown: Option<u64>,
}
/// A length word, in the object's byte order.
fn read_attr_u32(data: &[u8], off: usize, big: bool) -> Result<u32> {
    bald_binary_read::read_u32_le(data, off)
        .map(|v| if big { v.swap_bytes() } else { v })
        .ok_or_else(|| literal("truncated 32-bit attribute length"))
}
fn read_uleb(data: &[u8], pos: &mut usize, end: usize) -> Result<u64> {
    use bald_binary_read::leb128::Leb128Error;
    bald_binary_read::leb128::read_uleb128(&data[..end.min(data.len())], pos).map_err(|error| {
        literal(match error {
            Leb128Error::Truncated => "truncated ULEB128 attribute value",
            Leb128Error::Overflow => "RISC-V attribute ULEB128 value overflows u64",
            Leb128Error::TooLong => "RISC-V attribute ULEB128 value is too long",
        })
    })
}
fn parse_riscv_attributes(data: &[u8], big: bool, lld: bool) -> Result<ParsedRiscvAttributes> {
    if data.first() != Some(&b'A') {
        return Err(bald_error::unsupported("unsupported RISC-V attributes format (expected version A)"));
    }
    let mut parsed = ParsedRiscvAttributes::default();
    let mut pos = 1usize;
    while pos < data.len() {
        let len = read_attr_u32(data, pos, big)? as usize;
        if len < 5 {
            return Err(msg(format!("invalid RISC-V vendor attribute block length {len}")));
        }
        let end = pos
            .checked_add(len)
            .filter(|&e| e <= data.len())
            .ok_or_else(|| literal("RISC-V vendor attribute block extends past section"))?;
        pos += 4;
        let nul = data[pos..end]
            .iter()
            .position(|&b| b == 0)
            .map(|n| pos + n)
            .ok_or_else(|| literal("unterminated RISC-V attribute vendor name"))?;
        let vendor = &data[pos..nul];
        pos = nul + 1;
        if vendor != b"riscv" {
            // GNU ld and LLD merge only the RISC-V vendor namespace.
            pos = end;
            continue;
        }
        parsed.saw_riscv = true;
        while pos < end {
            let subsection_start = pos;
            let scope = read_uleb(data, &mut pos, end)?;
            let subsection_len = read_attr_u32(data, pos, big)? as usize;
            pos += 4;
            let subsection_end = subsection_start
                .checked_add(subsection_len)
                .filter(|&e| e <= end && e >= pos)
                .ok_or_else(|| literal("invalid RISC-V attribute subsection length"))?;
            if scope != 1 {
                return Err(bald_error::unsupported(format!(
                    "unsupported RISC-V attribute scope {scope} (only Tag_file is defined)"
                )));
            }
            while pos < subsection_end {
                let tag = read_uleb(data, &mut pos, subsection_end)?;
                // LLVM's parser stops at a tag below 32 it does not know.
                if lld && tag < 32 && !matches!(tag, 4 | 5 | 6 | 8 | 10 | 12 | 14) {
                    parsed.unknown = Some(tag);
                    break;
                }
                let value = if tag & 1 == 0 {
                    RiscvAttributeValue::Integer(read_uleb(data, &mut pos, subsection_end)?)
                } else {
                    let nul = data[pos..subsection_end]
                        .iter()
                        .position(|&b| b == 0)
                        .map(|n| pos + n)
                        .ok_or_else(|| literal("unterminated RISC-V string attribute"))?;
                    let value = RiscvAttributeValue::String(data[pos..nul].to_vec());
                    pos = nul + 1;
                    value
                };
                if let Some(previous) = parsed.file.insert(tag, value.clone())
                    && previous != value
                {
                    return Err(msg(format!("RISC-V attribute tag {tag} is defined more than once differently")));
                }
            }
            pos = subsection_end;
        }
        pos = end;
    }
    if !parsed.saw_riscv {
        return Err(literal(".riscv.attributes has no mandatory riscv vendor subsection"));
    }
    // A missing Tag_RISCV_stack_align imposes no constraint, as in GNU ld
    // and lld: RVE objects use 4 or 8, and a compiler can raise it to 32,
    // and either may meet objects whose assembler wrote no tag at all.
    Ok(parsed)
}
fn attr_integer(value: &RiscvAttributeValue, tag: u64) -> Result<u64> {
    match value {
        RiscvAttributeValue::Integer(value) => Ok(*value),
        RiscvAttributeValue::String(_) => Err(msg(format!("RISC-V attribute tag {tag} has the wrong type"))),
    }
}
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd)]
struct IsaVersion {
    major: u64,
    minor: u64,
}
enum BaseIsa {
    Integer(IsaVersion),
    Embedded(IsaVersion),
}
/// A RISC-V architecture string's base register width.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Xlen {
    Rv32,
    Rv64,
}
impl Xlen {
    const fn name(self) -> &'static str {
        match self {
            Self::Rv32 => "rv32",
            Self::Rv64 => "rv64",
        }
    }
}
struct ParsedArch {
    xlen: Xlen,
    base: BaseIsa,
    extensions: BTreeMap<String, IsaVersion>,
}
fn parse_isa_version(text: &[u8]) -> Result<(String, IsaVersion)> {
    let text = std::str::from_utf8(text).context("RISC-V architecture attribute is not UTF-8")?;
    let p = text.rfind('p').ok_or_else(|| msg(format!("RISC-V extension {text} has no explicit version")))?;
    let major_start = text[..p].rfind(|c: char| !c.is_ascii_digit()).map_or(0, |i| i + 1);
    let name = &text[..major_start];
    if name.is_empty() || major_start == p || p + 1 == text.len() {
        return Err(msg(format!("malformed RISC-V extension {text}")));
    }
    let major =
        text[major_start..p].parse().with_context(|| format!("malformed version in RISC-V extension {text}"))?;
    let minor = text[p + 1..].parse().with_context(|| format!("malformed version in RISC-V extension {text}"))?;
    Ok((name.to_owned(), IsaVersion { major, minor }))
}
fn parse_arch_string(data: &[u8]) -> Result<ParsedArch> {
    let arch = std::str::from_utf8(data).context("RISC-V architecture attribute is not UTF-8")?;
    let (xlen, tail) = if let Some(tail) = arch.strip_prefix("rv32") {
        (Xlen::Rv32, tail)
    } else if let Some(tail) = arch.strip_prefix("rv64") {
        (Xlen::Rv64, tail)
    } else {
        return Err(msg(format!("malformed RISC-V architecture attribute {arch}")));
    };
    let mut extensions = BTreeMap::new();
    for (part_index, part) in tail.split('_').filter(|p| !p.is_empty()).enumerate() {
        let bytes = part.as_bytes();
        let mut pos = 0;
        while pos < bytes.len() {
            // Only the first component can contain the compact sequence of
            // single-letter extensions. Multi-letter extensions are required
            // to be underscore-separated by the attributes ABI.
            let name_end =
                if part_index == 0 || !matches!(bytes[pos], b'z' | b's' | b'x') { pos + 1 } else { bytes.len() };
            let mut end = name_end;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            if end < bytes.len() && bytes[end] == b'p' {
                end += 1;
                while end < bytes.len() && bytes[end].is_ascii_digit() {
                    end += 1;
                }
            } else if name_end != bytes.len() {
                return Err(msg(format!("RISC-V extension in {arch} has no explicit version")));
            }
            if name_end == bytes.len() {
                end = bytes.len();
            }
            let (name, version) = parse_isa_version(&bytes[pos..end])?;
            match extensions.entry(name) {
                Entry::Vacant(e) => {
                    e.insert(version);
                }
                Entry::Occupied(e) if *e.get() == version => {}
                Entry::Occupied(e) => {
                    return Err(msg(format!("RISC-V extension {} is listed with several versions", e.key())));
                }
            }
            pos = end;
        }
    }
    let integer = extensions.remove("i");
    let embedded = extensions.remove("e");
    let base = match (integer, embedded) {
        (Some(version), None) => BaseIsa::Integer(version),
        (None, Some(version)) => BaseIsa::Embedded(version),
        (None, None) => {
            return Err(msg(format!("RISC-V architecture attribute {arch} has no I or E base ISA")));
        }
        (Some(_), Some(_)) => {
            return Err(msg(format!("RISC-V architecture attribute {arch} has both I and E bases")));
        }
    };
    Ok(ParsedArch { xlen, base, extensions })
}
fn merge_arch_strings(left: &[u8], right: &[u8]) -> Result<Vec<u8>> {
    let ParsedArch { xlen, base, mut extensions } = parse_arch_string(left)?;
    let ParsedArch { xlen: right_xlen, base: right_base, extensions: right_extensions } = parse_arch_string(right)?;
    if xlen != right_xlen {
        return Err(msg(format!(
            "cannot merge {} and {} RISC-V architecture attributes",
            xlen.name(),
            right_xlen.name()
        )));
    }
    let (base, base_version) = match (base, right_base) {
        (BaseIsa::Integer(left), BaseIsa::Integer(right)) => ("i", left.max(right)),
        (BaseIsa::Embedded(left), BaseIsa::Embedded(right)) => ("e", left.max(right)),
        _ => return Err(literal("cannot merge RISC-V I and E base ISAs")),
    };
    for (name, version) in right_extensions {
        extensions
            .entry(name)
            .and_modify(|current| {
                if version > *current {
                    *current = version.clone();
                }
            })
            .or_insert(version);
    }
    // Neither GNU ld nor ld.lld checks the merged string for conflicts here:
    // GNU checks each input alone, ld.lld the final string (`lld_output_arch`).
    Ok(format_arch(xlen, base, &base_version, extensions))
}
fn format_arch(xlen: Xlen, base: &str, base_version: &IsaVersion, extensions: BTreeMap<String, IsaVersion>) -> Vec<u8> {
    let mut output = format!("{}{base}{}p{}", xlen.name(), base_version.major, base_version.minor);
    // The canonical order, as GNU ld insists on reading it back: standard
    // single letters, then `z*` by their second letter's rank, then `s*`,
    // then `x*`, each class alphabetical within itself.
    let mut extensions: Vec<_> = extensions.into_iter().collect();
    extensions.sort_by_cached_key(|(name, _)| (extension_rank(name), name.clone()));
    for (name, version) in extensions {
        output.push_str(&format!("_{name}{}p{}", version.major, version.minor));
    }
    output.into_bytes()
}
/// ld.lld's output architecture string: the merged one, canonically ordered,
/// with every extension LLVM 23 finds implied or combined.
fn lld_output_arch(arch: &[u8]) -> Result<Vec<u8>> {
    let ParsedArch { xlen, base, extensions } = parse_arch_string(arch)?;
    let mut all: BTreeMap<String, (u64, u64)> =
        extensions.into_iter().map(|(name, version)| (name, (version.major, version.minor))).collect();
    let (base, version) = match base {
        BaseIsa::Integer(version) => ("i", version),
        BaseIsa::Embedded(version) => ("e", version),
    };
    all.insert(base.to_owned(), (version.major, version.minor));
    let bits = if xlen == Xlen::Rv32 { 32 } else { 64 };
    bald_riscv_isa_implications::apply_lld_implications(bits, &mut all);
    bald_riscv_isa_implications::check_lld_dependencies(bits, &all)
        .map_err(|error| msg(format!("{}: {error}", String::from_utf8_lossy(arch))))?;
    // An implied `e` (from `xcheriot`) replaces an `i` base.
    let base = if all.contains_key("e") { "e" } else { base };
    let (major, minor) = all.remove(base).unwrap_or((version.major, version.minor));
    let extensions = all.into_iter().map(|(name, (major, minor))| (name, IsaVersion { major, minor })).collect();
    Ok(format_arch(xlen, base, &IsaVersion { major, minor }, extensions))
}
/// LLVM's (and GNU's) canonical rank of an extension other than the base.
fn extension_rank(name: &str) -> u32 {
    const SINGLE_ORDER: &[u8] = b"mafdqlcbkjtpvnh";
    // `i` and `e` lead: they rank `zicsr` ahead of `zba`.
    let single = |c: u8| match (c, SINGLE_ORDER.iter().position(|&s| s == c)) {
        (b'i', _) => 0,
        (b'e', _) => 1,
        (_, Some(at)) => at as u32 + 2,
        // Unknown letters after the known ones, alphabetically.
        (_, None) => 2 + SINGLE_ORDER.len() as u32 + u32::from(c.wrapping_sub(b'a')),
    };
    match name.as_bytes() {
        [b'z', second, ..] => (1 << 8) | single(*second),
        [b's', _, ..] => 1 << 9,
        [b'x', _, ..] => 1 << 10,
        [letter] => single(*letter),
        _ => 1 << 11,
    }
}
struct ArchMerge {
    left: Vec<u8>,
    right: Vec<u8>,
    output: Vec<u8>,
}
/// Repeated compiler-produced attributes reach the same canonical merge.
/// Reuse that exact result, including its validation, without reparsing the
/// same extension lists for every object. Failed merges never enter the cache.
fn merge_arch_cached(cache: &mut Option<ArchMerge>, left: &[u8], right: &[u8]) -> Result<Vec<u8>> {
    if let Some(previous) = cache
        && previous.left == left
        && previous.right == right
    {
        return Ok(previous.output.clone());
    }
    let output = merge_arch_strings(left, right)?;
    *cache = Some(ArchMerge { left: left.to_vec(), right: right.to_vec(), output: output.clone() });
    Ok(output)
}
fn merge_riscv_attribute(
    merged: &mut BTreeMap<u64, RiscvAttributeValue>,
    tag: u64,
    value: RiscvAttributeValue,
    arch_cache: &mut Option<ArchMerge>,
) -> Result<()> {
    if !matches!(tag, 4 | 5 | 6 | 14 | 16) {
        // GNU ld and LLD accept future tags, whose parity already tells
        // the parser how to consume the value. Do not mistake an integer
        // value for another tag or reject objects from newer toolchains.
        return Ok(());
    }
    let Some(previous) = merged.get(&tag).cloned() else {
        merged.insert(tag, value);
        return Ok(());
    };
    let result = match tag {
        5 => match (&previous, &value) {
            (RiscvAttributeValue::String(a), RiscvAttributeValue::String(b)) => {
                RiscvAttributeValue::String(merge_arch_cached(arch_cache, a, b)?)
            }
            _ => return Err(literal("RISC-V architecture attribute has the wrong type")),
        },
        6 => RiscvAttributeValue::Integer(attr_integer(&previous, tag)? | attr_integer(&value, tag)?),
        14 => {
            let a = attr_integer(&previous, tag)?;
            let b = attr_integer(&value, tag)?;
            let atomic = match (a, b) {
                (a, b) if a == b => a,
                (0, b) => b,
                (a, 0) => a,
                (1, 2) | (2, 1) => 1,
                (2, 3) | (3, 2) => 3,
                _ => {
                    return Err(msg(format!("incompatible RISC-V atomic ABIs {a} and {b}")));
                }
            };
            RiscvAttributeValue::Integer(atomic)
        }
        16 => {
            let a = attr_integer(&previous, tag)?;
            let b = attr_integer(&value, tag)?;
            let usage = if a == b {
                a
            } else if a == 0 && matches!(b, 1 | 2) {
                b
            } else if b == 0 && matches!(a, 1 | 2) {
                a
            } else {
                return Err(msg(format!("incompatible RISC-V x3/gp usages {a} and {b}")));
            };
            RiscvAttributeValue::Integer(usage)
        }
        // Stack alignment is a compatibility selector and therefore requires
        // exact equality.
        4 => {
            if previous != value {
                return Err(msg(format!("incompatible RISC-V attribute tag {tag}")));
            }
            previous
        }
        _ => unreachable!(),
    };
    merged.insert(tag, result);
    Ok(())
}
fn encode_riscv_attributes(attributes: &BTreeMap<u64, RiscvAttributeValue>, big: bool, lld: bool) -> Result<Vec<u8>> {
    let word = |v: u32| {
        if big { v.to_be_bytes() } else { v.to_le_bytes() }
    };
    let mut payload = Vec::new();
    let mut ordered: Vec<_> = attributes.iter().collect();
    if lld {
        // ld.lld writes its integer attributes first, in the order of its
        // 64-bucket DenseMap (hash tag * 37), then the strings.
        ordered.sort_by_key(|&(&tag, value)| (matches!(value, RiscvAttributeValue::String(_)), (tag * 37) & 63, tag));
    }
    for (&tag, value) in ordered {
        push_uleb(&mut payload, tag);
        match value {
            RiscvAttributeValue::Integer(value) => push_uleb(&mut payload, *value),
            RiscvAttributeValue::String(value) => {
                payload.extend_from_slice(value);
                payload.push(0);
            }
        }
    }
    // Scope tag, length word, payload.
    let subsection_len = (1 + 4usize)
        .checked_add(payload.len())
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| literal("merged RISC-V attributes are too large"))?;
    // Length word, "riscv\0", subsection.
    let vendor_len = (4 + 6usize)
        .checked_add(subsection_len as usize)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| literal("merged RISC-V attributes are too large"))?;
    let mut out = Vec::with_capacity(1 + vendor_len as usize);
    out.push(b'A');
    out.extend_from_slice(&word(vendor_len));
    out.extend_from_slice(b"riscv\0");
    push_uleb(&mut out, 1);
    out.extend_from_slice(&word(subsection_len));
    out.extend_from_slice(&payload);
    Ok(out)
}
/// The rank GNU ld gives a known privileged-spec version, oldest first.
fn priv_spec_rank(version: [u64; 3]) -> Option<usize> {
    const KNOWN: [[u64; 3]; 5] = [[1, 9, 1], [1, 10, 0], [1, 11, 0], [1, 12, 0], [1, 13, 0]];
    KNOWN.iter().position(|known| *known == version)
}
/// Merges one object's deprecated privileged-spec version tags (8, 10 and
/// 12). GNU ld keeps the newest known version tuple and takes the input's
/// when the output's is unknown or absent; lld zeroes, and therefore omits,
/// each tag the inputs disagree on. Returns whether GNU ld warns that the
/// abandoned 1.9.1 met another version.
fn merge_priv_spec(
    attributes: &mut BTreeMap<u64, RiscvAttributeValue>,
    file: &BTreeMap<u64, RiscvAttributeValue>,
    lld: bool,
) -> Result<bool> {
    const TAGS: [u64; 3] = [8, 10, 12];
    if lld {
        for tag in TAGS {
            if let Some(value) = file.get(&tag) {
                let value = attr_integer(value, tag)?;
                let merged = attributes.entry(tag).or_insert(RiscvAttributeValue::Integer(value));
                if *merged != RiscvAttributeValue::Integer(value) {
                    *merged = RiscvAttributeValue::Integer(0);
                }
            }
        }
        return Ok(false);
    }
    let read = |attrs: &BTreeMap<u64, RiscvAttributeValue>, tag| {
        attrs.get(&tag).map_or(Ok(0), |value| attr_integer(value, tag))
    };
    let input = [read(file, 8)?, read(file, 10)?, read(file, 12)?];
    let output = [read(attributes, 8)?, read(attributes, 10)?, read(attributes, 12)?];
    let (output_rank, input_rank) = (priv_spec_rank(output), priv_spec_rank(input));
    let take = match (output_rank, input_rank) {
        (None, _) => true,
        (Some(out), Some(input)) => input > out,
        (Some(_), None) => false,
    };
    let abandoned =
        matches!((output_rank, input_rank), (Some(out), Some(input)) if out != input && out.min(input) == 0);
    if take {
        for (tag, value) in TAGS.into_iter().zip(input) {
            attributes.insert(tag, RiscvAttributeValue::Integer(value));
        }
    }
    Ok(abandoned)
}
pub fn merge_riscv_attributes(
    files: &[FileRef],
    inputs: &[InputSectionId],
    lld: bool,
    (warn, gnu_warn): (impl Fn(&str, &anyhow::Error), impl Fn(&str)),
) -> Result<Vec<u8>> {
    let mut attributes = BTreeMap::new();
    let mut arch_cache = None;
    // Length words are in the objects' order, which the target shares.
    let big = inputs.first().is_some_and(|section| files[section.file().index()].big_endian);
    for &section in inputs {
        let obj = files[section.file().index()];
        let bytes = obj.section_bytes(section.section().index())?;
        let parsed = match parse_riscv_attributes(bytes, obj.big_endian, lld) {
            Ok(parsed) => parsed,
            Err(error) => {
                warn(obj.name, &error);
                continue;
            }
        };
        if let Some(tag) = parsed.unknown {
            warn(obj.name, &msg(format!("invalid tag {tag:#x}")));
        }
        if merge_priv_spec(&mut attributes, &parsed.file, lld)
            .with_context(|| format!("{}: cannot merge .riscv.attributes", obj.name))?
        {
            gnu_warn("privileged spec version 1.9.1 can not be linked with other spec versions");
        }
        for (tag, value) in parsed.file {
            if matches!(tag, 8 | 10 | 12) {
                continue;
            }
            // Tag_RISCV_arch names the base ISA's width, which must be the
            // width of the ELF class the object came in.
            let xlen: &[u8] = if obj.elf32 { b"rv32" } else { b"rv64" };
            if let (5, RiscvAttributeValue::String(arch)) = (tag, &value)
                && !arch.to_ascii_lowercase().starts_with(xlen)
            {
                return Err(msg(format!(
                    "{}: .riscv.attributes names {} but the object is {}",
                    obj.name,
                    String::from_utf8_lossy(arch),
                    String::from_utf8_lossy(xlen)
                )));
            }
            merge_riscv_attribute(&mut attributes, tag, value, &mut arch_cache)
                .with_context(|| format!("{}: cannot merge .riscv.attributes", obj.name))?;
        }
    }
    if lld && let Some(RiscvAttributeValue::String(arch)) = attributes.get_mut(&5) {
        *arch = lld_output_arch(arch).context("cannot merge .riscv.attributes")?;
    }
    // Neither linker writes a zero privileged-spec version tag.
    attributes.retain(|tag, value| !matches!(tag, 8 | 10 | 12) || *value != RiscvAttributeValue::Integer(0));
    encode_riscv_attributes(&attributes, big, lld)
}
/// The `.riscv.attributes` a link writes for objects whose own are
/// `inputs` (little-endian), in the link's order. A link whose output has
/// exactly what one object alone gives keeps them whatever else it merges
/// with that object, while its other inputs are among those that led to
/// them.
pub fn riscv_attributes_of<'a>(inputs: impl Iterator<Item = &'a [u8]>, lld: bool) -> Result<Vec<u8>> {
    let (mut attributes, mut arch_cache) = (BTreeMap::new(), None);
    for bytes in inputs {
        let parsed = parse_riscv_attributes(bytes, false, lld)?;
        if let Some(tag) = parsed.unknown {
            return Err(msg(format!("invalid tag {tag:#x}")));
        }
        merge_priv_spec(&mut attributes, &parsed.file, lld)?;
        for (tag, value) in parsed.file.into_iter().filter(|(tag, _)| !matches!(tag, 8 | 10 | 12)) {
            merge_riscv_attribute(&mut attributes, tag, value, &mut arch_cache)?;
        }
    }
    if lld && let Some(RiscvAttributeValue::String(arch)) = attributes.get_mut(&5) {
        *arch = lld_output_arch(arch)?;
    }
    attributes.retain(|tag, value| !matches!(tag, 8 | 10 | 12) || *value != RiscvAttributeValue::Integer(0));
    encode_riscv_attributes(&attributes, false, lld)
}
/// AND-merged properties: guarantees that must hold for every input object
/// (e.g. GNU_PROPERTY_X86_FEATURE_1_AND's IBT/SHSTK bits).
pub fn is_and_property(pr_type: u32) -> bool {
    (GNU_PROPERTY_UINT32_AND_LO..=GNU_PROPERTY_UINT32_AND_HI).contains(&pr_type)
        || (GNU_PROPERTY_X86_FEATURE_1_AND..=GNU_PROPERTY_X86_AND_HI).contains(&pr_type)
}
/// OR-merged properties: accumulated facts (ISA needed/used sets).
pub fn is_or_property(pr_type: u32) -> bool {
    (GNU_PROPERTY_UINT32_OR_LO..=GNU_PROPERTY_UINT32_OR_HI).contains(&pr_type)
        || (GNU_PROPERTY_X86_OR_LO..=GNU_PROPERTY_X86_OR_HI).contains(&pr_type)
        // The two below the x86 AND range are binutils 2.29-2.31's ISA_1_USED
        // and ISA_1_NEEDED; only NEEDED is a plain OR, USED is OR_AND.
        || (GNU_PROPERTY_X86_AND_LO + 1..GNU_PROPERTY_X86_FEATURE_1_AND).contains(&pr_type)
}
/// OR_AND-merged properties (x86 ISA/feature used): the values accumulate,
/// but, as GNU ld does, the property survives only if every input has it.
pub fn is_or_and_property(pr_type: u32) -> bool {
    pr_type == GNU_PROPERTY_X86_AND_LO || (GNU_PROPERTY_X86_OR_AND_LO..=GNU_PROPERTY_X86_OR_AND_HI).contains(&pr_type)
}
/// GNU ld raises the stack property when it already has a property note.
/// GNU memory sealing is a zero-payload property, sorted before target features.
pub fn memory_seal(properties: &mut Vec<bald_layout_records::GnuProperty>, seal: bool) {
    properties.retain(|property| property.kind != 3);
    if seal {
        let at = properties.partition_point(|property| property.kind < 3);
        properties.insert(at, bald_layout_records::GnuProperty { kind: 3, value: 0, upper: 0, size: 0, tail: 0 });
    }
}

pub fn stack_size(properties: &mut Vec<bald_layout_records::GnuProperty>, size: u64, elf32: bool, input_note: bool) {
    if size == 0 || properties.is_empty() && !input_note {
        return;
    }
    if let Some(property) = properties.iter_mut().find(|property| property.kind == 1) {
        let value = (u64::from(property.value) | u64::from(property.upper) << 32).max(size);
        property.value = value as u32;
        property.upper = (value >> 32) as u32;
    } else {
        let index = properties.partition_point(|property| property.kind < 1);
        properties.insert(
            index,
            bald_layout_records::GnuProperty {
                kind: 1,
                value: size as u32,
                upper: (size >> 32) as u32,
                size: if elf32 { 4 } else { 8 },
                tail: 0,
            },
        );
    }
}
#[cfg(test)]
mod tests {
    use super::{RiscvAttributeValue, merge_arch_cached, merge_arch_strings, merge_priv_spec, read_uleb};
    use std::collections::BTreeMap;
    #[test]
    fn foreign_vendor_blocks_are_dropped_even_when_they_conflict() {
        for big in [false, true] {
            let base = super::encode_riscv_attributes(&BTreeMap::new(), big, false).unwrap();
            let mut bytes = base.clone();
            for value in [1, 2] {
                let length = 10u32;
                bytes.extend_from_slice(&if big { length.to_be_bytes() } else { length.to_le_bytes() });
                bytes.extend_from_slice(b"foo\0");
                bytes.extend_from_slice(&[4, value]);
            }
            let parsed = super::parse_riscv_attributes(&bytes, big, false).unwrap();
            assert_eq!(super::encode_riscv_attributes(&parsed.file, big, false).unwrap(), base);
            bytes.pop();
            assert!(super::parse_riscv_attributes(&bytes, big, false).is_err());
        }
    }
    #[test]
    fn cached_arch_merges_preserve_canonicalization_and_errors() {
        let mut cache = None;
        for (left, right) in [
            ("rv64i2p0_m2p0", "rv64i2p1_a2p1"),
            ("rv64i2p0_m2p0", "rv64i2p1_a2p1"),
            ("rv64i2p1_m2p0_a2p1", "rv64i2p1_a2p1"),
            ("rv64i2p1_m2p0_a2p1", "rv64i2p1_a2p1"),
            ("rv64i2p0", "rv64e2p0"),
            ("rv64i2p0", "rv64e2p0"),
            ("rv64m2p0", "rv64i2p0"),
            ("rv64i2p1_m2p0_a2p1", "rv64i2p1_a2p1"),
        ] {
            assert_eq!(
                merge_arch_cached(&mut cache, left.as_bytes(), right.as_bytes()).map_err(|error| error.to_string()),
                merge_arch_strings(left.as_bytes(), right.as_bytes()).map_err(|error| error.to_string()),
            );
        }
    }
    #[test]
    fn attribute_uleb_respects_record_and_slice_bounds() {
        let data = [0, 0x80, 1];
        for end in [2, 3, 4] {
            let mut pos = 1;
            if end == 2 {
                assert_eq!(
                    read_uleb(&data, &mut pos, end).unwrap_err().to_string(),
                    "truncated ULEB128 attribute value"
                );
                assert_eq!(pos, 2);
            } else {
                assert_eq!(read_uleb(&data, &mut pos, end).unwrap(), 128);
                assert_eq!(pos, 3);
            }
        }
        let mut pos = 1;
        assert!(read_uleb(&data[..2], &mut pos, 3).is_err());
        assert_eq!(pos, 2);
    }
    #[test]
    fn attribute_uleb_rejects_overflow_without_truncating_payload() {
        for (last, expected) in
            [(2, "RISC-V attribute ULEB128 value overflows u64"), (0x80, "RISC-V attribute ULEB128 value is too long")]
        {
            let mut data = [0x80; 10];
            data[9] = last;
            let mut pos = 0;
            assert_eq!(read_uleb(&data, &mut pos, data.len()).unwrap_err().to_string(), expected);
            assert_eq!(pos, 10);
        }
        let mut data = [0xff; 10];
        data[9] = 1;
        assert_eq!(read_uleb(&data, &mut 0, data.len()).unwrap(), u64::MAX);
    }
    #[test]
    fn merges_typed_riscv_base_isa() {
        assert_eq!(merge_arch_strings(b"rv64i2p0_m2p0", b"rv64i2p1_a2p1").unwrap(), b"rv64i2p1_m2p0_a2p1");
    }
    #[test]
    fn merged_multi_letter_extensions_keep_canonical_order() {
        assert_eq!(
            merge_arch_strings(
                b"rv64i2p1_m2p0_c2p0_zicsr2p0_zifencei2p0_zba1p0_svinval1p0",
                b"rv64i2p1_m2p0_zicsr2p0_zbb1p0_xtheadba1p0"
            )
            .unwrap(),
            b"rv64i2p1_m2p0_c2p0_zicsr2p0_zifencei2p0_zba1p0_zbb1p0_svinval1p0_xtheadba1p0"
        );
    }
    fn priv_attrs(version: [u64; 3]) -> BTreeMap<u64, RiscvAttributeValue> {
        [8, 10, 12]
            .into_iter()
            .zip(version)
            .filter(|&(_, value)| value != 0)
            .map(|(tag, value)| (tag, RiscvAttributeValue::Integer(value)))
            .collect()
    }
    fn merged_priv(versions: &[[u64; 3]], lld: bool) -> BTreeMap<u64, RiscvAttributeValue> {
        let mut merged = BTreeMap::new();
        for &version in versions {
            merge_priv_spec(&mut merged, &priv_attrs(version), lld).unwrap();
        }
        merged.retain(|_, value| *value != RiscvAttributeValue::Integer(0));
        merged
    }
    #[test]
    fn priv_spec_mismatch_keeps_newest_or_drops_conflicts() {
        let (v1_11, v1_12, v1_9_1) = ([1, 11, 0], [1, 12, 0], [1, 9, 1]);
        for order in [[v1_11, v1_12], [v1_12, v1_11], [v1_9_1, v1_12], [v1_12, v1_9_1]] {
            assert_eq!(merged_priv(&order, false), priv_attrs(v1_12));
        }
        assert_eq!(merged_priv(&[[0, 0, 0], v1_11], false), priv_attrs(v1_11));
        assert_eq!(merged_priv(&[v1_11, v1_12], true), priv_attrs([1, 0, 0]));
        assert_eq!(merged_priv(&[v1_9_1, v1_12], true), priv_attrs([1, 0, 1]));
        assert_eq!(merged_priv(&[v1_12, v1_12], true), priv_attrs(v1_12));
    }
    #[test]
    fn rejects_missing_or_conflicting_riscv_base_isa() {
        assert!(merge_arch_strings(b"rv64m2p0", b"rv64i2p0").is_err());
        assert!(merge_arch_strings(b"rv64i2p0", b"rv64e2p0").is_err());
        assert!(merge_arch_strings(b"rv64i2p0e2p0", b"rv64i2p0").is_err());
    }
}
