//! Native GNU CTFv3 encoding, derived independently from the format specification.
//! Dictionaries use internal strings and indexed symtypetabs, so their meaning
//! does not depend on final ELF symbol order. Archive control words are LE even
//! when a constituent dictionary is BE.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use anyhow::{Context, Result, ensure};
use bald_ctf_types::{Binding, Container, Dictionary, Endian, Kind, Limits, Type};

const HEADER_SIZE: usize = 52;
const ARCHIVE_MAGIC: u64 = 0x8b47_f2a4_d762_3eeb;
const MAX_NAME: usize = 0x7fff_ffff;
const MAX_VLEN: usize = 0x01ff_ffff;
const LARGE_MEMBER: u64 = 1 << 29;

/// Encode a validated container. A single root named `.ctf` is emitted directly;
/// other containers retain member names in the GNU little-endian archive wrapper.
pub fn write(container: &Container, limits: Limits) -> Result<Vec<u8>> {
    bald_ctf_validate::validate(container, limits)?;
    if let [entry] = container.entries.as_slice()
        && entry.name == b".ctf"
        && entry.dictionary.parent.is_none()
    {
        return dictionary(&entry.dictionary, limits);
    }
    archive(container, limits)
}

/// Name references projected during the ordinary validated dictionary write.
pub struct NameProjection {
    pub slots: Vec<u32>,
    pub usage: bald_ctf_validate::Usage,
}

/// Record a name-slot program for a single plain little-endian dictionary.
/// Other containers retain their normal encoding and decline specialization.
pub fn write_recording_names(container: &Container, limits: Limits) -> Result<(Vec<u8>, Option<NameProjection>)> {
    let usage = bald_ctf_validate::usage(container, limits)?;
    if let [entry] = container.entries.as_slice()
        && entry.name == b".ctf"
        && entry.dictionary.parent.is_none()
    {
        let record = entry.dictionary.endian == Endian::Little;
        let (bytes, slots) = dictionary_names(&entry.dictionary, limits, record)?;
        return Ok((bytes, slots.map(|slots| NameProjection { slots, usage })));
    }
    Ok((archive(container, limits)?, None))
}

struct Output {
    bytes: Vec<u8>,
    endian: Endian,
    max: usize,
    names: Option<Vec<u32>>,
}

impl Output {
    fn new(endian: Endian, max: usize) -> Self {
        Self { bytes: Vec::new(), endian, max, names: None }
    }
    fn extend(&mut self, bytes: &[u8]) -> Result<()> {
        let len = self.bytes.len().checked_add(bytes.len()).context("CTF output size overflow")?;
        ensure!(len <= self.max, "CTF output exceeds byte limit");
        self.bytes.try_reserve(bytes.len()).context("allocating CTF output")?;
        self.bytes.extend_from_slice(bytes);
        Ok(())
    }
    fn name(&mut self, strings: &Strings, name: &[u8]) -> Result<()> {
        if let Some(slots) = &mut self.names {
            slots.push(u32::try_from(self.bytes.len())?);
        }
        self.u32(strings.get(name))
    }
    fn u16(&mut self, value: u16) -> Result<()> {
        self.extend(&match self.endian {
            Endian::Little => value.to_le_bytes(),
            Endian::Big => value.to_be_bytes(),
        })
    }
    fn u32(&mut self, value: u32) -> Result<()> {
        self.extend(&match self.endian {
            Endian::Little => value.to_le_bytes(),
            Endian::Big => value.to_be_bytes(),
        })
    }
    fn u64(&mut self, value: u64) -> Result<()> {
        self.extend(&match self.endian {
            Endian::Little => value.to_le_bytes(),
            Endian::Big => value.to_be_bytes(),
        })
    }
    fn offset(&self) -> Result<u32> {
        u32::try_from(self.bytes.len()).context("CTF section offset exceeds u32")
    }
    fn align8(&mut self) -> Result<()> {
        const ZERO: [u8; 7] = [0; 7];
        self.extend(&ZERO[..self.bytes.len().wrapping_neg() & 7])
    }
}

struct Strings {
    offsets: BTreeMap<Vec<u8>, u32>,
    bytes: Vec<u8>,
}

impl Strings {
    fn new(dict: &Dictionary, limits: Limits) -> Result<Self> {
        let mut offsets = BTreeMap::new();
        let mut total = 1usize;
        let mut add = |s: &[u8]| -> Result<()> {
            ensure!(!s.contains(&0), "NUL in CTF string");
            if !s.is_empty() && !offsets.contains_key(s) {
                total =
                    total.checked_add(s.len()).and_then(|n| n.checked_add(1)).context("CTF strings size overflow")?;
                ensure!(
                    total <= limits.max_strings && total <= limits.max_bytes,
                    "CTF strings exceed configured limit"
                );
                ensure!(total <= MAX_NAME, "CTF internal string table exceeds wire limit");
                offsets.insert(s.to_vec(), 0);
            }
            Ok(())
        };
        if let Some(parent) = &dict.parent {
            add(parent)?;
        }
        add(&dict.parent_label)?;
        add(&dict.cu_name)?;
        for label in &dict.labels {
            add(&label.name)?;
        }
        for binding in dict.objects.iter().chain(&dict.functions).chain(&dict.variables) {
            add(&binding.name)?;
        }
        for ty in &dict.types {
            add(&ty.name)?;
            match &ty.kind {
                Kind::Struct { members, .. } | Kind::Union { members, .. } => {
                    for member in members {
                        add(&member.name)?;
                    }
                }
                Kind::Enum { values, .. } => {
                    for value in values {
                        add(&value.name)?;
                    }
                }
                Kind::Unknown
                | Kind::Integer { .. }
                | Kind::Float { .. }
                | Kind::Pointer(_)
                | Kind::Array { .. }
                | Kind::Function { .. }
                | Kind::Forward { .. }
                | Kind::Typedef(_)
                | Kind::Volatile(_)
                | Kind::Const(_)
                | Kind::Restrict(_)
                | Kind::Slice { .. } => {}
            }
        }
        ensure!(total <= limits.max_strings && total <= limits.max_bytes, "CTF strings exceed configured limit");
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(total).context("allocating CTF strings")?;
        bytes.push(0);
        for (name, offset) in &mut offsets {
            *offset = u32::try_from(bytes.len()).context("CTF string offset overflow")?;
            bytes.extend_from_slice(name);
            bytes.push(0);
        }
        Ok(Self { offsets, bytes })
    }
    fn get(&self, name: &[u8]) -> u32 {
        if name.is_empty() { 0 } else { self.offsets[name] }
    }
}

fn sorted(bindings: &[Binding]) -> Vec<&Binding> {
    let mut bindings: Vec<_> = bindings.iter().collect();
    bindings.sort_by(|a, b| a.name.cmp(&b.name).then(a.ty.0.cmp(&b.ty.0)));
    bindings
}

fn dictionary(dict: &Dictionary, limits: Limits) -> Result<Vec<u8>> {
    dictionary_names(dict, limits, false).map(|(bytes, _)| bytes)
}

fn dictionary_names(dict: &Dictionary, limits: Limits, record: bool) -> Result<(Vec<u8>, Option<Vec<u32>>)> {
    let strings = Strings::new(dict, limits)?;
    let max_body = limits.max_bytes.checked_sub(HEADER_SIZE).context("CTF byte limit smaller than header")?;
    let mut body = Output::new(dict.endian, max_body);
    body.names = record.then(Vec::new);
    let labels = body.offset()?;
    for label in &dict.labels {
        body.name(&strings, &label.name)?;
        body.u32(label.last_type.0)?;
    }
    let objects = sorted(&dict.objects);
    let functions = sorted(&dict.functions);
    let object_off = body.offset()?;
    for binding in &objects {
        body.u32(binding.ty.0)?;
    }
    let function_off = body.offset()?;
    for binding in &functions {
        body.u32(binding.ty.0)?;
    }
    let object_index = body.offset()?;
    for binding in &objects {
        body.name(&strings, &binding.name)?;
    }
    let function_index = body.offset()?;
    for binding in &functions {
        body.name(&strings, &binding.name)?;
    }
    let variable_off = body.offset()?;
    for binding in sorted(&dict.variables) {
        body.name(&strings, &binding.name)?;
        body.u32(binding.ty.0)?;
    }
    let type_off = body.offset()?;
    for ty in &dict.types {
        write_type(&mut body, &strings, ty)?;
    }
    let string_off = body.offset()?;
    body.extend(&strings.bytes)?;
    let mut output = Output::new(dict.endian, limits.max_bytes);
    output.names = record.then(Vec::new);
    output.u16(0xdff2)?;
    output.extend(&[4, 0x02 | 0x04])?; // CTF_VERSION_3, NEWFUNCINFO | IDXSORTED.
    output.name(&strings, &dict.parent_label)?;
    output.name(&strings, dict.parent.as_deref().unwrap_or_default())?;
    output.name(&strings, &dict.cu_name)?;
    for value in [
        labels,
        object_off,
        function_off,
        object_index,
        function_index,
        variable_off,
        type_off,
        string_off,
        u32::try_from(strings.bytes.len()).context("CTF string table length overflow")?,
    ] {
        output.u32(value)?;
    }
    output.extend(&body.bytes)?;
    let names = match (output.names, body.names) {
        (Some(mut slots), Some(body)) => {
            let mut supported = true;
            for slot in body {
                if let Some(slot) = slot.checked_add(HEADER_SIZE as u32) {
                    slots.push(slot);
                } else {
                    supported = false;
                    break;
                }
            }
            supported.then_some(slots)
        }
        (Some(_) | None, None) | (None, Some(_)) => None,
    };
    Ok((output.bytes, names))
}

fn write_type(out: &mut Output, strings: &Strings, ty: &Type) -> Result<()> {
    let vlen = match &ty.kind {
        Kind::Function { args, variadic, .. } => {
            args.len().checked_add(usize::from(*variadic)).context("CTF argument count overflow")?
        }
        Kind::Struct { members, .. } | Kind::Union { members, .. } => members.len(),
        Kind::Enum { values, .. } => values.len(),
        Kind::Unknown
        | Kind::Integer { .. }
        | Kind::Float { .. }
        | Kind::Pointer(_)
        | Kind::Array { .. }
        | Kind::Forward { .. }
        | Kind::Typedef(_)
        | Kind::Volatile(_)
        | Kind::Const(_)
        | Kind::Restrict(_)
        | Kind::Slice { .. } => 0,
    };
    ensure!(vlen <= MAX_VLEN, "CTF type variable length exceeds wire limit");
    out.name(strings, &ty.name)?;
    out.u32((u32::from(ty.kind.code()) << 26) | (u32::from(ty.root) << 25) | vlen as u32)?;
    // GNU member iterators use the extended header sentinel to select the
    // long-member layout. Force it at the member threshold even when the
    // byte size itself would still fit in a compact header.
    let long_members =
        matches!(&ty.kind, Kind::Struct { size, .. } | Kind::Union { size, .. } if *size >= LARGE_MEMBER);
    match &ty.kind {
        Kind::Integer { size, .. }
        | Kind::Float { size, .. }
        | Kind::Struct { size, .. }
        | Kind::Union { size, .. }
        | Kind::Enum { size, .. } => write_size(out, *size, long_members)?,
        Kind::Pointer(id) | Kind::Typedef(id) | Kind::Volatile(id) | Kind::Const(id) | Kind::Restrict(id) => {
            out.u32(id.0)?
        }
        Kind::Function { returns, .. } => out.u32(returns.0)?,
        Kind::Forward { kind } => out.u32(u32::from(*kind))?,
        Kind::Slice { size, .. } => {
            ensure!(*size < u64::from(u32::MAX), "CTF slice size exceeds short type header");
            out.u32(*size as u32)?;
        }
        Kind::Unknown | Kind::Array { .. } => out.u32(0)?,
    }
    match &ty.kind {
        Kind::Integer { encoding, .. } | Kind::Float { encoding, .. } => out.u32(*encoding)?,
        Kind::Array { element, index, count } => {
            out.u32(element.0)?;
            out.u32(index.0)?;
            out.u32(*count)?;
        }
        Kind::Function { args, variadic, .. } => {
            for arg in args {
                out.u32(arg.0)?;
            }
            if *variadic {
                out.u32(0)?;
            }
            if vlen & 1 != 0 {
                out.u32(0)?;
            }
        }
        Kind::Struct { size, members } | Kind::Union { size, members } => {
            for member in members {
                out.name(strings, &member.name)?;
                if *size >= LARGE_MEMBER {
                    out.u32((member.offset >> 32) as u32)?;
                    out.u32(member.ty.0)?;
                    out.u32(member.offset as u32)?;
                } else {
                    out.u32(u32::try_from(member.offset).context("CTF small member bit offset exceeds u32")?)?;
                    out.u32(member.ty.0)?;
                }
            }
        }
        Kind::Enum { values, .. } => {
            for value in values {
                out.name(strings, &value.name)?;
                out.u32(value.value as u32)?;
            }
        }
        Kind::Slice { base, offset, bits, .. } => {
            out.u32(base.0)?;
            out.u16(*offset)?;
            out.u16(*bits)?;
        }
        Kind::Unknown
        | Kind::Pointer(_)
        | Kind::Forward { .. }
        | Kind::Typedef(_)
        | Kind::Volatile(_)
        | Kind::Const(_)
        | Kind::Restrict(_) => {}
    }
    Ok(())
}

fn write_size(out: &mut Output, size: u64, force_extended: bool) -> Result<()> {
    if force_extended || size >= u64::from(u32::MAX) {
        out.u32(u32::MAX)?;
        out.u32((size >> 32) as u32)?;
        out.u32(size as u32)
    } else {
        out.u32(size as u32)
    }
}

fn archive(container: &Container, limits: Limits) -> Result<Vec<u8>> {
    let mut entries: Vec<_> = container.entries.iter().collect();
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    let table_size =
        entries.len().checked_mul(16).and_then(|n| n.checked_add(40)).context("CTF archive table size overflow")?;
    ensure!(table_size <= limits.max_bytes, "CTF archive exceeds byte limit");
    let mut dictionaries = Output::new(Endian::Little, limits.max_bytes - table_size);
    let mut names = Output::new(Endian::Little, limits.max_strings.min(limits.max_bytes - table_size));
    let mut name_offsets = BTreeMap::new();
    let mut offsets = Vec::new();
    offsets.try_reserve_exact(entries.len()).context("allocating CTF archive index")?;
    for entry in entries {
        ensure!(!entry.name.contains(&0), "NUL in CTF archive member name");
        let name_offset = if let Some(&offset) = name_offsets.get(entry.name.as_slice()) {
            offset
        } else {
            let offset = u64::try_from(names.bytes.len()).context("CTF archive name offset overflow")?;
            names.extend(&entry.name)?;
            names.extend(&[0])?;
            name_offsets.insert(entry.name.as_slice(), offset);
            offset
        };
        dictionaries.align8()?;
        let dict_offset = u64::try_from(dictionaries.bytes.len()).context("CTF archive dictionary offset overflow")?;
        let dictionary = dictionary(&entry.dictionary, limits)?;
        // GNU's size prefix includes the size word itself, not trailing padding.
        dictionaries.u64(
            u64::try_from(dictionary.len())
                .context("CTF dictionary length overflow")?
                .checked_add(8)
                .context("CTF archive member length overflow")?,
        )?;
        dictionaries.extend(&dictionary)?;
        offsets.push((name_offset, dict_offset));
    }
    dictionaries.align8()?;
    let names_offset =
        table_size.checked_add(dictionaries.bytes.len()).context("CTF archive name table offset overflow")?;
    let mut out = Output::new(Endian::Little, limits.max_bytes);
    out.u64(ARCHIVE_MAGIC)?;
    out.u64(container.model)?;
    out.u64(u64::try_from(container.entries.len()).context("CTF archive member count overflow")?)?;
    out.u64(u64::try_from(names_offset).context("CTF archive name table offset overflow")?)?;
    out.u64(u64::try_from(table_size).context("CTF archive dictionary table offset overflow")?)?;
    for (name, dict) in offsets {
        out.u64(name)?;
        out.u64(dict)?;
    }
    out.extend(&dictionaries.bytes)?;
    out.extend(&names.bytes)?;
    Ok(out.bytes)
}

#[cfg(test)]
mod tests;
