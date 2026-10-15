//! Output data grouping is independent of symbol addresses and input relocation
//! coordinates. Omitted zero-fill ranges still participate in runtime startup.
use anyhow::{Context, Result};
use bald_input_archive::display_name as member;
use bald_wasm_binary::binary::{Reader, pointer, uint};
use std::borrow::Cow;
use std::collections::BTreeMap;

pub fn name(input: &str, tls: bool, merge: bool) -> &str {
    if tls {
        return ".tdata";
    }
    if merge {
        for prefix in [".text", ".rodata", ".data", ".bss"] {
            if input
                .strip_prefix(prefix)
                .is_some_and(|s| s.starts_with('.'))
            {
                return prefix;
            }
        }
    }
    input
}

pub struct Output<'a> {
    pub name: String,
    pub runtime: crate::runtime::Segment,
    pub bytes: Cow<'a, [u8]>,
}

/// Emit ordinary active/passive segments straight into the final module. Only
/// the small headers are visited twice; payloads are copied once, without a
/// section-sized staging allocation. `None` denotes a passive segment.
pub fn emit_data<'a>(
    output: &mut Vec<u8>,
    segments: impl Iterator<Item = (Option<u64>, &'a [u8])> + Clone,
    memory64: bool,
) -> Result<()> {
    let Some((header, size)) = data_header(segments.clone(), memory64)? else {
        return Ok(());
    };
    output.reserve(header.len() + size);
    write_data_parts(output, &header, segments, memory64)
}

/// Write literal payloads without a section-sized allocation. The same planner
/// and encoder serve both the vector and temporary-file output paths.
pub fn write_data<'a>(
    output: &mut impl std::io::Write,
    segments: impl Iterator<Item = (Option<u64>, &'a [u8])> + Clone,
    memory64: bool,
) -> Result<()> {
    if let Some((header, _)) = data_header(segments.clone(), memory64)? {
        write_data_parts(output, &header, segments, memory64)?;
    }
    Ok(())
}

/// Replace `header` with one segment's flags, address and payload length.
fn segment_header(
    header: &mut Vec<u8>,
    address: Option<u64>,
    len: usize,
    memory64: bool,
) -> Result<()> {
    header.clear();
    uint(header, u32::from(address.is_none()));
    if let Some(address) = address {
        pointer(header, address, memory64);
    }
    uint(header, len.try_into()?);
    Ok(())
}

fn data_header<'a>(
    segments: impl Iterator<Item = (Option<u64>, &'a [u8])>,
    memory64: bool,
) -> Result<Option<(Vec<u8>, usize)>> {
    let mut header = Vec::with_capacity(24);
    let mut count = 0u32;
    let mut size = 0usize;
    for (address, bytes) in segments {
        count = count.checked_add(1).context("too many data segments")?;
        segment_header(&mut header, address, bytes.len(), memory64)?;
        size = size
            .checked_add(header.len())
            .and_then(|n| n.checked_add(bytes.len()))
            .context("data section size overflow")?;
    }
    if count == 0 {
        return Ok(None);
    }
    header.clear();
    uint(&mut header, count);
    let size: u32 = size
        .checked_add(header.len())
        .context("data section size overflow")?
        .try_into()
        .context("data section exceeds 32-bit size")?;
    header.clear();
    header.push(11);
    uint(&mut header, size);
    uint(&mut header, count);
    Ok(Some((header, size as usize)))
}

fn write_data_parts<'a>(
    output: &mut impl std::io::Write,
    header: &[u8],
    segments: impl Iterator<Item = (Option<u64>, &'a [u8])>,
    memory64: bool,
) -> Result<()> {
    output.write_all(header)?;
    let mut header = Vec::with_capacity(24);
    for (address, bytes) in segments {
        segment_header(&mut header, address, bytes.len(), memory64)?;
        output.write_all(&header)?;
        output.write_all(bytes)?;
    }
    Ok(())
}

/// Address lookup retaining input-order precedence for overlapping ranges and
/// reverse-input-order precedence for end labels. Normal layouts are disjoint.
pub struct AddressIndex {
    ranges: Vec<(u64, u64, usize)>,
    ends: BTreeMap<u64, usize>,
    overlap: bool,
}
impl AddressIndex {
    pub fn new(segments: &[Output]) -> Self {
        let mut ranges = Vec::new();
        let mut ends = BTreeMap::new();
        for (index, segment) in segments.iter().enumerate() {
            let start = segment.runtime.address;
            let end = start
                .checked_add(u64::from(segment.runtime.size))
                .expect("segment address overflow");
            ends.insert(end, index);
            if end > start {
                ranges.push((start, end, index));
            }
        }
        ranges.sort_unstable();
        let mut max_end = 0;
        let mut overlap = false;
        for &(start, end, _) in &ranges {
            overlap |= start < max_end;
            max_end = max_end.max(end);
        }
        Self {
            ranges,
            ends,
            overlap,
        }
    }
    pub fn containing(&self, value: u64) -> Option<usize> {
        if self.overlap {
            return self
                .ranges
                .iter()
                .filter(|&&(start, end, _)| start <= value && value < end)
                .map(|&(_, _, index)| index)
                .min();
        }
        let pos = self.ranges.partition_point(|&(start, _, _)| start <= value);
        pos.checked_sub(1).and_then(|pos| {
            let (_, end, index) = self.ranges[pos];
            (value < end).then_some(index)
        })
    }
    pub fn containing_or_end(&self, value: u64) -> Option<usize> {
        self.containing(value)
            .or_else(|| self.ends.get(&value).copied())
    }
}

fn append<'a>(
    segments: &mut Vec<Output<'a>>,
    name: &str,
    address: u64,
    bytes: Cow<'a, [u8]>,
    tls: bool,
    omit_zero: bool,
) -> Result<()> {
    let zero = omit_zero && bytes.iter().all(|&b| b == 0);
    if let Some(last) = segments.last_mut()
        && last.name == name
        && last.runtime.tls == tls
        && last.runtime.index.is_none() == zero
    {
        let offset = usize::try_from(address - last.runtime.address)?;
        let size = offset
            .checked_add(bytes.len())
            .context("data segment overflow")?;
        last.runtime.size = size
            .try_into()
            .context("data segment exceeds 32-bit size")?;
        if !zero {
            last.bytes.to_mut().resize(offset, 0);
            last.bytes.to_mut().extend_from_slice(&bytes);
        }
        return Ok(());
    }
    segments.push(Output {
        name: name.into(),
        runtime: crate::runtime::Segment {
            address,
            size: bytes.len().try_into()?,
            tls,
            index: (!zero).then_some(0),
        },
        bytes: if zero { Vec::new().into() } else { bytes },
    });
    Ok(())
}

pub type PendingSegment<'a> = (&'a str, u64, Cow<'a, [u8]>, bool, bool);

/// A layout without pooled strings or common symbols already supplies segments
/// in nondecreasing address order. Coalesce that stream without collecting a
/// second vector. Coalescing errors are deferred until all input relocations
/// have been patched, so relocation errors are reported first.
pub enum Pending<'a> {
    Ordered {
        output: Vec<Output<'a>>,
        error: Option<anyhow::Error>,
    },
    Unordered(Vec<PendingSegment<'a>>),
}
impl<'a> Pending<'a> {
    pub fn new(ordered: bool) -> Self {
        if ordered {
            Self::Ordered {
                output: Vec::new(),
                error: None,
            }
        } else {
            Self::Unordered(Vec::new())
        }
    }
    pub fn push(&mut self, entry: PendingSegment<'a>) {
        match self {
            Self::Ordered { output, error } => {
                if error.is_none() {
                    let (name, address, bytes, tls, omit) = entry;
                    *error = append(output, name, address, bytes, tls, omit).err();
                }
            }
            Self::Unordered(entries) => entries.push(entry),
        }
    }
    pub fn finish(self) -> Result<Vec<Output<'a>>> {
        match self {
            Self::Ordered { output, error } => error.map_or(Ok(output), Err),
            Self::Unordered(mut entries) => {
                entries.sort_by_key(|s| s.1);
                let mut output = Vec::new();
                for (name, address, bytes, tls, omit) in entries {
                    append(&mut output, name, address, bytes, tls, omit)?;
                }
                Ok(output)
            }
        }
    }
}

pub struct PartialGroup {
    pub passive: bool,
    pub name: String,
    pub align: u32,
    pub flags: u32,
    pub size: usize,
    pub inputs: Vec<(usize, usize)>,
}
pub struct Partial {
    pub groups: Vec<PartialGroup>,
    pub ids: crate::values::IndexedValues<u32>,
    pub offsets: crate::values::IndexedValues<usize>,
}
impl Partial {
    pub fn layout(
        opts: &crate::Options,
        objects: &[crate::object::Object],
        data: &[(usize, usize)],
    ) -> Result<Self> {
        let mut out = Self {
            groups: vec![],
            ids: crate::values::IndexedValues::new(objects.iter().map(|o| o.data.len())),
            offsets: crate::values::IndexedValues::new(objects.iter().map(|o| o.data.len())),
        };
        let mut groups = hashbrown::HashMap::new();
        let mut comdat_data =
            bald_ragged_table::RaggedTable::filled(objects.iter().map(|o| o.data.len()), false);
        for (oi, object) in objects.iter().enumerate() {
            for group in &object.comdats {
                for &(kind, index) in &group.entries {
                    if kind == 0 {
                        *comdat_data[oi]
                            .get_mut(index as usize)
                            .context("COMDAT data index out of range")? = true;
                    }
                }
            }
        }
        for &key @ (oi, di) in data {
            let o = &objects[oi];
            let d = &o.data[di];
            let name = name(o.data_names[di], d.tls, opts.merge_data_segments);
            let strings = o.data_strings[di];
            let comdat = comdat_data[oi][di] || o.runtime_data(di);
            let group = if !comdat {
                groups.get(&(name, strings)).copied()
            } else {
                None
            };
            let index = group.unwrap_or_else(|| {
                let index = out.groups.len();
                if !comdat {
                    groups.insert((name, strings), index);
                }
                out.groups.push(PartialGroup {
                    passive: o.runtime_data(di),
                    name: name.into(),
                    align: 0,
                    flags: 0,
                    size: 0,
                    inputs: vec![],
                });
                index
            });
            let group = &mut out.groups[index];
            let align = 1u64
                .checked_shl(d.alignment())
                .context("partial data alignment overflow")?;
            let start = bald_arithmetic::checked_align_up_pow2(group.size as u64, align)
                .context("partial data layout overflow")?;
            group.size = usize::try_from(start)?
                .checked_add(d.bytes.len())
                .context("partial data size overflow")?;
            group.align = group.align.max(d.alignment());
            group.flags |=
                u32::from(strings) | (u32::from(d.tls) << 1) | (u32::from(d.retain) << 2);
            group.inputs.push(key);
            out.ids.insert(key, index.try_into()?);
            out.offsets.insert(key, start.try_into()?);
        }
        Ok(out)
    }
}

impl Partial {
    /// Each output segment's address, each input segment's address and the
    /// end of the data: like wasm-ld, a relocatable link still places its
    /// segments in memory, in order and aligned, so the addresses that code,
    /// data, DWARF and symbol values hold agree with one another.
    pub fn addresses(
        &self,
        objects: &[crate::object::Object],
    ) -> Result<(Vec<u64>, crate::values::IndexedValues<u64>, u64)> {
        let mut end = 0u64;
        let mut bases = Vec::with_capacity(self.groups.len());
        let mut inputs = crate::values::IndexedValues::new(objects.iter().map(|o| o.data.len()));
        for group in &self.groups {
            let start = 1u64
                .checked_shl(group.align)
                .and_then(|align| bald_arithmetic::checked_align_up_pow2(end, align))
                .context("partial data layout overflow")?;
            end = (start.checked_add(group.size as u64)).context("partial data layout overflow")?;
            bases.push(start);
            for &key in &group.inputs {
                inputs.insert(key, start + self.offsets[&key] as u64);
            }
        }
        Ok((bases, inputs, end))
    }
}

/// [`rewrite_code`] over function `ci`'s own, uncompressed body. Retained
/// DWARF addresses that body's bytes, so while it is kept the rewrite must
/// not change the body's size.
pub fn rewrite_code_keeping_dwarf<'b>(
    object: &crate::object::Object<'b>,
    ci: usize,
    retained_dwarf: bool,
    data_index: impl FnMut(usize) -> u32,
    element_index: impl FnMut(usize) -> u32,
) -> Result<(Cow<'b, [u8]>, crate::compress::Location)> {
    let original = object.code[ci].bytes;
    let (body, location) = rewrite_code(object, ci, original, data_index, element_index, false)?;
    anyhow::ensure!(
        body.len() == original.len() || !retained_dwarf,
        "{}: function {}: segment index growth ({} -> {} bytes) with retained DWARF is unsupported; use --strip-debug",
        member(&object.name),
        object.imports.len() + ci,
        original.len(),
        body.len(),
    );
    Ok((body, location))
}

/// Rewrite segment indices in their original coordinates. Accept every valid
/// ULEB width; preserve padding when possible and track growth when necessary.
pub fn rewrite_code<'b>(
    object: &crate::object::Object<'_>,
    ci: usize,
    bytes: &'b [u8],
    mut data_index: impl FnMut(usize) -> u32,
    mut element_index: impl FnMut(usize) -> u32,
    compress: bool,
) -> Result<(Cow<'b, [u8]>, crate::compress::Location)> {
    let mut edits = vec![];
    for (refs, element) in [
        (object.code_data_refs.get(ci), false),
        (object.code_element_refs.get(ci), true),
    ] {
        for &(offset, index) in refs.into_iter().flatten() {
            let mut reader = Reader::new(&bytes[offset..]);
            reader.u32()?;
            let width = reader.pos;
            let mut encoded = vec![];
            uint(
                &mut encoded,
                if element {
                    element_index(index)
                } else {
                    data_index(index)
                },
            );
            if encoded.len() < width {
                *encoded.last_mut().unwrap() |= 0x80;
                encoded.resize(width - 1, 0x80);
                encoded.push(0);
            }
            edits.push((offset, offset + width, encoded));
        }
    }
    if edits.is_empty() && !compress {
        return Ok((Cow::Borrowed(bytes), crate::compress::Location::default()));
    }
    let (bytes, location) =
        crate::compress::rewrite(bytes, object.relocs(&object.code[ci]), edits, compress)?;
    Ok((bytes.into(), location))
}

#[cfg(test)]
mod tests {
    #[test]
    fn ordered_pending_matches_sorted_segments_and_defers_errors() {
        let snapshot = |segments: Vec<Output<'_>>| {
            segments
                .into_iter()
                .map(|s| {
                    (
                        s.name,
                        s.runtime.address,
                        s.runtime.size,
                        s.runtime.tls,
                        s.runtime.index,
                        s.bytes.into_owned(),
                    )
                })
                .collect::<Vec<_>>()
        };
        for count in [0, 1, 127, 128, 4096] {
            let mut old = Vec::new();
            let mut ordered = Pending::new(true);
            let mut unordered = Pending::new(false);
            let mut address = 17;
            for i in 0..count {
                let name = [".data", ".bss", ".data", ".tdata"][i / 11 % 4];
                let bytes: Cow<'_, [u8]> = vec![if i % 5 == 0 { 0 } else { 3 }; i % 17].into();
                let entry = (name, address, bytes, i / 7 % 2 == 0, i % 3 != 0);
                old.push(entry.clone());
                ordered.push(entry.clone());
                unordered.push(entry);
                address += (i % 17 + i % 3) as u64;
            }
            old.sort_by_key(|s| s.1);
            let mut expected = Vec::new();
            for (name, address, bytes, tls, omit) in old {
                append(&mut expected, name, address, bytes, tls, omit).unwrap();
            }
            let expected = snapshot(expected);
            assert_eq!(snapshot(ordered.finish().unwrap()), expected);
            assert_eq!(snapshot(unordered.finish().unwrap()), expected);
        }
        for ordered in [false, true] {
            let mut pending = Pending::new(ordered);
            pending.push((".data", 0, Cow::Borrowed(&[1]), false, false));
            // Same-name coalescing fails before allocating a wide span.
            pending.push((
                ".data",
                u64::from(u32::MAX),
                Cow::Borrowed(&[2]),
                false,
                false,
            ));
            // Push remains infallible: later relocation failures in the caller
            // can still take precedence before finish reports this error.
            pending.push((
                ".different",
                u64::from(u32::MAX) + 1,
                Cow::Borrowed(&[]),
                false,
                false,
            ));
            assert!(
                pending
                    .finish()
                    .err()
                    .unwrap()
                    .to_string()
                    .contains("data segment")
            );
        }
    }
    use super::*;
    #[test]
    fn direct_data_matches_buffered_encoding() {
        use bald_wasm_binary::binary::{blob, section};
        let payloads: Vec<_> = [0, 1, 127, 128, 16383, 16384]
            .into_iter()
            .map(|len| vec![0x5a; len])
            .collect();
        for memory64 in [false, true] {
            let addresses = [
                0,
                63,
                64,
                8191,
                8192,
                u32::MAX as u64,
                if memory64 { u64::MAX } else { 1024 },
            ];
            for count in [0, 1, 2, 127, 128] {
                for all_passive in [false, true] {
                    let segments: Vec<_> = (0..count)
                        .map(|i| {
                            (
                                (!all_passive && i % 3 != 1)
                                    .then_some(addresses[i % addresses.len()]),
                                payloads[i % payloads.len()].as_slice(),
                            )
                        })
                        .collect();
                    let mut expected = b"existing module prefix".to_vec();
                    if count != 0 {
                        let mut payload = Vec::new();
                        uint(&mut payload, count as u32);
                        for &(address, bytes) in &segments {
                            uint(&mut payload, u32::from(address.is_none()));
                            if let Some(address) = address {
                                pointer(&mut payload, address, memory64);
                            }
                            blob(&mut payload, bytes);
                        }
                        section(&mut expected, 11, &payload);
                    }
                    let mut actual = b"existing module prefix".to_vec();
                    emit_data(&mut actual, segments.iter().copied(), memory64).unwrap();
                    let mut streamed = b"existing module prefix".to_vec();
                    write_data(&mut streamed, segments.iter().copied(), memory64).unwrap();
                    assert_eq!(streamed, expected);
                    assert_eq!(actual, expected);
                }
            }
        }
    }

    #[test]
    fn indexed_addresses_match_linear_boundary_rules() {
        for seed in 0..64u64 {
            let segments: Vec<_> = (0..12)
                .map(|i| Output {
                    name: format!("s{i}"),
                    bytes: vec![].into(),
                    runtime: crate::runtime::Segment {
                        address: (seed * (i + 1) + i * 7) % 48,
                        size: ((seed + i * 3) % 9) as u32,
                        tls: false,
                        index: (i % 3 != 0).then_some(i as u32),
                    },
                })
                .collect();
            let index = AddressIndex::new(&segments);
            for value in 0..64 {
                let containing = segments.iter().position(|s| {
                    value >= s.runtime.address
                        && value < s.runtime.address + u64::from(s.runtime.size)
                });
                let end = segments
                    .iter()
                    .rposition(|s| value == s.runtime.address + u64::from(s.runtime.size));
                assert_eq!(index.containing(value), containing);
                assert_eq!(index.containing_or_end(value), containing.or(end));
            }
        }
        let index = AddressIndex::new(&[]);
        assert_eq!(index.containing_or_end(0), None);
    }
}
