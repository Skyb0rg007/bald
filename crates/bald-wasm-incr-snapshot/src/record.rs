//! Build a [`Snapshot`] from a finished link.

use crate::Snapshot;
use crate::{ChunkRecord, CodeRecord, FileKind, FileRecord, MemberKind, MemberRecord, ObjectRecord, Place};
use bald_input_fingerprint::probe_hash;
use bald_wasm_incr_fingerprint::{
    code_relocations, content, definitions, direct_call_relocations, offsets, plain_code, structure_for,
};
use bald_wasm_object::object::{Object, Reloc};
use std::collections::HashMap;

/// One input file the link read, with its bytes.
pub struct InputFile<'a> {
    /// The path as the link opened it.
    pub path: String,
    pub data: &'a [u8],
    pub kind: InputKind<'a>,
}

pub enum InputKind<'a> {
    Object,
    /// Members by the names the link gave them.
    Archive(Vec<(&'a str, &'a [u8])>),
    Opaque,
}

/// Where the link put one object's chunks, decided while they were alive.
pub struct Placed {
    pub name: String,
    pub structure: u64,
    pub segments: bald_wasm_incr_state::segments::Plan,
    pub customs: Vec<u64>,
    pub code_offsets: bool,
    pub offsets: Vec<(Spot, u64, bald_wasm_incr_state::offsets::Binding, u8)>,
    pub code: Vec<PlacedCode>,
    pub data: Vec<(u64, Spot)>,
    /// Where its symbols and debug contributions went, for a re-placing
    /// patch (`bald_wasm_replace_state`); named by its input name here.
    pub replace: bald_wasm_replace_state::Object,
}

pub struct PlacedCode {
    content: u64,
    spot: Spot,
    relocations: u64,
    offsets: Vec<u32>,
}

#[derive(Clone, Copy)]
pub enum Spot {
    Dead,
    Fixed,
    /// The function body at this position in the code section.
    Body(u32),
    /// Data at this memory address, which an active segment holds.
    Address(u64),
    /// A runtime data segment by its output ordinal.
    Segment((u32, u64)),
    Custom(u64, u64),
}

/// `object`'s placement: `body` gives a live function's position among the
/// code section's bodies, `data` a live payload's spot.
pub fn place_mapped(
    object: &Object<'_>,
    opts: &bald_wasm_options::Options,
    body: impl Fn(usize) -> Option<u32>,
    data: impl Fn(usize) -> Spot,
    index: impl FnMut(bool, usize) -> Option<u32>,
    target: impl Fn(&Reloc) -> Option<bald_wasm_incr_state::offsets::Binding>,
    custom_at: impl Fn(&bald_wasm_object::object::Custom<'_>) -> Option<u32>,
) -> Placed {
    let replace = replace_symbols(object, &body, &data, &custom_at);
    let segments = bald_wasm_incr_state::segments::Plan::record(object, |ci| body(ci).is_some(), index);
    let structure = structure_for(object, opts);
    // Only a fixed chunk's bytes are compared later, and only a placed
    // body's relocations are moved. Data at an address no segment holds
    // (zero-filled BSS) turns out fixed only once the output is read.
    let mut code_offsets = false;
    let mut offset_refs = Vec::new();
    let mut hashed = |chunk, spot, location: Option<&bald_wasm_compress::compress::Location>| {
        if !matches!(spot, Spot::Dead) {
            for r in object.relocs(chunk).iter().filter(|r| matches!(r.kind, 8 | 22)) {
                if let Some(binding) = target(&r) {
                    code_offsets |= matches!(spot, Spot::Fixed) && binding.delta.is_none();
                    let at = location.map_or(r.offset as u64, |l| l.address(r.offset as i64).unwrap_or(u64::MAX));
                    offset_refs.push((spot, at, binding, r.width() as u8));
                }
            }
        }
        match spot {
            Spot::Fixed | Spot::Address(_) => (content(object, chunk), spot),
            Spot::Dead | Spot::Body(_) | Spot::Segment(_) | Spot::Custom(..) => (0, spot),
        }
    };
    let code = (object.code.iter().enumerate())
        .map(|(index, chunk)| {
            let spot = match body(index) {
                None => Spot::Dead,
                Some(_) if !plain_code(object, index) && segments.is_none() => Spot::Fixed,
                Some(position) => Spot::Body(position),
            };
            let rewritten = segments.as_ref().and_then(|plan| plan.rewrite(object, index, chunk.bytes).ok());
            // Offsets of a rewritten body move with it. One that no longer
            // maps into the 32-bit code space cannot be recorded, so the body
            // is kept fixed (compared, never moved) instead.
            let moved = rewritten.as_ref().filter(|_| matches!(spot, Spot::Body(_))).map(|(_, location)| {
                offsets(object, chunk)
                    .into_iter()
                    .map(|at| location.address(i64::from(at)).ok().and_then(|at| u32::try_from(at).ok()))
                    .collect::<Option<Vec<u32>>>()
            });
            let (spot, rewritten, moved) = match moved {
                Some(None) => (Spot::Fixed, None, None),
                Some(Some(moved)) => (spot, rewritten, Some(moved)),
                None => (spot, rewritten, None),
            };
            let (content, spot) = hashed(chunk, spot, rewritten.as_ref().map(|(_, location)| location));
            let placed = matches!(spot, Spot::Body(_));
            PlacedCode {
                content,
                spot,
                // Even collected code participates in signature selection:
                // a new function-index relocation can make a declaration a
                // direct call and introduce a signature conflict.
                relocations: match spot {
                    Spot::Dead => direct_call_relocations(object, chunk),
                    Spot::Body(_) => code_relocations(object, index, chunk),
                    Spot::Fixed | Spot::Address(_) | Spot::Segment(_) | Spot::Custom(..) => 0,
                },
                offsets: if placed { moved.unwrap_or_else(|| offsets(object, chunk)) } else { Vec::new() },
            }
        })
        .collect();
    let data = (object.data.iter().enumerate()).map(|(index, chunk)| hashed(chunk, data(index), None)).collect();
    let customs = object
        .custom
        .iter()
        .filter_map(|custom| {
            let offset = custom_at(custom)?;
            let key = probe_hash(custom.name.as_bytes());
            hashed(&custom.chunk, Spot::Custom(key, u64::from(offset)), None);
            Some(key)
        })
        .collect();
    Placed {
        replace,
        name: object.name.clone(),
        structure,
        segments: segments.unwrap_or_default(),
        customs,
        code_offsets,
        offsets: offset_refs,
        code,
        data,
    }
}

/// The defined functions and data of `object` where the link put them, and
/// its contributions to custom sections.
fn replace_symbols(
    object: &Object<'_>,
    body: &impl Fn(usize) -> Option<u32>,
    data: &impl Fn(usize) -> Spot,
    custom_at: &impl Fn(&bald_wasm_object::object::Custom<'_>) -> Option<u32>,
) -> bald_wasm_replace_state::Object {
    use bald_wasm_replace_state::{Custom, Data, Function};
    let defined = |kind| object.symbols.iter().filter(move |s| s.kind == kind && !s.undefined() && !s.name.is_empty());
    let functions = defined(0)
        .filter_map(|s| {
            let body = body((s.index as usize).checked_sub(object.imports.len())?)?;
            Some(Function { name: s.name.to_owned(), local: s.local(), weak: s.weak(), body })
        })
        .collect();
    let placed_data = defined(1)
        .filter_map(|s| {
            let Spot::Address(at) = data(s.index as usize) else {
                return None;
            };
            let read_only = object.data_names.get(s.index as usize).is_some_and(|name| name.starts_with(".rodata"));
            let (address, weak) = (at + s.offset, s.weak());
            Some(Data { name: s.name.to_owned(), local: s.local(), address, size: s.size, read_only, weak })
        })
        .collect();
    let customs = (object.custom.iter())
        .filter_map(|c| {
            let offset = u64::from(custom_at(c)?);
            Some(Custom { section: c.name.clone(), offset, len: c.chunk.bytes.len() as u64 })
        })
        .collect();
    // An archive's members say what they define in its symbol table.
    let member = object.name.ends_with(')');
    let unplaced = |s: &&bald_wasm_object::object::Symbol<'_>| match s.kind {
        0 => (s.index as usize).checked_sub(object.imports.len()).is_none_or(|ci| body(ci).is_none()),
        _ => !matches!(data(s.index as usize), Spot::Address(_)),
    };
    let dead = (defined(0).chain(defined(1)))
        .filter(|s| !member && !s.local())
        .filter(unplaced)
        .map(|s| s.name.to_owned())
        .collect();
    let unplaced = (
        (0..object.code.len()).filter(|&ci| body(ci).is_none()).map(|ci| ci as u32).collect(),
        (0..object.data.len()).filter(|&di| matches!(data(di), Spot::Dead)).map(|di| di as u32).collect(),
    );
    let (interface, uses) = bald_wasm_replace_check::link_facts(object);
    let data = placed_data;
    bald_wasm_replace_state::Object { name: String::new(), functions, data, customs, dead, unplaced, interface, uses }
}

/// The snapshot of a link whose output is at `output`.
pub fn record_output(output: &std::path::Path, files: &[InputFile<'_>], placed: Vec<Placed>) -> Option<Snapshot> {
    let file = std::fs::File::open(output).ok()?;
    let identity =
        bald_wasm_incr_state::stamp::OutputStamp::of(&file.metadata().ok()?, bald_input_cache_io::stat_file(&file)?);
    // SAFETY: a read-only view of the output this link just wrote, whose
    // section framing alone is read.
    let image = unsafe { memmap2::Mmap::map(&file) }.ok()?;
    record(&image, identity, files, placed)
}

/// The snapshot of a link whose output is `image`, as it now is on disk
/// (`identity`).
pub fn record(
    image: &[u8],
    identity: bald_wasm_incr_state::stamp::OutputStamp,
    files: &[InputFile<'_>],
    placed: Vec<Placed>,
) -> Option<Snapshot> {
    let layout = Layout::read(image)?;
    let mut customs: Vec<_> = placed.iter().flat_map(|p| p.customs.iter().copied()).collect();
    customs.sort_unstable();
    customs.dedup();
    let code_offsets = placed.iter().any(|placed| placed.code_offsets);
    let mut offsets = placed
        .iter()
        .flat_map(|p| &p.offsets)
        .map(|&(spot, relative, binding, width)| {
            let at = match layout.place(spot) {
                Place::At(at) => at.checked_add(relative),
                Place::Dead | Place::Fixed => None,
            };
            let &(body, _) = layout.bodies.get(binding.body as usize)?;
            binding.capture(image, layout.code_base, at, body, width)
        })
        .collect::<Option<Vec<_>>>()?;
    offsets.sort_unstable_by_key(|r| (r.body, r.addend, r.at));
    offsets.dedup_by(|b, a| {
        a.width == 0 && b.width == 0 && a.body == b.body && a.addend == b.addend && a.delta == b.delta
    });
    // Placements match inputs by name. An input given twice, or a name two
    // objects share, cannot say which placement is whose: such inputs are
    // left opaque, so a change to one relinks in full.
    // Only zero, one and multiple occurrences matter. Keep input and
    // placement counts together; saturation preserves the >1 test.
    let mut seen: HashMap<&str, (u8, u8)> = HashMap::new();
    for placed in &placed {
        let count = seen.entry(placed.name.as_str()).or_default();
        count.1 = count.1.saturating_add(1);
    }
    for file in files {
        match &file.kind {
            InputKind::Archive(members) => {
                for &(name, _) in members {
                    let count = seen.entry(name).or_default();
                    count.0 = count.0.saturating_add(1);
                }
            }
            InputKind::Object | InputKind::Opaque => {
                let count = seen.entry(file.path.as_str()).or_default();
                count.0 = count.0.saturating_add(1);
            }
        }
    }
    let ambiguous = |name: &str| seen.get(name).is_some_and(|&(inputs, placements)| inputs > 1 || placements > 1);
    let opaque: Vec<bool> = (files.iter())
        .map(|file| match &file.kind {
            InputKind::Archive(members) => members.iter().any(|&(name, _)| ambiguous(name)),
            InputKind::Object => ambiguous(&file.path),
            InputKind::Opaque => true,
        })
        .collect();
    let mut by_name: HashMap<String, Placed> = (placed.into_iter())
        // The layout consumes the record but never reads its name again.
        .map(|mut placed| (std::mem::take(&mut placed.name), placed))
        .collect();
    // Archive members' hashes are most of the work: one pass over their
    // bytes, spread over threads when there are many.
    let archived: Vec<&[u8]> = (files.iter())
        .flat_map(|file| match &file.kind {
            InputKind::Archive(members) => members.as_slice(),
            InputKind::Object | InputKind::Opaque => &[],
        })
        .map(|&(_, data)| data)
        .collect();
    let mut hashes = bald_wasm_incr_state::hashes::parallel_hashes(&archived).into_iter();
    let mut member = |name: &str, member: String, data: &[u8], content: u64| -> MemberRecord {
        let kind = match by_name.remove(name) {
            Some(placed) => MemberKind::Linked(layout.object(placed)),
            None => MemberKind::Unlinked { definitions: definitions(name, data) },
        };
        MemberRecord { name: member, content, kind }
    };
    let files = (files.iter().zip(opaque))
        .map(|(file, opaque)| match &file.kind {
            InputKind::Archive(members) if opaque => {
                // Their hashes were taken in order with everyone else's.
                hashes.by_ref().take(members.len()).for_each(drop);
                FileRecord { path: file.path.clone(), kind: FileKind::Opaque, members: Vec::new() }
            }
            _ if opaque => FileRecord { path: file.path.clone(), kind: FileKind::Opaque, members: Vec::new() },
            InputKind::Object => FileRecord {
                path: file.path.clone(),
                kind: FileKind::Object,
                members: vec![member(&file.path, String::new(), file.data, 0)],
            },
            InputKind::Archive(members) => FileRecord {
                path: file.path.clone(),
                kind: FileKind::Archive,
                members: (members.iter())
                    .map(|&(name, data)| {
                        let content = hashes.next().unwrap_or_default();
                        member(name, name.to_owned(), data, content)
                    })
                    .collect(),
            },
            InputKind::Opaque => unreachable!("opaque inputs are matched above"),
        })
        .collect();
    Some(Snapshot { output: identity, code_offsets, offsets, customs, files })
}

/// Where a module's function bodies and active data segments are.
struct Layout {
    /// File offset of each body's bytes, after its size, and its size.
    bodies: Vec<(u64, u64)>,
    code_base: u64,
    customs: Vec<(u64, u64)>,
    data: Vec<(u64, u64)>,
    /// (memory address, file offset, length) of each active segment with a
    /// constant offset. A PIC module's one segment at `__memory_base` is
    /// at 0: its data's addresses are relative to that base.
    segments: Vec<(u64, u64, u64)>,
}

impl Layout {
    fn read(image: &[u8]) -> Option<Self> {
        let mut input = Cursor { bytes: image, at: 8 };
        if image.get(..8)? != b"\0asm\x01\0\0\0" {
            return None;
        }
        let mut layout =
            Layout { bodies: Vec::new(), code_base: 0, customs: Vec::new(), data: Vec::new(), segments: Vec::new() };
        while input.at < image.len() {
            let id = input.byte()?;
            let size = usize::try_from(input.uleb()?).ok()?;
            let end = input.at.checked_add(size).filter(|&end| end <= image.len())?;
            let mut section = Cursor { bytes: &image[..end], at: input.at };
            match id {
                0 => {
                    let len = usize::try_from(section.uleb()?).ok()?;
                    let name = image.get(section.at..section.at.checked_add(len)?)?;
                    section.skip(len)?;
                    // Room for a re-placing patch holds no input's bytes.
                    if name != bald_wasm_room::NAME.as_bytes() {
                        layout.customs.push((probe_hash(name), section.at as u64));
                    }
                }
                10 => {
                    layout.code_base = section.at as u64;
                    for _ in 0..section.uleb()? {
                        let size = section.uleb()?;
                        layout.bodies.push((section.at as u64, size));
                        section.skip(usize::try_from(size).ok()?)?;
                    }
                }
                11 => {
                    let mut relative = 0;
                    for _ in 0..section.uleb()? {
                        let flags = section.uleb()?;
                        let address = match flags {
                            0 => section.constant()?,
                            1 => None,
                            2 => {
                                section.uleb()?;
                                section.constant()?
                            }
                            _ => return None,
                        };
                        let size = section.uleb()?;
                        layout.data.push((section.at as u64, size));
                        if let Some(address) = address {
                            relative += u32::from(address.relative);
                            layout.segments.push((address.value, section.at as u64, size));
                        }
                        section.skip(usize::try_from(size).ok()?)?;
                    }
                    // Two bases would make addresses ambiguous.
                    if relative > 1 || (relative == 1 && layout.segments.len() > 1) {
                        layout.segments.clear();
                    }
                }
                _ => {}
            }
            input.at = end;
        }
        layout.customs.sort_unstable();
        if layout.customs.windows(2).any(|w| w[0].0 == w[1].0) {
            return None;
        }
        layout.segments.sort_unstable();
        Some(layout)
    }

    fn object(&self, placed: Placed) -> ObjectRecord {
        let unpatchable =
            || ObjectRecord { structure: 0, segments: Default::default(), code: Vec::new(), data: Vec::new() };
        if placed.structure == 0 {
            return unpatchable();
        }
        let code = (placed.code.into_iter())
            .map(|code| CodeRecord {
                chunk: ChunkRecord { content: code.content, place: self.place(code.spot) },
                span: match code.spot {
                    Spot::Body(index) => self.bodies.get(index as usize).map_or(0, |body| body.1),
                    Spot::Dead | Spot::Fixed | Spot::Address(_) | Spot::Segment(_) | Spot::Custom(..) => 0,
                },
                relocations: code.relocations,
                offsets: code.offsets,
            })
            .collect();
        let data =
            (placed.data.iter()).map(|&(content, spot)| ChunkRecord { content, place: self.place(spot) }).collect();
        ObjectRecord { structure: placed.structure, segments: placed.segments, code, data }
    }

    fn place(&self, spot: Spot) -> Place {
        match spot {
            Spot::Dead => Place::Dead,
            Spot::Fixed => Place::Fixed,
            Spot::Body(index) => self.bodies.get(index as usize).map_or(Place::Fixed, |&(offset, _)| Place::At(offset)),
            Spot::Segment((index, relative)) => self
                .data
                .get(index as usize)
                .and_then(|&(at, len)| (relative < len).then(|| at.checked_add(relative)).flatten())
                .map_or(Place::Fixed, Place::At),
            Spot::Custom(key, offset) => self
                .customs
                .binary_search_by_key(&key, |&(key, _)| key)
                .ok()
                .and_then(|i| self.customs[i].1.checked_add(offset))
                .map_or(Place::Fixed, Place::At),
            Spot::Address(address) => {
                let index = self.segments.partition_point(|&(start, _, _)| start <= address);
                match index.checked_sub(1).map(|index| self.segments[index]) {
                    Some((start, offset, len)) if address - start < len => Place::At(offset + (address - start)),
                    _ => Place::Fixed,
                }
            }
        }
    }
}

struct Offset {
    value: u64,
    relative: bool,
}

impl Offset {
    fn absolute(value: u64) -> Self {
        Self { value, relative: false }
    }
}

struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Cursor<'_> {
    fn byte(&mut self) -> Option<u8> {
        let byte = *self.bytes.get(self.at)?;
        self.at += 1;
        Some(byte)
    }
    fn skip(&mut self, count: usize) -> Option<()> {
        self.at = self.at.checked_add(count).filter(|&at| at <= self.bytes.len())?;
        Some(())
    }
    fn uleb(&mut self) -> Option<u64> {
        bald_binary_read::leb128::read_uleb128(self.bytes, &mut self.at).ok()
    }
    fn sleb(&mut self) -> Option<i64> {
        bald_binary_read::leb128::read_sleb128(self.bytes, &mut self.at).ok()
    }
    /// An `i32.const`/`i64.const` offset expression's value, or a lone
    /// `global.get` as a relative 0; `None` for any other expression.
    fn constant(&mut self) -> Option<Option<Offset>> {
        let opcode = self.byte()?;
        let offset = match opcode {
            0x41 => Offset::absolute(self.sleb()? as u32 as u64),
            0x42 => Offset::absolute(self.sleb()? as u64),
            0x23 => {
                self.uleb()?;
                Offset { value: 0, relative: true }
            }
            _ => {
                // Skip to the expression's end.
                while self.byte()? != 0x0b {}
                return Some(None);
            }
        };
        if self.byte()? == 0x0b {
            return Some(Some(offset));
        }
        while self.byte()? != 0x0b {}
        Some(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_finds_bodies_and_constant_segments() {
        let mut image = b"\0asm\x01\0\0\0".to_vec();
        // Code: two bodies of 2 and 1 bytes.
        image.extend([10, 6, 2, 2, 0, 0x0b, 1, 0x0b]);
        // Data: an active segment at 1024 with 3 bytes, then a passive one.
        image.extend([11, 12, 2, 0, 0x41, 0x80, 0x08, 0x0b, 3, 7, 8, 9, 1, 0]);
        let layout = Layout::read(&image).unwrap();
        assert_eq!(layout.bodies, [(12, 2), (15, 1)]);
        assert_eq!(layout.segments, [(1024, 25, 3)]);
        assert_eq!(layout.place(Spot::Address(1025)), Place::At(26));
        assert_eq!(layout.place(Spot::Address(1027)), Place::Fixed);
        assert_eq!(layout.place(Spot::Body(1)), Place::At(15));
    }
}
