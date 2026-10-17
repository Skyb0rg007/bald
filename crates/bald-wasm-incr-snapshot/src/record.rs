//! Build a [`Snapshot`] from a finished link.

use crate::Snapshot;
use crate::{
    ChunkRecord, CodeRecord, FileKind, FileRecord, MemberKind, MemberRecord, ObjectRecord, Place,
};
use bald_input_fingerprint::probe_hash;
use bald_wasm_incr_fingerprint::{
    content, definitions, offsets, plain_code, relocations, structure_for,
};
use bald_wasm_object::object::Object;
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
    pub code_offsets: bool,
    pub code: Vec<PlacedCode>,
    pub data: Vec<(u64, Spot)>,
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
}

/// `object`'s placement: `body` gives a live function's position among the
/// code section's bodies, `data` a live payload's spot.
pub fn place(
    object: &Object<'_>,
    incremental: bool,
    body: impl Fn(usize) -> Option<u32>,
    data: impl Fn(usize) -> Spot,
) -> Placed {
    let structure = structure_for(object, incremental);
    // Only a fixed chunk's bytes are compared later, and only a placed
    // body's relocations are moved. Data at an address no segment holds
    // (zero-filled BSS) turns out fixed only once the output is read.
    let mut code_offsets = false;
    let mut hashed = |chunk, spot| {
        if !matches!(spot, Spot::Dead) {
            code_offsets |= object
                .relocs(chunk)
                .iter()
                .any(|r| matches!(r.kind, 8 | 22));
        }
        match spot {
            Spot::Fixed | Spot::Address(_) => (content(object, chunk), spot),
            _ => (0, spot),
        }
    };
    let code = (object.code.iter().enumerate())
        .map(|(index, chunk)| {
            let spot = match body(index) {
                None => Spot::Dead,
                Some(_) if !plain_code(object, index) => Spot::Fixed,
                Some(position) => Spot::Body(position),
            };
            let (content, spot) = hashed(chunk, spot);
            let placed = matches!(spot, Spot::Body(_));
            PlacedCode {
                content,
                spot,
                relocations: if placed {
                    relocations(object, chunk)
                } else {
                    0
                },
                offsets: if placed {
                    offsets(object, chunk)
                } else {
                    Vec::new()
                },
            }
        })
        .collect();
    let data = (object.data.iter().enumerate())
        .map(|(index, chunk)| hashed(chunk, data(index)))
        .collect();
    Placed {
        name: object.name.clone(),
        structure,
        code_offsets,
        code,
        data,
    }
}

/// The snapshot of a link whose output is at `output`.
pub fn record_output(
    output: &std::path::Path,
    files: &[InputFile<'_>],
    placed: Vec<Placed>,
) -> Option<Snapshot> {
    let file = std::fs::File::open(output).ok()?;
    let identity = crate::OutputStamp::of(
        &file.metadata().ok()?,
        bald_input_cache_io::stat_file(&file)?,
    );
    // SAFETY: a read-only view of the output this link just wrote, whose
    // section framing alone is read.
    let image = unsafe { memmap2::Mmap::map(&file) }.ok()?;
    record(&image, identity, files, placed)
}

/// The snapshot of a link whose output is `image`, as it now is on disk
/// (`identity`).
pub fn record(
    image: &[u8],
    identity: crate::OutputStamp,
    files: &[InputFile<'_>],
    placed: Vec<Placed>,
) -> Option<Snapshot> {
    let layout = Layout::read(image)?;
    let code_offsets = placed.iter().any(|placed| placed.code_offsets);
    // Placements match inputs by name. An input given twice, or a name two
    // objects share, cannot say which placement is whose: such inputs are
    // left opaque, so a change to one relinks in full.
    let mut seen = HashMap::new();
    let names =
        (placed.iter().map(|placed| placed.name.as_str())).chain(files.iter().flat_map(|file| {
            match &file.kind {
                InputKind::Archive(members) => members.iter().map(|&(name, _)| name).collect(),
                _ => vec![file.path.as_str()],
            }
        }));
    for name in names {
        *seen.entry(name).or_insert(0usize) += 1;
    }
    let placed_names: HashMap<&str, usize> = placed.iter().fold(HashMap::new(), |mut names, p| {
        *names.entry(p.name.as_str()).or_insert(0) += 1;
        names
    });
    let ambiguous = |name: &str| {
        let given =
            seen.get(name).copied().unwrap_or(0) - placed_names.get(name).copied().unwrap_or(0);
        given > 1 || placed_names.get(name).copied().unwrap_or(0) > 1
    };
    let opaque: Vec<bool> = (files.iter())
        .map(|file| match &file.kind {
            InputKind::Archive(members) => members.iter().any(|&(name, _)| ambiguous(name)),
            InputKind::Object => ambiguous(&file.path),
            InputKind::Opaque => true,
        })
        .collect();
    let mut by_name: HashMap<String, Placed> = (placed.into_iter())
        .map(|placed| (placed.name.clone(), placed))
        .collect();
    // Archive members' hashes are most of the work: one pass over their
    // bytes, spread over threads when there are many.
    let archived: Vec<&[u8]> = (files.iter())
        .flat_map(|file| match &file.kind {
            InputKind::Archive(members) => members.iter().map(|&(_, data)| data).collect(),
            _ => Vec::new(),
        })
        .collect();
    let mut hashes = parallel_hashes(&archived).into_iter();
    let mut member = |name: &str, member: String, data: &[u8], content: u64| -> MemberRecord {
        let kind = match by_name.remove(name) {
            Some(placed) => MemberKind::Linked(layout.object(placed)),
            None => MemberKind::Unlinked {
                definitions: definitions(name, data),
            },
        };
        MemberRecord {
            name: member,
            content,
            kind,
        }
    };
    let files = (files.iter().zip(opaque))
        .map(|(file, opaque)| match &file.kind {
            InputKind::Archive(members) if opaque => {
                // Their hashes were taken in order with everyone else's.
                hashes.by_ref().take(members.len()).for_each(drop);
                FileRecord {
                    path: file.path.clone(),
                    kind: FileKind::Opaque,
                    members: Vec::new(),
                }
            }
            _ if opaque => FileRecord {
                path: file.path.clone(),
                kind: FileKind::Opaque,
                members: Vec::new(),
            },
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
    Some(Snapshot {
        output: identity,
        code_offsets,
        files,
    })
}

/// `probe_hash` of each of `inputs`, on scoped threads once there is
/// enough to share.
fn parallel_hashes(inputs: &[&[u8]]) -> Vec<u64> {
    const PER_THREAD: usize = 4 << 20;
    let bytes: usize = inputs.iter().map(|input| input.len()).sum();
    let threads = std::thread::available_parallelism()
        .map_or(1, usize::from)
        .min(bytes / PER_THREAD)
        .min(inputs.len());
    if threads <= 1 {
        return inputs.iter().map(|input| probe_hash(input)).collect();
    }
    let per = inputs.len().div_ceil(threads);
    std::thread::scope(|scope| {
        let workers: Vec<_> = (inputs.chunks(per))
            .map(|part| {
                scope.spawn(|| {
                    part.iter()
                        .map(|input| probe_hash(input))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        (workers.into_iter())
            .flat_map(|worker| worker.join().unwrap_or_default())
            .collect()
    })
}

/// Where a module's function bodies and active data segments are.
struct Layout {
    /// File offset of each body's bytes, after its size, and its size.
    bodies: Vec<(u64, u64)>,
    /// (memory address, file offset, length) of each active segment with a
    /// constant offset. A PIC module's one segment at `__memory_base` is
    /// at 0: its data's addresses are relative to that base.
    segments: Vec<(u64, u64, u64)>,
}

impl Layout {
    fn read(image: &[u8]) -> Option<Self> {
        let mut input = Cursor {
            bytes: image,
            at: 8,
        };
        if image.get(..8)? != b"\0asm\x01\0\0\0" {
            return None;
        }
        let mut layout = Layout {
            bodies: Vec::new(),
            segments: Vec::new(),
        };
        while input.at < image.len() {
            let id = input.byte()?;
            let size = usize::try_from(input.uleb()?).ok()?;
            let end = input
                .at
                .checked_add(size)
                .filter(|&end| end <= image.len())?;
            let mut section = Cursor {
                bytes: &image[..end],
                at: input.at,
            };
            match id {
                10 => {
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
                        if let Some(address) = address {
                            relative += u32::from(address.relative);
                            layout
                                .segments
                                .push((address.value, section.at as u64, size));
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
        layout.segments.sort_unstable();
        Some(layout)
    }

    fn object(&self, placed: Placed) -> ObjectRecord {
        let unpatchable = || ObjectRecord {
            structure: 0,
            code: Vec::new(),
            data: Vec::new(),
        };
        if placed.structure == 0 {
            return unpatchable();
        }
        let code = (placed.code.into_iter())
            .map(|code| CodeRecord {
                chunk: ChunkRecord {
                    content: code.content,
                    place: self.place(code.spot),
                },
                span: match code.spot {
                    Spot::Body(index) => self.bodies.get(index as usize).map_or(0, |body| body.1),
                    _ => 0,
                },
                relocations: code.relocations,
                offsets: code.offsets,
            })
            .collect();
        let data = (placed.data.iter())
            .map(|&(content, spot)| ChunkRecord {
                content,
                place: self.place(spot),
            })
            .collect();
        ObjectRecord {
            structure: placed.structure,
            code,
            data,
        }
    }

    fn place(&self, spot: Spot) -> Place {
        match spot {
            Spot::Dead => Place::Dead,
            Spot::Fixed => Place::Fixed,
            Spot::Body(index) => self
                .bodies
                .get(index as usize)
                .map_or(Place::Fixed, |&(offset, _)| Place::At(offset)),
            Spot::Address(address) => {
                let index = self
                    .segments
                    .partition_point(|&(start, _, _)| start <= address);
                match index.checked_sub(1).map(|index| self.segments[index]) {
                    Some((start, offset, len)) if address - start < len => {
                        Place::At(offset + (address - start))
                    }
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
        Self {
            value,
            relative: false,
        }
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
        self.at = self
            .at
            .checked_add(count)
            .filter(|&at| at <= self.bytes.len())?;
        Some(())
    }
    fn uleb(&mut self) -> Option<u64> {
        let mut value = 0u64;
        for shift in (0..64).step_by(7) {
            let byte = self.byte()?;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Some(value);
            }
        }
        None
    }
    fn sleb(&mut self) -> Option<i64> {
        let mut value = 0i64;
        let mut shift = 0;
        loop {
            let byte = self.byte()?;
            value |= i64::from(byte & 0x7f) << shift;
            shift += 7;
            if byte & 0x80 == 0 {
                if shift < 64 && byte & 0x40 != 0 {
                    value |= -1 << shift;
                }
                return Some(value);
            }
            if shift >= 64 {
                return None;
            }
        }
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
                Offset {
                    value: 0,
                    relative: true,
                }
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
