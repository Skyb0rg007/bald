//! What a Mach-O link records so that a later link can patch its output.
//!
//! After a full link, the forked child writes a snapshot beside the relink
//! cache: for every object the link read, a hash of everything but its
//! section contents, and for each section, hashes of its contents and of
//! the bytes the linker rewrites, plus where each of its atoms went in the
//! output. A later link whose inputs differ only in plain section bytes,
//! outside those rewritten windows, can then copy the new bytes into place.

use bald_cache_codec::{Cursor, write_blob, write_u64, write_usize};

pub mod debug_names;
pub mod fingerprint;
pub mod loading;
pub mod names;
pub mod providers;
pub mod record;

/// Everything a patch needs to know about the link that wrote the output.
#[derive(Default)]
pub struct Snapshot {
    /// The output's `LC_UUID`, which identifies the image this describes.
    pub uuid: [u8; 16],
    /// The full cache recording: identical image bytes can have different
    /// input coordinates or patch policies. Null links and patches retain it.
    pub generation: [u8; 16],
    /// Page hashes for unsigned output; signed images carry these in their signature.
    pub unsigned_hashes: Vec<[u8; 32]>,
    /// Snapshot files by direct-input position. Names can change on null links
    /// without changing which input contribution each position represents.
    pub direct_files: Vec<Option<usize>>,
    pub files: Vec<FileRecord>,
    pub debug_map: DebugMap,
}

/// Where the debug map names objects in the image whose UUID is `image`.
/// Only a patch that keeps every string where it was carries the list to
/// its image; any other leaves it stale.
#[derive(Default)]
pub struct DebugMap {
    pub image: [u8; 16],
    pub names: Vec<DebugName>,
}

/// An `N_OSO` or `N_SO` string: its file offset, shifted left once with the
/// low bit set for `N_OSO`, and the `probe_hash` of the whole name and of
/// its path (before an archive member's '('), so that a rename reads only
/// the strings it may change.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DebugName {
    pub at: u64,
    pub whole: u64,
    pub path: u64,
}

/// One input file, by the path the link opened.
pub struct FileRecord {
    pub path: String,
    pub archive: bool,
    /// A loose object's one member has an empty name.
    pub members: Vec<MemberRecord>,
}

pub struct MemberRecord {
    /// The member's name inside the archive.
    pub name: String,
    /// A hash of all its bytes, which spares a patch parsing members of a
    /// changed archive that did not change themselves. Zero is unknown:
    /// inspection identifies changed loose files, or the ordinary patcher
    /// compares member bytes against the output instead.
    pub content: u64,
    pub loading: loading::Loading,
    /// Sorted definition hashes for an unselected member. They are only a
    /// filter: a hit is checked against current archive symbols before use.
    pub providers: providers::Providers,
    pub kind: MemberKind,
}

pub enum MemberKind {
    /// The link used this object.
    Linked(ObjectRecord),
    /// An archive member the link left out, by the external names that
    /// decide whether it would be selected.
    Unlinked { symbols: u64 },
}

pub struct ObjectRecord {
    /// [`fingerprint::structure`]; None when the object cannot be patched,
    /// which the snapshot records as 0.
    pub structure: Option<std::num::NonZeroU64>,
    pub sections: Vec<SectionRecord>,
}

pub struct SectionRecord {
    /// Zero is unknown: placed plain bytes are compared with the output.
    pub content: u64,
    pub windows: u64,
    /// Whether new contents may be copied over this section's atoms.
    pub patchable: bool,
    /// Where each live atom's bytes are in the output.
    pub atoms: Vec<AtomRecord>,
}

#[derive(Clone, Copy)]
pub struct AtomRecord {
    /// Offset of the atom within its section.
    pub start: u64,
    pub size: u64,
    /// File offset of the atom in the output.
    pub output: u64,
}

// Version 6 records where the debug map names objects.
const MAGIC: &[u8; 8] = b"BMOPATCH";

impl Snapshot {
    pub fn encode(&self) -> Vec<u8> {
        // Snapshots are saved on every patch. Reserve their final size once
        // rather than repeatedly growing and copying the metadata buffer.
        let size = 88
            + self.debug_map.names.len() * 24
            + self.unsigned_hashes.len() * 32
            + self.direct_files.len() * 8
            + self
                .files
                .iter()
                .map(|file| {
                    24 + file.path.len()
                        + file
                            .members
                            .iter()
                            .map(|member| {
                                33 + member.name.len()
                                    + match &member.kind {
                                        MemberKind::Unlinked { .. } => 16 + member.providers.as_slice().len() * 8,
                                        MemberKind::Linked(object) => {
                                            16 + object.sections.iter().map(|s| 32 + s.atoms.len() * 24).sum::<usize>()
                                        }
                                    }
                            })
                            .sum::<usize>()
                })
                .sum::<usize>();
        let mut out = Vec::with_capacity(size);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&self.uuid);
        out.extend_from_slice(&self.generation);
        write_usize(&mut out, self.unsigned_hashes.len());
        out.extend_from_slice(self.unsigned_hashes.as_flattened());
        out.extend_from_slice(&self.debug_map.image);
        write_usize(&mut out, self.debug_map.names.len());
        out.extend(
            self.debug_map.names.iter().flat_map(|name| [name.at, name.whole, name.path]).flat_map(u64::to_le_bytes),
        );
        write_usize(&mut out, self.direct_files.len());
        for file in &self.direct_files {
            write_u64(&mut out, file.map_or(u64::MAX, |index| index as u64));
        }
        write_usize(&mut out, self.files.len());
        for file in &self.files {
            write_blob(&mut out, file.path.as_bytes());
            out.extend_from_slice(
                [u64::from(file.archive), file.members.len() as u64].map(u64::to_le_bytes).as_flattened(),
            );
            for member in &file.members {
                write_blob(&mut out, member.name.as_bytes());
                let mut header = [0u8; 25];
                header[..8].copy_from_slice(&member.content.to_le_bytes());
                header[8..16].copy_from_slice(&member.loading.fingerprint.to_le_bytes());
                header[16] = u8::from(member.loading.objc) | (u8::from(member.loading.autolink) << 1);
                header[17..].copy_from_slice(&u64::from(matches!(member.kind, MemberKind::Linked(_))).to_le_bytes());
                out.extend_from_slice(&header);
                match &member.kind {
                    MemberKind::Unlinked { symbols } => {
                        out.extend_from_slice(
                            [*symbols, member.providers.as_slice().len() as u64].map(u64::to_le_bytes).as_flattened(),
                        );
                        for &provider in member.providers.as_slice() {
                            write_u64(&mut out, provider);
                        }
                    }
                    MemberKind::Linked(object) => {
                        out.extend_from_slice(
                            [object.structure.map_or(0, std::num::NonZeroU64::get), object.sections.len() as u64]
                                .map(u64::to_le_bytes)
                                .as_flattened(),
                        );
                        for section in &object.sections {
                            out.extend_from_slice(
                                [
                                    section.content,
                                    section.windows,
                                    u64::from(section.patchable),
                                    section.atoms.len() as u64,
                                ]
                                .map(u64::to_le_bytes)
                                .as_flattened(),
                            );
                            for atom in &section.atoms {
                                out.extend_from_slice(
                                    [atom.start, atom.size, atom.output].map(u64::to_le_bytes).as_flattened(),
                                );
                            }
                        }
                    }
                }
            }
        }
        debug_assert_eq!(out.len(), size);
        out
    }

    /// `None` for anything but a complete snapshot of this version.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut input = Cursor::new(bytes.strip_prefix(MAGIC.as_slice())?);
        let uuid = input.array()?;
        let generation = input.array()?;
        let unsigned_hashes = (0..input.count(32)?).map(|_| input.array()).collect::<Option<Vec<_>>>()?;
        let debug_map = DebugMap {
            image: input.array()?,
            names: (0..input.count(24)?)
                .map(|_| Some(DebugName { at: input.word()?, whole: input.word()?, path: input.word()? }))
                .collect::<Option<Vec<_>>>()?,
        };
        let direct_files = (0..input.count(8)?)
            .map(|_| match input.word()? {
                u64::MAX => Some(None),
                index => Some(Some(usize::try_from(index).ok()?)),
            })
            .collect::<Option<Vec<_>>>()?;
        let files = input.list(24, |input| {
            let path = input.string()?;
            let archive = input.word()? != 0;
            let members = input.list(49, |input| {
                let name = input.string()?;
                let content = input.word()?;
                let fingerprint = input.word()?;
                let flags = input.take(1)?[0];
                if flags > 3 {
                    return None;
                }
                let loading = loading::Loading { fingerprint, objc: flags & 1 != 0, autolink: flags & 2 != 0 };
                let mut providers = providers::Providers::default();
                let kind = match input.word()? {
                    0 => {
                        let symbols = input.word()?;
                        for _ in 0..input.count(8)? {
                            let key = input.word()?;
                            if providers.as_slice().last().is_some_and(|&old| old >= key) {
                                return None;
                            }
                            providers.push(key);
                        }
                        MemberKind::Unlinked { symbols }
                    }
                    1 => {
                        let structure = std::num::NonZeroU64::new(input.word()?);
                        let sections = input.list(32, |input| {
                            let content = input.word()?;
                            let windows = input.word()?;
                            let patchable = input.word()? != 0;
                            // Atoms are most of a snapshot: decode each section's in one pass.
                            let count = input.count(24)?;
                            let word = |bytes: &[u8]| u64::from_le_bytes(bytes.try_into().unwrap_or_default());
                            let atoms = (input.take(count * 24)?.as_chunks::<24>().0.iter())
                                .map(|atom| AtomRecord {
                                    start: word(&atom[..8]),
                                    size: word(&atom[8..16]),
                                    output: word(&atom[16..]),
                                })
                                .collect();
                            Some(SectionRecord { content, windows, patchable, atoms })
                        })?;
                        MemberKind::Linked(ObjectRecord { structure, sections })
                    }
                    _ => return None,
                };
                Some(MemberRecord { name, content, loading, providers, kind })
            })?;
            Some(FileRecord { path, archive, members })
        })?;
        (input.is_done() && direct_files.iter().flatten().all(|&index| index < files.len())).then_some(Self {
            uuid,
            generation,
            unsigned_hashes,
            direct_files,
            files,
            debug_map,
        })
    }

    /// Replace the snapshot at `path` atomically.
    pub fn save(&self, path: &std::path::Path) -> Option<()> {
        bald_atomic_write::replace(path, &self.encode()).ok()
    }
}

/// Where the snapshot for the relink cache at `cache` lives.
pub fn path_beside(cache: &std::path::Path) -> std::path::PathBuf {
    bald_input_cache_io::side_file(cache, ".macho-patch")
}

/// The `LC_UUID` of a Mach-O image, from its load commands.
pub fn image_uuid(image: &[u8]) -> Option<[u8; 16]> {
    let field = bald_macho_read::uuid_field(image)?;
    image.get(field..field + 16)?.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshots_round_trip_and_reject_truncation() {
        let snapshot = Snapshot {
            uuid: [7; 16],
            generation: [11; 16],
            unsigned_hashes: Vec::new(),
            direct_files: vec![Some(0), None],
            debug_map: DebugMap { image: [7; 16], names: vec![DebugName { at: 0x41, whole: 1, path: 2 }] },
            files: vec![FileRecord {
                path: "lib.rlib".into(),
                archive: true,
                members: vec![
                    MemberRecord {
                        name: "a.o".into(),
                        content: 8,
                        loading: loading::Loading::UNKNOWN,
                        providers: providers::Providers::default(),
                        kind: MemberKind::Linked(ObjectRecord {
                            structure: std::num::NonZeroU64::new(1),
                            sections: vec![SectionRecord {
                                content: 2,
                                windows: 3,
                                patchable: true,
                                atoms: vec![AtomRecord { start: 4, size: 5, output: 6 }],
                            }],
                        }),
                    },
                    MemberRecord {
                        name: "lib.rmeta".into(),
                        content: 10,
                        loading: loading::Loading::UNKNOWN,
                        providers: providers::Providers::Many(vec![1, 2, 5]),
                        kind: MemberKind::Unlinked { symbols: 9 },
                    },
                ],
            }],
        };
        let bytes = snapshot.encode();
        assert_eq!(bytes, include_bytes!("../tests/fixtures/snapshot.bin"));
        let decoded = Snapshot::decode(&bytes).unwrap();
        assert_eq!(decoded.encode(), bytes);
        for cut in 0..bytes.len() {
            assert!(Snapshot::decode(&bytes[..cut]).is_none());
        }
        let mut unsigned = snapshot;
        unsigned.unsigned_hashes = vec![[3; 32], [4; 32]];
        let bytes = unsigned.encode();
        let decoded = Snapshot::decode(&bytes).unwrap();
        assert_eq!(decoded.unsigned_hashes, unsigned.unsigned_hashes);
        assert_eq!(decoded.encode(), bytes);
        for cut in 0..bytes.len() {
            assert!(Snapshot::decode(&bytes[..cut]).is_none());
        }
    }
}
