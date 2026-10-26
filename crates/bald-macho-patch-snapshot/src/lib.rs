//! What a Mach-O link records so that a later link can patch its output.
//!
//! After a full link, the forked child writes a snapshot beside the relink
//! cache: for every object the link read, a hash of everything but its
//! section contents, and for each section, hashes of its contents and of
//! the bytes the linker rewrites, plus where each of its atoms went in the
//! output. A later link whose inputs differ only in plain section bytes,
//! outside those rewritten windows, can then copy the new bytes into place.

use bald_cache_codec::{Cursor, write_blob, write_u64, write_usize};

pub mod fingerprint;
pub mod loading;
pub mod names;
pub mod providers;
pub mod record;

/// Everything a patch needs to know about the link that wrote the output.
pub struct Snapshot {
    /// The output's `LC_UUID`, which identifies the image this describes.
    pub uuid: [u8; 16],
    /// The full cache recording: identical image bytes can have different
    /// input coordinates or patch policies. Null links and patches retain it.
    pub generation: [u8; 16],
    /// Snapshot files by direct-input position. Names can change on null links
    /// without changing which input contribution each position represents.
    pub direct_files: Vec<Option<usize>>,
    pub files: Vec<FileRecord>,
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
    /// [`fingerprint::structure`]; zero when the object cannot be patched.
    pub structure: u64,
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

// Version 4 invalidates plain atom coordinates after general placement.
const MAGIC: &[u8; 8] = b"BMOPATC4";

impl Snapshot {
    pub fn encode(&self) -> Vec<u8> {
        // Snapshots are saved on every patch. Reserve their final size once
        // rather than repeatedly growing and copying the metadata buffer.
        let size = 56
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
                                        MemberKind::Unlinked { .. } => {
                                            16 + member.providers.as_slice().len() * 8
                                        }
                                        MemberKind::Linked(object) => {
                                            16 + object
                                                .sections
                                                .iter()
                                                .map(|s| 32 + s.atoms.len() * 24)
                                                .sum::<usize>()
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
        write_usize(&mut out, self.direct_files.len());
        for file in &self.direct_files {
            write_u64(&mut out, file.map_or(u64::MAX, |index| index as u64));
        }
        write_usize(&mut out, self.files.len());
        for file in &self.files {
            write_blob(&mut out, file.path.as_bytes());
            out.extend_from_slice(
                [u64::from(file.archive), file.members.len() as u64]
                    .map(u64::to_le_bytes)
                    .as_flattened(),
            );
            for member in &file.members {
                write_blob(&mut out, member.name.as_bytes());
                let mut header = [0u8; 25];
                header[..8].copy_from_slice(&member.content.to_le_bytes());
                header[8..16].copy_from_slice(&member.loading.fingerprint.to_le_bytes());
                header[16] =
                    u8::from(member.loading.objc) | (u8::from(member.loading.autolink) << 1);
                header[17..].copy_from_slice(
                    &u64::from(matches!(member.kind, MemberKind::Linked(_))).to_le_bytes(),
                );
                out.extend_from_slice(&header);
                match &member.kind {
                    MemberKind::Unlinked { symbols } => {
                        out.extend_from_slice(
                            [*symbols, member.providers.as_slice().len() as u64]
                                .map(u64::to_le_bytes)
                                .as_flattened(),
                        );
                        for &provider in member.providers.as_slice() {
                            write_u64(&mut out, provider);
                        }
                    }
                    MemberKind::Linked(object) => {
                        out.extend_from_slice(
                            [object.structure, object.sections.len() as u64]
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
                                    [atom.start, atom.size, atom.output]
                                        .map(u64::to_le_bytes)
                                        .as_flattened(),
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
                let loading = loading::Loading {
                    fingerprint,
                    objc: flags & 1 != 0,
                    autolink: flags & 2 != 0,
                };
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
                        let structure = input.word()?;
                        let sections = input.list(32, |input| {
                            let content = input.word()?;
                            let windows = input.word()?;
                            let patchable = input.word()? != 0;
                            let atoms = input.list(24, |input| {
                                Some(AtomRecord {
                                    start: input.word()?,
                                    size: input.word()?,
                                    output: input.word()?,
                                })
                            })?;
                            Some(SectionRecord {
                                content,
                                windows,
                                patchable,
                                atoms,
                            })
                        })?;
                        MemberKind::Linked(ObjectRecord {
                            structure,
                            sections,
                        })
                    }
                    _ => return None,
                };
                Some(MemberRecord {
                    name,
                    content,
                    loading,
                    providers,
                    kind,
                })
            })?;
            Some(FileRecord {
                path,
                archive,
                members,
            })
        })?;
        (input.is_done()
            && direct_files
                .iter()
                .flatten()
                .all(|&index| index < files.len()))
        .then_some(Self {
            uuid,
            generation,
            direct_files,
            files,
        })
    }

    /// Replace the snapshot at `path` atomically.
    pub fn save(&self, path: &std::path::Path) -> Option<()> {
        use std::io::Write as _;
        bald_atomic_write::replace_with(path, |file| file.write_all(&self.encode())).ok()
    }
}

/// Where the snapshot for the relink cache at `cache` lives.
pub fn path_beside(cache: &std::path::Path) -> std::path::PathBuf {
    let mut path = cache.as_os_str().to_owned();
    path.push(".macho-patch");
    path.into()
}

/// The `LC_UUID` of a Mach-O image, from its load commands.
pub fn image_uuid(image: &[u8]) -> Option<[u8; 16]> {
    const LC_UUID: u32 = 0x1b;
    let read = |at: usize| bald_binary_read::read_u32_le(image, at);
    let commands = read(16)? as usize;
    let mut at = 32;
    for _ in 0..commands {
        let (command, size) = (read(at)?, read(at + 4)? as usize);
        if command == LC_UUID {
            return image.get(at + 8..at + 24)?.try_into().ok();
        }
        at = at.checked_add(size).filter(|_| size >= 8)?;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshots_round_trip_and_reject_truncation() {
        let snapshot = Snapshot {
            uuid: [7; 16],
            generation: [11; 16],
            direct_files: vec![Some(0), None],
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
                            structure: 1,
                            sections: vec![SectionRecord {
                                content: 2,
                                windows: 3,
                                patchable: true,
                                atoms: vec![AtomRecord {
                                    start: 4,
                                    size: 5,
                                    output: 6,
                                }],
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
    }
}
