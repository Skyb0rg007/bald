//! What a Mach-O link records so that a later link can patch its output.
//!
//! After a full link, the forked child writes a snapshot beside the relink
//! cache: for every object the link read, a hash of everything but its
//! section contents, and for each section, hashes of its contents and of
//! the bytes the linker rewrites, plus where each of its atoms went in the
//! output. A later link whose inputs differ only in plain section bytes,
//! outside those rewritten windows, can then copy the new bytes into place.

pub mod fingerprint;
pub mod record;

/// Everything a patch needs to know about the link that wrote the output.
pub struct Snapshot {
    /// The output's `LC_UUID`, which identifies the image this describes.
    pub uuid: [u8; 16],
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
    /// changed archive that did not change themselves.
    pub content: u64,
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

const MAGIC: &[u8; 8] = b"BMOPATC1";

impl Snapshot {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Writer(MAGIC.to_vec());
        out.0.extend_from_slice(&self.uuid);
        out.len(self.files.len());
        for file in &self.files {
            out.str(&file.path);
            out.u64(u64::from(file.archive));
            out.len(file.members.len());
            for member in &file.members {
                out.str(&member.name);
                out.u64(member.content);
                match &member.kind {
                    MemberKind::Unlinked { symbols } => {
                        out.u64(0);
                        out.u64(*symbols);
                    }
                    MemberKind::Linked(object) => {
                        out.u64(1);
                        out.u64(object.structure);
                        out.len(object.sections.len());
                        for section in &object.sections {
                            out.u64(section.content);
                            out.u64(section.windows);
                            out.u64(u64::from(section.patchable));
                            out.len(section.atoms.len());
                            for atom in &section.atoms {
                                out.u64(atom.start);
                                out.u64(atom.size);
                                out.u64(atom.output);
                            }
                        }
                    }
                }
            }
        }
        out.0
    }

    /// `None` for anything but a complete snapshot of this version.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut input = Reader(bytes.strip_prefix(MAGIC.as_slice())?);
        let uuid = input.take(16)?.try_into().ok()?;
        let mut files = Vec::with_capacity(input.len()?);
        for _ in 0..files.capacity() {
            let path = input.str()?;
            let archive = input.u64()? != 0;
            let mut members = Vec::with_capacity(input.len()?);
            for _ in 0..members.capacity() {
                let name = input.str()?;
                let content = input.u64()?;
                let kind = match input.u64()? {
                    0 => MemberKind::Unlinked {
                        symbols: input.u64()?,
                    },
                    1 => {
                        let structure = input.u64()?;
                        let mut sections = Vec::with_capacity(input.len()?);
                        for _ in 0..sections.capacity() {
                            let content = input.u64()?;
                            let windows = input.u64()?;
                            let patchable = input.u64()? != 0;
                            let mut atoms = Vec::with_capacity(input.len()?);
                            for _ in 0..atoms.capacity() {
                                atoms.push(AtomRecord {
                                    start: input.u64()?,
                                    size: input.u64()?,
                                    output: input.u64()?,
                                });
                            }
                            sections.push(SectionRecord {
                                content,
                                windows,
                                patchable,
                                atoms,
                            });
                        }
                        MemberKind::Linked(ObjectRecord {
                            structure,
                            sections,
                        })
                    }
                    _ => return None,
                };
                members.push(MemberRecord {
                    name,
                    content,
                    kind,
                });
            }
            files.push(FileRecord {
                path,
                archive,
                members,
            });
        }
        input.0.is_empty().then_some(Self { uuid, files })
    }

    /// Replace the snapshot at `path` atomically.
    pub fn save(&self, path: &std::path::Path) -> Option<()> {
        use std::io::Write as _;
        let parent = (path.parent())
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(std::path::Path::new("."));
        let mut file = tempfile::NamedTempFile::new_in(parent).ok()?;
        file.write_all(&self.encode()).ok()?;
        file.persist(path).ok()?;
        Some(())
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
    let read = |at: usize| -> Option<u32> {
        Some(u32::from_le_bytes(image.get(at..at + 4)?.try_into().ok()?))
    };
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

struct Writer(Vec<u8>);

impl Writer {
    fn u64(&mut self, value: u64) {
        self.0.extend_from_slice(&value.to_le_bytes());
    }
    fn len(&mut self, value: usize) {
        self.u64(value as u64);
    }
    fn str(&mut self, value: &str) {
        self.len(value.len());
        self.0.extend_from_slice(value.as_bytes());
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(count)?;
        self.0 = rest;
        Some(head)
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
    /// A count, bounded by the bytes left so a corrupt one cannot make a
    /// huge allocation: every counted item takes at least eight bytes.
    fn len(&mut self) -> Option<usize> {
        usize::try_from(self.u64()?)
            .ok()
            .filter(|&count| count <= self.0.len() / 8 + 1)
    }
    fn str(&mut self) -> Option<String> {
        let count = usize::try_from(self.u64()?).ok()?;
        String::from_utf8(self.take(count)?.to_vec()).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshots_round_trip_and_reject_truncation() {
        let snapshot = Snapshot {
            uuid: [7; 16],
            files: vec![FileRecord {
                path: "lib.rlib".into(),
                archive: true,
                members: vec![
                    MemberRecord {
                        name: "a.o".into(),
                        content: 8,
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
                        kind: MemberKind::Unlinked { symbols: 9 },
                    },
                ],
            }],
        };
        let bytes = snapshot.encode();
        let decoded = Snapshot::decode(&bytes).unwrap();
        assert_eq!(decoded.encode(), bytes);
        for cut in 0..bytes.len() {
            assert!(Snapshot::decode(&bytes[..cut]).is_none());
        }
    }
}
