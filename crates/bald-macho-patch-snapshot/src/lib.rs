//! What a Mach-O link records so that a later link can patch its output.
//!
//! After a full link, the forked child writes a snapshot beside the relink
//! cache: for every object the link read, a hash of everything but its
//! section contents, and for each section, hashes of its contents and of
//! the bytes the linker rewrites, plus where each of its atoms went in the
//! output. A later link whose inputs differ only in plain section bytes,
//! outside those rewritten windows, can then copy the new bytes into place.

pub mod fingerprint;
pub mod loading;
pub mod providers;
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

const MAGIC: &[u8; 8] = b"BMOPATC2";

impl Snapshot {
    pub fn encode(&self) -> Vec<u8> {
        // Snapshots are saved on every patch. Reserve their final size once
        // rather than repeatedly growing and copying the metadata buffer.
        let size = 32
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
        let mut out = Writer(Vec::with_capacity(size));
        out.bytes(MAGIC);
        out.bytes(&self.uuid);
        out.len(self.files.len());
        for file in &self.files {
            out.str(&file.path);
            out.bytes(
                [u64::from(file.archive), file.members.len() as u64]
                    .map(u64::to_le_bytes)
                    .as_flattened(),
            );
            for member in &file.members {
                out.str(&member.name);
                let mut header = [0u8; 25];
                header[..8].copy_from_slice(&member.content.to_le_bytes());
                header[8..16].copy_from_slice(&member.loading.fingerprint.to_le_bytes());
                header[16] =
                    u8::from(member.loading.objc) | (u8::from(member.loading.autolink) << 1);
                header[17..].copy_from_slice(
                    &u64::from(matches!(member.kind, MemberKind::Linked(_))).to_le_bytes(),
                );
                out.bytes(&header);
                match &member.kind {
                    MemberKind::Unlinked { symbols } => {
                        out.bytes(
                            [*symbols, member.providers.as_slice().len() as u64]
                                .map(u64::to_le_bytes)
                                .as_flattened(),
                        );
                        for &provider in member.providers.as_slice() {
                            out.u64(provider);
                        }
                    }
                    MemberKind::Linked(object) => {
                        out.bytes(
                            [object.structure, object.sections.len() as u64]
                                .map(u64::to_le_bytes)
                                .as_flattened(),
                        );
                        for section in &object.sections {
                            out.bytes(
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
                                out.bytes(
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
        debug_assert_eq!(out.0.len(), size);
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
                let fingerprint = input.u64()?;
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
                let kind = match input.u64()? {
                    0 => {
                        let symbols = input.u64()?;
                        for _ in 0..input.len()? {
                            let key = input.u64()?;
                            if providers.as_slice().last().is_some_and(|&old| old >= key) {
                                return None;
                            }
                            providers.push(key);
                        }
                        MemberKind::Unlinked { symbols }
                    }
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
                    loading,
                    providers,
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

struct Writer(Vec<u8>);

impl Writer {
    fn bytes(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }
    fn u64(&mut self, value: u64) {
        self.bytes(&value.to_le_bytes());
    }
    fn len(&mut self, value: usize) {
        self.u64(value as u64);
    }
    fn str(&mut self, value: &str) {
        self.len(value.len());
        self.bytes(value.as_bytes());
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
        let decoded = Snapshot::decode(&bytes).unwrap();
        assert_eq!(decoded.encode(), bytes);
        for cut in 0..bytes.len() {
            assert!(Snapshot::decode(&bytes[..cut]).is_none());
        }
    }
}
