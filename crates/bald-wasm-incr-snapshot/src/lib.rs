//! What a WebAssembly link records so that a later link can patch its
//! output.
//!
//! After a full link, a snapshot beside the relink cache holds, for every
//! input file and archive member, a hash of everything but its function
//! bodies and data payloads, and for each body and payload where the link
//! put it in the output. A later link whose objects differ only in those
//! bytes, outside the relocated fields, copies the new bytes into place
//! (`crates/bald-wasm/README.md`, "Relinks").

pub mod record;

use bald_input_name::MetadataIdentity;

/// An output as a link left it: its identity, and its ctime, which an
/// in-place edit moves even when it puts the mtime back (zero on Windows).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutputStamp {
    pub identity: MetadataIdentity,
    pub ctime_ns: u64,
}

impl OutputStamp {
    pub fn of(metadata: &std::fs::Metadata, identity: MetadataIdentity) -> Self {
        Self {
            identity,
            ctime_ns: bald_input_name::change_time_ns(metadata),
        }
    }

    fn words(self) -> [u64; 5] {
        let MetadataIdentity {
            size,
            mtime_ns,
            inode,
            device,
        } = self.identity;
        [size, mtime_ns, inode, device, self.ctime_ns]
    }

    fn from_words([size, mtime_ns, inode, device, ctime_ns]: [u64; 5]) -> Self {
        Self {
            identity: MetadataIdentity {
                size,
                mtime_ns,
                inode,
                device,
            },
            ctime_ns,
        }
    }
}

/// Everything a patch needs to know about the link that wrote the output.
pub struct Snapshot {
    /// The output as this snapshot left it: a patch refuses any other.
    pub output: OutputStamp,
    /// Live code/data fields contain offsets into CODE and must follow resizing.
    pub code_offsets: bool,
    pub files: Vec<FileRecord>,
}

/// One input file, by the path the link opened.
pub struct FileRecord {
    pub path: String,
    pub kind: FileKind,
    /// A loose object's one member has an empty name; an opaque input
    /// (shared library, stub list, thin archive) has none.
    pub members: Vec<MemberRecord>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    Object,
    Archive,
    /// An input a patch cannot follow a change to.
    Opaque,
}

pub struct MemberRecord {
    pub name: String,
    /// For an archive member, a hash of all its bytes, which spares a patch
    /// parsing members of a changed archive that did not change themselves.
    /// Zero for a loose object, which the cache only names when it changed.
    pub content: u64,
    pub kind: MemberKind,
}

pub enum MemberKind {
    /// The link used this object.
    Linked(ObjectRecord),
    /// A lazy member the link left out, by the names whose definition
    /// would select it.
    Unlinked { definitions: u64 },
}

pub struct ObjectRecord {
    /// `bald_wasm_incr_fingerprint::structure_for`; zero when the object cannot be patched.
    pub structure: u64,
    pub code: Vec<CodeRecord>,
    pub data: Vec<ChunkRecord>,
}

/// A function body, with what a patch needs to move its relocated fields.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct CodeRecord {
    pub chunk: ChunkRecord,
    /// The body's span in the output: its length, or under `--incremental`
    /// its `bald_wasm_incr_fingerprint::slot`.
    pub span: u64,
    /// `bald_wasm_incr_fingerprint::relocations`.
    pub relocations: u64,
    /// `bald_wasm_incr_fingerprint::offsets`, where the output holds what the link made
    /// of each relocation.
    pub offsets: Vec<u32>,
}

/// A function body or data payload.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ChunkRecord {
    /// A hash of a [`Place::Fixed`] chunk's bytes, which a patch must find
    /// unchanged; zero otherwise. A placed chunk's output bytes outside its
    /// relocated fields are its bytes, so a patch rewrites it unconditionally.
    pub content: u64,
    pub place: Place,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Place {
    /// Not in the output: a change cannot reach it.
    Dead,
    /// In the output, but not as verbatim bytes a patch can replace.
    Fixed,
    /// File offset of its bytes in the output.
    At(u64),
}

const MAGIC: &[u8; 8] = b"BWAPATC4";
const DEAD: u64 = u64::MAX;
const FIXED: u64 = u64::MAX - 1;

impl Snapshot {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Writer(MAGIC.to_vec());
        for value in self.output.words() {
            out.u64(value);
        }
        out.u64(u64::from(self.code_offsets));
        out.len(self.files.len());
        for file in &self.files {
            out.str(&file.path);
            out.u64(file.kind as u64);
            out.len(file.members.len());
            for member in &file.members {
                out.str(&member.name);
                out.u64(member.content);
                match &member.kind {
                    MemberKind::Unlinked { definitions } => {
                        out.u64(0);
                        out.u64(*definitions);
                    }
                    MemberKind::Linked(object) => {
                        out.u64(1);
                        out.u64(object.structure);
                        out.len(object.code.len());
                        for code in &object.code {
                            out.chunk(code.chunk);
                            out.u64(code.span);
                            out.u64(code.relocations);
                            out.len(code.offsets.len());
                            for &offset in &code.offsets {
                                out.u64(u64::from(offset));
                            }
                        }
                        out.len(object.data.len());
                        for &chunk in &object.data {
                            out.chunk(chunk);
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
        let mut words = [0u64; 5];
        for word in &mut words {
            *word = input.u64()?;
        }
        let output = OutputStamp::from_words(words);
        let code_offsets = match input.u64()? {
            0 => false,
            1 => true,
            _ => return None,
        };
        let mut files = Vec::with_capacity(input.len()?);
        for _ in 0..files.capacity() {
            let path = input.str()?;
            let kind = match input.u64()? {
                0 => FileKind::Object,
                1 => FileKind::Archive,
                2 => FileKind::Opaque,
                _ => return None,
            };
            let mut members = Vec::with_capacity(input.len()?);
            for _ in 0..members.capacity() {
                let name = input.str()?;
                let content = input.u64()?;
                let kind = match input.u64()? {
                    0 => MemberKind::Unlinked {
                        definitions: input.u64()?,
                    },
                    1 => {
                        let structure = input.u64()?;
                        let mut code = Vec::with_capacity(input.len()?);
                        for _ in 0..code.capacity() {
                            let chunk = input.chunk()?;
                            let span = input.u64()?;
                            let relocations = input.u64()?;
                            let mut offsets = Vec::with_capacity(input.len()?);
                            for _ in 0..offsets.capacity() {
                                offsets.push(u32::try_from(input.u64()?).ok()?);
                            }
                            code.push(CodeRecord {
                                chunk,
                                span,
                                relocations,
                                offsets,
                            });
                        }
                        let mut data = Vec::with_capacity(input.len()?);
                        for _ in 0..data.capacity() {
                            data.push(input.chunk()?);
                        }
                        MemberKind::Linked(ObjectRecord {
                            structure,
                            code,
                            data,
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
                kind,
                members,
            });
        }
        input.0.is_empty().then_some(Self {
            output,
            code_offsets,
            files,
        })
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

/// Point the snapshot at `path` from the output as it was (`before`) to
/// the output as it is now (`after`), as when a null link moved its
/// timestamp: only the identity field changes, so only it is rewritten.
/// The snapshot is removed when it described some other output.
pub fn follow(path: &std::path::Path, before: OutputStamp, after: OutputStamp) {
    use std::io::{Read as _, Seek as _, Write as _};
    let followed = (|| -> Option<()> {
        let mut file = bald_input_cache_io::open_regular(path, true).ok()?;
        let mut head = [0u8; 48];
        file.read_exact(&mut head).ok()?;
        let mut words = [0u64; 5];
        for (i, word) in words.iter_mut().enumerate() {
            let at = 8 + i * 8;
            *word = u64::from_le_bytes(head[at..at + 8].try_into().unwrap_or_default());
        }
        if head[..8] != MAGIC[..] || OutputStamp::from_words(words) != before {
            return None;
        }
        let mut field = Writer(Vec::with_capacity(40));
        for value in after.words() {
            field.u64(value);
        }
        file.seek(std::io::SeekFrom::Start(8)).ok()?;
        file.write_all(&field.0).ok()
    })();
    if followed.is_none() {
        let _ = std::fs::remove_file(path);
    }
}

/// Where the snapshot for the relink cache at `cache` lives.
pub fn path_beside(cache: &std::path::Path) -> std::path::PathBuf {
    let mut path = cache.as_os_str().to_owned();
    path.push(".wasm-patch");
    path.into()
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
    fn chunk(&mut self, chunk: ChunkRecord) {
        self.u64(chunk.content);
        self.u64(match chunk.place {
            Place::Dead => DEAD,
            Place::Fixed => FIXED,
            Place::At(offset) => offset,
        });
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
    fn chunk(&mut self) -> Option<ChunkRecord> {
        let content = self.u64()?;
        let place = match self.u64()? {
            DEAD => Place::Dead,
            FIXED => Place::Fixed,
            offset => Place::At(offset),
        };
        Some(ChunkRecord { content, place })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshots_round_trip_and_reject_truncation() {
        let chunk = |content, place| ChunkRecord { content, place };
        let snapshot = Snapshot {
            output: OutputStamp::from_words([1, 2, 3, 4, 5]),
            code_offsets: true,
            files: vec![
                FileRecord {
                    path: "lib.a".into(),
                    kind: FileKind::Archive,
                    members: vec![
                        MemberRecord {
                            name: "a.o".into(),
                            content: 8,
                            kind: MemberKind::Linked(ObjectRecord {
                                structure: 1,
                                code: vec![
                                    CodeRecord {
                                        chunk: chunk(2, Place::At(6)),
                                        span: 24,
                                        relocations: 5,
                                        offsets: vec![1, 7],
                                    },
                                    CodeRecord {
                                        chunk: chunk(3, Place::Dead),
                                        span: 0,
                                        relocations: 0,
                                        offsets: Vec::new(),
                                    },
                                ],
                                data: vec![chunk(4, Place::Fixed)],
                            }),
                        },
                        MemberRecord {
                            name: "b.o".into(),
                            content: 10,
                            kind: MemberKind::Unlinked { definitions: 9 },
                        },
                    ],
                },
                FileRecord {
                    path: "libc.so".into(),
                    kind: FileKind::Opaque,
                    members: Vec::new(),
                },
            ],
        };
        let bytes = snapshot.encode();
        let decoded = Snapshot::decode(&bytes).unwrap();
        assert!(decoded.code_offsets);
        assert_eq!(decoded.encode(), bytes);
        let mut invalid = bytes.clone();
        invalid[48] = 2;
        assert!(Snapshot::decode(&invalid).is_none());
        invalid[48] = 0;
        assert!(!Snapshot::decode(&invalid).unwrap().code_offsets);
        for cut in 0..bytes.len() {
            assert!(Snapshot::decode(&bytes[..cut]).is_none());
        }
    }
}
