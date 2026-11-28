//! What a WebAssembly link records so that a later link can patch its
//! output.
//!
//! After a full link, a snapshot beside the relink cache holds, for every
//! input file and archive member, a hash of everything but its function
//! bodies and data payloads, and for each body and payload where the link
//! put it in the output. A later link whose objects differ only in those
//! bytes, outside the relocated fields, copies the new bytes into place
//! (`crates/bald-wasm/README.md`, "Relinks").

use bald_binary_read::endian::{ByteOrder, Le};
use bald_cache_codec::{Cursor, write_blob, write_u64, write_usize};

pub mod record;

use bald_wasm_incr_state::stamp::OutputStamp;

/// Everything a patch needs to know about the link that wrote the output.
pub struct Snapshot {
    /// The output as this snapshot left it: a patch refuses any other.
    pub output: OutputStamp,
    /// Live code/data fields contain offsets into CODE and must follow resizing.
    pub code_offsets: bool,
    pub customs: Vec<u64>,
    pub offsets: Vec<bald_wasm_incr_state::offsets::Reference>,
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
    pub segments: bald_wasm_incr_state::segments::Plan,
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
    /// `bald_wasm_incr_fingerprint::code_relocations` for placed code,
    /// `bald_wasm_incr_fingerprint::direct_call_relocations` for dead code.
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

// Version 7 records native bodies using their final CODE ordinals. Earlier
// snapshots can point at a linker-made body and must never be patched.
const MAGIC: &[u8; 8] = b"BWAPATCH";
const DEAD: u64 = u64::MAX;
const FIXED: u64 = u64::MAX - 1;

impl Snapshot {
    /// Give the records of renamed inputs (cached path, current path) their
    /// current paths, all at once: renames may swap names.
    pub fn rename(&mut self, renamed: &[(String, String)]) {
        if renamed.is_empty() {
            return;
        }
        let to: std::collections::HashMap<&str, &str> = renamed.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
        for file in &mut self.files {
            if let Some(&path) = to.get(file.path.as_str()) {
                file.path = path.to_owned();
            }
        }
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        for value in self.output.words() {
            write_u64(&mut out, value);
        }
        write_u64(&mut out, u64::from(self.code_offsets));
        write_usize(&mut out, self.offsets.len());
        for reference in &self.offsets {
            for word in reference.words() {
                write_u64(&mut out, word);
            }
        }
        write_usize(&mut out, self.customs.len());
        for key in &self.customs {
            write_u64(&mut out, *key);
        }
        write_usize(&mut out, self.files.len());
        for file in &self.files {
            write_blob(&mut out, file.path.as_bytes());
            write_u64(&mut out, file.kind as u64);
            write_usize(&mut out, file.members.len());
            for member in &file.members {
                write_blob(&mut out, member.name.as_bytes());
                write_u64(&mut out, member.content);
                match &member.kind {
                    MemberKind::Unlinked { definitions } => {
                        write_u64(&mut out, 0);
                        write_u64(&mut out, *definitions);
                    }
                    MemberKind::Linked(object) => {
                        write_u64(&mut out, 1);
                        write_u64(&mut out, object.structure);
                        write_usize(&mut out, object.segments.0.len());
                        for &(element, input, output) in &object.segments.0 {
                            write_u64(&mut out, u64::from(element));
                            write_u64(&mut out, u64::from(input));
                            write_u64(&mut out, u64::from(output));
                        }
                        write_usize(&mut out, object.code.len());
                        for code in &object.code {
                            write_chunk(&mut out, code.chunk);
                            write_u64(&mut out, code.span);
                            write_u64(&mut out, code.relocations);
                            write_usize(&mut out, code.offsets.len());
                            for &offset in &code.offsets {
                                write_u64(&mut out, u64::from(offset));
                            }
                        }
                        write_usize(&mut out, object.data.len());
                        for &chunk in &object.data {
                            write_chunk(&mut out, chunk);
                        }
                    }
                }
            }
        }
        out
    }

    /// `None` for anything but a complete snapshot of this version.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut input = Cursor::new(bytes.strip_prefix(MAGIC.as_slice())?);
        let mut words = [0u64; 5];
        for word in &mut words {
            *word = input.word()?;
        }
        let output = OutputStamp::from_words(words);
        let code_offsets = input.flag()?;
        let offsets = input.list(40, |input| {
            let mut words = [0; 5];
            for word in &mut words {
                *word = input.word()?;
            }
            bald_wasm_incr_state::offsets::Reference::from_words(words)
        })?;
        if !offsets.windows(2).all(|w| w[0].body <= w[1].body) {
            return None;
        }
        let customs = input.list(8, Cursor::word)?;
        if !customs.windows(2).all(|w| w[0] < w[1]) {
            return None;
        }
        let files = input.list(24, |input| {
            let path = input.string()?;
            let kind = match input.word()? {
                0 => FileKind::Object,
                1 => FileKind::Archive,
                2 => FileKind::Opaque,
                _ => return None,
            };
            let members = input.list(32, |input| {
                let name = input.string()?;
                let content = input.word()?;
                let kind = match input.word()? {
                    0 => MemberKind::Unlinked { definitions: input.word()? },
                    1 => {
                        let structure = input.word()?;
                        let bindings = input.list(24, |input| {
                            Some((
                                input.flag()?,
                                u32::try_from(input.word()?).ok()?,
                                u32::try_from(input.word()?).ok()?,
                            ))
                        })?;
                        if !bindings.windows(2).all(|w| (w[0].0, w[0].1) < (w[1].0, w[1].1)) {
                            return None;
                        }
                        let segments = bald_wasm_incr_state::segments::Plan(bindings);
                        let code = read_code(input)?;
                        let data = input.list(16, read_chunk)?;
                        MemberKind::Linked(ObjectRecord { structure, segments, code, data })
                    }
                    _ => return None,
                };
                Some(MemberRecord { name, content, kind })
            })?;
            Some(FileRecord { path, kind, members })
        })?;
        input.is_done().then_some(Self { output, code_offsets, offsets, customs, files })
    }

    /// Replace the snapshot at `path` atomically.
    pub fn save(&self, path: &std::path::Path) -> Option<()> {
        bald_atomic_write::replace(path, &self.encode()).ok()
    }
}

/// Point the snapshot at `path` from the output as it was (`before`) to
/// the output as it is now (`after`), as when a null link moved its
/// timestamp: only the identity field changes, so only it is rewritten.
/// The snapshot is removed when it described some other output.
pub fn follow(path: &std::path::Path, before: OutputStamp, after: OutputStamp, renamed: &[(String, String)]) {
    use std::io::{Read as _, Seek as _, Write as _};
    if !renamed.is_empty() {
        // The records name the inputs too: rewrite them all.
        let followed = (bald_input_cache_io::read_regular(path).ok().and_then(|bytes| Snapshot::decode(&bytes)))
            .filter(|snapshot| snapshot.output == before)
            .and_then(|mut snapshot| {
                snapshot.rename(renamed);
                snapshot.output = after;
                snapshot.save(path)
            });
        if followed.is_none() {
            let _ = std::fs::remove_file(path);
        }
        return;
    }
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
        let mut field = Vec::with_capacity(40);
        for value in after.words() {
            write_u64(&mut field, value);
        }
        file.seek(std::io::SeekFrom::Start(8)).ok()?;
        file.write_all(&field).ok()
    })();
    if followed.is_none() {
        let _ = std::fs::remove_file(path);
    }
}

/// Where the snapshot for the relink cache at `cache` lives.
pub fn path_beside(cache: &std::path::Path) -> std::path::PathBuf {
    bald_input_cache_io::side_file(cache, ".wasm-patch")
}

fn write_chunk(out: &mut Vec<u8>, chunk: ChunkRecord) {
    write_u64(out, chunk.content);
    write_u64(
        out,
        match chunk.place {
            Place::Dead => DEAD,
            Place::Fixed => FIXED,
            Place::At(offset) => offset,
        },
    );
}

// Keep the body loop independent of the snapshot header's live vectors.
#[inline(never)]
fn read_code(input: &mut Cursor<'_>) -> Option<Vec<CodeRecord>> {
    let count = input.count(40)?;
    let mut result = Vec::with_capacity(count);
    for _ in 0..count {
        let head = input.take(40)?;
        let word = |at: usize| Le::get_at::<u64>(head, at);
        let place = match word(8) {
            DEAD => Place::Dead,
            FIXED => Place::Fixed,
            at => Place::At(at),
        };
        let count = usize::try_from(word(32)).ok()?;
        let bytes = input.take(count.checked_mul(8)?)?;
        let offsets = bytes
            .as_chunks::<8>()
            .0
            .iter()
            .map(|bytes| u32::try_from(u64::from_le_bytes(*bytes)).ok())
            .collect::<Option<Vec<_>>>()?;
        result.push(CodeRecord {
            chunk: ChunkRecord { content: word(0), place },
            span: word(16),
            relocations: word(24),
            offsets,
        });
    }
    Some(result)
}
fn read_chunk(input: &mut Cursor<'_>) -> Option<ChunkRecord> {
    let content = input.word()?;
    let place = match input.word()? {
        DEAD => Place::Dead,
        FIXED => Place::Fixed,
        offset => Place::At(offset),
    };
    Some(ChunkRecord { content, place })
}
