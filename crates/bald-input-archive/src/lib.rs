//! Archive (.a) file parsing: GNU format, including long-name tables and
//! thin archives.
//!
//! We deliberately ignore the archive symbol table (the armap). It lacks
//! binding information, and consulting it forces GNU ld's sequential
//! rescan semantics. Instead — like mold — every member is parsed up front
//! (cheap: members are zero-copy slices of the already-mapped archive) and
//! lazy extraction is decided later by a reachability fixpoint over symbol
//! references (see resolve::select_live).

use anyhow::{Context, Result, bail};
use std::borrow::Cow;
use std::path::Path;

pub const ARCHIVE_MAGIC: &[u8] = b"!<arch>\n";
pub const THIN_MAGIC: &[u8] = b"!<thin>\n";
/// A member's display name and raw contents. LinkStorage retains the name so
/// every downstream structure
/// carries a two-word borrow instead of an owned String.
pub struct Member<'link> {
    pub name: &'link str,
    pub data: &'link [u8],
}

pub struct ExpandedArchive<'link> {
    pub members: Vec<Member<'link>>,
    pub member_bytes: u64,
}

pub fn parse_archive<'link>(
    context: &bald_input_load::InputContext<'link>,
    archive_path: &'link str,
    data: &'link [u8],
    thin: bool,
) -> Result<Vec<Member<'link>>> {
    parse_archive_with_stats(context, archive_path, data, thin).map(|archive| archive.members)
}

pub fn parse_archive_with_stats<'link>(
    context: &bald_input_load::InputContext<'link>,
    archive_path: &'link str,
    data: &'link [u8],
    thin: bool,
) -> Result<ExpandedArchive<'link>> {
    // Member headers form a chain — each member's size gives the next
    // member's offset — so finding the members cannot be parallelised. But
    // that is all the chain is needed for. Pass one walks it reading only
    // the size field (~15 instructions per header) and records where each
    // member starts; pass two does the real per-member work — long-name
    // resolution, the display name, and for a thin archive an mmap of the
    // member's own file — across every core.
    //
    // On a link whose inputs are one 1342-member archive this walk is the
    // critical path of the whole expand phase.
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let mut long_names: &'link [u8] = &[];
    let mut inline_member_bytes = 0u64;
    let mut pos = ARCHIVE_MAGIC.len();
    let archive_name = archive_path;

    while let Some(header_end) = pos.checked_add(60).filter(|&end| end <= data.len()) {
        let hdr = &data[pos..header_end];
        if &hdr[58..60] != b"`\n" {
            bail!("{archive_name}: malformed member header at offset {pos}");
        }
        // Option receiver, so no source error is being preserved here — only a
        // message. `let ... else` keeps it identical and leaves the success
        // path (one per member) free of anyhow's Context conversion.
        let Some(size) = dec_field(&hdr[48..58]) else {
            bail!("{archive_name}: bad member size at offset {pos}");
        };
        let name_field = &hdr[..16];
        let body_start = header_end;

        // Special members (symbol tables, long-name table) are always inline,
        // even in thin archives.
        if name_field.starts_with(b"/ ") || name_field.starts_with(b"/SYM64/") {
            pos = next_inline_member(data, body_start, size, archive_name)?; // armap: ignored
            continue;
        }
        // BSD armap (what macOS `ar` writes): the name lives in the member
        // body under a "#1/<len>" header, so recognising it means peeking
        // there. Ignored for the same reason as the GNU one.
        let bsd_name_len = name_field
            .strip_prefix(b"#1/")
            .and_then(dec_field)
            .unwrap_or(0);
        if bsd_name_len != 0 {
            let n = bsd_name_len;
            let head = body_start
                .checked_add(n.min(size))
                .and_then(|end| data.get(body_start..end))
                .unwrap_or(&[]);
            if head.starts_with(b"__.SYMDEF") {
                pos = next_inline_member(data, body_start, size, archive_name)?;
                continue;
            }
        }
        if name_field.starts_with(b"// ") || name_field == b"//              " {
            long_names = member_body(data, body_start, size, &archive_name)?;
            pos = next_inline_member(data, body_start, size, archive_name)?;
            continue;
        }
        spans.push((pos, size));
        if !thin {
            // Inline member bodies are disjoint ranges of this one mapped
            // archive, so their total cannot exceed `data.len()` and therefore
            // cannot overflow u64. Keep overflow machinery out of the serial
            // per-header critical path.
            inline_member_bytes += size.saturating_sub(bsd_name_len) as u64;
        }
        // Thin members carry no inline body, so the next header follows
        // immediately.
        pos = if thin {
            align2(body_start)
                .ok_or_else(|| anyhow::anyhow!("{archive_name}: member offset overflow"))?
        } else {
            next_inline_member(data, body_start, size, archive_name)?
        };
    }

    let one = |&(pos, size): &(usize, usize)| -> Result<Member<'link>> {
        let hdr = &data[pos..pos + 60];
        let body_start = pos
            .checked_add(60)
            .ok_or_else(|| anyhow::anyhow!("{archive_name}: member offset overflow"))?;
        // BSD long names ("#1/<len>", written by macOS `ar`): the name is the
        // first <len> bytes of the BODY, NUL-padded, and those bytes are
        // counted in the member size — so the member's real contents start
        // after them. GNU archives keep names in the header or the "//" table
        // and set no prefix here.
        let bsd_name_len = hdr[..16]
            .strip_prefix(b"#1/")
            .and_then(dec_field)
            .unwrap_or(0);
        let name = if bsd_name_len > 0 {
            let raw = member_body(data, body_start, bsd_name_len.min(size), &archive_name)?;
            let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
            field_str(&raw[..end])
        } else {
            member_name(&hdr[..16], long_names)
                .with_context(|| format!("{archive_name}: bad member name at offset {pos}"))?
        };
        let body_start = body_start
            .checked_add(bsd_name_len)
            .ok_or_else(|| anyhow::anyhow!("{archive_name}: member offset overflow"))?;
        let size = size.saturating_sub(bsd_name_len);
        let data = if thin {
            // Thin archives store no member data; the name is a path
            // relative to the archive's directory. mmap_input_meta so the
            // member lands in the null-link ledger — thin members are real
            // files that can change independently of the archive's header.
            let member_path = Path::new(archive_path)
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(&*name);
            bald_input_load::mmap_input_meta(context, &member_path)
                .with_context(|| format!("{archive_name}: thin archive member"))?
                .0
        } else {
            // Member bytes may be misaligned (ar guarantees only 2-byte
            // alignment); realignment happens in the parallel parse stage.
            member_body(data, body_start, size, &archive_name)?
        };
        Ok(Member {
            name: join_member_name(context.storage(), archive_name, &name),
            data,
        })
    };

    // Small archives are not worth a fan-out; a thin one is worth it sooner
    // because every member costs an open and an mmap.
    use bald_performance_policy::extraction::ArchiveParseRoute;
    let members: Vec<Member<'link>> = match bald_performance_policy::extraction::PRODUCTION
        .archive_parse(thin, spans.len(), data.len(), rayon::current_num_threads)
    {
        ArchiveParseRoute::ParallelCoarse => {
            use rayon::prelude::*;
            bald_input_storage::par_collect_ok(spans.par_iter().with_min_len(8).map(one))?
        }
        ArchiveParseRoute::Parallel => {
            use rayon::prelude::*;
            bald_input_storage::par_collect_ok(spans.par_iter().map(one))?
        }
        ArchiveParseRoute::Serial => spans.iter().map(one).collect::<Result<_>>()?,
    };
    let member_bytes = if thin {
        members.iter().fold(0u64, |bytes, member| {
            bytes.saturating_add(member.data.len() as u64)
        })
    } else {
        inline_member_bytes
    };
    Ok(ExpandedArchive {
        members,
        member_bytes,
    })
}

fn member_body<'link>(
    data: &'link [u8],
    start: usize,
    size: usize,
    archive_name: &dyn std::fmt::Display,
) -> Result<&'link [u8]> {
    let Some(end) = start.checked_add(size).filter(|&e| e <= data.len()) else {
        bail!("{archive_name}: member data out of bounds");
    };
    Ok(&data[start..end])
}

fn next_inline_member(
    data: &[u8],
    body_start: usize,
    size: usize,
    archive_name: &str,
) -> Result<usize> {
    let end = body_start
        .checked_add(size)
        .filter(|&end| end <= data.len())
        .ok_or_else(|| anyhow::anyhow!("{archive_name}: member data out of bounds"))?;
    align2(end).ok_or_else(|| anyhow::anyhow!("{archive_name}: member offset overflow"))
}

/// Build the `archive(member)` display name directly in one exactly-sized
/// arena allocation. A linker keeps these names until exit, so a general-heap
/// allocation per member only adds allocator bookkeeping for a lifetime that
/// never ends before process exit.
fn join_member_name<'link>(
    storage: &'link bald_input_storage::LinkStorage,
    archive: &str,
    member: &str,
) -> &'link str {
    let a = archive.len();
    let m = member.len();
    let out = storage.with_arena(|arena| arena.slice_zeroed::<u8>(a + m + 2));
    out[..a].copy_from_slice(archive.as_bytes());
    out[a] = b'(';
    out[a + 1..a + 1 + m].copy_from_slice(member.as_bytes());
    out[a + 1 + m] = b')';
    // SAFETY: both inputs are valid UTF-8 and the only inserted bytes are
    // ASCII punctuation. Arena storage is retained for the life of the link.
    unsafe { std::str::from_utf8_unchecked(out) }
}

/// Parse an ar header's ASCII decimal field: digits followed by space
/// padding. Byte-wise on purpose — `from_utf8` + `trim_end` + `str::parse`
/// cost ~250 instructions per call, which a 1342-member archive walk pays
/// 2700 times; this is ~15.
/// The number a field starts with, ignoring anything after the digits.
fn leading_dec(bytes: &[u8]) -> Option<usize> {
    let mut v: usize = 0;
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        v = v.checked_mul(10)?.checked_add((bytes[i] - b'0') as usize)?;
        i += 1;
    }
    (i != 0).then_some(v)
}

fn dec_field(bytes: &[u8]) -> Option<usize> {
    let mut v: usize = 0;
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        v = v.checked_mul(10)?.checked_add((bytes[i] - b'0') as usize)?;
        i += 1;
    }
    if i == 0 || bytes[i..].iter().any(|&b| b != b' ') {
        return None;
    }
    Some(v)
}

/// Bytes-to-str for member names: the overwhelmingly common ASCII case
/// borrows without the `from_utf8_lossy` chunk machinery.
fn field_str(bytes: &[u8]) -> Cow<'_, str> {
    if bytes.is_ascii() {
        // ASCII is valid UTF-8.
        Cow::Borrowed(unsafe { std::str::from_utf8_unchecked(bytes) })
    } else {
        String::from_utf8_lossy(bytes)
    }
}

fn member_name<'a>(field: &'a [u8], long_names: &'a [u8]) -> Result<Cow<'a, str>> {
    if let Some(rest) = field.strip_prefix(b"/") {
        // "/<digits>": offset into the long-name table. Entries there are
        // terminated by "/\n".
        //
        // Only the digits are the offset — whatever pads the rest of the
        // 16-byte field is not ours to judge, which is what bfd's `strtol`
        // does too. GNU ar writes a trailing '/' after the spaces for some
        // members of a thin archive built out of other thin archives (88 of
        // the 2847 members of a defconfig kernel's `vmlinux.a`), and
        // demanding spaces there failed the link.
        let Some(offset) = leading_dec(rest) else {
            bail!("bad long-name offset");
        };
        if offset >= long_names.len() {
            bail!("long-name offset out of range");
        }
        let entry = &long_names[offset..];
        // Entries are "<name>/\n". Search for the "/\n" terminator, not the
        // first '/': thin-archive member names are paths containing slashes.
        let end = entry
            .windows(2)
            .position(|w| w == b"/\n")
            .or_else(|| entry.iter().position(|&b| b == b'\n'))
            .unwrap_or(entry.len());
        return Ok(field_str(&entry[..end]));
    }
    // Short name: "name/" padded with spaces.
    let end = field
        .iter()
        .position(|&b| b == b'/')
        .unwrap_or_else(|| field.iter().rposition(|&b| b != b' ').map_or(0, |i| i + 1));
    Ok(field_str(&field[..end]))
}

#[inline]
fn align2(v: usize) -> Option<usize> {
    v.checked_add(1).map(|next| next & !1)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// GNU `ar` writes a long-name reference as `/<offset>` padded with
    /// spaces — and, for some members of a thin archive built out of other
    /// thin archives, with a trailing `/` after the padding. 88 of the 2847
    /// members of a defconfig kernel's `vmlinux.a` look like that, and
    /// demanding spaces there failed the link.
    #[test]
    fn long_name_reference_ignores_what_follows_the_digits() {
        let names = b"init/main.o/\ninit/version.o/\n";
        assert_eq!(
            member_name(b"/0              ", names).unwrap(),
            "init/main.o"
        );
        assert_eq!(
            member_name(b"/13            /", names).unwrap(),
            "init/version.o"
        );
        // A reference past the end of the table is still an error.
        assert!(member_name(b"/9999           ", names).is_err());
    }
}
