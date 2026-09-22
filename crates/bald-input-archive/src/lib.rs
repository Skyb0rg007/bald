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

use bald_ar::ARCHIVE_MAGIC;
use bald_ar::{align2, decimal_field as dec_field, leading_decimal as leading_dec};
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
    parse_archive_impl::<false>(context, archive_path, data, thin, true)
}

/// Include the member-header offset in each name. LLVM module identifiers and
/// Wasm input-order lookups must distinguish members with identical basenames.
/// Other consumers retain their existing display names and allocation sizes.
pub fn parse_archive_with_unique_names<'link>(
    context: &bald_input_load::InputContext<'link>,
    archive_path: &'link str,
    data: &'link [u8],
    thin: bool,
) -> Result<Vec<Member<'link>>> {
    parse_archive_impl::<true>(context, archive_path, data, thin, true)
        .map(|archive| archive.members)
}

/// Expand a small archive without initializing Rayon's global pool. Callers
/// that have not yet found enough work for a local pool can defer that startup
/// while retaining the same member identity, bounds checks and error order.
pub fn parse_archive_with_unique_names_serial<'link>(
    context: &bald_input_load::InputContext<'link>,
    archive_path: &'link str,
    data: &'link [u8],
    thin: bool,
) -> Result<Vec<Member<'link>>> {
    parse_archive_impl::<true>(context, archive_path, data, thin, false)
        .map(|archive| archive.members)
}

fn parse_archive_impl<'link, const UNIQUE_NAMES: bool>(
    context: &bald_input_load::InputContext<'link>,
    archive_path: &'link str,
    data: &'link [u8],
    thin: bool,
    allow_parallel: bool,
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

    loop {
        let header = match bald_ar::Header::at(data, pos) {
            Ok(header) => header,
            // EOF (including an omitted final alignment byte) ends the archive.
            // Remaining bytes belong to a member header, even if incomplete.
            Err(bald_ar::HeaderError::Truncated) if pos >= data.len() => break,
            Err(bald_ar::HeaderError::Truncated) => {
                bail!("{archive_name}: truncated member header at offset {pos}");
            }
            Err(bald_ar::HeaderError::InvalidTrailer) => {
                bail!("{archive_name}: malformed member header at offset {pos}");
            }
        };
        // Option receiver, so no source error is being preserved here — only a
        // message. `let ... else` keeps it identical and leaves the success
        // path (one per member) free of anyhow's Context conversion.
        let Some(size) = dec_field(header.size_field()) else {
            bail!("{archive_name}: bad member size at offset {pos}");
        };
        let name_field = header.name_field();
        let body_start = header.body_start();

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
            bald_input_load::mmap_input_meta_hinted(context, &member_path, size)
                .with_context(|| format!("{archive_name}: thin archive member"))?
                .0
        } else {
            // Member bytes may be misaligned (ar guarantees only 2-byte
            // alignment); realignment happens in the parallel parse stage.
            member_body(data, body_start, size, &archive_name)?
        };
        Ok(Member {
            name: join_member_name(
                context.storage(),
                archive_name,
                &name,
                UNIQUE_NAMES.then_some(pos),
            ),
            data,
        })
    };

    // Small archives are not worth a fan-out; a thin one is worth it sooner
    // because every member costs an open and an mmap.
    use bald_performance_policy::extraction::ArchiveParseRoute;
    let route = if allow_parallel {
        bald_performance_policy::extraction::PRODUCTION.archive_parse(
            thin,
            spans.len(),
            data.len(),
            rayon::current_num_threads,
        )
    } else {
        ArchiveParseRoute::Serial
    };
    let members: Vec<Member<'link>> = match route {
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
    bald_ar::member_body(data, start, size)
        .ok_or_else(|| anyhow::anyhow!("{archive_name}: member data out of bounds"))
}

fn next_inline_member(
    data: &[u8],
    body_start: usize,
    size: usize,
    archive_name: &str,
) -> Result<usize> {
    member_body(data, body_start, size, &archive_name)?;
    bald_ar::next_member(body_start, size)
        .ok_or_else(|| anyhow::anyhow!("{archive_name}: member offset overflow"))
}

/// Build the `archive(member)` display name directly in one exactly-sized
/// arena allocation. A linker keeps these names until exit, so a general-heap
/// allocation per member only adds allocator bookkeeping for a lifetime that
/// never ends before process exit.
fn join_member_name<'link>(
    storage: &'link bald_input_storage::LinkStorage,
    archive: &str,
    member: &str,
    offset: Option<usize>,
) -> &'link str {
    let a = archive.len();
    let m = member.len();
    let prefix = offset.map_or(0, |n| n.checked_ilog10().unwrap_or(0) as usize + 5);
    let out = storage.with_arena(|arena| arena.slice_zeroed::<u8>(a + m + 2 + prefix));
    out[..a].copy_from_slice(archive.as_bytes());
    out[a] = b'(';
    if let Some(offset) = offset {
        use std::io::Write;
        // Exactly sized ASCII prefix, written directly into retained storage.
        write!(&mut &mut out[a + 1..a + 1 + prefix], "at {offset}:").unwrap();
    }
    out[a + 1 + prefix..a + 1 + prefix + m].copy_from_slice(member.as_bytes());
    out[a + 1 + prefix + m] = b')';
    // SAFETY: both inputs are valid UTF-8 and the only inserted bytes are
    // ASCII punctuation. Arena storage is retained for the life of the link.
    unsafe { std::str::from_utf8_unchecked(out) }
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
        let end = bald_ar::long_name_end(entry, b'\n').unwrap_or(entry.len());
        return Ok(field_str(&entry[..end]));
    }
    // Short name: "name/" padded with spaces.
    let end = field
        .iter()
        .position(|&b| b == b'/')
        .unwrap_or_else(|| field.iter().rposition(|&b| b != b' ').map_or(0, |i| i + 1));
    Ok(field_str(&field[..end]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn member_identity_preserves_name_and_distinguishes_offsets() {
        let storage = bald_input_storage::LinkStorage::default();
        assert_eq!(
            join_member_name(&storage, "lib.a", "same.o", None),
            "lib.a(same.o)"
        );
        for offset in [0, 9, 10, 999, usize::MAX] {
            assert_eq!(
                join_member_name(&storage, "lib.a", "日本.rmeta", Some(offset)),
                format!("lib.a(at {offset}:日本.rmeta)")
            );
        }
    }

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
