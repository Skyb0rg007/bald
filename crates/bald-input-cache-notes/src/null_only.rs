//! Reserved missing-path records for a cached link that ran an LTO plugin.
//! The marker says a relink may reuse its output only when nothing changed,
//! never patch it. A tool record names a toolchain file or directory the
//! proof checks that is not one of the link's inputs, so a null relink's
//! `--dependency-file` leaves it out as the full link did.
use rustc_hash::FxHashSet;

/// The raw name the recorder is given. `note_miss` stores a name starting
/// with NUL hex-encoded, as [`RECORD`].
pub const RAW: &[u8] = b"\0bald-null-only";
pub(crate) const RECORD: &str = "\x000062616c642d6e756c6c2d6f6e6c79";
/// A tool record's raw name is this prefix, then the path.
pub const TOOL_RAW: &[u8] = b"\0bald-tool\0";
const TOOL_RECORD: &str = "\x000062616c642d746f6f6c00";

pub fn is_marker(path: &str) -> bool {
    path == RECORD
}

/// Whether a missing-path record is one of these rather than a path.
pub fn is_reserved(path: &str) -> bool {
    is_marker(path) || path.starts_with(TOOL_RECORD)
}

/// The path a tool record names.
pub fn tool(record: &str) -> Option<Vec<u8>> {
    let hex = record.strip_prefix(TOOL_RECORD)?.as_bytes();
    let digit = |byte: u8| (byte as char).to_digit(16).map(|d| d as u8);
    hex.as_chunks::<2>().0.iter().map(|pair| Some(digit(pair[0])? << 4 | digit(pair[1])?)).collect()
}

/// Every path the tool records of a notes manifest name.
pub(crate) fn tools(data: &[u8], file_offset: usize) -> FxHashSet<Vec<u8>> {
    let Some(mut decoded) = crate::DecodedCacheNotes::decode(data, file_offset) else {
        return FxHashSet::default();
    };
    for _ in 0..decoded.counts.notes {
        if decoded.cursor.next_note().is_none() {
            return FxHashSet::default();
        }
    }
    (0..decoded.counts.misses).map_while(|_| decoded.cursor.next_path()).filter_map(|path| tool(path.path)).collect()
}

#[cfg(test)]
mod tests {
    /// The stored records are the raw names as `note_miss` encodes them: a
    /// raw name renamed alone (c2f9641c81) left LTO links patchable.
    #[test]
    fn records_spell_the_raw_names() {
        let encoded = |raw: &[u8]| format!("\0{}", raw.iter().map(|byte| format!("{byte:02x}")).collect::<String>());
        assert_eq!(encoded(super::RAW), super::RECORD);
        assert_eq!(encoded(super::TOOL_RAW), super::TOOL_RECORD);
    }
}
