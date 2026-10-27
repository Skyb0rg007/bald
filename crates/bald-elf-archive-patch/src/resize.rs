//! Bounded refusal-only scan for ordinary archive size changes.
use super::Member;
use bald_input_cache_format::Loaded;

/// A small ordinary manifest can prove an inevitable full link before output
/// restoration or validation. Accepted links retain their normal final sweep.
pub fn rejects_before_output<'a>(
    loaded: &Loaded<'_>,
    renamed: bool,
    mut paths: impl ExactSizeIterator<Item = (&'a str, &'a str, u64)>,
) -> bool {
    if loaded.incremental || renamed || paths.len() > 4 {
        return false;
    }
    paths.any(|(path, disk, size)| {
        std::fs::metadata(disk).is_ok_and(|metadata| {
            metadata.is_file()
                && metadata.len() != size
                && rejects_small_resize(loaded, path, disk, metadata.len())
        })
    })
}

/// A bounded refusal lets the stat sweep stop before scanning the remaining
/// inputs. Torn reads can only force a correct full link.
pub fn rejects_small_resize(loaded: &Loaded<'_>, path: &str, disk: &str, size: u64) -> bool {
    if loaded.incremental || size > 64 << 20 {
        return false;
    }
    if size > 64 << 10 {
        return bald_input_patch_bytes::InputBytes::map(disk, None, 64 << 20).is_some_and(
            |(bytes, _)| {
                bytes.len() as u64 == size && rejects_ordinary_resize(loaded, path, &bytes)
            },
        );
    }
    use std::io::Read;
    let mut bytes = Vec::new();
    std::fs::File::open(disk)
        .and_then(|f| f.take((64 << 10) + 1).read_to_end(&mut bytes))
        .is_ok()
        && bytes.len() as u64 == size
        && bald_input_cache_patch::rejects_ordinary_geometry(loaded, path, &bytes)
}

/// Refuse only placed section growth that the existing ordinary ELF proof
/// cannot accept. Unknown members/geometry, conversions and thin archives
/// continue through the normal proof; no acceptance decision is made here.
pub fn rejects_ordinary_resize(loaded: &Loaded<'_>, path: &str, data: &[u8]) -> bool {
    if !data.starts_with(bald_ar::ARCHIVE_MAGIC) {
        return bald_input_cache_patch::rejects_ordinary_resize(loaded, path, data);
    }
    if loaded.incremental
        || data.len() <= bald_input_patch_bytes::MAP_ABOVE_BYTES
        || !loaded.index.get(path.as_bytes()).is_some_and(|entry| {
            entry.patch.len() <= 4096
                && entry.patch.starts_with(b"BELFAR\0\x02")
                && entry.patch_intact()
        })
    {
        return false;
    }
    members_bounded(data, 8).is_some_and(|members| {
        members.iter().any(|member| {
            bald_input_cache_patch::rejects_ordinary_resize(
                loaded,
                &format!("{path}({})", member.name),
                member.data,
            )
        })
    })
}

fn members_bounded(data: &[u8], limit: usize) -> Option<Vec<Member<'_>>> {
    data.strip_prefix(bald_ar::ARCHIVE_MAGIC)?;
    let mut result = Vec::new();
    let mut long = &[][..];
    let mut at = 8;
    let mut headers = 0;
    while at < data.len() {
        headers += 1;
        if headers > 16 {
            return None;
        }
        let member = bald_ar::Header::at(data, at)
            .ok()?
            .regular_member(data, &mut long)?;
        if let Some(name) = member.name {
            if result.len() >= limit || name.len() > 4096 {
                return None;
            }
            let name = std::str::from_utf8(name).ok()?;
            if !name.starts_with("__.SYMDEF") {
                result.push(Member {
                    name,
                    offset: member.offset,
                    data: member.data,
                });
            }
        }
        at = member.next;
    }
    Some(result)
}

#[cfg(test)]
mod tests {
    use super::members_bounded;
    use crate::members;
    #[test]
    fn bounded_member_walk_declines_before_unbounded_proof_work() {
        let mut bytes = b"!<arch>\n".to_vec();
        for i in 0..9 {
            let header = format!(
                "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
                format!("member{i}/"),
                0,
                0,
                0,
                "100644",
                1
            );
            assert_eq!(header.len(), 60);
            bytes.extend_from_slice(header.as_bytes());
            bytes.extend_from_slice(b"x\n");
            if i < 8 {
                assert_eq!(members_bounded(&bytes, 8).unwrap().len(), i + 1);
            }
        }
        assert!(members_bounded(&bytes, 8).is_none());
        assert_eq!(members(&bytes).unwrap().len(), 9);
        assert!(members_bounded(b"not an archive", 8).is_none());
    }
}
