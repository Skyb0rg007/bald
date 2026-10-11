//! The export trie after a patch. The changed objects' exports replace the
//! ones their old selves made, as the full link would collect them: a new
//! name is exported, a name gone is not, and a moved one is exported where
//! its code now is.

use bald_macho_core::OutputMode;
use bald_macho_dyld::Export;
use bald_macho_exports::ExportInputs;
use bald_macho_incr_place::place::Mini;
use bald_macho_incr_state::StateView;
use rustc_hash::{FxHashMap, FxHashSet};

const KIND_THREAD_LOCAL: u64 = 0x01;
const KIND_ABSOLUTE: u64 = 0x02;
const WEAK_DEFINITION: u64 = 0x04;

pub struct Request<'a> {
    /// The image's trie as it is.
    pub trie: &'a [u8],
    pub mini: &'a Mini,
    pub state: &'a StateView<'a>,
    pub exported: Option<&'a [String]>,
    pub unexported: Option<&'a [String]>,
    /// `-alias` pairs, (real name, alias).
    pub aliases: &'a [(String, String)],
    pub base: u64,
    /// The image is marked MH_WEAK_DEFINES.
    pub weak_defines: bool,
}

/// An entry's flags and value.
type Terminal = (u64, u64);

/// The new trie, or `None` when every entry the patch could touch is
/// already as the full link would write it.
pub fn rewrite(request: &Request<'_>) -> Result<Option<Vec<u8>>, String> {
    let mini = request.mini;
    // The patch's symbol-table writer has no alias visibility/chain proof.
    // Rebuild changed targets in full rather than regenerating partial metadata.
    for (real, _) in request.aliases {
        let old_target = mini.old.iter().chain(&mini.removed).any(|&object| {
            request
                .state
                .defines(object)
                .any(|index| request.state.global_at(index).name.as_bytes() == real.as_bytes())
        });
        let new_target = mini.objects.iter().any(|object| {
            object.symbols.iter().any(|symbol| {
                symbol.is_ext()
                    && (symbol.is_defined_sect() || symbol.is_absolute())
                    && object.sym_name(symbol) == real.as_bytes()
            })
        });
        if old_target || new_target {
            return Err(format!("changed alias target {real} requires a full link"));
        }
    }
    let no_weak = FxHashSet::default();
    let collected = bald_macho_exports::collect(&ExportInputs {
        objects: &mini.objects,
        placements: &mini.placements,
        sections: &mini.out_secs,
        globals: &mini.globals,
        hidden_weak: &mini.hidden_weak,
        object_names: &mini.object_names,
        common_symbols: &[],
        names: &mini.names,
        aliases: request.aliases,
        exported: request.exported,
        unexported: request.unexported,
        dylib_weak_exports: &no_weak,
        // Only the changed objects' names are taken: the header symbol an
        // executable exports is not one of them.
        mode: OutputMode::Dylib,
        base: request.base,
    });
    let wanted: FxHashMap<&[u8], Terminal> = (collected.exports.iter())
        .map(|export| (export.name, terminal(export)))
        .collect();
    // The names whose entries may change: those the changed objects' old
    // selves defined, those they define now, and their aliases.
    let state = request.state;
    let mut touched: FxHashSet<&[u8]> = (mini.old.iter().chain(&mini.removed))
        .flat_map(|&object| state.defines(object))
        .map(|index| state.global_at(index).name.as_bytes())
        .collect();
    touched.extend(wanted.keys().copied());
    for (real, alias) in request.aliases {
        if touched.contains(real.as_bytes()) {
            touched.insert(alias.as_bytes());
        }
    }
    let mut same = true;
    for &name in &touched {
        let old = lookup(request.trie, name).ok_or("the export trie cannot be read")?;
        let new = wanted.get(name).copied();
        match (old, new) {
            // A weak copy elsewhere may now be the one to export; this
            // patch does not know where it is.
            (Some((flags, _)), None) if flags & WEAK_DEFINITION != 0 => {
                return Err(format!(
                    "{} loses its weak export",
                    String::from_utf8_lossy(name)
                ));
            }
            (_, Some((flags, _))) if flags & WEAK_DEFINITION != 0 && !request.weak_defines => {
                return Err(format!(
                    "{} becomes the image's first weak export",
                    String::from_utf8_lossy(name)
                ));
            }
            _ => same &= old == new,
        }
    }
    if same {
        return Ok(None);
    }
    let kept = decode(request.trie).ok_or("the export trie cannot be read")?;
    let mut exports: Vec<Export<'_>> = (kept.iter())
        .filter(|(name, _)| !touched.contains(name.as_slice()))
        .map(|(name, (flags, addr))| Export {
            name,
            addr: *addr,
            weak: flags & WEAK_DEFINITION != 0,
            thread_local: flags & 3 == KIND_THREAD_LOCAL,
            absolute: flags & 3 == KIND_ABSOLUTE,
        })
        .collect();
    exports.extend(
        (collected.exports.iter())
            .filter(|export| touched.contains(export.name))
            .map(|export| Export {
                name: export.name,
                ..*export
            }),
    );
    Ok(Some(bald_macho_dyld::encode_exports(exports)))
}

fn terminal(export: &Export<'_>) -> Terminal {
    let kind = if export.thread_local {
        KIND_THREAD_LOCAL
    } else if export.absolute {
        KIND_ABSOLUTE
    } else {
        0
    };
    let weak = if export.weak { WEAK_DEFINITION } else { 0 };
    (kind | weak, export.addr)
}

fn uleb(bytes: &[u8], at: &mut usize) -> Option<u64> {
    let mut value = 0u64;
    let mut shift = 0;
    loop {
        let byte = *bytes.get(*at)?;
        *at += 1;
        if shift >= 64 {
            return None;
        }
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some(value);
        }
        shift += 7;
    }
}

/// A node's entry, if it has one, and where its edges start. Re-exports and
/// resolvers, which bald never writes, read as malformed.
fn node(trie: &[u8], at: usize) -> Option<(Option<Terminal>, usize)> {
    let mut cursor = at;
    let size = usize::try_from(uleb(trie, &mut cursor)?).ok()?;
    let edges = cursor.checked_add(size)?;
    if size == 0 {
        return Some((None, edges));
    }
    let flags = uleb(trie, &mut cursor)?;
    if flags & !(3 | WEAK_DEFINITION) != 0 {
        return None;
    }
    let value = uleb(trie, &mut cursor)?;
    Some((Some((flags, value)), edges))
}

/// Each edge of the node whose edges start at `at`: its label and child.
fn edges(trie: &[u8], at: usize) -> Option<Vec<(&[u8], usize)>> {
    let count = *trie.get(at)?;
    let mut cursor = at + 1;
    let mut out = Vec::with_capacity(count.into());
    for _ in 0..count {
        let rest = trie.get(cursor..)?;
        let end = rest.iter().position(|&byte| byte == 0)?;
        let label = &rest[..end];
        cursor += end + 1;
        let child = usize::try_from(uleb(trie, &mut cursor)?).ok()?;
        out.push((label, child));
    }
    Some(out)
}

/// `name`'s entry in `trie`: `None` if the trie is malformed.
fn lookup(trie: &[u8], name: &[u8]) -> Option<Option<Terminal>> {
    if trie.is_empty() {
        return Some(None);
    }
    let (mut at, mut rest) = (0, name);
    loop {
        let (entry, edges_at) = node(trie, at)?;
        if rest.is_empty() {
            return Some(entry);
        }
        // Labels are never empty, so each step consumes some of the name.
        let next = edges(trie, edges_at)?
            .into_iter()
            .find(|(label, _)| !label.is_empty() && rest.starts_with(label));
        let Some((label, child)) = next else {
            return Some(None);
        };
        rest = &rest[label.len()..];
        at = child;
    }
}

/// Every entry of `trie`; `None` if it is malformed.
fn decode(trie: &[u8]) -> Option<Vec<(Vec<u8>, Terminal)>> {
    let mut out = Vec::new();
    if trie.is_empty() {
        return Some(out);
    }
    let mut stack = vec![(0usize, Vec::new())];
    // A well-formed trie visits each node once: more visits mean a cycle.
    let mut visits = 0usize;
    while let Some((at, prefix)) = stack.pop() {
        visits += 1;
        if visits > trie.len() {
            return None;
        }
        let (entry, edges_at) = node(trie, at)?;
        if let Some(entry) = entry {
            out.push((prefix.clone(), entry));
        }
        for (label, child) in edges(trie, edges_at)? {
            if label.is_empty() {
                return None;
            }
            let mut name = prefix.clone();
            name.extend_from_slice(label);
            stack.push((child, name));
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::{decode, lookup};
    use bald_macho_dyld::Export;

    fn export(name: &[u8], addr: u64, weak: bool) -> Export<'_> {
        Export {
            name,
            addr,
            weak,
            thread_local: false,
            absolute: false,
        }
    }

    #[test]
    fn looks_up_and_decodes_what_the_encoder_writes() {
        let trie = bald_macho_dyld::encode_exports(vec![
            export(b"_main", 0x4000, false),
            export(b"_mainly", 0x4010, true),
            export(b"_other", 0x4020, false),
        ]);
        assert_eq!(lookup(&trie, b"_main"), Some(Some((0, 0x4000))));
        assert_eq!(lookup(&trie, b"_mainly"), Some(Some((4, 0x4010))));
        assert_eq!(lookup(&trie, b"_mai"), Some(None));
        assert_eq!(lookup(&trie, b"_absent"), Some(None));
        let mut all = decode(&trie).unwrap();
        all.sort();
        assert_eq!(
            all,
            [
                (b"_main".to_vec(), (0, 0x4000)),
                (b"_mainly".to_vec(), (4, 0x4010)),
                (b"_other".to_vec(), (0, 0x4020)),
            ]
        );
        // Cut short, it reads as malformed rather than panicking.
        for cut in 1..trie.len().min(12) {
            let _ = lookup(&trie[..cut], b"_other");
            let _ = decode(&trie[..cut]);
        }
    }
}
