//! GNU ld's i386 stdcall fixup (pe.em's pe_fixup_stdcalls): an undefined
//! cdecl `_name` resolves to a defined stdcall `_name@N` (or fastcall
//! `@name@N`), and an undefined `_name@N` or `@name@N` to a defined `_name`,
//! through ordinary weak aliases.
use anyhow::Result;
use bald_coff as coff;
use bald_coff_archive as coff_archive;
use bald_coff_types::{IMAGE_SYM_CLASS_EXTERNAL, IMAGE_SYM_CLASS_WEAK_EXTERNAL};
use bald_pe_extract_types::ParsedCoff;
use rustc_hash::{FxHashMap, FxHashSet};
use std::sync::Arc;

#[derive(Default)]
pub struct Fixups {
    /// Each fixup made, as (undefined, definition).
    pub made: Vec<(String, String)>,
    /// The cdecl symbols (`_name`) of undecorated exports of DLLs linked
    /// directly. GNU ld imports one when its stdcall or fastcall spelling
    /// is undefined (pe-dll.c's `pe_find_cdecl_alias_match`), so it is a
    /// fixup's definition as if defined already.
    pub dll_cdecl: FxHashSet<Vec<u8>>,
    /// lld-link's MinGW mode, which resolves only a decorated reference to
    /// its undecorated definition, never a cdecl one to a stdcall symbol.
    pub undecorated_only: bool,
    pub x64: bool,
}

/// `name` without its stdcall or fastcall decoration, as a cdecl symbol:
/// `_name@N` and `@name@N` are `_name`.
fn cdecl(name: &[u8], x64: bool) -> Option<Vec<u8>> {
    if x64 && name.starts_with(b"@") {
        return None;
    }
    let body = name.strip_prefix(b"@").unwrap_or(name);
    let at = body.iter().position(|&c| c == b'@')?;
    let mut out = if body.len() < name.len() {
        b"_".to_vec()
    } else {
        Vec::new()
    };
    out.extend_from_slice(&body[..at]);
    (!out.is_empty()).then_some(out)
}

impl Fixups {
    /// Report the discovered aliases using the driver's GNU/LLD vocabulary.
    pub fn append_warnings(&self, enabled: bool, lld_link: bool, warnings: &mut Vec<String>) {
        if enabled && !self.made.is_empty() {
            for (name, target) in &self.made {
                let resolving = if lld_link { "Resolving" } else { "resolving" };
                warnings.push(format!("{resolving} {name} by linking to {target}"));
            }
            if !lld_link {
                warnings.push(
                    "use --enable-stdcall-fixup to disable these warnings, \
                 --disable-stdcall-fixup to disable these fixups"
                        .to_owned(),
                );
            }
        }
    }
    /// The `/alternatename:` directives for undefined symbols a fixup newly
    /// resolves, or `None` when there is none.
    pub fn discover<'a>(
        &mut self,
        objects: &[ParsedCoff<'_>],
        imports: &[coff_archive::ShortImport],
        entry: &str,
        exports: impl Iterator<Item = &'a [u8]> + Clone,
        cache: &bald_pe_extract_types::ExtractionCache<'_>,
    ) -> Result<Option<Vec<String>>> {
        // Plain definitions alone cannot request a fixup. Avoid reading every
        // symbol name in the ordinary x64 path, including import-slot users.
        if self.x64
            && objects.iter().any(|object| {
                object.symbols.iter().any(|symbol| {
                    symbol.section_number > 0 && object.symbol_name(symbol) == entry.as_bytes()
                })
            })
            && exports.clone().next().is_none()
            && !objects.iter().any(|object| {
                object.symbols.iter().any(|symbol| {
                    symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL
                        && symbol.section_number == 0
                        && symbol.value == 0
                        && !object.symbol_name(symbol).starts_with(b"__imp_")
                })
            })
        {
            return Ok(None);
        }
        if self.x64
            && !entry.contains('@')
            && !exports.clone().any(|name| name.contains(&b'@'))
            && !imports.iter().any(|import| import.name.contains(&b'@'))
            && !objects.iter().any(|object| {
                object.symbols.iter().any(|symbol| {
                    symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL
                        && object.symbol_name(symbol).contains(&b'@')
                })
            })
        {
            return Ok(None);
        }
        let externals = |undefined: bool| {
            objects.iter().flat_map(move |o| {
                o.symbols.iter().filter_map(move |s| {
                    (s.storage_class == IMAGE_SYM_CLASS_EXTERNAL
                        && (s.section_number == 0 && s.value == 0) == undefined)
                        .then_some(o.symbol_name(s))
                })
            })
        };
        let import_slots: Vec<Vec<u8>> = if self.undecorated_only {
            imports
                .iter()
                .map(|i| [b"__imp_".as_slice(), i.name.as_slice()].concat())
                .collect()
        } else {
            Vec::new()
        };
        let mut defined: Vec<&[u8]> = externals(false)
            .chain(imports.iter().map(|i| i.name.as_slice()))
            .chain(import_slots.iter().map(Vec::as_slice))
            .collect();
        defined.sort_unstable();
        defined.dedup();
        let mappings = coff::alternate_names(objects.iter().map(Arc::as_ref))?;
        let aliased: FxHashSet<&[u8]> = mappings
            .iter()
            .map(|&(from, _)| from)
            .chain(objects.iter().flat_map(|o| {
                o.symbols.iter().filter_map(|s| {
                    (s.storage_class == IMAGE_SYM_CLASS_WEAK_EXTERNAL).then_some(o.symbol_name(s))
                })
            }))
            .collect();
        // Each decorated definition by its cdecl name, the first in name
        // order where several share one.
        let mut decorated: FxHashMap<Vec<u8>, &[u8]> = FxHashMap::default();
        for &symbol in &defined {
            if let Some(plain) = cdecl(symbol, self.x64) {
                decorated.entry(plain).or_insert(symbol);
            }
        }
        let mut seen: FxHashSet<&[u8]> = FxHashSet::default();
        let mut directives = Vec::new();
        let roots: Vec<&[u8]> = if self.undecorated_only {
            objects
                .iter()
                .flat_map(|object| object.directive_values(b"include"))
                .collect()
        } else {
            Vec::new()
        };
        let exports: Vec<Vec<u8>> = exports
            .map(|name| {
                if !self.x64 && !name.starts_with(b"_") && !name.starts_with(b"@") {
                    [b"_".as_slice(), name].concat()
                } else {
                    name.to_vec()
                }
            })
            .collect();
        for name in externals(true)
            .chain(exports.iter().map(Vec::as_slice))
            .chain(roots)
            .chain(std::iter::once(entry.as_bytes()))
        {
            if !self.undecorated_only && name.starts_with(b"__imp_")
                || defined.binary_search(&name).is_ok()
                || aliased.contains(name)
                || !seen.insert(name)
            {
                continue;
            }
            let plain = if self.undecorated_only {
                let body = name
                    .strip_prefix(b"_")
                    .or_else(|| name.strip_prefix(b"@"))
                    .unwrap_or(name);
                let body = body.split(|&byte| byte == b'@').next().unwrap_or_default();
                Some([b"_".as_slice(), body].concat())
            } else {
                cdecl(name, self.x64)
            };
            let target = match plain {
                Some(plain) if plain == name => None,
                Some(plain) => (defined.binary_search(&plain.as_slice()).is_ok()
                    || self.dll_cdecl.contains(&plain)
                    || self.undecorated_only
                        && cache
                            .names
                            .lookup(&plain)
                            .is_some_and(|id| cache.definers.get(id).is_some_and(Option::is_some)))
                .then_some(plain),
                None if self.undecorated_only => None,
                None => decorated.get(name).map(|symbol| symbol.to_vec()),
            };
            let Some(target) = target else {
                continue;
            };
            let (name, target) = (
                String::from_utf8_lossy(name).into_owned(),
                String::from_utf8_lossy(&target).into_owned(),
            );
            directives.push(format!("/alternatename:{name}={target}"));
            self.made.push((name, target));
        }
        Ok((!directives.is_empty()).then_some(directives))
    }
}

#[cfg(test)]
mod tests {
    use super::cdecl;

    #[test]
    fn cdecl_names_drop_stdcall_and_fastcall_decoration() {
        assert_eq!(cdecl(b"_loc2@4", false).as_deref(), Some(&b"_loc2"[..]));
        assert_eq!(cdecl(b"@fm@8", false).as_deref(), Some(&b"_fm"[..]));
        assert_eq!(cdecl(b"_plain", false), None);
        assert_eq!(cdecl(b"@", false), None);
    }
}
