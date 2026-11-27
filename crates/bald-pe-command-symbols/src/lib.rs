//! GNU ld's `--wrap` and `--defsym name=value` for PE links, as COFF bytes:
//! `--wrap` renames the undefined references of each object before it is
//! read, and the absolute `--defsym` values become one object's symbols.
use anyhow::{Result, ensure};
use rustc_hash::FxHashMap;

pub mod absolute;
pub mod discard;
pub mod import_wrap;
pub mod lto;
pub mod redirect;
pub mod summary;

const IMAGE_SYM_CLASS_EXTERNAL: u8 = 2;
const IMAGE_SYM_CLASS_WEAK_EXTERNAL: u8 = 105;

/// Command-line name bindings prepared once for the native input rewrite.
pub struct Renames {
    wrapped: FxHashMap<Vec<u8>, Vec<u8>>,
    weak: FxHashMap<Vec<u8>, Vec<u8>>,
    gnu: bool,
}

impl Renames {
    pub fn new(wrap: &[String], i386: bool, lld: bool, aliases: &[(String, String)]) -> Self {
        let aliases: FxHashMap<Vec<u8>, Vec<u8>> = aliases
            .iter()
            .filter(|_| !lld)
            .map(|(name, target)| (name.as_bytes().to_vec(), target.as_bytes().to_vec()))
            .collect();
        let resolved = aliases
            .iter()
            .map(|(name, target)| {
                let mut target = target;
                for _ in 0..aliases.len() {
                    let Some(next) = aliases.get(target) else { break };
                    target = next;
                }
                (name.clone(), target.clone())
            })
            .collect::<FxHashMap<_, _>>();
        let mut wrapped = import_wrap::renames(wrap, i386, lld);
        if !resolved.is_empty() {
            for target in wrapped.values_mut() {
                if let Some(alias) = resolved.get(target) {
                    *target = alias.clone();
                }
            }
        }
        Self { wrapped, weak: resolved, gnu: !lld }
    }

    pub fn rewrite(&self, data: &[u8]) -> Option<Vec<u8>> {
        if self.gnu { rewrite_with_weak::<true>(data, &self.wrapped, &self.weak) } else { rewrite(data, &self.wrapped) }
    }
}

/// Expression targets are required in assignment order, including intermediate
/// names a later assignment aliases. Ordinary /alternatename stays optional.
pub fn append_alias_directives(output: &mut Vec<String>, aliases: &[(String, String)], gnu: bool) {
    for (name, target) in aliases {
        output.push(format!("/alternatename:{name}={target}"));
        if gnu {
            output.push(bald_coff_directive_option::DirectiveOption::Include.spell_str(target));
        }
    }
}

/// The `--wrap` renames: an undefined `sym` becomes `__wrap_sym` and an
/// undefined `__real_sym` becomes `sym`. i386 C names carry their leading
/// underscore, which GNU ld (and lld) keep in front: `_sym` becomes
/// `___wrap_sym`.
pub fn wrap_renames(wrap: &[String], i386: bool) -> FxHashMap<Vec<u8>, Vec<u8>> {
    let prefix = if i386 { "_" } else { "" };
    let mut renames = FxHashMap::default();
    for name in wrap {
        renames
            .entry(format!("{prefix}{name}").into_bytes())
            .or_insert_with(|| format!("{prefix}__wrap_{name}").into_bytes());
        renames
            .entry(format!("{prefix}__real_{name}").into_bytes())
            .or_insert_with(|| format!("{prefix}{name}").into_bytes());
    }
    renames
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

/// `data` (a COFF or bigobj object) with its undefined external references
/// renamed by `renames`; `None` when none is named there, or when the
/// object is malformed, which its parser then reports.
pub fn rewrite(data: &[u8], renames: &FxHashMap<Vec<u8>, Vec<u8>>) -> Option<Vec<u8>> {
    rewrite_with_weak::<false>(data, renames, &FxHashMap::default())
}

fn rewrite_with_weak<const WEAK: bool>(
    data: &[u8],
    renames: &FxHashMap<Vec<u8>, Vec<u8>>,
    weak_aliases: &FxHashMap<Vec<u8>, Vec<u8>>,
) -> Option<Vec<u8>> {
    let bigobj = data.get(..4)? == [0, 0, 0xff, 0xff];
    let (table, count, size) =
        if bigobj { (u32_at(data, 48)?, u32_at(data, 52)?, 20) } else { (u32_at(data, 8)?, u32_at(data, 12)?, 18) };
    let table = table as usize;
    let strings = table.checked_add((count as usize).checked_mul(size)?)?;
    let strings_size = u32_at(data, strings).map_or(0, |size| size as usize);
    // A size below its own 4-byte field is malformed: the parser reports it.
    if (1..4).contains(&strings_size) {
        return None;
    }
    let strings_end = strings.checked_add(strings_size)?;
    let mut renamed = Vec::new();
    let mut index = 0;
    while index < count as usize {
        let record = data.get(table + index * size..table + (index + 1) * size)?;
        let section =
            if bigobj { u32_at(record, 12)? } else { u32::from(u16::from_le_bytes([record[12], record[13]])) };
        let class = record[size - 2];
        let weak = WEAK && class == IMAGE_SYM_CLASS_WEAK_EXTERNAL;
        let undefined = u32_at(record, 8)? == 0 && section == 0 && (class == IMAGE_SYM_CLASS_EXTERNAL || weak);
        if undefined {
            let name = if record[..4] == [0; 4] {
                let start = strings.checked_add(u32_at(record, 4)? as usize)?;
                let rest = data.get(start..strings_end)?;
                &rest[..rest.iter().position(|&byte| byte == 0)?]
            } else {
                let end = record[..8].iter().position(|&byte| byte == 0).unwrap_or(8);
                &record[..end]
            };
            // BFD wraps weak externals too. A GNU --defsym definition also
            // takes precedence over their COFF fallback, unlike /alternatename.
            let wrapped = renames.get(name);
            if let Some(new) = wrapped.or_else(|| WEAK.then(|| weak_aliases.get(name)).flatten()) {
                renamed.push((table + index * size, new, weak && wrapped.is_none()));
            }
        }
        let next = index + 1 + usize::from(record[size - 1]);
        if next > count as usize {
            return None;
        }
        index = next;
    }
    if renamed.is_empty() {
        return None;
    }
    let trailing = strings_end < data.len();
    let mut out = data.get(..strings_end)?.to_vec();
    if strings_end == strings {
        // No string table: start one.
        out.extend_from_slice(&4u32.to_le_bytes());
    }
    for (record, name, promote) in renamed {
        out[record..record + 8].fill(0);
        if name.len() <= 8 {
            out[record..record + name.len()].copy_from_slice(name);
        } else {
            let offset = out.len() - strings;
            out[record + 4..record + 8].copy_from_slice(&u32::try_from(offset).ok()?.to_le_bytes());
            out.extend_from_slice(name);
            out.push(0);
        }
        if promote {
            // --defsym's target is required even if the source was optional.
            out[record + size - 2] = IMAGE_SYM_CLASS_EXTERNAL;
        }
    }
    let total = u32::try_from(out.len() - strings).ok()?;
    out[strings..strings + 4].copy_from_slice(&total.to_le_bytes());
    if trailing {
        // COFF permits raw data after the tables. Append replacement tables
        // instead of shifting those bytes out from under their header pointers.
        let replacement = out.get(table..)?.to_vec();
        out = data.to_vec();
        let offset = u32::try_from(out.len()).ok()?;
        let header = if bigobj { 48 } else { 8 };
        out[header..header + 4].copy_from_slice(&offset.to_le_bytes());
        out.extend_from_slice(&replacement);
    }
    Some(out)
}

/// A COFF object for `machine` defining each `--defsym name=value` as an
/// absolute external symbol. Wide AMD64 values use a low-word placeholder;
/// the writer retains their full values separately from the COFF records.
pub fn absolute_object(machine: u16, symbols: &[(String, u64)]) -> Result<Vec<u8>> {
    let mut out = vec![0; 20];
    out[0..2].copy_from_slice(&machine.to_le_bytes());
    out[8..12].copy_from_slice(&20u32.to_le_bytes());
    out[12..16].copy_from_slice(&u32::try_from(symbols.len())?.to_le_bytes());
    let mut strings = 4u32.to_le_bytes().to_vec();
    for (name, value) in symbols {
        ensure!(
            (machine == bald_coff_types::IMAGE_FILE_MACHINE_AMD64 || *value <= u64::from(u32::MAX))
                && !name.is_empty()
                && !name.contains('\0'),
            "--defsym {name}: a PE absolute symbol is a nonempty name with a 32-bit value"
        );
        let mut record = [0u8; 18];
        if name.len() <= 8 {
            record[..name.len()].copy_from_slice(name.as_bytes());
        } else {
            record[4..8].copy_from_slice(&u32::try_from(strings.len())?.to_le_bytes());
            strings.extend_from_slice(name.as_bytes());
            strings.push(0);
        }
        record[8..12].copy_from_slice(&(*value as u32).to_le_bytes());
        record[12..14].copy_from_slice(&(-1i16).to_le_bytes());
        record[16] = IMAGE_SYM_CLASS_EXTERNAL;
        out.extend_from_slice(&record);
    }
    let size = u32::try_from(strings.len())?;
    strings[..4].copy_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&strings);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_renames_only_undefined_references() {
        let renames = wrap_renames(&["malloc".into()], false);
        // `malloc` and `__real_malloc` referenced, `__wrap_malloc` defined.
        let object = absolute_object(0x8664, &[("__wrap_malloc".into(), 1)]).unwrap();
        let mut bytes = object.clone();
        let parsed = bald_coff::CoffObject::parse("x", &bytes).unwrap();
        assert_eq!(parsed.symbols.len(), 1);
        assert!(rewrite(&bytes, &renames).is_none());
        // Append two undefined symbols by hand.
        let strings = bytes.split_off(20 + 18);
        bytes[12..16].copy_from_slice(&3u32.to_le_bytes());
        let mut strings = strings;
        for name in ["malloc", "__real_malloc"] {
            let mut record = [0u8; 18];
            if name.len() <= 8 {
                record[..name.len()].copy_from_slice(name.as_bytes());
            } else {
                record[4..8].copy_from_slice(&(strings.len() as u32).to_le_bytes());
                strings.extend_from_slice(name.as_bytes());
                strings.push(0);
            }
            record[16] = IMAGE_SYM_CLASS_EXTERNAL;
            bytes.extend_from_slice(&record);
        }
        let size = strings.len() as u32;
        strings[..4].copy_from_slice(&size.to_le_bytes());
        bytes.extend_from_slice(&strings);
        let rewritten = rewrite(&bytes, &renames).unwrap();
        let parsed = bald_coff::CoffObject::parse("x", &rewritten).unwrap();
        let names: Vec<_> = parsed.symbols.iter().map(|symbol| parsed.symbol_name(symbol).to_vec()).collect();
        assert_eq!(names, [b"__wrap_malloc".to_vec(), b"__wrap_malloc".to_vec(), b"malloc".to_vec()]);
        assert_eq!(parsed.symbols[0].section_number, -1);
        assert_eq!(parsed.symbols[1].section_number, 0);
        let i386 = wrap_renames(&["f".into()], true);
        assert_eq!(i386[b"_f".as_slice()], b"___wrap_f");
        assert_eq!(i386[b"___real_f".as_slice()], b"_f");
    }

    #[test]
    fn short_string_table_sizes_are_left_to_the_parser() {
        let renames = wrap_renames(&["f".into()], false);
        let mut bytes = vec![0u8; 20];
        bytes[8..12].copy_from_slice(&20u32.to_le_bytes());
        bytes[12..16].copy_from_slice(&1u32.to_le_bytes());
        let mut record = [0u8; 18];
        record[0] = b'f';
        record[16] = IMAGE_SYM_CLASS_EXTERNAL;
        bytes.extend_from_slice(&record);
        bytes.extend_from_slice(&2u32.to_le_bytes());
        assert!(rewrite(&bytes, &renames).is_none());
    }

    #[test]
    fn wide_values_have_only_an_internal_low_word_record() {
        let bytes = absolute_object(0x8664, &[("big".into(), (1 << 32) + 7)]).unwrap();
        assert_eq!(
            bald_coff::CoffObject::parse(bald_coff_types::SyntheticObject::Defsym.name(), &bytes).unwrap().symbols[0]
                .value,
            7
        );
        assert!(absolute_object(0x14c, &[("big".into(), 1 << 32)]).is_err());
    }
}
