//! lld-link's `/MAP`: link.exe's map format, as lld-link 23's MapFile.cpp
//! writes it. A header (the program, timestamp and preferred load
//! address); each output section's runs of same-named input sections; the
//! publics by value (each object's live globals, absolute and
//! linker-defined symbols and the imports, once each, by address and then
//! in the order the objects name them), with their `section:offset`,
//! address and `library:object`; the entry point; the static symbols; and
//! with `/MAPINFO:EXPORTS` the exports.
use bald_coff::CoffObject;
use bald_coff_archive::ShortImport;
use bald_coff_types::{
    IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_UNINITIALIZED_DATA, IMAGE_SCN_MEM_EXECUTE,
    IMAGE_SCN_MEM_READ, IMAGE_SYM_CLASS_EXTERNAL, IMAGE_SYM_CLASS_STATIC,
    IMAGE_SYM_CLASS_WEAK_EXTERNAL,
};
use bald_pe_image_layout::symbols::{ImportAddresses, Symbols};
use bald_pe_write_plan::{NO_RVA, PeOptions};
use bald_pe_write_prepare::Prepared;
use bstr::{BString, ByteSlice};
use rustc_hash::FxHashSet;
use std::borrow::Cow;
use std::fmt::Write as _;

/// COFF's storage class of a code label, which lld-link's map leaves out.
const IMAGE_SYM_CLASS_LABEL: u8 = 6;

/// One publics or statics line: its address, section index and offset,
/// name, and `library:object` (empty for none).
struct Entry<'a> {
    va: u64,
    section: usize,
    offset: u64,
    name: Cow<'a, [u8]>,
    file: String,
}

/// The `/MAP` text. `names` are [`crate::display_names`].
pub fn write(
    objects: &[CoffObject<'_>],
    imports: &[ShortImport],
    names: &[String],
    prepared: &Prepared<'_>,
    (symbols, import_addresses): (&Symbols<'_>, &ImportAddresses),
    opts: &PeOptions,
) -> Vec<u8> {
    let image_base = opts.image_base;
    let mut number = vec![0; prepared.outsecs.len()];
    for (at, out) in prepared.order.iter().enumerate() {
        number[out.index()] = at + 1;
    }
    let section_of = |out: usize, rva: u64| match number.get(out) {
        Some(&index) if index != 0 => (index, rva.wrapping_sub(prepared.outsecs[out].rva)),
        _ => (0, 0),
    };
    let descr = |object: usize| -> String {
        let name = &objects[object].name;
        let member = names.get(object).filter(|member| *member != name);
        match member {
            Some(member) => {
                let archive = &name[..name.len().saturating_sub(member.len() + 2)];
                format!("{}:{}", stem(file_name(archive)), file_name(member))
            }
            None => file_name(name).to_owned(),
        }
    };
    let mut seen: FxHashSet<Cow<'_, [u8]>> = FxHashSet::default();
    let mut publics = Vec::new();
    let mut statics = Vec::new();
    for (index, object) in objects.iter().enumerate() {
        let mut at = 0;
        while let Some(symbol) = object.symbols.get(at) {
            let local = at;
            at += 1 + usize::from(symbol.aux_count);
            let class = symbol.storage_class;
            let name = object.symbol_name(symbol);
            if matches!(
                class,
                IMAGE_SYM_CLASS_EXTERNAL | IMAGE_SYM_CLASS_WEAK_EXTERNAL
            ) {
                if seen.contains(name) {
                    continue;
                }
                let resolved = global(
                    name,
                    (objects, prepared),
                    symbols,
                    (import_addresses, imports),
                    image_base,
                );
                let entry = resolved.map(|(rva, out, kind)| match kind {
                    Kind::Object(definer) => {
                        let (section, offset) = section_of(out, rva);
                        (rva, section, offset, descr(definer))
                    }
                    Kind::Import(file) => {
                        let (section, offset) = section_of(out, rva);
                        (rva, section, offset, file)
                    }
                    Kind::Absolute => (rva, 0, image_base.wrapping_add(rva), "<absolute>".into()),
                    Kind::Common => (rva, 0, 0, "<common>".into()),
                    Kind::Synthetic => (rva, 0, 0, "<linker-defined>".into()),
                });
                if let Some((rva, section, offset, file)) = entry {
                    seen.insert(name.into());
                    publics.push(Entry {
                        va: image_base.wrapping_add(rva),
                        section,
                        offset,
                        name: name.into(),
                        file,
                    });
                }
            } else if symbol.section_number > 0
                && class != IMAGE_SYM_CLASS_LABEL
                && !(class == IMAGE_SYM_CLASS_STATIC && symbol.aux_count > 0)
            {
                let rva = symbols.local_rvas[index][local];
                let placement = prepared.placements[index].get(symbol.section_number as usize - 1);
                let Some(placement) = placement.filter(|p| !p.dropped && rva != NO_RVA) else {
                    continue;
                };
                let (section, offset) = section_of(placement.out.index(), rva);
                let entry = Entry {
                    va: image_base.wrapping_add(rva),
                    section,
                    offset,
                    name: name.into(),
                    file: descr(index),
                };
                if class == IMAGE_SYM_CLASS_STATIC {
                    statics.push(entry);
                } else {
                    publics.push(entry);
                }
            } else if symbol.section_number == -1
                && class == IMAGE_SYM_CLASS_STATIC
                && !matches!(name, b"@comp.id" | b"@feat.00")
            {
                // A local absolute symbol is lld-link's DefinedAbsolute.
                let va = u64::from(symbol.value);
                publics.push(Entry {
                    va,
                    section: 0,
                    offset: va,
                    name: name.into(),
                    file: "<absolute>".into(),
                });
            }
        }
    }
    // The imports' pointers and thunks, in the order the link met them.
    let mut ordered: Vec<&ShortImport> = imports.iter().collect();
    ordered.sort_by_key(|import| import.member);
    for import in ordered {
        for name in [
            BString::from([b"__imp_".as_slice(), import.name.as_slice()].concat()),
            import.name.clone(),
        ] {
            let Some((rva, out)) = import_address(prepared, import_addresses, name.as_bytes())
            else {
                continue;
            };
            let name: Cow<'_, [u8]> = Vec::<u8>::from(name).into();
            if !seen.insert(name.clone()) {
                continue;
            }
            let (section, offset) = section_of(out, rva);
            publics.push(Entry {
                va: image_base.wrapping_add(rva),
                section,
                offset,
                name,
                file: import_file(import),
            });
        }
    }
    // By address, then in the order met.
    publics.sort_by_key(|entry| entry.va);
    statics.sort_by_key(|entry| entry.va);

    let mut text = String::new();
    let display_name = opts.dll_name.to_string();
    let app = stem(file_name(&display_name));
    let _ = write!(text, " {app}\n\n Timestamp is {:08x} (", opts.timestamp);
    if opts.repro {
        text.push_str("Repro mode");
    } else {
        text.push_str(&format_timestamp(opts.timestamp));
    }
    let _ = write!(
        text,
        ")\n\n Preferred load address is {image_base:016x}\n\n \
         Start         Length     Name                   Class\n"
    );
    section_table(&mut text, objects, prepared, &number);
    text.push_str(
        "\n  Address         Publics by Value              Rva+Base               Lib:Object\n\n",
    );
    for entry in &publics {
        line(&mut text, entry);
    }
    let entry = (!opts.entry.is_empty())
        .then(|| symbols.definitions.get(opts.entry.as_bytes()))
        .flatten()
        .map_or((0, 0), |entry| section_of(entry.out.index(), entry.rva));
    let _ = write!(
        text,
        "\n entry point at         {:04x}:{:08x}\n\n Static symbols\n\n",
        entry.0, entry.1
    );
    for entry in &statics {
        line(&mut text, entry);
    }
    if opts.map_exports {
        text.push_str("\n Exports\n\n  ordinal    name\n\n");
        let i386 = prepared.i386;
        for export in &prepared.export_requests {
            if export.forwarder {
                let _ = writeln!(text, "  {:7}    {}", export.ordinal, export.name);
                continue;
            }
            let _ = writeln!(text, "  {:7}    {}", export.ordinal, export.target);
            // lld-link's ExtName: the name the export was given, decorated
            // as a C name on x86, when it is not the symbol's.
            let external = if i386
                && !bald_pe_write_types::lld_decorated(export.name.as_slice(), opts.stdcall.mingw)
            {
                format!("_{}", export.name)
            } else {
                export.name.to_string()
            };
            if external != export.target {
                let _ = writeln!(text, "               exported name: {external}");
            }
        }
    }
    bald_input_file_name::restore(text.as_bytes()).into_owned()
}

/// What a global name resolved to.
enum Kind {
    /// A definition in this object.
    Object(usize),
    /// An import's pointer or thunk, from this `library:dll`.
    Import(String),
    Absolute,
    Common,
    Synthetic,
}

/// The RVA and output section a global name resolved to, and its kind,
/// or `None` for one the link left undefined or collected.
fn global(
    name: &[u8],
    (objects, prepared): (&[CoffObject<'_>], &Prepared<'_>),
    symbols: &Symbols<'_>,
    (import_addresses, imports): (&ImportAddresses, &[ShortImport]),
    image_base: u64,
) -> Option<(u64, usize, Kind)> {
    // An `/ALTERNATENAME` alias is listed as what it resolved to, under its
    // own name, as lld-link copies the definition into it.
    let mut name = name;
    for _ in 0..prepared.alternate_by_source.len() {
        let known = matches!(name, b"__ImageBase" | b"___ImageBase")
            || symbols.definitions.contains_key(name)
            || symbols.absolutes.contains_key(name)
            || import_address(prepared, import_addresses, name).is_some();
        match prepared.alternate_by_source.get(name) {
            Some(target) if !known => name = target,
            _ => break,
        }
    }
    let Some(definition) = symbols.definitions.get(name) else {
        if let Some((rva, out)) = import_address(prepared, import_addresses, name) {
            let key = name.strip_prefix(b"__imp_").unwrap_or(name);
            let import = imports.iter().find(|import| import.name.as_bytes() == key);
            let file = import.map_or_else(String::new, import_file);
            return Some((rva, out, Kind::Import(file)));
        }
        // The image base has no output section, and no definition.
        if matches!(name, b"__ImageBase" | b"___ImageBase" | b"__image_base__") {
            return Some((0, usize::MAX, Kind::Synthetic));
        }
        let &value = symbols.absolutes.get(name)?;
        return Some((value.wrapping_sub(image_base), usize::MAX, Kind::Absolute));
    };
    let (rva, out) = (definition.rva, definition.out.index());
    if rva == NO_RVA {
        return None;
    }
    if let Some((definer, index)) = definition.source() {
        let source = objects.get(definer)?.symbols.get(index)?;
        let kind = match source.section_number {
            -1 => Kind::Absolute,
            0 if source.value != 0 => Kind::Common,
            _ => Kind::Object(definer),
        };
        return Some((rva, out, kind));
    }
    let kind = if prepared.common_place.contains_key(name) {
        Kind::Common
    } else if symbols.absolutes.contains_key(name) {
        Kind::Absolute
    } else {
        Kind::Synthetic
    };
    Some((rva, out, kind))
}

/// The RVA and output section of an import's pointer (`__imp_x`) or
/// thunk (`x`).
fn import_address(
    prepared: &Prepared<'_>,
    import_addresses: &ImportAddresses,
    name: &[u8],
) -> Option<(u64, usize)> {
    let &rva = name
        .strip_prefix(b"__imp_")
        .and_then(|key| import_addresses.slots.get(key))
        .or_else(|| import_addresses.thunks.get(name))?;
    let out = prepared.order.iter().find(|out| {
        let section = &prepared.outsecs[out.index()];
        (section.rva..section.rva + section.size).contains(&rva)
    })?;
    Some((rva, out.index()))
}

/// An import's `library:dll`, as lld-link names its import file.
fn import_file(import: &ShortImport) -> String {
    format!("{}:{}", stem(file_name(&import.library)), import.dll)
}

/// Each output section's runs of input sections sharing a name.
fn section_table(
    text: &mut String,
    objects: &[CoffObject<'_>],
    prepared: &Prepared<'_>,
    number: &[usize],
) {
    let mut rows: Vec<(usize, u64, u64, &[u8])> = Vec::new();
    for (object, placements) in objects.iter().zip(&prepared.placements) {
        for (section, (placement, header)) in placements.iter().zip(&object.sections).enumerate() {
            let at = number.get(placement.out.index()).copied().unwrap_or(0);
            if placement.dropped || placement.folded || at == 0 {
                continue;
            }
            let chars = header.characteristics;
            let size = if chars & IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0 {
                header.size_of_raw_data.max(header.virtual_size)
            } else {
                header.size_of_raw_data
            };
            rows.push((
                at,
                placement.off,
                size.into(),
                object.section_name_at(section),
            ));
        }
    }
    rows.sort_by_key(|&(at, off, _, _)| (at, off));
    let mut start = 0;
    while start < rows.len() {
        let (at, first, _, name) = rows[start];
        let mut end = start + 1;
        while rows
            .get(end)
            .is_some_and(|row| row.0 == at && row.3 == name)
        {
            end += 1;
        }
        let (_, last, last_size, _) = rows[end - 1];
        let out = &prepared.outsecs[prepared.order[at - 1].index()];
        let code = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE;
        let class = if out.chars & code == code {
            "CODE"
        } else {
            "DATA"
        };
        let _ = writeln!(
            text,
            " {at:04x}:{first:08x} {:08x}H {:<23} {class}",
            last + last_size - first,
            String::from_utf8_lossy(name)
        );
        start = end;
    }
}

fn line(text: &mut String, entry: &Entry<'_>) {
    let _ = write!(
        text,
        " {:04x}:{:08x}       {:<26} {:016x}",
        entry.section,
        entry.offset,
        String::from_utf8_lossy(&entry.name),
        entry.va
    );
    if !entry.file.is_empty() {
        text.push_str("     ");
        text.push_str(&entry.file);
    }
    text.push('\n');
}

fn file_name(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

/// `name` without its extension, as llvm's replace_extension(name, "").
fn stem(name: &str) -> &str {
    match name.rfind('.') {
        Some(dot) if dot > 0 => &name[..dot],
        _ => name,
    }
}

/// link.exe's `%c`-like timestamp, in local time as lld-link prints it.
fn format_timestamp(timestamp: u32) -> String {
    const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let (year, month, day, weekday, hour, minute, second) = local_time(i64::from(timestamp));
    format!(
        "{} {} {day:2} {hour:02}:{minute:02}:{second:02} {year}",
        DAYS[weekday], MONTHS[month]
    )
}

/// (year, month 0-11, day, weekday 0-6 from Sunday, hour, minute, second).
#[cfg(unix)]
fn local_time(seconds: i64) -> (i64, usize, u32, usize, u32, u32, u32) {
    // SAFETY: localtime_r reads `time` and writes only `out`.
    let mut out: libc::tm = unsafe { std::mem::zeroed() };
    let time = seconds as libc::time_t;
    if unsafe { libc::localtime_r(&time, &mut out) }.is_null() {
        return utc(seconds);
    }
    (
        i64::from(out.tm_year) + 1900,
        out.tm_mon as usize % 12,
        out.tm_mday as u32,
        out.tm_wday as usize % 7,
        out.tm_hour as u32,
        out.tm_min as u32,
        out.tm_sec as u32,
    )
}

#[cfg(not(unix))]
fn local_time(seconds: i64) -> (i64, usize, u32, usize, u32, u32, u32) {
    utc(seconds)
}

/// The UTC calendar time of `seconds` since the epoch.
fn utc(seconds: i64) -> (i64, usize, u32, usize, u32, u32, u32) {
    let days = seconds.div_euclid(86_400);
    let rest = seconds.rem_euclid(86_400) as u32;
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as usize;
    let year = yoe + era * 400 + i64::from(month <= 2);
    let weekday = (days + 4).rem_euclid(7) as usize;
    (
        year,
        month - 1,
        day,
        weekday,
        rest / 3600,
        rest / 60 % 60,
        rest % 60,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_calendar_matches_known_dates() {
        assert_eq!(utc(0), (1970, 0, 1, 4, 0, 0, 0));
        // 2026-10-15 22:31:38 UTC, a Thursday.
        assert_eq!(utc(0x6ad1_544a), (2026, 9, 15, 4, 22, 31, 38));
    }
}
