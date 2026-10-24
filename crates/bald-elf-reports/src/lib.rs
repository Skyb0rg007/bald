pub mod dependencies;
pub mod symbol_trace;

use anyhow::{Context, Result};
use bald_input_types as input;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::{Deletions, Placement};
use bald_resolve_extract_types::{WhyExtract, WhyReferrer};
use bald_resolve_types::{Definition, Resolution};

#[derive(Clone, Copy)]
pub struct MapLayout<'a, 'link> {
    pub order: &'a [OutputSectionId],
    pub outsecs: &'a [OutputSection],
    pub placements: &'a [&'link mut [Placement]],
    pub deletions: Option<&'a Deletions>,
}

pub fn render_map(
    files: &[input::FileRef],
    resolution: &Resolution,
    layout: MapLayout<'_, '_>,
) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let _ = writeln!(out, "{:<24} {:>18} {:>10}", "SECTION", "VMA", "SIZE");
    for &i in layout.order {
        let osec = &layout.outsecs[i.index()];
        let name = String::from_utf8_lossy(&osec.name);
        let _ = writeln!(out, "{:<24} {:>#18x} {:>#10x}", name, osec.addr, osec.size);
        for (fi, obj) in files.iter().enumerate() {
            for (shndx, p) in layout.placements[fi].iter().enumerate() {
                if p.out_sec
                    .output_section()
                    .is_some_and(|section| section == i)
                {
                    let (size, _) = obj.section_geometry(shndx);
                    let section = input::InputSectionId::new(
                        input::FileId::from_usize_unchecked(fi),
                        input::SectionId::from_usize_unchecked(shndx),
                    );
                    let size = size - layout.deletions.map_or(0, |d| d.total(section));
                    let _ = writeln!(
                        out,
                        "    {:<20} {:>#18x} {:>#10x} {}",
                        String::from_utf8_lossy(obj.section_name(&obj.sections[shndx])),
                        osec.addr + p.offset,
                        size,
                        obj.name,
                    );
                }
            }
        }
    }
    let mut symbols: Vec<(u64, &[u8])> = resolution
        .globals
        .iter()
        .filter(|g| {
            matches!(
                g.def,
                Definition::Section(_) | Definition::Common { .. } | Definition::Absolute { .. }
            )
        })
        .map(|g| (symtab_value(files, layout, g), g.name))
        .collect();
    symbols.sort_unstable();
    let _ = writeln!(out, "\n{:>18}  SYMBOL", "VMA");
    for (value, name) in symbols {
        let _ = writeln!(out, "{value:>#18x}  {}", String::from_utf8_lossy(name));
    }
    out
}

/// The value `.symtab` gives a global, which GNU ld's map lists: an IFUNC's
/// is its resolver, where references (and `Global::value`) use its stub.
fn symtab_value(
    files: &[input::FileRef],
    layout: MapLayout<'_, '_>,
    global: &bald_resolve_types::Global<'_>,
) -> u64 {
    if let Definition::Section(origin) = global.def
        && let Some(sym) = files[origin.file.index()].symbols.get(origin.sym.index())
        && sym.sym_type() == bald_elf_types::STT_GNU_IFUNC
        && let Some(section) = files[origin.file.index()].sym_real_section(origin.sym.index())
        && let Some(p) = layout.placements[origin.file.index()].get(section.index())
        && p.out_sec.output_section().is_some()
    {
        let id = input::InputSectionId::new(origin.file, section);
        let value = layout
            .deletions
            .map_or(sym.st_value, |d| d.remap(id, sym.st_value));
        return layout.outsecs[p.out_sec.output_index()].addr + p.offset + value;
    }
    global.value.resolved_value()
}

pub fn raw_unit_name<'a>(unit: &'a input::RawInput<'_>) -> &'a str {
    match unit {
        input::RawInput::Object(obj) => obj.name,
        input::RawInput::Lto(u) => u.name,
        input::RawInput::Member(u) => u.name,
        input::RawInput::Dso(dso) => &dso.name,
    }
}

pub fn loaded_unit_name<'a>(file: &'a input::LoadedFile<'_>) -> &'a str {
    match file {
        input::LoadedFile::Eager(obj) => obj.name,
        input::LoadedFile::Lazy(member) => member.name,
        input::LoadedFile::Dso(dso) => &dso.name,
    }
}

/// `--why-extract` and `--print-archive-stats`, both answered from the
/// extraction fixpoint's result: which units are live, and for each extracted
/// member, the reference that reached it.
///
/// An archive member's name is `archive(member)` throughout the linker, which
/// is what lets the archive report be a fold over the same list — a
/// `--start-lib` object, lazy in exactly the same way, has no parentheses and
/// belongs to no archive, so it is correctly left out.
#[derive(Clone, Copy)]
pub struct ExtractionReports<'a> {
    pub why_extract: Option<&'a std::path::Path>,
    pub archive_stats: Option<&'a std::path::Path>,
    pub count_symbols: bool,
    /// A link map was asked for: it opens with the archive members and
    /// what pulled each in, as GNU ld's does.
    pub map: bool,
    /// How many times `-t` was given.
    pub trace: u8,
    pub lld: bool,
    /// An entry root not also explicitly forced undefined.
    pub entry: Option<&'a str>,
    /// `--warn-backrefs` is in force.
    pub backrefs: Option<&'a bald_args_diagnostics::Diagnostics>,
}

/// `--warn-backrefs`, worded and filtered as lld does: the
/// `--warn-backrefs-exclude` globs match the extracted member's name.
/// Warn for each member an input's reference extracted from an archive GNU
/// ld would have passed for good (`backward`), unless the member's
/// definition is weak (`weak`): a traditional linker would leave the
/// reference undefined. Nor when an archive member or `--start-lib` object
/// after the referrer defines the symbol too (`later`): lld drops the
/// pending warning on seeing that lazy definition, as a traditional linker
/// would extract it instead.
pub fn warn_backward_references<'a>(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    why: &[WhyExtract],
    backward: &dyn Fn(input::FileId, input::FileId) -> bool,
    weak: &dyn Fn(input::FileId, &[u8]) -> bool,
    later: &dyn Fn(input::FileId, &[u8]) -> bool,
    name_of: &dyn Fn(input::FileId) -> &'a str,
) {
    let exclude = diagnostics.backrefs_exclude().unwrap_or_default();
    for record in why {
        let WhyReferrer::File(referrer) = record.referrer else {
            continue;
        };
        if !backward(record.member, referrer)
            || weak(record.member, record.symbol)
            || later(referrer, record.symbol)
        {
            continue;
        }
        let to = name_of(record.member);
        let excluded = (exclude.iter())
            .any(|pattern| bald_symbol_pattern::matches_glob(pattern, to.as_bytes()));
        if !excluded {
            diagnostics.warn(format_args!(
                "backward reference detected: {} in {} refers to {to}",
                String::from_utf8_lossy(record.symbol),
                name_of(referrer),
            ));
        }
    }
}

/// GNU ld's opening map section: each extracted archive member, then the
/// file and symbol whose reference extracted it. Tools read it (glibc's
/// build finds the dynamic loader's archive members there).
pub fn render_archive_members<'a>(
    why: &[WhyExtract],
    name_of: &dyn Fn(input::FileId) -> &'a str,
) -> String {
    use std::fmt::Write;
    let mut out = String::from("Archive member included to satisfy reference by file (symbol)\n\n");
    for record in why {
        let member = name_of(record.member);
        let _ = write!(out, "{member}");
        let mut column = member.len();
        if column >= 29 {
            out.push('\n');
            column = 0;
        }
        out.extend(std::iter::repeat_n(' ', 30 - column));
        let reference = match record.referrer {
            WhyReferrer::CommandLine => "--undefined",
            WhyReferrer::File(file) => name_of(file),
        };
        let _ = writeln!(
            out,
            "{reference} ({})",
            String::from_utf8_lossy(record.symbol)
        );
    }
    out.push('\n');
    out
}

pub fn write_extraction_reports<'a>(
    reports: ExtractionReports<'_>,
    output_transaction: &bald_output_io::OutputTransaction,
    live: &[bool],
    why: &[WhyExtract],
    units: usize,
    name_of: &dyn Fn(input::FileId) -> &'a str,
) -> Result<Vec<(String, usize, usize)>> {
    use std::io::Write as _;
    if reports.trace != 0 {
        let mut out = std::io::stdout().lock();
        out.write_all(render_trace(reports.trace, reports.lld, live, units, name_of).as_bytes())?;
        out.flush()?;
    }
    if let Some(path) = reports.why_extract {
        let mut out = std::io::BufWriter::new(
            bald_output_io::create_artifact(path, output_transaction)
                .with_context(|| format!("cannot write --why-extract {}", path.display()))?,
        );
        writeln!(out, "reference\textracted\tsymbol")?;
        for record in why {
            let reference = match record.referrer {
                WhyReferrer::CommandLine
                    if reports
                        .entry
                        .is_some_and(|entry| entry.as_bytes() == record.symbol) =>
                {
                    "--entry"
                }
                WhyReferrer::CommandLine => "<internal>",
                WhyReferrer::File(file) => name_of(file),
            };
            writeln!(
                out,
                "{reference}\t{}\t{}",
                name_of(record.member),
                String::from_utf8_lossy(record.symbol)
            )?;
        }
        out.flush()?;
    }
    if reports.archive_stats.is_some() || reports.count_symbols {
        let counts = archive_extraction_counts(live, units, name_of);
        if let Some(path) = reports.archive_stats {
            let mut out = std::io::BufWriter::new(
                bald_output_io::create_artifact(path, output_transaction).with_context(|| {
                    format!("cannot write --print-archive-stats {}", path.display())
                })?,
            );
            writeln!(out, "members\textracted\tarchive")?;
            for (archive, members, extracted) in &counts {
                writeln!(out, "{members}\t{extracted}\t{archive}")?;
            }
            out.flush()?;
        }
        return Ok(counts);
    }
    Ok(Vec::new())
}

/// `-t` as GNU ld 2.42 prints it: each input in command-line order, an
/// archive once by its own name; a second `-t` adds each member the link
/// extracted from it as `(archive)member`.
fn render_trace<'a>(
    trace: u8,
    lld: bool,
    live: &[bool],
    units: usize,
    name_of: &dyn Fn(input::FileId) -> &'a str,
) -> String {
    let mut out = String::new();
    let mut archive_open = None;
    for (i, &is_live) in live.iter().take(units).enumerate() {
        let name = name_of(input::FileId::from_usize_unchecked(i));
        let member = name.strip_suffix(')').and_then(|name| {
            name.rfind('(')
                .map(|open| (&name[..open], &name[open + 1..]))
        });
        match member {
            Some((archive, member)) => {
                if !lld && archive_open != Some(archive) {
                    out.push_str(archive);
                    out.push('\n');
                    archive_open = Some(archive);
                }
                if is_live {
                    if lld {
                        out.push_str(&format!("{archive}({member})\n"));
                    } else if trace > 1 {
                        out.push_str(&format!("({archive}){member}\n"));
                    }
                }
            }
            None => {
                archive_open = None;
                if is_live {
                    out.push_str(name);
                    out.push('\n');
                }
            }
        }
    }
    out
}

/// Fold the live mask over the archives the members came from, in the order
/// the archives first appear on the command line.
fn archive_extraction_counts<'a>(
    live: &[bool],
    units: usize,
    name_of: &dyn Fn(input::FileId) -> &'a str,
) -> Vec<(String, usize, usize)> {
    let mut order: Vec<&str> = Vec::new();
    let mut counts: rustc_hash::FxHashMap<&str, (usize, usize)> = Default::default();
    for (i, &is_live) in live.iter().take(units).enumerate() {
        let name = name_of(input::FileId::from_usize_unchecked(i));
        let Some(open) = name.rfind('(') else {
            continue;
        };
        if !name.ends_with(')') {
            continue;
        }
        let archive = &name[..open];
        let entry = counts.entry(archive).or_insert_with(|| {
            order.push(archive);
            (0, 0)
        });
        entry.0 += 1;
        entry.1 += usize::from(is_live);
    }
    order
        .into_iter()
        .map(|a| {
            let (members, extracted) = counts[a];
            (a.to_string(), members, extracted)
        })
        .collect()
}

/// `--print-symbol-counts=FILE`, in gold's format: one `symbols` line per
/// input naming how many symbols it brought and how many the link took from
/// it, and one `archive` line per archive.
///
/// gold counts a relocatable object's DEFINED globals as what it "read", and
/// the definitions that won as what was "used"; bald's numbers agree there.
/// For a shared object gold reports its whole dynamic symbol table twice
/// over, which says nothing about the link — bald reports how many of its
/// definitions this link actually bound, which is the question the flag is
/// asked for.
pub fn write_symbol_counts(
    path: &std::path::Path,
    output_transaction: &bald_output_io::OutputTransaction,
    files: &[input::FileRef],
    dsos: &[bald_dynamic::SharedObject],
    resolution: &Resolution,
    archives: &[(String, usize, usize)],
) -> Result<()> {
    use std::io::Write as _;
    let mut won_by_file = vec![0usize; files.len()];
    let mut won_by_dso = vec![0usize; dsos.len()];
    for global in &resolution.globals {
        match global.def {
            Definition::Section(r) => {
                if let Some(slot) = won_by_file.get_mut(r.file.index()) {
                    *slot += 1;
                }
            }
            Definition::Dynamic { source, .. } => {
                if let Some(slot) = source.dso().and_then(|dso| won_by_dso.get_mut(dso.index())) {
                    *slot += 1;
                }
            }
            _ => {}
        }
    }
    let mut out = std::io::BufWriter::new(
        bald_output_io::create_artifact(path, output_transaction)
            .with_context(|| format!("cannot write --print-symbol-counts {}", path.display()))?,
    );
    for (fi, obj) in files.iter().enumerate() {
        let defined = obj.symbols[obj.first_global..]
            .iter()
            .filter(|sym| {
                sym.st_shndx != bald_elf_types::SHN_UNDEF && !obj.sym_name(sym).is_empty()
            })
            .count();
        writeln!(out, "symbols {} {defined} {}", obj.name, won_by_file[fi])?;
    }
    for (di, dso) in dsos.iter().enumerate() {
        // A versioned definition is interned twice, under `name@@VERSION`
        // and (when it is the default version) under the plain `name`, so
        // the versioned spellings are the count of definitions. A library
        // with no version definitions at all has only plain ones.
        let plain = dso.defs.keys().filter(|name| !name.contains(&b'@')).count();
        let versioned = dso.defs.len() - plain;
        let defined = if versioned > 0 { versioned } else { plain };
        writeln!(out, "symbols {} {defined} {}", dso.name, won_by_dso[di])?;
    }
    for (archive, members, extracted) in archives {
        writeln!(out, "archive {archive} {members} {extracted}")?;
    }
    out.flush()?;
    Ok(())
}

/// `-y NAME` reports each file that defines or references NAME; `--cref`
/// reports the same for every global symbol, as a table. Both read the
/// input symbol tables directly: resolution has already decided which
/// definition wins, but these answer who *asked*, which only the inputs
/// know.
pub fn report_symbol_uses(files: &[input::FileRef], trace: &[String], cref: bool) {
    let traced: rustc_hash::FxHashSet<&[u8]> = trace.iter().map(|s| s.as_bytes()).collect();
    // name -> (definers, referencers), in file order.
    let mut table: std::collections::BTreeMap<&[u8], (Vec<&str>, Vec<&str>)> =
        std::collections::BTreeMap::new();
    for obj in files {
        for sym in &obj.symbols[obj.first_global..] {
            let name = obj.sym_name(sym);
            if name.is_empty() {
                continue;
            }
            let defines = sym.st_shndx != bald_elf_types::SHN_UNDEF;
            if traced.contains(name) {
                let what = if defines {
                    "definition of"
                } else {
                    "reference to"
                };
                eprintln!(
                    "bald: {}: {what} {}",
                    obj.name,
                    String::from_utf8_lossy(name)
                );
            }
            if cref {
                let e = table.entry(name).or_default();
                let side = if defines { &mut e.0 } else { &mut e.1 };
                if side.last() != Some(&obj.name) {
                    side.push(obj.name);
                }
            }
        }
    }
    if cref {
        println!("\nCross Reference Table\n");
        println!("{:<50}File", "Symbol");
        for (name, (defs, refs)) in table {
            let mut first = true;
            for file in defs.iter().chain(refs.iter()) {
                if first {
                    println!("{:<50}{file}", String::from_utf8_lossy(name));
                    first = false;
                } else {
                    println!("{:<50}{file}", "");
                }
            }
        }
    }
}
