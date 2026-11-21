//! Live and discarded relocation references used by undefined-symbol diagnostics.
use bald_elf_types::{SHF_ALLOC, SHF_EXCLUDE};
use bald_input_types::{FileRef, GlobalId};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

pub mod lines;

pub struct Inputs<'a, 'link> {
    pub files: &'a [FileRef<'link>],
    pub file_globals: &'a [&'link mut [GlobalId]],
    pub globals: &'a [bald_resolve_types::Global<'link>],
    pub discarded: &'a [Option<Vec<bool>>],
    pub candidate: &'a [u8],
    pub script: Option<&'a bald_script_sections::Sections>,
    pub ld_lld: bool,
    pub need_dead: bool,
    pub debug: bald_layout_bin_names::DebugOutput,
}

/// Where an undefined symbol is referenced, as ld.lld lists it: the first
/// three (file, section, offset) sites in input order and how many in all.
#[derive(Default)]
pub struct Locations {
    pub sites: Vec<(usize, usize, u64)>,
    pub(crate) count: usize,
}

/// `>>> referenced by` lines for `locations`, as lld's reportUndefinedSymbol
/// writes them: each site's file and enclosing symbol (getObjMsg), or the
/// section and offset when none encloses it, then the remainder's count.
pub fn lld_references(
    files: &[FileRef<'_>],
    (locations, lines): (&Locations, &lines::LineCache),
    symbol: impl Fn(&[u8]) -> String,
) -> String {
    let mut text = String::new();
    for &(file, section, offset) in &locations.sites {
        let object = &files[file];
        let (archive, member) = object.origin.file_names(object.name);
        let name = member.unwrap_or(archive);
        let name = name.rsplit('/').next().unwrap_or(name);
        let enclosing = object.symbols.iter().enumerate().find(|&(index, sym)| {
            sym.sym_type() != bald_elf_types::STT_SECTION
                && sym.sym_type() != bald_elf_types::STT_FILE
                && object.sym_real_section(index).is_some_and(|id| id.index() == section)
                && sym.st_value <= offset
                && offset < sym.st_value.saturating_add(sym.st_size)
        });
        let place = match enclosing {
            Some((_, sym)) => symbol(object.sym_name(sym)),
            None => {
                let section_name = String::from_utf8_lossy(object.section_name(&object.sections[section]));
                format!("{section_name}+0x{offset:x}")
            }
        };
        // getSrcMsg: the line table's file and line, else the STT_FILE name;
        // then the object.
        text.push_str("\n>>> referenced by ");
        if let Some(found) = lines.find(files, (file, section, offset)) {
            text.push_str(&format!("{}:{}", found.name, found.line));
            if let Some(full) = found.full.filter(|full| *full != found.name) {
                text.push_str(&format!(" ({full}:{})", found.line));
            }
            text.push_str("\n>>>               ");
        } else {
            let source = object.symbols.iter().find(|sym| sym.sym_type() == bald_elf_types::STT_FILE);
            if let Some(source) = source.map(|sym| object.sym_name(sym)).filter(|name| !name.is_empty()) {
                text.push_str(&format!("{}\n>>>               ", String::from_utf8_lossy(source)));
            }
        }
        text.push_str(&format!("{name}:({place})"));
        if member.is_some() {
            text.push_str(&format!(" in archive {archive}"));
        }
    }
    if locations.count > locations.sites.len() {
        text.push_str(&format!("\n>>> referenced {} more times", locations.count - locations.sites.len()));
    }
    text
}

/// One line of GNU ld's report, as ldmain.c's undefined_symbol prints the
/// `ordinal`th reference (0-based) to `name` at `site`: up to the fifth,
/// after an `in function` line whenever the function changes from `last`,
/// and at the sixth that more follow.
pub fn gnu_reference(
    (files, lines): (&[FileRef<'_>], &lines::LineCache),
    (site, ordinal): ((usize, usize, u64), usize),
    (name, warning): (&str, bool),
    symbol: impl Fn(&[u8]) -> String,
    last: &mut Option<(usize, Vec<u8>)>,
) -> String {
    let (file, section, offset) = site;
    let object = &files[file];
    let place = match lines.find(files, site) {
        Some(found) if found.line != 0 => {
            let section_name = String::from_utf8_lossy(object.section_name(&object.sections[section]));
            format!("{}:{}:({section_name}+0x{offset:x})", found.gnu, found.line)
        }
        _ => gnu_place(object, section, offset),
    };
    if ordinal >= 5 {
        return format!("{}:{place}: more undefined references to `{name}' follow", object.name);
    }
    // bfd's nearest-line search without line tables: the last function or
    // untyped symbol at or before the offset.
    let function = object
        .symbols
        .iter()
        .enumerate()
        .filter(|&(index, sym)| {
            matches!(sym.sym_type(), bald_elf_types::STT_FUNC | bald_elf_types::STT_NOTYPE)
                && object.sym_real_section(index).is_some_and(|id| id.index() == section)
                && sym.st_value <= offset
                && !object.sym_name(sym).is_empty()
        })
        .max_by_key(|&(_, sym)| sym.st_value)
        .map(|(_, sym)| object.sym_name(sym));
    let mut text = String::new();
    if let Some(function) = function {
        if last.as_ref().is_none_or(|(at, known)| (*at, known.as_slice()) != (file, function)) {
            text.push_str(&format!("{}: in function `{}':\n", object.name, symbol(function)));
            *last = Some((file, function.to_vec()));
        }
        text.push_str(&place);
    } else {
        // Without an enclosing function the place names its object.
        text.push_str(&format!("{}:{place}", object.name));
    }
    let what = if warning { "warning: undefined reference" } else { "undefined reference" };
    text.push_str(&format!(": {what} to `{name}'"));
    text
}

/// bfd's `%H` place without line tables: the STT_FILE name, if any, then
/// the section and offset.
fn gnu_place(object: &FileRef<'_>, section: usize, offset: u64) -> String {
    let source = object.symbols.iter().find(|sym| sym.sym_type() == bald_elf_types::STT_FILE);
    let source = source.map(|sym| String::from_utf8_lossy(object.sym_name(sym))).filter(|name| !name.is_empty());
    let section_name = String::from_utf8_lossy(object.section_name(&object.sections[section]));
    let prefix = source.map_or_else(String::new, |source| format!("{source}:"));
    format!("{prefix}({section_name}+0x{offset:x})")
}

pub type References = (FxHashMap<GlobalId, usize>, FxHashSet<GlobalId>, FxHashMap<GlobalId, Locations>);

pub fn collect(inputs: Inputs<'_, '_>) -> References {
    // Discarded references only excuse a hidden or protected candidate, and
    // only non-allocated sections (debug information above all) hold most
    // relocations of a debug link. Skip those unless one can matter.
    let need_dead = inputs.need_dead;
    let has_discarded = inputs.discarded.iter().any(Option::is_some);
    let noload = inputs.script.filter(|script| bald_layout_script_flags::may_discard_relocations(script));
    // ld.lld never reports a symbol named only by an R_*_NONE (type 0 on
    // every machine), such as ARM exidx's `__aeabi_unwind_cpp_pr0` marker.
    let skip_none = inputs.ld_lld;
    let target_discarded = |target: bald_input_types::InputSectionId| {
        inputs
            .discarded
            .get(target.file().index())
            .and_then(Option::as_ref)
            .is_some_and(|mask| mask.get(target.section().index()).copied().unwrap_or(false))
    };
    type PerFile = (Vec<(GlobalId, usize, u64)>, Vec<GlobalId>);
    let per_file: Vec<PerFile> = inputs
        .files
        .par_iter()
        .enumerate()
        .map(|(file_index, object)| {
            let (mut live, mut dead_refs) = (Vec::new(), Vec::new());
            // A file whose symbol table names no candidate can't reference one.
            if !inputs.file_globals[file_index].iter().any(|global| inputs.candidate[global.index()] != 0) {
                return (live, dead_refs);
            }
            for section in 0..object.sections.len() {
                let sh = &object.sections[section];
                let stripped = sh.sh_flags & SHF_ALLOC == 0
                    && !bald_layout_bin_names::name_irrelevant_type(sh.sh_type)
                    && matches!(
                        bald_layout_bin_names::section_disposition(
                            sh,
                            object.section_name(sh),
                            inputs.debug,
                            inputs.ld_lld
                        ),
                        bald_layout_bin_names::SectionDisposition::Dropped
                    );
                let unallocated = stripped
                    || sh.sh_flags & SHF_EXCLUDE != 0
                    || (inputs.ld_lld && sh.sh_flags & SHF_ALLOC == 0)
                    || noload.is_some_and(|script| {
                        bald_layout_script_flags::input_relocations_discarded(
                            script,
                            object.origin.source(object.name),
                            object.section_name(sh),
                            sh.sh_flags,
                        )
                    });
                if unallocated && !need_dead {
                    continue;
                }
                let dead = unallocated || inputs.discarded[file_index].as_ref().is_some_and(|mask| mask[section]);
                let Ok(relocations) = object.relas_for(section) else {
                    continue;
                };
                let dead = dead
                    || has_discarded && {
                        let name = object.section_name(sh);
                        if name != b".eh_frame" && !name.starts_with(b".eh_frame.") {
                            false
                        } else {
                            let ranges = bald_eh_frame_live::collected_ranges(object, section, relocations, |symbol| {
                                bald_eh_frame_policy::section_target_from(
                                    inputs.files,
                                    inputs.globals,
                                    inputs.file_globals,
                                    bald_input_types::FileId::from_usize_unchecked(file_index),
                                    symbol as u32,
                                )
                                .is_some_and(|(target, _)| target_discarded(target))
                            });
                            object
                                .section_bytes(section)
                                .is_ok_and(|bytes| bald_eh_frame_live::all_records_dead(bytes, &ranges))
                        }
                    };
                let mut lld_dead = None;
                for relocation in relocations {
                    let symbol = bald_input_types::SymbolId::from_u32(relocation.sym()).index();
                    if symbol >= object.first_global
                        && !(skip_none && relocation.rtype() == 0)
                        && let Some(&global) = inputs.file_globals[file_index].get(symbol - object.first_global)
                        && match inputs.candidate[global.index()] {
                            0 => false,
                            1 => true,
                            _ => !object.symbols[symbol].is_undef(),
                        }
                    {
                        let dead_record = inputs.ld_lld && !dead && {
                            let name = object.section_name(sh);
                            if name == b".eh_frame" || name.starts_with(b".eh_frame.") {
                                let ranges = lld_dead.get_or_insert_with(|| {
                                    bald_eh_frame_live::dead_ranges(object, section, relocations, |symbol| {
                                        bald_eh_frame_policy::dead_target(
                                            inputs.files,
                                            inputs.globals,
                                            inputs.file_globals,
                                            bald_input_types::FileId::from_usize_unchecked(file_index),
                                            symbol as u32,
                                            true,
                                            target_discarded,
                                        )
                                    })
                                });
                                let offset = relocation.r_offset;
                                let at = ranges.partition_point(|range| range.end <= offset);
                                ranges.get(at).is_some_and(|range| range.contains(&offset))
                            } else {
                                false
                            }
                        };
                        if dead || dead_record {
                            dead_refs.push(global);
                        } else {
                            live.push((global, section, relocation.r_offset));
                        }
                    }
                }
            }
            (live, dead_refs)
        })
        .collect();
    // Each referenced candidate's first referencing file.
    let mut referenced: FxHashMap<GlobalId, usize> = FxHashMap::default();
    let mut discarded_references: FxHashSet<GlobalId> = FxHashSet::default();
    let mut locations: FxHashMap<GlobalId, Locations> = FxHashMap::default();
    for (file, (live, dead_refs)) in per_file.into_iter().enumerate() {
        for (global, section, offset) in live {
            referenced.entry(global).or_insert(file);
            // In input order, as single-threaded lld and GNU ld list them:
            // lld three references, GNU ld five, then names a sixth.
            let entry = locations.entry(global).or_default();
            if entry.sites.len() < if inputs.ld_lld { 3 } else { 6 } {
                entry.sites.push((file, section, offset));
            }
            entry.count += 1;
        }
        discarded_references.extend(dead_refs);
    }
    (referenced, discarded_references, locations)
}
