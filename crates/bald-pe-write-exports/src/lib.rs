//! The PE export table's requests: collected from directives, the command
//! line and `.def` files, matched to the symbols they export, and given
//! ordinals.

use anyhow::{Context, Result, bail};
use bstr::{BStr, BString, ByteSlice};
use rustc_hash::FxHashMap;

use bald_coff::CoffObject;
use bald_coff_archive::ShortImport;
use bald_coff_types::{IMAGE_SYM_CLASS_EXTERNAL, IMAGE_SYM_CLASS_WEAK_EXTERNAL};
use bald_pe_export as export;
use bald_pe_export_request::{AssignedExport, ExportRequest, collect_exports};
use bald_pe_write_plan::Placement;

use bald_pe_write_types::{
    StdcallExports, find_mangle_bytes as find_mangle, kill_at_bytes as kill_at, lld_decorated, msvc_decorated,
    undecorate_export_bytes as undecorate_export,
};

#[derive(Clone, Copy)]
pub struct ExportOptions<'a> {
    pub requests: &'a [bald_pe_export_request::ExportRequest],
    pub all_symbols: bool,
    pub filter: bald_pe_auto_export::filter::AutoExportFilter<'a>,
    pub dll_name: &'a [u8],
    pub stdcall: bald_pe_write_types::StdcallExports,
}

pub struct ExportPlan {
    pub requests: Vec<AssignedExport>,
    pub edata: Option<export::Edata>,
    /// Conflicting duplicate export specifications that were ignored.
    pub warnings: Vec<String>,
    /// lld-link: each (name, target) of a request for another target that
    /// merging ignored. lld-link takes every export's target as a reference
    /// before it merges them, so this target must resolve too.
    pub dropped: Vec<(BString, BString)>,
}

/// The export requests in order, directives first, each target decorated
/// as it names a symbol of `objects` or of `imports` (an import's thunk or
/// `__imp_` slot).
pub fn collect(
    objects: &[CoffObject<'_>],
    imports: &[ShortImport],
    opts: ExportOptions<'_>,
    i386: bool,
) -> Result<Vec<ExportRequest>> {
    let mut requests = if opts.filter.lld {
        collect_exports(objects, opts.requests)?
    } else {
        let mut requests = Vec::new();
        for object in objects {
            requests.extend(bald_pe_gnu_directives::exports(object)?);
        }
        requests.extend_from_slice(opts.requests);
        requests
    };
    // GNU ld numbers a NONAME export without an ordinal; lld-link refuses it.
    if opts.stdcall.msvc
        && let Some(request) = requests.iter().find(|r| r.noname && r.ordinal.is_none())
    {
        bail!("export `{}`: a NONAME export requires an explicit ordinal", request.name);
    }
    if i386 {
        // Directives come first. lld-link takes MSVC's as symbols and
        // exports their undecorated names; the rest, and MinGW's, name C
        // symbols.
        let directives = requests.len() - opts.requests.len();
        let msvc = if opts.stdcall.msvc && !opts.stdcall.mingw { directives } else { 0 };
        for request in &mut requests[..msvc] {
            // Its import library names the member for the name as written.
            if !request.name.starts_with(b"_") && !msvc_decorated(request.name.as_bytes()) {
                request.renames.get_or_insert_default().unprefixed = true;
            }
            request.name = undecorate_export(&request.name).into();
        }
        decorate_targets(&mut requests[msvc..], objects, imports, true, opts.stdcall)?;
    } else if opts.stdcall.msvc {
        let directives = requests.len() - opts.requests.len();
        decorate_targets(&mut requests[directives..], objects, imports, false, opts.stdcall)?;
    }
    if !i386 && !opts.stdcall.msvc {
        // Extraction already chose the fixup target; retain it for the import library.
        for object in objects.iter().filter(|object| object.name == "<stdcall-fixup>") {
            for (from, target) in bald_coff::alternate_names(std::slice::from_ref(object))? {
                if kill_at(target) == Some(from) {
                    for request in &mut requests {
                        if !request.forwarder && request.target == from {
                            request.target = target.into();
                        }
                    }
                }
            }
        }
    }
    Ok(requests)
}

pub fn plan(
    objects: &[CoffObject<'_>],
    placements: &[Vec<Placement>],
    commons: &FxHashMap<&[u8], u64>,
    opts: ExportOptions<'_>,
    i386: bool,
    requests: Vec<ExportRequest>,
    input_edata: bool,
) -> Result<ExportPlan> {
    let mut warnings = Vec::new();
    // An input `.edata` is the export table, as lld-link and GNU ld take it;
    // lld-link warns when it overrides explicit exports.
    if input_edata && opts.stdcall.msvc && !requests.is_empty() {
        warnings.push("literal .edata sections override exports".to_owned());
    }
    let directives = requests.len().saturating_sub(opts.requests.len());
    let mut replace_directives = rustc_hash::FxHashSet::default();
    if opts.all_symbols && opts.filter.lld && !input_edata {
        replace_directives.extend(requests[..directives].iter().map(|r| r.name.clone()));
        for request in opts.requests {
            replace_directives.remove(&request.name);
        }
    }
    let mut dropped = Vec::new();
    let mut requests = if opts.stdcall.msvc {
        merge_requests(requests, directives, &mut warnings, &mut dropped)?
    } else {
        let warn = opts.stdcall.warn_duplicates.then_some(&mut warnings);
        merge_gnu_requests(requests, directives, warn)?
    };
    if opts.all_symbols && !input_edata {
        if !opts.filter.lld && !opts.filter.libraries.is_empty() {
            add_all_symbols::<true>(
                &mut requests,
                objects,
                placements,
                commons,
                opts.filter,
                i386,
                &mut replace_directives,
            );
        } else {
            add_all_symbols::<false>(
                &mut requests,
                objects,
                placements,
                commons,
                opts.filter,
                i386,
                &mut replace_directives,
            );
        }
    }
    if i386 || !opts.stdcall.msvc {
        stdcall_names(&mut requests, opts.stdcall);
    }
    let requests = assign_ordinals(requests, (!opts.stdcall.msvc, opts.stdcall.kill_at))?;
    // An input .edata supplies the table, so no temporary entries are needed.
    let entries = if input_edata {
        Vec::new()
    } else {
        requests
            .iter()
            .map(|request| export::Entry {
                name: request.table_name().to_owned(),
                target: (request.target != request.table_name()).then(|| request.target.clone()),
                ordinal: request.ordinal,
                noname: request.noname,
                forwarder: request.forwarder.then(|| request.target.clone()),
            })
            .collect::<Vec<_>>()
    };
    // GNU ld lists a `.def` file's `name == other` beside an export of
    // `other`; lld-link merges exports by the name the table lists.
    let edata = (!entries.is_empty() && !input_edata)
        .then(|| {
            if opts.stdcall.msvc {
                export::plan_lld(&entries, opts.dll_name)
            } else {
                export::plan_with(&entries, opts.dll_name, true)
            }
        })
        .transpose()?;
    Ok(ExportPlan { requests, edata, warnings, dropped })
}

/// Merge the requests that name one export as lld-link 23's fixupExports()
/// does. A `.drectve` export identical to an earlier one is dropped, and an
/// ordinal requested twice is then an error even if both requests name one
/// export. A later request for another target, or identical to the kept one,
/// is ignored silently. Otherwise a command-line or `.def` request of the
/// same target replaces a kept `.drectve` one silently, and anything else,
/// two directives included, keeps the first and warns, as link.exe documents
/// for LNK4197. (lld-link 22 and older let the last directive win.) A
/// specification is kept or replaced whole; its ordinal and flags never merge
/// with another's. `directives` counts the leading requests that came from
/// `.drectve`; `dropped` gets each ignored request's name and other target.
fn merge_requests(
    requests: Vec<ExportRequest>,
    directives: usize,
    warnings: &mut Vec<String>,
    dropped: &mut Vec<(BString, BString)>,
) -> Result<FxHashMap<BString, ExportRequest>> {
    let mut seen_directives = rustc_hash::FxHashSet::default();
    let requests: Vec<(ExportRequest, bool)> = requests
        .into_iter()
        .enumerate()
        .map(|(index, request)| (request, index < directives))
        .filter(|(request, directive)| !*directive || seen_directives.insert(request.clone()))
        .collect();
    let mut claimed = FxHashMap::default();
    for (request, _) in &requests {
        if let Some(ordinal) = request.ordinal
            && let Some(previous) = claimed.insert(ordinal, &request.name)
        {
            if *previous == request.name {
                bail!("export `{previous}` requests ordinal {ordinal} more than once");
            }
            bail!("exported names `{previous}` and `{}` both request ordinal {ordinal}", request.name);
        }
    }
    let mut merged: FxHashMap<BString, (ExportRequest, bool)> = FxHashMap::default();
    for (request, directive) in requests {
        // lld-link merges by the name the table lists: EXPORTAS's.
        let Some((previous, previous_directive)) = merged.get_mut(request.table_name()) else {
            merged.insert(request.table_name().to_owned(), (request, directive));
            continue;
        };
        if previous.target != request.target && !request.forwarder {
            dropped.push((request.name, request.target));
            continue;
        }
        if *previous == request || previous.target != request.target {
            continue;
        }
        if *previous_directive && !directive {
            *previous = request;
            *previous_directive = false;
            continue;
        }
        warnings.push(format!(
            "export `{}` specified multiple times; using the first specification \
             (`{}`) and ignoring `{}`",
            request.table_name(),
            spec(previous),
            spec(&request),
        ));
    }
    Ok(merged.into_iter().map(|(name, (request, _))| (name, request)).collect())
}

/// Merge the requests that name one export as GNU ld does: its export
/// list (deffilep.y def_file_add_export) holds one entry per name, target,
/// `== name` and ordinal, the first added of identical ones, and the `.def`
/// file's come before the `.drectve` ones. Sorted by those four, each
/// name's entries then merge into its first (pe-dll.c): the first target
/// and `== name`, the last explicit ordinal, and every flag. With
/// `--warn-duplicate-exports`, each merge warns as GNU ld's does, and one
/// of two explicit ordinals fails the link, as in GNU ld.
fn merge_gnu_requests(
    requests: Vec<ExportRequest>,
    directives: usize,
    mut warnings: Option<&mut Vec<String>>,
) -> Result<FxHashMap<BString, ExportRequest>> {
    let mut requests = requests;
    // Put command-line/.def requests before directives, preserving each source
    // order so deduplication keeps the first request for an identical key.
    let prefix = directives.min(requests.len());
    requests.rotate_left(prefix);
    fn key(request: &ExportRequest) -> (&BStr, &BStr, Option<&BStr>, Option<u16>) {
        (request.name.as_bstr(), request.target.as_bstr(), request.export_as(), request.ordinal)
    }
    // Collapse already-adjacent duplicates before hashing long keys.
    requests.dedup_by(|left, right| key(left) == key(right));
    // Borrow keys while the requests stay in place. Drop those borrows before
    // retaining the first occurrences, then sort only distinct keys.
    let keep: Vec<_> = {
        let mut seen = rustc_hash::FxHashSet::default();
        requests.iter().map(|request| seen.insert(key(request))).collect()
    };
    let mut keep = keep.into_iter();
    requests.retain(|_| keep.next().unwrap());
    requests.sort_unstable_by(|left, right| key(left).cmp(&key(right)));
    let mut merged: FxHashMap<BString, ExportRequest> = FxHashMap::default();
    for request in requests {
        let Some(first) = merged.get_mut(&request.name) else {
            merged.insert(request.name.clone(), request);
            continue;
        };
        if let Some(warnings) = warnings.as_deref_mut() {
            if let (Some(a), Some(b)) = (first.ordinal, request.ordinal)
                && a != b
            {
                bail!("duplicate EXPORT with ordinals: {} ({a} vs {b})", first.name);
            }
            warnings.push(format!("duplicate EXPORT: {}", first.name));
        }
        first.ordinal = request.ordinal.or(first.ordinal);
        first.noname |= request.noname;
        first.data |= request.data;
        first.private |= request.private;
        first.constant |= request.constant;
    }
    Ok(merged)
}

/// A request in `/EXPORT:` syntax, for diagnostics.
fn spec(request: &ExportRequest) -> String {
    let mut spec = if request.name == request.target {
        request.name.to_string()
    } else {
        format!("{}={}", request.name, request.target)
    };
    if let Some(ordinal) = request.ordinal {
        spec.push_str(&format!(",@{ordinal}"));
    }
    for (set, flag) in [
        (request.noname, ",NONAME"),
        (request.data, ",DATA"),
        (request.private, ",PRIVATE"),
        (request.constant, ",CONSTANT"),
    ] {
        if set {
            spec.push_str(flag);
        }
    }
    if let Some(name) = request.import_name() {
        spec.push_str(&format!(",=={name}"));
    }
    if let Some(name) = request.export_as() {
        spec.push_str(&format!(",EXPORTAS,{name}"));
    }
    spec
}

fn add_all_symbols<const ELIGIBLE_COMDATS: bool>(
    requests: &mut FxHashMap<BString, ExportRequest>,
    objects: &[CoffObject<'_>],
    placements: &[Vec<Placement>],
    commons: &FxHashMap<&[u8], u64>,
    filter: bald_pe_auto_export::filter::AutoExportFilter<'_>,
    i386: bool,
    replace_directives: &mut rustc_hash::FxHashSet<BString>,
) {
    // Specialize at the call site so ordinary links do not test COMDAT
    // eligibility for every exported symbol or build an eligibility set.
    // A symbol an import library defines comes with its `__imp_` pointer:
    // it is the DLL's import, not its export. When GNU --exclude-libs needs
    // eligible discarded COMDAT names too, collect both in one traversal.
    let (imported, eligible_comdats) = if ELIGIBLE_COMDATS {
        let mut imported = rustc_hash::FxHashSet::default();
        let mut eligible = rustc_hash::FxHashSet::default();
        for (oi, object) in objects.iter().enumerate() {
            let plain = !object.name.ends_with(')');
            for symbol in &object.symbols {
                if symbol.storage_class != IMAGE_SYM_CLASS_EXTERNAL || symbol.section_number <= 0 {
                    continue;
                }
                let name = object.symbol_name(symbol);
                if let Some(name) = name.strip_prefix(b"__imp_") {
                    imported.insert(name.to_vec());
                }
                let si = symbol.section_number as usize - 1;
                if plain
                    && placements[oi].get(si).is_some_and(Placement::discarded)
                    && object.sections[si].characteristics & bald_coff_types::IMAGE_SCN_LNK_COMDAT != 0
                    && filter.allows(&object.name, name)
                {
                    // Eligibility belongs to the public name. The surviving
                    // copy below still supplies its final type and address.
                    eligible.insert(name);
                }
            }
        }
        (imported, eligible)
    } else {
        let defined = |object: &CoffObject<'_>| {
            object
                .symbols
                .iter()
                .filter(|s| s.storage_class == IMAGE_SYM_CLASS_EXTERNAL && s.section_number > 0)
                .map(|s| object.symbol_name(s).to_vec())
                .collect::<Vec<_>>()
        };
        let imported: rustc_hash::FxHashSet<Vec<u8>> = objects
            .iter()
            .flat_map(defined)
            .filter_map(|name| name.strip_prefix(b"__imp_").map(<[u8]>::to_vec))
            .collect();
        (imported, rustc_hash::FxHashSet::default())
    };
    for (object_index, object) in objects.iter().enumerate() {
        for (index, symbol) in object.symbols.iter().enumerate() {
            let definition = if symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL {
                *symbol
            } else if filter.lld
                && let Some(target) = object.lto_weak_definition(index)
            {
                target
            } else {
                continue;
            };
            let symbol_name = object.symbol_name(symbol);
            let symbol = &definition;
            // GNU uses the symbol type; LLD uses the section permissions.
            let data = if symbol.section_number > 0 {
                let input = symbol.section_number as usize - 1;
                if placements[object_index].get(input).is_none_or(|placement| placement.dropped) {
                    continue;
                }
                if !filter.lld {
                    !bald_coff_types::is_function_type(symbol.sym_type)
                } else {
                    object.sections.get(input).is_some_and(|section| {
                        section.characteristics
                            & (bald_coff_types::IMAGE_SCN_CNT_CODE | bald_coff_types::IMAGE_SCN_MEM_EXECUTE)
                            == 0
                    })
                }
            } else if symbol.section_number == bald_coff_types::IMAGE_SYM_ABSOLUTE && !filter.lld {
                true
            } else if symbol.common_size().is_some() && commons.contains_key(symbol_name) {
                // Only allocated commons survive overrides by strong definitions.
                true
            } else {
                continue;
            };
            if !(filter.allows(&object.name, symbol_name)
                || (ELIGIBLE_COMDATS && eligible_comdats.contains(symbol_name)))
                || imported.contains(symbol_name)
            {
                continue;
            }
            let c_name = c_name(symbol_name, i386);
            let target = BString::from(symbol_name);
            let name = BString::from(c_name);
            if replace_directives.remove(&name) {
                requests.remove(&name);
            }
            requests.entry(name.clone()).or_insert_with(|| ExportRequest {
                target,
                name,
                forwarder: false,
                ordinal: None,
                noname: false,
                data,
                private: false,
                constant: false,
                renames: None,
            });
        }
    }
}

/// lld-link (and GNU ld under --kill-at) assigns implicit ordinals in
/// export-table name order, with source names breaking ties; otherwise GNU
/// ld numbers by the export's own name, whatever `name == other` lists it as.
fn assign_ordinals(
    requests: FxHashMap<BString, ExportRequest>,
    (gnu, kill_at): (bool, bool),
) -> Result<Vec<AssignedExport>> {
    let mut requests: Vec<_> = requests.into_values().collect();
    // Each name, or each pair of a listed name and a name, is unique.
    if gnu && !kill_at {
        requests
            .sort_unstable_by(|left, right| (&left.name, left.table_name()).cmp(&(&right.name, right.table_name())));
    } else if requests.iter().any(|request| request.export_as().is_some()) {
        requests
            .sort_unstable_by(|left, right| (left.table_name(), &left.name).cmp(&(right.table_name(), &right.name)));
    } else {
        requests.sort_unstable_by(|left, right| left.name.cmp(&right.name));
    }
    // Keep a request index for diagnostics, avoiding a name copy for every
    // explicit ordinal. The owned requests remain stable through this pass.
    let mut claimed: FxHashMap<u16, usize> = FxHashMap::default();
    let (mut lowest, mut highest) = (u16::MAX, 0u16);
    for (index, request) in requests.iter().enumerate() {
        let Some(ordinal) = request.ordinal else {
            continue;
        };
        if let Some(previous) = claimed.insert(ordinal, index) {
            bail!("exported names `{}` and `{}` both request ordinal {ordinal}", requests[previous].name, request.name);
        }
        (lowest, highest) = (lowest.min(ordinal), highest.max(ordinal));
    }
    // lld-link and link.exe number the implicit exports, in lexical order,
    // after the highest explicit ordinal. GNU ld (pe-dll.c generate_edata)
    // fills the free ordinals from the table's base: 1, or, when the
    // highest explicit ordinal exceeds the export count, the lower of the
    // lowest explicit one and the highest less the count plus one.
    let count = u16::try_from(requests.len()).unwrap_or(u16::MAX);
    let mut next_ordinal = if !gnu {
        highest
    } else if highest > count {
        lowest.min(highest - count + 1) - 1
    } else {
        0
    };
    requests
        .into_iter()
        .map(|request| {
            let ordinal = match request.ordinal {
                Some(ordinal) => ordinal,
                None => loop {
                    next_ordinal = next_ordinal
                        .checked_add(1)
                        .context("no PE export ordinals remain after explicit assignments")?;
                    if !claimed.contains_key(&next_ordinal) {
                        break next_ordinal;
                    }
                },
            };
            Ok(AssignedExport {
                name: request.name,
                target: request.target,
                forwarder: request.forwarder,
                ordinal,
                explicit_ordinal: request.ordinal.is_some(),
                noname: request.noname,
                data: request.data,
                private: request.private,
                constant: request.constant,
                renames: request.renames,
            })
        })
        .collect()
}

/// An i386 symbol's C name: the symbol less the leading underscore that
/// cdecl and stdcall add (C++ and fastcall names keep theirs).
fn c_name(symbol: &[u8], i386: bool) -> &[u8] {
    match symbol.strip_prefix(b"_") {
        Some(name) if i386 && !symbol.starts_with(b"__imp_") => name,
        _ => symbol,
    }
}

/// Export requests name C functions and data (`add`, `mul@8`, as GCC's
/// `-export:` directives, `.def` files and `/EXPORT:` spell them): each
/// local target that is not defined is, on i386, its `_name` C symbol, else
/// lld-link's findMangle() of it (GNU ld's stdcall fixup in GNU mode).
fn decorate_targets(
    requests: &mut [ExportRequest],
    objects: &[CoffObject<'_>],
    imports: &[ShortImport],
    i386: bool,
    stdcall: StdcallExports,
) -> Result<()> {
    if requests.is_empty() {
        return Ok(());
    }
    let aliases = bald_coff::alternate_names(objects)?;
    let slots: Vec<Vec<u8>> =
        (imports.iter()).map(|import| [b"__imp_".as_slice(), import.name.as_slice()].concat()).collect();
    let defined: Vec<&[u8]> = objects
        .iter()
        .flat_map(|object| {
            object
                .symbols
                .iter()
                .filter(|s| {
                    (s.storage_class == IMAGE_SYM_CLASS_EXTERNAL
                        && (s.section_number > 0
                            || s.section_number == bald_coff_types::IMAGE_SYM_ABSOLUTE
                            || s.common_size().is_some()))
                        || s.storage_class == IMAGE_SYM_CLASS_WEAK_EXTERNAL
                })
                .map(|s| object.symbol_name(s))
        })
        .chain(aliases.iter().map(|&(from, _)| from))
        .chain(imports.iter().map(|import| import.name.as_bytes()))
        .chain(slots.iter().map(|s| s.as_slice()))
        .collect();
    let exact: rustc_hash::FxHashSet<&[u8]> = defined.iter().copied().collect();
    for request in requests {
        // On i386 only a decorated name names its symbol as written:
        // lld-link's (an `@` or a leading `?`), or GNU ld's fastcall
        // `@name@N`. Any other gets the C `_`, even where a symbol of its
        // own spelling is defined (`_foo` is `__foo`).
        let as_written = !i386
            || if stdcall.msvc {
                lld_decorated(request.target.as_bytes(), stdcall.mingw)
            } else {
                request.target.starts_with(b"@")
            };
        if request.forwarder || (as_written && exact.contains(request.target.as_bytes())) {
            continue;
        }
        // lld-link looks a decorated name up as it is, and finds no other.
        if i386 && stdcall.msvc && as_written {
            continue;
        }
        let symbol = if i386 && !as_written {
            BString::from(bstr::concat([b"_".as_slice(), request.target.as_slice()]))
        } else {
            request.target.clone()
        };
        if exact.contains(symbol.as_bytes()) {
            if !stdcall.msvc
                && let Some((_, target)) = aliases.iter().find(|(from, _)| *from == symbol.as_bytes())
                && find_mangle(&symbol, i386, true, std::iter::once(*target)).is_some()
            {
                request.renames.get_or_insert_default().mangled_from = Some(symbol);
                request.target = BString::from(*target);
                continue;
            }
            request.target = symbol;
            continue;
        }
        let mangled = (stdcall.msvc || stdcall.fixup)
            .then(|| find_mangle(&symbol, i386, !stdcall.msvc, defined.iter().copied()))
            .flatten();
        if let Some(mangled) = mangled {
            request.target = BString::from(mangled);
            request.renames.get_or_insert_default().mangled_from = Some(symbol);
        } else if i386 {
            // Undefined, or a symbol only the image defines (`___ImageBase`).
            request.target = symbol;
        }
    }
    Ok(())
}

/// `--kill-at` exports each `name@N` (or fastcall `@name@N`) as `name`;
/// `--add-stdcall-alias` exports it as both. Whether `--kill-at` renamed
/// any.
fn export_rename(name: &[u8], stdcall: StdcallExports) -> Option<&[u8]> {
    if stdcall.msvc {
        return kill_at(name);
    }
    let name = name.strip_prefix(b"@").unwrap_or(name);
    let at =
        if stdcall.kill_at { name.iter().rposition(|&b| b == b'@') } else { name.iter().position(|&b| b == b'@') }?;
    Some(&name[..at])
}

fn stdcall_names(requests: &mut FxHashMap<BString, ExportRequest>, stdcall: StdcallExports) -> bool {
    if !stdcall.kill_at && !stdcall.add_alias {
        return false;
    }
    if stdcall.add_alias && !stdcall.msvc {
        let aliases: Vec<_> = requests
            .values()
            .filter_map(|request| {
                let name = export_rename(&request.name, StdcallExports { kill_at: false, ..stdcall })?;
                if stdcall.kill_at && export_rename(&request.name, stdcall) == Some(name) {
                    return None;
                }
                let mut alias = request.clone();
                alias.name = BString::from(name);
                alias.ordinal = None;
                alias.renames = None;
                alias.noname = false;
                alias.private = false;
                alias.data = false;
                alias.constant = false;
                Some(alias)
            })
            .collect();
        for alias in aliases {
            requests.entry(alias.name.clone()).or_insert(alias);
        }
        if !stdcall.kill_at {
            return false;
        }
    }
    // GNU ld kills the `@` of a `name == other` export's name, not of
    // `other`.
    let decorated: Vec<BString> =
        requests.keys().filter(|name| export_rename(name, stdcall).is_some()).cloned().collect();
    for name in &decorated {
        let plain = BString::from(export_rename(name, stdcall).expect("listed above"));
        let request =
            if stdcall.kill_at { requests.remove(name).expect("listed above") } else { requests[name].clone() };
        let (ordinal, renames) = if stdcall.kill_at {
            (request.ordinal, request.renames.clone())
        } else {
            // GNU ld's alias is a plain export of the decorated one's target.
            (None, None)
        };
        requests.entry(plain.clone()).or_insert(ExportRequest { name: plain, ordinal, renames, ..request });
    }
    if stdcall.kill_at {
        for request in requests.values_mut() {
            if !request.forwarder
                && export_rename(&request.target, stdcall).is_some()
                && (stdcall.msvc || request.renames.as_ref().is_none_or(|r| r.mangled_from.is_none()))
            {
                request.renames.get_or_insert_default().killed = true;
            }
        }
    }
    stdcall.kill_at && !decorated.is_empty()
}

#[cfg(test)]
mod tests;
