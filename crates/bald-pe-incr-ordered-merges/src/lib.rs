//! Whether an incremental link's output-section merges keep the ordered
//! coordinates its patch state relies on.

use bald_coff::CoffObject;
use bald_coff_types::{IMAGE_SCN_CNT_CODE, IMAGE_SCN_MEM_EXECUTE};
use bald_pe_write_prepare::Prepared;
use rayon::prelude::*;

// A native data registry has an ordered-group proof even when several such
// namespaces share an output. Loader-owned tables and executable storage do
// not gain admission through this path.
fn ordered_registry(
    prepared: &Prepared<'_>,
    objects: &[CoffObject<'_>],
    name: &[u8],
    target: usize,
    owners: &[u32],
) -> bool {
    // Callback rows already carry an ordered proof even with one subsection;
    // the target may also hold ordinary data or reserved capacity.
    let crt = name == b".CRT" && prepared.outsecs[target].name == b".rdata";
    if matches!(name, b".idata" | b".didat" | b".edata" | b".00cfg" | b".pdata" | b".tls")
        || name == b".CRT" && !crt
        || prepared.outsecs[target].chars & IMAGE_SCN_MEM_EXECUTE != 0
    {
        return false;
    }
    // Per object with such a section (`owners`, in order): none outside the
    // registry, its first row's section, and whether another follows.
    let rows = owners.par_iter().map(|&owner| {
        let (object, placements) = (&objects[owner as usize], &prepared.placements[owner as usize]);
        let mut first: Option<(&[u8], bool)> = None;
        for (si, placement) in placements.iter().enumerate().filter(|(_, p)| !p.dropped && !p.folded) {
            let section = object.section_name_at(si);
            if bald_pe_write_plan::canonical(section) != name {
                continue;
            }
            if placement.out.index() != target
                || object.sections[si].characteristics & (IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE) != 0
                || if crt {
                    !bald_coff_types::section_family::is_crt_table(section)
                } else {
                    bald_pe_incr_refs::policy::group_of(section) != Some(name)
                }
            {
                return None;
            }
            let row = first.get_or_insert((section, false));
            row.1 |= row.0 != section;
        }
        Some(first)
    });
    let Some(rows) = rows.collect::<Option<Vec<_>>>() else { return false };
    let mut rows = rows.into_iter().flatten();
    rows.next().is_some_and(|(first, joined)| crt || joined || rows.any(|(other, joined)| joined || other != first))
}

/// Admit generated directories tracked by image coordinates, native ordered
/// registries, and special namespaces renamed into empty storage.
/// Input-owned loader directories stay guarded.
pub fn ordered_renames(prepared: &Prepared<'_>, objects: &[CoffObject<'_>], gnu_tables: bool) -> bool {
    let mut targets = std::collections::BTreeSet::new();
    // The inputs' canonical section names, gathered once: Debug links have
    // millions of sections, and each merge below would otherwise scan them.
    let names = std::cell::OnceCell::new();
    let names = || names.get_or_init(|| input_names(objects));
    for (source, merged) in prepared.merged.iter().enumerate() {
        let Some(merged) = merged else {
            continue;
        };
        let name = prepared.outsecs[source].name.as_slice();
        // These ordinary input aliases are already represented by the
        // recorder's contribution coordinates and `merges` table. Deferring
        // their placement must not disable the native proof that an eager
        // default merge produced (including the empty .bss every object has).
        let target = prepared.outsecs[merged.target.index()].name.as_slice();
        // So are the C runtime's guard pointers, which every MSVC-CRT image
        // merges; a patch never changes an object that contributes them.
        if (name == b".bss" && target == b".data")
            || (name == b".xdata" && target == b".rdata")
            || (name == b".00cfg" && target == b".rdata")
        {
            continue;
        }
        if !gnu_tables && target == b".rdata" && synthetic_runtime_list(prepared, names(), source, name) {
            continue;
        }
        // GNU's default runtime lists retain fixed geometry through the input
        // invariant checks; their sentinels remain outside input-owned slots.
        // GNU CRT shape changes require script-symbol replay; the ordered
        // proof rejects those edits while retaining ordinary body patches.
        if gnu_tables
            && prepared.outsecs[merged.target.index()].name == b".rdata"
            && (name == b".CRT"
                || prepared.ctor_list_out.is_some_and(|id| id.index() == source)
                || prepared.dtor_list_out.is_some_and(|id| id.index() == source))
        {
            continue;
        }
        // Image-coordinate proofs cover generated tables without input storage.
        if matches!(name, b".idata" | b".didat" | b".edata") && !names().contains_key(name) {
            continue;
        }
        // Ordinary contributions already keep canonical output coordinates,
        // including zero storage following a transitive .data -> .rdata merge.
        if matches!((name, target), (b".rdata", b".text") | (b".data", b".rdata") | (b".bss", b".rdata")) {
            continue;
        }
        if names()
            .get(name)
            .is_some_and(|owners| ordered_registry(prepared, objects, name, merged.target.index(), owners))
        {
            continue;
        }
        if !matches!(name, b".tls" | b".CRT")
            || prepared.original_size(merged.target) != 0
            || !targets.insert(merged.target.index())
        {
            return false;
        }
        if prepared.placements.par_iter().enumerate().any(|(owner, placements)| {
            placements.iter().enumerate().any(|(si, placement)| {
                !placement.dropped
                    && placement.out == merged.target
                    && bald_pe_write_plan::canonical(objects[owner].section_name_at(si)) != name
            })
        }) {
            return false;
        }
    }
    true
}

/// Every input section's canonical name, kept or not, with the objects
/// that have a section of that name, in order.
fn input_names<'a>(objects: &'a [CoffObject<'a>]) -> rustc_hash::FxHashMap<&'a [u8], Vec<u32>> {
    let mut names = (objects.par_iter().enumerate())
        .fold(rustc_hash::FxHashMap::<&[u8], Vec<u32>>::default, |mut names, (oi, object)| {
            for si in 0..object.sections.len() {
                let owners = names.entry(bald_pe_write_plan::canonical(object.section_name_at(si))).or_default();
                if owners.last() != Some(&(oi as u32)) {
                    owners.push(oi as u32);
                }
            }
            names
        })
        .reduce(rustc_hash::FxHashMap::default, |mut a, b| {
            for (name, owners) in b {
                a.entry(name).or_default().extend(owners);
            }
            a
        });
    names.par_iter_mut().for_each(|(_, owners)| owners.sort_unstable());
    names
}

/// MinGW's generated [-1, 0] arrays have no input-owned entries to replay.
fn synthetic_runtime_list(
    prepared: &Prepared<'_>,
    names: &rustc_hash::FxHashMap<&[u8], Vec<u32>>,
    source: usize,
    name: &[u8],
) -> bool {
    if !matches!(name, b".ctors" | b".dtors") {
        return false;
    }
    let size = if prepared.i386 { 8 } else { 16 };
    if ![prepared.ctor_list_out, prepared.dtor_list_out]
        .into_iter()
        .flatten()
        .any(|id| id.index() == source && prepared.original_size(id) == size)
    {
        return false;
    }
    names.keys().all(|&input| {
        input != name
            && input != &name[..name.len() - 1]
            && !input.strip_prefix(name).is_some_and(|suffix| suffix.starts_with(b"."))
    })
}
