use bald_macho_atoms::{Folds, IcfMode};
use bald_macho_input::MachoObject;
use bald_macho_names::{NameTable, ObjectNames};

pub struct Plan {
    pub folds: Folds,
    pub live: Option<bald_macho_live::LiveSections>,
}

#[derive(Clone, Copy)]
pub struct AtomOptions<'a> {
    pub icf: IcfMode,
    pub dead_strip: bool,
    pub entry: &'a str,
    pub init: Option<&'a str>,
    pub aliases: &'a [(String, String)],
}

/// What atom splitting yields before names are known: the literal folds,
/// and for dead stripping the unwind edges. Both only read the split atoms.
pub struct Split {
    pub literal_folds: Folds,
    pub unwind_edges: Option<bald_macho_live::UnwindEdges>,
}

/// Split atoms when ICF or dead stripping wants them.
pub fn split(opts: AtomOptions<'_>, objects: &mut [MachoObject]) -> Split {
    if !opts.dead_strip && opts.icf == IcfMode::Deduplicate {
        bald_macho_atoms::split_auto_hidden_functions(objects);
        return Split {
            literal_folds: Folds::default(),
            unwind_edges: None,
        };
    }
    let want_atoms = opts.icf.folds_code() || opts.dead_strip;
    if !want_atoms {
        return Split {
            literal_folds: Folds::default(),
            unwind_edges: None,
        };
    }
    bald_macho_atoms::split_atoms(objects);
    Split {
        literal_folds: bald_macho_literal_fold::fold_literals(objects),
        unwind_edges: opts
            .dead_strip
            .then(|| bald_macho_live::unwind_edges(objects)),
    }
}

pub fn plan(
    opts: AtomOptions<'_>,
    objects: &mut [MachoObject],
    split: Split,
    dylib: bool,
    names: &NameTable,
    object_names: &ObjectNames,
) -> Plan {
    let mut folds = if opts.icf.folds_code() {
        bald_macho_icf::compute(objects, opts.icf, object_names)
    } else {
        Folds::default()
    };
    for (atom, representative) in split.literal_folds {
        folds.entry(atom).or_insert(representative);
    }
    let live = split.unwind_edges.map(|edges| {
        let prefixed_entry = format!("_{}", opts.entry);
        let mut roots: Vec<&[u8]> = vec![
            prefixed_entry.as_bytes(),
            b"_main",
            opts.entry.as_bytes(),
            b"main",
        ];
        if let Some(init) = opts.init {
            roots.push(init.as_bytes());
        }
        roots.extend(opts.aliases.iter().map(|(real, _)| real.as_bytes()));
        bald_macho_live::compute_with_edges(objects, &roots, dylib, (names, object_names), edges)
    });
    if let Some(live) = &live {
        bald_macho_eh_prune::prune_eh_frame(objects, |atom| live.get(atom).unwrap_or(true));
    }
    Plan { folds, live }
}
