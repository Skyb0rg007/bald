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

pub fn plan(
    opts: AtomOptions<'_>,
    objects: &mut [MachoObject],
    dylib: bool,
    names: &NameTable,
    object_names: &ObjectNames,
) -> Plan {
    let want_atoms = opts.icf == IcfMode::All || opts.dead_strip;
    if want_atoms {
        bald_macho_atoms::split_atoms(objects);
    }
    let mut folds = if opts.icf == IcfMode::All {
        bald_macho_icf::compute(objects, opts.icf, object_names)
    } else {
        Folds::default()
    };
    if want_atoms {
        for (atom, representative) in bald_macho_literal_fold::fold_literals(objects) {
            folds.entry(atom).or_insert(representative);
        }
    }
    let live = opts.dead_strip.then(|| {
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
        bald_macho_live::compute_with_names(objects, &roots, dylib, names, object_names)
    });
    if let Some(live) = &live {
        bald_macho_eh_prune::prune_eh_frame(objects, |atom| live.get(atom).unwrap_or(true));
    }
    Plan { folds, live }
}
