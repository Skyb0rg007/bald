use bald_macho_atoms::{Folds, IcfMode};
use bald_macho_input::MachoObject;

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

pub fn plan(opts: AtomOptions<'_>, objects: &mut [MachoObject], dylib: bool) -> Plan {
    let want_atoms = opts.icf == IcfMode::All || opts.dead_strip;
    if want_atoms {
        bald_macho_atoms::split_atoms(objects);
    }
    let mut folds = if opts.icf == IcfMode::All {
        bald_macho_icf::compute(objects, opts.icf)
    } else {
        Folds::default()
    };
    if want_atoms {
        for (atom, representative) in bald_macho_icf::fold_literals(objects) {
            folds.entry(atom).or_insert(representative);
        }
    }
    let live = opts.dead_strip.then(|| {
        let mut roots: Vec<Vec<u8>> = [
            format!("_{}", opts.entry),
            "_main".to_string(),
            opts.entry.to_string(),
            "main".to_string(),
        ]
        .iter()
        .map(|name| name.as_bytes().to_vec())
        .collect();
        if let Some(init) = opts.init {
            roots.push(init.as_bytes().to_vec());
        }
        roots.extend(
            opts.aliases
                .iter()
                .map(|(real, _)| real.as_bytes().to_vec()),
        );
        bald_macho_live::compute(objects, &roots, dylib)
    });
    if let Some(live) = &live {
        bald_macho_icf::prune_eh_frame(objects, live);
    }
    Plan { folds, live }
}
