//! The lifecycle and flag entries of `.dynamic`: DT_INIT, DT_FINI and
//! their arrays, and DT_FLAGS/DT_FLAGS_1.

use bald_elf_types::{
    DF_1_INITFIRST, DF_1_NODELETE, DF_1_NOOPEN, DF_1_NOW, DF_1_PIE, DF_BIND_NOW, DF_STATIC_TLS,
    DF_SYMBOLIC,
};
use bald_input_types::GlobalId;
use bald_layout_merge_types::OutputSectionId;
use bald_layout_script_types::OutSecs;
use bald_layout_types::{GotEntry, GotTable};
use bald_resolve_types::{Definition, RANK_UNDEF, Resolution};

/// The sections and symbols DT_INIT, DT_FINI and their arrays name.
pub struct InitFiniLayout {
    pub init_symbol: Option<GlobalId>,
    pub fini_symbol: Option<GlobalId>,
    pub init_array: Option<OutputSectionId>,
    pub fini_array: Option<OutputSectionId>,
    /// An executable's `.preinit_array`; a shared library may not have one.
    pub preinit_array: Option<OutputSectionId>,
}

impl InitFiniLayout {
    /// How many `.dynamic` entries these take.
    pub fn tag_count(&self) -> u64 {
        u64::from(self.init_symbol.is_some())
            + u64::from(self.fini_symbol.is_some())
            + u64::from(self.init_array.is_some()) * 2
            + u64::from(self.fini_array.is_some()) * 2
            + u64::from(self.preinit_array.is_some()) * 2
    }
}

/// DT_INIT and DT_FINI name the `-init`/`-fini` symbols, defaulting to
/// `_init`/`_fini`, as in GNU ld and lld. A section with the conventional
/// name need not begin at that symbol, or define it at all. ELFv1's symbols
/// name function descriptors rather than code, with the same lookup rule.
pub fn configure_init_fini(
    outsecs: &OutSecs,
    resolution: &Resolution,
    init: Option<&str>,
    fini: Option<&str>,
) -> InitFiniLayout {
    let find = |name: &[u8]| outsecs.by_name.get(name).copied();
    let init_array = find(b".init_array");
    let fini_array = find(b".fini_array");
    let preinit_array = find(b".preinit_array");

    let defined_symbol = |name: &str| {
        let id = resolution.lookup_idx(name.as_bytes())?;
        let global = &resolution.globals[id.index()];
        // Script assignments and --defsym aliases receive their addresses
        // during layout. Their ranked definitions already have stable IDs.
        (match global.def {
            Definition::Section(_) | Definition::Absolute(_) => true,
            Definition::LinkerDefined => global.rank != RANK_UNDEF,
            _ => false,
        })
        .then_some(id)
    };
    // An undefined hook leaves the tag out, including the default spelling.
    InitFiniLayout {
        init_symbol: defined_symbol(init.unwrap_or("_init")),
        fini_symbol: defined_symbol(fini.unwrap_or("_fini")),
        init_array,
        fini_array,
        preinit_array,
    }
}

/// DT_SYMBOLIC's tag.
pub const DT_SYMBOLIC: i64 = 16;
/// Not a DT_FLAGS bit: GNU ld's -Bsymbolic writes DT_SYMBOLIC beside
/// DF_SYMBOLIC (ld.lld only DF_SYMBOLIC). `split_dt_flags` takes it out.
pub const DT_SYMBOLIC_REQUESTED: u64 = 1 << 63;

/// How the DT_FLAGS word of `configure_dynamic_flags` is written: whether
/// DT_SYMBOLIC and DT_BIND_NOW entries come with it, and the DT_FLAGS value
/// left (0 = no entry). Under --disable-new-dtags (`legacy`) DF_BIND_NOW is
/// a DT_BIND_NOW of its own, and GNU ld's DF_SYMBOLIC only DT_SYMBOLIC.
pub fn split_dt_flags(dt_flags: u64, legacy: bool) -> (bool, bool, u64) {
    let symbolic = dt_flags & DT_SYMBOLIC_REQUESTED != 0;
    let bind_now = legacy && dt_flags & DF_BIND_NOW != 0;
    let mut flags = dt_flags & !DT_SYMBOLIC_REQUESTED;
    if legacy {
        flags &= !(DF_BIND_NOW | (u64::from(symbolic) * DF_SYMBOLIC));
    }
    (symbolic, bind_now, flags)
}

/// The `.dynamic` entries `split_dt_flags` writes.
pub fn dt_flags_entries(dt_flags: u64, legacy: bool) -> u64 {
    let (symbolic, bind_now, flags) = split_dt_flags(dt_flags, legacy);
    u64::from(symbolic) + u64::from(bind_now) + u64::from(flags != 0)
}

/// DT_FLAGS and DT_FLAGS_1. `symbolic` is -Bsymbolic and whether the link
/// is ld.lld's.
pub fn configure_dynamic_flags(
    got: &GotTable,
    shared: bool,
    pie: bool,
    bind_now: bool,
    (symbolic, lld): (bool, bool),
    dt_flags: u64,
    dt_flags_1: u64,
) -> (u64, u64) {
    let mut flags = 0;
    if bind_now {
        flags |= DF_BIND_NOW;
    }
    if symbolic {
        flags |= DF_SYMBOLIC | (u64::from(!lld) * DT_SYMBOLIC_REQUESTED);
    }
    if shared
        && got
            .entries
            .iter()
            .any(|(entry, _)| matches!(entry, GotEntry::TpOff(_) | GotEntry::NegTpOff(_)))
    {
        flags |= DF_STATIC_TLS;
    }
    // `-z initfirst`, `-z nodelete` and `-z nodlopen` describe a library
    // being loaded: GNU ld drops them from an executable, a PIE included.
    let dt_flags_1 = match shared {
        true => dt_flags_1,
        false => dt_flags_1 & !(DF_1_INITFIRST | DF_1_NODELETE | DF_1_NOOPEN),
    };
    let flags_1 = (u64::from(pie && !shared) * DF_1_PIE)
        | (u64::from(flags & DF_BIND_NOW != 0) * DF_1_NOW)
        | dt_flags_1;
    (flags | dt_flags, flags_1)
}
