//! The lifecycle and flag entries of `.dynamic`: DT_INIT, DT_FINI and
//! their arrays, and DT_FLAGS/DT_FLAGS_1.

use bald_elf_types::{
    Arch, DF_1_INITFIRST, DF_1_NODELETE, DF_1_NOOPEN, DF_1_NOW, DF_1_PIE, DF_BIND_NOW,
    DF_STATIC_TLS, DF_SYMBOLIC,
};
use bald_layout_merge_types::OutputSectionId;
use bald_layout_script_types::OutSecs;
use bald_layout_types::{GotEntry, GotTable};
use bald_resolve_types::{Definition, Resolution};

/// The sections and symbols DT_INIT, DT_FINI and their arrays name.
pub struct InitFiniLayout {
    pub init: Option<OutputSectionId>,
    pub fini: Option<OutputSectionId>,
    pub init_name: Option<Vec<u8>>,
    pub fini_name: Option<Vec<u8>>,
    pub init_array: Option<OutputSectionId>,
    pub fini_array: Option<OutputSectionId>,
    /// An executable's `.preinit_array`; a shared library may not have one.
    pub preinit_array: Option<OutputSectionId>,
}

impl InitFiniLayout {
    /// How many `.dynamic` entries these take.
    pub fn tag_count(&self) -> u64 {
        u64::from(self.init_name.is_some() || self.init.is_some())
            + u64::from(self.fini_name.is_some() || self.fini.is_some())
            + u64::from(self.init_array.is_some()) * 2
            + u64::from(self.fini_array.is_some()) * 2
            + u64::from(self.preinit_array.is_some()) * 2
    }
}

/// DT_INIT and DT_FINI name the `-init`/`-fini` symbols when given (and are
/// left out if nothing defines them), else the `.init`/`.fini` sections. ppc64 ELFv1's loader calls
/// them through descriptors, so there they name `_init`'s and `_fini`'s by
/// default, as GNU ld and mold do, and never a section, whose first bytes
/// are code.
pub fn configure_init_fini(
    outsecs: &OutSecs,
    resolution: &Resolution,
    init: Option<&str>,
    fini: Option<&str>,
    arch: Arch,
) -> InitFiniLayout {
    let v1 = arch == Arch::Ppc64V1;
    let (init, fini) = (
        init.or(v1.then_some("_init")),
        fini.or(v1.then_some("_fini")),
    );
    let find = |name: &[u8]| outsecs.by_name.get(name).copied();
    let init_sec = find(b".init").filter(|_| !v1);
    let fini_sec = find(b".fini").filter(|_| !v1);
    let init_array = find(b".init_array");
    let fini_array = find(b".fini_array");
    let preinit_array = find(b".preinit_array");

    let defined_symbol = |name: Option<&str>| {
        let name = name?;
        matches!(
            resolution.lookup(name.as_bytes())?.def,
            Definition::Section(_) | Definition::Absolute(_)
        )
        .then(|| name.as_bytes().to_vec())
    };
    // `-init`/`-fini` naming a symbol nothing defines leaves the tag out,
    // as GNU ld and lld do, rather than falling back to `.init`/`.fini`.
    InitFiniLayout {
        init: init_sec.filter(|_| init.is_none()),
        fini: fini_sec.filter(|_| fini.is_none()),
        init_name: defined_symbol(init),
        fini_name: defined_symbol(fini),
        init_array,
        fini_array,
        preinit_array,
    }
}

/// DT_FLAGS and DT_FLAGS_1.
pub fn configure_dynamic_flags(
    got: &GotTable,
    shared: bool,
    pie: bool,
    bind_now: bool,
    symbolic: bool,
    dt_flags: u64,
    dt_flags_1: u64,
) -> (u64, u64) {
    let mut flags = 0;
    if bind_now {
        flags |= DF_BIND_NOW;
    }
    if symbolic {
        flags |= DF_SYMBOLIC;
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
