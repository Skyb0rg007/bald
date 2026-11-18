//! The lifecycle and flag entries of `.dynamic`: DT_INIT, DT_FINI and
//! their arrays, and DT_FLAGS/DT_FLAGS_1.

pub mod table;

use bald_elf_types::{
    DF_1_INITFIRST, DF_1_NODELETE, DF_1_NOOPEN, DF_1_NOW, DF_1_PIE, DF_BIND_NOW, DF_STATIC_TLS, DF_SYMBOLIC, SHF_ALLOC,
    SHT_PROGBITS,
};
use bald_got_types::{GotEntry, GotTable};
use bald_input_types::GlobalId;
use bald_layout_merge_types::OutputSectionId;
use bald_layout_script_types::OutSecs;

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
            Definition::Section(_) | Definition::Absolute { .. } => true,
            Definition::LinkerDefined => global.rank != RANK_UNDEF,
            Definition::Common { .. }
            | Definition::WeakUndef
            | Definition::DeferredUndef
            | Definition::Dynamic { .. }
            | Definition::DiscardedCommon { .. } => false,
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

/// DT_FLAGS and DT_FLAGS_1.
pub fn configure_dynamic_flags(
    got: &GotTable,
    (shared, pie, lld, arch): (bool, bool, bool, bald_elf_types::Arch),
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
    // GNU's AArch64 backend does not set DF_STATIC_TLS, even for IE slots;
    // its LoongArch and SH backends set it for any position-independent
    // output (`bfd_link_pic`), a PIE included.
    let gnu_pic = !lld
        && matches!(
            arch,
            bald_elf_types::Arch::LoongArch64
                | bald_elf_types::Arch::LoongArch32
                | bald_elf_types::Arch::Sh4
                | bald_elf_types::Arch::Sh4Be
        );
    if (shared || pie && gnu_pic)
        && (lld || !arch.is_aarch64())
        && !got.only_indexed_addresses()
        && got.entries.iter().any(|(entry, _)| matches!(entry, GotEntry::TpOff(_) | GotEntry::NegTpOff(_)))
    {
        flags |= DF_STATIC_TLS;
    }
    // `-z initfirst`, `-z nodelete` and `-z nodlopen` describe a library
    // being loaded: GNU ld drops them from an executable, a PIE included;
    // LLD 23 retains the requested bits for every dynamic output.
    let dt_flags_1 = match shared || lld {
        true => dt_flags_1,
        false => dt_flags_1 & !(DF_1_INITFIRST | DF_1_NODELETE | DF_1_NOOPEN),
    };
    let flags_1 =
        (u64::from(pie && !shared) * DF_1_PIE) | (u64::from(flags & DF_BIND_NOW != 0) * DF_1_NOW) | dt_flags_1;
    (flags | dt_flags, flags_1)
}

pub fn configure_interpreter(
    outsecs: &mut OutSecs,
    has_dsos: bool,
    shared: bool,
    interp: &str,
) -> Option<OutputSectionId> {
    if !shared && has_dsos && !interp.is_empty() {
        let section = outsecs.get_sec(b".interp", SHF_ALLOC, SHT_PROGBITS);
        outsecs.secs[section].size = interp.len() as u64 + 1;
        outsecs.secs[section].set_generated_alignment(1);
        Some(section)
    } else {
        None
    }
}

/// LLD's explicit interpreter is retained even without dynamic symbols.
pub fn configure_static_interpreter(
    outsecs: &mut bald_layout_script_types::OutSecs,
    requested: bool,
    interp: &str,
    script: Option<&bald_script_sections::Sections>,
) {
    if requested
        && !script.is_some_and(|script| {
            script.place(script.linker_file(), b".interp", bald_elf_types::SHF_ALLOC)
                == Some(bald_script_sections::Place::Discard)
        })
    {
        configure_interpreter(outsecs, true, false, interp);
    }
}

/// Whether an input-owned `.interp` suppresses the generated interpreter.
pub fn interpreter_has_inputs(outsecs: &OutSecs, placements: &[&mut [bald_layout_placement::Placement]]) -> bool {
    outsecs.by_name.get(b".interp".as_slice()).is_some_and(|&section| {
        outsecs.secs[section].size > 0
            || placements.iter().any(|file| file.iter().any(|p| p.out_sec.output_section() == Some(section)))
    })
}
