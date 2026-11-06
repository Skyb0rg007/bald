//! MinGW ld.lld has its own option table, separate from GNU PE and ELF.
use anyhow::{Result, bail};
use bald_args_diagnostics::Diagnostics;
use bald_args_pe_options::slash;
use bald_args_state::ParseState;
use bald_driver_options::Driver;

pub fn forward_options(
    options: Vec<String>,
    state: &mut ParseState<'_>,
    diagnostics: &Diagnostics,
    flags: &mut slash::Flags,
) -> Result<()> {
    let mut options = options.into_iter().map(|text| &*Box::leak(text.into_boxed_str()));
    while let Some(option) = options.next() {
        if !option.starts_with(['-', '/']) || slash::is_nested_absolute_path(option) {
            state.input.push_file(option);
        } else if !slash::handle(option, state, diagnostics, flags)?
            && !bald_args_lto::handle(option, &mut options, state, true)?
        {
            if option.starts_with('-') && bald_driver_options::validate(Driver::Coff, option).is_none() {
                diagnostics.warn(format_args!("ignoring unknown argument '{option}'"));
            } else {
                slash::check_input(option)?;
                state.input.push_file(option);
            }
        }
    }
    Ok(())
}

/// MinGW appends forwarded lld-link arguments after its translated options.
pub fn finish_xlink(
    options: Vec<String>,
    state: &mut ParseState<'_>,
    diagnostics: &Diagnostics,
    flags: &mut slash::Flags,
) -> Result<()> {
    if options.is_empty() {
        return Ok(());
    }
    bald_args_pe_compat::mingw_guard(&mut state.pe, |warning| diagnostics.warn(format_args!("{warning}")));
    state.pe.mingw_guard = (None, None);
    // The MinGW driver implicitly adds /DEBUG:DWARF, adjusted by -s/-S.
    state.pe.debug_dwarf = !state.common.strip_all && !state.common.strip_debug;
    state.pe.debug_symtab = !state.common.strip_all && (state.pe.pdb.is_none() || state.common.strip_debug);
    let options = if options.iter().any(|option| option.starts_with('@')) {
        let expanded = bald_response::Arguments::from_lld_link_options(&options)?;
        let hash = expanded
            .iter()
            .flat_map(|option| option.bytes().chain([0]))
            .fold(0xcbf2_9ce4_8422_2325u64, |hash, byte| (hash ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3));
        state.common.aux_hash = state.common.aux_hash.rotate_left(5) ^ hash;
        expanded.iter().map(str::to_owned).collect()
    } else {
        options
    };
    let debug = options.iter().any(|option| {
        option.split(':').next().is_some_and(|key| key.trim_start_matches(['/', '-']).eq_ignore_ascii_case("debug"))
    });
    forward_options(options, state, diagnostics, flags)?;
    if debug {
        state.common.strip_all = !state.pe.debug_dwarf && !state.pe.debug_symtab;
        state.common.strip_debug = !state.pe.debug_dwarf && state.pe.debug_symtab;
    }
    Ok(())
}

#[derive(Default)]
pub enum BuildId {
    #[default]
    Implicit,
    Enabled,
    Disabled,
    Style(String),
}
impl BuildId {
    pub fn finish(self, default: bool, diagnostics: &bald_args_diagnostics::Diagnostics) -> bool {
        match self {
            Self::Implicit => default,
            Self::Enabled => true,
            Self::Disabled => false,
            Self::Style(style) => {
                diagnostics.warn(format_args!("unsupported build id hashing: {style}, using default hashing."));
                true
            }
        }
    }
}

pub fn handle(arg: &str, original: &str, build_id: &mut BuildId) -> Result<bool> {
    if arg == "--build-id" {
        *build_id = BuildId::Enabled;
        return Ok(true);
    }
    if let Some(style) = arg.strip_prefix("--build-id=") {
        *build_id = if style == "none" { BuildId::Disabled } else { BuildId::Style(style.to_owned()) };
        return Ok(true);
    }
    let name = arg.split('=').next().unwrap_or(arg);
    let original_name = original.split('=').next().unwrap_or(original);
    if matches!(name, "--start-group" | "--end-group" | "-(" | "-)" | "--full-shutdown") {
        return Ok(true);
    }
    let refused = |name| {
        matches!(
            name,
            "--defsym"
                | "--disable-large-address-aware"
                | "-M"
                | "--print-map"
                | "--allow-shlib-undefined"
                | "--no-isolation"
                | "--no-bind"
                | "--forceinteg"
                | "--wdmdriver"
                | "--exclude-libs"
                | "--trace"
                | "--trace-symbol"
                | "--Bshareable"
                | "--color-diagnostics"
                | "--no-color-diagnostics"
                | "--time-trace"
                | "--add-stdcall-alias"
        )
    };
    if refused(name) || refused(original_name) {
        bail!("unknown argument: {original}");
    }
    if let Some(option) = arg.strip_prefix("--plugin-opt=").or_else(|| arg.strip_prefix("-plugin-opt=")) {
        let known = option.starts_with('-')
            || option.ends_with("lto-wrapper")
            || matches!(option, "emit-asm" | "emit-llvm" | "disable-verify" | "save-temps" | "thinlto")
            || ["O", "mcpu=", "jobs=", "cache-dir=", "cache-policy=", "lto-partitions=", "lto-wrapper="]
                .iter()
                .any(|prefix| option.starts_with(prefix));
        if !known {
            bail!("unknown plugin option '{option}'");
        }
    }
    Ok(false)
}
