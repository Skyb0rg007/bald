use bald_args_pe::PeArgs;

/// The configured PE target retained in a MinGW driver's program name.
pub fn program_machine(program: Option<&std::ffi::OsStr>) -> Option<u16> {
    let name = bald_args_spelling::program::target(program)?;
    if !name.contains("mingw32") && !name.contains("cygwin") {
        return None;
    }
    Some(match name.split('-').next()? {
        "i386" | "i486" | "i586" | "i686" => 0x14c,
        "x86_64" | "amd64" => 0x8664,
        "aarch64" | "arm64" => 0xaa64,
        _ => return None,
    })
}

include!(concat!(env!("OUT_DIR"), "/long_options.rs"));

/// The long options GNU ld's PE emulations add (`ld/emultempl/pep.em`),
/// with `out-implib`.
pub fn long_options() -> impl Iterator<Item = &'static str> + Clone {
    LONG_OPTIONS.iter().map(|&(at, len)| &NAMES[usize::from(at)..usize::from(at) + usize::from(len)])
}

fn long_option_name(name: &str) -> bool {
    LONG_OPTIONS
        .binary_search_by(|&(at, len)| NAMES[usize::from(at)..usize::from(at) + usize::from(len)].cmp(name))
        .is_ok()
}

/// Whether the command line selects a PE emulation, as GNU ld decides
/// before it parses any option: `-m i386pep` (or `i386pe`, or ld.lld's
/// `arm64pe`) anywhere, or a
/// MinGW linker's name (`x86_64-w64-mingw32-ld`), whose default it is.
pub fn emulation(
    program: Option<&std::ffi::OsStr>,
    argv: &[&str],
    default_pe: bool,
    environment: Option<&str>,
) -> bool {
    let pe = |name: &str| matches!(name, "i386pep" | "i386pe" | "arm64pe" | "thumb2pe");
    let default = default_pe || environment.map_or_else(|| program_machine(program).is_some(), pe);
    if !argv.iter().any(
        |arg| {
            if default { arg.starts_with("-m") } else { pe(arg) || arg.strip_prefix("-m").is_some_and(pe) }
        },
    ) {
        return default;
    }
    let mut selected = None;
    let lld = program.is_some_and(bald_args_spelling::names_ld_lld);
    let driver = bald_driver_options::Driver::for_program(program, default, lld);
    let mut options = bald_driver_options::scan::Options::new(argv, driver);
    while let Some((arg, values)) = options.next() {
        if arg == "-m" {
            selected = values.first().copied();
            if lld {
                break;
            }
        } else if !lld && let Some(name) = bald_args_spelling::scan::joined_emulation(arg) {
            selected = Some(name);
        } else {
            continue;
        }
        options.set_driver(bald_driver_options::Driver::for_program(program, selected.map_or(default, pe), false));
    }
    selected.map_or(default, pe)
}

/// `--name[=value]` for a one-dash `-name[=value]` naming one of the PE
/// emulation's long options. GNU ld reads options with getopt_long_only,
/// which tries a one-dash word as a long option before splitting it into
/// short ones: `-heap 0x200000` is `--heap`, not `-h eap`.
pub fn long_option(arg: &str) -> Option<String> {
    let rest = arg.strip_prefix('-').filter(|rest| !rest.starts_with('-'))?;
    let name = rest.split_once('=').map_or(rest, |(name, _)| name);
    long_option_name(name).then(|| format!("-{arg}"))
}

/// Take one of GNU ld's PE image header switches. Each sets or clears its
/// DllCharacteristics bit, and some the base relocations, falling through
/// as `pep.em` does: `--high-entropy-va` implies `--dynamicbase`, which
/// implies `--enable-reloc-section`; `--disable-reloc-section` implies
/// `--disable-dynamicbase`, which implies `--disable-high-entropy-va`.
pub fn header_switch(arg: &str, pe: &mut PeArgs) -> bool {
    let relocations = |pe: &mut PeArgs| pe.fixed = false;
    match arg {
        "--high-entropy-va" => {
            pe.high_entropy_va = true;
            pe.dynamic_base = Some(true);
            relocations(pe);
        }
        "--dynamicbase" => {
            pe.dynamic_base = Some(true);
            relocations(pe);
        }
        "--enable-reloc-section" => relocations(pe),
        "--disable-reloc-section" => {
            pe.fixed = true;
            pe.dynamic_base = Some(false);
            pe.high_entropy_va = false;
        }
        "--disable-dynamicbase" | "--no-dynamicbase" => {
            pe.dynamic_base = Some(false);
            pe.high_entropy_va = false;
        }
        "--disable-high-entropy-va" | "--no-high-entropy-va" => pe.high_entropy_va = false,
        "--nxcompat" | "--disable-nxcompat" | "--no-nxcompat" => pe.nx_compat = arg == "--nxcompat",
        "--tsaware" | "--disable-tsaware" => {
            pe.terminal_server_aware = Some(arg == "--tsaware");
        }
        "--no-seh" | "--disable-no-seh" => pe.no_seh = arg == "--no-seh",
        "--no-isolation" | "--disable-no-isolation" => {
            pe.allow_isolation = arg != "--no-isolation";
        }
        "--no-bind" | "--disable-no-bind" => pe.allow_bind = arg != "--no-bind",
        "--wdmdriver" | "--disable-wdmdriver" => pe.driver_wdm = arg == "--wdmdriver",
        "--forceinteg" | "--disable-forceinteg" => pe.integrity_check = arg == "--forceinteg",
        "--no-insert-timestamp" => pe.timestamp = 0,
        "--no-default-excludes" => pe.no_default_excludes = true,
        // i386's start of the range, read as strtoul(VALUE, NULL, 0).
        _ if arg.starts_with("--enable-auto-image-base=") => {
            pe.auto_image_base = true;
            pe.auto_image_base_start = Some(strtoul(&arg["--enable-auto-image-base=".len()..]));
        }
        // GNU ld's default; Bald's own writes zero, for reproducible links.
        "--insert-timestamp" => pe.timestamp = now(),
        _ => return false,
    }
    true
}

/// LLD uses a strict unsigned decimal epoch when the environment supplies it.
pub fn source_date_epoch() -> Option<u32> {
    bald_env::get_string(bald_env::Var::SourceDateEpoch)?.parse().ok()
}

/// The time to stamp: `SOURCE_DATE_EPOCH` as GNU ld reads it (strtoll,
/// so a non-numeric value is 0), else now.
fn now() -> u32 {
    match bald_env::get(bald_env::Var::SourceDateEpoch) {
        Some(epoch) => strtoll(&epoch.to_string_lossy()) as u32,
        None => {
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |since| since.as_secs()) as u32
        }
    }
}

/// C's `strtoul(text, NULL, 0)` for an address: `0x` hexadecimal, `0`
/// octal, else decimal, as far as the digits go; 0 without digits.
fn strtoul(text: &str) -> u64 {
    bald_args_spelling::numbers::strtoul(text).0.unwrap_or(0)
}

/// C's `strtoll(text, NULL, 10)`: leading space, a sign and the digits
/// that follow, saturating; 0 without digits.
fn strtoll(text: &str) -> i64 {
    let text = text.trim_start_matches([' ', '\t', '\n', '\r', '\x0b', '\x0c']);
    let (negative, digits) = match text.as_bytes().first() {
        Some(b'-') => (true, &text[1..]),
        Some(b'+') => (false, &text[1..]),
        _ => (false, text),
    };
    let mut value: i64 = 0;
    for digit in digits.bytes().take_while(u8::is_ascii_digit) {
        let digit = i64::from(digit - b'0');
        value = if negative {
            value.saturating_mul(10).saturating_sub(digit)
        } else {
            value.saturating_mul(10).saturating_add(digit)
        };
    }
    value
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negative_header_aliases_preserve_switch_order() {
        for name in ["dynamicbase", "nxcompat", "high-entropy-va"] {
            let mut alias = PeArgs::default();
            let mut disable = PeArgs::default();
            for pe in [&mut alias, &mut disable] {
                header_switch("--high-entropy-va", pe);
                header_switch("--nxcompat", pe);
            }
            assert!(header_switch(&format!("--no-{name}"), &mut alias));
            assert!(header_switch(&format!("--disable-{name}"), &mut disable));
            assert_eq!(
                (alias.dynamic_base, alias.high_entropy_va, alias.nx_compat, alias.fixed),
                (disable.dynamic_base, disable.high_entropy_va, disable.nx_compat, disable.fixed)
            );
        }
    }

    #[test]
    fn option_separator_prevents_file_names_from_selecting_an_emulation() {
        assert!(!emulation(None, &["--", "-mi386pep"], false, None));
        assert!(!emulation(None, &["--", "-m", "i386pe"], false, None));
        assert!(emulation(None, &["-m", "i386pep", "--", "file.o"], false, None));
        assert!(emulation(Some("x86_64-w64-mingw32-ld".as_ref()), &["--", "a.o"], false, None));
    }

    #[test]
    fn source_date_epoch_reads_as_strtoll() {
        assert_eq!(strtoll("1700000000"), 1_700_000_000);
        assert_eq!(strtoll("  42abc"), 42);
        assert_eq!(strtoll("abc"), 0);
        assert_eq!(strtoll(""), 0);
        assert_eq!(strtoll("-1"), -1);
        assert_eq!(strtoll("99999999999999999999"), i64::MAX);
    }

    #[test]
    fn one_dash_long_options_are_long_in_a_pe_emulation() {
        assert_eq!(long_option("-heap").as_deref(), Some("--heap"));
        assert_eq!(long_option("-pdb=").as_deref(), Some("--pdb="));
        assert_eq!(long_option("-high-entropy-va").as_deref(), Some("--high-entropy-va"));
        assert_eq!(long_option("--heap"), None);
        assert_eq!(long_option("-hfoo"), None);
        assert_eq!(long_option("-o"), None);
        assert!(emulation(None, &["-m", "i386pep", "a.o"], false, None));
        assert!(emulation(None, &["-mi386pe", "a.o"], false, None));
        assert!(emulation(Some("x86_64-w64-mingw32-ld".as_ref()), &["a.o"], false, None));
        assert!(!emulation(Some("ld".as_ref()), &["-m", "elf_x86_64", "-m"], false, None));
    }

    #[test]
    fn header_switches_fall_through_as_gnu_ld_does() {
        let mut pe = PeArgs::default();
        assert!(header_switch("--disable-dynamicbase", &mut pe));
        assert_eq!((pe.dynamic_base, pe.high_entropy_va), (Some(false), false));
        assert!(!pe.fixed);
        header_switch("--high-entropy-va", &mut pe);
        assert_eq!((pe.dynamic_base, pe.high_entropy_va), (Some(true), true));
        header_switch("--disable-reloc-section", &mut pe);
        assert!(pe.fixed && pe.dynamic_base == Some(false) && !pe.high_entropy_va);
        header_switch("--dynamicbase", &mut pe);
        assert!(!pe.fixed && pe.dynamic_base == Some(true) && !pe.high_entropy_va);
        assert!(!header_switch("--heap", &mut pe));
    }

    #[test]
    fn auto_image_base_takes_a_start_and_default_excludes_can_go() {
        let mut pe = PeArgs::default();
        assert!(header_switch("--enable-auto-image-base=0x60000000", &mut pe));
        assert!(pe.auto_image_base && pe.auto_image_base_start == Some(0x6000_0000));
        assert!(header_switch("--no-default-excludes", &mut pe));
        assert!(pe.no_default_excludes);
        assert_eq!(strtoul("010"), 8);
        assert_eq!(strtoul("123abc"), 123);
        assert_eq!(strtoul("zz"), 0);
    }
}

#[cfg(test)]
mod packed_tests {
    use super::long_options;
    const LONG_OPTIONS: &[&str] = &[
        "add-stdcall-alias",
        "base-file",
        "build-id",
        "compat-implib",
        "disable-auto-image-base",
        "disable-auto-import",
        "disable-dynamicbase",
        "disable-forceinteg",
        "disable-high-entropy-va",
        "disable-long-section-names",
        "disable-no-bind",
        "disable-no-isolation",
        "disable-no-seh",
        "disable-nxcompat",
        "disable-reloc-section",
        "disable-runtime-pseudo-reloc",
        "disable-stdcall-fixup",
        "disable-tsaware",
        "disable-wdmdriver",
        "dll",
        "dll-search-prefix",
        "dynamicbase",
        "enable-auto-image-base",
        "enable-auto-import",
        "enable-extra-pep-debug",
        "enable-long-section-names",
        "enable-reloc-section",
        "enable-runtime-pseudo-reloc",
        "enable-runtime-pseudo-reloc-v1",
        "enable-runtime-pseudo-reloc-v2",
        "enable-stdcall-fixup",
        "exclude-all-symbols",
        "exclude-libs",
        "exclude-modules-for-implib",
        "exclude-symbols",
        "export-all-symbols",
        "file-alignment",
        "forceinteg",
        "heap",
        "high-entropy-va",
        "image-base",
        "insert-timestamp",
        "kill-at",
        "leading-underscore",
        "major-image-version",
        "major-os-version",
        "major-subsystem-version",
        "minor-image-version",
        "minor-os-version",
        "minor-subsystem-version",
        "no-bind",
        "no-default-excludes",
        "no-dynamicbase",
        "no-high-entropy-va",
        "no-insert-timestamp",
        "no-isolation",
        "no-leading-underscore",
        "no-nxcompat",
        "no-seh",
        "nxcompat",
        "out-implib",
        "output-def",
        "pdb",
        "section-alignment",
        "stack",
        "subsystem",
        "support-old-code",
        "tsaware",
        "use-nul-prefixed-import-tables",
        "warn-duplicate-exports",
        "wdmdriver",
    ];
    #[test]
    fn all_pe_prefixes_keep_the_original_ambiguity_and_identity_rules() {
        assert_eq!(long_options().collect::<Vec<_>>(), LONG_OPTIONS);
        for name in LONG_OPTIONS {
            for length in 2..=name.len() {
                for dash in ["-", "--"] {
                    for suffix in ["", "=value"] {
                        let arg = format!("{dash}{}{suffix}", &name[..length]);
                        assert_eq!(
                            bald_args_spelling::gnu_abbreviation_iter(&arg, long_options()),
                            bald_args_spelling::gnu_abbreviation_with(&arg, LONG_OPTIONS),
                            "{arg}"
                        );
                    }
                }
            }
        }
    }
}
