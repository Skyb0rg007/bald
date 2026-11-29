pub mod program;

pub mod numbers;

include!(concat!(env!("OUT_DIR"), "/long_options.rs"));
include!(concat!(env!("OUT_DIR"), "/driver_options.rs"));

/// GNU and lld both accept a long option with one dash or two; bald's arms
/// each spell it one way. This maps the other spelling onto the arm's, value
/// and all. A name in the wrong table turns a working option into "unknown
/// flag".
pub fn canonical_option(arg: &str, lld: bool) -> Option<String> {
    /// Arms spelled with ONE dash: fold `--x` down to `-x`.
    fn to_single(name: &str) -> bool {
        matches!(
            name,
            "assert"
                | "Bstatic"
                | "Bdynamic"
                | "Bshareable"
                | "Bsymbolic"
                | "Bsymbolic-functions"
                | "Bno-symbolic"
                | "Bgroup"
                | "dn"
                | "dy"
                | "call_shared"
                | "non_shared"
                | "pie"
                | "no-pie"
                | "nostdlib"
                | "plugin"
                | "shared"
                | "static"
                | "soname"
                | "init"
                | "fini"
                | "rpath"
                | "rpath-link"
                | "export-dynamic"
                | "EL"
                | "EB"
                | "Ttext"
                | "Tdata"
                | "Tbss"
                | "Ttext-segment"
                | "Trodata-segment"
                | "Tldata-segment"
                | "dT"
                | "Qy"
                | "Ur"
                | "qmagic"
                | "flto"
        )
    }
    /// Arms spelled with TWO dashes: raise `-x` to `--x`, which is how GNU
    /// spells most of these on a real command line.
    fn to_double(name: &str) -> bool {
        matches!(
            name,
            "defsym"
                | "whole-archive"
                | "no-whole-archive"
                | "start-group"
                | "end-group"
                | "as-needed"
                | "no-as-needed"
                | "version-script"
                | "dynamic-list"
                | "gc-sections"
                | "no-gc-sections"
                | "print-map"
                | "strip-all"
                | "strip-debug"
                | "trace"
                | "verbose"
                | "warn-common"
                | "wrap"
                | "exclude-libs"
        // NOT "undefined": ld64 spells `-undefined dynamic_lookup` with one
        // dash and means something else entirely by it.
                | "icf"
                | "build-id"
                | "zero-to-bss"
                | "apply-dynamic-relocs"
                | "no-apply-dynamic-relocs"
                | "check-dynamic-relocations"
                | "no-check-dynamic-relocations"
                | "relocatable-merge-sections"
                | "discard-section"
                | "no-discard-section"
                | "section-order"
                | "section-align"
                | "physical-image-base"
                | "filler"
        // GCC's SPARC driver passes `-relax` whenever it optimizes.
                | "relax"
                | "no-relax"
        // GNU ld's PE emulation options (`-Wl,-kill-at`): ld takes any long
        // option with one dash, and these name no short-option cluster.
                | "add-stdcall-alias"
                | "disable-auto-image-base"
                | "disable-auto-import"
                | "disable-large-address-aware"
                | "disable-long-section-names"
                | "disable-reloc-section"
                | "disable-runtime-pseudo-reloc"
                | "disable-stdcall-fixup"
                | "dll-search-prefix"
                | "enable-auto-image-base"
                | "enable-auto-import"
                | "enable-long-section-names"
                | "enable-reloc-section"
                | "enable-runtime-pseudo-reloc"
                | "enable-runtime-pseudo-reloc-v1"
                | "enable-runtime-pseudo-reloc-v2"
                | "enable-stdcall-fixup"
                | "exclude-all-symbols"
                | "exclude-modules-for-implib"
                | "exclude-symbols"
                | "export-all-symbols"
                | "file-alignment"
                | "force-exe-suffix"
                | "image-base"
                | "kill-at"
                | "large-address-aware"
                | "major-image-version"
                | "major-os-version"
                | "major-subsystem-version"
                | "minor-image-version"
                | "minor-os-version"
                | "minor-subsystem-version"
                | "out-implib"
                | "output-def"
                | "section-alignment"
                | "warn-duplicate-exports"
        )
    }
    /// GNU ld's other long options with a double-dash arm in bald. ld reads
    /// any multi-letter option with one dash as the long option (getopt's
    /// long-only mode), so `-eh-frame-hdr` is `--eh-frame-hdr`, not
    /// `-e h-frame-hdr`. Not listed, as in ld 2.42's lexsup.c: the
    /// EXACTLY_TWO_DASHES options (`architecture`, `format`, `mri-script`,
    /// `omagic`, `no-omagic`, `output`, `oformat`, `undefined-version`,
    /// `export-dynamic-symbol` and `-list`), whose one-dash spellings are
    /// short-option clusters (`-export-dynamic-symbol=x` is the entry
    /// `xport-dynamic-symbol=x`), and any name starting with `l`: ld turns
    /// every `-lNAME` into `--library=NAME` first, so `-library=b` asks for
    /// the library `ibrary=b`.
    fn gnu_long(name: &str) -> bool {
        matches!(
            name,
            "accept-unknown-input-arch"
                | "add-needed"
                | "allow-multiple-definition"
                | "allow-shlib-undefined"
                | "audit"
                | "auxiliary"
                | "base_file"
                | "check-sections"
                | "compat-implib"
                | "compress-debug-sections"
                | "copy-dt-needed-entries"
                | "cref"
                | "ctf-share-types"
                | "ctf-variables"
                | "default-imported-symver"
                | "default-script"
                | "default-symver"
                | "depaudit"
                | "dependency-file"
                | "disable-linker-version"
                | "disable-multiple-abs-defs"
                | "disable-new-dtags"
                | "discard-none"
                | "dll"
                | "dynamic-list-cpp-new"
                | "dynamic-list-cpp-typeinfo"
                | "dynamic-list-data"
                | "eh-frame-hdr"
                | "embedded-relocs"
                | "emit-relocs"
                | "enable-extra-pe-debug"
                | "enable-extra-pep-debug"
                | "enable-linker-version"
                | "enable-new-dtags"
                | "enable-non-contiguous-regions"
                | "enable-non-contiguous-regions-warnings"
                | "entry"
                | "error-execstack"
                | "error-handling-script"
                | "error-rwx-segments"
                | "error-unresolved-symbols"
                | "fatal-warnings"
                | "filter"
                | "force-group-allocation"
                | "gc-keep-exported"
                | "gpsize"
                | "hash-size"
                | "hash-style"
                | "heap"
                | "help"
                | "ignore-unresolved-symbol"
                | "just-symbols"
                | "map-whole-files"
                | "max-cache-size"
                | "nmagic"
                | "no-accept-unknown-input-arch"
                | "no-add-needed"
                | "no-allow-shlib-undefined"
                | "no-check-sections"
                | "no-copy-dt-needed-entries"
                | "no-ctf-variables"
                | "no-define-common"
                | "no-demangle"
                | "no-dynamic-linker"
                | "no-eh-frame-hdr"
                | "no-error-execstack"
                | "no-error-rwx-segments"
                | "no-export-dynamic"
                | "no-fatal-warnings"
                | "no-keep-memory"
                | "no-ld-generated-unwind-info"
                | "no-map-whole-files"
                | "no-print-gc-sections"
                | "no-print-map-discarded"
                | "no-print-map-locals"
                | "no-strip-discarded"
                | "no-undefined-version"
                | "no-warn-execstack"
                | "no-warn-mismatch"
                | "no-warn-rwx-segments"
                | "no-warn-search-mismatch"
                | "no-warnings"
                | "noinhibit-exec"
                | "orphan-handling"
                | "package-metadata"
                | "pic-executable"
                | "pop-state"
                | "print-gc-sections"
                | "print-map-discarded"
                | "print-map-locals"
                | "print-memory-usage"
                | "print-output-format"
                | "print-sysroot"
                | "push-state"
                | "reduce-memory-overheads"
                | "relocatable"
                | "remap-inputs"
                | "remap-inputs-file"
                | "require-defined"
                | "retain-symbols-file"
                | "script"
                | "section-start"
                | "sort-common"
                | "sort-section"
                | "spare-dynamic-tags"
                | "split-by-file"
                | "split-by-reloc"
                | "stack"
                | "strip-discarded"
                | "subsystem"
                | "support-old-code"
                | "sysroot"
                | "target-help"
                | "task-link"
                | "thumb-entry"
                | "trace-symbol"
                | "traditional-format"
                | "unique"
                | "unresolved-symbols"
                | "version"
                | "version-exports-section"
                | "warn-alternate-em"
                | "warn-constructors"
                | "warn-execstack"
                | "warn-execstack-objects"
                | "warn-multiple-gp"
                | "warn-once"
                | "warn-rwx-segments"
                | "warn-section-align"
                | "warn-shared-textrel"
                | "warn-textrel"
                | "warn-unresolved-symbols"
        )
    }
    /// Values attached with `=` whose single-dash arm accepts them that way.
    fn attached_single(name: &str) -> bool {
        matches!(
            name,
            "Ttext"
                | "Tdata"
                | "Tbss"
                | "Ttext-segment"
                | "Trodata-segment"
                | "Tldata-segment"
                | "hash-style"
                | "plugin-opt"
                | "flto"
                | "flto-partition"
                | "fuse-ld"
        )
    }
    if let Some(rest) = arg.strip_prefix("--") {
        let (name, attached) = match rest.split_once('=') {
            Some((name, _)) => (name, true),
            None => (rest, false),
        };
        let fold = if attached { attached_single(name) } else { to_single(name) };
        return fold.then(|| format!("-{rest}"));
    }
    let rest = arg.strip_prefix('-')?;
    let name = rest.split('=').next().unwrap_or(rest);
    // These sets and the generated long-option vocabulary exclude short names.
    if name.len() < 2 {
        return None;
    }
    (to_double(name)
        || gnu_long(name)
        || parsed_long_option(name)
            && (lld || !short_with_one_dash(name))
            && !to_single(name)
            && !attached_single(name)
            && (lld || !matches!(name, "demangle")))
    .then(|| format!("--{rest}"))
}

/// Whether `-name=value` (`one_dash`) or `--name=value` is an option whose
/// arm reads its value as the next word, so the value is split off.
pub fn splits_joined_value(name: &str, one_dash: bool) -> bool {
    /// Value-taking options whose arms read the value from the next argument.
    fn separated_value(name: &str) -> bool {
        matches!(
            name,
            "architecture"
                | "assert"
                | "chroot"
                | "discard-section"
                | "dynamic-linker"
                | "filler"
                | "fini"
                | "gpsize"
                | "init"
                | "library"
                | "library-path"
                | "Map"
                | "mri-script"
                | "no-discard-section"
                | "output"
                | "physical-image-base"
                | "plugin"
                | "section-align"
                | "section-order"
                | "split-stack-adjust-size"
                | "task-link"
                | "version-exports-section"
        )
    }
    separated_value(name) && !(one_dash && short_with_one_dash(name))
}

/// Whether ld reads `-name` with one dash as a short-option cluster rather
/// than the long option `name`: its EXACTLY_TWO_DASHES options, and any
/// `-l...`, which it rewrites to `--library=...` first. `-output=x` is
/// `-o utput=x`.
pub fn short_with_one_dash(name: &str) -> bool {
    fn exactly_two_dashes(name: &str) -> bool {
        matches!(
            name,
            "architecture"
                | "export-dynamic-symbol"
                | "export-dynamic-symbol-list"
                | "format"
                | "mri-script"
                | "no-omagic"
                | "oformat"
                | "omagic"
                | "output"
                | "undefined-version"
        )
    }
    name.starts_with('l') || exactly_two_dashes(name)
}

/// `--demangle[=style]` or `--no-demangle`, with one dash or two: whether
/// to demangle. ld's styles all name a demangler; only `none` turns it off.
/// A bare `-demangle` is left to ld64's arm, which also demangles.
pub fn demangle_option(arg: &str) -> Option<bool> {
    let name = (arg.strip_prefix("--").or_else(|| arg.strip_prefix('-')))?;
    let on = match name {
        "demangle" => true,
        "no-demangle" => false,
        _ => match name.strip_prefix("demangle=")? {
            "none" => false,
            "auto" | "gnu-v3" | "java" | "gnat" | "dlang" | "rust" => true,
            _ => return None,
        },
    };
    Some(on)
}

/// `--name=value` for options whose arm reads the value as the next word.
///
/// getopt accepts the joined spelling for every long option that takes a
/// value, so ld, lld and mold all read `--dynamic-linker=/lib/ld.so` or
/// `--output=a.out`. The arms take the separated form; this adapter splits
/// the joined one and hands the value back as the next argument.
pub struct JoinedValues<'a, 'arg, I> {
    rest: &'a mut I,
    value: Option<&'arg str>,
    lld: bool,
}

impl<'a, 'arg, I: Iterator<Item = &'arg str>> JoinedValues<'a, 'arg, I> {
    pub fn new(rest: &'a mut I, lld: bool) -> Self {
        Self { rest, value: None, lld }
    }

    /// The `-L` directories in the arguments not yet read, which ld.lld
    /// collects before it reads any `-T` script: a script, and what it
    /// INCLUDEs, is searched in every one, given before or after it. ld
    /// searches only those given before, so for ld this is empty.
    pub fn lld_library_dirs(&self) -> Vec<std::path::PathBuf>
    where
        I: Clone,
    {
        let mut argv = self.rest.clone();
        let mut dirs = Vec::new();
        while let Some(arg) = argv.next().filter(|_| self.lld) {
            let dir = match arg {
                "-L" | "--library-path" | "-library-path" => argv.next(),
                _ => {
                    ["-L", "--library-path=", "-library-path="].into_iter().find_map(|prefix| arg.strip_prefix(prefix))
                }
            };
            dirs.extend(dir.map(std::path::PathBuf::from));
        }
        dirs
    }

    /// Retry an expanded option before reading another operand.
    pub fn prepend(&mut self, value: &'arg str) {
        debug_assert!(self.value.is_none());
        self.value = Some(value);
    }

    /// Restore an unread joined operand before retrying the expanded spelling.
    pub fn retry_expanded(&mut self, option: String) -> String {
        match self.value.take() {
            Some(value) => format!("{option}={value}"),
            None => option,
        }
    }

    /// Split an expanded option whose operand still borrows the original argv.
    pub fn split_expanded<'text>(&mut self, arg: &'text str, original: &'arg str) -> &'text str {
        let Some((name, _)) = arg.split_once('=') else { return arg };
        if !splits_joined_value(name.trim_start_matches('-'), false) {
            return arg;
        }
        let Some((_, value)) = original.split_once('=') else { return arg };
        self.value = Some(value);
        name
    }

    /// The option part of a joined `--name=value`, queueing the value as
    /// the next argument; anything else unchanged.
    pub fn split(&mut self, arg: &'arg str) -> &'arg str {
        if arg == "-undefined" && !self.lld {
            if let Some(value) = self.rest.next() {
                self.value = Some(value);
                return if matches!(value, "error" | "dynamic_lookup" | "warning" | "suppress") {
                    "--undefined-treatment"
                } else {
                    "--undefined"
                };
            }
            return arg;
        }
        let dashes = if arg.starts_with("--") { 2 } else { 1 };
        let Some((name, value)) = arg[dashes.min(arg.len())..].split_once('=') else {
            return arg;
        };
        if !splits_joined_value(name, dashes == 1 && !self.lld) {
            return arg;
        }
        self.value = Some(value);
        &arg[..dashes + name.len()]
    }
}

impl<'arg, I: Iterator<Item = &'arg str>> Iterator for JoinedValues<'_, 'arg, I> {
    type Item = &'arg str;

    fn next(&mut self) -> Option<&'arg str> {
        self.value.take().or_else(|| self.rest.next())
    }
}

/// Whether `arg` is an option ld.lld takes and neither GNU ld nor gold
/// does: a command line written for ld.lld (Chrome's, from clang).
pub fn lld_only_option(arg: &str) -> bool {
    let Some(long) = arg.strip_prefix('-') else {
        return false;
    };
    let name = long.split_once('=').map_or(long, |(name, _)| name);
    if let Some(name) = name.strip_prefix('-')
        && ["lto-", "no-lto-", "thinlto-"].iter().any(|prefix| name.starts_with(prefix))
    {
        return true;
    }
    matches!(
        name.trim_start_matches('-'),
        "mllvm"
            | "pack-dyn-relocs"
            | "color-diagnostics"
            | "no-color-diagnostics"
            | "ignore-function-address-equality"
            | "ignore-data-address-equality"
            | "warn-backrefs"
            | "warn-backrefs-exclude"
            | "why-extract"
            | "symbol-ordering-file"
            | "fortran-common"
            | "no-fortran-common"
            | "shuffle-sections"
            | "use-android-relr-tags"
            | "save-temps"
    )
}

/// Split LLVM's auto-sensed integer radix from its digits. Sign validation and
/// numeric width belong to the caller; a leading zero selects octal.
pub fn auto_radix_digits(text: &str) -> (u32, &str) {
    for (prefix, radix) in [("0x", 16), ("0X", 16), ("0b", 2), ("0B", 2), ("0o", 8)] {
        if let Some(digits) = text.strip_prefix(prefix) {
            return (radix, digits);
        }
    }
    if text.len() > 1
        && let Some(digits) = text.strip_prefix('0')
    {
        (8, digits)
    } else {
        (10, text)
    }
}

/// Whether `program` was run as ld.lld (or a versioned `ld.lld-18`), with
/// or without Windows' `.exe`, which lld drops in any case before reading
/// its name. (`file_stem` would leave `ld` of `ld.lld`.)
pub fn names_ld_lld(program: &std::ffi::OsStr) -> bool {
    program::flavor(Some(program)) == Some(program::Flavor::Elf)
}

/// Whether `program` is GNU ld's own name, `ld.bfd` (or a `<target>-ld.bfd`).
fn names_ld_bfd(program: &std::ffi::OsStr) -> bool {
    program::name(Some(program)).is_some_and(|name| name == "ld.bfd" || name.ends_with("-ld.bfd"))
}

/// The ELF personality a caller chose: `Some(true)` for LLD's linking
/// behaviour, `Some(false)` for GNU ld's, `None` for the default. The
/// `--personality=` option wins, then the names `ld.lld` and `ld.bfd`,
/// then the `BALD_PERSONALITY` environment variable.
pub fn requested_personality(program: Option<&std::ffi::OsStr>, argv: &[&str]) -> Result<Option<bool>, String> {
    let value = |text: &str, source: &str| match text {
        "lld" => Ok(true),
        "gnu" => Ok(false),
        _ => Err(format!("unknown {source} '{text}' (expected 'gnu' or 'lld')")),
    };
    let mut option = None;
    for arg in argv.iter().copied().take_while(|arg| *arg != "--") {
        if let Some(text) = arg.strip_prefix("--personality=") {
            option = Some(value(text, "--personality")?);
        }
    }
    if option.is_some() {
        return Ok(option);
    }
    if program.is_some_and(names_ld_lld) {
        return Ok(Some(true));
    }
    if program.is_some_and(names_ld_bfd) {
        return Ok(Some(false));
    }
    let personality = bald_env::personality().map_err(|error| error.to_string())?;
    Ok(personality.map(|personality| personality == bald_env::Personality::Lld))
}

/// Drop `--personality=` options, which `requested_personality` has read.
pub fn strip_personality(argv: &mut Vec<&str>) {
    let end = argv.iter().position(|arg| *arg == "--").unwrap_or(argv.len());
    let mut index = 0;
    argv.retain(|arg| {
        index += 1;
        index > end || !arg.starts_with("--personality=")
    });
}

/// All aliases for the COFF and Darwin LLVM drivers expose LLD's version.
pub fn names_lld_link_or_ld64(program: &std::ffi::OsStr) -> bool {
    matches!(program::flavor(Some(program)), Some(program::Flavor::Coff | program::Flavor::Macho))
}

/// GNU-only exact long names remain valid when another port also knows them.
pub fn known_gnu_long_option(arg: &str) -> bool {
    exact_gnu_long_option(arg.trim_start_matches('-').split('=').next().unwrap_or(""))
}

/// getopt takes an exact long option name over any longer one it prefixes,
/// in either of GNU ld's option tables.
fn exact_gnu_long_option(name: &str) -> bool {
    GNU_LONG_OPTIONS.iter().any(|&(start, len, _)| {
        let start = usize::from(start);
        &GNU_OPTION_NAMES[start..start + usize::from(len)] == name
    })
}

/// Resolve only unknown GNU long names; ordinary exact options keep their fast path.
pub fn gnu_abbreviation(arg: &str) -> Result<Option<String>, String> {
    gnu_abbreviation_with(arg, &[])
}

/// Include the selected emulation's long-only options in GNU prefix matching.
pub fn gnu_abbreviation_with<'a>(arg: &str, extras: &'a [&'a str]) -> Result<Option<String>, String> {
    gnu_abbreviation_iter(arg, extras.iter().copied())
}

/// Prefix matching with additional names stored without static string pointers.
pub fn gnu_abbreviation_iter<'a>(
    arg: &str,
    extras: impl Iterator<Item = &'a str> + Clone,
) -> Result<Option<String>, String> {
    gnu_abbreviation_target(arg, extras, false)
}

/// RISC-V's emulation-only options participate only in its prefix table.
pub fn gnu_abbreviation_target<'a>(
    arg: &str,
    extras: impl Iterator<Item = &'a str> + Clone,
    riscv: bool,
) -> Result<Option<String>, String> {
    let Some(rest) = arg.strip_prefix("--").or_else(|| arg.strip_prefix('-')) else {
        return Ok(None);
    };
    let (name, value) = rest.split_once('=').map_or((rest, None), |(n, v)| (n, Some(v)));
    if name.is_empty()
        || name.len() < 2 && value.is_none()
        || (parsed_long_option(name) && !extras.clone().any(|option| option.starts_with(name)))
        || extras.clone().any(|option| option == name)
        || parsed_single_option(name)
        || short_with_one_dash(name) && !arg.starts_with("--")
        || exact_gnu_long_option(name)
    {
        return Ok(None);
    }
    let resolve = |second: bool| {
        let mut matches = GNU_LONG_OPTIONS
            .iter()
            .filter_map(|&(start, len, identity)| {
                if (identity & 1 != 0) != second {
                    return None;
                }
                let start = usize::from(start);
                let full = &GNU_OPTION_NAMES[start..start + usize::from(len)];
                (full.starts_with(name) && (riscv || !matches!(full, "relax-gp" | "no-relax-gp")))
                    .then_some((full, usize::from(identity)))
            })
            .chain(extras.clone().enumerate().filter_map(|(index, full)| {
                if second || !full.starts_with(name) {
                    return None;
                }
                let identity = GNU_LONG_OPTIONS
                    .iter()
                    .find_map(|&(start, len, identity)| {
                        let start = usize::from(start);
                        (&GNU_OPTION_NAMES[start..start + usize::from(len)] == full).then_some(usize::from(identity))
                    })
                    .unwrap_or(0x10000 + index);
                Some((full, identity))
            }));
        if matches.clone().any(|(full, _)| full == name) {
            return Ok(None);
        }
        let Some((full, identity)) = matches.next() else {
            return Ok(None);
        };
        if full == name {
            return Ok(None);
        }
        // GNU's first pass is getopt_long_only, where glibc calls any second
        // partial match ambiguous, even one naming the same option.
        if matches.any(|(other_full, other)| if second { other != identity } else { other_full != full }) {
            return Err(format!("option `{arg}` is ambiguous"));
        }
        Ok(Some(full))
    };
    let first = resolve(false);
    let full = match first {
        Ok(Some(full)) => Some(full),
        other if arg.starts_with("--") => match resolve(true) {
            Ok(None) => other?,
            result => result?,
        },
        other => other?,
    };
    Ok(full.map(|full| match value {
        Some(v) => format!("--{full}={v}"),
        None => format!("--{full}"),
    }))
}

#[cfg(test)]
mod tests {
    use super::JoinedValues;
    use std::path::PathBuf;

    #[test]
    fn lld_collects_every_library_path_ahead_of_the_parse() {
        let argv = ["-T", "t.ld", "-L", "a", "-Lb", "--library-path=c", "-library-path", "d"];
        let mut rest = argv.into_iter();
        let dirs = JoinedValues::new(&mut rest, true).lld_library_dirs();
        assert_eq!(dirs, ["a", "b", "c", "d"].map(PathBuf::from));
        assert!(JoinedValues::new(&mut rest, false).lld_library_dirs().is_empty());
    }
}
