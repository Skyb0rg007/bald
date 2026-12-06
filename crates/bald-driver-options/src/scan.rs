//! Identify options without interpreting their operands as new switches.
use crate::{Driver, GNU, Node};
use std::ffi::OsStr;

fn exact(nodes: &[Node], bytes: impl Iterator<Item = u8>, coff: bool) -> Option<(usize, u8)> {
    let (mut index, mut node) = (0, nodes[0]);
    for mut byte in bytes {
        if coff {
            byte = byte.to_ascii_lowercase();
        }
        let next = node.1 as usize + byte as usize;
        let child = *nodes.get(next)?;
        if child.0 as usize != index + 1 {
            return None;
        }
        (index, node) = (next, child);
    }
    (node.2 != 0).then_some((node.5 as usize, node.2))
}

fn native_exact(arg: &str, coff_flags: bool) -> Option<(usize, u8)> {
    exact(GNU, arg.bytes(), false).or_else(|| {
        if coff_flags && super::matched(Driver::Coff, arg).is_some() {
            return Some((0, 0));
        }
        bald_args_spelling::scan::parsed_long_alias(arg)
            .then(|| exact(GNU, std::iter::once(b'-').chain(arg.bytes()), false))
            .flatten()
    })
}

#[cold]
fn native_operand(driver: Driver, arg: &str) -> bool {
    let name = arg.strip_prefix("--").unwrap_or(&arg[1..]);
    let Ok(at) = crate::NATIVE.binary_search_by(|&(start, len, _)| {
        crate::NATIVE_NAMES[usize::from(start)..usize::from(start) + usize::from(len)].cmp(name)
    }) else {
        return false;
    };
    arg.starts_with("--")
        || (crate::NATIVE[at].2 || bald_args_spelling::scan::parsed_long_alias(arg))
            && (driver != Driver::Native || super::matched(Driver::Coff, arg).is_none())
}

fn operands(driver: Driver, arg: &str, next: Option<&str>) -> usize {
    if !arg.starts_with('-') || arg.contains('=') {
        return 0;
    }
    // Shared boolean controls need no driver-table or fallback lookup.
    if matches!(
        arg,
        "--no-fork"
            | "-no-fork"
            | "--fork"
            | "-fork"
            | "--incremental"
            | "--no-incremental"
            | "--incremental-full"
            | "--incremental-record"
            | "--stats"
            | "-stats"
            | "--perf"
            | "-perf"
            | "--detach"
            | "-detach"
            | "--no-detach"
            | "-no-detach"
            | "--quick-exit"
            | "-quick-exit"
            | "--no-quick-exit"
            | "-no-quick-exit"
            | "--no-threads"
            | "--mmap-output-file"
            | "--no-mmap-output-file"
            | "--lto-worker"
            | "--help-all"
            | "--help-hidden"
    ) {
        return 0;
    }
    if matches!(arg, "--threads" | "-threads") && matches!(driver, Driver::Native | Driver::Gnu | Driver::GnuPe) {
        return usize::from(next.is_some_and(bald_args_spelling::scan::thread_count_operand));
    }
    if arg == "-G" && matches!(driver, Driver::Native | Driver::Gnu | Driver::GnuPe) {
        return usize::from(next.is_some_and(|s| {
            s.starts_with(|c: char| c.is_ascii_digit()) && bald_args_spelling::numbers::gnu_unsigned(s).is_some()
        }));
    }
    if matches!(
        arg,
        "--cache"
            | "--chroot"
            | "-chroot"
            | "--lto-adapter"
            | "--lto-library"
            | "--rsp-quoting"
            | "-rsp-quoting"
            | "--threads"
            | "--dependency-file"
            | "--reproduce"
            | "--filler"
            | "--discard-section"
            | "--no-discard-section"
            | "--physical-image-base"
            | "--section-align"
            | "--section-order"
            | "--print-symbol-counts"
            | "--flavor"
            | "-flavor"
    ) {
        return 1;
    }
    if driver == Driver::Elf && arg == "--section-ordering-file" {
        return 1;
    }
    let gnu = matches!(driver, Driver::Gnu | Driver::GnuPe);
    if gnu && matches!(arg, "--shuffle-sections" | "-shuffle-sections") {
        return 0; // GNU's bare shuffle control takes its optional seed joined.
    }
    let declared =
        if gnu && arg.len() > 2 { native_exact(arg, false).filter(|(_, mask)| mask & (1 | 4) != 0) } else { None };
    // Native and PE long aliases precede GNU short prefixes (-hVALUE,
    // -oVALUE, -mVALUE). Genuine GNU options retain their own arities.
    if let Some((count, mask)) = declared
        && (driver == Driver::GnuPe && mask & 4 != 0
            || count != 0
                && !bald_args_spelling::known_gnu_long_option(arg)
                && bald_args_spelling::scan::parsed_long_alias(arg))
    {
        return count;
    }
    if gnu && arg.len() > 2 && declared.is_none() && native_operand(driver, arg) {
        return 1;
    }
    if gnu && let Some(count) = bald_args_spelling::scan::gnu_operands(arg) {
        return count;
    }
    let table = match driver {
        Driver::Native | Driver::Gnu | Driver::GnuPe => GNU,
        Driver::Elf | Driver::Macho | Driver::Coff | Driver::Mingw => driver.schema(),
    };
    let found = if gnu && arg.len() > 2 {
        declared
    } else if driver == Driver::Native {
        native_exact(arg, true)
    } else {
        exact(table, arg.bytes(), driver == Driver::Coff)
    };
    if let Some((count, _)) = found {
        return count;
    }
    if driver == Driver::Native && native_operand(driver, arg) {
        return 1;
    }
    if !driver.llvm() {
        return bald_args_spelling::scan::gnu_operands(arg).unwrap_or(0);
    }
    0
}

#[derive(Default)]
pub struct ResponseOptions {
    pub windows_quoting: Option<bool>,
    pub msvc: bool,
    pub ignore_link_env: bool,
}

pub fn names_lld_link_output(bytes: &[u8]) -> bool {
    bytes.get(..5).is_some_and(|head| head.eq_ignore_ascii_case(b"/out:") || head.eq_ignore_ascii_case(b"-out:"))
}

/// Read startup controls before expanding response files. Scan only through
/// the last candidate, and use the argument grammar for its actual position.
pub fn response_options<'a>(
    mut args: impl ExactSizeIterator<Item = &'a str> + DoubleEndedIterator + Clone,
    program: Option<&OsStr>,
    automatic: bool,
    link_defaults: bool,
) -> ResponseOptions {
    let msvc = |arg: &str| {
        automatic
            && (names_lld_link_output(arg.as_bytes())
                || link_defaults && arg.starts_with('/') && super::matched(Driver::Coff, arg).is_some())
    };
    let quoting = |arg: &str| match arg {
        "--rsp-quoting" | "-rsp-quoting" => Some(None),
        "--rsp-quoting=posix" | "-rsp-quoting=posix" => Some(Some(false)),
        "--rsp-quoting=windows" | "-rsp-quoting=windows" => Some(Some(true)),
        _ => None,
    };
    let ignore_env =
        |arg: &str| arg.strip_prefix(['/', '-']).is_some_and(|name| name.eq_ignore_ascii_case("lldignoreenv"));
    let startup_control = |arg| quoting(arg).is_some() || msvc(arg);
    let mut result = ResponseOptions::default();
    let last = if link_defaults {
        args.clone().rposition(|arg| startup_control(arg) || ignore_env(arg))
    } else {
        args.clone().rposition(startup_control)
    };
    let Some(last) = last else { return result };
    let flavor = bald_args_spelling::program::flavor(program);
    let base = Driver::for_program(program, false, program.is_some_and(bald_args_spelling::names_ld_lld));
    let driver = if matches!(base, Driver::Native | Driver::Gnu | Driver::Elf)
        && args.clone().any(|arg| pe_emulation(arg) || arg.strip_prefix("-m").is_some_and(pe_emulation))
    {
        driver(program, &args.clone().collect::<Vec<_>>())
    } else {
        base
    };
    let mut options = args.by_ref().take(last + 2).peekable();
    while let Some(arg) = options.next() {
        if arg == "--" {
            break;
        }
        result.msvc |= driver == Driver::Native && msvc(arg);
        result.ignore_link_env |= link_defaults && matches!(driver, Driver::Native | Driver::Coff) && ignore_env(arg);
        let count = if flavor == Some(bald_args_spelling::program::Flavor::Wasm) {
            usize::from(bald_args_spelling::wasm::separate_value(arg))
        } else {
            operands(driver, arg, options.peek().copied())
        };
        if let Some(mode) = quoting(arg) {
            let mode = mode.or_else(|| match options.peek().copied() {
                Some("posix") => Some(false),
                Some("windows") => Some(true),
                _ => None,
            });
            result.windows_quoting = mode.or(result.windows_quoting);
        }
        for _ in 0..count {
            options.next();
        }
    }
    result
}

pub struct Options<'a, 'arg> {
    args: &'a [&'arg str],
    at: usize,
    driver: Driver,
}
impl<'a, 'arg> Options<'a, 'arg> {
    pub fn new(args: &'a [&'arg str], driver: Driver) -> Self {
        Self { args, at: 0, driver }
    }

    /// Apply the operand grammar selected by an actual emulation switch.
    pub fn set_driver(&mut self, driver: Driver) {
        self.driver = driver;
    }
}
impl<'a, 'arg> Iterator for Options<'a, 'arg> {
    type Item = (&'arg str, &'a [&'arg str]);
    fn next(&mut self) -> Option<Self::Item> {
        let arg = *self.args.get(self.at)?;
        if arg == "--" {
            self.at = self.args.len();
            return None;
        }
        self.at += 1;
        let start = self.at;
        self.at += operands(self.driver, arg, self.args.get(self.at).copied()).min(self.args.len() - self.at);
        Some((arg, &self.args[start..self.at]))
    }
}

// Extension and GNU spelling rules take at most one separate value. Driver
// table entries can take more (for example, Mach-O's -sectcreate takes three).
const fn table_max(nodes: &[Node]) -> usize {
    let mut max = 1;
    let mut i = 0;
    while i < nodes.len() {
        if nodes[i].5 as usize > max {
            max = nodes[i].5 as usize;
        }
        i += 1;
    }
    max
}

fn max_operands(driver: Driver) -> usize {
    match driver {
        Driver::Elf => const { table_max(crate::ELF) },
        Driver::Mingw => const { table_max(crate::MINGW) },
        Driver::Macho => const { table_max(crate::MACHO) },
        Driver::Coff => const { table_max(crate::COFF) },
        Driver::Gnu | Driver::GnuPe | Driver::Native => const { table_max(GNU) },
    }
}

/// Collect LLD search paths before the first linker script is opened. An
/// operand of another option can itself be spelled like a search option.
pub fn lld_library_paths<'a, 'arg>(args: &'a [&'arg str], driver: Driver) -> impl Iterator<Item = &'arg str> + 'a
where
    'arg: 'a,
{
    let mut options = Options::new(args, driver);
    std::iter::from_fn(move || {
        loop {
            let rest = &args[options.at..];
            let offset = rest.iter().position(|&arg| {
                arg == "--"
                    || arg.starts_with("-L")
                    || arg.starts_with("--library-path")
                    || arg.starts_with("-library-path")
            })?;
            let target = options.at + offset;
            // An option can only own tokens within its operand count. If none of
            // the preceding options can reach this candidate, it starts a new
            // option even if some of those predecessors were themselves operands.
            let mut start = target;
            while (1..=max_operands(driver).min(start - options.at)).any(|distance| {
                let pos = start - distance;
                operands(driver, args[pos], Some(args[pos + 1])) >= distance
            }) {
                start -= 1;
            }
            options.at = start;
            while options.at < target {
                options.next()?;
            }
            if options.at > target {
                continue;
            }
            let (flag, values) = options.next()?;
            let dir = match flag {
                "-L" | "--library-path" | "-library-path" => values.first().copied(),
                _ => flag
                    .strip_prefix("-L")
                    .or_else(|| flag.strip_prefix("--library-path="))
                    .or_else(|| flag.strip_prefix("-library-path=")),
            };
            if dir.is_some() {
                return dir;
            }
        }
    })
}

/// Visit candidate switches through the last possible match, skipping operands.
/// Without a candidate, no grammar lookup or driver selection is needed.
pub fn controls<'a, 'arg>(
    args: &'a [&'arg str],
    selected: impl FnOnce() -> Driver,
    wanted: impl Fn(&str) -> bool + 'a,
) -> impl Iterator<Item = &'arg str> + 'a {
    let end = args.iter().rposition(|arg| wanted(arg)).map_or(0, |at| at + 1);
    let driver = if end <= 1 { Driver::Native } else { selected() };
    Options::new(&args[..end], driver).filter_map(move |(arg, _)| wanted(arg).then_some(arg))
}

/// Select the grammar lazily when a diagnostic control might be present.
pub fn controls_for_program<'a, 'arg>(
    program: Option<&'a OsStr>,
    args: &'a [&'arg str],
    wanted: impl Fn(&str) -> bool + 'a,
) -> impl Iterator<Item = &'arg str> + 'a {
    controls(args, move || driver(program, args), wanted)
}

#[inline]
fn fatal_option(driver: Driver, arg: &str) -> Option<bool> {
    if driver == Driver::Coff {
        let name =
            arg.strip_prefix("/?").or_else(|| arg.strip_prefix("-?")).or_else(|| arg.strip_prefix(['/', '-']))?;
        if name.eq_ignore_ascii_case("wx") {
            Some(true)
        } else if name.eq_ignore_ascii_case("wx:no") {
            Some(false)
        } else {
            None
        }
    } else {
        match arg {
            "--fatal-warnings" | "-fatal-warnings" | "-fatal_warnings" => Some(true),
            "--no-fatal-warnings" | "-no-fatal-warnings" => Some(false),
            _ => None,
        }
    }
}

/// LLVM's final warning policy applies even to warnings raised while parsing.
/// GNU's warning policy remains positional and is set by the parser itself.
pub fn warning_controls(args: &[&str], driver: Driver, lld: bool) -> (Option<bool>, bool) {
    if !lld && !driver.llvm() {
        return (None, false);
    }
    let quiet = |arg: &str| driver != Driver::Coff && matches!(arg, "-w" | "--no-warnings" | "-no-warnings");
    let wanted = |arg: &str| fatal_option(driver, arg).is_some() || quiet(arg);
    let (mut fatal, mut silent) = (None, false);
    for arg in controls(args, || driver, wanted) {
        if super::validate(driver, arg).is_some() {
            if let Some(on) = fatal_option(driver, arg) {
                fatal = Some(on);
            }
            silent |= quiet(arg);
        }
    }
    (fatal, silent && !(driver == Driver::Macho && fatal == Some(true)))
}

fn pe_emulation(name: &str) -> bool {
    matches!(name, "i386pep" | "i386pe" | "arm64pe" | "thumb2pe")
}

fn driver(program: Option<&OsStr>, args: &[&str]) -> Driver {
    let driver = Driver::for_program(program, false, program.is_some_and(bald_args_spelling::names_ld_lld));
    if driver == Driver::Gnu && !program.is_some_and(bald_args_spelling::names_ld_bfd) && macho_options(args) {
        return Driver::Macho;
    }
    if !matches!(driver, Driver::Native | Driver::Gnu | Driver::Elf) {
        return driver;
    }
    let default = bald_args_spelling::program::target(program)
        .is_some_and(|name| name.contains("mingw32") || name.contains("cygwin"));
    if !default && !args.iter().any(|arg| pe_emulation(arg) || arg.strip_prefix("-m").is_some_and(pe_emulation)) {
        return driver;
    }
    let mut selected = None;
    let grammar = Driver::for_program(program, default, driver == Driver::Elf);
    let mut options = Options::new(args, grammar);
    while let Some((arg, values)) = options.next() {
        if arg == "-m" {
            selected = values.first().copied();
            if driver == Driver::Elf {
                break;
            }
        } else if driver != Driver::Elf
            && let Some(name) = bald_args_spelling::scan::joined_emulation(arg)
        {
            selected = Some(name);
        } else {
            continue;
        }
        options.set_driver(Driver::for_program(program, selected.map_or(default, pe_emulation), false));
    }
    Driver::for_program(program, selected.map_or(default, pe_emulation), driver == Driver::Elf)
}

pub fn macho_options(args: &[&str]) -> bool {
    let marker = bald_args_spelling::program::macho_option;
    args.iter().any(|arg| marker(arg)) && Options::new(args, Driver::Native).any(|(arg, _)| marker(arg))
}

/// Supply only actual root controls and their operands to the root resolver.
pub fn chroot_args<'a, 'arg>(
    program: Option<&OsStr>,
    args: &'a [&'arg str],
) -> impl Iterator<Item = &'arg str> + 'a + use<'a, 'arg> {
    chroot_args_with_driver(args, driver(program, args))
}

pub fn chroot_args_with_driver<'a, 'arg>(
    args: &'a [&'arg str],
    driver: Driver,
) -> impl Iterator<Item = &'arg str> + 'a {
    let marker = |arg: &str| {
        arg.starts_with('-')
            && (matches!(arg, "--chroot" | "-chroot") || arg.starts_with("--chroot=") || arg.starts_with("-chroot="))
    };
    let active = args.iter().any(|arg| marker(arg));
    let mut options = Options::new(args, driver);
    if !active {
        options.at = args.len();
    }
    options
        .filter(move |(arg, _)| marker(arg))
        .flat_map(|(arg, values)| std::iter::once(arg).chain(values.iter().copied()))
}

#[inline]
pub fn is_wasm_invocation(args: &[&str], program: Option<&OsStr>) -> bool {
    use bald_args_spelling::program::{Flavor, flavor};
    if let Some(flavor) = flavor(program) {
        return flavor == Flavor::Wasm;
    }
    !program.is_some_and(bald_args_spelling::names_ld_bfd) && wasm_options(args, program)
}

fn wasm_options(args: &[&str], program: Option<&OsStr>) -> bool {
    let mut previous = "";
    if !args.iter().any(|&arg| {
        let pair = (previous, arg);
        previous = arg;
        matches!(arg, "-mwasm32" | "-mwasm64")
            || matches!(pair, ("-m", "wasm32" | "wasm64") | ("--flavor" | "-flavor", "wasm"))
    }) {
        return false;
    }
    Options::new(args, driver(program, args)).any(|(arg, values)| {
        matches!(arg, "-mwasm32" | "-mwasm64")
            || matches!(
                (arg, values.first().copied()),
                ("-m", Some("wasm32" | "wasm64")) | ("--flavor" | "-flavor", Some("wasm"))
            )
    })
}
