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
        return usize::from(next.is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())));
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
            | "-flavor"
    ) {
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

fn driver(program: Option<&OsStr>, args: &[&str]) -> Driver {
    let driver = Driver::for_program(program, false, program.is_some_and(bald_args_spelling::names_ld_lld));
    if driver == Driver::Gnu && macho_options(args) {
        return Driver::Macho;
    }
    if !matches!(driver, Driver::Native | Driver::Gnu | Driver::Elf) {
        return driver;
    }
    let pe = |name: &str| matches!(name, "i386pep" | "i386pe" | "arm64pe" | "thumb2pe");
    let default = bald_args_spelling::program::target(program)
        .is_some_and(|name| name.contains("mingw32") || name.contains("cygwin"));
    if !default && !args.iter().any(|arg| pe(arg) || arg.strip_prefix("-m").is_some_and(pe)) {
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
        options.set_driver(Driver::for_program(program, selected.map_or(default, pe), false));
    }
    Driver::for_program(program, selected.map_or(default, pe), driver == Driver::Elf)
}

pub fn macho_options(args: &[&str]) -> bool {
    let marker = bald_args_spelling::program::macho_option;
    args.iter().any(|arg| marker(arg)) && Options::new(args, Driver::Native).any(|(arg, _)| marker(arg))
}

/// Supply only actual root controls and their operands to the root resolver.
pub fn chroot_args<'a, 'arg>(program: Option<&OsStr>, args: &'a [&'arg str]) -> impl Iterator<Item = &'arg str> + 'a {
    let marker = |arg: &str| {
        arg.starts_with('-')
            && (matches!(arg, "--chroot" | "-chroot") || arg.starts_with("--chroot=") || arg.starts_with("-chroot="))
    };
    let active = args.iter().any(|arg| marker(arg));
    let selected = if active { driver(program, args) } else { Driver::Native };
    let mut options = Options::new(args, selected);
    if !active {
        options.at = args.len();
    }
    options
        .filter(move |(arg, _)| marker(arg))
        .flat_map(|(arg, values)| std::iter::once(arg).chain(values.iter().copied()))
}

/// Consume only real personality switches, preserving option operands verbatim.
pub fn take_personality(program: Option<&OsStr>, args: &mut Vec<&str>) -> Result<Option<bool>, String> {
    let Some(last) = args.iter().rposition(|arg| arg.starts_with("--personality=")) else {
        return bald_args_spelling::requested_personality(program, &[]);
    };
    let mut selected = None;
    // Nothing after the final candidate can change the personality. In
    // particular, ordinary inputs need no operand classification here.
    let mut end = last + 1;
    let (mut at, mut choice) = (0, None);
    while at < end {
        let arg = args[at];
        if arg == "--" {
            break;
        }
        if arg.starts_with("--personality=") {
            choice = bald_args_spelling::requested_personality(program, &[arg])?;
            args.remove(at);
            end -= 1;
        } else if arg.starts_with('-') {
            let selected = *selected.get_or_insert_with(|| driver(program, args));
            at += 1 + operands(selected, arg, args.get(at + 1).copied());
        } else {
            at += 1;
        }
    }
    choice.map(Some).map(Ok).unwrap_or_else(|| bald_args_spelling::requested_personality(program, &[]))
}

#[inline]
pub fn is_wasm_invocation(args: &[&str], program: Option<&OsStr>) -> bool {
    use bald_args_spelling::program::{Flavor, flavor, request_flavor};
    if let Some(flavor) = request_flavor(program) {
        return flavor == Flavor::Wasm;
    }
    if let Some(flavor) = flavor(program) {
        return flavor == Flavor::Wasm;
    }
    wasm_options(args, program)
}

fn wasm_options(args: &[&str], program: Option<&OsStr>) -> bool {
    let mut previous = "";
    if !args.iter().any(|&arg| {
        let pair = (previous, arg);
        previous = arg;
        matches!(arg, "-mwasm32" | "-mwasm64") || matches!(pair, ("-m", "wasm32" | "wasm64") | ("-flavor", "wasm"))
    }) {
        return false;
    }
    Options::new(args, driver(program, args)).any(|(arg, values)| {
        matches!(arg, "-mwasm32" | "-mwasm64")
            || matches!((arg, values.first().copied()), ("-m", Some("wasm32" | "wasm64")) | ("-flavor", Some("wasm")))
    })
}
