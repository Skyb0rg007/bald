//! Driver-specific option spellings and arities from LLVM's option tables.
#![forbid(clippy::pub_use)]
use std::ffi::OsStr;
use std::path::Path;
// Parent slot + 1, child base, exact mask, joined mask, Separate '=' mask.
type Node = (u16, u16, u8, u8, u8);
include!(concat!(env!("OUT_DIR"), "/schema.rs"));

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Driver {
    Native,
    Gnu,
    GnuPe,
    Elf,
    Macho,
    Coff,
    Mingw,
}
impl Driver {
    pub fn for_program(program: Option<&OsStr>, pe: bool, elf: bool) -> Self {
        let name = program
            .and_then(|p| Path::new(p).file_name())
            .and_then(OsStr::to_str)
            .unwrap_or("");
        let name = name.strip_suffix(".exe").unwrap_or(name);
        if name.eq_ignore_ascii_case("lld-link") {
            Self::Coff
        } else if name.eq_ignore_ascii_case("ld64.lld") {
            Self::Macho
        } else if elf && pe {
            Self::Mingw
        } else if elf {
            Self::Elf
        } else if pe {
            Self::GnuPe
        } else if name == "ld"
            || name.ends_with("-ld")
            || name.ends_with("ld.bfd")
            || name == "ld.gold"
        {
            Self::Gnu
        } else {
            Self::Native
        }
    }
    pub fn llvm(self) -> bool {
        matches!(self, Self::Elf | Self::Macho | Self::Coff | Self::Mingw)
    }
    fn schema(self) -> &'static [Node] {
        match self {
            Self::Elf => ELF,
            Self::Macho => MACHO,
            Self::Coff => COFF,
            Self::Mingw => MINGW,
            Self::Native | Self::Gnu | Self::GnuPe => &[],
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Matched {
    /// A short joined option must reach the short-option parser unchanged.
    pub short_joined: bool,
}
/// Match each participating vocabulary in one byte walk. A longer joined
/// prefix supersedes a shorter one; a complete exact name supersedes both.
fn lookup(nodes: &[Node], arg: &str, coff: bool) -> (u8, u8) {
    let (mut index, mut node) = (0, nodes[0]);
    let (mut matched, mut short) = (0, 0);
    let long_equals = !coff && arg.starts_with("--");
    for (depth, mut byte) in arg.bytes().enumerate() {
        if node.3 != 0 {
            matched |= node.3;
            if depth == 2 && arg.len() > 2 {
                short |= node.3;
            } else {
                short &= !node.3;
            }
        }
        if long_equals && byte == b'=' {
            matched |= node.4;
            short &= !node.4;
        }
        if coff {
            byte = byte.to_ascii_lowercase();
        }
        let next = node.1 as usize + byte as usize;
        let Some(&child) = nodes.get(next) else {
            return (matched, short);
        };
        if child.0 as usize != index + 1 {
            return (matched, short);
        }
        index = next;
        node = child;
    }
    (matched | node.2, short & !node.2)
}
fn matched(driver: Driver, arg: &str) -> Option<Matched> {
    let (accepted, short) = lookup(driver.schema(), arg, driver == Driver::Coff);
    (accepted != 0).then_some(Matched {
        short_joined: short != 0,
    })
}

/// Bald's own process, threading and retained-link controls are available
/// independently of the emulated driver's option vocabulary.
fn extension(driver: Driver, arg: &str) -> bool {
    let name = arg.split('=').next().unwrap_or(arg);
    matches!(
        name,
        "--detach"
            | "-detach"
            | "--no-detach"
            | "-no-detach"
            | "--reproduce"
            | "--repro"
            | "-repro"
            | "--chroot"
            | "-chroot"
            | "--lto-adapter"
            | "--no-fork"
            | "-no-fork"
            | "--fork"
            | "-fork"
            | "--stats"
            | "-stats"
            | "--perf"
            | "-perf"
            | "--quick-exit"
            | "-quick-exit"
            | "--no-quick-exit"
            | "-no-quick-exit"
            | "--no-threads"
            | "--incremental"
            | "--no-incremental"
            | "--incremental-full"
            | "--incremental-record"
            | "--lto-library"
            | "--lto-worker"
            | "--lto-cache-dir"
            | "--mmap-output-file"
            | "--no-mmap-output-file"
    ) || name.starts_with("--bald-")
        || driver == Driver::Coff && arg.starts_with("--lto-O")
        // Documented native layout/report controls extend only the ELF driver.
        || driver == Driver::Elf
            && matches!(
                name,
                "--spare-program-headers"
                    | "--section-order"
                    | "--section-align"
                    | "--physical-image-base"
                    | "--filler"
                    | "--reverse-sections"
                    | "--separate-debug-file"
                    | "--zero-to-bss"
                    | "--discard-section"
                    | "--no-discard-section"
                    | "--relocatable-merge-sections"
                    | "--print-dependencies"
                    | "--print-symbol-counts"
            )
}

/// `None` means a token is outside this driver's prefix/arity table.
pub fn validate(driver: Driver, arg: &str) -> Option<Matched> {
    if driver == Driver::Native || extension(driver, arg) {
        return Some(Matched {
            short_joined: false,
        });
    }
    if driver == Driver::Elf
        && (arg == "--section-ordering-file"
            || arg.starts_with("--section-ordering-file=")
            || arg.starts_with("--demangle="))
    {
        return Some(Matched {
            short_joined: false,
        });
    }
    if matches!(driver, Driver::Gnu | Driver::GnuPe) {
        if !arg.starts_with('-') {
            return None;
        }
        let short = arg.as_bytes().get(1).copied();
        if !arg.starts_with("--")
            && short.is_some_and(|c| {
                if arg.len() == 2 {
                    b"abdcDeEfFgGhHiIlLmMnNoOpPqQrRsStTuUvVxXyYz".contains(&c)
                } else {
                    b"abefFGhIlLmNoOpPRuUyYz".contains(&c)
                }
            })
        {
            return Some(Matched {
                short_joined: false,
            });
        }
        // ELF, Mach-O and MinGW share one index for GNU's foreign-option check.
        let (accepted, _) = lookup(GNU, arg, false);
        if accepted & 1 != 0 || driver == Driver::GnuPe && accepted & 4 != 0 {
            return Some(Matched {
                short_joined: false,
            });
        }
        // GNU parsing remains governed by its own long/short tables. Prevent
        // a foreign exact spelling from falling through to the Mach-O table.
        let foreign = accepted & 6 != 0 || matched(Driver::Coff, arg).is_some();
        if foreign
            && !bald_args_spelling::known_gnu_long_option(arg)
            && bald_args_spelling::gnu_abbreviation(arg)
                .ok()
                .flatten()
                .is_none()
        {
            return None;
        }
        return Some(Matched {
            short_joined: false,
        });
    }
    if driver == Driver::Coff && arg.starts_with("--threads=") {
        return Some(Matched {
            short_joined: false,
        });
    }
    matched(driver, arg)
}

/// Case-insensitive COFF '?' prefixes name the same option as '-' or '/'.
pub fn normalize_coff(arg: &str) -> Option<String> {
    arg.strip_prefix("/?")
        .or_else(|| arg.strip_prefix("-?"))
        .map(|rest| format!("/{rest}"))
}

/// An empty report name disables that optional side output.
pub fn report_path(value: &str) -> Option<std::path::PathBuf> {
    (!value.is_empty()).then(|| value.into())
}

#[cfg(test)]
mod tests;
