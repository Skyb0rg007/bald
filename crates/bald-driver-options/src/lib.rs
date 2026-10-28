//! Driver-specific option spellings and arities from LLVM's option tables.
#![forbid(clippy::pub_use)]
use std::ffi::OsStr;
use std::path::Path;
include!(concat!(env!("OUT_DIR"), "/schema.rs"));
type Row = (u16, u8, u8);
type Schema = (&'static str, &'static [Row], &'static [Row]);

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
    fn schema(self) -> Schema {
        match self {
            Self::Elf => (ELF_NAMES, ELF_OPTIONS, ELF_JOINED),
            Self::Macho => (MACHO_NAMES, MACHO_OPTIONS, MACHO_JOINED),
            Self::Coff => (COFF_NAMES, COFF_OPTIONS, COFF_JOINED),
            Self::Mingw => (MINGW_NAMES, MINGW_OPTIONS, MINGW_JOINED),
            Self::Native | Self::Gnu | Self::GnuPe => ("", &[], &[]),
        }
    }
}

#[derive(Clone, Copy)]
pub struct Matched {
    /// A short joined option must reach the short-option parser unchanged.
    pub short_joined: bool,
}
fn equal(a: &str, b: &str, coff: bool) -> bool {
    if coff {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}
fn name(blob: &str, row: (u16, u8, u8)) -> &str {
    &blob[row.0 as usize..row.0 as usize + row.1 as usize]
}
fn exact(blob: &str, rows: &[(u16, u8, u8)], token: &str, coff: bool) -> Option<u8> {
    rows.binary_search_by(|&row| {
        let key = name(blob, row);
        if coff {
            key.bytes()
                .cmp(token.bytes().map(|b| b.to_ascii_lowercase()))
        } else {
            key.cmp(token)
        }
    })
    .ok()
    .map(|i| rows[i].2)
}
fn matched(driver: Driver, arg: &str) -> Option<Matched> {
    let (blob, rows, joined) = driver.schema();
    let coff = driver == Driver::Coff;
    if exact(blob, rows, arg, coff).is_some() {
        return Some(Matched {
            short_joined: false,
        });
    }
    // Joined '=', ':' and the documented = spelling of Separate options.
    if let Some(at) = arg.find(if coff { ':' } else { '=' })
        && (exact(blob, rows, &arg[..=at], coff).is_some_and(|kind| kind == 2 || kind == 3)
            || !coff
                && arg.starts_with("--")
                && exact(blob, rows, &arg[..at], false).is_some_and(|kind| kind == 1 || kind == 3))
    {
        return Some(Matched {
            short_joined: false,
        });
    }
    for &row in joined {
        let prefix = name(blob, row);
        if arg
            .get(..prefix.len())
            .is_some_and(|head| equal(head, prefix, coff))
        {
            return Some(Matched {
                short_joined: prefix.len() == 2 && arg.len() > 2,
            });
        }
    }
    None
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
        if driver == Driver::GnuPe && matched(Driver::Mingw, arg).is_some() {
            return Some(Matched {
                short_joined: false,
            });
        }
        if matched(Driver::Elf, arg).is_some() {
            return Some(Matched {
                short_joined: false,
            });
        }
        // GNU parsing remains governed by its own long/short tables. Prevent
        // a foreign exact spelling from falling through to the Mach-O table.
        let foreign = matched(Driver::Macho, arg).is_some()
            || matched(Driver::Coff, arg).is_some()
            || matched(Driver::Mingw, arg).is_some();
        if foreign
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
