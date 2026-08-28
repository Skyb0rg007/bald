//! Input-section naming, filtering, and warning policy.

use bald_elf::{
    SHF_ALLOC, SHF_EXCLUDE, SHF_EXECINSTR, SHT_GROUP, SHT_LLVM_ADDRSIG, SHT_NULL, SHT_PROGBITS,
    SHT_REL, SHT_RELA, SHT_STRTAB, SHT_SYMTAB, SHT_SYMTAB_SHNDX,
};
use bald_elf_abi::Shdr;
use bald_input_types::{FileRef, incremental_slot_of};

/// Map an input section name to its output section name (mold-style binning).
/// --incremental: the padded slot a section of `size` bytes occupies, so a
/// size-drifting edit can be patched in place. QUANTIZED on purpose: the
/// rule is a pure function of size, so the patcher recomputes it — and a
/// patch is only sound while `slot(new) == slot(old)` (the whole layout
/// after the section is a function of the slot, not the size). Coarse
/// rounding (50% + 32 bytes of headroom, 64-aligned) makes typical
/// function-body edits land in the same bucket; crossing a bucket is an
/// honest full relink. Deterministic: repeated incremental links are
/// byte-identical.
pub fn incremental_slot(size: u64) -> u64 {
    incremental_slot_of(size)
}

/// Which sections get incremental slack: executable PROGBITS whose OUTPUT
/// name is .text (i.e. .text and .text.*). The name rule is load-bearing:
/// it excludes .init/.fini (concatenated code fragments that FALL THROUGH
/// across objects — padding them breaks every program), .plt-like inputs,
/// and everything iterated between __start/__stop or init_array bounds
/// (padding those injects null entries the runtime would walk or call).
pub fn incremental_pad_eligible(sh_type: u32, sh_flags: u64, out_name: &[u8]) -> bool {
    sh_type == SHT_PROGBITS && sh_flags & SHF_EXECINSTR != 0 && out_name.starts_with(b".text")
}

/// Where a section goes, given the file it came from.
///
/// Only `.ctors`/`.dtors` need to know: they fold into `.init_array` and
/// `.fini_array`, which is what makes a legacy constructor run at all — the
/// C runtime only walks the arrays. The crt files are the exception, as they
/// are in ld's own script: their `.ctors` holds the terminators of the old
/// list, and folding those in would put a 0 and a -1 among the function
/// pointers.
#[inline(always)]
fn section_prefix(name: &[u8], prefix: &[u8]) -> bool {
    name == prefix
        || (name.len() > prefix.len() && name.starts_with(prefix) && name[prefix.len()] == b'.')
}

pub fn output_name_from<'link>(obj_name: &str, name: &'link [u8]) -> &'link [u8] {
    // Almost every section starts with '.', so route the two legacy names on
    // their distinguishing second byte instead of comparing both prefixes on
    // every ordinary input section.
    let legacy = match name.get(1) {
        Some(b'c') => section_prefix(name, b".ctors"),
        Some(b'd') => section_prefix(name, b".dtors"),
        _ => false,
    };
    if legacy && !is_crt_list_file(obj_name) {
        return if name[1] == b'c' {
            b".init_array"
        } else {
            b".fini_array"
        };
    }
    output_name(name)
}

/// crtbegin/crtend, whose `.ctors`/`.dtors` are list terminators rather than
/// constructor pointers (ld's default script excludes exactly these).
fn is_crt_list_file(obj_name: &str) -> bool {
    let base = obj_name.rsplit('/').next().unwrap_or(obj_name);
    let base = base.rsplit('(').next().unwrap_or(base);
    base.starts_with("crtbegin") || base.starts_with("crtend")
}

/// The section names GNU ld's built-in linker script places by name, taken
/// from `ld --verbose`. Everything else is an ORPHAN — a section the script
/// never mentions, which ld places by guessing from its flags.
///
/// This exists for bare `--unique`, whose whole definition is "every orphan
/// input section gets an output section of its own". Without a script of its
/// own a link still has ld's, and this is it.
pub fn named_by_default_script(name: &[u8]) -> bool {
    // Names the script matches exactly, or with a `.suffix` after them.
    const PREFIXES: &[&[u8]] = &[
        b".bss",
        b".comment",
        b".ctors",
        b".data",
        b".data1",
        b".data.rel.ro",
        b".debug",
        b".dtors",
        b".dynamic",
        b".dynbss",
        b".dynlbss",
        b".dynstr",
        b".dynsym",
        b".eh_frame",
        b".eh_frame_entry",
        b".eh_frame_hdr",
        b".exception_ranges",
        b".fini",
        b".fini_array",
        b".gcc_except_table",
        b".gnu.attributes",
        b".gnu.build.attributes",
        b".gnu_debuglink",
        b".gnu_extab",
        b".gnu.hash",
        b".gnu.linkonce",
        b".gnu.lto_",
        b".gnu.version",
        b".gnu.version_d",
        b".gnu.version_r",
        b".gnu.warning",
        b".got",
        b".got.plt",
        b".hash",
        b".init",
        b".init_array",
        b".interp",
        b".jcr",
        b".lbss",
        b".ldata",
        b".line",
        b".lrodata",
        b".note",
        b".plt",
        b".preinit_array",
        b".rela",
        b".relr.dyn",
        b".rodata",
        b".rodata1",
        b".sframe",
        b".shstrtab",
        b".sframe",
        b".stab",
        b".stabstr",
        b".strtab",
        b".symtab",
        b".tbss",
        b".tdata",
        b".text",
    ];
    PREFIXES.iter().any(|p| {
        name == *p || (name.len() > p.len() && name.starts_with(p) && name[p.len()] == b'.')
    }) || name.starts_with(b".debug_")
        || name.starts_with(b".gnu.linkonce.")
        || name.starts_with(b".gnu.lto_")
}

pub fn output_name<'link>(name: &'link [u8]) -> &'link [u8] {
    // Dispatch on the first byte after '.', then preserve the old order
    // within each bucket. In particular `.data.rel.ro` must precede `.data`
    // because both prefixes match `.data.rel.ro.*`.
    let canonical: Option<&'link [u8]> = match name.get(1) {
        Some(b't') => {
            if section_prefix(name, b".text") {
                Some(b".text")
            } else if section_prefix(name, b".tbss") {
                Some(b".tbss")
            } else if section_prefix(name, b".tdata") {
                Some(b".tdata")
            } else {
                None
            }
        }
        Some(b'd') => {
            if section_prefix(name, b".data.rel.ro") {
                Some(b".data.rel.ro")
            } else if section_prefix(name, b".data") {
                Some(b".data")
            } else {
                None
            }
        }
        Some(b'r') if section_prefix(name, b".rodata") => Some(b".rodata"),
        Some(b'b') if section_prefix(name, b".bss") => Some(b".bss"),
        Some(b'i') if section_prefix(name, b".init_array") => Some(b".init_array"),
        Some(b'f') if section_prefix(name, b".fini_array") => Some(b".fini_array"),
        Some(b'g') if section_prefix(name, b".gcc_except_table") => Some(b".gcc_except_table"),
        Some(b'l') => {
            if section_prefix(name, b".ldata") {
                Some(b".ldata")
            } else if section_prefix(name, b".lrodata") {
                Some(b".lrodata")
            } else if section_prefix(name, b".lbss") {
                Some(b".lbss")
            } else {
                None
            }
        }
        _ => None,
    };
    if let Some(name) = canonical {
        return name;
    }
    // `.gnu.linkonce.t.foo` is a vague-linkage definition from before section
    // groups, and the letter after the prefix says what kind it is. ld's
    // default script collects each into the ordinary section for its kind,
    // and a `.gnu.linkonce.t.*` left standing on its own would be a separate
    // one-function output section per definition.
    if let Some(rest) = name.strip_prefix(b".gnu.linkonce.".as_slice())
        && let Some(kind) = rest.split(|&b| b == b'.').next()
    {
        return match kind {
            b"t" => b".text",
            b"r" => b".rodata",
            b"d" | b"s" => b".data",
            b"b" | b"sb" => b".bss",
            b"l" => b".ldata",
            b"lr" => b".lrodata",
            b"lb" => b".lbss",
            b"wi" => b".debug_info",
            _ => name,
        };
    }
    name
}

/// Sort key for an init/fini section priority. The default priority is kept
/// behind the type so callers cannot confuse its compact representation with
/// a priority parsed from a section name.
#[repr(transparent)]
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub struct InitPriority(u32);

impl InitPriority {
    const DEFAULT: Self = Self(u32::MAX);

    #[inline]
    const fn numbered(value: u32) -> Self {
        Self(value)
    }
}

/// The init/fini priority encoded in an input section name: `.init_array.101`
/// -> 101 (leading zeros are fine). The unsuffixed `.init_array` is default
/// priority, which runs after everything numbered.
pub fn init_priority(in_name: &[u8], out_name: &[u8]) -> InitPriority {
    // `.ctors.NNNNN` counts the other way: the number is 65535 minus the
    // priority, because the old list ran backwards. ld's
    // SORT_BY_INIT_PRIORITY knows the same exception.
    if let Some(rest) = in_name
        .strip_prefix(b".ctors.".as_slice())
        .or_else(|| in_name.strip_prefix(b".dtors.".as_slice()))
    {
        return std::str::from_utf8(rest)
            .ok()
            .and_then(|s| s.parse::<u32>().ok())
            .map_or(InitPriority::DEFAULT, |n| {
                InitPriority::numbered(65535u32.saturating_sub(n))
            });
    }
    if in_name.len() > out_name.len() + 1 && in_name[out_name.len()] == b'.' {
        std::str::from_utf8(&in_name[out_name.len() + 1..])
            .ok()
            .and_then(|s| s.parse().ok())
            .map_or(InitPriority::DEFAULT, InitPriority::numbered)
    } else {
        InitPriority::DEFAULT
    }
}

/// Should this input section be placed in the output? Allocatable sections
/// join the loadable image; non-alloc sections (.debug_*, .comment) are
/// copied into the file after it — debuggers read them by file offset.
#[inline]
pub fn is_linker_ir_section(name: &[u8]) -> bool {
    name.starts_with(b".gnu.lto_") || name == b".llvmbc" || name == b".llvmcmd"
}

/// Every surviving `.gnu.warning.SYM` input: (symbol, message text).
///
/// This deliberately scans at the one point that consumes these diagnostics
/// instead of making the parallel section-classification hot path append to
/// process-global state. Warning sections are rare, and the name lookup is
/// deferred until a section has the flags that can make it one.
pub fn link_warnings<'link>(
    files: &[FileRef<'link>],
    discarded: &[Option<Vec<bool>>],
) -> Vec<(&'link [u8], String)> {
    files
        .iter()
        .enumerate()
        .flat_map(|(fi, obj)| {
            obj.sections
                .iter()
                .enumerate()
                .filter_map(move |(shndx, shdr)| {
                    if shdr.sh_flags & (SHF_ALLOC | SHF_EXCLUDE) != 0
                        || name_irrelevant_type(shdr.sh_type)
                        || discarded[fi].as_deref().is_some_and(|mask| mask[shndx])
                    {
                        return None;
                    }
                    let sym = obj
                        .section_name(shdr)
                        .strip_prefix(b".gnu.warning.".as_slice())?;
                    let start = shdr.sh_offset as usize;
                    let end = start.checked_add(shdr.sh_size as usize)?;
                    let text = obj.data.get(start..end)?;
                    Some((sym, String::from_utf8_lossy(text).into_owned()))
                })
        })
        .collect()
}

#[inline]
pub fn is_placed(shdr: &Shdr, name: &[u8], strip_debug: bool) -> bool {
    // All three callers reject name-irrelevant types before fetching `name`.
    debug_assert!(!name_irrelevant_type(shdr.sh_type));
    if shdr.sh_flags & SHF_ALLOC != 0 {
        return true;
    }
    // Non-alloc: marker and intermediate-representation sections carry
    // linker-input metadata, not output content. `.llvmbc`/`.llvmcmd` are
    // LLVM's embedded bitcode and command line (rustc emits them into every
    // rlib for potential LTO); a final link drops them, as lld/mold/wild do —
    // otherwise they bloat the output by megabytes (e.g. ~7 MiB on ripgrep).
    if name == b".note.GNU-stack" || is_linker_ir_section(name) {
        return false;
    }
    // SHF_EXCLUDE says so in as many words: not in the final link. (A
    // relocatable output keeps them — see the -r walk, which is where such
    // a section still has a reader.)
    if shdr.sh_flags & SHF_EXCLUDE != 0 {
        return false;
    }
    // `.gnu.warning.SYM` is a message for the linker to deliver, not output
    // content. The diagnostic pass finds surviving warning sections directly;
    // classification itself remains pure.
    if name.starts_with(b".gnu.warning.") {
        return false;
    }
    if strip_debug && (name.starts_with(b".debug_") || name.starts_with(b".zdebug_")) {
        return false;
    }
    true
}

/// These sections are consumed structurally (or ignored), never placed by
/// their own name. Keep this guard ahead of `section_name`: relocation names
/// duplicate long target names and are intentionally lazy in the parser.
#[inline]
pub fn name_irrelevant_type(sh_type: u32) -> bool {
    matches!(
        sh_type,
        // SHT_SYMTAB_SHNDX belongs to the symbol table it extends: an object
        // with more than ~65k sections carries one, and copying it forward as
        // content left a stale table sitting in front of the one the writer
        // regenerates — which Bald's own reader then picked up and rejected.
        SHT_NULL
            | SHT_SYMTAB
            | SHT_STRTAB
            | SHT_RELA
            // SHT_REL: bald's architectures all use RELA, so the only REL
            // tables in their objects belong to something else — LLVM's
            // call-graph profile names its symbols with one. Copying it
            // forward left a relocation section in a final link with an
            // sh_link of zero, which nm refuses to read at all.
            | SHT_REL
            | SHT_GROUP
            | SHT_SYMTAB_SHNDX
            | SHT_LLVM_ADDRSIG
    )
}
