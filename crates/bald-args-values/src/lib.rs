use anyhow::Result;
use bald_args_diagnostics::Diagnostics;
use bald_args_elf::{DebugCompress, HashStyle, OrphanHandling, Unresolved};
use bald_args_state::ElfLayoutState;
use bald_args_state::{PrintRequest, ZOptions};
use bald_elf_types::{
    DF_1_GLOBAL, DF_1_INITFIRST, DF_1_INTERPOSE, DF_1_LOADFLTR, DF_1_NODEFLIB, DF_1_NODELETE, DF_1_NODUMP, DF_1_NOOPEN,
    DF_1_ORIGIN, DF_ORIGIN,
};
use bald_error::implementation::{literal, message as msg, missing_message as missing_msg};
use bald_layout_control::SeparateCode;
use std::path::{Path, PathBuf};
/// Consume the next option value, retaining the flag in missing-value errors.
#[inline]
pub fn required_value<'arg>(argv: &mut impl Iterator<Item = &'arg str>, flag: &str) -> Result<&'arg str> {
    argv.next().ok_or_else(|| msg(format!("{flag} requires an argument")))
}
/// One `--compress-sections` rule: the glob and what to do with what it
/// matches.
pub fn parse_compress_rule(diagnostics: &Diagnostics, text: &str) -> Result<(String, DebugCompress)> {
    let (glob, scheme) = text
        .rsplit_once('=')
        .ok_or_else(|| missing_msg(format!("--compress-sections={text}: expected <glob>=<scheme>")))?;
    // lld takes a `:level` suffix; bald compresses at one level, chosen so
    // the stream is deterministic, and says so rather than pretending to
    // honour a number.
    let (scheme, level) = match scheme.split_once(':') {
        Some((s, l)) => (s, Some(l)),
        None => (scheme, None),
    };
    if let Some(l) = level {
        if l.parse::<u32>().is_err() {
            return Err(msg(format!(
                "--compress-sections: expected a non-negative integer compression level, but got '{l}'"
            )));
        }
        diagnostics.warn(format_args!("--compress-sections: level {l} ignored, bald compresses at one level"));
    }
    let scheme = match scheme {
        "zlib" => DebugCompress::Zlib,
        "zstd" => DebugCompress::Zstd,
        "none" => DebugCompress::None,
        other => {
            return Err(msg(format!("--compress-sections: unknown scheme `{other}`")));
        }
    };
    Ok((glob.to_string(), scheme))
}
/// `-b <format>`: `binary` embeds the following files; the ELF names this
/// and COFF names this linker already reads are accepted; anything else is
/// refused.
pub fn check_input_format(name: &str) -> Result<bool> {
    match name {
        "binary" => Ok(true),
        "default"
        | "pei-x86-64"
        | "pei-i386"
        | "pe-x86-64"
        | "pe-bigobj-x86-64"
        | "pe-i386"
        | "pe-bigobj-i386"
        | "elf32-i386"
        | "elf64-x86-64"
        | "elf64-littleaarch64"
        | "elf64-littleriscv"
        | "elf64-x86-64-freebsd" => Ok(false),
        other => Err(msg(format!("-b {other}: unsupported input format"))),
    }
}
/// GNU ld compares the mode with strcasecmp; ld.lld matches it exactly.
pub fn parse_orphan_handling(mode: &str, lld: bool) -> Result<OrphanHandling> {
    let folded =
        if lld { std::borrow::Cow::Borrowed(mode) } else { std::borrow::Cow::Owned(mode.to_ascii_lowercase()) };
    Ok(match folded.as_ref() {
        "place" => OrphanHandling::Place,
        "warn" => OrphanHandling::Warn,
        "error" => OrphanHandling::Error,
        "discard" => OrphanHandling::Discard,
        _ => return Err(msg(format!("unknown --orphan-handling mode: {mode}"))),
    })
}
pub fn handle_z(diagnostics: &Diagnostics, kw: &str, z: &mut ZOptions, lld: bool) -> Result<()> {
    handle_z_with_warning(kw, z, lld, |kw| {
        if lld {
            diagnostics.warn(format_args!("unknown -z value: {kw}"));
        } else {
            diagnostics.warn(format_args!("-z {kw} ignored"));
        }
    })
}
/// Let the driver defer ignored GNU options until all warning-policy flags settle.
pub fn handle_z_with_warning(kw: &str, z: &mut ZOptions, lld: bool, mut ignored: impl FnMut(&str)) -> Result<()> {
    let number = |text| {
        if lld {
            bald_args_spelling::numbers::llvm_unsigned(text, 0)
        } else {
            bald_args_spelling::numbers::gnu_unsigned(text)
        }
    };
    match kw {
        // lld reads these keys' values even when no `=` gives one.
        "max-page-size" | "common-page-size" | "stack-size" if lld => {
            return Err(msg(format!("invalid {kw}: ")));
        }
        "memory-seal" | "nomemory-seal" if !lld => z.flags.memory_seal = Some(kw == "memory-seal"),
        // The last of these and `-z nognustack` wins, as in ld.lld.
        "execstack" | "noexecstack" => {
            z.execstack = Some(kw == "execstack");
            z.flags.nognustack = false;
        }
        // Executable only when an input's .note.GNU-stack asks — bald's
        // default decision — but asked for, so not worth a warning. As in
        // mold, it outlasts a later `-z noexecstack` and yields to
        // `-z execstack`.
        "execstack-if-needed" => z.flags.execstack_if_needed = true,
        "dynamic-undefined-weak" => z.flags.symbols.dynamic_undefined_weak = Some(true),
        "nodynamic-undefined-weak" => z.flags.symbols.dynamic_undefined_weak = Some(false),
        s if s.starts_with("start-stop-visibility=") => {
            z.flags.symbols.start_stop_visibility = Some(match &s["start-stop-visibility=".len()..] {
                "default" => 0,
                "internal" => 1,
                "hidden" => 2,
                "protected" => 3,
                other => {
                    return Err(msg(format!("-z start-stop-visibility: unknown visibility `{other}'")));
                }
            })
        }
        "start-stop-gc" => z.flags.symbols.start_stop_gc = true,
        "nostart-stop-gc" => z.flags.symbols.start_stop_gc = false,
        "relro" | "norelro" => {
            z.relro = kw == "relro";
            z.relro_explicit = true;
        }
        "now" => z.now = true,
        "pack-relative-relocs" => z.pack_relative_relocs = true,
        "nopack-relative-relocs" => z.pack_relative_relocs = false,
        // glibc would rewrite the marked entries into indirect branches.
        "mark-plt" if z.flags.cet.retpoline_plt => {
            return Err(literal("-z mark-plt may not be used with -z retpolineplt"));
        }
        "mark-plt" => z.mark_plt = true,
        "nomark-plt" => z.mark_plt = false,
        "lazy" => z.now = false,
        "defs" => z.unresolved.set_defs(),
        "undefs" => z.unresolved.set_undefs(),
        "muldefs" => z.multiple_definitions.allow_from_z(lld),
        "copyreloc" if lld => z.flags.no_copy_reloc = false,
        "nocopyreloc" => z.flags.no_copy_reloc = true,
        // Dynamic relocations are already combined, with RELATIVE entries
        // first; leaving them unsorted would only make the loader slower.
        "combreloc" | "nocombreloc" => z.flags.no_combreloc = kw == "nocombreloc",
        "nosectionheader" => z.no_section_headers = true,
        "sectionheader" => z.no_section_headers = false,
        s if s.starts_with("max-page-size=") => {
            let v = number(&s["max-page-size=".len()..]).ok_or_else(|| msg(format!("-z {s}: bad value")))?;
            // Any power of two, as in GNU ld: glibc's tests ask for 0x100 to
            // check that the loader refuses segments aligned below a page.
            if !v.is_power_of_two() && (lld || v != 0) {
                return Err(msg(format!("-z max-page-size={v:#x}: must be a power of two")));
            }
            z.max_page_size = (v != 0).then_some(v);
        }
        "global" => z.flags.dt_flags_1 |= DF_1_GLOBAL,
        // DF_1_GLOBAUDIT: DT_AUDIT applies to every object the process loads.
        "globalaudit" => z.flags.dt_flags_1 |= 0x0100_0000,
        // DF_GNU_1_UNIQUE: the loader loads this object at most once.
        "unique" => z.flags.gnu_flags_1 |= 1,
        s if s.starts_with("call-nop=") => {
            let value = &s["call-nop=".len()..];
            z.flags.call_nop = match value {
                "prefix-addr" => bald_args_elf::CallNop::default(),
                "suffix-nop" => bald_args_elf::CallNop { suffix: true, byte: 0x90 },
                _ => {
                    let (suffix, byte) = value
                        .strip_prefix("prefix-")
                        .map(|byte| (false, byte))
                        .or_else(|| value.strip_prefix("suffix-").map(|byte| (true, byte)))
                        .ok_or_else(|| missing_msg(format!("-z {s}: unknown padding")))?;
                    let byte = bald_args_spelling::numbers::gnu_unsigned(byte)
                        .and_then(|byte| u8::try_from(byte).ok())
                        .ok_or_else(|| missing_msg(format!("-z {s}: the padding must be one byte")))?;
                    bald_args_elf::CallNop { suffix, byte }
                }
            };
        }
        "report-relative-reloc" => z.flags.report_relative = true,
        "noreloc-overflow" => z.flags.no_reloc_overflow = true,
        "common" | "nocommon" => z.flags.common_type = Some(kw == "common"),
        "unique-symbol" | "nounique-symbol" => z.flags.unique_locals = kw == "unique-symbol",
        "nounique" => z.flags.gnu_flags_1 &= !1,
        "initfirst" => z.flags.dt_flags_1 |= DF_1_INITFIRST,
        "interpose" => z.flags.dt_flags_1 |= DF_1_INTERPOSE,
        "loadfltr" => z.flags.dt_flags_1 |= DF_1_LOADFLTR,
        "nodefaultlib" => z.flags.dt_flags_1 |= DF_1_NODEFLIB,
        "nodelete" => z.flags.dt_flags_1 |= DF_1_NODELETE,
        "nodlopen" => z.flags.dt_flags_1 |= DF_1_NOOPEN,
        "nodump" => z.flags.dt_flags_1 |= DF_1_NODUMP,
        // ld sets the old flag as well: a loader that predates DT_FLAGS_1
        // still has to know it must expand $ORIGIN.
        "origin" => {
            z.flags.dt_flags_1 |= DF_1_ORIGIN;
            z.flags.dt_flags |= DF_ORIGIN;
        }
        s if s.starts_with("stack-size=") => {
            z.flags.stack_size = Some(
                number(&s["stack-size=".len()..])
                    .filter(|value| lld || *value <= i64::MAX as u64)
                    .ok_or_else(|| msg(format!("-z {s}: bad value")))?,
            );
        }
        "ibt" | "force-ibt" => {
            // lld refuses a forced IBT mark over a PLT without landing pads.
            if z.flags.cet.retpoline_plt {
                return Err(msg(format!("-z {kw} may not be used with -z retpolineplt")));
            }
            z.flags.cet.ibt = true;
            z.flags.cet.ibt_plt = true;
            z.flags.cet.force_ibt |= kw == "force-ibt";
        }
        "retpolineplt" => {
            if z.flags.cet.ibt {
                let ibt = if z.flags.cet.force_ibt { "force-ibt" } else { "ibt" };
                return Err(msg(format!("-z {ibt} may not be used with -z retpolineplt")));
            }
            if z.mark_plt {
                return Err(literal("-z mark-plt may not be used with -z retpolineplt"));
            }
            z.flags.cet.retpoline_plt = true;
        }
        "shstk" => z.flags.cet.shstk = true,
        "ibtplt" => z.flags.cet.ibt_plt = true,
        "cet-report=none" => z.flags.cet.report = bald_args_elf::CetReport::None,
        "cet-report=warning" => z.flags.cet.report = bald_args_elf::CetReport::Warning,
        "cet-report=error" => z.flags.cet.report = bald_args_elf::CetReport::Error,
        // Fatal in GNU ld's cet.sh and in ld.lld alike.
        s if s.starts_with("cet-report=") => {
            return Err(msg(format!("invalid option for -z cet-report=: {}", &s["cet-report=".len()..])));
        }
        // The last level given is the one GNU ld marks.
        "x86-64-baseline" => z.flags.cet.isa_level = bald_elf_types::GNU_PROPERTY_X86_ISA_1_BASELINE,
        "x86-64-v2" => z.flags.cet.isa_level = bald_elf_types::GNU_PROPERTY_X86_ISA_1_V2,
        "x86-64-v3" => z.flags.cet.isa_level = bald_elf_types::GNU_PROPERTY_X86_ISA_1_V3,
        "x86-64-v4" => z.flags.cet.isa_level = bald_elf_types::GNU_PROPERTY_X86_ISA_1_V4,
        // GNU's x86-64-level.sh: strtoul (…, 10) of the rest, which must be
        // 2, 3 or 4 with nothing after it.
        s if !lld && s.starts_with("x86-64-v") => {
            let text = s["x86-64-v".len()..].trim_start_matches([' ', '\t', '\n', '\r', '\x0b', '\x0c']);
            let digits = text.strip_prefix('+').unwrap_or(text);
            z.flags.cet.isa_level = match digits.trim_start_matches('0') {
                "2" if digits.bytes().all(|b| b.is_ascii_digit()) => bald_elf_types::GNU_PROPERTY_X86_ISA_1_V2,
                "3" if digits.bytes().all(|b| b.is_ascii_digit()) => bald_elf_types::GNU_PROPERTY_X86_ISA_1_V3,
                "4" if digits.bytes().all(|b| b.is_ascii_digit()) => bald_elf_types::GNU_PROPERTY_X86_ISA_1_V4,
                _ => return Err(msg(format!("invalid x86-64 ISA level: {s}"))),
            };
        }
        "force-bti" => z.flags.cet.force_bti = true,
        "pac-plt" => z.flags.cet.pac_plt = true,
        s if s == "pauth-report" || s.starts_with("pauth-report=") => {
            if lld {
                z.flags.cet.pauth_report = match s.strip_prefix("pauth-report=").unwrap_or("") {
                    "none" => bald_args_elf::CetReport::None,
                    "warning" => bald_args_elf::CetReport::Warning,
                    "error" => bald_args_elf::CetReport::Error,
                    value => {
                        return Err(msg(format!("unknown -z pauth-report= value: {value}")));
                    }
                };
            } else {
                ignored(s);
            }
        }
        "zicfiss=always" if lld => z.flags.cet.zicfiss = Some(true),
        "zicfiss=never" if lld => z.flags.cet.zicfiss = Some(false),
        "zicfiss=implicit" if lld => z.flags.cet.zicfiss = None,
        s if lld && s.starts_with("zicfiss=") => return Err(msg(format!("unknown -z {s} value"))),
        s if lld && s.starts_with("zicfiss-report") => {
            z.flags.cet.zicfiss_report = feature_report(s, &s["zicfiss-report".len()..], false)?;
        }
        s if lld && s.starts_with("zicfilp-unlabeled-report") => {
            z.flags.cet.zicfilp_report = feature_report(s, &s["zicfilp-unlabeled-report".len()..], false)?;
        }
        "gcs=always" => z.flags.cet.gcs = Some(true),
        "gcs=never" => z.flags.cet.gcs = Some(false),
        "gcs=implicit" => z.flags.cet.gcs = None,
        // GNU's aarch64_parse_gcs_option claims every `gcs…` keyword;
        // ld.lld refuses any other `gcs=` value, or none.
        s if s == "gcs" || s.starts_with("gcs=") || !lld && s.starts_with("gcs") && !s.starts_with("gcs-report") => {
            return Err(msg(format!("unrecognized value '-z {s}'")));
        }
        s if s.starts_with("bti-report") => {
            z.flags.cet.bti_report = Some(feature_report(s, &s["bti-report".len()..], !lld)?);
        }
        s if s.starts_with("gcs-report-dynamic") => {
            z.flags.cet.gcs_report_dynamic = Some(feature_report(s, &s["gcs-report-dynamic".len()..], false)?);
        }
        s if s.starts_with("gcs-report") => {
            z.flags.cet.gcs_report = Some(feature_report(s, &s["gcs-report".len()..], !lld)?);
        }
        "rewrite-endbr" => z.flags.cet.rewrite_endbr = true,
        "lam-u48" => {
            z.flags.cet.lam_u48 = true;
            z.flags.cet.lam_u57 = true;
        }
        "lam-u57" => z.flags.cet.lam_u57 = true,
        s if s.starts_with("lam-report=") => {
            let report = feature_report(s, &s["lam-report".len()..], false)?;
            z.flags.cet.lam_u48_report = report;
            z.flags.cet.lam_u57_report = report;
        }
        s if s.starts_with("lam-u48-report=") => {
            z.flags.cet.lam_u48_report = feature_report(s, &s["lam-u48-report".len()..], false)?;
        }
        s if s.starts_with("lam-u57-report=") => {
            z.flags.cet.lam_u57_report = feature_report(s, &s["lam-u57-report".len()..], false)?;
        }
        // The property promises no copy relocation, so it implies
        // -z nocopyreloc, as in GNU ld.
        "indirect-extern-access" => {
            z.flags.cet.indirect_extern_access = Some(true);
            z.flags.indirect_extern_no_copy = true;
        }
        "noindirect-extern-access" => z.flags.cet.indirect_extern_access = Some(false),
        // GNU ld 2.39 and later bind protected data locally already.
        "noextern-protected-data" => {}
        s if s.starts_with("isa-level-report=") => {
            z.flags.cet.isa_level_report = match &s["isa-level-report=".len()..] {
                "none" => 0,
                "needed" => 1,
                "used" => 2,
                "all" => 3,
                other => {
                    return Err(msg(format!("-z isa-level-report: unknown report `{other}'")));
                }
            }
        }
        "norewrite-endbr" => z.flags.cet.rewrite_endbr = false,
        "text" => z.flags.notext = Some(false),
        "notext" | "textoff" => z.flags.notext = Some(true),
        "rodynamic" => z.flags.rodynamic = true,
        "separate-loadable-segments" => z.separate_code = Some(SeparateCode::Loadable),
        "separate-code" => z.separate_code = Some(SeparateCode::Code),
        "noseparate-code" => z.separate_code = Some(SeparateCode::Off),
        "keep-text-section-prefix" => z.keep_text_section_prefix = true,
        "nokeep-text-section-prefix" => z.keep_text_section_prefix = false,
        // These change segment permissions/layout, synthesized GNU properties,
        // GC roots, or dynamic-symbol policy. None is safe to consume as a
        // compatibility no-op.
        "execute-only" => ignored(kw),
        "norelro-nonalloc" => return Err(msg(format!("-z {kw} is not implemented"))),
        // lld's dynamic relocation format: bald writes the target's own,
        // which the link checks this against once the target is known.
        "rel" => z.flags.dynamic_rela = Some(false),
        "rela" => z.flags.dynamic_rela = Some(true),
        // lld's: no PT_GNU_STACK header at all; the loader's default
        // stack (executable on some old kernels) applies.
        "nognustack" => z.flags.nognustack = true,
        // lld's tombstone for a dead reference from a non-allocated section.
        s if s.starts_with("dead-reloc-in-nonalloc=") => {
            let rule = &s["dead-reloc-in-nonalloc=".len()..];
            let (glob, value) = rule
                .rsplit_once('=')
                .ok_or_else(|| literal("-z dead-reloc-in-nonalloc: expected <section_glob>=<value>"))?;
            let value = bald_args_spelling::numbers::llvm_unsigned(value, 0).ok_or_else(|| {
                msg(format!("-z dead-reloc-in-nonalloc: expected a non-negative integer, but got '{value}'"))
            })?;
            z.flags.dead_reloc.push((glob.to_string(), value));
        }
        s if s.starts_with("common-page-size=") => {
            let v = number(&s["common-page-size=".len()..]).ok_or_else(|| msg(format!("-z {s}: bad value")))?;
            if !v.is_power_of_two() && (lld || v != 0) {
                return Err(msg(format!("-z common-page-size={v:#x}: must be a power of two")));
            }
            z.flags.common_page_size = (v != 0).then_some(v);
        }
        // GNU ld and lld warn and go on; a newer compiler driver may pass
        // keywords this linker predates.
        other => ignored(other),
    }
    Ok(())
}
/// The `-z` keywords ld.lld 23 does not take: it
/// warns and ignores them, where GNU ld (or mold) acts on them.
pub fn lld_ignores_z(kw: &str) -> bool {
    matches!(
        kw,
        "execstack-if-needed"
            | "memory-seal"
            | "nomemory-seal"
            | "unique-symbol"
            | "nounique-symbol"
            | "unique"
            | "nounique"
            | "mark-plt"
            | "nomark-plt"
            | "globalaudit"
            | "nodump"
            | "loadfltr"
            | "lam-u48"
            | "lam-u57"
            | "ibt"
            | "ibtplt"
            | "x86-64-baseline"
            | "x86-64-v2"
            | "x86-64-v3"
            | "x86-64-v4"
            | "common"
            | "nocommon"
            | "textoff"
            | "indirect-extern-access"
            | "noindirect-extern-access"
            | "noextern-protected-data"
            | "noreloc-overflow"
            | "report-relative-reloc"
            | "rewrite-endbr"
            | "norewrite-endbr"
    ) || ["call-nop=", "isa-level-report=", "lam-report=", "lam-u48-report=", "lam-u57-report="]
        .iter()
        .any(|prefix| kw.starts_with(prefix))
}
/// The `=none|warning|error` of `-z bti-report`, `-z gcs-report` or `-z
/// gcs-report-dynamic`; GNU ld reads the bare option as `=warning`.
/// GNU's aarch64 reports take an empty value as `=warning` where
/// `allow_empty`; gcs-report-dynamic and every ld.lld report need one.
fn feature_report(option: &str, value: &str, allow_empty: bool) -> Result<bald_args_elf::CetReport> {
    use bald_args_elf::CetReport;
    Ok(match value {
        "" if allow_empty => CetReport::Warning,
        "=warning" => CetReport::Warning,
        "=none" => CetReport::None,
        "=error" => CetReport::Error,
        _ => return Err(msg(format!("unknown -z option: {option}"))),
    })
}
/// Parse LLD segment protections: lowercase `r`, `w`, `x` and optional dashes.
pub fn parse_prot(v: &str) -> Result<i32> {
    const MASKS: [u8; 256] = {
        let mut masks = [u8::MAX; 256];
        masks[b'r' as usize] = 1; // VM_PROT_READ
        masks[b'w' as usize] = 2; // VM_PROT_WRITE
        masks[b'x' as usize] = 4; // VM_PROT_EXECUTE
        masks[b'-' as usize] = 0;
        masks
    };
    let mut p = 0;
    for c in v.bytes() {
        let mask = MASKS[usize::from(c)];
        if mask == u8::MAX {
            return Err(msg(format!("-segprot: invalid protection {v:?}: expected r, w, x, or -")));
        }
        p |= i32::from(mask);
    }
    Ok(p)
}
/// A platform by name, or by its `PLATFORM_*` number as ld64 and lld take it.
pub fn parse_macho_platform(platform: &str) -> Result<u32> {
    if let Ok(number @ 1..=12) = platform.parse::<u32>() {
        return Ok(number);
    }
    Ok(match platform.to_ascii_lowercase().replace(' ', "-").as_str() {
        "macos" => 1,
        "ios" => 2,
        "tvos" => 3,
        "watchos" => 4,
        "bridgeos" => 5,
        "maccatalyst" | "mac-catalyst" | "ios-macabi" => 6,
        "iossimulator" | "ios-simulator" => 7,
        "tvossimulator" | "tvos-simulator" => 8,
        "watchossimulator" | "watchos-simulator" => 9,
        "driverkit" => 10,
        "xros" | "visionos" => 11,
        "xrsimulator" | "xros-simulator" | "visionos-simulator" => 12,
        other => return Err(msg(format!("unknown Mach-O platform {other:?}"))),
    })
}
pub fn expand_sysroot_path(path: &Path, sysroot: Option<&Path>) -> PathBuf {
    let text = path.to_string_lossy();
    let tail =
        text.strip_prefix('=').or_else(|| text.strip_prefix("$SYSROOT")).or_else(|| text.strip_prefix("${SYSROOT}"));
    let Some(tail) = tail else {
        return path.to_path_buf();
    };
    match sysroot {
        Some(root) if !root.as_os_str().is_empty() && root != Path::new("/") => {
            let mut joined = root.as_os_str().to_os_string();
            joined.push(tail);
            PathBuf::from(joined)
        }
        // With no sysroot the marker is dropped: `=dir` is `dir`, and
        // `=/usr/lib` is `/usr/lib`.
        Some(_) | None => PathBuf::from(tail),
    }
}
/// Parse a Mach-O dylib/version (`x[.y[.z]]`) into its packed form.
///
/// The encoding is 16 bits of major and 8 each of minor and patch, so the
/// ranges are not the same and a value that overflows its field would silently
/// corrupt the next one — `1.0.256` must be rejected, not wrapped.
pub fn parse_dylib_version(v: &str) -> Result<u32> {
    if v.bytes().all(|b| b == b'.') {
        return Err(msg(format!("bad dylib version \"{v}\": expected a decimal component")));
    }
    // ld64 skips empty components in dylib identities, unlike deployments.
    let mut parts = v.split('.').filter(|part| !part.is_empty());
    let mut field = |max: u32, what: &str| -> Result<u32> {
        match parts.next() {
            None | Some("") => Ok(0),
            Some(t) => {
                if !t.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(msg(format!("bad dylib version \"{v}\": {what} is not unsigned decimal")));
                }
                let n: u32 =
                    t.parse().map_err(|_| msg(format!("bad dylib version \"{v}\": {what} is not a number")))?;
                if n > max {
                    return Err(msg(format!("bad dylib version \"{v}\": {what} must be 0..={max}")));
                }
                Ok(n)
            }
        }
    };
    let major = field(0xffff, "major")?;
    let minor = field(0xff, "minor")?;
    let patch = field(0xff, "patch")?;
    if parts.next().is_some() {
        return Err(msg(format!("bad dylib version \"{v}\": expected at most x.y.z")));
    }
    Ok((major << 16) | (minor << 8) | patch)
}
/// Deployment versions require every explicitly spelled component to be present.
pub fn parse_deployment_version(v: &str) -> Result<u32> {
    if v.split('.').any(str::is_empty) {
        return Err(msg(format!("bad deployment version \"{v}\": empty component")));
    }
    parse_dylib_version(v)
}
/// Validate an emulation and retain its complete ELF target identity.
/// PE emulations use their frontend's machine selection instead.
/// What an emulation name (`-m`, `LDEMULATION`, a driver's triple) selects.
pub struct Emulation {
    /// The ELF target, or `None` for a PE emulation.
    pub target: Option<bald_elf_types::Arch>,
    /// FreeBSD's OS ABI for its `_fbsd` emulations.
    pub osabi: Option<u8>,
    pub bare_metal: bool,
    pub pe_machine: Option<u16>,
}

pub fn emulation(name: &str) -> Result<Emulation> {
    Ok(Emulation {
        target: check_emulation(name)?,
        osabi: name.ends_with("_fbsd").then_some(9),
        bare_metal: bald_args_spelling::program::bare_metal_emulation(name),
        pe_machine: match name {
            "i386pe" => Some(0x014c),
            "i386pep" => Some(0x8664),
            "arm64pe" => Some(0xaa64),
            _ => None,
        },
    })
}

pub fn check_emulation(emu: &str) -> Result<Option<bald_elf_types::Arch>> {
    match emu {
        "i386pep" | "i386pe" | "arm64pe" => Ok(None),
        "thumb2pe" => Err(literal("unsupported emulation thumb2pe: Bald does not link 32-bit ARM (Thumb-2) PE images")),
        "arm64ecpe" | "arm64xpe" => {
            Err(msg(format!("unsupported emulation {emu}: Bald does not link ARM64EC or ARM64X PE images")))
        }
        other => match bald_elf_types::Arch::from_emulation(other) {
            Some(target) => Ok(Some(target)),
            None => Err(msg(format!(
                "unsupported emulation {other} \
                 (x86-64/PE64, aarch64, riscv64, riscv32, i386, arm, sh4, loongarch64, loongarch32, \
                 ppc64le, ppc64, s390x, m68k, sparc64, ppc32; aarch64_be, armeb, riscv64/riscv32 \
                 big-endian, sh4eb)"
            ))),
        },
    }
}
/// LLD's remapping rule, including escaped literal equals in the glob.
pub fn parse_remap_rule(rule: &str) -> Result<(Vec<u8>, PathBuf)> {
    parse_remap_bytes(rule.as_bytes())
}
pub fn parse_remap_bytes(rule: &[u8]) -> Result<(Vec<u8>, PathBuf)> {
    parse_remap_bytes_for(rule, true)
}
/// GNU retains further equals in the replacement filename; LLD rejects them.
pub fn parse_remap_bytes_for(rule: &[u8], lld: bool) -> Result<(Vec<u8>, PathBuf)> {
    let mut escaped = false;
    let separator = rule.iter().position(|&byte| {
        let separator = byte == b'=' && !escaped;
        escaped = byte == b'\\' && !escaped;
        separator
    });
    let parts = separator.map(|at| (&rule[..at], &rule[at + 1..]));
    let Some((from, to)) = parts.filter(|(_, to)| !to.is_empty() && (!lld || !to.contains(&b'='))) else {
        return Err(msg(format!("--remap-inputs needs <glob>=<file>, not {:?}", String::from_utf8_lossy(rule))));
    };
    #[cfg(unix)]
    let path = {
        use std::os::unix::ffi::OsStrExt;
        PathBuf::from(std::ffi::OsStr::from_bytes(to))
    };
    #[cfg(not(unix))]
    let path = PathBuf::from(std::str::from_utf8(to)?);
    Ok((from.to_vec(), path))
}
pub fn parse_hash_style(style: &str) -> Result<HashStyle> {
    Ok(match style {
        "sysv" => HashStyle::Sysv,
        "gnu" => HashStyle::Gnu,
        "both" => HashStyle::Both,
        _ => return Err(msg(format!("unknown hash style: {style}"))),
    })
}
pub fn parse_unresolved(mode: &str) -> Result<Unresolved> {
    Ok(match mode {
        "ignore-all" => Unresolved::IgnoreAll,
        "report-all" => Unresolved::ReportAll,
        "ignore-in-object-files" => Unresolved::IgnoreInObjectFiles,
        "ignore-in-shared-libs" => Unresolved::IgnoreInSharedLibs,
        other => {
            return Err(msg(format!("unknown --unresolved-symbols mode: {other}")));
        }
    })
}
pub fn parse_section_start(spec: &str, lld: bool) -> Result<(String, u64)> {
    let Some((name, addr)) = spec.split_once('=').filter(|(_, addr)| !addr.is_empty()) else {
        return Err(msg(format!("--section-start expects NAME=ADDRESS, got `{spec}`")));
    };
    Ok((name.to_string(), parse_section_address(addr, lld)?))
}
/// Hexadecimal section/segment addresses. GNU also takes leading ASCII space, a
/// sign (mod 2^64), `0X`, and "" as 0 (strtoul). No trailing padding.
pub fn parse_section_address(text: &str, lld: bool) -> Result<u64> {
    let body = if lld { text } else { text.trim_start_matches([' ', '\t', '\n', '\r', '\x0b', '\x0c']) };
    let (negative, body) = match (lld, body.as_bytes().first()) {
        (false, Some(b'-')) => (true, &body[1..]),
        (false, Some(b'+')) => (false, &body[1..]),
        _ => (false, body),
    };
    let hex = body.strip_prefix("0x").or_else(|| if lld { None } else { body.strip_prefix("0X") }).unwrap_or(body);
    let value = match u64::from_str_radix(hex, 16) {
        _ if !lld && text.is_empty() => 0,
        Ok(value) if hex.bytes().all(|b| b.is_ascii_hexdigit()) => value,
        _ => return Err(msg(format!("cannot parse address `{text}`"))),
    };
    Ok(if negative { value.wrapping_neg() } else { value })
}
pub fn parse_u64(val: &str) -> Result<u64, std::num::ParseIntError> {
    if let Some(hex) = val.strip_prefix("0x").or_else(|| val.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16)
    } else {
        val.parse::<u64>()
    }
}

/// A number as GNU ld and lld read `-z` values, the PE sizes and lld's
/// `--image-base`: C's `strtoul` in base 0 (`0x` hex, a leading `0` octal,
/// else decimal), with nothing before the digits and nothing after them.
pub fn parse_c_u64(text: &str) -> Option<u64> {
    if !text.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    match bald_args_spelling::numbers::strtoul(text) {
        (Some(value), "") => Some(value),
        _ => None,
    }
}

/// An absolute value, alias or deferred linker-script expression.
pub enum DefsymRhs {
    Abs(u64),
    Alias(String),
    Expr(String),
}

// Bit 0 is GNU statement-name syntax; bit 1 is LLD syntax.
const DEFSYM_NAME_BYTES: [u8; 256] = {
    let mut table = [0; 256];
    let mut index = 0;
    while index < 256 {
        let byte = index as u8;
        table[index] = if byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'$' | b'-') {
            3
        } else if matches!(byte, b'/' | b'~' | b'\\') {
            1
        } else {
            0
        };
        index += 1;
    }
    table
};

pub fn parse_defsym(s: &str, lld: bool) -> Result<(String, DefsymRhs)> {
    parse_defsym_for(s, lld, None)
}

#[inline(always)]
fn parse_defsym_for(s: &str, lld: bool, diagnostics: Option<&Diagnostics>) -> Result<(String, DefsymRhs)> {
    let text = s;
    if let Some((name, val)) = text.split_once('=') {
        let (name, val) = (name.trim_ascii(), val.trim_ascii());
        // Keep ordinary options allocation-equivalent to the direct path.
        if !name.is_empty()
            && !val.is_empty()
            && name.bytes().all(|b| DEFSYM_NAME_BYTES[b as usize] & if lld { 2 } else { 1 } != 0)
            && !name.starts_with('-')
            && (lld || !name.as_bytes()[0].is_ascii_digit())
            && !name.ends_with('-')
        {
            return Ok((name.to_owned(), defsym_rhs(val, lld)));
        }
    }
    let (name, val, op) = bald_args_defsym_lex::parse(text, lld, diagnostics)?;
    let val = val.trim_ascii();
    if val.is_empty() {
        return Err(msg(format!("--defsym expects name=value, got `{s}`")));
    }
    let rhs = match op {
        Some(op) => DefsymRhs::Expr(format!("\"{name}\" {op} ({val})")),
        None => defsym_rhs(val, lld),
    };
    Ok((name, rhs))
}

fn defsym_rhs(val: &str, lld: bool) -> DefsymRhs {
    let number = if lld {
        parse_u64(val)
    } else {
        let digits = val.strip_prefix('+').unwrap_or(val);
        if digits.len() > 1 && digits.starts_with('0') && !digits[1..].starts_with(['x', 'X']) {
            u64::from_str_radix(&digits[1..], 8)
        } else {
            parse_u64(val)
        }
    };
    match number {
        Ok(n) => DefsymRhs::Abs(n),
        // `SIZEOF_HEADERS` is a keyword even standing alone, as in GNU ld.
        Err(_)
            if val.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'$'))
                && !val.starts_with(|c: char| c.is_ascii_digit())
                && !matches!(val, "." | "SIZEOF_HEADERS")
                && (lld || !val.starts_with('$'))
                && !(val.len() > 1
                    && (matches!(val.as_bytes().last(), Some(b'h' | b'H'))
                        || !lld
                            && matches!(
                                val.as_bytes().last(),
                                Some(b'x' | b'X' | b'b' | b'B' | b'o' | b'O' | b'd' | b'D')
                            ))
                    && val.as_bytes()[..val.len() - 1].iter().all(u8::is_ascii_hexdigit)) =>
        {
            DefsymRhs::Alias(val.to_string())
        }
        Err(_) => DefsymRhs::Expr(val.to_string()),
    }
}

pub fn push_defsym(
    state: &mut bald_args_state::ElfDynamicState,
    text: &str,
    lld: bool,
    position: usize,
    group: u32,
    diagnostics: &Diagnostics,
) -> Result<()> {
    use bald_args_state::DefsymKind;
    if let Some(assign) = bald_args_defsym_lex::wrapper(text, lld)? {
        state.extraction_definitions.push((assign.name.as_bytes().to_vec(), position, assign.provide, group));
        bald_input_script::cli::start(&mut state.cli_script_order, state.defsyms.len());
        state
            .cli_script_order
            .as_mut()
            .unwrap()
            .events
            .push((position, bald_input_script::CliScriptEvent::Frozen(Box::new(assign))));
        return Ok(());
    }
    let (name, rhs) = parse_defsym_for(text, lld, Some(diagnostics))?;
    {
        let number = (state.defsyms.len(), matches!(&rhs, DefsymRhs::Abs(_)));
        bald_input_script::cli::push(&mut state.cli_script_order, position, text, number);
    }
    // `--defsym=sym=sym` defines nothing new: its read extracts a member.
    let self_alias = matches!(&rhs, DefsymRhs::Alias(target) if *target == name);
    if !lld && !self_alias {
        state.extraction_definitions.push((name.as_bytes().to_vec(), position, false, group));
    }
    match (name, rhs) {
        (n, DefsymRhs::Abs(v)) => {
            record_defsym(state, DefsymKind::Absolute, state.defsyms.len());
            state.defsyms.push((n, v));
        }
        (n, DefsymRhs::Alias(a)) => {
            record_defsym(state, DefsymKind::Alias, state.defsym_aliases.len());
            state.defsym_aliases.push((n, a));
        }
        (n, DefsymRhs::Expr(e)) => {
            record_defsym(state, DefsymKind::Expression, state.defsym_exprs.len());
            state.defsym_exprs.push((n, e));
        }
    }
    Ok(())
}

fn record_defsym(state: &mut bald_args_state::ElfDynamicState, kind: bald_args_state::DefsymKind, index: usize) {
    use bald_args_state::DefsymKind;
    if state.defsym_order.is_empty() {
        if kind == DefsymKind::Absolute {
            return;
        }
        state.defsym_order.extend((0..state.defsyms.len()).map(|index| (DefsymKind::Absolute, index)));
    }
    state.defsym_order.push((kind, index));
}

pub fn check_oformat(name: &str) -> Result<Option<bald_args_elf_formats::RawFormat>> {
    if let Some(format) = bald_args_elf_formats::RawFormat::from_name(name) {
        return Ok(Some(format));
    }
    if name.starts_with("elf64") || name.starts_with("elf32") || name == "default" {
        return Ok(None);
    }
    Err(msg(format!(
        "--oformat {name} is not a format bald writes (binary, ihex, srec or an \
         elf32-*/elf64-* name)"
    )))
}

pub fn parse_address(text: &str) -> Result<u64> {
    parse_c_u64(text.trim()).ok_or_else(|| msg(format!("cannot parse address `{text}`")))
}

/// An aux input's contents, folded into the args hash: XXH3-128 folded to 64
/// bits, as a multi-megabyte version script makes byte-serial FNV-1a slow.
pub fn content_hash(bytes: &[u8]) -> u64 {
    let wide = twox_hash::XxHash3_128::oneshot(bytes);
    (wide as u64) ^ ((wide >> 64) as u64)
}

/// Plain FNV-1a, for names folded into the args hash.
pub fn fnv1a(bytes: &[u8]) -> u64 {
    let mut h = 0xCBF2_9CE4_8422_2325u64;
    for &b in bytes {
        h = (h ^ b as u64).wrapping_mul(0x0000_0100_0000_01B3);
    }
    h
}

const HELP: &str = include_str!("help-summary.txt");
const DETAILED_HELP: &str = include_str!("help.txt");
// libtool looks for this line in the help of compatible linker drivers.
const SUPPORTED_TARGETS: &str = "bald: supported targets: elf64-x86-64 elf32-i386 elf64-littleaarch64 elf64-bigaarch64 elf32-littlearm elf32-bigarm elf64-littleriscv elf64-bigriscv elf32-littleriscv elf32-bigriscv elf64-loongarch elf32-loongarch elf64-powerpcle elf64-powerpc elf32-powerpc elf64-s390 elf64-sparc elf32-m68k elf32-sh-linux elf32-shbig-linux";

/// Includes GNU compatibility for Meson and libtool detection.
pub const VERSION: &str = concat!("bald ", env!("CARGO_PKG_VERSION"), " (compatible with GNU linkers)");

/// The stdout response to an informational option.
pub fn print_text(request: PrintRequest) -> String {
    let text = match request {
        PrintRequest::Help => return HELP.to_string(),
        PrintRequest::DetailedHelp => format!("{DETAILED_HELP}\n{SUPPORTED_TARGETS}"),
        PrintRequest::Version => return bald_args_gnu_defaults::version(false),
        PrintRequest::TargetHelp => "See --help-all for target-specific options.".to_string(),
        PrintRequest::OutputFormat => if cfg!(target_arch = "aarch64") {
            "elf64-littleaarch64"
        } else if cfg!(target_arch = "riscv64") {
            "elf64-littleriscv"
        } else {
            "elf64-x86-64"
        }
        .to_string(),
        PrintRequest::Sysroot(path) => path.display().to_string(),
    };
    format!("{text}\n")
}

/// GNU and LLD Power10 stub ISA choice; None outside this option family.
/// GNU's ppc64elf.em compares values with strcasecmp; ld.lld takes every
/// value but `no` as yes.
pub fn power10_stubs(arg: &str, lld: bool) -> anyhow::Result<Option<Option<bool>>> {
    let mode = match arg {
        "--power10-stubs" => Some(true),
        "--no-power10-stubs" => Some(false),
        _ => match arg.strip_prefix("--power10-stubs=") {
            Some(value) if value.eq_ignore_ascii_case("yes") && (!lld || value == "yes") => Some(true),
            Some(value) if value.eq_ignore_ascii_case("no") && (!lld || value == "no") => Some(false),
            Some(value) if value.eq_ignore_ascii_case("auto") && (!lld || value == "auto") => None,
            Some(_) if lld => Some(true),
            Some(value) => return Err(msg(format!("unknown --power10-stubs value: {value}"))),
            None => return Ok(None),
        },
    };
    Ok(Some(mode))
}

/// Apply a diagnostic limit using LLVM's signed integer option grammar.
pub fn set_error_limit(
    text: &str,
    state: &mut bald_args_state::DiagnosticsState,
    diagnostics: &bald_args_diagnostics::Diagnostics,
) -> Result<()> {
    let value = bald_args_spelling::numbers::llvm_signed(text, 10)
        .ok_or_else(|| msg(format!("--error-limit: number expected, but got {text}")))?;
    state.error_limit = value as usize;
    diagnostics.set_error_limit(state.error_limit);
    Ok(())
}

/// Validate LLD's selective LTO temporary-stage spelling.
pub fn check_save_temps_stage(stage: &str) -> Result<()> {
    if bald_lto_control::SaveTempsStage::of(stage).is_none() {
        return Err(msg(format!("unknown --save-temps value: {stage}")));
    }
    Ok(())
}

/// Apply GNU's positional strip mode without changing LLD's retain filter.
pub fn retain_mode(
    common: &mut bald_args_state::CommonState,
    link: &mut bald_args_state::ElfLinkState,
    retaining: bool,
) {
    if common.mode.lld() {
        return;
    }
    if retaining {
        common.strip_all = false;
        common.strip_debug = false;
    } else {
        link.retain_symbols = None;
    }
}

/// LLD keeps independent paging flags; GNU selects one positional mode.
pub fn magic_mode(layout: &mut ElfLayoutState, lld: bool, omagic: bool, enabled: bool) {
    use bald_args_elf::Magic;
    let mut o = layout.magic == Magic::OMagic;
    if omagic {
        o = enabled;
    } else {
        layout.lld_nmagic = enabled;
    }
    layout.magic = if !lld {
        if !enabled {
            Magic::Normal
        } else if omagic {
            Magic::OMagic
        } else {
            Magic::NMagic
        }
    } else if o {
        Magic::OMagic
    } else if layout.lld_nmagic {
        Magic::NMagic
    } else {
        Magic::Normal
    };
}

#[cfg(test)]
mod input_format_tests {
    #[test]
    fn mingw_image_targets_restore_coff_input() {
        for name in ["pei-x86-64", "pei-i386"] {
            assert!(!super::check_input_format(name).unwrap());
        }
    }
}
