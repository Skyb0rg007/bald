use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use bald_args_diagnostics::Diagnostics;
use bald_args_elf::{BuildId, DebugCompress, HashStyle, OrphanHandling, Unresolved};
use bald_args_elf_formats::MemtagMode;
use bald_args_state::{PrintRequest, ZOptions};
use bald_elf_types::{
    DF_1_GLOBAL, DF_1_INITFIRST, DF_1_INTERPOSE, DF_1_LOADFLTR, DF_1_NODEFLIB, DF_1_NODELETE,
    DF_1_NODUMP, DF_1_NOOPEN, DF_1_ORIGIN, DF_ORIGIN,
};
use bald_layout_control::SeparateCode;

/// Consume the next option value, retaining the flag in missing-value errors.
#[inline]
pub fn required_value<'arg>(
    argv: &mut impl Iterator<Item = &'arg str>,
    flag: &str,
) -> Result<&'arg str> {
    argv.next()
        .ok_or_else(|| anyhow::anyhow!("{flag} requires an argument"))
}

/// One `--compress-sections` rule: the glob and what to do with what it
/// matches.
pub fn parse_compress_rule(
    diagnostics: &Diagnostics,
    text: &str,
) -> Result<(String, DebugCompress)> {
    let (glob, scheme) = text
        .rsplit_once('=')
        .with_context(|| format!("--compress-sections={text}: expected <glob>=<scheme>"))?;
    // lld takes a `:level` suffix; bald compresses at one level, chosen so
    // the stream is deterministic, and says so rather than pretending to
    // honour a number.
    let (scheme, level) = match scheme.split_once(':') {
        Some((s, l)) => (s, Some(l)),
        None => (scheme, None),
    };
    if let Some(l) = level {
        diagnostics.warn(format_args!(
            "--compress-sections: level {l} ignored, bald compresses at one level"
        ));
    }
    let scheme = match scheme {
        "zlib" => DebugCompress::Zlib,
        "zstd" => DebugCompress::Zstd,
        "none" => DebugCompress::None,
        other => bail!("--compress-sections: unknown scheme `{other}`"),
    };
    Ok((glob.to_string(), scheme))
}

/// `-b <format>`: `binary` embeds the following files; the ELF names this
/// linker already reads are accepted; anything else is refused.
pub fn check_input_format(name: &str) -> Result<bool> {
    match name {
        "binary" => Ok(true),
        "default"
        | "elf32-i386"
        | "elf64-x86-64"
        | "elf64-littleaarch64"
        | "elf64-littleriscv"
        | "elf64-x86-64-freebsd" => Ok(false),
        other => bail!("-b {other}: unsupported input format"),
    }
}

pub fn parse_orphan_handling(mode: &str) -> Result<OrphanHandling> {
    Ok(match mode {
        "place" => OrphanHandling::Place,
        "warn" => OrphanHandling::Warn,
        "error" => OrphanHandling::Error,
        "discard" => OrphanHandling::Discard,
        other => bail!("unknown --orphan-handling mode: {other}"),
    })
}

pub fn check_package_metadata(text: &str) -> Result<()> {
    let bytes = text.as_bytes();
    let mut at = 0usize;
    if json_value(bytes, &mut at, 0).is_none() || {
        json_whitespace(bytes, &mut at);
        at != bytes.len()
    } {
        bail!("--package-metadata is not valid JSON: {text}");
    }
    Ok(())
}

fn json_whitespace(b: &[u8], at: &mut usize) {
    while b
        .get(*at)
        .is_some_and(|byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
    {
        *at += 1;
    }
}

/// One JSON value at `at`, advancing past it. `None` on anything malformed.
fn json_value(b: &[u8], at: &mut usize, depth: u32) -> Option<()> {
    // A deeply nested payload is a mistake either way, and the recursion is
    // the parser's own stack.
    if depth > 64 {
        return None;
    }
    json_whitespace(b, at);
    let byte = *b.get(*at)?;
    match byte {
        b'{' | b'[' => {
            let (close, is_object) = if byte == b'{' {
                (b'}', true)
            } else {
                (b']', false)
            };
            *at += 1;
            json_whitespace(b, at);
            if *b.get(*at)? == close {
                *at += 1;
                return Some(());
            }
            loop {
                if is_object {
                    if *b.get(*at)? != b'"' {
                        return None;
                    }
                    json_value(b, at, depth + 1)?;
                    json_whitespace(b, at);
                    if *b.get(*at)? != b':' {
                        return None;
                    }
                    *at += 1;
                }
                json_value(b, at, depth + 1)?;
                json_whitespace(b, at);
                match *b.get(*at)? {
                    b',' => {
                        *at += 1;
                        json_whitespace(b, at);
                    }
                    c if c == close => {
                        *at += 1;
                        return Some(());
                    }
                    _ => return None,
                }
            }
        }
        b'"' => {
            *at += 1;
            loop {
                match *b.get(*at)? {
                    b'"' => {
                        *at += 1;
                        return Some(());
                    }
                    b'\\' => {
                        *at += 1;
                        match *b.get(*at)? {
                            b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => *at += 1,
                            b'u' => {
                                *at += 1;
                                for _ in 0..4 {
                                    if !b.get(*at)?.is_ascii_hexdigit() {
                                        return None;
                                    }
                                    *at += 1;
                                }
                            }
                            _ => return None,
                        }
                    }
                    0..=0x1f => return None,
                    _ => *at += 1,
                }
            }
        }
        b't' | b'f' | b'n' => {
            for word in [&b"true"[..], b"false", b"null"] {
                if b[*at..].starts_with(word) {
                    *at += word.len();
                    return Some(());
                }
            }
            None
        }
        b'-' | b'0'..=b'9' => {
            if byte == b'-' {
                *at += 1;
            }
            match *b.get(*at)? {
                b'0' => *at += 1,
                b'1'..=b'9' => json_digits(b, at)?,
                _ => return None,
            }
            if b.get(*at) == Some(&b'.') {
                *at += 1;
                json_digits(b, at)?;
            }
            if b.get(*at).is_some_and(|byte| matches!(byte, b'e' | b'E')) {
                *at += 1;
                if b.get(*at).is_some_and(|byte| matches!(byte, b'+' | b'-')) {
                    *at += 1;
                }
                json_digits(b, at)?;
            }
            Some(())
        }
        _ => None,
    }
}

/// Consume one or more decimal digits without imposing a numeric range.
fn json_digits(b: &[u8], at: &mut usize) -> Option<()> {
    let start = *at;
    while b.get(*at).is_some_and(u8::is_ascii_digit) {
        *at += 1;
    }
    (*at != start).then_some(())
}

/// Parse the argument of `--build-id=<style>`.
pub fn parse_build_id(style: &str) -> Result<Option<BuildId>> {
    Ok(match style {
        "none" => None,
        "md5" => Some(BuildId::Hash(16)),
        "uuid" => {
            let mut bytes = Box::new([0; 16]);
            getrandom::fill(&mut bytes[..]).map_err(|e| anyhow::anyhow!("--build-id=uuid: {e}"))?;
            Some(BuildId::Uuid(bytes))
        }
        s if s.starts_with("0x") || s.starts_with("0X") => {
            let hex = &s[2..];
            if hex.is_empty() || hex.len() % 2 != 0 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                bail!("--build-id={s}: expected an even-length hex string");
            }
            let bytes = (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect();
            Some(BuildId::Hex(bytes))
        }
        // lld's lengths: its `tree` is sha1, and `fast` an 8-byte hash.
        "sha1" | "tree" => Some(BuildId::Hash(20)),
        "fast" => Some(BuildId::Hash(8)),
        // As mold: a real SHA-256 of the output.
        "sha256" => Some(BuildId::Hash(32)),
        other => bail!("unknown --build-id style: {other}"),
    })
}

pub fn handle_z(diagnostics: &Diagnostics, kw: &str, z: &mut ZOptions) -> Result<()> {
    match kw {
        "execstack" => z.execstack = Some(true),
        "noexecstack" => z.execstack = Some(false),
        // Executable only when an input's .note.GNU-stack asks — bald's
        // default decision — but asked for, so not worth a warning. As in
        // mold, it outlasts a later `-z noexecstack` and yields to
        // `-z execstack`.
        "execstack-if-needed" => z.flags.execstack_if_needed = true,
        "dynamic-undefined-weak" => z.flags.symbols.dynamic_undefined_weak = Some(true),
        "nodynamic-undefined-weak" => z.flags.symbols.dynamic_undefined_weak = Some(false),
        s if s.starts_with("start-stop-visibility=") => {
            z.flags.symbols.start_stop_visibility =
                Some(match &s["start-stop-visibility=".len()..] {
                    "default" => 0,
                    "internal" => 1,
                    "hidden" => 2,
                    "protected" => 3,
                    other => bail!("-z start-stop-visibility: unknown visibility `{other}'"),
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
            bail!("-z mark-plt may not be used with -z retpolineplt")
        }
        "mark-plt" => z.mark_plt = true,
        "nomark-plt" => z.mark_plt = false,
        "lazy" => z.now = false,
        "defs" => z.no_undefined = true,
        "undefs" => z.no_undefined = false,
        "muldefs" => z.allow_multiple_def = true,
        "nocopyreloc" => z.flags.no_copy_reloc = true,
        // Dynamic relocations are already combined, with RELATIVE entries
        // first; leaving them unsorted would only make the loader slower.
        "combreloc" | "nocombreloc" => {}
        "nosectionheader" => z.no_section_headers = true,
        "sectionheader" => z.no_section_headers = false,
        s if s.starts_with("max-page-size=") => {
            let v = parse_u64(&s["max-page-size=".len()..])
                .map_err(|_| anyhow::anyhow!("-z {s}: bad value"))?;
            // Any power of two, as in GNU ld: glibc's tests ask for 0x100 to
            // check that the loader refuses segments aligned below a page.
            if !v.is_power_of_two() {
                bail!("-z max-page-size={v:#x}: must be a power of two");
            }
            z.max_page_size = Some(v);
        }
        // Bits the loader reads, and nothing for the linker to decide: the
        // link line is asking for a promise about this object's lifetime,
        // binding or search behaviour, and the tag carries it.
        "global" => z.flags.dt_flags_1 |= DF_1_GLOBAL,
        // DF_1_GLOBAUDIT: DT_AUDIT applies to every object the process loads.
        "globalaudit" => z.flags.dt_flags_1 |= 0x0100_0000,
        // DF_GNU_1_UNIQUE: the loader loads this object at most once.
        "unique" => z.flags.gnu_flags_1 |= 1,
        s if s.starts_with("call-nop=") => {
            let value = &s["call-nop=".len()..];
            z.flags.call_nop = match value {
                "prefix-addr" => bald_args_elf::CallNop::default(),
                "suffix-nop" => bald_args_elf::CallNop {
                    suffix: true,
                    byte: 0x90,
                },
                _ => {
                    let (suffix, byte) = value
                        .strip_prefix("prefix-")
                        .map(|byte| (false, byte))
                        .or_else(|| value.strip_prefix("suffix-").map(|byte| (true, byte)))
                        .with_context(|| format!("-z {s}: unknown padding"))?;
                    let byte = parse_u64(byte)
                        .ok()
                        .and_then(|byte| u8::try_from(byte).ok())
                        .with_context(|| format!("-z {s}: the padding must be one byte"))?;
                    bald_args_elf::CallNop { suffix, byte }
                }
            };
        }
        "report-relative-reloc" => z.flags.report_relative = true,
        "noreloc-overflow" => z.flags.no_reloc_overflow = true,
        "common" | "nocommon" => z.flags.common_type = kw == "common",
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
                parse_u64(&s["stack-size=".len()..])
                    .map_err(|_| anyhow::anyhow!("-z {s}: bad value"))?,
            );
        }
        "ibt" | "force-ibt" => {
            // lld refuses a forced IBT mark over a PLT without landing pads.
            if z.flags.cet.retpoline_plt {
                bail!("-z {kw} may not be used with -z retpolineplt");
            }
            z.flags.cet.ibt = true;
            z.flags.cet.ibt_plt = true;
            z.flags.cet.force_ibt |= kw == "force-ibt";
        }
        "retpolineplt" => {
            if z.flags.cet.ibt {
                let ibt = if z.flags.cet.force_ibt {
                    "force-ibt"
                } else {
                    "ibt"
                };
                bail!("-z {ibt} may not be used with -z retpolineplt");
            }
            if z.mark_plt {
                bail!("-z mark-plt may not be used with -z retpolineplt");
            }
            z.flags.cet.retpoline_plt = true;
        }
        "shstk" => z.flags.cet.shstk = true,
        "ibtplt" => z.flags.cet.ibt_plt = true,
        "cet-report=none" => z.flags.cet.report = bald_args_elf::CetReport::None,
        "cet-report=warning" => z.flags.cet.report = bald_args_elf::CetReport::Warning,
        "cet-report=error" => z.flags.cet.report = bald_args_elf::CetReport::Error,
        "x86-64-baseline" => {
            z.flags.cet.isa_level |= bald_elf_types::GNU_PROPERTY_X86_ISA_1_BASELINE
        }
        "x86-64-v2" => z.flags.cet.isa_level |= bald_elf_types::GNU_PROPERTY_X86_ISA_1_V2,
        "x86-64-v3" => z.flags.cet.isa_level |= bald_elf_types::GNU_PROPERTY_X86_ISA_1_V3,
        "x86-64-v4" => z.flags.cet.isa_level |= bald_elf_types::GNU_PROPERTY_X86_ISA_1_V4,
        "force-bti" => z.flags.cet.force_bti = true,
        "pac-plt" => z.flags.cet.pac_plt = true,
        "gcs=always" => z.flags.cet.gcs = Some(true),
        "gcs=never" => z.flags.cet.gcs = Some(false),
        "gcs=implicit" => z.flags.cet.gcs = None,
        s if s.starts_with("bti-report") => {
            z.flags.cet.bti_report = Some(feature_report(s, &s["bti-report".len()..])?);
        }
        s if s.starts_with("gcs-report-dynamic") => {
            z.flags.cet.gcs_report_dynamic =
                Some(feature_report(s, &s["gcs-report-dynamic".len()..])?);
        }
        s if s.starts_with("gcs-report") => {
            z.flags.cet.gcs_report = Some(feature_report(s, &s["gcs-report".len()..])?);
        }
        "rewrite-endbr" => z.flags.cet.rewrite_endbr = true,
        "lam-u48" => {
            z.flags.cet.lam_u48 = true;
            z.flags.cet.lam_u57 = true;
        }
        "lam-u57" => z.flags.cet.lam_u57 = true,
        s if s.starts_with("lam-report=") => {
            let report = feature_report(s, &s["lam-report".len()..])?;
            z.flags.cet.lam_u48_report = report;
            z.flags.cet.lam_u57_report = report;
        }
        s if s.starts_with("lam-u48-report=") => {
            z.flags.cet.lam_u48_report = feature_report(s, &s["lam-u48-report".len()..])?;
        }
        s if s.starts_with("lam-u57-report=") => {
            z.flags.cet.lam_u57_report = feature_report(s, &s["lam-u57-report".len()..])?;
        }
        // The property promises no copy relocation, so it implies
        // -z nocopyreloc, as in GNU ld.
        "indirect-extern-access" => {
            z.flags.cet.indirect_extern_access = Some(true);
            z.flags.no_copy_reloc = true;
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
                other => bail!("-z isa-level-report: unknown report `{other}'"),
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
        "execute-only" | "norelro-nonalloc" => {
            bail!("-z {kw} is not implemented")
        }
        // lld's dynamic relocation format: bald writes the target's own,
        // which the link checks this against once the target is known.
        "rel" => z.flags.dynamic_rela = Some(false),
        "rela" => z.flags.dynamic_rela = Some(true),
        // lld's: no PT_GNU_STACK header at all; the loader's default
        // stack (executable on some old kernels) applies.
        "nognustack" => z.flags.nognustack = true,
        // A chosen tombstone for dead debug references changes the image.
        s if s.starts_with("dead-reloc-in-nonalloc=") => bail!("-z {s} is not implemented"),
        s if s.starts_with("common-page-size=") => {
            let v = parse_u64(&s["common-page-size=".len()..])
                .map_err(|_| anyhow::anyhow!("-z {s}: bad value"))?;
            if !v.is_power_of_two() {
                bail!("-z common-page-size={v:#x}: must be a power of two");
            }
            z.common_page_size = Some(v);
        }
        // GNU ld and lld warn and go on; a newer compiler driver may pass
        // keywords this linker predates.
        other => diagnostics.warn(format_args!("-z {other} ignored")),
    }
    Ok(())
}

/// The `=none|warning|error` of `-z bti-report`, `-z gcs-report` or `-z
/// gcs-report-dynamic`; GNU ld reads the bare option as `=warning`.
fn feature_report(option: &str, value: &str) -> Result<bald_args_elf::CetReport> {
    use bald_args_elf::CetReport;
    Ok(match value {
        "" | "=warning" => CetReport::Warning,
        "=none" => CetReport::None,
        "=error" => CetReport::Error,
        _ => bail!("unknown -z option: {option}"),
    })
}

/// Parse a segment protection: some of `r`, `w`, `x`, or `-`/`none`.
pub fn parse_prot(v: &str) -> Result<i32> {
    if v == "-" || v.eq_ignore_ascii_case("none") {
        return Ok(0);
    }
    let mut p = 0;
    for c in v.chars() {
        p |= match c {
            'r' | 'R' => 1, // VM_PROT_READ
            'w' | 'W' => 2, // VM_PROT_WRITE
            'x' | 'X' => 4, // VM_PROT_EXECUTE
            other => bail!("-segprot: {other:?} is not one of r, w, x"),
        };
    }
    Ok(p)
}

pub fn parse_macho_platform(platform: &str) -> Result<u32> {
    Ok(match platform.to_ascii_lowercase().as_str() {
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
        other => bail!("unknown Mach-O platform {other:?}"),
    })
}

pub fn expand_sysroot_path(path: &Path, sysroot: Option<&Path>) -> PathBuf {
    let text = path.to_string_lossy();
    let tail = text
        .strip_prefix('=')
        .or_else(|| text.strip_prefix("$SYSROOT"))
        .or_else(|| text.strip_prefix("${SYSROOT}"));
    let Some(tail) = tail else {
        return path.to_path_buf();
    };
    match sysroot {
        Some(root) => root.join(tail.trim_start_matches('/')),
        // With no configured sysroot, GNU ld's marker denotes the host root.
        None => PathBuf::from(format!("/{}", tail.trim_start_matches('/'))),
    }
}

/// Parse a Mach-O dylib/version (`x[.y[.z]]`) into its packed form.
///
/// The encoding is 16 bits of major and 8 each of minor and patch, so the
/// ranges are not the same and a value that overflows its field would silently
/// corrupt the next one — `1.0.256` must be rejected, not wrapped.
pub fn parse_dylib_version(v: &str) -> Result<u32> {
    let mut parts = v.split('.');
    let mut field = |max: u32, what: &str| -> Result<u32> {
        match parts.next() {
            None | Some("") => Ok(0),
            Some(t) => {
                let n: u32 = t.parse().map_err(|_| {
                    anyhow::anyhow!("bad dylib version \"{v}\": {what} is not a number")
                })?;
                if n > max {
                    bail!("bad dylib version \"{v}\": {what} must be 0..={max}");
                }
                Ok(n)
            }
        }
    };
    let major = field(0xffff, "major")?;
    let minor = field(0xff, "minor")?;
    let patch = field(0xff, "patch")?;
    if parts.next().is_some() {
        bail!("bad dylib version \"{v}\": expected at most x.y.z");
    }
    Ok((major << 16) | (minor << 8) | patch)
}

/// Accept a linker emulation name for one of bald's supported targets, and
/// say which byte order it names (`Some(true)`: big-endian), which the
/// inputs must then have; `i386pep` is not an ELF target.
pub fn check_emulation(emu: &str) -> Result<Option<bool>> {
    match emu {
        // GNU ld's PE emulations, for MinGW's 64-bit and 32-bit x86, and
        // ld.lld's MinGW one for ARM64.
        "i386pep" | "i386pe" | "arm64pe" => Ok(None),
        // ld.lld's other MinGW emulations name targets Bald does not link.
        "thumb2pe" => bail!(
            "unsupported emulation thumb2pe: Bald does not link 32-bit ARM (Thumb-2) PE images"
        ),
        "arm64ecpe" | "arm64xpe" => {
            bail!("unsupported emulation {emu}: Bald does not link ARM64EC or ARM64X PE images")
        }
        "elf_x86_64" | "aarch64linux" | "aarch64elf" | "elf64lriscv" | "elf_i386"
        | "elf64loongarch" | "elf32loongarch" | "armelf_linux_eabi" | "armelf" | "armelf_linux"
        | "elf64lppc" => Ok(Some(false)),
        "elf64ppc" | "elf64_s390" | "elf64_sparc" => Ok(Some(true)),
        // GNU ld's RV32 emulations name the float ABI; the objects' e_flags
        // decide that, and are checked against each other.
        "elf32lriscv" | "elf32lriscv_ilp32f" | "elf32lriscv_ilp32" => Ok(Some(false)),
        // 32-bit PowerPC, as mold and GNU ld name it.
        "elf32ppc" | "elf32ppclinux" => Ok(Some(true)),
        // Little-endian SH-4; mold accepts the same two spellings.
        "shlelf_linux" | "shlelf" => Ok(Some(false)),
        // GNU ld's and mold's only m68k emulation.
        "m68kelf" => Ok(Some(true)),
        // The big-endian forms, as mold names them (and GNU ld's float-ABI
        // RISC-V variants).
        "aarch64linuxb" | "aarch64elfb" | "armelfb_linux_eabi" | "armelfb" | "shelf_linux"
        | "shelf" | "elf64briscv" | "elf64briscv_lp64f" | "elf64briscv_lp64" | "elf32briscv"
        | "elf32briscv_ilp32f" | "elf32briscv_ilp32" => Ok(Some(true)),
        other => bail!(
            "unsupported emulation {other} \
             (x86-64/PE64, aarch64, riscv64, riscv32, i386, arm, sh4, loongarch64, loongarch32, \
             ppc64le, ppc64, s390x, m68k, sparc64, ppc32; aarch64_be, armeb, riscv64/riscv32 \
             big-endian, sh4eb)"
        ),
    }
}

/// `--remap-inputs=<glob>=<file>`. The pattern may itself contain `=` only
/// before the last one, which is the separator ld and lld both use.
pub fn parse_remap_rule(rule: &str) -> Result<(String, String)> {
    match rule.rsplit_once('=') {
        Some((from, to)) if !from.is_empty() => Ok((from.to_string(), to.to_string())),
        _ => bail!("--remap-inputs needs <glob>=<file>, not {rule:?}"),
    }
}

pub fn parse_hash_style(style: &str) -> Result<HashStyle> {
    Ok(match style {
        "sysv" => HashStyle::Sysv,
        "gnu" => HashStyle::Gnu,
        "both" => HashStyle::Both,
        _ => bail!("unknown hash style: {style}"),
    })
}

pub fn parse_unresolved(mode: &str) -> Result<Unresolved> {
    Ok(match mode {
        "ignore-all" => Unresolved::IgnoreAll,
        "report-all" => Unresolved::ReportAll,
        "ignore-in-object-files" => Unresolved::IgnoreInObjectFiles,
        "ignore-in-shared-libs" => Unresolved::IgnoreInSharedLibs,
        other => bail!("unknown --unresolved-symbols mode: {other}"),
    })
}

pub fn parse_section_start(spec: &str) -> Result<(String, u64)> {
    let Some((name, addr)) = spec.split_once('=') else {
        bail!("--section-start expects NAME=ADDRESS, got `{spec}`");
    };
    Ok((name.to_string(), parse_section_address(addr)?))
}

/// The address of `--section-start`, `-Ttext`/`-Tdata`/`-Tbss` and the
/// `-T*-segment` options: hexadecimal whether or not it has a 0x prefix, as
/// GNU ld (and lld and Mold, where they take these) read it.
pub fn parse_section_address(text: &str) -> Result<u64> {
    let trimmed = text.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    // `from_str_radix` would also take a sign.
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("cannot parse address `{text}`");
    }
    u64::from_str_radix(hex, 16).map_err(|_| anyhow::anyhow!("cannot parse address `{text}`"))
}

pub fn parse_memtag_mode(mode: &str) -> Result<MemtagMode> {
    Ok(match mode {
        "none" => MemtagMode::None,
        "sync" => MemtagMode::Sync,
        "async" => MemtagMode::Async,
        other => bail!("--android-memtag-mode: expected none, sync or async, got {other}"),
    })
}

pub fn parse_u64(val: &str) -> Result<u64, std::num::ParseIntError> {
    if let Some(hex) = val.strip_prefix("0x").or_else(|| val.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16)
    } else {
        val.parse::<u64>()
    }
}

pub fn parse_pe_size_pair(text: &str, option: &str) -> Result<(u64, Option<u64>)> {
    let mut fields = text.split(',');
    let reserve_text = fields.next().unwrap_or_default();
    if reserve_text.is_empty() {
        bail!("{option}: missing reserve size");
    }
    let reserve = parse_address(reserve_text)
        .map_err(|_| anyhow::anyhow!("{option}: invalid reserve size `{reserve_text}`"))?;
    let commit = match fields.next() {
        Some("") => bail!("{option}: missing commit size after comma"),
        Some(value) => Some(
            parse_address(value)
                .map_err(|_| anyhow::anyhow!("{option}: invalid commit size `{value}`"))?,
        ),
        None => None,
    };
    if fields.next().is_some() {
        bail!("{option}: expected reserve[,commit]");
    }
    if commit.is_some_and(|commit| commit > reserve) {
        bail!("{option}: commit size exceeds reserve size");
    }
    Ok((reserve, commit))
}

pub fn parse_pe_u16(text: &str, option: &str) -> Result<u16> {
    let value = parse_address(text)
        .map_err(|_| anyhow::anyhow!("{option}: invalid version component `{text}`"))?;
    u16::try_from(value).map_err(|_| anyhow::anyhow!("{option}: value {value} exceeds 65535"))
}

pub fn parse_pe_alignment(text: &str, option: &str) -> Result<u32> {
    let value =
        parse_address(text).map_err(|_| anyhow::anyhow!("{option}: invalid alignment `{text}`"))?;
    let value = u32::try_from(value)
        .map_err(|_| anyhow::anyhow!("{option}: alignment {value} exceeds 32 bits"))?;
    if value == 0 || !value.is_power_of_two() {
        bail!("{option}: alignment must be a nonzero power of two");
    }
    Ok(value)
}

/// GNU ld's `--subsystem <name|number>[:major[.minor]]`: the subsystem as a
/// name `subsystem_id` knows (a number in decimal), the version parts given,
/// and whether ld would warn "bad version number". Names are ld's
/// (`native`, `windows`, `console`, `posix`, `wince`, `xbox`); a number
/// below 65536 selects that subsystem; anything else is ld's "invalid
/// subsystem type". Numbers are read as ld reads them, with C's `strtoul`
/// (base 0): `windows:` is major version 0, a minor follows only a `.`, and
/// whatever is left over is the warning.
pub fn parse_pe_subsystem(text: &str) -> Result<(String, Option<u16>, Option<u16>, bool)> {
    let (name, version) = match text.split_once(':') {
        Some((name, version)) => (name, Some(version)),
        None => (text, None),
    };
    let canonical = match name {
        "wince" => "windowsce".to_string(),
        "native" | "windows" | "console" | "posix" | "xbox" => name.to_string(),
        _ => match strtoul(name) {
            (Some(number), "") if number < 0x1_0000 => number.to_string(),
            _ => bail!("invalid subsystem type {text}"),
        },
    };
    let Some(version) = version else {
        return Ok((canonical, None, None, false));
    };
    // ld stores each part in a 16-bit field.
    let part = |text| {
        let (value, rest) = strtoul(text);
        (value.unwrap_or(0) as u16, rest)
    };
    let (major, rest) = part(version);
    let (minor, rest) = match rest.strip_prefix('.') {
        Some(after) => {
            let (minor, rest) = part(after);
            (Some(minor), rest)
        }
        None => (None, rest),
    };
    Ok((canonical, Some(major), minor, !rest.is_empty()))
}

/// C's `strtoul(text, &end, 0)`: leading space, a sign, then `0x` hex, `0`
/// octal or decimal digits, saturating; a negative value wraps. `None` and
/// all of `text` back when there are no digits, else the value and the rest.
fn strtoul(text: &str) -> (Option<u64>, &str) {
    let body = text.trim_start_matches([' ', '\t', '\n', '\r', '\x0b', '\x0c']);
    let (negative, body) = match body.as_bytes().first() {
        Some(b'-') => (true, &body[1..]),
        Some(b'+') => (false, &body[1..]),
        _ => (false, body),
    };
    let hex = (body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")))
        .filter(|digits| digits.starts_with(|c: char| c.is_ascii_hexdigit()));
    let (radix, digits) = match hex {
        Some(digits) => (16, digits),
        None if body.starts_with('0') => (8, body),
        None => (10, body),
    };
    let len = digits
        .find(|c: char| !c.is_digit(radix))
        .unwrap_or(digits.len());
    if len == 0 {
        return (None, text);
    }
    let value = u64::from_str_radix(&digits[..len], radix).unwrap_or(u64::MAX);
    let value = if negative {
        value.wrapping_neg()
    } else {
        value
    };
    (Some(value), &digits[len..])
}

/// The right-hand side of a `--defsym name=<rhs>`: an absolute integer, the
/// name of another symbol to alias, or any other linker-script expression,
/// which GNU ld reads as the script assignment `name = expr;`.
pub enum DefsymRhs {
    Abs(u64),
    Alias(String),
    Expr(String),
}

pub fn parse_defsym(s: &str) -> Result<(String, DefsymRhs)> {
    let (name, val) = s
        .split_once('=')
        .ok_or_else(|| anyhow::anyhow!("--defsym expects name=value, got `{s}`"))?;
    let (name, val) = (name.trim(), val.trim());
    if name.is_empty() || val.is_empty() {
        bail!("--defsym expects name=value, got `{s}`");
    }
    // Plain integers and bare names, which is what nearly every --defsym
    // is, keep their direct paths; the rest is parsed and evaluated as a
    // script assignment once the command line is read.
    let ident = val
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'$'));
    let digits = val.strip_prefix('+').unwrap_or(val);
    let number =
        if digits.len() > 1 && digits.starts_with('0') && !digits[1..].starts_with(['x', 'X']) {
            u64::from_str_radix(&digits[1..], 8)
        } else {
            parse_u64(val)
        };
    let rhs = match number {
        Ok(n) => DefsymRhs::Abs(n),
        Err(_) if ident && !val.starts_with(|c: char| c.is_ascii_digit()) && val != "." => {
            DefsymRhs::Alias(val.to_string())
        }
        Err(_) => DefsymRhs::Expr(val.to_string()),
    };
    Ok((name.to_string(), rhs))
}

/// Record one `--defsym` on the state its kind of value belongs to.
pub fn push_defsym(state: &mut bald_args_state::ElfDynamicState, text: &str) -> Result<()> {
    use bald_args_state::DefsymKind;
    match parse_defsym(text)? {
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

fn record_defsym(
    state: &mut bald_args_state::ElfDynamicState,
    kind: bald_args_state::DefsymKind,
    index: usize,
) {
    use bald_args_state::DefsymKind;
    if state.defsym_order.is_empty() {
        if kind == DefsymKind::Absolute {
            return;
        }
        state
            .defsym_order
            .extend((0..state.defsyms.len()).map(|index| (DefsymKind::Absolute, index)));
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
    bail!(
        "--oformat {name} is not a format bald writes (binary, ihex, srec or an \
         elf32-*/elf64-* name)"
    )
}

/// A linker-script style address: hexadecimal with an 0x prefix, or decimal.
pub fn parse_address(text: &str) -> Result<u64> {
    let trimmed = text.trim();
    let parsed = match trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => trimmed.parse::<u64>(),
    };
    parsed.map_err(|_| anyhow::anyhow!("cannot parse address `{text}`"))
}

/// Plain FNV-1a, for aux-input content folded into the args hash.
pub fn fnv1a(bytes: &[u8]) -> u64 {
    let mut h = 0xCBF2_9CE4_8422_2325u64;
    for &b in bytes {
        h = (h ^ b as u64).wrapping_mul(0x0000_0100_0000_01B3);
    }
    h
}

/// Ends, like GNU ld's, lld's and mold's, with a `<name>: supported targets:`
/// line: libtool.m4 builds shared libraries only when `$LD --help` matches
/// `: supported targets:.* elf`.
pub const HELP: &str = "bald — a fast ELF linker

USAGE: bald [OPTIONS] <objects/archives>...

OPTIONS:
    -o <file>       Output path (default: a.out)
    -e <symbol>     Entry point symbol (default: _start)
    -L <dir>        Add a library search directory
    -l <name>       Link lib<name>.so, else lib<name>.a, from the search path
                    (only .a under -Bstatic; -l:file for exact)
    -s              Omit the symbol table and debug info
    -S              Omit debug info, keep the symbol table
    -E, --export-dynamic  Export defined globals from the executable's dynsym
    -rpath <dir>    Add a DT_RUNPATH loader search path (repeatable)
    -u <symbol>     Enter an undefined reference (forces archive extraction)
    -Bsymbolic[-functions]  Bind a shared library's own references directly
    -init/-fini <sym>  Symbol for DT_INIT/DT_FINI (default: section address)
    -Map <file>, -M Write/print a link map
    --whole-archive Force-include every member of following archives
    -Bstatic/-Bdynamic  Search following -l for .a-only / .so (positional)
    --exclude-libs <libs|ALL>  Do not export symbols from these archives
    --version-script <file>  Filter/version exported symbols (global/local)
    -T, --script <file>  Linker script: SECTIONS lays the image out
    --section-start=<name>=<addr>, -Ttext/-Tdata/-Tbss=<addr>  Place one section
    --wrap <sym>    Redirect refs: sym→__wrap_sym, __real_sym→sym
    --defsym <s=e>  Define symbol s as the script expression e (s = e;)
    --allow-multiple-definition  Keep the first of duplicated symbols
    --no-undefined, -z defs  Error on undefined symbols in -shared links
    -z max-page-size=<n>  Loadable-segment alignment
    -Ttext-segment=<addr>  Load address of the first segment (non-PIE)
    --stack/--heap reserve[,commit]  Set PE memory reservations
    --file-alignment/--section-alignment <n>  Set PE layout alignment
    --pdb <file>    Write a PE CodeView record and matching source-level PDB
    --out-implib <file>  Write a PE import library for DLL exports
    --output-def <file>  Write a module-definition file for DLL exports
    --export <spec>      Export a PE symbol (also accepts /EXPORT:<spec>)
    /DEF:<file>          Read exports from a PE module-definition file
    /OPT:REF|NOREF       Enable/disable PE COMDAT garbage collection (--gc-sections)
    --no-fork       Do not fork (fork hides teardown latency from the caller)
    --stats, --perf Print per-phase timing to stderr
    --chroot <dir>  Look up absolute paths under <dir>
    --repro         Write a reproducer tar to <output>.repro.tar
    -run <cmd> ...  Run a build with bald standing in for ld (first argument only)
    --version       Print version and exit
    -v, -V          Print version, then link any inputs

bald: supported targets: elf64-x86-64 elf32-i386 elf64-littleaarch64 elf64-bigaarch64 \
elf32-littlearm elf32-bigarm elf64-littleriscv elf64-bigriscv elf32-littleriscv elf32-bigriscv \
elf64-loongarch elf32-loongarch elf64-powerpcle elf64-powerpc elf32-powerpc elf64-s390 \
elf64-sparc elf32-m68k elf32-sh-linux elf32-shbig-linux";

/// The version line. Like mold's and lld's, it says "compatible with GNU
/// linkers": meson's linker detection and libtool's `$LD -v | grep GNU`
/// look for "GNU" to use GNU ld's options.
pub const VERSION: &str = concat!(
    "bald ",
    env!("CARGO_PKG_VERSION"),
    " (compatible with GNU linkers)"
);

/// The stdout response to an informational option.
pub fn print_text(request: PrintRequest) -> String {
    let text = match request {
        PrintRequest::Help => HELP.to_string(),
        PrintRequest::Version => VERSION.to_string(),
        PrintRequest::TargetHelp => "bald: no target-specific options; see --help".to_string(),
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
