//! ld64's command-line options, claimed before the generic parser's
//! prefix rules can misread them: `-bundle_loader` as `-b undle_loader`,
//! `-macos_version_min` as an `-m` emulation, `-oso_prefix` as `-o`.

use anyhow::{Context as _, Result, bail};
use bald_args_macho::MachoArgs;
use bald_args_script::note_aux_file;
use bald_args_state::{CommonState, ElfLinkState};
use bald_args_values::{fnv1a, parse_dylib_version, parse_macho_platform, parse_prot};
use std::path::PathBuf;

pub struct State<'state> {
    pub common: &'state mut CommonState,
    pub elf_link: &'state mut ElfLinkState,
    pub macho: &'state mut MachoArgs,
}

pub fn handle<'arg, I: Iterator<Item = &'arg str>>(
    arg: &str,
    argv: &mut I,
    state: State<'_>,
) -> Result<bool> {
    let mut next = |flag: &str| bald_args_values::required_value(argv, flag);
    match arg {
        // Mach-O flags beginning with `-m` MUST be claimed here, ahead of
        // the `-m<emulation>` prefix rule below, which would otherwise
        // read `-map` as `-m ap` and fail with "unsupported emulation ap"
        // — a baffling error for someone who just asked for a map.
        // `-multiply_defined suppress` reported "unsupported emulation
        // ultiply_defined" for the same reason.
        //
        "-multiply_defined" => match next(arg)? {
            "suppress" => {}
            policy => bail!(
                "-multiply_defined {policy} is not implemented: Bald only has suppress behavior"
            ),
        },
        "-max_default_common_align" => bail!(
            "-max_default_common_align is not implemented: an alignment cap changes Mach-O layout"
        ),
        // ld64 spells the link map `-map <file>`; GNU spells it `-Map`.
        "-map" => state.common.map_file = Some(PathBuf::from(next(arg)?)),
        "-dylib" | "--dylib" => state.common.shared = true,
        "-install_name" | "--install_name" | "-dylib_install_name" => {
            state.common.soname = Some(next(arg)?.to_string())
        }
        "-arch" => {
            // The target arch is still INFERRED from the input objects —
            // this only records what the driver asked for, because
            // selecting a slice of a universal input has to happen before
            // any object is parsed, and there is nothing else to go on
            // when every input is universal.
            state.macho.arch = Some(next(arg)?.to_string());
        }
        "-platform_version" => {
            // clang's Mach-O driver passes: -platform_version <plat> <min> <sdk>
            let platform = parse_macho_platform(next(arg)?)?;
            let minos = parse_dylib_version(next(arg)?)?;
            let sdk = parse_dylib_version(next(arg)?)?;
            state.macho.platform_version = (platform, minos, sdk);
        }
        "-soname" | "-h" | "--soname" => state.common.soname = Some(next(arg)?.to_string()),
        "-E" | "--export-dynamic" | "-export-dynamic" => state.elf_link.export_dynamic = true,
        "--no-export-dynamic" => state.elf_link.export_dynamic = false,
        "-syslibroot" => state.macho.syslibroot = Some(PathBuf::from(next("-syslibroot")?)),
        // Driver noise from `cc`. None of these changes what the output
        // MEANS, so accepting and ignoring them is what lets a
        // toolchain-driven link work at all:
        //   -dynamic                  an ld64 default we already do
        //   -lto_library                        LTO compiler library
        "-dead_strip" => state.macho.dead_strip = true,
        "-demangle" => state.macho.demangle = true,
        "-dynamic" | "-no_dead_strip_inits_and_terms" => {}
        // ld64 deduplicates identical unobservable functions at -O1 and
        // above; clang passes -no_deduplicate at -O0.
        "-no_deduplicate" => state.macho.deduplicate = Some(false),
        "-deduplicate" => state.macho.deduplicate = Some(true),
        s if s.len() == 3 && s.starts_with("-O") && s.as_bytes()[2].is_ascii_digit() => {
            state.macho.optimize = s.as_bytes()[2] - b'0';
        }
        // The library resolver already searches all file types per directory.
        "-search_paths_first" => state.macho.search_dylibs_first = false,
        // Room reserved between the load commands and the first section,
        // so install_name_tool can rewrite an install name to a LONGER
        // path in place. Without it that rewrite fails, which is what
        // Homebrew's relocation step and most macOS packaging do.
        //
        // ld64 reads the size as HEXADECIMAL, with or without an 0x
        // prefix: `-headerpad 20` reserves 32 bytes, not 20.
        "-headerpad" => {
            let v = next(arg)?.to_string();
            let t = v
                .strip_prefix("0x")
                .or_else(|| v.strip_prefix("0X"))
                .unwrap_or(&v);
            state.macho.headerpad = Some(
                u64::from_str_radix(t, 16)
                    .map_err(|_| anyhow::anyhow!("-headerpad {v}: not a hexadecimal size"))?,
            );
        }
        "-headerpad_max_install_names" => state.macho.headerpad_max = true,
        // The LTO library BELONGS to the compiler that produced the
        // bitcode — bitcode is only compatible with its own vintage — so
        // the path the driver gives is the one to use.
        "-lto_library" => state.macho.lto_library = Some(PathBuf::from(next(arg)?)),
        "-object_path_lto" => state.macho.object_path_lto = Some(PathBuf::from(next(arg)?)),
        "-add_ast_path" => state.macho.ast_paths.push(next(arg)?.to_string()),
        "-dylib_file" => {
            let value = next(arg)?;
            let (install, path) = value
                .split_once(':')
                .filter(|(install, path)| !install.is_empty() && !path.is_empty())
                .ok_or_else(|| anyhow::anyhow!("-dylib_file requires install_name:path"))?;
            state
                .macho
                .dylib_files
                .push((install.to_string(), PathBuf::from(path)));
        }
        "-cache_path_lto" => state.macho.lto_cache = Some(PathBuf::from(next(arg)?)),
        "-final_output" => {
            let _ = next(arg)?;
        }
        // Diagnostics: these ask the linker to REPORT more, not to build
        // anything different.
        // -arch_multiple only asks the linker to PREFIX its diagnostics
        // with the architecture, because the driver is running it once
        // per arch and lipo'ing the results. It is passed on every
        // multi-architecture link and on no other, which is how a flag
        // audit driven by single-arch builds missed it entirely.
        "-arch_multiple" => {}
        "-warn_duplicate_libraries" => state.macho.warn_duplicate_libraries = true,
        "-no_warn_duplicate_libraries" => state.macho.warn_duplicate_libraries = false,
        "-warn_unused_dylibs" => state.macho.warn_unused_dylibs = true,
        "-no_warn_unused_dylibs" => state.macho.warn_unused_dylibs = false,
        "-print_statistics" => state.common.stats = true,
        // Two-level namespace is what bald already emits (MH_TWOLEVEL).
        "-twolevel_namespace" => {}
        // A flat namespace means dyld resolves by name across all images
        // rather than by (image, name). bald cannot record which dylib to
        // bind against for a name it did not find, which is exactly what
        // flat lookup asks for, so the treatment is the same one
        // `-undefined dynamic_lookup` gets.
        "-flat_namespace" => {
            state.macho.flat_namespace = true;
            state.macho.undefined_dynamic = true;
        }
        // What to do with a symbol no input defines and no dylib exports.
        //   error          the default: fail the link
        //   dynamic_lookup bind it at RUNTIME by flat lookup — how every
        //                  Python C extension is linked, since the symbols
        //                  it calls live in the interpreter that loads it
        //   suppress/warning  ld64 accepts these only with -flat_namespace,
        //                  and both mean "do not fail"; same treatment
        "-undefined" | "--undefined-treatment" => {
            let t = next(arg)?.to_string();
            match t.as_str() {
                "error" => state.macho.undefined_dynamic = false,
                "dynamic_lookup" | "suppress" | "warning" => state.macho.undefined_dynamic = true,
                other => bail!("unknown -undefined treatment: {other}"),
            }
        }
        // Dylib versions, recorded in LC_ID_DYLIB. CMake passes both for
        // every versioned shared library it builds, so erroring on them
        // fails the link of any such project.
        // The clang driver spells these with a -dylib_ prefix when it
        // passes them on: `-compatibility_version` on the command line
        // arrives at the linker as `-dylib_compatibility_version`. Only
        // the bare forms were handled, so every driver-built versioned
        // dylib — which is how a Makefile or CMake builds one — failed.
        "-compatibility_version" | "-dylib_compatibility_version" => {
            state.macho.compatibility_version = Some(parse_dylib_version(next(arg)?)?)
        }
        "-current_version" | "-dylib_current_version" => {
            state.macho.current_version = Some(parse_dylib_version(next(arg)?)?)
        }
        // Export nothing: the same mechanism as an empty -exported_symbols_list.
        "-no_exported_symbols" => state.macho.exported_symbols = Some(Vec::new()),
        // Xcode passes -dependency_info on every link and reads the file
        // back to decide what to rebuild. See `write_dependency_info`.
        "-dependency_info" => state.macho.dependency_info = Some(PathBuf::from(next(arg)?)),
        // -sectcreate <segment> <section> <file>: put a file's bytes in the
        // output as a section of their own. This is how a macOS command
        // line tool carries its Info.plist (__TEXT,__info_plist), which
        // codesigning and entitlements read back out of the binary.
        // -sectalign <segment> <section> <alignment>: raise a section's
        // alignment. Ignoring it would UNDER-align, which is the one
        // direction that can break a program, so it is honoured rather
        // than consumed.
        "-sectalign" => {
            let seg = next(arg)?.to_string();
            let sect = next(arg)?.to_string();
            let v = next(arg)?.to_string();
            let n = match v.strip_prefix("0x").or_else(|| v.strip_prefix("0X")) {
                Some(hex) => u64::from_str_radix(hex, 16).ok(),
                None => v.parse::<u64>().ok(),
            }
            .ok_or_else(|| anyhow::anyhow!("-sectalign {seg},{sect}: bad alignment {v}"))?;
            if n == 0 || !n.is_power_of_two() {
                bail!("-sectalign {seg},{sect}: alignment {v} is not a power of two");
            }
            state.macho.sectalign.push((seg, sect, n.trailing_zeros()));
        }
        // -segprot <segment> <maxprot> <initprot>: override a segment's
        // protections, each spelled as some of "rwx" (or "-"/"none" for
        // no access). Used to make a -sectcreate'd blob non-writable, or
        // to keep one writable that would otherwise not be.
        // -alias <symbol> <alias>: a second external name for the same
        // address. Used to publish a compatibility name for a function
        // without emitting the code twice.
        "-alias" => {
            let real = next(arg)?.to_string();
            let as_ = next(arg)?.to_string();
            state.macho.aliases.push((real, as_));
        }
        "-segprot" => {
            let seg = next(arg)?.to_string();
            let mx = parse_prot(next(arg)?)?;
            let ip = parse_prot(next(arg)?)?;
            state.macho.segprot.push((seg, mx, ip));
        }
        "-sectcreate" | "-segcreate" => {
            let seg = next(arg)?.to_string();
            let sect = next(arg)?.to_string();
            let path = PathBuf::from(next(arg)?);
            state.macho.sectcreate.push((seg, sect, path));
        }
        // Consuming the argument matters as much as honouring it: left
        // unhandled, the FILE became the first input, and since format
        // dispatch reads the first input's magic, a Mach-O link silently
        // routed to the ELF backend and failed as "cannot find -lSystem
        // (searched 0 directories)".
        "-exported_symbols_list" => {
            let path = next(arg)?.to_string();
            note_aux_file(&mut state.common.aux_files, &path);
            let text = std::fs::read_to_string(&path)
                .with_context(|| format!("cannot read -exported_symbols_list {path}"))?;
            // Fold the CONTENT in, like a version script: editing the list
            // changes the output while the command line stays identical.
            state.common.aux_hash = state.common.aux_hash.rotate_left(9) ^ fnv1a(text.as_bytes());
            state.macho.exported_symbols = Some(
                text.lines()
                    .map(|l| l.split('#').next().unwrap_or("").trim())
                    .filter(|l| !l.is_empty())
                    .map(str::to_string)
                    .collect(),
            );
        }
        // The mirror of -exported_symbols_list: these names are the ones
        // that must NOT be external. Ignoring it exported exactly what
        // the caller asked to hide.
        "-unexported_symbols_list" => {
            let path = next(arg)?.to_string();
            note_aux_file(&mut state.common.aux_files, &path);
            let text = std::fs::read_to_string(&path)
                .with_context(|| format!("cannot read -unexported_symbols_list {path}"))?;
            state.common.aux_hash = state.common.aux_hash.rotate_left(11) ^ fnv1a(text.as_bytes());
            state.macho.unexported_symbols = Some(
                text.lines()
                    .map(|l| l.split('#').next().unwrap_or("").trim())
                    .filter(|l| !l.is_empty())
                    .map(str::to_string)
                    .collect(),
            );
        }
        // Symbol layout order, used to put startup code together so a
        // launch touches fewer pages. Each line names a symbol, optionally
        // prefixed with an architecture and/or the object it came from:
        //   _main / arm64:_main / foo.o:_main / arm64:foo.o:_main
        // bald keys on the symbol alone, so a file that distinguishes
        // architectures orders more than it meant to — harmless, since the
        // names that do not exist in this link are simply not found.
        "-order_file" => {
            let path = next(arg)?.to_string();
            note_aux_file(&mut state.common.aux_files, &path);
            let text = std::fs::read_to_string(&path)
                .with_context(|| format!("cannot read -order_file {path}"))?;
            state.common.aux_hash = state.common.aux_hash.rotate_left(13) ^ fnv1a(text.as_bytes());
            state.macho.order_file = Some(
                text.lines()
                    .map(|l| l.split('#').next().unwrap_or("").trim())
                    .filter(|l| !l.is_empty())
                    .map(|l| l.rsplit(':').next().unwrap_or(l).trim().to_string())
                    .filter(|l| !l.is_empty())
                    .collect(),
            );
        }
        "-no_fixup_chains" => state.macho.fixup_chains = Some(false),
        "-fixup_chains" => state.macho.fixup_chains = Some(true),
        "-ignore_optimization_hints" => state.macho.ignore_optimization_hints = true,
        "-rpath" | "--rpath" => state.common.rpath.push(next(arg)?.to_string()),
        // One name at a time, the same lists as the `_list` files.
        "-exported_symbol" => {
            (state.macho.exported_symbols.get_or_insert_default()).push(next(arg)?.to_string())
        }
        "-unexported_symbol" => {
            (state.macho.unexported_symbols.get_or_insert_default()).push(next(arg)?.to_string())
        }
        // The pre-LC_BUILD_VERSION spelling of the deployment target, which
        // older drivers and hand-written links still pass. With no SDK
        // version given, ld64 records the minimum as the SDK too.
        "-macos_version_min" => {
            let minos = parse_dylib_version(next(arg)?)?;
            state.macho.platform_version = (parse_macho_platform("macos")?, minos, minos);
        }
        // Only version 2 exists on 64-bit targets; nothing to choose.
        "-objc_abi_version" => {
            let version = next(arg)?;
            if version != "2" {
                bail!("-objc_abi_version {version}: only version 2 exists for 64-bit targets");
            }
        }
        "-fatal_warnings" => state.common.fatal_warnings = true,
        "-stats" => state.common.stats = true,
        "-thread_count" => {
            let value = next(arg)?;
            match value.parse::<usize>() {
                Ok(count) if count > 0 => state.common.threads = Some(count),
                _ => bail!("-thread_count: expected a positive count, got {value}"),
            }
        }
        "-adhoc_codesign" => state.macho.no_adhoc_codesign = false,
        "-no_adhoc_codesign" => state.macho.no_adhoc_codesign = true,
        // Hexadecimal, like -headerpad and -stack_size.
        "-pagezero_size" => {
            let value = next(arg)?;
            let digits = value
                .strip_prefix("0x")
                .or_else(|| value.strip_prefix("0X"));
            state.macho.pagezero_size = Some(
                u64::from_str_radix(digits.unwrap_or(value), 16).map_err(|_| {
                    anyhow::anyhow!("-pagezero_size {value}: not a hexadecimal size")
                })?,
            );
        }
        // A.B.C.D.E, packed 24.10.10.10.10 bits as LC_SOURCE_VERSION holds it.
        "-source_version" => {
            let value = next(arg)?;
            let parts: Vec<&str> = value.split('.').collect();
            let widths = [24, 10, 10, 10, 10];
            if parts.is_empty() || parts.len() > widths.len() {
                bail!("-source_version {value}: expected A.B.C.D.E");
            }
            let mut packed = 0u64;
            for (index, width) in widths.iter().enumerate() {
                let part = match parts.get(index) {
                    Some(part) => part.parse::<u64>().ok().filter(|&n| n < 1 << width),
                    None => Some(0),
                };
                let part = part.ok_or_else(|| {
                    anyhow::anyhow!(
                        "-source_version {value}: component {} out of range",
                        index + 1
                    )
                })?;
                packed = packed << width | part;
            }
            state.macho.source_version = packed;
        }
        "-no_compact_unwind" => state.macho.no_compact_unwind = true,
        "-why_live" => state.macho.why_live.push(next(arg)?.to_string()),
        "-application_extension" => state.macho.app_extension_safe = true,
        "-no_application_extension" => state.macho.app_extension_safe = false,
        "-mark_dead_strippable_dylib" => state.macho.dead_strippable_dylib = true,
        // ld64 reads the size as hexadecimal, like -headerpad.
        "-stack_size" => {
            let value = next(arg)?;
            let digits = value
                .strip_prefix("0x")
                .or_else(|| value.strip_prefix("0X"));
            state.macho.stack_size = Some(
                u64::from_str_radix(digits.unwrap_or(value), 16)
                    .map_err(|_| anyhow::anyhow!("-stack_size {value}: not a hexadecimal size"))?,
            );
        }
        "-umbrella" => state.macho.umbrella = Some(next(arg)?.to_string()),
        "-search_dylibs_first" => state.macho.search_dylibs_first = true,
        "-add_empty_section" => {
            let segment = next(arg)?.to_string();
            let section = next(arg)?.to_string();
            state.macho.empty_sections.push((segment, section));
        }
        "-oso_prefix" => state.macho.oso_prefix = Some(next(arg)?.to_string()),
        "-no_uuid" => state.macho.no_uuid = true,
        "-U" => state.macho.dynamic_lookup.push(next(arg)?.to_string()),
        "-dead_strip_dylibs" => state.macho.dead_strip_dylibs = true,
        "-bundle_loader" => state.macho.bundle_loader = Some(PathBuf::from(next(arg)?)),
        "-no_function_starts" => state.macho.no_function_starts = true,
        _ => return Ok(false),
    }
    Ok(true)
}
