use std::path::{Path, PathBuf};

use anyhow::{Result, bail};
use bald_args_script::*;
use bald_args_state::ParseState;
use bald_args_types::*;
use bald_args_values::*;

pub fn handle<I: Iterator<Item = &'static str>>(
    arg: &'static str,
    argv: &mut I,
    state: &mut ParseState,
) -> Result<bool> {
    let mut next = |flag: &str| -> Result<&'static str> {
        argv.next()
            .ok_or_else(|| anyhow::anyhow!("{flag} requires an argument"))
    };
    match arg {
            "-o" | "--output" => state.common.output = PathBuf::from(next("-o")?),
            "-e" | "--entry" => {
                state.common.entry = next("-e")?.to_string();
                state.common.entry_explicit = true;
            }
            "-L" | "--library-path" => state.input.lib_dirs.push(PathBuf::from(next("-L")?)),
            "-F" => state.input.framework_dirs.push(PathBuf::from(next("-F")?)),
            // -weak_framework differs only in how dyld treats a missing
            // symbol at runtime; the search is the same, and bald does not
            // yet distinguish weak imports here.
            "-framework" | "-weak_framework" => state.input.inputs.push(Input {
                kind: InputKind::Framework(next(arg)?.to_string()),
                direct: false,
                as_needed: state.input.as_needed,
                weak: arg == "-weak_framework",
                whole_archive: state.input.whole_archive,
                link_static: state.input.link_static,
                binary: state.input.binary_format,
                lazy: state.input.lazy_objects,
            }),
            // -b/--format: how the inputs that follow are read. `binary`
            // embeds the file; every other name is the ELF this linker
            // reads anyway, and a name for another target is refused rather
            // than silently ignored.
            "-b" | "--format" => state.input.binary_format = check_input_format(next(arg)?)?,
            // This exact ld64 option must precede the joined `-bFORMAT`
            // spelling below, or `-bundle` is misread as `-b undle`.
            "-bundle" => {
                state.common.shared = true;
                state.macho.bundle = true;
            }
            s if s.starts_with("--format=") => {
                state.input.binary_format = check_input_format(&s["--format=".len()..])?
            }
            s if s.starts_with("-b") && s.len() > 2 => {
                state.input.binary_format = check_input_format(&s[2..])?
            }
            "-l" | "--library" => state.input.inputs.push(Input {
                kind: InputKind::Lib(next("-l")?.to_string()),
                direct: false,
                as_needed: state.input.as_needed,
                weak: false,
                whole_archive: state.input.whole_archive,
                link_static: state.input.link_static,
                binary: state.input.binary_format,
                lazy: state.input.lazy_objects,
            }),
            "--stats" => state.common.stats = true,
            "-s" | "--strip-all" => state.common.strip_all = true,
            "-S" | "--strip-debug" => state.common.strip_debug = true,
            "--no-fork" => state.common.fork = false,
            // Thread control, spelled as mold and lld spell it. Build systems
            // do pass these through; an unknown-flag bail on `--threads=N`
            // fails the link outright.
            "--no-threads" => state.common.threads = Some(1),
            "--threads" => state.common.threads = None,
            s if s.starts_with("--threads=") => {
                let v = &s["--threads=".len()..];
                match v.parse::<usize>() {
                    Ok(n) if n > 0 => state.common.threads = Some(n),
                    _ => bail!("--threads: expected a positive count, got {v}"),
                }
            }
            "-v" | "--version" | "-V" => {
                println!("bald {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            "--help" => {
                print_help();
                std::process::exit(0);
            }
            "-static" | "--static" => state.elf_layout.static_mode = true,
            // Positional library-search toggles (GNU ld / Solaris ld spellings).
            // Unlike -static these don't force the whole link static — they only
            // steer subsequent -l between lib<name>.a and lib<name>.so.
            "-Bstatic" | "-dn" | "-non_shared" => state.input.link_static = true,
            "-Bdynamic" | "-dy" | "-call_shared" => state.input.link_static = false,
            // --start-group/--end-group are no-ops: archive extraction is a
            // reachability fixpoint, so circular archive dependencies resolve
            // without grouping. The other flags are accepted so compiler
            // drivers can invoke us.
            "-pie" | "--pic-executable" => state.elf_layout.pie = true,
            "-no-pie" | "--no-pie" => state.elf_layout.pie = false,
            "-shared" | "--shared" | "-Bshareable" | "--dll" => state.common.shared = true,
            // Mach-O spellings: -dylib builds a shared library; -install_name
            // is its recorded id (the DT_SONAME analogue).
            // Mach-O whole-archive spellings. GNU ld's --whole-archive is a
            // positional toggle; ld64's -all_load is global and -force_load
            // names ONE archive, so the flag has to attach to that input
            // rather than to a region of the command line.
            "-all_load" => state.input.whole_archive = true,
            // A library whose absence at runtime is tolerated.
            "-weak_library" => state.input.inputs.push(Input {
                kind: InputKind::File(next("-weak_library")?),
                direct: false,
                as_needed: state.input.as_needed,
                weak: true,
                whole_archive: state.input.whole_archive,
                link_static: state.input.link_static,
                binary: state.input.binary_format,
                lazy: state.input.lazy_objects,
            }),
            s2 if s2.starts_with("-weak-l") => state.input.inputs.push(Input {
                kind: InputKind::Lib(s2["-weak-l".len()..].to_string()),
                direct: false,
                as_needed: state.input.as_needed,
                weak: true,
                whole_archive: state.input.whole_archive,
                link_static: state.input.link_static,
                binary: state.input.binary_format,
                lazy: state.input.lazy_objects,
            }),
            // ld64's -ObjC: pull every archive member that defines an
            // Objective-C class or category, even if nothing references it.
            // A category adds methods to a class that already exists, so
            // nothing ever refers to the member by symbol and normal archive
            // extraction leaves it out — the program then fails at runtime
            // with an unrecognised selector.
            "-ObjC" => state.macho.objc_load = true,
            "-force_load" => {
                let p = next("-force_load")?;
                state.input.inputs.push(Input {
                    kind: InputKind::File(p),
                    direct: false,
                    as_needed: state.input.as_needed,
                weak: false,
                    whole_archive: true,
                    link_static: state.input.link_static,
                    binary: state.input.binary_format,
                lazy: state.input.lazy_objects,
                });
            }
            // Mach-O flags beginning with `-m` MUST be claimed here, ahead of
            // the `-m<emulation>` prefix rule below, which would otherwise
            // read `-map` as `-m ap` and fail with "unsupported emulation ap"
            // — a baffling error for someone who just asked for a map.
            // `-multiply_defined suppress` reported "unsupported emulation
            // ultiply_defined" for the same reason.
            //
            //   -multiply_defined          bald already takes the first
            //                              definition and does not warn
            //   -max_default_common_align  an alignment CAP; ignoring it can
            //                              only over-align, never under-align
            "-multiply_defined" | "-max_default_common_align" => {
                next(arg)?;
            }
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
            //   -demangle/-no_deduplicate/-dynamic  ld64 defaults we already do
            //   -lto_library/-mllvm                 LTO plumbing, one argument each
            "-dead_strip" => state.macho.dead_strip = true,
            "-demangle" | "-no_deduplicate" | "-dynamic"
            | "-no_dead_strip_inits_and_terms" | "-search_paths_first" => {}
            // Room reserved between the load commands and the first section,
            // so install_name_tool can rewrite an install name to a LONGER
            // path in place. Without it that rewrite fails, which is what
            // Homebrew's relocation step and most macOS packaging do.
            //
            // ld64 reads the size as HEXADECIMAL, with or without an 0x
            // prefix: `-headerpad 20` reserves 32 bytes, not 20.
            "-headerpad" => {
                let v = next(arg)?.to_string();
                let t = v.strip_prefix("0x").or_else(|| v.strip_prefix("0X")).unwrap_or(&v);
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
            "-mllvm" | "-final_output" | "-object_path_lto"
            // -dylib_file <install_name:path> only redirects where a dylib is
            // READ from at link time; nothing about it reaches the output.
            | "-dylib_file"
            // LTO cache location, and diagnostics that print to stderr rather
            // than changing the image.
            | "-cache_path_lto" | "-add_ast_path" => {
                let _ = next(arg)?;
            }
            // Diagnostics: these ask the linker to REPORT more, not to build
            // anything different.
            // -arch_multiple only asks the linker to PREFIX its diagnostics
            // with the architecture, because the driver is running it once
            // per arch and lipo'ing the results. It is passed on every
            // multi-architecture link and on no other, which is how a flag
            // audit driven by single-arch builds missed it entirely.
            "-arch_multiple"
            | "-warn_unused_dylibs"
            | "-print_statistics" | "-no_warn_duplicate_libraries"
            | "-warn_duplicate_libraries" => {}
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
            "-compatibility_version" | "-dylib_compatibility_version" => state.macho.compatibility_version = Some(parse_dylib_version(next(arg)?)?),
            "-current_version" | "-dylib_current_version" => state.macho.current_version = Some(parse_dylib_version(next(arg)?)?),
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
                note_aux_file(&path);
                let text = std::fs::read_to_string(&path).map_err(|e| {
                    anyhow::anyhow!("cannot read -exported_symbols_list {path}: {e}")
                })?;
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
                note_aux_file(&path);
                let text = std::fs::read_to_string(&path).map_err(|e| {
                    anyhow::anyhow!("cannot read -unexported_symbols_list {path}: {e}")
                })?;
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
                note_aux_file(&path);
                let text = std::fs::read_to_string(&path)
                    .map_err(|e| anyhow::anyhow!("cannot read -order_file {path}: {e}"))?;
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
            "-no_fixup_chains" => state.macho.no_fixup_chains = true,
            "-fixup_chains" => state.macho.no_fixup_chains = false,
            "-ignore_optimization_hints" => state.macho.ignore_optimization_hints = true,
            "-rpath" | "--rpath" => state.common.rpath.push(next(arg)?.to_string()),
            // -R is two flags wearing one name: an existing file is
            // --just-symbols, anything else (a directory, or a path that is
            // not there yet) is an rpath. That is ld's own rule, decided by
            // one stat.
            "-R" => {
                let v = next(arg)?.to_string();
                let path = Path::new(&v);
                if path.is_file() {
                    state.elf_link.just_symbols.push(v);
                } else {
                    state.common.rpath.push(v);
                }
            }
            "--just-symbols" => state.elf_link.just_symbols.push(next(arg)?.to_string()),
            s if s.starts_with("--just-symbols=") => {
                state.elf_link.just_symbols.push(s["--just-symbols=".len()..].to_string())
            }
            "--version-script" => {
                load_version_script(next(arg)?, &mut state.elf_dynamic.version_text, &mut state.common.aux_hash)?
            }
            // Both families feed one list; only --dynamic-list* also makes a
            // shared library bind its unlisted exports directly.
            "--dynamic-list" => {
                load_dynamic_list(next(arg)?, &mut state.elf_dynamic.dynamic_list, &mut state.common.aux_hash)?;
                state.elf_dynamic.dynamic_list_symbolic = true;
                state.elf_dynamic.dynamic_list_explicit = true;
            }
            "--dynamic-list-data" => {
                state.elf_dynamic.dynamic_list.get_or_insert_with(Default::default).add_all_data();
                state.elf_dynamic.dynamic_list_symbolic = true;
                state.elf_dynamic.dynamic_data = true;
            }
            "--dynamic-list-cpp-new" => {
                state.elf_dynamic.dynamic_list.get_or_insert_with(Default::default).add_cpp_new();
                state.elf_dynamic.dynamic_list_symbolic = true;
                state.elf_dynamic.dynamic_list_explicit = true;
            }
            "--dynamic-list-cpp-typeinfo" => {
                state.elf_dynamic.dynamic_list
                    .get_or_insert_with(Default::default)
                    .add_cpp_typeinfo();
                state.elf_dynamic.dynamic_list_symbolic = true;
                state.elf_dynamic.dynamic_list_explicit = true;
            }
            "--export-dynamic-symbol" => {
                let pattern = next(arg)?;
                state.elf_dynamic.dynamic_list
                    .get_or_insert_with(Default::default)
                    .add_str(pattern);
                state.elf_dynamic.dynamic_list_explicit = true;
            }
            "--export-dynamic-symbol-list" => {
                load_dynamic_list(next(arg)?, &mut state.elf_dynamic.dynamic_list, &mut state.common.aux_hash)?;
                state.elf_dynamic.dynamic_list_explicit = true;
            }
            s if s.starts_with("--unresolved-symbols=") => {
                state.elf_link.unresolved = parse_unresolved(&s["--unresolved-symbols=".len()..])?
            }
            "--no-undefined-version" => state.elf_dynamic.no_undefined_version = true,
            "--undefined-version" => state.elf_dynamic.no_undefined_version = false,
            "--wrap" => state.elf_dynamic.wrap.push(next(arg)?.to_string()),
            // -rpath-link only affects link-time DSO resolution (not recorded in
            // the output); our -L search already covers that, so consume + ignore.
            "-rpath-link" | "--rpath-link" => {
                next(arg)?;
            }
            "--enable-new-dtags" | "--disable-new-dtags" => {} // we always emit DT_RUNPATH
            // Static PIE: no PT_INTERP is emitted anyway when no DSO is on
            // the link line, so this is naturally satisfied.
            "--no-dynamic-linker" => {}
            "-Bsymbolic" => state.elf_dynamic.bsymbolic = Bsymbolic::All,
            "-Bsymbolic-functions" => state.elf_dynamic.bsymbolic = Bsymbolic::Functions,
            "--Bsymbolic-non-weak" | "-Bsymbolic-non-weak" => state.elf_dynamic.bsymbolic = Bsymbolic::NonWeak,
            "--Bsymbolic-non-weak-functions" | "-Bsymbolic-non-weak-functions" => {
                state.elf_dynamic.bsymbolic = Bsymbolic::NonWeakFunctions
            }
            "--no-undefined" | "-no-undefined" => state.elf_link.z.no_undefined = true,
            s if s.starts_with("--section-start=") => {
                state.elf_layout.section_start.push(parse_section_start(&s["--section-start=".len()..])?)
            }
            // -Ttext/-Tdata/-Tbss name the same request for the three
            // sections a bare-metal link usually places by hand.
            s if s.starts_with("-Ttext=")
                || s.starts_with("-Tdata=")
                || s.starts_with("-Tbss=") =>
            {
                let (which, addr) = s.split_once('=').unwrap();
                state.elf_layout.section_start.push((format!(".{}", &which[2..]), parse_address(addr)?));
            }
            s if s.starts_with("--spare-dynamic-tags=") => {
                let value = &s["--spare-dynamic-tags=".len()..];
                state.elf_link.spare_dynamic_tags = value
                    .parse()
                    .map_err(|_| anyhow::anyhow!("cannot parse --spare-dynamic-tags={value}"))?;
            }
            "--build-id" => state.elf_layout.build_id = Some(BuildId::Hash(20)),
            "--warn-unresolved-symbols" => state.elf_link.undef_action = UndefAction::Warn,
            "--error-unresolved-symbols" => state.elf_link.undef_action = UndefAction::Fail,
            // Keeping the output takes precedence over downgrading the
            // report: both keep linking, and this one says the error text
            // stands.
            "--noinhibit-exec" => state.elf_link.undef_action = UndefAction::ReportOnly,
            "--allow-shlib-undefined" => state.elf_link.allow_shlib_undefined = true,
            "--no-allow-shlib-undefined" => state.elf_link.allow_shlib_undefined = false,
            s if s.starts_with("--orphan-handling=") => {
                state.elf_link.orphan_handling = parse_orphan_handling(&s["--orphan-handling=".len()..])?
            }
            "--orphan-handling" => state.elf_link.orphan_handling = parse_orphan_handling(next(arg)?)?,
            s if s.starts_with("--dependency-file=") => {
                state.common.dependency_file = Some(PathBuf::from(&s["--dependency-file=".len()..]))
            }
            "--dependency-file" => state.common.dependency_file = Some(PathBuf::from(next(arg)?.to_string())),
            // Audit and filter libraries: names the loader acts on, carried
            // into .dynamic and nothing more.
            "--audit" | "-P" => state.elf_dynamic.audit.push(next(arg)?.to_string()),
            s if s.starts_with("--audit=") => state.elf_dynamic.audit.push(s["--audit=".len()..].to_string()),
            "--depaudit" => state.elf_dynamic.depaudit.push(next(arg)?.to_string()),
            s if s.starts_with("--depaudit=") => {
                state.elf_dynamic.depaudit.push(s["--depaudit=".len()..].to_string())
            }
            // `--filter` only: `-F` is ld's short form for it, but it is also
            // ld64's framework search path, which the Mach-O side of this
            // linker takes and drivers pass far more often.
            "--filter" => state.elf_dynamic.filter.push(next(arg)?.to_string()),
            s if s.starts_with("--filter=") => state.elf_dynamic.filter.push(s["--filter=".len()..].to_string()),
            "--auxiliary" | "-f" => state.elf_dynamic.auxiliary.push(next(arg)?.to_string()),
            s if s.starts_with("--auxiliary=") => {
                state.elf_dynamic.auxiliary.push(s["--auxiliary=".len()..].to_string())
            }
            // Executable stacks and RWX segments: ld warns about both by
            // default, and so does bald. The error forms make them fatal.
            "--warn-execstack" | "--warn-execstack-objects" => state.diagnostics.warn_execstack = true,
            "--no-warn-execstack" => state.diagnostics.warn_execstack = false,
            "--error-execstack" => {
                state.diagnostics.warn_execstack = true;
                state.diagnostics.error_execstack = true;
            }
            "--no-error-execstack" => state.diagnostics.error_execstack = false,
            "--warn-rwx-segments" => state.diagnostics.warn_rwx_segments = true,
            "--no-warn-rwx-segments" => state.diagnostics.warn_rwx_segments = false,
            "--error-rwx-segments" => {
                state.diagnostics.warn_rwx_segments = true;
                state.diagnostics.error_rwx_segments = true;
            }
            "--no-error-rwx-segments" => state.diagnostics.error_rwx_segments = false,
            // lld/mold spellings a build may reach for. Implemented:
            "--print-icf-sections" => state.elf_layout.print_icf_sections = true,
            "--no-print-icf-sections" => state.elf_layout.print_icf_sections = false,
            "--keep-unique" => state.elf_layout.keep_unique.push(next(arg)?.to_string()),
            s if s.starts_with("--keep-unique=") => {
                state.elf_layout.keep_unique.push(s["--keep-unique=".len()..].to_string())
            }
            s if s.starts_with("--spare-program-headers=") => {
                state.elf_layout.spare_program_headers = parse_u64(&s["--spare-program-headers=".len()..])
                    .map_err(|_| anyhow::anyhow!("{s}: bad count"))?;
            }
            "--no-rosegment" => state.elf_layout.rosegment = false,
            "--rosegment" => state.elf_layout.rosegment = true,
            // Accepted because they describe what bald already does, or ask
            // for codegen the compiler's plugin owns: the diagnostics are
            // plain text either way, RELATIVE addends are always written in
            // place, and ICF never folds data (so being allowed to is moot).
            "--color-diagnostics" | "--no-color-diagnostics"
            | "--apply-dynamic-relocs" | "--no-apply-dynamic-relocs"
            | "--ignore-data-address-equality" => {}
            "--warn-symbol-ordering" => state.elf_layout.warn_symbol_ordering = true,
            "--no-warn-symbol-ordering" => state.elf_layout.warn_symbol_ordering = false,
            "--symbol-ordering-file" => state.elf_layout.symbol_order = read_symbol_list(next(arg)?)?,
            s if s.starts_with("--symbol-ordering-file=") => {
                state.elf_layout.symbol_order = read_symbol_list(&s["--symbol-ordering-file=".len()..])?
            }
            s if s.starts_with("--color-diagnostics=")
                || s.starts_with("--lto-O")
                || s.starts_with("--lto=")
                || s.starts_with("--lto-partitions=")
                || s.starts_with("--thinlto-") => {}
            // Deliberately disturb the order of input sections within their
            // output section: what a build does to find code that depends on
            // a layout nothing promised.
            "--reverse-sections" => state.elf_layout.section_order = SectionOrder::Reverse,
            "--shuffle-sections" => state.elf_layout.section_order = SectionOrder::Shuffle(0),
            s if s.starts_with("--shuffle-sections=") => {
                state.elf_layout.section_order = SectionOrder::Shuffle(
                    parse_u64(&s["--shuffle-sections=".len()..])
                        .map_err(|_| anyhow::anyhow!("{s}: bad seed"))?,
                )
            }
            // --compress-sections=<glob>=<zlib|zstd|none>: the general form
            // of --compress-debug-sections. Last matching rule wins, as in
            // lld.
            s if s.starts_with("--compress-sections=") => {
                state.elf_layout.compress_rules.push(parse_compress_rule(&s["--compress-sections=".len()..])?)
            }
            "--compress-sections" => {
                state.elf_layout.compress_rules.push(parse_compress_rule(next(arg)?)?)
            }
            // Diagnostics that write a file of their own. None of them
            // changes the output; all of them answer a question about the
            // link that only the linker can answer.
            "--time-trace" => state.common.time_trace_on = true,
            s if s.starts_with("--time-trace=") => {
                state.common.time_trace_on = true;
                state.common.time_trace = Some(PathBuf::from(&s["--time-trace=".len()..]));
            }
            "--time-trace-file" => {
                state.common.time_trace_on = true;
                state.common.time_trace = Some(PathBuf::from(next(arg)?.to_string()));
            }
            s if s.starts_with("--time-trace-file=") => {
                state.common.time_trace_on = true;
                state.common.time_trace = Some(PathBuf::from(&s["--time-trace-file=".len()..]));
            }
            "--time-trace-granularity" => {
                state.common.time_trace_granularity = parse_u64(next(arg)?)
                    .map_err(|e| anyhow::anyhow!("--time-trace-granularity: {e}"))?;
            }
            s if s.starts_with("--time-trace-granularity=") => {
                state.common.time_trace_granularity = parse_u64(&s["--time-trace-granularity=".len()..])
                    .map_err(|e| anyhow::anyhow!("--time-trace-granularity: {e}"))?;
            }
            "--print-archive-stats" => {
                state.diagnostics.print_archive_stats = Some(PathBuf::from(next(arg)?.to_string()))
            }
            s if s.starts_with("--print-archive-stats=") => {
                state.diagnostics.print_archive_stats = Some(PathBuf::from(&s["--print-archive-stats=".len()..]))
            }
            "--why-extract" => state.diagnostics.why_extract = Some(PathBuf::from(next(arg)?.to_string())),
            s if s.starts_with("--why-extract=") => {
                state.diagnostics.why_extract = Some(PathBuf::from(&s["--why-extract=".len()..]))
            }
            "--print-symbol-counts" => {
                state.diagnostics.print_symbol_counts = Some(PathBuf::from(next(arg)?.to_string()))
            }
            s if s.starts_with("--print-symbol-counts=") => {
                state.diagnostics.print_symbol_counts = Some(PathBuf::from(&s["--print-symbol-counts=".len()..]))
            }
            "--separate-debug-file" => state.diagnostics.separate_debug_on = true,
            s if s.starts_with("--separate-debug-file=") => {
                state.diagnostics.separate_debug_on = true;
                state.diagnostics.separate_debug_file = Some(PathBuf::from(&s["--separate-debug-file=".len()..]));
            }
            "--reproduce" => state.common.reproduce = Some(PathBuf::from(next(arg)?.to_string())),
            s if s.starts_with("--reproduce=") => {
                state.common.reproduce = Some(PathBuf::from(&s["--reproduce=".len()..]))
            }
            "--gdb-index" => state.diagnostics.gdb_index = true,
            "--no-gdb-index" => state.diagnostics.gdb_index = false,
            "--why-live" => state.diagnostics.why_live.push(next(arg)?.to_string()),
            s if s.starts_with("--why-live=") => {
                state.diagnostics.why_live.push(s["--why-live=".len()..].to_string())
            }
            "--relocatable-merge-sections" => bail!(
                "--relocatable-merge-sections is not implemented: it would merge \
                 SHF_MERGE sections in a -r output, which spends granularity the \
                 final link cannot get back"
            ),
            "--detect-odr-violations" => bail!(
                "--detect-odr-violations is not implemented: it compares the debug \
                 info of duplicate definitions, which is a check on the compiler's \
                 output rather than on the link"
            ),
            // --start-lib/--end-lib: the objects between them join the link
            // the way archive members do — only if they resolve something.
            // rustc's lld invocations bracket rlib objects this way.
            "--start-lib" => state.input.lazy_objects = true,
            "--end-lib" => state.input.lazy_objects = false,
            "-N" | "--omagic" => state.elf_layout.magic = Magic::OMagic,
            "-n" | "--nmagic" => state.elf_layout.magic = Magic::NMagic,
            "--no-omagic" => state.elf_layout.magic = Magic::Normal,
        _ => return Ok(false),
    }
    Ok(true)
}
