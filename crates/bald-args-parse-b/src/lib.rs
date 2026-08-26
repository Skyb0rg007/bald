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
            // -Bgroup: the loader resolves this object's references inside
            // its own dependency group first.
            "-Bgroup" => state.elf_link.z.flags.dt_flags_1 |= bald_elf::DF_1_GROUP,
            // A linker optimization level; bald has one setting, its best.
            "-O" => {
                next("-O")?;
            }
            s if s.starts_with("-O") && s.len() > 2 && s[2..].bytes().all(|b| b.is_ascii_digit()) => {}
            "--accept-unknown-input-arch" | "--no-accept-unknown-input-arch"
            | "--enable-non-contiguous-regions-warnings" | "--disable-multiple-abs-defs" => {}
            "--target-help" => {
                println!("bald: no target-specific options; see --help");
                std::process::exit(0);
            }
            "-w" | "--no-warnings" => state.common.no_warnings = true,
            "--verbose" => state.elf_link.verbose = true,
            s if s.starts_with("--verbose=") => state.elf_link.verbose = true,
            // --gc-sections normally keeps a shared library's exports alive;
            // this asks for the same in an executable.
            "--gc-keep-exported" => state.elf_link.gc_keep_exported = true,
            "--ignore-unresolved-symbol" => {
                state.elf_link.ignore_unresolved.push(next(arg)?.to_string())
            }
            s if s.starts_with("--ignore-unresolved-symbol=") => {
                state.elf_link.ignore_unresolved.push(s["--ignore-unresolved-symbol=".len()..].to_string())
            }
            // -d/-dc/-dp: allocate commons even in a link that would leave
            // them tentative. bald's own spelling is
            // --force-common-allocation.
            "--default-symver" => state.elf_link.default_symver = true,
            "-d" | "-dc" | "-dp" | "--define-common" => state.elf_link.force_common = true,
            "--no-define-common" => state.elf_link.inhibit_common = true,
            // The default: locals are kept unless -X/-x says otherwise.
            "--discard-none" => {}
            // ld's other spelling for --dynamic-linker.
            "-I" => state.elf_layout.dynamic_linker = next("-I")?.to_string(),
            s if s.starts_with("-I") && s.len() > 2 => state.elf_layout.dynamic_linker = s[2..].to_string(),
            // The format this link would write. bald takes the architecture
            // from the objects, which are not open yet, so this is the
            // default — the target it was built for — as ld's is.
            "--print-output-format" => {
                println!(
                    "{}",
                    if cfg!(target_arch = "aarch64") {
                        "elf64-littleaarch64"
                    } else if cfg!(target_arch = "riscv64") {
                        "elf64-littleriscv"
                    } else {
                        "elf64-x86-64"
                    }
                );
                std::process::exit(0);
            }
            "--print-sysroot" => {
                println!("{}", state.elf_link.sysroot.as_deref().unwrap_or(Path::new("")).display());
                std::process::exit(0);
            }
            "--print-gc-sections" => state.elf_link.print_gc_sections = true,
            "--no-print-gc-sections" => state.elf_link.print_gc_sections = false,
            "--fatal-warnings" => state.common.fatal_warnings = true,
            "--no-fatal-warnings" => state.common.fatal_warnings = false,
            "--retain-symbols-file" => state.elf_link.retain_symbols = Some(read_symbol_list(next(arg)?)?),
            s if s.starts_with("--retain-symbols-file=") => {
                state.elf_link.retain_symbols = Some(read_symbol_list(&s["--retain-symbols-file=".len()..])?)
            }
            s if s.starts_with("--package-metadata=") => {
                let json = &s["--package-metadata=".len()..];
                check_package_metadata(json)?;
                state.elf_layout.package_metadata = Some(json.to_string());
            }
            "--package-metadata" => {
                let json = next("--package-metadata")?.to_string();
                check_package_metadata(&json)?;
                state.elf_layout.package_metadata = Some(json);
            }
            "--eh-frame-hdr" => state.elf_layout.eh_frame_hdr = true,
            "--no-eh-frame-hdr" => state.elf_layout.eh_frame_hdr = false,
            "-nostdlib" => state.pe.no_default_libraries = true,
            "--start-group" | "--end-group" | "-(" | "-)"
            // -X/--discard-locals and -x/--discard-all prune compiler-temporary
            // local symbols from the output symtab; accepted, not yet acted on.
            // -X discards the compiler's temporary locals, which bald already
            // never emits (`L`/`l`-prefixed names are filtered at the source).
            | "-X" | "--discard-locals" | "-discard-locals" => {}
            // -x discards ALL local symbols. That is a real change to the
            // output and was being dropped: ld64 emitted 4 symbols where bald
            // emitted 6 on the same link.
            "-x" | "--discard-all" | "-discard-all" => state.macho.discard_locals = true,
            // Linker emulation. bald infers the target from the input objects,
            // so -m is only checked against the arches it supports (in either
            // the `-m <emu>` or joined `-m<emu>` spelling).
            "-m" => check_emulation(next("-m")?)?,
            s if s.starts_with("-m") && s.len() > 2 => check_emulation(&s[2..])?,
            "-z" => handle_z(next("-z")?, &mut state.elf_link.z)?,
            // Glued -z form (`-znoexecstack`) some drivers emit.
            s if s.starts_with("-z") && s.len() > 2 => handle_z(&s[2..], &mut state.elf_link.z)?,
            "--pack-dyn-relocs" => match next(arg)? {
                "relr" => state.elf_link.z.pack_relative_relocs = true,
                "none" => state.elf_link.z.pack_relative_relocs = false,
                other => bail!("unsupported --pack-dyn-relocs mode: {other}"),
            },
            s if s.starts_with("--pack-dyn-relocs=") => match &s["--pack-dyn-relocs=".len()..] {
                "relr" => state.elf_link.z.pack_relative_relocs = true,
                "none" => state.elf_link.z.pack_relative_relocs = false,
                other => bail!("unsupported --pack-dyn-relocs mode: {other}"),
            },
            "-u" | "--undefined" | "--require-defined" => state.elf_dynamic.undefined.push(next(arg)?.to_string()),
            "--exclude-libs" => {
                let v = next(arg)?;
                state.elf_dynamic.exclude_libs.extend(v.split([',', ':']).map(str::to_string));
            }
            "-init" | "--init" => state.common.init = Some(next(arg)?.to_string()),
            "-fini" | "--fini" => state.elf_link.fini = Some(next(arg)?.to_string()),
            "--incremental" => state.elf_link.incremental = true,
            "--no-incremental" | "--incremental-full" => state.elf_link.incremental = false,
            "-Map" | "--Map" => state.common.map_file = Some(PathBuf::from(next(arg)?)),
            "-M" | "--print-map" => state.diagnostics.print_map = true,
            // ld64 and GNU ld both spell "name each input as it is read" -t.
            "-t" | "--trace" => state.common.trace = true,
            // ld64: name the symbol that pulled each archive member in.
            "-why_load" | "-whyload" => state.macho.why_load = true,
            "-r" | "--relocatable" | "-i" => state.common.relocatable = true,
            "--allow-multiple-definition" | "-z,muldefs" => state.elf_link.z.allow_multiple_def = true,
            "--defsym" => match parse_defsym(next(arg)?)? {
                (n, DefsymRhs::Abs(v)) => state.elf_dynamic.defsyms.push((n, v)),
                (n, DefsymRhs::Alias(a)) => state.elf_dynamic.defsym_aliases.push((n, a)),
            },
            "-plugin" => state.elf_link.plugin = Some(next("-plugin")?.to_string()),
            "--sysroot" => state.elf_link.sysroot = Some(PathBuf::from(next(arg)?)),
            "-dynamic-linker" | "--dynamic-linker" => state.elf_layout.dynamic_linker = next(arg)?.to_string(),
            // Relaxation, on by default on riscv64 and off everywhere else
            // because nothing else relaxes.
            "--relax" => state.optimization.relax = true,
            "--no-relax" => state.optimization.relax = false,
            "--relax-gp" => state.optimization.relax_gp = true,
            "--no-relax-gp" => state.optimization.relax_gp = false,
            "--as-needed" => state.input.as_needed = true,
            "--no-as-needed" => state.input.as_needed = false,
            "--whole-archive" => state.input.whole_archive = true,
            "--no-whole-archive" => state.input.whole_archive = false,
            "--push-state" | "--pop-state" | "--fix-cortex-a53-843419" | "-EL" => {}
            // Accepted no-ops: warnings, common-symbol sorting, relaxation
            // toggles, and the linker optimization level don't change the
            // correctness of bald's output, only diagnostics or micro-layout.
            "--warn-common" | "--no-warn-common" | "--warn-once"
            | "--no-warn-mismatch" | "--sort-common"
            | "--no-add-needed" | "--no-copy-dt-needed-entries"
            | "--no-ld-generated-unwind-info"
            // Advisory too: these ask the linker to trade memory for speed,
            // to size a hash table, or to keep doing what bald already does.
            // None of them changes the output, and refusing one fails a
            // build for nothing.
            | "--no-keep-memory" | "--keep-memory" | "--reduce-memory-overheads"
            | "--strip-discarded" | "--no-strip-discarded" | "-Bno-symbolic"
            | "--warn-backrefs" | "--no-warn-backrefs"
            | "--no-warn-search-mismatch"
            // Diagnostics for conditions bald cannot produce or does not
            // detect: a text relocation (refused outright), an alternate
            // machine, a global constructor count, a section-alignment
            // mismatch, a second GP value.
            | "--warn-textrel" | "--warn-alternate-em" | "--warn-constructors"
            | "--warn-section-align" | "--warn-multiple-gp"
            // Compatibility spellings from other linkers' command lines that
            // describe what bald does anyway, or ask for nothing it can act
            // on: a.out archive selection, SunOS assertions, the small-data
            // threshold on architectures with no small data, the driver's own
            // -fuse-ld/-flto leaking through, debug flags ld also ignores.
            | "-g" | "-Qy" | "-qmagic" | "--support-old-code" | "--traditional-format"
            // PE output is NX-compatible unconditionally.
            | "--nxcompat"
            | "--ld-generated-unwind-info" | "--map-whole-files" | "--no-map-whole-files"
            | "--ctf-share-types" | "--ctf-variables" | "--no-ctf-variables"
            | "--print-map-locals" | "--no-print-map-locals"
            | "--print-map-discarded" | "--no-print-map-discarded"
            // bald prints symbol names exactly as they appear, so
            // --no-demangle describes it and --demangle asks for a
            // presentation it does not do.
            | "--demangle" | "--no-demangle"
            // ld runs a helper on certain errors to suggest a package to
            // install; bald reports the error itself and stops there.
            | "--error-handling-script" => {}
            s if s.starts_with("--error-handling-script=")
                || s.starts_with("--max-cache-size=")
                || s.starts_with("-flto")
                || s.starts_with("-fuse-ld=")
                || s.starts_with("--demangle=") => {}
            // -a archive|shared|default: HP-UX's spelling of -Bstatic and
            // -Bdynamic, and positional in the same way.
            "-a" => match next("-a")? {
                "archive" => state.input.link_static = true,
                "shared" | "default" => state.input.link_static = false,
                other => bail!("-a {other}: expected archive, shared or default"),
            },
            // An a.out architecture name, a SunOS assertion, a small-data
            // threshold, a SunOS default search path: values with nothing to
            // act on here, consumed so the flag does not eat an input file.
            "-A" | "--architecture" | "-assert" | "-G" | "--gpsize" | "-Y" => {
                next(arg)?;
            }
            // Refused by name rather than ignored: each of these changes what
            // the link produces or which files it reads, and doing nothing
            // about it would be the wrong answer rather than a smaller one.
            // Refused by name, each for its own reason, because each would
            // change what the link produces.
            "-c" | "--mri-script" => bail!(
                "{arg} is not implemented: MRI is a second script language, \
                 and bald speaks ld's"
            ),
            "-EB" => bail!(
                "-EB is not implemented: bald's targets are little-endian, and a \
                 big-endian image would need every writer to know it"
            ),
            "--embedded-relocs" | "--task-link" | "-Ur" => bail!(
                "{arg} is not implemented: an a.out-era feature with no ELF meaning"
            ),
            "--force-group-allocation" => bail!(
                "--force-group-allocation is not implemented: it would keep a \
                 section group's members separate in -r output, which changes \
                 what a later link sees"
            ),
            "--default-imported-symver" => bail!(
                "--default-imported-symver is not implemented: it versions symbols \
                 IMPORTED from a library that has no version definitions, and \
                 guessing which version to name would be worse than saying so"
            ),
            "--version-exports-section" => bail!(
                "{arg} is not implemented: bald does not emit a PE export-version section"
            ),
            "--enable-non-contiguous-regions" => bail!(
                "--enable-non-contiguous-regions is not implemented: it lets an \
                 output section spill from a full MEMORY region into the next one, \
                 which changes where code lands"
            ),
            "--split-by-file" | "--split-by-reloc" => bail!(
                "{arg} is not implemented: it splits an output section once it \
                 exceeds a size or relocation count, for targets whose relocation \
                 tables cannot address more, and none of bald's can"
            ),
            // --unique=PATTERN: every input section matching the pattern
            // gets an output section of its own. (The bare form is about
            // orphan sections, which mean something else without a default
            // script — refused above rather than guessed at.)
            s if s.starts_with("--unique=") => state.elf_layout.unique = Some(s["--unique=".len()..].to_string()),
            // Bare --unique is about orphan sections: the ones no script
            // named. It is not the same as `--unique=*`, which would give
            // every `.text.foo` an output section of its own.
            "--unique" => state.optimization.unique_orphans = true,
            // ---- lld spellings that carry their value in the next
            // argument. bald had the `=` forms; a build line written for lld
            // may use either.
            // lld's separated-value spellings of options bald had only with
            // `=`, and its own name for the image base.
            "--image-base" => {
                state.common.image_base = Some(parse_address(next(arg)?)?);
            }
            s if s.starts_with("--image-base=") => {
                state.common.image_base = Some(parse_address(&s["--image-base=".len()..])?);
            }
            // The separated spellings of options bald had only with `=`.
            "--lto" => {
                next(arg)?;
            }
            "--plugin-opt" | "-plugin-opt" => state.elf_link.plugin_opts.push(next(arg)?.to_string()),
            // GNU's tuning knobs for tables and caches bald sizes itself.
            "--hash-size" | "--max-cache-size" => {
                next(arg)?;
            }
            s if s.starts_with("--max-cache-size=") => {}
            "--remap-inputs-file" => {
                let path = next(arg)?;
                read_remap_file(path, &mut state.optimization.remap_inputs, &mut state.common.aux_hash)?;
            }
            "-Ttext" | "-Tdata" | "-Tbss" => {
                let addr = parse_address(next(arg)?)?;
                state.elf_layout.section_start.push((format!(".{}", &arg[2..]), addr));
            }
            s if s.starts_with("--no-lto-") => {}
            "--hash-style" => state.elf_layout.hash_style = parse_hash_style(next(arg)?)?,
            "--section-start" => state.elf_layout.section_start.push(parse_section_start(next(arg)?)?),
            "--unresolved-symbols" => state.elf_link.unresolved = parse_unresolved(next(arg)?)?,
            "--undefined-glob" => state.elf_dynamic.undefined_glob.push(next(arg)?.to_string()),
            s if s.starts_with("--undefined-glob=") => {
                state.elf_dynamic.undefined_glob.push(s["--undefined-glob=".len()..].to_string())
            }
            "--error-limit" => {
                state.diagnostics.error_limit = parse_u64(next(arg)?).map_err(|e| anyhow::anyhow!("--error-limit: {e}"))? as usize
            }
            s if s.starts_with("--error-limit=") => {
                state.diagnostics.error_limit = parse_u64(&s["--error-limit=".len()..])
                    .map_err(|e| anyhow::anyhow!("--error-limit: {e}"))? as usize
            }
            // ---- semantics bald can carry out
            "--no-allow-multiple-definition" => state.elf_link.z.allow_multiple_def = false,
            "--no-nmagic" => state.elf_layout.magic = Magic::Normal,
            "--dependent-libraries" => state.elf_link.dependent_libraries = true,
            "--no-dependent-libraries" => state.elf_link.dependent_libraries = false,
            "--gnu-unique" => state.elf_link.gnu_unique = true,
            "--no-gnu-unique" => state.elf_link.gnu_unique = false,
            "--use-android-relr-tags" => state.optimization.android_relr_tags = true,
            "--no-use-android-relr-tags" => state.optimization.android_relr_tags = false,
            "--android-memtag-heap" => state.optimization.memtag_heap = true,
            "--no-android-memtag-heap" => state.optimization.memtag_heap = false,
            "--android-memtag-stack" => state.optimization.memtag_stack = true,
            "--no-android-memtag-stack" => state.optimization.memtag_stack = false,
            "--android-memtag-mode" => state.optimization.memtag_mode = Some(parse_memtag_mode(next(arg)?)?),
            s if s.starts_with("--android-memtag-mode=") => {
                state.optimization.memtag_mode = Some(parse_memtag_mode(&s["--android-memtag-mode=".len()..])?)
            }
            "--execute-only" => state.optimization.execute_only = true,
            "--no-execute-only" => state.optimization.execute_only = false,
            "--save-temps" => state.diagnostics.save_temps = true,
            // ---- PE/COFF options.
            "--stack" => {
                let (reserve, commit) = parse_pe_size_pair(next(arg)?, "--stack")?;
                state.pe.stack_reserve = reserve;
                if let Some(commit) = commit {
                    state.pe.stack_commit = commit;
                }
            }
            s if s.starts_with("--stack=") => {
                let (reserve, commit) = parse_pe_size_pair(&s["--stack=".len()..], "--stack")?;
                state.pe.stack_reserve = reserve;
                if let Some(commit) = commit {
                    state.pe.stack_commit = commit;
                }
            }
            "--heap" => {
                let (reserve, commit) = parse_pe_size_pair(next(arg)?, "--heap")?;
                state.pe.heap_reserve = reserve;
                if let Some(commit) = commit {
                    state.pe.heap_commit = commit;
                }
            }
            s if s.starts_with("--heap=") => {
                let (reserve, commit) = parse_pe_size_pair(&s["--heap=".len()..], "--heap")?;
                state.pe.heap_reserve = reserve;
                if let Some(commit) = commit {
                    state.pe.heap_commit = commit;
                }
            }
            "--file-alignment" => {
                state.pe.file_alignment = parse_pe_alignment(next(arg)?, "--file-alignment")?;
            }
            s if s.starts_with("--file-alignment=") => {
                state.pe.file_alignment =
                    parse_pe_alignment(&s["--file-alignment=".len()..], "--file-alignment")?;
            }
            "--section-alignment" => {
                state.pe.section_alignment = parse_pe_alignment(next(arg)?, "--section-alignment")?;
            }
            s if s.starts_with("--section-alignment=") => {
                state.pe.section_alignment = parse_pe_alignment(
                    &s["--section-alignment=".len()..],
                    "--section-alignment",
                )?;
            }
            "--major-os-version" => {
                state.pe.os_version.0 = parse_pe_u16(next(arg)?, "--major-os-version")?;
            }
            "--minor-os-version" => {
                state.pe.os_version.1 = parse_pe_u16(next(arg)?, "--minor-os-version")?;
            }
            "--major-image-version" => {
                state.pe.image_version.0 = parse_pe_u16(next(arg)?, "--major-image-version")?;
            }
            "--minor-image-version" => {
                state.pe.image_version.1 = parse_pe_u16(next(arg)?, "--minor-image-version")?;
            }
            "--major-subsystem-version" => {
                state.pe.subsystem_version.0 =
                    parse_pe_u16(next(arg)?, "--major-subsystem-version")?;
            }
            "--minor-subsystem-version" => {
                state.pe.subsystem_version.1 =
                    parse_pe_u16(next(arg)?, "--minor-subsystem-version")?;
            }
            s if s.starts_with("--major-os-version=") => {
                state.pe.os_version.0 =
                    parse_pe_u16(&s["--major-os-version=".len()..], "--major-os-version")?;
            }
            s if s.starts_with("--minor-os-version=") => {
                state.pe.os_version.1 =
                    parse_pe_u16(&s["--minor-os-version=".len()..], "--minor-os-version")?;
            }
            s if s.starts_with("--major-image-version=") => {
                state.pe.image_version.0 = parse_pe_u16(
                    &s["--major-image-version=".len()..],
                    "--major-image-version",
                )?;
            }
            s if s.starts_with("--minor-image-version=") => {
                state.pe.image_version.1 = parse_pe_u16(
                    &s["--minor-image-version=".len()..],
                    "--minor-image-version",
                )?;
            }
            s if s.starts_with("--major-subsystem-version=") => {
                state.pe.subsystem_version.0 = parse_pe_u16(
                    &s["--major-subsystem-version=".len()..],
                    "--major-subsystem-version",
                )?;
            }
            s if s.starts_with("--minor-subsystem-version=") => {
                state.pe.subsystem_version.1 = parse_pe_u16(
                    &s["--minor-subsystem-version=".len()..],
                    "--minor-subsystem-version",
                )?;
            }
            "--pdb" => state.pe.pdb = Some(PathBuf::from(next("--pdb")?)),
            s if s.starts_with("--pdb=") => {
                let path = &s["--pdb=".len()..];
                if path.is_empty() {
                    bail!("--pdb: missing output path");
                }
                state.pe.pdb = Some(PathBuf::from(path));
            }
            "--out-implib" => state.pe.out_implib = Some(PathBuf::from(next("--out-implib")?)),
            s if s.starts_with("--out-implib=") => {
                let path = &s["--out-implib=".len()..];
                if path.is_empty() {
                    bail!("--out-implib: missing output path");
                }
                state.pe.out_implib = Some(PathBuf::from(path));
            }
            "--output-def" => state.pe.output_def = Some(PathBuf::from(next("--output-def")?)),
            s if s.starts_with("--output-def=") => {
                let path = &s["--output-def=".len()..];
                if path.is_empty() {
                    bail!("--output-def: missing output path");
                }
                state.pe.output_def = Some(PathBuf::from(path));
            }
            "--export-all-symbols" => state.pe.export_all_symbols = true,
            "--exclude-all-symbols" => state.pe.export_all_symbols = false,
            "--export" => {
                let value = next("--export")?;
                if value.is_empty() {
                    bail!("--export: missing export specification");
                }
                state.pe.exports.push(value.to_string());
            }
            s if s.starts_with("--export=") => {
                let value = &s["--export=".len()..];
                if value.is_empty() {
                    bail!("--export: missing export specification");
                }
                state.pe.exports.push(value.to_string());
            }
            "--large-address-aware" => state.pe.large_address_aware = true,
            "--disable-large-address-aware" => state.pe.large_address_aware = false,
            //
            // Remaining MinGW compatibility behaviors: automatic imports,
            // pseudo-relocations, export renaming/filtering, and other niche
            // output controls. Each would change the file bald writes, so
            // each is refused by name rather than ignored.
            "--add-stdcall-alias" | "--base_file" | "--compat-implib"
            | "--disable-auto-image-base" | "--disable-auto-import"
            | "--disable-long-section-names"
            | "--disable-reloc-section" | "--disable-runtime-pseudo-reloc"
            | "--disable-stdcall-fixup" | "--dll-search-prefix"
            | "--enable-auto-image-base" | "--enable-auto-import"
            | "--enable-extra-pe-debug" | "--enable-extra-pep-debug"
            | "--enable-long-section-names" | "--enable-reloc-section"
            | "--enable-runtime-pseudo-reloc" | "--enable-stdcall-fixup"
            | "--exclude-modules-for-implib" | "--exclude-symbols"
            | "--force-exe-suffix" | "--kill-at"
            | "--thumb-entry"
            | "--warn-duplicate-exports" => bail!(
                "{arg} is not implemented by bald's PE/COFF backend"
            ),
        _ => return Ok(false),
    }
    Ok(true)
}
