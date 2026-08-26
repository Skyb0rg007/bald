use std::path::PathBuf;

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
        // ---- gold's spellings.
        //
        // Real requests bald can carry out with what it has.
        "--no-pic-executable" => state.elf_layout.pie = false,
        "--thread-count" => {
            state.common.threads = Some(
                parse_u64(next(arg)?).map_err(|e| anyhow::anyhow!("--thread-count: {e}"))? as usize,
            );
        }
        s if s.starts_with("--thread-count=") => {
            state.common.threads = Some(
                parse_u64(&s["--thread-count=".len()..])
                    .map_err(|e| anyhow::anyhow!("--thread-count: {e}"))? as usize,
            );
        }
        "--spare-dynamic-tags" => {
            state.elf_link.spare_dynamic_tags =
                parse_u64(next(arg)?).map_err(|e| anyhow::anyhow!("--spare-dynamic-tags: {e}"))?;
        }
        // Advisory, or a description of what bald does anyway: gold's
        // per-phase thread counts (bald sizes one pool), its build-id
        // tree-hash tuning (bald hashes the image in parallel and gets a
        // content hash either way), its archive pre-read (bald reads
        // every archive's symbols in parallel already), its file-mapping
        // and preallocation switches (bald mmaps and preallocates), its
        // ICF iteration count (bald iterates to a fixpoint), its sysv
        // hash tuning, and diagnostics bald does not emit.
        "--thread-count-initial"
        | "--thread-count-middle"
        | "--thread-count-final"
        | "--build-id-chunk-size-for-treehash"
        | "--build-id-min-file-size-for-treehash"
        | "--hash-bucket-empty-fraction"
        | "--icf-iterations"
        | "--rosegment-gap"
        | "--stub-group-size" => {
            next(arg)?;
        }
        s if s.starts_with("--thread-count-initial=")
            || s.starts_with("--thread-count-middle=")
            || s.starts_with("--thread-count-final=")
            || s.starts_with("--build-id-chunk-size-for-treehash=")
            || s.starts_with("--build-id-min-file-size-for-treehash=")
            || s.starts_with("--hash-bucket-empty-fraction=")
            || s.starts_with("--icf-iterations=")
            || s.starts_with("--rosegment-gap=")
            || s.starts_with("--stub-group-size=") => {}
        "--keep-files-mapped"
        | "--no-keep-files-mapped"
        | "--posix-fallocate"
        | "--no-posix-fallocate"
        | "--preread-archive-symbols"
        | "--strip-lto-sections"
        | "--no-detect-odr-violations"
        | "--no-cref"
        | "--warn-search-mismatch"
        | "--no-warn-constructors"
        | "--no-warn-shared-textrel"
        | "--warn-shared-textrel"
        | "--no-warn-drop-version"
        | "--warn-drop-version"
        | "--no-enum-size-warning"
        | "--no-wchar-size-warning"
        | "--debug"
        | "-p"
        | "-no-pipeline-knowledge"
        | "--ctors-in-init-array"
        | "--disable-linker-version"
        | "--enable-linker-version" => {}
        s if s.starts_with("--debug=") || s.starts_with("-fuse-ld") => {}
        // gold's incremental linking is a different design from bald's
        // (which relinks and patches in place), and its options name
        // states bald has no way to honour.
        s if s.starts_with("--incremental-") => bail!(
            "{s} is not implemented: bald's --incremental reserves growth room and \
                 patches an unchanged output in place, with no separate incremental state \
                 to update"
        ),
        "--no-ctors-in-init-array" => bail!(
            "--no-ctors-in-init-array is not implemented: bald folds legacy .ctors \
                 into .init_array, which is what the positive form asks for"
        ),
        "--section-ordering-file"
        | "--weak-unresolved-symbols"
        | "--strip-debug-gdb"
        | "--strip-debug-non-line"
        | "--emit-stub-syms"
        | "--no-emit-stub-syms" => bail!(
            "{arg} is not implemented: a linker script's SECTIONS orders output \
                 sections, --unresolved-symbols decides what an unresolved reference \
                 does, and bald's --strip-debug is all-or-nothing"
        ),
        s if s.starts_with("--section-ordering-file=") => bail!(
            "{s} is not implemented: a linker script's SECTIONS command orders \
                 output sections"
        ),
        // Architectures bald does not target, again.
        "--fix-arm1176"
        | "--no-fix-arm1176"
        | "--fix-v4bx"
        | "--fix-v4bx-interworking"
        | "--no-fix-cortex-a53-835769"
        | "--no-fix-cortex-a53-843419"
        | "--no-fix-cortex-a8"
        | "--long-plt"
        | "--no-long-plt" => bail!(
            "{arg} is not implemented: it is an ARM option, and bald targets \
                 x86-64, aarch64 and riscv64"
        ),
        "--plt-align"
        | "--plt-localentry"
        | "--no-plt-localentry"
        | "--plt-static-chain"
        | "--no-plt-static-chain"
        | "--plt-thread-safe"
        | "--no-plt-thread-safe"
        | "--secure-plt"
        | "--stub-group-multi"
        | "--no-stub-group-multi"
        | "--toc-sort"
        | "--no-toc-sort"
        | "--tls-optimize"
        | "--no-tls-optimize"
        | "--tls-get-addr-optimize"
        | "--no-tls-get-addr-optimize"
        | "--text-reorder"
        | "--no-text-reorder" => bail!(
            "{arg} is not implemented: it is a PowerPC option, and bald targets \
                 x86-64, aarch64 and riscv64"
        ),
        s if s.starts_with("--plt-align=") => bail!(
            "{s} is not implemented: it is a PowerPC option, and bald targets \
                 x86-64, aarch64 and riscv64"
        ),
        // --add-needed is --copy-dt-needed-entries under gold's name, and
        // gets the same warning rather than silence.
        "--add-needed" => warn(format_args!(
            "--add-needed is not implemented: a reference must name its own library"
        )),
        // ---- options that describe what bald already does
        //
        // `--fortran-common`: an archive member defining a common symbol
        // is extracted to upgrade it, which is bald's extraction rule.
        // `--ignore-function-address-equality`: permission for an
        // optimization bald does not perform. `--no-optimize-bb-jumps`,
        // `--no-relax-gp`: optimizations bald does not perform either.
        // `--mmap-output-file`: bald always writes through a mapping.
        // `--fat-lto-objects`: a fat object's IR is what bald's plugin
        // claims. `--no-dependent-libraries`: bald does not add
        // libraries an object asks for (see the warning below).
        "--fortran-common"
        | "--ignore-function-address-equality"
        | "--no-optimize-bb-jumps"
        | "--mmap-output-file"
        | "--fat-lto-objects"
        | "--no-warn-ifunc-textrel"
        | "--warn-ifunc-textrel" => {}
        s if s.starts_with("--warn-backrefs-exclude") || s.starts_with("--rsp-quoting=posix") => {}
        // ---- refused by name, with the reason
        "--optimize-bb-jumps" => bail!(
            "--optimize-bb-jumps is not implemented: it rewrites jumps between \
                 basic-block sections, which changes the instructions in the output"
        ),
        "--no-mmap-output-file" => bail!(
            "--no-mmap-output-file is not implemented: bald writes every output \
                 through a mapping, and the copy path it asks for does not exist"
        ),
        "--no-fortran-common" => bail!(
            "--no-fortran-common is not implemented: bald extracts an archive \
                 member that upgrades a common symbol, which is what the positive \
                 form asks for"
        ),
        "--no-fat-lto-objects" => bail!(
            "--no-fat-lto-objects is not implemented: bald's plugin claims a fat \
                 object's IR, and linking its machine code instead would be a \
                 different program"
        ),

        "--vs-diagnostics" => {
            bail!("--vs-diagnostics is not implemented: bald has one diagnostic format")
        }
        "--split-stack-adjust-size" => {
            bail!(
                "--split-stack-adjust-size is not implemented: bald does not \
                       implement split stacks"
            )
        }
        s if s.starts_with("--rsp-quoting") => {
            bail!("{s} is not implemented: bald reads response files with POSIX quoting")
        }
        s if s.starts_with("--mllvm")
            || s.starts_with("--lto-")
            || s.starts_with("--opt-remarks-")
            || s.starts_with("--load-pass-plugin") =>
        {
            bail!(
                "{s} is not implemented: bald drives LTO through the linker \
                     plugin, so LLVM's own options go to it with -plugin-opt="
            )
        }
        // Architectures bald does not target. Saying which is more use
        // than saying no.
        "--be8"
        | "--fix-cortex-a8"
        | "--merge-exidx-entries"
        | "--no-merge-exidx-entries"
        | "--target1-abs"
        | "--target1-rel"
        | "--pic-veneer"
        | "--cmse-implib"
        | "--in-implib"
        | "--fix-cortex-a53-835769" => bail!(
            "{arg} is not implemented: it is an ARM 32-bit option, and bald \
                 targets x86-64, aarch64 and riscv64"
        ),
        s if s.starts_with("--target2") => bail!(
            "{s} is not implemented: it is an ARM 32-bit option, and bald \
                 targets x86-64, aarch64 and riscv64"
        ),
        "--power10-stubs"
        | "--no-power10-stubs"
        | "--toc-optimize"
        | "--no-toc-optimize"
        | "--pcrel-optimize"
        | "--no-pcrel-optimize" => bail!(
            "{arg} is not implemented: it is a PowerPC option, and bald targets \
                 x86-64, aarch64 and riscv64"
        ),
        s if s.starts_with("--power10-stubs=") => bail!(
            "{s} is not implemented: it is a PowerPC option, and bald targets \
                 x86-64, aarch64 and riscv64"
        ),
        // Call-graph ordering: hot callers and callees onto the same
        // pages. lld's default is on, and a link whose objects carry no
        // profile never notices.
        "--call-graph-profile-sort" => state.optimization.call_graph_profile_sort = true,
        "--no-call-graph-profile-sort" => state.optimization.call_graph_profile_sort = false,
        s if s.starts_with("--call-graph-profile-sort=") => {
            // lld names its clustering algorithms here. bald has one,
            // C^3, which is what `hfsort` selects there.
            match &s["--call-graph-profile-sort=".len()..] {
                "none" => state.optimization.call_graph_profile_sort = false,
                "hfsort" | "c3" => state.optimization.call_graph_profile_sort = true,
                other => bail!(
                    "--call-graph-profile-sort={other} is not implemented: \
                         bald sorts with C^3 (`hfsort`) or not at all (`none`)"
                ),
            }
        }
        s if s.starts_with("--call-graph-ordering-file=") || s == "--call-graph-ordering-file" => {
            let path = match s.strip_prefix("--call-graph-ordering-file=") {
                Some(p) => p.to_string(),
                None => next(arg)?.to_string(),
            };
            note_aux_file(&path);
            let text = std::fs::read_to_string(&path)
                .map_err(|e| anyhow::anyhow!("cannot read {path}: {e}"))?;
            state.common.aux_hash = state.common.aux_hash.rotate_left(5) ^ fnv1a(text.as_bytes());
            for (n, line) in text.lines().enumerate() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let mut parts = line.split_whitespace();
                match (parts.next(), parts.next(), parts.next()) {
                    (Some(from), Some(to), Some(count)) => {
                        let weight = count.parse::<u64>().map_err(|e| {
                            anyhow::anyhow!("{path}:{}: bad count {count:?}: {e}", n + 1)
                        })?;
                        state.optimization.call_graph_order.push((
                            from.to_string(),
                            to.to_string(),
                            weight,
                        ));
                    }
                    _ => bail!("{path}:{}: expected `<caller> <callee> <count>`", n + 1),
                }
            }
        }
        "--print-symbol-order" => {
            state.diagnostics.print_symbol_order = Some(PathBuf::from(next(arg)?.to_string()))
        }
        s if s.starts_with("--print-symbol-order=") => {
            state.diagnostics.print_symbol_order =
                Some(PathBuf::from(&s["--print-symbol-order=".len()..]))
        }
        s if s.starts_with("--remap-inputs=") => state
            .optimization
            .remap_inputs
            .push(parse_remap_rule(&s["--remap-inputs=".len()..])?),
        "--remap-inputs" => state
            .optimization
            .remap_inputs
            .push(parse_remap_rule(next(arg)?)?),
        // One rule per line, blank lines and `#` comments skipped: the
        // form a build system generates.
        s if s.starts_with("--remap-inputs-file=") => read_remap_file(
            &s["--remap-inputs-file=".len()..],
            &mut state.optimization.remap_inputs,
            &mut state.common.aux_hash,
        )?,
        s if s.starts_with("--split-by-file=") || s.starts_with("--split-by-reloc=") => {
            bail!(
                "{s} is not implemented: it splits an output section once it \
                     exceeds a size or relocation count, for targets whose relocation \
                     tables cannot address more, and none of bald's can"
            )
        }
        // --copy-dt-needed-entries asks for references to resolve
        // against libraries only named by DT_NEEDED. bald resolves
        // against the link line, so saying nothing would be a lie about
        // which symbols can be found.
        "--copy-dt-needed-entries" => warn(format_args!(
            "--copy-dt-needed-entries is not implemented: a reference must name its own library"
        )),
        s if s.starts_with("--hash-size=") => {}
        // --oformat binary writes the image instead of an ELF around it;
        // every other format name is the ELF bald already writes, and a
        // name for another target is an error rather than a surprise.
        "--oformat" => state.optimization.oformat_binary = check_oformat(next("--oformat")?)?,
        s if s.starts_with("--oformat=") => {
            state.optimization.oformat_binary = check_oformat(&s["--oformat=".len()..])?
        }
        "--print-memory-usage" => state.optimization.print_memory_usage = true,
        "-y" | "--trace-symbol" => state.diagnostics.trace_symbols.push(next(arg)?.to_string()),
        s if s.starts_with("--trace-symbol=") => state
            .diagnostics
            .trace_symbols
            .push(s["--trace-symbol=".len()..].to_string()),
        s if s.starts_with("-y") && s.len() > 2 => {
            state.diagnostics.trace_symbols.push(s[2..].to_string())
        }
        "--cref" => state.diagnostics.cref = true,
        "--emit-relocs" | "-q" => state.optimization.emit_relocs = true,
        "--check-sections" => state.optimization.check_sections = true,
        "--no-check-sections" => state.optimization.check_sections = false,
        "--gc-sections" => state.elf_layout.gc_sections = true,
        "--icf=all" => state.common.icf = IcfArg::All,
        "--icf=safe" => state.common.icf = IcfArg::Safe,
        "--icf=none" | "--no-icf" => state.common.icf = IcfArg::None,
        "--icf" => {
            let m = next(arg)?;
            state.common.icf = match m {
                "all" => IcfArg::All,
                "safe" => IcfArg::Safe,
                "none" => IcfArg::None,
                other => bail!("unknown --icf mode: {other}"),
            }
        }
        "--no-gc-sections" => state.elf_layout.gc_sections = false,
        s if s.starts_with("--build-id=") => {
            state.elf_layout.build_id = parse_build_id(&s["--build-id=".len()..])?
        }
        s if s.starts_with("-plugin-opt=") => {
            state
                .elf_link
                .plugin_opts
                .push(s["-plugin-opt=".len()..].to_string());
        }
        s if s.starts_with("--hash-style=") || s.starts_with("-hash-style=") => {
            state.elf_layout.hash_style = parse_hash_style(s.rsplit_once('=').unwrap().1)?;
        }
        s if s.starts_with("--sysroot=") => {
            state.elf_link.sysroot = Some(PathBuf::from(&s["--sysroot=".len()..]))
        }
        s if s.starts_with("-dynamic-linker=") => {}
        s if s.starts_with("-o") && s.len() > 2 => state.common.output = PathBuf::from(&s[2..]),
        s if s.starts_with("-e") && s.len() > 2 && !s.starts_with("--") => {
            state.common.entry = s[2..].to_string();
        }
        s if s.starts_with("--entry=") => state.common.entry = s["--entry=".len()..].to_string(),
        s if s.starts_with("--version-script=") => load_version_script(
            &s["--version-script=".len()..],
            &mut state.elf_dynamic.version_text,
            &mut state.common.aux_hash,
        )?,
        s if s.starts_with("--dynamic-list=") => {
            load_dynamic_list(
                &s["--dynamic-list=".len()..],
                &mut state.elf_dynamic.dynamic_list,
                &mut state.common.aux_hash,
            )?;
            state.elf_dynamic.dynamic_list_symbolic = true;
            state.elf_dynamic.dynamic_list_explicit = true;
        }
        s if s.starts_with("--export-dynamic-symbol-list=") => {
            load_dynamic_list(
                &s["--export-dynamic-symbol-list=".len()..],
                &mut state.elf_dynamic.dynamic_list,
                &mut state.common.aux_hash,
            )?;
            state.elf_dynamic.dynamic_list_explicit = true;
        }
        s if s.starts_with("--export-dynamic-symbol=") => {
            state
                .elf_dynamic
                .dynamic_list
                .get_or_insert_with(Default::default)
                .add_str(&s["--export-dynamic-symbol=".len()..]);
            state.elf_dynamic.dynamic_list_explicit = true;
        }
        s if s.starts_with("--wrap=") => state
            .elf_dynamic
            .wrap
            .push(s["--wrap=".len()..].to_string()),
        s if s.starts_with("--undefined=") => state
            .elf_dynamic
            .undefined
            .push(s["--undefined=".len()..].to_string()),
        s if s.starts_with("--require-defined=") => state
            .elf_dynamic
            .undefined
            .push(s["--require-defined=".len()..].to_string()),
        s if s.starts_with("--exclude-libs=") => {
            state.elf_dynamic.exclude_libs.extend(
                s["--exclude-libs=".len()..]
                    .split([',', ':'])
                    .map(str::to_string),
            );
        }
        s if s.starts_with("-Map=") => {
            state.common.map_file = Some(PathBuf::from(&s["-Map=".len()..]))
        }
        s if s.starts_with("-init=") => state.common.init = Some(s["-init=".len()..].to_string()),
        s if s.starts_with("-fini=") => state.elf_link.fini = Some(s["-fini=".len()..].to_string()),
        s if s.starts_with("--defsym=") => match parse_defsym(&s["--defsym=".len()..])? {
            (n, DefsymRhs::Abs(v)) => state.elf_dynamic.defsyms.push((n, v)),
            (n, DefsymRhs::Alias(a)) => state.elf_dynamic.defsym_aliases.push((n, a)),
        },
        // Linker -O level and debug-section compression don't affect output
        // correctness for bald; accept and ignore.
        s if s.len() == 3 && s.starts_with("-O") && s.as_bytes()[2].is_ascii_digit() => {}
        // --compress-debug-sections[=zlib|zstd|none|zlib-gnu]. bald
        // implements the zlib and zstd SHF_COMPRESSED formats; a bare flag
        // means zlib (GNU ld's default). The deprecated .zdebug_ zlib-gnu
        // (and anything unrecognized) falls back to no compression —
        // opt-in and correctness-preserving to leave debug sections raw.
        "--compress-debug-sections" => state.elf_layout.compress_debug = DebugCompress::Zlib,
        s if s.starts_with("--compress-debug-sections=") => {
            state.elf_layout.compress_debug = match &s["--compress-debug-sections=".len()..] {
                "zlib" => DebugCompress::Zlib,
                "zstd" => DebugCompress::Zstd,
                _ => DebugCompress::None,
            };
        }
        s if s.starts_with("--sort-section") => {}
        s if s.starts_with("-rpath=") => state.common.rpath.push(s["-rpath=".len()..].to_string()),
        s if s.starts_with("--rpath=") => {
            state.common.rpath.push(s["--rpath=".len()..].to_string())
        }
        s if s.starts_with("-rpath-link=") || s.starts_with("--rpath-link=") => {}
        s if s.starts_with("-soname=") => {
            state.common.soname = Some(s["-soname=".len()..].to_string())
        }
        // -Ttext-segment=<addr> / -Ttext-segment <addr>: set the load
        // address of the first (text) segment for a non-PIE image.
        "-Ttext-segment" => {
            state.common.image_base = Some(
                parse_u64(next("-Ttext-segment")?)
                    .map_err(|_| anyhow::anyhow!("invalid address for -Ttext-segment"))?,
            )
        }
        s if s.starts_with("-Ttext-segment=") => {
            state.common.image_base = Some(
                parse_u64(&s["-Ttext-segment=".len()..])
                    .map_err(|_| anyhow::anyhow!("invalid address for -Ttext-segment"))?,
            )
        }
        // -T <script> / --script <script>: a linker script. Everything
        // it says that bald can honor is applied; anything it cannot is
        // an error naming the construct, never a silent partial apply.
        // -dT/--default-script differs only in precedence against the
        // built-in script, and bald has no built-in script to lose to.
        "-T" | "--script" | "-dT" | "--default-script" => {
            let path = next(arg)?;
            apply_linker_script(
                path,
                LinkerScriptState {
                    sections: &mut state.script.script_sections,
                    entry: &mut state.script.script_entry,
                    lib_dirs: &mut state.input.lib_dirs,
                    aux_hash: &mut state.common.aux_hash,
                    format: &mut state.script.script_format,
                    output: &mut state.script.output_from_script,
                    startup: &mut state.script.startup_file,
                    externs: &mut state.elf_dynamic.undefined,
                    force_common: &mut state.elf_link.force_common,
                    inhibit_common: &mut state.elf_link.inhibit_common,
                    version_text: &mut state.elf_dynamic.version_text,
                    no_cross_refs: &mut state.elf_link.no_cross_refs,
                    inputs: &mut state.input.inputs,
                },
                ScriptInputMode {
                    as_needed: state.input.as_needed,
                    whole_archive: state.input.whole_archive,
                    link_static: state.input.link_static,
                },
            )?;
        }
        s if s.starts_with("--script=")
            || s.starts_with("--default-script=")
            || (s.starts_with("-T") && s.len() > 2) =>
        {
            let path = match s.split_once('=') {
                Some((_, p)) => p,
                None => &s["-T".len()..],
            };
            apply_linker_script(
                path,
                LinkerScriptState {
                    sections: &mut state.script.script_sections,
                    entry: &mut state.script.script_entry,
                    lib_dirs: &mut state.input.lib_dirs,
                    aux_hash: &mut state.common.aux_hash,
                    format: &mut state.script.script_format,
                    output: &mut state.script.output_from_script,
                    startup: &mut state.script.startup_file,
                    externs: &mut state.elf_dynamic.undefined,
                    force_common: &mut state.elf_link.force_common,
                    inhibit_common: &mut state.elf_link.inhibit_common,
                    version_text: &mut state.elf_dynamic.version_text,
                    no_cross_refs: &mut state.elf_link.no_cross_refs,
                    inputs: &mut state.input.inputs,
                },
                ScriptInputMode {
                    as_needed: state.input.as_needed,
                    whole_archive: state.input.whole_archive,
                    link_static: state.input.link_static,
                },
            )?;
        }
        // --subsystem <name>[:major[.minor]]> selects the Windows PE
        // subsystem and can set its optional-header version in one form.
        "--subsystem" => {
            let (name, version) = parse_pe_subsystem(next("--subsystem")?)?;
            state.pe.subsystem = Some(name);
            if let Some(version) = version {
                state.pe.subsystem_version = version;
            }
        }
        s if s.starts_with("--subsystem=") => {
            let (name, version) = parse_pe_subsystem(&s["--subsystem=".len()..])?;
            state.pe.subsystem = Some(name);
            if let Some(version) = version {
                state.pe.subsystem_version = version;
            }
        }
        s if s.starts_with("--soname=") => {
            state.common.soname = Some(s["--soname=".len()..].to_string())
        }
        s if s.starts_with("-h") && s.len() > 2 => state.common.soname = Some(s[2..].to_string()),
        s if s.starts_with("-F") => state.input.framework_dirs.push(PathBuf::from(&s[2..])),
        s if s.starts_with("-L") => state.input.lib_dirs.push(PathBuf::from(&s[2..])),
        s if s.starts_with("-l") => state.input.inputs.push(Input {
            kind: InputKind::Lib(s[2..].to_string()),
            direct: false,
            as_needed: state.input.as_needed,
            weak: false,
            whole_archive: state.input.whole_archive,
            link_static: state.input.link_static,
            binary: state.input.binary_format,
            lazy: state.input.lazy_objects,
        }),
        // POSIX end of options: everything after it is a file, whatever
        // it looks like.
        "--" => {
            for rest in argv.by_ref() {
                state.input.inputs.push(Input {
                    kind: InputKind::File(rest),
                    direct: true,
                    as_needed: state.input.as_needed,
                    weak: false,
                    whole_archive: state.input.whole_archive,
                    link_static: state.input.link_static,
                    binary: state.input.binary_format,
                    lazy: state.input.lazy_objects,
                });
            }
        }
        s if s.starts_with('-') => bail!("unknown flag: {s}"),
        _ => state.input.inputs.push(Input {
            kind: InputKind::File(arg),
            direct: true,
            as_needed: state.input.as_needed,
            weak: false,
            whole_archive: state.input.whole_archive,
            link_static: state.input.link_static,
            binary: state.input.binary_format,
            lazy: state.input.lazy_objects,
        }),
    }
    Ok(true)
}
