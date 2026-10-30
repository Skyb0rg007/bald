use super::{CommonState, ElfLayoutState, ElfLinkState, Result, bail, parse_u64};

pub(super) struct State<'state> {
    pub common: &'state mut CommonState,
    pub elf_layout: &'state mut ElfLayoutState,
    pub elf_link: &'state mut ElfLinkState,
}

pub(super) fn handle<'arg, I: Iterator<Item = &'arg str>>(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    arg: &str,
    argv: &mut I,
    state: State<'_>,
) -> Result<bool> {
    let mut next = |flag: &str| bald_args_values::required_value(argv, flag);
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
            state.elf_link.spare_dynamic_tags = bald_args_spelling::numbers::strtoul(next(arg)?)
                .0
                .unwrap_or(0);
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
        | "--no-warn-drop-version"
        | "--warn-drop-version"
        | "--no-enum-size-warning"
        | "--no-wchar-size-warning"
        | "-p"
        | "--no-pipeline-knowledge"
        | "--ctors-in-init-array" => {}
        // gold's debug-output selection, and the compiler driver's linker
        // choice: each takes a value, which is not an input file.
        "--debug" | "-fuse-ld" => {
            next(arg)?;
        }
        s if s.starts_with("--debug=") || s.starts_with("-fuse-ld=") => {}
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
        // Only the DWARF sections gdb 7.4 read (gold's list): the rest of a
        // `.debug_*` family is dropped as --strip-debug drops it all.
        "--strip-debug-gdb" => state.common.strip_debug_gdb = true,
        // gold: a reference nothing defines becomes a weak one.
        "--weak-unresolved-symbols" => state.elf_link.z.flags.symbols.weak_unresolved = true,
        "--strip-debug-non-line" => {
            bail!("{arg} is not implemented: it rewrites .debug_info down to the line tables")
        }
        // 32-bit PowerPC: bald's PLT is the secure one, in executable
        // `.plt` stubs and a data `.got.plt` the loader rebases, as mold's.
        "--secure-plt" => {}
        "--bss-plt" => bail!(
            "--bss-plt is not implemented: bald writes only the secure PLT, whose \
                 `.plt` holds no code the loader patches"
        ),

        // ---- options that describe what bald already does
        //
        // `--fortran-common`: an archive member defining a common symbol
        // is extracted to upgrade it, GNU ld's rule; lld's default is not to.
        "--fortran-common" => state.elf_link.fortran_common = Some(true),
        "--no-fortran-common" => state.elf_link.fortran_common = Some(false),
        // `--ignore-function-address-equality`: permission for an
        // optimization bald does not perform.
        // `--mmap-output-file`: bald always writes through a mapping.
        // `--no-fat-lto-objects` (lld's default): a fat object links from
        // its machine code, ignoring its `.llvm.lto` bitcode.
        // `--no-mmap-output-file`: gold's way of writing the same bytes.
        "--ignore-function-address-equality" => {
            state.elf_layout.ignore_function_address_equality = true
        }
        "--mmap-output-file" | "--no-mmap-output-file" | "--no-warn-ifunc-textrel" => {}
        // lld 18 and 23 accept it and warn of nothing: the glibc 2.28
        // warning it once enabled is gone.
        "--warn-ifunc-textrel" => {}
        "--warn-backrefs" | "--no-warn-backrefs" => {
            diagnostics.set_warn_backrefs(arg == "--warn-backrefs");
        }
        "--warn-backrefs-exclude" => diagnostics.exclude_backrefs(next(arg)?),
        s if s.starts_with("--warn-backrefs-exclude=") => {
            diagnostics.exclude_backrefs(&s["--warn-backrefs-exclude=".len()..]);
        }
        "--rsp-quoting" => {
            if !state.common.lld && !state.common.cross_driver_options {
                bail!("unrecognized option '{arg}'");
            }
            let mode = next(arg)?;
            if !matches!(mode, "posix" | "windows") {
                bail!("invalid response-file quoting: {mode}");
            }
        }
        s if s.starts_with("--rsp-quoting=") => {
            if !state.common.lld && !state.common.cross_driver_options {
                bail!("unrecognized option '{arg}'");
            }
            if !matches!(s.split_once('=').unwrap().1, "posix" | "windows") {
                bail!("invalid response-file quoting: {arg}");
            }
        }
        // ---- refused by name, with the reason
        "--fat-lto-objects" | "--no-fat-lto-objects" => {
            state.elf_link.fat_lto_objects = arg == "--fat-lto-objects";
        }
        _ => return Ok(false),
    }
    Ok(true)
}
