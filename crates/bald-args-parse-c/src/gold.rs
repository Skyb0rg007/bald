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
    let mut next = |flag: &str| -> Result<&'arg str> {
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
        "--add-needed" => diagnostics.warn(format_args!(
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
        | "--no-warn-ifunc-textrel" => {}
        "--warn-ifunc-textrel" => {
            bail!("--warn-ifunc-textrel is not implemented: Bald does not perform that diagnostic")
        }
        s if s.starts_with("--warn-backrefs-exclude") => {
            bail!("{s} is not implemented: Bald does not perform --warn-backrefs diagnostics")
        }
        "--rsp-quoting=posix" => {}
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
        _ => return Ok(false),
    }
    Ok(true)
}
