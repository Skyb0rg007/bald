use super::{
    CommonState, DiagnosticsState, ElfLayoutState, IcfArg, OptimizationState, PathBuf, Result,
    bail, check_oformat, fnv1a, parse_remap_rule, read_remap_file,
};
use anyhow::Context as _;
use bald_call_graph_types::CallGraphProfileSort;

pub(super) struct State<'state> {
    pub common: &'state mut CommonState,
    pub diagnostics: &'state mut DiagnosticsState,
    pub elf_layout: &'state mut ElfLayoutState,
    pub optimization: &'state mut OptimizationState,
}

pub(super) fn handle<'arg, I: Iterator<Item = &'arg str>>(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    arg: &str,
    argv: &mut I,
    state: State<'_>,
) -> Result<bool> {
    let mut next = |flag: &str| bald_args_values::required_value(argv, flag);
    match arg {
        "--optimize-bb-jumps" => state.optimization.optimize_bb_jumps = true,
        "--no-optimize-bb-jumps" => state.optimization.optimize_bb_jumps = false,
        "--branch-to-branch" => state.optimization.branch_to_branch = Some(true),
        "--no-branch-to-branch" => state.optimization.branch_to_branch = Some(false),
        "--bp-compression-sort-startup-functions" => {
            state.optimization.balanced_order.startup_compression = true
        }
        "--no-bp-compression-sort-startup-functions" => {
            state.optimization.balanced_order.startup_compression = false
        }
        "--verbose-bp-section-orderer" => state.optimization.balanced_order.verbose = true,
        s if s == "--bp-compression-sort-section"
            || s.starts_with("--bp-compression-sort-section=") =>
        {
            bail!(
                "--bp-compression-sort-section is not implemented: bald's balanced \
                 partitioning groups sections only by --bp-compression-sort's kinds"
            )
        }
        s if s == "--bp-compression-sort" || s.starts_with("--bp-compression-sort=") => {
            use bald_balanced_order_types::Compression;
            let value = match s.split_once('=') {
                Some((_, value)) => value,
                None => next(arg)?,
            };
            state.optimization.balanced_order.compression = match value {
                "none" => Compression::None,
                "function" => Compression::Function,
                "data" => Compression::Data,
                "both" => Compression::Both,
                _ => bail!("--bp-compression-sort expects none, function, data, or both"),
            };
        }
        s if s == "--bp-startup-sort" || s.starts_with("--bp-startup-sort=") => {
            let value = match s.split_once('=') {
                Some((_, value)) => value,
                None => next(arg)?,
            };
            state.optimization.balanced_order.startup = match value {
                "none" => false,
                "function" => true,
                _ => bail!("--bp-startup-sort expects none or function"),
            };
        }
        s if s == "--irpgo-profile" || s.starts_with("--irpgo-profile=") => {
            let path = match s.split_once('=') {
                Some((_, value)) => value,
                None => next(arg)?,
            };
            state.common.aux_files.push(path.into());
            let root = state.common.chroot.as_deref();
            let bytes = std::fs::read(bald_chroot::resolve(root, path.as_ref()))
                .with_context(|| format!("cannot read {path}"))?;
            state.common.aux_hash = state.common.aux_hash.rotate_left(5) ^ fnv1a(&bytes);
            state.optimization.balanced_order.traces = Some(
                bald_temporal_profile::read(&bytes)
                    .with_context(|| format!("{path}: invalid temporal profile"))?,
            );
        }
        // Call-graph ordering: hot callers and callees onto the same
        // pages. lld's default is on, and a link whose objects carry no
        // profile never notices.
        "--call-graph-profile-sort" => {
            state.optimization.call_graph_profile_sort = CallGraphProfileSort::Hfsort
        }
        "--no-call-graph-profile-sort" => {
            state.optimization.call_graph_profile_sort = CallGraphProfileSort::None
        }
        s if s.starts_with("--call-graph-profile-sort=") => {
            // lld's algorithms: C^3, which it calls `hfsort`, and
            // Cache-Directed Sort.
            state.optimization.call_graph_profile_sort =
                match &s["--call-graph-profile-sort=".len()..] {
                    "none" => CallGraphProfileSort::None,
                    "hfsort" | "c3" => CallGraphProfileSort::Hfsort,
                    "cdsort" => CallGraphProfileSort::Cdsort,
                    other => {
                        bail!("--call-graph-profile-sort={other}: expected none, hfsort or cdsort")
                    }
                }
        }
        s if s.starts_with("--call-graph-ordering-file=") || s == "--call-graph-ordering-file" => {
            let path = match s.strip_prefix("--call-graph-ordering-file=") {
                Some(p) => p,
                None => next(arg)?,
            };
            call_graph_file(path, state.common, state.optimization)?;
        }
        "--print-symbol-order" => {
            state.diagnostics.print_symbol_order = Some(PathBuf::from(next(arg)?))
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
            &mut state.common.aux_files,
            state.common.chroot.as_deref(),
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
        "--copy-dt-needed-entries" => diagnostics.warn(format_args!(
            "--copy-dt-needed-entries is not implemented: a reference must name its own library"
        )),
        // A hash-table sizing hint only; it cannot change the linked image.
        s if s.starts_with("--hash-size=") => {}
        // A raw format writes the image instead of an ELF around it; every
        // other format name is the ELF bald already writes, and a name for
        // another target is an error rather than a surprise.
        "--oformat" => state.optimization.oformat = check_oformat(next("--oformat")?)?,
        s if s.starts_with("--oformat=") => {
            state.optimization.oformat = check_oformat(&s["--oformat=".len()..])?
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
            state.common.icf = match next(arg)? {
                "all" => IcfArg::All,
                "safe" => IcfArg::Safe,
                "none" => IcfArg::None,
                other => bail!("unknown --icf mode: {other}"),
            }
        }
        "--no-gc-sections" => state.elf_layout.gc_sections = false,
        _ => return Ok(false),
    }
    Ok(true)
}

pub fn call_graph_file(
    path: &str,
    common: &mut CommonState,
    optimization: &mut OptimizationState,
) -> Result<()> {
    common.aux_files.push(path.into());
    let text = std::fs::read_to_string(bald_chroot::resolve(
        common.chroot.as_deref(),
        path.as_ref(),
    ))
    .with_context(|| format!("cannot read {path}"))?;
    common.aux_hash = common.aux_hash.rotate_left(5) ^ fnv1a(text.as_bytes());
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        match (parts.next(), parts.next(), parts.next()) {
            (Some(from), Some(to), Some(count)) => {
                let weight = count
                    .parse::<u64>()
                    .map_err(|e| anyhow::anyhow!("{path}:{}: bad count {count:?}: {e}", n + 1))?;
                optimization
                    .call_graph_order
                    .push(bald_call_graph_types::NamedCallGraphEdge::new(
                        from.to_string(),
                        to.to_string(),
                        weight,
                    ));
            }
            _ => bail!("{path}:{}: expected `<caller> <callee> <count>`", n + 1),
        }
    }
    Ok(())
}
