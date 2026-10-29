use super::{
    CommonState, DiagnosticsState, ElfLayoutState, IcfArg, OptimizationState, PathBuf, Result,
    check_oformat, fnv1a,
};
use anyhow::Context as _;
use bald_call_graph_types::CallGraphProfileSort;
use bald_error::implementation::{io_context_message, literal, message};
pub(super) struct State<'state> {
    pub input_position: usize,
    pub common: &'state mut CommonState,
    pub diagnostics: &'state mut DiagnosticsState,
    pub elf_layout: &'state mut ElfLayoutState,
    pub optimization: &'state mut OptimizationState,
}
pub(super) fn handle<'arg, I: Iterator<Item = &'arg str>>(
    arg: &str,
    argv: &mut I,
    state: State<'_>,
) -> Result<bool> {
    let position = if state.common.lld {
        0
    } else {
        state.input_position
    };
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
            return Err(literal(
                "--bp-compression-sort-section is not implemented: bald's balanced \
                 partitioning groups sections only by --bp-compression-sort's kinds",
            ));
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
                _ => {
                    return Err(literal(
                        "--bp-compression-sort expects none, function, data, or both",
                    ));
                }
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
                _ => return Err(literal("--bp-startup-sort expects none or function")),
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
                .map_err(|error| io_context_message(error, format!("cannot read {path}")))?;
            state.common.aux_hash = state.common.aux_hash.rotate_left(5) ^ fnv1a(&bytes);
            state.optimization.balanced_order.traces = Some(
                bald_temporal_profile::read(&bytes)
                    .with_context(|| format!("{path}: invalid temporal profile"))?,
            );
        }
        // Call-graph ordering defaults on for profiled LLD inputs.
        "--call-graph-profile-sort" if !state.common.lld => {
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
                        return Err(message(format!(
                            "--call-graph-profile-sort={other}: expected none, hfsort or cdsort"
                        )));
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
        s if s.starts_with("--remap-inputs=") => bald_args_script_files::push_remap_rule(
            &mut state.optimization.remap_inputs,
            &s["--remap-inputs=".len()..],
            (position, state.common.lld),
        )?,
        "--remap-inputs" => bald_args_script_files::push_remap_rule(
            &mut state.optimization.remap_inputs,
            next(arg)?,
            (position, state.common.lld),
        )?,
        s if s.starts_with("--remap-inputs-file=") => {
            bald_args_script_files::read_positioned_remap_file(
                &mut state.common.aux_files,
                state.common.chroot.as_deref(),
                &s["--remap-inputs-file=".len()..],
                &mut state.optimization.remap_inputs,
                &mut state.common.aux_hash,
                (position, state.common.lld),
            )?
        }
        s if s.starts_with("--split-by-file=") || s.starts_with("--split-by-reloc=") => {
            return Err(message(format!(
                "{s} is not implemented: it splits an output section once it \
                     exceeds a size or relocation count, for targets whose relocation \
                     tables cannot address more, and none of bald's can"
            )));
        }
        s if s.starts_with("--hash-size=") => {
            if !state.common.lld
                && !bald_args_spelling::numbers::strtoul(&s["--hash-size=".len()..])
                    .0
                    .is_some_and(|n| n != 0)
            {
                return Err(literal("--hash-size needs a numeric argument"));
            }
        }
        "--oformat" => {
            let name = next("--oformat")?;
            state.optimization.oformat = check_oformat(if state.common.lld && name == "elf" {
                "default"
            } else {
                name
            })?;
            if state.common.lld
                && state
                    .optimization
                    .oformat
                    .is_some_and(|format| format != bald_args_elf_formats::RawFormat::Binary)
            {
                return Err(message(format!("unknown output format: {name}")));
            }
            state.optimization.oformat_explicit = true;
            state.common.information.output_format = Some(name.to_string());
        }
        s if s.starts_with("--oformat=") => {
            let name = &s["--oformat=".len()..];
            state.optimization.oformat = check_oformat(if state.common.lld && name == "elf" {
                "default"
            } else {
                name
            })?;
            if state.common.lld
                && state
                    .optimization
                    .oformat
                    .is_some_and(|format| format != bald_args_elf_formats::RawFormat::Binary)
            {
                return Err(message(format!("unknown output format: {name}")));
            }
            state.optimization.oformat_explicit = true;
            state.common.information.output_format = Some(name.to_string());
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
                other => return Err(message(format!("unknown --icf mode: {other}"))),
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
    let text = std::fs::read(bald_chroot::resolve(
        common.chroot.as_deref(),
        path.as_ref(),
    ))
    .map_err(|error| io_context_message(error, format!("cannot read {path}")))?;
    common.aux_hash = common.aux_hash.rotate_left(5) ^ fnv1a(&text);
    for (n, line) in text.split(|&byte| byte == b'\n').enumerate() {
        let space = |b: &u8| b.is_ascii_whitespace() || *b == 0x0b;
        let start = line.iter().position(|b| !space(b)).unwrap_or(line.len());
        let line = &line[start..];
        let end = line.iter().rposition(|b| !space(b)).map_or(0, |i| i + 1);
        let line = &line[..end];
        if line.is_empty() || line.starts_with(b"#") {
            continue;
        }
        let mut parts = line.split(|&byte| byte == b' ');
        match (parts.next(), parts.next(), parts.next(), parts.next()) {
            (Some(from), Some(to), Some(count), None) if !from.is_empty() && !to.is_empty() => {
                let weight = profile_count(count).ok_or_else(|| {
                    message(format!(
                        "{path}:{}: bad count {:?}",
                        n + 1,
                        String::from_utf8_lossy(count)
                    ))
                })?;
                optimization
                    .call_graph_order
                    .push(bald_call_graph_types::NamedCallGraphEdge::new(
                        from.to_vec(),
                        to.to_vec(),
                        weight,
                    ));
            }
            _ => {
                return Err(message(format!(
                    "{path}:{}: expected `<caller> <callee> <count>`",
                    n + 1
                )));
            }
        }
    }
    Ok(())
}

// LLVM StringRef::getAsInteger(0): radix prefixes, unsigned digits and checked overflow.
fn profile_count(mut bytes: &[u8]) -> Option<u64> {
    let radix = if let Some(rest) = bytes
        .strip_prefix(b"0x")
        .or_else(|| bytes.strip_prefix(b"0X"))
    {
        bytes = rest;
        16
    } else if let Some(rest) = bytes
        .strip_prefix(b"0b")
        .or_else(|| bytes.strip_prefix(b"0B"))
    {
        bytes = rest;
        2
    } else if let Some(rest) = bytes.strip_prefix(b"0o") {
        bytes = rest;
        8
    } else if bytes.starts_with(b"0") {
        8
    } else {
        10
    };
    if bytes.is_empty() {
        return None;
    }
    bytes.iter().try_fold(0u64, |value, &byte| {
        let digit = match byte {
            b'0'..=b'9' => u64::from(byte - b'0'),
            b'a'..=b'f' => u64::from(byte - b'a' + 10),
            b'A'..=b'F' => u64::from(byte - b'A' + 10),
            _ => return None,
        };
        (digit < radix).then_some(())?;
        value.checked_mul(radix)?.checked_add(digit)
    })
}
