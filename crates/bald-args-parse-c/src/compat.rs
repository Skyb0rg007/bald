use super::{Result, bail};

pub(super) fn handle(arg: &str) -> Result<bool> {
    match arg {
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
        s if s.starts_with("--bp-compression-sort")
            || s.starts_with("--bp-startup-sort")
            || s.starts_with("--irpgo-profile") =>
        {
            bail!(
                "{s} is not implemented: compression-oriented section ordering changes input-section layout"
            )
        }
        "--branch-to-branch" | "--no-branch-to-branch" => bail!(
            "{arg} is not implemented: branch-to-branch optimization rewrites executable sections"
        ),
        "--debug-names" => {
            bail!("--debug-names is not implemented: bald does not synthesize .debug_names")
        }
        // These spell Bald's existing defaults.
        "--no-debug-names" | "--no-xosegment" => Ok(true),
        s if s.starts_with("--randomize-section-padding") => {
            bail!("{s} is not implemented: randomized section padding changes input-section layout")
        }
        "--verbose-bp-section-orderer" => bail!(
            "--verbose-bp-section-orderer is not implemented: bald does not run LLD's balanced-partitioning section orderer"
        ),
        "--xosegment" => {
            bail!("--xosegment is not implemented: execute-only segment layout is not implemented")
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
        _ => Ok(false),
    }
}
