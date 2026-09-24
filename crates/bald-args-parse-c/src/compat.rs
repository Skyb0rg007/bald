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
        "--debug-names" => {
            bail!("--debug-names is not implemented: bald does not synthesize .debug_names")
        }
        // These spell Bald's existing defaults.
        "--no-debug-names" | "--no-xosegment" => Ok(true),
        s if s.starts_with("--randomize-section-padding") => {
            bail!("{s} is not implemented: randomized section padding changes input-section layout")
        }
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
        // 32-bit ARM. These spell what bald's ARM target already does:
        // R_ARM_TARGET1 is an absolute word, TARGET2 a GOT-relative one (the
        // Linux EABI's choices), thunks are position-independent, and each
        // unwind-index entry is kept as its input wrote it.
        "--target1-abs" | "--target2=got-rel" | "--pic-veneer" | "--no-merge-exidx-entries" => {
            Ok(true)
        }
        "--be8" => bail!("--be8 is not implemented: bald's ARM target is little-endian only"),
        "--target1-rel" => bail!(
            "--target1-rel is not implemented: bald reads R_ARM_TARGET1 as the \
                 absolute R_ARM_ABS32, as Linux does"
        ),
        s if s.starts_with("--target2") => bail!(
            "{s} is not implemented: bald reads R_ARM_TARGET2 as R_ARM_GOT_PREL, as \
                 Linux does"
        ),
        "--merge-exidx-entries" => bail!(
            "--merge-exidx-entries is not implemented: bald keeps every .ARM.exidx \
                 entry its inputs wrote (--no-merge-exidx-entries)"
        ),
        "--fix-cortex-a8" => bail!(
            "--fix-cortex-a8 is not implemented: bald does not rewrite Thumb-2 \
                 branches for the Cortex-A8 erratum"
        ),
        "--cmse-implib" | "--in-implib" => bail!(
            "{arg} is not implemented: bald does not build ARMv8-M security \
                 extension import libraries"
        ),
        "--fix-cortex-a53-835769" => bail!(
            "{arg} is not implemented: it is an ARM 32-bit option, and bald \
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
