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
        // Bald's existing default.
        "--no-xosegment" | "--s390-pgste" => Ok(true),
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
        // 32-bit ARM: bald's thunks are position-independent already.
        "--pic-veneer" => Ok(true),
        _ => powerpc_option(arg),
    }
}
/// GNU PowerPC tuning options; unsupported stub contracts are refused.
pub(super) fn powerpc_option(arg: &str) -> Result<bool> {
    match arg {
        "--dotsyms"
        | "--no-dotsyms"
        | "--no-opd-optimize"
        | "--non-overlapping-opd"
        | "--sdata-got"
        | "--no-ppc476-workaround"
        | "--vle-reloc-fixup"
        | "--plt-align"
        | "--no-plt-align"
        | "--plt-localentry"
        | "--no-plt-localentry"
        | "--no-plt-static-chain"
        | "--no-plt-thread-safe"
        | "--stub-group-multi"
        | "--no-stub-group-multi"
        | "--toc-sort"
        | "--no-toc-sort"
        | "--no-multi-toc"
        | "--tls-optimize"
        | "--no-tls-optimize"
        | "--tls-get-addr-optimize"
        | "--no-tls-get-addr-optimize"
        | "--no-tls-get-addr-regsave"
        | "--toc-optimize"
        | "--no-toc-optimize"
        | "--pcrel-optimize"
        | "--no-pcrel-optimize"
        | "--inline-optimize"
        | "--no-inline-optimize"
        | "--text-reorder"
        | "--no-text-reorder"
        | "--save-restore-funcs"
        | "--emit-stub-syms"
        | "--no-emit-stub-syms" => Ok(true),
        s if s.starts_with("--plt-align=") => Ok(true),
        "--ppc476-workaround" => bail!(
            "--ppc476-workaround is not implemented: bald does not implement the PowerPC 476 code layout workaround"
        ),
        "--plt-static-chain" => bail!(
            "--plt-static-chain is not implemented: bald's PowerPC PLT stubs do not \
             load r11, the static chain"
        ),
        "--plt-thread-safe" => bail!(
            "--plt-thread-safe is not implemented: bald's PowerPC PLT stubs are the \
             plain form; link with -z now for calls that are safe to bind concurrently"
        ),
        "--tls-get-addr-regsave" => bail!(
            "--tls-get-addr-regsave is not implemented: bald's __tls_get_addr calls \
             go through the ordinary PLT stub"
        ),
        "--no-save-restore-funcs" => bail!(
            "--no-save-restore-funcs is not implemented: bald provides the PowerPC \
             register save and restore routines a link needs"
        ),
        _ => Ok(false),
    }
}
