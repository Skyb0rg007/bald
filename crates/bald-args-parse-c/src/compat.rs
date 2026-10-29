use super::{Result, bail};

pub(super) fn handle<'arg>(
    arg: &str,
    argv: &mut impl Iterator<Item = &'arg str>,
    lld: bool,
) -> Result<bool> {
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
            if !lld {
                bail!("unrecognized option: {s}");
            }
            let mode = if s == "--rsp-quoting" {
                bald_args_values::required_value(argv, s)?
            } else if let Some(mode) = s.strip_prefix("--rsp-quoting=") {
                mode
            } else {
                bail!("unrecognized option: {s}");
            };
            if !matches!(mode, "windows" | "posix") {
                bail!("invalid response-file quoting mode: {mode}");
            }
            // Expansion already used this mode; consume its parser spelling.
            Ok(true)
        }
        // Bald's existing default.
        "--no-xosegment" => Ok(true),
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
        _ => super::powerpc_option(arg),
    }
}
