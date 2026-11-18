//! GNU getopt fallback after exact and abbreviated long-option lookup.
use anyhow::{Result, bail};

pub(super) fn expand(arg: &str) -> Result<Option<Vec<&'static str>>> {
    const FLAGS: &[&str] =
        &["-d", "-E", "-g", "-i", "-M", "-n", "-N", "-q", "-r", "-s", "-S", "-t", "-v", "-V", "-x", "-X", "-(", "-)"];
    let bytes = arg.as_bytes();
    if bytes.len() <= 2
        || bytes[0] != b'-'
        || !FLAGS.iter().any(|flag| flag.as_bytes()[1] == bytes[1])
        || bald_args_spelling::known_gnu_long_option(arg)
    {
        return Ok(None);
    }
    let mut flags = Vec::with_capacity(bytes.len() - 1);
    for &byte in &bytes[1..] {
        if let Some(&flag) = FLAGS.iter().find(|flag| flag.as_bytes()[1] == byte) {
            flags.push(flag);
        } else if b"aAbcefFGhIlLmOoRTuYyz".contains(&byte) {
            // GNU 2.42 lex sup rejects valued cluster tails as ambiguous.
            bail!("unable to disambiguate: {arg} (did you mean -{arg} ?)");
        } else {
            return Ok(None);
        }
    }
    Ok(Some(flags))
}

/// A long option GNU ld reads with one dash as a short option and its joined
/// value, where ld.lld reads the long option: `-undefined-version` is
/// `-u ndefined-version`, `-export-dynamic-symbol=x` is the entry
/// `xport-dynamic-symbol=x` and `-library=b` is the library `ibrary=b`. No
/// link means these, so the GNU grammar refuses them; the result is the short
/// option's letter.
pub(super) fn misread_long_option(arg: &str) -> Option<char> {
    let rest = arg.strip_prefix('-').filter(|rest| !rest.starts_with('-'))?;
    let name = rest.split('=').next().unwrap_or(rest);
    matches!(
        name,
        "export-dynamic-symbol"
            | "export-dynamic-symbol-list"
            | "library"
            | "library-path"
            | "mri-script"
            | "undefined-version"
    )
    .then(|| name.chars().next())
    .flatten()
}
