//! Tokenizing a COFF `.drectve` section into its linker options.

use std::borrow::Cow;

/// An option's name and its `:`-separated value, if any. Both borrow the
/// section unless quoting had to be undone.
pub type Directive<'a> = (Cow<'a, [u8]>, Option<Cow<'a, [u8]>>);

/// Append the options `data` holds, in order.
pub fn append<'a>(data: &'a [u8], directives: &mut Vec<Directive<'a>>) {
    // `.drectve` is a command-line fragment, split as lld-link's
    // TokenizeWindowsCommandLine splits one: whitespace separates options
    // only outside quotes, and the quotes themselves are dropped wherever
    // they sit. clang emits `/FAILIFMISMATCH:"name=a value with spaces"`,
    // GCC `-export:"dval",data`.
    let mut at = 0;
    while at < data.len() {
        while at < data.len() && separator(data[at]) {
            at += 1;
        }
        let (end, token) = token(data, at);
        at = end;
        if !token.is_empty() && split(&token).is_none() {
            // A bare token (an input, or an option behind a byte-order
            // mark), which lld-link refuses: an empty name with the token
            // as its value.
            directives.push((Cow::Borrowed(b""), Some(token)));
            continue;
        }
        directives.extend(match token {
            Cow::Borrowed(token) => {
                split(token).map(|(name, value)| (Cow::Borrowed(name), value.map(Cow::Borrowed)))
            }
            Cow::Owned(token) => split(&token).map(|(name, value)| {
                (
                    Cow::Owned(name.to_vec()),
                    value.map(|value| Cow::Owned(value.to_vec())),
                )
            }),
        });
    }
}

/// An option token's name and value, or None for a bare token.
fn split(token: &[u8]) -> Option<(&[u8], Option<&[u8]>)> {
    let rest = token
        .strip_prefix(b"/")
        .or_else(|| token.strip_prefix(b"-"))?;
    Some(match rest.iter().position(|&byte| byte == b':') {
        Some(colon) => (&rest[..colon], Some(&rest[colon + 1..])),
        None => (rest, None),
    })
}

/// lld's (LLVM's TokenizeWindowsCommandLine) separators.
fn separator(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n' | 0)
}

/// The token starting at `start` and where it ends, Windows command-line
/// quoting undone as LLVM's TokenizeWindowsCommandLine undoes it: quotes
/// toggle and vanish, `""` inside quotes is one literal quote, an odd run of
/// backslashes before a quote makes it literal, and backslashes before a
/// quote halve. Most tokens hold no quote and borrow; the rest are copied.
fn token(data: &[u8], start: usize) -> (usize, Cow<'_, [u8]>) {
    let mut out: Option<Vec<u8>> = None;
    let mut quoted = false;
    let mut at = start;
    while at < data.len() {
        let byte = data[at];
        if !quoted && separator(byte) {
            break;
        }
        if byte == b'\\' {
            let run = data[at..].iter().take_while(|&&b| b == b'\\').count();
            if data.get(at + run) == Some(&b'"') {
                let out = out.get_or_insert_with(|| data[start..at].to_vec());
                out.resize(out.len() + run / 2, b'\\');
                at += run;
                if run % 2 == 1 {
                    out.push(b'"');
                    at += 1;
                }
                continue;
            }
            if let Some(out) = &mut out {
                out.extend_from_slice(&data[at..at + run]);
            }
            at += run;
            continue;
        }
        if byte == b'"' {
            let out = out.get_or_insert_with(|| data[start..at].to_vec());
            if quoted && data.get(at + 1) == Some(&b'"') {
                out.push(b'"');
                at += 1;
            } else {
                quoted = !quoted;
            }
        } else if let Some(out) = &mut out {
            out.push(byte);
        }
        at += 1;
    }
    match out {
        Some(out) => (at, Cow::Owned(out)),
        None => (at, Cow::Borrowed(&data[start..at])),
    }
}
