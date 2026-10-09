//! Tokenizing a COFF `.drectve` section into its linker options.

/// An option's name and its `:`-separated value, if any.
pub type Directive<'a> = (&'a [u8], Option<&'a [u8]>);

/// Append the options `data` holds, in order.
pub fn append<'a>(data: &'a [u8], directives: &mut Vec<Directive<'a>>) {
    // `.drectve` is a command-line fragment, split as lld-link's
    // TokenizeWindowsCommandLine splits one: whitespace separates options
    // only outside quotes, and the quotes themselves are dropped wherever
    // they sit. clang emits `/FAILIFMISMATCH:"name=a value with spaces"`,
    // GCC `-export:"dval",data`.
    let mut at = 0;
    while at < data.len() {
        while at < data.len() && (data[at].is_ascii_whitespace() || data[at] == 0) {
            at += 1;
        }
        let (end, token) = token(data, at);
        at = end;
        if token.is_empty() {
            continue;
        }
        let Some(rest) = token
            .strip_prefix(b"/")
            .or_else(|| token.strip_prefix(b"-"))
        else {
            continue;
        };
        directives.push(match rest.iter().position(|&byte| byte == b':') {
            Some(colon) => (&rest[..colon], Some(&rest[colon + 1..])),
            None => (rest, None),
        });
    }
}

/// The token starting at `start` and where it ends, Windows command-line
/// quoting undone: quotes toggle and vanish, an odd run of backslashes
/// before a quote makes it literal, and backslashes before a quote halve.
/// Most tokens hold no quote and borrow; the rest are kept for the link's
/// lifetime, as the object's own bytes are.
fn token(data: &[u8], start: usize) -> (usize, &[u8]) {
    let mut out: Option<Vec<u8>> = None;
    let mut quoted = false;
    let mut at = start;
    while at < data.len() {
        let byte = data[at];
        if !quoted && (byte == 0 || byte.is_ascii_whitespace()) {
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
            quoted = !quoted;
            out.get_or_insert_with(|| data[start..at].to_vec());
        } else if let Some(out) = &mut out {
            out.push(byte);
        }
        at += 1;
    }
    match out {
        Some(out) => (at, Box::leak(out.into_boxed_slice())),
        None => (at, &data[start..at]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(data: &[u8]) -> Vec<Directive<'_>> {
        let mut out = Vec::new();
        append(data, &mut out);
        out
    }

    #[test]
    fn quotes_vanish_wherever_they_sit() {
        assert_eq!(
            parse(b" -export:\"dval\",data /FAILIFMISMATCH:\"k=a b\"\0/include:x"),
            [
                (b"export".as_slice(), Some(b"dval,data".as_slice())),
                (b"FAILIFMISMATCH", Some(b"k=a b")),
                (b"include", Some(b"x")),
            ]
        );
        assert_eq!(
            parse(b"\"/export:a b\" /x:\\\"q\\\\\"r\" -y"),
            [
                (b"export".as_slice(), Some(b"a b".as_slice())),
                (b"x", Some(b"\"q\\r")),
                (b"y", None),
            ]
        );
    }
}
