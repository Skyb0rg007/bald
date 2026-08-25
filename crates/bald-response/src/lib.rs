//! Process argument loading and GNU response-file expansion.

/// The program arguments, borrowed for the life of the process. Reads
/// /proc/self/cmdline once into leaked memory and splits it, so a
/// 2000-object command line costs one allocation instead of an OsString per
/// argument plus per-argument UTF-8 validation (std::env::args) — which
/// showed up as several percent of a large link's instructions. Falls back
/// to std::env::args (leaked for 'static) if /proc is unavailable.
pub fn cmdline_args() -> impl Iterator<Item = &'static str> {
    let raw: Option<&'static [u8]> = std::fs::read("/proc/self/cmdline")
        .ok()
        .filter(|d| !d.is_empty())
        .map(|d| &*Vec::leak(d));
    let iter: Box<dyn Iterator<Item = &'static str>> = match raw {
        Some(data) => {
            // Validate the whole buffer once (one SIMD-friendly pass) rather
            // than once per argument — with thousands of object paths the
            // per-call validation overhead was ~2% of the link.
            let text = std::str::from_utf8(data).unwrap_or_else(|_| {
                eprintln!("bald: non-UTF-8 argument");
                std::process::exit(1);
            });
            // argv entries are NUL-terminated; a trailing empty piece after
            // the final NUL is not an argument. Split as bytes and convert
            // each piece unchecked: the whole buffer was just validated, and
            // splitting valid UTF-8 at ASCII NULs yields valid UTF-8.
            let mut parts = text.as_bytes().split(|&b| b == 0);
            let _argv0 = parts.next();
            Box::new(parts.filter(|s| !s.is_empty()).map(|s| {
                // SAFETY: subslice of validated UTF-8, cut at ASCII bytes.
                unsafe { std::str::from_utf8_unchecked(s) }
            }))
        }
        None => Box::new(std::env::args().skip(1).map(|s| &*String::leak(s))),
    };
    expand_all(iter, 0)
}

/// Options whose VALUE may legitimately begin with `@`, and which therefore
/// must never have that value treated as a response file.
///
/// Mach-O install names and runpaths use the `@rpath` / `@loader_path` /
/// `@executable_path` prefixes as a matter of course — `-install_name
/// @rpath/libfoo.dylib` is how essentially every shipped dylib is built.
/// Blind `@file` expansion ate the value and failed the link outright with
/// "cannot open @rpath/libfoo.dylib", so bald could not produce a normally
/// packaged dylib at all. ld64 accepts it; so do we now.
///
/// A GNU response file is only ever a STANDALONE argument, never the value of
/// a preceding option, so skipping expansion here cannot lose a real one.
const LITERAL_VALUE_OPTS: &[&str] = &[
    "-install_name",
    "--install_name",
    "-dylib_install_name",
    "-rpath",
    "--rpath",
    "-R",
];

/// Response-file expansion with one token of lookbehind, so the value of an
/// option in `LITERAL_VALUE_OPTS` is passed through untouched.
fn expand_all(
    iter: impl Iterator<Item = &'static str>,
    response_depth: usize,
) -> impl Iterator<Item = &'static str> {
    let mut prev: Option<&'static str> = None;
    iter.flat_map(move |a| {
        let literal = prev.is_some_and(|p| LITERAL_VALUE_OPTS.contains(&p));
        prev = Some(a);
        if literal {
            Box::new(std::iter::once(a)) as Box<dyn Iterator<Item = &'static str>>
        } else {
            expand_response(a, response_depth)
        }
    })
}

/// Enough nesting for generated build-system response trees while keeping a
/// self-reference or mutual cycle far from exhausting the process stack.
const MAX_RESPONSE_DEPTH: usize = 64;

#[inline]
fn response_whitespace(byte: u8) -> bool {
    // GNU/libiberty uses C `isspace`: horizontal/vertical tab, LF, FF, CR and
    // space. Rust's `is_ascii_whitespace` deliberately omits vertical tab.
    byte == b' ' || byte.wrapping_sub(b'\t') <= b'\r' - b'\t'
}

/// GNU @file response-file expansion: an argument `@path` is replaced by the
/// whitespace-separated (with '"'/'\'' quoting) arguments read from `path`,
/// recursively. Build systems (CMake/ninja above all) routinely pass linker
/// command lines this way once they outgrow ARG_MAX. Contents are leaked
/// like every other argument. A missing file is a fatal error, matching GNU
/// ld — except a bare "@" or unreadable path that some builds pass through
/// literally is kept as a normal argument would be reported by parse.
fn expand_response(
    arg: &'static str,
    response_depth: usize,
) -> Box<dyn Iterator<Item = &'static str>> {
    let Some(path) = arg.strip_prefix('@') else {
        return Box::new(std::iter::once(arg));
    };
    if response_depth >= MAX_RESPONSE_DEPTH {
        eprintln!("bald: response-file nesting exceeds {MAX_RESPONSE_DEPTH} levels at {arg}");
        std::process::exit(1);
    }
    let (data, data_len) = match std::fs::read_to_string(path) {
        Ok(mut d) => {
            let data_len = d.len();
            // `strcspn` gives the common no-syntax path one optimized search
            // for the special bytes. Keep its required terminator out of the
            // response contents seen by the Rust parser.
            d.push('\0');
            (&*String::leak(d), data_len)
        }
        Err(e) => {
            eprintln!("bald: cannot open {arg}: {e}");
            std::process::exit(1);
        }
    };
    let mut out: Vec<&'static str> = Vec::new();
    let bytes = &data.as_bytes()[..data_len];
    // Vertical tab selects the general path too: GNU treats it as whitespace,
    // whereas Rust's ordinary ASCII predicate intentionally does not.
    const RESPONSE_SYNTAX: &[u8] = b"\"'\\\x0b\0";
    let needs_general =
        unsafe { libc::strcspn(data.as_ptr().cast(), RESPONSE_SYNTAX.as_ptr().cast()) < data_len };
    let mut i = 0;
    if !needs_general {
        // Generated response files overwhelmingly contain only bare paths.
        // Keep their established allocation-free tokenizer in its own loop so
        // the richer grammar adds no per-token branch or whitespace work.
        while i < bytes.len() {
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= bytes.len() {
                break;
            }
            let start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            out.push(&data[start..i]);
        }
    } else {
        while i < bytes.len() {
            while i < bytes.len() && response_whitespace(bytes[i]) {
                i += 1;
            }
            if i >= bytes.len() {
                break;
            }
            let start = i;
            // A token without syntax can still borrow the leaked buffer. A
            // quote or escape rewinds only that token into the state machine.
            while i < bytes.len() && !response_whitespace(bytes[i]) {
                if matches!(bytes[i], b'"' | b'\'' | b'\\') {
                    break;
                }
                i += 1;
            }
            if i < bytes.len() && matches!(bytes[i], b'"' | b'\'' | b'\\') {
                i = start;
                let mut tok: Vec<u8> = Vec::new();
                let mut quote: Option<u8> = None;
                while i < bytes.len() {
                    let byte = bytes[i];
                    if quote.is_none() && response_whitespace(byte) {
                        break;
                    }
                    if byte == b'\\' {
                        i += 1;
                        if i < bytes.len() {
                            tok.push(bytes[i]);
                            i += 1;
                        }
                    } else if quote == Some(byte) {
                        quote = None;
                        i += 1;
                    } else if quote.is_none() && matches!(byte, b'"' | b'\'') {
                        quote = Some(byte);
                        i += 1;
                    } else {
                        tok.push(byte);
                        i += 1;
                    }
                }
                match String::from_utf8(tok) {
                    Ok(t) => out.push(&*String::leak(t)),
                    Err(_) => {
                        eprintln!("bald: non-UTF-8 argument in {arg}");
                        std::process::exit(1);
                    }
                }
            } else {
                out.push(&data[start..i]);
            }
        }
    }
    // Recurse with the same lookbehind: a response file may itself contain
    // `-install_name @rpath/…`.
    Box::new(expand_all(out.into_iter(), response_depth + 1))
}
