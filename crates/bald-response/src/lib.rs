//! Process argument loading and GNU response-file expansion.

use anyhow::{Context, Result, bail};
use bald_error::{ErrorKind, ResultExt as _};
#[cfg(test)]
use bald_response_bytes::decode as decode_response;

/// Enough nesting for generated build-system response trees while keeping a
/// self-reference or mutual cycle far from exhausting the process stack.
const MAX_RESPONSE_DEPTH: usize = 64;

/// Options whose values commonly contain a literal `@` path. Expansion still
/// tries readable response files before leaving an unreadable spelling alone.
#[cfg(test)]
const LITERAL_VALUE_OPTS: &[&str] = &[
    "-install_name",
    "--install_name",
    "-dylib_install_name",
    "-rpath",
    "--rpath",
    "-R",
    "-rpath-link",
    "--rpath-link",
    "-dylib_file",
    "-object_path_lto",
    "-add_ast_path",
];

#[derive(Clone, Copy)]
enum Source {
    Buffer(usize),
    Decoded,
}

#[derive(Clone, Copy)]
struct Span {
    source: Source,
    start: usize,
    end: usize,
}

impl Span {
    fn buffer(buffer: usize, start: usize, end: usize) -> Self {
        Self {
            source: Source::Buffer(buffer),
            start,
            end,
        }
    }

    fn decoded(start: usize, end: usize) -> Self {
        Self {
            source: Source::Decoded,
            start,
            end,
        }
    }
}

enum Program {
    #[cfg(target_os = "linux")]
    Buffer(Span),
    Environment(std::ffi::OsString),
}

/// Owned command-line and response-file storage.
///
/// Arguments are represented as ranges into a handful of whole-file buffers,
/// so a large ordinary command line still costs one allocation and one UTF-8
/// validation pass. Only response tokens that contain quoting or escapes are
/// copied, and all such tokens share one decoded buffer.
#[derive(Default)]
pub struct Arguments {
    program: Option<Program>,
    native_argv: bool,
    buffers: Vec<String>,
    decoded: Vec<u8>,
    expanded: Vec<Span>,
    windows_quoting: bool,
    gnu_response: bool,
    /// Nothing has chosen the quoting yet: the first response file read
    /// selects Windows quoting if it names an lld-link output (`/out:`).
    quoting_open: bool,
}

impl Arguments {
    /// Restore a process handoff's expanded tokens without reading response files.
    pub fn from_expanded(
        program: Option<std::ffi::OsString>,
        data: Vec<u8>,
    ) -> bald_error::Result<Self> {
        (|| {
            if !data.is_empty() && data.last() != Some(&0) {
                bail!("truncated expanded argument stream");
            }
            let text = String::from_utf8(data)?;
            let expanded = nul_separated_spans(0, text.as_bytes());
            Ok(Self {
                program: program.map(Program::Environment),
                buffers: vec![text],
                expanded,
                ..Self::default()
            })
        })()
        .with_kind(ErrorKind::InvalidInvocation)
    }

    /// Read the process command line and recursively expand GNU `@file`
    /// arguments. All I/O and syntax failures are returned to the caller.
    pub fn load() -> bald_error::Result<Self> {
        Self::load_inner().with_kind(ErrorKind::InvalidInvocation)
    }

    fn load_inner() -> Result<Self> {
        let mut arguments = Self::default();
        #[cfg(target_os = "linux")]
        let mut unexpanded = match std::fs::read("/proc/self/cmdline") {
            Ok(data) if !data.is_empty() => arguments.push_proc_cmdline(data)?,
            _ => arguments.push_environment_args()?,
        };
        #[cfg(not(target_os = "linux"))]
        let mut unexpanded = arguments.push_environment_args()?;
        let explicit_flavor = arguments.take_flavor(&mut unexpanded);
        // lld-link's flavour reads response files with Windows quoting, as
        // lld does: chosen by the program name (`lld-link`, `link.exe`), or
        // by an lld-link output option on the command line or, failing
        // those, in a response file (see `expand_response`).
        let program_is_link = arguments
            .program()
            .and_then(|program| std::path::Path::new(program).file_stem())
            .and_then(|stem| stem.to_str())
            .is_some_and(|stem| {
                stem.eq_ignore_ascii_case("lld-link") || stem.eq_ignore_ascii_case("link")
            });
        if program_is_link {
            // lld-link runs llvm-lib for a first `/lib`, which Bald lacks.
            if let Some(&first) = unexpanded.first()
                && ["/lib", "-lib"]
                    .iter()
                    .any(|lib| arguments.text(first).eq_ignore_ascii_case(lib))
            {
                bail!("lld-link /lib (llvm-lib's librarian mode) is not supported; use llvm-lib");
            }
            arguments.add_link_environment(&mut unexpanded)?;
        }
        arguments.windows_quoting = cfg!(windows)
            || program_is_link
            || (!explicit_flavor
                && unexpanded
                    .iter()
                    .any(|&span| names_lld_link_output(arguments.text(span).as_bytes())));
        arguments.quoting_open = !arguments.windows_quoting && !explicit_flavor;
        arguments.gnu_response = !explicit_flavor
            && !arguments.windows_quoting
            && !arguments
                .program()
                .is_some_and(bald_args_spelling::names_ld_lld)
            && !arguments
                .program()
                .and_then(|p| std::path::Path::new(p).file_stem())
                .and_then(|p| p.to_str())
                .is_some_and(|p| {
                    matches!(
                        p,
                        "ld64" | "ld64.lld" | "bald-macho" | "wasm-ld" | "bald-wasm"
                    )
                });
        let mut options = unexpanded.iter();
        while let Some(&span) = options.next() {
            let mode = match arguments.text(span) {
                "--rsp-quoting=windows" | "-rsp-quoting=windows" => Some("windows"),
                "--rsp-quoting=posix" | "-rsp-quoting=posix" => Some("posix"),
                "--rsp-quoting" | "-rsp-quoting" => options.next().map(|&s| arguments.text(s)),
                _ => None,
            };
            match mode {
                Some("windows") => arguments.windows_quoting = true,
                Some("posix") => arguments.windows_quoting = false,
                _ => continue,
            }
            arguments.quoting_open = false;
        }
        arguments.expand_all(unexpanded, 0)?;
        Ok(arguments)
    }

    /// lld-link's `LINK` and `_LINK_` environment variables: options,
    /// split as Windows splits a command line, before and after the
    /// command line's own.
    fn add_link_environment(&mut self, unexpanded: &mut Vec<Span>) -> Result<()> {
        for (variable, front) in [("LINK", true), ("_LINK_", false)] {
            let Some(value) = std::env::var_os(variable) else {
                continue;
            };
            let value = (value.into_string())
                .map_err(|_| anyhow::anyhow!("non-UTF-8 {variable} environment variable"))?;
            let buffer = self.buffers.len();
            self.buffers.push(value);
            let spans = self.tokenize_windows_response(buffer)?;
            if front {
                unexpanded.splice(..0, spans);
            } else {
                unexpanded.extend(spans);
            }
        }
        Ok(())
    }

    /// lld's `-flavor NAME` as the first two arguments (as rustc runs
    /// `rust-lld -flavor gnu` and `lld-link -flavor link`): drop both and
    /// take that personality's program name instead of argv[0], so every
    /// later reader (response quoting, option parsing, replay) sees it.
    fn take_flavor(&mut self, unexpanded: &mut Vec<Span>) -> bool {
        let [flag, name, ..] = unexpanded[..] else {
            return false;
        };
        if self.text(flag) != "-flavor" {
            return false;
        }
        let Some(program) = flavor_program(self.text(name)) else {
            return false;
        };
        self.program = Some(Program::Environment(program.into()));
        unexpanded.drain(..2);
        true
    }

    /// Expanded arguments, excluding argv[0].
    pub fn iter(&self) -> impl ExactSizeIterator<Item = &str> {
        self.expanded.iter().map(|&span| self.text(span))
    }

    /// Original argv[0], retained without copying the process command line again.
    pub fn program(&self) -> Option<&std::ffi::OsStr> {
        self.program.as_ref().map(|program| match program {
            #[cfg(target_os = "linux")]
            Program::Buffer(span) => std::ffi::OsStr::new(self.text(*span)),
            Program::Environment(program) => program.as_os_str(),
        })
    }

    /// Exercise response-token decoding without filesystem I/O.
    ///
    #[cfg(feature = "fuzzing")]
    #[doc(hidden)]
    pub fn fuzz_tokenize(text: &str) {
        let mut arguments = Self {
            buffers: vec![text.to_owned()],
            ..Self::default()
        };
        let _ = arguments.tokenize_response(0);
    }

    #[cfg(target_os = "linux")]
    fn push_proc_cmdline(&mut self, data: Vec<u8>) -> Result<Vec<Span>> {
        // Validate the whole buffer once (one SIMD-friendly pass) rather than
        // once per argument. Splitting valid UTF-8 at ASCII NULs preserves it.
        let text = match String::from_utf8(data) {
            Ok(text) => text,
            Err(_) => return self.push_environment_args(),
        };
        let buffer = self.buffers.len();
        let mut spans = nul_separated_spans(buffer, text.as_bytes());
        if !spans.is_empty() {
            self.program = Some(Program::Buffer(spans.remove(0)));
        }
        self.buffers.push(text);
        Ok(spans)
    }

    fn push_environment_args(&mut self) -> Result<Vec<Span>> {
        let mut arguments = std::env::args_os();
        self.program = arguments.next().map(Program::Environment);
        let (arguments, native) =
            bald_native_argv::text_arguments(arguments.collect()).map_err(anyhow::Error::msg)?;
        self.native_argv |= native;
        Ok(self.push_joined(&arguments))
    }

    /// Store `arguments` concatenated in one new buffer.
    fn push_joined(&mut self, arguments: &[impl AsRef<str>]) -> Vec<Span> {
        let buffer = self.buffers.len();
        let mut text = String::new();
        let mut spans = Vec::with_capacity(arguments.len());
        for argument in arguments {
            let start = text.len();
            text.push_str(argument.as_ref());
            spans.push(Span::buffer(buffer, start, text.len()));
        }
        self.buffers.push(text);
        spans
    }

    fn text(&self, span: Span) -> &str {
        match span.source {
            Source::Buffer(buffer) => &self.buffers[buffer][span.start..span.end],
            Source::Decoded => {
                // SAFETY: each decoded token is validated before its span is
                // recorded, and spans never cross token boundaries.
                unsafe { std::str::from_utf8_unchecked(&self.decoded[span.start..span.end]) }
            }
        }
    }

    /// Response expansion precedes option interpretation, including values and
    /// tokens after `--`. Unreadable `@` spellings remain ordinary arguments.
    fn expand_all(&mut self, mut spans: Vec<Span>, response_depth: usize) -> Result<()> {
        if self.native_argv && response_depth != 0 {
            for span in &mut spans {
                if let Some(text) = bald_native_argv::escape_response(self.text(*span)) {
                    *span = self.push_joined(&[text])[0];
                }
            }
        }
        // Copy ordinary runs together, with one capacity check and allocation
        // per run rather than repeated token-array growth on long commands.
        let mut remaining = spans.as_slice();
        while let Some(index) = remaining
            .iter()
            .position(|&span| self.text(span).starts_with('@'))
        {
            self.expanded.extend_from_slice(&remaining[..index]);
            self.expand_response(remaining[index], response_depth)?;
            remaining = &remaining[index + 1..];
        }
        self.expanded.extend_from_slice(remaining);
        Ok(())
    }

    fn expand_response(&mut self, argument: Span, response_depth: usize) -> Result<()> {
        // libiberty's expandargv leaves an `@file` it cannot open as a plain
        // argument, which ld then reports as a missing input.
        let Ok(bytes) = std::fs::read(&self.text(argument)[1..]) else {
            self.expanded.push(argument);
            return Ok(());
        };
        if response_depth >= MAX_RESPONSE_DEPTH {
            bail!(
                "response-file nesting exceeds {MAX_RESPONSE_DEPTH} levels at {}",
                self.text(argument)
            );
        }
        let (data, truncated) =
            match bald_response_bytes::read(bytes, self.gnu_response, self.quoting_open)
                .with_context(|| format!("cannot decode {}", self.text(argument)))?
            {
                bald_response_bytes::Content::Text(data, truncated) => (data, truncated),
                bald_response_bytes::Content::Native(bytes) => {
                    return self.expand_native_response(&bytes, response_depth);
                }
            };
        let buffer = self.buffers.len();
        self.buffers.push(data);
        // A command line all in a response file (`bald @link.rsp`): the first
        // one read decides, by whether it names an lld-link output. The
        // option is looked for among the file's tokens as Windows quoting
        // reads them: rustc writes `"/out:a b.exe"` for a path with a space.
        if std::mem::take(&mut self.quoting_open) {
            let decoded = self.decoded.len();
            let spans = self.tokenize_windows_response(buffer)?;
            self.windows_quoting =
                (spans.iter()).any(|&span| names_lld_link_output(self.text(span).as_bytes()));
            if self.windows_quoting {
                anyhow::ensure!(!truncated, "non-UTF-8 argument in response file");
                self.gnu_response = false;
                return self.expand_all(spans, response_depth + 1);
            }
            self.decoded.truncate(decoded);
        }
        let spans = if self.windows_quoting {
            self.tokenize_windows_response(buffer)?
        } else {
            self.tokenize_response(buffer)?
        };
        self.expand_all(spans, response_depth + 1)
    }

    fn expand_native_response(&mut self, bytes: &[u8], depth: usize) -> Result<()> {
        if std::mem::take(&mut self.quoting_open) {
            self.windows_quoting = bald_response_bytes::tokens(bytes, true, self.gnu_response)?
                .iter()
                .any(|arg| names_lld_link_output(arg.as_bytes()));
            self.gnu_response &= !self.windows_quoting;
        }
        let mut tokens =
            bald_response_bytes::tokens(bytes, self.windows_quoting, self.gnu_response)?;
        let header = tokens
            .iter()
            .position(|token| token == bald_native_argv::HEADER)
            .expect("native transport header");
        tokens.remove(header);
        if !self.native_argv {
            for index in 0..self.expanded.len() {
                if let Some(literal) =
                    bald_native_argv::escape_response(self.text(self.expanded[index]))
                {
                    self.expanded[index] = self.push_joined(&[literal])[0];
                }
            }
            let header = self.push_joined(&[bald_native_argv::HEADER])[0];
            self.expanded.insert(0, header);
            self.native_argv = true;
        }
        let spans = self.push_joined(&tokens);
        // These tokens have already passed transport's literal escaping.
        for span in spans {
            if self.text(span).starts_with('@') {
                self.expand_response(span, depth + 1)?;
            } else {
                self.expanded.push(span);
            }
        }
        Ok(())
    }

    fn tokenize_response(&mut self, buffer: usize) -> Result<Vec<Span>> {
        // `strcspn` gives the common no-syntax path one optimized search for
        // the special bytes. Its required terminator stays outside every span.
        let data_len = self.buffers[buffer].len();
        self.buffers[buffer].push('\0');
        let data = &self.buffers[buffer];
        let bytes = &data.as_bytes()[..data_len];
        const RESPONSE_SYNTAX: &[u8] = b"\"'\\\x0b\0";
        let needs_general = unsafe {
            libc::strcspn(data.as_ptr().cast(), RESPONSE_SYNTAX.as_ptr().cast()) < data_len
        };
        let mut spans = Vec::new();
        let mut index = 0;
        if !needs_general {
            while index < bytes.len() {
                while index < bytes.len() && bytes[index].is_ascii_whitespace() {
                    index += 1;
                }
                if index >= bytes.len() {
                    break;
                }
                let start = index;
                while index < bytes.len() && !bytes[index].is_ascii_whitespace() {
                    index += 1;
                }
                spans.push(Span::buffer(buffer, start, index));
            }
            return Ok(spans);
        }

        let nul = nul_len(bytes);
        let has_nul = !self.gnu_response && nul != bytes.len();
        let bytes = if self.gnu_response {
            &bytes[..nul]
        } else {
            bytes
        };
        while index < bytes.len() {
            while index < bytes.len() && response_whitespace(bytes[index]) {
                index += 1;
            }
            if index >= bytes.len() {
                break;
            }
            let start = index;
            while index < bytes.len() && !response_whitespace(bytes[index]) {
                if matches!(bytes[index], b'"' | b'\'' | b'\\') {
                    break;
                }
                index += 1;
            }
            if index >= bytes.len() || !matches!(bytes[index], b'"' | b'\'' | b'\\') {
                spans.push(Span::buffer(buffer, start, index));
                continue;
            }

            index = start;
            let decoded_start = self.decoded.len();
            let mut quote = None;
            while index < bytes.len() {
                let byte = bytes[index];
                if quote.is_none() && response_whitespace(byte) {
                    break;
                }
                if byte == b'\\' {
                    index += 1;
                    if index < bytes.len() {
                        self.decoded.push(bytes[index]);
                        index += 1;
                    }
                } else if quote == Some(byte) {
                    quote = None;
                    index += 1;
                } else if quote.is_none() && matches!(byte, b'"' | b'\'') {
                    quote = Some(byte);
                    index += 1;
                } else {
                    self.decoded.push(byte);
                    index += 1;
                }
            }
            std::str::from_utf8(&self.decoded[decoded_start..])
                .map_err(|_| anyhow::anyhow!("non-UTF-8 argument in response file"))?;
            spans.push(Span::decoded(decoded_start, self.decoded.len()));
        }
        if has_nul {
            self.truncate_nul(&mut spans);
        }
        Ok(spans)
    }

    fn tokenize_windows_response(&mut self, buffer: usize) -> Result<Vec<Span>> {
        let bytes = self.buffers[buffer].as_bytes();
        let has_nul = nul_len(bytes) != bytes.len();
        let mut spans = Vec::new();
        let mut index = 0;
        while index < bytes.len() {
            while index < bytes.len() && windows_response_whitespace(bytes[index]) {
                index += 1;
            }
            if index == bytes.len() {
                break;
            }
            let start = index;
            while index < bytes.len()
                && !windows_response_whitespace(bytes[index])
                && bytes[index] != b'"'
            {
                index += 1;
            }
            if index == bytes.len() || bytes[index] != b'"' {
                spans.push(Span::buffer(buffer, start, index));
                continue;
            }
            index = start;
            let decoded_start = self.decoded.len();
            let mut quoted = false;
            while index < bytes.len() && (quoted || !windows_response_whitespace(bytes[index])) {
                let slash_start = index;
                while index < bytes.len() && bytes[index] == b'\\' {
                    index += 1;
                }
                let slashes = index - slash_start;
                if index < bytes.len() && bytes[index] == b'"' {
                    self.decoded.extend(std::iter::repeat_n(b'\\', slashes / 2));
                    index += 1;
                    if slashes % 2 != 0 || (quoted && index < bytes.len() && bytes[index] == b'"') {
                        self.decoded.push(b'"');
                        if slashes % 2 == 0 {
                            index += 1;
                        }
                    } else {
                        quoted = !quoted;
                    }
                } else {
                    self.decoded.extend_from_slice(&bytes[slash_start..index]);
                    if index < bytes.len() && (quoted || !windows_response_whitespace(bytes[index]))
                    {
                        self.decoded.push(bytes[index]);
                        index += 1;
                    }
                }
            }
            std::str::from_utf8(&self.decoded[decoded_start..])?;
            spans.push(Span::decoded(decoded_start, self.decoded.len()));
        }
        if has_nul {
            self.truncate_nul(&mut spans);
        }
        Ok(spans)
    }

    fn truncate_nul(&self, spans: &mut [Span]) {
        for span in spans {
            span.end = span.start + nul_len(self.text(*span).as_bytes());
        }
    }

    #[cfg(test)]
    fn from_strings(arguments: &[&str]) -> Result<Self> {
        let mut result = Self::default();
        let mut spans = result.push_joined(arguments);
        result.take_flavor(&mut spans);
        result.expand_all(spans, 0)?;
        Ok(result)
    }
}

/// The program name of lld's personality for `-flavor NAME`, as lld's
/// getFlavor() reads NAME (in any case).
pub fn flavor_program(name: &str) -> Option<&'static str> {
    let is = |names: &[&str]| names.iter().any(|n| name.eq_ignore_ascii_case(n));
    if is(&["gnu", "ld", "ld.lld"]) {
        Some("ld.lld")
    } else if is(&["link"]) {
        Some("lld-link")
    } else if is(&["darwin", "ld64", "ld64.lld"]) {
        Some("ld64.lld")
    } else if is(&["wasm", "ld-wasm"]) {
        Some("wasm-ld")
    } else {
        None
    }
}

/// `/out:` or `-out:`, in any case: an lld-link command line. A command
/// line all in a response file is read with Windows quoting when it holds
/// one, so a writer of such files quotes by the same test.
pub fn names_lld_link_output(text: &[u8]) -> bool {
    text.len() >= 5
        && (text[..5].eq_ignore_ascii_case(b"/out:") || text[..5].eq_ignore_ascii_case(b"-out:"))
}

fn nul_len(bytes: &[u8]) -> usize {
    // SAFETY: memchr reads only the supplied slice, and its result is within it.
    let nul = unsafe { libc::memchr(bytes.as_ptr().cast(), 0, bytes.len()) };
    if nul.is_null() {
        bytes.len()
    } else {
        nul as usize - bytes.as_ptr() as usize
    }
}

fn nul_separated_spans(buffer: usize, bytes: &[u8]) -> Vec<Span> {
    // A compiler-driver invocation nearly always crosses Vec's first
    // four-element growth boundary (argv[0], inputs/response, and `-o out`).
    // Seed the tiny common case once instead of allocating four slots and
    // immediately reallocating eight; larger direct command lines still grow
    // normally.
    let mut spans = Vec::with_capacity(8);
    let mut start = 0;
    for (index, &byte) in bytes.iter().enumerate() {
        if byte == 0 {
            spans.push(Span::buffer(buffer, start, index));
            start = index + 1;
        }
    }
    if start < bytes.len() {
        spans.push(Span::buffer(buffer, start, bytes.len()));
    }
    spans
}

#[inline]
fn windows_response_whitespace(byte: u8) -> bool {
    matches!(byte, 0 | b' ' | b'\t' | b'\r' | b'\n')
}

#[inline]
fn response_whitespace(byte: u8) -> bool {
    // GNU/libiberty uses C `isspace`: horizontal/vertical tab, LF, FF, CR and
    // space. Rust's `is_ascii_whitespace` deliberately omits vertical tab.
    byte == b' ' || byte.wrapping_sub(b'\t') <= b'\r' - b'\t'
}

#[cfg(test)]
mod tests {
    #[test]
    fn expanded_handoff_rejects_truncation_and_invalid_utf8() {
        assert!(super::Arguments::from_expanded(None, b"unterminated".to_vec()).is_err());
        assert!(super::Arguments::from_expanded(None, vec![0xff, 0]).is_err());
        let empty = super::Arguments::from_expanded(None, Vec::new()).unwrap();
        assert_eq!(empty.iter().count(), 0);
        let bytes = "input\u{b}λ.obj\0input\u{c}é.obj\0".as_bytes().to_vec();
        let literal = super::Arguments::from_expanded(None, bytes).unwrap();
        assert_eq!(
            literal.iter().collect::<Vec<_>>(),
            ["input\u{b}λ.obj", "input\u{c}é.obj"]
        );
    }
    use super::*;
    #[test]
    fn windows_and_gnu_separator_bytes_have_independent_contracts() {
        for separator in [' ', '\t', '\n', '\r', '\u{b}', '\u{c}'] {
            for (input, quoted) in [
                (format!("left{separator}right"), false),
                (format!("\"left\"{separator}right"), false),
                (format!("left{separator}\"right\""), false),
                (format!("\"left{separator}right\""), true),
            ] {
                for windows in [false, true] {
                    let mut args = Arguments {
                        buffers: vec![input.clone()],
                        ..Arguments::default()
                    };
                    args.expanded = if windows {
                        args.tokenize_windows_response(0).unwrap()
                    } else {
                        args.tokenize_response(0).unwrap()
                    };
                    let splits =
                        !quoted && (!windows || matches!(separator, ' ' | '\t' | '\n' | '\r'));
                    let expected = if splits {
                        vec!["left".to_owned(), "right".to_owned()]
                    } else {
                        vec![format!("left{separator}right")]
                    };
                    assert_eq!(
                        args.iter().collect::<Vec<_>>(),
                        expected,
                        "{input:?}/{windows}"
                    );
                }
            }
        }
    }
    #[test]
    fn leading_flavor_selects_the_lld_personality() {
        let link = Arguments::from_strings(&["-flavor", "link", "/nologo", "a.obj"]).unwrap();
        assert_eq!(link.program(), Some(std::ffi::OsStr::new("lld-link")));
        assert_eq!(link.iter().collect::<Vec<_>>(), ["/nologo", "a.obj"]);
        let gnu = Arguments::from_strings(&["-flavor", "GNU", "e.o"]).unwrap();
        assert_eq!(gnu.program(), Some(std::ffi::OsStr::new("ld.lld")));
        assert_eq!(gnu.iter().collect::<Vec<_>>(), ["e.o"]);
        // Only in first place, as lld reads it.
        let later = Arguments::from_strings(&["e.o", "-flavor", "gnu"]).unwrap();
        assert_eq!(later.program(), None);
        assert_eq!(later.iter().count(), 3);
        assert_eq!(flavor_program("ld64"), Some("ld64.lld"));
        assert_eq!(flavor_program("wasm"), Some("wasm-ld"));
        assert_eq!(flavor_program("bogus"), None);
    }
    fn response_file(contents: &str) -> std::path::PathBuf {
        let nonce = std::time::SystemTime::UNIX_EPOCH
            .elapsed()
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("bald-response-{}-{nonce}.rsp", std::process::id()));
        std::fs::write(&path, contents).unwrap();
        path
    }
    fn response_reference(path: &std::path::Path) -> String {
        let escaped = path
            .display()
            .to_string()
            .replace('\\', "\\\\")
            .replace('"', "\\\"");
        format!("\"@{escaped}\"")
    }
    #[test]
    fn windows_quoting_preserves_paths_and_apostrophes() {
        let mut args = Arguments { buffers: vec![r#"/OUT:"C:\build path\app.dll" C:\obj\one.obj 'literal' "" a\\\"b "a""b" "trailing\\" C:\end\ next"#.into()], windows_quoting: true, ..Arguments::default() };
        args.expanded = args.tokenize_windows_response(0).unwrap();
        assert_eq!(
            args.iter().collect::<Vec<_>>(),
            [
                r"/OUT:C:\build path\app.dll",
                r"C:\obj\one.obj",
                "'literal'",
                "",
                r#"a\"b"#,
                "a\"b",
                "trailing\\",
                "C:\\end\\",
                "next"
            ]
        );
    }
    #[test]
    fn first_response_file_naming_an_lld_link_output_picks_windows_quoting() {
        let link = response_file(r"/out:a.exe C:\nonexist\p.obj");
        let gnu = response_file(r"one\ two C:\q.obj");
        for (files, expected) in [
            (
                [&link, &gnu],
                &[
                    r"/out:a.exe",
                    r"C:\nonexist\p.obj",
                    r"one\",
                    "two",
                    r"C:\q.obj",
                ][..],
            ),
            (
                [&gnu, &link],
                &["one two", "C:q.obj", "/out:a.exe", "C:nonexistp.obj"],
            ),
        ] {
            let mut arguments = Arguments {
                quoting_open: true,
                ..Arguments::default()
            };
            let responses = files.map(|file| format!("@{}", file.display()));
            let spans = arguments.push_joined(&responses);
            arguments.expand_all(spans, 0).unwrap();
            assert_eq!(arguments.iter().collect::<Vec<_>>(), expected);
        }
        std::fs::remove_file(link).unwrap();
        std::fs::remove_file(gnu).unwrap();
    }
    /// rustc quotes an lld-link output path with a space in it; the quoted
    /// option still picks Windows quoting, so backslashes survive.
    #[test]
    fn quoted_lld_link_output_picks_windows_quoting() {
        let link = response_file(r#""/out:a b.exe" /entry:main x\y.obj "-OUT:c d.exe""#);
        let mut arguments = Arguments {
            quoting_open: true,
            ..Arguments::default()
        };
        let spans = arguments.push_joined(&[format!("@{}", link.display())]);
        arguments.expand_all(spans, 0).unwrap();
        assert_eq!(
            arguments.iter().collect::<Vec<_>>(),
            ["/out:a b.exe", "/entry:main", r"x\y.obj", "-OUT:c d.exe"]
        );
        std::fs::remove_file(link).unwrap();
    }
    #[test]
    fn decodes_response_byte_order_marks_and_rejects_corrupt_utf16() {
        let text = "/OUT:C:\\build path\\日本.dll";
        for little in [true, false] {
            let mut bytes = if little {
                vec![0xff, 0xfe]
            } else {
                vec![0xfe, 0xff]
            };
            for word in text.encode_utf16() {
                bytes.extend_from_slice(&if little {
                    word.to_le_bytes()
                } else {
                    word.to_be_bytes()
                });
            }
            assert_eq!(decode_response(bytes, false).unwrap().0, text);
        }
        assert_eq!(
            decode_response(format!("\u{feff}{text}").into_bytes(), false)
                .unwrap()
                .0,
            text
        );
        assert!(decode_response(vec![0xff, 0xfe, 0], false).is_err());
        assert!(decode_response(vec![0xff, 0xfe, 0, 0xd8], false).is_err());
    }
    #[test]
    fn expands_borrowed_and_decoded_tokens() {
        let path = response_file("one \"two three\" four\\ five 'six seven'\x0b eight");
        let response = format!("@{}", path.display());
        let arguments = Arguments::from_strings(&[&response]).unwrap();
        assert_eq!(
            arguments.iter().collect::<Vec<_>>(),
            ["one", "two three", "four five", "six seven", "eight"]
        );
        std::fs::remove_file(path).unwrap();
    }
    #[test]
    fn unreadable_response_files_stay_literal_arguments() {
        let arguments = Arguments::from_strings(&["@/no/such/bald/response.rsp", "a.o"]).unwrap();
        assert_eq!(
            arguments.iter().collect::<Vec<_>>(),
            ["@/no/such/bald/response.rsp", "a.o"]
        );
    }
    #[test]
    fn unreadable_at_values_stay_literal() {
        for flag in LITERAL_VALUE_OPTS {
            let arguments = Arguments::from_strings(&[flag, "@literal"]).unwrap();
            assert_eq!(arguments.iter().collect::<Vec<_>>(), [*flag, "@literal"]);
        }
        let arguments = Arguments::from_strings(&[
            "-install_name",
            "@rpath/libfoo.dylib",
            "-rpath",
            "@loader_path",
        ])
        .unwrap();
        assert_eq!(
            arguments.iter().collect::<Vec<_>>(),
            [
                "-install_name",
                "@rpath/libfoo.dylib",
                "-rpath",
                "@loader_path"
            ]
        );
    }
    #[test]
    fn readable_values_expand_across_response_boundaries() {
        let value_file = response_file("input.o");
        let value = format!("@{}", value_file.display());
        for flag in LITERAL_VALUE_OPTS {
            let direct = Arguments::from_strings(&[flag, &value]).unwrap();
            assert_eq!(direct.iter().collect::<Vec<_>>(), [*flag, "input.o"]);
            let flag_file = response_file(flag);
            let flag_reference = format!("@{}", flag_file.display());
            let nested_file = response_file(&response_reference(&flag_file));
            let nested_reference = format!("@{}", nested_file.display());
            for reference in [&flag_reference, &nested_reference] {
                let arguments = Arguments::from_strings(&[reference, &value]).unwrap();
                assert_eq!(arguments.iter().collect::<Vec<_>>(), [*flag, "input.o"]);
            }
            std::fs::remove_file(flag_file).unwrap();
            std::fs::remove_file(nested_file).unwrap();
        }
        std::fs::remove_file(value_file).unwrap();
    }
    #[test]
    fn option_values_expand_multiple_tokens_and_empty_nested_files() {
        let values = response_file("chosen -rpath second");
        let empty = response_file("");
        let nested = response_file(&format!(
            "{} {}",
            response_reference(&empty),
            response_reference(&values)
        ));
        let arguments =
            Arguments::from_strings(&["-rpath", &format!("@{}", nested.display())]).unwrap();
        assert_eq!(
            arguments.iter().collect::<Vec<_>>(),
            ["-rpath", "chosen", "-rpath", "second"]
        );
        // A process handoff is already expanded. It must neither re-open a
        // response file nor reinterpret an unreadable special path spelling.
        let serialized = arguments
            .iter()
            .chain(["@loader_path"])
            .flat_map(|s| s.bytes().chain([0]))
            .collect::<Vec<_>>();
        std::fs::write(&values, "changed").unwrap();
        let restored = Arguments::from_expanded(None, serialized).unwrap();
        assert_eq!(
            restored.iter().collect::<Vec<_>>(),
            ["-rpath", "chosen", "-rpath", "second", "@loader_path"]
        );
        for file in [values, empty, nested] {
            std::fs::remove_file(file).unwrap();
        }
    }
    #[test]
    fn literal_value_that_looks_like_a_flag_does_not_consume_another_value() {
        let path = response_file("input.o");
        let reference = format!("@{}", path.display());
        let arguments = Arguments::from_strings(&["-rpath", "-rpath", &reference]).unwrap();
        assert_eq!(
            arguments.iter().collect::<Vec<_>>(),
            ["-rpath", "-rpath", "input.o"]
        );
        std::fs::remove_file(path).unwrap();
    }
    #[test]
    fn file_names_after_the_option_separator_do_not_suppress_response_expansion() {
        let path = response_file("input.o");
        let reference = format!("@{}", path.display());
        let arguments = Arguments::from_strings(&["--", "-rpath", &reference]).unwrap();
        assert_eq!(
            arguments.iter().collect::<Vec<_>>(),
            ["--", "-rpath", "input.o"]
        );
        let separator = response_file("--");
        let separator_reference = format!("@{}", separator.display());
        let arguments =
            Arguments::from_strings(&[&separator_reference, "-rpath", &reference]).unwrap();
        assert_eq!(
            arguments.iter().collect::<Vec<_>>(),
            ["--", "-rpath", "input.o"]
        );
        std::fs::remove_file(separator).unwrap();
        std::fs::remove_file(path).unwrap();
    }
    #[test]
    fn response_failures_are_returned() {
        let path = response_file("");
        std::fs::write(&path, response_reference(&path)).unwrap();
        let response = format!("@{}", path.display());
        let error = Arguments::from_strings(&[&response]).err().unwrap();
        assert!(error.to_string().contains("nesting exceeds"));
        std::fs::remove_file(path).unwrap();
    }
    #[test]
    #[cfg(target_os = "linux")]
    fn proc_splitting_preserves_empty_arguments() {
        let mut arguments = Arguments::default();
        let spans = arguments
            .push_proc_cmdline(b"bald\0first\0\0last\0".to_vec())
            .unwrap();
        arguments.expand_all(spans, 0).unwrap();
        assert_eq!(arguments.program(), Some(std::ffi::OsStr::new("bald")));
        assert_eq!(arguments.iter().collect::<Vec<_>>(), ["first", "", "last"]);
    }
    #[test]
    #[cfg(target_os = "linux")]
    fn response_expansion_does_not_replace_program_name() {
        let path = response_file("first second");
        let command = format!("/tools/wasm-ld\0@{}\0", path.display());
        let mut arguments = Arguments::default();
        let spans = arguments.push_proc_cmdline(command.into_bytes()).unwrap();
        arguments.expand_all(spans, 0).unwrap();
        assert_eq!(
            arguments.program(),
            Some(std::ffi::OsStr::new("/tools/wasm-ld"))
        );
        assert_eq!(arguments.iter().collect::<Vec<_>>(), ["first", "second"]);
        std::fs::remove_file(path).unwrap();
    }
    #[test]
    fn environment_fallback_retains_original_program_name() {
        let expected = std::env::args_os().next();
        let mut arguments = Arguments::default();
        arguments.push_environment_args().unwrap();
        assert_eq!(arguments.program(), expected.as_deref());
    }
}
