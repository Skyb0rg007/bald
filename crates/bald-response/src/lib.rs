//! Process argument loading and GNU response-file expansion.

use anyhow::{Context, Result, bail};
use bald_error::{ErrorKind, ResultExt as _};

/// Enough nesting for generated build-system response trees while keeping a
/// self-reference or mutual cycle far from exhausting the process stack.
const MAX_RESPONSE_DEPTH: usize = 64;

/// Options whose value may legitimately begin with `@` and therefore must
/// never have that value treated as a response file.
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

/// Owned command-line and response-file storage.
///
/// Arguments are represented as ranges into a handful of whole-file buffers,
/// so a large ordinary command line still costs one allocation and one UTF-8
/// validation pass. Only response tokens that contain quoting or escapes are
/// copied, and all such tokens share one decoded buffer.
pub struct Arguments {
    buffers: Vec<String>,
    decoded: Vec<u8>,
    expanded: Vec<Span>,
    windows_quoting: bool,
}

impl Arguments {
    /// Read the process command line and recursively expand GNU `@file`
    /// arguments. All I/O and syntax failures are returned to the caller.
    pub fn load() -> bald_error::Result<Self> {
        Self::load_inner().with_kind(ErrorKind::InvalidInvocation)
    }

    fn load_inner() -> Result<Self> {
        let mut arguments = Self {
            buffers: Vec::new(),
            decoded: Vec::new(),
            expanded: Vec::new(),
            windows_quoting: false,
        };
        #[cfg(target_os = "linux")]
        let unexpanded = match std::fs::read("/proc/self/cmdline") {
            Ok(data) if !data.is_empty() => arguments.push_proc_cmdline(data)?,
            _ => arguments.push_environment_args()?,
        };
        #[cfg(not(target_os = "linux"))]
        let unexpanded = arguments.push_environment_args()?;
        arguments.windows_quoting = cfg!(windows)
            || unexpanded.iter().any(|&span| {
                let text = arguments.text(span).as_bytes();
                text.len() >= 5
                    && (text[..5].eq_ignore_ascii_case(b"/out:")
                        || text[..5].eq_ignore_ascii_case(b"-out:"))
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
                _ => {}
            }
        }
        arguments.expand_all(unexpanded, 0)?;
        Ok(arguments)
    }

    /// Expanded arguments, excluding argv[0].
    pub fn iter(&self) -> impl ExactSizeIterator<Item = &str> {
        self.expanded.iter().map(|&span| self.text(span))
    }

    pub fn len(&self) -> usize {
        self.expanded.len()
    }

    pub fn is_empty(&self) -> bool {
        self.expanded.is_empty()
    }

    /// Exercise response-token decoding without filesystem I/O.
    ///
    /// This is compiled only for the external cargo-fuzz package; ordinary
    /// builds expose no extra API or code.
    #[cfg(feature = "fuzzing")]
    #[doc(hidden)]
    pub fn fuzz_tokenize(text: &str) {
        let mut arguments = Self {
            buffers: vec![text.to_owned()],
            decoded: Vec::new(),
            expanded: Vec::new(),
            windows_quoting: false,
        };
        let _ = arguments.tokenize_response(0);
    }

    #[cfg(target_os = "linux")]
    fn push_proc_cmdline(&mut self, data: Vec<u8>) -> Result<Vec<Span>> {
        // Validate the whole buffer once (one SIMD-friendly pass) rather than
        // once per argument. Splitting valid UTF-8 at ASCII NULs preserves it.
        let text = String::from_utf8(data).map_err(|_| anyhow::anyhow!("non-UTF-8 argument"))?;
        let buffer = self.buffers.len();
        let mut spans = nul_separated_spans(buffer, text.as_bytes());
        if !spans.is_empty() {
            spans.remove(0);
        }
        self.buffers.push(text);
        Ok(spans)
    }

    fn push_environment_args(&mut self) -> Result<Vec<Span>> {
        let buffer = self.buffers.len();
        let mut text = String::new();
        let mut spans = Vec::new();
        for argument in std::env::args_os().skip(1) {
            let argument = argument
                .into_string()
                .map_err(|_| anyhow::anyhow!("non-UTF-8 argument"))?;
            let start = text.len();
            text.push_str(&argument);
            spans.push(Span::buffer(buffer, start, text.len()));
        }
        self.buffers.push(text);
        Ok(spans)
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

    /// Expand one argument list with one token of lookbehind. The lookbehind
    /// is local to each response file, matching GNU response-file scoping.
    fn expand_all(&mut self, spans: Vec<Span>, response_depth: usize) -> Result<()> {
        let mut previous = None;
        for span in spans {
            let literal = previous
                .map(|previous| LITERAL_VALUE_OPTS.contains(&self.text(previous)))
                .unwrap_or(false);
            previous = Some(span);
            if literal || !self.text(span).starts_with('@') {
                self.expanded.push(span);
            } else {
                self.expand_response(span, response_depth)?;
            }
        }
        Ok(())
    }

    fn expand_response(&mut self, argument: Span, response_depth: usize) -> Result<()> {
        if response_depth >= MAX_RESPONSE_DEPTH {
            bail!(
                "response-file nesting exceeds {MAX_RESPONSE_DEPTH} levels at {}",
                self.text(argument)
            );
        }
        let data = {
            let argument = self.text(argument);
            let path = &argument[1..];
            let bytes = std::fs::read(path).with_context(|| format!("cannot open {argument}"))?;
            decode_response(bytes).with_context(|| format!("cannot decode {argument}"))?
        };
        let buffer = self.buffers.len();
        self.buffers.push(data);
        let spans = if self.windows_quoting {
            self.tokenize_windows_response(buffer)?
        } else {
            self.tokenize_response(buffer)?
        };
        self.expand_all(spans, response_depth + 1)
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
        Ok(spans)
    }

    fn tokenize_windows_response(&mut self, buffer: usize) -> Result<Vec<Span>> {
        let bytes = self.buffers[buffer].as_bytes();
        let mut spans = Vec::new();
        let mut index = 0;
        while index < bytes.len() {
            while index < bytes.len() && response_whitespace(bytes[index]) {
                index += 1;
            }
            if index == bytes.len() {
                break;
            }
            let start = index;
            while index < bytes.len() && !response_whitespace(bytes[index]) && bytes[index] != b'"'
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
            while index < bytes.len() && (quoted || !response_whitespace(bytes[index])) {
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
                    if index < bytes.len() && (quoted || !response_whitespace(bytes[index])) {
                        self.decoded.push(bytes[index]);
                        index += 1;
                    }
                }
            }
            std::str::from_utf8(&self.decoded[decoded_start..])?;
            spans.push(Span::decoded(decoded_start, self.decoded.len()));
        }
        Ok(spans)
    }

    #[cfg(test)]
    fn from_strings(arguments: &[&str]) -> Result<Self> {
        let mut result = Self {
            buffers: Vec::new(),
            decoded: Vec::new(),
            expanded: Vec::new(),
            windows_quoting: false,
        };
        let buffer = result.buffers.len();
        let mut text = String::new();
        let mut spans = Vec::new();
        for argument in arguments {
            let start = text.len();
            text.push_str(argument);
            spans.push(Span::buffer(buffer, start, text.len()));
        }
        result.buffers.push(text);
        result.expand_all(spans, 0)?;
        Ok(result)
    }
}

fn decode_response(bytes: Vec<u8>) -> Result<String> {
    if bytes.starts_with(&[0xff, 0xfe]) || bytes.starts_with(&[0xfe, 0xff]) {
        if !bytes.len().is_multiple_of(2) {
            bail!("truncated UTF-16 response file");
        }
        let little = bytes[0] == 0xff;
        let words: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|b| {
                if little {
                    u16::from_le_bytes([b[0], b[1]])
                } else {
                    u16::from_be_bytes([b[0], b[1]])
                }
            })
            .collect();
        Ok(String::from_utf16(&words)?)
    } else {
        let mut text = String::from_utf8(bytes)?;
        if text.starts_with('\u{feff}') {
            text.drain(..3);
        }
        Ok(text)
    }
}

#[cfg(target_os = "linux")]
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
fn response_whitespace(byte: u8) -> bool {
    // GNU/libiberty uses C `isspace`: horizontal/vertical tab, LF, FF, CR and
    // space. Rust's `is_ascii_whitespace` deliberately omits vertical tab.
    byte == b' ' || byte.wrapping_sub(b'\t') <= b'\r' - b'\t'
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let mut args = Arguments { buffers: vec![r#"/OUT:"C:\build path\app.dll" C:\obj\one.obj 'literal' "" a\\\"b "a""b" "trailing\\" C:\end\ next"#.into()], decoded: Vec::new(), expanded: Vec::new(), windows_quoting: true };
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
            assert_eq!(decode_response(bytes).unwrap(), text);
        }
        assert_eq!(
            decode_response(format!("\u{feff}{text}").into_bytes()).unwrap(),
            text
        );
        assert!(decode_response(vec![0xff, 0xfe, 0]).is_err());
        assert!(decode_response(vec![0xff, 0xfe, 0, 0xd8]).is_err());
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
    fn literal_at_values_are_not_response_files() {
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
    fn response_failures_are_returned() {
        let missing = format!(
            "@{}/bald-response-missing-{}",
            std::env::temp_dir().display(),
            std::process::id()
        );
        let error = Arguments::from_strings(&[&missing]).err().unwrap();
        assert!(error.to_string().contains("cannot open"));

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
        let mut arguments = Arguments {
            buffers: Vec::new(),
            decoded: Vec::new(),
            expanded: Vec::new(),
            windows_quoting: false,
        };
        let spans = arguments
            .push_proc_cmdline(b"bald\0first\0\0last\0".to_vec())
            .unwrap();
        arguments.expand_all(spans, 0).unwrap();
        assert_eq!(arguments.iter().collect::<Vec<_>>(), ["first", "", "last"]);
    }
}
