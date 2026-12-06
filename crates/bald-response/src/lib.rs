use anyhow::{Context, Result, bail};
use bald_error::ResultExt as _;
use bald_error_core::ErrorKind;
use bald_response_bytes::{nul_len, response_whitespace, windows_response_whitespace};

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
        Self { source: Source::Buffer(buffer), start, end }
    }

    fn decoded(start: usize, end: usize) -> Self {
        Self { source: Source::Decoded, start, end }
    }
}

enum Program {
    #[cfg(target_os = "linux")]
    Buffer(Span),
    Environment(std::ffi::OsString),
}

/// Owned command-line and response-file storage: arguments are ranges into
/// whole-file buffers; only tokens with quoting or escapes are copied, into
/// one shared decoded buffer.
#[derive(Default)]
pub struct Arguments {
    program: Option<Program>,
    isolated: Option<bald_env::isolated::Request>,
    native_argv: bool,
    buffers: Vec<String>,
    decoded: Vec<u8>,
    expanded: Vec<Span>,
    quoting: Quoting,
    gnu_response: bool,
}

/// How response files split into arguments.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum Quoting {
    #[default]
    Posix,
    Windows,
    /// Nothing has chosen the quoting yet: the first response file read
    /// selects Windows quoting if it names an lld-link output (`/out:`),
    /// and POSIX quoting otherwise.
    Undecided,
}

impl Arguments {
    /// Restore a process handoff's expanded tokens without reading response files.
    pub fn from_expanded(program: Option<std::ffi::OsString>, data: Vec<u8>) -> bald_error_core::Result<Self> {
        (|| {
            if !data.is_empty() && data.last() != Some(&0) {
                bail!("truncated expanded argument stream");
            }
            let text = String::from_utf8(data)?;
            let expanded = nul_separated_spans(0, text.as_bytes());
            Ok(Self { program: program.map(Program::Environment), buffers: vec![text], expanded, ..Self::default() })
        })()
        .with_kind(ErrorKind::InvalidInvocation)
    }

    /// Read the process command line and recursively expand GNU `@file`
    /// arguments. All I/O and syntax failures are returned to the caller.
    pub fn load() -> bald_error_core::Result<Self> {
        Self::load_inner(None::<fn(Option<&str>) -> Result<()>>).with_kind(ErrorKind::InvalidInvocation)
    }

    /// Inspect the raw first argument before response expansion, reusing the
    /// same command-line buffer the linker will parse and hash.
    pub fn load_with_raw_first(before: impl FnOnce(Option<&str>) -> Result<()>) -> bald_error_core::Result<Self> {
        Self::load_inner(Some(before)).with_kind(ErrorKind::InvalidInvocation)
    }
    fn load_inner(before: Option<impl FnOnce(Option<&str>) -> Result<()>>) -> Result<Self> {
        let mut arguments = Self::default();
        #[cfg(target_os = "linux")]
        let mut unexpanded = match std::fs::read("/proc/self/cmdline") {
            Ok(data) if !data.is_empty() => {
                if let Some(before) = before {
                    before(
                        data.strip_suffix(&[0])
                            .unwrap_or(&data)
                            .split(|&b| b == 0)
                            .nth(1)
                            .and_then(|arg| std::str::from_utf8(arg).ok()),
                    )?;
                }
                arguments.push_proc_cmdline(data)?
            }
            _ => {
                if let Some(before) = before {
                    before(std::env::args_os().nth(1).as_deref().and_then(|arg| arg.to_str()))?;
                }
                arguments.push_environment_args()?
            }
        };
        #[cfg(not(target_os = "linux"))]
        let mut unexpanded = {
            if let Some(before) = before {
                before(std::env::args_os().nth(1).as_deref().and_then(|arg| arg.to_str()))?;
            }
            arguments.push_environment_args()?
        };
        if unexpanded.first().is_some_and(|&span| arguments.text(span) == bald_env::isolated::HEADER) {
            arguments.isolated =
                Some(bald_env::isolated::Request::receive().context("missing or invalid isolated linker request")?);
            unexpanded.remove(0);
        }
        if let Some(program) = arguments.isolated.as_ref().and_then(|request| request.program.clone()) {
            arguments.program = Some(Program::Environment(program));
            arguments.expanded = unexpanded;
            return Ok(arguments);
        }
        arguments.expand_cli(unexpanded)?;
        Ok(arguments)
    }

    fn expand_cli(&mut self, mut spans: Vec<Span>) -> Result<()> {
        use bald_args_spelling::program::{Flavor, flavor, name};
        let explicit = self.take_flavor(&mut spans)?;
        let program = self.program();
        let flavor = flavor(program);
        let named = flavor == Some(Flavor::Coff);
        let automatic = !explicit
            && flavor.is_none()
            && bald_driver_options::Driver::for_program(program, false, false) == bald_driver_options::Driver::Native;
        let gnu = flavor.is_none()
            && if explicit { name(program) == Some("ld.bfd") } else { name(program) != Some("bald-macho") };
        let mut settings = if self.isolated.is_none() && (named || automatic) {
            [bald_env::get(bald_env::Var::UnderscoreLink), bald_env::get(bald_env::Var::Link)]
        } else {
            [None, None]
        };
        let has_defaults = settings.iter().flatten().any(|value| !value.is_empty());
        let options = self.response_options(&spans, automatic, has_defaults);
        if options.ignore_link_env {
            settings = [None, None];
        }
        let has_defaults = has_defaults && !options.ignore_link_env;
        let msvc = named || options.msvc;
        let quoting = if msvc {
            self.add_link_environment(&mut spans, std::mem::take(&mut settings), !named)?;
            if has_defaults {
                self.response_options(&spans, false, false).windows_quoting
            } else {
                options.windows_quoting
            }
        } else {
            options.windows_quoting
        };
        let discovery =
            (automatic && !msvc && has_defaults && spans.iter().any(|&span| self.text(span).starts_with('@')))
                .then(|| (spans.clone(), self.buffers.len(), self.decoded.len(), self.native_argv));
        self.set_quoting(msvc, explicit, gnu, quoting);
        self.expand_all(spans, 0)?;
        if let Some((mut spans, buffers, decoded, native)) = discovery
            && self.response_options(&self.expanded, true, true).msvc
        {
            // The response file selected MSVC. Apply its defaults before the
            // original command line, including their response quoting.
            self.expanded.clear();
            self.buffers.truncate(buffers);
            self.decoded.truncate(decoded);
            self.native_argv = native;
            self.add_link_environment(&mut spans, settings, true)?;
            let quoting = self.response_options(&spans, false, false).windows_quoting;
            self.set_quoting(true, explicit, gnu, quoting);
            return self.expand_all(spans, 0);
        }
        Ok(())
    }

    /// Expand MinGW's forwarded arguments as lld-link does, without rereading argv or LINK.
    #[cold]
    pub fn from_lld_link_options(options: &[impl AsRef<str>]) -> bald_error_core::Result<Self> {
        (|| -> Result<Self> {
            let mut arguments = Self { program: Some(Program::Environment("lld-link".into())), ..Self::default() };
            let spans = arguments.push_joined(options);
            let quoting = arguments.response_options(&spans, false, false).windows_quoting;
            arguments.set_quoting(true, true, false, quoting);
            arguments.expand_all(spans, 0)?;
            Ok(arguments)
        })()
        .with_kind(ErrorKind::InvalidInvocation)
    }

    fn response_options(
        &self,
        spans: &[Span],
        automatic: bool,
        defaults: bool,
    ) -> bald_driver_options::scan::ResponseOptions {
        bald_driver_options::scan::response_options(
            spans.iter().map(|&span| self.text(span)),
            self.program(),
            automatic,
            defaults,
        )
    }

    fn set_quoting(&mut self, msvc: bool, explicit: bool, gnu: bool, quoting: Option<bool>) {
        let windows = cfg!(windows) || msvc;
        self.quoting = match quoting {
            Some(true) => Quoting::Windows,
            Some(false) => Quoting::Posix,
            None if windows => Quoting::Windows,
            None if explicit => Quoting::Posix,
            None => Quoting::Undecided,
        };
        self.gnu_response = gnu && !windows && self.quoting != Quoting::Windows;
    }

    /// Add the Windows-quoted defaults in lld-link's `_LINK_ LINK argv`
    /// order, or for Bald under its own name in link.exe's `LINK argv _LINK_`.
    fn add_link_environment(
        &mut self,
        spans: &mut Vec<Span>,
        settings: [Option<std::ffi::OsString>; 2],
        link_exe: bool,
    ) -> Result<()> {
        if let Some(&first) = spans.first()
            && ["/lib", "-lib"].iter().any(|lib| self.text(first).eq_ignore_ascii_case(lib))
        {
            bail!("lld-link /lib (llvm-lib's librarian mode) is not supported; use llvm-lib");
        }
        let mut defaults = Vec::new();
        let mut appended = Vec::new();
        for (variable, value) in [bald_env::Var::UnderscoreLink, bald_env::Var::Link].into_iter().zip(settings) {
            let Some(value) = value else { continue };
            let value = value
                .into_string()
                .map_err(|_| anyhow::anyhow!("non-UTF-8 {} environment variable", variable.name()))?;
            let buffer = self.buffers.len();
            self.buffers.push(value);
            let tokens = self.tokenize_windows_response(buffer)?;
            if link_exe && variable == bald_env::Var::UnderscoreLink { &mut appended } else { &mut defaults }
                .extend(tokens);
        }
        let at = usize::from(spans.first().is_some_and(|&span| self.text(span) == bald_native_argv::HEADER));
        spans.splice(at..at, defaults);
        spans.extend(appended);
        Ok(())
    }

    /// A leading `--flavor NAME` or lld's `-flavor NAME` selects the program
    /// name used for response quoting, option parsing and replay.
    fn take_flavor(&mut self, unexpanded: &mut Vec<Span>) -> Result<bool> {
        let (program, selector) = if let Some(request) = &self.isolated {
            (request.target.driver(), None)
        } else {
            let Some(flag) = unexpanded.first().map(|&span| self.text(span)) else {
                return Ok(false);
            };
            if !matches!(flag, "--flavor" | "-flavor") {
                return Ok(false);
            }
            let Some(name) = unexpanded.get(1).map(|&span| self.text(span)) else {
                bail!("{flag} requires a linker name");
            };
            let Some(program) = flavor_program(name) else {
                bail!("unknown {flag} {name:?}; expected ld.bfd, ld.lld, ld64.lld, lld-link or wasm-ld");
            };
            (program, Some((flag, name)))
        };
        use bald_args_spelling::program::{Flavor, flavor};
        let selected = flavor(Some(std::ffi::OsStr::new(program)));
        let elf = selected == Some(Flavor::Elf) || program == "ld.bfd";
        let allowed = match bald_args_spelling::program::name(self.program()) {
            Some("bald-elf") => elf,
            Some("bald-macho") => selected == Some(Flavor::Macho),
            Some("bald-pe") => elf || selected == Some(Flavor::Coff),
            Some("bald-wasm" | "bald-wasm-lto") => selected == Some(Flavor::Wasm),
            _ => true,
        };
        if !allowed {
            if let Some((flag, name)) = selector {
                bail!(
                    "{} cannot use {flag} {name}; use bald to select another format",
                    bald_args_spelling::program::name(self.program()).unwrap()
                );
            }
            bail!("isolated linker does not support the requested output format");
        }
        let consume_selector = selector.is_some();
        self.program = Some(Program::Environment(program.into()));
        if consume_selector {
            unexpanded.drain(..2);
        }
        Ok(true)
    }

    /// Expanded arguments, excluding argv[0].
    pub fn iter(&self) -> impl ExactSizeIterator<Item = &str> {
        self.expanded.iter().map(|&span| self.text(span))
    }

    pub fn isolated(&self) -> Option<&bald_env::isolated::Request> {
        self.isolated.as_ref()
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
    #[cfg(feature = "fuzzing")]
    #[doc(hidden)]
    pub fn fuzz_tokenize(text: &str) {
        let mut arguments = Self { buffers: vec![text.to_owned()], ..Self::default() };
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
        let (arguments, native) = bald_native_argv::text_arguments(arguments.collect()).map_err(anyhow::Error::msg)?;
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
        while let Some(index) = remaining.iter().position(|&span| self.text(span).starts_with('@')) {
            self.expanded.extend_from_slice(&remaining[..index]);
            self.expand_response(remaining[index], response_depth)?;
            remaining = &remaining[index + 1..];
        }
        // No response token was consumed, so reuse the owned argument array.
        if remaining.len() == spans.len() && self.expanded.is_empty() {
            self.expanded = spans;
        } else {
            self.expanded.extend_from_slice(remaining);
        }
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
            bail!("response-file nesting exceeds {MAX_RESPONSE_DEPTH} levels at {}", self.text(argument));
        }
        let (data, truncated) =
            match bald_response_bytes::read(bytes, self.gnu_response, self.quoting == Quoting::Undecided)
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
        // one read decides, by whether it names an lld-link output under Windows
        // quoting (rustc writes `"/out:a b.exe"`). Unquoting never creates a
        // colon, so a file without one needs no Windows-quoting pass.
        if self.quoting == Quoting::Undecided && !self.buffers[buffer].contains(':') {
            self.quoting = Quoting::Posix;
        }
        if self.quoting == Quoting::Undecided {
            self.quoting = Quoting::Posix;
            let decoded = self.decoded.len();
            let spans = self.tokenize_windows_response(buffer)?;
            if self.response_options(&spans, true, false).msvc {
                self.quoting = Quoting::Windows;
                anyhow::ensure!(!truncated, "non-UTF-8 argument in response file");
                self.gnu_response = false;
                return self.expand_all(spans, response_depth + 1);
            }
            self.decoded.truncate(decoded);
        }
        let spans = if self.quoting == Quoting::Windows {
            self.tokenize_windows_response(buffer)?
        } else {
            self.tokenize_response(buffer)?
        };
        self.expand_all(spans, response_depth + 1)
    }

    fn expand_native_response(&mut self, bytes: &[u8], depth: usize) -> Result<()> {
        if self.quoting == Quoting::Undecided {
            self.quoting = Quoting::Posix;
            let tokens = bald_response_bytes::tokens(bytes, true, self.gnu_response)?;
            if bald_driver_options::scan::response_options(
                tokens.iter().map(String::as_str),
                self.program(),
                true,
                false,
            )
            .msvc
            {
                self.quoting = Quoting::Windows;
                self.gnu_response = false;
            }
        }
        let mut tokens = bald_response_bytes::tokens(bytes, self.quoting == Quoting::Windows, self.gnu_response)?;
        let header =
            tokens.iter().position(|token| token == bald_native_argv::HEADER).expect("native transport header");
        tokens.remove(header);
        if !self.native_argv {
            for index in 0..self.expanded.len() {
                if let Some(literal) = bald_native_argv::escape_response(self.text(self.expanded[index])) {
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
        if self.gnu_response {
            self.tokenize_posix_response::<true>(buffer)
        } else {
            self.tokenize_posix_response::<false>(buffer)
        }
    }
    fn tokenize_posix_response<const GNU: bool>(&mut self, buffer: usize) -> Result<Vec<Span>> {
        // `strcspn` gives the common no-syntax path one optimized search for
        // the special bytes. Its required terminator stays outside every span.
        let data_len = self.buffers[buffer].len();
        self.buffers[buffer].push('\0');
        let data = &self.buffers[buffer];
        let bytes = &data.as_bytes()[..data_len];
        const RESPONSE_SYNTAX: &[u8] = b"\"'\\\x0b\0";
        let needs_general = unsafe { libc::strcspn(data.as_ptr().cast(), RESPONSE_SYNTAX.as_ptr().cast()) < data_len };
        let mut spans = Vec::new();
        let mut index = 0;
        if !needs_general {
            while index < bytes.len() {
                while index < bytes.len() && response_whitespace(bytes[index], GNU) {
                    index += 1;
                }
                if index >= bytes.len() {
                    break;
                }
                let start = index;
                while index < bytes.len() && !response_whitespace(bytes[index], GNU) {
                    index += 1;
                }
                spans.push(Span::buffer(buffer, start, index));
            }
            return Ok(spans);
        }

        let nul = nul_len(bytes);
        let has_nul = !self.gnu_response && nul != bytes.len();
        let bytes = if self.gnu_response { &bytes[..nul] } else { bytes };
        while index < bytes.len() {
            while index < bytes.len() && response_whitespace(bytes[index], GNU) {
                index += 1;
            }
            if index >= bytes.len() {
                break;
            }
            let start = index;
            while index < bytes.len() && !response_whitespace(bytes[index], GNU) {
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
                if quote.is_none() && response_whitespace(byte, GNU) {
                    break;
                }
                if byte == b'\\'
                    && (!GNU || bald_response_bytes::gnu_response_escapes(quote, bytes.get(index + 1).copied()))
                {
                    index += 1;
                    if index < bytes.len() {
                        if !GNU || bytes[index] != b'\n' {
                            self.decoded.push(bytes[index]);
                        }
                        index += 1;
                    } else if !GNU {
                        self.decoded.push(b'\\');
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
            while index < bytes.len() && !windows_response_whitespace(bytes[index]) && bytes[index] != b'"' {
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
                    if index < bytes.len() && (quoted || !windows_response_whitespace(bytes[index])) {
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
        result.take_flavor(&mut spans)?;
        result.expand_all(spans, 0)?;
        Ok(result)
    }
}

/// The program name for `--flavor NAME`. Accepts lld's spellings, ignoring case.
pub fn flavor_program(name: &str) -> Option<&'static str> {
    let is = |n: &str| name.eq_ignore_ascii_case(n);
    if is("gnu") || is("ld") || is("ld.lld") {
        Some("ld.lld")
    } else if is("ld.bfd") {
        Some("ld.bfd")
    } else if is("link") || is("lld-link") {
        Some("lld-link")
    } else if is("darwin") || is("ld64") || is("ld64.lld") {
        Some("ld64.lld")
    } else if is("wasm") || is("ld-wasm") || is("wasm-ld") {
        Some("wasm-ld")
    } else {
        None
    }
}

/// `/out:` or `-out:`, in any case: an lld-link command line. A command
/// line all in a response file is read with Windows quoting when it holds
/// one, so a writer of such files quotes by the same test.
pub fn names_lld_link_output(text: &[u8]) -> bool {
    bald_driver_options::scan::names_lld_link_output(text)
}

fn nul_separated_spans(buffer: usize, bytes: &[u8]) -> Vec<Span> {
    // argv[0], inputs and `-o out` nearly always cross Vec's first growth.
    let mut spans = Vec::with_capacity(8);
    let mut start = 0;
    while start < bytes.len() {
        let end = start + nul_len(&bytes[start..]);
        spans.push(Span::buffer(buffer, start, end));
        start = end + 1;
    }
    spans
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn gnu_response_escapes_depend_on_the_quote() {
        let input = concat!(
            r#"'one\two' "three\four" plain\ path "quote\"here" "both\\slashes" "a\$b" "#,
            "continued\\\nword \"quoted\\\nword\" 'literal\\\nnewline' trail\\"
        );
        let mut args = Arguments { buffers: vec![input.into()], gnu_response: true, ..Arguments::default() };
        args.expanded = args.tokenize_response(0).unwrap();
        assert_eq!(
            args.iter().collect::<Vec<_>>(),
            [
                r"one\two",
                r"three\four",
                "plain path",
                "quote\"here",
                r"both\slashes",
                "a$b",
                "continuedword",
                "quotedword",
                "literal\\\nnewline",
                "trail",
            ]
        );
    }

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
                    let mut args =
                        Arguments { buffers: vec![input.clone()], gnu_response: true, ..Arguments::default() };
                    args.expanded = if windows {
                        args.tokenize_windows_response(0).unwrap()
                    } else {
                        args.tokenize_response(0).unwrap()
                    };
                    let splits = !quoted && (!windows || matches!(separator, ' ' | '\t' | '\n' | '\r'));
                    let expected = if splits {
                        vec!["left".to_owned(), "right".to_owned()]
                    } else {
                        vec![format!("left{separator}right")]
                    };
                    assert_eq!(args.iter().collect::<Vec<_>>(), expected, "{input:?}/{windows}");
                }
            }
        }
    }
    #[test]
    fn leading_flavor_selects_the_driver() {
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
        for name in ["ld.bfd", "ld.lld", "ld64.lld", "lld-link", "wasm-ld"] {
            assert_eq!(flavor_program(name), Some(name));
        }
        for name in ["lld-gnu-bald-elf", "ld64.lld-bald-macho", "lld-link-bald-pe", "wasm-ld-bald-wasm"] {
            assert_eq!(flavor_program(name), None);
        }
        assert!(Arguments::from_strings(&["-flavor"]).is_err());
        assert!(Arguments::from_strings(&["-flavor", "bogus"]).is_err());
        assert_eq!(flavor_program("ld64"), Some("ld64.lld"));
        assert_eq!(flavor_program("wasm"), Some("wasm-ld"));
        assert_eq!(flavor_program("bogus"), None);
    }
    fn response_file(contents: &str) -> std::path::PathBuf {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let sequence = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nonce = std::time::SystemTime::UNIX_EPOCH.elapsed().unwrap().as_nanos();
        let path = std::env::temp_dir().join(format!("bald-response-{}-{nonce}-{sequence}.rsp", std::process::id()));
        std::fs::write(&path, contents).unwrap();
        path
    }
    fn response_reference(path: &std::path::Path) -> String {
        let escaped = path.display().to_string().replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"@{escaped}\"")
    }
    #[test]
    fn windows_quoting_preserves_paths_and_apostrophes() {
        let mut args = Arguments {
            buffers: vec![
                r#"/OUT:"C:\build path\app.dll" C:\obj\one.obj 'literal' "" a\\\"b "a""b" "trailing\\" C:\end\ next"#
                    .into(),
            ],
            quoting: Quoting::Windows,
            ..Arguments::default()
        };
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
            ([&link, &gnu], &[r"/out:a.exe", r"C:\nonexist\p.obj", r"one\", "two", r"C:\q.obj"][..]),
            ([&gnu, &link], &["one two", "C:q.obj", "/out:a.exe", "C:nonexistp.obj"]),
        ] {
            let mut arguments = Arguments { quoting: Quoting::Undecided, ..Arguments::default() };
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
        let mut arguments = Arguments { quoting: Quoting::Undecided, ..Arguments::default() };
        let spans = arguments.push_joined(&[format!("@{}", link.display())]);
        arguments.expand_all(spans, 0).unwrap();
        assert_eq!(arguments.iter().collect::<Vec<_>>(), ["/out:a b.exe", "/entry:main", r"x\y.obj", "-OUT:c d.exe"]);
        std::fs::remove_file(link).unwrap();
    }
    #[test]
    fn expands_borrowed_and_decoded_tokens() {
        let path = response_file("one \"two three\" four\\ five 'six seven'\x0b eight");
        let response = format!("@{}", path.display());
        let arguments = Arguments::from_strings(&[&response]).unwrap();
        assert_eq!(arguments.iter().collect::<Vec<_>>(), ["one", "two three", "four five", "six seven\x0b", "eight"]);
        std::fs::remove_file(path).unwrap();
    }
    #[test]
    fn unreadable_response_files_stay_literal_arguments() {
        let arguments = Arguments::from_strings(&["@/no/such/bald/response.rsp", "a.o"]).unwrap();
        assert_eq!(arguments.iter().collect::<Vec<_>>(), ["@/no/such/bald/response.rsp", "a.o"]);
    }
    #[test]
    fn unreadable_at_values_stay_literal() {
        for flag in LITERAL_VALUE_OPTS {
            let arguments = Arguments::from_strings(&[flag, "@literal"]).unwrap();
            assert_eq!(arguments.iter().collect::<Vec<_>>(), [*flag, "@literal"]);
        }
        let arguments =
            Arguments::from_strings(&["-install_name", "@rpath/libfoo.dylib", "-rpath", "@loader_path"]).unwrap();
        assert_eq!(
            arguments.iter().collect::<Vec<_>>(),
            ["-install_name", "@rpath/libfoo.dylib", "-rpath", "@loader_path"]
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
        let nested = response_file(&format!("{} {}", response_reference(&empty), response_reference(&values)));
        let arguments = Arguments::from_strings(&["-rpath", &format!("@{}", nested.display())]).unwrap();
        assert_eq!(arguments.iter().collect::<Vec<_>>(), ["-rpath", "chosen", "-rpath", "second"]);
        // A process handoff is already expanded. It must neither re-open a
        // response file nor reinterpret an unreadable special path spelling.
        let serialized =
            arguments.iter().chain(["@loader_path"]).flat_map(|s| s.bytes().chain([0])).collect::<Vec<_>>();
        std::fs::write(&values, "changed").unwrap();
        let restored = Arguments::from_expanded(None, serialized).unwrap();
        assert_eq!(restored.iter().collect::<Vec<_>>(), ["-rpath", "chosen", "-rpath", "second", "@loader_path"]);
        for file in [values, empty, nested] {
            std::fs::remove_file(file).unwrap();
        }
    }
    #[test]
    fn literal_value_that_looks_like_a_flag_does_not_consume_another_value() {
        let path = response_file("input.o");
        let reference = format!("@{}", path.display());
        let arguments = Arguments::from_strings(&["-rpath", "-rpath", &reference]).unwrap();
        assert_eq!(arguments.iter().collect::<Vec<_>>(), ["-rpath", "-rpath", "input.o"]);
        std::fs::remove_file(path).unwrap();
    }
    #[test]
    fn file_names_after_the_option_separator_do_not_suppress_response_expansion() {
        let path = response_file("input.o");
        let reference = format!("@{}", path.display());
        let arguments = Arguments::from_strings(&["--", "-rpath", &reference]).unwrap();
        assert_eq!(arguments.iter().collect::<Vec<_>>(), ["--", "-rpath", "input.o"]);
        let separator = response_file("--");
        let separator_reference = format!("@{}", separator.display());
        let arguments = Arguments::from_strings(&[&separator_reference, "-rpath", &reference]).unwrap();
        assert_eq!(arguments.iter().collect::<Vec<_>>(), ["--", "-rpath", "input.o"]);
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
        let spans = arguments.push_proc_cmdline(b"bald\0first\0\0last\0".to_vec()).unwrap();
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
        assert_eq!(arguments.program(), Some(std::ffi::OsStr::new("/tools/wasm-ld")));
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
