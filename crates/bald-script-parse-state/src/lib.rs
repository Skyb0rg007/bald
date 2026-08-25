pub use bald_script_sections::*;
pub use bald_version_script::Pattern;

/// One `INPUT(...)`/`GROUP(...)` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptInput {
    pub path: String,
    pub as_needed: bool,
}

/// One `NOCROSSREFS` / `NOCROSSREFS_TO` command: output sections that must
/// not reference each other, which is how an OVERLAY says that only one of
/// its members is resident at a time.
#[derive(Debug, Clone)]
pub struct NoCrossRefs {
    /// `NOCROSSREFS_TO`: only references *to* the first section are an
    /// error, and only from the rest.
    pub to_only: bool,
    pub sections: Vec<String>,
}

/// Callback used to load a file named by an `INCLUDE` command.
pub type IncludeLoader<'a> = dyn Fn(&str) -> Result<String, String> + 'a;

/// A parsed linker script.
#[derive(Debug, Default)]
pub struct ParsedScript {
    /// `ENTRY(symbol)`.
    pub entry: Option<String>,
    /// `OUTPUT_FORMAT(...)`: the format the script was written for.
    pub output_format: Option<String>,
    /// `OUTPUT("name")`: where to write, when `-o` did not say.
    pub output: Option<String>,
    /// `STARTUP(file)`: an input file, placed before every other.
    pub startup: Option<String>,
    /// `EXTERN(sym ...)`: undefined references the link must satisfy.
    pub externs: Vec<String>,
    /// `FORCE_COMMON_ALLOCATION`: allocate commons even under `-r`.
    pub force_common: bool,
    /// `INHIBIT_COMMON_ALLOCATION`: the spelling of `--no-define-common`
    /// that lives in a script.
    pub inhibit_common: bool,
    /// The body of each `VERSION { ... }` command, verbatim: it is the
    /// version-script grammar, which `bald_version_script` already reads.
    pub version: Vec<String>,
    /// `NOCROSSREFS` groups the link must check.
    pub no_cross_refs: Vec<NoCrossRefs>,
    /// `INPUT`/`GROUP` file lists, in order.
    pub inputs: Vec<ScriptInput>,
    /// `SEARCH_DIR(...)` paths.
    pub search_dirs: Vec<String>,
    pub sections: Option<Sections>,
}

impl Acc {
    pub fn finish(mut self, mut st: State) -> Result<ParsedScript, String> {
        self.script.no_cross_refs.append(&mut st.no_cross_refs);
        // An INSERT script adds sections to a layout it does not own, so it
        // cannot give one an address, a region or a load address of its own.
        if self.insert.is_some() {
            for cmd in &self.commands {
                if let Command::Output(os) = cmd
                    && (os.has_fixed_addr()
                        || os.region.is_some()
                        || os.lma_region.is_some()
                        || os.at.is_some())
                {
                    return Err(format!(
                        "{}: an INSERT script cannot place a section itself — the \
                         sections around it are placed by the linker",
                        os.name
                    ));
                }
            }
        }
        // A `:name` on a section is only meaningful against a PHDRS command,
        // and only for a segment that command declares. Both are cheap to
        // check here, and silently ignoring either would leave a section out
        // of every segment.
        for cmd in &self.commands {
            if let Command::Output(os) = cmd {
                for name in &os.phdrs {
                    if self.phdrs.is_empty() {
                        return Err(format!(
                            "{}: `:{name}` needs a PHDRS command declaring the segments",
                            os.name
                        ));
                    }
                    if !self.phdrs.iter().any(|d| &d.name == name) {
                        return Err(format!("{}: no PHDRS segment `{name}`", os.name));
                    }
                }
            }
        }
        for (_, target) in &self.aliases {
            if !self.regions.iter().any(|r| &r.name == target) {
                return Err(format!("REGION_ALIAS: no memory region `{target}`"));
            }
        }
        if self.saw_sections {
            self.script.sections = Some(Sections::from_parsed(
                self.commands,
                st.spec_flags,
                self.insert,
                self.regions,
                self.aliases,
                self.phdrs,
            ));
        } else if !self.commands.is_empty() {
            // Assignments and nothing else: a script that only defines
            // symbols. Nothing is placed, so it behaves like an INSERT with
            // no anchor — the layout is the linker's, and the values come
            // from the walk over it.
            self.script.sections = Some(Sections::from_parsed(
                self.commands,
                st.spec_flags,
                Some(Insert {
                    after: true,
                    section: String::new(),
                }),
                self.regions,
                self.aliases,
                self.phdrs,
            ));
        } else if !self.regions.is_empty() || !self.phdrs.is_empty() {
            return Err(
                "a MEMORY or PHDRS command without a SECTIONS command places nothing".to_string(),
            );
        }
        Ok(self.script)
    }
}

/// The `SHF_` names `INPUT_SECTION_FLAGS` can test.
pub fn section_flag(name: &str) -> Option<u64> {
    Some(match name {
        "SHF_WRITE" => 0x1,
        "SHF_ALLOC" => 0x2,
        "SHF_EXECINSTR" => 0x4,
        "SHF_MERGE" => 0x10,
        "SHF_STRINGS" => 0x20,
        "SHF_INFO_LINK" => 0x40,
        "SHF_LINK_ORDER" => 0x80,
        "SHF_OS_NONCONFORMING" => 0x100,
        "SHF_GROUP" => 0x200,
        "SHF_TLS" => 0x400,
        "SHF_COMPRESSED" => 0x800,
        "SHF_EXCLUDE" => 0x8000_0000,
        _ => return None,
    })
}

/// The segment types PHDRS can name, plus the `N` and `0xN` numeric forms
/// the gABI leaves open.
pub fn phdr_type(name: &str) -> Option<u32> {
    Some(match name {
        "PT_NULL" => 0,
        "PT_LOAD" => 1,
        "PT_DYNAMIC" => 2,
        "PT_INTERP" => 3,
        "PT_NOTE" => 4,
        "PT_SHLIB" => 5,
        "PT_PHDR" => 6,
        "PT_TLS" => 7,
        "PT_GNU_EH_FRAME" => 0x6474_e550,
        "PT_GNU_STACK" => 0x6474_e551,
        "PT_GNU_RELRO" => 0x6474_e552,
        "PT_GNU_PROPERTY" => 0x6474_e553,
        n => {
            let (text, radix) = match n.strip_prefix("0x").or_else(|| n.strip_prefix("0X")) {
                Some(hex) => (hex, 16),
                None => (n, 10),
            };
            u32::from_str_radix(text, radix).ok()?
        }
    })
}

/// Characters a *pattern* word may contain: everything a filename or section
/// glob needs, stopping only at the punctuation the grammar reserves.
pub fn pattern_char(b: u8) -> bool {
    !b.is_ascii_whitespace()
        && !matches!(
            b,
            b'(' | b')' | b'{' | b'}' | b';' | b',' | b'=' | b':' | b'"'
        )
}

/// Characters an *expression* identifier may contain. `-` and `*` are
/// operators here, which is the whole reason the scanner has two modes.
pub fn ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'$' | b'\\')
}

pub struct Parser<'a> {
    pub src: &'a [u8],
    pub pos: usize,
    /// Counters and flags shared with every INCLUDEd sub-parser: input specs
    /// keep one document order across files, and so do assignments.
    pub st: &'a mut State,
    /// How to read an INCLUDEd file. None refuses INCLUDE, which is what a
    /// caller with no filesystem to resolve against wants.
    pub load: Option<&'a IncludeLoader<'a>>,
    /// This parser is an INCLUDE inside a SECTIONS block: its commands end
    /// with the file, not with a closing brace.
    pub include_eof: bool,
}

#[derive(Default)]
pub struct State {
    /// `NOCROSSREFS` groups an OVERLAY asked for, collected where the
    /// overlay is parsed and merged into the script at the end.
    pub no_cross_refs: Vec<NoCrossRefs>,
    pub rank: u32,
    pub next_assign_id: u32,
    pub next_data_id: u32,
    pub next_overlay_id: u32,
    pub spec_flags: Vec<(bool, SortKind)>,
}

/// Everything a script accumulates, so an INCLUDEd file adds to the same
/// accumulators as the file that included it.
#[derive(Default)]
pub struct Acc {
    pub script: ParsedScript,
    pub commands: Vec<Command>,
    pub insert: Option<Insert>,
    pub regions: Vec<MemoryRegion>,
    pub phdrs: Vec<PhdrDecl>,
    /// `REGION_ALIAS("alias", "region")` pairs.
    pub aliases: Vec<(String, String)>,
    pub saw_sections: bool,
}

impl<'a> Parser<'a> {
    pub fn skip_ws(&mut self) {
        loop {
            while self.pos < self.src.len() && self.src[self.pos].is_ascii_whitespace() {
                self.pos += 1;
            }
            if self.src[self.pos..].starts_with(b"/*") {
                match self.src[self.pos + 2..].windows(2).position(|w| w == b"*/") {
                    Some(i) => self.pos += 2 + i + 2,
                    None => self.pos = self.src.len(),
                }
                continue;
            }
            // Not ld's, but every hand-written script picks it up sooner or
            // later and a `#` line is unambiguous at statement level.
            if self.src.get(self.pos) == Some(&b'#') {
                while self.pos < self.src.len() && self.src[self.pos] != b'\n' {
                    self.pos += 1;
                }
                continue;
            }
            return;
        }
    }

    pub fn eof(&mut self) -> bool {
        self.skip_ws();
        self.pos >= self.src.len()
    }

    pub fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.src.get(self.pos).copied()
    }

    /// Consume `s` if it is next. Callers must try longer operators first.
    pub fn eat(&mut self, s: &str) -> bool {
        self.skip_ws();
        if self.src[self.pos..].starts_with(s.as_bytes()) {
            self.pos += s.len();
            true
        } else {
            false
        }
    }

    pub fn expect(&mut self, s: &str) -> Result<(), String> {
        if self.eat(s) {
            Ok(())
        } else {
            Err(format!("expected `{s}` {}", self.here()))
        }
    }

    /// A short "at line N, near ..." for error messages.
    pub fn here(&self) -> String {
        let line = 1 + self.src[..self.pos.min(self.src.len())]
            .iter()
            .filter(|&&b| b == b'\n')
            .count();
        let rest = &self.src[self.pos.min(self.src.len())..];
        let n = rest.len().min(24);
        let near = String::from_utf8_lossy(&rest[..n]);
        let near = near.split('\n').next().unwrap_or("");
        if near.is_empty() {
            format!("at line {line}, at end of script")
        } else {
            format!("at line {line}, near `{near}`")
        }
    }

    /// A pattern-mode word: a filename glob, a section glob, or a keyword.
    pub fn word(&mut self) -> Result<String, String> {
        self.skip_ws();
        if self.peek() == Some(b'"') {
            return self.string();
        }
        let start = self.pos;
        while self.pos < self.src.len() && pattern_char(self.src[self.pos]) {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(format!("expected a name {}", self.here()));
        }
        Ok(String::from_utf8_lossy(&self.src[start..self.pos]).into_owned())
    }

    /// An expression-mode identifier (or the location counter, `.`).
    pub fn ident(&mut self) -> Result<String, String> {
        self.skip_ws();
        if self.peek() == Some(b'"') {
            return self.string();
        }
        let start = self.pos;
        while self.pos < self.src.len() && ident_char(self.src[self.pos]) {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(format!("expected a symbol name {}", self.here()));
        }
        Ok(String::from_utf8_lossy(&self.src[start..self.pos]).into_owned())
    }

    pub fn string(&mut self) -> Result<String, String> {
        self.expect("\"")?;
        let start = self.pos;
        while self.pos < self.src.len() && self.src[self.pos] != b'"' {
            self.pos += 1;
        }
        let s = String::from_utf8_lossy(&self.src[start..self.pos]).into_owned();
        self.expect("\"")?;
        Ok(s)
    }
}
