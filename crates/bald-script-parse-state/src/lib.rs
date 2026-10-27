use bald_script_name_lex::{self as gnu_name, EXPRESSION, SCRIPT, WILD};
use rustc_hash::FxHashMap;

use bald_script_decls::{Insert, MemoryRegion, PhdrDecl};
use bald_script_sections::{Command, InputSpec, InputSpecId, OutputSection, SecCommand, Sections};
use bald_script_sort_kind::{FileSort, SortKind};
use bald_script_types::{IncludeLoader, NoCrossRefs, Script};

static COMMENT_END: std::sync::LazyLock<memchr::memmem::Finder<'static>> =
    std::sync::LazyLock::new(|| memchr::memmem::Finder::new(b"*/"));

// Short comments keep the scalar search and never initialize the SIMD finder.
#[inline]
fn comment_end(bytes: &[u8]) -> Option<usize> {
    const PREFIX: usize = 256;
    let prefix = bytes.len().min(PREFIX + 1);
    if let Some(at) = bytes[..prefix].windows(2).position(|w| w == b"*/") {
        return Some(at);
    }
    if bytes.len() <= PREFIX + 1 {
        return None;
    }
    // Retain the prefix's last byte so a terminator crossing the boundary
    // is searched exactly once.
    long_comment_end(&bytes[PREFIX..]).map(|at| PREFIX + at)
}

#[cold]
#[inline(never)]
fn long_comment_end(bytes: &[u8]) -> Option<usize> {
    COMMENT_END.find(bytes)
}

pub type Result<T> = std::result::Result<T, bald_error::Diagnostic>;

impl State {
    /// Eager consumers (selectors and FILL) create GNU regions during parsing.
    /// Ordinary expressions must leave this until their evaluation phase.
    #[inline(always)]
    pub fn reference_region(&mut self, name: &bald_script_name::Name) {
        if self.lld {
            return;
        }
        let index = self.last_region_reference;
        if let Some(region) = self.fill_regions.get(index) {
            let next = index + 1;
            if self
                .fill_regions
                .get(next)
                .is_some_and(|region| region.name == *name)
            {
                self.last_region_reference = next;
                return;
            }
            if region.name == *name {
                return;
            }
        } else if let Some((alias, _)) = self.fill_aliases.get(!index) {
            if alias == name {
                return;
            }
            let next = (!index) + 1;
            if self
                .fill_aliases
                .get(next)
                .is_some_and(|(alias, _)| alias == name)
            {
                self.last_region_reference = !next;
                return;
            }
        }
        self.find_region_reference(name);
    }
    fn find_region_reference(&mut self, name: &bald_script_name::Name) {
        if let Some(index) = self
            .fill_regions
            .iter()
            .position(|region| region.name == *name)
        {
            self.last_region_reference = index;
            return;
        }
        if let Some(index) = self
            .fill_aliases
            .iter()
            .position(|(alias, _)| alias == name)
        {
            self.last_region_reference = !index;
            return;
        }
        self.fill_regions.push(MemoryRegion::implicit(name.clone()));
        self.last_region_reference = self.fill_regions.len() - 1;
        self.has_implicit_regions = true;
        self.lex_warnings
            .push(format!("memory region `{name}` not declared"));
    }
}

impl Acc {
    pub fn include_implicit_regions(&mut self, state: &State) {
        if state.has_implicit_regions {
            for region in &state.fill_regions {
                if !self
                    .regions
                    .iter()
                    .any(|existing| existing.name == region.name)
                {
                    self.regions.push(region.clone());
                }
            }
        }
    }
    /// Bind aliases immediately: MEMORY redeclarations must see the same
    /// canonical region as the final layout, regardless of chain length.
    pub fn region_alias(
        &mut self,
        alias: bald_script_name::Name,
        target: bald_script_name::Name,
    ) -> Result<()> {
        if self.regions.iter().any(|region| region.name == alias) {
            return Err(format!("REGION_ALIAS: redefinition of memory region `{alias}`").into());
        }
        let canonical = if self.regions.iter().any(|region| region.name == target) {
            target.into_bytes().into_boxed_slice()
        } else if let Some(region) = self.aliases.get(target.as_bytes()) {
            region.clone()
        } else {
            return Err(
                format!("REGION_ALIAS: no memory region `{target}` for alias `{alias}`").into(),
            );
        };
        match self.aliases.entry(alias.into_bytes().into_boxed_slice()) {
            std::collections::hash_map::Entry::Vacant(slot) => {
                slot.insert(canonical);
                Ok(())
            }
            std::collections::hash_map::Entry::Occupied(slot) => Err(format!(
                "REGION_ALIAS: redefinition of memory region `{}`",
                String::from_utf8_lossy(slot.key())
            )
            .into()),
        }
    }

    pub fn finish(mut self, mut st: State) -> Result<Script> {
        self.include_implicit_regions(&st);
        self.script.invalid_input_target = st.unsupported_target_used;
        self.script.invalid_filename_token = st.invalid_filename_token;
        if let Some(error) = st.lex_error.take() {
            return Err(error);
        }
        self.script.no_cross_refs.append(&mut st.no_cross_refs);
        self.script.has_invalid_characters = st.invalid_script_token || st.invalid_filename_token;
        self.script.warnings.append(&mut st.lex_warnings);
        if let Some(entry) = st.entry.take() {
            self.script.entry = Some(entry);
        }
        let seed_unchanged = self.overwrite.is_empty();
        let command_count = self.commands.len();
        self.apply_overwrite(&mut st.spec_flags)?;
        self.keep_secure_plt_descriptions(&mut st.spec_flags);
        let seed_unchanged = seed_unchanged && command_count == self.commands.len();
        // INSERT address constraints depend on the actual output allocation
        // flags. Layout validates them once inputs have been binned.
        // A `:name` on a section is only meaningful against a PHDRS command,
        // and only for a segment that command declares. Both are cheap to
        // check here, and silently ignoring either would leave a section out
        // of every segment.
        for cmd in &self.commands {
            if let Command::Output(os) = cmd {
                for name in &os.phdrs {
                    let declared = self.phdrs.iter().any(|d| &d.name == name);
                    // `:NONE`, undeclared, puts the section in no segment.
                    if name == "NONE" && !declared {
                        continue;
                    }
                    // An INSERT script may name the segments of a full
                    // script read after it; the arguments check the
                    // script that is left without one.
                    if self.phdrs.is_empty() && !self.inserts.is_empty() {
                        continue;
                    }
                    if self.phdrs.is_empty() {
                        return Err(format!(
                            "{}: `:{name}` needs a PHDRS command declaring the segments",
                            os.name
                        )
                        .into());
                    }
                    if !declared {
                        return Err(format!("{}: no PHDRS segment `{name}`", os.name).into());
                    }
                }
            }
        }
        // MEMORY without SECTIONS lays the image out as an empty SECTIONS
        // command would: every section an orphan, placed in the regions by
        // their attributes, as GNU ld does.
        let memory_only = !self.saw_sections && !self.regions.is_empty();
        if self.saw_sections || memory_only || !self.commands.is_empty() {
            // Assignments without SECTIONS: a script that only defines
            // symbols. Nothing is placed, so it behaves like an INSERT with
            // no anchor — the layout is the linker's, and the values come
            // from the walk over it.
            let inserts = if self.saw_sections || memory_only {
                self.inserts
            } else {
                vec![Insert {
                    after: true,
                    section: Default::default(),
                    end: self.commands.len(),
                }]
            };
            let mut sections = Sections::from_parsed(
                self.commands,
                st.spec_flags,
                inserts,
                self.regions,
                self.aliases
                    .into_iter()
                    .map(|(alias, target)| (alias.into_vec().into(), target.into_vec().into()))
                    .collect(),
                self.phdrs,
            );
            // Removed/replaced bodies may have contained an explicit override.
            if seed_unchanged {
                sections.seed_assignments(st.overlay_selection);
            }
            sections.lld = st.lld;
            sections.check_assignment_arithmetic = st.check_assignment_arithmetic;
            if self.sane_expr {
                sections.set_sane_expr();
            }
            self.script.sections = Some(sections);
        } else if !self.phdrs.is_empty() {
            // GNU ld: "no sections assigned to phdrs".
            return Err("a PHDRS command without a SECTIONS command places nothing".into());
        }
        Ok(self.script)
    }
}

impl Acc {
    /// Put `OVERWRITE_SECTIONS` descriptions in place: each replaces the
    /// SECTIONS description of its name, where that one stood, or — with no
    /// SECTIONS command — joins the built-in layout as its own description.
    fn apply_overwrite(&mut self, spec_flags: &mut Vec<(bool, SortKind, FileSort)>) -> Result<()> {
        if self.overwrite.is_empty() {
            return Ok(());
        }
        if !self.inserts.is_empty() {
            return Err("OVERWRITE_SECTIONS cannot be combined with INSERT".into());
        }
        for mut output in std::mem::take(&mut self.overwrite) {
            output.overwrite = true;
            if !self.saw_sections {
                self.commands.push(Command::Output(output));
                continue;
            }
            let replaced = self.commands.iter_mut().find_map(|command| match command {
                Command::Output(existing)
                    if !existing.overwrite_orphan && existing.name == output.name =>
                {
                    Some(existing)
                }
                Command::Assign(_)
                | Command::Output(_)
                | Command::Discard(_)
                | Command::Assert(..) => None,
            });
            if let Some(existing) = replaced {
                output.overwrite_orphan = existing.overwrite_orphan;
                *existing = output;
            } else {
                output.overwrite_orphan = true;
                self.commands.push(Command::Output(output));
            }
        }
        // The replaced descriptions' specs are gone and the new ones were
        // numbered after everything: number them again in document order.
        self.renumber_specs(spec_flags);
        Ok(())
    }

    /// GNU's ppc32 scripts describe `.got` and `.plt` twice as `SPECIAL`,
    /// once for each PLT ABI, and ld drops the pair the link does not use.
    /// bald links the secure PLT, whose pair comes first.
    fn keep_secure_plt_descriptions(&mut self, spec_flags: &mut Vec<(bool, SortKind, FileSort)>) {
        let mut seen: Vec<bald_script_name::Name> = Vec::new();
        let before = self.commands.len();
        self.commands.retain(|command| match command {
            Command::Output(output) if output.special => {
                let again = seen.contains(&output.name);
                seen.push(output.name.clone());
                !again
            }
            Command::Assign(_) | Command::Output(_) | Command::Discard(_) | Command::Assert(..) => {
                true
            }
        });
        if self.commands.len() != before {
            self.renumber_specs(spec_flags);
        }
    }

    /// Number the input specs again in document order, after commands were
    /// replaced or removed.
    fn renumber_specs(&mut self, spec_flags: &mut Vec<(bool, SortKind, FileSort)>) {
        let old = std::mem::take(spec_flags);
        let mut renumber = |spec: &mut InputSpec| {
            spec_flags.push(old[spec.rank.index()]);
            spec.rank = InputSpecId::from_usize_unchecked(spec_flags.len() - 1);
        };
        for command in &mut self.commands {
            match command {
                Command::Output(output) => {
                    for item in &mut output.body {
                        if let SecCommand::Input(spec) = item {
                            renumber(spec);
                        }
                    }
                }
                Command::Discard(specs) => specs.iter_mut().for_each(&mut renumber),
                Command::Assign(_) | Command::Assert(..) => {}
            }
        }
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
        "PT_GNU_SFRAME" => 0x6474_e554,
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
fn pattern_char(b: u8) -> bool {
    !(b.is_ascii_whitespace() || b == 0x0b)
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
    /// An output address may be followed by `(INFO)` or another section type.
    pub output_address: bool,
}

#[derive(Default)]
pub struct State {
    /// Page options in force when the script is read; unset fill constants are zero.
    pub pages: (Option<u64>, Option<u64>),
    /// Effective target default used by section TYPE, which evaluates after options.
    pub default_max_page_size: u64,
    pub fill_regions: Vec<MemoryRegion>,
    pub has_implicit_regions: bool,
    /// Last region index (or bitwise-not alias index), and a next-region hint.
    pub last_region_reference: usize,
    /// Linking scripts bind LLD region queries immediately; standalone --defsym
    /// parsing still defers those names to the script environment.
    pub validate_memory_regions: bool,
    pub fill_aliases: Vec<(bald_script_name::Name, bald_script_name::Name)>,
    /// An arithmetic operator needs the reference pre-placement diagnostic pass.
    pub check_assignment_arithmetic: bool,
    pub lld: bool,
    pub unsupported_target: bool,
    pub unsupported_target_used: bool,
    pub invalid_filename_token: bool,
    /// The scanner skipped invalid script syntax, independently of warnings.
    pub invalid_script_token: bool,
    /// Deferred scanner error, checked even when a caller reaches EOF.
    pub lex_error: Option<bald_error::Diagnostic>,
    pub lex_warnings: Vec<String>,
    /// Active INCLUDE nesting, shared by nested parsers.
    pub include_depth: usize,
    /// `TARGET(binary)` is in force: the files INPUT and GROUP name next
    /// are data, as `-b binary` makes them.
    pub binary_inputs: bool,
    /// The last `ENTRY(symbol)`, at top level or inside SECTIONS, where GNU
    /// ld takes it too.
    pub entry: Option<bald_script_name::Name>,
    /// `NOCROSSREFS` groups an OVERLAY asked for, collected where the
    /// overlay is parsed and merged into the script at the end.
    pub no_cross_refs: Vec<NoCrossRefs>,
    pub rank: u32,
    pub next_assign_id: u32,
    pub overlay_selection: bald_script_assignments::parsed::Parsed,
    pub next_data_id: u32,
    pub next_overlay_id: u32,
    pub spec_flags: Vec<(bool, SortKind, FileSort)>,
    /// `--enable-linker-version` preceded the script: `LINKER_VERSION`
    /// writes the linker's version string rather than nothing.
    pub linker_version: bool,
    /// How deeply the expression being parsed nests right now.
    pub expr_depth: u32,
}

/// Everything a script accumulates, so an INCLUDEd file adds to the same
/// accumulators as the file that included it.
#[derive(Default)]
pub struct Acc {
    pub script: Script,
    pub commands: Vec<Command>,
    pub inserts: Vec<Insert>,
    pub regions: Vec<MemoryRegion>,
    pub phdrs: Vec<PhdrDecl>,
    /// `REGION_ALIAS("alias", "region")` pairs.
    pub aliases: FxHashMap<Box<[u8]>, Box<[u8]>>,
    pub saw_sections: bool,
    /// `LD_FEATURE("SANE_EXPR")`.
    pub sane_expr: bool,
    /// `OVERWRITE_SECTIONS` descriptions, in order.
    pub overwrite: Vec<Box<OutputSection>>,
}

impl<'a> Parser<'a> {
    #[inline]
    pub fn skip_ws(&mut self) {
        if self.src.get(self.pos).is_some_and(|byte| {
            !(byte.is_ascii_whitespace() || *byte == 0x0b) && !matches!(*byte, b'/' | b'#')
        }) {
            return;
        }
        self.skip_ws_and_comments();
    }

    fn skip_ws_and_comments(&mut self) {
        loop {
            while self.pos < self.src.len()
                && (self.src[self.pos].is_ascii_whitespace() || self.src[self.pos] == 0x0b)
            {
                self.pos += 1;
            }
            if self.src[self.pos..].starts_with(b"/*") {
                match comment_end(&self.src[self.pos + 2..]) {
                    Some(i) => self.pos += 2 + i + 2,
                    None => {
                        self.st.lex_error.get_or_insert_with(|| {
                            bald_error::Diagnostic::at(
                                bald_error::ErrorKind::MalformedInput,
                                self.pos,
                                "unclosed comment (unterminated comment in linker script)",
                            )
                        });
                        self.pos = self.src.len();
                    }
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

    pub fn expect(&mut self, s: &str) -> Result<()> {
        if self.eat(s) {
            Ok(())
        } else {
            Err(self.expected(&format!("`{s}`")))
        }
    }

    fn expected(&self, what: &str) -> bald_error::Diagnostic {
        bald_error::Diagnostic::at(
            bald_error::ErrorKind::MalformedInput,
            self.pos,
            format!("expected {what} {}", self.here()),
        )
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
    pub fn word(&mut self) -> Result<String> {
        self.token(pattern_char, "a name")
    }

    /// GNU MEMORY attributes tokenize each unquoted `!` separately.
    pub fn attribute_word(&mut self) -> Result<String> {
        self.token(|b| pattern_char(b) && b != b'!', "MEMORY attributes")
    }
    pub fn wild_word(&mut self) -> Result<String> {
        String::from_utf8(self.wild_slice()?.to_vec())
            .map_err(|_| "non-UTF-8 symbol or string in linker script".into())
    }
    /// Borrow the existing filename token; compiled patterns own their storage.
    pub fn wild_slice(&mut self) -> Result<&'a [u8]> {
        self.scan_token::<false>(|b| pattern_char(b) || b == b':', "a name")
    }
    /// [`Parser::word_bytes`] for a section pattern in a sort wrapper.
    pub fn pattern_bytes(&mut self) -> Result<bald_script_name::Name> {
        Ok(self.scan_token::<false>(pattern_char, "a name")?.into())
    }
    /// An expression-mode identifier (or the location counter, `.`).
    pub fn ident(&mut self) -> Result<String> {
        self.token(ident_char, "a symbol name")
    }

    pub fn symbol_name(&mut self) -> Result<bald_script_name::Name> {
        self.token_bytes(ident_char, "a symbol name")
            .map(Into::into)
    }
    pub fn optional_ident(&mut self) -> Result<Option<String>> {
        self.skip_ws();
        if self.src.get(self.pos) == Some(&b'"') {
            let save = self.pos;
            let bytes = self.quoted_bytes()?;
            return match std::str::from_utf8(bytes) {
                Ok(text) => Ok(Some(text.to_owned())),
                Err(_) => {
                    self.pos = save;
                    Ok(None)
                }
            };
        }
        if self
            .src
            .get(self.pos)
            .is_some_and(|&b| b == b'"' || ident_char(b))
        {
            self.ident().map(Some)
        } else {
            Ok(None)
        }
    }

    /// [`Parser::optional_ident`] where a statement starts, the name an
    /// assignment there gives: GNU ld's lexer keeps `-` in it (`a-b = 1`
    /// assigns `a-b`); only in an expression is `-` an operator. A `-` just
    /// before `=` is the `-=` operator.
    pub fn optional_statement_name(&mut self) -> Result<Option<bald_script_name::Name>> {
        self.skip_ws();
        if self.peek() == Some(b'"') {
            return self.quoted_bytes().map(|name| Some(name.into()));
        }
        let start = self.pos;
        let mut end = start;
        while end < self.src.len() && (ident_char(self.src[end]) || self.src[end] == b'-') {
            end += 1;
        }
        if end > start + 1 && self.src[end - 1] == b'-' && self.src.get(end) == Some(&b'=') {
            end -= 1;
        }
        if end == start || self.src[start] == b'-' {
            return Ok(None);
        }
        self.pos = end;
        Ok(Some(self.src[start..end].into()))
    }

    /// GNU query names retain `-`, `+`, `,` and `:` (e.g. `.note.gnu.build-id`).
    pub fn section_name(&mut self) -> Result<String> {
        self.section_bytes().and_then(|name| {
            String::from_utf8(name.into_bytes())
                .map_err(|_| "non-UTF-8 symbol or string in linker script".into())
        })
    }
    #[inline]
    pub fn section_bytes(&mut self) -> Result<bald_script_name::Name> {
        if !self.st.lld {
            return self.gnu_name_bytes::<false, false, SCRIPT>();
        }
        self.script_name_bytes()
    }
    pub fn flag_word(&mut self) -> Result<bald_script_name::Name> {
        self.token_bytes(|byte| pattern_char(byte) && byte != b'&', "a section flag")
            .map(Into::into)
    }
    pub fn word_bytes(&mut self) -> Result<bald_script_name::Name> {
        self.token_bytes(pattern_char, "a name").map(Into::into)
    }
    #[inline]
    fn gnu_name_bytes<const QUOTED: bool, const INCLUDE: bool, const AFTER: u8>(
        &mut self,
    ) -> Result<bald_script_name::Name> {
        self.skip_gnu_name_noise::<SCRIPT>();
        let first = self.src.get(self.pos).copied();
        let name = if first == Some(b'"') {
            self.quoted_bytes()?.into()
        } else {
            if QUOTED || !first.is_some_and(gnu_name::first) {
                return Err(gnu_error("expected a GNU script name"));
            }
            let start = self.pos;
            while self
                .src
                .get(self.pos)
                .is_some_and(|&byte| gnu_name::rest(byte))
            {
                self.pos += 1;
            }
            let token = &self.src[start..self.pos];
            if gnu_name::operator_or_number(token)
                || (gnu_name::keyword(token) && !(INCLUDE && token == b"INCLUDE"))
            {
                return Err(gnu_error(
                    "expected a GNU script name, not an operator or number",
                ));
            }
            token.into()
        };
        self.skip_gnu_name_noise::<AFTER>();
        Ok(name)
    }
    #[inline]
    fn skip_gnu_name_noise<const AFTER: u8>(&mut self) {
        self.skip_ws();
        if gnu_name::invalid_in::<AFTER>(&self.src[self.pos..]) {
            self.skip_gnu_name_noise_slow::<AFTER>();
        }
    }
    #[cold]
    #[inline(never)]
    fn skip_gnu_name_noise_slow<const AFTER: u8>(&mut self) {
        loop {
            self.st.invalid_script_token = true;
            let warning = gnu_name::ignored_warning(self.src[self.pos]);
            self.st.lex_warnings.push(warning);
            self.pos += 1;
            self.skip_ws();
            if !gnu_name::invalid_in::<AFTER>(&self.src[self.pos..]) {
                break;
            }
        }
    }
    #[inline]
    pub fn script_name_is_quoted(&mut self) -> bool {
        if self.st.lld {
            self.skip_ws();
        } else {
            self.skip_gnu_name_noise::<SCRIPT>();
        }
        self.src.get(self.pos) == Some(&b'"')
    }
    #[inline]
    pub fn region_alias_name(&mut self) -> Result<bald_script_name::Name> {
        if self.st.lld {
            self.script_name_bytes()
        } else {
            self.gnu_name_bytes::<true, false, SCRIPT>()
        }
    }
    /// Borrow the command probe; the committed AST name is read once afterward.
    pub fn command_bytes(&mut self) -> Result<&'a [u8]> {
        if self.st.lld {
            self.lld_script_token()
        } else {
            self.token_bytes(pattern_char, "a name")
        }
    }
    pub fn script_name_bytes(&mut self) -> Result<bald_script_name::Name> {
        if self.st.lld {
            self.lld_script_token().map(Into::into)
        } else {
            self.section_bytes()
        }
    }
    /// LLD SCRIPT tokens keep attached comment spellings; # bounds a token.
    fn lld_script_token(&mut self) -> Result<&'a [u8]> {
        self.peek().ok_or("expected a script name")?;
        if self.peek() == Some(b'"') {
            return self.quoted_bytes();
        }
        let start = self.pos;
        let assignment = gnu_name::lld_assignment_len(&self.src[start..]);
        if assignment != 0 {
            self.pos += assignment;
        } else {
            while self
                .src
                .get(self.pos)
                .is_some_and(|&byte| gnu_name::lld_script(byte))
            {
                self.pos += 1;
            }
            if self.pos == start {
                self.pos += 1;
            }
        }
        Ok(&self.src[start..self.pos])
    }
    #[inline]
    pub fn memory_name(&mut self) -> Result<bald_script_name::Name> {
        if self.st.lld {
            self.declaration_name()
        } else {
            self.gnu_name_bytes::<false, true, SCRIPT>()
        }
    }
    #[inline]
    pub fn output_name(&mut self) -> Result<bald_script_name::Name> {
        if self.st.lld {
            self.script_name_bytes()
        } else {
            self.gnu_name_bytes::<false, false, EXPRESSION>()
        }
    }
    #[inline]
    pub fn overlay_member_name(&mut self) -> Result<bald_script_name::Name> {
        if self.st.lld {
            self.script_name_bytes()
        } else {
            self.gnu_name_bytes::<false, false, WILD>()
        }
    }
    /// GNU unquotes declarations; LLD keeps the declaration token's quotes.
    #[inline]
    pub fn declaration_name(&mut self) -> Result<bald_script_name::Name> {
        if !self.st.lld {
            return self.gnu_name_bytes::<false, false, EXPRESSION>();
        }
        self.skip_ws();
        let start = self.pos;
        if self.src.get(start) == Some(&b'"') {
            self.quoted_bytes()?;
            return Ok(self.src[start..self.pos].into());
        }
        self.script_name_bytes()
    }
    /// Probe an unquoted keyword without allocating a temporary name.
    pub fn unquoted_word_is(&mut self, word: &str) -> bool {
        self.token_bytes(pattern_char, "a name")
            .is_ok_and(|bytes| bytes == word.as_bytes() && self.src[self.pos - 1] != b'"')
    }
    /// A quoted string, or a run of bytes `accept` allows.
    fn token(&mut self, accept: impl Fn(u8) -> bool, what: &str) -> Result<String> {
        self.token_bytes(accept, what).and_then(|bytes| {
            std::str::from_utf8(bytes)
                .map(str::to_owned)
                .map_err(|_| "non-UTF-8 symbol or string in linker script".into())
        })
    }
    fn token_bytes(&mut self, accept: impl Fn(u8) -> bool, what: &str) -> Result<&'a [u8]> {
        self.scan_token::<true>(accept, what)
    }
    /// `COMMENTS`: an in-token `/*` opens a comment (GNU and LLD patterns: no).
    fn scan_token<const COMMENTS: bool>(
        &mut self,
        accept: impl Fn(u8) -> bool,
        what: &str,
    ) -> Result<&'a [u8]> {
        if self.peek() == Some(b'"') {
            return self.quoted_bytes();
        }
        let start = self.pos;
        let mut scan_classes = true;
        while self.pos < self.src.len()
            && accept(self.src[self.pos])
            && !(COMMENTS && self.src[self.pos..].starts_with(b"/*"))
        {
            if self.src[self.pos] == b'[' && scan_classes {
                if let Some(len) = bald_symbol_pattern::character_class_len(&self.src[self.pos..]) {
                    self.pos += len;
                    continue;
                }
                // Keep malformed bracket runs linear in their input size.
                scan_classes = false;
            }
            self.pos += 1;
        }
        if self.pos == start {
            return Err(self.expected(what));
        }
        Ok(&self.src[start..self.pos])
    }
    /// Filename token for directory and input-list directives.
    pub fn script_filename(&mut self) -> Result<std::path::PathBuf> {
        self.skip_file_noise();
        let first = self.peek();
        if !self.st.lld
            && matches!(
                first,
                Some(b',' | b'=' | b':' | b';' | b'{' | b'}' | b'[' | b']')
            )
        {
            return Err(self.expected("a filename"));
        }
        if self.st.lld && matches!(first, Some(b',' | b';' | b'{' | b'}')) {
            self.pos += 1;
            return bald_script_text::native_path(&self.src[self.pos - 1..self.pos])
                .map_err(Into::into);
        }
        if self.st.lld && first.is_some_and(|byte| !byte.is_ascii()) {
            return self.file_word();
        }
        let lld = self.st.lld;
        let bytes = self.token_bytes(
            |b| b.is_ascii() && (pattern_char(b) || matches!(b, b':' | b'=') || !lld && b == b','),
            "a filename",
        )?;
        bald_script_text::native_path(bytes).map_err(Into::into)
    }

    pub fn skip_file_noise(&mut self) {
        self.skip_ws();
        while !self.st.lld && self.src.get(self.pos).is_some_and(|byte| !byte.is_ascii()) {
            self.st.invalid_filename_token = true;
            self.st.lex_warnings.push(format!(
                "ignoring invalid filename byte 0x{:02x}",
                self.src[self.pos]
            ));
            self.pos += 1;
            self.skip_ws();
        }
    }
    pub fn file_word(&mut self) -> Result<std::path::PathBuf> {
        self.skip_file_noise();
        let bytes = if self.st.lld && self.src.get(self.pos).is_some_and(|byte| !byte.is_ascii()) {
            let start = self.pos;
            self.pos += 1;
            &self.src[start..self.pos]
        } else {
            self.token_bytes(
                |b| b.is_ascii() && (pattern_char(b) || b == b':'),
                "a filename",
            )?
        };
        bald_script_text::native_path(bytes).map_err(Into::into)
    }

    pub fn string(&mut self) -> Result<String> {
        self.quoted_bytes().and_then(|bytes| {
            std::str::from_utf8(bytes)
                .map(str::to_owned)
                .map_err(|_| "non-UTF-8 symbol or string in linker script".into())
        })
    }
    pub fn quoted_bytes(&mut self) -> Result<&'a [u8]> {
        self.expect("\"")?;
        let start = self.pos;
        while self.pos < self.src.len() && self.src[self.pos] != b'"' {
            self.pos += 1;
        }
        let s = &self.src[start..self.pos];
        self.expect("\"")?;
        Ok(s)
    }
}

/// ELF section types accepted by the GNU output-section TYPE attribute.
pub fn section_type(name: &str) -> Option<u32> {
    Some(match name {
        "SHT_NULL" => 0,
        "SHT_PROGBITS" => 1,
        "SHT_SYMTAB" => 2,
        "SHT_STRTAB" => 3,
        "SHT_RELA" => 4,
        "SHT_HASH" => 5,
        "SHT_DYNAMIC" => 6,
        "SHT_NOTE" => 7,
        "SHT_NOBITS" => 8,
        "SHT_REL" => 9,
        "SHT_SHLIB" => 10,
        "SHT_DYNSYM" => 11,
        "SHT_INIT_ARRAY" => 14,
        "SHT_FINI_ARRAY" => 15,
        "SHT_PREINIT_ARRAY" => 16,
        "SHT_GROUP" => 17,
        "SHT_SYMTAB_SHNDX" => 18,
        "SHT_RELR" => 19,
        _ => return None,
    })
}

/// `/DISCARD/ :` starts an output description after a trailer expression.
#[inline]
pub fn discard_trailer(source: &[u8]) -> bool {
    let Some(mut tail) = source.strip_prefix(b"/DISCARD/") else {
        return false;
    };
    loop {
        while tail
            .first()
            .is_some_and(|byte| byte.is_ascii_whitespace() || *byte == 0x0b)
        {
            tail = &tail[1..];
        }
        if let Some(comment) = tail.strip_prefix(b"/*") {
            let Some(end) = comment_end(comment) else {
                return false;
            };
            tail = &comment[end + 2..];
        } else if tail.starts_with(b"#") {
            let Some(end) = tail.iter().position(|byte| *byte == b'\n') else {
                return false;
            };
            tail = &tail[end + 1..];
        } else {
            return tail.first() == Some(&b':');
        }
    }
}

#[cold]
#[inline(never)]
fn gnu_error(message: &'static str) -> bald_error::Diagnostic {
    message.into()
}
