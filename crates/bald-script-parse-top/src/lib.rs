use bald_script_decls::{Insert, MemoryAttributes, MemoryRegion, PhdrDecl};
use bald_script_expr::{Assign, AssignId, Expr};
use bald_script_operators::BinOp;
use bald_script_parse_expr::ExprParser;
use bald_script_parse_state::{Acc, Parser, Result, phdr_type};
use bald_script_sections::{Command, OutputSection, SecCommand};
use bald_script_types::{NoCrossRefs, ScriptInput};

pub trait TopParser {
    fn script_into(&mut self, acc: &mut Acc) -> Result<()>;
    fn include(
        &mut self,
        path: &std::path::Path,
        parse: impl FnOnce(&mut Parser<'_>, &mut Acc) -> Result<()>,
        acc: &mut Acc,
    ) -> Result<()>;
    fn braced_text(&mut self) -> Result<String>;
    fn file_group(&mut self, out: &mut Vec<ScriptInput>, as_needed: bool) -> Result<()>;
    fn sections_body_until_eof(&mut self, out: &mut Vec<Command>) -> Result<()>;
    fn sections_body(&mut self, out: &mut Vec<Command>) -> Result<()>;
    fn overlay_command(&mut self, out: &mut Vec<Command>) -> Result<()>;
    fn section_contents(&mut self, sec: &mut OutputSection) -> Result<()>;
    fn output_section_body(&mut self, name: String) -> Result<OutputSection>;
    fn output_section(&mut self, name: String) -> Result<OutputSection>;
}

impl<'a> TopParser for Parser<'a> {
    // --- Top level -------------------------------------------------------

    fn script_into(&mut self, acc: &mut Acc) -> Result<()> {
        while !self.eof() {
            if self.eat(";") {
                continue;
            }
            let save = self.pos;
            let command = self.word()?;
            match command.as_str() {
                "SECTIONS" => {
                    self.expect("{")?;
                    acc.saw_sections = true;
                    self.sections_body(&mut acc.commands)?;
                }
                // lld's: descriptions that replace SECTIONS' own of the same
                // name, or join the built-in layout when there is none.
                "OVERWRITE_SECTIONS" => {
                    self.expect("{")?;
                    let mut commands = Vec::new();
                    self.sections_body(&mut commands)?;
                    for command in commands {
                        let Command::Output(output) = command else {
                            return Err("OVERWRITE_SECTIONS takes output section \
                                        descriptions, nothing else"
                                .into());
                        };
                        acc.overwrite.push(output);
                    }
                }
                "ENTRY" => {
                    self.expect("(")?;
                    self.st.entry = Some(self.ident()?);
                    self.expect(")")?;
                }
                "INPUT" => self.file_group(&mut acc.script.inputs, false)?,
                "GROUP" => {
                    let inputs = &mut acc.script.inputs;
                    let group = inputs.iter().map(|input| input.group).max().unwrap_or(0);
                    let start = inputs.len();
                    self.file_group(inputs, false)?;
                    inputs[start..]
                        .iter_mut()
                        .for_each(|input| input.group = group + 1);
                }
                "AS_NEEDED" => self.file_group(&mut acc.script.inputs, true)?,
                "SEARCH_DIR" => acc.script.search_dirs.extend(self.file_words()?),
                "OUTPUT_FORMAT" => parse_output_format(self, acc)?,
                "OUTPUT" => {
                    self.expect("(")?;
                    acc.script.output.get_or_insert(self.file_word()?);
                    self.expect(")")?;
                }
                "STARTUP" => {
                    if self.st.lld {
                        return Err("unknown directive: STARTUP".into());
                    }
                    if acc.script.startup.is_some() {
                        return Err("multiple STARTUP files".into());
                    }
                    self.expect("(")?;
                    acc.script.startup = Some(self.file_word()?);
                    self.expect(")")?;
                }
                "EXTERN" => acc.script.externs.extend(parenthesized_words(self)?),
                // Allocate common symbols even in a relocatable link.
                "FORCE_COMMON_ALLOCATION" => {
                    acc.script.force_common = true;
                    self.eat(";");
                }
                // Merge section groups' members like ordinary sections under
                // -r; a final link does that anyway.
                "FORCE_GROUP_ALLOCATION" => {
                    acc.script.force_group_allocation = true;
                    self.eat(";");
                }
                "LD_FEATURE" => {
                    acc.sane_expr |= parse_ld_feature(self)?;
                }
                // The opposite: leave them for whoever loads the library.
                "INHIBIT_COMMON_ALLOCATION" => {
                    acc.script.inhibit_common = true;
                    self.eat(";");
                }
                // The architecture still comes from the objects, but the
                // script's declaration constrains it. Applying a script for
                // another target is a semantic error, not information to
                // discard.
                "OUTPUT_ARCH" => parse_output_arch(self, acc)?,
                // How the files INPUT and GROUP name next are read, as `-b`
                // says on the command line: `binary` wraps each in an
                // object, an ELF name (or `default`) reads them as ELF again.
                "TARGET" => {
                    self.expect("(")?;
                    let name = self.word()?;
                    self.expect(")")?;
                    self.st.binary_inputs = match name.as_str() {
                        "binary" => true,
                        name if name.starts_with("elf") || name == "default" => false,
                        other => {
                            return Err(format!("TARGET({other}): unsupported input format").into());
                        }
                    };
                }
                "NOCROSSREFS" | "NOCROSSREFS_TO" => {
                    parse_no_cross_refs(self, acc, command == "NOCROSSREFS_TO")?
                }
                "ASSERT" => {
                    let (e, msg) = self.assert_call()?;
                    acc.commands.push(Command::Assert(e, msg));
                    self.eat(";");
                }
                "PROVIDE" | "PROVIDE_HIDDEN" | "HIDDEN" => {
                    let a = self.provide_call(&command)?;
                    acc.commands.push(Command::Assign(a));
                    self.eat(";");
                }
                "INSERT" => parse_insert(self, acc)?,
                "MEMORY" => parse_memory(self, acc)?,
                "PHDRS" => parse_phdrs(self, acc)?,
                "INCLUDE" => parse_top_include(self, acc)?,
                "REGION_ALIAS" => parse_region_alias(self, acc)?,
                "OVERLAY" => {
                    return Err("OVERLAY belongs inside a SECTIONS command".into());
                }
                // `VERSION { ... }`: the same grammar `--version-script`
                // takes, so the text goes straight to that parser.
                "VERSION" => {
                    let text = self.braced_text()?;
                    acc.script.version.push(text);
                }
                _ => parse_top_assignment(self, acc, save, &command)?,
            }
        }
        Ok(())
    }

    /// Read an INCLUDEd file and parse it with `parse` — sharing this
    /// parser's counters, so input specs and assignments keep one document
    /// order across the whole script.
    fn include(
        &mut self,
        path: &std::path::Path,
        parse: impl FnOnce(&mut Parser<'_>, &mut Acc) -> Result<()>,
        acc: &mut Acc,
    ) -> Result<()> {
        let Some(load) = self.load else {
            return Err(bald_error::Diagnostic::at(
                bald_error::ErrorKind::UnsupportedFeature,
                self.pos,
                format!("INCLUDE {} is not supported here", path.display()),
            ));
        };
        if self.st.include_depth >= 128 {
            return Err(format!(
                "maximum include depth exceeded while reading {}",
                path.display()
            )
            .into());
        }
        let text = load(path)?;
        self.st.include_depth += 1;
        let mut sub = Parser {
            src: &text,
            pos: 0,
            st: self.st,
            load: self.load,
            include_eof: false,
            output_address: false,
        };
        let result = parse(&mut sub, acc)
            .and_then(|()| match sub.st.lex_error.take() {
                Some(error) => Err(error),
                None => Ok(()),
            })
            .map_err(|error| {
                error
                    .at_if_missing(sub.pos)
                    .context(format_args!("in {}", path.display()))
            });
        self.st.include_depth -= 1;
        result
    }

    /// The text between a matching pair of braces, brace-counted, for the
    /// commands whose bodies another parser reads.
    fn braced_text(&mut self) -> Result<String> {
        self.expect("{")?;
        let start = self.pos;
        let mut depth = 1usize;
        while depth > 0 {
            self.skip_file_noise();
            if let Some(error) = self.st.lex_error.take() {
                return Err(error);
            }
            match self.src.get(self.pos) {
                None => return Err("unterminated `{` in script".into()),
                Some(b'{') => {
                    depth += 1;
                    self.pos += 1;
                }
                Some(b'}') => {
                    depth -= 1;
                    self.pos += 1;
                }
                Some(b'"') => {
                    self.string()?;
                }
                Some(_) => self.pos += 1,
            }
        }
        bald_script_text::decode(self.src[start..self.pos - 1].to_vec())
            .map_err(|_| "non-UTF-8 identity in VERSION block".into())
    }

    fn file_group(&mut self, out: &mut Vec<ScriptInput>, as_needed: bool) -> Result<()> {
        self.expect("(")?;
        loop {
            self.skip_ws();
            if self.eat(")") {
                return Ok(());
            }
            if self.eat(",") {
                continue;
            }
            let save = self.pos;
            let rooted = self.eat("=");
            // A file name may hold a colon: `-l:libfoo.a` names the archive
            // exactly, as on the command line.
            let mut w = self.file_word()?;
            if rooted {
                let mut name = std::ffi::OsString::from("=");
                name.push(w);
                w = name.into();
            }
            if w.as_os_str() == std::ffi::OsStr::new("AS_NEEDED") {
                self.file_group(out, true)?;
                continue;
            }
            if self.peek() == Some(b'(') && w.as_os_str() != std::ffi::OsStr::new("-l") {
                // A nested group spelled without AS_NEEDED: not a filename.
                self.pos = save;
                return Err(format!("unexpected `(` in a file list {}", self.here()).into());
            }
            out.push(ScriptInput {
                path: w,
                as_needed,
                group: 0,
                binary: self.st.binary_inputs,
            });
        }
    }

    // --- SECTIONS --------------------------------------------------------

    /// The body of an INCLUDEd file used inside SECTIONS: the same commands,
    /// ending at the end of the file rather than at a `}`.
    fn sections_body_until_eof(&mut self, out: &mut Vec<Command>) -> Result<()> {
        self.include_eof = true;
        self.sections_body(out)
    }

    fn sections_body(&mut self, out: &mut Vec<Command>) -> Result<()> {
        loop {
            self.skip_ws();
            if self.include_eof && self.pos >= self.src.len() {
                return Ok(());
            }
            if self.eat("}") {
                return Ok(());
            }
            if self.eat(";") {
                continue;
            }
            if self.pos >= self.src.len() {
                return Err("unterminated SECTIONS block".into());
            }
            let save = self.pos;
            let w = self.word()?;
            match w.as_str() {
                "PROVIDE" | "PROVIDE_HIDDEN" | "HIDDEN" => {
                    out.push(Command::Assign(self.provide_call(&w)?));
                    self.eat(";");
                }
                "ASSERT" => {
                    let (e, msg) = self.assert_call()?;
                    out.push(Command::Assert(e, msg));
                    self.eat(";");
                }
                // As anywhere else: GNU ld's grammar reads it as a
                // statement that may stand inside SECTIONS.
                "ENTRY" => {
                    self.expect("(")?;
                    self.st.entry = Some(self.ident()?);
                    self.expect(")")?;
                    self.eat(";");
                }
                "/DISCARD/" => {
                    self.expect(":")?;
                    self.expect("{")?;
                    let mut specs = Vec::new();
                    loop {
                        self.skip_ws();
                        if self.eat("}") {
                            break;
                        }
                        if self.eat(";") {
                            continue;
                        }
                        match self.section_body_command()? {
                            SecCommand::Input(s) => specs.push(s),
                            _ => {
                                return Err(
                                    "/DISCARD/ takes input section patterns, nothing else".into()
                                );
                            }
                        }
                    }
                    out.push(Command::Discard(specs));
                }
                "INCLUDE" => {
                    let path = self.file_word()?;
                    self.eat(";");
                    let mut acc = Acc::default();
                    self.include(
                        &path,
                        |p, a| p.sections_body_until_eof(&mut a.commands),
                        &mut acc,
                    )?;
                    out.append(&mut acc.commands);
                }
                // OVERLAY [addr] : [AT(lma)] { name { ... } ... } [>region]
                // Desugars into one output section per member, marked as a
                // group, plus the __load_start_/__load_stop_ symbols ld
                // provides — which are just LOADADDR and SIZEOF of each.
                "OVERLAY" => {
                    self.overlay_command(out)?;
                }
                _ => {
                    // Either `symbol = expr;` or an output section.
                    self.pos = save;
                    let name = self.optional_statement_name()?.unwrap_or_else(|| w.clone());
                    if let Some(a) = self.assign_rest(name, false, false)? {
                        out.push(Command::Assign(a));
                        continue;
                    }
                    self.pos = save;
                    let name = self.word()?;
                    out.push(Command::Output(Box::new(self.output_section(name)?)));
                }
            }
        }
    }

    /// `OVERLAY`: several sections that run at one address and are stored
    /// at consecutive ones.
    fn overlay_command(&mut self, out: &mut Vec<Command>) -> Result<()> {
        let group = self.st.next_overlay_id;
        self.st.next_overlay_id += 1;
        self.skip_ws();
        let addr = if self.peek() == Some(b':') {
            None
        } else {
            Some(self.expr()?)
        };
        self.expect(":")?;
        let (mut at, mut subalign) = (None, None);
        let mut nocrossrefs = false;
        loop {
            self.skip_ws();
            if self.eat("{") {
                break;
            }
            let w = self.ident()?;
            match w.as_str() {
                "AT" => at = Some(self.paren_expr()?),
                "SUBALIGN" => subalign = Some(self.paren_expr()?),
                "NOCROSSREFS" => nocrossrefs = true,
                other => return Err(format!("OVERLAY: unexpected `{other}`").into()),
            }
        }
        let mut members: Vec<OutputSection> = Vec::new();
        loop {
            self.skip_ws();
            if self.eat("}") {
                break;
            }
            if self.eat(";") {
                continue;
            }
            if self.pos >= self.src.len() {
                return Err("unterminated OVERLAY".into());
            }
            let name = self.word()?;
            let mut sec = self.output_section_body(name)?;
            sec.overlay = Some(group);
            // lang_enter_overlay: SUBALIGN applies to every member.
            sec.subalign.clone_from(&subalign);
            members.push(sec);
        }
        if members.is_empty() {
            return Err("an OVERLAY with no sections in it".into());
        }
        // The group's address and load address belong to its first section;
        // the rest follow it.
        members[0].addr = addr;
        members[0].at = at;
        // The trailer, `>region AT>region :phdr... =fill`, applies to every
        // member, as ld's lang_leave_overlay does: the regions to all, the
        // segments and fill to those that name none of their own.
        let mut trailer = OutputSection::default();
        section_trailer(self, &mut trailer)?;
        for m in members.iter_mut() {
            m.region.clone_from(&trailer.region);
            m.lma_region.clone_from(&trailer.lma_region);
            if m.phdrs.is_empty() {
                m.phdrs.clone_from(&trailer.phdrs);
            }
            if m.fill.is_none() {
                m.fill.clone_from(&trailer.fill);
            }
        }
        let names: Vec<String> = members.iter().map(|m| m.name.clone()).collect();
        // `OVERLAY : NOCROSSREFS` says what an overlay always means: only
        // one member is resident, so none may reference another.
        if nocrossrefs {
            self.st.no_cross_refs.push(NoCrossRefs {
                to_only: false,
                sections: names.clone(),
            });
        }
        for m in members {
            out.push(Command::Output(Box::new(m)));
        }
        // The symbols ld provides for copying an overlay into place.
        for name in names {
            // ld's lang_leave_overlay_section keeps only the name's
            // alphanumerics and underscores: `.ov.a` gives `__load_start_ova`.
            let ident: String = name
                .chars()
                .filter(|&c| c.is_ascii_alphanumeric() || c == '_')
                .collect();
            for (prefix, expr) in [
                ("__load_start_", Expr::LoadAddr(name.clone())),
                (
                    "__load_stop_",
                    Expr::Bin(
                        BinOp::Add,
                        Box::new(Expr::LoadAddr(name.clone())),
                        Box::new(Expr::SizeOf(name.clone())),
                    ),
                ),
            ] {
                let id = self.st.next_assign_id;
                self.st.next_assign_id += 1;
                out.push(Command::Assign(Assign {
                    id: AssignId::from_u32(id),
                    name: format!("{prefix}{ident}"),
                    expr,
                    provide: true,
                    hidden: false,
                }));
            }
        }
        Ok(())
    }

    /// The `{ ... }` of an output section description.
    fn section_contents(&mut self, sec: &mut OutputSection) -> Result<()> {
        section_items(self, &sec.name, &mut sec.body, false)
    }

    /// One member of an `OVERLAY`: `name { contents } [:phdr] [=fill]` —
    /// no address and no colon, since the group decides both.
    fn output_section_body(&mut self, name: String) -> Result<OutputSection> {
        let mut sec = OutputSection {
            name,
            ..OutputSection::default()
        };
        self.expect("{")?;
        self.section_contents(&mut sec)?;
        loop {
            self.skip_ws();
            if self.eat("=") {
                sec.fill = Some(self.fill_value()?);
                continue;
            }
            if self.peek() == Some(b':') {
                self.pos += 1;
                sec.phdrs.push(self.word()?);
                continue;
            }
            break;
        }
        // An OVERLAY member ends the same way an ordinary description does.
        self.skip_ws();
        self.eat(",");
        Ok(sec)
    }

    fn output_section(&mut self, name: String) -> Result<OutputSection> {
        let mut sec = OutputSection {
            name,
            ..OutputSection::default()
        };
        // Between the name and the `:` come an optional address expression
        // and an optional `(TYPE)`.
        loop {
            self.skip_ws();
            if self.eat(":") {
                break;
            }
            if self.peek() == Some(b'(') {
                let save = self.pos;
                self.pos += 1;
                let mut t = self.ident().unwrap_or_default();
                // `(READONLY (TYPE = exp))` is ld's form; the unnested one
                // is accepted too.
                let mut nested = false;
                if t == "READONLY" {
                    sec.readonly = true;
                    if self.eat(")") {
                        continue;
                    }
                    nested = self.eat("(");
                    self.expect("TYPE")?;
                    t = "TYPE".into();
                }
                if t == "TYPE" {
                    self.expect("=")?;
                    let type_start = self.pos;
                    let name = self.ident().unwrap_or_default();
                    let value = if let Some(value) = bald_script_parse_state::section_type(&name) {
                        value
                    } else {
                        self.pos = type_start;
                        let expression = self.expr()?;
                        let value = bald_script_expr::eval(
                            &expression,
                            &bald_script_expr::ConstEnv {
                                lld: self.st.lld,
                                max_page_size: 0x1000,
                                common_page_size: 0x1000,
                            },
                        )?;
                        u32::try_from(value).map_err(|_| "section TYPE exceeds u32")?
                    };
                    sec.sh_type = Some(value);
                    self.expect(")")?;
                    if nested {
                        self.expect(")")?;
                    }
                    continue;
                }
                if matches!(t.as_str(), "NOLOAD" | "DSECT" | "COPY" | "INFO" | "OVERLAY")
                    && self.eat(")")
                {
                    sec.noload = t == "NOLOAD";
                    sec.nonalloc = t != "NOLOAD";
                    continue;
                }
                self.pos = save;
            }
            if sec.addr.is_some() {
                return Err(format!(
                    "expected `:` after the address of section {} {}",
                    sec.name,
                    self.here()
                )
                .into());
            }
            let previous = self.output_address;
            self.output_address = true;
            let address = self.expr();
            self.output_address = previous;
            sec.addr = Some(address?);
        }
        // Between the `:` and the `{`: AT(...), ALIGN(...), SUBALIGN(...).
        loop {
            self.skip_ws();
            if self.eat("{") {
                break;
            }
            let w = self.ident()?;
            match w.as_str() {
                "ALIGN" => sec.align = Some(self.paren_expr()?),
                "SUBALIGN" => sec.subalign = Some(self.paren_expr()?),
                // `AT(expr)` is the load address; `AT>region` allocates one
                // from a memory region (parsed in the trailer below).
                "AT" => sec.at = Some(self.paren_expr()?),
                "ALIGN_WITH_INPUT" => sec.align_with_input = true,
                "ONLY_IF_RO" => sec.only_if_write = Some(false),
                "ONLY_IF_RW" => sec.only_if_write = Some(true),
                "SPECIAL" => sec.special = true,
                _ => {
                    return Err(format!("unexpected `{w}` before the body of {}", sec.name).into());
                }
            }
        }
        if sec.align_with_input && sec.align.is_some() {
            return Err(format!(
                "{}: ALIGN_WITH_INPUT and ALIGN(...) together, which ld refuses too",
                sec.name
            )
            .into());
        }
        self.section_contents(&mut sec)?;
        section_trailer(self, &mut sec)?;
        Ok(sec)
    }
}

/// The trailer of a section or OVERLAY: `>region`, `AT>region`, `:phdr`,
/// `=fill`.
fn section_trailer(p: &mut Parser<'_>, sec: &mut OutputSection) -> Result<()> {
    loop {
        p.skip_ws();
        if p.eat(">") {
            sec.region = Some(p.word()?);
        } else if p.eat("=") {
            sec.fill = Some(p.fill_value()?);
        } else if p.eat(":") {
            sec.phdrs.push(p.word()?);
        } else {
            let save = p.pos;
            match p.optional_ident()? {
                Some(w) if w == "AT" && p.eat(">") => sec.lma_region = Some(p.word()?),
                _ => {
                    p.pos = save;
                    break;
                }
            }
        }
    }
    // GNU ld's grammar ends an output section description with an optional
    // comma, and real scripts use it — the kernel's vDSO layout writes
    // `} :text =0x90909090,`.
    p.skip_ws();
    p.eat(",");
    Ok(())
}

/// The commands of an output section body, up to its `}` or, in a file it
/// INCLUDEs (which GNU ld allows there), the end of that file.
fn section_items(
    p: &mut Parser<'_>,
    name: &str,
    body: &mut Vec<SecCommand>,
    included: bool,
) -> Result<()> {
    loop {
        p.skip_ws();
        if included && p.pos >= p.src.len() {
            return Ok(());
        }
        if !included && p.eat("}") {
            return Ok(());
        }
        if p.eat(";") {
            continue;
        }
        if p.pos >= p.src.len() {
            return Err(format!("unterminated body of section {name}").into());
        }
        let save = p.pos;
        if p.word().is_ok_and(|word| word == "INCLUDE") {
            let path = p.file_word()?;
            p.eat(";");
            p.include(
                &path,
                |p, _| section_items(p, name, body, true),
                &mut Acc::default(),
            )?;
            continue;
        }
        p.pos = save;
        p.section_body_commands(body)?;
    }
}

fn parenthesized_words(parser: &mut Parser<'_>) -> Result<Vec<String>> {
    parser.expect("(")?;
    let mut words = Vec::new();
    while !parser.eat(")") {
        if parser.eat(",") {
            continue;
        }
        words.push(parser.word()?);
    }
    Ok(words)
}

// LD_FEATURE("SANE_EXPR") makes ld treat numbers outside output sections as
// plain numbers rather than absolute addresses; ld knows no other feature.
fn parse_ld_feature(parser: &mut Parser<'_>) -> Result<bool> {
    parser.expect("(")?;
    let text = parser.word()?;
    parser.expect(")")?;
    parser.eat(";");
    let mut requested = false;
    for feature in text.split([',', ' ']).filter(|f| !f.is_empty()) {
        if feature != "SANE_EXPR" {
            return Err(format!("LD_FEATURE: unknown feature `{feature}`").into());
        }
        requested = true;
    }
    Ok(requested)
}

// The output format the script expects. bald takes the real one from the
// input objects, but the caller uses it to reject a script written for
// another target. `OUTPUT_FORMAT(default, big, little)` is recorded as
// "default,big,little" so the caller can pick by endianness, as -EB/-EL do.
fn parse_output_format(parser: &mut Parser<'_>, acc: &mut Acc) -> Result<()> {
    parser.expect("(")?;
    let mut names = vec![parser.word()?];
    while !parser.eat(")") {
        if !parser.eat(",") {
            names.push(parser.word()?);
        }
    }
    if names.len() != 3 || names.iter().all(|name| *name == names[0]) {
        names.truncate(1);
    }
    acc.script.target_constraints.push(names.join(","));
    Ok(())
}

fn parse_output_arch(parser: &mut Parser<'_>, acc: &mut Acc) -> Result<()> {
    parser.expect("(")?;
    parser.skip_ws();
    let start = parser.pos;
    while parser.pos < parser.src.len() && parser.src[parser.pos] != b')' {
        parser.pos += 1;
    }
    if parser.pos == parser.src.len() {
        return Err("unterminated OUTPUT_ARCH".into());
    }
    let value = String::from_utf8_lossy(&parser.src[start..parser.pos])
        .trim()
        .to_string();
    parser.expect(")")?;
    if value.is_empty() {
        return Err("OUTPUT_ARCH requires an architecture".into());
    }
    acc.script.target_constraints.push(value);
    Ok(())
}

// NOCROSSREFS(.a .b): none of these output sections may reference another.
// NOCROSSREFS_TO(.to .from...): none of the `from` sections may reference
// `.to`.
fn parse_no_cross_refs(parser: &mut Parser<'_>, acc: &mut Acc, to_only: bool) -> Result<()> {
    let sections = parenthesized_words(parser)?;
    parser.eat(";");
    acc.script
        .no_cross_refs
        .push(NoCrossRefs { to_only, sections });
    Ok(())
}

// `INSERT AFTER .data;` / `INSERT BEFORE .text;` adds script sections to the
// built-in layout at that point rather than replacing it wholesale.
fn parse_insert(parser: &mut Parser<'_>, acc: &mut Acc) -> Result<()> {
    let where_ = parser.word()?;
    let after = match where_.as_str() {
        "AFTER" => true,
        "BEFORE" => false,
        other => return Err(format!("INSERT expects AFTER or BEFORE, got `{other}`").into()),
    };
    // Each INSERT moves the commands since the previous one.
    acc.inserts.push(Insert {
        after,
        section: parser.word()?,
        end: acc.commands.len(),
    });
    parser.eat(";");
    Ok(())
}

// MEMORY { name (attrs) : ORIGIN = expr, LENGTH = expr ... }
fn parse_memory(parser: &mut Parser<'_>, acc: &mut Acc) -> Result<()> {
    parser.expect("{")?;
    memory_regions(parser, acc, false)
}

/// The region declarations of a MEMORY command, up to its `}` or, in a file
/// it INCLUDEs (which GNU ld allows there), the end of that file.
fn memory_regions(parser: &mut Parser<'_>, acc: &mut Acc, included: bool) -> Result<()> {
    loop {
        parser.skip_ws();
        if included && parser.pos >= parser.src.len() {
            return Ok(());
        }
        if !included && parser.eat("}") {
            return Ok(());
        }
        if parser.eat(";") || parser.eat(",") {
            continue;
        }
        let name = parser.word()?;
        if name == "INCLUDE" {
            let path = parser.file_word()?;
            parser.eat(";");
            parser.include(&path, |p, acc| memory_regions(p, acc, true), acc)?;
            continue;
        }
        let attributes = if parser.peek() == Some(b'(') {
            Some(parse_memory_attributes(parser)?)
        } else {
            None
        };
        parser.expect(":")?;
        let region = parse_memory_region(parser, name, attributes)?;
        // GNU ld warns and takes the new ORIGIN and LENGTH, with the
        // attributes of both, for the region where it was first declared,
        // also when the new declaration names it through a REGION_ALIAS.
        let target = acc
            .aliases
            .get(region.name.as_str())
            .map_or(region.name.as_str(), |target| target.as_ref());
        match acc.regions.iter_mut().find(|r| r.name == target) {
            Some(earlier) => {
                (acc.script.warnings)
                    .push(format!("redeclaration of memory region `{}`", region.name));
                earlier.attributes = match (earlier.attributes, region.attributes) {
                    (Some(old), Some(new)) => Some(old.union(new)),
                    (old, new) => old.or(new),
                };
                earlier.origin = region.origin;
                earlier.length = region.length;
            }
            None => acc.regions.push(region),
        }
    }
}

fn parse_memory_attributes(parser: &mut Parser<'_>) -> Result<MemoryAttributes> {
    parser.expect("(")?;
    let mut text = String::new();
    while !parser.eat(")") {
        text.push_str(&parser.word()?);
    }
    MemoryAttributes::parse(&text)
}

fn parse_memory_region(
    parser: &mut Parser<'_>,
    name: String,
    attributes: Option<MemoryAttributes>,
) -> Result<MemoryRegion> {
    let mut origin = None;
    let mut length = None;
    loop {
        parser.skip_ws();
        if parser.eat(",") {
            continue;
        }
        let save = parser.pos;
        let Ok(key) = parser.ident() else { break };
        match key.as_str() {
            "ORIGIN" | "org" | "o" => {
                parser.expect("=")?;
                origin = Some(parser.expr()?);
            }
            "LENGTH" | "len" | "l" => {
                parser.expect("=")?;
                length = Some(parser.expr()?);
            }
            _ => {
                parser.pos = save;
                break;
            }
        }
    }
    let (Some(origin), Some(length)) = (origin, length) else {
        return Err(format!("memory region `{name}` needs both ORIGIN and LENGTH").into());
    };
    Ok(MemoryRegion {
        name,
        attributes,
        origin,
        length,
    })
}

// PHDRS { name TYPE [FILEHDR] [PHDRS] [AT(e)] [FLAGS(n)] ; ... }
fn parse_phdrs(parser: &mut Parser<'_>, acc: &mut Acc) -> Result<()> {
    parser.expect("{")?;
    loop {
        parser.skip_ws();
        if parser.eat("}") {
            return Ok(());
        }
        if parser.eat(";") {
            continue;
        }
        let name = parser.word()?;
        let type_name = parser.word()?;
        let p_type = phdr_type(&type_name)
            .ok_or_else(|| format!("PHDRS: unknown segment type `{type_name}`"))?;
        let mut decl = PhdrDecl {
            name,
            p_type,
            filehdr: false,
            phdrs: false,
            flags: None,
            at: None,
        };
        parse_phdr_options(parser, &mut decl)?;
        acc.phdrs.push(decl);
    }
}

fn parse_phdr_options(parser: &mut Parser<'_>, decl: &mut PhdrDecl) -> Result<()> {
    loop {
        parser.skip_ws();
        if parser.eat(";") {
            return Ok(());
        }
        let option = parser.word()?;
        match option.as_str() {
            "FILEHDR" => decl.filehdr = true,
            "PHDRS" => decl.phdrs = true,
            "AT" => decl.at = Some(parser.paren_expr()?),
            "FLAGS" => decl.flags = Some(parser.paren_expr()?),
            other => {
                return Err(
                    format!("PHDRS: unexpected `{other}` in segment `{}`", decl.name).into(),
                );
            }
        }
    }
}

// INCLUDE "file": parse it here into the same script and document order.
fn parse_top_include(parser: &mut Parser<'_>, acc: &mut Acc) -> Result<()> {
    let path = parser.file_word()?;
    parser.eat(";");
    parser.include(&path, |included, acc| included.script_into(acc), acc)
}

// REGION_ALIAS("alias", "region") lets one script serve differently laid
// out boards by naming the same region through an alias.
fn parse_region_alias(parser: &mut Parser<'_>, acc: &mut Acc) -> Result<()> {
    parser.expect("(")?;
    let alias = parser.word()?;
    parser.expect(",")?;
    let target = parser.word()?;
    parser.expect(")")?;
    parser.eat(";");
    acc.region_alias(alias, target)
}

fn parse_top_assignment(
    parser: &mut Parser<'_>,
    acc: &mut Acc,
    command_start: usize,
    command: &str,
) -> Result<()> {
    let command = &command[..command.floor_char_boundary(80.min(command.len()))];
    parser.pos = command_start;
    let name = parser
        .optional_statement_name()?
        .ok_or_else(|| format!("unknown script command `{command}` {}", parser.here()))?;
    match parser.assign_rest(name, false, false)? {
        Some(assignment) => {
            acc.commands.push(Command::Assign(assignment));
            Ok(())
        }
        None => Err(format!("unknown script command `{command}` {}", parser.here()).into()),
    }
}
