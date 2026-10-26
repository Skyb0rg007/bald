use bald_script_decls::{Insert, MemoryAttributes, MemoryRegion};
use bald_script_expr::{Assign, AssignId, Expr};
use bald_script_operators::BinOp;
use bald_script_parse_directives::{
    parse_extern, parse_ld_feature, parse_no_cross_refs, parse_output_arch, parse_output_format,
    parse_phdrs, parse_target,
};
use bald_script_parse_expr::ExprParser;
use bald_script_parse_state::{Acc, Parser, Result};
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
    fn braced_text(&mut self) -> Result<Vec<u8>>;
    fn file_group(&mut self, out: &mut Vec<ScriptInput>, as_needed: bool) -> Result<()>;
    fn sections_body_until_eof(&mut self, out: &mut Vec<Command>) -> Result<()>;
    fn sections_body(&mut self, out: &mut Vec<Command>) -> Result<()>;
    fn overlay_command(&mut self, out: &mut Vec<Command>) -> Result<()>;
    fn section_contents(&mut self, sec: &mut OutputSection) -> Result<()>;
    fn output_section_body(&mut self, name: bald_script_name::Name) -> Result<OutputSection>;
    fn output_section(&mut self, name: bald_script_name::Name) -> Result<OutputSection>;
}

impl<'a> TopParser for Parser<'a> {
    // --- Top level -------------------------------------------------------
    fn script_into(&mut self, acc: &mut Acc) -> Result<()> {
        while !self.eof() {
            if self.eat(";") {
                continue;
            }
            let save = self.pos;
            let quoted = self.peek() == Some(b'"');
            let raw_command = self.word_bytes()?;
            let command = std::str::from_utf8(&raw_command).unwrap_or("");
            match if quoted { "" } else { command } {
                "SECTIONS" => {
                    self.expect("{")?;
                    acc.saw_sections = true;
                    self.sections_body(&mut acc.commands)?;
                }
                // lld's: descriptions that replace SECTIONS' own of the same
                // name, or join the built-in layout when there is none.
                "OVERWRITE_SECTIONS" if self.st.lld => {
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
                    self.st.entry = Some(self.symbol_name()?);
                    self.expect(")")?;
                }
                "INPUT" => {
                    self.file_group(&mut acc.script.inputs, false)?;
                    if self.st.lld {
                        acc.script
                            .input_command_ends
                            .resize(acc.script.inputs.len(), acc.commands.len());
                    }
                }
                "GROUP" => {
                    let inputs = &mut acc.script.inputs;
                    let group = inputs.iter().map(|input| input.group).max().unwrap_or(0);
                    let start = inputs.len();
                    self.file_group(inputs, false)?;
                    inputs[start..]
                        .iter_mut()
                        .for_each(|input| input.group = group + 1);
                    if self.st.lld {
                        acc.script
                            .input_command_ends
                            .resize(acc.script.inputs.len(), acc.commands.len());
                    }
                }
                "SEARCH_DIR" => {
                    self.expect("(")?;
                    acc.script.search_dirs.push(self.script_filename()?);
                    self.expect(")")?;
                }
                "OUTPUT_FORMAT" => parse_output_format(self, acc)?,
                "OUTPUT" => {
                    self.expect("(")?;
                    acc.script.set_output(self.file_word()?);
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
                "EXTERN" => parse_extern(self, acc)?,
                // Allocate common symbols even in a relocatable link.
                "FORCE_COMMON_ALLOCATION" if !self.st.lld => {
                    acc.script.force_common = true;
                    self.eat(";");
                }
                // Merge section groups' members like ordinary sections under
                // -r; a final link does that anyway.
                "FORCE_GROUP_ALLOCATION" if !self.st.lld => {
                    acc.script.force_group_allocation = true;
                    self.eat(";");
                }
                "LD_FEATURE" if !self.st.lld => {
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
                "TARGET" => parse_target(self, acc)?,
                "NOCROSSREFS" | "NOCROSSREFS_TO" => {
                    parse_no_cross_refs(self, acc, command == "NOCROSSREFS_TO")?
                }
                "ASSERT" => {
                    let (e, msg) = self.assert_call()?;
                    acc.commands.push(Command::Assert(e, msg));
                    self.eat(";");
                }
                "PROVIDE" | "PROVIDE_HIDDEN" | "HIDDEN" => {
                    let a = self.provide_call(command)?;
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
                _ => parse_top_assignment(self, acc, save, command)?,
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
        let first = acc.script.inputs.len();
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
        let source = std::sync::Arc::<std::path::Path>::from(path);
        for input in &mut acc.script.inputs[first..] {
            if input.include.is_none() {
                input.include = Some(source.clone());
            }
        }
        self.st.include_depth -= 1;
        result
    }
    /// The text between a matching pair of braces, brace-counted, for the
    /// commands whose bodies another parser reads.
    fn braced_text(&mut self) -> Result<Vec<u8>> {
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
                    self.quoted_bytes()?;
                }
                Some(_) => self.pos += 1,
            }
        }
        Ok(self.src[start..self.pos - 1].to_vec())
    }
    fn file_group(&mut self, out: &mut Vec<ScriptInput>, as_needed: bool) -> Result<()> {
        self.expect("(")?;
        let first = out.len();
        loop {
            self.skip_ws();
            if self.eat(")") {
                if !self.st.lld && as_needed && out.len() == first {
                    return Err("AS_NEEDED requires an input filename".into());
                }
                return Ok(());
            }
            if !self.st.lld && self.eat(",") {
                if out.len() == first || matches!(self.peek(), Some(b',' | b')')) {
                    return Err("expected an input filename beside comma".into());
                }
                continue;
            }
            let save = self.pos;
            let rooted = self.eat("=");
            // A file name may hold a colon: `-l:libfoo.a` names the archive
            // exactly, as on the command line.
            let quoted = self.peek() == Some(b'"');
            let mut w = self.script_filename()?;
            if rooted {
                let mut name = std::ffi::OsString::from("=");
                name.push(w);
                w = name.into();
            }
            if !quoted
                && !rooted
                && (!self.st.lld || !as_needed)
                && w.as_os_str() == std::ffi::OsStr::new("AS_NEEDED")
            {
                self.file_group(out, true)?;
                continue;
            }
            if self.peek() == Some(b'(') && w.as_os_str() != std::ffi::OsStr::new("-l") {
                // A nested group spelled without AS_NEEDED: not a filename.
                self.pos = save;
                return Err(format!("unexpected `(` in a file list {}", self.here()).into());
            }
            self.st.unsupported_target_used |= self.st.unsupported_target;
            out.push(ScriptInput {
                path: w,
                include: None,
                as_needed,
                group: 0,
                binary: self.st.binary_inputs,
            });
        }
    }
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
            let quoted = self.peek() == Some(b'"');
            let raw_word = self.word_bytes()?;
            let w = if quoted {
                ""
            } else {
                std::str::from_utf8(&raw_word).unwrap_or("")
            };
            match w {
                "PROVIDE" | "PROVIDE_HIDDEN" | "HIDDEN" => {
                    out.push(Command::Assign(self.provide_call(w)?));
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
                    self.st.entry = Some(self.symbol_name()?);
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
                    let name = self.optional_statement_name()?;
                    if let Some(name) = name
                        && let Some(a) = self.assign_rest(name, false, false)?
                    {
                        out.push(Command::Assign(a));
                        continue;
                    }
                    self.pos = save;
                    let name = self.word_bytes()?;
                    out.push(Command::Output(Box::new(self.output_section(name)?)));
                }
            }
        }
    }
    /// `OVERLAY`: one run address, consecutive load addresses.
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
                "AT" if at.is_none() && subalign.is_none() => {
                    at = Some(self.paren_expr()?);
                }
                "SUBALIGN" if !self.st.lld && subalign.is_none() => {
                    subalign = Some(self.paren_expr()?);
                }
                "NOCROSSREFS" if !nocrossrefs && at.is_none() && subalign.is_none() => {
                    nocrossrefs = true;
                }
                other => return Err(format!("OVERLAY: unexpected `{other}`").into()),
            }
        }
        let mut members: Vec<OutputSection> = Vec::new();
        loop {
            self.skip_ws();
            if self.eat("}") {
                break;
            }
            if self.pos >= self.src.len() {
                return Err("unterminated OVERLAY".into());
            }
            let name = self.word_bytes()?;
            let mut sec = self.output_section_body(name)?;
            sec.overlay = Some(group);
            sec.subalign.clone_from(&subalign);
            members.push(sec);
        }
        // Empty GNU groups ignore addresses; LLD still advances dot.
        if members.is_empty()
            && self.st.lld
            && let Some(expr) = addr.clone()
        {
            let id = self.st.next_assign_id;
            self.st.next_assign_id += 1;
            out.push(Command::Assign(Assign {
                id: AssignId::from_u32(id),
                name: ".".into(),
                expr,
                provide: false,
                hidden: false,
            }));
        }
        let header_at = at.is_some();
        if let Some(first) = members.first_mut() {
            first.addr = addr;
            first.at = at;
        }
        // Group trailers apply to all members, without overriding local PHDRs/fills.
        let mut trailer = OutputSection::default();
        section_trailer(self, &mut trailer)?;
        if (trailer.lma_region.is_some() && (header_at || self.st.lld))
            || (self.st.lld && (!trailer.phdrs.is_empty() || trailer.fill.is_some()))
        {
            return Err("invalid OVERLAY trailer for this frontend or load address".into());
        }
        trailer.region = trailer.region.or_else(|| trailer.lma_region.clone());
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
        let names: Vec<bald_script_name::Name> = members.iter().map(|m| m.name.clone()).collect();
        if nocrossrefs {
            self.st.no_cross_refs.push(NoCrossRefs {
                to_only: false,
                sections: names.clone(),
            });
        }
        for m in members {
            out.push(Command::Output(Box::new(m)));
        }
        for name in names.into_iter().rev().filter(|_| !self.st.lld) {
            let ident: String = name
                .iter()
                .copied()
                .map(char::from)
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
                    name: format!("{prefix}{ident}").into(),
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

    /// One `OVERLAY` member: `name { contents } [:phdr] [=fill]`.
    fn output_section_body(&mut self, name: bald_script_name::Name) -> Result<OutputSection> {
        let mut sec = OutputSection {
            name,
            ..OutputSection::default()
        };
        self.expect("{")?;
        self.section_contents(&mut sec)?;
        loop {
            self.skip_ws();
            if self.eat("=") {
                if self.st.lld {
                    return Err("LLD OVERLAY members do not accept fill clauses".into());
                }
                sec.fill = Some(self.fill_value_for(true)?);
                continue;
            }
            if self.peek() == Some(b':') {
                self.pos += 1;
                sec.phdrs.push(self.word_bytes()?);
                continue;
            }
            break;
        }
        self.skip_ws();
        if self.eat(",") && self.st.lld {
            return Err("LLD OVERLAY members do not accept comma separators".into());
        }
        Ok(sec)
    }

    fn output_section(&mut self, name: bald_script_name::Name) -> Result<OutputSection> {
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
                let mut t = if self.peek() == Some(b'"') {
                    String::new()
                } else {
                    self.ident().unwrap_or_default()
                };
                if self.st.lld && matches!(t.as_str(), "READONLY" | "DSECT") {
                    t.clear();
                }
                // GNU combines READONLY and TYPE inside one nested group.
                let mut nested = false;
                if t == "READONLY" {
                    sec.readonly = true;
                    if self.eat(")") {
                        self.expect(":")?;
                        break;
                    }
                    self.expect("(")?;
                    nested = true;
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
                        let (value, deferred) = bald_script_fill_eval::type_preview(
                            &expression,
                            self.st.lld,
                            self.st.pages,
                            self.st.default_max_page_size,
                        )?;
                        sec.type_expression = deferred.then(|| Box::new(expression));
                        value
                    };
                    sec.sh_type = Some(value);
                    self.expect(")")?;
                    if nested {
                        self.expect(")")?;
                    }
                    self.expect(":")?;
                    break;
                }
                if matches!(t.as_str(), "NOLOAD" | "DSECT" | "COPY" | "INFO" | "OVERLAY") {
                    self.expect(")")?;
                    sec.noload = t == "NOLOAD";
                    sec.nonalloc = t != "NOLOAD";
                    self.expect(":")?;
                    break;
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
        // Header clauses have a fixed order, not last-value-wins semantics.
        let mut header_stage = 0;
        loop {
            self.skip_ws();
            if self.eat("{") {
                break;
            }
            if self.peek() == Some(b'"') {
                return Err("quoted output-section header option".into());
            }
            let w = self.ident()?;
            let stage = match (w.as_str(), self.st.lld) {
                ("AT", _) => 1,
                ("ALIGN", _) | ("ALIGN_WITH_INPUT", false) => 2,
                ("SUBALIGN", _) => 3,
                ("ONLY_IF_RO", _) | ("SPECIAL", false) | ("ONLY_IF_RW", false) => 4,
                ("ONLY_IF_RW", true) => 5,
                _ => return Err(format!("unexpected `{w}` before the body of {}", sec.name).into()),
            };
            if stage <= header_stage {
                if w == "ALIGN" && sec.align_with_input
                    || w == "ALIGN_WITH_INPUT" && sec.align.is_some()
                {
                    return Err("ALIGN_WITH_INPUT and ALIGN(...) cannot be combined".into());
                }
                return Err(format!("repeated or misordered output-section option `{w}`").into());
            }
            header_stage = stage;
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
                _ => unreachable!("validated header option"),
            }
        }
        self.section_contents(&mut sec)?;
        section_trailer(self, &mut sec)?;
        Ok(sec)
    }
}

/// The trailer of a section or OVERLAY: `>region`, `AT>region`, `:phdr`,
/// `=fill`.
fn section_trailer(p: &mut Parser<'_>, sec: &mut OutputSection) -> Result<()> {
    // Clauses advance through run region, load region, PHDR list, then fill.
    let mut phase = 0;
    loop {
        p.skip_ws();
        if p.eat(">") {
            if phase >= 1 {
                return Err("duplicate or misplaced output region".into());
            }
            phase = 1;
            sec.region = Some(p.word_bytes()?);
        } else if p.eat("=") {
            if phase >= 4 {
                return Err("duplicate output fill".into());
            }
            phase = 4;
            sec.fill = Some(p.fill_value_for(true)?);
        } else if p.eat(":") {
            if phase > 3 {
                return Err("program header after output fill".into());
            }
            phase = 3;
            sec.phdrs.push(p.word_bytes()?);
        } else {
            let save = p.pos;
            match p.optional_ident()? {
                Some(w) if w == "AT" && p.eat(">") => {
                    if phase >= 2 {
                        return Err("duplicate or misplaced load region".into());
                    }
                    phase = 2;
                    sec.lma_region = Some(p.word_bytes()?);
                }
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
    name: &bald_script_name::Name,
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
        if p.unquoted_word_is("INCLUDE") {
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
        section: parser.word_bytes()?,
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
        let quoted = parser.peek() == Some(b'"');
        let name = parser.declaration_name()?;
        if !quoted && name == "INCLUDE" {
            let path = parser.file_word()?;
            parser.include(&path, |p, acc| memory_regions(p, acc, true), acc)?;
            memory_separator(parser)?;
            continue;
        }
        let attributes = if parser.peek() == Some(b'(') {
            Some(parse_memory_attributes(parser)?)
        } else {
            None
        };
        parser.expect(":")?;
        let mut region = parse_memory_region(parser, name, attributes)?;
        region.command_index = acc.commands.len();
        // GNU ld warns and takes the new ORIGIN and LENGTH, with the
        // attributes of both, for the region where it was first declared,
        // also when the new declaration names it through a REGION_ALIAS.
        let target = acc
            .aliases
            .get(region.name.as_bytes())
            .map_or(region.name.as_bytes(), |target| target.as_ref());
        let mut snapshot = region.clone();
        snapshot.name = target.into();
        parser.st.fill_regions.push(snapshot);
        match acc.regions.iter_mut().find(|r| r.name == target) {
            Some(_) if parser.st.lld => {
                return Err(format!("memory region `{}` already defined", region.name).into());
            }
            Some(earlier) => {
                (acc.script.warnings)
                    .push(format!("redeclaration of memory region `{}`", region.name));
                earlier.attributes = match (earlier.attributes, region.attributes) {
                    (Some(old), Some(new)) => Some(old.union(new)),
                    (old, new) => old.or(new),
                };
                earlier.command_index = region.command_index;
                earlier.origin = region.origin;
                earlier.length = region.length;
            }
            None => acc.regions.push(region),
        }
        memory_separator(parser)?;
    }
}

// INCLUDE is itself a declaration, even when its file is empty. Each source
// has its own end boundary: a trailing comma cannot escape an included list.
fn memory_separator(parser: &mut Parser<'_>) -> Result<()> {
    if !parser.st.lld && parser.eat(",") {
        parser.skip_ws();
        if parser.pos == parser.src.len() || parser.peek() == Some(b'}') {
            return Err("expected MEMORY declaration after comma".into());
        }
    }
    Ok(())
}

fn parse_memory_attributes(parser: &mut Parser<'_>) -> Result<MemoryAttributes> {
    parser.expect("(")?;
    if parser.st.lld {
        if parser.peek() == Some(b'"') {
            return Err("LLD MEMORY attributes must be one unquoted token".into());
        }
        let text = parser.word()?;
        if parser.src[parser.pos..].starts_with(b"/*") {
            return Err("invalid comment attached to MEMORY attributes".into());
        }
        parser.expect(")")?;
        return MemoryAttributes::parse_for(&text, true);
    }
    let mut text = String::new();
    let mut pending_negation = false;
    while !parser.eat(")") {
        if parser.eat("!") {
            if pending_negation {
                return Err("MEMORY negation requires an attribute token".into());
            }
            pending_negation = true;
            text.push('!');
            continue;
        }
        let quoted = parser.peek() == Some(b'"');
        let word = parser.attribute_word()?;
        if !quoted && word == "l" || parser.src[parser.pos..].starts_with(b"/*") {
            return Err("invalid MEMORY attribute token".into());
        }
        pending_negation = false;
        text.push_str(&word);
    }
    if pending_negation {
        return Err("MEMORY negation requires an attribute token".into());
    }
    MemoryAttributes::parse(&text)
}

fn parse_memory_region(
    parser: &mut Parser<'_>,
    name: bald_script_name::Name,
    attributes: Option<MemoryAttributes>,
) -> Result<MemoryRegion> {
    if !matches!(parser.ident()?.as_str(), "ORIGIN" | "org" | "o") {
        return Err(format!("memory region `{name}` expects ORIGIN before LENGTH").into());
    }
    parser.expect("=")?;
    let origin = parser.expr()?;
    if parser.st.lld {
        parser.expect(",")?;
    } else {
        parser.eat(",");
    }
    if !matches!(parser.ident()?.as_str(), "LENGTH" | "len" | "l") {
        return Err(format!("memory region `{name}` expects LENGTH after ORIGIN").into());
    }
    parser.expect("=")?;
    let length = parser.expr()?;
    Ok(MemoryRegion {
        command_index: 0,
        name,
        attributes,
        origin,
        length,
    })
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
    let alias = parser.word_bytes()?;
    parser.expect(",")?;
    let target = parser.word_bytes()?;
    parser.expect(")")?;
    parser.eat(";");
    acc.region_alias(alias.clone(), target)?;
    let target = acc.aliases.get(alias.as_bytes()).unwrap().as_ref().into();
    parser.st.fill_aliases.push((alias, target));
    Ok(())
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
