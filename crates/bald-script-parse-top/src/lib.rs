use bald_script_parse_expr::ExprParser;
use bald_script_parse_state::*;

pub trait TopParser {
    fn script_into(&mut self, acc: &mut Acc) -> Result<(), String>;
    fn include(
        &mut self,
        path: &str,
        parse: impl FnOnce(&mut Parser<'_>, &mut Acc) -> Result<(), String>,
        acc: &mut Acc,
    ) -> Result<(), String>;
    fn braced_text(&mut self) -> Result<String, String>;
    fn skip_parens(&mut self) -> Result<(), String>;
    fn file_group(&mut self, out: &mut Vec<ScriptInput>, as_needed: bool) -> Result<(), String>;
    fn sections_body_until_eof(&mut self, out: &mut Vec<Command>) -> Result<(), String>;
    fn sections_body(&mut self, out: &mut Vec<Command>) -> Result<(), String>;
    fn overlay_command(&mut self, out: &mut Vec<Command>) -> Result<(), String>;
    fn section_contents(&mut self, sec: &mut OutputSection) -> Result<(), String>;
    fn output_section_body(&mut self, name: String) -> Result<OutputSection, String>;
    fn output_section(&mut self, name: String) -> Result<OutputSection, String>;
}

impl<'a> TopParser for Parser<'a> {
    // --- Top level -------------------------------------------------------

    fn script_into(&mut self, acc: &mut Acc) -> Result<(), String> {
        while !self.eof() {
            if self.eat(";") {
                continue;
            }
            let save = self.pos;
            let w = self.word()?;
            match w.as_str() {
                "SECTIONS" => {
                    self.expect("{")?;
                    acc.saw_sections = true;
                    self.sections_body(&mut acc.commands)?;
                }
                "ENTRY" => {
                    self.expect("(")?;
                    acc.script.entry = Some(self.ident()?);
                    self.expect(")")?;
                }
                "INPUT" | "GROUP" => self.file_group(&mut acc.script.inputs, false)?,
                "AS_NEEDED" => self.file_group(&mut acc.script.inputs, true)?,
                "SEARCH_DIR" => {
                    self.expect("(")?;
                    while !self.eat(")") {
                        if self.eat(",") {
                            continue;
                        }
                        acc.script.search_dirs.push(self.word()?);
                    }
                }
                // Accepted and ignored: they describe an output shape bald
                // already derives from the inputs, or a host convention that
                // does not change the image.
                // The output format the script expects. bald takes the
                // real one from the input objects; this is kept so the
                // caller can refuse a script written for another target
                // rather than quietly producing one it did not ask for.
                "OUTPUT_FORMAT" => {
                    self.expect("(")?;
                    let first = self.word()?;
                    acc.script.output_format.get_or_insert(first);
                    while !self.eat(")") {
                        if self.eat(",") {
                            continue;
                        }
                        self.word()?;
                    }
                }
                // `OUTPUT("name")`: where to write, when -o did not say.
                "OUTPUT" => {
                    self.expect("(")?;
                    acc.script.output.get_or_insert(self.word()?);
                    self.expect(")")?;
                }
                // `STARTUP(file)`: an input, and the FIRST one.
                "STARTUP" => {
                    self.expect("(")?;
                    acc.script.startup.get_or_insert(self.word()?);
                    self.expect(")")?;
                }
                // `EXTERN(sym ...)`: undefined references the link must
                // satisfy, exactly like -u.
                "EXTERN" => {
                    self.expect("(")?;
                    while !self.eat(")") {
                        if self.eat(",") {
                            continue;
                        }
                        acc.script.externs.push(self.word()?);
                    }
                }
                // Allocate common symbols even in a relocatable link.
                "FORCE_COMMON_ALLOCATION" => {
                    acc.script.force_common = true;
                    self.eat(";");
                }
                // The opposite: leave them for whoever loads the library.
                "INHIBIT_COMMON_ALLOCATION" => {
                    acc.script.inhibit_common = true;
                    self.eat(";");
                }
                // Informational: the architecture comes from the objects,
                // and a mismatch shows up there.
                "OUTPUT_ARCH" | "TARGET" => self.skip_parens()?,
                // NOCROSSREFS(.a .b): none of these output sections may
                // reference another. NOCROSSREFS_TO(.to .from...): none of
                // the `from` sections may reference `.to`.
                "NOCROSSREFS" | "NOCROSSREFS_TO" => {
                    self.expect("(")?;
                    let mut sections = Vec::new();
                    while !self.eat(")") {
                        if self.eat(",") {
                            continue;
                        }
                        sections.push(self.word()?);
                    }
                    self.eat(";");
                    acc.script.no_cross_refs.push(NoCrossRefs {
                        to_only: w == "NOCROSSREFS_TO",
                        sections,
                    });
                }
                "ASSERT" => {
                    let (e, msg) = self.assert_call()?;
                    acc.commands.push(Command::Assert(e, msg));
                    self.eat(";");
                }
                "PROVIDE" | "PROVIDE_HIDDEN" | "HIDDEN" => {
                    let a = self.provide_call(&w)?;
                    acc.commands.push(Command::Assign(a));
                    self.eat(";");
                }
                // `INSERT AFTER .data;` / `INSERT BEFORE .text;` — the
                // script adds its sections to the built-in layout at that
                // point rather than replacing the layout wholesale.
                "INSERT" => {
                    let where_ = self.word()?;
                    let after = match where_.as_str() {
                        "AFTER" => true,
                        "BEFORE" => false,
                        other => {
                            return Err(format!("INSERT expects AFTER or BEFORE, got `{other}`"));
                        }
                    };
                    acc.insert = Some(Insert {
                        after,
                        section: self.word()?,
                    });
                    self.eat(";");
                }
                // MEMORY { name (attrs) : ORIGIN = expr, LENGTH = expr ... }
                "MEMORY" => {
                    self.expect("{")?;
                    loop {
                        self.skip_ws();
                        if self.eat("}") {
                            break;
                        }
                        if self.eat(";") || self.eat(",") {
                            continue;
                        }
                        let name = self.word()?;
                        // Region attributes (`(rwx)`, `(!x)`) only steer
                        // orphan sections into regions, which bald places by
                        // its own rules; read and drop them.
                        if self.peek() == Some(b'(') {
                            self.skip_parens()?;
                        }
                        self.expect(":")?;
                        let mut origin = None;
                        let mut length = None;
                        loop {
                            self.skip_ws();
                            if self.eat(",") {
                                continue;
                            }
                            let save = self.pos;
                            let Ok(key) = self.ident() else { break };
                            match key.as_str() {
                                "ORIGIN" | "org" | "o" => {
                                    self.expect("=")?;
                                    origin = Some(self.expr()?);
                                }
                                "LENGTH" | "len" | "l" => {
                                    self.expect("=")?;
                                    length = Some(self.expr()?);
                                }
                                _ => {
                                    self.pos = save;
                                    break;
                                }
                            }
                        }
                        let (Some(origin), Some(length)) = (origin, length) else {
                            return Err(format!(
                                "memory region `{name}` needs both ORIGIN and LENGTH"
                            ));
                        };
                        acc.regions.push(MemoryRegion {
                            name,
                            origin,
                            length,
                        });
                    }
                }
                // PHDRS { name TYPE [FILEHDR] [PHDRS] [AT(e)] [FLAGS(n)] ; ... }
                "PHDRS" => {
                    self.expect("{")?;
                    loop {
                        self.skip_ws();
                        if self.eat("}") {
                            break;
                        }
                        if self.eat(";") {
                            continue;
                        }
                        let name = self.word()?;
                        let type_name = self.word()?;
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
                        loop {
                            self.skip_ws();
                            if self.eat(";") {
                                break;
                            }
                            let w = self.word()?;
                            match w.as_str() {
                                "FILEHDR" => decl.filehdr = true,
                                "PHDRS" => decl.phdrs = true,
                                "AT" => {
                                    self.expect("(")?;
                                    decl.at = Some(self.expr()?);
                                    self.expect(")")?;
                                }
                                "FLAGS" => {
                                    self.expect("(")?;
                                    decl.flags = Some(self.expr()?);
                                    self.expect(")")?;
                                }
                                other => {
                                    return Err(format!(
                                        "PHDRS: unexpected `{other}` in segment `{}`",
                                        decl.name
                                    ));
                                }
                            }
                        }
                        acc.phdrs.push(decl);
                    }
                }
                // INCLUDE "file": parse it here, into the same script.
                "INCLUDE" => {
                    let path = self.word()?;
                    self.eat(";");
                    self.include(&path, |p, acc| p.script_into(acc), acc)?;
                }
                // REGION_ALIAS("alias", "region"): another name for a
                // region, so one script can serve boards whose memory is
                // laid out differently.
                "REGION_ALIAS" => {
                    self.expect("(")?;
                    let alias = self.word()?;
                    self.expect(",")?;
                    let target = self.word()?;
                    self.expect(")")?;
                    self.eat(";");
                    acc.aliases.push((alias, target));
                }
                "OVERLAY" => {
                    return Err("OVERLAY belongs inside a SECTIONS command".into());
                }
                // `VERSION { ... }`: the same grammar `--version-script`
                // takes, so the text goes straight to that parser.
                "VERSION" => {
                    let text = self.braced_text()?;
                    acc.script.version.push(text);
                }
                _ => {
                    // The only other thing a top-level statement can be is a
                    // symbol assignment.
                    self.pos = save;
                    let name = self.ident()?;
                    match self.assign_rest(name, false, false)? {
                        Some(a) => acc.commands.push(Command::Assign(a)),
                        None => {
                            return Err(format!("unknown script command `{w}` {}", self.here()));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Read an INCLUDEd file and parse it with `parse` — sharing this
    /// parser's counters, so input specs and assignments keep one document
    /// order across the whole script.
    fn include(
        &mut self,
        path: &str,
        parse: impl FnOnce(&mut Parser<'_>, &mut Acc) -> Result<(), String>,
        acc: &mut Acc,
    ) -> Result<(), String> {
        let Some(load) = self.load else {
            return Err(format!("INCLUDE \"{path}\" is not supported here"));
        };
        let text = load(path)?;
        let mut sub = Parser {
            src: text.as_bytes(),
            pos: 0,
            st: self.st,
            load: self.load,
            include_eof: false,
        };
        parse(&mut sub, acc).map_err(|e| format!("in {path}: {e}"))
    }

    /// The text between a matching pair of braces, brace-counted, for the
    /// commands whose bodies another parser reads.
    fn braced_text(&mut self) -> Result<String, String> {
        self.expect("{")?;
        let start = self.pos;
        let mut depth = 1usize;
        while depth > 0 {
            self.skip_ws();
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
        Ok(String::from_utf8_lossy(&self.src[start..self.pos - 1]).into_owned())
    }

    fn skip_parens(&mut self) -> Result<(), String> {
        self.expect("(")?;
        let mut depth = 1;
        while depth > 0 {
            self.skip_ws();
            match self.src.get(self.pos) {
                None => return Err("unterminated `(` in script".into()),
                Some(b'(') => {
                    depth += 1;
                    self.pos += 1;
                }
                Some(b')') => {
                    depth -= 1;
                    self.pos += 1;
                }
                Some(b'"') => {
                    self.string()?;
                }
                Some(_) => self.pos += 1,
            }
        }
        Ok(())
    }

    fn file_group(&mut self, out: &mut Vec<ScriptInput>, as_needed: bool) -> Result<(), String> {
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
            let w = self.word()?;
            if w == "AS_NEEDED" {
                self.file_group(out, true)?;
                continue;
            }
            if self.peek() == Some(b'(') && w != "-l" {
                // A nested group spelled without AS_NEEDED: not a filename.
                self.pos = save;
                return Err(format!("unexpected `(` in a file list {}", self.here()));
            }
            out.push(ScriptInput { path: w, as_needed });
        }
    }

    // --- SECTIONS --------------------------------------------------------

    /// The body of an INCLUDEd file used inside SECTIONS: the same commands,
    /// ending at the end of the file rather than at a `}`.
    fn sections_body_until_eof(&mut self, out: &mut Vec<Command>) -> Result<(), String> {
        self.include_eof = true;
        self.sections_body(out)
    }

    fn sections_body(&mut self, out: &mut Vec<Command>) -> Result<(), String> {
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
                "ENTRY" => {
                    self.expect("(")?;
                    self.ident()?;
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
                    let path = self.word()?;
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
                    let name = self.ident().unwrap_or_else(|_| w.clone());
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
    fn overlay_command(&mut self, out: &mut Vec<Command>) -> Result<(), String> {
        let group = self.st.next_overlay_id;
        self.st.next_overlay_id += 1;
        self.skip_ws();
        let addr = if self.peek() == Some(b':') {
            None
        } else {
            Some(self.expr()?)
        };
        self.expect(":")?;
        let mut at = None;
        let mut nocrossrefs = false;
        loop {
            self.skip_ws();
            if self.eat("{") {
                break;
            }
            let w = self.ident()?;
            match w.as_str() {
                "AT" => {
                    self.expect("(")?;
                    at = Some(self.expr()?);
                    self.expect(")")?;
                }
                "NOCROSSREFS" => nocrossrefs = true,
                other => return Err(format!("OVERLAY: unexpected `{other}`")),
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
            members.push(sec);
        }
        if members.is_empty() {
            return Err("an OVERLAY with no sections in it".into());
        }
        // The group's address and load address belong to its first section;
        // the rest follow it.
        members[0].addr = addr;
        members[0].at = at;
        // A trailing `>region` applies to every member, as it does in ld.
        self.skip_ws();
        if self.eat(">") {
            let region = self.word()?;
            for m in members.iter_mut() {
                m.region = Some(region.clone());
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
            let ident: String = name
                .trim_start_matches('.')
                .chars()
                .map(|c| if c.is_alphanumeric() { c } else { '_' })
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
                    id,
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
    fn section_contents(&mut self, sec: &mut OutputSection) -> Result<(), String> {
        loop {
            self.skip_ws();
            if self.eat("}") {
                return Ok(());
            }
            if self.eat(";") {
                continue;
            }
            if self.pos >= self.src.len() {
                return Err(format!("unterminated body of section {}", sec.name));
            }
            sec.body.push(self.section_body_command()?);
        }
    }

    /// One member of an `OVERLAY`: `name { contents } [:phdr] [=fill]` —
    /// no address and no colon, since the group decides both.
    fn output_section_body(&mut self, name: String) -> Result<OutputSection, String> {
        let mut sec = OutputSection {
            name_bytes: Box::leak(name.clone().into_bytes().into_boxed_slice()),
            name,
            addr: None,
            align: None,
            subalign: None,
            noload: false,
            region: None,
            lma_region: None,
            at: None,
            fill: None,
            phdrs: Vec::new(),
            only_if_write: None,
            overlay: None,
            body: Vec::new(),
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

    fn output_section(&mut self, name: String) -> Result<OutputSection, String> {
        let mut sec = OutputSection {
            name_bytes: Box::leak(name.clone().into_bytes().into_boxed_slice()),
            name,
            addr: None,
            align: None,
            subalign: None,
            noload: false,
            region: None,
            lma_region: None,
            at: None,
            fill: None,
            phdrs: Vec::new(),
            only_if_write: None,
            overlay: None,
            body: Vec::new(),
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
                let t = self.ident().unwrap_or_default();
                if matches!(t.as_str(), "NOLOAD" | "DSECT" | "COPY" | "INFO" | "OVERLAY")
                    && self.eat(")")
                {
                    sec.noload = t == "NOLOAD";
                    continue;
                }
                self.pos = save;
            }
            if sec.addr.is_some() {
                return Err(format!(
                    "expected `:` after the address of section {} {}",
                    sec.name,
                    self.here()
                ));
            }
            sec.addr = Some(self.expr()?);
        }
        // Between the `:` and the `{`: AT(...), ALIGN(...), SUBALIGN(...).
        loop {
            self.skip_ws();
            if self.eat("{") {
                break;
            }
            let w = self.ident()?;
            match w.as_str() {
                "ALIGN" => {
                    self.expect("(")?;
                    sec.align = Some(self.expr()?);
                    self.expect(")")?;
                }
                "SUBALIGN" => {
                    self.expect("(")?;
                    sec.subalign = Some(self.expr()?);
                    self.expect(")")?;
                }
                // `AT(expr)` is the load address; `AT>region` allocates one
                // from a memory region (parsed in the trailer below).
                "AT" => {
                    self.expect("(")?;
                    sec.at = Some(self.expr()?);
                    self.expect(")")?;
                }
                "ONLY_IF_RO" => sec.only_if_write = Some(false),
                "ONLY_IF_RW" => sec.only_if_write = Some(true),
                _ => return Err(format!("unexpected `{w}` before the body of {}", sec.name)),
            }
        }
        self.section_contents(&mut sec)?;
        // The trailer: `>region`, `AT>region`, `:phdr`, `=fill`.
        loop {
            self.skip_ws();
            if self.eat(">") {
                sec.region = Some(self.word()?);
                continue;
            }
            if self.eat("=") {
                sec.fill = Some(self.fill_value()?);
                continue;
            }
            if self.eat(":") {
                sec.phdrs.push(self.word()?);
                continue;
            }
            let save = self.pos;
            match self.ident() {
                Ok(w) if w == "AT" && self.eat(">") => {
                    sec.lma_region = Some(self.word()?);
                    continue;
                }
                _ => self.pos = save,
            }
            break;
        }
        // GNU ld's grammar ends an output section description with an
        // optional comma, and real scripts use it — the kernel's vDSO layout
        // writes `} :text =0x90909090,`.
        self.skip_ws();
        self.eat(",");
        Ok(sec)
    }
}
