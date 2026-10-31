use bald_script_expr::{Assign, AssignId, DataCommandId, Expr};
use bald_script_file_match::FilePattern;
use bald_script_fold::fold_constants_for;
use bald_script_name::Name;
use bald_script_operators::{BinOp, ConstantKind};
use bald_script_parse_policy::{is_sort_keyword, section_flag, unescape};
use bald_script_parse_state::{Parser, Result, expression_char};
use bald_script_sections::{DataCommand, Fill, InputSpec, InputSpecId, SecCommand};
use bald_script_sort_kind::{FileSort, SortKind};
use bald_symbol_pattern::Pattern;
pub const MAX_EXPR_DEPTH: u32 = 256;
pub enum AssignmentOrName {
    Assign(Assign),
    Name(Name),
}
pub trait ExprParser {
    fn lld_assignment(&mut self) -> Result<Option<Assign>>;
    fn section_body_command(&mut self) -> Result<SecCommand>;
    fn section_body_commands(&mut self, out: &mut Vec<SecCommand>) -> Result<()>;
    fn string_bytes(&mut self, bytes: &[u8], out: &mut Vec<SecCommand>);
    fn input_item(&mut self) -> Result<InputSpec> {
        self.input_item_for(false)
    }
    fn input_item_for(&mut self, require_list: bool) -> Result<InputSpec>;
    fn input_flags(&mut self, spec: &mut InputSpec) -> Result<()>;
    fn input_exclusions(&mut self) -> Result<Vec<FilePattern>>;
    fn assignment_end(&mut self) -> Result<()>;
    fn assign_rest(&mut self, name: Name, provide: bool, hidden: bool) -> Result<Option<Assign>>;
    fn assignment_or_name(
        &mut self,
        name: Name,
        provide: bool,
        hidden: bool,
    ) -> Result<AssignmentOrName>;
    fn provide_call(&mut self, kind: &str) -> Result<Assign> {
        self.provide_call_for(kind, false)
    }
    fn provide_call_for(&mut self, kind: &str, wild: bool) -> Result<Assign>;
    fn fill_value(&mut self) -> Result<Fill> {
        self.fill_value_for(false)
    }
    fn fill_value_for(&mut self, trailer: bool) -> Result<Fill>;
    fn assert_call(&mut self) -> Result<(Expr, Name)>;
    fn expr(&mut self) -> Result<Expr>;
    fn paren_expr(&mut self) -> Result<Expr>;
    fn paren_pair(&mut self) -> Result<(Expr, Expr)>;
    fn binary(&mut self, min_prec: u8) -> Result<Expr>;
    fn unary(&mut self) -> Result<Expr>;
    fn unary_operand(&mut self) -> Result<Expr>;
    fn primary(&mut self) -> Result<Expr>;
    fn call(&mut self, name: String) -> Result<Expr>;
    fn number(&mut self) -> Result<Expr>;
}
impl<'a> ExprParser for Parser<'a> {
    fn lld_assignment(&mut self) -> Result<Option<Assign>> {
        if !self.st.lld { return Ok(None); }
        let save = self.pos;
        if let Some(name) = self.optional_statement_name()? {
            if name == "ASSERT" || !bald_script_parse_selectors::assignment_boundaries(self) { self.pos = save; return Ok(None); }
            if let Some(a) = self.assign_rest(name, false, false)? {
                self.assignment_end()?;
                return Ok(Some(a));
            }
        }
        self.pos = save;
        Ok(None)
    }
    fn section_body_command(&mut self) -> Result<SecCommand> {
        if !self.src[self.pos..].starts_with(b"ASSERT") {
            if let Some(a) = self.lld_assignment()? { return Ok(SecCommand::Assign(a)); }
        }
        let save = self.pos;
        let raw = self.wild_slice()?;
        let w = std::str::from_utf8(raw).unwrap_or("");
        match w {
            "KEEP" if self.src[self.pos - 1] != b'"' => {
                self.expect("(")?;
                let mut spec = self.input_item_for(self.st.lld)?;
                self.expect(")")?;
                spec.keep = true;
                self.st.spec_flags[spec.rank.index()].0 = true;
                return Ok(SecCommand::Input(spec));
            }
            "PROVIDE" | "PROVIDE_HIDDEN" | "HIDDEN" if self.src[self.pos - 1] != b'"' => {
                let a = self.provide_call_for(w, true)?;
                self.expect(";")?;
                return Ok(SecCommand::Assign(a));
            }
            "ASSERT" if self.src[self.pos - 1] != b'"' => {
                let (e, msg) = self.assert_call()?;
                if self.st.lld {
                    self.eat(";");
                } else {
                    self.expect(";")?;
                }
                let id = self.st.next_assign_id;
                self.st.next_assign_id += 1;
                return Ok(SecCommand::Assign(Assign {
                    id: AssignId::from_u32(id),
                    name: ".".into(),
                    expr: Expr::Bin(
                        BinOp::Add,
                        Box::new(Expr::Dot),
                        Box::new(Expr::Bin(
                            BinOp::Mul,
                            Box::new(Expr::Num(0)),
                            Box::new(Expr::Assert(Box::new(e), msg)),
                        )),
                    ),
                    overlay_boundary: false,
                    provide: false,
                    hidden: false,
                }));
            }
            "BYTE" | "SHORT" | "LONG" | "QUAD" | "SQUAD" if self.src[self.pos - 1] != b'"' => {
                let expr = self.paren_expr()?;
                self.eat(";");
                let id = self.st.next_data_id;
                self.st.next_data_id += 1;
                let size = match w {
                    "BYTE" => 1,
                    "SHORT" => 2,
                    "LONG" => 4,
                    _ => 8,
                };
                return Ok(SecCommand::Data(DataCommand {
                    id: DataCommandId::from_u32(id),
                    size,
                    expr,
                }));
            }
            "ASCIZ" | "LINKER_VERSION" if self.src[self.pos - 1] != b'"' => {
                return Err(format!("{w} belongs in an output section's body").into());
            }
            "FILL" if self.src[self.pos - 1] != b'"' => {
                self.expect("(")?;
                let fill = self.fill_value()?;
                self.expect(")")?;
                self.eat(";");
                return Ok(SecCommand::Fill(fill));
            }
            _ => {}
        }
        self.pos = save;
        let named = self.optional_statement_name()?;
        if named.is_some() && !bald_script_parse_selectors::assignment_boundaries(self) {
            self.pos = save;
            return Ok(SecCommand::Input(self.input_item()?));
        }
        let name = named.unwrap_or_else(|| w.into());
        if let Some(a) = self.assign_rest(name, false, false)? {
            self.assignment_end()?;
            return Ok(SecCommand::Assign(a));
        }
        self.pos = save;
        Ok(SecCommand::Input(self.input_item()?))
    }
    fn section_body_commands(&mut self, out: &mut Vec<SecCommand>) -> Result<()> {
        if let Some(a) = self.lld_assignment()? { out.push(SecCommand::Assign(a)); return Ok(()); }
        let save = self.pos;
        if self.st.lld && self.eat("KEEP") {
            self.expect("(")?;
            let inner = self.pos;
            if self.unquoted_word_is("CLASS") {
                self.pos = inner;
                self.section_body_commands(out)?;
                self.expect(")")?;
                return Ok(());
            }
            self.pos = save;
        }
        let raw = self.wild_slice()?;
        match std::str::from_utf8(raw).unwrap_or("") {
            "CLASS" if self.st.lld && self.src[self.pos - 1] != b'"' => {
                self.expect("(")?;
                let name = self.symbol_name()?;
                self.expect(")")?;
                let class = self
                    .st
                    .classes
                    .get_mut(&name)
                    .ok_or_else(|| format!("undefined section class '{name}'"))?;
                out.extend(class.inputs.iter().cloned().map(SecCommand::Input));
                class.used = true;
                self.st.class_references.push(name);
            }
            "CONSTRUCTORS" | "CREATE_OBJECT_SYMBOLS" if self.src[self.pos - 1] != b'"' => {
                self.eat(";");
            }
            "SORT" | "SORT_BY_NAME"
                if self.src[self.pos - 1] != b'"'
                    && self.eat("(")
                    && self.eat("CONSTRUCTORS")
                    && self.eat(")") =>
            {
                self.eat(";");
            }
            "SQUAD" if self.st.lld && self.src[self.pos - 1] != b'"' => {
                self.expect("(")?;
                while !self.eat(")") {
                    match self.peek() {
                        Some(b'"') => {
                            self.quoted_bytes()?;
                        }
                        Some(_) => self.pos += 1,
                        None => {
                            self.expect(")")?;
                        }
                    }
                }
                self.eat(";");
            }
            "ASCIZ" if self.src[self.pos - 1] != b'"' => {
                let text = self.word_bytes()?;
                self.eat(";");
                if self.st.lld {
                    return Ok(());
                }
                let mut bytes = unescape(&text);
                bytes.push(0);
                self.string_bytes(&bytes, out);
            }
            // GNU ld writes its version string here only when `--enable-linker-version` came before the script, and nothing otherwise.
            "LINKER_VERSION" if self.src[self.pos - 1] != b'"' => {
                self.eat(";");
                if self.st.linker_version {
                    let mut bytes = format!("bald {}", env!("CARGO_PKG_VERSION")).into_bytes();
                    bytes.push(0);
                    self.string_bytes(&bytes, out);
                }
            }
            _ => {
                self.pos = save;
                out.push(self.section_body_command()?);
            }
        }
        Ok(())
    }
    fn string_bytes(&mut self, bytes: &[u8], out: &mut Vec<SecCommand>) {
        for &b in bytes {
            let id = self.st.next_data_id;
            self.st.next_data_id += 1;
            out.push(SecCommand::Data(DataCommand {
                id: DataCommandId::from_u32(id),
                size: 1,
                expr: Expr::Num(b.into()),
            }));
        }
    }
    #[expect(clippy::wildcard_enum_match_arm)]
    fn input_item_for(&mut self, require_list: bool) -> Result<InputSpec> {
        let rank = self.st.rank;
        self.st.rank =
            self.st.rank.checked_add(1).ok_or_else(|| {
                "linker script contains too many input specifications".to_string()
            })?;
        self.st
            .spec_flags
            .push((false, SortKind::None, FileSort::None));
        let mut spec = InputSpec {
            rank: InputSpecId::from_u32(rank),
            file: FilePattern::parse("*"),
            exclude: Vec::new(),
            sections: Vec::new(),
            common: false,
            keep: false,
            sort: SortKind::None,
            pattern_sorts: Vec::new(),
            file_sort: FileSort::None,
            want_flags: 0,
            reject_flags: 0,
        };
        self.skip_ws();
        if self.peek() != Some(b'(') {
            let mut quoted = self.peek() == Some(b'"');
            let mut bytes = bald_script_parse_selectors::filename_token(self)?;
            let mut w = std::str::from_utf8(bytes).unwrap_or("");
            let mut prefix = bald_script_clause_policy::Sequence::default();
            while !quoted && (w == "INPUT_SECTION_FLAGS" || (!self.st.lld && w == "EXCLUDE_FILE")) {
                if !prefix.advance(if w == "EXCLUDE_FILE" { 2 } else { 1 }, false) {
                    if self.st.lld {
                        break;
                    }
                    return Err(
                        format!("repeated or misordered `{w}` before the input file").into(),
                    );
                }
                if w == "EXCLUDE_FILE" {
                    let exclude = self.input_exclusions()?;
                    if !self.st.lld {
                        spec.exclude.extend(exclude);
                    }
                } else {
                    self.input_flags(&mut spec)?;
                }
                quoted = self.peek() == Some(b'"');
                bytes = bald_script_parse_selectors::filename_token(self)?;
                w = std::str::from_utf8(bytes).unwrap_or("");
            }
            if !quoted && is_sort_keyword(w) && self.peek() == Some(b'(') {
                if self.st.lld {
                    return Err("filename sorting wrappers are not supported by LLD".into());
                }
                // SORT_BY_NAME(file)(sections): the files are put in order, and the section order applies within each one.
                let (chain, names) =
                    bald_script_parse_selectors::sort_group(self, w.to_owned(), true)?;
                let [
                    bald_script_parse_selectors::SortPattern {
                        name: pattern,
                        exclude,
                        ..
                    },
                ] = names.as_slice()
                else {
                    return Err(format!(
                        "{} around a file name takes exactly one pattern {}",
                        chain[0],
                        self.here()
                    )
                    .into());
                };
                spec.file = FilePattern::parse_bytes(pattern);
                spec.exclude.extend(exclude.iter().cloned());
                spec.file_sort = bald_script_sort_policy::file(&chain)?;
                self.st.spec_flags[InputSpecId::from_u32(rank).index()].2 = spec.file_sort;
                if self.peek() != Some(b'(') {
                    return Err("filename sorting requires an input section list".into());
                }
            } else {
                spec.file = FilePattern::parse_bytes_for(bytes, self.st.lld, quoted)?;
            }
        }
        if !self.eat("(") {
            if require_list {
                return Err("KEEP requires an input section list".into());
            }
            spec.add_section("*", Vec::new());
            spec.common = true;
            return Ok(spec);
        }
        let mut exclusions = Vec::new();
        let mut pending_exclusion = false;
        let mut common_sort = SortKind::None;
        let mut plain_start = 0;
        loop {
            self.skip_ws();
            if self.eat(")") {
                if pending_exclusion || !self.st.lld && spec.sections.is_empty() && !spec.common {
                    return Err("expected an input section pattern".into());
                }
                bald_script_parse_selectors::record_group(&mut spec, &mut plain_start, self.st.lld);
                break;
            }
            if self.peek() == Some(b',')
                && (self.st.lld
                    || self
                        .src
                        .get(self.pos + 1)
                        .is_none_or(|b| b.is_ascii_whitespace() || *b == b')'))
            {
                self.pos += 1;
                continue;
            }
            if self.peek() == Some(b'"') {
                let bytes = self.quoted_bytes()?;
                let pattern = Pattern::parse_section_bytes(bytes, self.st.lld)?;
                spec.add_pattern(
                    pattern,
                    bald_script_parse_selectors::take_exclusions(&mut exclusions, self.st.lld),
                );
                pending_exclusion = false;
                continue;
            }
            let w = self.wild_word()?;
            match w.as_str() {
                "EXCLUDE_FILE" => {
                    if pending_exclusion {
                        return Err("EXCLUDE_FILE requires a following section pattern".into());
                    }
                    exclusions = self.input_exclusions()?;
                    pending_exclusion = true;
                }
                keyword if is_sort_keyword(keyword) && self.peek() == Some(b'(') => {
                    if pending_exclusion {
                        return Err("EXCLUDE_FILE must be inside the sorting wrapper".into());
                    }
                    bald_script_parse_selectors::record_group(
                        &mut spec,
                        &mut plain_start,
                        self.st.lld,
                    );
                    exclusions.clear();
                    let (chain, names) =
                        bald_script_parse_selectors::sort_group(self, w.clone(), false)?;
                    if !self.st.lld && names.len() != 1 {
                        return Err("GNU section sorting requires exactly one pattern".into());
                    }
                    let kind = bald_script_sort_policy::section(&chain, self.st.lld)?;
                    let outer = std::mem::take(&mut exclusions);
                    for bald_script_parse_selectors::SortPattern {
                        name,
                        exclude: inner,
                        start,
                    } in names
                    {
                        if start {
                            bald_script_parse_selectors::record_group(
                                &mut spec,
                                &mut plain_start,
                                self.st.lld,
                            );
                        }
                        let mut exclusions = outer.clone();
                        exclusions.extend(inner);
                        if name == "COMMON" {
                            common_sort = kind;
                            spec.add_common(exclusions);
                        } else {
                            spec.add_pattern(
                                Pattern::parse_section_bytes(&name, self.st.lld)?,
                                exclusions,
                            );
                            *spec.pattern_sorts.last_mut().unwrap() =
                                (kind, chain[0] == "SORT_NONE");
                        }
                    }
                    bald_script_parse_selectors::record_group(
                        &mut spec,
                        &mut plain_start,
                        self.st.lld,
                    );
                }
                "COMMON" => {
                    spec.add_common(bald_script_parse_selectors::take_exclusions(
                        &mut exclusions,
                        self.st.lld,
                    ));
                    pending_exclusion = false;
                }
                "INPUT_SECTION_FLAGS" => {
                    return Err("INPUT_SECTION_FLAGS must precede the file selector".into());
                }
                _ => {
                    spec.add_pattern(
                        Pattern::parse_section_bytes(w.as_bytes(), self.st.lld)?,
                        bald_script_parse_selectors::take_exclusions(&mut exclusions, self.st.lld),
                    );
                    pending_exclusion = false;
                }
            }
        }
        spec.sort = match bald_script_sort_policy::summary(&spec.pattern_sorts) {
            SortKind::None => common_sort,
            kind => kind,
        };
        self.st.spec_flags[InputSpecId::from_u32(rank).index()].1 = spec.sort;
        spec.common |= spec
            .sections
            .iter()
            .any(|pattern| pattern.matches(b"COMMON"));
        Ok(spec)
    }
    fn input_exclusions(&mut self) -> Result<Vec<FilePattern>> {
        bald_script_parse_selectors::exclusions(self)
    }
    fn input_flags(&mut self, spec: &mut InputSpec) -> Result<()> {
        self.expect("(")?;
        loop {
            let token = self.flag_word()?;
            let (negated, bytes) = match token.as_bytes().strip_prefix(b"!") {
                Some(bytes) => (true, bytes),
                None => (false, token.as_bytes()),
            };
            let name = std::str::from_utf8(bytes).ok();
            let named = name
                .and_then(|name| {
                    section_flag(name).or(match name {
                        "SHF_ARM_PURECODE" | "SHF_AARCH64_PURECODE" if self.st.lld => {
                            Some(0x2000_0000)
                        }
                        "SHF_MASKOS" if !self.st.lld => Some(0x0ff0_0000),
                        _ => None,
                    })
                })
                .filter(|_| self.st.lld || name != Some("SHF_COMPRESSED"));
            let bit = named.or_else(|| {
                let numeric = self.st.lld
                    && (bytes.first().is_some_and(u8::is_ascii_digit)
                        || bytes.len() > 1 && matches!(bytes.last(), Some(b'h' | b'H')));
                if !numeric {
                    return None;
                }
                bald_script_number::scan_for(bytes, true)
                    .ok()
                    .flatten()
                    .filter(|(_, length)| *length > 0 && *length == bytes.len())
                    .map(|(value, _)| value)
            });
            if let Some(bit) = bit {
                if negated {
                    spec.reject_flags |= bit;
                } else {
                    spec.want_flags |= bit;
                }
            } else if self.st.lld {
                return Err(format!(
                    "INPUT_SECTION_FLAGS: unknown flag `{}`",
                    String::from_utf8_lossy(bytes)
                )
                .into());
            } else {
                self.st.lex_warnings.push(format!(
                    "unrecognized INPUT_SECTION_FLAG {}",
                    String::from_utf8_lossy(bytes)
                ));
                spec.want_flags |= 1;
                spec.reject_flags |= 1;
            }
            if self.eat(")") {
                return Ok(());
            }
            self.expect("&")?;
        }
    }
    #[inline]
    fn assignment_end(&mut self) -> Result<()> {
        if self.eat(";") || !self.st.lld && self.eat(",") {
            Ok(())
        } else {
            self.expect(";")
        }
    }
    /// Parse the `= expr;` half of an assignment. Returns None (leaving the / cursor where it was) when what follows is not an assignment operator, / which is how an output section description is told from a symbol.
    #[inline]
    fn assign_rest(&mut self, name: Name, provide: bool, hidden: bool) -> Result<Option<Assign>> {
        Ok(match self.assignment_or_name(name, provide, hidden)? {
            AssignmentOrName::Assign(assignment) => Some(assignment),
            AssignmentOrName::Name(_) => None,
        })
    }
    fn assignment_or_name(
        &mut self,
        name: Name,
        provide: bool,
        hidden: bool,
    ) -> Result<AssignmentOrName> {
        self.skip_ws();
        if !self.st.lld && self.src[self.pos..].starts_with(b"%=") {
            self.st
                .lex_warnings
                .push(bald_script_name_lex::ignored_warning(b'%'));
            self.pos += 1;
        }
        let op = if self.src[self.pos..].starts_with(b"==") {
            return Ok(AssignmentOrName::Name(name));
        } else if self.eat("+=") {
            Some(BinOp::Add)
        } else if self.eat("-=") {
            Some(BinOp::Sub)
        } else if self.eat("*=") {
            Some(BinOp::Mul)
        } else if self.eat("/=") {
            Some(BinOp::Div)
        } else if self.eat("<<=") {
            Some(BinOp::Shl)
        } else if self.eat(">>=") {
            Some(BinOp::Shr)
        } else if self.eat("&=") {
            Some(BinOp::And)
        } else if self.eat("^=") {
            Some(BinOp::Xor)
        } else if self.eat("|=") {
            Some(BinOp::Or)
        } else if self.eat("=") {
            None
        } else {
            return Ok(AssignmentOrName::Name(name));
        };
        let rhs = self.expr()?;
        let expr = match op {
            None => rhs,
            Some(op) => {
                let lhs = if name == "." {
                    Expr::Dot
                } else {
                    Expr::Sym(name.clone())
                };
                Expr::Bin(op, Box::new(lhs), Box::new(rhs))
            }
        };
        let id = self.st.next_assign_id;
        self.st.next_assign_id += 1;
        let assignment = Assign {
            id: AssignId::from_u32(id),
            name,
            expr,
            overlay_boundary: false,
            provide,
            hidden,
        };
        self.st.overlay_selection.user(&assignment);
        Ok(AssignmentOrName::Assign(assignment))
    }
    fn provide_call_for(&mut self, kind: &str, wild: bool) -> Result<Assign> {
        self.expect("(")?;
        let name = if self.st.lld {
            self.symbol_name()?
        } else {
            self.script_name_bytes()?
        };
        self.skip_ws();
        if !self.src[self.pos..].starts_with(b"=") || self.src[self.pos..].starts_with(b"==") {
            return Err(format!("{kind} requires `=`").into());
        }
        if wild
            && !self.st.lld
            && self
                .src
                .get(self.pos + 1)
                .is_some_and(|b| !b.is_ascii_whitespace())
        {
            return Err("PROVIDE `=` must be separated from its expression".into());
        }
        let a = self
            .assign_rest(name, kind != "HIDDEN", kind != "PROVIDE")?
            .ok_or_else(|| format!("{kind} needs an assignment {}", self.here()))?;
        self.expect(")")?;
        Ok(a)
    }
    fn fill_value_for(&mut self, trailer: bool) -> Result<Fill> {
        if let Some(fill) = bald_script_fill_eval::lexical(self)? {
            return Ok(fill);
        }
        let e = if trailer && self.st.lld {
            self.unary()?
        } else {
            self.expr()?
        };
        let missing = std::cell::RefCell::new(Vec::new());
        let value = bald_script_fill_eval::evaluate(
            e,
            &bald_script_fill_eval::FillEnv {
                lld: self.st.lld,
                pages: self.st.pages,
                regions: &self.st.fill_regions,
                aliases: &self.st.fill_aliases,
                active: std::cell::RefCell::new(Vec::new()),
                missing_regions: Some(&missing),
            },
        )
        .map_err(|m| format!("fill value: {m}"))?;
        for name in missing.into_inner() {
            self.st.reference_region(&name);
        }
        if self.st.lld && value > u64::from(u32::MAX) {
            return Err("fill value exceeds 32 bits".into());
        }
        let bytes = value.to_be_bytes()[4..].to_vec();
        Ok(Fill { bytes })
    }
    fn assert_call(&mut self) -> Result<(Expr, Name)> {
        self.expect("(")?;
        let e = self.expr()?;
        self.expect(",")?;
        self.skip_ws();
        if !self.st.lld && self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
            return Err("ASSERT expects a message, found a number".into());
        }
        let msg = if self.st.lld {
            self.script_name_bytes()?
        } else {
            self.word_bytes()?
        };
        self.expect(")")?;
        Ok((e, msg))
    }
    fn expr(&mut self) -> Result<Expr> {
        let mut c = self.binary(0)?;
        if self.eat("?") {
            // The arms recurse through `expr`, not `unary`: count them as a level too, or a chain of `?:` nests without bound.
            if self.st.expr_depth >= MAX_EXPR_DEPTH {
                return Err(format!(
                    "expression nested more than {MAX_EXPR_DEPTH} levels deep {}",
                    self.here()
                )
                .into());
            }
            self.st.expr_depth += 1;
            let arms = (|| -> Result<(Expr, Expr)> {
                let a = self.expr()?;
                self.expect(":")?;
                Ok((a, self.expr()?))
            })();
            self.st.expr_depth -= 1;
            let (a, b) = arms?;
            c = Expr::Cond(Box::new(c), Box::new(a), Box::new(b));
        }
        fold_constants_for(c, self.st.lld).map_err(|error| error.to_string().into())
    }
    fn paren_expr(&mut self) -> Result<Expr> {
        self.expect("(")?;
        let e = self.expr()?;
        self.expect(")")?;
        Ok(e)
    }
    fn paren_pair(&mut self) -> Result<(Expr, Expr)> {
        self.expect("(")?;
        let a = self.expr()?;
        self.expect(",")?;
        let b = self.expr()?;
        self.expect(")")?;
        Ok((a, b))
    }
    /// Precedence-climbing over the C operator set ld's expressions use. / The operators this level takes apply left to right, so they collect / into one flat [`Expr::Chain`] rather than a tree as deep as the run.
    fn binary(&mut self, min_prec: u8) -> Result<Expr> {
        let lhs = self.unary()?;
        let mut rest = Vec::new();
        loop {
            self.skip_expression_noise();
            let Some((op, prec, len)) = bald_script_parse_policy::binary_operator(
                &self.src[self.pos..],
                bald_script_parse_state::discard_trailer,
            ) else {
                break;
            };
            if prec < min_prec {
                break;
            }
            self.pos += len;
            let rhs = self.binary(prec + 1)?;
            if matches!(op, BinOp::Div | BinOp::Mod)
                && !matches!(&rhs, Expr::Num(value) if *value != 0)
            {
                self.st.check_assignment_arithmetic = true;
            }
            rest.push((op, rhs));
        }
        Ok(match rest.len() {
            0 => lhs,
            1 => {
                let (op, rhs) = rest.pop().expect("one operand");
                Expr::Bin(op, Box::new(lhs), Box::new(rhs))
            }
            _ => Expr::Chain(Box::new(lhs), rest),
        })
    }
    /// Every level of nesting — a parenthesis, a function's operand, a / unary operator — passes through here, so this is where the depth is / bounded: parsing, folding and evaluating all recurse once per level.
    fn unary(&mut self) -> Result<Expr> {
        if self.st.expr_depth >= MAX_EXPR_DEPTH {
            return Err(format!(
                "expression nested more than {MAX_EXPR_DEPTH} levels deep {}",
                self.here()
            )
            .into());
        }
        self.st.expr_depth += 1;
        let e = self.unary_operand();
        self.st.expr_depth -= 1;
        e
    }
    fn unary_operand(&mut self) -> Result<Expr> {
        self.skip_expression_noise();
        if self.eat("-") {
            return Ok(Expr::Neg(Box::new(self.unary()?)));
        }
        if self.eat("~") {
            return Ok(Expr::Not(Box::new(self.unary()?)));
        }
        if self.src[self.pos..].starts_with(b"!=") {
            return Err(format!("unexpected `!=` {}", self.here()).into());
        }
        if self.eat("!") {
            return Ok(Expr::LogicalNot(Box::new(self.unary()?)));
        }
        if self.eat("+") {
            return self.unary();
        }
        self.primary()
    }
    fn primary(&mut self) -> Result<Expr> {
        self.skip_ws();
        if self.eat("(") {
            let e = self.expr()?;
            self.expect(")")?;
            return Ok(e);
        }
        match self.peek() {
            Some(b'.')
                if self
                    .src
                    .get(self.pos + 1)
                    .is_none_or(|&b| !expression_char(b, self.st.lld)) =>
            {
                self.pos += 1;
                return Ok(Expr::Dot);
            }
            Some(b'"') => {
                let name = self.symbol_name()?;
                return Ok(if name == "." {
                    Expr::Dot
                } else {
                    Expr::Sym(name)
                });
            }
            Some(b) if b.is_ascii_digit() => return self.number(),
            Some(b'$')
                if bald_script_number::scan_for(&self.src[self.pos..], self.st.lld)?.is_some() =>
            {
                return self.number();
            }
            None => return Err("expected an expression, found end of script".into()),
            _ => {}
        }
        let name = self.ident()?;
        if name == "." {
            return Ok(Expr::Dot);
        }
        if self.peek() != Some(b'(') {
            if bald_script_parse_policy::expression_function(&name)
                || !self.st.lld
                    && name != "SIZEOF_HEADERS"
                    && (bald_script_parse_policy::expression_reserved(&name)
                        || bald_script_parse_policy::expression_keyword(&name))
            {
                return Err(format!("expected `(` after {name}").into());
            }
            if name.len() > 1
                && (matches!(name.as_bytes().last(), Some(b'h' | b'H'))
                    || !self.st.lld
                        && matches!(
                            name.as_bytes().last(),
                            Some(b'x' | b'X' | b'b' | b'B' | b'o' | b'O' | b'd' | b'D')
                        ))
                && name.as_bytes()[..name.len() - 1]
                    .iter()
                    .all(u8::is_ascii_hexdigit)
                && let Some((value, _)) =
                    bald_script_number::scan_for(name.as_bytes(), self.st.lld)?
            {
                return Ok(Expr::Num(value));
            }
            return Ok(match name.as_str() {
                "SIZEOF_HEADERS" => Expr::SizeOfHeaders,
                _ => Expr::Sym(name.into()),
            });
        }
        self.call(name)
    }
    /// Built-in calls stay out of the frame each parenthesis level pays for.
    #[inline(never)]
    #[expect(clippy::wildcard_enum_match_arm)]
    fn call(&mut self, name: String) -> Result<Expr> {
        match name.as_str() {
            "ALIGN" => {
                self.expect("(")?;
                let first = self.expr()?;
                let e = if self.eat(",") {
                    Expr::Align(Some(Box::new(first)), Box::new(self.expr()?))
                } else {
                    Expr::Align(None, Box::new(first))
                };
                self.expect(")")?;
                Ok(e)
            }
            "ADDR" | "LOADADDR" | "SIZEOF" | "ALIGNOF" | "DEFINED" | "ORIGIN" | "LENGTH" => {
                self.expect("(")?;
                if matches!(name.as_str(), "ADDR" | "LOADADDR" | "SIZEOF" | "ALIGNOF") {
                    let arg = self.section_bytes()?;
                    self.expect(")")?;
                    return Ok(match name.as_str() {
                        "ADDR" => Expr::Addr(arg),
                        "LOADADDR" => Expr::LoadAddr(arg),
                        "SIZEOF" => Expr::SizeOf(arg),
                        _ => Expr::AlignOf(arg),
                    });
                }
                if name == "DEFINED" {
                    let quoted = self.peek() == Some(b'"');
                    let arg = self.symbol_name()?;
                    if !self.st.lld
                        && !quoted
                        && (bald_script_parse_policy::expression_reserved(&arg.to_string())
                            || bald_script_parse_policy::expression_keyword(&arg.to_string()))
                    {
                        return Err("expected a symbol name, found a keyword".into());
                    }
                    self.expect(")")?;
                    return Ok(Expr::Defined(arg));
                }
                let arg = self.section_bytes()?;
                self.expect(")")?;
                if self.st.lld
                    && self.st.validate_memory_regions
                    && !self.st.fill_regions.iter().any(|region| region.name == arg)
                    && !self.st.fill_aliases.iter().any(|(alias, _)| alias == &arg)
                {
                    return Err(format!("memory region not defined: {arg}").into());
                }
                Ok(match name.as_str() {
                    "ORIGIN" => Expr::Origin(arg),
                    "LENGTH" => Expr::Length(arg),
                    _ => unreachable!(),
                })
            }
            "ABSOLUTE" => Ok(Expr::Absolute(Box::new(self.paren_expr()?))),
            // GNU NEXT converts its alignment operand to an absolute address.
            "BLOCK" if !self.st.lld => Ok(Expr::Align(None, Box::new(self.paren_expr()?))),
            "NEXT" if !self.st.lld => Ok(Expr::Absolute(Box::new(Expr::Align(
                None,
                Box::new(match self.paren_expr()? {
                    a @ (Expr::Num(_) | Expr::Absolute(_)) => a,
                    a => Expr::Absolute(Box::new(a)),
                }),
            )))),
            "LOG2CEIL" => Ok(Expr::Log2Ceil(Box::new(self.paren_expr()?))),
            "MAX" | "MIN" => {
                let (a, b) = self.paren_pair()?;
                Ok(if name == "MAX" {
                    Expr::Max(Box::new(a), Box::new(b))
                } else {
                    Expr::Min(Box::new(a), Box::new(b))
                })
            }
            "CONSTANT" => {
                self.expect("(")?;
                let k = if self.st.lld {
                    self.script_name_bytes()?.to_string()
                } else {
                    self.ident()?
                };
                self.expect(")")?;
                Ok(Expr::Constant(match k.as_str() {
                    "MAXPAGESIZE" => ConstantKind::MaxPageSize,
                    "COMMONPAGESIZE" => ConstantKind::CommonPageSize,
                    _ => return Err(format!("CONSTANT({k}) is not a known constant").into()),
                }))
            }
            "SEGMENT_START" => {
                self.expect("(")?;
                let segment = self.string()?;
                self.expect(",")?;
                let d = self.expr()?;
                self.expect(")")?;
                // LLD forwards the default ExprValue, including its provenance and type, even when an explicit segment address exists.
                if self.st.lld {
                    Ok(d)
                } else {
                    Ok(Expr::SegmentStart(segment, Box::new(d)))
                }
            }
            "ASSERT" => {
                let (e, msg) = self.assert_call()?;
                Ok(Expr::Assert(Box::new(e), msg))
            }
            "DATA_SEGMENT_ALIGN" | "DATA_SEGMENT_RELRO_END" => {
                let (a, b) = self.paren_pair()?;
                Ok(if name == "DATA_SEGMENT_ALIGN" {
                    Expr::DataSegmentAlign(Box::new(a), Box::new(b))
                } else {
                    Expr::DataSegmentRelroEnd(Box::new(a), Box::new(b))
                })
            }
            "DATA_SEGMENT_END" if self.st.lld => {
                self.expect("(")?;
                self.expect(".")?;
                self.expect(")")?;
                Ok(Expr::DataSegmentEnd(Box::new(Expr::Dot)))
            }
            "DATA_SEGMENT_END" => Ok(Expr::DataSegmentEnd(Box::new(self.paren_expr()?))),
            _ => {
                if self.output_address && self.st.expr_depth == 1 {
                    let save = self.pos;
                    self.expect("(")?;
                    let section_type = if self.peek() == Some(b'"') {
                        false
                    } else {
                        match self.optional_ident()?.as_deref() {
                            Some("TYPE") => self.peek() == Some(b'='),
                            Some("READONLY") => matches!(self.peek(), Some(b')' | b'(')),
                            Some("NOLOAD" | "DSECT" | "COPY" | "INFO" | "OVERLAY") => self.eat(")"),
                            _ => false,
                        }
                    };
                    self.pos = save;
                    if section_type {
                        return Ok(Expr::Sym(name.into()));
                    }
                }
                Err(format!("unknown function `{name}()` in a script expression").into())
            }
        }
    }
    fn number(&mut self) -> Result<Expr> {
        self.skip_ws();
        let start = self.pos;
        let Some((value, len)) = bald_script_number::scan_for(&self.src[start..], self.st.lld)?
        else {
            return Err(format!("malformed number {}", self.here()).into());
        };
        self.pos += len;
        if self
            .src
            .get(self.pos)
            .is_some_and(|&b| b.is_ascii_alphanumeric() || b == b'_')
        {
            let bad = String::from_utf8_lossy(&self.src[start..self.pos + 1]).into_owned();
            return Err(format!("malformed number `{bad}`").into());
        }
        Ok(Expr::Num(value))
    }
}
