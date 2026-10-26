use bald_script_expr::{Assign, AssignId, DataCommandId, Expr};
use bald_script_file_match::FilePattern;
use bald_script_fold::fold_constants_for;
use bald_script_name::Name;
use bald_script_operators::{BinOp, ConstantKind};
use bald_script_parse_state::{Parser, Result, ident_char, section_flag};
use bald_script_sections::{
    DataCommand, FileSort, Fill, InputSpec, InputSpecId, SecCommand, SortKind,
};
/// Bound recursive parsing, folding and evaluation.
pub const MAX_EXPR_DEPTH: u32 = 256;
pub trait ExprParser {
    fn section_body_command(&mut self) -> Result<SecCommand>;
    fn section_body_commands(&mut self, out: &mut Vec<SecCommand>) -> Result<()>;
    fn string_bytes(&mut self, bytes: &[u8], out: &mut Vec<SecCommand>);
    fn input_item(&mut self) -> Result<InputSpec>;
    fn input_flags(&mut self, spec: &mut InputSpec) -> Result<()>;
    fn input_exclusions(&mut self) -> Result<Vec<FilePattern>>;
    fn assign_rest(&mut self, name: Name, provide: bool, hidden: bool) -> Result<Option<Assign>>;
    fn provide_call(&mut self, kind: &str) -> Result<Assign>;
    fn fill_value(&mut self) -> Result<Fill> {
        self.fill_value_for(false)
    }
    fn fill_value_for(&mut self, trailer: bool) -> Result<Fill>;
    fn assert_call(&mut self) -> Result<(Expr, Name)>;
    fn expr(&mut self) -> Result<Expr>;
    fn paren_expr(&mut self) -> Result<Expr>;
    fn paren_pair(&mut self) -> Result<(Expr, Expr)>;
    fn binary(&mut self, min_prec: u8) -> Result<Expr>;
    fn peek_binop(&self) -> Option<(BinOp, u8, usize)>;
    fn unary(&mut self) -> Result<Expr>;
    fn unary_operand(&mut self) -> Result<Expr>;
    fn primary(&mut self) -> Result<Expr>;
    fn call(&mut self, name: String) -> Result<Expr>;
    fn number(&mut self) -> Result<Expr>;
}
impl<'a> ExprParser for Parser<'a> {
    fn section_body_command(&mut self) -> Result<SecCommand> {
        let save = self.pos;
        let raw = self.wild_bytes()?;
        let w = std::str::from_utf8(&raw).unwrap_or("");
        match w {
            "KEEP" if self.src[self.pos - 1] != b'"' => {
                self.expect("(")?;
                let mut spec = self.input_item()?;
                self.expect(")")?;
                spec.keep = true;
                self.st.spec_flags[spec.rank.index()].0 = true;
                return Ok(SecCommand::Input(spec));
            }
            "PROVIDE" | "PROVIDE_HIDDEN" | "HIDDEN" if self.src[self.pos - 1] != b'"' => {
                let a = self.provide_call(w)?;
                self.eat(";");
                return Ok(SecCommand::Assign(a));
            }
            "ASSERT" if self.src[self.pos - 1] != b'"' => {
                let (e, msg) = self.assert_call()?;
                self.eat(";");
                // An assertion inside a section body is checked where it
                // stands; model it as a dot assignment that cannot move `.`.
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
        // `sym = expr;` / `. = expr;`
        self.pos = save;
        let name = self.optional_statement_name()?.unwrap_or_else(|| w.into());
        if let Some(a) = self.assign_rest(name, false, false)? {
            return Ok(SecCommand::Assign(a));
        }
        self.pos = save;
        Ok(SecCommand::Input(self.input_item()?))
    }
    fn section_body_commands(&mut self, out: &mut Vec<SecCommand>) -> Result<()> {
        let save = self.pos;
        let raw = self.wild_bytes()?;
        match std::str::from_utf8(&raw).unwrap_or("") {
            // ELF ignores these commands; they must not replace an active FILL.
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
            // LLD ignores tokens through the first closing parenthesis.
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
            // GNU ld writes its version string here only when
            // `--enable-linker-version` came before the script, and nothing
            // otherwise.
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
    /// `file(sections...)`, `(sections...)` (any file), or a bare `file`.
    fn input_item(&mut self) -> Result<InputSpec> {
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
            sort_none: false,
            file_sort: FileSort::None,
            want_flags: 0,
            reject_flags: 0,
        };
        self.skip_ws();
        if self.peek() != Some(b'(') {
            let mut quoted = self.peek() == Some(b'"');
            let mut w = self.wild_bytes()?;
            while matches!(w.as_ref(), b"INPUT_SECTION_FLAGS" | b"EXCLUDE_FILE") {
                if w == "EXCLUDE_FILE" {
                    let exclude = self.input_exclusions()?;
                    if !self.st.lld {
                        spec.exclude.extend(exclude);
                    }
                } else {
                    self.input_flags(&mut spec)?;
                }
                self.skip_ws();
                quoted = self.peek() == Some(b'"');
                w = self.wild_bytes()?;
            }
            if is_sort_keyword(std::str::from_utf8(&w).unwrap_or("")) && self.peek() == Some(b'(') {
                // SORT_BY_NAME(file)(sections): the files are put in order,
                // and the section order applies within each one.
                if self.st.lld {
                    return Err(format!(
                        "filename sorting wrappers are unsupported in LLD mode {}",
                        self.here()
                    )
                    .into());
                }
                let (chain, names) = sort_group(self, std::str::from_utf8(&w).unwrap().to_owned())?;
                let [(pattern, exclude)] = names.as_slice() else {
                    return Err(format!(
                        "{} around a file name takes exactly one pattern {}",
                        chain[0],
                        self.here()
                    )
                    .into());
                };
                spec.file = FilePattern::parse_bytes(pattern);
                spec.exclude.extend(exclude.iter().cloned());
                spec.file_sort = file_sort_of(&chain)?;
                self.st.spec_flags[InputSpecId::from_u32(rank).index()].2 = spec.file_sort;
            } else {
                spec.file = FilePattern::parse_bytes_for(&w, self.st.lld && quoted);
            }
        }
        if !self.eat("(") {
            // A bare file name: every section of that file.
            spec.add_section("*", Vec::new());
            spec.common = true;
            return Ok(spec);
        }
        // `EXCLUDE_FILE(...)` inside the list applies to the pattern after it.
        let mut exclusions = Vec::new();
        loop {
            self.skip_ws();
            if self.eat(")") {
                break;
            }
            if self.eat(",") {
                continue;
            }
            if self.peek() == Some(b'"') {
                let bytes = self.quoted_bytes()?;
                let pattern = bald_symbol_pattern::Pattern::parse_bytes(bytes, self.st.lld)?;
                spec.add_pattern(pattern, std::mem::take(&mut exclusions));
                continue;
            }
            let w = self.wild_word()?;
            match w.as_str() {
                "EXCLUDE_FILE" => exclusions.extend(self.input_exclusions()?),
                keyword if is_sort_keyword(keyword) && self.peek() == Some(b'(') => {
                    let (chain, names) = sort_group(self, w.clone())?;
                    let kind = section_sort_of(&chain, self.st.lld)?;
                    spec.sort_none |= chain[0] == "SORT_NONE";
                    if kind != SortKind::None {
                        spec.sort = kind;
                        self.st.spec_flags[InputSpecId::from_u32(rank).index()].1 = kind;
                    }
                    let outer = std::mem::take(&mut exclusions);
                    for (name, inner) in names {
                        let mut exclusions = outer.clone();
                        exclusions.extend(inner);
                        if name == "COMMON" {
                            spec.add_common(exclusions);
                        } else {
                            spec.add_pattern(
                                bald_symbol_pattern::Pattern::parse_bytes(&name, self.st.lld)?,
                                exclusions,
                            );
                            *spec.pattern_sorts.last_mut().unwrap() =
                                (kind, chain[0] == "SORT_NONE");
                        }
                    }
                }
                "COMMON" => spec.add_common(std::mem::take(&mut exclusions)),
                "INPUT_SECTION_FLAGS" => {
                    return Err(format!(
                        "INPUT_SECTION_FLAGS must precede the file selector {}",
                        self.here()
                    )
                    .into());
                }
                _ => spec.add_section(&w, std::mem::take(&mut exclusions)),
            }
        }
        spec.common |= spec
            .sections
            .iter()
            .any(|pattern| pattern.matches(b"COMMON"));
        Ok(spec)
    }
    fn input_exclusions(&mut self) -> Result<Vec<FilePattern>> {
        self.expect("(")?;
        let mut exclude = Vec::new();
        loop {
            self.skip_ws();
            if self.eat(")") {
                return Ok(exclude);
            }
            if !self.eat(",") {
                let quoted = self.peek() == Some(b'"');
                exclude.push(FilePattern::parse_bytes_for(
                    &self.wild_bytes()?,
                    self.st.lld && quoted,
                ));
            }
        }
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
                .and_then(section_flag)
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
                // An impossible existing-bit predicate also rejects negated unknowns.
                spec.want_flags |= 1;
                spec.reject_flags |= 1;
            }
            if self.eat(")") {
                return Ok(());
            }
            self.expect("&")?;
        }
    }

    /// Parse the `= expr;` half of an assignment. Returns None (leaving the
    /// cursor where it was) when what follows is not an assignment operator,
    /// which is how an output section description is told from a symbol.
    fn assign_rest(&mut self, name: Name, provide: bool, hidden: bool) -> Result<Option<Assign>> {
        self.skip_ws();
        let op = if self.src[self.pos..].starts_with(b"==") {
            return Ok(None);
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
            return Ok(None);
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
        Ok(Some(Assign {
            id: AssignId::from_u32(id),
            name,
            expr,
            provide,
            hidden,
        }))
    }
    fn provide_call(&mut self, kind: &str) -> Result<Assign> {
        self.expect("(")?;
        let name = self.symbol_name()?;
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
        let value = bald_script_fill_eval::evaluate(
            e,
            &bald_script_fill_eval::FillEnv {
                lld: self.st.lld,
                pages: self.st.pages,
                regions: &self.st.fill_regions,
                aliases: &self.st.fill_aliases,
                depth: std::cell::Cell::new(0),
            },
        )
        .map_err(|m| format!("fill value: {m}"))?;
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
        let msg = self.word_bytes()?;
        self.expect(")")?;
        Ok((e, msg))
    }
    fn expr(&mut self) -> Result<Expr> {
        let mut c = self.binary(0)?;
        if self.eat("?") {
            // The arms recurse through `expr`, not `unary`: count them as a
            // level too, or a chain of `?:` nests without bound.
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
    /// `( expr )`
    fn paren_expr(&mut self) -> Result<Expr> {
        self.expect("(")?;
        let e = self.expr()?;
        self.expect(")")?;
        Ok(e)
    }
    /// `( a , b )`: a two-argument function's operands.
    fn paren_pair(&mut self) -> Result<(Expr, Expr)> {
        self.expect("(")?;
        let a = self.expr()?;
        self.expect(",")?;
        let b = self.expr()?;
        self.expect(")")?;
        Ok((a, b))
    }
    /// Precedence-climbing over the C operator set ld's expressions use.
    /// The operators this level takes apply left to right, so they collect
    /// into one flat [`Expr::Chain`] rather than a tree as deep as the run.
    fn binary(&mut self, min_prec: u8) -> Result<Expr> {
        let lhs = self.unary()?;
        let mut rest = Vec::new();
        loop {
            self.skip_ws();
            let Some((op, prec, len)) = self.peek_binop() else {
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
    fn peek_binop(&self) -> Option<(BinOp, u8, usize)> {
        let s = &self.src[self.pos..];
        // Two-character operators first: `<<` must not read as `<`.
        let two: &[(&[u8], BinOp, u8)] = &[
            (b"||", BinOp::OrOr, 1),
            (b"&&", BinOp::AndAnd, 2),
            (b"==", BinOp::Eq, 6),
            (b"!=", BinOp::Ne, 6),
            (b"<=", BinOp::Le, 7),
            (b">=", BinOp::Ge, 7),
            (b"<<", BinOp::Shl, 8),
            (b">>", BinOp::Shr, 8),
        ];
        for &(t, op, p) in two {
            if s.starts_with(t) {
                return Some((op, p, 2));
            }
        }
        // `>>=`/`<<=`/`+=` are assignments, not operators: an expression
        // never continues into one.
        if s.len() >= 2 && matches!(s[0], b'+' | b'-' | b'*' | b'/' | b'&' | b'|') && s[1] == b'=' {
            return None;
        }
        let (op, precedence) = match *s.first()? {
            b'|' => (BinOp::Or, 3),
            b'^' => (BinOp::Xor, 4),
            b'&' => (BinOp::And, 5),
            b'<' => (BinOp::Lt, 7),
            b'>' => (BinOp::Gt, 7),
            b'+' => (BinOp::Add, 9),
            b'-' => (BinOp::Sub, 9),
            b'*' => (BinOp::Mul, 10),
            b'/' if bald_script_parse_state::discard_trailer(s) => return None,
            b'/' => (BinOp::Div, 10),
            b'%' => (BinOp::Mod, 10),
            _ => return None,
        };
        Some((op, precedence, 1))
    }
    /// Every level of nesting — a parenthesis, a function's operand, a
    /// unary operator — passes through here, so this is where the depth is
    /// bounded: parsing, folding and evaluating all recurse once per level.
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
        self.skip_ws();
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
            Some(b'.') if self.src.get(self.pos + 1).is_none_or(|&b| !ident_char(b)) => {
                self.pos += 1;
                return Ok(Expr::Dot);
            }
            Some(b'"') => return Ok(Expr::Sym(self.symbol_name()?)),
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
            if name.len() > 1
                && (matches!(name.as_bytes().last(), Some(b'h' | b'H'))
                    || !self.st.lld && matches!(name.as_bytes().last(), Some(b'x' | b'X')))
                && name.as_bytes()[..name.len() - 1]
                    .iter()
                    .all(u8::is_ascii_hexdigit)
                && let Some((value, _)) =
                    bald_script_number::scan_for(name.as_bytes(), self.st.lld)?
            {
                return Ok(Expr::Num(value));
            }
            return Ok(match name.as_str() {
                "SIZEOF_HEADERS" | "sizeof_headers" => Expr::SizeOfHeaders,
                _ => Expr::Sym(name.into()),
            });
        }
        self.call(name)
    }

    /// Built-in calls stay out of the frame each parenthesis level pays for.
    #[inline(never)]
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
                    let arg = self.symbol_name()?;
                    self.expect(")")?;
                    return Ok(Expr::Defined(arg));
                }
                let arg = self.section_bytes()?;
                self.expect(")")?;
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
                let k = self.ident()?;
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
                Ok(Expr::SegmentStart(segment, Box::new(d)))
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

/// The keywords that wrap patterns to put what they match in order.
fn is_sort_keyword(word: &str) -> bool {
    matches!(
        word,
        "SORT"
            | "SORT_BY_NAME"
            | "SORT_BY_ALIGNMENT"
            | "SORT_BY_INIT_PRIORITY"
            | "SORT_NONE"
            | "REVERSE"
    )
}

/// `SORT_BY_NAME(REVERSE(a b))`, with the cursor on the `(` after `outer`:
/// the wrapping keywords, outermost first, and the names inside them, each
/// with the files an `EXCLUDE_FILE(...)` before it excludes.
fn sort_group(p: &mut Parser<'_>, outer: String) -> Result<SortGroup> {
    let mut chain = vec![outer];
    p.expect("(")?;
    let mut depth = 1usize;
    let mut names = Vec::new();
    let mut exclude = Vec::new();
    loop {
        p.skip_ws();
        if p.eat(")") {
            depth -= 1;
            if depth == 0 {
                if !exclude.is_empty() {
                    return Err(
                        format!("EXCLUDE_FILE without a pattern after it {}", p.here()).into(),
                    );
                }
                return Ok((chain, names));
            }
            continue;
        }
        if p.eat(",") {
            continue;
        }
        let word = p.word_bytes()?;
        if word == "EXCLUDE_FILE" {
            exclude.extend(p.input_exclusions()?);
            continue;
        }
        if is_sort_keyword(std::str::from_utf8(&word).unwrap_or("")) && p.peek() == Some(b'(') {
            if !names.is_empty() || !exclude.is_empty() {
                return Err(format!("`{word}(` after a pattern {}", p.here()).into());
            }
            p.expect("(")?;
            depth += 1;
            chain.push(std::str::from_utf8(&word).unwrap().to_owned());
            continue;
        }
        names.push((word, std::mem::take(&mut exclude)));
    }
}

type SortGroup = (Vec<String>, Vec<(Name, Vec<FilePattern>)>);

/// GNU folds supported name/alignment/REVERSE chains. LLD applies an
/// inner stable operation followed by an outer operation, at most two deep.
fn section_sort_of(chain: &[String], lld: bool) -> Result<SortKind> {
    use bald_script_sections::SectionOrder;
    if lld && chain.len() <= 2 {
        if let [word] = chain {
            match word.as_str() {
                "SORT" | "SORT_BY_NAME" => return Ok(SortKind::ByName),
                "SORT_BY_ALIGNMENT" => return Ok(SortKind::ByAlignment),
                "SORT_NONE" => return Ok(SortKind::None),
                _ => {}
            }
        }
        let order = |word: &str| match word {
            "SORT" | "SORT_BY_NAME" => SectionOrder::Name,
            "SORT_BY_ALIGNMENT" => SectionOrder::Alignment,
            "SORT_BY_INIT_PRIORITY" => SectionOrder::Priority,
            "REVERSE" => SectionOrder::Reverse,
            _ => SectionOrder::None,
        };
        return Ok(SortKind::Lld {
            outer: order(&chain[0]),
            inner: chain.get(1).map(|s| order(s)),
        });
    }
    if lld {
        return Err("section sorts nest at most twice in LLD".into());
    }
    let key = |word: &str| match word {
        "SORT" | "SORT_BY_NAME" => "name",
        "SORT_BY_ALIGNMENT" => "align",
        "SORT_BY_INIT_PRIORITY" => "init",
        "SORT_NONE" => "none",
        _ => "reverse",
    };
    let keys: Vec<&str> = chain.iter().map(|w| key(w)).collect();
    Ok(match keys.as_slice() {
        ["none"] => SortKind::None,
        ["name"] | ["name", "name"] => SortKind::ByName,
        ["align"] | ["align", "align"] => SortKind::ByAlignment,
        ["init"] => SortKind::ByInitPriority,
        ["name", "align"] => SortKind::ByNameThenAlignment,
        ["align", "name"] => SortKind::ByAlignmentThenName,
        ["reverse"] | ["reverse", "name"] | ["name", "reverse"] => SortKind::ByNameReverse,
        ["reverse", "init"] | ["init", "reverse"] => SortKind::ByInitPriorityReverse,
        // ld accepts this and sorts by alignment alone.
        ["align", "reverse"] => SortKind::ByAlignmentWithReverse,
        ["name", "name", "reverse"] => SortKind::ByNameReverse,
        ["name", "align", "reverse"] => SortKind::ByNameReverseThenAlignment,
        ["align", "name", "reverse"] => SortKind::ByAlignmentThenNameReverse,
        ["align", "align", "reverse"] => SortKind::ByAlignmentWithReverse,
        _ => return Err(format!("`{}(...)` is not a sort ld accepts", chain.join("(")).into()),
    })
}

/// The file order `SORT(*)`-style wrappers ask for: by name, or reversed.
fn file_sort_of(chain: &[String]) -> Result<FileSort> {
    let words: Vec<&str> = chain.iter().map(String::as_str).collect();
    Ok(match words.as_slice() {
        ["SORT_NONE"] => FileSort::None,
        ["SORT" | "SORT_BY_NAME"] => FileSort::ByName,
        ["REVERSE"]
        | ["SORT" | "SORT_BY_NAME", "REVERSE"]
        | ["REVERSE", "SORT" | "SORT_BY_NAME"] => FileSort::ByNameReverse,
        _ => {
            return Err(format!(
                "`{}(...)` cannot order file names: only SORT_BY_NAME and REVERSE can",
                chain.join("(")
            )
            .into());
        }
    })
}

/// The bytes `ASCIZ` writes for a string: GNU ld understands `\n`, `\r`,
/// `\t` and octal bytes (two digits when starting with 4–7); other escapes
/// stands for itself.
fn unescape(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut i = 0;
    while i < text.len() {
        let b = text[i];
        if b == 0 {
            break;
        }
        i += 1;
        if b != b'\\' {
            out.push(b);
            continue;
        }
        let Some(&c) = text.get(i) else { break };
        if c == 0 {
            break;
        }
        i += 1;
        out.push(match c {
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'0'..=b'7' => {
                let mut value = u32::from(c - b'0');
                for _ in 0..if c <= b'3' { 2 } else { 1 } {
                    match text.get(i) {
                        Some(&d @ b'0'..=b'7') => {
                            value = value * 8 + u32::from(d - b'0');
                            i += 1;
                        }
                        _ => break,
                    }
                }
                value as u8
            }
            other => other,
        });
    }
    out
}
