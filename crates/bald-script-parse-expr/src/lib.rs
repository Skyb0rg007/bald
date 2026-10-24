use bald_script_expr::{Assign, AssignId, ConstEnv, ConstantKind, DataCommandId, Expr, eval};
use bald_script_file_match::FilePattern;
use bald_script_fold::fold_constants_for;
use bald_script_operators::BinOp;
use bald_script_parse_state::{Parser, Result, section_flag};
use bald_script_sections::{
    DataCommand, FileSort, Fill, InputSpec, InputSpecId, SecCommand, SortKind,
};

/// How deeply an expression may nest. GNU ld's parser gives up somewhere
/// past ten thousand levels; this is far beyond any real script, and leaves
/// every recursive pass over the tree — parsing, folding, evaluating —
/// room on the stack even in an unoptimized build.
pub const MAX_EXPR_DEPTH: u32 = 256;

pub trait ExprParser {
    fn section_body_command(&mut self) -> Result<SecCommand>;
    fn section_body_commands(&mut self, out: &mut Vec<SecCommand>) -> Result<()>;
    fn string_bytes(&mut self, bytes: &[u8], out: &mut Vec<SecCommand>);
    fn input_item(&mut self) -> Result<InputSpec>;
    fn input_flags(&mut self, spec: &mut InputSpec) -> Result<()>;
    fn input_exclusions(&mut self) -> Result<Vec<FilePattern>>;
    fn assign_rest(&mut self, name: String, provide: bool, hidden: bool) -> Result<Option<Assign>>;
    fn provide_call(&mut self, kind: &str) -> Result<Assign>;
    fn fill_value(&mut self) -> Result<Fill>;
    fn assert_call(&mut self) -> Result<(Expr, String)>;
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
    /// One statement inside an output section body.
    fn section_body_command(&mut self) -> Result<SecCommand> {
        let save = self.pos;
        let w = self.wild_word()?;
        match w.as_str() {
            "KEEP" => {
                self.expect("(")?;
                let mut spec = self.input_item()?;
                self.expect(")")?;
                spec.keep = true;
                self.st.spec_flags[spec.rank.index()].0 = true;
                return Ok(SecCommand::Input(spec));
            }
            "PROVIDE" | "PROVIDE_HIDDEN" | "HIDDEN" => {
                let a = self.provide_call(&w)?;
                self.eat(";");
                return Ok(SecCommand::Assign(a));
            }
            "ASSERT" => {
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
            "BYTE" | "SHORT" | "LONG" | "QUAD" | "SQUAD" => {
                let expr = self.paren_expr()?;
                self.eat(";");
                let id = self.st.next_data_id;
                self.st.next_data_id += 1;
                let size = match w.as_str() {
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
            // Bytes an output section's body writes; see
            // `section_body_commands`.
            "ASCIZ" | "LINKER_VERSION" => {
                return Err(format!("{w} belongs in an output section's body").into());
            }
            "FILL" => {
                self.expect("(")?;
                let fill = self.fill_value()?;
                self.expect(")")?;
                self.eat(";");
                return Ok(SecCommand::Fill(fill));
            }
            // ld ignores CONSTRUCTORS when the output format has real
            // sections, which ELF does: `.init_array` is where constructors
            // live. Refusing it would reject scripts ld accepts.
            "CONSTRUCTORS" => {
                self.eat(";");
                return Ok(SecCommand::Fill(Fill { bytes: Vec::new() }));
            }
            // ld's own scripts write `SORT(CONSTRUCTORS)`: the same keyword,
            // not a file to load.
            "SORT" | "SORT_BY_NAME"
                if self.eat("(") && self.eat("CONSTRUCTORS") && self.eat(")") =>
            {
                self.eat(";");
                return Ok(SecCommand::Fill(Fill { bytes: Vec::new() }));
            }
            // An a.out construct: a symbol per input file, which GNU ld's
            // ELF output leaves out of `.symtab` (the assembler's STT_FILE
            // symbols say the same). Nothing to place.
            "CREATE_OBJECT_SYMBOLS" => {
                self.eat(";");
                return Ok(SecCommand::Fill(Fill { bytes: Vec::new() }));
            }
            _ => {}
        }
        // `sym = expr;` / `. = expr;`
        self.pos = save;
        let name = self.optional_statement_name()?.unwrap_or_else(|| w.clone());
        if let Some(a) = self.assign_rest(name, false, false)? {
            return Ok(SecCommand::Assign(a));
        }
        self.pos = save;
        Ok(SecCommand::Input(self.input_item()?))
    }

    /// One statement inside an output section body, which may stand for
    /// several commands.
    fn section_body_commands(&mut self, out: &mut Vec<SecCommand>) -> Result<()> {
        let save = self.pos;
        match self.wild_word()?.as_str() {
            // `ASCIZ "text"`: the string's bytes and a terminating zero, as
            // BYTE commands so they land wherever a BYTE would.
            "ASCIZ" => {
                let text = self.word()?;
                self.eat(";");
                let mut bytes = unescape(text.as_bytes());
                bytes.push(0);
                self.string_bytes(&bytes, out);
            }
            // GNU ld writes its version string here only when
            // `--enable-linker-version` came before the script, and nothing
            // otherwise.
            "LINKER_VERSION" => {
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

    /// One BYTE command per byte, each with its own place in document order.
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
            let mut w = self.wild_word()?;
            while matches!(w.as_str(), "INPUT_SECTION_FLAGS" | "EXCLUDE_FILE") {
                if w == "EXCLUDE_FILE" {
                    let exclude = self.input_exclusions()?;
                    spec.exclude.extend(exclude);
                } else {
                    self.input_flags(&mut spec)?;
                }
                w = self.wild_word()?;
            }
            if is_sort_keyword(&w) && self.peek() == Some(b'(') {
                // SORT_BY_NAME(file)(sections): the files are put in order,
                // and the section order applies within each one.
                let (chain, names) = sort_group(self, w)?;
                let [(pattern, exclude)] = names.as_slice() else {
                    return Err(format!(
                        "{} around a file name takes exactly one pattern {}",
                        chain[0],
                        self.here()
                    )
                    .into());
                };
                spec.file = FilePattern::parse(pattern);
                spec.exclude.extend(exclude.iter().cloned());
                spec.file_sort = file_sort_of(&chain)?;
                self.st.spec_flags[InputSpecId::from_u32(rank).index()].2 = spec.file_sort;
            } else {
                spec.file = FilePattern::parse(&w);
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
            let w = self.wild_word()?;
            match w.as_str() {
                "EXCLUDE_FILE" => exclusions.extend(self.input_exclusions()?),
                keyword if is_sort_keyword(keyword) && self.peek() == Some(b'(') => {
                    let (chain, names) = sort_group(self, w.clone())?;
                    let kind = section_sort_of(&chain)?;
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
                            spec.add_section(&name, exclusions);
                            *spec.pattern_sorts.last_mut().unwrap() =
                                (kind, chain[0] == "SORT_NONE");
                        }
                    }
                }
                "COMMON" => spec.add_common(std::mem::take(&mut exclusions)),
                // INPUT_SECTION_FLAGS(SHF_MERGE & !SHF_STRINGS): the
                // patterns after it match only sections with those flags.
                "INPUT_SECTION_FLAGS" => {
                    self.input_flags(&mut spec)?;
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
                exclude.push(FilePattern::parse(&self.wild_word()?));
            }
        }
    }

    fn input_flags(&mut self, spec: &mut InputSpec) -> Result<()> {
        self.expect("(")?;
        loop {
            self.skip_ws();
            if self.eat(")") {
                return Ok(());
            }
            if self.eat("&") {
                continue;
            }
            let negated = self.eat("!");
            let name = self.word()?;
            let bit = section_flag(&name)
                .ok_or_else(|| format!("INPUT_SECTION_FLAGS: unknown flag `{name}`"))?;
            if negated {
                spec.reject_flags |= bit;
            } else {
                spec.want_flags |= bit;
            }
        }
    }

    // --- Assignments and calls -------------------------------------------

    /// Parse the `= expr;` half of an assignment. Returns None (leaving the
    /// cursor where it was) when what follows is not an assignment operator,
    /// which is how an output section description is told from a symbol.
    fn assign_rest(&mut self, name: String, provide: bool, hidden: bool) -> Result<Option<Assign>> {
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
        let name = self.ident()?;
        let a = self
            .assign_rest(name, kind != "HIDDEN", kind != "PROVIDE")?
            .ok_or_else(|| format!("{kind} needs an assignment {}", self.here()))?;
        self.expect(")")?;
        Ok(a)
    }

    /// A fill pattern. GNU ld takes its width from the literal: `=0x90` is
    /// one byte of padding, `=0x9090` two, and anything computed is four.
    fn fill_value(&mut self) -> Result<Fill> {
        self.skip_ws();
        let start = self.pos;
        // Read a hex literal as bytes before the integer expression scanner:
        // GNU fills have no machine-word width limit.
        let mut open = 0;
        while self.eat("(") || self.eat("+") {
            open += usize::from(self.src[self.pos - 1] == b'(');
        }
        let literal = self.pos;
        let text = &self.src[literal..];
        if text.starts_with(b"0x") || text.starts_with(b"0X") {
            let digits = text[2..]
                .iter()
                .take_while(|b| b.is_ascii_hexdigit())
                .count();
            self.pos += 2 + digits;
            let closed = (0..open).all(|_| self.eat(")"));
            self.skip_ws();
            let suffix = self
                .src
                .get(self.pos)
                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
            if digits > 0
                && closed
                && self.peek_binop().is_none()
                && self.peek() != Some(b'?')
                && (!suffix || self.pos > literal + 2 + digits)
            {
                let hex = &self.src[literal + 2..literal + 2 + digits];
                let mut bytes = Vec::with_capacity(digits.div_ceil(2));
                let digit = |b: u8| (b as char).to_digit(16).unwrap() as u8;
                if digits % 2 != 0 {
                    bytes.push(digit(hex[0]));
                }
                bytes.extend(
                    hex[digits % 2..]
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|pair| digit(pair[0]) * 16 + digit(pair[1])),
                );
                return Ok(Fill { bytes });
            }
        }
        self.pos = start;
        let e = self.expr()?;
        let value = eval(
            &e,
            &ConstEnv {
                lld: self.st.lld,
                max_page_size: 0x1000,
                common_page_size: 0x1000,
            },
        )
        .map_err(|m| format!("fill value: {m}"))?;
        let bytes = value.to_be_bytes()[4..].to_vec();
        Ok(Fill { bytes })
    }

    fn assert_call(&mut self) -> Result<(Expr, String)> {
        self.expect("(")?;
        let e = self.expr()?;
        let msg = if self.eat(",") {
            self.string().unwrap_or_else(|_| "assertion failed".into())
        } else {
            "assertion failed".into()
        };
        self.expect(")")?;
        Ok((e, msg))
    }

    // --- Expressions ------------------------------------------------------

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
        let one: &[(u8, BinOp, u8)] = &[
            (b'|', BinOp::Or, 3),
            (b'^', BinOp::Xor, 4),
            (b'&', BinOp::And, 5),
            (b'<', BinOp::Lt, 7),
            (b'>', BinOp::Gt, 7),
            (b'+', BinOp::Add, 9),
            (b'-', BinOp::Sub, 9),
            (b'*', BinOp::Mul, 10),
            (b'/', BinOp::Div, 10),
            (b'%', BinOp::Mod, 10),
        ];
        let c = *s.first()?;
        one.iter()
            .find(|&&(t, ..)| t == c)
            .map(|&(_, op, p)| (op, p, 1))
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
            if self.st.lld
                && name.len() > 1
                && matches!(name.as_bytes().last(), Some(b'h' | b'H'))
                && name.as_bytes()[..name.len() - 1]
                    .iter()
                    .all(u8::is_ascii_hexdigit)
                && let Some((value, _)) = bald_script_number::scan_for(name.as_bytes(), true)?
            {
                return Ok(Expr::Num(value));
            }
            return Ok(match name.as_str() {
                "SIZEOF_HEADERS" | "sizeof_headers" => Expr::SizeOfHeaders,
                _ => Expr::Sym(name),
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
            "ADDR" | "LOADADDR" | "SIZEOF" | "ALIGNOF" | "DEFINED" | "ORIGIN" | "LENGTH"
            | "org" | "len" => {
                self.expect("(")?;
                let arg = if name == "DEFINED" {
                    self.ident()?
                } else {
                    self.section_name()?
                };
                self.expect(")")?;
                Ok(match name.as_str() {
                    "ADDR" => Expr::Addr(arg),
                    "LOADADDR" => Expr::LoadAddr(arg),
                    "SIZEOF" => Expr::SizeOf(arg),
                    "ALIGNOF" => Expr::AlignOf(arg),
                    "ORIGIN" | "org" => Expr::Origin(arg),
                    "LENGTH" | "len" => Expr::Length(arg),
                    _ => Expr::Defined(arg),
                })
            }
            "ABSOLUTE" => Ok(Expr::Absolute(Box::new(self.paren_expr()?))),
            // `BLOCK(n)` is an old spelling of `ALIGN(n)`. `NEXT(n)` is the
            // same rounding, and ld's result is an absolute number.
            "BLOCK" => Ok(Expr::Align(None, Box::new(self.paren_expr()?))),
            "NEXT" => Ok(Expr::Absolute(Box::new(Expr::Align(
                None,
                Box::new(self.paren_expr()?),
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
            "DATA_SEGMENT_END" => Ok(Expr::DataSegmentEnd(Box::new(self.paren_expr()?))),
            _ => {
                if self.output_address && self.st.expr_depth == 1 {
                    let save = self.pos;
                    self.expect("(")?;
                    let section_type = self.optional_ident()?.is_some_and(|word| {
                        matches!(
                            word.as_str(),
                            "NOLOAD" | "DSECT" | "COPY" | "INFO" | "OVERLAY" | "READONLY" | "TYPE"
                        )
                    }) && self.eat(")");
                    self.pos = save;
                    if section_type {
                        return Ok(Expr::Sym(name));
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
        let word = p.wild_word()?;
        if word == "EXCLUDE_FILE" {
            exclude.extend(p.input_exclusions()?);
            continue;
        }
        if is_sort_keyword(&word) && p.peek() == Some(b'(') {
            if !names.is_empty() || !exclude.is_empty() {
                return Err(format!("`{word}(` after a pattern {}", p.here()).into());
            }
            p.expect("(")?;
            depth += 1;
            chain.push(word);
            continue;
        }
        names.push((word, std::mem::take(&mut exclude)));
    }
}

/// The wrapping sort keywords and the names inside them, as `sort_group`
/// reads them.
type SortGroup = (Vec<String>, Vec<(String, Vec<FilePattern>)>);

/// The section order a chain of sort keywords asks for, with GNU ld's
/// grammar: two levels at most, and REVERSE only around a name or
/// constructor-priority sort.
fn section_sort_of(chain: &[String]) -> Result<SortKind> {
    let key = |word: &str| match word {
        "SORT" | "SORT_BY_NAME" => "name",
        "SORT_BY_ALIGNMENT" => "align",
        "SORT_BY_INIT_PRIORITY" => "init",
        "SORT_NONE" => "none",
        _ => "reverse",
    };
    let keys: Vec<&str> = chain.iter().map(|w| key(w)).collect();
    Ok(match keys.as_slice() {
        ["none", ..] => SortKind::None,
        ["name"] | ["name", "name"] => SortKind::ByName,
        ["align"] | ["align", "align"] => SortKind::ByAlignment,
        ["init"] => SortKind::ByInitPriority,
        ["name", "align"] => SortKind::ByNameThenAlignment,
        ["align", "name"] => SortKind::ByAlignmentThenName,
        ["reverse"] | ["reverse", "name"] | ["name", "reverse"] => SortKind::ByNameReverse,
        ["reverse", "init"] | ["init", "reverse"] => SortKind::ByInitPriorityReverse,
        // ld accepts this and sorts by alignment alone.
        ["align", "reverse"] => SortKind::ByAlignment,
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
/// `\t` and up to three octal digits, and any other escaped character
/// stands for itself.
fn unescape(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut i = 0;
    while i < text.len() {
        let b = text[i];
        i += 1;
        if b != b'\\' {
            out.push(b);
            continue;
        }
        let Some(&c) = text.get(i) else { break };
        i += 1;
        out.push(match c {
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'0'..=b'7' => {
                let mut value = u32::from(c - b'0');
                for _ in 0..2 {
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

#[cfg(test)]
mod tests {
    use super::ExprParser;
    use bald_script_parse_state::{Parser, State};

    fn fill(src: &str) -> Vec<u8> {
        let mut st = State::default();
        let mut p = Parser {
            src: src.as_bytes(),
            pos: 0,
            st: &mut st,
            load: None,
            include_eof: false,
            output_address: false,
        };
        p.fill_value().unwrap().bytes
    }

    #[test]
    fn conditional_chains_count_toward_the_nesting_limit() {
        let deep = format!("{}0", "0 ? 0 : ".repeat(100_000));
        let mut st = State::default();
        let mut p = Parser {
            src: deep.as_bytes(),
            pos: 0,
            st: &mut st,
            load: None,
            include_eof: false,
            output_address: false,
        };
        let error = p.expr().unwrap_err().to_string();
        assert!(error.contains("nested more than"), "{error}");
        assert_eq!(st.expr_depth, 0);
        let mut st = State::default();
        let mut p = Parser {
            src: b"1 ? 2 ? 3 : 4 : 0 ? 5 : 6",
            pos: 0,
            st: &mut st,
            load: None,
            include_eof: false,
            output_address: false,
        };
        assert!(p.expr().is_ok());
    }

    #[test]
    fn fill_width_follows_the_literal_as_in_ld() {
        assert_eq!(fill("0x90"), [0x90]);
        assert_eq!(fill("0x90 /* nop */"), [0x90]);
        assert_eq!(fill("(0x90)"), [0x90]);
        assert_eq!(fill("+( 0x9090 )"), [0x90, 0x90]);
        assert_eq!(fill("-0x90"), [0xff, 0xff, 0xff, 0x70]);
        assert_eq!(fill("0x90 + 0"), [0, 0, 0, 0x90]);
        assert_eq!(fill("0x10K"), [0, 0, 0x40, 0]);
        assert_eq!(
            fill("0x0102030405060708090a"),
            [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]
        );
        assert_eq!(
            fill("+(0X123456789abcdef0123)"),
            [1, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 1, 0x23]
        );
    }
}
