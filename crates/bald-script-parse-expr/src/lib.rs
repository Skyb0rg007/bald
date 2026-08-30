use bald_script_expr::{
    Assign, AssignId, BinOp, ConstEnv, ConstantKind, DataCommandId, Expr, eval,
};
use bald_script_parse_state::{Parser, section_flag};
use bald_script_sections::{DataCommand, Fill, InputSpec, SecCommand, SortKind};
use bald_version_script::Pattern;

pub trait ExprParser {
    fn section_body_command(&mut self) -> Result<SecCommand, String>;
    fn input_item(&mut self) -> Result<InputSpec, String>;
    fn assign_rest(
        &mut self,
        name: String,
        provide: bool,
        hidden: bool,
    ) -> Result<Option<Assign>, String>;
    fn provide_call(&mut self, kind: &str) -> Result<Assign, String>;
    fn fill_value(&mut self) -> Result<Fill, String>;
    fn assert_call(&mut self) -> Result<(Expr, String), String>;
    fn expr(&mut self) -> Result<Expr, String>;
    fn binary(&mut self, min_prec: u8) -> Result<Expr, String>;
    fn peek_binop(&self) -> Option<(BinOp, u8, usize)>;
    fn unary(&mut self) -> Result<Expr, String>;
    fn primary(&mut self) -> Result<Expr, String>;
    fn number(&mut self) -> Result<Expr, String>;
}

impl<'a> ExprParser for Parser<'a> {
    /// One statement inside an output section body.
    fn section_body_command(&mut self) -> Result<SecCommand, String> {
        let save = self.pos;
        let w = self.word()?;
        match w.as_str() {
            "KEEP" => {
                self.expect("(")?;
                let mut spec = self.input_item()?;
                self.expect(")")?;
                spec.keep = true;
                self.st.spec_flags[spec.rank as usize].0 = true;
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
                self.expect("(")?;
                let expr = self.expr()?;
                self.expect(")")?;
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
            // An a.out construct: it synthesizes the per-source-file local
            // symbols that format needs. ELF objects carry STT_FILE symbols
            // from the assembler already, and bald keeps them.
            "CREATE_OBJECT_SYMBOLS" => {
                return Err(
                    "CREATE_OBJECT_SYMBOLS is an a.out construct with no ELF meaning \
                     (the assembler's STT_FILE symbols are kept instead)"
                        .into(),
                );
            }
            _ => {}
        }
        // `sym = expr;` / `. = expr;`
        self.pos = save;
        let name = self.ident().unwrap_or_else(|_| w.clone());
        if let Some(a) = self.assign_rest(name, false, false)? {
            return Ok(SecCommand::Assign(a));
        }
        self.pos = save;
        Ok(SecCommand::Input(self.input_item()?))
    }

    /// `file(sections...)`, `(sections...)` (any file), or a bare `file`.
    fn input_item(&mut self) -> Result<InputSpec, String> {
        let rank = self.st.rank;
        self.st.rank =
            self.st.rank.checked_add(1).ok_or_else(|| {
                "linker script contains too many input specifications".to_string()
            })?;
        self.st.spec_flags.push((false, SortKind::None));
        let mut spec = InputSpec {
            rank,
            file: Pattern::parse("*"),
            exclude: Vec::new(),
            sections: Vec::new(),
            common: false,
            keep: false,
            sort: SortKind::None,
            want_flags: 0,
            reject_flags: 0,
        };
        self.skip_ws();
        if self.peek() != Some(b'(') {
            let w = self.word()?;
            if w.starts_with("SORT") {
                // SORT_BY_NAME(file)(sections): the file half is sorted,
                // which matters only for archive member order.
                self.expect("(")?;
                spec.file = Pattern::parse(&self.word()?);
                self.expect(")")?;
            } else {
                spec.file = Pattern::parse(&w);
            }
        }
        if !self.eat("(") {
            // A bare file name: every section of that file.
            spec.sections.push(Pattern::parse("*"));
            return Ok(spec);
        }
        loop {
            self.skip_ws();
            if self.eat(")") {
                break;
            }
            if self.eat(",") {
                continue;
            }
            let w = self.word()?;
            match w.as_str() {
                "EXCLUDE_FILE" => {
                    self.expect("(")?;
                    loop {
                        self.skip_ws();
                        if self.eat(")") {
                            break;
                        }
                        if self.eat(",") {
                            continue;
                        }
                        spec.exclude.push(Pattern::parse(&self.word()?));
                    }
                }
                "SORT"
                | "SORT_BY_NAME"
                | "SORT_BY_ALIGNMENT"
                | "SORT_BY_INIT_PRIORITY"
                | "SORT_NONE"
                    if self.peek() == Some(b'(') =>
                {
                    let kind = match w.as_str() {
                        "SORT_BY_ALIGNMENT" => SortKind::ByAlignment,
                        "SORT_BY_INIT_PRIORITY" => SortKind::ByInitPriority,
                        "SORT_NONE" => SortKind::None,
                        _ => SortKind::ByName,
                    };
                    if kind != SortKind::None {
                        spec.sort = kind;
                        self.st.spec_flags[rank as usize].1 = kind;
                    }
                    self.expect("(")?;
                    let mut depth = 1usize;
                    // Nested SORTs collapse into this one: the outer sort is
                    // the one that decides, and every spelling we honor sorts
                    // by name.
                    loop {
                        self.skip_ws();
                        if self.eat(")") {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                            continue;
                        }
                        if self.eat(",") {
                            continue;
                        }
                        let inner = self.word()?;
                        if inner.starts_with("SORT") && self.peek() == Some(b'(') {
                            self.expect("(")?;
                            depth += 1;
                            continue;
                        }
                        if inner == "COMMON" {
                            spec.common = true;
                        } else {
                            spec.sections.push(Pattern::parse(&inner));
                        }
                    }
                }
                "COMMON" => spec.common = true,
                // INPUT_SECTION_FLAGS(SHF_MERGE & !SHF_STRINGS): the
                // patterns after it match only sections with those flags.
                "INPUT_SECTION_FLAGS" => {
                    self.expect("(")?;
                    loop {
                        self.skip_ws();
                        if self.eat(")") {
                            break;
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
                _ => spec.sections.push(Pattern::parse(&w)),
            }
        }
        Ok(spec)
    }

    // --- Assignments and calls -------------------------------------------

    /// Parse the `= expr;` half of an assignment. Returns None (leaving the
    /// cursor where it was) when what follows is not an assignment operator,
    /// which is how an output section description is told from a symbol.
    fn assign_rest(
        &mut self,
        name: String,
        provide: bool,
        hidden: bool,
    ) -> Result<Option<Assign>, String> {
        self.skip_ws();
        let compound = |op| Some(op);
        let op: Option<BinOp> = if self.src[self.pos..].starts_with(b"==") {
            return Ok(None);
        } else if self.eat("+=") {
            compound(BinOp::Add)
        } else if self.eat("-=") {
            compound(BinOp::Sub)
        } else if self.eat("*=") {
            compound(BinOp::Mul)
        } else if self.eat("/=") {
            compound(BinOp::Div)
        } else if self.eat("<<=") {
            compound(BinOp::Shl)
        } else if self.eat(">>=") {
            compound(BinOp::Shr)
        } else if self.eat("&=") {
            compound(BinOp::And)
        } else if self.eat("|=") {
            compound(BinOp::Or)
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

    fn provide_call(&mut self, kind: &str) -> Result<Assign, String> {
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
    fn fill_value(&mut self) -> Result<Fill, String> {
        self.skip_ws();
        let start = self.pos;
        let e = self.expr()?;
        let text = String::from_utf8_lossy(&self.src[start..self.pos]);
        let text = text.trim();
        let width = match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
            Some(hex) if hex.bytes().all(|b| b.is_ascii_hexdigit()) => hex.len().div_ceil(2).max(1),
            _ => 4,
        };
        let value = eval(
            &e,
            &ConstEnv {
                max_page_size: 0x1000,
                common_page_size: 0x1000,
            },
        )
        .map_err(|m| format!("fill value: {m}"))?;
        let bytes = value.to_be_bytes()[8 - width.min(8)..].to_vec();
        Ok(Fill { bytes })
    }

    fn assert_call(&mut self) -> Result<(Expr, String), String> {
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

    fn expr(&mut self) -> Result<Expr, String> {
        let c = self.binary(0)?;
        if self.eat("?") {
            let a = self.expr()?;
            self.expect(":")?;
            let b = self.expr()?;
            return Ok(Expr::Cond(Box::new(c), Box::new(a), Box::new(b)));
        }
        Ok(c)
    }

    /// Precedence-climbing over the C operator set ld's expressions use.
    fn binary(&mut self, min_prec: u8) -> Result<Expr, String> {
        let mut lhs = self.unary()?;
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
            lhs = Expr::Bin(op, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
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

    fn unary(&mut self) -> Result<Expr, String> {
        self.skip_ws();
        if self.eat("-") {
            return Ok(Expr::Neg(Box::new(self.unary()?)));
        }
        if self.eat("~") {
            return Ok(Expr::Not(Box::new(self.unary()?)));
        }
        if self.src[self.pos..].starts_with(b"!=") {
            return Err(format!("unexpected `!=` {}", self.here()));
        }
        if self.eat("!") {
            return Ok(Expr::LogicalNot(Box::new(self.unary()?)));
        }
        if self.eat("+") {
            return self.unary();
        }
        self.primary()
    }

    fn primary(&mut self) -> Result<Expr, String> {
        self.skip_ws();
        if self.eat("(") {
            let e = self.expr()?;
            self.expect(")")?;
            return Ok(e);
        }
        match self.peek() {
            Some(b) if b.is_ascii_digit() => return self.number(),
            None => return Err("expected an expression, found end of script".into()),
            _ => {}
        }
        let name = self.ident()?;
        if name == "." {
            return Ok(Expr::Dot);
        }
        if self.peek() != Some(b'(') {
            return Ok(match name.as_str() {
                "SIZEOF_HEADERS" | "sizeof_headers" => Expr::SizeOfHeaders,
                _ => Expr::Sym(name),
            });
        }
        // A call.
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
                let arg = self.ident()?;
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
            "ABSOLUTE" => {
                self.expect("(")?;
                let e = self.expr()?;
                self.expect(")")?;
                Ok(Expr::Absolute(Box::new(e)))
            }
            "MAX" | "MIN" => {
                self.expect("(")?;
                let a = self.expr()?;
                self.expect(",")?;
                let b = self.expr()?;
                self.expect(")")?;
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
                    _ => return Err(format!("CONSTANT({k}) is not a known constant")),
                }))
            }
            "SEGMENT_START" => {
                self.expect("(")?;
                self.string()?;
                self.expect(",")?;
                let d = self.expr()?;
                self.expect(")")?;
                Ok(Expr::SegmentStart(Box::new(d)))
            }
            "ASSERT" => {
                let (e, msg) = self.assert_call()?;
                Ok(Expr::Assert(Box::new(e), msg))
            }
            "DATA_SEGMENT_ALIGN" | "DATA_SEGMENT_RELRO_END" => {
                self.expect("(")?;
                let a = self.expr()?;
                self.expect(",")?;
                let b = self.expr()?;
                self.expect(")")?;
                Ok(if name == "DATA_SEGMENT_ALIGN" {
                    Expr::DataSegmentAlign(Box::new(a), Box::new(b))
                } else {
                    Expr::DataSegmentRelroEnd(Box::new(a), Box::new(b))
                })
            }
            "DATA_SEGMENT_END" => {
                self.expect("(")?;
                let e = self.expr()?;
                self.expect(")")?;
                Ok(Expr::DataSegmentEnd(Box::new(e)))
            }
            _ => Err(format!(
                "unknown function `{name}()` in a script expression"
            )),
        }
    }

    fn number(&mut self) -> Result<Expr, String> {
        self.skip_ws();
        let start = self.pos;
        let (radix, skip) =
            if self.src[self.pos..].starts_with(b"0x") || self.src[self.pos..].starts_with(b"0X") {
                (16, 2)
            } else {
                (10, 0)
            };
        self.pos += skip;
        let digits_start = self.pos;
        while self.pos < self.src.len() && (self.src[self.pos] as char).is_digit(radix) {
            self.pos += 1;
        }
        if self.pos == digits_start {
            return Err(format!("malformed number {}", self.here()));
        }
        let text = std::str::from_utf8(&self.src[digits_start..self.pos]).unwrap();
        // A trailing `K`/`M`/`G` scales; octal is a leading zero, as in C.
        let mut value = if radix == 10 && text.len() > 1 && text.starts_with('0') {
            u64::from_str_radix(&text[1..], 8)
                .map_err(|_| format!("malformed octal number `{text}`"))?
        } else {
            u64::from_str_radix(text, radix)
                .map_err(|_| format!("number `{text}` does not fit in 64 bits"))?
        };
        match self.src.get(self.pos) {
            Some(b'K') | Some(b'k') => {
                value <<= 10;
                self.pos += 1;
            }
            Some(b'M') | Some(b'm') => {
                value <<= 20;
                self.pos += 1;
            }
            Some(b'G') | Some(b'g') => {
                value <<= 30;
                self.pos += 1;
            }
            _ => {}
        }
        if self
            .src
            .get(self.pos)
            .is_some_and(|&b| b.is_ascii_alphanumeric() || b == b'_')
        {
            let bad = String::from_utf8_lossy(&self.src[start..self.pos + 1]).into_owned();
            return Err(format!("malformed number `{bad}`"));
        }
        Ok(Expr::Num(value))
    }
}
