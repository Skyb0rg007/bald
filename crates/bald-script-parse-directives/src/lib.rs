use bald_script_decls::PhdrDecl;
use bald_script_expr::{ConstEnv, Expr};
use bald_script_operators::BinOp;
use bald_script_parse_expr::ExprParser;
use bald_script_parse_policy::phdr_type;
use bald_script_parse_state::{Acc, Parser, Result};
use bald_script_types::NoCrossRefs;

// LD_FEATURE("SANE_EXPR") makes ld treat numbers outside output sections as
// plain numbers rather than absolute addresses; ld knows no other feature.
pub fn parse_ld_feature(parser: &mut Parser<'_>) -> Result<bool> {
    parser.expect("(")?;
    let text = parser.word()?;
    parser.expect(")")?;
    parser.eat(";");
    let mut requested = false;
    for feature in text
        .split(|ch: char| ch == ',' || ch.is_ascii_whitespace() || ch == '\u{b}')
        .filter(|f| !f.is_empty())
    {
        if !feature.eq_ignore_ascii_case("SANE_EXPR") {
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
pub fn parse_output_format(parser: &mut Parser<'_>, acc: &mut Acc) -> Result<()> {
    parser.expect("(")?;
    let mut names = vec![format_name(parser)?];
    if !parser.eat(")") {
        parser.expect(",")?;
        names.push(format_name(parser)?);
        parser.expect(",")?;
        names.push(format_name(parser)?);
        parser.expect(")")?;
    }
    acc.script
        .output_formats
        .push(bald_script_types::OutputFormatEvent {
            before_input: acc.script.inputs.len(),
            format: bald_script_types::OutputFormat {
                names: names.clone(),
            },
        });
    if names.len() != 3 || names.iter().all(|name| *name == names[0]) {
        names.truncate(1);
    }
    if let Some(name) = names.iter().find(|name| name.as_bytes().contains(&b',')) {
        acc.script
            .invalid_output_format
            .get_or_insert_with(|| name.to_string());
    }
    acc.script.target_constraints.push(
        names
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(","),
    );
    Ok(())
}

// GNU's script-mode lexer retains commas inside unquoted names. Only a
// separate comma token can delimit the three-name production.
fn format_name(parser: &mut Parser<'_>) -> Result<bald_script_name::Name> {
    if parser.peek() == Some(b',') {
        return Err("OUTPUT_FORMAT: expected format name".into());
    }
    let name = if parser.st.lld {
        parser.word_bytes()?
    } else {
        parser.section_bytes()?
    };
    Ok(name)
}

// PHDRS { name TYPE [FILEHDR] [PHDRS] [AT(e)] [FLAGS(n)] ; ... }
#[expect(clippy::wildcard_enum_match_arm)]
pub fn parse_phdrs(parser: &mut Parser<'_>, acc: &mut Acc) -> Result<()> {
    parser.expect("{")?;
    loop {
        parser.skip_ws();
        if parser.eat("}") {
            return Ok(());
        }
        let name = parser.declaration_name()?;
        let p_type = if parser.st.lld {
            if parser.peek() == Some(b'"') {
                return Err("PHDRS: expected unquoted segment type".into());
            }
            let name = parser.word()?;
            phdr_type(&name).ok_or_else(|| format!("PHDRS: unknown segment type `{name}`"))?
        } else {
            match parser.expr()? {
                Expr::Sym(name) => std::str::from_utf8(name.as_bytes())
                    .ok()
                    .and_then(|name| phdr_type(name).filter(|_| name.starts_with("PT_")))
                    .ok_or_else(|| format!("PHDRS: unknown segment type `{name}`"))?,
                mut expression => {
                    phdr_constant(&mut expression, parser.st.pages)?;
                    bald_script_expr::eval(
                        &expression,
                        &ConstEnv {
                            lld: false,
                            max_page_size: parser.st.pages.0.unwrap_or(0),
                            common_page_size: parser.st.pages.1.unwrap_or(0),
                        },
                    )? as u32
                }
            }
        };
        let mut decl = PhdrDecl {
            name,
            p_type,
            filehdr: false,
            phdrs: false,
            flags: None,
            at: None,
        };
        parse_phdr_options(parser, acc, &mut decl)?;
        acc.phdrs.push(decl);
    }
}

// Layout-dependent leaves are unavailable at PHDRS parsing time. Represent
// their failure as an unresolved value so eval keeps GNU short-circuiting.
fn phdr_value(expression: &Expr, pages: (Option<u64>, Option<u64>)) -> Result<u64> {
    bald_script_expr::eval(
        expression,
        &ConstEnv {
            lld: false,
            max_page_size: pages.0.unwrap_or(0),
            common_page_size: pages.1.unwrap_or(0),
        },
    )
    .map_err(Into::into)
}
fn phdr_constant(expression: &mut Expr, pages: (Option<u64>, Option<u64>)) -> Result<()> {
    match expression {
        Expr::Dot
        | Expr::SizeOfHeaders
        | Expr::Align(None, _)
        | Expr::Addr(_)
        | Expr::LoadAddr(_)
        | Expr::SizeOf(_)
        | Expr::AlignOf(_)
        | Expr::Origin(_)
        | Expr::Length(_)
        | Expr::DataSegmentAlign(_, _)
        | Expr::DataSegmentRelroEnd(_, _)
        | Expr::DataSegmentEnd(_) => *expression = Expr::Sym("nonconstant PHDR type".into()),
        Expr::CommandLine(a)
        | Expr::Neg(a)
        | Expr::Not(a)
        | Expr::LogicalNot(a)
        | Expr::Absolute(a)
        | Expr::Log2Ceil(a)
        | Expr::SegmentStart(_, a)
        | Expr::Assert(a, _) => phdr_constant(a, pages)?,
        Expr::Bin(op @ (BinOp::AndAnd | BinOp::OrOr), a, b) => {
            phdr_constant(a, pages)?;
            let x = phdr_value(a, pages)?;
            let skip = matches!(op, BinOp::AndAnd) && x == 0 || matches!(op, BinOp::OrOr) && x != 0;
            let y = if skip {
                0
            } else {
                phdr_constant(b, pages)?;
                phdr_value(b, pages)?
            };
            *expression = Expr::Num(bald_script_operators::eval(*op, x, y, false)?);
        }
        Expr::Bin(_, a, b) | Expr::Max(a, b) | Expr::Min(a, b) | Expr::Align(Some(a), b) => {
            phdr_constant(a, pages)?;
            phdr_constant(b, pages)?;
        }
        Expr::Cond(c, a, b) => {
            phdr_constant(c, pages)?;
            phdr_constant(if phdr_value(c, pages)? != 0 { a } else { b }, pages)?;
        }
        Expr::Chain(first, rest) => {
            phdr_constant(first, pages)?;
            let mut x = phdr_value(first, pages)?;
            for (op, value) in rest {
                let skip = *op == BinOp::AndAnd && x == 0 || *op == BinOp::OrOr && x != 0;
                let y = if skip {
                    0
                } else {
                    phdr_constant(value, pages)?;
                    phdr_value(value, pages)?
                };
                x = bald_script_operators::eval(*op, x, y, false)?;
            }
            *expression = Expr::Num(x);
        }
        Expr::Num(_) | Expr::Sym(_) | Expr::Defined(_) | Expr::Constant(_) => {}
    }
    Ok(())
}

#[expect(clippy::wildcard_enum_match_arm)]
fn phdr_expression(parser: &mut Parser<'_>, acc: &Acc) -> Result<Expr> {
    let expression = parser.paren_expr()?;
    if matches!(expression, Expr::Num(_)) {
        return Ok(expression);
    }
    if parser.st.lld {
        // LLD binds MEMORY query names while reading the expression, including
        // untaken branches and options later discarded by repeated AT clauses.
        let missing = std::cell::Cell::new(None);
        expression.any(&|node| match node {
            Expr::Origin(name) | Expr::Length(name)
                if !acc.regions.iter().any(|region| region.name == *name)
                    && !acc.aliases.contains_key(name.as_bytes()) =>
            {
                missing.set(Some(name.to_string()));
                true
            }
            _ => false,
        });
        if let Some(name) = missing.take() {
            return Err(format!("PHDRS: memory region not defined: {name}").into());
        }
    }
    Ok(expression)
}

#[expect(clippy::wildcard_enum_match_arm)]
fn parse_phdr_options(parser: &mut Parser<'_>, acc: &Acc, decl: &mut PhdrDecl) -> Result<()> {
    let keep = bald_script_clause_policy::Repeated::PhdrAttribute.keep(parser.st.lld);
    loop {
        parser.skip_ws();
        if parser.eat(";") {
            return Ok(());
        }
        let quoted = parser.peek() == Some(b'"');
        let option = parser.word()?;
        if quoted && (parser.st.lld || option == "AT") {
            return Err(format!("PHDRS: unexpected quoted attribute `{option}`").into());
        }
        match option.as_str() {
            "FILEHDR" => decl.filehdr = true,
            "PHDRS" => decl.phdrs = true,
            "AT" => {
                // A discarded GNU occurrence is never evaluated; LLD binds its
                // MEMORY names while reading it (phdr_expression).
                let expression = phdr_expression(parser, acc)?;
                let _discarded = keep.offer(&mut decl.at, expression);
            }
            "FLAGS" => {
                let expression = phdr_expression(parser, acc)?;
                let discarded = keep.offer(&mut decl.flags, expression);
                if parser.st.lld
                    && let Some(previous) = discarded
                    && let Some(expression) = decl.flags.take()
                {
                    // LLD checks every FLAGS operand even when a later clause
                    // replaces its value. Keep that evaluation in a flat chain:
                    // old & 0 | new. This adds work only for repeated clauses.
                    decl.flags = Some(match previous {
                        // A folded number has already passed every diagnostic.
                        Expr::Num(_) => expression,
                        Expr::Chain(first, mut rest) => {
                            rest.extend([(BinOp::And, Expr::Num(0)), (BinOp::Or, expression)]);
                            Expr::Chain(first, rest)
                        }
                        previous => Expr::Chain(
                            Box::new(previous),
                            vec![(BinOp::And, Expr::Num(0)), (BinOp::Or, expression)],
                        ),
                    });
                }
            }
            other => {
                return Err(
                    format!("PHDRS: unexpected `{other}` in segment `{}`", decl.name).into(),
                );
            }
        }
    }
}

pub fn parse_target(parser: &mut Parser<'_>, acc: &mut Acc) -> Result<()> {
    parser.expect("(")?;
    let name = parser.word()?;
    parser.expect(")")?;
    acc.script.invalid_target = None;
    parser.st.unsupported_target = false;
    parser.st.binary_inputs = match name.as_str() {
        "binary" => true,
        "default" if !parser.st.lld => false,
        name if name.starts_with("elf") || !parser.st.lld => {
            if !parser.st.lld
                && !known_elf_target(name)
                && !matches!(
                    name,
                    "pei-x86-64"
                        | "pei-i386"
                        | "pe-x86-64"
                        | "pe-i386"
                        | "pe-bigobj-x86-64"
                        | "pe-bigobj-i386"
                        | "ihex"
                        | "srec"
                        | "symbolsrec"
                        | "tekhex"
                        | "verilog"
                )
            {
                acc.script.invalid_target = Some(name.to_owned());
                parser.st.unsupported_target = true;
            }
            false
        }
        other => return Err(format!("TARGET({other}): unsupported input format").into()),
    };
    acc.script.input_target = Some(parser.st.binary_inputs);
    Ok(())
}

fn known_elf_target(name: &str) -> bool {
    matches!(
        name,
        "elf64-x86-64"
            | "elf64-x86-64-freebsd"
            | "elf32-x86-64"
            | "elf32-i386"
            | "elf64-littleaarch64"
            | "elf64-bigaarch64"
            | "elf32-littlearm"
            | "elf32-bigarm"
            | "elf64-littleriscv"
            | "elf64-bigriscv"
            | "elf32-littleriscv"
            | "elf32-bigriscv"
            | "elf64-loongarch"
            | "elf32-loongarch"
            | "elf64-powerpcle"
            | "elf64-powerpc"
            | "elf32-powerpc"
            | "elf32-powerpcle"
            | "elf64-s390"
            | "elf32-s390"
            | "elf64-sparc"
            | "elf32-sparc"
            | "elf32-m68k"
            | "elf32-sh-linux"
            | "elf32-shbig-linux"
            | "elf64-little"
            | "elf64-big"
            | "elf32-little"
            | "elf32-big"
    )
}

/// EXTERN uses GNU's symbol-list grammar; LLD also accepts empty/comma slots.
pub fn parse_extern(parser: &mut Parser<'_>, acc: &mut Acc) -> Result<()> {
    parser.expect("(")?;
    if parser.st.lld {
        while !parser.eat(")") {
            if !parser.eat(",") {
                acc.script.externs.push(parser.word_bytes()?);
            }
        }
    } else {
        acc.script.externs.push(parser.word_bytes()?);
        while !parser.eat(")") {
            parser.eat(",");
            acc.script.externs.push(parser.word_bytes()?);
        }
    }
    Ok(())
}

/// LLD ignores OUTPUT_ARCH; GNU validates every name and keeps the last one.
pub fn parse_output_arch(parser: &mut Parser<'_>, acc: &mut Acc) -> Result<()> {
    parser.expect("(")?;
    if parser.st.lld {
        while !parser.eat(")") {
            parser.section_bytes()?;
        }
    } else {
        let name = parser.section_name()?;
        parser.expect(")")?;
        if bald_script_targets::architecture(&name).is_none() {
            return Err(format!("OUTPUT_ARCH: cannot represent machine `{name}`").into());
        }
        acc.script.output_arch = Some(name);
    }
    Ok(())
}

// NOCROSSREFS(.a .b): none of these output sections may reference another.
// NOCROSSREFS_TO(.to .from...): none of the `from` sections may reference
// `.to`.
pub fn parse_no_cross_refs(parser: &mut Parser<'_>, acc: &mut Acc, to_only: bool) -> Result<()> {
    parser.expect("(")?;
    let mut sections = Vec::new();
    loop {
        if !parser.st.lld {
            gnu_crossref_noise(parser);
        }
        if parser.eat(")") {
            break;
        }
        if parser.st.lld {
            // LLD retains punctuation tokens as names. In particular a leading
            // comma is NOCROSSREFS_TO's destination, not a discarded separator.
            sections.push(if parser.eat(",") {
                ",".into()
            } else {
                lld_crossref_name(parser)?
            });
        } else {
            // GNU's script lexer keeps attached commas in names, but a comma
            // starting a token is an optional separator after a name.
            if parser.peek() == Some(b',') {
                return Err("expected a section name in NOCROSSREFS".into());
            }
            sections.push(gnu_crossref_name(parser)?);
            gnu_crossref_noise(parser);
            if parser.eat(",") && parser.eat(")") {
                break;
            }
        }
    }
    parser.eat(";");
    acc.script
        .no_cross_refs
        .push(NoCrossRefs { to_only, sections });
    Ok(())
}

fn gnu_crossref_start(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || matches!(byte, b'_' | b'/' | b'.' | b'\\' | b'$' | b'~')
}
fn gnu_crossref_name(parser: &mut Parser<'_>) -> Result<bald_script_name::Name> {
    if parser.peek() == Some(b'"') {
        return parser.word_bytes();
    }
    let start = parser.pos;
    if !parser
        .src
        .get(start)
        .is_some_and(|&byte| gnu_crossref_start(byte))
    {
        return Err("expected a section name in NOCROSSREFS".into());
    }
    parser.pos += 1;
    // SCRIPT-mode NAME takes an attached slash before a star. Thus .text/*
    // ends the name at .text/; only a comment beginning a token is skipped.
    while parser.src.get(parser.pos).is_some_and(|&byte| {
        gnu_crossref_start(byte)
            || byte.is_ascii_digit()
            || matches!(byte, b'-' | b'+' | b':' | b'[' | b']' | b',' | b'=')
    }) {
        parser.pos += 1;
    }
    Ok(parser.src[start..parser.pos].into())
}
fn gnu_crossref_noise(parser: &mut Parser<'_>) {
    while let Some(byte) = parser.peek() {
        if gnu_crossref_start(byte)
            || byte.is_ascii_digit()
            || matches!(
                byte,
                b'"' | b','
                    | b')'
                    | b'('
                    | b'{'
                    | b'}'
                    | b';'
                    | b'='
                    | b':'
                    | b'+'
                    | b'-'
                    | b'!'
                    | b'>'
            )
            || parser.src.get(parser.pos + 1) == Some(&b'=')
        {
            break;
        }
        parser.st.invalid_script_token = true;
        parser.st.lex_warnings.push(format!(
            "ignoring invalid character `{}` in script",
            char::from(byte)
        ));
        parser.pos += 1;
    }
}

fn lld_crossref_name(parser: &mut Parser<'_>) -> Result<bald_script_name::Name> {
    if parser.peek() == Some(b'"') {
        return parser.word_bytes();
    }
    let start = parser.pos;
    while parser.src.get(parser.pos).is_some_and(|&byte| {
        !byte.is_ascii_whitespace()
            && !matches!(
                byte,
                b'(' | b')' | b'{' | b'}' | b';' | b',' | b'=' | b':' | b'"'
            )
    }) {
        parser.pos += 1;
    }
    if parser.pos == start {
        return Err("expected a section name in NOCROSSREFS".into());
    }
    Ok(parser.src[start..parser.pos].into())
}
