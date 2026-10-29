//! Exceptional --defsym assignment-name lexing.
use anyhow::{Result, bail};
use bald_args_diagnostics::Diagnostics;

#[cold]
pub fn parse<'a>(
    text: &'a str,
    lld: bool,
    diagnostics: Option<&Diagnostics>,
) -> Result<(String, &'a str, Option<&'static str>)> {
    use bald_script_parse_state::{Parser, State};
    let mut state = State {
        lld,
        ..State::default()
    };
    let mut parser = Parser {
        src: text.as_bytes(),
        pos: 0,
        st: &mut state,
        load: None,
        include_eof: false,
        output_address: false,
    };
    if !lld {
        skip_gnu_invalid(&mut parser, diagnostics);
    }
    parser.skip_ws();
    let name = if !lld && parser.src.get(parser.pos) != Some(&b'"') {
        let start = parser.pos;
        while parser.src.get(parser.pos).is_some_and(|&b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'_' | b'.' | b'$' | b'-' | b'/' | b'~' | b'\\')
        }) {
            parser.pos += 1;
        }
        if parser.pos > start
            && parser.src[parser.pos - 1] == b'-'
            && parser.src.get(parser.pos) == Some(&b'=')
        {
            parser.pos -= 1;
        }
        if parser.pos == start || parser.src[start].is_ascii_digit() || parser.src[start] == b'-' {
            bail!("--defsym expects an assignment name");
        }
        text[start..parser.pos].to_owned()
    } else {
        String::from_utf8(
            parser
                .optional_statement_name()?
                .ok_or_else(|| anyhow::anyhow!("--defsym expects an assignment name"))?
                .into_bytes(),
        )?
    };
    if !lld {
        skip_gnu_invalid(&mut parser, diagnostics);
    }
    let op = if !lld {
        ["<<", ">>", "+", "-", "*", "/", "&", "|", "^"]
            .into_iter()
            .find(|op| parser.eat(&format!("{op}=")))
    } else {
        None
    };
    if op.is_none() {
        parser.expect("=")?;
    }
    Ok((name, &text[parser.pos..], op))
}

#[cold]
fn skip_gnu_invalid(
    parser: &mut bald_script_parse_state::Parser<'_>,
    diagnostics: Option<&Diagnostics>,
) {
    loop {
        parser.skip_ws();
        let Some(&byte) = parser.src.get(parser.pos) else {
            return;
        };
        if byte < 128 && byte != b'@' {
            return;
        }
        if let Some(diagnostics) = diagnostics {
            diagnostics.warn(format_args!(
                "--defsym: ignoring invalid character 0x{byte:02x} in expression"
            ));
        }
        parser.pos += 1;
    }
}

/// GNU's assignment wrappers use the script parser, including PROVIDE demand.
pub fn wrapper(text: &str, lld: bool) -> Result<Option<bald_script_expr::Assign>> {
    let text = text.trim_ascii();
    let kind = ["HIDDEN", "PROVIDE", "PROVIDE_HIDDEN"]
        .into_iter()
        .find(|kind| {
            text.strip_prefix(kind)
                .is_some_and(|tail| tail.trim_ascii_start().starts_with('('))
        });
    let Some(kind) = kind.filter(|_| !lld) else {
        return Ok(None);
    };
    use bald_script_parse_expr::ExprParser;
    use bald_script_parse_state::{Parser, State};
    let mut state = State::default();
    let mut parser = Parser {
        src: text.as_bytes(),
        pos: kind.len(),
        st: &mut state,
        load: None,
        include_eof: false,
        output_address: false,
    };
    parser.expect("(")?;
    let (name, remaining, compound) = parse(&text[parser.pos..], false, None)?;
    if compound.is_some() {
        return Err(bald_error::implementation::message(format!(
            "{kind} requires `=`"
        )));
    }
    // Plain --defsym already implements expression-state assignment names.
    // Rewind its '=' so the shared assignment parser retains PROVIDE demand.
    parser.pos = text.len() - remaining.len() - 1;
    let mut assign = parser
        .assign_rest(
            name.into_bytes().into(),
            kind != "HIDDEN",
            kind != "PROVIDE",
        )?
        .ok_or_else(|| {
            bald_error::implementation::message(format!("{kind} requires an assignment"))
        })?;
    parser.expect(")")?;
    parser.eat(";");
    parser.skip_ws();
    anyhow::ensure!(
        parser.pos == parser.src.len(),
        "--defsym expects one assignment"
    );
    assign.expr = command_line(assign.expr, lld);
    Ok(Some(assign))
}

/// GNU defsym evaluation has a separate zero-based location counter.
pub fn command_line(expression: bald_script_expr::Expr, lld: bool) -> bald_script_expr::Expr {
    if !lld && expression.reads_dot() {
        bald_script_expr::Expr::CommandLine(Box::new(expression))
    } else {
        expression
    }
}
