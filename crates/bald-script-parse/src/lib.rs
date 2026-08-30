use bald_script_parse_state::{Acc, Parser, State};
use bald_script_parse_top::TopParser;
use bald_script_types::{IncludeLoader, Script};

pub fn parse(text: &str) -> bald_error::Result<Script> {
    parse_with(text, None)
}

pub fn parse_with(text: &str, load: Option<&IncludeLoader<'_>>) -> bald_error::Result<Script> {
    parse_with_inner(text, load).map_err(|message| {
        bald_error::Error::message(bald_error::ErrorKind::MalformedInput, message)
    })
}

fn parse_with_inner(text: &str, load: Option<&IncludeLoader<'_>>) -> Result<Script, String> {
    let mut state = State::default();
    let mut acc = Acc::default();
    {
        let mut parser = Parser {
            src: text.as_bytes(),
            pos: 0,
            st: &mut state,
            load,
            include_eof: false,
        };
        parser.script_into(&mut acc)?;
    }
    acc.finish(state)
}
