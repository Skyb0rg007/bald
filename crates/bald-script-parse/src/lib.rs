pub use bald_script_parse_state::{IncludeLoader, ParsedScript};

use bald_script_parse_state::{Acc, Parser, State};
use bald_script_parse_top::TopParser;

pub fn parse(text: &str) -> Result<ParsedScript, String> {
    parse_with(text, None)
}

pub fn parse_with(text: &str, load: Option<&IncludeLoader<'_>>) -> Result<ParsedScript, String> {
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
