use bald_script_parse_state::{Acc, Parser, State};
use bald_script_parse_top::TopParser;
use bald_script_types::{IncludeLoader, Script};

pub fn parse(text: &str) -> bald_error::Result<Script> {
    parse_with(text, None)
}

pub fn parse_with(text: &str, load: Option<&IncludeLoader<'_>>) -> bald_error::Result<Script> {
    let Some(load) = load else {
        return malformed(parse_with_inner(text, None));
    };

    // The parser's scanner uses lightweight strings internally, but errors
    // produced by an external INCLUDE loader carry meaningful categories and
    // sources. Retain the original while the scanner adds its textual context,
    // then return it rather than flattening it into a parse error.
    let load_error = std::cell::RefCell::new(None);
    let tracked_load = |path: &str| match load(path) {
        Ok(text) => Ok(text),
        Err(error) => {
            let message = error.to_string();
            *load_error.borrow_mut() = Some(error);
            Err(bald_error::Error::message(
                bald_error::ErrorKind::MalformedInput,
                message,
            ))
        }
    };
    match parse_with_inner(text, Some(&tracked_load)) {
        Ok(script) => Ok(script),
        Err(message) => match load_error.into_inner() {
            Some(error) => Err(error),
            None => Err(bald_error::Error::message(
                bald_error::ErrorKind::MalformedInput,
                message,
            )),
        },
    }
}

fn malformed<T>(result: Result<T, String>) -> bald_error::Result<T> {
    result.map_err(|message| {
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

#[cfg(test)]
mod tests {
    use super::parse_with;
    use bald_error::{Error, ErrorKind};

    #[test]
    fn include_loader_category_survives_parser_context() {
        let load = |_path: &str| {
            Err(Error::message(
                ErrorKind::Environment,
                "include storage unavailable",
            ))
        };
        let error = parse_with("INCLUDE child.ld", Some(&load)).unwrap_err();

        assert_eq!(error.kind(), ErrorKind::Environment);
        assert_eq!(error.to_string(), "include storage unavailable");
    }
}
