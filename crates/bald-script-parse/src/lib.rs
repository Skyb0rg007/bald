use bald_script_parse_expr::ExprParser;
use bald_script_parse_state::{Acc, Parser, State};
use bald_script_parse_top::TopParser;
use bald_script_types::{IncludeLoader, Script};

pub fn parse(text: &str) -> bald_error::Result<Script> {
    parse_with(text, None)
}

pub fn parse_with(text: &str, load: Option<&IncludeLoader<'_>>) -> bald_error::Result<Script> {
    parse_linking(text, load, false)
}

/// Parse a script with the link's options so far: `linker_version` says
/// whether `--enable-linker-version` came before it.
pub fn parse_linking(
    text: &str,
    load: Option<&IncludeLoader<'_>>,
    linker_version: bool,
) -> bald_error::Result<Script> {
    parse_linking_for(text, load, linker_version, false)
}

pub fn parse_linking_for(
    text: &str,
    load: Option<&IncludeLoader<'_>>,
    linker_version: bool,
    lld: bool,
) -> bald_error::Result<Script> {
    parse_linking_bytes_for(text.as_bytes(), load, linker_version, lld)
}

pub fn parse_linking_bytes_for(
    text: &[u8],
    load: Option<&IncludeLoader<'_>>,
    linker_version: bool,
    lld: bool,
) -> bald_error::Result<Script> {
    parse_linking_bytes_with_pages(text, load, linker_version, lld, (None, None), 0x1000)
}

pub fn parse_linking_bytes_with_pages(
    text: &[u8],
    load: Option<&IncludeLoader<'_>>,
    linker_version: bool,
    lld: bool,
    pages: (Option<u64>, Option<u64>),
    default_max_page_size: u64,
) -> bald_error::Result<Script> {
    parse_linking_bytes_with_memory(
        text,
        load,
        linker_version,
        lld,
        pages,
        default_max_page_size,
        None,
    )
}

pub fn parse_linking_bytes_with_memory(
    text: &[u8],
    load: Option<&IncludeLoader<'_>>,
    linker_version: bool,
    lld: bool,
    pages: (Option<u64>, Option<u64>),
    default_max_page_size: u64,
    memory: Option<&bald_script_types::memory::Memory>,
) -> bald_error::Result<Script> {
    parse_linking_bytes_with_context(
        text,
        load,
        linker_version,
        lld,
        pages,
        default_max_page_size,
        Context {
            memory,
            classes: None,
            defer_classes: false,
            defer_inserts: false,
            search_dirs: None,
        },
    )
}

/// Explicit scripts share a class namespace across the whole command line.
#[derive(Default)]
pub struct Context<'a> {
    pub search_dirs: Option<std::rc::Rc<std::cell::RefCell<Vec<std::path::PathBuf>>>>,
    pub memory: Option<&'a bald_script_types::memory::Memory>,
    pub classes: Option<&'a bald_script_sections::Classes>,
    pub defer_classes: bool,
    pub defer_inserts: bool,
}

impl<'a> Context<'a> {
    pub fn deferred(
        search_dirs: Option<std::rc::Rc<std::cell::RefCell<Vec<std::path::PathBuf>>>>,
        memory: Option<&'a bald_script_types::memory::Memory>,
        classes: Option<&'a bald_script_sections::Classes>,
    ) -> Self {
        Self {
            search_dirs,
            memory,
            classes,
            defer_classes: true,
            defer_inserts: true,
        }
    }
}

pub fn parse_linking_bytes_with_context(
    text: &[u8],
    load: Option<&IncludeLoader<'_>>,
    linker_version: bool,
    lld: bool,
    pages: (Option<u64>, Option<u64>),
    default_max_page_size: u64,
    context: Context<'_>,
) -> bald_error::Result<Script> {
    parse_with_inner(
        text,
        load,
        linker_version,
        lld,
        pages,
        default_max_page_size,
        context,
    )
    .map_err(|diagnostic| bald_error::categorize(bald_error::ErrorKind::MalformedInput, diagnostic))
}

/// One expression with nothing after it: the value of a `--defsym
/// name=expr`, which ld reads as the assignment `name = expr;`.
pub fn parse_expression(text: &str) -> bald_error::Result<bald_script_expr::Expr> {
    parse_expression_for(text, false)
}

pub fn parse_expression_for(text: &str, lld: bool) -> bald_error::Result<bald_script_expr::Expr> {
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
    let expr = parser.expr().and_then(|expr| match parser.eof() {
        true => match parser.st.lex_error.take() {
            Some(error) => Err(error),
            None => Ok(expr),
        },
        false => Err(format!("unexpected text {}", parser.here()).into()),
    });
    expr.map_err(|diagnostic| {
        bald_error::categorize(bald_error::ErrorKind::InvalidInvocation, diagnostic)
    })
}

fn parse_with_inner(
    text: &[u8],
    load: Option<&IncludeLoader<'_>>,
    linker_version: bool,
    lld: bool,
    pages: (Option<u64>, Option<u64>),
    default_max_page_size: u64,
    context: Context<'_>,
) -> std::result::Result<Script, bald_error::Diagnostic> {
    let Context {
        memory,
        classes,
        defer_classes,
        defer_inserts,
        search_dirs,
    } = context;
    let mut state = State {
        search_dirs,
        classes: classes.cloned().unwrap_or_default(),
        defer_classes,
        defer_inserts,
        pages,
        validate_memory_regions: lld,
        default_max_page_size,
        linker_version,
        lld,
        ..State::default()
    };
    if classes.is_some() {
        let mut specs: Vec<_> = state
            .classes
            .values_mut()
            .flat_map(|class| class.inputs.iter_mut())
            .collect();
        specs.sort_unstable_by_key(|spec| spec.rank);
        for spec in specs {
            spec.rank =
                bald_script_sections::InputSpecId::from_usize_unchecked(state.spec_flags.len());
            state
                .spec_flags
                .push((spec.keep, spec.sort, spec.file_sort));
        }
    }
    let mut acc = Acc::default();
    if let Some(memory) = memory {
        acc.regions = memory.regions.clone();
        acc.aliases.extend(
            memory
                .aliases
                .iter()
                .map(|(alias, target)| (alias.as_bytes().into(), target.as_bytes().into())),
        );
        state.fill_regions = memory.regions.clone();
        state.fill_aliases = memory.aliases.clone();
    }
    {
        let mut parser = Parser {
            src: text,
            pos: 0,
            st: &mut state,
            load,
            include_eof: false,
            output_address: false,
        };
        if let Err(error) = parser.script_into(&mut acc) {
            return Err(error.at_if_missing(parser.pos));
        }
    }
    // An inherited namespace must not turn an empty/INPUT-only script into
    // a new layout, or turn plain assignments into MEMORY-only placement.
    if !acc.saw_sections
        && memory.is_some_and(|memory| {
            acc.regions == memory.regions
                && acc.aliases.len() == memory.aliases.len()
                && memory.aliases.iter().all(|(alias, target)| {
                    acc.aliases
                        .get(alias.as_bytes())
                        .is_some_and(|name| name.as_ref() == target.as_bytes())
                })
        })
    {
        acc.regions.clear();
        acc.aliases.clear();
    }
    let check_arithmetic = state.check_assignment_arithmetic;
    let mut script = acc.finish(state)?;
    if check_arithmetic && let Some(sections) = &mut script.sections {
        sections.check_assignment_arithmetic = bald_script_early::script_needs_check(sections);
        if sections.check_assignment_arithmetic {
            bald_script_early::check(sections, lld, &|a| !a.provide, None)?;
        }
    }
    Ok(script)
}

#[cfg(test)]
mod tests {
    use super::parse_with;
    use bald_error::ErrorKind;

    #[test]
    fn include_loader_category_survives_parser_context() {
        let load = |_path: &std::path::Path| {
            Err(bald_error::message(
                ErrorKind::Environment,
                "include storage unavailable",
            ))
        };
        let error = parse_with("INCLUDE child.ld", Some(&load)).unwrap_err();

        assert_eq!(bald_error::kind(&error), ErrorKind::Environment);
        assert_eq!(error.to_string(), "include storage unavailable");
    }

    #[test]
    fn include_without_loader_is_unsupported() {
        let error = parse_with("INCLUDE child.ld", None).unwrap_err();

        assert_eq!(bald_error::kind(&error), ErrorKind::UnsupportedFeature);
    }
}
