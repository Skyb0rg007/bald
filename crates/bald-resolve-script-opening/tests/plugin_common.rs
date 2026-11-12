use bald_input_name::NameHashContext;
use bald_input_types::LazySym;
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_resolve_lazy_table::build_lazy_table;
use bald_resolve_script_opening::{Commands, State};

struct Input<'a> {
    symbols: &'a [LazySym<'a>],
    plugin: bool,
}
impl<'a> ExtractionInput<'a> for Input<'a> {
    fn is_plugin_input(&self) -> bool {
        self.plugin
    }
    fn extraction_view(&self) -> ExtractionView<'_, 'a> {
        ExtractionView::Summary { name: "input.o", data: &[], syms: self.symbols, meta: &[], lazy: false }
    }
}

#[test]
fn a_provisional_plugin_common_does_not_close_an_ordinary_conditional_default() {
    let context = NameHashContext::default();
    let keys = context.keys();
    let weak = [LazySym::WeakUndef(b"hook")];
    let common = [LazySym::Common(b"hook")];
    let strong = [LazySym::StrongDef(b"hook")];
    let definitions = [(b"hook".to_vec(), 2, true)];
    for (plugin, definition, accepted) in
        [(true, common.as_slice(), true), (false, common.as_slice(), false), (true, strong.as_slice(), false)]
    {
        let files = [Input { symbols: &weak, plugin: true }, Input { symbols: definition, plugin }];
        let lazy = build_lazy_table(keys, &files, &[]);
        let mut state = State::new(
            keys,
            &files,
            &lazy,
            &|_| None,
            Commands { definitions: &definitions, values: &[], externs: &[], reads: &[], positions: &[] },
            std::iter::empty(),
            |_| None,
        )
        .unwrap();
        state.finish(lazy.order());
        assert_eq!(
            state.provided(),
            Some(if accepted { definitions.iter().map(|(n, p, _)| (n.clone(), *p)).collect() } else { vec![] })
        );
    }
}
