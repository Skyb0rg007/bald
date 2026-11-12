use bald_input_types::LazySym;
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_resolve_extract_wrap::plugin_roots;

struct Input<'a> {
    symbols: &'a [LazySym<'a>],
    plugin: bool,
    lazy: bool,
}
impl<'a> ExtractionInput<'a> for Input<'a> {
    fn is_plugin_input(&self) -> bool {
        self.plugin
    }
    fn extraction_view(&self) -> ExtractionView<'_, 'a> {
        ExtractionView::Summary { name: "input.o", data: &[], syms: self.symbols, meta: &[], lazy: self.lazy }
    }
}

#[test]
fn defined_original_strengthens_weak_ir_wrapping_without_forcing_native_weak_calls() {
    let weak = [LazySym::WeakUndef(b"hook")];
    let strong = [LazySym::StrongDef(b"hook")];
    let weak_definition = [LazySym::Def(b"hook")];
    let wrap = ["hook".to_owned()];
    let initial = ["entry".into()];
    for (plugin, lazy_reference, lazy_definition, definition, expected) in [
        (true, false, false, strong.as_slice(), true),
        (false, false, false, strong.as_slice(), false),
        (true, true, false, strong.as_slice(), false),
        (true, false, true, strong.as_slice(), false),
        (true, false, false, weak_definition.as_slice(), false),
    ] {
        let files = [
            Input { symbols: &weak, plugin, lazy: lazy_reference },
            Input { symbols: definition, plugin: true, lazy: lazy_definition },
        ];
        let roots = plugin_roots(&files, &initial, &wrap);
        if expected {
            assert_eq!(roots, [bald_script_name::Name::from("__wrap_hook"), bald_script_name::Name::from("entry")]);
        } else {
            assert!(roots.is_empty());
        }
    }
}
