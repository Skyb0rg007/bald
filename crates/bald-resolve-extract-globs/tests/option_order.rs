use bald_input_types::LazySym;
use bald_resolve_extract_globs::expand;
use bald_script_name::Name;

#[test]
fn lld_globs_follow_options_and_keep_first_match_archive_order() {
    let a = [LazySym::StrongDef(b"plugin_alpha"), LazySym::StrongDef(b"plugin_extra")];
    let b = [LazySym::StrongDef(b"beta_plugin")];
    let c = [LazySym::StrongDef(b"plugin_alpha")];
    let globs = vec!["beta_*".into(), "plugin_*".into(), "*".into()];
    let prefix = vec![Name::from(b"direct_root".as_slice())];
    let names = |lld| expand(lld, &prefix, &globs, [a.as_slice(), b.as_slice(), c.as_slice()].into_iter());
    assert_eq!(names(true), ["direct_root", "beta_plugin", "plugin_alpha", "plugin_extra"].map(Name::from));
    assert_eq!(names(false), ["direct_root", "plugin_alpha", "plugin_extra", "beta_plugin"].map(Name::from));
}

#[test]
fn lazy_undefineds_do_not_insert_names_but_eager_declarations_do() {
    use bald_resolve_extract_globs::expand_inputs;
    use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
    struct Input {
        syms: Vec<LazySym<'static>>,
        lazy: bool,
    }
    impl<'link> ExtractionInput<'link> for &'link Input {
        fn extraction_view(&self) -> ExtractionView<'_, 'link> {
            ExtractionView::Summary { name: "input", data: &[], syms: &self.syms, meta: &[], lazy: self.lazy }
        }
    }
    for strong in [false, true] {
        let reference = if strong { LazySym::StrongUndef(b"m_a13") } else { LazySym::WeakUndef(b"m_a13") };
        let mut early = Input { syms: vec![LazySym::StrongDef(b"m_a01"), reference], lazy: true };
        let later = Input { syms: vec![LazySym::StrongDef(b"m_a10"), LazySym::StrongDef(b"m_a13")], lazy: true };
        let patterns = vec!["m_a*".to_string()];
        assert_eq!(expand_inputs(true, &[], &patterns, &[&early, &later]), ["m_a01", "m_a10", "m_a13"].map(Name::from));
        early.lazy = false;
        assert_eq!(expand_inputs(true, &[], &patterns, &[&early, &later]), ["m_a13", "m_a10"].map(Name::from));
    }
}
