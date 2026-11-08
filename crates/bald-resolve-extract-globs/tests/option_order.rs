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

#[test]
fn already_read_weak_names_follow_actual_frontiers_and_archive_declarations() {
    use bald_resolve_extract_globs::expand_inputs_at_read;
    use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
    struct Input {
        syms: Vec<LazySym<'static>>,
        rank: u32,
    }
    impl<'link> ExtractionInput<'link> for &'link Input {
        fn extraction_view(&self) -> ExtractionView<'_, 'link> {
            ExtractionView::Summary { name: "input", data: &[], syms: &self.syms, meta: &[], lazy: true }
        }
        fn archive_name_len(&self) -> u32 {
            5
        }
        fn rank(&self) -> u32 {
            self.rank
        }
    }
    let early = Input { syms: vec![LazySym::StrongDef(b"core"), LazySym::WeakUndef(b"plugin_zlib")], rank: 1 };
    let mut later =
        Input { syms: vec![LazySym::StrongDef(b"plugin_gzip"), LazySym::StrongDef(b"plugin_zlib")], rank: 2 };
    let patterns = vec!["plugin_*".to_string()];
    let prefix = vec![Name::from("core")];
    let names = expand_inputs_at_read(true, &prefix, &patterns, &[&early, &later], None);
    assert_eq!(names, ["core", "plugin_gzip", "plugin_zlib"].map(Name::from));
    let live = [true, false];
    let order = [0];
    let names = expand_inputs_at_read(true, &prefix, &patterns, &[&early, &later], Some((&live, &order, &[0, 1])));
    assert_eq!(names, ["core", "plugin_zlib", "plugin_gzip"].map(Name::from));
    let names = expand_inputs_at_read(true, &[], &patterns, &[&early, &later], Some((&live, &order, &[2, 1])));
    assert_eq!(names, ["plugin_gzip", "plugin_zlib"].map(Name::from), "entry is read after all lazy declarations");
    later.rank = 1;
    let names = expand_inputs_at_read(true, &[], &patterns, &[&early, &later], Some((&live, &order, &[0, 1])));
    assert_eq!(
        names,
        ["plugin_zlib", "plugin_gzip"].map(Name::from),
        "reading a member inserts its references before later members publish their names"
    );
}
