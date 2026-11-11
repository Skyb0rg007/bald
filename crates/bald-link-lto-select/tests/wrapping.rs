use bald_input_types::{LazySym, LtoUnit, RawInput};
use bald_link_lto_select::wrapping::optimizer_names;

fn input<'a>(symbols: Option<&'a [LazySym<'a>]>) -> LtoUnit<'a> {
    LtoUnit {
        grouped: false.into(),
        name: "selected.o",
        archive_name_len: 0,
        archive_offset: None,
        rank: 2,
        read_until: 2,
        data: &[],
        syms: symbols,
        meta: &[],
        lazy: false,
        has_object_only: false,
    }
}

#[test]
fn a_dead_wrapper_real_call_needs_no_optimizer_barrier() {
    let symbols = [LazySym::StrongDef(b"__wrap_target"), LazySym::StrongUndef(b"__real_target")];
    let unit = input(Some(&symbols));
    let configured = ["target".to_owned(), "script_override".to_owned()];
    assert_eq!(optimizer_names(&[RawInput::Lto(&unit)], &configured, &configured[..1]), ["script_override"]);
}

#[test]
fn selected_original_definitions_keep_the_optimizer_barrier() {
    for symbol in [LazySym::StrongDef(b"target"), LazySym::Def(b"target"), LazySym::Common(b"target")] {
        let symbols = [symbol];
        let unit = input(Some(&symbols));
        let configured = ["target".to_owned()];
        assert_eq!(optimizer_names(&[RawInput::Lto(&unit)], &configured, &configured), configured);
    }
}

#[test]
fn undefined_originals_remain_relocations_without_an_optimizer_barrier() {
    let symbols = [LazySym::StrongUndef(b"target")];
    let unit = input(Some(&symbols));
    let configured = ["target".to_owned()];
    assert!(optimizer_names(&[RawInput::Lto(&unit)], &configured, &configured).is_empty());
    let opaque = input(None);
    assert_eq!(optimizer_names(&[RawInput::Lto(&opaque)], &configured, &configured), configured);
}
