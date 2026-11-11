use bald_input_types::{LazySym, LtoUnit, RawInput};
use bald_link_lto_select::wrapping::{optimizer_names, undefined};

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
fn undefined_originals_keep_the_same_module_wrapper_visible() {
    let configured = ["target".to_owned()];
    for reference in [LazySym::StrongUndef(b"target"), LazySym::WeakUndef(b"target")] {
        let symbols = [reference, LazySym::StrongDef(b"__wrap_target")];
        let unit = input(Some(&symbols));
        assert_eq!(optimizer_names(&[RawInput::Lto(&unit)], &configured, &configured), configured);
    }
    let opaque = input(None);
    assert_eq!(optimizer_names(&[RawInput::Lto(&opaque)], &configured, &configured), configured);
}

#[test]
fn surviving_strong_ir_demands_use_final_lld_reference_names() {
    let original = vec![b"target".as_slice(), b"__real_target".as_slice(), b"other".as_slice()];
    let wrapped = ["target".to_owned()];
    let names = undefined(original.clone(), &wrapped, true);
    assert_eq!(
        names.iter().map(|name| name.as_bytes()).collect::<Vec<_>>(),
        [b"__wrap_target".as_slice(), b"target", b"other"]
    );
    assert_eq!(
        undefined(original.clone(), &wrapped, false).iter().map(|name| name.as_bytes()).collect::<Vec<_>>(),
        original
    );
}
