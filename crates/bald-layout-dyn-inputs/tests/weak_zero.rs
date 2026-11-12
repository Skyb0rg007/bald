use bald_input_types::GlobalId;
use bald_layout_dyn_inputs::weak::direct_zero;
use bald_layout_dyn_select::{ImportFlags, RefFlags};
use bald_reloc_scan::{GF_INTERPOSABLE, GF_UNDEFINED_WEAK};

#[test]
fn pie_code_demands_override_got_but_data_demands_do_not() {
    let ids: Vec<_> = (0..3).map(GlobalId::from_usize_unchecked).collect();
    let kinds = ImportFlags::Sparse(
        [
            (ids[0], RefFlags(RefFlags::WEAK_CODE_ZERO | RefFlags::GOT)),
            (ids[1], RefFlags(RefFlags::ABS_REF | RefFlags::GOT)),
            (ids[2], RefFlags(RefFlags::ABS_REF)),
        ]
        .into_iter()
        .collect(),
    );
    for publish in [false, true] {
        let mut flags = vec![GF_UNDEFINED_WEAK | GF_INTERPOSABLE; 3];
        let mut imports = ids.clone();
        direct_zero(&mut imports, &kinds, &mut flags, true, publish, true);
        // Explicit dynamic-undefined-weak publishes names even when their
        // direct words settle locally. GOT-only data still interposes.
        assert_eq!(imports, if publish { ids.clone() } else { vec![ids[1]] });
        assert_eq!(flags[0], GF_UNDEFINED_WEAK);
        assert_eq!(flags[1], GF_UNDEFINED_WEAK | GF_INTERPOSABLE);
        assert_eq!(flags[2], GF_UNDEFINED_WEAK);
    }
}

#[test]
fn pie_pc_relative_demands_remain_dynamic_with_or_without_got() {
    for got in [0, RefFlags::GOT] {
        let id = GlobalId::from_usize_unchecked(0);
        let kinds =
            ImportFlags::Sparse([(id, RefFlags(RefFlags::DIRECT | RefFlags::ABS_REF | got))].into_iter().collect());
        let mut flags = vec![GF_UNDEFINED_WEAK | GF_INTERPOSABLE];
        let mut imports = vec![id];
        direct_zero(&mut imports, &kinds, &mut flags, true, true, true);
        assert_eq!(imports, vec![id]);
    }
}
