//! LLVM spellings come from wasm-ld 23's name section, using the same 14,966
//! symbols as the GNU corpus. scripts/wasm-demangle-corpus.py reproduces it.
use std::io::Read;

#[test]
fn corpus_matches_wasm_ld_23() {
    let compressed: &[u8] = include_bytes!("data/wasm-ld-23.tsv.zst");
    let mut text = String::new();
    ruzstd::decoding::StreamingDecoder::new(compressed)
        .unwrap()
        .read_to_string(&mut text)
        .unwrap();
    let mut count = 0;
    for line in text.lines() {
        let (symbol, expected) = line.split_once('\t').unwrap();
        let actual = bald_itanium_demangle::demangle_llvm(symbol.as_bytes())
            .unwrap_or_else(|| symbol.to_owned());
        assert_eq!(actual, expected, "{symbol}");
        count += 1;
    }
    assert_eq!(count, 14_966);
}

#[test]
fn llvm_special_names_and_template_spacing() {
    for (symbol, expected) in [
        (
            "_Z1fIJiiEEvDTsZT_E",
            "void f<int, int>(decltype(sizeof...(int, int)))",
        ),
        ("_Z1fIXsPiLi1ELi2EEEEvv", "void f<sizeof... (int, 1, 2)>()"),
        ("_ZN3BoxIS_IiEE1fEv", "Box<Box<int>>::f()"),
        ("_ZTH1x", "thread-local initialization routine for x"),
        ("_ZTW1x", "thread-local wrapper routine for x"),
        ("_ZZ1fvENKUlvE_clEv", "f()::'lambda'()::operator()() const"),
        (
            "_ZZ1fvENKUlvE0_clEv",
            "f()::'lambda0'()::operator()() const",
        ),
        ("_ZZ1fvEUt_", "f()::'unnamed'"),
        ("_ZTT1D", "VTT for D"),
        ("_ZTC1D0_1B", "construction vtable for B-in-D"),
        ("_ZTv0_n12_N1D1fEv", "virtual thunk to D::f()"),
        ("_ZThn8_N1D1fEv", "non-virtual thunk to D::f()"),
        ("_Z1fv.cold", "f() (.cold)"),
        ("_Z1fDv4_i", "f(int vector[4])"),
        ("_Z1fDn", "f(std::nullptr_t)"),
        // LLVM numbers no reference temporary, and its seq-id is optional.
        ("_ZGRL1x_", "reference temporary for x"),
        ("_ZGRN1a1bE0_", "reference temporary for a::b"),
        ("_ZGRN1a1bE_", "reference temporary for a::b"),
        // A data name's encoding ends at a clone suffix too.
        ("_ZL1x.rel", "x (.rel)"),
        ("_ZN1a1bE.cold", "a::b (.cold)"),
        // Parameters keep their mangled spelling; `decltype` takes no space.
        ("_Z1fIiEvT_PDTclfp_EE", "void f<int>(int, decltype(fp())*)"),
        (
            "_Z1fIiEvT_PDTclfL0p0_EE",
            "void f<int>(int, decltype(fp0())*)",
        ),
        (
            "_Z1fIiEvT_PDTclfL0pK_EE",
            "void f<int>(int, decltype(fp())*)",
        ),
    ] {
        assert_eq!(
            bald_itanium_demangle::demangle_llvm(symbol.as_bytes()).as_deref(),
            Some(expected),
            "{symbol}"
        );
    }
}

#[test]
fn expression_types_keep_llvm_substitution_numbers() {
    assert_eq!(
        bald_itanium_demangle::demangle_llvm(b"_Z1qI1XEDTclsrNT_1BIS1_EE1ffp_EES1_").as_deref(),
        Some("decltype(X::B<X>::f(fp)) q<X>(X)")
    );
    assert_eq!(
        bald_itanium_demangle::demangle_llvm(b"_Z2szIiEDTplszfp_atT_ES0_").as_deref(),
        Some("decltype(sizeof (fp) + alignof (int)) sz<int>(int)")
    );
    assert_eq!(
        bald_itanium_demangle::demangle_llvm(b"_Z7newexprIiEDTcmcmnw_T_Ena_A2_S0_EcvPS0_LDnEES0_")
            .as_deref(),
        Some("decltype(new int, new[] int [2], (int*)(nullptr)) newexpr<int>(int)")
    );
}
