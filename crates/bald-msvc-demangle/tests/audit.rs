#[test]
fn auto_non_type_template_arguments_discard_only_the_deduced_type() {
    for (argument, value) in [
        ("$MH04", "5"),
        ("$MD0GD@", "99"),
        ("$M_J0?2", "-3"),
        ("$M_N00", "1"),
        ("$M$$T0A@", "0"),
    ] {
        let mangled = format!("??$nttp@{argument}@ns@@YAXXZ");
        let expected = format!("void __cdecl ns::nttp<{value}>(void)");
        assert_eq!(
            bald_msvc_demangle::demangle(mangled.as_bytes()),
            Some(expected.into_bytes()),
            "{mangled}"
        );
    }
}
#[test]
fn literal_operator_suffix_adjoins_the_quotes() {
    assert_eq!(
        bald_msvc_demangle::demangle(b"??__K_lit@ns@@YAH_K@Z"),
        Some(b"int __cdecl ns::operator \"\"_lit(unsigned __int64)".to_vec())
    );
}

#[test]
fn llvm_auto_nttp_reference_grammar() {
    for (mangled, expected) in [
        (
            "??0?$AutoNTTPClass@$MPEAH1?i@@3HA@@QEAA@XZ",
            "public: __cdecl AutoNTTPClass<&int i>::AutoNTTPClass<&int i>(void)",
        ),
        (
            "??0?$AutoNTTPClass@$1?i@@3HA@@QEAA@XZ",
            "public: __cdecl AutoNTTPClass<&int i>::AutoNTTPClass<&int i>(void)",
        ),
        (
            "??0?$AutoNTTPClass@$MPEAH1?i@@3HA$MPEAH1?j@@3HA@@QEAA@XZ",
            "public: __cdecl AutoNTTPClass<&int i, &int j>::AutoNTTPClass<&int i, &int j>(void)",
        ),
        (
            "??0?$AutoNTTPClass@$1?i@@3HA$1?j@@3HA@@QEAA@XZ",
            "public: __cdecl AutoNTTPClass<&int i, &int j>::AutoNTTPClass<&int i, &int j>(void)",
        ),
        (
            "??0?$AutoNTTPClass@$MP6AHXZ1?Func@@YAHXZ@@QEAA@XZ",
            "public: __cdecl AutoNTTPClass<&int __cdecl Func(void)>::AutoNTTPClass<&int __cdecl Func(void)>(void)",
        ),
        (
            "??0?$AutoNTTPClass@$1?Func@@YAHXZ@@QEAA@XZ",
            "public: __cdecl AutoNTTPClass<&int __cdecl Func(void)>::AutoNTTPClass<&int __cdecl Func(void)>(void)",
        ),
        (
            "??0?$AutoNTTPClass@$MP6AHXZ1?Func@@YAHXZ$MP6AHXZ1?Func2@@YAHXZ@@QEAA@XZ",
            "public: __cdecl AutoNTTPClass<&int __cdecl Func(void), &int __cdecl Func2(void)>::AutoNTTPClass<&int __cdecl Func(void), &int __cdecl Func2(void)>(void)",
        ),
        (
            "??0?$AutoNTTPClass@$1?Func@@YAHXZ$1?Func2@@YAHXZ@@QEAA@XZ",
            "public: __cdecl AutoNTTPClass<&int __cdecl Func(void), &int __cdecl Func2(void)>::AutoNTTPClass<&int __cdecl Func(void), &int __cdecl Func2(void)>(void)",
        ),
        (
            "??$AutoFunc@$MPEAH1?i@@3HA@@YA?A?<auto>@@XZ",
            "<auto> __cdecl AutoFunc<&int i>(void)",
        ),
        (
            "??$AutoFunc@$1?i@@3HA@@YA?A?<auto>@@XZ",
            "<auto> __cdecl AutoFunc<&int i>(void)",
        ),
        (
            "??$AutoFunc@$MP6AHXZ1?Func@@YAHXZ@@YA?A?<auto>@@XZ",
            "<auto> __cdecl AutoFunc<&int __cdecl Func(void)>(void)",
        ),
        (
            "??$AutoFunc@$1?Func@@YAHXZ@@YA?A?<auto>@@XZ",
            "<auto> __cdecl AutoFunc<&int __cdecl Func(void)>(void)",
        ),
        (
            "??$AutoFunc@$MH00@@YA?A?<auto>@@XZ",
            "<auto> __cdecl AutoFunc<1>(void)",
        ),
        (
            "??$AutoFunc@$00@@YA?A?<auto>@@XZ",
            "<auto> __cdecl AutoFunc<1>(void)",
        ),
        (
            "??0?$AutoNTTPClass@$0A@@@QEAA@XZ",
            "public: __cdecl AutoNTTPClass<0>::AutoNTTPClass<0>(void)",
        ),
        (
            "??0?$AutoNTTPClass@$MH0A@@@QEAA@XZ",
            "public: __cdecl AutoNTTPClass<0>::AutoNTTPClass<0>(void)",
        ),
        (
            "??0?$AutoNTTPClass@$0A@$0A@$0GB@@@QEAA@XZ",
            "public: __cdecl AutoNTTPClass<0, 0, 97>::AutoNTTPClass<0, 0, 97>(void)",
        ),
        (
            "??0?$AutoNTTPClass@$MH0A@$M_N0A@$MD0GB@@@QEAA@XZ",
            "public: __cdecl AutoNTTPClass<0, 0, 97>::AutoNTTPClass<0, 0, 97>(void)",
        ),
        (
            "??0?$AutoNTTPClass@$M$$T0A@@@QEAA@XZ",
            "public: __cdecl AutoNTTPClass<0>::AutoNTTPClass<0>(void)",
        ),
        (
            "??0?$AutoNTTPClass@$0A@@@QEAA@XZ",
            "public: __cdecl AutoNTTPClass<0>::AutoNTTPClass<0>(void)",
        ),
        (
            "??0?$AutoNTTPClass@$MP8S@@EAAXXZ1?f@1@QEAAXXZ@@QEAA@XZ",
            "public: __cdecl AutoNTTPClass<&public: void __cdecl S::f(void)>::AutoNTTPClass<&public: void __cdecl S::f(void)>(void)",
        ),
        (
            "??0?$AutoNTTPClass@$1?f@S@@QEAAXXZ@@QEAA@XZ",
            "public: __cdecl AutoNTTPClass<&public: void __cdecl S::f(void)>::AutoNTTPClass<&public: void __cdecl S::f(void)>(void)",
        ),
        (
            "??0?$AutoNTTPClass@$MP8M@@EAAXXZH?f@1@QEAAXXZA@@@QEAA@XZ",
            "public: __cdecl AutoNTTPClass<{public: void __cdecl M::f(void), 0}>::AutoNTTPClass<{public: void __cdecl M::f(void), 0}>(void)",
        ),
        (
            "??0?$AutoNTTPClass@$H?f@M@@QEAAXXZA@@@QEAA@XZ",
            "public: __cdecl AutoNTTPClass<{public: void __cdecl M::f(void), 0}>::AutoNTTPClass<{public: void __cdecl M::f(void), 0}>(void)",
        ),
        (
            "??0?$AutoNTTPClass@$MP8V@@EAAXXZI?f@1@QEAAXXZA@A@@@QEAA@XZ",
            "public: __cdecl AutoNTTPClass<{public: void __cdecl V::f(void), 0, 0}>::AutoNTTPClass<{public: void __cdecl V::f(void), 0, 0}>(void)",
        ),
        (
            "??0?$AutoNTTPClass@$I?f@V@@QEAAXXZA@A@@@QEAA@XZ",
            "public: __cdecl AutoNTTPClass<{public: void __cdecl V::f(void), 0, 0}>::AutoNTTPClass<{public: void __cdecl V::f(void), 0, 0}>(void)",
        ),
        (
            "??0?$AutoNTTPClass@$MPEQS@@H07@@QEAA@XZ",
            "public: __cdecl AutoNTTPClass<8>::AutoNTTPClass<8>(void)",
        ),
        (
            "??0?$AutoNTTPClass@$07@@QEAA@XZ",
            "public: __cdecl AutoNTTPClass<8>::AutoNTTPClass<8>(void)",
        ),
        (
            "??0?$AutoNTTPClass@$MPEQM@@H0M@@@QEAA@XZ",
            "public: __cdecl AutoNTTPClass<12>::AutoNTTPClass<12>(void)",
        ),
        (
            "??0?$AutoNTTPClass@$0M@@@QEAA@XZ",
            "public: __cdecl AutoNTTPClass<12>::AutoNTTPClass<12>(void)",
        ),
        (
            "??0?$AutoNTTPClass@$MPEQV@@HFBA@A@@@QEAA@XZ",
            "public: __cdecl AutoNTTPClass<{16, 0}>::AutoNTTPClass<{16, 0}>(void)",
        ),
        (
            "??0?$AutoNTTPClass@$FBA@A@@@QEAA@XZ",
            "public: __cdecl AutoNTTPClass<{16, 0}>::AutoNTTPClass<{16, 0}>(void)",
        ),
    ] {
        assert_eq!(
            bald_msvc_demangle::demangle(mangled.as_bytes()),
            Some(expected.as_bytes().to_vec()),
            "{mangled}"
        );
    }
}
