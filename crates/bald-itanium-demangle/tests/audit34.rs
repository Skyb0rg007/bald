//! GNU spellings come from libstdc++'s
//! `__cxa_demangle` (libiberty, as GNU ld uses it); LLVM spellings from the
//! pinned LLD 23's wasm-ld name section (`llvm::demangle`), the same oracle
//! as `tests/llvm.rs`.
use bald_itanium_demangle::{demangle, demangle_llvm};

fn llvm_cases(cases: &[(&str, &str)]) {
    for &(name, expected) in cases {
        assert_eq!(demangle_llvm(name.as_bytes()).as_deref(), Some(expected), "{name}");
    }
}

/// libiberty's `d_ctor_dtor_name` calls `cplus_demangle_type`
/// for an inheriting constructor's (`CI1`/`CI2`) base and ignores a failure,
/// so `_ZN1ACI1Ev` is `A::A()`.
#[test]
fn gnu_inheriting_constructor_base_type_is_optional() {
    for (name, expected) in [
        ("_ZN1ACI1Ev", "A::A()"),
        ("_ZN1ACI1EPi", "A::A(int*)"),
        (
            "_ZTIZN4llvm20AArch64LegalizerInfoCI1ERKNS_16AArch64SubtargetEE3$_1",
            "typeinfo for llvm::AArch64LegalizerInfo::AArch64LegalizerInfo(llvm::AArch64Subtarget const&)::$_1",
        ),
    ] {
        assert_eq!(demangle(name.as_bytes()).as_deref(), Some(expected), "{name}");
    }
}

/// LLVM names a constructor or destructor after the base name of
/// the component just before it, so one in an unnamed type or a closure is
/// `'unnamed'::()` / `'lambda'()::~()`, and one after an operator name
/// repeats it. ICU 74 exports `_ZN6icu_746number4impl10MicroPropsUt_D1Ev`,
/// which LLD 23 spells `icu_74::number::impl::MicroProps::'unnamed'::~()`.
#[test]
fn llvm_ctor_dtor_names_follow_the_preceding_component() {
    llvm_cases(&[
        ("_ZN6icu_746number4impl10MicroPropsUt_D1Ev", "icu_74::number::impl::MicroProps::'unnamed'::~()"),
        ("_ZN1AUt_C1Ev", "A::'unnamed'::()"),
        ("_ZN1AUt0_D2Ev", "A::'unnamed0'::~()"),
        ("_ZN1A1BUt_C2ERKS1_", "A::B::'unnamed'::(A::B::'unnamed' const&)"),
        ("_ZZ1fvENUlvE_C1Ev", "f()::'lambda'()::()"),
        ("_ZZ1fvENUlvE_D1Ev", "f()::'lambda'()::~()"),
        ("_ZN1AntC1Ev", "A::operator!::operator!()"),
        ("_ZN1AplD1Ev", "A::operator+::~operator+()"),
    ]);
}

/// LLVM prints a qualifier applied to a substituted template
/// argument even when the argument already carries it:
/// `_ZN4llvm22containsIrreducibleCFG...RKT1_` (T1 = `llvm::LoopInfo const`)
/// ends `llvm::LoopInfo const const&` in LLD 23.
#[test]
fn llvm_qualifiers_on_qualified_template_args_repeat() {
    llvm_cases(&[
        ("_Z1fIKiEvRKT_", "void f<int const>(int const const&)"),
        ("_Z1fIKiEvPKT_", "void f<int const>(int const const*)"),
        ("_Z1fIKiEvKT_", "void f<int const>(int const const)"),
        ("_Z1fIViEvRVT_", "void f<int volatile>(int volatile volatile&)"),
        ("_Z1fIVKiEvRKT_", "void f<int const volatile>(int const volatile const&)"),
        ("_ZN1AIKiE1fERKT_", "A<int const>::f(int const const&)"),
    ]);
}

/// LLVM spells a member-like friend (`F` in a nested name, as
/// GCC mangles hidden friends such as libstdc++'s ranges iterators'
/// `operator==`) as `A::friend operator+(...)`.
#[test]
fn llvm_member_like_friends_print_friend_prefix() {
    llvm_cases(&[
        ("_ZN1AF1fEv", "A::friend f()"),
        ("_ZN1AF1BC1Ev", "A::friend B::B()"),
        ("_ZN1AFplERKS_S1_", "A::friend operator+(A const&, A const&)"),
        ("_ZN1A1BFeqERKS0_S2_", "A::B::friend operator==(A::B const&, A::B const&)"),
    ]);
}

/// LLVM prints an `L_Z <encoding> E` callee with its whole
/// encoding, so the call reads `g(int)()`; libLLVM's
/// `unique_function<...>::unique_function<...>` constructors contain
/// `clL_ZSt7declvalI...EDTcl9__declvalI...ELi0EEEvEE` that LLD 23 spells
/// `decltype(__declval<...>(0)) std::declval<...>()()`.
#[test]
fn llvm_external_name_callees_keep_their_encoding() {
    llvm_cases(&[
        ("_Z1hIiEvDTclL_Z1giEEE", "void h<int>(decltype(g(int)()))"),
        ("_Z1hIiEvDTclL_Z1gvEEE", "void h<int>(decltype(g()()))"),
        ("_Z1hIiEvDTclL_Z1gIiEPiT_EEE", "void h<int>(decltype(int* g<int>(int)()))"),
        ("_Z1hIiEvDTclL_Z1gIiEPivELi1EEE", "void h<int>(decltype(int* g<int>()(1)))"),
        ("_Z1hIiEvDTclL_ZSt1gIiEDTcl1kIiELi0EEEvEEE", "void h<int>(decltype(decltype(k<int>(0)) std::g<int>()()))"),
    ]);
}

/// LLVM prints a braced initializer of a narrow character array
/// as a string literal (escaping `\0`, `\n`, `\\`, `"`, and other
/// unprintables as octal): GCC's `template<Str s>` with `"hi"` mangles
/// `_ZTAXtl3StrILm3EEtlA3_cLc104ELc105EEEE`, which LLD 23 spells
/// `template parameter object for Str<3ul>{"hi"}`.
#[test]
fn llvm_char_array_initializers_print_as_string_literals() {
    llvm_cases(&[
        ("_ZTAXtl3StrILm3EEtlA3_cLc104ELc105EEEE", "template parameter object for Str<3ul>{\"hi\"}"),
        ("_Z1fIXtlA3_cLc104ELc105EEEEvv", "void f<\"hi\">()"),
        ("_Z1fIXtlA3_cLc104ELc105ELc0EEEEvv", "void f<\"hi\\0\">()"),
        ("_Z1fIXtlA2_cLc1ELc2EEEEvv", "void f<\"\\1\\2\">()"),
        ("_Z1fIXtlA3_cEEEvv", "void f<\"\">()"),
        ("_Z1fIXtlA3_cLc92ELc10EEEEvv", "void f<\"\\\\\\n\">()"),
        ("_Z1fIXtlA3_cLc39ELc34EEEEvv", "void f<\"'\\\"\">()"),
    ]);
}

/// LLVM 23 spells a literal operator with a space,
/// `operator"" _s(char const*, unsigned long)`.
#[test]
fn llvm_literal_operators_have_a_space() {
    llvm_cases(&[
        ("_Zli2_sPKcm", "operator\"\" _s(char const*, unsigned long)"),
        ("_Zli3_lde", "operator\"\" _ld(long double)"),
        ("_Zli1xy", "operator\"\" x(unsigned long long)"),
    ]);
}

/// LLVM prints a pack expansion whose pattern holds no
/// parameter pack as `X...` without parentheses (`ParameterPackExpansion`
/// with `CurrentPackMax` unset); this includes requires-clauses, where
/// `sizeof...(T)` prints as `sizeof...(T...)`.
#[test]
fn llvm_expansions_of_non_packs_have_no_parentheses() {
    llvm_cases(&[
        ("_Z1fIiEvDpT_", "void f<int>(int...)"),
        ("_Z1fIiEvDpPT_", "void f<int>(int*...)"),
        ("_Z1fIJiEEvDpRDpT_", "void f<int>(int&...)"),
        ("_Z1fIiEv1AIJDpT_EE", "void f<int>(A<int...>)"),
        ("_Z1fIiEvDTcvDpT_fp_E", "void f<int>(decltype((int...)(fp)))"),
        (
            "_Z4packIJiEEvPSt5tupleIJDpT_EEQgtsZT_Li0E",
            "void pack<int>(std::tuple<int>*) requires (sizeof...(T...) > 0)",
        ),
    ]);
}

/// LLVM 23 parenthesizes every `>` and `>>` binary expression,
/// outside template arguments too: `decltype((1 > 2))`, `int [(1 > 2)]`,
/// `noexcept((1 > 2))`, `((1 > 2)) + 3`.
#[test]
fn llvm_greater_than_is_always_parenthesized() {
    llvm_cases(&[
        ("_Z1fIiEDTgtLi1ELi2EEv", "decltype((1 > 2)) f<int>()"),
        ("_Z1fIiEvDTrsLi1ELi2EE", "void f<int>(decltype((1 >> 2)))"),
        ("_Z1fIiEvDTplgtLi1ELi2ELi3EE", "void f<int>(decltype(((1 > 2)) + 3))"),
        ("_Z1fIiEvDTcl1ggtLi1ELi2EEE", "void f<int>(decltype(g((1 > 2))))"),
        ("_Z1fIiEvAgtLi1ELi2E_i", "void f<int>(int [(1 > 2)])"),
        ("_Z1fIiEvPDOgtLi1ELi2EEFvvE", "void f<int>(void (*)() noexcept((1 > 2)))"),
        ("_Z1fIiEvDTqugtLi1ELi2ELi3ELi4EE", "void f<int>(decltype((1 > 2) ? 3 : 4))"),
    ]);
}

/// LLVM gives prefix `pp_`/`mm_` the operator table's postfix
/// precedence, so `-++fp` and `---fp` need no parentheses while a postfix
/// operand of a prefix one does: `--(fp++)`.
#[test]
fn llvm_prefix_increment_has_postfix_precedence() {
    llvm_cases(&[
        ("_Z1fIiEvDTngmm_fp_E", "void f<int>(decltype(---fp))"),
        ("_Z1fIiEvDTngpp_fp_E", "void f<int>(decltype(-++fp))"),
        ("_Z1fIiEvDTadpp_fp_E", "void f<int>(decltype(&++fp))"),
        ("_Z1fIiEvDTdepp_fp_E", "void f<int>(decltype(*++fp))"),
        ("_Z1fIiEvDTmm_ppfp_E", "void f<int>(decltype(--(fp++)))"),
    ]);
}

/// LLVM demangles `te <expression>` and `ti <type>` as
/// `typeid (x)`; GCC emits `_Z3tidIiEDTcmtefp_Li0EET_` for
/// `decltype(typeid(t), 0)`.
#[test]
fn llvm_typeid_expressions() {
    llvm_cases(&[
        ("_Z3tidIiEDTcmtefp_Li0EET_", "decltype(typeid (fp), 0) tid<int>(int)"),
        ("_Z1fIiEvDTtefp_E", "void f<int>(decltype(typeid (fp)))"),
        ("_Z1fIiEvDTtiT_E", "void f<int>(decltype(typeid (int)))"),
    ]);
}

/// LLVM demangles `rq <requirement>+ E` requires-expressions
/// (`X` expression, `T` type, `Q` nested requirements, `N` noexcept, `R`
/// return-type constraints). GCC 13's libstdc++ emits them for
/// `__normal_iterator`'s `operator==`.
#[test]
fn llvm_requires_expressions() {
    llvm_cases(&[
        (
            "_ZN9__gnu_cxxeqIPiSt6vectorIiSaIiEEEEbRKNS_17__normal_iteratorIT_T0_EESA_QrqXeqcldtfp_4baseEcldtfp0_4baseERSt14convertible_toIbEE",
            "bool __gnu_cxx::operator==<int*, std::vector<int, std::allocator<int>>>(__gnu_cxx::__normal_iterator<int*, std::vector<int, std::allocator<int>>> const&, __gnu_cxx::__normal_iterator<int*, std::vector<int, std::allocator<int>>> const&) requires requires { {fp.base() == fp0.base()} -> std::convertible_to<bool>; }",
        ),
        ("_Z1fIiEivQrqTNT_10value_typeEE", "int f<int>() requires requires { typename T::value_type; }"),
        ("_Z1fIiEivQrqQgtstT_Li1EE", "int f<int>() requires requires { requires (sizeof (T) > 1); }"),
        ("_Z1fIiEivQrqXtlT_ENE", "int f<int>() requires requires { {T{}} noexcept; }"),
    ]);
}

/// LLVM accepts a `dn <destructor-name>` as an unresolved base
/// name: `fp.~A()`, `int::~int`.
#[test]
fn llvm_destructor_names_in_expressions() {
    llvm_cases(&[
        ("_Z1fIiEvDTcldtfp_dn1AEE", "void f<int>(decltype(fp.~A()))"),
        ("_Z1fIiEvDTcldtfp_dnT_EE", "void f<int>(decltype(fp.~int()))"),
        ("_Z1fIiEvDTsrT_dnT_E", "void f<int>(decltype(int::~int))"),
    ]);
}

/// LLVM's `L <array type> E` string literal prints as
/// `"<char [2]>"`; LLVM rejects the old `LZ...E` external name without its
/// underscore, so that symbol stays mangled.
#[test]
fn llvm_expr_primary_string_literals_and_bare_z() {
    llvm_cases(&[
        ("_Z1fIiEvDTLA2_cEE", "void f<int>(decltype(\"<char [2]>\"))"),
        ("_Z1fIiEvDTLA2_wEE", "void f<int>(decltype(\"<wchar_t [2]>\"))"),
    ]);
    assert_eq!(demangle_llvm(b"_Z1fIiEvDTLZ1aEE"), None);
}

/// LLVM demangles `so <type> <expr> [<offset>] <union-selector>*
/// [p] E` subobject expressions (C++20 class NTTPs pointing into objects)
/// as `a.<A at offset 8>`.
#[test]
fn llvm_subobject_expressions() {
    llvm_cases(&[
        ("_Z1fIiEvDTso1AL_Z1aEEE", "void f<int>(decltype(a.<A at offset 0>))"),
        ("_Z1fIiEvDTso1AL_Z1aE8EE", "void f<int>(decltype(a.<A at offset 8>))"),
        ("_Z1fIiEvDTsoPiL_Z1aE8_1_2_pEE", "void f<int>(decltype(a.<int* at offset 8>))"),
    ]);
}

/// a substitution keeps the node LLVM built when it parsed it, so
/// a closure of `wrap<C, int, char>(T*, void (T::*)(A...))` referenced again
/// from inside another template's lambda signature still prints
/// `void (C::*)(int, char)`. Reduced from libLLVM's ORC
/// `WrapperFunctionAsyncHandlerHelper<...>::callAsync` symbols (36 differ).
#[test]
fn llvm_substituted_pack_expansion_in_nested_lambda() {
    llvm_cases(&[(
        "_Z4callIRZ4wrapI1CJicEEvPT_MS2_FvDpT0_EEUlicE_Z6applyAIS8_S1_EvOS2_PT0_EUlS9_E_EvSB_OSC_",
        "void call<void wrap<C, int, char>(C*, void (C::*)(int, char))::'lambda'(int, char)&, void applyA<void wrap<C, int, char>(C*, void (C::*)(int, char))::'lambda'(int, char), C>(C&&, C*)::'lambda'(void wrap<C, int, char>(C*, void (C::*)(int, char))::'lambda'(int, char)&)>(C&&, C&&)",
    )]);
}

// The rules below only change how malformed or unusual names fall out
// (demangled vs left mangled, as LLD 23 does).

/// LLVM treats a leading `v` as the whole (empty) parameter list,
/// so `_Z1fvi` has trailing input and stays mangled.
#[test]
fn llvm_void_parameter_list_must_end_there() {
    for name in ["_Z1fvi", "_ZN1A1fEvi", "_Z1fIiEvvi"] {
        assert_eq!(demangle_llvm(name.as_bytes()), None, "{name}");
    }
}

/// LLVM only starts a source name at a digit 1-9, so a
/// zero-padded length (`_Z07Command`) is rejected.
#[test]
fn llvm_source_name_length_has_no_leading_zero() {
    for name in ["_Z07Command", "_Z01fv", "_ZN1A01fEv"] {
        assert_eq!(demangle_llvm(name.as_bytes()), None, "{name}");
    }
}

/// LLVM has no `TJ` (java Class) or `TF` (typeinfo fn) special
/// names.
#[test]
fn llvm_has_no_java_class_or_typeinfo_fn() {
    for name in ["_ZTJ1A", "_ZTF1A"] {
        assert_eq!(demangle_llvm(name.as_bytes()), None, "{name}");
    }
}

/// an LLVM discriminator is `_ <digit>` or `__ <number> _`; a
/// lone `_` or `_` + digit after a non-local name is trailing input.
#[test]
fn llvm_rejects_stray_discriminators() {
    for name in ["_ZL1a_", "_ZL1a_0", "_ZZ1fvE1a_"] {
        assert_eq!(demangle_llvm(name.as_bytes()), None, "{name}");
    }
}

/// LLVM prints a nested name's cv-qualifiers only on functions;
/// `_ZNK1A1bE` is `A::b`.
#[test]
fn llvm_data_names_drop_nested_qualifiers() {
    llvm_cases(&[("_ZNK1A1bE", "A::b"), ("_ZNK1AE", "A")]);
}

/// LLVM's unscoped and nested names take an optional `L` before
/// any unqualified name, constructors and operators included.
#[test]
fn llvm_internal_linkage_prefix_before_any_unqualified_name() {
    llvm_cases(&[("_ZN1ALC1Ev", "A::A()"), ("_ZLge", "operator>="), ("_ZLplii", "operator+(int, int)")]);
}

/// LLVM's operator table marks `dt`, `ds`, `st`, `sz`, `at`,
/// `tr`, `tw` and the named casts unnameable: they cannot be an operator
/// name, so `_ZN1AdtEv` stays mangled.
#[test]
fn llvm_unnameable_operators_are_not_names() {
    for name in ["_Zdt", "_ZN1AdtEv", "_ZN1AdsEv", "_ZN1AstEv", "_ZN1AszEv", "_ZN1AtrEv", "_ZN1AscEv", "_ZN1AatEv"] {
        assert_eq!(demangle_llvm(name.as_bytes()), None, "{name}");
    }
}

/// in LLVM's nested-name loop an `M` (data-member prefix) needs a
/// preceding component and may come last, and an `F` friend needs a scope:
/// `_ZN1A1bMEv` is `A::b()`, while `_ZNM1AD1Ev`, `_ZF1fv` and `_ZNF1A1fEv`
/// stay mangled.
#[test]
fn llvm_member_prefix_and_friend_positions() {
    llvm_cases(&[("_ZN1A1bMEv", "A::b()")]);
    for name in ["_ZNM1AD1Ev", "_ZF1fv", "_ZNF1A1fEv"] {
        assert_eq!(demangle_llvm(name.as_bytes()), None, "{name}");
    }
}

/// libiberty's `tl` (braced initializer) and `sr` productions
/// ignore a `cplus_demangle_type` failure and go on untyped:
/// `_Z1fIiEvDTtlFELi1EEE` is `void f<int>(decltype ({1}))` and
/// `_Z1fIiEDTsrFE1xEv` is `decltype (x) f<int>()`.
#[test]
fn gnu_initializer_and_scope_types_are_optional() {
    for (name, expected) in [
        ("_Z1fIiEvDTtlFELi1EEE", "void f<int>(decltype ({1}))"),
        ("_Z1fIiEvDTtlTEE", "void f<int>(decltype ({}))"),
        ("_Z1fIiEDTsrFE1xEv", "decltype (x) f<int>()"),
        ("_Z1fIiEDTclsrF3stdE7declvalIT_EEEv", "decltype ((declval<int>)()) f<int>()"),
    ] {
        assert_eq!(demangle(name.as_bytes()).as_deref(), Some(expected), "{name}");
    }
}

/// LLVM wraps a template argument that carries an explicit
/// template-parameter declaration (`Tp Tn m J...E`, `Tp Ty J...E`) in a
/// `TemplateParamQualifiedArg`, so a later expansion of that parameter finds
/// no pack and prints `X...`. GCC's libstdc++ `std::pair` piecewise
/// constructor ends `std::_Index_tuple<0ul>, std::_Index_tuple<...>)` in LLD 23.
#[test]
fn llvm_declared_pack_arguments_do_not_expand() {
    llvm_cases(&[
        ("_Z1fITpTyJicEEvDpT_", "void f<int, char>(int, char...)"),
        ("_Z1fITpTyJicEEv1AIJDpT_EE", "void f<int, char>(A<int, char...>)"),
        ("_Z1fITpTyJEEv1AIJDpT_EE", "void f<>(A<...>)"),
        ("_Z1fITpTniJLi1ELi2EEEv1AIJXspT_EEE", "void f<1, 2>(A<1, 2...>)"),
        ("_Z1fITpTyJicEEvDTsZT_E", "void f<int, char>(decltype(sizeof...(int, char...)))"),
        (
            "_ZNSt4pairIKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEESt6vectorISt10shared_ptrISt7variantIJiS5_EEESaISB_EEEC2IJOS5_EJLm0EEJETpTnmJEEERSt5tupleIJDpT_EERSH_IJDpT1_EESt12_Index_tupleIJXspT0_EEESQ_IJXspT2_EEE",
            "std::pair<std::__cxx11::basic_string<char, std::char_traits<char>, std::allocator<char>> const, std::vector<std::shared_ptr<std::variant<int, std::__cxx11::basic_string<char, std::char_traits<char>, std::allocator<char>>>>, std::allocator<std::shared_ptr<std::variant<int, std::__cxx11::basic_string<char, std::char_traits<char>, std::allocator<char>>>>>>>::pair<std::__cxx11::basic_string<char, std::char_traits<char>, std::allocator<char>>&&, 0ul>(std::tuple<std::__cxx11::basic_string<char, std::char_traits<char>, std::allocator<char>>&&>&, std::tuple<>&, std::_Index_tuple<0ul>, std::_Index_tuple<...>)",
        ),
    ]);
}

/// LLVM's `sr <unresolved-type>` only takes a template
/// parameter, decltype or substitution (or a simple id); a pointer or
/// function type such as `srPi1x` leaves the name mangled.
#[test]
fn llvm_scope_resolution_types_are_restricted() {
    for name in ["_Z1fIiEDTsrPi1xEv", "_Z1fIiEDTsrFvvE1xEv"] {
        assert_eq!(demangle_llvm(name.as_bytes()), None, "{name}");
    }
}

/// in LLVM a standard substitution (`Ss`, `Sa`) is only a name
/// when template arguments follow, so `_ZSs` and `_ZSsv` stay mangled
/// (`_ZSaIiE` is `std::allocator<int>`).
#[test]
fn llvm_bare_substitution_is_not_a_name() {
    for name in ["_ZSs", "_ZSa", "_ZSsv"] {
        assert_eq!(demangle_llvm(name.as_bytes()), None, "{name}");
    }
}

/// LLVM's `parseFunctionType` reads parameters until `E`, so
/// `F <return> E` is a function of no parameters: `_Z1fPFiE` is
/// `f(int (*)())`.
#[test]
fn llvm_function_types_may_omit_parameters() {
    llvm_cases(&[("_Z1fPFiE", "f(int (*)())"), ("_Z1fFvE", "f(void ())"), ("_Z1fF1aE", "f(a ())")]);
}

/// LLVM's operator table has `cp` (an unresolved call) as
/// `operator()`, so `_ZN1AcpEv` is `A::operator()()`.
#[test]
fn llvm_cp_is_the_call_operator() {
    llvm_cases(&[("_ZN1AcpEv", "A::operator()()"), ("_Zcpli", "operator()(long, int)")]);
}

/// `J` (an argument pack) is no type to LLVM, so `_Z1fJiv`
/// stays mangled.
#[test]
fn llvm_argument_pack_is_not_a_parameter_type() {
    assert_eq!(demangle_llvm(b"_Z1fJiv"), None);
}

/// LLVM's `parseExpr` only honours `gs` on `new`/`delete` and
/// unresolved names; on any other expression it is dropped:
/// `_Z1fIiEvDTgsplLi1ELi2EE` is `void f<int>(decltype(1 + 2))`.
#[test]
fn llvm_global_scope_prefix_only_on_new_delete_and_names() {
    llvm_cases(&[
        ("_Z1fIiEvDTgsplLi1ELi2EE", "void f<int>(decltype(1 + 2))"),
        ("_Z1fIiEvDTgsscPifp_E", "void f<int>(decltype(static_cast<int*>(fp)))"),
        ("_Z1fIiEvDTgsngfp_E", "void f<int>(decltype(-fp))"),
        ("_Z1fIiEvDTgsclfp_EE", "void f<int>(decltype(fp()))"),
    ]);
}

/// LLVM's `parseFunctionType` skips every `v` among a function
/// type's parameters: `_Z1fPFiviE` is `f(int (*)(int))`.
#[test]
fn llvm_function_types_skip_void_parameters() {
    llvm_cases(&[("_Z1fPFiviE", "f(int (*)(int))"), ("_Z1fPFvvvE", "f(void (*)())")]);
}

/// LLVM prints each mangled qualifier, `_Z1fKKi` is
/// `f(int const const)`.
#[test]
fn llvm_repeated_qualifiers_repeat() {
    llvm_cases(&[("_Z1fKKi", "f(int const const)"), ("_Z1fPrri", "f(int restrict restrict*)")]);
}

/// LLVM demangles the C++20 constrained placeholders
/// `Dk <type-constraint>` (`C auto`) and `DK <type-constraint>`
/// (`C decltype(auto)`).
#[test]
fn llvm_constrained_placeholders() {
    llvm_cases(&[
        ("_ZN1A1fEDk1C", "A::f(C auto)"),
        ("_Z1fIiEDK1Cv", "C decltype(auto) f<int>()"),
        ("_Z1fIiEDkNSt8integralEv", "std::integral auto f<int>()"),
    ]);
}

/// LLVM demangles the elaborated type specifiers `Ts`, `Tu`,
/// `Te` as `struct A`, `union A`, `enum A`.
#[test]
fn llvm_elaborated_type_specifiers() {
    llvm_cases(&[("_Z1fTs1A", "f(struct A)"), ("_Z1fTu1A", "f(union A)"), ("_Z1fTe1A", "f(enum A)")]);
}

/// LLVM's `parseDiscriminator` also takes bare decimal digits
/// after a local entity (an old GCC extension), so `_ZZ1fvE1a12` is
/// `f()::a` and `_ZZ1fvEs0` is `f()::string literal`.
#[test]
fn llvm_bare_digit_discriminators() {
    llvm_cases(&[("_ZZ1fvE1a0", "f()::a"), ("_ZZ1fvE1a12", "f()::a"), ("_ZZ1fvEs0", "f()::string literal")]);
}

/// LLVM accepts a vector type with no dimension, `Dv_f`, as
/// `float vector[]`.
#[test]
fn llvm_vector_without_dimension() {
    llvm_cases(&[("_Z2evDv_f", "ev(float vector[])"), ("_Z1fDv_i", "f(int vector[])")]);
}
