use bald_msvc_reader::State;

#[test]
fn scoped_names_and_back_references_preserve_prefixes() {
    let mut state = State::default();
    for (input, expected) in [
        ("?foo@@YAHH@Z", "int __cdecl foo(int)"),
        ("?foo@ns@@YAHH@Z", "int __cdecl ns::foo(int)"),
        ("?value@@3HA", "int value"),
        ("?value@ns@@3HA", "int ns::value"),
        ("?value@Thing@@2HA", "public: static int Thing::value"),
        (
            "?f@@YAXVThing@@0@Z",
            "void __cdecl f(class Thing, class Thing)",
        ),
        ("??0Thing@@QEAA@XZ", "public: __cdecl Thing::Thing(void)"),
        ("??1Thing@@QEAA@XZ", "public: __cdecl Thing::~Thing(void)"),
    ] {
        assert_eq!(state.parse(input.as_bytes()), Some(expected), "{input}");
    }
}

#[test]
fn constructors_and_destructors_require_a_class_scope() {
    let mut state = State::default();
    for input in ["??0@@QEAA@XZ", "??1@@QEAA@XZ"] {
        assert_eq!(state.parse(input.as_bytes()), None, "{input}");
        assert_eq!(state.parse(b"?value@@3HA"), Some("int value"));
    }
}
