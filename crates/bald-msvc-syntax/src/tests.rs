use super::*;

#[test]
fn visits_are_bounded_independently_of_output_and_reset_per_render() {
    for fanout in [2, 8, 32, 128] {
        let mut arena = Arena::default();
        let leaf = arena.atom(Name::Static(""));
        arena.args.resize(fanout, leaf);
        let id = arena.node(
            Kind::Function {
                ret: None,
                args: Span::new(0, fanout),
                call: "",
                suffix: Suffix::default(),
                void: false,
            },
            0,
        );
        let mut work = 16;
        let mut out = String::new();
        let result =
            arena.render_type("", (id, 0), &Decl::Text("x"), &mut out, 0, false, &mut work);
        if fanout >= 32 {
            assert_eq!(result, None);
            assert_eq!(work, 0);
        }
        out.clear();
        assert_eq!(arena.render("", leaf, "valid", &mut out), Some(()));
        assert_eq!(out, " valid");
    }
}

#[test]
fn malformed_cycle_declines_without_poisoning_arena_reuse() {
    let mut arena = Arena::default();
    let id = arena.node(
        Kind::Array {
            inner: 0,
            dims: Span::default(),
        },
        0,
    );
    assert_eq!(arena.render("", id, "x", &mut String::new()), None);
    arena.clear();
    let id = arena.atom(Name::Static("int"));
    let mut out = String::new();
    assert_eq!(arena.render("", id, "x", &mut out), Some(()));
    assert_eq!(out, "int x");
}
