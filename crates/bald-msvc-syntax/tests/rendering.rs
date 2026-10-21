use bald_msvc_syntax::{Arena, Kind, Name, Span, Suffix};

#[test]
fn deeply_nested_arrays_render_without_repeated_subtree_expansion() {
    let mut arena = Arena::default();
    arena.dims.push(1);
    let mut id = arena.atom(Name::Static("int"));
    for _ in 0..64 {
        id = arena.node(
            Kind::Array {
                inner: id,
                dims: Span::new(0, 1),
            },
            0,
        );
    }
    let mut output = String::new();
    assert_eq!(arena.render("", id, "x", &mut output), Some(()));
    assert_eq!(output, format!("int x{}", "[1]".repeat(64)));
}

#[test]
fn deeply_nested_functions_render_without_repeated_subtree_expansion() {
    let mut arena = Arena::default();
    let mut id = arena.atom(Name::Static("int"));
    for _ in 0..64 {
        id = arena.node(
            Kind::Function {
                ret: Some(id),
                args: Span::default(),
                call: "",
                suffix: Suffix::default(),
                void: false,
            },
            0,
        );
    }
    let mut output = String::new();
    assert_eq!(arena.render("", id, "x", &mut output), Some(()));
    assert_eq!(output, format!("int x{}", "()".repeat(64)));
}
