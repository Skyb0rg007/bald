use bald_script_expr::{Assign, AssignId, Expr};
use bald_script_sections::{Command, Sections};

fn script(assigned: &[&str], reads: &[&str]) -> Sections {
    let mut s = Sections::default();
    for (i, name) in assigned.iter().enumerate() {
        s.edit_commands(|commands| {
            commands.push(Command::Assign(Assign {
                wrapped_name: None,
                id: AssignId::from_u32(i as u32),
                name: (*name).into(),
                expr: Expr::Num(42),
                overlay_boundary: false,
                provide: false,
                hidden: false,
            }))
        });
    }
    for name in reads {
        s.edit_commands(|commands| commands.push(Command::Assert(Expr::Sym((*name).into()), "".into())));
    }
    s
}

fn pairs(pairs: &[(&str, &str)]) -> Pairs {
    pairs.iter().map(|(a, b)| ((*a).into(), (*b).into())).collect()
}

type Pairs = Vec<(String, String)>;

/// The promoted `name = target` assignments, and the aliases left behind.
fn promote(s: Option<&Sections>, aliases: &[(&str, &str)]) -> (Pairs, Pairs) {
    let mut aliases = pairs(aliases);
    let assigns = bald_args_script_aliases::implicit_assignments(s, &mut aliases);
    let assigns = assigns
        .into_iter()
        .map(|assign| {
            assert_eq!((assign.id, assign.provide, assign.hidden), (AssignId::from_u32(0), false, false));
            let Expr::Sym(target) = &assign.expr else { panic!("{:?}", assign.expr) };
            (String::from_utf8(assign.name.to_vec()).unwrap(), String::from_utf8(target.to_vec()).unwrap())
        })
        .collect();
    (assigns, aliases)
}

#[test]
fn aliases_promote_in_dependency_order_and_leave_the_rest() {
    let chain = [("a", "b"), ("b", "root"), ("c", "b")];
    assert_eq!(promote(None, &chain), (vec![], pairs(&chain)));
    assert_eq!(promote(Some(&script(&["root"], &[])), &chain), (vec![], pairs(&chain)));
    assert_eq!(promote(Some(&script(&["root"], &["a"])), &[("a", "root")]), (pairs(&[("a", "root")]), vec![]));
    assert_eq!(
        promote(Some(&script(&["root"], &["c", "a"])), &chain),
        (pairs(&[("b", "root"), ("c", "b"), ("a", "b")]), vec![])
    );
    assert_eq!(
        promote(Some(&script(&["root"], &["a"])), &chain),
        (pairs(&[("b", "root"), ("a", "b")]), pairs(&[("c", "b")]))
    );
    // An assigned name is not an alias read, cycles and missing targets stay.
    assert_eq!(promote(Some(&script(&["root", "a"], &["a"])), &chain), (vec![], pairs(&chain)));
    let cycle = [("a", "b"), ("b", "a"), ("c", "missing")];
    assert_eq!(promote(Some(&script(&["root"], &["a", "c"])), &cycle), (vec![], pairs(&cycle)));
    assert_eq!(promote(Some(&script(&["root"], &["a"])), &[("a", "missing")]), (vec![], pairs(&[("a", "missing")])));
}

#[test]
fn long_paths_promote_every_link_once() {
    let names: Vec<_> = (0..2048).map(|i| format!("a{i}")).collect();
    let targets: Vec<_> = (1..2048).map(|i| format!("a{i}")).chain(["root".to_owned()]).collect();
    let aliases: Vec<_> = names.iter().zip(&targets).map(|(a, b)| (a.as_str(), b.as_str())).collect();
    let reads: Vec<_> = names.iter().map(String::as_str).collect();
    let (assigns, left) = promote(Some(&script(&["root"], &reads)), &aliases);
    assert!(left.is_empty());
    let expected: Vec<_> = aliases.iter().rev().map(|(a, b)| ((*a).to_owned(), (*b).to_owned())).collect();
    assert_eq!(assigns, expected);
    assert_eq!(promote(Some(&script(&[], &reads)), &aliases), (vec![], pairs(&aliases)));
}
