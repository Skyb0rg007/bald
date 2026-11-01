mod reference;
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
        s.edit_commands(|commands| {
            commands.push(Command::Assert(Expr::Sym((*name).into()), "".into()))
        });
    }
    s
}
fn check(s: Option<&Sections>, aliases: Vec<(String, String)>) {
    let mut a = aliases.clone();
    let mut b = aliases;
    let got = bald_args_script_aliases::implicit_assignments(s, &mut a);
    let want = reference::implicit_assignments(s, &mut b);
    assert_eq!(a, b);
    assert_eq!(got.len(), want.len());
    for (a, b) in got.iter().zip(&want) {
        assert_eq!(
            (&a.name, &a.expr, a.id, a.provide, a.hidden),
            (&b.name, &b.expr, b.id, b.provide, b.hidden)
        );
    }
}
#[test]
fn aliases_preserve_order_and_assigned_name_precedence() {
    for pairs in [
        vec![],
        vec![("a", "root")],
        vec![("a", "a")],
        vec![("a", "b"), ("b", "a")],
        vec![("a", "b"), ("b", "root"), ("c", "b")],
        vec![("a", "missing"), ("a", "root")],
        vec![("a", "root"), ("a", "missing")],
    ] {
        for assigned in [vec![], vec!["root"], vec!["root", "b"], vec!["a"]] {
            for reads in [
                vec![],
                vec!["a", "b", "c"],
                vec!["c", "b", "a"],
                vec!["a", "a", "c", "a", "b"],
            ] {
                let s = script(&assigned, &reads);
                let aliases: Vec<_> = pairs
                    .iter()
                    .map(|(a, b)| ((*a).into(), (*b).into()))
                    .collect();
                check(Some(&s), aliases.clone());
                check(None, aliases);
            }
        }
    }
}
#[test]
fn generated_graphs_match_original_including_duplicate_names() {
    let names = ["a", "b", "c", "d", "e", "f", "g", "h", "root", "absent"];
    let mut seed = 1919u64;
    for _ in 0..2048 {
        let mut next = || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            (seed >> 32) as usize
        };
        let aliases = (0..next() % 32)
            .map(|_| {
                (
                    names[next() % 8].to_owned(),
                    names[next() % names.len()].to_owned(),
                )
            })
            .collect();
        let assigned: Vec<_> = (0..next() % 8)
            .map(|_| names[next() % names.len()])
            .collect();
        let reads: Vec<_> = (0..next() % 32)
            .map(|_| names[next() % names.len()])
            .collect();
        check(Some(&script(&assigned, &reads)), aliases);
    }
}
#[test]
fn long_paths_and_repeated_roots_match_original() {
    let aliases: Vec<_> = (0..2048)
        .map(|i| {
            (
                format!("a{i}"),
                if i == 2047 {
                    "root".into()
                } else {
                    format!("a{}", i + 1)
                },
            )
        })
        .collect();
    let names: Vec<_> = aliases.iter().map(|(a, _)| a.as_str()).collect();
    check(Some(&script(&["root"], &names)), aliases.clone());
    check(Some(&script(&[], &names)), aliases.clone());
}
