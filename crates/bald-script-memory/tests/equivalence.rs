mod reference;
use bald_script_decls::MemoryRegion;
use bald_script_expr::{Assign, AssignId, Expr};
use bald_script_operators::BinOp;
use bald_script_sections::{Command, Sections};
use std::cell::RefCell;
fn region(name: &str, origin: Expr, length: Expr) -> MemoryRegion {
    MemoryRegion {
        command_index: usize::MAX,
        name: name.into(),
        attributes: None,
        origin,
        length,
    }
}
fn pair(name: &str) -> Expr {
    Expr::Bin(
        BinOp::Add,
        Box::new(Expr::Origin(name.into())),
        Box::new(Expr::Length(name.into())),
    )
}
fn check(regions: Vec<MemoryRegion>, aliases: Vec<(String, String)>, commands: Vec<Command>) {
    for lld in [false, true] {
        let mut sections = Sections::from_parsed(
            commands.clone(),
            vec![],
            vec![],
            regions.clone(),
            aliases
                .iter()
                .cloned()
                .map(|(a, t)| (a.into(), t.into()))
                .collect(),
            vec![],
        );
        sections.lld = lld;
        let a = RefCell::new(Vec::new());
        let b = RefCell::new(Vec::new());
        let actual = bald_script_memory::evaluate(&sections, 4096, &|name| {
            a.borrow_mut().push(name.to_owned());
            (name == b"external").then(|| 8192 + a.borrow().len() as u64)
        })
        .map_err(|e| format!("{e:#}"));
        let expected = reference::evaluate(&sections, 4096, &|name| {
            b.borrow_mut().push(name.to_owned());
            (name == b"external").then(|| 8192 + b.borrow().len() as u64)
        })
        .map_err(|e| format!("{e:#}"));
        assert_eq!(actual, expected, "lld={lld}: {sections:?}");
        assert_eq!(a.into_inner(), b.into_inner());
    }
}
#[test]
fn repeated_regions_forward_defaults_and_first_name_match_original() {
    check(vec![], vec![], vec![]);
    check(
        vec![region("r", Expr::Num(10), Expr::Num(20))],
        vec![],
        vec![],
    );
    check(
        vec![region("r", Expr::Num(10), Expr::Origin("r".into()))],
        vec![],
        vec![],
    );
    let cases = vec![
        vec![
            region("r", Expr::Num(10), Expr::Num(20)),
            region("tail", pair("r"), Expr::Origin("r".into())),
        ],
        vec![
            region("r", pair("later"), Expr::Length("later".into())),
            region("later", Expr::Num(100), Expr::Num(200)),
            region("tail", pair("later"), Expr::Num(1)),
        ],
        vec![
            region("r", Expr::Num(10), Expr::Num(20)),
            region("r", Expr::Num(100), Expr::Num(200)),
            region("tail", pair("r"), Expr::Num(1)),
        ],
        vec![region("r", pair("r"), Expr::Num(1))],
        vec![region("r", pair("missing"), Expr::Length("missing".into()))],
        vec![
            region(
                "r",
                Expr::Sym("external".into()),
                Expr::Sym("external".into()),
            ),
            region("tail", pair("r"), Expr::Origin("r".into())),
        ],
    ];
    for regions in cases {
        check(regions.clone(), vec![], vec![]);
        // Exercise the same edge cases with more declarations as well.
        let mut padded = regions;
        padded.extend((0..5).map(|i| region(&format!("padding{i}"), Expr::Num(0), Expr::Num(1))));
        check(padded, vec![], vec![]);
    }
    let mut forward = vec![region("r", pair("alias"), Expr::Length("later".into()))];
    forward.extend((1..5).map(|i| region(&format!("padding{i}"), Expr::Num(0), Expr::Num(1))));
    forward.extend([
        region("later", Expr::Num(100), Expr::Num(200)),
        region("tail", pair("later"), Expr::Length("alias".into())),
        region("later", Expr::Num(1000), Expr::Num(2000)),
    ]);
    check(forward, vec![("alias".into(), "later".into())], vec![]);
    for count in [1, 2, 8, 9] {
        let mut aliases = Vec::new();
        for i in 0..count {
            aliases.push((
                format!("a{i}"),
                if i + 1 == count {
                    "r".into()
                } else {
                    format!("a{}", i + 1)
                },
            ));
        }
        check(
            vec![
                region("r", Expr::Num(10), Expr::Num(20)),
                region("tail", pair("a0"), pair("r")),
            ],
            aliases,
            vec![],
        );
    }
}
#[test]
fn generated_region_graphs_match_values_callbacks_and_errors() {
    let names = ["r0", "r1", "r2", "r3", "r4", "r5", "alias", "missing"];
    let mut seed = 477u64;
    for _ in 0..2048 {
        let mut next = || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            (seed >> 32) as usize
        };
        let regions = (0..next() % 24)
            .map(|_| {
                let name = names[next() % 6];
                let mut expr = || match next() % 7 {
                    0 => Expr::Origin(names[next() % names.len()].into()),
                    1 => Expr::Length(names[next() % names.len()].into()),
                    2 => pair(names[next() % names.len()]),
                    3 => Expr::Sym("external".into()),
                    4 => Expr::Sym("assigned".into()),
                    5 => Expr::Num(u64::MAX),
                    _ => Expr::Num(4096),
                };
                region(name, expr(), expr())
            })
            .collect();
        let aliases = vec![("alias".into(), names[next() % names.len()].into())];
        let assignments = vec![Command::Assign(Assign {
            wrapped_name: None,
            id: AssignId::from_u32(0),
            name: "assigned".into(),
            expr: pair(names[next() % 6]),
            overlay_boundary: false,
            provide: false,
            hidden: false,
        })];
        check(regions, aliases, assignments);
    }
}
#[test]
fn long_contiguous_chains_match_original() {
    for count in [1, 2, 3, 4, 5, 8, 32, 256, 4096] {
        let regions = (0..count)
            .map(|i| {
                region(
                    &format!("r{i}"),
                    if i == 0 {
                        Expr::Num(4096)
                    } else {
                        pair(&format!("r{}", i - 1))
                    },
                    Expr::Num(4096),
                )
            })
            .collect();
        check(regions, vec![], vec![]);
    }
}

#[test]
fn literals_preserve_cached_values_and_dependency_depth_boundary() {
    // Exercise the semantic depth limit, including the recursive reference
    // evaluator, without depending on the test runner's small debug stack.
    std::thread::Builder::new()
        .stack_size(16 << 20)
        .spawn(check_dependency_depth_boundary)
        .unwrap()
        .join()
        .unwrap();
}

fn check_dependency_depth_boundary() {
    for count in [252, 253, 254, 255, 256, 257] {
        for cached in [false, true] {
            // Reverse definition order prevents GNU's forward-symbol default.
            let commands = (0..count)
                .rev()
                .map(|i| {
                    Command::Assign(Assign {
                        wrapped_name: None,
                        id: AssignId::from_u32(i),
                        name: format!("s{i}").into(),
                        expr: if i + 1 < count {
                            Expr::Sym(format!("s{}", i + 1).into())
                        } else if cached {
                            Expr::Origin("r".into())
                        } else {
                            Expr::Length("r".into())
                        },
                        overlay_boundary: false,
                        provide: false,
                        hidden: false,
                    })
                })
                .collect();
            let (origin, length) = if cached {
                (Expr::Num(4096), Expr::Sym("s0".into()))
            } else {
                (Expr::Sym("s0".into()), Expr::Num(4096))
            };
            check(vec![region("r", origin, length)], vec![], commands);
        }
    }
}
