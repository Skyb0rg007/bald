use bald_script_decls::MemoryRegion;
use bald_script_expr::{Assign, AssignId, Expr};
use bald_script_operators::BinOp;
use bald_script_sections::{Command, Sections};
use std::cell::RefCell;
fn region(name: &str, origin: Expr, length: Expr) -> MemoryRegion {
    MemoryRegion { command_index: usize::MAX, name: name.into(), attributes: None, origin, length }
}
fn pair(name: &str) -> Expr {
    Expr::Bin(BinOp::Add, Box::new(Expr::Origin(name.into())), Box::new(Expr::Length(name.into())))
}
type Outcome = (Result<Vec<(u64, u64)>, String>, Vec<Vec<u8>>);

fn run(regions: Vec<MemoryRegion>, aliases: Vec<(String, String)>, commands: Vec<Command>, lld: bool) -> Outcome {
    let mut sections = Sections::from_parsed(
        commands,
        vec![],
        vec![],
        regions,
        aliases.into_iter().map(|(a, t)| (a.into(), t.into())).collect(),
        vec![],
    );
    sections.lld = lld;
    let reads = RefCell::new(Vec::new());
    let result = bald_script_memory::evaluate(&sections, 4096, &|name| {
        reads.borrow_mut().push(name.to_owned());
        (name == b"external").then(|| 8192 + reads.borrow().len() as u64)
    })
    .map_err(|e| format!("{e:#}"));
    (result, reads.into_inner())
}

const MAX: u64 = u64::MAX;

fn values(regions: Vec<MemoryRegion>, aliases: Vec<(String, String)>, lld: bool) -> Result<Vec<(u64, u64)>, String> {
    run(regions, aliases, vec![], lld).0
}

fn no_region(field: &str, name: &str) -> Result<Vec<(u64, u64)>, String> {
    Err(format!("memory region `r` {field}: ORIGIN({name}): no such memory region"))
}

#[test]
fn backward_reads_resolve_and_forward_reads_differ_between_gnu_and_lld() {
    let tail = || region("tail", pair("r"), Expr::Origin("r".into()));
    for lld in [false, true] {
        assert_eq!(values(vec![], vec![], lld), Ok(vec![]));
        let plain = vec![region("r", Expr::Num(10), Expr::Num(20)), tail()];
        assert_eq!(values(plain, vec![], lld), Ok(vec![(10, 20), (30, 10)]));
        // A repeated name reads its first declaration.
        let repeated = vec![
            region("r", Expr::Num(10), Expr::Num(20)),
            region("r", Expr::Num(100), Expr::Num(200)),
            region("tail", pair("r"), Expr::Num(1)),
        ];
        assert_eq!(values(repeated, vec![], lld), Ok(vec![(10, 20), (100, 200), (30, 1)]));
        let external = vec![region("r", Expr::Sym("external".into()), Expr::Sym("external".into())), tail()];
        let (result, reads) = run(external, vec![], vec![], lld);
        assert_eq!(result, Ok(vec![(8193, 8194), (16387, 8193)]));
        assert_eq!(reads, [b"external"; 2]);
    }
    // GNU ld reads a region not yet declared as -1; ld.lld rejects it.
    let own = || vec![region("r", Expr::Num(10), Expr::Origin("r".into()))];
    assert_eq!(values(own(), vec![], false), Ok(vec![(10, 10)]));
    assert_eq!(values(own(), vec![], true), Err("memory region `r` LENGTH: ORIGIN(r): no such memory region".into()));
    let forward = || {
        vec![
            region("r", pair("later"), Expr::Length("later".into())),
            region("later", Expr::Num(100), Expr::Num(200)),
            region("tail", pair("later"), Expr::Num(1)),
        ]
    };
    assert_eq!(values(forward(), vec![], false), Ok(vec![(MAX, MAX), (100, 200), (300, 1)]));
    assert_eq!(values(forward(), vec![], true), no_region("ORIGIN", "later"));
    let missing = || vec![region("r", pair("missing"), Expr::Length("missing".into()))];
    assert_eq!(values(missing(), vec![], false), Ok(vec![(MAX, MAX)]));
    assert_eq!(values(missing(), vec![], true), no_region("ORIGIN", "missing"));
}

#[test]
fn aliases_resolve_through_bounded_chains() {
    for count in [1, 2, 8, 9] {
        let aliases: Vec<_> = (0..count)
            .map(|i| (format!("a{i}"), if i + 1 == count { "r".into() } else { format!("a{}", i + 1) }))
            .collect();
        let regions = || vec![region("r", Expr::Num(10), Expr::Num(20)), region("tail", pair("a0"), pair("r"))];
        let gnu = values(regions(), aliases.clone(), false);
        let lld = values(regions(), aliases, true);
        if count < 9 {
            assert_eq!((&gnu, &lld), (&Ok(vec![(10, 20), (30, 30)]), &Ok(vec![(10, 20), (30, 30)])), "{count}");
        } else {
            assert_eq!(gnu, Ok(vec![(10, 20), (MAX, 30)]));
            assert_eq!(lld, Err("memory region `tail` ORIGIN: ORIGIN(a0): no such memory region".into()));
        }
    }
}

#[test]
fn long_contiguous_chains_place_each_region_after_the_last() {
    for count in [1, 2, 3, 8, 256, 4096] {
        let regions = || {
            (0..count)
                .map(|i| {
                    let origin = if i == 0 { Expr::Num(4096) } else { pair(&format!("r{}", i - 1)) };
                    region(&format!("r{i}"), origin, Expr::Num(4096))
                })
                .collect::<Vec<_>>()
        };
        let expected: Vec<_> = (1..=count).map(|i| (4096 * i, 4096)).collect();
        for lld in [false, true] {
            assert_eq!(values(regions(), vec![], lld), Ok(expected.clone()), "count {count}");
        }
    }
}

#[test]
fn literals_preserve_cached_values_and_dependency_depth_boundary() {
    // Exercise the semantic depth limit without depending on the test
    // runner's small debug stack.
    std::thread::Builder::new().stack_size(16 << 20).spawn(check_dependency_depth_boundary).unwrap().join().unwrap();
}

fn check_dependency_depth_boundary() {
    for count in [252, 255, 256, 257] {
        for cached in [false, true] {
            // Reverse definition order prevents GNU's forward-symbol default.
            let commands: Vec<_> = (0..count)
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
            let regions = || {
                vec![if cached {
                    region("r", Expr::Num(4096), Expr::Sym("s0".into()))
                } else {
                    region("r", Expr::Sym("s0".into()), Expr::Num(4096))
                }]
            };
            let (gnu, reads) = run(regions(), vec![], commands.clone(), false);
            let (lld, _) = run(regions(), vec![], commands, true);
            assert_eq!(reads.first().map(Vec::as_slice), Some(b"s0".as_slice()));
            if count >= 256 {
                let deep = Err("memory region `r`: cyclic or excessively deep MEMORY expression dependency".to_owned());
                assert_eq!((&gnu, &lld), (&deep, &deep), "count {count}");
            } else if cached {
                // The origin is a literal, so the length reads it back.
                assert_eq!(gnu, Ok(vec![(4096, 4096)]));
                assert_eq!(lld, Err("memory region `r`: ORIGIN(r): no such memory region".into()));
            } else {
                assert_eq!(gnu, Ok(vec![(MAX, 4096)]));
                assert_eq!(lld, Err("memory region `r`: LENGTH(r): no such memory region".into()));
            }
        }
    }
}
