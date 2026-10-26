use bald_script_decls::MemoryRegion;
use bald_script_expr::Expr;
use bald_script_memory::evaluate;
use bald_script_operators::BinOp;
use bald_script_sections::Sections;
use std::{hint::black_box, time::Instant};
fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("pair-4096");
    let (shape, count) = case.split_once('-').unwrap();
    let count: usize = count.parse().unwrap();
    let iterations: usize = args.get(2).map(|n| n.parse().unwrap()).unwrap_or(10);
    let regions = (0..count)
        .map(|i| {
            let previous = format!(
                "R{}",
                if shape == "first" || shape == "hot" {
                    0
                } else {
                    i.saturating_sub(1)
                }
            );
            let origin = match shape {
                "constant" => Expr::Num(4096 + i as u64 * 4096),
                "symbol" | "dynamic" => Expr::Sym("external".into()),
                "hot" if i == 0 => Expr::Sym("external".into()),
                _ if i == 0 => Expr::Num(4096),
                "once" => Expr::Origin(previous.into()),
                "burst" => Expr::Chain(
                    Box::new(Expr::Origin(previous.clone().into())),
                    (0..7)
                        .map(|_| (BinOp::Add, Expr::Length(previous.clone().into())))
                        .collect(),
                ),
                _ => Expr::Bin(
                    BinOp::Add,
                    Box::new(Expr::Origin(previous.clone().into())),
                    Box::new(Expr::Length(previous.into())),
                ),
            };
            MemoryRegion {
                command_index: usize::MAX,
                name: format!("R{i}").into(),
                attributes: None,
                origin,
                length: if matches!(shape, "dynamic" | "hot") {
                    Expr::Sym("external".into())
                } else {
                    Expr::Num(4096)
                },
            }
        })
        .collect();
    let sections = Sections::from_parsed(vec![], vec![], vec![], regions, vec![], vec![]);
    let run = || {
        evaluate(black_box(&sections), 4096, &|name| {
            (name == b"external").then_some(8192)
        })
        .unwrap()
    };
    let output = run();
    assert_eq!(output.len(), count);
    let fingerprint = output.iter().fold(0u64, |h, (a, b)| {
        h.wrapping_mul(31)
            .wrapping_add(*a)
            .wrapping_mul(31)
            .wrapping_add(*b)
    });
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(run());
    }
    println!(
        "{{\"ns\":{},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}
