use bald_script_expr::Expr;
use bald_script_operators::BinOp;
use std::{hint::black_box, time::Instant};
fn target(op: &str) -> Expr {
    match op {
        "headers" => Expr::SizeOfHeaders,
        "absolute" => Expr::Absolute(Box::new(Expr::Num(42))),
        _ => Expr::Sym("target".into()),
    }
}
fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("any-miss-4096");
    let parts: Vec<_> = case.split('-').collect();
    let (op, shape, count) = (parts[0], parts[1], parts[2].parse::<usize>().unwrap());
    let iterations: usize = args.get(2).map(|n| n.parse().unwrap()).unwrap_or(1000);
    let leaf = || Expr::Sym("other".into());
    let expression = match shape {
        "root" => target(op),
        "num" => Expr::Num(42),
        "deep" => (0..count.min(256)).fold(leaf(), |a, _| Expr::Neg(Box::new(a))),
        "binary" => (0..count.min(256)).fold(leaf(), |a, _| {
            Expr::Bin(BinOp::Add, Box::new(a), Box::new(leaf()))
        }),
        "cond" => (0..count.min(128)).fold(leaf(), |a, _| {
            Expr::Cond(
                Box::new(Expr::Defined("other".into())),
                Box::new(a),
                Box::new(leaf()),
            )
        }),
        _ => Expr::Chain(
            Box::new(if shape == "early" { target(op) } else { leaf() }),
            (1..count)
                .map(|i| {
                    (
                        BinOp::Add,
                        if shape == "late" && i + 1 == count {
                            target(op)
                        } else {
                            leaf()
                        },
                    )
                })
                .collect(),
        ),
    };
    let run = || match op {
        "headers" => black_box(&expression).reads_headers_size(),
        "absolute" => black_box(&expression).has_absolute(),
        "value" => black_box(&expression).reads_value(black_box(b"target".as_slice())),
        "any" => black_box(&expression).any(&|e| matches!(e,Expr::Sym(name) if name=="target")),
        _ => panic!("unknown query"),
    };
    let expected = shape == "root" || shape == "early" || (shape == "late" && count > 1);
    assert_eq!(run(), expected);
    let start = Instant::now();
    let mut hits = 0;
    for _ in 0..iterations {
        hits += usize::from(black_box(run()));
    }
    println!(
        "{{\"ns\":{},\"fingerprint\":{hits}}}",
        start.elapsed().as_nanos()
    );
}
