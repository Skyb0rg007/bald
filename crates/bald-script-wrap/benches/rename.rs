use bald_input_script::ImplicitScript;
use bald_script_expr::{Assign, AssignId, Expr};
use bald_script_sections::{Command, OutputSection, SecCommand, Sections};
use bald_script_wrap::{rename_implicit, rename_references};
use std::{
    hint::black_box,
    time::{Duration, Instant},
};

fn expression(shape: &str) -> Expr {
    match shape {
        "flat" => bald_script::parse_expression(
            &(0..32)
                .map(|i| if i % 2 == 0 { "foo" } else { "__real_foo" })
                .collect::<Vec<_>>()
                .join("+"),
        )
        .unwrap(),
        "num" => Expr::Num(42),
        "miss" => Expr::Sym("unrelated_symbol".into()),
        "real" => Expr::Sym("__real_foo".into()),
        "unary" => Expr::Neg(Box::new(Expr::Sym("foo".into()))),
        "deep" => (0..128).fold(Expr::Sym("foo".into()), |e, _| Expr::Neg(Box::new(e))),
        "wide" => Expr::Cond(
            Box::new(Expr::Defined("foo".into())),
            Box::new(Expr::Sym("foo".into())),
            Box::new(Expr::Sym("__real_foo".into())),
        ),
        _ => Expr::Sym("foo".into()),
    }
}
fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let case = args
        .get(1)
        .map(String::as_str)
        .unwrap_or("explicit-miss-4096");
    let mut parts = case.split('-');
    let mode = parts.next().unwrap();
    let shape = parts.next().unwrap();
    let count: usize = parts.next().unwrap().parse().unwrap();
    let iterations: usize = args.get(2).map(|n| n.parse().unwrap()).unwrap_or(10);
    let mut original = Sections::default();
    for i in 0..count {
        let assign = Assign {
            wrapped_name: None,
            id: AssignId::from_u32(i as u32),
            name: format!("out{i}").into(),
            expr: expression(shape),
            overlay_boundary: false,
            provide: false,
            hidden: false,
        };
        original.edit_commands(|commands| {
            commands.push(if mode == "body" {
                Command::Output(Box::new(OutputSection {
                    name: format!(".out{i}").into(),
                    addr: Some(Expr::Num(4096)),
                    body: vec![SecCommand::Assign(assign)],
                    ..Default::default()
                }))
            } else {
                Command::Assign(assign)
            })
        });
    }
    let wrap = if shape == "off" {
        vec![]
    } else {
        vec!["foo".into()]
    };
    let mut elapsed = Duration::ZERO;
    let mut fingerprint = 0;
    for _ in 0..iterations {
        let mut script = original.clone();
        let mut implicit = ImplicitScript::default();
        if mode == "implicit" {
            implicit.assignments = script
                .edit_commands(std::mem::take)
                .into_iter()
                .map(|c| match c {
                    Command::Assign(a) => a,
                    Command::Output(_) | Command::Discard(_) | Command::Assert(..) => {
                        unreachable!()
                    }
                })
                .collect();
            implicit.sections = Some(std::mem::take(&mut script));
        }
        let start = Instant::now();
        if mode == "implicit" {
            rename_implicit(black_box(&mut implicit), black_box(&wrap));
        } else {
            rename_references(Some(black_box(&mut script)), &mut [], black_box(&wrap));
        }
        elapsed += start.elapsed();
        fingerprint = 0u64;
        let mut refs = Vec::new();
        if mode == "implicit" {
            for a in &implicit.assignments {
                a.expr.symbol_refs(&mut refs);
            }
        } else {
            refs = script.symbol_refs();
        }
        for name in refs {
            for b in name.iter().copied().chain([0]) {
                fingerprint = fingerprint.wrapping_mul(31).wrapping_add(u64::from(b));
            }
        }
        black_box((script, implicit));
    }
    println!(
        "{{\"ns\":{},\"fingerprint\":{fingerprint}}}",
        elapsed.as_nanos()
    );
}
