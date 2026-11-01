use bald_args_script_aliases::implicit_assignments;
use bald_script_expr::{Assign, AssignId, Expr};
use bald_script_sections::{Command, Sections};
use std::{
    hint::black_box,
    time::{Duration, Instant},
};

fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("chain-4096");
    let (shape, count) = case.split_once('-').unwrap();
    let count: usize = count.parse().unwrap();
    let iterations: usize = args.get(2).map(|n| n.parse().unwrap()).unwrap_or(1);
    let original: Vec<_> = (0..count)
        .map(|i| {
            (
                format!("a{i}"),
                match shape {
                    "direct" => "root".into(),
                    "cycle" if i + 1 == count => "a0".into(),
                    "missing" if i + 1 == count => "absent".into(),
                    _ if i + 1 == count => "root".into(),
                    _ => format!("a{}", i + 1),
                },
            )
        })
        .collect();
    let mut script = Sections::default();
    script.edit_commands(|commands| {
        commands.push(Command::Assign(Assign {
            wrapped_name: None,
            id: AssignId::from_u32(0),
            name: "root".into(),
            expr: Expr::Num(42),
            overlay_boundary: false,
            provide: false,
            hidden: false,
        }))
    });
    if shape == "unused" {
        script.edit_commands(|commands| {
            commands.push(Command::Assert(Expr::Sym("external".into()), "".into()))
        });
    } else if shape != "unread" {
        for i in 0..count {
            script.edit_commands(|commands| {
                commands.push(Command::Assert(
                    Expr::Sym(format!("a{i}").into()),
                    "".into(),
                ))
            });
        }
    }
    let mut elapsed = Duration::ZERO;
    let mut fingerprint = 0u64;
    let mut promoted = 0;
    for _ in 0..iterations {
        let mut aliases = original.clone();
        let start = Instant::now();
        let assigns = implicit_assignments(Some(black_box(&script)), black_box(&mut aliases));
        elapsed += start.elapsed();
        fingerprint = 0;
        for a in &assigns {
            let Expr::Sym(target) = &a.expr else {
                panic!("expected alias")
            };
            for b in a
                .name
                .as_bytes()
                .iter()
                .copied()
                .chain([0])
                .chain(target.as_bytes().iter().copied())
                .chain([0])
            {
                fingerprint = fingerprint.wrapping_mul(31).wrapping_add(u64::from(b));
            }
        }
        for (name, target) in &aliases {
            for b in name.bytes().chain([0]).chain(target.bytes()).chain([0]) {
                fingerprint = fingerprint.wrapping_mul(31).wrapping_add(u64::from(b));
            }
        }
        promoted = assigns.len();
        black_box((aliases, assigns));
    }
    println!(
        "{{\"ns\":{},\"fingerprint\":{fingerprint},\"promoted\":{promoted}}}",
        elapsed.as_nanos()
    );
}
