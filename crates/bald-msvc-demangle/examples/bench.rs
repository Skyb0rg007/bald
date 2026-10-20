use bald_msvc_demangle::{Demangler, demangle};
use std::hint::black_box;
use std::time::{Duration, Instant};

fn measure(
    names: &[&str],
    repeat: usize,
    mut operation: impl FnMut(&[u8]) -> usize,
) -> (Duration, usize) {
    let start = Instant::now();
    let mut total = 0usize;
    for _ in 0..repeat {
        for name in names {
            total += black_box(operation(black_box(name.as_bytes())));
        }
    }
    (start.elapsed(), total)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let input = std::fs::read_to_string(&args[1]).unwrap();
    let names: Vec<&str> = input
        .lines()
        .map(|s| s.split_once('\t').unwrap().0)
        .collect();
    let repeat = args
        .get(2)
        .map(|s| s.parse::<usize>().unwrap())
        .unwrap_or(50);
    let mode = args.get(3).map(String::as_str).unwrap_or("reuse");
    eprintln!("pid {}", std::process::id());
    let (elapsed, total) = match mode {
        "reuse" => {
            let mut parser = Demangler::new();
            let mut output = Vec::new();
            measure(&names, repeat, |name| {
                output.clear();
                black_box(parser.demangle(name, &mut output));
                output.len()
            })
        }
        "fresh" => {
            let mut output = Vec::new();
            measure(&names, repeat, |name| {
                output.clear();
                black_box(Demangler::new().demangle(name, &mut output));
                output.len()
            })
        }
        "free" => measure(&names, repeat, |name| {
            black_box(demangle(name)).map_or(0, |output| output.len())
        }),
        _ => panic!("expected reuse, fresh or free"),
    };
    println!(
        "{} names × {repeat}, {mode}: {elapsed:?}, {total} bytes",
        names.len(),
    );
}
