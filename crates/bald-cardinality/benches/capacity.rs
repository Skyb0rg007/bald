//! Capacity estimation alone; sketch setup and result checking are untimed.
use bald_cardinality::Cardinality;
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("large");
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(10_000);
    let sketch = match case {
        "empty" => Cardinality::default(),
        "all-bytes" => Cardinality::from_registers(std::array::from_fn(|i| i as u8)),
        "max" => Cardinality::from_registers([255; 512]),
        _ => {
            let count = match case {
                "single" => 1,
                "small" => 100,
                "medium" => 10_000,
                "large" => 1_000_000,
                _ => panic!("unknown case {case}"),
            };
            let mut sketch = Cardinality::default();
            for i in 0..count {
                sketch.insert(i);
            }
            sketch
        }
    };
    let capacity = sketch.capacity();
    black_box(sketch.capacity());
    let begin = Instant::now();
    for _ in 0..iterations {
        black_box(black_box(&sketch).capacity());
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"capacity\":{capacity}}}",
        begin.elapsed().as_nanos()
    );
}
