use bald_pe_incr_image::image::Image;
use std::{borrow::Cow, hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args
        .get(1)
        .map(String::as_str)
        .unwrap_or("gap-1048576-4096");
    let iterations: usize = args.get(2).map(|n| n.parse().unwrap()).unwrap_or(100);
    let fields: Vec<_> = case.split('-').collect();
    let shape = fields[0];
    let len: usize = fields[1].parse().unwrap();
    let patches: usize = fields[2].parse().unwrap();
    let at = (patches + 2) * 4096 + if shape == "unaligned" { 17 } else { 0 };
    let base = vec![0x5a; at + len.max(4096) + (patches + 2) * 4096];
    let mut image = Image::new(&base);
    let left = at / 4096;
    let right = (at + len.max(1)).div_ceil(4096);
    for i in 0..patches {
        let page = match shape {
            "before" => left - i - 1,
            "after" | "unaligned" => right + i,
            "gap" => {
                if i % 2 == 0 {
                    left - i / 2 - 1
                } else {
                    right + i / 2
                }
            }
            "first" | "middle" | "last" => {
                if i == 0 {
                    match shape {
                        "first" => left,
                        "middle" => (at + len / 2) / 4096,
                        "last" => (at + len.saturating_sub(1)) / 4096,
                        _ => unreachable!(),
                    }
                } else {
                    left - i
                }
            }
            "none" => unreachable!(),
            _ => panic!("unknown shape"),
        };
        image.write(page * 4096, &[0xa5]).unwrap();
    }
    let out = image.read(at, len).unwrap();
    let owned = matches!(out, Cow::Owned(_));
    let fingerprint = out
        .iter()
        .fold(0u64, |h, &b| h.wrapping_mul(31).wrapping_add(u64::from(b)));
    drop(out);
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(image.read(black_box(at), black_box(len)).unwrap());
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"owned\":{owned},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}
