//! Native component diagnostic. Enable twox-hash/std to match Bald's dispatch.
use bald_input_cache_check::{blob_check, table_check, table_check_seed};
use std::hint::black_box;
use std::time::Instant;

fn main() {
    const ENTRIES: usize = 160;
    const BATCHES: usize = 2000;
    let keys: Vec<u8> = (0..8208).map(|i| (i * 37) as u8).collect();
    let tables: Vec<Vec<u8>> = (0..ENTRIES)
        .map(|i| (0..272).map(|j| (i * 13 + j * 7) as u8).collect())
        .collect();
    println!("{{\"entries\":{ENTRIES},\"batches\":{BATCHES},\"samples\":[");
    let mut first = true;
    for pair in 0..3 {
        let mut checksums = [0; 2];
        for shared in if pair % 2 == 0 {
            [false, true]
        } else {
            [true, false]
        } {
            let start = Instant::now();
            let mut sum = 0u32;
            for _ in 0..BATCHES {
                let common = shared.then(|| blob_check(black_box(&keys)));
                for row in &tables {
                    let row = black_box(row.as_slice());
                    let parts = [
                        &row[..24],
                        &row[24..48],
                        &row[48..80],
                        &row[80..144],
                        &row[144..],
                    ];
                    let check = match &common {
                        Some(common) => table_check_seed(*common, parts),
                        None => table_check(black_box(&keys), parts),
                    };
                    sum = sum.rotate_left(1) ^ black_box(check);
                }
            }
            let ms = start.elapsed().as_secs_f64() * 1000.0;
            checksums[usize::from(shared)] = black_box(sum);
            if !first {
                println!(",");
            }
            first = false;
            print!("{{\"pair\":{pair},\"shared\":{shared},\"wall_ms\":{ms},\"checksum\":{sum}}}");
        }
        assert_eq!(checksums[0], checksums[1]);
    }
    println!("]}}");
}
