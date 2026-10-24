use bald_pdb_incremental_edits::modules::extend_names;
use bald_pdb_model::hash_string_v1;
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("16384-short-hit");
    let iterations: usize = args.get(2).map(|arg| arg.parse().unwrap()).unwrap_or(100);
    let parts: Vec<_> = case.split('-').collect();
    let count: usize = parts[0].parse().unwrap();
    let prefix = if parts[1] == "long" {
        "directory/".repeat(25)
    } else {
        "src/".to_owned()
    };
    let names: Vec<_> = (0..count)
        .map(|i| format!("{prefix}file{i:08}.cpp"))
        .collect();
    let mut buffer = vec![0];
    for name in &names {
        buffer.extend_from_slice(name.as_bytes());
        buffer.push(0);
    }
    let mut stream = Vec::new();
    for value in [0xeffe_effeu32, 1, buffer.len() as u32] {
        stream.extend_from_slice(&value.to_le_bytes());
    }
    stream.extend_from_slice(&buffer);
    // Supply a complete names stream, including its old bucket footer.
    let capacity = (count * 2).max(1).next_power_of_two();
    let mut buckets = vec![0u32; capacity];
    let mut offset = 1;
    for name in &names {
        let mut slot = hash_string_v1(name.as_bytes()) as usize & (capacity - 1);
        while buckets[slot] != 0 {
            slot = (slot + 1) & (capacity - 1);
        }
        buckets[slot] = offset;
        offset += name.len() as u32 + 1;
    }
    stream.extend_from_slice(&(capacity as u32).to_le_bytes());
    for bucket in buckets {
        stream.extend_from_slice(&bucket.to_le_bytes());
    }
    stream.extend_from_slice(&(count as u32 + 1).to_le_bytes());
    let mut wanted: Vec<_> = names.iter().step_by(17).cloned().collect();
    match parts[2] {
        "hit" => {}
        "one" => wanted.push(format!("{prefix}added.cpp")),
        "many" => {
            wanted.extend((0..count.div_ceil(8).max(1)).map(|i| format!("{prefix}new{i:08}.cpp")))
        }
        _ => panic!("unknown workload"),
    }
    let run = || extend_names(black_box(&stream), wanted.iter().map(String::as_str)).unwrap();
    let output = run();
    assert_eq!(output.is_none(), parts[2] == "hit");
    if let Some(output) = &output {
        assert!(
            extend_names(output, wanted.iter().map(String::as_str))
                .unwrap()
                .is_none()
        );
    }
    let size = output.as_ref().map_or(0, Vec::len);
    let fingerprint = output.as_ref().map_or(0, |bytes| {
        bytes.iter().fold(0u64, |hash, &b| {
            hash.wrapping_mul(31).wrapping_add(u64::from(b))
        })
    });
    drop(output);
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(run());
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"names\":{count},\"size\":{size},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}
