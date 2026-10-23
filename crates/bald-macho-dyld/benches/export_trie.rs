//! Export trie latency; name/input creation and output destruction are untimed.
use bald_macho_dyld::{Export, encode_exports};
use rayon::ThreadPoolBuilder;
use std::{
    hint::black_box,
    time::{Duration, Instant},
};

fn worker_cpus(threads: usize) -> Vec<usize> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: cpu_set_t is an integer bitset and the syscall fills only
        // its supplied size. Enumerate only indices within that bitset.
        let cpus: Vec<usize> = unsafe {
            let mut allowed: libc::cpu_set_t = std::mem::zeroed();
            assert_eq!(
                libc::sched_getaffinity(0, std::mem::size_of_val(&allowed), &mut allowed),
                0
            );
            (0..libc::CPU_SETSIZE as usize)
                .filter(|&cpu| libc::CPU_ISSET(cpu, &allowed))
                .take(threads)
                .collect()
        };
        assert_eq!(
            cpus.len(),
            threads,
            "give each benchmark worker an allowed CPU"
        );
        cpus
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = threads;
        Vec::new()
    }
}

fn pin_worker(cpu: Option<usize>) {
    #[cfg(target_os = "linux")]
    if let Some(cpu) = cpu {
        // SAFETY: worker_cpus supplied an in-range CPU from inherited affinity.
        unsafe {
            let mut set: libc::cpu_set_t = std::mem::zeroed();
            libc::CPU_SET(cpu, &mut set);
            assert_eq!(
                libc::sched_setaffinity(0, std::mem::size_of_val(&set), &set),
                0
            );
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = cpu;
}

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("1-large");
    let (threads, shape) = case.split_once('-').unwrap();
    let threads: usize = threads.parse().unwrap();
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(10);
    let count: usize = match shape {
        "single" => 1,
        "small" => 256,
        "reexports" => 16_384,
        _ => 65_536,
    };
    let names: Vec<Vec<u8>> = (0..count)
        .map(|i| {
            let prefix = if shape == "prefix" {
                "shared_namespace_".repeat(8)
            } else {
                String::new()
            };
            format!("{prefix}_ZN6family{:02x}8function{i:08x}Ev", i % 64).into_bytes()
        })
        .collect();
    let make = || {
        names
            .iter()
            .enumerate()
            .rev()
            .map(|(i, name)| Export {
                name,
                addr: i as u64 * 16384,
                weak: i.is_multiple_of(7),
                absolute: i.is_multiple_of(13),
                thread_local: i.is_multiple_of(17),
                reexport: (shape == "reexports").then_some(name.as_slice()),
            })
            .collect::<Vec<_>>()
    };
    let worker_cpus = worker_cpus(threads);
    let pins = worker_cpus.clone();
    let pool = ThreadPoolBuilder::new()
        .num_threads(threads)
        .start_handler(move |index| pin_worker(pins.get(index).copied()))
        .build()
        .unwrap();
    let (ns, fingerprint, bytes) = pool.install(|| {
        let output = encode_exports(make());
        let fingerprint = output.iter().fold(0u64, |h, &b| {
            h.wrapping_mul(0x100000001b3).wrapping_add(u64::from(b))
        });
        let bytes = output.len();
        let mut elapsed = Duration::ZERO;
        for _ in 0..iterations {
            let input = make();
            let start = Instant::now();
            let output = encode_exports(black_box(input));
            elapsed += start.elapsed();
            black_box(output);
        }
        (elapsed.as_nanos(), fingerprint, bytes)
    });
    println!(
        "{{\"ns\":{ns},\"exports\":{count},\"bytes\":{bytes},\"worker_cpus\":{worker_cpus:?},\"fingerprint\":{fingerprint}}}"
    );
}
