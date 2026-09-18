//! Differential oracle for the local fork; instantiated by test-wasmparser-fork.py.
use arbitrary::Unstructured;
use std::path::Path;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

#[derive(Default)]
struct Counts {
    comparisons: usize,
    accepted: usize,
    rejected: usize,
}
impl Counts {
    fn compare(&mut self, bytes: &[u8], features: u64) {
        let expected = upstream::Validator::new_with_features(
            upstream::WasmFeatures::from_bits_retain(features),
        )
        .validate_all(bytes)
        .map(|_| ())
        .map_err(|e| (e.message().to_owned(), e.offset()));
        let actual =
            fork::Validator::new_with_features(fork::WasmFeatures::from_bits_retain(features))
                .validate_all(bytes)
                .map(|_| ())
                .map_err(|e| (e.message().to_owned(), e.offset()));
        if actual != expected {
            std::fs::write("mismatch.wasm", bytes).unwrap();
            panic!("differential mismatch, features={features:#x}: {actual:?} != {expected:?}");
        }
        self.comparisons += 1;
        self.accepted += usize::from(actual.is_ok());
        self.rejected += usize::from(actual.is_err());
    }
}

fn check_string(bytes: &[u8], offset: u64) {
    let mut original = upstream::BinaryReader::new(bytes, offset);
    let mut patched = fork::BinaryReader::new(bytes, offset);
    let expected = original
        .read_string()
        .map(str::to_owned)
        .map_err(|e| (e.message().to_owned(), e.offset()));
    let actual = patched
        .read_string()
        .map(str::to_owned)
        .map_err(|e| (e.message().to_owned(), e.offset()));
    assert_eq!(
        actual, expected,
        "string mismatch at offset {offset}: {bytes:?}"
    );
    assert_eq!(patched.original_position(), original.original_position());
}

fn string_tests(rng: &mut Rng) -> usize {
    let mut count = 0;
    for len in [
        0, 1, 2, 3, 7, 15, 31, 32, 63, 64, 65, 127, 128, 129, 255, 256, 1024,
    ] {
        for value in 0..=255 {
            let mut size = len;
            let mut bytes = Vec::new();
            loop {
                let byte = (size & 127) as u8;
                size >>= 7;
                bytes.push(byte | if size == 0 { 0 } else { 128 });
                if size == 0 {
                    break;
                }
            }
            bytes.extend(std::iter::repeat_n(value, len));
            for offset in [0, 19, u64::MAX - bytes.len() as u64] {
                check_string(&bytes, offset);
                count += 1;
            }
        }
    }
    // Valid multibyte Unicode, random damage, and prefixes ending mid-codepoint.
    for _ in 0..2000 {
        let text: String = (0..40)
            .filter_map(|_| char::from_u32((rng.next() % 0x110000) as u32))
            .collect();
        let mut bytes = vec![0];
        bytes.extend(text.as_bytes());
        // Lengths deliberately cross the SIMD and LEB boundaries.
        let payload = bytes.split_off(1);
        let len = payload.len() as u32;
        bytes = vec![(len as u8 & 127) | 128, (len >> 7) as u8];
        bytes.extend(payload);
        check_string(&bytes, 37);
        count += 1;
        if bytes.len() > 2 {
            let at = 2 + rng.next() as usize % (bytes.len() - 2);
            bytes[at] ^= 0xff;
            check_string(&bytes, 37);
            bytes.truncate(at);
            check_string(&bytes, 37);
            count += 2;
        }
    }
    count
}

fn main() {
    let modules: usize = std::env::args()
        .nth(1)
        .unwrap_or("2000".into())
        .parse()
        .unwrap();
    let all = upstream::WasmFeatures::all().bits();
    let mut counts = Counts::default();
    let mut rng = Rng(0xa1d5_83e4_0918);
    // Exercise successful replacement, wrong types, insufficient operands, frame
    // boundaries, unreachable stacks, float feature checks, and memory widths.
    for body in [
        "i32.const 1 i32.const 2 i32.add drop",
        "i64.const 1 i64.const 2 i64.eq drop",
        "i64.const 1 i32.wrap_i64 drop",
        "f64.const 1 f64.abs drop",
        "i32.const 0 i32.load drop",
        "i32.const 0 i64.load drop",
        "i32.const 0 f32.load drop",
        "i32.const 0 f64.load drop",
        "i32.const 0 i32.load align=8 drop",
        "i32.const 0 i64.load offset=4294967296 drop",
        "i64.const 0 i32.load drop",
        "i32.const 1 i64.const 2 i32.add drop",
        "i32.add drop",
        "i32.const 1 i32.add drop",
        "i32.const 1 block i32.const 2 i32.add drop end drop",
        "i64.const 1 block i32.wrap_i64 drop end drop",
        "i32.const 1 block i32.eqz drop end drop",
        "unreachable i32.add drop",
        "unreachable i64.const 1 i32.add drop",
        "i32.const 1 block (param i32) (result i32) i32.const 2 i32.add end drop",
        "block i32.const 1 br 0 end",
        "block i32.const 1 i64.const 2 f32.const 3 br 0 end",
        "ref.null func i32.eqz drop",
        "v128.const i32x4 0 0 0 0 i32.eqz drop",
    ] {
        let module = wat::parse_str(format!("(module (memory 1) (func {body}))")).unwrap();
        for features in [
            all,
            all & !upstream::WasmFeatures::FLOATS.bits(),
            upstream::WasmFeatures::MVP.bits(),
        ] {
            counts.compare(&module, features);
        }
        for end in 0..module.len() {
            counts.compare(&module[..end], all);
        }
    }
    for wat in [
        "(module (memory i64 1) (func i64.const 0 i32.load drop))",
        "(module (memory i64 1) (func i32.const 0 i32.load drop))",
        "(module (func (local (ref func)) local.get 0 drop))",
        "(module (func $f) (elem declare func $f) (func (local (ref func)) ref.func $f local.set 0 local.get 0 drop))",
        "(module (func $f) (elem declare func $f) (func (local (ref func)) block ref.func $f local.set 0 end local.get 0 drop))",
    ] {
        counts.compare(&wat::parse_str(wat).unwrap(), all);
    }
    let strings = string_tests(&mut rng);
    let mut generated = 0;
    for _ in 0..modules {
        let mut entropy = vec![0; 8192];
        for chunk in entropy.chunks_exact_mut(8) {
            chunk.copy_from_slice(&rng.next().to_le_bytes());
        }
        let config = wasm_smith::Config {
            max_funcs: 12,
            min_funcs: 1,
            max_instructions: 80,
            max_types: 16,
            max_globals: 8,
            ..Default::default()
        };
        let Ok(module) = wasm_smith::Module::new(config, &mut Unstructured::new(&entropy)) else {
            continue;
        };
        generated += 1;
        let bytes = module.to_bytes();
        counts.compare(&bytes, all);
        counts.compare(&bytes, upstream::WasmFeatures::MVP.bits());
        for _ in 0..20 {
            let mut changed = bytes.clone();
            let at = (rng.next() as usize) % changed.len();
            changed[at] ^= (rng.next() as u8) | 1;
            counts.compare(&changed, all);
        }
        counts.compare(&bytes[..(rng.next() as usize) % bytes.len()], all);
    }
    // Optional retained application outputs exercise much larger real programs.
    for path in std::env::args().skip(2) {
        counts.compare(&std::fs::read(Path::new(&path)).unwrap(), all);
    }
    assert!(generated > modules / 2, "too few generated modules");
    println!(
        "generated={generated} strings={strings} comparisons={} accepted={} rejected={} mismatches=0",
        counts.comparisons, counts.accepted, counts.rejected
    );
}
