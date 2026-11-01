use bald_elf_types::{Arch, SHF_ALLOC, SHF_WRITE, SHT_PROGBITS};
use bald_layout_script_types::OutSecs;
use bald_script_decls::Insert;
use bald_script_sections::{Command, Sections};
use std::{hint::black_box, num::NonZeroU32, time::Instant};
fn main() {
    let args: Vec<_> = std::env::args().collect();
    let count: usize = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(128);
    let iterations: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(10000);
    let mut outputs = OutSecs::default();
    let mut order = Vec::new();
    for i in 0..count {
        let name = if i == count - 1 {
            ".insert".to_owned()
        } else {
            format!(".data.{i}")
        };
        let id = outputs.add_unique(
            name.as_bytes(),
            SHF_ALLOC | if i == count - 1 { 0 } else { SHF_WRITE },
            SHT_PROGBITS,
        );
        outputs.secs[id].addr = 0x400000 + i as u64 * 16;
        outputs.secs[id].size = 16;
        outputs.secs[id].align = 8;
        if i == count - 1 {
            outputs.secs[id].script_command = NonZeroU32::new(1);
        }
        order.push(id);
    }
    let script = Sections::from_parsed(
        vec![Command::Discard(vec![])],
        vec![],
        vec![Insert {
            start: 0,
            end: 1,
            after: true,
            section: ".data".into(),
        }],
        vec![],
        vec![],
        vec![],
    );
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(bald_layout_insert_contract::bounds::evaluate(
            Some(black_box(&script)),
            black_box(&outputs.secs),
            black_box(&order),
            Arch::X86_64,
            (0x400000, 4096, true),
        ));
    }
    println!("{count},{iterations},{}", start.elapsed().as_nanos());
}
