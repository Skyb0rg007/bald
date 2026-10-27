//! Re-place one object of an image by hand, for experiments:
//! `replace IMAGE MAP OBJECT-NAME NEW-OBJECT OUTPUT [STATE]`. The map gives
//! the object's old sections; `.symtab` its pinned names.

use bald_elf_replace::{Changed, Options, patch};
use bald_elf_replace_image::Image;
use bald_elf_replace_object::Object;
use bald_elf_replace_plan::{Old, Pinned};
use bald_elf_replace_state::State;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let image_bytes = std::fs::read(&args[1]).unwrap();
    let map = std::fs::read_to_string(&args[2]).unwrap();
    let name = &args[3];
    let object_bytes = std::fs::read(&args[4]).unwrap();
    let state = args
        .get(6)
        .and_then(|p| std::fs::read(p).ok())
        .and_then(|b| State::decode(&b));
    let image = Image::parse(&image_bytes).unwrap();
    let mut old = Old::default();
    if let Some(record) = state
        .as_ref()
        .and_then(|s| s.objects.iter().find(|o| &o.key == name))
    {
        old.ranges = record.ranges.clone();
        for n in &record.names {
            old.globals.insert(
                n.name.clone(),
                Pinned {
                    address: n.address,
                    room: n.room,
                    function: n.function,
                },
            );
        }
    } else {
        for line in map.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() == 4 && parts[3] == name && line.starts_with("    ") {
                let address = u64::from_str_radix(parts[1].trim_start_matches("0x"), 16).unwrap();
                let size = u64::from_str_radix(parts[2].trim_start_matches("0x"), 16).unwrap();
                let section = image.elf.sections.iter().find(|s| {
                    s.flags & 2 != 0 && s.addr <= address && address < s.addr + s.size.max(1)
                });
                if let Some(section) = section {
                    old.ranges.push((address, size, section.flags & 4 != 0));
                }
            }
        }
        let table = image.symtab.unwrap();
        for symbol in image.elf.symbols(table).unwrap() {
            if (symbol.binding() == 0 && symbol.visibility() == 0) || !symbol.in_section() {
                continue;
            }
            if let Some(&(start, size, _)) = old
                .ranges
                .iter()
                .find(|&&(s, n, _)| s <= symbol.value && symbol.value < s + n)
            {
                let name = image.elf.symbol_name(table, symbol).unwrap().to_vec();
                old.globals.insert(
                    name,
                    Pinned {
                        address: symbol.value,
                        room: start + size - symbol.value,
                        function: symbol.kind() == 2,
                    },
                );
            }
        }
    }
    let object = Object::parse(&object_bytes).unwrap();
    let changed = [Changed {
        key: name.clone(),
        hash: 0,
        object,
        old,
    }];
    let patched = match patch(
        &image_bytes,
        state,
        &changed,
        &Options {
            gc: true,
            relax: true,
        },
        [0; 16],
    ) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("declined: {e}");
            std::process::exit(2);
        }
    };
    let mut out = image_bytes.clone();
    out.resize(patched.length as usize, 0);
    for (offset, bytes) in &patched.writes {
        out[*offset as usize..*offset as usize + bytes.len()].copy_from_slice(bytes);
    }
    std::fs::write(&args[5], &out).unwrap();
    std::fs::write(format!("{}.state", args[5]), patched.state.encode()).unwrap();
    eprintln!("{} writes, {} bytes", patched.writes.len(), patched.length);
}
