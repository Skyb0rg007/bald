#![no_main]
use libfuzzer_sys::fuzz_target;

fn put16(bytes: &mut [u8], at: usize, value: u16) {
    bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn put32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn structured_object(data: &[u8]) -> Vec<u8> {
    let byte = |at: usize| data.get(at).copied().unwrap_or(0);
    let sections = usize::from(byte(0) % 4 + 1);
    let symbols = usize::from(byte(1) % 8 + 1);
    let mut object = vec![0; 20 + sections * 40];
    put16(&mut object, 0, 0x8664);
    put16(&mut object, 2, sections as u16);

    let mut section_sizes = Vec::with_capacity(sections);
    for section in 0..sections {
        let header = 20 + section * 40;
        let name = format!(".s{section}");
        object[header..header + name.len()].copy_from_slice(name.as_bytes());
        let size = usize::from(byte(2 + section) % 64 + 1);
        section_sizes.push(size);
        put32(&mut object, header + 16, size as u32);
        let data_offset = object.len() as u32;
        put32(&mut object, header + 20, data_offset);
        for i in 0..size {
            object.push(byte(8 + section * 17 + i));
        }

        let relocations = usize::from(byte(6 + section) % 5);
        if relocations != 0 {
            let relocation_offset = object.len() as u32;
            put32(&mut object, header + 24, relocation_offset);
            put16(&mut object, header + 32, relocations as u16);
            for relocation in 0..relocations {
                let at = object.len();
                object.resize(at + 10, 0);
                put32(
                    &mut object,
                    at,
                    u32::from(byte(16 + section * 7 + relocation)) % size as u32,
                );
                put32(&mut object, at + 4, (relocation % symbols) as u32);
                put16(&mut object, at + 8, 1); // IMAGE_REL_AMD64_ADDR64
            }
        }
        put32(&mut object, header + 36, 0x4000_0040); // initialized, readable data
    }

    let symbol_offset = object.len() as u32;
    put32(&mut object, 8, symbol_offset);
    put32(&mut object, 12, symbols as u32);
    for symbol in 0..symbols {
        let at = object.len();
        object.resize(at + 18, 0);
        let name = format!("s{symbol}");
        object[at..at + name.len()].copy_from_slice(name.as_bytes());
        let section = symbol % sections;
        put32(
            &mut object,
            at + 8,
            u32::from(byte(32 + symbol)) % section_sizes[section] as u32,
        );
        put16(&mut object, at + 12, section as u16 + 1);
        object[at + 16] = 2; // IMAGE_SYM_CLASS_EXTERNAL
    }
    object.extend_from_slice(&4u32.to_le_bytes());
    object
}

fn exercise(data: &[u8]) {
    if let Ok(object) = bald_coff::CoffObject::parse("fuzz.obj", data) {
        for symbol in &object.symbols {
            let _ = object.symbol_name(symbol);
        }
        for (index, section) in object.sections.iter().enumerate() {
            let _ = object.section_name(section);
            let _ = object.section_data(section);
            for _ in object.relocs(index) {}
        }
        let _ = object.directives();
    }
}

fuzz_target!(|data: &[u8]| {
    let object = structured_object(data);
    bald_coff::CoffObject::parse("structured.obj", &object)
        .expect("the structured COFF producer must emit a valid object");
    exercise(&object);

    let mut mutated = object;
    for mutation in data.as_chunks::<3>().0 {
        let offset = usize::from(u16::from_le_bytes([mutation[0], mutation[1]])) % mutated.len();
        mutated[offset] ^= mutation[2];
    }
    exercise(&mutated);
});
