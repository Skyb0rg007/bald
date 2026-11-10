use bald_input_scan::fat::bitcode;

fn object(wide: bool, be: bool, extended: bool) -> Vec<u8> {
    let entry = if wide { 64 } else { 40 };
    let table = 64;
    let strings = table + 3 * entry;
    let names = b"\0.shstrtab\0.llvm.lto\0";
    let payload = strings + names.len();
    let mut data = vec![0; payload + 4];
    data[..6].copy_from_slice(&[0x7f, b'E', b'L', b'F', if wide { 2 } else { 1 }, if be { 2 } else { 1 }]);
    let mut number = |at: usize, width: usize, value: u64| {
        let bytes = if be { value.to_be_bytes() } else { value.to_le_bytes() };
        data[at..at + width].copy_from_slice(if be { &bytes[8 - width..] } else { &bytes[..width] });
    };
    let (offset, size, link, width) = if wide { (24, 32, 40, 8) } else { (16, 20, 24, 4) };
    number(if wide { 40 } else { 32 }, width, table as u64);
    number(if wide { 58 } else { 46 }, 2, entry as u64);
    number(if wide { 60 } else { 48 }, 2, if extended { 0 } else { 3 });
    number(if wide { 62 } else { 50 }, 2, if extended { 0xffff } else { 1 });
    if extended {
        number(table + size, width, 3);
        number(table + link, 4, 1);
    }
    number(table + entry, 4, 1);
    number(table + entry + offset, width, strings as u64);
    number(table + entry + size, width, names.len() as u64);
    number(table + 2 * entry, 4, 11);
    number(table + 2 * entry + offset, width, payload as u64);
    number(table + 2 * entry + size, width, 4);
    data[strings..payload].copy_from_slice(names);
    data[payload..].copy_from_slice(b"BC\xc0\xde");
    data
}

#[test]
fn extracts_llvm_fat_payload_in_both_widths_and_byte_orders() {
    for wide in [false, true] {
        for be in [false, true] {
            for extended in [false, true] {
                let data = object(wide, be, extended);
                assert_eq!(bitcode(&data), Some(&b"BC\xc0\xde"[..]));
                let mut native = data.clone();
                let index = native.windows(10).position(|w| w == b".llvm.lto\0").unwrap();
                native[index] = b'!';
                assert_eq!(bitcode(&native), None);
                for size in 0..data.len() {
                    assert_eq!(bitcode(&data[..size]), None, "truncated at {size}");
                }
            }
        }
    }
}
