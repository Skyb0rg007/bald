use bald_wasm_binary::binary::Reader;

pub fn custom<'a>(bytes: &'a [u8], label: &str) -> &'a [u8] {
    let mut reader = Reader::new(bytes);
    reader.take(8).unwrap();
    while !reader.done() {
        let kind = reader.byte().unwrap();
        let mut body = Reader::new(reader.blob().unwrap());
        if kind == 0 && body.name_ref().unwrap() == label {
            return &body.bytes[body.pos..];
        }
    }
    panic!("missing {label}");
}
