pub fn object(data: &[u8]) {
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
