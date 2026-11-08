/// Read actual constructor pointer contents; both GNU-RVA and MSVC-VA maps name their targets.
pub fn constructor_order(image: &std::path::Path) -> Vec<String> {
    let data = std::fs::read(image).unwrap();
    let u = |at: usize, width| {
        u64::from_le_bytes({
            let mut v = [0; 8];
            v[..width].copy_from_slice(&data[at..at + width]);
            v
        })
    };
    let coff = u(60, 4) as usize + 4;
    let opt = coff + 20;
    let width = if u(opt, 2) == 0x20b { 8 } else { 4 };
    let base = u(opt + if width == 8 { 24 } else { 28 }, width);
    let sections = opt + u(coff + 16, 2) as usize;
    let mut rows = Vec::new();
    for line in std::fs::read_to_string(image.with_extension("map")).unwrap().lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        for symbol in &fields {
            let name = symbol.trim_start_matches('_');
            let parsed = name
                .strip_prefix("ctor_ptr_")
                .map(|label| (true, label))
                .or_else(|| name.strip_prefix("ctor_").map(|label| (false, label)));
            let Some((pointer, label)) = parsed else { continue };
            let address = fields
                .iter()
                .filter_map(|field| {
                    let hex = field.strip_prefix("0x").unwrap_or(field);
                    (hex.len() >= 8 && hex.len() <= 16).then(|| u64::from_str_radix(hex, 16).ok()).flatten()
                })
                .max()
                .unwrap();
            rows.push((
                pointer,
                label.split('.').next().unwrap().to_owned(),
                if address < base { base + address } else { address },
            ));
        }
    }
    let mut pointers: Vec<_> = rows.iter().filter(|r| r.0).map(|r| r.2).collect();
    pointers.sort_unstable();
    pointers
        .into_iter()
        .map(|pointer| {
            let rva = pointer - base;
            let offset = (0..u(coff + 2, 2) as usize)
                .find_map(|i| {
                    let s = sections + i * 40;
                    let start = u(s + 12, 4);
                    (start <= rva && rva < start + u(s + 16, 4)).then(|| u(s + 20, 4) + rva - start)
                })
                .unwrap();
            let target = u(offset as usize, width);
            rows.iter().find(|r| !r.0 && r.2 == target).expect("pointer targets constructor").1.clone()
        })
        .collect()
}
