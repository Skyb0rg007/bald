pub fn dll(names: &[&str], functions: &[u32]) -> Vec<u8> {
    let mut image = vec![0; 0x400];
    image[..2].copy_from_slice(b"MZ");
    image[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    image[0x40..0x44].copy_from_slice(b"PE\0\0");
    let header = 0x44;
    image[header..header + 2].copy_from_slice(&0x8664u16.to_le_bytes());
    image[header + 2..header + 4].copy_from_slice(&3u16.to_le_bytes());
    image[header + 16..header + 18].copy_from_slice(&240u16.to_le_bytes());
    image[header + 18..header + 20].copy_from_slice(&0x2022u16.to_le_bytes());
    let optional = header + 20;
    image[optional..optional + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    image[optional + 60..optional + 64].copy_from_slice(&0x200u32.to_le_bytes());
    image[optional + 108..optional + 112].copy_from_slice(&16u32.to_le_bytes());
    image[optional + 112..optional + 116].copy_from_slice(&0x3000u32.to_le_bytes());
    image[optional + 116..optional + 120].copy_from_slice(&0x200u32.to_le_bytes());
    let table = optional + 240;
    for (i, (name, address)) in [(".text", 0x1000u32), (".data", 0x2000), (".edata", 0x3000)]
        .iter()
        .enumerate()
    {
        let at = table + 40 * i;
        image[at..at + name.len()].copy_from_slice(name.as_bytes());
        image[at + 8..at + 12].copy_from_slice(&0x200u32.to_le_bytes());
        image[at + 12..at + 16].copy_from_slice(&address.to_le_bytes());
        image[at + 16..at + 20].copy_from_slice(&0x200u32.to_le_bytes());
        image[at + 20..at + 24].copy_from_slice(&0x200u32.to_le_bytes());
        let flags = if i == 0 { 0x6000_0020u32 } else { 0xc000_0040 };
        image[at + 36..at + 40].copy_from_slice(&flags.to_le_bytes());
    }
    // The export directory, read from file offset 0x200.
    let mut edata = vec![0u8; 40];
    let put = |edata: &mut Vec<u8>, at: usize, value: u32| {
        edata[at..at + 4].copy_from_slice(&value.to_le_bytes());
    };
    let rva = |edata: &Vec<u8>| 0x3000 + edata.len() as u32;
    put(&mut edata, 20, functions.len() as u32);
    put(&mut edata, 24, names.len() as u32);
    let at = rva(&edata);
    put(&mut edata, 28, at);
    for &function in functions {
        edata.extend_from_slice(&function.to_le_bytes());
    }
    let name_table = edata.len();
    let at = rva(&edata);
    put(&mut edata, 32, at);
    edata.resize(edata.len() + 4 * names.len(), 0);
    for (i, name) in names.iter().enumerate() {
        let at = rva(&edata);
        put(&mut edata, name_table + 4 * i, at);
        edata.extend_from_slice(name.as_bytes());
        edata.push(0);
    }
    let at = rva(&edata);
    put(&mut edata, 36, at);
    for i in 0..names.len() {
        edata.extend_from_slice(&(i as u16).to_le_bytes());
    }
    let at = rva(&edata);
    put(&mut edata, 12, at);
    edata.extend_from_slice(b"t.dll\0");
    let size = edata.len().max(0x200) as u32;
    let section = 0x58 + 240 + 2 * 40;
    image[section + 8..section + 12].copy_from_slice(&size.to_le_bytes());
    image[section + 16..section + 20].copy_from_slice(&size.to_le_bytes());
    image.truncate(0x200);
    image.extend_from_slice(&edata);
    image.resize(0x200 + size as usize, 0);
    image
}
