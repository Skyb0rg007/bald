use bald_binary_read::endian::{ByteOrder, Le};
pub fn dll(names: &[&str], functions: &[u32]) -> Vec<u8> {
    let mut image = vec![0; 0x400];
    image[..2].copy_from_slice(b"MZ");
    image[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    image[0x40..0x44].copy_from_slice(b"PE\0\0");
    let header = 0x44;
    Le::put_at::<u16>(&mut image, header, 0x8664u16);
    Le::put_at(&mut image, header + 2, 3u16);
    Le::put_at(&mut image, header + 16, 240u16);
    Le::put_at::<u16>(&mut image, header + 18, 0x2022u16);
    let optional = header + 20;
    Le::put_at::<u16>(&mut image, optional, 0x20bu16);
    Le::put_at::<u32>(&mut image, optional + 60, 0x200u32);
    Le::put_at(&mut image, optional + 108, 16u32);
    Le::put_at::<u32>(&mut image, optional + 112, 0x3000u32);
    Le::put_at::<u32>(&mut image, optional + 116, 0x200u32);
    let table = optional + 240;
    for (i, (name, address)) in [(".text", 0x1000u32), (".data", 0x2000), (".edata", 0x3000)].iter().enumerate() {
        let at = table + 40 * i;
        image[at..at + name.len()].copy_from_slice(name.as_bytes());
        Le::put_at::<u32>(&mut image, at + 8, 0x200u32);
        Le::put_at::<u32>(&mut image, at + 12, *address);
        Le::put_at::<u32>(&mut image, at + 16, 0x200u32);
        Le::put_at::<u32>(&mut image, at + 20, 0x200u32);
        let flags = if i == 0 { 0x6000_0020u32 } else { 0xc000_0040 };
        Le::put_at::<u32>(&mut image, at + 36, flags);
    }
    // The export directory, read from file offset 0x200.
    let mut edata = vec![0u8; 40];
    let put = |edata: &mut Vec<u8>, at: usize, value: u32| {
        Le::put_at::<u32>(edata, at, value);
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
    Le::put_at::<u32>(&mut image, section + 8, size);
    Le::put_at::<u32>(&mut image, section + 16, size);
    image.truncate(0x200);
    image.extend_from_slice(&edata);
    image.resize(0x200 + size as usize, 0);
    image
}
