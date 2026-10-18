//! Encode with the full writer and publish changed section boundaries.
use crate::Added;
use bald_binary_read::read_u32_le;
use bald_macho_core::Arch;
use bald_macho_incr_image::image::OutputImage;
use bald_macho_incr_place::place::Mini;
use bald_macho_incr_tables::relocate::Fixup;
pub type Contents = (Vec<(u64, Vec<u8>)>, Vec<(u64, Fixup)>);
pub fn contents(added: &Added, image: &OutputImage) -> Result<Contents, String> {
    let width = match image.arch {
        Arch::Arm64 => bald_macho_link_synthetics::OBJC_STUB_SIZE,
        Arch::X86_64 => bald_macho_link_synthetics::OBJC_STUB_SIZE_X86_64,
    };
    let mut code = vec![0; width];
    if image.arch == Arch::Arm64 {
        for (pc, target) in [(added.stub, added.selref), (added.stub + 8, added.got)] {
            let pages = (i128::from(target & !0xfff) - i128::from(pc & !0xfff)) >> 12;
            if !(-(1 << 20)..(1 << 20)).contains(&pages) {
                return Err("selector stub cannot reach its pointer cell".into());
            }
        }
        bald_macho_core::write_objc_stub(&mut code, 0, added.stub, added.selref, added.got);
    } else {
        for (end, target) in [(7, added.selref), (13, added.got)] {
            i32::try_from(i128::from(target) - i128::from(added.stub) - end)
                .map_err(|_| "selector stub cannot reach its pointer cell")?;
        }
        bald_macho_link_image::image::write_objc_stub_x86_64(
            &mut code,
            added.stub,
            added.selref,
            added.got,
        );
    }
    let file = |address| {
        image
            .file_offset(address)
            .ok_or("a selector synthetic is outside the file")
    };
    let mut method = added.method.clone();
    method.push(0);
    let references: Vec<u8> = (0..added.span / 8)
        .flat_map(|_| added.string.to_le_bytes())
        .collect();
    let fixups = (0..added.span)
        .step_by(8)
        .map(|offset| {
            (
                added.selref + offset,
                Fixup::Rebase {
                    target: added.string - image.base(),
                    auth: None,
                },
            )
        })
        .collect();
    Ok((
        vec![
            (file(added.stub)?, code),
            (file(added.string)?, method),
            (file(added.selref)?, references),
        ],
        fixups,
    ))
}

pub fn geometry(mini: &Mini, image: &OutputImage) -> Result<Vec<(u64, Vec<u8>)>, String> {
    let mut writes = Vec::new();
    let mut at = 32;
    while at < image.head.len() {
        let cmd = read_u32_le(&image.head, at).ok_or("bad load command")?;
        let size = read_u32_le(&image.head, at + 4).ok_or("bad load command size")? as usize;
        if size < 8 {
            return Err("bad load command size".into());
        }
        if cmd == 0x19 {
            let count = read_u32_le(&image.head, at + 64).ok_or("bad segment command")? as usize;
            for index in 0..count {
                let field = at + 72 + index * 80;
                let bytes = image
                    .head
                    .get(field..field + 80)
                    .ok_or("bad section command")?;
                let text = |from: usize| {
                    let name = &bytes[from..from + 16];
                    std::str::from_utf8(&name[..name.iter().position(|&b| b == 0).unwrap_or(16)])
                        .unwrap_or("")
                };
                let (name, seg) = (text(0), text(16));
                let wanted = if name == "__const_objcinfo" {
                    "__objc_imageinfo"
                } else {
                    name
                };
                let Some(section) = mini
                    .out_secs
                    .iter()
                    .find(|section| section.segname == seg && section.sectname == wanted)
                else {
                    continue;
                };
                let mut updated = bytes.to_vec();
                updated[..16].fill(0);
                updated[..section.sectname.len()].copy_from_slice(section.sectname.as_bytes());
                updated[32..40].copy_from_slice(&section.addr.to_le_bytes());
                updated[40..48].copy_from_slice(&section.size.to_le_bytes());
                updated[48..52].copy_from_slice(&section.offset.to_le_bytes());
                if updated != bytes {
                    writes.push((field as u64, updated));
                    if name == "__const_objcinfo" {
                        writes.push((u64::from(section.offset), vec![0; 8]));
                    }
                }
            }
        }
        at += size;
    }
    Ok(writes)
}
