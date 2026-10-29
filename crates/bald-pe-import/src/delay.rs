//! Delayed imports and resolver thunks for x64, ARM64 and i386 PE images.
use bald_error::implementation::integer_context as int_context;
use bstr::{BString, ByteSlice};
mod arm64;
use super::{Needed, group};
use anyhow::{Context, Result, ensure};
use rustc_hash::FxHashMap;
pub struct Plan {
    pub arm64: bool,
    /// PE32: four-byte slots, absolute operands, no unwind data.
    pub i386: bool,
    pub size: u64,
    pub writable_size: u64,
    pub directory_size: u64,
    pub text_size: u64,
    pub slots: FxHashMap<BString, u64>,
    pub load_thunks: FxHashMap<BString, u64>,
    pub dlls: Vec<Dll>,
}
pub struct Dll {
    descriptor: u64,
    module: u64,
    iat: u64,
    int: u64,
    resolver: u64,
    name: BString,
    name_off: u64,
    imports: Vec<Import>,
}
struct Import {
    entry: super::ImportPlan,
    thunk: u64,
}
pub fn plan(needed: &[Needed], arm64: bool, i386: bool) -> Result<Plan> {
    let word = if i386 { 4 } else { 8 };
    let groups = group(needed);
    let directory_size = if groups.is_empty() {
        0
    } else {
        u64::try_from(groups.len() + 1)?
            .checked_mul(32)
            .context("delay import directory overflow")?
    };
    let mut size = directory_size;
    let mut writable_size = 0;
    let mut text_size = 0;
    let mut slots = FxHashMap::default();
    let mut load_thunks = FxHashMap::default();
    let mut dlls = Vec::new();
    for (i, (name, imports)) in groups.into_iter().enumerate() {
        let module = writable_size;
        writable_size += word;
        let iat = writable_size;
        writable_size += (imports.len() as u64 + 1) * word;
        let int = size;
        size += (imports.len() as u64 + 1) * word;
        text_size = (text_size + 15) & !15;
        let resolver = text_size;
        text_size += if arm64 {
            arm64::resolver()
        } else if i386 {
            tail_merge_x86()
        } else {
            resolver_code()
        }
        .0
        .len() as u64;
        let mut entries = Vec::new();
        for (j, needed) in imports.into_iter().enumerate() {
            slots.insert(needed.symbol.clone(), iat + j as u64 * word);
            let name_off = size;
            if !needed.by_ordinal {
                size += (needed.name.len() as u64 + 3 + 1) & !1;
            }
            text_size = (text_size + 15) & !15;
            let thunk = text_size;
            load_thunks.insert(needed.symbol.clone(), thunk);
            text_size += 12;
            entries.push(Import {
                entry: super::ImportPlan {
                    name: needed.name.clone(),
                    hint: needed.hint,
                    by_ordinal: needed.by_ordinal,
                    hint_name_off: name_off,
                },
                thunk,
            });
        }
        let name_off = size;
        size += name.len() as u64 + 1;
        size = (size + 7) & !7;
        dlls.push(Dll {
            descriptor: i as u64 * 32,
            module,
            iat,
            int,
            resolver,
            name: name.to_owned(),
            name_off,
            imports: entries,
        });
    }
    ensure!(
        size <= u32::MAX as u64 && writable_size <= u32::MAX as u64 && text_size <= u32::MAX as u64,
        "delay import table exceeds PE limits"
    );
    Ok(Plan {
        arm64,
        i386,
        size,
        writable_size,
        directory_size,
        text_size,
        slots,
        load_thunks,
        dlls,
    })
}

/// Resolver, load-thunk and unwind-record chunks, as (offset, size).
/// Shared unwind information occupies [`Plan::unwind_size`] bytes.
pub struct CodeChunks {
    pub text: Vec<(u64, u64)>,
    pub pdata: Vec<(u64, u64)>,
}
impl Plan {
    pub fn code_chunks(&self) -> CodeChunks {
        let resolver = if self.arm64 {
            arm64::resolver()
        } else if self.i386 {
            tail_merge_x86()
        } else {
            resolver_code()
        }
        .0
        .len() as u64;
        // x86's `mov eax, slot; jmp` occupies ten bytes.
        let thunk = if self.i386 { 10 } else { 12 };
        let record = if self.arm64 { 8 } else { 12 };
        let mut chunks = CodeChunks {
            text: Vec::new(),
            pdata: Vec::new(),
        };
        for (i, dll) in self.dlls.iter().enumerate() {
            chunks.text.push((dll.resolver, resolver));
            for import in &dll.imports {
                chunks.text.push((import.thunk, thunk));
            }
            if !self.i386 {
                chunks.pdata.push((i as u64 * record, record));
            }
        }
        chunks
    }

    /// lld-link's `__tailMerge_<dll>` and `__imp___load_<name>` code symbols.
    pub fn code_symbols(&self) -> Vec<(String, u64)> {
        let mut out = Vec::new();
        for dll in &self.dlls {
            out.push((
                format!("__tailMerge_{}", dll.name.to_ascii_lowercase().as_bstr()),
                dll.resolver,
            ));
            for import in dll.imports.iter().filter(|i| !i.entry.by_ordinal) {
                out.push((format!("__imp___load_{}", import.entry.name), import.thunk));
            }
        }
        out
    }

    pub fn unwind_size(&self) -> u64 {
        if self.i386 {
            0
        } else if self.arm64 {
            arm64::UNWIND.len() as u64
        } else {
            8
        }
    }
}

/// RVA-dependent data/code plus the base relocation sites for initialized IAT pointers.
pub struct Output {
    pub data: Vec<u8>,
    pub writable: Vec<u8>,
    pub text: Vec<u8>,
    pub pdata: Vec<u8>,
    pub xdata: Vec<u8>,
    pub base_relocations: Vec<(u64, u16)>,
}

pub fn write(
    plan: &Plan,
    (data_rva, writable_rva): (u64, u64),
    text_rva: u64,
    xdata_rva: u64,
    image_base: u64,
    helper_rva: u64,
) -> Result<Output> {
    let mut data = vec![0; usize::try_from(plan.size)?];
    let mut writable = vec![0; usize::try_from(plan.writable_size)?];
    let mut text = vec![0xcc; usize::try_from(plan.text_size)?];
    let mut pdata = Vec::new();
    let mut base_relocations = Vec::new();
    let (resolver, desc_patch, helper_patch) = if plan.arm64 {
        arm64::resolver()
    } else if plan.i386 {
        tail_merge_x86()
    } else {
        resolver_code()
    };
    let word = if plan.i386 { 4usize } else { 8 };
    if plan.arm64 {
        for word in text.as_chunks_mut::<4>().0 {
            word.copy_from_slice(&0xd4200020u32.to_le_bytes());
        }
    }
    for dll in &plan.dlls {
        let fields = [
            1,
            data_rva + dll.name_off,
            writable_rva + dll.module,
            writable_rva + dll.iat,
            data_rva + dll.int,
            0,
            0,
            0,
        ];
        for (i, value) in fields.into_iter().enumerate() {
            put32(&mut data, dll.descriptor as usize + i * 4, value)?;
        }
        let at = dll.name_off as usize;
        data[at..at + dll.name.len()].copy_from_slice(dll.name.as_bytes());
        let start = dll.resolver as usize;
        text[start..start + resolver.len()].copy_from_slice(&resolver);
        if plan.arm64 {
            arm64::address(
                &mut text,
                start + desc_patch,
                text_rva,
                data_rva + dll.descriptor,
                0,
            )?;
            arm64::address(&mut text, start + helper_patch, text_rva, helper_rva, 17)?;
        } else if plan.i386 {
            // push offset descriptor: an address, moved with the image.
            put32(
                &mut text,
                start + desc_patch,
                image_base + data_rva + dll.descriptor,
            )?;
            base_relocations.push((text_rva + (start + desc_patch) as u64, 3));
            rel32(&mut text, start + helper_patch, text_rva, helper_rva)?;
        } else {
            rel32(
                &mut text,
                start + desc_patch,
                text_rva,
                data_rva + dll.descriptor,
            )?;
            rel32(&mut text, start + helper_patch, text_rva, helper_rva)?;
        }
        if !plan.i386 {
            pdata.extend_from_slice(&u32::try_from(text_rva + dll.resolver)?.to_le_bytes());
        }
        if !plan.arm64 && !plan.i386 {
            pdata.extend_from_slice(
                &u32::try_from(text_rva + dll.resolver + resolver.len() as u64)?.to_le_bytes(),
            );
        }
        if !plan.i386 {
            pdata.extend_from_slice(&u32::try_from(xdata_rva)?.to_le_bytes());
        }
        for (i, import) in dll.imports.iter().enumerate() {
            let slot = dll.iat + (i * word) as u64;
            let ptr = image_base
                .checked_add(text_rva + import.thunk)
                .context("delay IAT address overflow")?;
            writable[slot as usize..slot as usize + word]
                .copy_from_slice(&ptr.to_le_bytes()[..word]);
            // IMAGE_REL_BASED_HIGHLOW, or DIR64.
            base_relocations.push((writable_rva + slot, if plan.i386 { 3 } else { 10 }));
            let lookup = if import.entry.by_ordinal {
                1u64 << (word * 8 - 1) | u64::from(import.entry.hint)
            } else {
                let at = import.entry.hint_name_off as usize;
                data[at..at + 2].copy_from_slice(&import.entry.hint.to_le_bytes());
                data[at + 2..at + 2 + import.entry.name.len()]
                    .copy_from_slice(import.entry.name.as_slice());
                data_rva + import.entry.hint_name_off
            };
            let int = dll.int as usize + i * word;
            data[int..int + word].copy_from_slice(&lookup.to_le_bytes()[..word]);
            let at = import.thunk as usize;
            if plan.arm64 {
                arm64::thunk(
                    &mut text,
                    at,
                    text_rva,
                    writable_rva + slot,
                    text_rva + dll.resolver,
                )?;
            } else if plan.i386 {
                // mov eax, offset slot; jmp tailMerge
                text[at..at + 10].copy_from_slice(&[0xb8, 0, 0, 0, 0, 0xe9, 0, 0, 0, 0]);
                put32(&mut text, at + 1, image_base + writable_rva + slot)?;
                base_relocations.push((text_rva + at as u64 + 1, 3));
                rel32(&mut text, at + 6, text_rva, text_rva + dll.resolver)?;
            } else {
                text[at..at + 12]
                    .copy_from_slice(&[0x48, 0x8d, 0x05, 0, 0, 0, 0, 0xe9, 0, 0, 0, 0]); // lea rax, IAT; jmp resolver
                rel32(&mut text, at + 3, text_rva, writable_rva + slot)?;
                rel32(&mut text, at + 8, text_rva, text_rva + dll.resolver)?;
            }
        }
    }
    // The seven-byte prologue allocates 136 bytes: two ALLOC_LARGE slots.
    let xdata = if plan.arm64 {
        arm64::UNWIND.to_vec()
    } else if plan.i386 {
        Vec::new()
    } else {
        vec![1, 7, 2, 0, 7, 1, 17, 0]
    };
    Ok(Output {
        data,
        writable,
        text,
        pdata,
        xdata,
        base_relocations,
    })
}
fn put32(bytes: &mut [u8], at: usize, value: u64) -> Result<()> {
    bytes[at..at + 4].copy_from_slice(&u32::try_from(value)?.to_le_bytes());
    Ok(())
}
fn rel32(bytes: &mut [u8], at: usize, rva: u64, target: u64) -> Result<()> {
    let displacement = i32::try_from(target as i64 - (rva + at as u64 + 4) as i64)
        .map_err(|e| int_context(e, "delay import thunk target is outside REL32 range"))?;
    bytes[at..at + 4].copy_from_slice(&displacement.to_le_bytes());
    Ok(())
}
fn resolver_code() -> (Vec<u8>, usize, usize) {
    let mut code = vec![0x48, 0x81, 0xec, 0x88, 0, 0, 0]; // sub rsp,136 (shadow space, GPRs, XMMs, alignment)
    const ARGUMENTS: [(u8, u8, u8); 4] = [
        (0x48, 0x4c, 0x20),
        (0x48, 0x54, 0x28),
        (0x4c, 0x44, 0x30),
        (0x4c, 0x4c, 0x38),
    ];
    for (rex, modrm, off) in ARGUMENTS {
        code.extend_from_slice(&[rex, 0x89, modrm, 0x24, off]);
    }
    for i in 0..4 {
        code.extend_from_slice(&[0x66, 0x0f, 0x7f, 0x44 + i * 8, 0x24, 0x40 + i * 16]);
    }
    code.extend_from_slice(&[0x48, 0x89, 0xc2]); // mov rdx,rax (IAT slot)
    code.extend_from_slice(&[0x48, 0x8d, 0x0d]);
    let desc = code.len();
    code.extend_from_slice(&[0; 4]); // lea rcx,descriptor
    code.push(0xe8);
    let helper = code.len();
    code.extend_from_slice(&[0; 4]);
    for i in 0..4 {
        code.extend_from_slice(&[0x66, 0x0f, 0x6f, 0x44 + i * 8, 0x24, 0x40 + i * 16]);
    }
    for (rex, modrm, off) in ARGUMENTS {
        code.extend_from_slice(&[rex, 0x8b, modrm, 0x24, off]);
    }
    code.extend_from_slice(&[0x48, 0x81, 0xc4, 0x88, 0, 0, 0, 0xff, 0xe0]); // add rsp,136; jmp rax
    (code, desc, helper)
}

/// lld-link's x86 `__tailMerge_<dll>`: keep the fastcall registers across
/// `___delayLoadHelper2@8(descriptor, slot)` and jump to what it bound.
fn tail_merge_x86() -> (Vec<u8>, usize, usize) {
    // push ecx; push edx; push eax (the slot); push offset descriptor
    let mut code = vec![0x51, 0x52, 0x50, 0x68];
    let desc = code.len();
    code.extend_from_slice(&[0; 4]);
    code.push(0xe8); // call ___delayLoadHelper2@8
    let helper = code.len();
    code.extend_from_slice(&[0; 4]);
    code.extend_from_slice(&[0x5a, 0x59, 0xff, 0xe0]); // pop edx; pop ecx; jmp eax
    (code, desc, helper)
}
