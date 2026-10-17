//! Ordinary Wasm definition selection retained independently of code bodies.
#![forbid(unsafe_code)]
pub mod selection;
use bald_relink_reuse::Key;
use bald_wasm_object::object::Object;
use bald_wasm_options::Options;
pub fn key(
    objects: &[Object<'_>],
    active: &[bool],
    opts: &Options,
    generated: &[usize],
    bitcode: impl Iterator<Item = impl AsRef<str>>,
) -> Option<[u8; 16]> {
    let mut k = Key::default();
    k.bytes(b"wasm-archive-definitions-v2");
    for flag in [
        opts.allow_multiple_definition,
        opts.no_inhibit_exec,
        opts.relocatable,
    ] {
        k.word(flag as u64);
    }
    k.word(generated.len() as u64);
    for &g in generated {
        k.word(g as u64);
    }
    let mut bitcode: Vec<_> = bitcode.map(|s| s.as_ref().to_owned()).collect();
    bitcode.sort();
    k.word(bitcode.len() as u64);
    for name in bitcode {
        k.bytes(name.as_bytes());
    }
    k.word(objects.len() as u64);
    for (o, &active) in objects.iter().zip(active) {
        k.word(active as u64);
        if !active {
            continue;
        }
        k.bytes(o.name.as_bytes());
        k.bytes(&o.type_info.section().ok()?);
        k.word(o.functions.len() as u64);
        for &f in &o.functions {
            k.word(f as u64);
        }
        k.word(o.imports.len() as u64);
        for i in &o.imports {
            k.word(i.ty as u64);
        }
        k.word(o.symbols.len() as u64);
        for s in &o.symbols {
            k.bytes(s.name.as_bytes());
            for n in [
                s.kind as u64,
                s.flags as u64,
                s.index as u64,
                (!s.undefined() && !s.local() && s.kind != 3 && o.discarded(s)) as u64,
            ] {
                k.word(n);
            }
        }
    }
    Some(k.finish())
}
