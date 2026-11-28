use bald_binary_read::endian::{ByteOrder, Le};
use bald_coff::CoffObject;
use bald_pe_write_exports::{ExportOptions, plan};
use bald_pe_write_plan::Placement;
use rustc_hash::FxHashMap;

fn weak_object(code: bool) -> Vec<u8> {
    let mut bytes = vec![0u8; 119];
    Le::put_at::<u16>(&mut bytes, 0, 0x8664u16);
    Le::put_at(&mut bytes, 2, 1u16);
    Le::put_at(&mut bytes, 8, 61u32);
    Le::put_at(&mut bytes, 12, 3u32);
    bytes[20..25].copy_from_slice(if code { b".text" } else { b".data" });
    Le::put_at(&mut bytes, 36, 1u32);
    Le::put_at(&mut bytes, 40, 60u32);
    Le::put_at::<u32>(&mut bytes, 56, if code { 0x60000020u32 } else { 0xc0000040 });
    bytes[61] = b'f';
    bytes[77] = 105;
    bytes[78] = 1;
    Le::put_at(&mut bytes, 79, 2u32);
    Le::put_at(&mut bytes, 83, 3u32);
    // LLVM source weak definitions use a private matching codegen fallback;
    // an ordinary alias named `fallback` is deliberately not auto-exported.
    Le::put_at(&mut bytes, 101, 4u32);
    Le::put_at(&mut bytes, 109, 1i16);
    Le::put_at::<u16>(&mut bytes, 111, if code { 0x20u16 } else { 0 });
    bytes[113] = 3;
    let fallback = b".weak.f.default\0";
    Le::put_at(&mut bytes, 115, 4u32 + fallback.len() as u32);
    bytes.extend_from_slice(fallback);
    bytes
}

#[test]
fn only_lld_codegen_weak_definitions_are_auto_exported_with_the_fallback_type() {
    for code in [false, true] {
        let bytes = weak_object(code);
        for generated in [false, true] {
            for lld in [false, true] {
                for dropped in [false, true] {
                    let mut object = CoffObject::parse("input.obj", &bytes).unwrap();
                    object.lto_generated = generated;
                    let options = ExportOptions {
                        requests: &[],
                        all_symbols: true,
                        filter: bald_pe_auto_export::filter::AutoExportFilter { lld, ..Default::default() },
                        dll_name: b"test.dll",
                        stdcall: Default::default(),
                    };
                    let result = plan(
                        &[object],
                        &[vec![Placement { dropped, ..Default::default() }]],
                        &FxHashMap::default(),
                        options,
                        false,
                        vec![],
                        false,
                    )
                    .unwrap();
                    if generated && lld && !dropped {
                        assert_eq!(result.requests.len(), 1);
                        assert_eq!(result.requests[0].name.as_slice(), b"f");
                        assert_eq!(result.requests[0].data, !code);
                    } else {
                        assert!(result.requests.is_empty());
                    }
                }
            }
        }
    }
}
