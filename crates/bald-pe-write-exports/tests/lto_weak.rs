use bald_coff::CoffObject;
use bald_pe_write_exports::{ExportOptions, plan};
use bald_pe_write_plan::Placement;
use rustc_hash::FxHashMap;

fn weak_object(code: bool) -> Vec<u8> {
    let mut bytes = vec![0u8; 119];
    bytes[..2].copy_from_slice(&0x8664u16.to_le_bytes());
    bytes[2..4].copy_from_slice(&1u16.to_le_bytes());
    bytes[8..12].copy_from_slice(&61u32.to_le_bytes());
    bytes[12..16].copy_from_slice(&3u32.to_le_bytes());
    bytes[20..25].copy_from_slice(if code { b".text" } else { b".data" });
    bytes[36..40].copy_from_slice(&1u32.to_le_bytes());
    bytes[40..44].copy_from_slice(&60u32.to_le_bytes());
    bytes[56..60].copy_from_slice(&(if code { 0x60000020u32 } else { 0xc0000040 }).to_le_bytes());
    bytes[61] = b'f';
    bytes[77] = 105;
    bytes[78] = 1;
    bytes[79..83].copy_from_slice(&2u32.to_le_bytes());
    bytes[83..87].copy_from_slice(&3u32.to_le_bytes());
    // LLVM source weak definitions use a private matching codegen fallback;
    // an ordinary alias named `fallback` is deliberately not auto-exported.
    bytes[101..105].copy_from_slice(&4u32.to_le_bytes());
    bytes[109..111].copy_from_slice(&1i16.to_le_bytes());
    bytes[111..113].copy_from_slice(&(if code { 0x20u16 } else { 0 }).to_le_bytes());
    bytes[113] = 3;
    let fallback = b".weak.f.default\0";
    bytes[115..119].copy_from_slice(&(4u32 + fallback.len() as u32).to_le_bytes());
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
