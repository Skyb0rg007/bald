use bald_pe_import::{Needed, delay};

#[test]
fn arm64_resolvers_have_shared_full_unwind_and_tracked_exception_rows() {
    for guard_cf in [false, true] {
        for imports in [1, 2, 7, 32] {
            let needed: Vec<_> = (0..imports)
                .map(|i| Needed {
                    dll: format!("library{}.dll", i % 2).into(),
                    symbol: format!("symbol{i}").into(),
                    name: format!("export{i}").into(),
                    hint: i as u16,
                    by_ordinal: i % 3 == 0,
                })
                .collect();
            let plan = delay::plan_with_guard(&needed, true, false, guard_cf).unwrap();
            let output = delay::write(&plan, (0x1000, 0x3000), 0x5000, 0x7000, 0x140000000, 0x9000).unwrap();
            let resolvers: Vec<_> =
                plan.code_symbols().into_iter().filter(|(name, _)| name.starts_with("__tailMerge_")).collect();
            assert_eq!(output.pdata.len(), resolvers.len() * 8);
            assert_eq!(plan.unwind_size(), 16);
            assert_eq!(output.xdata.len(), 16);
            assert_eq!(plan.code_chunks().pdata, (0..resolvers.len()).map(|i| (i as u64 * 8, 8)).collect::<Vec<_>>());
            for (row, (_, start)) in output.pdata.chunks_exact(8).zip(resolvers) {
                assert_eq!(u32::from_le_bytes(row[..4].try_into().unwrap()) as u64, 0x5000 + start);
                assert_eq!(u32::from_le_bytes(row[4..].try_into().unwrap()), 0x7000);
                let code = &output.text[start as usize..start as usize + 116];
                let words: Vec<_> =
                    code.chunks_exact(4).map(|word| u32::from_le_bytes(word.try_into().unwrap())).collect();
                assert_eq!(&words[..2], &[0xa9b27bfd, 0x910003fd]); // 224-byte FP/LR frame; establish FP.
                assert_eq!(words[6], 0xf9002be8); // Preserve indirect-result register x8.
                assert_eq!(words[22], 0xf9402be8);
                assert_eq!(&words[27..], &[0xa8ce7bfd, 0xd61f0200]); // Restore frame; tail branch.
            }
            // Decode the Windows ARM64 full-xdata format, independently of the emitter.
            let header = u32::from_le_bytes(output.xdata[..4].try_into().unwrap());
            assert_eq!((header & 0x3ffff) * 4, 116);
            assert_eq!((header >> 18) & 0xf, 0); // Version 0; no handler; explicit epilogue scopes.
            assert_eq!((header >> 22) & 0x1f, 1);
            assert_eq!(header >> 27, 2); // Eight bytes of unwind code.
            let epilogue = u32::from_le_bytes(output.xdata[4..8].try_into().unwrap());
            assert_eq!(epilogue & 0x3ffff, 27);
            assert_eq!((epilogue >> 18) & 0xf, 0);
            assert_eq!(epilogue >> 22, 3);
            let code = &output.xdata[8..];
            assert_eq!(code[0], 0xe1); // Set SP from FP when unwinding the body.
            assert!((0x80..=0xbf).contains(&code[1]));
            assert_eq!((u32::from(code[1] & 0x3f) + 1) * 8, 224);
            assert_eq!(code[2], 0xe4); // End prologue unwind.
            assert_eq!(code[3], code[1]); // Epilogue restores FP/LR and releases the same frame.
            assert_eq!(code[4..6], [0xe3, 0xe4]); // Account for tail branch; end.
            assert!(code[6..].iter().all(|&opcode| opcode == 0xe3));
        }
    }
}
