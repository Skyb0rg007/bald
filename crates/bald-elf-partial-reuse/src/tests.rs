use super::{adjustment, dependencies, rewrite};
use bald_elf_abi::Rela;

fn proof(source: Rela, offset: u64, target: Option<(u32, i64)>, got2: i64) -> Option<[u8; 16]> {
    adjustment(target, got2)
        .ok()
        .map(|target| dependencies(source, offset, target))
}
fn result(
    source: Rela,
    offset: u64,
    target: Option<(u32, i64)>,
    got2: i64,
) -> Result<Vec<u8>, String> {
    rewrite(source, offset, target, got2, None)
        .map(|r| bytemuck::bytes_of(&r).to_vec())
        .map_err(|e| e.to_string())
}
#[test]
fn physical_symbol_and_offset_coordinates_are_not_dependencies() {
    let a = Rela {
        r_offset: 8,
        r_info: (3 << 32) | 1,
        r_addend: 17,
    };
    let b = Rela {
        r_offset: 88,
        r_info: (999 << 32) | 1,
        ..a
    };
    assert_eq!(
        proof(a, 100, Some((2, 4)), 9),
        proof(b, 100, Some((2, 9)), 4)
    );
    assert_eq!(
        result(a, 100, Some((2, 4)), 9),
        result(b, 100, Some((2, 9)), 4)
    );
}
#[test]
fn discarded_records_ignore_unused_operands_but_not_the_output_offset() {
    let a = Rela {
        r_offset: 8,
        r_info: 17,
        r_addend: i64::MAX,
    };
    let b = Rela {
        r_offset: 88,
        r_info: u64::MAX,
        r_addend: i64::MIN,
    };
    assert_eq!(proof(a, 9, None, i64::MAX), proof(b, 9, None, i64::MIN));
    assert_eq!(result(a, 9, None, i64::MAX), result(b, 9, None, i64::MIN));
    assert_ne!(proof(a, 9, None, 0), proof(a, 10, None, 0));
}
#[test]
fn checked_intermediate_overflow_cannot_replay_a_wrapped_success() {
    let a = Rela {
        r_offset: 8,
        r_info: 1,
        r_addend: -1,
    };
    assert!(result(a, 9, Some((3, i64::MAX)), 1).is_err());
    assert!(proof(a, 9, Some((3, i64::MAX)), 1).is_none());
    assert!(result(a, 9, Some((3, i64::MIN)), 0).is_err());
    assert!(result(a, 9, Some((3, i64::MAX)), 0).is_ok());
}
#[test]
fn equal_proofs_preserve_records_and_current_errors_at_integer_boundaries() {
    let values = [i64::MIN, i64::MIN + 1, -1, 0, 1, i64::MAX - 1, i64::MAX];
    let mut seen = std::collections::HashMap::new();
    for addend in values {
        for extra in values {
            for got2 in values {
                for symbol in [None, Some(0), Some(9)] {
                    for rtype in [0, 1, 18, u32::MAX] {
                        let source = Rela {
                            r_offset: 88,
                            r_info: (17 << 32) | u64::from(rtype),
                            r_addend: addend,
                        };
                        let target = symbol.map(|symbol| (symbol, extra));
                        let result = result(source, 111, target, got2);
                        if let Some(key) = proof(source, 111, target, got2) {
                            if let Some(old) = seen.insert(key, result.clone()) {
                                assert_eq!(old, result);
                            }
                        } else {
                            assert!(result.is_err());
                        }
                    }
                }
            }
        }
    }
}
