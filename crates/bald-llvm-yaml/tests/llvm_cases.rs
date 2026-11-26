//! Every node, value and first diagnostic matches what LLVM 18's own parser
//! recorded for the same input (tests/llvm/cases.jsonl, written by
//! scripts/generate-llvm-yaml-cases.py from tests/llvm/oracle.cpp).

include!("llvm/dump.rs");

#[test]
fn walks_match_llvm() {
    let cases = include_str!("llvm/cases.jsonl");
    let mut checked = 0;
    for line in cases.lines() {
        let case: serde_json::Value = serde_json::from_str(line).unwrap();
        let (input, expected) = (case["input"].as_str().unwrap(), case["llvm"].as_str().unwrap());
        assert_eq!(dump(input), expected, "input {input:?}");
        checked += 1;
    }
    assert!(checked > 400, "only {checked} cases");
}
