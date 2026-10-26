use bald_version_script_lex::{
    implicit::valid_gnu_version_bytes, tokenize_bytes_for, tokenize_gnu_implicit,
};
fn main() {
    let arguments: Vec<_> = std::env::args().collect();
    let input = std::fs::read(&arguments[2]).unwrap();
    for _ in 0..100 {
        let input = std::hint::black_box(&input);
        let tokens = match arguments[1].as_str() {
            "ordinary" => tokenize_bytes_for(input, false).unwrap(),
            "guarded" => {
                assert!(valid_gnu_version_bytes(input));
                tokenize_bytes_for(input, false).unwrap()
            }
            "fused" => tokenize_gnu_implicit(input).unwrap(),
            _ => panic!("unknown mode"),
        };
        std::hint::black_box(tokens);
    }
}
