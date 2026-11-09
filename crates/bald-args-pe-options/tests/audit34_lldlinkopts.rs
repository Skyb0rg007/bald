//! Audit 34 (LLDLINKOPTS): lld-link option files.
use bald_args_diagnostics::Diagnostics;
use bald_args_pe_options::lld::{Pending, handle};
use bald_args_state::ParseState;

/// Severity: wrong-output (spurious LNK4037 warning).
/// Reference: lld-link 23 reads `/order:@file` with `args::getLines`, which
/// trims each line and drops empty ones and those starting with `#`
/// (comments). Repro: an order file `#hot functions\nfb\n` with
/// `lld-link od.obj /order:@ord.txt`: LLD 23 is silent; bald warns
/// "/order: missing symbol: #hot functions [LNK4037]". Offender:
/// bald-args-pe-options/src/lld.rs `handle` ("order" arm keeps `#` lines).
#[test]
fn a34_lldlinkopts_10_order_file_comment_lines_are_skipped() {
    let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("a34_lldlinkopts_10_order.txt");
    std::fs::write(&path, "#hot functions\nfb\n  # indented comment\r\n\nfa\n").unwrap();
    let arg: &'static str = Box::leak(format!("/order:@{}", path.display()).into_boxed_str());
    let mut state = ParseState::default();
    let mut pending = Pending::default();
    assert!(handle(arg, &mut state, &Diagnostics::default(), &mut pending, true).unwrap());
    let order: Vec<String> = state.pe.order.iter().map(ToString::to_string).collect();
    assert_eq!(order, ["fb", "fa"]);
}
