//! Expected spellings are what `ld64.lld` 23 prints
//! (`ld64.lld -demangle ... undefined symbol: <name>`).
use bald_macho_names::diagnostic_symbol;

/// ld64.lld drops the Mach-O `_` and prints `llvm::demangle`'s
/// spelling: `4096ul`, `>>`, ` (.cold)`, Rust v0 names, empty packs elided.
#[test]
fn diagnostic_symbols_use_llvm_spellings() {
    for (name, expected) in [
        (
            "__ZN4llvm20BumpPtrAllocatorImplINS_15MallocAllocatorELm4096ELm4096ELm128EE8AllocateEmNS_5AlignE",
            "llvm::BumpPtrAllocatorImpl<llvm::MallocAllocator, 4096ul, 4096ul, 128ul>::Allocate(unsigned long, llvm::Align)",
        ),
        ("__ZNSt6vectorIiSaIiEE9push_backERKi", "std::vector<int, std::allocator<int>>::push_back(int const&)"),
        (
            "__ZN4llvm22MustExecutePrinterPass3runERNS_8FunctionERNS_15AnalysisManagerIS1_JEEE",
            "llvm::MustExecutePrinterPass::run(llvm::Function&, llvm::AnalysisManager<llvm::Function>&)",
        ),
        ("__Z1fv.cold", "f() (.cold)"),
        ("__RNvCs1234_7mycrate3foo", "mycrate::foo"),
        ("__Z3barv", "bar()"),
    ] {
        assert_eq!(diagnostic_symbol(name.as_bytes(), true), expected, "{name}");
    }
}

/// ld64.lld's `maybeDemangleSymbol` strips the leading `_` before
/// calling `llvm::demangle`, which hands back its input unchanged when it
/// cannot demangle it, so `-demangle` prints `undefined symbol: foo` for
/// `_foo` and `__Z3foov_block_invoke` for `___Z3foov_block_invoke`.
#[test]
fn diagnostic_symbols_drop_the_underscore_when_demangling() {
    assert_eq!(diagnostic_symbol(b"_foo", true), "foo");
    assert_eq!(diagnostic_symbol(b"___Z3foov_block_invoke", true), "__Z3foov_block_invoke");
    assert_eq!(diagnostic_symbol(b"_foo", false), "_foo");
}
