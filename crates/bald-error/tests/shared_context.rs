use anyhow::{Context, Error};
use bald_error::implementation::{
    anyhow_context, anyhow_context_message, integer_context, integer_context_message, io_context,
    io_context_message,
};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Counts {
    allocations: usize,
    reallocations: usize,
    deallocations: usize,
    bytes: usize,
}
thread_local! {
    static ACTIVE: Cell<bool> = const { Cell::new(false) };
    static COUNTS: Cell<Counts> = const { Cell::new(Counts {
        allocations: 0, reallocations: 0, deallocations: 0, bytes: 0,
    }) };
}
fn record(update: impl FnOnce(&mut Counts)) {
    if ACTIVE.try_with(Cell::get).unwrap_or(false) {
        let _ = COUNTS.try_with(|cell| {
            let mut counts = cell.get();
            update(&mut counts);
            cell.set(counts);
        });
    }
}
struct Allocator;
// SAFETY: every operation forwards its original allocation and layout to System.
unsafe impl GlobalAlloc for Allocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record(|c| {
            c.allocations += 1;
            c.bytes += layout.size();
        });
        // SAFETY: the caller supplies a valid allocation layout.
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record(|c| {
            c.allocations += 1;
            c.bytes += layout.size();
        });
        // SAFETY: the caller supplies a valid allocation layout.
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        record(|c| c.deallocations += 1);
        // SAFETY: the caller supplies the original pointer and layout.
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        record(|c| {
            c.reallocations += 1;
            c.bytes += new_size;
        });
        // SAFETY: the caller supplies the original allocation and requested size.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}
#[global_allocator]
static ALLOCATOR: Allocator = Allocator;

#[derive(Debug)]
struct Witness(u32);
impl std::fmt::Display for Witness {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "typed witness {}", self.0)
    }
}
impl std::error::Error for Witness {}
fn io_source() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::PermissionDenied, Witness(42))
}
fn anyhow_source() -> Error {
    Error::new(Witness(42)).context("inner context")
}
fn compare(original: Error, shared: Error, owned: bool, io: bool) {
    assert_eq!(original.to_string(), shared.to_string());
    assert_eq!(format!("{original:#}"), format!("{shared:#}"));
    assert_eq!(
        original
            .chain()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        shared.chain().map(ToString::to_string).collect::<Vec<_>>()
    );
    for error in [&original, &shared] {
        if owned {
            assert_eq!(error.downcast_ref::<String>().unwrap(), "outer context");
        } else {
            assert_eq!(
                *error.downcast_ref::<&'static str>().unwrap(),
                "outer context"
            );
        }
        if io {
            let source = error.downcast_ref::<std::io::Error>().unwrap();
            assert_eq!(source.kind(), std::io::ErrorKind::PermissionDenied);
            assert_eq!(
                source
                    .get_ref()
                    .unwrap()
                    .downcast_ref::<Witness>()
                    .unwrap()
                    .0,
                42
            );
        } else {
            assert_eq!(error.downcast_ref::<Witness>().unwrap().0, 42);
        }
    }
}
#[test]
fn typed_sources_context_payloads_and_display_match() {
    compare(
        Err::<(), _>(io_source())
            .context("outer context")
            .unwrap_err(),
        io_context(io_source(), "outer context"),
        false,
        true,
    );
    compare(
        Err::<(), _>(io_source())
            .context(String::from("outer context"))
            .unwrap_err(),
        io_context_message(io_source(), String::from("outer context")),
        true,
        true,
    );
    compare(
        Err::<(), _>(anyhow_source())
            .context("outer context")
            .unwrap_err(),
        anyhow_context(anyhow_source(), "outer context"),
        false,
        false,
    );
    compare(
        Err::<(), _>(anyhow_source())
            .context(String::from("outer context"))
            .unwrap_err(),
        anyhow_context_message(anyhow_source(), String::from("outer context")),
        true,
        false,
    );
}
#[test]
fn structured_categories_survive_anyhow_context() {
    let error = anyhow_context_message(bald_error::unsupported("inner"), String::from("outer"));
    let categorized = bald_error::categorize(bald_error::ErrorKind::MalformedInput, error);
    assert_eq!(
        bald_error::kind(&categorized),
        bald_error::ErrorKind::UnsupportedFeature
    );
}
fn counted(make: impl FnOnce() -> Error) -> (Error, Counts) {
    COUNTS.with(|c| c.set(Counts::default()));
    ACTIVE.with(|c| c.set(true));
    let error = make();
    ACTIVE.with(|c| c.set(false));
    (error, COUNTS.with(Cell::get))
}
#[test]
fn allocation_counts_match_original_constructors() {
    // Disable backtrace collection only in the isolated probe process, without
    // changing this process's environment while other tests can be running.
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "allocation_probe_child",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("BALD_CONTEXT_ALLOCATION_PROBE", "1")
        .env("RUST_LIB_BACKTRACE", "0")
        .status()
        .unwrap();
    assert!(status.success());
}
#[test]
fn allocation_probe_child() {
    if std::env::var_os("BALD_CONTEXT_ALLOCATION_PROBE").is_none() {
        return;
    }
    drop(Err::<(), _>(io_source()).context("warm").unwrap_err());
    let a = io_source();
    let b = io_source();
    check_allocation(
        "io/literal",
        || Err::<(), _>(a).context("outer context").unwrap_err(),
        || io_context(b, "outer context"),
    );
    let a = io_source();
    let b = io_source();
    let am = String::from("outer context");
    let bm = am.clone();
    check_allocation(
        "io/owned",
        || Err::<(), _>(a).context(am).unwrap_err(),
        || io_context_message(b, bm),
    );
    let a = anyhow_source();
    let b = anyhow_source();
    check_allocation(
        "anyhow/literal",
        || Err::<(), _>(a).context("outer context").unwrap_err(),
        || anyhow_context(b, "outer context"),
    );
    let a = anyhow_source();
    let b = anyhow_source();
    let am = String::from("outer context");
    let bm = am.clone();
    check_allocation(
        "anyhow/owned",
        || Err::<(), _>(a).context(am).unwrap_err(),
        || anyhow_context_message(b, bm),
    );
    let a = u8::try_from(u16::MAX).unwrap_err();
    let b = a;
    check_allocation(
        "integer/literal",
        || Err::<(), _>(a).context("outer context").unwrap_err(),
        || integer_context(b, "outer context"),
    );
    let a = u8::try_from(u16::MAX).unwrap_err();
    let b = a;
    let am = String::from("outer context");
    let bm = am.clone();
    check_allocation(
        "integer/owned",
        || Err::<(), _>(a).context(am).unwrap_err(),
        || integer_context_message(b, bm),
    );
}
fn check_allocation(name: &str, original: impl FnOnce() -> Error, shared: impl FnOnce() -> Error) {
    let (a, before) = counted(original);
    let (b, after) = counted(shared);
    assert_eq!(
        before, after,
        "{name}: extra allocation or changed allocation size"
    );
    assert_eq!(
        before.allocations, 1,
        "{name}: context must allocate exactly once"
    );
    assert_eq!(before.reallocations, 0);
    assert_eq!(before.deallocations, 0);
    assert_eq!(format!("{a:#}"), format!("{b:#}"));
    println!("{name}: original={before:?}, shared={after:?}");
}
