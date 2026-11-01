mod reference;
use bald_input_script::ImplicitScript;
use bald_script_expr::{Assign, AssignId, Expr};
use bald_script_sections::{Command, Sections};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

struct Counter;
static ACTIVE: AtomicBool = AtomicBool::new(false);
static ALLOCS: AtomicUsize = AtomicUsize::new(0);
static REALLOCS: AtomicUsize = AtomicUsize::new(0);
// SAFETY: all allocation operations delegate unchanged to System. Counting
// touches only atomics, and never allocates or changes returned pointers.
unsafe impl GlobalAlloc for Counter {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if ACTIVE.load(Ordering::Relaxed) {
            ALLOCS.fetch_add(1, Ordering::Relaxed);
        }
        // SAFETY: the caller supplied a valid allocation layout.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: ptr and layout come from this delegating allocator.
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        if ACTIVE.load(Ordering::Relaxed) {
            REALLOCS.fetch_add(1, Ordering::Relaxed);
        }
        // SAFETY: the caller supplies a live allocation and valid new size.
        unsafe { System.realloc(ptr, layout, size) }
    }
}
#[global_allocator]
static ALLOCATOR: Counter = Counter;
fn count(f: impl FnOnce()) -> (usize, usize) {
    ALLOCS.store(0, Ordering::Relaxed);
    REALLOCS.store(0, Ordering::Relaxed);
    ACTIVE.store(true, Ordering::Relaxed);
    f();
    ACTIVE.store(false, Ordering::Relaxed);
    (
        ALLOCS.load(Ordering::Relaxed),
        REALLOCS.load(Ordering::Relaxed),
    )
}
fn main() {
    // A standalone harness avoids counting test-runner allocations on other
    // threads. Fixture construction, cloning, printing and drops are uncounted.
    let wrap = vec!["foo".to_owned()];
    for shape in ["num", "leaf", "unary", "wide"] {
        let mut base = Sections::default();
        for i in 0..4096 {
            let leaf = || Expr::Sym("other".into());
            let expr = match shape {
                "num" => Expr::Num(42),
                "leaf" => leaf(),
                "unary" => Expr::Neg(Box::new(leaf())),
                _ => Expr::Cond(Box::new(leaf()), Box::new(leaf()), Box::new(leaf())),
            };
            base.edit_commands(|commands| {
                commands.push(Command::Assign(Assign {
                    wrapped_name: None,
                    id: AssignId::from_u32(i),
                    name: format!("out{i}").into(),
                    expr,
                    overlay_boundary: false,
                    provide: false,
                    hidden: false,
                }))
            });
        }
        let mut candidate = base.clone();
        let before = count(|| reference::rename_references(Some(&mut base), &mut [], &wrap));
        let after =
            count(|| bald_script_wrap::rename_references(Some(&mut candidate), &mut [], &wrap));
        assert!(before.0 > 4096);
        assert!(after.0 <= 2, "{shape}: {after:?}");
        assert_eq!(after.1, 0);
        assert_eq!(format!("{base:?}"), format!("{candidate:?}"));
        println!(
            "{{\"mode\":\"explicit\",\"shape\":\"{shape}\",\"before_alloc\":{},\"before_realloc\":{},\"after_alloc\":{},\"after_realloc\":{}}}",
            before.0, before.1, after.0, after.1
        );
        let assignments = base
            .commands()
            .iter()
            .filter_map(|c| match c {
                Command::Assign(a) => Some(a.clone()),
                Command::Output(_) | Command::Discard(_) | Command::Assert(..) => None,
            })
            .collect();
        let mut implicit = ImplicitScript {
            assignments,
            sections: Some(base),
            ..Default::default()
        };
        let mut implicit_candidate = ImplicitScript {
            assignments: implicit.assignments.clone(),
            sections: implicit.sections.clone(),
            ..Default::default()
        };
        let before = count(|| reference::rename_implicit(&mut implicit, &wrap));
        let after = count(|| bald_script_wrap::rename_implicit(&mut implicit_candidate, &wrap));
        assert!(before.0 > 8192);
        assert!(after.0 <= 2, "implicit {shape}: {after:?}");
        assert_eq!(after.1, 0);
        assert_eq!(
            format!("{:?}", (&implicit.assignments, &implicit.sections)),
            format!(
                "{:?}",
                (
                    &implicit_candidate.assignments,
                    &implicit_candidate.sections
                )
            )
        );
        println!(
            "{{\"mode\":\"implicit\",\"shape\":\"{shape}\",\"before_alloc\":{},\"before_realloc\":{},\"after_alloc\":{},\"after_realloc\":{}}}",
            before.0, before.1, after.0, after.1
        );
    }
}
