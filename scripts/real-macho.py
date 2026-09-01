#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Link REAL macOS programs with bald, run them, and compare against Apple ld.

The synthetic corpora are all the same program written many ways: C, one
translation unit shape, no frameworks. Every bug found so far that mattered
came from linking something real instead — a program against LLVM's static
libraries turned up three link-stopping bugs (a missing `___dso_handle`, a
mach-header symbol that was emitted but not resolvable, and a thread-local
layout check stricter than the layout ld64 itself produces) in one afternoon.
This is that idea as a harness: a table of programs that use the parts of the
platform a linker actually has to get right.

What each target exercises that the fuzzers and differentials do not:

  objc          Objective-C metadata — __objc_classlist, __objc_selrefs,
                __objc_const and friends, plus a framework link. dyld and the
                ObjC runtime both walk these at load; getting a section name
                or an ordering wrong is invisible until a class fails to
                register.
  objc_cat      Categories and protocols, which add more of those sections
                and are the classic place a linker drops a list.
  swift         Swift metadata sections and libswiftCore.
  cpp_thread    std::thread + exceptions across threads: unwind tables and
                thread-locals together.
  openssl       A large C static archive (libcrypto.a) — thousands of members
                and a reachability fixpoint that has to agree with reality.
  sqlite        One huge C translation unit, the opposite input shape.
  zstd          A C archive with lots of literal/rodata.

Every target is also linked a second time THROUGH `-r`: merged with a
companion object into one relocatable object, which is then linked and run.
That is the only coverage `-r` gets against Objective-C metadata, Swift
runtime sections, thread-locals and unwind tables, and it is where the
relocation rewriting — the one part of the linker that has to get relocations
right twice — is exercised on real inputs. The oracle is the final program's
behaviour, not a byte comparison against another linker's relocatable output.

Every target is RUN, and its exit code and stdout compared against the same
program linked by the host's Apple linker. A link that "succeeds" and produces a program
that crashes is the failure mode this exists to catch — it is what the LLVM
link did.

Failures are classified, because one known bug otherwise masks every other:
a target that fails with bald's default chained fixups but passes with
`-no_fixup_chains` is reported apart from a target that fails both ways.

That split is a triage aid, NOT a claim about the cause. It was first read as
"a bug in the chained-fixups writer", and that reading is wrong: on the LLVM
link the classic build also fails once its layout shifts (adding one padding
object to it turns a working binary into a killed one). What the two modes
really differ in is the number of load commands, which moves __text by 16
bytes and moves every address with it. So "passes with -no_fixup_chains"
means "passes at that layout", not "the fixups are the problem".

KNOWN-BROKEN targets report but do not fail the run, so the harness stays
usable as a gate while a real defect stays visible. The set is empty: the
Swift metadata defect it was created for is fixed (an extern UNSIGNED
relocation was dropping its implicit addend, which cost Swift class metadata
the SWIFT_CLASS_IS_SWIFT_MASK bit).

Usage: real-macho.py [--keep] [--only NAME] [--require NAME ...]

Skips loudly off macOS, and per target when its library is not installed.
`--require` turns those environment-dependent skips into failures, so CI can
state exactly which toolchain/application lanes it promises to exercise.
"""
import argparse, os, platform, shlex, shutil, subprocess, sys, tempfile

RUST_SRC = r"""
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::thread;

thread_local! { static TLS_COUNT: std::cell::Cell<i32> = std::cell::Cell::new(0); }

#[derive(Debug)]
struct Boom(i32);
impl std::fmt::Display for Boom {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { write!(f, "boom {}", self.0) }
}
impl std::error::Error for Boom {}

fn fallible(x: i32) -> Result<i32, Box<dyn std::error::Error>> {
    if x < 0 { return Err(Box::new(Boom(x))); }
    Ok(x * 2)
}

fn main() {
    let mut m: HashMap<String, i32> = HashMap::new();
    for i in 0..100 { m.insert(format!("k{i}"), i); }
    assert_eq!(m.len(), 100);
    assert_eq!(m["k42"], 42);

    let shared = Arc::new(Mutex::new(0i32));
    let hs: Vec<_> = (0..8).map(|i| {
        let s = Arc::clone(&shared);
        thread::spawn(move || {
            TLS_COUNT.with(|c| c.set(i));
            *s.lock().unwrap() += i;
            TLS_COUNT.with(|c| c.get())
        })
    }).collect();
    let sum: i32 = hs.into_iter().map(|h| h.join().unwrap()).sum();
    assert_eq!(sum, 28);
    assert_eq!(*shared.lock().unwrap(), 28);

    assert!(fallible(-1).is_err());
    assert_eq!(fallible(21).unwrap(), 42);

    // Unwinding through Rust's own landing pads, which is the part that needs
    // __unwind_info and the personality routine to be right.
    let caught = std::panic::catch_unwind(|| { panic!("expected"); }).is_err();
    assert!(caught, "catch_unwind failed");

    println!("rust ok");
    std::process::exit(42);
}
"""

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BALD = os.environ.get("BALD", os.path.join(ROOT, "target", "release", "bald"))


def llvm_cflags():
    out = subprocess.run(["llvm-config", "--cxxflags"], capture_output=True, text=True).stdout
    # -fno-exceptions/-fno-rtti come through here; keep them, they match how
    # the libraries were built.
    return shlex.split(out.strip())


def llvm_libs():
    def cfg(*a):
        return shlex.split(
            subprocess.run(["llvm-config", *a], capture_output=True, text=True).stdout.strip()
        )
    # llvm-config --ldflags mixes DRIVER flags in with linker ones
    # (-Wl,-search_paths_first and friends); a linker invoked directly does
    # not understand driver-wrapped spellings.
    # -L/opt/homebrew/lib: llvm-config names -lzstd et al without saying where
    # Homebrew put them.
    ld = [x for x in cfg("--ldflags") if not x.startswith("-Wl,")]
    return (ld + ["-L/opt/homebrew/lib"]
            + cfg("--libs", "core", "aarch64codegen", "aarch64asmparser", "aarch64desc",
                  "aarch64info", "passes", "analysis", "target", "codegen", "--link-static")
            + cfg("--system-libs", "--link-static") + ["-lc++"])


# Targets whose failure is a KNOWN, characterised defect: reported every run
# so it cannot be forgotten, but not counted as a regression.
KNOWN_BROKEN: set = set()


def brew(pkg):
    p = f"/opt/homebrew/opt/{pkg}"
    return p if os.path.isdir(p) else None


# name -> dict(src, ext, cflags, libs, want, needs)
def targets(sdk):
    t = {}
    t["objc"] = dict(
        ext="m",
        src=r'''
#import <Foundation/Foundation.h>
@interface Greeter : NSObject
@property (nonatomic, strong) NSString *name;
- (NSString *)greet;
@end
@implementation Greeter
- (NSString *)greet { return [NSString stringWithFormat:@"hi %@", self.name]; }
@end
int main(void) {
    @autoreleasepool {
        Greeter *g = [Greeter new];
        g.name = @"world";
        NSString *s = [g greet];
        NSArray *a = @[@3, @1, @2];
        NSArray *sorted = [a sortedArrayUsingSelector:@selector(compare:)];
        printf("%s %ld\n", [s UTF8String], (long)[sorted[0] integerValue]);
        if (![s isEqualToString:@"hi world"]) return 1;
        if ([sorted[0] integerValue] != 1) return 2;
        // Class must have registered with the runtime.
        if (NSClassFromString(@"Greeter") == nil) return 3;
    }
    return 42;
}''',
        cflags=["-fobjc-arc"],
        libs=["-framework", "Foundation", "-lobjc"],
        want=42,
    )
    t["objc_cat"] = dict(
        ext="m",
        src=r'''
#import <Foundation/Foundation.h>
@protocol Doubler <NSObject>
- (NSInteger)doubled;
@end
@interface NSNumber (Twice) <Doubler>
- (NSInteger)doubled;
@end
@implementation NSNumber (Twice)
- (NSInteger)doubled { return [self integerValue] * 2; }
@end
@interface Base : NSObject @end
@implementation Base @end
@interface Base (Extra)
- (int)extra;
@end
@implementation Base (Extra)
- (int)extra { return 7; }
@end
int main(void) {
    @autoreleasepool {
        NSNumber *n = @21;
        if ([n doubled] != 42) return 1;
        Base *b = [Base new];
        if ([b extra] != 7) return 2;
        if (![n conformsToProtocol:@protocol(Doubler)]) return 3;
        printf("cat ok\n");
    }
    return 42;
}''',
        cflags=["-fobjc-arc"],
        libs=["-framework", "Foundation", "-lobjc"],
        want=42,
    )
    t["cpp_thread"] = dict(
        ext="cpp",
        src=r'''
#include <thread>
#include <vector>
#include <stdexcept>
#include <atomic>
#include <cstdio>
thread_local int tls_counter = 0;
static std::atomic<int> caught{0};
static void worker(int i) {
    tls_counter = i;
    try {
        if (i % 2) throw std::runtime_error("odd");
        if (tls_counter != i) throw std::logic_error("tls");
    } catch (const std::exception &) { caught++; }
    if (tls_counter != i) caught += 100;
}
int main() {
    std::vector<std::thread> ts;
    for (int i = 0; i < 8; i++) ts.emplace_back(worker, i);
    for (auto &t : ts) t.join();
    printf("caught=%d\n", caught.load());
    return caught.load() == 4 ? 42 : 1;
}''',
        cflags=["-std=c++17"],
        libs=["-lc++"],
        want=42,
    )
    if shutil.which("swiftc"):
        t["swift"] = dict(
            ext="swift",
            src=r'''
import Foundation
class Counter {
    var n: Int = 0
    func bump(_ by: Int) -> Int { n += by; return n }
}
protocol Describable { func describe() -> String }
extension Counter: Describable { func describe() -> String { "Counter(\(n))" } }
func run() -> Int32 {
    let c = Counter()
    _ = c.bump(20); _ = c.bump(22)
    let arr = [3, 1, 2].sorted()
    let dict = ["a": 1, "b": 2]
    guard arr == [1, 2, 3] else { return 1 }
    guard dict["b"] == 2 else { return 2 }
    guard c.describe() == "Counter(42)" else { return 3 }
    guard (c as Describable).describe() == c.describe() else { return 4 }
    print("swift ok")
    return Int32(c.n)
}
exit(run())
''',
            cflags=[],
            # Only -lswiftCore is named: everything else the runtime needs
            # arrives through the objects' LC_LINKER_OPTION autolink requests,
            # which is exactly the path this target exists to cover.
            libs=["-L/usr/lib/swift", "-lswiftCore", "-framework", "Foundation"],
            want=42,
        )
    # A genuinely large C++ link: LLVM's static libraries are ~770 MB of
    # archives and produce a ~190 MB image. Nothing else here is within two
    # orders of magnitude of that, and the bugs it found (a missing
    # ___dso_handle, a mach-header symbol that resolved nowhere, an
    # over-strict thread-local check, and __LINKEDIT's bytes leaking into
    # __bss) were all invisible at small scale.
    #
    # NOTE on the manager declaration order below: it is LLVM's documented
    # one — lam, fam, cam, mam — so that the ModuleAnalysisManager is
    # destroyed FIRST. Declared the other way round its proxy results outlive
    # the FunctionAnalysisManager they point at, which is a use-after-free in
    # the PROGRAM. That reads exactly like a linker bug (heap corruption at
    # teardown, works under one linker and not another, because the layout
    # decides whether the stale read faults) and cost a long investigation
    # here before it was recognised. If this target ever crashes in a
    # destructor, suspect this file first.
    if shutil.which("llvm-config"):
        t["llvm"] = dict(
            ext="cpp",
            src=r'''
#include "llvm/IR/LLVMContext.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Verifier.h"
#include "llvm/Support/TargetSelect.h"
#include "llvm/Passes/PassBuilder.h"
#include <cstdio>
using namespace llvm;
int main() {
    InitializeNativeTarget();
    InitializeNativeTargetAsmPrinter();
    LLVMContext ctx;
    auto m = std::make_unique<Module>("m", ctx);
    IRBuilder<> b(ctx);
    auto *fty = FunctionType::get(b.getInt32Ty(), {b.getInt32Ty()}, false);
    auto *f = Function::Create(fty, Function::ExternalLinkage, "sq", m.get());
    auto *bb = BasicBlock::Create(ctx, "e", f);
    b.SetInsertPoint(bb);
    b.CreateRet(b.CreateMul(f->getArg(0), f->getArg(0)));
    if (verifyFunction(*f)) return 1;
    LoopAnalysisManager lam;
    FunctionAnalysisManager fam;
    CGSCCAnalysisManager cam;
    ModuleAnalysisManager mam;
    PassBuilder pb;
    pb.registerModuleAnalyses(mam); pb.registerFunctionAnalyses(fam);
    pb.registerCGSCCAnalyses(cam); pb.registerLoopAnalyses(lam);
    pb.crossRegisterProxies(lam, fam, cam, mam);
    pb.buildPerModuleDefaultPipeline(OptimizationLevel::O2).run(*m, mam);
    printf("llvm ok\n");
    return 42;
}
''',
            cflags=llvm_cflags(),
            libs=llvm_libs(),
            want=42,
        )
    if shutil.which("swiftc"):
        t["swift_dynamic"] = dict(
            ext="swift",
            src=r'''
import Foundation
protocol Describable { func describe() -> String }
class Widget: Describable {
    var n: Int = 0
    func describe() -> String { "Widget(\(n))" }
}
func run() -> Int32 {
    let w = Widget(); w.n = 42
    // The dynamic cast: resolved by the runtime scanning __swift5_proto,
    // not by anything the compiler emitted a reference to.
    let any: Any = w
    guard let d = any as? Describable else { return 1 }
    guard d.describe() == "Widget(42)" else { return 2 }
    return Int32(w.n)
}
exit(run())
''',
            cflags=[],
            libs=["-L/usr/lib/swift", "-lswiftCore", "-framework", "Foundation"],
            want=42,
        )
    if brew("openssl@3") or brew("openssl"):
        p = brew("openssl@3") or brew("openssl")
        t["openssl"] = dict(
            ext="c",
            src=r'''
#include <openssl/sha.h>
#include <openssl/evp.h>
#include <string.h>
#include <stdio.h>
int main(void) {
    unsigned char md[32]; unsigned int n = 0;
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    if (!c) return 1;
    if (!EVP_DigestInit_ex(c, EVP_sha256(), NULL)) return 2;
    if (!EVP_DigestUpdate(c, "abc", 3)) return 3;
    if (!EVP_DigestFinal_ex(c, md, &n)) return 4;
    EVP_MD_CTX_free(c);
    if (n != 32) return 5;
    // SHA-256("abc") starts ba7816bf
    printf("%02x%02x%02x%02x\n", md[0], md[1], md[2], md[3]);
    return (md[0]==0xba && md[1]==0x78 && md[2]==0x16 && md[3]==0xbf) ? 42 : 6;
}''',
            cflags=[f"-I{p}/include"],
            libs=[f"{p}/lib/libcrypto.a"],
            want=42,
        )
    for name, pkg, inc, lib, src, want in [
        ("sqlite", "sqlite", "sqlite3.h", "libsqlite3.a", r'''
#include <sqlite3.h>
#include <stdio.h>
int main(void) {
    sqlite3 *db; sqlite3_stmt *st;
    if (sqlite3_open(":memory:", &db)) return 1;
    if (sqlite3_exec(db, "CREATE TABLE t(x); INSERT INTO t VALUES(41);", 0,0,0)) return 2;
    if (sqlite3_prepare_v2(db, "SELECT x+1 FROM t", -1, &st, 0)) return 3;
    if (sqlite3_step(st) != SQLITE_ROW) return 4;
    int v = sqlite3_column_int(st, 0);
    sqlite3_finalize(st); sqlite3_close(db);
    printf("v=%d\n", v);
    return v == 42 ? 42 : 5;
}''', 42),
        ("zstd", "zstd", "zstd.h", "libzstd.a", r'''
#include <zstd.h>
#include <string.h>
#include <stdio.h>
int main(void) {
    char in[256]; memset(in, 'a', sizeof in);
    char out[512], back[512];
    size_t n = ZSTD_compress(out, sizeof out, in, sizeof in, 3);
    if (ZSTD_isError(n)) return 1;
    size_t m = ZSTD_decompress(back, sizeof back, out, n);
    if (ZSTD_isError(m) || m != sizeof in) return 2;
    if (memcmp(in, back, sizeof in)) return 3;
    printf("zstd %zu->%zu\n", sizeof in, n);
    return 42;
}''', 42),
    ]:
        p = brew(pkg)
        if p and os.path.exists(f"{p}/lib/{lib}"):
            t[name] = dict(ext="c", src=src, cflags=[f"-I{p}/include"],
                           libs=[f"{p}/lib/{lib}"], want=want)
    return t


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--keep", action="store_true")
    parser.add_argument("--only")
    parser.add_argument("--require", action="append", default=[])
    args = parser.parse_args()
    keep = args.keep
    only = args.only
    required = set(args.require)
    if platform.system() != "Darwin":
        print("skipping: macOS only — these link against the system frameworks")
        print("skipping: this is a loud skip, not a pass: no real programs were linked")
        return 0
    if not os.path.exists(BALD):
        sys.exit(f"build the release binary first ({BALD} missing)")
    sdk = subprocess.run(["xcrun", "--show-sdk-path"], capture_output=True, text=True)
    if sdk.returncode != 0:
        print("skipping: no SDK (xcrun --show-sdk-path)")
        return 0
    sdk = sdk.stdout.strip()
    sdk_version = subprocess.run(
        ["xcrun", "--show-sdk-version"], capture_output=True, text=True, check=True
    ).stdout.strip()
    native_macos_version = subprocess.run(
        ["sw_vers", "-productVersion"], capture_output=True, text=True, check=True
    ).stdout.strip()
    native_macos_min = native_macos_version.split(".", 1)[0] + ".0"
    apple_ld = subprocess.run(
        ["xcrun", "--find", "ld"], capture_output=True, text=True, check=True
    ).stdout.strip()
    apple_clang = subprocess.run(
        ["xcrun", "--find", "clang"], capture_output=True, text=True, check=True
    ).stdout.strip()
    apple_clangxx = subprocess.run(
        ["xcrun", "--find", "clang++"], capture_output=True, text=True, check=True
    ).stdout.strip()
    apple_swiftc = subprocess.run(
        ["xcrun", "--find", "swiftc"], capture_output=True, text=True, check=True
    ).stdout.strip()

    work = tempfile.mkdtemp(prefix="bald-realmacho-")
    module_cache = os.path.join(work, "module-cache")
    os.makedirs(module_cache)
    os.environ.setdefault("CLANG_MODULE_CACHE_PATH", module_cache)
    os.environ.setdefault("SWIFT_MODULECACHE_PATH", module_cache)
    tgts = targets(sdk)
    available = set(tgts)
    if shutil.which("rustc"):
        available.add("rust")
    requested = required | ({only} if only else set())
    unavailable = sorted(requested - available)
    if unavailable:
        shutil.rmtree(work, ignore_errors=True)
        sys.exit(f"required real Mach-O target unavailable: {', '.join(unavailable)}")
    if only:
        tgts = {k: v for k, v in tgts.items() if k == only}
    rust_selected = shutil.which("rustc") is not None and (only is None or only == "rust")
    program_count = len(tgts) + int(rust_selected)
    program_word = "program" if program_count == 1 else "programs"
    print(
        f"== {program_count} real {program_word}, "
        "linked by bald and by Apple ld, then RUN\n"
    )

    new_bugs, chained_only, ok, known = [], [], [], []
    # rustc drives the whole link itself (it knows where its rlibs and its
    # own runtime live), so this one is staged the way selfhost.sh stages the
    # ELF self-host: a directory holding an `ld` that IS bald, handed to the
    # compiler with -B. rustc also links with `-Wl,-dead_strip`, which is how
    # the 25x size difference below shows up.
    if rust_selected:
        rd = os.path.join(work, "rust")
        os.makedirs(rd, exist_ok=True)
        stage = os.path.join(rd, "stage")
        os.makedirs(stage, exist_ok=True)
        for nm in ("ld", "ld.lld"):
            lp = os.path.join(stage, nm)
            if not os.path.exists(lp):
                os.symlink(BALD, lp)
        src = os.path.join(rd, "p.rs")
        open(src, "w").write(RUST_SRC)
        res = {}
        for label, extra in (("ref", []), ("bald", ["-C", "linker=cc", f"-C", f"link-arg=-B{stage}"])):
            out = os.path.join(rd, label)
            r = subprocess.run(["rustc", "-O", *extra, "-o", out, src],
                               capture_output=True, text=True, cwd=rd)
            if r.returncode != 0 or not os.path.exists(out):
                res[label] = ("LINKFAIL", (r.stderr or "").strip().splitlines()[-1:])
                continue
            p2 = subprocess.run([out], capture_output=True, timeout=120)
            res[label] = (p2.returncode, os.path.getsize(out))
        rr, rb = res.get("ref"), res.get("bald")
        if rr and rr[0] == 42 and rb and rb[0] == 42:
            grow = rb[1] / rr[1] if rr[1] else 0
            # SIZE IS PART OF CORRECTNESS HERE. Dead-stripping this program is
            # the only coverage for atom splitting at scale: a single missed
            # cut keeps a whole object alive, and the binary still runs, so
            # nothing else in the suite notices. The two regressions this
            # caught were worth 261 KB and 123 KB, both from ARM64_RELOC_ADDEND
            # being read as a section index. Measured 0.99x when set.
            LIMIT = 1.05
            if grow > LIMIT:
                print(f"  {'rust':12s} FAILS     bald {rb[1]/1e6:.2f} MB is {grow:.2f}x "
                      f"rustc's {rr[1]/1e6:.2f} MB, over the {LIMIT}x limit — "
                      f"something stopped being dead-stripped")
                new_bugs.append("rust-size")
                keep = True
            else:
                print(f"  {'rust':12s} OK        (exit 42; bald {rb[1]/1e6:.2f} MB vs rustc "
                      f"{rr[1]/1e6:.2f} MB = {grow:.2f}x rustc's own link)")
                ok.append("rust")
        elif rr and rr[0] != 42:
            print(f"  {'rust':12s} SKIPPED (loudly): rustc itself gives {rr[0]}, not 42")
        else:
            print(f"  {'rust':12s} FAILS     bald={rb[0] if rb else '?'} (ref {rr[0] if rr else '?'})")
            new_bugs.append("rust")
            keep = True

    for name, spec in sorted(tgts.items()):
        d = os.path.join(work, name)
        os.makedirs(d, exist_ok=True)
        src = os.path.join(d, f"p.{spec['ext']}")
        open(src, "w").write(spec["src"])
        obj = os.path.join(d, "p.o")
        if spec["ext"] == "swift":
            # Swift's back-deployment objects require compatibility archives
            # that its compiler driver normally force-loads. This direct-
            # linker harness instead compiles for the native major release;
            # C/ObjC/C++ retain the macOS 11 deployment coverage below.
            cmd = [apple_swiftc, "-sdk", sdk, "-c", src, "-o", obj]
        else:
            cc = apple_clangxx if spec["ext"] == "cpp" else apple_clang
            cmd = [cc, "-target", "arm64-apple-macos11", "-isysroot", sdk,
                   "-O1", *spec["cflags"], "-c", src, "-o", obj]
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode != 0:
            if name in required:
                print(f"  {name:12s} FAILS     required target will not compile — "
                      f"{r.stderr.splitlines()[:1]}")
                new_bugs.append(name + " (compile)")
                keep = True
            else:
                print(f"  {name:12s} SKIPPED (loudly): will not compile here — "
                      f"{r.stderr.splitlines()[:1]}")
            continue

        libdir = f"{sdk}/usr/lib"
        common = [obj, *spec["libs"], "-lSystem", "-L", libdir, "-F", f"{sdk}/System/Library/Frameworks"]

        # -r on the same program: merge it with a second object into ONE
        # relocatable object, then link THAT instead. Everything the final
        # link needs has to survive the merge — section placement, the symbol
        # table, and above all the relocations, which are rewritten rather
        # than applied and so are the only ones in the linker written twice.
        #
        # The companion object is what makes it a real test: with a single
        # input, every merged section has one contributor and nothing moves.
        # It carries code, data and a string so __text, __data and __cstring
        # each get a second contributor at a non-zero offset.
        pad_src = os.path.join(d, "pad.c")
        open(pad_src, "w").write(
            'static const char pad_s[] = "pad";\n'
            "int pad_d[3] = {1,2,3};\n"
            "int bald_pad_fn(int x){ return x + pad_d[1] + pad_s[0]; }\n"
        )
        pad_obj = os.path.join(d, "pad.o")
        partial = os.path.join(d, "partial.o")
        pr = subprocess.run([apple_clang, "-target", "arm64-apple-macos11",
                             "-isysroot", sdk, "-O1", "-c", pad_src, "-o", pad_obj],
                            capture_output=True, text=True)
        rr = subprocess.run([BALD, "--no-fork", "-r", obj, pad_obj, "-o", partial],
                            capture_output=True, text=True)
        partial_common = None
        if pr.returncode == 0 and rr.returncode == 0 and os.path.exists(partial):
            partial_common = [partial, *spec["libs"], "-lSystem", "-L", libdir,
                              "-F", f"{sdk}/System/Library/Frameworks"]
        else:
            print(f"  {name:12s} -r LINKFAIL: {(rr.stderr or pr.stderr).strip().splitlines()[:1]}")
            new_bugs.append(name + " (-r)")

        runs = {}
        min_version = native_macos_min if spec["ext"] == "swift" else "11.0"
        for label, argv in (
            ("ref", [apple_ld, "-arch", "arm64", "-platform_version", "macos",
                     min_version, sdk_version,
                     "-syslibroot", sdk, "-o", os.path.join(d, "ref"), *common]),
            ("bald", [BALD, "--no-fork", "-syslibroot", sdk, "-o", os.path.join(d, "bald"), *common]),
            # -dead_strip is where a linker most easily removes something the
            # program still needs, and Objective-C is the worst case: the
            # runtime finds classes and categories by scanning sections, so a
            # wrongly-stripped list fails silently at load rather than at link
            # time. Every target is therefore also linked WITH the flag.
            ("bald-strip", [BALD, "--no-fork", "-dead_strip", "-syslibroot", sdk,
                            "-o", os.path.join(d, "stripped"), *common]),
            ("bald-nochain", [BALD, "--no-fork", "-no_fixup_chains", "-syslibroot", sdk,
                              "-o", os.path.join(d, "nochain"), *common]),
            # The inputs are appended below, because they are the PARTIAL
            # object rather than the program's own.
            ("bald-partial", [BALD, "--no-fork", "-syslibroot", sdk,
                              "-o", os.path.join(d, "partial_exe")]),
        ):
            if label == "bald-partial":
                if partial_common is None:
                    continue
                argv = argv + partial_common
            lr = subprocess.run(argv, capture_output=True, text=True)
            out = argv[argv.index("-o") + 1]
            if lr.returncode != 0 or not os.path.exists(out):
                runs[label] = ("LINKFAIL", (lr.stderr or "").strip().splitlines()[:1])
                continue
            try:
                pr = subprocess.run([out], capture_output=True, timeout=60)
                runs[label] = (pr.returncode, pr.stdout)
            except subprocess.TimeoutExpired:
                runs[label] = ("HANG", b"")

        ref = runs["ref"]
        if ref[0] != spec["want"]:
            if name in required:
                print(f"  {name:12s} FAILS     required Apple ld reference gives {ref[0]}, "
                      f"not {spec['want']} — {ref[1]}")
                new_bugs.append(name + " (reference)")
                keep = True
            else:
                print(f"  {name:12s} SKIPPED (loudly): Apple ld itself gives {ref[0]}, "
                      f"not {spec['want']} — nothing to compare against")
            continue
        b, nc = runs["bald"], runs["bald-nochain"]
        ds = runs.get("bald-strip")
        # A known-broken target is classified before anything else, so its
        # defect is reported once rather than re-diagnosed as whichever
        # comparison happens to notice it first.
        if name in KNOWN_BROKEN and b[0] != ref[0]:
            print(f"  {name:12s} KNOWN-BROKEN  bald={b[0]!r} (ref {ref[0]}) "
                  f"— see the note at the top of this file")
            known.append(name)
            continue
        pt = runs.get("bald-partial")
        if pt and (pt[0] != ref[0] or pt[1] != ref[1]):
            print(f"  {name:12s} FAILS     -r changed behaviour: {pt[0]!r} (ref {ref[0]})")
            new_bugs.append(name + " (-r)")
            keep = True
            continue
        if ds and (ds[0] != ref[0] or ds[1] != ref[1]):
            print(f"  {name:12s} FAILS     -dead_strip changed behaviour: {ds[0]!r} (ref {ref[0]})")
            new_bugs.append(name + " (-dead_strip)")
            keep = True
            continue
        if b[0] == ref[0] and b[1] == ref[1]:
            print(f"  {name:12s} OK        (exit {ref[0]})")
            ok.append(name)
        elif nc[0] == ref[0] and nc[1] == ref[1]:
            print(f"  {name:12s} CHAINED   default={b[0]!r} but -no_fixup_chains is correct"
                  f" — layout-sensitive; see the note at the top")
            chained_only.append(name)
        else:
            print(f"  {name:12s} FAILS     default={b[0]!r} nochain={nc[0]!r} (ref {ref[0]})")
            for lbl in ("bald", "bald-nochain"):
                if runs[lbl][0] == "LINKFAIL":
                    print(f"                 {lbl}: {runs[lbl][1]}")
            new_bugs.append(name)
            keep = True

    print(f"\n{len(ok)} correct, {len(chained_only)} correct only with -no_fixup_chains, "
          f"{len(new_bugs)} failing both ways, {len(known)} known-broken")
    if chained_only:
        print(f"  chained-fixups only: {', '.join(chained_only)}")
    if new_bugs:
        print(f"  NEW: {', '.join(new_bugs)}   inputs kept in {work}")
    if not keep:
        shutil.rmtree(work, ignore_errors=True)
    else:
        print(f"  inputs kept in {work}")
    return 1 if new_bugs else 0


if __name__ == "__main__":
    sys.exit(main())
