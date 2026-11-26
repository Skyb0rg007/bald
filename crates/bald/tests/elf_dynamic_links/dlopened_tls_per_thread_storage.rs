//! A dlopened library's initialized and aligned zero TLS gives each thread its
//! own storage, native or ThinLTO, under every driver.

use bald_test_support_base::elf_core::{elf_x86_64_host, output_ok};
use bald_test_support_dynamic::elf_dynamic::clang_llvmgold_path;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::{Image, PT_TLS};
use bald_test_support_host_tools::{gnu_ld, have};
use std::process::Command;

const LOADER: &str = r#"#include <dlfcn.h>
#include <pthread.h>
static long (*get)(void);
static void (*set)(long);
static pthread_barrier_t barrier;
static void *worker(void *value) {
  set((long)value);
  pthread_barrier_wait(&barrier);
  return (void *)get();
}
int main(int argc, char **argv) {
  void *library = dlopen(argv[1], RTLD_NOW);
  if (!library) return 2;
  get = (long (*)(void))dlsym(library, "get");
  set = (void (*)(long))dlsym(library, "set");
  if (get() != 17) return 3;
  pthread_barrier_init(&barrier, 0, 3);
  long values[3] = {31, 47, 59};
  pthread_t threads[3];
  for (int n = 0; n < 3; n++) pthread_create(&threads[n], 0, worker, (void *)values[n]);
  for (int n = 0; n < 3; n++) {
    void *result;
    pthread_join(threads[n], &result);
    if ((long)result != values[n]) return 4;
  }
  return get() == 17 ? 0 : 5;
}
"#;

const SOURCE: &str = "__thread long value = 17; __thread char gap[64] __attribute__((aligned(32)));\n\
                      long get(void) { return value + gap[0]; }\n\
                      void set(long v) { value = v; }\n";

#[test]
fn dlopened_tls_has_per_thread_storage() {
    if !elf_x86_64_host() || !have(&["clang"]) {
        eprintln!("skipping: needs clang on an x86-64 Linux ELF host");
        return;
    }
    if !gnu_ld().is_file() {
        eprintln!("skipping: GNU ld 2.44 is not available");
        return;
    }
    let Some(gold) = clang_llvmgold_path() else {
        eprintln!("skipping: clang's LLVMgold.so is not available");
        return;
    };
    let gold = gold.display().to_string();
    let t = AsmLinks::new();
    t.write("loader.c", LOADER);
    output_ok(
        Command::new("clang").current_dir(t.path("")).args(["loader.c", "-ldl", "-pthread", "-o", "loader"]),
        "clang",
    );
    for thin in [false, true] {
        let obj = if thin {
            t.compile("clang", "thread-thin.c", &["-fPIC", "-flto=thin"], SOURCE)
        } else {
            t.compile("clang", "thread.c", &["-fPIC"], SOURCE)
        };
        for (n, driver) in t.gnu_lld_and_bald().iter().enumerate() {
            let mut args = vec!["-shared", "-m", "elf_x86_64"];
            if thin && n % 2 == 0 {
                args.extend(["-plugin", &gold]);
            }
            args.push(&obj);
            t.link_to_ok(driver, "out", &args, false);
            let run = Command::new(t.path("loader")).arg(t.path("out")).output().unwrap();
            assert!(run.status.success(), "thin {thin} {}: {:?}", driver.display(), run.status.code());
            let image = Image::read(&t.path("out"));
            let tls: Vec<_> = image.segments.iter().filter(|segment| segment.kind == PT_TLS).collect();
            assert_eq!(tls.len(), 1, "thin {thin} {}", driver.display());
            assert!(tls[0].memsz > tls[0].filesz, "thin {thin} {}", driver.display());
            assert!(tls[0].align >= 32, "thin {thin} {}", driver.display());
        }
    }
}
