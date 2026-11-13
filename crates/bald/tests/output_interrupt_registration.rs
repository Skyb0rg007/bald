#![cfg(target_os = "linux")]

use bald_test_support_base::elf_core::{TestDir, output_ok};
use std::os::unix::process::ExitStatusExt;
use std::process::Command;

// Inject the signal after libc has created or renamed the working file,
// before Rust can register it. The dynamic executable permits interposition.
const SHIM: &str = r#"
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
static atomic_int fired;
static void *interrupt(void *unused) {
    (void)unused;
    sigset_t signals;
    sigemptyset(&signals);
    sigaddset(&signals, SIGTERM);
    pthread_sigmask(SIG_UNBLOCK, &signals, 0);
    raise(SIGTERM);
    return 0;
}
static void inject(const char *path, const char *operation) {
    if (!strstr(path, ".bald-") || strcmp(getenv("INTERRUPT_OPERATION"), operation)) return;
    if (!strcmp(getenv("INTERRUPT_THREAD"), "same")) {
        raise(SIGTERM);
    } else {
        pthread_t thread;
        if (pthread_create(&thread, 0, interrupt, 0)) _exit(99);
        while (!atomic_load(&fired)) {}
        usleep(5000);
    }
}
int open64(const char *path, int flags, ...) {
    mode_t mode = 0;
    if ((flags & O_CREAT) || (flags & O_TMPFILE) == O_TMPFILE) {
        va_list args;
        va_start(args, flags);
        mode = va_arg(args, mode_t);
        va_end(args);
    }
    int (*real_open)(const char *, int, ...) = dlsym(RTLD_NEXT, "open64");
    int fd = real_open(path, flags, mode);
    if (fd >= 0 && (flags & O_CREAT)) inject(path, "create");
    return fd;
}
int rename(const char *from, const char *to) {
    int (*real_rename)(const char *, const char *) = dlsym(RTLD_NEXT, "rename");
    int result = real_rename(from, to);
    if (!result) inject(to, "rename");
    return result;
}

// Delay an active cleanup after its mutation guard has finished. This makes
// a small link expose a main-thread exit racing its worker's signal handler.
static _Thread_local int in_handler;
static int delay_handler;
static void (*saved_handler)(int);
static int (*real_sigaction)(int, const struct sigaction *, struct sigaction *);
static int (*real_unlink)(const char *);
__attribute__((constructor)) static void init_signal_hooks(void) {
    real_sigaction = dlsym(RTLD_NEXT, "sigaction");
    real_unlink = dlsym(RTLD_NEXT, "unlink");
    delay_handler = getenv("INTERRUPT_DELAY_HANDLER") != 0;
}
static void signal_wrapper(int signal) {
    in_handler = 1;
    atomic_store(&fired, 1);
    saved_handler(signal);
    in_handler = 0;
}
int sigaction(int signal, const struct sigaction *action, struct sigaction *old) {
    if (signal == SIGTERM && action && action->sa_handler != SIG_DFL &&
        action->sa_handler != SIG_IGN && !(action->sa_flags & SA_SIGINFO)) {
        saved_handler = action->sa_handler;
        struct sigaction wrapped = *action;
        wrapped.sa_handler = signal_wrapper;
        return real_sigaction(signal, &wrapped, old);
    }
    return real_sigaction(signal, action, old);
}
int unlink(const char *path) {
    if (in_handler && delay_handler && strstr(path, ".bald-")) {
        struct timespec delay = { .tv_nsec = 100000000 };
        syscall(SYS_nanosleep, &delay, 0);
    }
    return real_unlink(path);
}
"#;

#[test]
fn interrupts_between_working_file_mutation_and_registration_leave_no_files() {
    let mut t = TestDir::new();
    let start = t.obj("start.s", ".globl _start\n.text\n_start: mov $60, %eax\n xor %edi, %edi\n syscall\n", &[]);
    let large = t.obj("large.s", ".data\n.fill 100663296, 1, 7\n", &[]);
    let source = t.path("interrupt.c");
    let shim = t.path("interrupt.so");
    std::fs::write(&source, SHIM).unwrap();
    output_ok(
        Command::new("gcc").args(["-shared", "-fPIC", "-pthread"]).arg(&source).args(["-o"]).arg(&shim).arg("-ldl"),
        "building signal-injection shim",
    );
    let binary = std::env::var("BALD_TEST_BINARY").unwrap_or_else(|_| env!("CARGO_BIN_EXE_bald").to_owned());
    let mut failures = Vec::new();
    for big in [false, true] {
        for operation in ["create", "rename"] {
            for thread in ["same", "other"] {
                for workers in [1, 4, 8] {
                    let case = format!("{big}-{operation}-{thread}-{workers}");
                    let directory = t.path(&case);
                    std::fs::create_dir(&directory).unwrap();
                    let output = directory.join("out");
                    if operation == "rename" {
                        // Let the linker create a reusable mode under this
                        // process's umask; a hard-coded 0755 can force replacement.
                        output_ok(
                            Command::new(&binary)
                                .env("BALD_CACHE", "0")
                                .args(["--no-fork", "--threads=1", "-o"])
                                .arg(&output)
                                .arg(&start),
                            "preparing reusable output",
                        );
                    }
                    let mut command = Command::new(&binary);
                    command
                        .env("BALD_CACHE", "0")
                        .env("LD_PRELOAD", &shim)
                        .env("INTERRUPT_OPERATION", operation)
                        .env("INTERRUPT_THREAD", thread)
                        .args(["--no-fork", &format!("--threads={workers}"), "-o"])
                        .arg(&output)
                        .arg(&start);
                    if big {
                        command.arg(&large);
                    }
                    if !big && thread == "other" {
                        command.env("INTERRUPT_DELAY_HANDLER", "1");
                    }
                    let result = command.output().unwrap();
                    if result.status.signal() != Some(libc::SIGTERM) {
                        failures.push(format!("{case}: {result:?}"));
                    }
                    let leftovers: Vec<_> = std::fs::read_dir(&directory)
                        .unwrap()
                        .map(|entry| entry.unwrap().file_name())
                        .filter(|name| name.to_string_lossy().contains(".bald-"))
                        .collect();
                    if !leftovers.is_empty() {
                        failures.push(format!("{case}: {leftovers:?}"));
                    }
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
