"""Check debugger lookup and safe rejection of unsupported split stacks."""
import os

from gold_semantic_support import require


def mixed_debug(c):
    """A partial symbol index must not hide another object's types from GDB."""
    # Reuse gold's C++ fixture, which deliberately has no GNU pubnames, then
    # add an unrelated object with them. This exposes partial-index behavior.
    indexed = c.compile('struct SemanticIndexed { int value; };\n'
                        'struct SemanticIndexed semantic_indexed = {42};\n',
                        flags=["-g", "-gdwarf-4", "-ggnu-pubnames"])
    for compression in [False, True]:
        image = c.replay("gdb_index_test_1", extra=[str(indexed)] +
                         (["--compress-debug-sections=zlib"] if compression else []),
                         filename="mixed-compressed" if compression else "mixed")
        c.inspect(image)
        output = c.command([os.environ.get("GDB", "gdb"), "-nx", "-q", "-batch",
                            "-iex", "set auto-load off", "-iex", "set debuginfod enabled off",
                            image, "-ex", "ptype struct SemanticIndexed", "-ex", "ptype one::c1",
                            "-ex", "ptype F_A", "-ex", "info variables c1_count"])
        for expected in ["SemanticIndexed", "one::c1", "F_A", "c1_count"]:
            require(expected in output, "debugger lost a type/variable: " + expected)
        c.observations.append({"image": image.name,
                               "gdb_index_present": any(s["name"] == ".gdb_index" for s in c.elf(image).sections),
                               "debugger": "types in indexed and unindexed objects remain discoverable"})
    c.adaptations.append("Add an unrelated -ggnu-pubnames object to the original gold debug fixture; require debugger lookup in both objects")


def split_stack(c):
    """Reject unsupported split-stack inputs instead of publishing an unsafe image."""
    for target in ["split_x86_64_1", "split_x86_64_2", "split_x86_64_3", "split_x86_64_4", "split_x86_64_r"]:
        # Gold implements rewriting, while Bald deliberately rejects the input
        # feature. Gold itself rejects malformed prologues and mixed -r.
        reject = c.side == "bald" or target in ("split_x86_64_3", "split_x86_64_r")
        result = c.replay(target, expected=None if reject else 0)
        if reject:
            require(any(word in result.lower() for word in ["split-stack", "split stack", "failed to match", "cannot mix"]),
                    "split-stack requirement not diagnosed")
    caller = c.compile('extern int nonsplit(void);\n'
                       '__attribute__((noinline)) int grow(int n) { volatile char x[1024]; x[0]=n;\n'
                       'int r=n ? grow(n-1) : nonsplit(); return r + (x[0]==127); }\n'
                       'int main(void){return grow(256)==128 ? 0 : 2;}\n',
                       name="split.c", flags=["-O0", "-fsplit-stack"])
    callee = c.compile('__attribute__((noinline)) int nonsplit(void){\n'
                       'volatile unsigned char x[131072];\n'
                       'for(int i=0;i<131072;i++)x[i]=i; return x[126]+x[1];}\n',
                       name="nonsplit.c", flags=["-O0"])
    image = c.output / "split-runtime"
    output = c.command(["gcc", "-fsplit-stack", "-B"+str(c.linker.parent)+"/",
                        caller, callee, "-o", image], expected=None if c.side == "bald" else 0)
    if c.side == "bald":
        require("split-stack objects are not supported" in output, "unsupported mixed stack link not diagnosed")
        require(not image.exists(), "unsupported split-stack link published an executable")
    else:
        c.inspect(image); c.execute(image)
    c.observations.append({"split_stacks": "implemented by gold; explicitly rejected by Bald"})
