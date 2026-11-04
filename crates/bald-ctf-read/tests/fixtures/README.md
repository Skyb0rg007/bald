These small fixtures were generated with the system GCC 12.2 and GNU ld 2.40,
as independent format interoperability evidence. No libctf implementation was
copied or translated.

`gcc-simple.ctf` is the `.ctf` section from:

```c
struct clash { int x; }; struct clash a;
```

Compile with `gcc -gctf -c a.c -o a.o`, then extract with
`objcopy --dump-section .ctf=gcc-simple.ctf a.o`.

`gnu-conflicts.ctf` additionally links a second translation unit containing:

```c
struct clash { double x; }; struct clash b;
```

Compile both with `-gctf`, combine using `ld -r a.o b.o -o ab.o`, then
extract `.ctf` using `objcopy --dump-section .ctf=gnu-conflicts.ctf ab.o`.
The result contains a shared parent and two conflicting child dictionaries.
Source paths in compilation-unit strings reflect the original fixture directory.

The GNU wire-version-1 fixtures are encoded from the public historical
`ctf_header_v2_t` (40 bytes, including `cth_varoff`) and 16-bit type layouts.
`scripts/test-native-ctf-graphs.py:legacy_payload` reproduces the recursive
integer/pointer/structure/enum/array graph. GNU libctf independently accepts
`gnu-wire1-le.ctf`; `gnu-wire1-label-variable.ctf` adds a `full` label through
type 5 and a `legacy_variable` record referencing type 3. Both were checked
through GNU's public type/variable APIs. They catch the former erroneous
36-byte-header assumption, rather than sharing the native writer's layout.

`wire1-be-label-variable.ctf` is the corresponding fieldwise big-endian layout.
GNU 2.44 aborts in its historical big-endian v1 upgrade path; this limitation is
isolated and recorded by the graph differential script. The native decoder's
big-endian result must match the independently GNU-decoded little-endian graph,
including labels/variables, and receives truncation/compression/budget tests.
