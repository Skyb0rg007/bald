Generated with GCC 12.2 and GNU ld 2.40 as independent interoperability
evidence; no libctf code was copied or translated.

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

The GNU wire-version-1 fixtures are encoded from the public historical
`ctf_header_v2_t` (40 bytes, including `cth_varoff`) and 16-bit type layouts.
`scripts/test-native-ctf-graphs.py:legacy_payload` reproduces the recursive
integer/pointer/structure/enum/array graph. GNU libctf independently accepts
`gnu-wire1-le.ctf`; `gnu-wire1-label-variable.ctf` adds a `full` label through
type 5 and a `legacy_variable` record referencing type 3. They are encoded
independently of the native writer, so they catch header-size mistakes (the
v1 header is 40 bytes, not 36).

`wire1-be-label-variable.ctf` is the corresponding fieldwise big-endian layout.
GNU 2.44 aborts in its big-endian v1 upgrade path, so the native decoder's
big-endian result is checked against the GNU-decoded little-endian graph.
