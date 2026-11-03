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
