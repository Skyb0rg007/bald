#!/usr/bin/env bash
# Build a big-endian powerpc64 ELFv2 musl sysroot, the libc the ppc64be ELFv2
# suite links against (BALD_PPC64BE_MUSL_ROOT). musl's powerpc64 port is
# ELFv2 only, and Ubuntu's cross GCC defaults to ELFv1, so this compiles musl
# with -mabi=elfv2, 64-bit long double, and -fPIE for static-pie links.
# Ubuntu ships no ELFv2 big-endian libgcc: libc.so takes the two complex
# multiplication helpers it needs (C11 Annex G.5.1) from a stand-in. Needs
# powerpc64-linux-gnu-gcc, make and curl.
#
#   scripts/build-ppc64be-musl.sh [PREFIX]
#
# Installs PREFIX/musl-1.2.4-powerpc64 (default PREFIX /opt/bald-test) and
# prints that path. Rerunning skips a build whose libc.so already exists.
set -euo pipefail

prefix=${1:-/opt/bald-test}
musl=1.2.4
sha256=7a35eae33d5372a7c0da1188de798726f68825513b7ae3ebe97aaaa52114f039
root="$prefix/musl-$musl-powerpc64"
cc="powerpc64-linux-gnu-gcc -mabi=elfv2 -mlong-double-64"

if [ ! -e "$root/lib/libc.so" ]; then
  work=$(mktemp -d)
  trap 'rm -rf "$work"' EXIT
  # Ubuntu's archive carries the upstream release tarball unchanged.
  curl -fsSL -o "$work/musl.tar.gz" \
    "https://archive.ubuntu.com/ubuntu/pool/universe/m/musl/musl_$musl.orig.tar.gz"
  echo "$sha256  $work/musl.tar.gz" | sha256sum -c --quiet
  tar xzf "$work/musl.tar.gz" -C "$work"
  cat > "$work/complex.c" <<'EOF'
/* libgcc's __muldc3 and __mulsc3: C11 Annex G.5.1's multiplication. */
#define MUL(name, T, C, copysign, isinf, isnan)                                  \
  C name(T a, T b, T c, T d) {                                                  \
    T ac = a * c, bd = b * d, ad = a * d, bc = b * c;                           \
    T x = ac - bd, y = ad + bc;                                                 \
    if (isnan(x) && isnan(y)) {                                                 \
      int recalc = 0;                                                           \
      if (isinf(a) || isinf(b)) {                                               \
        a = copysign(isinf(a) ? 1 : 0, a);                                      \
        b = copysign(isinf(b) ? 1 : 0, b);                                      \
        if (isnan(c)) c = copysign(0, c);                                       \
        if (isnan(d)) d = copysign(0, d);                                       \
        recalc = 1;                                                             \
      }                                                                         \
      if (isinf(c) || isinf(d)) {                                               \
        c = copysign(isinf(c) ? 1 : 0, c);                                      \
        d = copysign(isinf(d) ? 1 : 0, d);                                      \
        if (isnan(a)) a = copysign(0, a);                                       \
        if (isnan(b)) b = copysign(0, b);                                       \
        recalc = 1;                                                             \
      }                                                                         \
      if (!recalc && (isinf(ac) || isinf(bd) || isinf(ad) || isinf(bc))) {      \
        if (isnan(a)) a = copysign(0, a);                                       \
        if (isnan(b)) b = copysign(0, b);                                       \
        if (isnan(c)) c = copysign(0, c);                                       \
        if (isnan(d)) d = copysign(0, d);                                       \
        recalc = 1;                                                             \
      }                                                                         \
      if (recalc) {                                                             \
        x = __builtin_inf() * (a * c - b * d);                                  \
        y = __builtin_inf() * (a * d + b * c);                                  \
      }                                                                         \
    }                                                                           \
    C z;                                                                        \
    __real__ z = x;                                                             \
    __imag__ z = y;                                                             \
    return z;                                                                   \
  }
MUL(__muldc3, double, _Complex double, __builtin_copysign, __builtin_isinf, __builtin_isnan)
MUL(__mulsc3, float, _Complex float, __builtin_copysignf, __builtin_isinf, __builtin_isnan)
EOF
  $cc -O2 -fPIC -ffreestanding -c "$work/complex.c" -o "$work/complex.o"
  powerpc64-linux-gnu-ar rcs "$work/libcomplex.a" "$work/complex.o"
  (cd "$work/musl-$musl" &&
    ./configure --target=powerpc64-linux-musl --prefix="$root" --syslibdir="$root/lib" \
      CC="$cc" CROSS_COMPILE=powerpc64-linux-gnu- CFLAGS=-fPIE >/dev/null &&
    make -j"$(nproc)" LIBCC="$work/libcomplex.a" >/dev/null &&
    make install LIBCC="$work/libcomplex.a" >/dev/null)
fi
echo "$root"
