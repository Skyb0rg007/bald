__attribute__((noinline)) long churn(long *v, int n) {
    long a = 1, b = 2, c = 3, d = 4, e = 5, f = 6, g = 7, h = 8, i = 9, j = 10;
    long k = 11, l = 12, m = 13, o = 14, p = 15, q = 16, r = 17, s = 18;
    for (int t = 0; t < n; t++) {
        a += v[t] * b; b ^= c + v[t]; c += d * a; d -= e; e += f ^ g; f += h;
        g ^= i + a; h += j * b; i -= k; j += l; k ^= m; l += o; m -= p; o += q;
        p ^= r; q += s; r -= a; s += b;
        printf("");
    }
    return a + b + c + d + e + f + g + h + i + j + k + l + m + o + p + q + r + s;
}