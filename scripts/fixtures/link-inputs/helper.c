
int counter = 1;
static int scratch[64];
__attribute__((weak)) int weak_value = 5;
double scale = 2.5;
int helper(int x) { scratch[x & 63] += x; return x * (int)scale + weak_value + scratch[1]; }
