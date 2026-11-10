__attribute__((noinline)) static unsigned helper(unsigned x) { return x * 7u + 1u; }
int main(int argc, char **argv) { (void)argv; return (int)helper((unsigned)argc); }
