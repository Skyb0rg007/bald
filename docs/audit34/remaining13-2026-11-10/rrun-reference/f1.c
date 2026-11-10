__attribute__((noinline)) static unsigned helper(unsigned x)
{
  return x * 3u + 2u;
}
unsigned unused1(unsigned x) { return helper(x) + 1; }
