
int g(void);
void _start(void) { int r = g(); __asm__ volatile("int $0x80" :: "a"(1), "b"(r)); __builtin_unreachable(); }
