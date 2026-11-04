extern void ext(void);
static void local(void) {}
void (*handlers[])(void) = {ext, local};
