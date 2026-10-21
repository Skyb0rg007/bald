__attribute__((weak, visibility("hidden"))) extern int hdat;
__attribute__((weak)) extern int wdat;
int *hidden_address(void) { return &hdat; }
int *weak_address(void) { return &wdat; }
