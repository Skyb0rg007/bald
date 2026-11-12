__attribute__((noinline)) int new_private_to_the_edit(void) { return 99; }
int other(void) { return new_private_to_the_edit() + 7; }
