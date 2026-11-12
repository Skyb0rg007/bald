#include <stdio.h>
extern char image_end[], _end[];
char buffer[300];
int main(void) { buffer[1] = 1; printf("end_minus_marker=%ld\n", (long)(_end - image_end)); return 0; }
