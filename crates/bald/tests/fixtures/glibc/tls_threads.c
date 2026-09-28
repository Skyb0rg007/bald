#include <stdio.h>
#include <pthread.h>
int f(void);
static void *thread(void *p) { return (void *)(long)f(); }
int main(void) {
    pthread_t t; void *r; int a = f();
    pthread_create(&t, 0, thread, 0); pthread_join(t, &r);
    printf("%d %ld\n", a, (long)r);
    return 0;
}
