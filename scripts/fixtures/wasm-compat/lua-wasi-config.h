/* Lua's tmpnam override uses an explicitly preopened working directory. */
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include <wasi/api.h>
#define LUA_TMPNAMBUFSIZE 37
static inline int bald_lua_wasi_create(char *buffer) {
    static const char hex[] = "0123456789abcdef";
    for (int attempt = 0; attempt < 16; ++attempt) {
        unsigned char random[16];
        if (__wasi_random_get(random, sizeof(random))) { errno = EIO; return -1; }
        memcpy(buffer, "lua_", 4);
        for (int i = 0; i < 16; ++i) {
            buffer[4 + 2*i] = hex[random[i] >> 4];
            buffer[5 + 2*i] = hex[random[i] & 15];
        }
        buffer[36] = 0;
        int fd = open(buffer, O_CREAT | O_EXCL | O_RDWR, 0600);
        if (fd >= 0) return fd;
        if (errno != EEXIST) return -1;
    }
    errno = EEXIST;
    return -1;
}
static inline int bald_lua_wasi_tmpnam(char *buffer) {
    int fd = bald_lua_wasi_create(buffer);
    return fd < 0 ? 1 : close(fd) != 0;
}
static inline FILE *bald_lua_wasi_tmpfile(void) {
    char name[LUA_TMPNAMBUFSIZE];
    int fd = bald_lua_wasi_create(name);
    if (fd < 0) return NULL;
    if (unlink(name)) { int error = errno; close(fd); errno = error; return NULL; }
    FILE *file = fdopen(fd, "w+b");
    if (!file) { int error = errno; close(fd); errno = error; }
    return file;
}
static inline int bald_lua_wasi_system(const char *command) {
    if (!command) return 0; /* WASI preview 1 has no shell. */
    errno = ENOSYS;
    return -1;
}
#define lua_tmpnam(buffer, error) ((error) = bald_lua_wasi_tmpnam(buffer))
#define tmpfile() bald_lua_wasi_tmpfile()
#define l_system(command) bald_lua_wasi_system(command)
