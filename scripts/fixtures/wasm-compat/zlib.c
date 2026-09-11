#include "zlib.h"
#include <stdio.h>
#include <string.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "zlib check failed: %s\n", #x); return 1; } } while (0)
int main(void) {
    unsigned char input[65536], packed[70000], output[65536];
    for (unsigned i = 0; i < sizeof(input); ++i) input[i] = (i * 17 + i / 97) % 251;
    for (int level = 0; level <= 9; ++level) {
        uLongf size = sizeof(packed), restored = sizeof(output);
        CHECK(compress2(packed, &size, input, sizeof(input), level) == Z_OK);
        CHECK(uncompress(output, &restored, packed, size) == Z_OK);
        CHECK(restored == sizeof(input) && !memcmp(input, output, sizeof(input)));
        packed[size - 1] ^= 1;
        restored = sizeof(output);
        CHECK(uncompress(output, &restored, packed, size) == Z_DATA_ERROR);
    }
    const unsigned char dictionary[] = "shared compression dictionary";
    z_stream def = {0}, inf = {0};
    CHECK(deflateInit(&def, 6) == Z_OK);
    CHECK(deflateSetDictionary(&def, dictionary, sizeof(dictionary)) == Z_OK);
    def.next_in = input; def.avail_in = sizeof(input);
    def.next_out = packed; def.avail_out = sizeof(packed);
    CHECK(deflate(&def, Z_FINISH) == Z_STREAM_END);
    unsigned size = def.total_out;
    CHECK(deflateEnd(&def) == Z_OK);
    CHECK(inflateInit(&inf) == Z_OK);
    inf.next_in = packed; inf.avail_in = size;
    inf.next_out = output; inf.avail_out = sizeof(output);
    CHECK(inflate(&inf, Z_FINISH) == Z_NEED_DICT);
    CHECK(inflateSetDictionary(&inf, dictionary, sizeof(dictionary)) == Z_OK);
    CHECK(inflate(&inf, Z_FINISH) == Z_STREAM_END);
    CHECK(!memcmp(input, output, sizeof(input)));
    CHECK(inflateEnd(&inf) == Z_OK);
    gzFile file = gzopen("compat.gz", "wb"); CHECK(file);
    CHECK(gzwrite(file, input, sizeof(input)) == sizeof(input)); CHECK(gzclose(file) == Z_OK);
    file = gzopen("compat.gz", "rb"); CHECK(file);
    CHECK(gzread(file, output, sizeof(output)) == sizeof(output)); CHECK(gzclose(file) == Z_OK);
    CHECK(!memcmp(input, output, sizeof(input))); CHECK(remove("compat.gz") == 0);
    puts("zlib=ok"); return 0;
}
