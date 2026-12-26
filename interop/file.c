/* One side of files.py: file enc|dec KEY SOURCE TARGET */
#include "../rust/include/osf.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint8_t buf[2][OSF_FILE_CHUNK + 16], out[OSF_FILE_CHUNK + 16];
int main(int argc, char **argv) {
    if (argc != 5) return 2;
    int enc = !strcmp(argv[1], "enc"), i = 0;
    size_t size = enc ? OSF_FILE_CHUNK : OSF_FILE_CHUNK + 16, len, more;
    uint8_t head[OSF_FILE_HEAD];
    FILE *in = fopen(argv[3], "rb"), *to;
    if (!in || (!enc && fread(head, 1, sizeof head, in) != sizeof head)) return 1;
    osf_file *f = enc ? osf_file_encrypt(argv[2], head) : osf_file_decrypt(argv[2], head);
    if (!f || !(to = fopen(argv[4], "wb"))) return 1;
    if (enc) fwrite(head, 1, sizeof head, to);
    int64_t n = 0;
    for (len = fread(buf[0], 1, size, in);; len = more, i ^= 1) {
        more = len == size ? fread(buf[i ^ 1], 1, size, in) : 0;                   /* read ahead: which chunk is the last? */
        n = osf_file_chunk(f, buf[i], len, more == 0, out, sizeof out);
        if (n < 0 || fwrite(out, 1, (size_t)n, to) != (size_t)n || !more) break;
    }
    osf_file_free(f);
    if (ferror(in) || fclose(to) || n < 0) { remove(argv[4]); fprintf(stderr, "error %lld\n", (long long)n); return 1; }
    return 0;
}
