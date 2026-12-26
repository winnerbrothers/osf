/* One side of a link over stdin/stdout, one hex message per line. Then 5 frames each way. Also: call <fn> args */
#include "../rust/include/osf.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint8_t in[8192], out[8192];
static void die(const char *w, int64_t e) { fprintf(stderr, "%s: %lld\n", w, (long long)e); exit(1); }
static void send_hex(const uint8_t *b, int64_t n) { for (int64_t i = 0; i < n; i++) printf("%02x", b[i]); puts(""); fflush(stdout); }
static size_t recv_hex(void) {
    static char line[20000];
    size_t n = 0;
    unsigned v;
    if (!fgets(line, sizeof line, stdin)) die("closed", 0);
    for (char *p = line; sscanf(p, "%2x", &v) == 1 && n < sizeof in; p += 2) in[n++] = (uint8_t)v;
    return n;
}
int main(int argc, char **argv) {
    if (argc != 5) return 2;
    const char *me = argv[3], *peer = argv[4];
    char text[300];
    int64_t n;
    osf_link *l = osf_link_new(!strcmp(argv[1], "connect"), argv[2], me, peer, 2000, 3600000, 0);
    if (!l) die("new", 0);
    if (!strcmp(argv[1], "connect")) {
        if ((n = osf_link_hello(l, out, sizeof out)) < 0) die("hello", n);
        send_hex(out, n);
    }
    while (!osf_link_is_open(l)) {
        size_t len = recv_hex();
        if ((n = osf_link_step(l, in, len, out, sizeof out)) < 0) die("step", n);
        if (n) send_hex(out, n);
    }
    for (int i = 0; i < 5; i++) {
        snprintf(text, sizeof text, "%s:%d", me, i);
        if ((n = osf_link_seal(l, 0, (uint8_t *)text, strlen(text), out, sizeof out)) < 0) die("seal", n);
        send_hex(out, n);
        size_t len = recv_hex();
        if ((n = osf_link_open(l, in, len, NULL, out, sizeof out)) < 0) die("open", n);
        snprintf(text, sizeof text, "%s:%d", peer, i);
        if ((size_t)n != strlen(text) || memcmp(out, text, (size_t)n)) die("text", n);
    }
    if (osf_link_open(l, in, 40, NULL, out, sizeof out) >= 0) die("replay accepted", 0);
    osf_link_free(l);
    fprintf(stderr, "ok c\n");
    return 0;
}
