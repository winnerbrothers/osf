/* Storage planet: store pack|own|visit KEY FILE. See store.py. The hash comes from sha256sum,
   because the C API has no hash function. */
#define _POSIX_C_SOURCE 200809L
#include "../rust/include/osf.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SIZE 2500000
static uint8_t data[SIZE], in[8192], out[8192], sealed[(1 << 20) + 16];
static void die(const char *w, int64_t e) { fprintf(stderr, "%s: %lld\n", w, (long long)e); exit(1); }
static int64_t ok(const char *w, int64_t n) { if (n < 0) die(w, n); return n; }
static void send_hex(int64_t n) { for (int64_t i = 0; i < n; i++) printf("%02x", out[i]); puts(""); fflush(stdout); }
static size_t recv_hex(void) {
    static char line[20000];
    size_t n = 0;
    unsigned v;
    if (!fgets(line, sizeof line, stdin)) die("closed", 0);
    for (char *p = line; sscanf(p, "%2x", &v) == 1 && n < sizeof in; p += 2) in[n++] = (uint8_t)v;
    return n;
}
static void hash(const char *path, const char *role) {                       /* prints "ok <SHA-256>" on stderr */
    char name[4096], cmd[9000], line[80];
    FILE *f;
    snprintf(name, sizeof name, "%s.%s", path, role);
    if (!(f = fopen(name, "wb")) || fwrite(data, 1, SIZE, f) != SIZE || fclose(f)) die("write", 0);
    snprintf(cmd, sizeof cmd, "sha256sum '%s'", name);
    if (!(f = popen(cmd, "r")) || !fgets(line, 65, f)) die("sha256sum", 0);
    pclose(f); remove(name);
    fprintf(stderr, "ok %s\n", line);
}
int main(int argc, char **argv) {
    if (argc != 4) return 2;
    const char *key = argv[2], *acts[] = {OSF_STORAGE_ACT};
    char saved[4096], text[OSF_STORAGE_SAVE_SIZE(2)];
    int pack = !strcmp(argv[1], "pack"), own = !strcmp(argv[1], "own");
    snprintf(saved, sizeof saved, "%s.planet", argv[3]);
    FILE *f = NULL, *g;
    if (pack) {
        if (!(f = fopen("/dev/urandom", "rb")) || fread(data, 1, SIZE, f) != SIZE) die("random", 0);
        fclose(f);
        osf_storage *p = osf_storage_new(SIZE, 60000, "ET");
        if (!p || !(f = fopen(argv[3], "wb"))) die("new", 0);
        fwrite(out, 1, (size_t)ok("head", osf_storage_head(p, out, sizeof out)), f);
        for (size_t at = 0; at < SIZE; at += OSF_PIECE) {
            size_t len = SIZE - at < OSF_PIECE ? SIZE - at : OSF_PIECE;
            fwrite(sealed, 1, (size_t)ok("pack", osf_storage_pack(p, data + at, len, at + len == SIZE, sealed, sizeof sealed)), f);
        }
        ok("save", osf_storage_save(p, key, text, sizeof text));
        if (fclose(f) || !(g = fopen(saved, "w")) || fputs(text, g) < 0 || fclose(g)) die("write", 0);
        osf_storage_free(p);
        hash(argv[3], argv[1]);
        return 0;
    }
    osf_storage *p = NULL;
    osf_visitor *v = NULL;
    osf_meeting *m;
    if (own) {
        if (!(g = fopen(saved, "r")) || !fgets(text, sizeof text, g) || fclose(g) || !(p = osf_storage_load(key, text))) die("load", 0);
        m = osf_meeting_accept(key, "이순신", "ET", acts, 1, 2000, 3600000, 0, 60000);
    } else {
        if (!(f = fopen(argv[3], "rb")) || fread(out, 1, OSF_STORAGE_HEAD, f) != OSF_STORAGE_HEAD || fseek(f, 0, SEEK_END)) die("file", 0);
        if (!(v = osf_visitor_open(out, OSF_STORAGE_HEAD, (uint64_t)ftell(f)))) die("open", 0);
        m = osf_visitor_meeting(v, key, "ET", "이순신", 2000, 3600000, 0, 60000);
    }
    if (!m) die("meeting", 0);
    if (!own) send_hex(ok("start", osf_meeting_start(m, out, sizeof out)));
    while (!osf_meeting_ready(m)) {
        size_t len = recv_hex();
        int64_t n = ok("step", osf_meeting_step(m, in, len, out, sizeof out));
        if (n) send_hex(n);
    }
    for (uint64_t i = 0; i < 3; i++) {
        if (!own) send_hex(ok("ask", osf_visitor_ask(v, m, i, out, sizeof out)));
        size_t len = recv_hex();
        if (own) { send_hex(ok("answer", osf_storage_answer(p, m, in, len, out, sizeof out))); continue; }
        size_t at = i * OSF_PIECE, n = SIZE - at < OSF_PIECE ? SIZE - at : OSF_PIECE;
        if (fseek(f, (long)(OSF_STORAGE_HEAD + i * sizeof sealed), SEEK_SET) || fread(sealed, 1, n + 16, f) != n + 16) die("read", 0);
        ok("read", osf_visitor_read(v, m, i, in, len, sealed, n + 16, data + at, n));
    }
    osf_meeting_free(m); osf_storage_free(p); osf_visitor_free(v);
    if (own) fputs("ok\n", stderr); else hash(argv[3], argv[1]);
    return 0;
}
