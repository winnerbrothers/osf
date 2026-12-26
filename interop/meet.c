/* One side of a meeting over stdin/stdout, one hex message per line: meet request|accept KEY ME PEER. Same dialogue as meet.py. */
#include "../rust/include/osf.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint8_t in[8192], out[8192];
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
static void say(osf_meeting *m, const char *s) { send_hex(ok("say", osf_meeting_say(m, (const uint8_t *)s, strlen(s), out, sizeof out))); }
static void want(osf_meeting *m, const char *s) {
    size_t len = recv_hex();
    int64_t n = ok("hear", osf_meeting_hear(m, in, len, out, sizeof out));
    if ((size_t)n != strlen(s) || memcmp(out, s, strlen(s))) die("text", n);
}
int main(int argc, char **argv) {
    if (argc != 5) return 2;
    int ask = !strcmp(argv[1], "request");
    const char *acts[] = {"닫기", "열기"}, *data = "문 1";
    char planets[OSF_PLANETS_SIZE], act[65];
    osf_meeting *m = ask ? osf_meeting_request(argv[2], argv[3], argv[4], "열기", (const uint8_t *)data, strlen(data), 2000, 3600000, 0, 60000)
                         : osf_meeting_accept(argv[2], argv[3], argv[4], acts, 2, 2000, 3600000, 0, 60000);
    if (!m) die("new", 0);
    if (ask) send_hex(ok("start", osf_meeting_start(m, out, sizeof out)));
    while (!osf_meeting_ready(m)) {
        size_t len = recv_hex();
        int64_t n = ok("step", osf_meeting_step(m, in, len, out, sizeof out));
        if (n) send_hex(n);
    }
    if (ask) { say(m, "하나"); want(m, "둘"); want(m, "완료"); }
    else {
        ok("act", osf_meeting_act(m, act, sizeof act));
        if (strcmp(act, "열기") || osf_meeting_data(m, out, sizeof out) != (int64_t)strlen(data) || memcmp(out, data, strlen(data))) die("act", 0);
        want(m, "하나"); say(m, "둘");
        send_hex(ok("finish", osf_meeting_finish(m, (const uint8_t *)"완료", strlen("완료"), out, sizeof out)));
    }
    if (osf_meeting_alive(m)) die("still alive", 0);
    ok("planets", osf_meeting_planets(m, planets, sizeof planets));
    fprintf(stderr, "ok %s\n", planets);
    osf_meeting_free(m);
    return 0;
}
