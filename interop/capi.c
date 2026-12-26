/* Every function of the C API, with buffers of exactly the documented size on the heap, so that a sanitizer sees any write outside them. */
#include "../rust/include/osf.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int n, bad;
#define OK(c) do { n++; if (!(c)) { bad++; printf("FAILED line %d: %s\n", __LINE__, #c); } } while (0)

/* Pass messages until both sides are open; returns the first error or 0. */
static int64_t run(osf_link *a, osf_link *b, int alter) {
    uint8_t *m = malloc(OSF_MSG_MAX), *o = malloc(OSF_MSG_MAX);
    int64_t len = osf_link_hello(a, m, OSF_MSG_MAX), r = 0;
    osf_link *s = b;
    for (int i = 1; len > 0; i++) {
        if (i == alter) m[len - 12] ^= 1;
        uint8_t *exact = malloc((size_t)len);
        memcpy(exact, m, (size_t)len);
        r = osf_link_step(s, exact, (size_t)len, o, OSF_MSG_MAX);
        free(exact);
        if (r <= 0) break;
        len = r; memcpy(m, o, (size_t)len); s = s == a ? b : a;
    }
    free(m); free(o);
    return len < 0 ? len : r;
}
/* The same for a meeting. `size` is the exact buffer for the requesting side. */
static int64_t met(osf_meeting *b, osf_meeting *a, size_t size, int alter) {
    uint8_t *m = malloc(size), *o = malloc(size);
    int64_t len = osf_meeting_start(b, m, size), r = 0;
    osf_meeting *s = a;
    for (int i = 1; len > 0; i++) {
        if (i == alter) m[len - 12] ^= 1;
        uint8_t *exact = malloc((size_t)len);
        memcpy(exact, m, (size_t)len);
        r = osf_meeting_step(s, exact, (size_t)len, o, s == a ? OSF_MSG_MAX : size);
        free(exact);
        if (r <= 0) break;
        len = r; memcpy(m, o, (size_t)len); s = s == a ? b : a;
    }
    free(m); free(o);
    return len < 0 ? len : r;
}
static void meetings(const char *key, const char *key2) {
    const char *acts[] = {"close", "여는 행위"}, *broken[] = {"a", NULL};
    char act64[66], act[65], p1[OSF_PLANETS_SIZE], p2[OSF_PLANETS_SIZE];
    memset(act64, 'x', 65); act64[65] = 0;
#define ASK(k, peer, act, d, n) osf_meeting_request(k, "phone", peer, act, d, n, 2000, 60000, 0, 60000)
#define DOOR() osf_meeting_accept(key, "door", "phone", acts, 2, 2000, 60000, 0, 60000)
    OK(!ASK(key, "door", "", NULL, 0) && !ASK(key, "door", act64, NULL, 0) && !ASK(key, "phone", "a", NULL, 0) && !ASK(NULL, "door", "a", NULL, 0));
    OK(!ASK(key, "door", "a", NULL, 3) && !ASK(key, "door", NULL, NULL, 0) && !ASK(key, "door", "\xff", NULL, 0));
    OK(!osf_meeting_accept(key, "door", "phone", broken, 2, 2000, 60000, 0, 0) && !osf_meeting_accept(key, "door", "phone", NULL, 1, 2000, 60000, 0, 0));
    for (size_t len = 0; len < 9000; len += len < 4 ? 1 : 2999) {           /* also acts whose data is longer than a handshake message */
        uint8_t *d = malloc(len + 1), *back = malloc(len + 1), f[OSF_FRAME_SIZE(4)], text[4];
        for (size_t i = 0; i < len; i++) d[i] = (uint8_t)(i * 5 + len);
        osf_meeting *b = ASK(key, "door", "여는 행위", d, len), *a = DOOR();
        OK(b && a && !osf_meeting_ready(b) && !osf_meeting_alive(b));
        OK(osf_meeting_say(b, d, 0, f, sizeof f) == OSF_USAGE && osf_meeting_hear(b, f, sizeof f, text, 4) == OSF_USAGE && osf_meeting_finish(b, d, 0, f, sizeof f) == OSF_USAGE);
        OK(osf_meeting_planets(b, p1, sizeof p1) == OSF_USAGE && osf_meeting_start(a, back, len) < 0 && osf_meeting_start(b, back, len) == OSF_TOO_SMALL);
        OK(met(b, a, OSF_MEETING_SIZE(len), 0) == 0 && osf_meeting_ready(a) && osf_meeting_ready(b) && osf_meeting_alive(a) && osf_meeting_alive(b));
        OK(osf_meeting_act(a, act, sizeof act) == (int64_t)strlen(acts[1]) && !strcmp(act, acts[1]) && osf_meeting_act(a, act, 3) == OSF_TOO_SMALL);
        OK(osf_meeting_data(a, back, len) == (int64_t)len && !memcmp(back, d, len));
        OK(osf_meeting_planets(a, p1, sizeof p1) == 129 && osf_meeting_planets(b, p2, sizeof p2) == 129 && !strcmp(p1, p2) && p1[64] == ',');
        OK(osf_meeting_say(b, (const uint8_t *)"ping", 4, f, sizeof f - 1) == OSF_TOO_SMALL && osf_meeting_say(b, (const uint8_t *)"ping", 4, f, sizeof f) == (int64_t)sizeof f);
        OK(osf_meeting_hear(b, f, sizeof f, text, 4) == OSF_FORGED);                                               /* reflected to its sender */
        OK(osf_meeting_hear(a, f, sizeof f, text, 3) == OSF_TOO_SMALL && osf_meeting_hear(a, f, sizeof f, text, 4) == 4 && !memcmp(text, "ping", 4));
        OK(osf_meeting_hear(a, f, sizeof f, text, 4) == OSF_REPLAY && osf_meeting_alive(a));
        OK(osf_meeting_finish(a, (const uint8_t *)"done", 4, f, sizeof f - 1) == OSF_TOO_SMALL && osf_meeting_alive(a));     /* the act is not lost */
        OK(osf_meeting_finish(a, (const uint8_t *)"done", 4, f, sizeof f) == (int64_t)sizeof f && !osf_meeting_alive(a));
        OK(osf_meeting_hear(b, f, sizeof f, text, 4) == 4 && !memcmp(text, "done", 4) && !osf_meeting_alive(b));
        OK(osf_meeting_say(b, NULL, 0, f, sizeof f) == OSF_DEAD && osf_meeting_finish(a, NULL, 0, f, sizeof f) == OSF_DEAD && osf_meeting_hear(a, f, sizeof f, text, 4) == OSF_DEAD);
        OK(osf_meeting_planets(b, p2, sizeof p2) == 129 && !strcmp(p1, p2));                                        /* the addresses stay for a record */
        osf_meeting_free(a); osf_meeting_free(b); free(d); free(back);
    }
    for (int i = 1; i <= 10; i++) {                                          /* 1 to 7: one byte of that message is changed */
        osf_meeting *b = ASK(i == 8 ? key2 : key, i == 9 ? "gate" : "door", i == 10 ? "sell" : "close", NULL, 0), *a = DOOR();
        int64_t r = met(b, a, OSF_MEETING_SIZE(0), i);
        OK(r < 0 && !osf_meeting_ready(a) && (i < 8 || r == (i == 8 ? OSF_FORGED : i == 9 ? OSF_IDENTITY : OSF_NOT_ALLOWED)));
        osf_meeting_end(a); osf_meeting_end(b);
        OK(!osf_meeting_alive(a) && !osf_meeting_alive(b));
        osf_meeting_free(a); osf_meeting_free(b);
    }
    uint8_t o[64];
    OK(osf_meeting_start(NULL, o, 64) == OSF_BAD_ARGUMENT && osf_meeting_step(NULL, o, 1, o, 64) == OSF_BAD_ARGUMENT && osf_meeting_say(NULL, o, 1, o, 64) == OSF_BAD_ARGUMENT);
    OK(osf_meeting_hear(NULL, o, 40, o, 64) == OSF_BAD_ARGUMENT && osf_meeting_finish(NULL, o, 1, o, 64) == OSF_BAD_ARGUMENT && osf_meeting_act(NULL, act, 65) == OSF_BAD_ARGUMENT);
    OK(osf_meeting_data(NULL, o, 64) == OSF_BAD_ARGUMENT && osf_meeting_planets(NULL, p1, 130) == OSF_BAD_ARGUMENT && !osf_meeting_ready(NULL) && !osf_meeting_alive(NULL));
    osf_meeting_end(NULL); osf_meeting_free(NULL);
}
int main(void) {
    char *key = malloc(OSF_KEY_SIZE), *key2 = malloc(OSF_KEY_SIZE), *sig = malloc(OSF_SIGNATURE_SIZE), *tag = malloc(OSF_TAG_SIZE);
    OK(strlen(osf_version()) >= 5);
    OK(osf_new_key(key, OSF_KEY_SIZE) > 0 && osf_new_key(key2, OSF_KEY_SIZE) > 0 && strcmp(key, key2));
    OK(osf_new_key(key2, OSF_KEY_SIZE) == (int64_t)strlen(key2));
    OK(osf_new_key(key2, 10) == OSF_TOO_SMALL && osf_new_key(NULL, 100) == OSF_BAD_ARGUMENT);
    osf_new_key(key2, OSF_KEY_SIZE);

    for (size_t len = 0; len <= 300; len++) {                /* the size macros hold for every length */
        uint8_t *d = malloc(len + 1), *back = malloc(len + 1);
        char *box = malloc(OSF_ENCRYPT_SIZE(len));
        for (size_t i = 0; i < len; i++) d[i] = (uint8_t)(i * 7 + len);
        int64_t w = osf_encrypt(key, d, len, "사용자:7", box, OSF_ENCRYPT_SIZE(len));
        OK(w > 0 && (size_t)w == strlen(box));
        OK(osf_decrypt(key, box, "사용자:7", back, len + 1) == (int64_t)len && !memcmp(d, back, len));
        OK(osf_decrypt(key, box, "사용자:8", back, len + 1) == OSF_FORGED && osf_decrypt(key2, box, "사용자:7", back, len + 1) == OSF_FORGED);
        if (len) OK(osf_decrypt(key, box, "사용자:7", back, len - 1) == OSF_TOO_SMALL);
        OK(osf_encrypt(key, d, len, "", box, (size_t)w) == OSF_TOO_SMALL);              /* no room for the final NUL */
        free(d); free(back); free(box);
    }
    uint8_t out[64];
    OK(osf_decrypt(key, "", "", out, 64) < 0 && osf_decrypt(key, "osf1.x", "", out, 64) < 0 && osf_decrypt(key, "\xff\xfe", "", out, 64) == OSF_BAD_ARGUMENT);
    OK(osf_decrypt(NULL, "x", "", out, 64) == OSF_BAD_ARGUMENT && osf_decrypt("osfk_zz", "x", "", out, 64) < 0);

    const uint8_t *m = (const uint8_t *)"turn left";
    OK(osf_sign(key, m, 9, "cmd", sig, OSF_SIGNATURE_SIZE) > 0);
    OK(osf_verify(key, m, 9, sig, "cmd", 2000) == 1 && osf_verify(key, m, 9, sig, "cmd", -1) == 1);
    OK(osf_verify(key, m, 8, sig, "cmd", 2000) == 0 && osf_verify(key2, m, 9, sig, "cmd", 2000) == 0 && osf_verify(key, m, 9, sig, "other", 2000) == 0);
    OK(osf_verify(key, m, 9, "", "cmd", -1) == 0 && osf_verify(key, NULL, 9, sig, "cmd", -1) == OSF_BAD_ARGUMENT);
    OK(osf_sign(key, m, 9, "NOT ALLOWED", sig, OSF_SIGNATURE_SIZE) < 0);
    OK(osf_tag(key, 1790000000000ull, "abc", "auth", "", tag, OSF_TAG_SIZE) == 64 && strlen(tag) == 64);
    OK(osf_tag(key, 1790000000000ull, "a|b", "auth", "", tag, OSF_TAG_SIZE) < 0 && osf_tag(key, ~0ull, "abc", "auth", "", tag, OSF_TAG_SIZE) < 0);

    OK(!osf_link_new(1, key, "a", "a", 2000, 60000, 0) && !osf_link_new(1, NULL, "a", "b", 2000, 60000, 0) && !osf_link_new(1, key, "a|", "b", 2000, 60000, 0));
    for (int alter = 0; alter <= 6; alter++) {                /* 0: untouched; else one byte of that message is changed */
        osf_link *a = osf_link_new(1, key, "gcs", "uav", 2000, 60000, 0), *b = osf_link_new(0, key, "uav", "gcs", 2000, 60000, 0);
        uint8_t f[OSF_FRAME_SIZE(5)], kind = 0, back[5];
        OK(osf_link_seal(a, 0, m, 5, f, sizeof f) < 0 && osf_link_open(a, f, sizeof f, &kind, back, 5) < 0);      /* not open yet */
        OK(osf_link_hello(a, f, sizeof f) == OSF_TOO_SMALL);                                                       /* and hello is still possible */
        int64_t r = run(a, b, alter);
        OK(alter ? r < 0 : r == 0);
        OK((osf_link_is_open(a) && osf_link_is_open(b)) == !alter);
        if (!alter) {
            OK(osf_link_seal(a, 3, m, 5, f, sizeof f) == (int64_t)sizeof f && osf_link_seal(a, 3, m, 5, f, sizeof f - 1) == OSF_TOO_SMALL);
            OK(osf_link_open(b, f, sizeof f, &kind, back, 4) == OSF_TOO_SMALL);                                   /* a small buffer does not use the frame up */
            OK(osf_link_open(b, f, sizeof f, &kind, back, 5) == 5 && kind == 3 && !memcmp(back, m, 5));
            OK(osf_link_open(b, f, sizeof f, NULL, back, 5) == OSF_REPLAY);
            OK(osf_link_open(a, f, sizeof f, NULL, back, 5) < 0);                                                 /* reflected to its sender */
            OK(osf_link_seal(b, 0, NULL, 0, f, OSF_FRAME_SIZE(0)) == 34 && osf_link_open(a, f, 34, &kind, back, 0) == 0);
            osf_link_seal(a, 0, m, 5, f, sizeof f); f[20] ^= 1;
            OK(osf_link_open(b, f, sizeof f, NULL, back, 5) == OSF_FORGED);
            for (size_t len = 0; len < 40; len++) OK(osf_link_open(b, f, len, NULL, back, 5) < 0 || len == 39);
        }
        osf_link_free(a); osf_link_free(b);
    }
    osf_link *a = osf_link_new(1, key, "gcs", "uav", 2000, 60000, 0), *b = osf_link_new(0, key2, "uav", "gcs", 2000, 60000, 0);
    OK(run(a, b, 0) < 0);                                                                                          /* another key */
    osf_link_free(a); osf_link_free(b); osf_link_free(NULL);
    OK(osf_link_step(NULL, m, 1, out, 64) < 0 && osf_link_hello(NULL, out, 64) < 0 && !osf_link_is_open(NULL));
    osf_new_key(key2, OSF_KEY_SIZE);
    meetings(key, key2);
    free(key); free(key2); free(sig); free(tag);
    printf("%d checks, %d failed\n", n, bad);
    return bad != 0;
}
