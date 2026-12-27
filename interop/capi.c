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
static void storage(const char *key, const char *key2) {
    const char *acts[] = {OSF_STORAGE_ACT};
    const size_t sizes[] = {0, 1, OSF_PIECE - 1, OSF_PIECE, OSF_PIECE + 1, 2 * OSF_PIECE + 77};
    OK(!osf_storage_new(1, 0, "ET") && !osf_storage_new(1, 1, "") && !osf_storage_new(1, 1, NULL) && !osf_storage_new(UINT64_MAX, 1, "ET"));
    for (size_t c = 0; c < sizeof sizes / sizeof *sizes; c++) {
        size_t size = sizes[c], pieces = size ? (size + OSF_PIECE - 1) / OSF_PIECE : 1, total = OSF_STORAGE_HEAD + size + 16 * pieces;
        uint8_t *data = malloc(size + 1), *file = malloc(total), *at = file + OSF_STORAGE_HEAD;
        for (size_t i = 0; i < size; i++) data[i] = (uint8_t)(i * 7 + (i >> 12));
        osf_storage *p = osf_storage_new(size, 60000, "ET");
        char *saved = malloc(OSF_STORAGE_SAVE_SIZE(2));
        OK(p && osf_storage_alive(p) && osf_storage_save(p, key, saved, OSF_STORAGE_SAVE_SIZE(2)) == OSF_USAGE);
        OK(osf_storage_head(p, file, OSF_STORAGE_HEAD - 1) == OSF_TOO_SMALL && osf_storage_head(p, file, OSF_STORAGE_HEAD) == OSF_STORAGE_HEAD);
        for (size_t i = 0; i < pieces; i++) {
            size_t len = i + 1 < pieces ? OSF_PIECE : size - i * OSF_PIECE;
            OK(osf_storage_pack(p, data + i * OSF_PIECE, len, i + 1 == pieces, at, len + 15) == OSF_TOO_SMALL);
            OK(osf_storage_pack(p, data + i * OSF_PIECE, len, i + 1 == pieces, at, len + 16) == (int64_t)len + 16);
            at += len + 16;
        }
        OK(at == file + total && osf_storage_pack(p, data, 0, 1, file, total) == OSF_USAGE);
        OK(osf_storage_save(p, key, saved, 10) == OSF_TOO_SMALL && osf_storage_save(p, key, saved, OSF_STORAGE_SAVE_SIZE(2)) > 0);
        osf_storage_free(p);
        OK(!osf_storage_load(key2, saved) && !osf_storage_load(key, "x") && !osf_storage_load(key, NULL));
        p = osf_storage_load(key, saved);
        OK(p && !osf_visitor_open(file, 23, total) && !osf_visitor_open(file + 1, OSF_STORAGE_HEAD, total) && !osf_visitor_open(NULL, 24, total) && !osf_visitor_open(file, 24, 23));
        osf_visitor *v = osf_visitor_open(file, OSF_STORAGE_HEAD, total);
        OK(v && osf_visitor_pieces(v) == (int64_t)pieces);
        osf_meeting *b = osf_visitor_meeting(v, key, "ET", "owner", 2000, 60000, 0, 60000), *a = osf_meeting_accept(key, "owner", "ET", acts, 1, 2000, 60000, 0, 60000);
        OK(met(b, a, OSF_MSG_MAX, 0) == 0);
        uint8_t ask[OSF_FRAME_SIZE(8)], *reply = malloc(OSF_FRAME_SIZE(32));
        OK(osf_visitor_ask(v, b, pieces, ask, sizeof ask) == OSF_USAGE && osf_visitor_ask(v, b, 0, ask, sizeof ask - 1) == OSF_TOO_SMALL);
        for (size_t i = pieces; i-- > 0;) {
            size_t len = i + 1 < pieces ? OSF_PIECE : size - i * OSF_PIECE, off = OSF_STORAGE_HEAD + i * (OSF_PIECE + 16);
            uint8_t *out = malloc(len + 1), *sealed = malloc(len + 16);
            memcpy(sealed, file + off, len + 16);
            for (int alter = 1; alter >= 0; alter--) {
                sealed[len + 3] ^= (uint8_t)alter;
                OK(osf_visitor_ask(v, b, i, ask, sizeof ask) == (int64_t)sizeof ask);
                OK(osf_storage_answer(p, a, ask, sizeof ask, reply, OSF_FRAME_SIZE(32) - 1) == OSF_TOO_SMALL);
                OK(osf_storage_answer(p, a, ask, sizeof ask, reply, OSF_FRAME_SIZE(32)) == OSF_FRAME_SIZE(32));
                if (len) OK(osf_visitor_read(v, b, i, reply, OSF_FRAME_SIZE(32), sealed, len + 16, out, len - 1) == OSF_TOO_SMALL);
                int64_t r = osf_visitor_read(v, b, i, reply, OSF_FRAME_SIZE(32), sealed, len + 16, out, len);
                OK(alter ? r == OSF_FORGED : r == (int64_t)len && !memcmp(out, data + i * OSF_PIECE, len));
                sealed[len + 3] ^= (uint8_t)alter;
            }
            free(out); free(sealed);
        }
        osf_visitor_ask(v, b, 0, ask, sizeof ask);
        osf_storage_end(p);
        OK(!osf_storage_alive(p) && osf_storage_save(p, key, saved, OSF_STORAGE_SAVE_SIZE(2)) == OSF_DEAD);
        OK(osf_storage_answer(p, a, ask, sizeof ask, reply, OSF_FRAME_SIZE(32)) == 34 && !osf_meeting_alive(a));       /* ended early */
        OK(osf_visitor_read(v, b, 0, reply, 34, file + 24, 16, data, 0) == OSF_DEAD && !osf_meeting_alive(b));
        osf_meeting_free(a); osf_meeting_free(b); osf_visitor_free(v); osf_storage_free(p);
        free(reply); free(saved); free(data); free(file);
    }
    osf_storage *p = osf_storage_new(3, 60000, "ET");                                                              /* a meeting about something else */
    osf_meeting *b = osf_meeting_request(key, "ET", "owner", OSF_STORAGE_ACT, (const uint8_t *)"0123456789abcdef", 16, 2000, 60000, 0, 0);
    osf_meeting *a = osf_meeting_accept(key, "owner", "ET", acts, 1, 2000, 60000, 0, 0);
    uint8_t ask[OSF_FRAME_SIZE(8)], reply[OSF_FRAME_SIZE(32)];
    OK(met(b, a, OSF_MSG_MAX, 0) == 0 && osf_meeting_say(b, reply, 8, ask, sizeof ask) > 0);
    OK(osf_storage_answer(p, a, ask, sizeof ask, reply, sizeof reply) == OSF_MALFORMED && !osf_meeting_alive(a));
    osf_meeting_free(a); osf_meeting_free(b); osf_storage_free(p); osf_storage_free(NULL); osf_visitor_free(NULL); osf_storage_end(NULL);
    OK(!osf_storage_alive(NULL) && osf_storage_head(NULL, ask, 24) == OSF_BAD_ARGUMENT && osf_storage_pack(NULL, ask, 1, 1, reply, 17) == OSF_BAD_ARGUMENT);
    OK(osf_storage_answer(NULL, NULL, ask, 1, reply, sizeof reply) == OSF_BAD_ARGUMENT && osf_visitor_pieces(NULL) == OSF_BAD_ARGUMENT && !osf_visitor_meeting(NULL, key, "a", "b", 1, 1, 0, 0));
}
static void files(const char *key, const char *key2) {
    size_t N = OSF_FILE_CHUNK;
    uint8_t *head = malloc(OSF_FILE_HEAD), *d = calloc(1, N), *c = malloc(N + 16), *c2 = malloc(16 + 3), *o = malloc(N), *o2 = malloc(3), *none = malloc(1);
    d[7] = 7;
    osf_file *f = osf_file_encrypt(key, head);
    OK(f && osf_file_chunk(f, d, N, 0, c, N + 15) == OSF_TOO_SMALL);
    OK(osf_file_chunk(f, d, N, 0, c, N + 16) == (int64_t)N + 16 && osf_file_chunk(f, d, 3, 0, c2, 19) == OSF_USAGE && osf_file_chunk(f, d, 3, 1, c2, 19) == 19);
    OK(osf_file_chunk(f, d, 3, 1, c2, 19) == OSF_USAGE);
    osf_file_free(f);
    f = osf_file_decrypt(key, head);
    OK(f && osf_file_chunk(f, c, N + 16, 0, o, N - 1) == OSF_TOO_SMALL && osf_file_chunk(f, c, N + 16, 0, o, N) == (int64_t)N && !memcmp(o, d, N));
    OK(osf_file_chunk(f, c2, 19, 1, o2, 2) == OSF_TOO_SMALL && osf_file_chunk(f, c2, 19, 1, o2, 3) == 3 && !memcmp(o2, d, 3));
    osf_file_free(f);
    f = osf_file_decrypt(key, head);
    OK(osf_file_chunk(f, c, N + 16, 1, o, N) == OSF_FORGED && osf_file_chunk(f, c, N + 16, 0, o, N) == OSF_USAGE);       /* cut after the first chunk */
    osf_file_free(f);
    f = osf_file_decrypt(key2, head);
    OK(f && osf_file_chunk(f, c, N + 16, 0, o, N) == OSF_FORGED);
    osf_file_free(f);
    f = osf_file_encrypt(key, head);                                                                                      /* an empty file */
    OK(osf_file_chunk(f, NULL, 0, 1, c2, 16) == 16);
    osf_file_free(f);
    f = osf_file_decrypt(key, head);
    OK(osf_file_chunk(f, c2, 16, 1, none, 0) == 0);
    osf_file_free(f); osf_file_free(NULL);
    head[0] ^= 1;
    OK(!osf_file_decrypt(key, head) && !osf_file_decrypt("osfk_x", head) && !osf_file_encrypt(key, NULL) && !osf_file_encrypt(NULL, head) && !osf_file_decrypt(key, NULL));
    OK(osf_file_chunk(NULL, d, 1, 1, c2, 19) == OSF_BAD_ARGUMENT);
    free(head); free(d); free(c); free(c2); free(o); free(o2); free(none);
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

    OK(!osf_link_new(1, key, "a", "b", 2000, 60000, -1) && !osf_link_new(1, key, "a", "b", -1, 60000, 0) && !osf_link_new(0, key, "a", "b", 2000, -1, 0));
    OK(!osf_meeting_request(key, "a", "b", "x", NULL, 0, 2000, 60000, 0, -1) && !osf_meeting_request(key, "a", "b", "x", NULL, 0, 2000, 60000, -1, 0));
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
    storage(key, key2);
    files(key, key2);
    free(key); free(key2); free(sig); free(tag);
    printf("%d checks, %d failed\n", n, bad);
    return bad != 0;
}
