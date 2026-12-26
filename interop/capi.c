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
    free(key); free(key2); free(sig); free(tag);
    printf("%d checks, %d failed\n", n, bad);
    return bad != 0;
}
