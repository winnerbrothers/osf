/*
 * OSF (Orbital State Function), C API. Spec: spec/OSF.md
 *
 * Copyright (c) 2026 Winner Brothers Group. Applicant: LEE Junghoon. Inventors: LEE Junghoon,
 * CHOI Jong Wook, NOH Taegyeong. PCT application WO 2025/127469 A1; Korean patent KR 10-2725544 B1.
 * PolyForm Noncommercial 1.0.0; commercial use needs a separate licence (LICENSE-COMMERCIAL.md).
 *
 * Functions return the number of bytes written (without the final NUL), or a negative error code.
 * Strings are NUL-terminated UTF-8. `aad` and `purpose` must be the same on both sides; use "" for no aad.
 */
#ifndef OSF_H
#define OSF_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

enum {
    OSF_TOO_SMALL = -1, OSF_BAD_ARGUMENT = -2, OSF_INTERNAL = -3,
    OSF_MALFORMED = -10, OSF_INVALID_KEY = -11, OSF_FORGED = -12, OSF_EXPIRED = -13, OSF_STALE = -14, OSF_REPLAY = -15,
    OSF_IDENTITY = -16, OSF_PREDICTION = -17, OSF_RELAY = -18, OSF_DEAD = -19, OSF_USAGE = -20
};
#define OSF_KEY_SIZE 60                                   /* including NUL */
#define OSF_TAG_SIZE 65
#define OSF_SIGNATURE_SIZE 128
#define OSF_ENCRYPT_SIZE(n) (((size_t)(n) + 28) * 4 / 3 + 64)
#define OSF_MSG_MAX 2048                                  /* handshake message buffer */
#define OSF_FRAME_SIZE(n) ((size_t)(n) + 34)

int64_t osf_new_key(char *out, size_t cap);
int64_t osf_tag(const char *key, uint64_t t_ms, const char *nonce, const char *domain, const char *aad, char *out, size_t cap);
int64_t osf_sign(const char *key, const uint8_t *data, size_t len, const char *purpose, char *out, size_t cap);
/* 1 valid, 0 not valid. max_age_ms < 0: any age. */
int64_t osf_verify(const char *key, const uint8_t *data, size_t len, const char *token, const char *purpose, int64_t max_age_ms);
int64_t osf_encrypt(const char *key, const uint8_t *data, size_t len, const char *aad, char *out, size_t cap);
int64_t osf_decrypt(const char *key, const char *box, const char *aad, uint8_t *out, size_t cap);

/* Device link, suite X25519. One thread at a time per link. max_rtt_ms = 0: no limit. NULL on bad arguments. */
typedef struct osf_link osf_link;
osf_link *osf_link_new(int32_t connect, const char *key, const char *me, const char *peer, uint64_t delta_ms, uint64_t active_ms, uint64_t max_rtt_ms);
int64_t osf_link_hello(osf_link *l, uint8_t *out, size_t cap);                                  /* connecting side starts */
int64_t osf_link_step(osf_link *l, const uint8_t *msg, size_t len, uint8_t *out, size_t cap);   /* 0: finished, nothing to send */
int32_t osf_link_is_open(osf_link *l);
int64_t osf_link_seal(osf_link *l, uint8_t type, const uint8_t *data, size_t len, uint8_t *out, size_t cap);
int64_t osf_link_open(osf_link *l, const uint8_t *frame, size_t len, uint8_t *type, uint8_t *out, size_t cap);
void osf_link_free(osf_link *l);
const char *osf_version(void);

#ifdef __cplusplus
}
#endif
#endif
