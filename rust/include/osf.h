/*
 * OSF (Orbital State Function), C API. Spec: spec/OSF.md
 *
 * Copyright (c) 2026 Winner Brothers Group. Applicant: LEE Junghoon. Inventors: LEE Junghoon,
 * CHOI Jong Wook, NOH Taegyeong. PCT application WO 2025/127469 A1; Korean patent KR 10-2725544 B1.
 * PolyForm Noncommercial 1.0.0; commercial use needs a separate licence (LICENSE-COMMERCIAL.md).
 *
 * Functions return the number of bytes written (without the final NUL), or a negative error code.
 * One thread at a time per osf_file, osf_link, osf_meeting, osf_storage and osf_visitor: with two, two messages or pieces could be encrypted with
 * the same key, which reveals them. For the same reason only one of the two processes may use an existing handle after fork().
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
    OSF_IDENTITY = -16, OSF_PREDICTION = -17, OSF_RELAY = -18, OSF_DEAD = -19, OSF_USAGE = -20, OSF_NOT_ALLOWED = -21
};
#define OSF_KEY_SIZE 60                                   /* including NUL */
#define OSF_TAG_SIZE 65
#define OSF_SIGNATURE_SIZE 128
#define OSF_ENCRYPT_SIZE(n) (((size_t)(n) + 28) * 4 / 3 + 64)
#define OSF_MSG_MAX 2048                                  /* handshake message buffer */
#define OSF_FRAME_SIZE(n) ((size_t)(n) + 34)
#define OSF_PLANETS_SIZE 130                              /* two addresses, a comma and NUL */
#define OSF_MEETING_SIZE(n) ((size_t)(n) + 99 > OSF_MSG_MAX ? (size_t)(n) + 99 : OSF_MSG_MAX)   /* start and step; n: length of data */

int64_t osf_new_key(char *out, size_t cap);
int64_t osf_tag(const char *key, uint64_t t_ms, const char *nonce, const char *domain, const char *aad, char *out, size_t cap);
int64_t osf_sign(const char *key, const uint8_t *data, size_t len, const char *purpose, char *out, size_t cap);
/* 1 valid, 0 not valid. max_age_ms < 0: any age. */
int64_t osf_verify(const char *key, const uint8_t *data, size_t len, const char *token, const char *purpose, int64_t max_age_ms);
int64_t osf_encrypt(const char *key, const uint8_t *data, size_t len, const char *aad, char *out, size_t cap);
int64_t osf_decrypt(const char *key, const char *box, const char *aad, uint8_t *out, size_t cap);

/*
 * Files of any size. The program reads and writes: the file is the head and then every chunk. `last` is 1 for the chunk that ends the
 * file; read ahead to know it. A read error is not the end of the file: check ferror() before passing last = 1. When decrypting, only the success of the last chunk proves that the file is complete: write to a
 * temporary file and rename it. NULL: bad arguments or not an OSF file.
 */
typedef struct osf_file osf_file;
#define OSF_FILE_HEAD 32
#define OSF_FILE_CHUNK 65536                              /* bytes of data in every chunk but the last, which may be shorter */
osf_file *osf_file_encrypt(const char *key, uint8_t head[OSF_FILE_HEAD]);                                /* writes the head */
osf_file *osf_file_decrypt(const char *key, const uint8_t head[OSF_FILE_HEAD]);                          /* reads the head */
/* len: OSF_FILE_CHUNK, or OSF_FILE_CHUNK + 16 when decrypting. cap: len + 16, or len - 16 when decrypting. */
int64_t osf_file_chunk(osf_file *f, const uint8_t *data, size_t len, int32_t last, uint8_t *out, size_t cap);
void osf_file_free(osf_file *f);

/* Times are 0 to 2^53-1 milliseconds; a link or a meeting with another one (such as -1) is NULL. */

/* Device link, suite X25519. One thread at a time per link. max_rtt_ms = 0: no limit; delta_ms and active_ms must be
 * given (usual: 2000 and 3600000). The round trip includes the time this device needs for its part of the key exchange: on a slow
 * device measure that first. NULL on bad arguments. */
typedef struct osf_link osf_link;
osf_link *osf_link_new(int32_t connect, const char *key, const char *me, const char *peer, uint64_t delta_ms, uint64_t active_ms, uint64_t max_rtt_ms);
int64_t osf_link_hello(osf_link *l, uint8_t *out, size_t cap);                                  /* connecting side starts */
int64_t osf_link_step(osf_link *l, const uint8_t *msg, size_t len, uint8_t *out, size_t cap);   /* 0: finished, nothing to send */
int32_t osf_link_is_open(osf_link *l);
int64_t osf_link_seal(osf_link *l, uint8_t type, const uint8_t *data, size_t len, uint8_t *out, size_t cap);
int64_t osf_link_open(osf_link *l, const uint8_t *frame, size_t len, uint8_t *type, uint8_t *out, size_t cap);
void osf_link_free(osf_link *l);
/*
 * Meeting: two planets made for one act, gone when the act is done. Messages of start and step go back and forth until step returns 0;
 * then osf_meeting_ready is 1 on both sides. `act` has 1 to 64 bytes. NULL on bad arguments.
 * There are no defaults; usual are delta_ms 2000, active_ms 3600000, idle_ms 60000. max_rtt_ms = 0 and idle_ms = 0: no limit. 0 for delta_ms
 * or active_ms is not "no limit": the meeting would end at once.
 * Buffers: OSF_MEETING_SIZE(len) for start and step on the requesting side, OSF_MSG_MAX on the accepting side.
 */
typedef struct osf_meeting osf_meeting;
osf_meeting *osf_meeting_request(const char *key, const char *me, const char *peer, const char *act, const uint8_t *data, size_t len,
                                 uint64_t delta_ms, uint64_t active_ms, uint64_t max_rtt_ms, uint64_t idle_ms);
osf_meeting *osf_meeting_accept(const char *key, const char *me, const char *peer, const char *const *allowed, size_t count,
                                uint64_t delta_ms, uint64_t active_ms, uint64_t max_rtt_ms, uint64_t idle_ms);
int64_t osf_meeting_start(osf_meeting *m, uint8_t *out, size_t cap);                                 /* requesting side starts */
int64_t osf_meeting_step(osf_meeting *m, const uint8_t *msg, size_t len, uint8_t *out, size_t cap);  /* 0: nothing to send */
int32_t osf_meeting_ready(osf_meeting *m);                 /* 1: the peer is proved. Accepting side: the act is allowed, carry it out.
                                                              Requesting side: the first message it hears shows that the act was accepted */
int32_t osf_meeting_alive(osf_meeting *m);                 /* 0: the handshake is not complete yet, or the planets are gone. Checks the idle and the active time */
int64_t osf_meeting_act(osf_meeting *m, char *out, size_t cap);
int64_t osf_meeting_data(osf_meeting *m, uint8_t *out, size_t cap);        /* never longer than the message of the last step */
int64_t osf_meeting_planets(osf_meeting *m, char *out, size_t cap);        /* addresses: accepting side, requesting side */
int64_t osf_meeting_say(osf_meeting *m, const uint8_t *data, size_t len, uint8_t *out, size_t cap);      /* cap: OSF_FRAME_SIZE(len) */
int64_t osf_meeting_hear(osf_meeting *m, const uint8_t *msg, size_t len, uint8_t *out, size_t cap);
int64_t osf_meeting_finish(osf_meeting *m, const uint8_t *data, size_t len, uint8_t *out, size_t cap);   /* last message; ends the act */
void osf_meeting_end(osf_meeting *m);                      /* forget both planets and all keys */
void osf_meeting_free(osf_meeting *m);

/*
 * Storage planet: as large as the data it carries, with a limited life. The owner keeps it. The packed file is the head and then every
 * piece; it may be copied anywhere. The recipient asks for the key of each piece in a meeting for the act OSF_STORAGE_ACT. When the life
 * ends the keys cannot be made any more; what the recipient has read before stays with the recipient. NULL on bad arguments.
 */
typedef struct osf_storage osf_storage;
#define OSF_STORAGE_ACT "osf.storage"
#define OSF_PIECE ((size_t)1 << 20)                       /* bytes of data in every piece but the last, which may be shorter */
#define OSF_STORAGE_HEAD 24
#define OSF_STORAGE_SAVE_SIZE(recipient_len) OSF_ENCRYPT_SIZE(6 * (size_t)(recipient_len) + 200)
osf_storage *osf_storage_new(uint64_t size, uint64_t life_ms, const char *recipient);                    /* size: most bytes it can carry */
int64_t osf_storage_head(osf_storage *p, uint8_t *out, size_t cap);
int64_t osf_storage_pack(osf_storage *p, const uint8_t *data, size_t len, int32_t last, uint8_t *out, size_t cap);   /* next piece; cap: len + 16 */
/* `last` is 1 for the last piece, which is not empty unless there is no data at all: read ahead when the length is not known. */
/* `m`: osf_meeting_accept with the recipient as peer and OSF_STORAGE_ACT allowed. Returns the message for the recipient; cap: OSF_FRAME_SIZE(32).
   After the end of the planet the message carries no key and ends the meeting. */
int64_t osf_storage_answer(osf_storage *p, osf_meeting *m, const uint8_t *msg, size_t len, uint8_t *out, size_t cap);
int32_t osf_storage_alive(osf_storage *p);
void osf_storage_end(osf_storage *p);                      /* end its life now */
int64_t osf_storage_save(osf_storage *p, const char *key, char *out, size_t cap);                        /* encrypted text, only after the last piece */
osf_storage *osf_storage_load(const char *key, const char *text);                                        /* NULL also when its life is over */
void osf_storage_free(osf_storage *p);

/* The recipient's side. The program itself reads the file: piece i starts at OSF_STORAGE_HEAD + i * (OSF_PIECE + 16). */
typedef struct osf_visitor osf_visitor;
osf_visitor *osf_visitor_open(const uint8_t *head, size_t len, uint64_t file_size);                      /* NULL: not a packed file */
int64_t osf_visitor_pieces(const osf_visitor *v);
osf_meeting *osf_visitor_meeting(const osf_visitor *v, const char *key, const char *me, const char *owner,
                                 uint64_t delta_ms, uint64_t active_ms, uint64_t max_rtt_ms, uint64_t idle_ms);
int64_t osf_visitor_ask(const osf_visitor *v, osf_meeting *m, uint64_t i, uint8_t *out, size_t cap);     /* cap: OSF_FRAME_SIZE(8) */
/* `sealed`: piece i as it is in the file; cap: sealed_len - 16. OSF_DEAD: the planet or the meeting is gone; a new
   meeting shows which. OSF_FORGED: wrong key, or an altered or cut file. */
int64_t osf_visitor_read(const osf_visitor *v, osf_meeting *m, uint64_t i, const uint8_t *reply, size_t reply_len,
                         const uint8_t *sealed, size_t sealed_len, uint8_t *out, size_t cap);
void osf_visitor_free(osf_visitor *v);
const char *osf_version(void);

#ifdef __cplusplus
}
#endif
#endif
