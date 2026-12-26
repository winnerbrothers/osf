/* cc examples/c/hello.c rust/target/release/libosf_core.a -lpthread -ldl -lm -o hello && ./hello */
#include "../../rust/include/osf.h"
#include <stdio.h>
#include <string.h>

int main(void) {
    char key[OSF_KEY_SIZE], box[OSF_ENCRYPT_SIZE(100)], sig[OSF_SIGNATURE_SIZE];
    uint8_t text[100];
    const char *msg = "turn left";
    if (osf_new_key(key, sizeof key) < 0) return 1;

    if (osf_encrypt(key, (const uint8_t *)msg, strlen(msg), "", box, sizeof box) < 0) return 1;
    int64_t n = osf_decrypt(key, box, "", text, sizeof text);
    printf("decrypted: %.*s\n", (int)n, text);

    if (osf_sign(key, (const uint8_t *)msg, strlen(msg), "cmd", sig, sizeof sig) < 0) return 1;
    printf("genuine: %d, altered: %d\n", (int)osf_verify(key, (const uint8_t *)msg, strlen(msg), sig, "cmd", 2000),
           (int)osf_verify(key, (const uint8_t *)"turn right", 10, sig, "cmd", 2000));
    return 0;
}
