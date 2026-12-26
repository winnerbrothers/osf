/* One act: a phone asks a door to open. Both sides make a planet for it, and both forget them when the door has answered.
   Here both run in one process; on two devices each side sends its messages over the network.
   cc examples/c/meeting.c rust/target/release/libosf_core.a -lpthread -ldl -lm -o meeting && ./meeting */
#include "../../rust/include/osf.h"
#include <stdio.h>
#include <string.h>

int main(void) {
    char key[OSF_KEY_SIZE], act[65];
    uint8_t msg[OSF_MSG_MAX], reply[OSF_MSG_MAX];
    const char *allowed[] = {"open"};                          /* the acts the door allows */
    if (osf_new_key(key, sizeof key) < 0) return 1;            /* registered once, kept by both devices */

    osf_meeting *phone = osf_meeting_request(key, "phone", "door", "open", (const uint8_t *)"front", 5, 2000, 3600000, 0, 60000);
    osf_meeting *door = osf_meeting_accept(key, "door", "phone", allowed, 1, 2000, 3600000, 0, 60000);
    if (!phone || !door) return 1;

    int64_t n = osf_meeting_start(phone, msg, sizeof msg);
    for (osf_meeting *turn = door; n > 0; turn = turn == door ? phone : door) {
        n = osf_meeting_step(turn, msg, (size_t)n, reply, sizeof reply);
        if (n > 0) memcpy(msg, reply, (size_t)n);
    }
    if (n < 0 || !osf_meeting_ready(door)) { printf("refused: %d\n", (int)n); return 1; }
    if (osf_meeting_act(door, act, sizeof act) < 0) return 1;
    printf("door: \"%s\" is asked by the phone\n", act);

    n = osf_meeting_finish(door, (const uint8_t *)"opened", 6, reply, sizeof reply);
    if (n < 0) return 1;
    n = osf_meeting_hear(phone, reply, (size_t)n, msg, sizeof msg);
    if (n < 0) return 1;
    printf("phone: %.*s\n", (int)n, msg);
    printf("planets left: %d\n", (int)(osf_meeting_alive(phone) + osf_meeting_alive(door)));
    osf_meeting_free(phone);
    osf_meeting_free(door);
    return 0;
}
