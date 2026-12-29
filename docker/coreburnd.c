/*
 * coreburnd -- Fenwick Systems legacy field-logging daemon, master
 * tier. Same NX + canary + PIE as the veteran tier -- this bug isn't
 * a stack bug at all, so none of those three apply to it either way.
 *
 * WRITE <count> <size>\n<total raw bytes> -- "store <count> records
 * of <size> bytes each." The size check computes
 * `total = (unsigned)count * (unsigned)size` and only rejects it if
 * it's zero or bigger than this connection's own read buffer -- it
 * never checks `total` against the ACTUAL heap buffer the data gets
 * copied into (`g_note`, a fixed 64-byte malloc()). Pick count/size
 * so their product wraps mod 2**32 into something between 65 and
 * 8192: the check passes, and the memcpy into g_note overflows into
 * whatever malloc() handed back right after it -- the next chunk's
 * own header bytes first, then its user data.
 *
 * Two heap ints sit immediately after g_note, in allocation order:
 * g_checkpoint, then g_unlock. A long enough overflow reaches the
 * first on its way to the second -- same checkpoint-before-exploit
 * pacing every tier in this ladder uses, just through heap layout
 * instead of a stack offset this time.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <openssl/hmac.h>
#include <openssl/evp.h>

#define PORT 7605
#define NOTE_CAP 64
#define PAYLOAD_CAP 8192
#define CHECKPOINT_MAGIC 0xBEEF
#define UNLOCK_MAGIC 0xC0DE

static const char *DEBUG_BUILD_TAG = "DBG_BUILD=HLC{XXXXXXXXXX}";

static char CTF_SECRET[256];
static char BOX_ID[128] = "coreburn-master-heapshift";
static char FLAG_PREFIX[16] = "HLC";

static void hlc_flag(int n, char *out, size_t outsz) {
    unsigned char *digest;
    unsigned int len;
    char msg[160];
    snprintf(msg, sizeof(msg), "%s:%d", BOX_ID, n);
    digest = HMAC(EVP_sha256(), CTF_SECRET, (int)strlen(CTF_SECRET),
                  (unsigned char *)msg, strlen(msg), NULL, &len);
    char hex[65];
    for (unsigned int i = 0; i < len; i++) sprintf(hex + i * 2, "%02x", digest[i]);
    hex[len * 2] = '\0';
    snprintf(out, outsz, "%s{%.10s}", FLAG_PREFIX, hex);
}

static void send_line(int fd, const char *s) { write(fd, s, strlen(s)); }

static int readn(int fd, char *out, size_t want) {
    size_t got = 0;
    while (got < want) {
        ssize_t n = read(fd, out + got, want - got);
        if (n <= 0) return -1;
        got += (size_t)n;
    }
    return 0;
}

static ssize_t read_until(int fd, char *out, size_t cap, char stop) {
    size_t i = 0;
    while (i + 1 < cap) {
        ssize_t n = read(fd, out + i, 1);
        if (n <= 0) return -1;
        i++;
        if (out[i - 1] == stop) break;
    }
    out[i] = '\0';
    return (ssize_t)i;
}

static void handle_client(int fd) {
    /* Allocated back-to-back, nothing else on the heap yet in this
     * freshly-forked child -- glibc hands these out adjacently. */
    char *note = malloc(NOTE_CAP);
    volatile unsigned int *checkpoint = malloc(sizeof(unsigned int));
    volatile unsigned int *unlock = malloc(sizeof(unsigned int));
    *checkpoint = 0;
    *unlock = 0;
#ifdef COREBURN_DEBUG_HEAP
    fprintf(stderr, "note=%p checkpoint=%p unlock=%p (checkpoint-note=%ld unlock-note=%ld)\n",
            (void *)note, (void *)checkpoint, (void *)unlock,
            (long)((char *)checkpoint - note), (long)((char *)unlock - note));
#endif

    char f1[64];
    hlc_flag(1, f1, sizeof(f1));

    char banner[896];
    snprintf(banner, sizeof(banner),
        "=== FENWICK SYSTEMS coreburnd (master/heapshift build) ===\n"
        "Recon flag: %s\n"
        "NX + canary + PIE on this build (none of them are stack mitigations,\n"
        "and this isn't a stack bug). Challenge binary: GET /coreburnd on the file port.\n"
        "Commands: HELP, WRITE <count> <size>\\n<count*size raw bytes, mod 2^32>\n",
        f1);
    send_line(fd, banner);

    char line[128];
    static char payload[PAYLOAD_CAP];
    for (;;) {
        ssize_t n = read_until(fd, line, sizeof(line), '\n');
        if (n <= 0) break;
        while (n > 0 && (line[n-1] == '\n' || line[n-1] == '\r')) line[--n] = '\0';

        if (strncmp(line, "HELP", 4) == 0) {
            send_line(fd, "WRITE <count> <size> followed by (count*size mod 2^32) raw bytes.\n"
                          "The bounds check only looks at that wrapped product, never at the\n"
                          "actual 64-byte heap buffer your data lands in.\n");
        } else if (strncmp(line, "WRITE ", 6) == 0) {
            unsigned int count = 0, size = 0;
            if (sscanf(line + 6, "%u %u", &count, &size) != 2) {
                send_line(fd, "ERR usage: WRITE <count> <size>\n");
                continue;
            }
            unsigned int total = count * size; /* VULN: 32-bit unsigned wraparound,
                never checked against NOTE_CAP, only against this connection's own
                read buffer below */
            if (total == 0 || total > sizeof(payload)) {
                send_line(fd, "ERR bad size\n");
                continue;
            }
            if (readn(fd, payload, total) < 0) break;
            memcpy(note, payload, total); /* VULN: total can exceed NOTE_CAP */
            send_line(fd, "ok\n");

            if (*checkpoint == CHECKPOINT_MAGIC) {
                static int checkpoint_awarded = 0;
                if (!checkpoint_awarded) {
                    checkpoint_awarded = 1;
                    char f3[64];
                    hlc_flag(3, f3, sizeof(f3));
                    char msg[128];
                    snprintf(msg, sizeof(msg), "CHECKPOINT: adjacent chunk reached. Flag 3: %s\n", f3);
                    send_line(fd, msg);
                }
            }
            if (*unlock == UNLOCK_MAGIC) {
                char f4[64];
                hlc_flag(4, f4, sizeof(f4));
                char msg[256];
                int ml = snprintf(msg, sizeof(msg),
                    "UNLOCK confirmed (heap write hijacked control flow). Flag 4: %s\n"
                    "Spawning a shell on this connection...\n", f4);
                write(fd, msg, ml);
                char cmd[64];
                snprintf(cmd, sizeof(cmd), "/bin/sh -i <&%d >&%d 2>&%d", fd, fd, fd);
                system(cmd);
                close(fd);
                _exit(0);
            }
        } else {
            send_line(fd, "ERR unknown command\n");
        }
    }
    close(fd);
}

int main(void) {
    const char *secret = getenv("CTF_SECRET");
    if (!secret) { fprintf(stderr, "CTF_SECRET must be set\n"); return 1; }
    snprintf(CTF_SECRET, sizeof(CTF_SECRET), "%s", secret);
    const char *prefix = getenv("FLAG_PREFIX");
    if (prefix) snprintf(FLAG_PREFIX, sizeof(FLAG_PREFIX), "%s", prefix);
    fprintf(stderr, "build tag: %s\n", DEBUG_BUILD_TAG);

    signal(SIGCHLD, SIG_IGN);

    int srv = socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(PORT);
    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) < 0) { perror("bind"); return 1; }
    if (listen(srv, 16) < 0) { perror("listen"); return 1; }

    fprintf(stderr, "coreburnd listening on :%d\n", PORT);
    for (;;) {
        int fd = accept(srv, NULL, NULL);
        if (fd < 0) continue;
        pid_t pid = fork();
        if (pid == 0) {
            close(srv);
            handle_client(fd);
            _exit(0);
        }
        close(fd);
    }
    return 0;
}
