#ifndef MIRAGE_H
#define MIRAGE_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct MirageClient MirageClient;
typedef struct MirageStream MirageStream;
typedef struct MirageUdpSocket MirageUdpSocket;

/* Generates a 256-bit base64url PSK. Free with mirage_string_free(). */
char *mirage_keygen(void);

/* Frees a string allocated by libmirage (e.g. from mirage_keygen or err_out). */
void mirage_string_free(char *s);

/* Creates a Mirage v1 client handle from a `mirage://` share URI. */
MirageClient *mirage_client_new_from_uri(const char *uri, char **err_out);

/* Frees a MirageClient handle and stops background tasks. */
void mirage_client_free(MirageClient *client);

/* Opens a forward-secret Mirage v1 TCP stream to host:port. */
MirageStream *mirage_tcp_connect(
    const MirageClient *client,
    const char *host,
    uint16_t port,
    char **err_out
);

/* Writes len bytes to a Mirage TCP stream. Returns bytes written or -1 on error. */
ssize_t mirage_tcp_write(MirageStream *stream, const uint8_t *data, size_t len);

/* Reads up to cap bytes from a Mirage TCP stream. Returns >0, 0 on EOF, or -1 on error. */
ssize_t mirage_tcp_read(MirageStream *stream, uint8_t *buf, size_t cap);

/* Sends a Mirage Close frame (half-close write direction). Returns 0 or -1. */
int mirage_tcp_close_write(MirageStream *stream);

/* Frees a MirageStream handle. */
void mirage_tcp_free(MirageStream *stream);

/* Opens a logical Mirage v1 UDP socket (native UDP + automatic UDP-over-TCP failover). */
MirageUdpSocket *mirage_udp_open(const MirageClient *client, char **err_out);

/* Sends a UDP datagram to host:port via Mirage v1. Returns payload length or -1. */
ssize_t mirage_udp_send(
    MirageUdpSocket *sock,
    const char *host,
    uint16_t port,
    const uint8_t *data,
    size_t len
);

/* Receives a UDP reply with timeout_ms. Returns payload len (>0), 0 on timeout, or -1. */
ssize_t mirage_udp_recv(
    MirageUdpSocket *sock,
    uint8_t *buf,
    size_t cap,
    uint32_t timeout_ms,
    char *src_host_buf,
    size_t src_host_cap,
    uint16_t *src_port_out
);

/* Closes a logical Mirage v1 UDP socket and releases NAT entries. */
void mirage_udp_free(MirageUdpSocket *sock);

#ifdef __cplusplus
}
#endif

#endif /* MIRAGE_H */
