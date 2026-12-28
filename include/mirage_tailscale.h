#ifndef MIRAGE_TAILSCALE_H
#define MIRAGE_TAILSCALE_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Optional host socket protection callback (e.g. Android VpnService.protect(fd)).
 * Return 0 on success or a non-zero errno-style error code on failure. */
typedef int (*mirage_protect_fd_cb)(int fd, void *user_data);

/* Starts an in-process Tailscale/Headscale userspace node from JSON config.
 * Returns a positive handle (> 0) on success, or 0 on error (with *err_out set). */
int64_t mirage_tailscale_start(
    const char *config_json,
    mirage_protect_fd_cb protect_cb,
    void *user_data,
    char **err_out
);

/* Returns live node status as a newly allocated JSON string. Free with mirage_tailscale_string_free(). */
char *mirage_tailscale_status_json(int64_t handle, char **err_out);

/* Opens a TCP stream over the Tailnet to addr (host:port or IP:port). Returns handle > 0 or 0 on error. */
int64_t mirage_tailscale_dial_tcp(
    int64_t handle,
    const char *addr,
    uint32_t timeout_ms,
    char **err_out
);

/* Writes len bytes to a Tailnet TCP stream. Returns bytes written or -1 on error. */
ssize_t mirage_tailscale_stream_write(
    int64_t stream_handle,
    const uint8_t *data,
    size_t len,
    char **err_out
);

/* Reads up to cap bytes from a Tailnet TCP stream. Returns >0, 0 on EOF/timeout, or -1 on error. */
ssize_t mirage_tailscale_stream_read(
    int64_t stream_handle,
    uint8_t *buf,
    size_t cap,
    uint32_t timeout_ms,
    char **err_out
);

/* Closes and releases a Tailnet TCP stream handle. Safe on 0 or unknown handles. */
void mirage_tailscale_stream_close(int64_t stream_handle);

/* Sends one UDP datagram to target and waits for one reply. Returns reply bytes or -1 on error. */
ssize_t mirage_tailscale_udp_exchange(
    int64_t handle,
    const char *target,
    const uint8_t *req,
    size_t req_len,
    uint8_t *resp_buf,
    size_t resp_cap,
    uint32_t timeout_ms,
    char **err_out
);

/* Sends a raw RFC 1035 DNS wire query to MagicDNS. Returns response length or -1 on error. */
ssize_t mirage_tailscale_dns_query(
    int64_t handle,
    const uint8_t *query,
    size_t query_len,
    uint8_t *resp_buf,
    size_t resp_cap,
    uint32_t timeout_ms,
    char **err_out
);

/* Updates the selected exit node (IP/hostname/DNSName/StableID; empty clears). Returns 0 or -1. */
int mirage_tailscale_set_exit_node(
    int64_t handle,
    const char *exit_node,
    int allow_lan,
    char **err_out
);

/* Stops and frees a Tailnet node handle. Safe on 0 or unknown handles. */
void mirage_tailscale_stop(int64_t handle);

/* Frees a string allocated by libmirage_tailnet. Safe on NULL. */
void mirage_tailscale_string_free(char *s);

#ifdef __cplusplus
}
#endif

#endif /* MIRAGE_TAILSCALE_H */
