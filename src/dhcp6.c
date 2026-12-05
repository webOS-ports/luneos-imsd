/*
 * The P-CSCF of an IPv6 IMS PDN, by DHCPv6
 *
 * When oFono's context settings carry no P-CSCF (Odido's IMS PDN on the
 * A3: the RIL hands over the address and DNS servers only), the UE asks
 * for it as TS 24.229 9.2.1 allows: a stateless DHCPv6 Information-Request
 * (RFC 8415 18.2.6) on the PDN's interface, asking for the SIP servers'
 * domain names and addresses (RFC 3319, options 21 and 22). The network
 * answers that on Odido; it does not answer a Solicit, and the RA has no
 * P-CSCF of its own.
 *
 * The client DUID is a DUID-LL (RFC 8415 11.4) with a random link-layer
 * address, made once per run: an rmnet interface has no hardware address
 * of its own to put there.
 *
 * Copyright (C) 2026 Herman van Hazendonk <github.com@herrie.org>
 * SPDX-License-Identifier: Apache-2.0
 */
#include "imsd.h"

#include <arpa/inet.h>
#include <errno.h>
#include <glib-unix.h>
#include <net/if.h>
#include <string.h>
#include <unistd.h>

#define MSG_INFO_REQUEST 11
#define MSG_REPLY 7
#define OPT_CLIENTID 1
#define OPT_ORO 6
#define OPT_ELAPSED 8
#define OPT_STATUS 13
#define OPT_SIP_DOMAINS 21
#define OPT_SIP_ADDRS 22
#define OPT_DNS 23
#define OPT_DOMAINS 24

#define CLIENT_PORT 546
#define SERVER_PORT 547
#define ALL_SERVERS "ff02::1:2"         /* All_DHCP_Relay_Agents_and_Servers */

/* retransmission (RFC 8415 18.2.6, 15): IRT 1 s, doubling; imsd gives up
 * after a minute rather than going on to MRT, and the PDN code asks again
 * later */
#ifndef DHCP6_IRT_MS
#define DHCP6_IRT_MS 1000
#endif
#define DHCP6_TRIES 6

static void put16(guint8 *p, guint16 v)
{
    p[0] = (guint8)(v >> 8);
    p[1] = (guint8)v;
}

static guint16 get16(const guint8 *p)
{
    return (guint16)(p[0] << 8 | p[1]);
}

gsize ims_dhcp6_info_request(guint8 *buf, gsize size, guint32 xid, const guint8 *duid,
                             gsize duid_len, guint16 elapsed_cs)
{
    static const guint16 oro[] = { OPT_SIP_DOMAINS, OPT_SIP_ADDRS, OPT_DNS, OPT_DOMAINS };
    gsize n = 4 + 4 + duid_len + 4 + 2 * G_N_ELEMENTS(oro) + 4 + 2, at = 0;

    /* a DUID is 2 to 130 octets (RFC 8415 11.1) */
    if (!buf || !duid || duid_len < 2 || duid_len > 130 || xid > 0xffffff || size < n)
        return 0;
    buf[at++] = MSG_INFO_REQUEST;
    buf[at++] = (guint8)(xid >> 16);
    buf[at++] = (guint8)(xid >> 8);
    buf[at++] = (guint8)xid;
    put16(buf + at, OPT_CLIENTID);
    put16(buf + at + 2, (guint16)duid_len);
    memcpy(buf + at + 4, duid, duid_len);
    at += 4 + duid_len;
    put16(buf + at, OPT_ORO);
    put16(buf + at + 2, (guint16)(2 * G_N_ELEMENTS(oro)));
    at += 4;
    for (gsize i = 0; i < G_N_ELEMENTS(oro); i++, at += 2)
        put16(buf + at, oro[i]);
    put16(buf + at, OPT_ELAPSED);
    put16(buf + at + 2, 2);
    put16(buf + at + 4, elapsed_cs);
    at += 6;
    return at;
}

/* option 21: a list of uncompressed DNS names (RFC 8415 10); NULL when
 * malformed */
static char **domain_list(const guint8 *p, gsize len)
{
    GPtrArray *out = g_ptr_array_new_with_free_func(g_free);
    GString *name = g_string_new(NULL);
    gsize i = 0;

    while (i < len) {
        guint8 l = p[i++];

        if (!l) {
            if (name->len)
                g_ptr_array_add(out, g_strdup(name->str));
            g_string_truncate(name, 0);
            continue;
        }
        /* a label is at most 63 octets, a name at most 255 */
        if (l > 63 || l > len - i || name->len + l + 1 > 255) {
            g_string_free(name, TRUE);
            g_ptr_array_free(out, TRUE);
            return NULL;
        }
        if (name->len)
            g_string_append_c(name, '.');
        for (guint8 k = 0; k < l; k++) {
            char c = (char)p[i + k];

            /* a host name's letters, digits and hyphens; nothing that
             * could break a SIP header */
            if (!g_ascii_isalnum(c) && c != '-') {
                g_string_free(name, TRUE);
                g_ptr_array_free(out, TRUE);
                return NULL;
            }
            g_string_append_c(name, c);
        }
        i += l;
    }
    /* a last name without its terminating zero length is cut short */
    g_string_free(name, TRUE);
    if (!out->len) {
        g_ptr_array_free(out, TRUE);
        return NULL;
    }
    g_ptr_array_add(out, NULL);
    return (char **)g_ptr_array_free(out, FALSE);
}

static gboolean usable(const struct in6_addr *a)
{
    return !IN6_IS_ADDR_UNSPECIFIED(a) && !IN6_IS_ADDR_LOOPBACK(a) &&
           !IN6_IS_ADDR_MULTICAST(a) && !IN6_IS_ADDR_LINKLOCAL(a) && !IN6_IS_ADDR_V4MAPPED(a);
}

gboolean ims_dhcp6_is_reply(const guint8 *msg, gsize len, guint32 xid)
{
    return msg && len >= 4 && msg[0] == MSG_REPLY &&
           ((guint32)msg[1] << 16 | (guint32)msg[2] << 8 | msg[3]) == (xid & 0xffffff);
}

char **ims_dhcp6_parse_reply(const guint8 *msg, gsize len, guint32 xid, char ***domains)
{
    GPtrArray *addrs;
    gsize at = 4;

    if (domains)
        *domains = NULL;
    if (!ims_dhcp6_is_reply(msg, len, xid))
        return NULL;
    addrs = g_ptr_array_new_with_free_func(g_free);
    while (at + 4 <= len) {
        guint16 code = get16(msg + at), olen = get16(msg + at + 2);
        const guint8 *v = msg + at + 4;

        if (olen > len - at - 4)
            break;                      /* cut short: what came before stands */
        at += 4 + (gsize)olen;
        if (code == OPT_STATUS && olen >= 2 && get16(v) != 0) {
            /* the server refuses: nothing it says counts */
            g_ptr_array_set_size(addrs, 0);
            if (domains)
                g_clear_pointer(domains, g_strfreev);
            break;
        }
        if (code == OPT_SIP_DOMAINS && domains && !*domains)
            *domains = domain_list(v, olen);
        if (code != OPT_SIP_ADDRS || olen % 16)
            continue;
        for (gsize i = 0; i < olen; i += 16) {
            struct in6_addr a;
            char s[INET6_ADDRSTRLEN];
            gboolean dup = FALSE;

            memcpy(&a, v + i, sizeof(a));
            if (!usable(&a) || !inet_ntop(AF_INET6, &a, s, sizeof(s)))
                continue;
            for (guint k = 0; k < addrs->len; k++)
                dup = dup || !strcmp(addrs->pdata[k], s);
            if (!dup)
                g_ptr_array_add(addrs, g_strdup(s));
        }
    }
    if (!addrs->len) {
        g_ptr_array_free(addrs, TRUE);
        if (domains)
            g_clear_pointer(domains, g_strfreev);
        return NULL;
    }
    g_ptr_array_add(addrs, NULL);
    return (char **)g_ptr_array_free(addrs, FALSE);
}

struct _ImsDhcp6 {
    int fd;
    guint watch, timer;
    guint32 xid;
    guint8 duid[10];
    struct sockaddr_in6 dst;
    gint64 start;
    guint tries;
    guint timeout_ms;
    ImsDhcp6Func done;
    gpointer data;
};

/* one transmission of the request, elapsed time since the first */
static void send_request(ImsDhcp6 *q)
{
    guint8 buf[128];
    gint64 cs = (g_get_monotonic_time() - q->start) / 10000;
    gsize n = ims_dhcp6_info_request(buf, sizeof(buf), q->xid, q->duid, sizeof(q->duid),
                                     (guint16)MIN(cs, 0xffff));

    /* a failed send is a lost packet: the next try sends again */
    if (n && sendto(q->fd, buf, n, 0, (const struct sockaddr *)&q->dst, sizeof(q->dst)) < 0)
        g_debug("dhcp6: send: %s", g_strerror(errno));
    q->tries++;
}

static void finish(ImsDhcp6 *q, char **addrs)
{
    if (q->watch) {
        g_source_remove(q->watch);
        q->watch = 0;
    }
    if (q->timer) {
        g_source_remove(q->timer);
        q->timer = 0;
    }
    /* last: the callback may free q */
    q->done(q, addrs, q->data);
}

static gboolean on_timer(gpointer data)
{
    ImsDhcp6 *q = data;

    q->timer = 0;
    if (q->tries >= DHCP6_TRIES) {
        finish(q, NULL);
        return G_SOURCE_REMOVE;
    }
    send_request(q);
    /* RT = 2 RTprev, +-10 % (RFC 8415 15) */
    q->timeout_ms = 2 * q->timeout_ms;
    q->timer = g_timeout_add(q->timeout_ms * (guint)g_random_int_range(90, 111) / 100,
                             on_timer, q);
    return G_SOURCE_REMOVE;
}

static gboolean on_read(int fd, GIOCondition cond, gpointer data)
{
    ImsDhcp6 *q = data;
    guint8 buf[1500];
    ssize_t n;
    char **addrs;

    (void)cond;
    n = recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
    if (n < 0)
        return G_SOURCE_CONTINUE;       /* EAGAIN and the like: wait on */
    addrs = ims_dhcp6_parse_reply(buf, (gsize)n, q->xid, NULL);
    /* A Reply to this transaction is the server's answer even with no
     * P-CSCF in it (Odido's on a Nexus 5: DNS servers only), and asking
     * again would only get the same: done, so that the configured P-CSCFs
     * are used now rather than after a minute of retransmissions. */
    if (!addrs && !ims_dhcp6_is_reply(buf, (gsize)n, q->xid))
        return G_SOURCE_CONTINUE;       /* someone else's */
    /* the watch is removed by returning so: finish() must not remove it */
    q->watch = 0;
    finish(q, addrs);
    return G_SOURCE_REMOVE;
}

static gboolean sock_fail(int fd, const char *what, GError **error)
{
    int err = errno;

    g_set_error(error, G_IO_ERROR, g_io_error_from_errno(err), "dhcp6: %s: %s", what,
                g_strerror(err));
    if (fd >= 0)
        close(fd);
    return FALSE;
}

/* a socket from client_port on iface (any interface if iface is NULL) */
static gboolean open_socket(ImsDhcp6 *q, const char *iface, guint ifindex, guint16 client_port,
                            GError **error)
{
    struct sockaddr_in6 me = { .sin6_family = AF_INET6, .sin6_port = htons(client_port),
                               .sin6_scope_id = ifindex };
    int on = 1, fd = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);

    if (fd < 0)
        return sock_fail(fd, "socket", error);
    /* the IMS PDN's own: a client on another interface may hold port 546 */
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) < 0 ||
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof(on)) < 0)
        return sock_fail(fd, "setsockopt", error);
    if (iface && setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, iface, (socklen_t)strlen(iface)) < 0)
        return sock_fail(fd, "SO_BINDTODEVICE", error);
    if (ifindex && setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_IF, &ifindex, sizeof(ifindex)) < 0)
        return sock_fail(fd, "IPV6_MULTICAST_IF", error);
    if (bind(fd, (const struct sockaddr *)&me, sizeof(me)) < 0)
        return sock_fail(fd, "bind", error);
    q->fd = fd;
    return TRUE;
}

ImsDhcp6 *ims_dhcp6_query_to(const char *iface, const char *server, guint16 server_port,
                             guint16 client_port, ImsDhcp6Func done, gpointer user_data,
                             GError **error)
{
    ImsDhcp6 *q;
    guint ifindex = 0;

    if (iface && !(ifindex = if_nametoindex(iface))) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_NOT_FOUND, "dhcp6: no interface %s", iface);
        return NULL;
    }
    q = g_new0(ImsDhcp6, 1);
    q->fd = -1;
    q->done = done;
    q->data = user_data;
    q->dst.sin6_family = AF_INET6;
    q->dst.sin6_port = htons(server_port);
    q->dst.sin6_scope_id = ifindex;
    if (!server || inet_pton(AF_INET6, server, &q->dst.sin6_addr) != 1) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "dhcp6: bad server %s",
                    server ? server : "");
        g_free(q);
        return NULL;
    }
    if (!open_socket(q, iface, ifindex, client_port, error)) {
        g_free(q);
        return NULL;
    }
    q->xid = g_random_int() & 0xffffff;
    put16(q->duid, 3);                  /* DUID-LL */
    put16(q->duid + 2, 1);              /* Ethernet */
    for (gsize i = 4; i < sizeof(q->duid); i++)
        q->duid[i] = (guint8)g_random_int();
    /* a locally administered unicast address, so it claims no vendor's */
    q->duid[4] = (guint8)((q->duid[4] | 0x02) & ~0x01);
    q->start = g_get_monotonic_time();
    q->timeout_ms = DHCP6_IRT_MS;
    q->watch = g_unix_fd_add(q->fd, G_IO_IN, on_read, q);
    send_request(q);
    q->timer = g_timeout_add(q->timeout_ms, on_timer, q);
    return q;
}

ImsDhcp6 *ims_dhcp6_query(const char *iface, ImsDhcp6Func done, gpointer user_data,
                          GError **error)
{
    if (!iface || !*iface) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "dhcp6: no interface");
        return NULL;
    }
    return ims_dhcp6_query_to(iface, ALL_SERVERS, SERVER_PORT, CLIENT_PORT, done, user_data,
                              error);
}

void ims_dhcp6_free(ImsDhcp6 *q)
{
    if (!q)
        return;
    if (q->watch)
        g_source_remove(q->watch);
    if (q->timer)
        g_source_remove(q->timer);
    if (q->fd >= 0)
        close(q->fd);
    g_free(q);
}
