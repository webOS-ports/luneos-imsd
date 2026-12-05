/*
 * IPv6 for the LTE IMS PDN: the DHCPv6 P-CSCF query against a fake server,
 * the XFRM messages for either family, SIP sockets on ::1, and SDP
 *
 * Copyright (C) 2026 Herman van Hazendonk <github.com@herrie.org>
 * SPDX-License-Identifier: Apache-2.0
 */
#include "imsd.h"

#include <arpa/inet.h>
#include <errno.h>
#include <glib-unix.h>
#include <linux/netlink.h>
#include <linux/xfrm.h>
#include <string.h>
#include <unistd.h>

/* ------------------------------------------------------------- DHCPv6 */

static const guint8 duid[] = { 0, 3, 0, 1, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };

static void opt(GByteArray *b, guint16 code, const void *v, guint16 len)
{
    guint8 h[4] = { (guint8)(code >> 8), (guint8)code, (guint8)(len >> 8), (guint8)len };

    g_byte_array_append(b, h, 4);
    if (len)
        g_byte_array_append(b, v, len);
}

static void opt_addrs(GByteArray *b, guint16 code, const char *const *addrs)
{
    GByteArray *v = g_byte_array_new();

    for (; *addrs; addrs++) {
        struct in6_addr a;

        g_assert_cmpint(inet_pton(AF_INET6, *addrs, &a), ==, 1);
        g_byte_array_append(v, (const guint8 *)&a, 16);
    }
    opt(b, code, v->data, (guint16)v->len);
    g_byte_array_unref(v);
}

/* a Reply as the network sends it: server id, P-CSCFs, DNS servers */
static GByteArray *reply(guint8 type, guint32 xid, const char *const *pcscf)
{
    static const char *const dns[] = { "2001:db8:ffff::2", "2001:db8:ffff::3", NULL };
    static const guint8 server[] = { 0, 1, 0, 1, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 };
    GByteArray *b = g_byte_array_new();
    guint8 h[4] = { type, (guint8)(xid >> 16), (guint8)(xid >> 8), (guint8)xid };

    g_byte_array_append(b, h, 4);
    opt(b, 2, server, sizeof(server));
    opt(b, 1, duid, sizeof(duid));
    if (pcscf)
        opt_addrs(b, 22, pcscf);
    opt_addrs(b, 23, dns);
    return b;
}

static void test_dhcp6_request(void)
{
    guint8 buf[128];
    gsize n = ims_dhcp6_info_request(buf, sizeof(buf), 0xabcdef, duid, sizeof(duid), 150);
    static const guint8 want[] = {
        11, 0xab, 0xcd, 0xef,
        0, 1, 0, 10, 0, 3, 0, 1, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55,
        0, 6, 0, 8, 0, 21, 0, 22, 0, 23, 0, 24,
        0, 8, 0, 2, 0, 150,
    };

    g_assert_cmpmem(buf, n, want, sizeof(want));
    /* exactly big enough, one short, a transaction id past 24 bits, a DUID
     * out of range */
    g_assert_cmpuint(ims_dhcp6_info_request(buf, sizeof(want), 1, duid, sizeof(duid), 0), ==,
                     sizeof(want));
    g_assert_cmpuint(ims_dhcp6_info_request(buf, sizeof(want) - 1, 1, duid, sizeof(duid), 0),
                     ==, 0);
    g_assert_cmpuint(ims_dhcp6_info_request(buf, sizeof(buf), 0x1000000, duid, sizeof(duid), 0),
                     ==, 0);
    g_assert_cmpuint(ims_dhcp6_info_request(buf, sizeof(buf), 1, duid, 1, 0), ==, 0);
    g_assert_cmpuint(ims_dhcp6_info_request(buf, 512, 1, duid, 131, 0), ==, 0);
    g_assert_cmpuint(ims_dhcp6_info_request(buf, sizeof(buf), 1, NULL, 10, 0), ==, 0);
}

static void test_dhcp6_reply(void)
{
    static const char *const two[] = { "2001:db8:0:3120::66", "2001:db8:0:3220::66", NULL };
    static const char *const odd[] = { "fe80::1", "::", "ff02::1", "::1", "::ffff:10.0.0.1",
                                       "2001:db8::1", "2001:db8::1", NULL };
    static const char *const none[] = { "fe80::1", NULL };
    GByteArray *r = reply(7, 0x123456, two);
    char **domains = (char **)1;
    char **a = ims_dhcp6_parse_reply(r->data, r->len, 0x123456, &domains);

    g_assert_nonnull(a);
    g_assert_cmpuint(g_strv_length(a), ==, 2);
    g_assert_cmpstr(a[0], ==, "2001:db8:0:3120::66");
    g_assert_cmpstr(a[1], ==, "2001:db8:0:3220::66");
    g_assert_null(domains);
    g_strfreev(a);
    /* someone else's transaction, not a Reply, cut short */
    g_assert_null(ims_dhcp6_parse_reply(r->data, r->len, 0x123457, NULL));
    r->data[0] = 2;                     /* Advertise */
    g_assert_null(ims_dhcp6_parse_reply(r->data, r->len, 0x123456, NULL));
    r->data[0] = 7;
    g_assert_null(ims_dhcp6_parse_reply(r->data, 3, 0x123456, NULL));
    g_assert_null(ims_dhcp6_parse_reply(NULL, 0, 0x123456, NULL));
    /* a Reply to the transaction whatever it carries; nothing else */
    g_assert_true(ims_dhcp6_is_reply(r->data, r->len, 0x123456));
    g_assert_true(ims_dhcp6_is_reply(r->data, 4, 0x123456));
    g_assert_false(ims_dhcp6_is_reply(r->data, r->len, 0x123457));
    g_assert_false(ims_dhcp6_is_reply(r->data, 3, 0x123456));
    g_assert_false(ims_dhcp6_is_reply(NULL, 0, 0x123456));
    r->data[0] = 2;
    g_assert_false(ims_dhcp6_is_reply(r->data, r->len, 0x123456));
    r->data[0] = 7;
    /* the P-CSCF option cut off by the end of the packet */
    {
        /* header, server id, client id, option 22's header */
        guint plen = 4 + (4 + 14) + (4 + 10) + 4;

        g_assert_null(ims_dhcp6_parse_reply(r->data, plen + 20, 0x123456, NULL));
        /* cut after one whole address: still the option is not taken */
        g_assert_null(ims_dhcp6_parse_reply(r->data, plen + 16, 0x123456, NULL));
        /* a whole option before the cut still counts */
        a = ims_dhcp6_parse_reply(r->data, plen + 32, 0x123456, NULL);
        g_assert_cmpuint(g_strv_length(a), ==, 2);
        g_strfreev(a);
    }
    g_byte_array_unref(r);

    /* no P-CSCF option at all, as a Reply to a Solicit might be; names
     * alone are no answer, and are not handed back */
    r = reply(7, 1, NULL);
    g_assert_null(ims_dhcp6_parse_reply(r->data, r->len, 1, NULL));
    {
        static const guint8 names[] = { 1, 'p', 0 };

        opt(r, 21, names, sizeof(names));
        domains = (char **)1;
        g_assert_null(ims_dhcp6_parse_reply(r->data, r->len, 1, &domains));
        g_assert_null(domains);
    }
    g_byte_array_unref(r);

    /* only usable ones, each once */
    r = reply(7, 2, odd);
    a = ims_dhcp6_parse_reply(r->data, r->len, 2, NULL);
    g_assert_cmpuint(g_strv_length(a), ==, 1);
    g_assert_cmpstr(a[0], ==, "2001:db8::1");
    g_strfreev(a);
    g_byte_array_unref(r);
    r = reply(7, 2, none);
    g_assert_null(ims_dhcp6_parse_reply(r->data, r->len, 2, NULL));
    g_byte_array_unref(r);

    /* a length that is no multiple of 16: the option is skipped */
    r = reply(7, 3, NULL);
    {
        guint8 v[17] = { 0x20, 0x01, 0x0d, 0xb8, [15] = 1 };

        opt(r, 22, v, sizeof(v));
    }
    g_assert_null(ims_dhcp6_parse_reply(r->data, r->len, 3, NULL));
    opt_addrs(r, 22, two);
    a = ims_dhcp6_parse_reply(r->data, r->len, 3, NULL);
    g_assert_cmpuint(g_strv_length(a), ==, 2);
    g_strfreev(a);
    g_byte_array_unref(r);

    /* a status other than success: nothing counts, even what came before */
    r = reply(7, 4, two);
    {
        static const guint8 st[] = { 0, 1, 'n', 'o' };

        opt(r, 13, st, sizeof(st));
    }
    g_assert_null(ims_dhcp6_parse_reply(r->data, r->len, 4, &domains));
    g_assert_null(domains);
    g_byte_array_unref(r);
    /* success is no refusal */
    r = reply(7, 5, two);
    {
        static const guint8 st[] = { 0, 0 };

        opt(r, 13, st, sizeof(st));
    }
    a = ims_dhcp6_parse_reply(r->data, r->len, 5, NULL);
    g_assert_cmpuint(g_strv_length(a), ==, 2);
    g_strfreev(a);
    g_byte_array_unref(r);
}

static void test_dhcp6_domains(void)
{
    static const char *const one[] = { "2001:db8::66", NULL };
    static const guint8 names[] = { 5, 'p', 'c', 's', 'c', 'f', 3, 'i', 'm', 's', 0,
                                    1, 'x', 0 };
    static const guint8 bad_char[] = { 3, 'a', ' ', 'b', 0 };
    static const guint8 long_label[] = { 64 };
    static const guint8 past_end[] = { 9, 'a', 'b', 0 };
    static const guint8 unterminated[] = { 1, 'a', 0, 1, 'b' };
    struct {
        const guint8 *v;
        guint16 len;
        const char *first;
        guint count;
    } cases[] = {
        { names, sizeof(names), "pcscf.ims", 2 },
        { bad_char, sizeof(bad_char), NULL, 0 },
        { long_label, sizeof(long_label), NULL, 0 },
        { past_end, sizeof(past_end), NULL, 0 },
        { unterminated, sizeof(unterminated), "a", 1 },
    };

    for (gsize i = 0; i < G_N_ELEMENTS(cases); i++) {
        GByteArray *r = reply(7, 9, one);
        char **domains = NULL;
        char **a;

        opt(r, 21, cases[i].v, cases[i].len);
        a = ims_dhcp6_parse_reply(r->data, r->len, 9, &domains);
        g_assert_cmpuint(g_strv_length(a), ==, 1);
        if (!cases[i].first) {
            g_assert_null(domains);
        } else {
            g_assert_cmpuint(g_strv_length(domains), ==, cases[i].count);
            g_assert_cmpstr(domains[0], ==, cases[i].first);
        }
        if (cases[i].count == 2)
            g_assert_cmpstr(domains[1], ==, "x");
        g_strfreev(domains);
        g_strfreev(a);
        g_byte_array_unref(r);
    }
    /* a name over 255 octets */
    {
        GByteArray *r = reply(7, 9, one), *v = g_byte_array_new();
        guint8 label[64] = { 63 };
        char **domains = NULL;
        char **a;

        memset(label + 1, 'a', 63);
        for (int i = 0; i < 5; i++)
            g_byte_array_append(v, label, sizeof(label));
        g_byte_array_append(v, (const guint8 *)"", 1);
        opt(r, 21, v->data, (guint16)v->len);
        a = ims_dhcp6_parse_reply(r->data, r->len, 9, &domains);
        g_assert_null(domains);
        g_strfreev(a);
        g_byte_array_unref(v);
        g_byte_array_unref(r);
    }
    /* a label of 64 octets, all there */
    {
        GByteArray *r = reply(7, 9, one);
        guint8 v[66] = { 64 };
        char **domains = NULL;
        char **a;

        memset(v + 1, 'a', 64);
        opt(r, 21, v, sizeof(v));
        a = ims_dhcp6_parse_reply(r->data, r->len, 9, &domains);
        g_assert_null(domains);
        g_strfreev(a);
        g_byte_array_unref(r);
    }
}

/* the fake server: a socket on ::1 that answers Information-Requests */
typedef struct {
    int fd;
    guint16 port;
    guint requests;
    guint answer_after;                 /* answer the nth request, 0: never */
    gboolean wrong_xid_first;           /* answer for someone else first */
    gboolean no_pcscf;                  /* answer with DNS servers only */
    guint16 last_elapsed;
    guint8 last_type;
    gboolean saw_oro_22;
} FakeServer;

static void server_open(FakeServer *s)
{
    struct sockaddr_in6 a = { .sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT };
    socklen_t l = sizeof(a);

    s->fd = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    g_assert_cmpint(s->fd, >=, 0);
    g_assert_cmpint(bind(s->fd, (struct sockaddr *)&a, sizeof(a)), ==, 0);
    g_assert_cmpint(getsockname(s->fd, (struct sockaddr *)&a, &l), ==, 0);
    s->port = ntohs(a.sin6_port);
}

static gboolean server_in(int fd, GIOCondition cond, gpointer data)
{
    FakeServer *s = data;
    static const char *const pcscf[] = { "2001:db8::66", NULL };
    guint8 buf[512];
    struct sockaddr_in6 from;
    socklen_t fl = sizeof(from);
    ssize_t n = recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&from, &fl);
    guint32 xid;

    (void)cond;
    if (n < 4)
        return G_SOURCE_CONTINUE;
    s->requests++;
    s->last_type = buf[0];
    xid = (guint32)buf[1] << 16 | (guint32)buf[2] << 8 | buf[3];
    for (ssize_t i = 4; i + 4 <= n;) {
        guint16 code = (guint16)(buf[i] << 8 | buf[i + 1]);
        guint16 len = (guint16)(buf[i + 2] << 8 | buf[i + 3]);

        if (i + 4 + len > n)
            break;
        if (code == 8 && len == 2)
            s->last_elapsed = (guint16)(buf[i + 4] << 8 | buf[i + 5]);
        if (code == 6)
            for (guint k = 0; k + 1 < len; k += 2)
                s->saw_oro_22 = s->saw_oro_22 || (buf[i + 4 + k] == 0 && buf[i + 5 + k] == 22);
        i += 4 + len;
    }
    if (s->answer_after && s->requests == s->answer_after) {
        GByteArray *r;

        if (s->wrong_xid_first) {
            r = reply(7, (xid + 1) & 0xffffff, pcscf);
            sendto(fd, r->data, r->len, 0, (struct sockaddr *)&from, fl);
            g_byte_array_unref(r);
        }
        r = reply(7, xid, s->no_pcscf ? NULL : pcscf);
        sendto(fd, r->data, r->len, 0, (struct sockaddr *)&from, fl);
        g_byte_array_unref(r);
    }
    return G_SOURCE_CONTINUE;
}

typedef struct {
    gboolean done;
    char **addrs;
    gboolean free_in_cb;
} QueryResult;

static void query_done(ImsDhcp6 *q, char **addrs, gpointer data)
{
    QueryResult *r = data;

    r->done = TRUE;
    r->addrs = addrs;
    if (r->free_in_cb)
        ims_dhcp6_free(q);
}

static void run_until(gboolean *flag, guint ms)
{
    gint64 end = g_get_monotonic_time() + (gint64)ms * 1000;

    while (!*flag && g_get_monotonic_time() < end)
        g_main_context_iteration(NULL, FALSE) || (g_usleep(1000), TRUE);
}

static void test_dhcp6_query(void)
{
    FakeServer s = { .answer_after = 1 };
    QueryResult r = { 0 };
    GError *e = NULL;
    ImsDhcp6 *q;
    guint w;

    server_open(&s);
    w = g_unix_fd_add(s.fd, G_IO_IN, server_in, &s);
    q = ims_dhcp6_query_to(NULL, "::1", s.port, 0, query_done, &r, &e);
    g_assert_no_error(e);
    run_until(&r.done, 2000);
    g_assert_true(r.done);
    g_assert_cmpuint(s.requests, ==, 1);
    g_assert_cmpuint(s.last_type, ==, 11);
    g_assert_true(s.saw_oro_22);
    g_assert_cmpstr(r.addrs[0], ==, "2001:db8::66");
    g_assert_null(r.addrs[1]);
    g_strfreev(r.addrs);
    ims_dhcp6_free(q);
    g_source_remove(w);
    close(s.fd);
}

/* lost packets: sent again, the same transaction, the time it took told;
 * someone else's reply passed over */
static void test_dhcp6_retransmit(void)
{
    FakeServer s = { .answer_after = 3, .wrong_xid_first = TRUE };
    QueryResult r = { .free_in_cb = TRUE };
    GError *e = NULL;
    guint w;

    server_open(&s);
    w = g_unix_fd_add(s.fd, G_IO_IN, server_in, &s);
    g_assert_nonnull(ims_dhcp6_query_to(NULL, "::1", s.port, 0, query_done, &r, &e));
    g_assert_no_error(e);
    run_until(&r.done, 3000);
    g_assert_true(r.done);
    g_assert_cmpuint(s.requests, ==, 3);
    /* IRT 20 ms, doubling: the third at about 60 ms, in centiseconds */
    g_assert_cmpuint(s.last_elapsed, >=, 4);
    g_assert_cmpstr(r.addrs[0], ==, "2001:db8::66");
    g_strfreev(r.addrs);
    g_source_remove(w);
    close(s.fd);
}

/* a Reply with no P-CSCF (Odido's to a Nexus 5): done with NULL at once,
 * not after a minute of asking again; someone else's still passed over */
static void test_dhcp6_no_pcscf(void)
{
    FakeServer s = { .answer_after = 1, .wrong_xid_first = TRUE, .no_pcscf = TRUE };
    QueryResult r = { 0 };
    gboolean later = FALSE;
    GError *e = NULL;
    ImsDhcp6 *q;
    guint w;

    server_open(&s);
    w = g_unix_fd_add(s.fd, G_IO_IN, server_in, &s);
    q = ims_dhcp6_query_to(NULL, "::1", s.port, 0, query_done, &r, &e);
    g_assert_no_error(e);
    run_until(&r.done, 2000);
    g_assert_true(r.done);
    g_assert_null(r.addrs);
    g_assert_cmpuint(s.requests, ==, 1);
    run_until(&later, 200);
    g_assert_cmpuint(s.requests, ==, 1);
    ims_dhcp6_free(q);
    g_source_remove(w);
    close(s.fd);
}

/* no answer: done with NULL after the last try, and nothing sent after */
static void test_dhcp6_no_answer(void)
{
    FakeServer s = { 0 };
    QueryResult r = { 0 };
    GError *e = NULL;
    ImsDhcp6 *q;
    guint w;
    gboolean later = FALSE;
    gint64 t0 = g_get_monotonic_time();

    server_open(&s);
    w = g_unix_fd_add(s.fd, G_IO_IN, server_in, &s);
    q = ims_dhcp6_query_to(NULL, "::1", s.port, 0, query_done, &r, &e);
    g_assert_no_error(e);
    run_until(&r.done, 5000);
    /* doubling from 20 ms over six tries: 20+40+...+640 ms, -10 % */
    g_assert_cmpint(g_get_monotonic_time() - t0, >=, (gint64)1100 * 1000);
    /* the last try said how long it had been: over 600 ms */
    g_assert_cmpuint(s.last_elapsed, >=, 50);
    g_assert_true(r.done);
    g_assert_null(r.addrs);
    g_assert_cmpuint(s.requests, ==, 6);
    run_until(&later, 100);
    g_assert_cmpuint(s.requests, ==, 6);
    ims_dhcp6_free(q);
    g_source_remove(w);
    close(s.fd);
}

/* freed before any answer: no callback */
static void test_dhcp6_cancel(void)
{
    FakeServer s = { .answer_after = 2 };
    QueryResult r = { 0 };
    gboolean later = FALSE;
    ImsDhcp6 *q;
    guint w;

    server_open(&s);
    w = g_unix_fd_add(s.fd, G_IO_IN, server_in, &s);
    q = ims_dhcp6_query_to(NULL, "::1", s.port, 0, query_done, &r, NULL);
    g_assert_nonnull(q);
    ims_dhcp6_free(q);
    ims_dhcp6_free(NULL);
    run_until(&later, 200);
    g_assert_false(r.done);
    g_assert_cmpuint(s.requests, <=, 1);
    g_source_remove(w);
    close(s.fd);
}

static void test_dhcp6_errors(void)
{
    GError *e = NULL;

    g_assert_null(ims_dhcp6_query(NULL, query_done, NULL, &e));
    g_assert_error(e, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT);
    g_clear_error(&e);
    g_assert_null(ims_dhcp6_query("", query_done, NULL, &e));
    g_assert_error(e, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT);
    g_clear_error(&e);
    g_assert_null(ims_dhcp6_query("imsd-no-such0", query_done, NULL, &e));
    g_assert_error(e, G_IO_ERROR, G_IO_ERROR_NOT_FOUND);
    g_clear_error(&e);
    g_assert_null(ims_dhcp6_query_to(NULL, "10.0.0.1", 547, 0, query_done, NULL, &e));
    g_assert_error(e, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT);
    g_clear_error(&e);
    g_assert_null(ims_dhcp6_query_to(NULL, NULL, 547, 0, query_done, NULL, &e));
    g_assert_error(e, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT);
    g_clear_error(&e);
}

/* --------------------------------------------------------------- XFRM */

static GPtrArray *sent;                 /* copies of the messages */
static guint fail_at;                   /* fail the nth message, 0: none */

static int fake_send(struct nlmsghdr *nh, GError **error)
{
    g_ptr_array_add(sent, g_memdup2(nh, nh->nlmsg_len));
    if (fail_at && sent->len == fail_at) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_EXISTS, "xfrm: fake");
        return -EEXIST;
    }
    return 0;
}

static ImsSaSet *sa_set(const char *ue, const char *pcscf, gboolean tunnel)
{
    ImsSaSet *s = g_new0(ImsSaSet, 1);

    s->ue = g_strdup(ue);
    s->pcscf = g_strdup(pcscf);
    if (tunnel) {
        s->tunnel_local = g_strdup("192.168.1.2");
        s->tunnel_remote = g_strdup("192.0.2.1");
        s->tunnel_reqid = 7;
    }
    s->alg = g_strdup("hmac-sha-1-96");
    s->ealg = g_strdup("null");
    s->port_uc = 5000; s->port_us = 5001; s->port_pc = 5062; s->port_ps = 5064;
    s->spi_uc = 11; s->spi_us = 12; s->spi_pc = 13; s->spi_ps = 14;
    s->reqid_base = 100;
    return s;
}

static char *xaddr(int fam, const xfrm_address_t *a)
{
    char s[INET6_ADDRSTRLEN];

    return g_strdup(inet_ntop(fam, fam == AF_INET ? (const void *)&a->a4 : (const void *)a->a6,
                              s, sizeof(s)));
}

static const struct xfrm_user_tmpl *tmpls(const struct nlmsghdr *nh, guint *n)
{
    const struct nlattr *a = (const void *)((const char *)NLMSG_DATA(nh) +
                                            NLMSG_ALIGN(sizeof(struct xfrm_userpolicy_info)));
    const char *end = (const char *)nh + nh->nlmsg_len;

    for (; (const char *)a + NLA_HDRLEN <= end; a = (const void *)((const char *)a +
                                                                  NLA_ALIGN(a->nla_len)))
        if (a->nla_type == XFRMA_TMPL) {
            *n = (guint)((a->nla_len - NLA_HDRLEN) / sizeof(struct xfrm_user_tmpl));
            return (const void *)((const char *)a + NLA_HDRLEN);
        }
    *n = 0;
    return NULL;
}

static void check_install(const char *ue, const char *pcscf, int fam, gboolean tunnel)
{
    ImsSaSet *s = sa_set(ue, pcscf, tunnel);
    GError *e = NULL;
    guint plen = fam == AF_INET6 ? 128 : 32;

    sent = g_ptr_array_new_with_free_func(g_free);
    g_assert_true(ims_xfrm_install(s, &e));
    g_assert_no_error(e);
    g_assert_cmpuint(sent->len, ==, 12);
    for (guint i = 0; i < 4; i++) {
        const struct nlmsghdr *nh = sent->pdata[i];
        const struct xfrm_usersa_info *sa = NLMSG_DATA(nh);
        g_autofree char *src = xaddr(fam, &sa->saddr), *dst = xaddr(fam, &sa->id.daddr);
        g_autofree char *ssrc = xaddr(fam, &sa->sel.saddr);
        gboolean out = i < 2;

        g_assert_cmpuint(nh->nlmsg_type, ==, XFRM_MSG_NEWSA);
        g_assert_cmpuint(sa->family, ==, fam);
        g_assert_cmpuint(sa->sel.family, ==, fam);
        g_assert_cmpuint(sa->sel.prefixlen_s, ==, plen);
        g_assert_cmpuint(sa->sel.prefixlen_d, ==, plen);
        g_assert_cmpuint(sa->mode, ==, XFRM_MODE_TRANSPORT);
        g_assert_cmpstr(src, ==, out ? ue : pcscf);
        g_assert_cmpstr(dst, ==, out ? pcscf : ue);
        g_assert_cmpstr(ssrc, ==, src);
    }
    for (guint i = 4; i < 12; i++) {
        const struct nlmsghdr *nh = sent->pdata[i];
        const struct xfrm_userpolicy_info *p = NLMSG_DATA(nh);
        g_autofree char *src = xaddr(fam, &p->sel.saddr), *dst = xaddr(fam, &p->sel.daddr);
        gboolean out = i < 8;
        guint n;
        const struct xfrm_user_tmpl *t = tmpls(nh, &n);

        g_assert_cmpuint(nh->nlmsg_type, ==, XFRM_MSG_NEWPOLICY);
        g_assert_cmpuint(p->sel.family, ==, fam);
        g_assert_cmpuint(p->sel.prefixlen_s, ==, plen);
        g_assert_cmpstr(src, ==, out ? ue : pcscf);
        g_assert_cmpstr(dst, ==, out ? pcscf : ue);
        g_assert_cmpuint(n, ==, tunnel ? 2 : 1);
        g_assert_nonnull(t);
        g_assert_cmpuint(t[0].family, ==, fam);
        g_assert_cmpuint(t[0].mode, ==, XFRM_MODE_TRANSPORT);
        if (tunnel) {
            g_autofree char *tsrc = xaddr(AF_INET, &t[1].saddr);

            g_assert_cmpuint(t[1].family, ==, AF_INET);
            g_assert_cmpuint(t[1].mode, ==, XFRM_MODE_TUNNEL);
            g_assert_cmpstr(tsrc, ==, out ? "192.168.1.2" : "192.0.2.1");
        }
    }
    /* taken down: 8 policies and 4 SAs, of the same family */
    g_ptr_array_set_size(sent, 0);
    ims_xfrm_remove(s);
    g_assert_cmpuint(sent->len, ==, 12);
    for (guint i = 0; i < 12; i++) {
        const struct nlmsghdr *nh = sent->pdata[i];

        if (i < 8) {
            const struct xfrm_userpolicy_id *id = NLMSG_DATA(nh);

            g_assert_cmpuint(nh->nlmsg_type, ==, XFRM_MSG_DELPOLICY);
            g_assert_cmpuint(id->sel.family, ==, fam);
        } else {
            const struct xfrm_usersa_id *id = NLMSG_DATA(nh);
            g_autofree char *dst = xaddr(fam, &id->daddr);

            g_assert_cmpuint(nh->nlmsg_type, ==, XFRM_MSG_DELSA);
            g_assert_cmpuint(id->family, ==, fam);
            g_assert_cmpstr(dst, ==, i < 10 ? pcscf : ue);
        }
    }
    ims_sa_set_free(s);
    g_ptr_array_unref(sent);
}

static void test_xfrm(void)
{
    ims_xfrm_set_sender(fake_send);
    check_install("10.1.2.3", "10.9.9.9", AF_INET, FALSE);
    check_install("10.1.2.3", "10.9.9.9", AF_INET, TRUE);
    check_install("2001:db8:1:2::3", "2001:db8::66", AF_INET6, FALSE);
    /* an IPv6 inner address in an IPv4 tunnel */
    check_install("2001:db8:1:2::3", "2001:db8::66", AF_INET6, TRUE);
    ims_xfrm_set_sender(NULL);
}

static void test_xfrm_refused(void)
{
    static const char *const bad[][2] = {
        { "10.1.2.3", "2001:db8::66" }, { "2001:db8::3", "10.9.9.9" },
        { "rmnet1", "10.9.9.9" }, { NULL, NULL },
    };
    GError *e = NULL;

    ims_xfrm_set_sender(fake_send);
    for (gsize i = 0; i < G_N_ELEMENTS(bad); i++) {
        ImsSaSet *s = sa_set(bad[i][0], bad[i][1], FALSE);

        sent = g_ptr_array_new_with_free_func(g_free);
        g_assert_false(ims_xfrm_install(s, &e));
        g_assert_error(e, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT);
        g_clear_error(&e);
        g_assert_cmpuint(sent->len, ==, 0);
        ims_sa_set_free(s);
        g_ptr_array_unref(sent);
    }
    /* a tunnel whose ends are of two families */
    {
        ImsSaSet *s = sa_set("10.1.2.3", "10.9.9.9", TRUE);

        g_free(s->tunnel_remote);
        s->tunnel_remote = g_strdup("2001:db8::1");
        sent = g_ptr_array_new_with_free_func(g_free);
        g_assert_false(ims_xfrm_install(s, &e));
        g_assert_error(e, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT);
        g_clear_error(&e);
        g_assert_cmpuint(sent->len, ==, 0);
        ims_sa_set_free(s);
        g_ptr_array_unref(sent);
    }
    /* the kernel refuses the third SA: the two before are taken down */
    {
        ImsSaSet *s = sa_set("2001:db8:1:2::3", "2001:db8::66", FALSE);

        sent = g_ptr_array_new_with_free_func(g_free);
        fail_at = 3;
        g_assert_false(ims_xfrm_install(s, &e));
        g_assert_error(e, G_IO_ERROR, G_IO_ERROR_EXISTS);
        g_clear_error(&e);
        fail_at = 0;
        g_assert_cmpuint(sent->len, ==, 5);
        g_assert_cmpuint(((struct nlmsghdr *)sent->pdata[3])->nlmsg_type, ==, XFRM_MSG_DELSA);
        g_assert_cmpuint(((struct nlmsghdr *)sent->pdata[4])->nlmsg_type, ==, XFRM_MSG_DELSA);
        ims_sa_set_free(s);
        g_ptr_array_unref(sent);
    }
    ims_xfrm_set_sender(NULL);
}

/* ---------------------------------------------------------- transport */

typedef struct {
    guint n;
    char *data;
    ImsTpKind kind;
    char *peer;
    guint16 pport, lport;
} Got;

static void got(ImsTransport *tp, const char *data, gsize len, ImsTpKind kind,
                const char *peer, guint16 pport, guint16 lport, gpointer user_data)
{
    Got *g = user_data;

    (void)tp;
    g->n++;
    g_free(g->data);
    g_free(g->peer);
    g->data = g_strndup(data, len);
    g->kind = kind;
    g->peer = g_strdup(peer);
    g->pport = pport;
    g->lport = lport;
}

static void got_clear(Got *g)
{
    g_free(g->data);
    g_free(g->peer);
    memset(g, 0, sizeof(*g));
}

static guint16 free_port(int type)
{
    struct sockaddr_in6 a = { .sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT };
    socklen_t l = sizeof(a);
    int fd = socket(AF_INET6, type, 0);

    g_assert_cmpint(fd, >=, 0);
    g_assert_cmpint(bind(fd, (struct sockaddr *)&a, sizeof(a)), ==, 0);
    g_assert_cmpint(getsockname(fd, (struct sockaddr *)&a, &l), ==, 0);
    close(fd);
    return ntohs(a.sin6_port);
}

static void run_until_n(Got *g, guint n)
{
    gint64 end = g_get_monotonic_time() + (gint64)2 * G_USEC_PER_SEC;

    while (g->n < n && g_get_monotonic_time() < end)
        g_main_context_iteration(NULL, FALSE) || (g_usleep(1000), TRUE);
    g_assert_cmpuint(g->n, >=, n);
}

/* our SIP sockets on an IPv6 address, the P-CSCF's on another */
static void test_transport_ipv6(void)
{
    Got ua = { 0 }, pc = { 0 };
    guint16 uc = free_port(SOCK_STREAM), us = free_port(SOCK_STREAM);
    guint16 pcc = free_port(SOCK_STREAM), pcs = free_port(SOCK_STREAM);
    GError *e = NULL;
    ImsTransport *me = ims_transport_new("::1", uc, us, got, &ua, &e);
    ImsTransport *p;

    g_assert_no_error(e);
    p = ims_transport_new("::1", pcc, pcs, got, &pc, &e);
    g_assert_no_error(e);
    g_assert_cmpuint(ims_transport_port_c(me), ==, uc);
    g_assert_cmpuint(ims_transport_port_s(me), ==, us);

    /* UDP from our client port to theirs */
    g_assert_true(ims_transport_send_udp(me, FALSE, "::1", pcs, "REGISTER", 8, &e));
    g_assert_no_error(e);
    run_until_n(&pc, 1);
    g_assert_cmpstr(pc.data, ==, "REGISTER");
    g_assert_cmpint(pc.kind, ==, IMS_TP_UDP);
    g_assert_cmpstr(pc.peer, ==, "::1");
    g_assert_cmpuint(pc.pport, ==, uc);
    g_assert_cmpuint(pc.lport, ==, pcs);

    /* TCP to the P-CSCF's server port; the same connection again with the
     * address spelt out in full */
    g_assert_true(ims_transport_send_tcp(me, "::1", pcs, "INVITE 1\r\n\r\n", 12, &e));
    g_assert_no_error(e);
    run_until_n(&pc, 2);
    g_assert_cmpint(pc.kind, ==, IMS_TP_TCP);
    g_assert_cmpstr(pc.data, ==, "INVITE 1\r\n\r\n");
    g_assert_cmpuint(pc.pport, ==, uc);
    g_assert_true(ims_transport_send_tcp(me, "0:0:0:0:0:0:0:1", pcs, "INVITE 2\r\n\r\n", 12,
                                         &e));
    g_assert_no_error(e);
    run_until_n(&pc, 3);
    g_assert_cmpstr(pc.data, ==, "INVITE 2\r\n\r\n");
    /* the same connection: the same far port */
    g_assert_cmpuint(pc.pport, ==, uc);

    /* the P-CSCF answers on the connection it took */
    g_assert_true(ims_transport_reply(p, IMS_TP_TCP, pc.peer, pc.pport, pc.lport,
                                      "SIP/2.0 100 Trying\r\n\r\n", 22, &e));
    g_assert_no_error(e);
    run_until_n(&ua, 1);
    g_assert_cmpstr(ua.data, ==, "SIP/2.0 100 Trying\r\n\r\n");
    g_assert_cmpstr(ua.peer, ==, "::1");
    g_assert_cmpuint(ua.pport, ==, pcs);

    /* an IPv4 destination from IPv6 sockets fails cleanly */
    g_assert_false(ims_transport_send_udp(me, FALSE, "127.0.0.1", pcs, "x", 1, &e));
    g_assert_nonnull(e);
    g_clear_error(&e);
    g_assert_false(ims_transport_send_udp(me, FALSE, "[::1]", pcs, "x", 1, &e));
    g_assert_nonnull(e);
    g_clear_error(&e);

    ims_transport_free(me);
    ims_transport_free(p);
    while (g_main_context_iteration(NULL, FALSE))
        ;
    got_clear(&ua);
    got_clear(&pc);
}

static void test_transport_bad_address(void)
{
    GError *e = NULL;

    g_assert_null(ims_transport_new("[::1]", 0, 0, got, NULL, &e));
    g_assert_nonnull(e);
    g_clear_error(&e);
    g_assert_null(ims_transport_new("rmnet1", 0, 0, got, NULL, &e));
    g_assert_nonnull(e);
    g_clear_error(&e);
}

/* ---------------------------------------------------------------- SDP */

static void test_sdp_ipv6(void)
{
    g_autofree char *offer = ims_sdp_offer("2001:db8:1:2::3", 40000, 7, 1);
    g_autofree char *offer4 = ims_sdp_offer("10.1.2.3", 40000, 7, 1);
    static const char head6[] =
        "v=0\r\no=- 1 1 IN IP6 2001:db8::9\r\ns=-\r\nc=IN IP6 2001:db8::9\r\nt=0 0\r\n"
        "m=audio 50000 RTP/AVP 97\r\na=rtpmap:97 AMR-WB/16000/1\r\n";
    static const char mixed[] =
        "v=0\r\no=- 1 1 IN IP6 2001:db8::9\r\ns=-\r\nc=IN IP6 10.0.0.9\r\nt=0 0\r\n"
        "m=audio 50000 RTP/AVP 97\r\na=rtpmap:97 AMR-WB/16000/1\r\n";
    static const char media6[] =
        "v=0\r\no=- 1 1 IN IP4 10.0.0.9\r\ns=-\r\nc=IN IP4 10.0.0.9\r\nt=0 0\r\n"
        "m=audio 50000 RTP/AVP 97\r\nc=IN IP6 2001:db8::a\r\na=rtpmap:97 AMR-WB/16000/1\r\n";
    ImsSdpMedia m;
    GError *e = NULL;

    g_assert_nonnull(strstr(offer, "o=- 7 1 IN IP6 2001:db8:1:2::3\r\n"));
    g_assert_nonnull(strstr(offer, "c=IN IP6 2001:db8:1:2::3\r\n"));
    g_assert_nonnull(strstr(offer4, "c=IN IP4 10.1.2.3\r\n"));
    g_assert_true(ims_sdp_parse(head6, &m, &e));
    g_assert_no_error(e);
    g_assert_cmpstr(m.addr, ==, "2001:db8::9");
    g_assert_cmpuint(m.port, ==, 50000);
    ims_sdp_media_clear(&m);
    /* the address type must be the address's */
    g_assert_false(ims_sdp_parse(mixed, &m, &e));
    g_assert_error(e, G_IO_ERROR, G_IO_ERROR_INVALID_DATA);
    g_clear_error(&e);
    /* the media's own connection line wins */
    g_assert_true(ims_sdp_parse(media6, &m, &e));
    g_assert_cmpstr(m.addr, ==, "2001:db8::a");
    {
        g_autofree char *ans = ims_sdp_answer("2001:db8:1:2::3", 40000, &m, 7, 2, FALSE);

        g_assert_nonnull(strstr(ans, "c=IN IP6 2001:db8:1:2::3\r\n"));
    }
    ims_sdp_media_clear(&m);
}

int main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);
    g_test_add_func("/dhcp6/request", test_dhcp6_request);
    g_test_add_func("/dhcp6/reply", test_dhcp6_reply);
    g_test_add_func("/dhcp6/domains", test_dhcp6_domains);
    g_test_add_func("/dhcp6/query", test_dhcp6_query);
    g_test_add_func("/dhcp6/retransmit", test_dhcp6_retransmit);
    g_test_add_func("/dhcp6/no-answer", test_dhcp6_no_answer);
    g_test_add_func("/dhcp6/no-pcscf", test_dhcp6_no_pcscf);
    g_test_add_func("/dhcp6/cancel", test_dhcp6_cancel);
    g_test_add_func("/dhcp6/errors", test_dhcp6_errors);
    g_test_add_func("/xfrm/families", test_xfrm);
    g_test_add_func("/xfrm/refused", test_xfrm_refused);
    g_test_add_func("/transport/ipv6", test_transport_ipv6);
    g_test_add_func("/transport/bad-address", test_transport_bad_address);
    g_test_add_func("/sdp/ipv6", test_sdp_ipv6);
    return g_test_run();
}
