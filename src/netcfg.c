/*
 * The LTE IMS PDN's interface, set up by hand
 *
 * oFono hands over the IMS context's settings and leaves the interface
 * alone, and connman only sets up internet contexts. So imsd does it:
 * the link up, the PDN's address on it (unless the RIL has put it there
 * already), and a routing table of its own for traffic from that address
 * (a rule from the address, a default route in the table out of the
 * interface), so IMS goes over the PDN whatever the main default route
 * is. A kernel without policy routing gets host routes in the main table
 * instead, to the P-CSCFs and to each call's media peer, and keeps its own
 * default route. IPv4 or IPv6, by the PDN's address.
 *
 * Copyright (C) 2026 Herman van Hazendonk <github.com@herrie.org>
 * SPDX-License-Identifier: Apache-2.0
 */
#include "imsd.h"

#include <arpa/inet.h>
#include <errno.h>
#include <linux/fib_rules.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define NL_BUF 512

typedef struct {
    struct nlmsghdr *nh;
    gsize size;
} Msg;

static gboolean start(Msg *m, guint8 *buf, gsize size, guint16 type, guint16 flags,
                      const void *hdr, gsize hdr_len)
{
    if (size < NLMSG_SPACE(hdr_len))
        return FALSE;
    memset(buf, 0, size);
    m->nh = (struct nlmsghdr *)(void *)buf;
    m->size = size;
    m->nh->nlmsg_len = (guint32)NLMSG_LENGTH(hdr_len);
    m->nh->nlmsg_type = type;
    m->nh->nlmsg_flags = (guint16)(NLM_F_REQUEST | NLM_F_ACK | flags);
    memcpy(NLMSG_DATA(m->nh), hdr, hdr_len);
    return TRUE;
}

static gboolean attr(Msg *m, guint16 type, const void *data, gsize len)
{
    gsize at = NLMSG_ALIGN(m->nh->nlmsg_len);
    struct rtattr *a;

    if (at + RTA_SPACE(len) > m->size)
        return FALSE;
    a = (struct rtattr *)(void *)((guint8 *)m->nh + at);
    a->rta_type = type;
    a->rta_len = (unsigned short)RTA_LENGTH(len);
    memcpy(RTA_DATA(a), data, len);
    m->nh->nlmsg_len = (guint32)(at + RTA_SPACE(len));
    return TRUE;
}

static gboolean attr_u32(Msg *m, guint16 type, guint32 v)
{
    return attr(m, type, &v, sizeof(v));
}

/* an address of family family as an attribute */
static gboolean attr_ip(Msg *m, guint16 type, int family, const char *addr)
{
    struct in6_addr a;

    if (ims_addr_family(addr) != family || inet_pton(family, addr, &a) != 1)
        return FALSE;
    return attr(m, type, &a, family == AF_INET ? sizeof(struct in_addr) : sizeof(a));
}

static guint host_len(int family)
{
    return family == AF_INET6 ? 128 : 32;
}

gsize ims_rtnl_link_up(guint8 *buf, gsize size, int ifindex)
{
    struct ifinfomsg h = { .ifi_family = AF_UNSPEC, .ifi_index = ifindex,
                           .ifi_flags = IFF_UP, .ifi_change = IFF_UP };
    Msg m;

    return start(&m, buf, size, RTM_NEWLINK, 0, &h, sizeof(h)) ? m.nh->nlmsg_len : 0;
}

gsize ims_rtnl_addr(guint8 *buf, gsize size, gboolean add, int ifindex, const char *addr,
                    guint prefix)
{
    int fam = ims_addr_family(addr);
    struct ifaddrmsg h = { .ifa_family = (guint8)fam, .ifa_prefixlen = (guint8)prefix,
                           .ifa_scope = RT_SCOPE_UNIVERSE, .ifa_index = (guint32)ifindex };
    Msg m;

    /* IPv6: no duplicate address detection on a point-to-point PDN */
    if (fam == AF_INET6)
        h.ifa_flags = IFA_F_NODAD;
    /* EXCL: an address already there is the RIL's, and stays */
    if (!fam || prefix > host_len(fam) ||
        !start(&m, buf, size, add ? RTM_NEWADDR : RTM_DELADDR,
               add ? NLM_F_CREATE | NLM_F_EXCL : 0, &h, sizeof(h)) ||
        !attr_ip(&m, IFA_LOCAL, fam, addr) || !attr_ip(&m, IFA_ADDRESS, fam, addr))
        return 0;
    return m.nh->nlmsg_len;
}

gsize ims_rtnl_rule(guint8 *buf, gsize size, gboolean add, const char *from, guint32 table,
                    guint32 priority)
{
    int fam = ims_addr_family(from);
    struct fib_rule_hdr h = { .family = (guint8)fam, .src_len = (guint8)host_len(fam),
                              .action = FR_ACT_TO_TBL };
    Msg m;

    if (!fam || !start(&m, buf, size, add ? RTM_NEWRULE : RTM_DELRULE,
                       add ? NLM_F_CREATE | NLM_F_EXCL : 0, &h, sizeof(h)) ||
        !attr_ip(&m, FRA_SRC, fam, from) || !attr_u32(&m, FRA_TABLE, table) ||
        !attr_u32(&m, FRA_PRIORITY, priority))
        return 0;
    return m.nh->nlmsg_len;
}

gsize ims_rtnl_default_route(guint8 *buf, gsize size, gboolean add, int ifindex,
                             const char *gateway, const char *src, guint32 table)
{
    int fam = ims_addr_family(src);
    /* IPv6 routes have no scope of their own: universe, as ip(8) sets */
    struct rtmsg h = { .rtm_family = (guint8)fam, .rtm_table = RT_TABLE_UNSPEC,
                       .rtm_protocol = RTPROT_STATIC, .rtm_type = RTN_UNICAST,
                       .rtm_scope = gateway || fam == AF_INET6 ? RT_SCOPE_UNIVERSE
                                                               : RT_SCOPE_LINK };
    Msg m;

    if (!fam || !start(&m, buf, size, add ? RTM_NEWROUTE : RTM_DELROUTE,
                       add ? NLM_F_CREATE | NLM_F_REPLACE : 0, &h, sizeof(h)) ||
        !attr_u32(&m, RTA_TABLE, table) || !attr_u32(&m, RTA_OIF, (guint32)ifindex) ||
        !attr_ip(&m, RTA_PREFSRC, fam, src) ||
        (gateway && !attr_ip(&m, RTA_GATEWAY, fam, gateway)))
        return 0;
    return m.nh->nlmsg_len;
}

/* send one request and read its ack; ok_errno is taken as success */
static gboolean talk(const guint8 *msg, gsize len, int ok_errno, GError **error)
{
    struct sockaddr_nl kernel = { .nl_family = AF_NETLINK };
    guint8 buf[NL_BUF] __attribute__((aligned(NLMSG_ALIGNTO)));
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    ssize_t n;
    int err = 0;

    if (fd < 0) {
        g_set_error(error, G_IO_ERROR, g_io_error_from_errno(errno), "rtnetlink: %s",
                    g_strerror(errno));
        return FALSE;
    }
    if (sendto(fd, msg, len, 0, (struct sockaddr *)&kernel, sizeof(kernel)) < 0) {
        err = errno;
    } else if ((n = recv(fd, buf, sizeof(buf), 0)) < (ssize_t)NLMSG_LENGTH(sizeof(struct nlmsgerr))) {
        err = n < 0 ? errno : EPROTO;
    } else {
        const struct nlmsghdr *h = (const struct nlmsghdr *)(const void *)buf;

        if (h->nlmsg_type == NLMSG_ERROR)
            err = -((const struct nlmsgerr *)NLMSG_DATA(h))->error;
    }
    close(fd);
    if (err && err != ok_errno) {
        g_set_error(error, G_IO_ERROR, g_io_error_from_errno(err), "rtnetlink: %s",
                    g_strerror(err));
        return FALSE;
    }
    return TRUE;
}

static gboolean talk_invalid(const char *addr, GError **error)
{
    g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "bad address %s",
                addr ? addr : "");
    return FALSE;
}

#define IMS_RT_TABLE 1771               /* imsd's own; any unused number */
#define IMS_RULE_PRIORITY 1771

/* a host route to one address on this PDN, in the main table, sourced from
 * our IMS address: the fallback when the kernel lacks source-based policy
 * routing (CONFIG_IPV6_MULTIPLE_TABLES off), so SIP and RTP still reach the
 * P-CSCFs and the media peers. */
gsize ims_rtnl_host_route(guint8 *buf, gsize size, gboolean add, int ifindex,
                          const char *dst, const char *gateway, const char *src)
{
    int fam = ims_addr_family(dst);
    struct rtmsg h = { .rtm_family = (guint8)fam, .rtm_dst_len = (guint8)host_len(fam),
                       .rtm_table = RT_TABLE_MAIN, .rtm_protocol = RTPROT_STATIC,
                       .rtm_type = RTN_UNICAST, .rtm_scope = RT_SCOPE_UNIVERSE };
    Msg m;

    if (!fam || !start(&m, buf, size, add ? RTM_NEWROUTE : RTM_DELROUTE,
                       add ? NLM_F_CREATE | NLM_F_REPLACE : 0, &h, sizeof(h)) ||
        !attr_ip(&m, RTA_DST, fam, dst) ||
        !attr_u32(&m, RTA_OIF, (guint32)ifindex) ||
        !attr_ip(&m, RTA_PREFSRC, fam, src) ||
        (gateway && !attr_ip(&m, RTA_GATEWAY, fam, gateway)) ||
        ims_addr_family(src) != fam || (gateway && ims_addr_family(gateway) != fam))
        return 0;
    return m.nh->nlmsg_len;
}

/* Without policy routing, the main-table host routes imsd has added, each
 * with the number of users (a P-CSCF, the calls whose media goes there), so
 * that each goes once nothing needs it and all go with the PDN. There is
 * one IMS PDN at a time. */
static struct {
    gboolean active;
    int ifindex;
    char *gateway;
    char *src;
    GHashTable *routes;                 /* address -> users, as a pointer */
} fallback;

static void fallback_del(const char *dst)
{
    guint8 buf[NL_BUF] __attribute__((aligned(NLMSG_ALIGNTO)));
    gsize n = ims_rtnl_host_route(buf, sizeof(buf), FALSE, fallback.ifindex, dst,
                                  fallback.gateway, fallback.src);

    if (n)
        talk(buf, n, ESRCH, NULL);
}

static void fallback_clear(void)
{
    if (fallback.routes) {
        GHashTableIter it;
        gpointer dst;

        g_hash_table_iter_init(&it, fallback.routes);
        while (fallback.ifindex && g_hash_table_iter_next(&it, &dst, NULL))
            fallback_del(dst);
        g_clear_pointer(&fallback.routes, g_hash_table_unref);
    }
    g_clear_pointer(&fallback.gateway, g_free);
    g_clear_pointer(&fallback.src, g_free);
    fallback.active = FALSE;
}

gboolean ims_netcfg_route_peer(const char *addr, GError **error)
{
    guint8 buf[NL_BUF] __attribute__((aligned(NLMSG_ALIGNTO)));
    guint users;
    gsize n;

    if (!fallback.active || !addr)
        return TRUE;                    /* the source rule covers it */
    users = GPOINTER_TO_UINT(g_hash_table_lookup(fallback.routes, addr));
    if (!users) {
        n = ims_rtnl_host_route(buf, sizeof(buf), TRUE, fallback.ifindex, addr,
                                fallback.gateway, fallback.src);
        if (!n)
            return talk_invalid(addr, error);
        if (!talk(buf, n, EEXIST, error))
            return FALSE;
    }
    g_hash_table_insert(fallback.routes, g_strdup(addr), GUINT_TO_POINTER(users + 1));
    return TRUE;
}

void ims_netcfg_unroute_peer(const char *addr)
{
    guint users;

    if (!fallback.active || !addr)
        return;
    users = GPOINTER_TO_UINT(g_hash_table_lookup(fallback.routes, addr));
    if (users > 1) {
        g_hash_table_insert(fallback.routes, g_strdup(addr), GUINT_TO_POINTER(users - 1));
    } else if (users == 1) {
        fallback_del(addr);
        g_hash_table_remove(fallback.routes, addr);
    }
}

gboolean ims_netcfg_up(ImsEnv *env, GError **error)
{
    guint8 buf[NL_BUF] __attribute__((aligned(NLMSG_ALIGNTO)));
    int idx = env->iface ? (int)if_nametoindex(env->iface) : 0;
    gsize n;

    if (!idx) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_NOT_FOUND, "no interface %s",
                    env->iface ? env->iface : "");
        return FALSE;
    }
    n = ims_rtnl_link_up(buf, sizeof(buf), idx);
    if (!talk(buf, n, 0, error))
        return FALSE;
    n = ims_rtnl_addr(buf, sizeof(buf), TRUE, idx, env->vip, env->prefix);
    if (!n)
        return talk_invalid(env->vip, error);
    /* talk() takes EEXIST as done: there is no telling it apart then */
    {
        GError *e = NULL;

        if (!talk(buf, n, 0, &e)) {
            if (!g_error_matches(e, G_IO_ERROR, G_IO_ERROR_EXISTS)) {
                g_propagate_error(error, e);
                return FALSE;
            }
            g_error_free(e);        /* the RIL's, left alone */
        } else {
            env->addr_added = TRUE;
        }
    }
    fallback_clear();                   /* a PDN before this one */
    /* The rule first: it tells whether the kernel does source-based policy
     * routing. One without (CONFIG_IPV6_MULTIPLE_TABLES off) files every
     * table id in the main table, so the default route meant for imsd's
     * table would land there and take over from the main default route. */
    n = ims_rtnl_rule(buf, sizeof(buf), TRUE, env->vip, IMS_RT_TABLE, IMS_RULE_PRIORITY);
    if (!n)
        return talk_invalid(env->vip, error);
    {
        GError *re = NULL;

        if (talk(buf, n, EEXIST, &re)) {
            n = ims_rtnl_default_route(buf, sizeof(buf), TRUE, idx, env->gateway, env->vip,
                                       IMS_RT_TABLE);
            if (n && talk(buf, n, 0, error))
                return TRUE;
            if (!n)
                talk_invalid(env->gateway, error);
            n = ims_rtnl_rule(buf, sizeof(buf), FALSE, env->vip, IMS_RT_TABLE,
                              IMS_RULE_PRIORITY);
            talk(buf, n, ENOENT, NULL);
            return FALSE;
        }
        if (!g_error_matches(re, G_IO_ERROR, G_IO_ERROR_NOT_SUPPORTED)) {
            g_propagate_error(error, re);
            return FALSE;
        }
        g_error_free(re);
    }
    /* no policy routing: a host route in the main table to each P-CSCF, and
     * later to each call's media peer (ims_netcfg_route_peer), sourced from
     * our IMS address; the main default route stays as it is */
    g_message("netcfg: no source-based policy routing, host routes on %s", env->iface);
    fallback.active = TRUE;
    fallback.ifindex = idx;
    fallback.gateway = g_strdup(env->gateway);
    fallback.src = g_strdup(env->vip);
    fallback.routes = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    for (int i = 0; i < env->n_pcscf; i++) {
        if (!ims_netcfg_route_peer(env->pcscf[i], error)) {
            fallback_clear();
            return FALSE;
        }
    }
    return TRUE;
}

gboolean ims_netcfg_addr_present(const ImsEnv *env)
{
    struct ifaddrs *list, *a;
    union {
        struct in_addr v4;
        struct in6_addr v6;
    } want, have;
    int family;
    gboolean found = FALSE;

    if (!env->iface || !env->vip)
        return TRUE;
    family = strchr(env->vip, ':') ? AF_INET6 : AF_INET;
    if (inet_pton(family, env->vip, &want) != 1 || getifaddrs(&list) < 0)
        return TRUE;                /* cannot tell: assume it is there */
    for (a = list; a && !found; a = a->ifa_next) {
        if (!a->ifa_addr || a->ifa_addr->sa_family != family ||
            g_strcmp0(a->ifa_name, env->iface))
            continue;
        if (family == AF_INET6)
            have.v6 = ((struct sockaddr_in6 *)a->ifa_addr)->sin6_addr;
        else
            have.v4 = ((struct sockaddr_in *)a->ifa_addr)->sin_addr;
        found = !memcmp(&have, &want, family == AF_INET6 ? sizeof(want.v6) : sizeof(want.v4));
    }
    freeifaddrs(list);
    return found;
}

/* undone as far as it goes; the interface itself is oFono's */
void ims_netcfg_down(const ImsEnv *env)
{
    guint8 buf[NL_BUF] __attribute__((aligned(NLMSG_ALIGNTO)));
    int idx = env->iface ? (int)if_nametoindex(env->iface) : 0;
    gboolean had_fallback = fallback.active;
    gsize n;

    if (!idx)
        fallback.ifindex = 0;           /* the interface took them with it */
    fallback_clear();
    if (!had_fallback) {
        n = ims_rtnl_rule(buf, sizeof(buf), FALSE, env->vip, IMS_RT_TABLE, IMS_RULE_PRIORITY);
        if (n)
            talk(buf, n, ENOENT, NULL);
    }
    if (!idx)
        return;                         /* gone with its addresses and routes */
    if (!had_fallback) {
        n = ims_rtnl_default_route(buf, sizeof(buf), FALSE, idx, env->gateway, env->vip,
                                   IMS_RT_TABLE);
        if (n)
            talk(buf, n, ESRCH, NULL);
    }
    if (!env->addr_added)
        return;
    n = ims_rtnl_addr(buf, sizeof(buf), FALSE, idx, env->vip, env->prefix);
    if (n)
        talk(buf, n, EADDRNOTAVAIL, NULL);
}
