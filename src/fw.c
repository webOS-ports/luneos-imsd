/*
 * The host firewall hole for the sec-agree server port
 *
 * Requests from the P-CSCF (an incoming INVITE, a NOTIFY) come in on our
 * protected server port over the sec-agree SAs. The host firewall's
 * conntrack rules do not let them in: nothing went out to that port pair
 * first. For as long as a registration's SAs are installed, one rule per
 * protocol accepts exactly that: to our IMS address, to the protected
 * server port, and only what came through an IPsec SA in transport mode
 * (the sec-agree SAs; an ePDG tunnel alone is tunnel mode and does not
 * match). Without xt_policy the rule cannot be added: the firewall stays
 * as it was, and calls can be placed but not received.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "imsd.h"

#include <string.h>

#ifndef IPTABLES
#define IPTABLES "/usr/sbin/iptables"
#endif
#ifndef IP6TABLES
#define IP6TABLES "/usr/sbin/ip6tables"
#endif

/* NULL: addr is not an address, or proto not udp/tcp */
char **ims_fw_argv(const char *addr, guint16 port, const char *proto, gboolean add)
{
    int fam = ims_addr_family(addr);
    GPtrArray *a;

    if ((fam != AF_INET && fam != AF_INET6) || !port ||
        (g_strcmp0(proto, "udp") && g_strcmp0(proto, "tcp")))
        return NULL;
    a = g_ptr_array_new();
    g_ptr_array_add(a, g_strdup(fam == AF_INET6 ? IP6TABLES : IPTABLES));
    g_ptr_array_add(a, g_strdup("-w"));
    g_ptr_array_add(a, g_strdup(add ? "-I" : "-D"));
    g_ptr_array_add(a, g_strdup("INPUT"));
    g_ptr_array_add(a, g_strdup("-d"));
    g_ptr_array_add(a, g_strdup(addr));
    g_ptr_array_add(a, g_strdup("-p"));
    g_ptr_array_add(a, g_strdup(proto));
    g_ptr_array_add(a, g_strdup("--dport"));
    g_ptr_array_add(a, g_strdup_printf("%u", port));
    g_ptr_array_add(a, g_strdup("-m"));
    g_ptr_array_add(a, g_strdup("policy"));
    g_ptr_array_add(a, g_strdup("--dir"));
    g_ptr_array_add(a, g_strdup("in"));
    g_ptr_array_add(a, g_strdup("--pol"));
    g_ptr_array_add(a, g_strdup("ipsec"));
    g_ptr_array_add(a, g_strdup("--mode"));
    g_ptr_array_add(a, g_strdup("transport"));
    g_ptr_array_add(a, g_strdup("-j"));
    g_ptr_array_add(a, g_strdup("ACCEPT"));
    g_ptr_array_add(a, NULL);
    return (char **)g_ptr_array_free(a, FALSE);
}

static gboolean run(char **argv, GError **error)
{
    int status = 0;
    g_autofree char *err = NULL;

    if (!g_spawn_sync(NULL, argv, NULL, G_SPAWN_STDOUT_TO_DEV_NULL, NULL, NULL,
                      NULL, &err, &status, error))
        return FALSE;
    if (!g_spawn_check_wait_status(status, NULL)) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_FAILED, "%s: %s", argv[0],
                    err && *err ? g_strstrip(err) : "failed");
        return FALSE;
    }
    return TRUE;
}

gboolean ims_fw_allow(const char *addr, guint16 port, gboolean add, GError **error)
{
    static const char *const protos[] = { "udp", "tcp" };
    gboolean ok = TRUE;

    for (gsize i = 0; i < G_N_ELEMENTS(protos); i++) {
        g_auto(GStrv) argv = ims_fw_argv(addr, port, protos[i], add);
        GError *e = NULL;

        if (!argv) {
            g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                        "firewall: not an address");
            return FALSE;
        }
        /* removing goes on past a failure: the other rule still goes */
        if (!run(argv, &e)) {
            if (ok && error)
                g_propagate_error(error, e);
            else
                g_error_free(e);
            ok = FALSE;
            if (add)
                break;
        }
    }
    if (!ok && add)
        ims_fw_allow(addr, port, FALSE, NULL);  /* the udp one, if it went in */
    return ok;
}
