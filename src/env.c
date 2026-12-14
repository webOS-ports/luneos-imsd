/*
 * Where the registration runs: /run/luneos-vowifi/ims.env, written by
 * luneos-vowifi's updown hook for the ePDG tunnel, or the settings of
 * oFono's IMS context for the LTE IMS PDN
 *
 * Copyright (C) 2026 Herman van Hazendonk <github.com@herrie.org>
 * SPDX-License-Identifier: Apache-2.0
 */
#include "imsd.h"

#include <arpa/inet.h>
#include <errno.h>
#include <string.h>
#include <unistd.h>

static gboolean is_ipv4(const char *s)
{
    return ims_addr_family(s) == AF_INET;
}

int ims_addr_family(const char *s)
{
    struct in6_addr a;

    if (!s)
        return 0;
    if (inet_pton(AF_INET, s, &a) == 1)
        return AF_INET;
    if (inet_pton(AF_INET6, s, &a) == 1)
        return AF_INET6;
    return 0;
}

char *ims_sip_host(const char *addr)
{
    if (ims_addr_family(addr) == AF_INET6)
        return g_strdup_printf("[%s]", addr);
    return g_strdup(addr);
}

gboolean ims_sip_host_is(const char *host, const char *addr)
{
    struct in6_addr a, b;
    g_autofree char *bare = NULL;
    gsize n;

    if (!host || !addr)
        return FALSE;
    n = strlen(host);
    if (n > 2 && host[0] == '[' && host[n - 1] == ']')
        host = bare = g_strndup(host + 1, n - 2);
    if (ims_addr_family(addr) != AF_INET6)
        return !strcmp(host, addr);
    /* IPv6 has many spellings of one address */
    return inet_pton(AF_INET6, host, &a) == 1 && inet_pton(AF_INET6, addr, &b) == 1 &&
           !memcmp(&a, &b, sizeof(a));
}

ImsEnv *ims_env_parse(const char *text, GError **error)
{
    ImsEnv *env = g_new0(ImsEnv, 1);
    char **lines = g_strsplit(text, "\n", -1);

    for (char **l = lines; *l; l++) {
        char *eq = strchr(*l, '=');
        const char *k, *v;

        if (!eq)
            continue;
        *eq = '\0';
        k = g_strstrip(*l);
        v = g_strstrip(eq + 1);
        if (!strcmp(k, "VOWIFI_VIP4_1") && !env->vip) {
            env->vip = g_strdup(v);
        } else if (g_str_has_prefix(k, "VOWIFI_PCSCF4_")) {
            if (env->n_pcscf < IMSD_MAX_PCSCF && is_ipv4(v))
                env->pcscf[env->n_pcscf++] = g_strdup(v);
        } else if (!strcmp(k, "VOWIFI_LOCAL")) {
            g_free(env->local);
            env->local = g_strdup(v);
        } else if (!strcmp(k, "VOWIFI_EPDG")) {
            g_free(env->epdg);
            env->epdg = g_strdup(v);
        } else if (!strcmp(k, "VOWIFI_REQID")) {
            guint64 r;

            if (g_ascii_string_to_unsigned(v, 10, 1, G_MAXUINT32, &r, NULL))
                env->reqid = (guint32)r;
        }
    }
    g_strfreev(lines);

    if (!is_ipv4(env->vip) || !env->n_pcscf || !is_ipv4(env->local) ||
        !is_ipv4(env->epdg) || !env->reqid) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                    "ims.env lacks an IPv4 inner address, P-CSCF, outer "
                    "addresses or reqid");
        ims_env_free(env);
        return NULL;
    }
    return env;
}

ImsEnv *ims_env_load(const char *path, GError **error)
{
    char *text = NULL;
    ImsEnv *env;

    if (!g_file_get_contents(path, &text, NULL, error))
        return NULL;
    env = ims_env_parse(text, error);
    g_free(text);
    return env;
}

void ims_env_free(ImsEnv *env)
{
    if (!env)
        return;
    g_free(env->vip);
    for (int i = 0; i < env->n_pcscf; i++)
        g_free(env->pcscf[i]);
    g_free(env->local);
    g_free(env->epdg);
    g_free(env->iface);
    g_free(env->gateway);
    g_free(env);
}

ImsEnv *ims_env_copy(const ImsEnv *env)
{
    ImsEnv *c = g_new0(ImsEnv, 1);

    c->bearer = env->bearer;
    c->vip = g_strdup(env->vip);
    for (int i = 0; i < env->n_pcscf; i++)
        c->pcscf[i] = g_strdup(env->pcscf[i]);
    c->n_pcscf = env->n_pcscf;
    c->local = g_strdup(env->local);
    c->epdg = g_strdup(env->epdg);
    c->reqid = env->reqid;
    c->iface = g_strdup(env->iface);
    c->gateway = g_strdup(env->gateway);
    c->prefix = env->prefix;
    c->addr_added = env->addr_added;
    return c;
}

static guint netmask_prefix(const char *mask)
{
    struct in_addr a;
    guint32 m;
    guint n = 0;

    if (!mask || inet_pton(AF_INET, mask, &a) != 1)
        return 32;
    m = ntohl(a.s_addr);
    while (m & 0x80000000u) {
        n++;
        m <<= 1;
    }
    return m ? 32 : n;                  /* not contiguous: a host */
}

/* the P-CSCFs of the address's family: the context's own, else the
 * configured or discovered ones */
static void take_pcscfs(ImsEnv *env, int family, const char *const *own,
                        const char *const *other)
{
    for (int pass = 0; pass < 2 && !env->n_pcscf; pass++)
        for (const char *const *l = pass ? other : own;
             l && *l && env->n_pcscf < IMSD_MAX_PCSCF; l++)
            if (ims_addr_family(*l) == family)
                env->pcscf[env->n_pcscf++] = g_strdup(*l);
}

static gboolean global_ipv6(const char *s)
{
    struct in6_addr a;

    return s && inet_pton(AF_INET6, s, &a) == 1 && !IN6_IS_ADDR_LINKLOCAL(&a) &&
           !IN6_IS_ADDR_MULTICAST(&a) && !IN6_IS_ADDR_UNSPECIFIED(&a) &&
           !IN6_IS_ADDR_LOOPBACK(&a);
}

ImsEnv *ims_env_from_pdn(GVariant *settings, GVariant *settings6, const char *const *pcscf,
                         GError **error)
{
    ImsEnv *env = g_new0(ImsEnv, 1);
    const char *iface = NULL, *addr = NULL, *method = NULL, *gw = NULL, *mask = NULL;
    const char *iface6 = NULL, *addr6 = NULL;
    guint8 plen6 = 64;
    g_autofree const char **proxies = NULL, **proxies6 = NULL;

    env->bearer = IMS_BEARER_LTE;
    if (settings) {
        g_variant_lookup(settings, "Interface", "&s", &iface);
        g_variant_lookup(settings, "Method", "&s", &method);
        g_variant_lookup(settings, "Address", "&s", &addr);
        g_variant_lookup(settings, "Gateway", "&s", &gw);
        g_variant_lookup(settings, "Netmask", "&s", &mask);
        g_variant_lookup(settings, "ProxyCSCF", "^a&s", &proxies);
    }
    if (settings6) {
        g_variant_lookup(settings6, "Interface", "&s", &iface6);
        g_variant_lookup(settings6, "Address", "&s", &addr6);
        g_variant_lookup(settings6, "PrefixLength", "y", &plen6);
        g_variant_lookup(settings6, "ProxyCSCF", "^a&s", &proxies6);
    }
    gboolean v4 = iface && *iface && !g_strcmp0(method, "static") && is_ipv4(addr);
    gboolean v6 = iface6 && *iface6 && global_ipv6(addr6);

    if (v4)
        take_pcscfs(env, AF_INET, (const char *const *)proxies, pcscf);
    if (v4 && (env->n_pcscf || !v6)) {
        /* IPv4 where the PDN has it and an IPv4 P-CSCF is known (or there is
         * no IPv6 to try instead) */
        env->iface = g_strdup(iface);
        env->vip = g_strdup(addr);
        env->gateway = is_ipv4(gw) ? g_strdup(gw) : NULL;
        env->prefix = netmask_prefix(mask);
    } else if (v6) {
        /* An IPv6-only PDN (Odido's), or a dual-stack one with no IPv4
         * P-CSCF: Odido answers an IPv4 or IPv4v6 request with an IPv4
         * address but gives its P-CSCFs only by DHCPv6. No gateway: the IMS PDN is a
         * point-to-point link (rmnet, ccmni) where a route out of the
         * interface reaches the network, and the gateway oFono gives is a
         * link-local one that changes with every activation. */
        take_pcscfs(env, AF_INET6, (const char *const *)proxies6, pcscf);
        env->iface = g_strdup(iface6);
        env->vip = g_strdup(addr6);
        env->prefix = plen6 && plen6 <= 128 ? plen6 : 64;
    } else {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                    "the IMS PDN has no usable address");
        ims_env_free(env);
        return NULL;
    }
    if (!env->n_pcscf) {
        /* NOT_FOUND: the PDN is there, its P-CSCF is not (yet) known */
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_NOT_FOUND,
                    "no %s P-CSCF for the IMS PDN",
                    ims_addr_family(env->vip) == AF_INET6 ? "IPv6" : "IPv4");
        ims_env_free(env);
        return NULL;
    }
    return env;
}

gboolean ims_feature_on(gboolean by_default, gboolean on, gboolean off)
{
    if (off)
        return FALSE;
    return on || by_default;
}

gboolean ims_netreg_on_lte(GVariant *props)
{
    const char *status = NULL, *tech = NULL;

    if (!props)
        return FALSE;
    g_variant_lookup(props, "Status", "&s", &status);
    g_variant_lookup(props, "Technology", "&s", &tech);
    return (!g_strcmp0(status, "registered") || !g_strcmp0(status, "roaming")) &&
           !g_strcmp0(tech, "lte");
}

gboolean ims_cell_from_netreg(GVariant *props, ImsCell *cell)
{
    const char *status = NULL, *tech = NULL, *mcc = NULL, *mnc = NULL;
    guint16 tac = 0;
    guint32 eci = 0;

    memset(cell, 0, sizeof(*cell));
    if (!props)
        return FALSE;
    g_variant_lookup(props, "Status", "&s", &status);
    g_variant_lookup(props, "Technology", "&s", &tech);
    g_variant_lookup(props, "MobileCountryCode", "&s", &mcc);
    g_variant_lookup(props, "MobileNetworkCode", "&s", &mnc);
    if ((g_strcmp0(status, "registered") && g_strcmp0(status, "roaming")) ||
        g_strcmp0(tech, "lte") || !mcc || strlen(mcc) != 3 || !mnc ||
        strlen(mnc) < 2 || strlen(mnc) > 3 ||
        !g_variant_lookup(props, "LocationAreaCode", "q", &tac) ||
        !g_variant_lookup(props, "CellId", "u", &eci))
        return FALSE;
    memcpy(cell->mcc, mcc, 4);
    g_strlcpy(cell->mnc, mnc, sizeof(cell->mnc));
    cell->tac = tac;
    cell->eci = eci;
    return TRUE;
}

gboolean ims_pdn_find(GVariant *contexts, char **path, gboolean *active,
                      GVariant **settings, GVariant **settings6)
{
    GVariantIter it;
    const char *p;
    GVariant *props;

    *path = NULL;
    *active = FALSE;
    *settings = NULL;
    *settings6 = NULL;
    if (!contexts)
        return FALSE;
    /* the first of type ims, or an active one after it: a second ims
     * context activated beside the active one would take its bearer */
    g_variant_iter_init(&it, contexts);
    while (g_variant_iter_next(&it, "(&o@a{sv})", &p, &props)) {
        const char *type = NULL;
        gboolean on = FALSE;

        g_variant_lookup(props, "Type", "&s", &type);
        g_variant_lookup(props, "Active", "b", &on);
        if (!g_strcmp0(type, "ims") && (!*path || (on && !*active))) {
            g_free(*path);
            g_clear_pointer(settings, g_variant_unref);
            g_clear_pointer(settings6, g_variant_unref);
            *path = g_strdup(p);
            *active = on;
            *settings = g_variant_lookup_value(props, "Settings", G_VARIANT_TYPE("a{sv}"));
            *settings6 = g_variant_lookup_value(props, "IPv6.Settings",
                                                G_VARIANT_TYPE("a{sv}"));
        }
        g_variant_unref(props);
    }
    return *path != NULL;
}

const ImsEnv *ims_bearer_choose(const ImsEnv *epdg, const ImsEnv *lte, gboolean prefer_lte)
{
    if (prefer_lte)
        return lte ? lte : epdg;
    return epdg ? epdg : lte;
}

/* One IMS PDN at a time. A second PDN to the IMS APN beside the ePDG's is
 * taken by the PGW for a handover to LTE: the ePDG's traffic stops (MT
 * requests went missing, and the inner address went from under a
 * registration in progress). So, with the ePDG first, the LTE one only
 * while there is no ePDG, or IMS still goes over LTE (its de-REGISTER on a
 * switch); with LTE first, not while a registration over the ePDG is in
 * progress or up (it is de-registered first: ims_wait_for_lte). */
gboolean ims_lte_pdn_wanted(gboolean epdg_up, gboolean prefer_lte, ImsBearer registered_over,
                            gboolean reg_active, gboolean given_up)
{
    if (prefer_lte)
        return !given_up && (registered_over != IMS_BEARER_EPDG || !reg_active);
    return !epdg_up || (registered_over == IMS_BEARER_LTE && reg_active);
}

/* LTE first, attached on LTE (or not known yet), its IMS PDN not up yet:
 * no registration over the ePDG meanwhile, as bringing the PDN up ends
 * it. Not when LTE was given up on, or with calls up. */
gboolean ims_wait_for_lte(gboolean prefer_lte, gboolean lte_ready, gboolean lte_up,
                          gboolean given_up, gboolean in_call)
{
    return prefer_lte && lte_ready && !lte_up && !given_up && !in_call;
}

/* The ePDG first, Wi-Fi there but the tunnel held down for the LTE
 * registration (luneos-vowifi's pending file): off LTE, then the tunnel.
 * Not with calls up. */
gboolean ims_wait_for_epdg(gboolean prefer_lte, gboolean epdg_pending, gboolean epdg_up,
                           gboolean in_call)
{
    return !prefer_lte && epdg_pending && !epdg_up && !in_call;
}

/* The ePDG tunnel is held down while imsd goes for LTE or is on it, either
 * way round: luneos-vowifi would bring it up beside the LTE IMS PDN (the
 * PGW then takes one of them away), and its EAP-AKA would keep the SIM
 * busy under our AKA. So while waiting for the LTE IMS PDN, while its
 * context is being activated or is active, and while registered over LTE.
 * Not once LTE was given up on, or its registration failed: the ePDG then. */
gboolean ims_epdg_hold(gboolean over_lte, ImsRegState state, gboolean lte_going,
                       gboolean given_up)
{
    if (given_up || (over_lte && state == IMS_REG_FAILED))
        return FALSE;
    return lte_going || (over_lte && state == IMS_REG_REGISTERED);
}

static const char *const wfc_names[] = { "wifi", "cellular", "wifi-only" };

/* oFono's WfcPreference: "unknown", or anything else, is none */
gboolean ims_wfc_parse(const char *str, ImsWfc *wfc)
{
    guint i;

    for (i = 0; str && i < G_N_ELEMENTS(wfc_names); i++) {
        if (!strcmp(str, wfc_names[i])) {
            *wfc = (ImsWfc)i;
            return TRUE;
        }
    }
    return FALSE;
}

const char *ims_wfc_name(ImsWfc wfc)
{
    return (guint)wfc < G_N_ELEMENTS(wfc_names) ? wfc_names[wfc] : "unknown";
}

/* The modem's own IMS and imsd's over the ePDG cannot both be registered:
 * the network gives the subscriber one IMS PDN, moves it to whichever
 * asked last, and the other's registration goes dead without a word. Wi-Fi
 * first, the modem's is off while the tunnel is up; cellular first, it is
 * on and the tunnel held down while it is registered (ims_modem_ims_hold);
 * Wi-Fi only, it is off. */
gboolean ims_modem_ims_wanted(ImsWfc wfc, gboolean epdg_up)
{
    switch (wfc) {
    case IMS_WFC_CELLULAR:
        return TRUE;
    case IMS_WFC_WIFI_ONLY:
        return FALSE;
    case IMS_WFC_WIFI:
    default:
        return !epdg_up;
    }
}

/* switching it off drops the modem's calls; on takes the PDN from imsd's */
gboolean ims_modem_ims_switch_now(gboolean on, gboolean modem_calls, gboolean imsd_calls)
{
    return on ? !imsd_calls : !modem_calls;
}

gboolean ims_modem_ims_hold(ImsWfc wfc, gboolean modem_registered)
{
    return wfc == IMS_WFC_CELLULAR && modem_registered;
}

/* The tunnel held down for the modem's IMS goes some seconds later, and
 * imsd hears of it later still: in between its registration over the
 * ePDG still looked good, and a call dialled then went to imsd and failed
 * (Error binding to address). So it leaves the ePDG at once, while the
 * tunnel is still up to take the de-REGISTER; not during one of its
 * calls, which keeps the tunnel until it is over. */
gboolean ims_modem_ims_leave_epdg(ImsWfc wfc, gboolean modem_registered, gboolean imsd_calls)
{
    return ims_modem_ims_hold(wfc, modem_registered) && !imsd_calls;
}

/* luneos-vowifi stays down while the file names a running luneos-imsd */
/* our pid, then the lines given, mode 0700 for the directory */
static gboolean pid_file_write(const char *path, const char *extra, GError **error)
{
    g_autofree char *dir = g_path_get_dirname(path), *body = NULL;

    if (g_mkdir_with_parents(dir, 0700) < 0) {
        g_set_error(error, G_IO_ERROR, g_io_error_from_errno(errno),
                    "%s: %s", dir, g_strerror(errno));
        return FALSE;
    }
    body = g_strdup_printf("%ld\n%s", (long)getpid(), extra ? extra : "");
    return g_file_set_contents(path, body, -1, error);
}

gboolean ims_hold_write(const char *path, gboolean on, GError **error)
{
    if (!on) {
        if (unlink(path) < 0 && errno != ENOENT) {
            g_set_error(error, G_IO_ERROR, g_io_error_from_errno(errno),
                        "%s: %s", path, g_strerror(errno));
            return FALSE;
        }
        return TRUE;
    }
    return pid_file_write(path, NULL, error);
}

/* A fresh ePDG tunnel the P-CSCF never answered over (Odido: the network
 * still moving the IMS PDN off LTE when the S2b session came up, the ESP
 * downlink dead while IKE works): luneos-vowifi is asked to set it up
 * again. The inner address says which tunnel, so a newer one is left be. */
gboolean ims_restart_write(const char *path, const char *vip, GError **error)
{
    g_autofree char *extra = g_strdup_printf("%s\n", vip);

    return pid_file_write(path, extra, error);
}

/* ePDG first, but the tunnel set up again IMS_RESTART_TRIES times and the
 * P-CSCF still never answered over it: LTE for a while */
gboolean ims_give_up_epdg(gboolean prefer_lte, ImsBearer bearer, ImsRegState state,
                          gboolean heard, guint restarts)
{
    return !prefer_lte && bearer == IMS_BEARER_EPDG && state == IMS_REG_FAILED && !heard &&
           restarts >= IMS_RESTART_TRIES;
}

/* the registration over the ePDG failed without a single answer over this
 * tunnel: set it up again, RESTART_TRIES times at most until registered */
gboolean ims_tunnel_restart_wanted(ImsBearer bearer, ImsRegState state, gboolean heard,
                                   guint restarts)
{
    return bearer == IMS_BEARER_EPDG && state == IMS_REG_FAILED && !heard &&
           restarts < IMS_RESTART_TRIES;
}

char *ims_pani(ImsBearer bearer, const ImsCell *cell)
{
    if (bearer != IMS_BEARER_LTE)
        return g_strdup("IEEE-802.11");
    /* FDD: oFono does not say, and FDD is what LTE is in Europe */
    if (!cell || !cell->mcc[0] || !cell->mnc[0])
        return g_strdup("3GPP-E-UTRAN-FDD");
    return g_strdup_printf("3GPP-E-UTRAN-FDD; utran-cell-id-3gpp=%s%s%04X%07X",
                           cell->mcc, cell->mnc, cell->tac & 0xffff,
                           cell->eci & 0xfffffff);
}

gboolean ims_env_equal(const ImsEnv *a, const ImsEnv *b)
{
    if (!a || !b)
        return a == b;
    if (a->bearer != b->bearer || g_strcmp0(a->vip, b->vip) ||
        g_strcmp0(a->local, b->local) || g_strcmp0(a->epdg, b->epdg) ||
        a->reqid != b->reqid || g_strcmp0(a->iface, b->iface) ||
        g_strcmp0(a->gateway, b->gateway) || a->prefix != b->prefix ||
        a->n_pcscf != b->n_pcscf)
        return FALSE;
    for (int i = 0; i < a->n_pcscf; i++)
        if (g_strcmp0(a->pcscf[i], b->pcscf[i]))
            return FALSE;
    return TRUE;
}
