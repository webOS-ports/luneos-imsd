/*
 * The LTE IMS PDN, through oFono
 *
 * imsd uses the modem's context of type "ims" (adding one with the IMS APN
 * if there is none) and activates it while the modem is attached on LTE.
 * Only one IMS PDN at a time: while IMS goes over the ePDG, the context is
 * not activated, and deactivated if it is (ims_pdn_set_wanted), as the PGW
 * takes a second PDN to the IMS APN for a handover to LTE and stops the
 * ePDG's.
 * Once it is active with an address, IPv4 or IPv6, its interface is set
 * up here (netcfg.c) and the environment handed up; when it goes, or LTE does,
 * that is handed up too. oFono is read again every few seconds and
 * whenever it signals a change, so a missed signal costs no more than a
 * few seconds.
 *
 * The P-CSCF comes from the context's settings when oFono publishes one
 * there (ProxyCSCF). Else, on an IPv6 PDN, from DHCPv6 (dhcp6.c), asked
 * once per activation; configured IPv6 ones are used only when that has
 * no answer or one without a P-CSCF, and asked again a few minutes later.
 * An IPv4 PDN takes the configured ones.
 *
 * Copyright (C) 2026 Herman van Hazendonk <github.com@herrie.org>
 * SPDX-License-Identifier: Apache-2.0
 */
#include "imsd.h"

#include <string.h>

#define OFONO "org.ofono"
#ifndef POLL_S
#define POLL_S 5
#endif
#define CALL_MS 10000
#define DHCP6_RETRY_S 300
/* LTE gone from oFono's registration while the context is still active:
 * kept this long (for good with a call on it), as the registration
 * flickers when the RIL restarts or reselects; the context's Active
 * false takes it down at once */
/* the IMS context gone: the network moves the IMS PDN off LTE for a while
 * after (Odido: an S2b session set up within ~3 s gets no ESP downlink), so
 * it still counts as active this long */
#ifndef PDN_SETTLE_MS
#define PDN_SETTLE_MS 5000
#endif
#ifndef LTE_GRACE_S
#define LTE_GRACE_S 10
#endif

struct _ImsPdn {
    GDBusConnection *bus;
    char *modem;                      /* as given, or found */
    gboolean modem_given;
    char *apn;
    char **pcscf;
    ImsPdnFunc changed;
    ImsPdnCellFunc cell_changed;
    gpointer data;
    GCancellable *cancel;
    guint poll;
    guint sub;
    gboolean busy, again;
    gboolean added;                   /* AddContext tried */
    /* this round */
    gboolean on_lte;
    gint64 lte_lost;                  /* when on_lte went, 0 while on LTE */
    gboolean in_call;                 /* calls on it */
    gboolean wanted;                  /* to be activated, or kept active */
    gboolean deactivating;            /* asked, the context not yet inactive */
    gboolean activating;              /* asked, the context not yet active */
    gboolean frozen;                  /* stopping: the context left as it is */
    gboolean had_ctx;                 /* the context active or activating, last round */
    guint settle;                     /* the context just gone: PDN_SETTLE_MS */
    gboolean used;                    /* activated, or taken up active, by us */
    gboolean known, ready;            /* a round done; attached on LTE then */
    gboolean ctx_active, was_active;  /* the context, this round and as told */
    ImsPdnReadyFunc ready_changed;
    gpointer ready_data;
    gboolean attached;
    ImsCell cell;
    ImsEnv *env;                      /* handed up, interface set up */
    /* DHCPv6 for the P-CSCF of an IPv6 PDN */
    ImsDhcp6 *dhcp6;                  /* asking */
    char *dhcp6_for;                  /* "interface address" it is for */
    char **found;                     /* its answer */
    gboolean dhcp6_failed;            /* no answer: configured ones then */
    gint64 dhcp6_retry;               /* ask again from then */
};

static void refresh(ImsPdn *pdn);

static void dhcp6_reset(ImsPdn *pdn)
{
    g_clear_pointer(&pdn->dhcp6, ims_dhcp6_free);
    g_clear_pointer(&pdn->dhcp6_for, g_free);
    g_clear_pointer(&pdn->found, g_strfreev);
    pdn->dhcp6_failed = FALSE;
    pdn->dhcp6_retry = 0;
}

static void dhcp6_done(ImsDhcp6 *q, char **addrs, gpointer data)
{
    ImsPdn *pdn = data;

    pdn->dhcp6 = NULL;
    ims_dhcp6_free(q);
    if (addrs) {
        g_autofree char *list = g_strjoinv(" ", addrs);

        g_message("DHCPv6: P-CSCF %s", list);
        g_strfreev(pdn->found);
        pdn->found = addrs;
    } else {
        g_message("DHCPv6: no P-CSCF from the network");
        pdn->dhcp6_failed = TRUE;
        pdn->dhcp6_retry = g_get_monotonic_time() + (gint64)DHCP6_RETRY_S * G_USEC_PER_SEC;
    }
    refresh(pdn);
}

/* "interface address" of an IPv6 PDN's settings, NULL if it has none */
static char *pdn6_key(GVariant *settings6)
{
    const char *iface = NULL, *addr = NULL;

    if (!settings6 || !g_variant_lookup(settings6, "Interface", "&s", &iface) ||
        !g_variant_lookup(settings6, "Address", "&s", &addr) || !*iface || !*addr)
        return NULL;
    return g_strdup_printf("%s %s", iface, addr);
}

/* the P-CSCFs to fall back on, when the context has none: DHCPv6's, and
 * the configured IPv4 ones; the configured IPv6 ones only once DHCPv6 has
 * had its chance */
static char **fallback_pcscfs(ImsPdn *pdn, gboolean v6)
{
    GPtrArray *l = g_ptr_array_new();

    for (char **f = pdn->found; f && *f; f++)
        g_ptr_array_add(l, g_strdup(*f));
    for (char **c = pdn->pcscf; c && *c; c++)
        if (!v6 || pdn->dhcp6_failed || ims_addr_family(*c) != AF_INET6)
            g_ptr_array_add(l, g_strdup(*c));
    g_ptr_array_add(l, NULL);
    return (char **)g_ptr_array_free(l, FALSE);
}

/* an IPv6 PDN with no P-CSCF yet: ask, unless asking or asked lately */
static void dhcp6_ask(ImsPdn *pdn, GVariant *settings6)
{
    const char *iface = NULL;
    GError *e = NULL;

    if (pdn->dhcp6 || pdn->found ||
        (pdn->dhcp6_failed && g_get_monotonic_time() < pdn->dhcp6_retry))
        return;
    g_variant_lookup(settings6, "Interface", "&s", &iface);
    pdn->dhcp6_failed = FALSE;
    pdn->dhcp6 = ims_dhcp6_query(iface, dhcp6_done, pdn, &e);
    if (!pdn->dhcp6) {
        g_warning("DHCPv6 on %s: %s", iface, e->message);
        g_error_free(e);
        pdn->dhcp6_failed = TRUE;
        pdn->dhcp6_retry = g_get_monotonic_time() + (gint64)DHCP6_RETRY_S * G_USEC_PER_SEC;
        return;
    }
    g_message("DHCPv6: asking for the P-CSCF on %s", iface);
}

static void set_env(ImsPdn *pdn, ImsEnv *env)
{
    GError *e = NULL;

    if (ims_env_equal(pdn->env, env)) {
        ims_env_free(env);
        return;
    }
    if (pdn->env) {
        g_message("IMS PDN %s down", pdn->env->iface);
        ims_netcfg_down(pdn->env);
        ims_env_free(pdn->env);
        pdn->env = NULL;
    }
    if (env && !ims_netcfg_up(env, &e)) {
        g_warning("IMS PDN %s: %s", env->iface, e->message);
        g_error_free(e);
        ims_netcfg_down(env);
        ims_env_free(env);
        env = NULL;
    }
    pdn->env = env;
    if (env)
        g_message("IMS PDN up on %s, %d P-CSCF(s)", env->iface, env->n_pcscf);
    pdn->changed(pdn, env, pdn->data);
}

static void tell_changes(ImsPdn *pdn, gboolean before);

static gboolean settle_done(gpointer data)
{
    ImsPdn *pdn = data;

    pdn->settle = 0;
    tell_changes(pdn, ims_pdn_lte_ready(pdn));
    return G_SOURCE_REMOVE;
}

static void round_done(ImsPdn *pdn)
{
    gboolean before = ims_pdn_lte_ready(pdn), has_ctx;

    pdn->known = TRUE;
    pdn->ready = pdn->modem && pdn->on_lte && pdn->attached;
    if (!pdn->modem)
        pdn->ctx_active = FALSE;
    pdn->busy = FALSE;
    has_ctx = pdn->ctx_active || pdn->activating;
    if (has_ctx && pdn->settle) {
        g_source_remove(pdn->settle);
        pdn->settle = 0;
    } else if (!has_ctx && pdn->had_ctx && !pdn->settle) {
        pdn->settle = g_timeout_add(PDN_SETTLE_MS, settle_done, pdn);
    }
    pdn->had_ctx = has_ctx;
    tell_changes(pdn, before);
}

/* the LTE readiness or the context's state changed: told */
static void tell_changes(ImsPdn *pdn, gboolean before)
{
    gboolean changed;

    changed = ims_pdn_lte_ready(pdn) != before || ims_pdn_active(pdn) != pdn->was_active;
    pdn->was_active = ims_pdn_active(pdn);
    if (changed && pdn->ready_changed)
        pdn->ready_changed(pdn, pdn->ready_data);
    if (pdn->again) {
        pdn->again = FALSE;
        refresh(pdn);
    }
}

/* the reply, or NULL; *gone when cancelled, and then the ImsPdn may be
 * freed already */
static GVariant *finish(GObject *src, GAsyncResult *res, const char *what, gboolean *gone)
{
    GError *e = NULL;
    GVariant *v = g_dbus_connection_call_finish(G_DBUS_CONNECTION(src), res, &e);

    *gone = g_error_matches(e, G_IO_ERROR, G_IO_ERROR_CANCELLED);
    if (e) {
        if (!*gone)
            g_debug("pdn: %s: %s", what, e->message);
        g_error_free(e);
    }
    return v;
}

static void call(ImsPdn *pdn, const char *path, const char *iface, const char *method,
                 GVariant *args, const char *reply, GAsyncReadyCallback cb)
{
    g_dbus_connection_call(pdn->bus, OFONO, path, iface, method, args,
                           reply ? G_VARIANT_TYPE(reply) : NULL, G_DBUS_CALL_FLAGS_NONE,
                           CALL_MS, pdn->cancel, cb, pdn);
}

static void set_done(GObject *src, GAsyncResult *res, gpointer data)
{
    gboolean gone;
    GVariant *v = finish(src, res, "SetProperty", &gone);

    (void)data;
    if (v)
        g_variant_unref(v);
}

/* refused: asked again in the next round; else the context's Active
 * ends it, as oFono answers before the bearer is up or down. Asked once:
 * a second request gets InProgress */
static void deactivate_done(GObject *src, GAsyncResult *res, gpointer data)
{
    ImsPdn *pdn = data;
    gboolean gone;
    GVariant *v = finish(src, res, "SetProperty", &gone);

    if (gone)
        return;
    if (v)
        g_variant_unref(v);
    else
        pdn->deactivating = FALSE;
}

static void activate_done(GObject *src, GAsyncResult *res, gpointer data)
{
    ImsPdn *pdn = data;
    gboolean gone;
    GVariant *v = finish(src, res, "SetProperty", &gone);

    if (gone)
        return;
    if (v)
        g_variant_unref(v);
    else
        pdn->activating = FALSE;
}

static void added(GObject *src, GAsyncResult *res, gpointer data)
{
    ImsPdn *pdn = data;
    gboolean gone;
    GVariant *v = finish(src, res, "AddContext", &gone);
    const char *path;

    if (!v)
        return;                         /* cancelled, or oFono refused */
    g_variant_get(v, "(&o)", &path);
    g_message("added an IMS context, APN %s", pdn->apn);
    call(pdn, path, "org.ofono.ConnectionContext", "SetProperty",
         g_variant_new("(sv)", "AccessPointName", g_variant_new_string(pdn->apn)), NULL,
         set_done);
    /* IPv4v6, as GSMA IR.92 has the UE ask for the IMS PDN; oFono's default
     * is IPv4 only, which Odido answers with an IPv4 address and no P-CSCF
     * (it gives them by DHCPv6 only) */
    call(pdn, path, "org.ofono.ConnectionContext", "SetProperty",
         g_variant_new("(sv)", "Protocol", g_variant_new_string("dual")), NULL, set_done);
    g_variant_unref(v);
}

static void got_contexts(GObject *src, GAsyncResult *res, gpointer data)
{
    ImsPdn *pdn = data;
    gboolean gone;
    GVariant *v = finish(src, res, "GetContexts", &gone);
    g_autoptr(GVariant) list = v ? g_variant_get_child_value(v, 0) : NULL;
    g_autofree char *path = NULL;
    gboolean active = FALSE;
    GVariant *settings = NULL, *settings6 = NULL;
    GError *e = NULL;
    ImsEnv *env = NULL;

    gboolean usable;

    if (gone)
        return;
    if (v)
        g_variant_unref(v);
    /* the PDN in use stays while its context is active through a short
     * loss of LTE, or a long one with calls on it */
    usable = (pdn->wanted || pdn->in_call) &&
             (pdn->on_lte ||
              (pdn->env && (pdn->in_call || g_get_monotonic_time() - pdn->lte_lost <
                                             (gint64)LTE_GRACE_S * G_USEC_PER_SEC)));
    if (!ims_pdn_find(list, &path, &active, &settings, &settings6)) {
        if (list && !pdn->added) {
            pdn->added = TRUE;
            call(pdn, pdn->modem, "org.ofono.ConnectionManager", "AddContext",
                 g_variant_new("(s)", "ims"), "(o)", added);
        }
    } else if (!active && pdn->attached && pdn->on_lte && pdn->wanted && !pdn->frozen) {
        if (!pdn->activating) {
            g_message("activating the IMS context");
            pdn->used = TRUE;
            pdn->activating = TRUE;
            call(pdn, path, "org.ofono.ConnectionContext", "SetProperty",
                 g_variant_new("(sv)", "Active", g_variant_new_boolean(TRUE)), NULL,
                 activate_done);
        }
    } else if (active && !pdn->wanted && !pdn->in_call && !pdn->frozen) {
        if (!pdn->deactivating) {
            g_message("deactivating the IMS context: IMS is over the ePDG");
            pdn->deactivating = TRUE;
            call(pdn, path, "org.ofono.ConnectionContext", "SetProperty",
                 g_variant_new("(sv)", "Active", g_variant_new_boolean(FALSE)), NULL,
                 deactivate_done);
        }
    } else if (active && usable) {
        g_autofree char *key = pdn6_key(settings6);

        /* one already up (an earlier imsd's) is taken as it is */
        if (!pdn->used)
            g_message("using the active IMS context");
        pdn->used = TRUE;
        g_auto(GStrv) fallback = NULL;

        /* a new activation, or another address: ask again */
        if (g_strcmp0(key, pdn->dhcp6_for)) {
            dhcp6_reset(pdn);
            pdn->dhcp6_for = g_steal_pointer(&key);
        }
        fallback = fallback_pcscfs(pdn, pdn->dhcp6_for != NULL);
        env = ims_env_from_pdn(settings, settings6, (const char *const *)fallback, &e);
        if (!env && pdn->dhcp6_for && g_error_matches(e, G_IO_ERROR, G_IO_ERROR_NOT_FOUND)) {
            g_debug("IMS PDN: %s", e->message);
            dhcp6_ask(pdn, settings6);
        } else if (!env) {
            g_message("IMS PDN not usable: %s", e->message);
        }
        g_clear_error(&e);
        /* set up before, and its address gone from the interface since: the
         * modem gave the bearer a new one (seen at boot, 2026-12-09) while the
         * context still shows the old. Down and up again for the new one. */
        if (env && pdn->env && ims_env_equal(env, pdn->env) && !pdn->in_call &&
            !pdn->frozen && !pdn->deactivating && !ims_netcfg_addr_present(env)) {
            g_message("IMS address %s gone from %s: renewing the IMS context", env->vip,
                      env->iface);
            ims_env_free(env);
            env = NULL;
            pdn->deactivating = TRUE;
            call(pdn, path, "org.ofono.ConnectionContext", "SetProperty",
                 g_variant_new("(sv)", "Active", g_variant_new_boolean(FALSE)), NULL,
                 deactivate_done);
        }
    }
    pdn->ctx_active = active;
    if (!active)
        pdn->deactivating = FALSE;
    else
        pdn->activating = FALSE;
    if (!active || !usable)
        dhcp6_reset(pdn);
    if (settings)
        g_variant_unref(settings);
    if (settings6)
        g_variant_unref(settings6);
    set_env(pdn, env);
    round_done(pdn);
}

static void got_cm(GObject *src, GAsyncResult *res, gpointer data)
{
    ImsPdn *pdn = data;
    gboolean gone;
    GVariant *v = finish(src, res, "ConnectionManager", &gone);
    g_autoptr(GVariant) props = v ? g_variant_get_child_value(v, 0) : NULL;

    if (gone)
        return;
    if (v)
        g_variant_unref(v);
    pdn->attached = FALSE;
    if (props)
        g_variant_lookup(props, "Attached", "b", &pdn->attached);
    call(pdn, pdn->modem, "org.ofono.ConnectionManager", "GetContexts", NULL,
         "(a(oa{sv}))", got_contexts);
}

static void got_netreg(GObject *src, GAsyncResult *res, gpointer data)
{
    ImsPdn *pdn = data;
    gboolean gone;
    GVariant *v = finish(src, res, "NetworkRegistration", &gone);
    g_autoptr(GVariant) props = v ? g_variant_get_child_value(v, 0) : NULL;
    ImsCell cell;
    gboolean lte;

    if (gone)
        return;
    if (v)
        g_variant_unref(v);
    lte = ims_netreg_on_lte(props);
    /* the cell only for PANI: without it, PANI is the bare access type */
    if (!ims_cell_from_netreg(props, &cell))
        memset(&cell, 0, sizeof(cell));
    if (lte != pdn->on_lte || (lte && memcmp(&cell, &pdn->cell, sizeof(cell)))) {
        if (pdn->on_lte && !lte) {
            pdn->lte_lost = g_get_monotonic_time();
            if (pdn->env)
                g_message("LTE gone from the registration; the IMS PDN is kept %s",
                          pdn->in_call ? "while calls are up" : "for a while");
        }
        pdn->on_lte = lte;
        pdn->cell = cell;
        if (pdn->cell_changed)
            pdn->cell_changed(pdn, lte ? &pdn->cell : NULL, pdn->data);
    }
    call(pdn, pdn->modem, "org.ofono.ConnectionManager", "GetProperties", NULL,
         "(a{sv})", got_cm);
}

static void got_modems(GObject *src, GAsyncResult *res, gpointer data)
{
    ImsPdn *pdn = data;
    gboolean gone;
    GVariant *v = finish(src, res, "GetModems", &gone);
    GVariantIter *it = NULL;
    const char *path;
    GVariant *props;

    if (gone)
        return;
    if (v) {
        g_variant_get(v, "(a(oa{sv}))", &it);
        while (!pdn->modem && g_variant_iter_next(it, "(&o@a{sv})", &path, &props)) {
            gboolean online = FALSE;

            g_variant_lookup(props, "Online", "b", &online);
            if (online)
                pdn->modem = g_strdup(path);
            g_variant_unref(props);
        }
        g_variant_iter_free(it);
        g_variant_unref(v);
    }
    if (!pdn->modem) {
        set_env(pdn, NULL);
        round_done(pdn);
        return;
    }
    call(pdn, pdn->modem, "org.ofono.NetworkRegistration", "GetProperties", NULL,
         "(a{sv})", got_netreg);
}

static void refresh(ImsPdn *pdn)
{
    if (pdn->busy) {
        pdn->again = TRUE;
        return;
    }
    pdn->busy = TRUE;
    if (!pdn->modem)
        call(pdn, "/", "org.ofono.Manager", "GetModems", NULL, "(a(oa{sv}))", got_modems);
    else
        call(pdn, pdn->modem, "org.ofono.NetworkRegistration", "GetProperties", NULL,
             "(a{sv})", got_netreg);
}

static gboolean poll_cb(gpointer data)
{
    ImsPdn *pdn = data;

    /* a modem we found may have gone; look again */
    if (!pdn->modem_given && !pdn->busy && !pdn->env)
        g_clear_pointer(&pdn->modem, g_free);
    refresh(pdn);
    return G_SOURCE_CONTINUE;
}

static void on_signal(GDBusConnection *c, const char *sender, const char *path,
                      const char *iface, const char *signal, GVariant *params,
                      gpointer data)
{
    ImsPdn *pdn = data;

    (void)c; (void)sender; (void)signal; (void)params;
    if (pdn->modem && !g_str_has_prefix(path, pdn->modem))
        return;
    if (!g_strcmp0(iface, "org.ofono.ConnectionContext") ||
        !g_strcmp0(iface, "org.ofono.ConnectionManager") ||
        !g_strcmp0(iface, "org.ofono.NetworkRegistration"))
        refresh(pdn);
}

ImsPdn *ims_pdn_new(GDBusConnection *bus, const char *modem, const char *apn,
                    const char *const *pcscf, ImsPdnFunc changed,
                    ImsPdnCellFunc cell_changed, gpointer data)
{
    ImsPdn *pdn = g_new0(ImsPdn, 1);

    pdn->bus = g_object_ref(bus);
    pdn->modem = g_strdup(modem);
    pdn->modem_given = modem != NULL;
    pdn->apn = g_strdup(apn && *apn ? apn : "ims");
    pdn->pcscf = g_strdupv((char **)pcscf);
    pdn->wanted = TRUE;
    pdn->changed = changed;
    pdn->cell_changed = cell_changed;
    pdn->data = data;
    pdn->cancel = g_cancellable_new();
    pdn->sub = g_dbus_connection_signal_subscribe(bus, OFONO, NULL, "PropertyChanged",
                                                  NULL, NULL, G_DBUS_SIGNAL_FLAGS_NONE,
                                                  on_signal, pdn, NULL);
    pdn->poll = g_timeout_add_seconds(POLL_S, poll_cb, pdn);
    refresh(pdn);
    return pdn;
}

void ims_pdn_set_busy(ImsPdn *pdn, gboolean busy)
{
    if (!pdn || pdn->in_call == busy)
        return;
    pdn->in_call = busy;
    /* calls over: a PDN kept for them may have to go */
    if (!busy)
        refresh(pdn);
}

/* attached on LTE, or not known yet: worth waiting for */
gboolean ims_pdn_lte_ready(const ImsPdn *pdn)
{
    return pdn && (!pdn->known || pdn->ready);
}

/* the IMS context active as last read, being activated, or gone less
 * than PDN_SETTLE_MS ago */
gboolean ims_pdn_active(const ImsPdn *pdn)
{
    return pdn && (pdn->ctx_active || pdn->activating || pdn->settle);
}

/* stopping: no more activating or deactivating; the de-REGISTER may go
 * over the PDN, and ims_pdn_release() takes it down after */
void ims_pdn_freeze(ImsPdn *pdn)
{
    if (pdn)
        pdn->frozen = TRUE;
}

void ims_pdn_set_ready_func(ImsPdn *pdn, ImsPdnReadyFunc func, gpointer user_data)
{
    pdn->ready_changed = func;
    pdn->ready_data = user_data;
}

/* On exit, after the de-REGISTER: the context we used goes down with us,
 * so no IMS PDN is left up beside a later ePDG tunnel. Synchronous, as the
 * main loop is over. */
void ims_pdn_release(ImsPdn *pdn)
{
    g_autoptr(GVariant) v = NULL, list = NULL, settings = NULL, settings6 = NULL;
    g_autofree char *path = NULL;
    gboolean active = FALSE;
    GError *e = NULL;

    if (!pdn || !pdn->used || !pdn->modem)
        return;
    v = g_dbus_connection_call_sync(pdn->bus, OFONO, pdn->modem,
                                    "org.ofono.ConnectionManager", "GetContexts", NULL,
                                    G_VARIANT_TYPE("(a(oa{sv}))"), G_DBUS_CALL_FLAGS_NONE,
                                    CALL_MS, NULL, &e);
    if (v)
        list = g_variant_get_child_value(v, 0);
    if (!ims_pdn_find(list, &path, &active, &settings, &settings6) || !active) {
        g_clear_error(&e);
        return;
    }
    g_message("deactivating the IMS context: stopping");
    g_clear_pointer(&v, g_variant_unref);
    v = g_dbus_connection_call_sync(pdn->bus, OFONO, path, "org.ofono.ConnectionContext",
                                    "SetProperty",
                                    g_variant_new("(sv)", "Active",
                                                  g_variant_new_boolean(FALSE)),
                                    NULL, G_DBUS_CALL_FLAGS_NONE, CALL_MS, NULL, &e);
    if (!v)
        g_warning("deactivating the IMS context: %s", e->message);
    g_clear_error(&e);
}

void ims_pdn_set_wanted(ImsPdn *pdn, gboolean wanted)
{
    if (!pdn || pdn->wanted == wanted)
        return;
    pdn->wanted = wanted;
    refresh(pdn);
}

/* the interface is put back; the context is left as it is */
void ims_pdn_free(ImsPdn *pdn)
{
    if (!pdn)
        return;
    g_cancellable_cancel(pdn->cancel);
    g_source_remove(pdn->poll);
    if (pdn->settle)
        g_source_remove(pdn->settle);
    g_dbus_connection_signal_unsubscribe(pdn->bus, pdn->sub);
    dhcp6_reset(pdn);
    if (pdn->env) {
        ims_netcfg_down(pdn->env);
        ims_env_free(pdn->env);
    }
    g_object_unref(pdn->cancel);
    g_object_unref(pdn->bus);
    g_free(pdn->modem);
    g_free(pdn->apn);
    g_strfreev(pdn->pcscf);
    g_free(pdn);
}
