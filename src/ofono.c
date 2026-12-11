/*
 * The SIM through oFono: identities and AKA on the USIM
 *
 * Copyright (C) 2026 Herman van Hazendonk <github.com@herrie.org>
 * SPDX-License-Identifier: Apache-2.0
 */
#include "imsd.h"

#include <string.h>

#define OFONO "org.ofono"

static GVariant *props(GDBusConnection *bus, const char *path,
                       const char *iface, GError **error)
{
    GVariant *r = g_dbus_connection_call_sync(bus, OFONO, path, iface,
                                              "GetProperties", NULL,
                                              G_VARIANT_TYPE("(a{sv})"),
                                              G_DBUS_CALL_FLAGS_NONE, 10000,
                                              NULL, error);
    GVariant *d;

    if (!r)
        return NULL;
    d = g_variant_get_child_value(r, 0);
    g_variant_unref(r);
    return d;
}

static char *dict_str(GVariant *dict, const char *key)
{
    const char *s = NULL;

    if (dict && g_variant_lookup(dict, key, "&s", &s) && s && *s)
        return g_strdup(s);
    return NULL;
}

/* A powered modem's SIM that oFono has read, as luneos-vowifi picks it, so
 * both use the same SIM. The modem need not be online: in airplane mode
 * the radio is off but the SIM still answers, and EAP-AKA through oFono
 * worked that way on the Galaxy A3 (2015). */
static gboolean sim_ready(GDBusConnection *bus, const char *path)
{
    GVariant *sp = props(bus, path, "org.ofono.SimManager", NULL);
    gboolean present = FALSE, ready;
    char *imsi, *mcc, *mnc;

    if (!sp)
        return FALSE;
    if (!g_variant_lookup(sp, "Present", "b", &present))
        present = FALSE;
    imsi = dict_str(sp, "SubscriberIdentity");
    mcc = dict_str(sp, "MobileCountryCode");
    mnc = dict_str(sp, "MobileNetworkCode");
    ready = present && imsi && mcc && mnc;
    g_free(imsi);
    g_free(mcc);
    g_free(mnc);
    g_variant_unref(sp);
    return ready;
}

static char *first_modem(GDBusConnection *bus, GError **error)
{
    GVariant *r = g_dbus_connection_call_sync(bus, OFONO, "/", "org.ofono.Manager",
                                              "GetModems", NULL,
                                              G_VARIANT_TYPE("(a(oa{sv}))"),
                                              G_DBUS_CALL_FLAGS_NONE, 10000,
                                              NULL, error);
    GVariantIter *it;
    const char *path;
    GVariant *mp;
    char *found = NULL;

    if (!r)
        return NULL;
    g_variant_get(r, "(a(oa{sv}))", &it);
    /* iter_next: iter_loop leaks the last value when the loop stops early */
    while (!found && g_variant_iter_next(it, "(&o@a{sv})", &path, &mp)) {
        gboolean powered = FALSE;

        if (g_variant_lookup(mp, "Powered", "b", &powered) && powered &&
            sim_ready(bus, path))
            found = g_strdup(path);
        g_variant_unref(mp);
    }
    g_variant_iter_free(it);
    g_variant_unref(r);
    if (!found)
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_NOT_FOUND,
                    "no powered modem with a ready SIM");
    return found;
}

ImsSim *ims_sim_read(GDBusConnection *bus, const char *modem, GError **error)
{
    ImsSim *sim = g_new0(ImsSim, 1);
    GVariant *sp, *mp, *apps;
    GVariantIter *it;
    const char *path;
    GVariant *ap;

    sim->modem = modem ? g_strdup(modem) : first_modem(bus, error);
    if (!sim->modem)
        goto fail;
    sp = props(bus, sim->modem, "org.ofono.SimManager", error);
    if (!sp)
        goto fail;
    sim->imsi = dict_str(sp, "SubscriberIdentity");
    sim->mcc = dict_str(sp, "MobileCountryCode");
    sim->mnc = dict_str(sp, "MobileNetworkCode");
    sim->impi = dict_str(sp, "ImsPrivateIdentity");
    sim->domain = dict_str(sp, "ImsHomeDomain");
    {
        const char **impus = NULL;

        if (g_variant_lookup(sp, "ImsPublicIdentities", "^a&s", &impus) &&
            impus && impus[0] && *impus[0])
            sim->impu = g_strdup(impus[0]);
        g_free(impus);
    }
    g_variant_unref(sp);
    if (!sim->imsi || !sim->mcc || !sim->mnc) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_NOT_FOUND, "SIM not ready");
        goto fail;
    }
    mp = props(bus, sim->modem, "org.ofono.Modem", NULL);
    sim->imei = dict_str(mp, "Serial");
    if (mp)
        g_variant_unref(mp);

    apps = g_dbus_connection_call_sync(bus, OFONO, sim->modem,
                                       "org.ofono.SimAuthentication",
                                       "GetApplications", NULL,
                                       G_VARIANT_TYPE("(a{oa{sv}})"),
                                       G_DBUS_CALL_FLAGS_NONE, 10000, NULL,
                                       error);
    if (!apps)
        goto fail;
    g_variant_get(apps, "(a{oa{sv}})", &it);
    while (g_variant_iter_next(it, "{&o@a{sv}}", &path, &ap)) {
        const char *type = NULL;

        if (g_variant_lookup(ap, "Type", "&s", &type) && !g_strcmp0(type, "Umts")
            && !sim->usim)
            sim->usim = g_strdup(path);
        /* TS 33.203: IMS AKA runs on the ISIM when the card has one; its key
         * can differ from the USIM's (AT&T: the USIM answers 98 62) */
        if (type && !g_strcmp0(type, "Ims") && !sim->isim)
            sim->isim = g_strdup(path);
        g_variant_unref(ap);
    }
    g_variant_iter_free(it);
    g_variant_unref(apps);
    if (!sim->usim) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_NOT_FOUND,
                    "no USIM application");
        goto fail;
    }
    /* oFono reads the ISIM's EF_IMPI, EF_DOMAIN and EF_IMPU one after the
     * other once the SIM is ready, and leaves one unset if its read fails.
     * Until all three are in, the identities to register with are not
     * known (AT&T's are not the IMSI-derived ones): the caller waits a
     * while, then registers as without an ISIM. */
    sim->isim_pending = sim->isim && (!sim->impi || !sim->impu || !sim->domain);
    ims_redact_add(sim->imsi);
    ims_redact_add(sim->imei);
    ims_redact_add(sim->impi);
    ims_redact_add(sim->impu);
    if (sim->imei && strlen(sim->imei) >= 14) {
        char dashed[16];

        g_snprintf(dashed, sizeof(dashed), "%.8s-%.6s", sim->imei, sim->imei + 8);
        ims_redact_add(dashed);
    }
    return sim;

fail:
    ims_sim_free(sim);
    return NULL;
}

void ims_sim_drop_isim(ImsSim *sim)
{
    g_clear_pointer(&sim->impi, g_free);
    g_clear_pointer(&sim->impu, g_free);
    g_clear_pointer(&sim->domain, g_free);
    g_clear_pointer(&sim->isim, g_free);
    sim->isim_pending = FALSE;
}

void ims_sim_free(ImsSim *sim)
{
    if (!sim)
        return;
    g_free(sim->modem);
    g_free(sim->imsi);
    g_free(sim->mcc);
    g_free(sim->mnc);
    g_free(sim->imei);
    g_free(sim->usim);
    g_free(sim->isim);
    g_free(sim->impi);
    g_free(sim->impu);
    g_free(sim->domain);
    g_free(sim);
}

typedef struct {
    ImsAkaFunc done;
    gpointer user_data;
    /* on the ISIM: kept to run it again on the USIM if the ISIM fails */
    GDBusConnection *bus;
    char *usim;
    guint8 rand[16], autn[16];
    gboolean on_isim;
} AkaCall;

static void aka_done(GObject *src, GAsyncResult *res, gpointer data);

static void aka_call(AkaCall *call, const char *path, gboolean isim)
{
    GVariant *args = g_variant_new("(@ay@ay)",
        g_variant_new_fixed_array(G_VARIANT_TYPE_BYTE, call->rand, 16, 1),
        g_variant_new_fixed_array(G_VARIANT_TYPE_BYTE, call->autn, 16, 1));

    call->on_isim = isim;
    g_dbus_connection_call(call->bus, OFONO, path,
                           isim ? "org.ofono.ISimApplication" : "org.ofono.USimApplication",
                           isim ? "ImsAuthenticate" : "UmtsAuthenticate", args,
                           G_VARIANT_TYPE("(a{say})"), G_DBUS_CALL_FLAGS_NONE, 30000, NULL,
                           aka_done, call);
}

static gboolean copy_bytes(GVariant *v, guint8 *out, gsize want_min,
                           gsize max, gsize *len)
{
    gsize n = 0;
    const guint8 *d = g_variant_get_fixed_array(v, &n, 1);

    if (n < want_min || n > max)
        return FALSE;
    memcpy(out, d, n);
    if (len)
        *len = n;
    return TRUE;
}

static void aka_done(GObject *src, GAsyncResult *res, gpointer data)
{
    AkaCall *call = data;
    GError *error = NULL;
    GVariant *r = g_dbus_connection_call_finish(G_DBUS_CONNECTION(src), res, &error);
    ImsAka aka;

    memset(&aka, 0, sizeof(aka));
    aka.result = IMS_AKA_FAILED;
    if (!r) {
        g_autofree char *name = g_dbus_error_get_remote_error(error);

        /* luneos-vowifi's EAP-AKA at the same time: not the SIM failing */
        aka.busy = !g_strcmp0(name, "org.ofono.Error.InProgress");
        /* no ISimApplication on the object, or the ISIM refuses: the USIM,
         * as before the ISIM was used (an AKA sync failure is an answer,
         * and comes back as AUTS, not as an error) */
        if (!aka.busy && call->on_isim && call->usim) {
            g_message("IMS AKA on the ISIM failed (%s); trying the USIM", error->message);
            g_error_free(error);
            aka_call(call, call->usim, FALSE);
            return;
        }
        aka.error = g_strdup(error->message);
        g_error_free(error);
    } else {
        GVariantIter *it;
        const char *key;
        GVariant *val;
        guint have = 0;

        g_variant_get(r, "(a{say})", &it);
        while (g_variant_iter_loop(it, "{&s@ay}", &key, &val)) {
            if (!strcmp(key, "RES") && copy_bytes(val, aka.res, 4, 16, &aka.res_len))
                have |= 1;
            else if (!strcmp(key, "CK") && copy_bytes(val, aka.ck, 16, 16, NULL))
                have |= 2;
            else if (!strcmp(key, "IK") && copy_bytes(val, aka.ik, 16, 16, NULL))
                have |= 4;
            else if (!strcmp(key, "AUTS") && copy_bytes(val, aka.auts, 14, 14, NULL))
                have |= 8;
        }
        g_variant_iter_free(it);
        g_variant_unref(r);
        if ((have & 7) == 7)
            aka.result = IMS_AKA_OK;
        else if (have & 8)
            aka.result = IMS_AKA_SYNC_FAILURE;
        else
            aka.error = g_strdup_printf("%s returned no RES/CK/IK or AUTS",
                                        call->on_isim ? "ImsAuthenticate" : "UmtsAuthenticate");
    }
    call->done(&aka, call->user_data);
    g_free(aka.error);
    memset(&aka, 0, sizeof(aka));
    memset(call->rand, 0, sizeof(call->rand));
    memset(call->autn, 0, sizeof(call->autn));
    g_object_unref(call->bus);
    g_free(call->usim);
    g_free(call);
}

void ims_sim_aka(GDBusConnection *bus, const ImsSim *sim,
                 const guint8 rand[16], const guint8 autn[16],
                 ImsAkaFunc done, gpointer user_data)
{
    AkaCall *call = g_new0(AkaCall, 1);

    call->done = done;
    call->user_data = user_data;
    call->bus = g_object_ref(bus);
    call->usim = g_strdup(sim->usim);
    memcpy(call->rand, rand, 16);
    memcpy(call->autn, autn, 16);
    aka_call(call, sim->isim ? sim->isim : sim->usim, sim->isim != NULL);
}

/* ------------------------------------------------------------ watching */

struct _ImsModemWatch {
    GDBusConnection *bus;
    guint modem_id;
    guint sim_id;
    ImsModemFunc func;
    gpointer user_data;
};

static gboolean has_string(GVariant *v, const char *want)
{
    GVariantIter it;
    const char *s;

    if (!g_variant_is_of_type(v, G_VARIANT_TYPE_STRING_ARRAY))
        return FALSE;
    g_variant_iter_init(&it, v);
    while (g_variant_iter_next(&it, "&s", &s))
        if (!g_strcmp0(s, want))
            return TRUE;
    return FALSE;
}

/* does this change make the modem or its SIM more usable for IMS? */
gboolean ims_modem_change_usable(const char *iface, const char *name, GVariant *value)
{
    if (!iface || !name || !value)
        return FALSE;
    if (!g_strcmp0(iface, "org.ofono.Modem")) {
        if (!g_strcmp0(name, "Powered") || !g_strcmp0(name, "Online"))
            return g_variant_is_of_type(value, G_VARIANT_TYPE_BOOLEAN) &&
                   g_variant_get_boolean(value);
        /* AKA goes through SimAuthentication, which comes after the SIM */
        if (!g_strcmp0(name, "Interfaces"))
            return has_string(value, "org.ofono.SimAuthentication");
        return FALSE;
    }
    if (!g_strcmp0(iface, "org.ofono.SimManager")) {
        if (!g_strcmp0(name, "Present"))
            return g_variant_is_of_type(value, G_VARIANT_TYPE_BOOLEAN) &&
                   g_variant_get_boolean(value);
        /* the ISIM's identities, read one after the other after the SIM
         * (oFono patch 0203 signals each): a registration waiting for them
         * goes on at once */
        if (!g_strcmp0(name, "SubscriberIdentity") || !g_strcmp0(name, "ImsPrivateIdentity") ||
            !g_strcmp0(name, "ImsHomeDomain"))
            return g_variant_is_of_type(value, G_VARIANT_TYPE_STRING) &&
                   *g_variant_get_string(value, NULL);
        if (!g_strcmp0(name, "ImsPublicIdentities"))
            return g_variant_is_of_type(value, G_VARIANT_TYPE_STRING_ARRAY) &&
                   g_variant_n_children(value) > 0;
    }
    return FALSE;
}

static void property_changed(GDBusConnection *bus, const char *sender,
                             const char *path, const char *iface,
                             const char *signal, GVariant *params, gpointer data)
{
    ImsModemWatch *w = data;
    const char *name;
    GVariant *value;
    gboolean usable;

    (void)bus;
    (void)sender;
    (void)path;
    (void)signal;
    if (!g_variant_is_of_type(params, G_VARIANT_TYPE("(sv)")))
        return;
    g_variant_get(params, "(&sv)", &name, &value);
    usable = ims_modem_change_usable(iface, name, value);
    g_variant_unref(value);
    if (usable)
        w->func(w->user_data);
}

ImsModemWatch *ims_modem_watch_new(GDBusConnection *bus, const char *modem,
                                   ImsModemFunc func, gpointer user_data)
{
    ImsModemWatch *w = g_new0(ImsModemWatch, 1);

    w->bus = g_object_ref(bus);
    w->func = func;
    w->user_data = user_data;
    w->modem_id = g_dbus_connection_signal_subscribe(bus, OFONO, "org.ofono.Modem",
                                                     "PropertyChanged", modem, NULL,
                                                     G_DBUS_SIGNAL_FLAGS_NONE,
                                                     property_changed, w, NULL);
    w->sim_id = g_dbus_connection_signal_subscribe(bus, OFONO, "org.ofono.SimManager",
                                                   "PropertyChanged", modem, NULL,
                                                   G_DBUS_SIGNAL_FLAGS_NONE,
                                                   property_changed, w, NULL);
    return w;
}

void ims_modem_watch_free(ImsModemWatch *w)
{
    if (!w)
        return;
    g_dbus_connection_signal_unsubscribe(w->bus, w->modem_id);
    g_dbus_connection_signal_unsubscribe(w->bus, w->sim_id);
    g_object_unref(w->bus);
    g_free(w);
}
