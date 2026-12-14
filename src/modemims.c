/*
 * The modem's own IMS, through oFono (--modem-ims)
 *
 * Some modems register to IMS over LTE themselves (VoLTE on a Quectel
 * EG25-G). They and imsd over the ePDG cannot both be registered: the
 * network gives the subscriber one IMS PDN and moves it to whichever asked
 * last, and the other's registration goes dead without a word (on Odido,
 * minutes after the tunnel came up the modem registered again over LTE,
 * and INVITEs over the tunnel got no answer). oFono's IpMultimediaSystem
 * Register and Unregister switch the modem's on and off; main.c says which,
 * as the Wi-Fi calling preference has it (ims_modem_ims_wanted).
 *
 * Read here: the modem's registration and WfcPreference, and whether the
 * modem has calls, as signalled and again every MODEM_IMS_POLL_S. A switch
 * is asked for once at a time, and one oFono refuses is asked again
 * MODEM_IMS_RETRY_S later; Register on a modem whose IMS is on already changes nothing,
 * so imsd asks for it at start-up as well, in case an imsd that died had
 * switched it off.
 *
 * Copyright (C) 2026 Herman van Hazendonk <github.com@herrie.org>
 * SPDX-License-Identifier: Apache-2.0
 */
#include "imsd.h"

#include <string.h>

#define OFONO "org.ofono"
#define IMS_IFACE "org.ofono.IpMultimediaSystem"
#define VCM_IFACE "org.ofono.VoiceCallManager"
#ifndef MODEM_IMS_POLL_S
#define MODEM_IMS_POLL_S 30
#endif
#ifndef MODEM_IMS_RETRY_S
#define MODEM_IMS_RETRY_S 10
#endif
#define CALL_MS 15000
#define RESTORE_MS 10000

typedef enum { ASKED_NONE, ASKED_ON, ASKED_OFF } Asked;

struct _ImsModemIms {
    GDBusConnection *bus;
    char *modem;                      /* as given, or found */
    gboolean modem_given;
    ImsWfc fallback;
    ImsModemImsFunc changed;
    gpointer data;
    GCancellable *cancel;
    guint poll;
    guint retry;                      /* a refused switch asked again */
    guint sub;
    /* as read */
    gboolean have_wfc;
    ImsWfc wfc;
    gboolean registered;
    guint calls;
    /* the switch */
    gboolean have_wanted;
    gboolean wanted;
    gboolean imsd_calls;
    Asked asked;                      /* what oFono last did for us */
    Asked sent;                       /* the Register or Unregister out, if any */
    gboolean switched_off;            /* by us, at some point */
};

static void apply(ImsModemIms *m);
static void refresh(ImsModemIms *m);

static void notify(ImsModemIms *m)
{
    if (m->changed)
        m->changed(m, m->data);
}

/* NULL when cancelled (gone set) or failed (logged) */
static GVariant *finish(GObject *src, GAsyncResult *res, const char *what, gboolean *gone)
{
    GError *e = NULL;
    GVariant *v = g_dbus_connection_call_finish(G_DBUS_CONNECTION(src), res, &e);

    *gone = e && g_error_matches(e, G_IO_ERROR, G_IO_ERROR_CANCELLED);
    if (e) {
        if (!*gone)
            g_debug("modem IMS: %s: %s", what, e->message);
        g_error_free(e);
    }
    return v;
}

static void call(ImsModemIms *m, const char *iface, const char *method, const char *reply,
                 GAsyncReadyCallback cb)
{
    g_dbus_connection_call(m->bus, OFONO, m->modem ? m->modem : "/", iface, method, NULL,
                           reply ? G_VARIANT_TYPE(reply) : NULL, G_DBUS_CALL_FLAGS_NONE,
                           CALL_MS, m->cancel, cb, m);
}

static void set_registered(ImsModemIms *m, gboolean registered)
{
    if (registered == m->registered)
        return;
    m->registered = registered;
    g_message("the modem's own IMS is %sregistered", registered ? "" : "not ");
    /* on again although we had it switched off (the modem restarted, or
     * another client): switch it off again if that is still wanted */
    if (registered && m->asked == ASKED_OFF)
        m->asked = ASKED_NONE;
}

static void set_wfc(ImsModemIms *m, const char *str)
{
    ImsWfc wfc;
    gboolean have = str && ims_wfc_parse(str, &wfc);

    if (have == m->have_wfc && (!have || wfc == m->wfc))
        return;
    m->have_wfc = have;
    if (have)
        m->wfc = wfc;
    g_message("Wi-Fi calling preference: %s%s", ims_wfc_name(ims_modem_ims_preference(m)),
              have ? "" : " (oFono has none)");
}

static void got_ims(GObject *src, GAsyncResult *res, gpointer data)
{
    ImsModemIms *m = data;
    gboolean gone, registered = FALSE, before_reg = m->registered;
    gboolean before_have = m->have_wfc;
    ImsWfc before_wfc = m->wfc;
    const char *wfc = NULL;
    GVariant *v = finish(src, res, "IMS properties", &gone), *props;

    if (gone)
        return;
    if (v) {
        g_variant_get(v, "(@a{sv})", &props);
        g_variant_lookup(props, "Registered", "b", &registered);
        g_variant_lookup(props, "WfcPreference", "&s", &wfc);
        set_registered(m, registered);
        set_wfc(m, wfc);
        g_variant_unref(props);
        g_variant_unref(v);
    }
    if (m->registered != before_reg || m->have_wfc != before_have ||
        (m->have_wfc && m->wfc != before_wfc))
        notify(m);
    apply(m);
}

static void got_calls(GObject *src, GAsyncResult *res, gpointer data)
{
    ImsModemIms *m = data;
    gboolean gone;
    guint calls = 0;
    GVariant *v = finish(src, res, "calls", &gone);

    if (gone)
        return;
    if (v) {
        GVariantIter *it;

        g_variant_get(v, "(a(oa{sv}))", &it);
        calls = g_variant_iter_n_children(it);
        g_variant_iter_free(it);
        g_variant_unref(v);
    }
    if (calls == m->calls)
        return;
    m->calls = calls;
    notify(m);
    apply(m);
}

/* the first modem with oFono's IMS interface */
static void got_modems(GObject *src, GAsyncResult *res, gpointer data)
{
    ImsModemIms *m = data;
    gboolean gone;
    GVariant *v = finish(src, res, "GetModems", &gone);

    if (gone)
        return;
    if (v) {
        GVariantIter *it;
        const char *path;
        GVariant *props;

        g_variant_get(v, "(a(oa{sv}))", &it);
        while (!m->modem && g_variant_iter_next(it, "(&o@a{sv})", &path, &props)) {
            g_autofree const char **ifaces = NULL;

            if (g_variant_lookup(props, "Interfaces", "^a&s", &ifaces) &&
                g_strv_contains(ifaces, IMS_IFACE))
                m->modem = g_strdup(path);
            g_variant_unref(props);
        }
        g_variant_iter_free(it);
        g_variant_unref(v);
    }
    if (m->modem)
        refresh(m);
}

static void refresh(ImsModemIms *m)
{
    if (!m->modem) {
        call(m, "org.ofono.Manager", "GetModems", "(a(oa{sv}))", got_modems);
        return;
    }
    call(m, IMS_IFACE, "GetProperties", "(a{sv})", got_ims);
    call(m, VCM_IFACE, "GetCalls", "(a(oa{sv}))", got_calls);
}

static gboolean retry_cb(gpointer data)
{
    ImsModemIms *m = data;

    m->retry = 0;
    apply(m);
    return G_SOURCE_REMOVE;
}

static void switched(GObject *src, GAsyncResult *res, gpointer data)
{
    ImsModemIms *m = data;
    GError *e = NULL;
    GVariant *v = g_dbus_connection_call_finish(G_DBUS_CONNECTION(src), res, &e);
    Asked sent;

    if (e && g_error_matches(e, G_IO_ERROR, G_IO_ERROR_CANCELLED)) {
        g_error_free(e);
        return;
    }
    sent = m->sent;
    m->sent = ASKED_NONE;
    if (!v) {
        /* asked again in the next round */
        g_message("switching the modem's own IMS %s: %s; asked again in %d s",
                  sent == ASKED_ON ? "on" : "off", e ? e->message : "no answer",
                  MODEM_IMS_RETRY_S);
        g_clear_error(&e);
        if (!m->retry)
            m->retry = g_timeout_add_seconds(MODEM_IMS_RETRY_S, retry_cb, m);
        return;
    }
    g_variant_unref(v);
    m->asked = sent;
    /* what was wanted may have changed meanwhile */
    apply(m);
}

static void apply(ImsModemIms *m)
{
    Asked want;

    if (!m->modem || !m->have_wanted || m->sent != ASKED_NONE || m->retry)
        return;
    want = m->wanted ? ASKED_ON : ASKED_OFF;
    if (m->asked == want ||
        !ims_modem_ims_switch_now(m->wanted, m->calls > 0, m->imsd_calls))
        return;
    if (!m->wanted)
        m->switched_off = TRUE;
    g_message("switching the modem's own IMS %s", m->wanted ? "on" : "off");
    m->sent = want;
    call(m, IMS_IFACE, m->wanted ? "Register" : "Unregister", NULL, switched);
}

static gboolean poll_cb(gpointer data)
{
    ImsModemIms *m = data;

    /* a modem we found may have gone; look again */
    if (!m->modem_given && !m->registered && !m->calls && m->sent == ASKED_NONE)
        g_clear_pointer(&m->modem, g_free);
    refresh(m);
    return G_SOURCE_CONTINUE;
}

static void on_signal(GDBusConnection *c, const char *sender, const char *path,
                      const char *iface, const char *signal, GVariant *params,
                      gpointer data)
{
    ImsModemIms *m = data;

    (void)c; (void)sender; (void)signal; (void)params;
    if (!m->modem || g_strcmp0(path, m->modem))
        return;
    if (!g_strcmp0(iface, IMS_IFACE))
        call(m, IMS_IFACE, "GetProperties", "(a{sv})", got_ims);
    else if (!g_strcmp0(iface, VCM_IFACE))
        call(m, VCM_IFACE, "GetCalls", "(a(oa{sv}))", got_calls);
}

ImsModemIms *ims_modem_ims_new(GDBusConnection *bus, const char *modem, ImsWfc fallback,
                               ImsModemImsFunc changed, gpointer data)
{
    ImsModemIms *m = g_new0(ImsModemIms, 1);

    m->bus = g_object_ref(bus);
    m->modem = g_strdup(modem);
    m->modem_given = modem != NULL;
    m->fallback = fallback;
    m->changed = changed;
    m->data = data;
    m->cancel = g_cancellable_new();
    /* PropertyChanged of the IMS interface, CallAdded and CallRemoved */
    m->sub = g_dbus_connection_signal_subscribe(bus, OFONO, NULL, NULL, NULL, NULL,
                                                G_DBUS_SIGNAL_FLAGS_NONE, on_signal, m, NULL);
    m->poll = g_timeout_add_seconds(MODEM_IMS_POLL_S, poll_cb, m);
    refresh(m);
    return m;
}

void ims_modem_ims_free(ImsModemIms *m)
{
    if (!m)
        return;
    g_cancellable_cancel(m->cancel);
    g_object_unref(m->cancel);
    g_dbus_connection_signal_unsubscribe(m->bus, m->sub);
    g_source_remove(m->poll);
    if (m->retry)
        g_source_remove(m->retry);
    g_object_unref(m->bus);
    g_free(m->modem);
    g_free(m);
}

ImsWfc ims_modem_ims_preference(const ImsModemIms *m)
{
    return m->have_wfc ? m->wfc : m->fallback;
}

gboolean ims_modem_ims_registered(const ImsModemIms *m)
{
    return m && m->registered;
}

gboolean ims_modem_ims_calls(const ImsModemIms *m)
{
    return m && m->calls > 0;
}

void ims_modem_ims_set_wanted(ImsModemIms *m, gboolean on, gboolean imsd_calls)
{
    if (!m)
        return;
    if (!m->have_wanted || m->wanted != on) {
        m->have_wanted = TRUE;
        m->wanted = on;
    }
    m->imsd_calls = imsd_calls;
    apply(m);
}

void ims_modem_ims_restore(ImsModemIms *m)
{
    GError *e = NULL;
    GVariant *v;

    if (!m || !m->modem || !m->switched_off)
        return;
    g_message("switching the modem's own IMS back on");
    v = g_dbus_connection_call_sync(m->bus, OFONO, m->modem, IMS_IFACE, "Register", NULL,
                                    NULL, G_DBUS_CALL_FLAGS_NONE, RESTORE_MS, NULL, &e);
    if (v) {
        g_variant_unref(v);
    } else {
        g_warning("switching the modem's own IMS back on: %s", e->message);
        g_error_free(e);
    }
}
