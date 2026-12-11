/*
 * luneos-imsd: IMS client for modems that do no IMS themselves
 *
 * Follows /run/luneos-vowifi/ims.env (the ePDG tunnel from luneos-vowifi)
 * and, with --lte, the LTE IMS PDN through oFono; registers to the
 * operator's IMS over one of them (Wi-Fi first unless --prefer-lte), again
 * over the other when the one goes, and publishes the registration on the
 * system bus as org.webosports.Ims.
 *
 * Copyright (C) 2026 Herman van Hazendonk <github.com@herrie.org>
 * SPDX-License-Identifier: Apache-2.0
 */
#include "imsd.h"

#include <glib-unix.h>
#include <glib/gstdio.h>
#include <gst/gst.h>
#include <signal.h>

#define BUS_NAME "org.webosports.Ims"
#define OBJ_PATH "/org/webosports/Ims"
#define IFACE "org.webosports.Ims.Registration"
#define CALLS_IFACE "org.webosports.Ims.Calls"
#define SMS_IFACE "org.webosports.Ims.Sms"
#define ENV_POLL_S 5
/* LTE first: how long the ePDG waits for the LTE IMS PDN, and when LTE
 * is tried again after that ran out */
#define LTE_WAIT_S 20
#define LTE_RETRY_S 300
/* the ePDG given up on for LTE (ePDG first): tried again after this */
#define EPDG_RETRY_S 600

static const char introspection[] =
    "<node>"
    "  <interface name='" IFACE "'>"
    "    <property name='State' type='s' access='read'/>"
    "    <property name='AssociatedUris' type='as' access='read'/>"
    "    <property name='Pcscf' type='s' access='read'/>"
    "    <property name='Voice' type='b' access='read'/>"
    "    <property name='Bearer' type='s' access='read'/>"
    "  </interface>"
    "  <interface name='" CALLS_IFACE "'>"
    "    <method name='Dial'><arg name='number' type='s' direction='in'/>"
    "      <arg name='id' type='u' direction='out'/></method>"
    "    <method name='Answer'><arg name='id' type='u' direction='in'/></method>"
    "    <method name='Hangup'><arg name='id' type='u' direction='in'/>"
    "      <arg name='how' type='s' direction='in'/></method>"
    "    <method name='SendTones'><arg name='tones' type='s' direction='in'/></method>"
    "    <method name='Hold'><arg name='id' type='u' direction='in'/>"
    "      <arg name='hold' type='b' direction='in'/></method>"
    "    <method name='Swap'><arg name='hangup_active' type='b' direction='in'/></method>"
    "    <method name='Conference'/>"
    "    <method name='GetCalls'><arg name='calls' type='a(usbssb)' direction='out'/></method>"
    "    <signal name='CallsChanged'><arg name='calls' type='a(usbssb)'/></signal>"
    "    <signal name='Disconnected'><arg name='id' type='u'/>"
    "      <arg name='reason' type='s'/></signal>"
    "    <signal name='Ring'/>"
    "    <signal name='RemoteHeld'><arg name='id' type='u'/>"
    "      <arg name='held' type='b'/></signal>"
    "  </interface>"
    "  <interface name='" SMS_IFACE "'>"
    "    <method name='SendSms'><arg name='smsc' type='s' direction='in'/>"
    "      <arg name='tpdu' type='ay' direction='in'/>"
    "      <arg name='tp_mr' type='y' direction='out'/></method>"
    "    <method name='AckSms'><arg name='token' type='u' direction='in'/>"
    "      <arg name='ok' type='b' direction='in'/></method>"
    "    <signal name='IncomingSms'><arg name='token' type='u'/>"
    "      <arg name='pdu' type='ay'/></signal>"
    "    <signal name='StatusReport'><arg name='token' type='u'/>"
    "      <arg name='pdu' type='ay'/></signal>"
    "  </interface>"
    "</node>";

typedef struct {
    GMainLoop *loop;
    GDBusConnection *bus;
    ImsReg *reg;
    ImsCalls *calls;
    guint calls_obj;
    ImsSms *sms;
    guint sms_obj;
    char *env_path;
    ImsEnv *env;                      /* the ePDG tunnel's */
    ImsEnv *lte;                      /* the LTE IMS PDN's */
    ImsEnv *current;                  /* the one registered over */
    gboolean prefer_lte;
    char *hold_path;                  /* holds luneos-vowifi's tunnel down */
    gboolean held;
    char *pending_path;               /* luneos-vowifi: held, would be up */
    char *restart_path;               /* luneos-vowifi: set the tunnel up again */
    guint restarts;                   /* asked so, since last registered */
    gint64 epdg_given_up;             /* ePDG first, but it would not work */
    guint epdg_retry;                 /* the ePDG again then */
    gboolean pending;
    gboolean in_call;                 /* calls up */
    guint lte_wait;                   /* waiting for the LTE IMS PDN to come up */
    gint64 lte_given_up;              /* when the wait ran out, 0 if not */
    guint lte_retry;                  /* the wait again then */
    guint choose_idle;                /* choose_bearer() outside reg's callback */
    ImsPdn *pdn;
    ImsModemIms *mims;                /* the modem's own IMS (--modem-ims) */
    guint reg_obj;
    gboolean stopping;
} Imsd;

static GVariant *prop_value(Imsd *d, const char *name)
{
    if (!g_strcmp0(name, "State"))
        return g_variant_new_string(ims_reg_state_name(ims_reg_state(d->reg)));
    if (!g_strcmp0(name, "AssociatedUris")) {
        const char *const *u = ims_reg_associated_uris(d->reg);
        const char *const none[] = { NULL };

        return g_variant_new_strv(u ? u : none, -1);
    }
    if (!g_strcmp0(name, "Voice"))
        return g_variant_new_boolean(ims_reg_voice(d->reg));
    if (!g_strcmp0(name, "Bearer"))
        return g_variant_new_string(ims_bearer_name(ims_reg_bearer(d->reg)));
    if (!g_strcmp0(name, "Pcscf")) {
        const char *p = ims_reg_pcscf(d->reg);

        return g_variant_new_string(p ? p : "");
    }
    return NULL;
}

static GVariant *get_property(GDBusConnection *c, const char *sender,
                              const char *path, const char *iface,
                              const char *name, GError **error, gpointer data)
{
    GVariant *v = prop_value(data, name);

    (void)c; (void)sender; (void)path; (void)iface;
    if (!v)
        g_set_error(error, G_DBUS_ERROR, G_DBUS_ERROR_UNKNOWN_PROPERTY,
                    "no property %s", name);
    return v;
}

static const GDBusInterfaceVTable vtable = { NULL, get_property, NULL, { 0 } };

/* the reply to a request that took a SIP round trip */
static void op_reply(ImsCalls *calls, gboolean ok, gpointer data)
{
    GDBusMethodInvocation *inv = data;

    (void)calls;
    if (ok)
        g_dbus_method_invocation_return_value(inv, NULL);
    else
        g_dbus_method_invocation_return_error(inv, G_IO_ERROR, G_IO_ERROR_FAILED,
                                              "%s failed",
                                              g_dbus_method_invocation_get_method_name(inv));
}

static void calls_method(GDBusConnection *c, const char *sender, const char *path,
                         const char *iface, const char *method, GVariant *params,
                         GDBusMethodInvocation *inv, gpointer data)
{
    Imsd *d = data;
    GError *e = NULL;

    (void)c; (void)sender; (void)path; (void)iface;
    if (!g_strcmp0(method, "Dial")) {
        const char *number;
        guint id;

        g_variant_get(params, "(&s)", &number);
        id = ims_calls_dial(d->calls, number, &e);
        if (id)
            g_dbus_method_invocation_return_value(inv, g_variant_new("(u)", id));
        else
            g_dbus_method_invocation_take_error(inv, e);
    } else if (!g_strcmp0(method, "Answer")) {
        guint id;

        g_variant_get(params, "(u)", &id);
        if (ims_calls_answer(d->calls, id, &e))
            g_dbus_method_invocation_return_value(inv, NULL);
        else
            g_dbus_method_invocation_take_error(inv, e);
    } else if (!g_strcmp0(method, "Hangup")) {
        guint id;
        const char *how;

        g_variant_get(params, "(u&s)", &id, &how);
        if (ims_calls_hangup(d->calls, id, !g_strcmp0(how, "busy") ? IMS_CALL_HANGUP_BUSY :
                             !g_strcmp0(how, "decline") ? IMS_CALL_HANGUP_DECLINE :
                             IMS_CALL_HANGUP_TERMINATE, &e))
            g_dbus_method_invocation_return_value(inv, NULL);
        else
            g_dbus_method_invocation_take_error(inv, e);
    } else if (!g_strcmp0(method, "SendTones")) {
        const char *tones;

        g_variant_get(params, "(&s)", &tones);
        if (ims_calls_send_tones(d->calls, tones, &e))
            g_dbus_method_invocation_return_value(inv, NULL);
        else
            g_dbus_method_invocation_take_error(inv, e);
    } else if (!g_strcmp0(method, "Hold")) {
        guint id;
        gboolean hold;

        g_variant_get(params, "(ub)", &id, &hold);
        if (!ims_calls_hold(d->calls, id, hold, op_reply, inv, &e))
            g_dbus_method_invocation_take_error(inv, e);
    } else if (!g_strcmp0(method, "Swap")) {
        gboolean hangup_active;

        g_variant_get(params, "(b)", &hangup_active);
        if (!ims_calls_swap(d->calls, hangup_active, op_reply, inv, &e))
            g_dbus_method_invocation_take_error(inv, e);
    } else if (!g_strcmp0(method, "Conference")) {
        if (!ims_calls_conference(d->calls, op_reply, inv, &e))
            g_dbus_method_invocation_take_error(inv, e);
    } else if (!g_strcmp0(method, "GetCalls")) {
        g_dbus_method_invocation_return_value(inv,
            g_variant_new("(@a(usbssb))", ims_calls_list(d->calls)));
    } else {
        g_dbus_method_invocation_return_error(inv, G_DBUS_ERROR,
                                              G_DBUS_ERROR_UNKNOWN_METHOD, "%s", method);
    }
}

static const GDBusInterfaceVTable calls_vtable = { calls_method, NULL, NULL, { 0 } };

static void emit_calls(Imsd *d, const char *signal, GVariant *args)
{
    if (d->bus && d->calls_obj)
        g_dbus_connection_emit_signal(d->bus, NULL, OBJ_PATH, CALLS_IFACE, signal,
                                      args, NULL);
    else if (args)
        g_variant_unref(g_variant_ref_sink(args));
}

static void choose_bearer(Imsd *d);

static void calls_changed(ImsCalls *calls, gpointer data)
{
    Imsd *d = data;
    GVariant *list = ims_calls_list(calls);

    /* a call keeps the LTE PDN through a flicker of the registration, and
     * the ePDG registration it is on until it is over */
    ims_pdn_set_busy(d->pdn, g_variant_n_children(list) > 0);
    if (d->in_call != (g_variant_n_children(list) > 0)) {
        d->in_call = !d->in_call;
        if (!d->in_call)
            choose_bearer(d);
    }
    emit_calls(d, "CallsChanged", g_variant_new("(@a(usbssb))", list));
}

static void call_disconnected(ImsCalls *calls, guint id, ImsCallEnd why, gpointer data)
{
    (void)calls;
    emit_calls(data, "Disconnected", g_variant_new("(us)", id,
               why == IMS_CALL_END_LOCAL ? "local" :
               why == IMS_CALL_END_REMOTE ? "remote" : "error"));
}

static void call_ring(ImsCalls *calls, gpointer data)
{
    (void)calls;
    emit_calls(data, "Ring", NULL);
}

static void call_remote_held(ImsCalls *calls, guint id, gboolean held, gpointer data)
{
    (void)calls;
    emit_calls(data, "RemoteHeld", g_variant_new("(ub)", id, held));
}

/* ------------------------------------------------------------- SMS */

typedef struct {
    Imsd *d;
    GDBusMethodInvocation *inv;
    GBytes *tpdu;
} SmsSend;

static void sms_sent(ImsSms *sms, ImsSmsResult result, guint8 tp_mr, gpointer data)
{
    GDBusMethodInvocation *inv = data;

    (void)sms;
    switch (result) {
    case IMS_SMS_SENT:
        g_dbus_method_invocation_return_value(inv, g_variant_new("(y)", tp_mr));
        break;
    case IMS_SMS_RP_ERROR:
        g_dbus_method_invocation_return_error(inv, G_IO_ERROR, G_IO_ERROR_FAILED,
                                              "the SC refused it");
        break;
    case IMS_SMS_SIP_REFUSED:
        g_dbus_method_invocation_return_error(inv, G_IO_ERROR, G_IO_ERROR_NOT_SUPPORTED,
                                              "the network refused SMS over IP");
        break;
    case IMS_SMS_TIMEOUT:
        g_dbus_method_invocation_return_error(inv, G_IO_ERROR, G_IO_ERROR_TIMED_OUT,
                                              "no answer from the SC");
        break;
    case IMS_SMS_DROPPED:
        g_dbus_method_invocation_return_error(inv, G_IO_ERROR, G_IO_ERROR_NOT_CONNECTED,
                                              "IMS registration lost");
        break;
    }
}

static void sms_send_now(SmsSend *s, const char *smsc)
{
    GError *e = NULL;
    gsize len = 0;
    const guint8 *tpdu = g_bytes_get_data(s->tpdu, &len);

    if (!s->d->sms || !smsc || !*smsc)
        g_dbus_method_invocation_return_error(s->inv, G_IO_ERROR, G_IO_ERROR_NOT_CONNECTED,
                                              smsc && *smsc ? "no SMS over IP" :
                                              "no service centre address");
    else if (!ims_sms_send(s->d->sms, smsc, tpdu, len, sms_sent, s->inv, &e))
        g_dbus_method_invocation_take_error(s->inv, e);
    g_bytes_unref(s->tpdu);
    g_free(s);
}

/* no SC from the caller: the one oFono has (MessageManager) */
static void got_sc(GObject *src, GAsyncResult *res, gpointer data)
{
    SmsSend *s = data;
    g_autoptr(GVariant) r = g_dbus_connection_call_finish(G_DBUS_CONNECTION(src), res, NULL);
    g_autoptr(GVariant) props = r ? g_variant_get_child_value(r, 0) : NULL;
    const char *sc = NULL;

    if (props)
        g_variant_lookup(props, "ServiceCenterAddress", "&s", &sc);
    sms_send_now(s, sc);
}

static void sms_method(GDBusConnection *c, const char *sender, const char *path,
                       const char *iface, const char *method, GVariant *params,
                       GDBusMethodInvocation *inv, gpointer data)
{
    Imsd *d = data;
    GError *e = NULL;

    (void)c; (void)sender; (void)path; (void)iface;
    if (!g_strcmp0(method, "SendSms")) {
        const char *smsc, *modem = ims_reg_modem(d->reg);
        g_autoptr(GVariant) tpdu = NULL;
        SmsSend *s = g_new0(SmsSend, 1);

        g_variant_get(params, "(&s@ay)", &smsc, &tpdu);
        s->d = d;
        s->inv = inv;
        s->tpdu = g_variant_get_data_as_bytes(tpdu);
        if (*smsc || !modem)
            sms_send_now(s, smsc);
        else
            g_dbus_connection_call(d->bus, "org.ofono", modem, "org.ofono.MessageManager",
                                   "GetProperties", NULL, G_VARIANT_TYPE("(a{sv})"),
                                   G_DBUS_CALL_FLAGS_NONE, 5000, NULL, got_sc, s);
    } else if (!g_strcmp0(method, "AckSms")) {
        guint token;
        gboolean ok;

        g_variant_get(params, "(ub)", &token, &ok);
        if (ims_sms_ack(d->sms, token, ok, &e))
            g_dbus_method_invocation_return_value(inv, NULL);
        else
            g_dbus_method_invocation_take_error(inv, e);
    } else {
        g_dbus_method_invocation_return_error(inv, G_DBUS_ERROR,
                                              G_DBUS_ERROR_UNKNOWN_METHOD, "%s", method);
    }
}

static const GDBusInterfaceVTable sms_vtable = { sms_method, NULL, NULL, { 0 } };

static void sms_pdu(Imsd *d, const char *signal, guint token, const guint8 *pdu, gsize len)
{
    if (d->bus && d->sms_obj)
        g_dbus_connection_emit_signal(d->bus, NULL, OBJ_PATH, SMS_IFACE, signal,
            g_variant_new("(u@ay)", token,
                          g_variant_new_fixed_array(G_VARIANT_TYPE_BYTE, pdu, len, 1)),
            NULL);
}

static void sms_incoming(ImsSms *sms, guint token, const guint8 *pdu, gsize len,
                         gpointer data)
{
    (void)sms;
    sms_pdu(data, "IncomingSms", token, pdu, len);
}

static void sms_report(ImsSms *sms, guint token, const guint8 *pdu, gsize len,
                       gpointer data)
{
    (void)sms;
    sms_pdu(data, "StatusReport", token, pdu, len);
}

static void update_pdn(Imsd *d);
static void give_up_lte(Imsd *d, const char *why);
static gboolean choose_idle(gpointer data);
static gboolean epdg_retry_cb(gpointer data);

static void state_changed(ImsReg *reg, ImsRegState state, gpointer data)
{
    Imsd *d = data;
    GVariantBuilder b;

    (void)reg;
    /* LTE first, the registration over LTE failed: the ePDG for a while
     * (not from inside reg.c's callback) */
    if (state == IMS_REG_FAILED && d->prefer_lte && !d->lte_given_up && !d->stopping &&
        ims_reg_bearer(d->reg) == IMS_BEARER_LTE) {
        give_up_lte(d, "the registration over LTE failed");
        if (!d->choose_idle)
            d->choose_idle = g_idle_add(choose_idle, d);
    }
    if (state == IMS_REG_REGISTERED && ims_reg_bearer(d->reg) == IMS_BEARER_EPDG)
        d->restarts = 0;
    /* set up again too often, still no answer: LTE for EPDG_RETRY_S */
    if (!d->stopping && !d->epdg_given_up &&
        ims_give_up_epdg(d->prefer_lte, ims_reg_bearer(d->reg), state, ims_reg_heard(d->reg),
                         d->restarts)) {
        g_message("no answer over the ePDG after %u new tunnels; LTE for now, the ePDG "
                  "again in %d s", d->restarts, EPDG_RETRY_S);
        d->epdg_given_up = g_get_monotonic_time();
        if (!d->epdg_retry)
            d->epdg_retry = g_timeout_add_seconds(EPDG_RETRY_S, epdg_retry_cb, d);
        if (!d->choose_idle)
            d->choose_idle = g_idle_add(choose_idle, d);
    }
    /* a fresh tunnel the P-CSCF never answered over: set up again */
    if (!d->stopping && d->env &&
        ims_tunnel_restart_wanted(ims_reg_bearer(d->reg), state, ims_reg_heard(d->reg),
                                  d->restarts)) {
        GError *e = NULL;

        d->restarts++;
        if (ims_restart_write(d->restart_path, d->env->vip, &e)) {
            g_message("no answer over the ePDG tunnel at all: asking luneos-vowifi to "
                      "set it up again (%u/%d)", d->restarts, IMS_RESTART_TRIES);
        } else {
            g_warning("ePDG restart: %s", e->message);
            g_error_free(e);
        }
    }
    /* a switch to the ePDG has left the LTE IMS PDN, or is under way */
    update_pdn(d);
    if (state != IMS_REG_REGISTERED && d->calls)
        ims_calls_drop_all(d->calls);
    if (state != IMS_REG_REGISTERED && d->sms)
        ims_sms_drop_all(d->sms);
    if (!d->bus || !d->reg_obj)
        return;
    g_variant_builder_init(&b, G_VARIANT_TYPE("a{sv}"));
    g_variant_builder_add(&b, "{sv}", "State", prop_value(d, "State"));
    g_variant_builder_add(&b, "{sv}", "AssociatedUris", prop_value(d, "AssociatedUris"));
    g_variant_builder_add(&b, "{sv}", "Pcscf", prop_value(d, "Pcscf"));
    g_variant_builder_add(&b, "{sv}", "Voice", prop_value(d, "Voice"));
    g_variant_builder_add(&b, "{sv}", "Bearer", prop_value(d, "Bearer"));
    g_dbus_connection_emit_signal(d->bus, NULL, OBJ_PATH,
                                  "org.freedesktop.DBus.Properties",
                                  "PropertiesChanged",
                                  g_variant_new("(sa{sv}as)", IFACE, &b, NULL),
                                  NULL);
}

static void set_hold(Imsd *d, gboolean hold)
{
    GError *e = NULL;

    if (!ims_hold_write(d->hold_path, hold, &e)) {
        g_warning("ePDG hold: %s", e->message);
        g_error_free(e);
        return;
    }
    if (hold != d->held)
        g_message(hold ? "holding the ePDG tunnel down: IMS goes over LTE"
                       : "no longer holding the ePDG tunnel down");
    d->held = hold;
}

/* one IMS PDN at a time: the LTE one only when IMS is not to go over the
 * ePDG (ims_lte_pdn_wanted), the ePDG tunnel held down while imsd goes
 * for LTE or is on it (ims_epdg_hold) */
static void update_pdn(Imsd *d)
{
    ImsRegState st;
    gboolean on_lte, hold;

    if (d->stopping || !d->reg)
        return;
    st = ims_reg_state(d->reg);
    on_lte = ims_reg_bearer(d->reg) == IMS_BEARER_LTE;
    ims_pdn_set_wanted(d->pdn, ims_lte_pdn_wanted((d->env || d->pending) && !d->epdg_given_up,
                                                  d->prefer_lte,
                                                  ims_reg_bearer(d->reg),
                                                  st == IMS_REG_REGISTERING ||
                                                      st == IMS_REG_REGISTERED,
                                                  d->lte_given_up != 0));
    hold = ims_epdg_hold(on_lte, st,
                         d->lte_wait || ims_pdn_active(d->pdn) || d->epdg_given_up,
                         d->lte_given_up != 0);
    if (d->mims) {
        ImsWfc wfc = ims_modem_ims_preference(d->mims);

        /* the modem's own IMS off while imsd is to use the tunnel */
        ims_modem_ims_set_wanted(d->mims,
                                 ims_modem_ims_wanted(wfc, d->env && !d->epdg_given_up),
                                 d->in_call);
        hold = hold || ims_modem_ims_hold(wfc, ims_modem_ims_registered(d->mims));
    }
    if (hold != d->held)
        set_hold(d, hold);
}

/* its registration, the preference or its calls changed */
static void modem_ims_changed(ImsModemIms *mims, gpointer data)
{
    (void)mims;
    choose_bearer(data);
}

static gboolean epdg_retry_cb(gpointer data)
{
    Imsd *d = data;

    d->epdg_retry = 0;
    d->epdg_given_up = 0;
    d->restarts = 0;
    choose_bearer(d);
    return G_SOURCE_REMOVE;
}

static gboolean lte_retry_cb(gpointer data)
{
    Imsd *d = data;

    d->lte_retry = 0;
    d->lte_given_up = 0;
    choose_bearer(d);
    return G_SOURCE_REMOVE;
}

/* LTE first, but LTE not to be had: the ePDG until LTE_RETRY_S on */
static void give_up_lte(Imsd *d, const char *why)
{
    g_message("%s; the ePDG for now, LTE again in %d s", why, LTE_RETRY_S);
    d->lte_given_up = g_get_monotonic_time();
    if (!d->lte_retry)
        d->lte_retry = g_timeout_add_seconds(LTE_RETRY_S, lte_retry_cb, d);
}

static gboolean lte_wait_cb(gpointer data)
{
    Imsd *d = data;

    d->lte_wait = 0;
    give_up_lte(d, "no LTE IMS PDN in time");
    choose_bearer(d);
    return G_SOURCE_REMOVE;
}

static gboolean choose_idle(gpointer data)
{
    Imsd *d = data;

    d->choose_idle = 0;
    choose_bearer(d);
    return G_SOURCE_REMOVE;
}

/* LTE first and LTE there: wait for its IMS PDN (ims_wait_for_lte), for
 * LTE_WAIT_S at most */
static gboolean wait_for_lte(Imsd *d)
{
    gboolean wait = ims_wait_for_lte(d->prefer_lte, ims_pdn_lte_ready(d->pdn), d->lte != NULL,
                                     d->lte_given_up != 0, d->in_call);

    if (!wait && d->lte_wait) {
        g_source_remove(d->lte_wait);
        d->lte_wait = 0;
    } else if (wait && !d->lte_wait) {
        g_message("waiting for the LTE IMS PDN");
        d->lte_wait = g_timeout_add_seconds(LTE_WAIT_S, lte_wait_cb, d);
    }
    return wait;
}

/* register over the bearer to use now; a switch is a new registration */
static void switch_bearer(Imsd *d)
{
    gboolean wait_lte = wait_for_lte(d);
    gboolean wait_epdg = ims_wait_for_epdg(d->prefer_lte, d->pending && !d->epdg_given_up,
                                           d->env != NULL, d->in_call);
    /* the modem's own IMS registered, cellular first */
    gboolean modem_has_ims = d->mims &&
        ims_modem_ims_leave_epdg(ims_modem_ims_preference(d->mims),
                                 ims_modem_ims_registered(d->mims), d->in_call);
    const ImsEnv *want = wait_lte || wait_epdg
                             ? NULL
                             : ims_bearer_choose(d->epdg_given_up || modem_has_ims ? NULL : d->env,
                                                 d->lte_given_up ? NULL : d->lte,
                                                 d->prefer_lte);
    gboolean old_up;

    if (d->stopping || ims_env_equal(want, d->current))
        return;
    /* the bearer registered over is still up (a preference, not a loss):
     * its binding can be de-registered before the switch */
    old_up = d->current && (ims_env_equal(d->current, d->env) ||
                            ims_env_equal(d->current, d->lte));
    ims_env_free(d->current);
    d->current = want ? ims_env_copy(want) : NULL;
    if (!want) {
        g_message(wait_lte ? "off the ePDG until the LTE IMS PDN is up"
                  : wait_epdg ? "off LTE until the ePDG tunnel is up"
                  : modem_has_ims ? "off the ePDG: the modem's own IMS is registered"
                              : "no bearer for IMS");
        /* off the ePDG for LTE: its binding de-registered first */
        ims_reg_switch(d->reg, NULL, old_up);
        return;
    }
    g_message("registering over %s: address %s, %d P-CSCF(s)",
              want->bearer == IMS_BEARER_LTE ? "the LTE IMS PDN" : "the ePDG",
              want->vip, want->n_pcscf);
    ims_reg_switch(d->reg, d->current, old_up);
}

static void choose_bearer(Imsd *d)
{
    switch_bearer(d);
    update_pdn(d);
}

/* attached on LTE or not, the context up or down */
static void lte_ready_changed(ImsPdn *pdn, gpointer data)
{
    Imsd *d = data;

    /* back on LTE after a loss of coverage: a registration that failed
     * meanwhile need not wait out its backoff (up to an hour); but not one
     * the network refused, and not more than once a minute (a flapping
     * context, the address-gone renewal) */
    if (ims_pdn_lte_ready(pdn) && ims_pdn_active(pdn))
        ims_reg_retry_on_coverage(d->reg);
    choose_bearer(d);
}

static void pdn_changed(ImsPdn *pdn, const ImsEnv *env, gpointer data)
{
    Imsd *d = data;

    (void)pdn;
    ims_env_free(d->lte);
    d->lte = env ? ims_env_copy(env) : NULL;
    choose_bearer(d);
}

static void cell_changed(ImsPdn *pdn, const ImsCell *cell, gpointer data)
{
    Imsd *d = data;

    (void)pdn;
    ims_reg_set_cell(d->reg, cell);
}

static void check_env(Imsd *d)
{
    GError *error = NULL;
    ImsEnv *env;

    if (d->stopping)
        return;
    if (g_file_test(d->pending_path, G_FILE_TEST_EXISTS) != d->pending) {
        d->pending = !d->pending;
        if (d->pending)
            g_message("Wi-Fi is there for the ePDG, the tunnel held down");
        choose_bearer(d);
    }
    env = ims_env_load(d->env_path, &error);
    if (!env) {
        if (d->env) {
            g_message("tunnel gone (%s)", error->message);
            ims_env_free(d->env);
            d->env = NULL;
            choose_bearer(d);
        }
        g_clear_error(&error);
        return;
    }
    if (d->env && ims_env_equal(d->env, env)) {
        ims_env_free(env);
        return;
    }
    g_message("tunnel %s: inner address %s, %d P-CSCF(s)",
              d->env ? "changed" : "up", env->vip, env->n_pcscf);
    ims_env_free(d->env);
    d->env = env;
    choose_bearer(d);
}

static gboolean poll_env(gpointer data)
{
    check_env(data);
    return G_SOURCE_CONTINUE;
}

static void stopped(gpointer data)
{
    Imsd *d = data;

    g_main_loop_quit(d->loop);
}

static gboolean on_signal(gpointer data)
{
    Imsd *d = data;

    if (d->stopping)
        return G_SOURCE_CONTINUE;
    d->stopping = TRUE;
    g_message("stopping");
    ims_pdn_freeze(d->pdn);
    ims_reg_stop(d->reg, G_CALLBACK(stopped), d);
    return G_SOURCE_CONTINUE;
}

static void name_lost(GDBusConnection *c, const char *name, gpointer data)
{
    Imsd *d = data;

    (void)c;
    g_warning("lost or could not own %s", name);
    g_main_loop_quit(d->loop);
}

/* Built with the oFono extension, imsd's calls and SMS reach the phone's
 * apps, so it does voice and SMS unless told not to. Without it they
 * would reach nothing: it does them only when asked. */
#ifdef IMSD_OFONO_PLUGIN
#define FEATURE_DEFAULT TRUE
#define FEATURE_DEFAULT_HELP " (the default)"
#else
#define FEATURE_DEFAULT FALSE
#define FEATURE_DEFAULT_HELP ""
#endif

int main(int argc, char **argv)
{
    Imsd d = { 0 };
    g_autofree char *modem = NULL;
    gboolean voice = FALSE, no_voice = FALSE, no_sms = FALSE;
    g_autofree char *factory = NULL, *sms_psi = NULL, *apn = NULL;
    g_auto(GStrv) pcscf = NULL;
    gboolean sms = FALSE, lte = FALSE, modem_ims = FALSE;
    GError *error = NULL;
    GDBusNodeInfo *info;
    GOptionContext *ctx;
    GOptionEntry entries[] = {
        { "modem", 'm', 0, G_OPTION_ARG_STRING, &modem,
          "oFono modem path (default: the first powered modem with a ready SIM)", "PATH" },
        { "env", 'e', 0, G_OPTION_ARG_FILENAME, &d.env_path,
          "tunnel description from luneos-vowifi", "FILE" },
        { "voice", 0, 0, G_OPTION_ARG_NONE, &voice,
          "register for voice (MMTel) and handle calls" FEATURE_DEFAULT_HELP, NULL },
        { "no-voice", 0, 0, G_OPTION_ARG_NONE, &no_voice,
          "no voice: calls stay on the circuit-switched side", NULL },
        { "conference-factory", 0, 0, G_OPTION_ARG_STRING, &factory,
          "conference factory URI (default: the operator's known one, else "
          "sip:mmtel@conf-factory.<home domain>)", "URI" },
        { "sms", 0, 0, G_OPTION_ARG_NONE, &sms,
          "register for SMS over IP and handle SMS" FEATURE_DEFAULT_HELP, NULL },
        { "no-sms", 0, 0, G_OPTION_ARG_NONE, &no_sms,
          "no SMS over IP: SMS stay on the circuit-switched side", NULL },
        { "sms-psi", 0, 0, G_OPTION_ARG_STRING, &sms_psi,
          "the service centre's PSI (default: its number as a SIP URI)", "URI" },
        { "lte", 0, 0, G_OPTION_ARG_NONE, &lte,
          "also register over the LTE IMS PDN", NULL },
        { "ims-apn", 0, 0, G_OPTION_ARG_STRING, &apn,
          "APN of an IMS context imsd adds when the modem has none (default ims)", "APN" },
        { "pcscf", 0, 0, G_OPTION_ARG_STRING_ARRAY, &pcscf,
          "P-CSCF on the LTE IMS PDN when oFono and DHCPv6 give none (repeatable)",
          "ADDRESS" },
        { "prefer-lte", 0, 0, G_OPTION_ARG_NONE, &d.prefer_lte,
          "with both, register over LTE rather than Wi-Fi", NULL },
        { "modem-ims", 0, 0, G_OPTION_ARG_NONE, &modem_ims,
          "the modem registers to IMS over LTE itself: switch that off and on "
          "through oFono as its Wi-Fi calling preference says (without one: "
          "Wi-Fi first, or cellular with --prefer-lte)", NULL },
        { NULL, 0, 0, 0, NULL, NULL, NULL }
    };
    guint owner;

    ctx = g_option_context_new("- IMS client over the VoWiFi tunnel");
    g_option_context_add_main_entries(ctx, entries, NULL);
    if (!g_option_context_parse(ctx, &argc, &argv, &error)) {
        g_printerr("%s\n", error->message);
        return 2;
    }
    g_option_context_free(ctx);
    voice = ims_feature_on(FEATURE_DEFAULT, voice, no_voice);
    sms = ims_feature_on(FEATURE_DEFAULT, sms, no_sms);
    if (!d.env_path)
        d.env_path = g_strdup("/run/luneos-vowifi/ims.env");
    {
        g_autofree char *dir = g_path_get_dirname(d.env_path);

        d.hold_path = g_build_filename(dir, "hold", NULL);
        d.pending_path = g_build_filename(dir, "pending", NULL);
        d.restart_path = g_build_filename(dir, "restart", NULL);
    }
    /* one left by an imsd that died is not ours to keep */
    set_hold(&d, FALSE);
    (void)g_unlink(d.restart_path);

    signal(SIGPIPE, SIG_IGN);
    gst_init(NULL, NULL);
    d.loop = g_main_loop_new(NULL, FALSE);
    d.bus = g_bus_get_sync(G_BUS_TYPE_SYSTEM, NULL, &error);
    if (!d.bus) {
        g_printerr("system bus: %s\n", error->message);
        return 1;
    }
    d.reg = ims_reg_new(d.bus, modem, state_changed, &d);
    ims_reg_set_voice(d.reg, voice);
    if (voice) {
        ims_audiod_init(NULL);
        d.calls = ims_calls_new(d.reg, calls_changed, call_disconnected, call_ring, &d);
        ims_calls_set_conference_factory(d.calls, factory);
        ims_calls_set_remote_hold_handler(d.calls, call_remote_held, &d);
    }
    /* after the calls: it hands them what is not a MESSAGE */
    if (sms) {
        d.sms = ims_sms_new(d.reg, sms_incoming, sms_report, &d);
        ims_sms_set_psi(d.sms, sms_psi);
    }

    info = g_dbus_node_info_new_for_xml(introspection, NULL);
    d.reg_obj = g_dbus_connection_register_object(d.bus, OBJ_PATH,
                                                  info->interfaces[0], &vtable,
                                                  &d, NULL, &error);
    if (d.reg_obj && d.calls)
        d.calls_obj = g_dbus_connection_register_object(d.bus, OBJ_PATH,
                                                        info->interfaces[1],
                                                        &calls_vtable, &d, NULL,
                                                        &error);
    if (d.reg_obj && d.sms && (!d.calls || d.calls_obj))
        d.sms_obj = g_dbus_connection_register_object(d.bus, OBJ_PATH,
                                                      info->interfaces[2],
                                                      &sms_vtable, &d, NULL, &error);
    g_dbus_node_info_unref(info);
    if (!d.reg_obj || (d.calls && !d.calls_obj) || (d.sms && !d.sms_obj)) {
        g_printerr("register object: %s\n", error->message);
        return 1;
    }
    owner = g_bus_own_name_on_connection(d.bus, BUS_NAME,
                                         G_BUS_NAME_OWNER_FLAGS_NONE,
                                         NULL, name_lost, &d, NULL);

    g_unix_signal_add(SIGTERM, on_signal, &d);
    g_unix_signal_add(SIGINT, on_signal, &d);
    g_timeout_add_seconds(ENV_POLL_S, poll_env, &d);
    /* the PDN first: with LTE first, the ePDG waits for its first look */
    if (lte) {
        d.pdn = ims_pdn_new(d.bus, modem, apn, (const char *const *)pcscf, pdn_changed,
                            cell_changed, &d);
        ims_pdn_set_ready_func(d.pdn, lte_ready_changed, &d);
    }
    if (modem_ims)
        d.mims = ims_modem_ims_new(d.bus, modem,
                                   d.prefer_lte ? IMS_WFC_CELLULAR : IMS_WFC_WIFI,
                                   modem_ims_changed, &d);
    check_env(&d);
    update_pdn(&d);

    g_main_loop_run(d.loop);

    g_bus_unown_name(owner);
    if (d.sms_obj)
        g_dbus_connection_unregister_object(d.bus, d.sms_obj);
    if (d.calls_obj)
        g_dbus_connection_unregister_object(d.bus, d.calls_obj);
    g_dbus_connection_unregister_object(d.bus, d.reg_obj);
    ims_sms_free(d.sms);
    ims_calls_free(d.calls);
    ims_reg_free(d.reg);
    /* after the de-REGISTER: the context we used goes down too */
    ims_pdn_release(d.pdn);
    ims_pdn_free(d.pdn);
    /* and the modem's own IMS comes back */
    ims_modem_ims_restore(d.mims);
    ims_modem_ims_free(d.mims);
    if (d.lte_wait)
        g_source_remove(d.lte_wait);
    if (d.lte_retry)
        g_source_remove(d.lte_retry);
    if (d.choose_idle)
        g_source_remove(d.choose_idle);
    if (d.epdg_retry)
        g_source_remove(d.epdg_retry);
    ims_env_free(d.env);
    ims_env_free(d.lte);
    ims_env_free(d.current);
    g_object_unref(d.bus);
    g_main_loop_unref(d.loop);
    if (d.held)
        set_hold(&d, FALSE);
    g_free(d.hold_path);
    g_free(d.pending_path);
    g_free(d.restart_path);
    g_free(d.env_path);
    return 0;
}
