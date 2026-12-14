/*
 * oFono voicecall extension for luneos-imsd, for modems without
 * ofono-binder-plugin
 *
 * luneos-imsd registers with IMS on the host, over Wi-Fi through the ePDG
 * (or the LTE IMS PDN), and makes and takes calls there. Where the modem is
 * driven by ofono-binder-plugin, imsd_plugin.c shows those calls to oFono.
 * Other modems (a Quectel EG25-G on qmimodem) get this instead: it plugs
 * into oFono's voicecall core as its voicecall extension
 * (ofono_voicecall_ext_register), so imsd's calls are listed beside the
 * modem's own and the phone app shows, answers and ends them like any.
 *
 * A dial goes to imsd while it is registered with voice and the modem has
 * no call; emergency numbers stay with the modem. Which of the two is
 * registered follows ofono's WfcPreference (luneos-imsd --modem-ims), so
 * dialing where imsd is registered follows it too.
 *
 * Copyright (C) 2026 Herman van Hazendonk <github.com@herrie.org>
 * SPDX-License-Identifier: Apache-2.0
 */
#include <gio/gio.h>
#include <string.h>

#include <ofono/log.h>
#include <ofono/plugin.h>
#include <ofono/types.h>
#include <ofono/version.h>
#include <ofono/voicecall.h>

#define IMSD_NAME "org.webosports.Ims"
#define IMSD_PATH "/org/webosports/Ims"
#define IMSD_REG "org.webosports.Ims.Registration"
#define IMSD_CALLS "org.webosports.Ims.Calls"
#define CALL_TIMEOUT_MS 30000

/* the voicecall driver of ofono-binder-plugin, which has imsd_plugin.c */
#define BINDER_DRIVER "binder"

/* TS 27.007 +CSSU codes for a call the far end holds and retrieves */
#define SSN_MT_HELD 2
#define SSN_MT_RETRIEVED 3

/* what a call to imsd gives back: the reply, or NULL and why not. A call
 * cancelled (the atom or the plugin went) comes back G_IO_ERROR_CANCELLED */
typedef void (*VcReplyFunc)(GVariant *reply, const GError *error, gpointer data);

/* one call imsd has, as last reported */
typedef struct {
    guint imsd_id;
    unsigned int id;                    /* oFono's */
    int status;                         /* OFONO_CALL_STATUS_* */
    gboolean incoming;
} VcCall;

/* luneos-imsd and the voicecall atom it serves (one) */
typedef struct {
    GDBusConnection *bus;
    guint watch;
    guint sub_props, sub_calls, sub_disc, sub_remote_held;
    gboolean present, registered, voice, cellular;
    struct ofono_voicecall *vc;
    GHashTable *calls;                  /* imsd id => VcCall */
    GCancellable *cancel;               /* of the requests to imsd */
} VcLink;

static VcLink *vc_link;

static void vc_bus_reply(GObject *src, GAsyncResult *res, gpointer data);

/* A request to imsd and what to do with its reply */
typedef struct {
    VcReplyFunc done;
    gpointer data;
} VcBusCall;

/* every call to imsd goes through here (the test answers them itself) */
static void vc_bus_call_real(GDBusConnection *bus, const char *iface, const char *method,
                             GVariant *args, const GVariantType *reply,
                             GCancellable *cancel, VcReplyFunc done, gpointer data)
{
    VcBusCall *c = g_new0(VcBusCall, 1);

    c->done = done;
    c->data = data;
    g_dbus_connection_call(bus, IMSD_NAME, IMSD_PATH, iface, method, args, reply,
                           G_DBUS_CALL_FLAGS_NONE, CALL_TIMEOUT_MS, cancel,
                           vc_bus_reply, c);
}

static void (*vc_bus_call)(GDBusConnection *bus, const char *iface, const char *method,
                           GVariant *args, const GVariantType *reply,
                           GCancellable *cancel, VcReplyFunc done,
                           gpointer data) = vc_bus_call_real;

static void vc_bus_reply(GObject *src, GAsyncResult *res, gpointer data)
{
    VcBusCall *c = data;
    GError *e = NULL;
    GVariant *v = g_dbus_connection_call_finish(G_DBUS_CONNECTION(src), res, &e);

    /* also when cancelled: what waits on it is freed there */
    c->done(v, e, c->data);
    if (v)
        g_variant_unref(v);
    if (e)
        g_error_free(e);
    g_free(c);
}

/* ============================================================== the calls */

static int vc_status(const char *s)
{
    if (!g_strcmp0(s, "active"))
        return OFONO_CALL_STATUS_ACTIVE;
    if (!g_strcmp0(s, "held"))
        return OFONO_CALL_STATUS_HELD;
    if (!g_strcmp0(s, "dialing"))
        return OFONO_CALL_STATUS_DIALING;
    if (!g_strcmp0(s, "alerting"))
        return OFONO_CALL_STATUS_ALERTING;
    if (!g_strcmp0(s, "incoming"))
        return OFONO_CALL_STATUS_INCOMING;
    if (!g_strcmp0(s, "waiting"))
        return OFONO_CALL_STATUS_WAITING;
    return -1;
}

static enum ofono_voicecall_bearer vc_bearer(const VcLink *link)
{
    return link->cellular ? OFONO_VOICECALL_BEARER_CELLULAR
                          : OFONO_VOICECALL_BEARER_IWLAN;
}

/* imsd's number: "+31..." is international; oFono wants it without the plus */
static void vc_number(struct ofono_phone_number *ph, const char *number)
{
    gboolean intl = number[0] == '+';

    g_strlcpy(ph->number, intl ? number + 1 : number, sizeof(ph->number));
    ph->type = intl ? 145 : 129;
}

/* oFono told of a call: new ones get an id of the extension's */
static VcCall *vc_report(VcLink *link, guint imsd_id, int status, gboolean incoming,
                         const char *number, const char *name)
{
    VcCall *c = g_hash_table_lookup(link->calls, GUINT_TO_POINTER(imsd_id));
    struct ofono_call call;

    if (!c) {
        int id = ofono_voicecall_ext_next_callid(link->vc);

        if (id <= 0) {
            ofono_error("imsd: no call id left for imsd call %u", imsd_id);
            return NULL;
        }
        c = g_new0(VcCall, 1);
        c->imsd_id = imsd_id;
        c->id = (unsigned int)id;
        g_hash_table_insert(link->calls, GUINT_TO_POINTER(imsd_id), c);
        DBG("imsd call %u is call %u", imsd_id, c->id);
    }
    c->status = status;
    c->incoming = incoming;

    ofono_call_init(&call);
    call.id = c->id;
    call.type = 0;                      /* voice */
    call.status = status;
    call.direction = incoming ? OFONO_CALL_DIRECTION_MOBILE_TERMINATED
                              : OFONO_CALL_DIRECTION_MOBILE_ORIGINATED;
    call.ims = TRUE;
    if (number && number[0]) {
        vc_number(&call.phone_number, number);
        call.clip_validity = OFONO_CLIP_VALIDITY_VALID;
    } else {
        call.clip_validity = OFONO_CLIP_VALIDITY_NOT_AVAILABLE;
    }
    if (name && name[0]) {
        g_strlcpy(call.name, name, sizeof(call.name));
        call.cnap_validity = OFONO_CNAP_VALIDITY_VALID;
    } else {
        call.cnap_validity = OFONO_CNAP_VALIDITY_NOT_AVAILABLE;
    }
    ofono_voicecall_ext_notify(link->vc, &call, vc_bearer(link));
    return c;
}

static void vc_ended(VcLink *link, guint imsd_id, enum ofono_disconnect_reason why)
{
    const VcCall *c = g_hash_table_lookup(link->calls, GUINT_TO_POINTER(imsd_id));
    unsigned int id;

    if (!c)
        return;
    id = c->id;
    g_hash_table_remove(link->calls, GUINT_TO_POINTER(imsd_id));
    if (link->vc)
        ofono_voicecall_disconnected(link->vc, (int)id, why, NULL);
}

/* imsd's list of calls: each reported, those gone without a word ended */
static void vc_set_calls(VcLink *link, GVariant *list)
{
    GHashTable *seen = g_hash_table_new(g_direct_hash, g_direct_equal);
    GHashTableIter hi;
    gpointer key;
    GList *gone = NULL;
    GVariantIter it;
    guint imsd_id;
    const char *state, *number, *name;
    gboolean incoming, mpty;

    if (!link->vc) {
        g_hash_table_destroy(seen);
        return;
    }

    g_variant_iter_init(&it, list);
    while (g_variant_iter_next(&it, "(u&sb&s&sb)", &imsd_id, &state, &incoming,
                               &number, &name, &mpty)) {
        int status = vc_status(state);

        (void)mpty;                     /* oFono keeps its own multiparty list */
        if (status < 0)
            continue;
        g_hash_table_add(seen, GUINT_TO_POINTER(imsd_id));
        vc_report(link, imsd_id, status, incoming, number, name);
    }

    g_hash_table_iter_init(&hi, link->calls);
    while (g_hash_table_iter_next(&hi, &key, NULL))
        if (!g_hash_table_contains(seen, key))
            gone = g_list_prepend(gone, key);
    for (GList *l = gone; l; l = l->next)
        vc_ended(link, GPOINTER_TO_UINT(l->data), OFONO_DISCONNECT_REASON_ERROR);
    g_list_free(gone);
    g_hash_table_destroy(seen);
}

/* all of imsd's calls ended, as when it goes away */
static void vc_end_all(VcLink *link)
{
    GList *ids = g_hash_table_get_keys(link->calls);

    for (GList *l = ids; l; l = l->next)
        vc_ended(link, GPOINTER_TO_UINT(l->data), OFONO_DISCONNECT_REASON_ERROR);
    g_list_free(ids);
}

static VcCall *vc_find(VcLink *link, unsigned int id)
{
    GHashTableIter hi;
    gpointer value;

    g_hash_table_iter_init(&hi, link->calls);
    while (g_hash_table_iter_next(&hi, NULL, &value)) {
        VcCall *c = value;

        if (c->id == id)
            return c;
    }
    return NULL;
}

/* ========================================================= requests to imsd */

/* One request from oFono, maybe several calls to imsd; answered once */
typedef struct {
    ofono_voicecall_cb_t cb;
    void *data;
    guint outstanding;
    gboolean failed;
    gboolean cancelled;
    gboolean conference;                /* CreateMultiparty */
    char *number;                       /* Dial's, as dialled */
} VcReq;

static VcReq *vc_req_new(ofono_voicecall_cb_t cb, void *data)
{
    VcReq *r = g_new0(VcReq, 1);

    r->cb = cb;
    r->data = data;
    return r;
}

static void vc_answer(ofono_voicecall_cb_t cb, void *data, gboolean ok)
{
    struct ofono_error error;

    error.type = ok ? OFONO_ERROR_TYPE_NO_ERROR : OFONO_ERROR_TYPE_FAILURE;
    error.error = 0;
    cb(&error, data);
}

/* the calls oFono puts in a multiparty call: active or held */
static guint vc_calls_up(VcLink *link)
{
    GHashTableIter hi;
    gpointer value;
    guint n = 0;

    g_hash_table_iter_init(&hi, link->calls);
    while (g_hash_table_iter_next(&hi, NULL, &value)) {
        const VcCall *c = value;

        if (c->status == OFONO_CALL_STATUS_ACTIVE || c->status == OFONO_CALL_STATUS_HELD)
            n++;
    }
    return n;
}

static void vc_req_free(VcReq *r)
{
    g_free(r->number);
    g_free(r);
}

static void vc_req_done(GVariant *reply, const GError *error, gpointer data)
{
    VcReq *r = data;
    gboolean ok;

    (void)reply;
    if (g_error_matches(error, G_IO_ERROR, G_IO_ERROR_CANCELLED))
        r->cancelled = TRUE;
    else if (error) {
        ofono_warn("imsd: %s", error->message);
        r->failed = TRUE;
    }
    if (--r->outstanding)
        return;

    /* the atom went: nobody to answer */
    if (r->cancelled) {
        vc_req_free(r);
        return;
    }

    ok = !r->failed;
    /* oFono builds the multiparty call from the calls active or held when
     * this is answered; with fewer than two it goes on with a broken list */
    if (ok && r->conference && vc_link && vc_calls_up(vc_link) < 2) {
        ofono_warn("imsd: conference merged, but %u call(s) up; failing it",
                   vc_calls_up(vc_link));
        ok = FALSE;
    }
    vc_answer(r->cb, r->data, ok);
    vc_req_free(r);
}

/* one more call to imsd for this request */
static void vc_req_send(VcReq *r, const char *method, GVariant *args)
{
    r->outstanding++;
    vc_bus_call(vc_link->bus, IMSD_CALLS, method, args, NULL, vc_link->cancel,
                vc_req_done, r);
}

/* after the request's calls are sent: answered now if there were none */
static void vc_req_sent(VcReq *r, gboolean none_is_ok)
{
    if (r->outstanding)
        return;
    vc_answer(r->cb, r->data, none_is_ok);
    vc_req_free(r);
}

static gboolean vc_up(void)
{
    return vc_link && vc_link->bus && vc_link->present && vc_link->vc;
}

/* imsd's answer to Dial: the call is reported before oFono hears the dial
 * went through, or oFono makes up a call of its own */
static void vc_dialed(GVariant *reply, const GError *error, gpointer data)
{
    VcReq *r = data;
    guint imsd_id;

    if (!error && reply && vc_link && vc_link->vc) {
        g_variant_get(reply, "(u)", &imsd_id);
        if (!g_hash_table_contains(vc_link->calls, GUINT_TO_POINTER(imsd_id)))
            vc_report(vc_link, imsd_id, OFONO_CALL_STATUS_DIALING, FALSE, r->number, NULL);
    }
    vc_req_done(reply, error, r);
}

static void vc_dial(struct ofono_voicecall *vc, const struct ofono_phone_number *ph,
                    enum ofono_clir_option clir, ofono_voicecall_cb_t cb, void *data)
{
    VcReq *r;

    (void)vc; (void)clir;
    if (!vc_up()) {
        vc_answer(cb, data, FALSE);
        return;
    }
    r = vc_req_new(cb, data);
    r->number = ph->type == 145 ? g_strconcat("+", ph->number, NULL)
                                : g_strdup(ph->number);
    r->outstanding = 1;
    vc_bus_call(vc_link->bus, IMSD_CALLS, "Dial", g_variant_new("(s)", r->number),
                G_VARIANT_TYPE("(u)"), vc_link->cancel, vc_dialed, r);
}

/* Each call in one of the states: Hangup with how */
static void vc_hangup_where(VcReq *r, const int *states, guint n_states, const char *how)
{
    GHashTableIter hi;
    gpointer value;

    g_hash_table_iter_init(&hi, vc_link->calls);
    while (g_hash_table_iter_next(&hi, NULL, &value)) {
        const VcCall *c = value;

        for (guint i = 0; i < n_states; i++) {
            if (c->status == states[i]) {
                const char *as = how ? how :
                    (c->status == OFONO_CALL_STATUS_INCOMING ||
                     c->status == OFONO_CALL_STATUS_WAITING) ? "decline" : "terminate";

                vc_req_send(r, "Hangup", g_variant_new("(us)", c->imsd_id, as));
                break;
            }
        }
    }
}

static void vc_answer_call(struct ofono_voicecall *vc, ofono_voicecall_cb_t cb, void *data)
{
    GHashTableIter hi;
    gpointer value;
    VcReq *r;

    (void)vc;
    if (!vc_up()) {
        vc_answer(cb, data, FALSE);
        return;
    }
    r = vc_req_new(cb, data);
    g_hash_table_iter_init(&hi, vc_link->calls);
    while (g_hash_table_iter_next(&hi, NULL, &value)) {
        const VcCall *c = value;

        if (c->status == OFONO_CALL_STATUS_INCOMING) {
            vc_req_send(r, "Answer", g_variant_new("(u)", c->imsd_id));
            break;
        }
    }
    vc_req_sent(r, FALSE);
}

static void vc_hangup_active(struct ofono_voicecall *vc, ofono_voicecall_cb_t cb,
                             void *data)
{
    static const int states[] = {
        OFONO_CALL_STATUS_ACTIVE, OFONO_CALL_STATUS_DIALING, OFONO_CALL_STATUS_ALERTING,
        OFONO_CALL_STATUS_INCOMING
    };
    VcReq *r;

    (void)vc;
    if (!vc_up()) {
        vc_answer(cb, data, FALSE);
        return;
    }
    r = vc_req_new(cb, data);
    vc_hangup_where(r, states, G_N_ELEMENTS(states), NULL);
    vc_req_sent(r, FALSE);
}

static void vc_hangup_all(struct ofono_voicecall *vc, ofono_voicecall_cb_t cb, void *data)
{
    static const int states[] = {
        OFONO_CALL_STATUS_ACTIVE, OFONO_CALL_STATUS_HELD, OFONO_CALL_STATUS_DIALING,
        OFONO_CALL_STATUS_ALERTING, OFONO_CALL_STATUS_INCOMING, OFONO_CALL_STATUS_WAITING
    };
    VcReq *r;

    (void)vc;
    if (!vc_up()) {
        vc_answer(cb, data, FALSE);
        return;
    }
    r = vc_req_new(cb, data);
    vc_hangup_where(r, states, G_N_ELEMENTS(states), NULL);
    vc_req_sent(r, TRUE);
}

/* CHLD=0 on held calls: they end */
static void vc_release_all_held(struct ofono_voicecall *vc, ofono_voicecall_cb_t cb,
                                void *data)
{
    static const int states[] = { OFONO_CALL_STATUS_HELD };
    VcReq *r;

    (void)vc;
    if (!vc_up()) {
        vc_answer(cb, data, FALSE);
        return;
    }
    r = vc_req_new(cb, data);
    vc_hangup_where(r, states, G_N_ELEMENTS(states), NULL);
    vc_req_sent(r, FALSE);
}

/* CHLD=0 on a waiting call: busy */
static void vc_set_udub(struct ofono_voicecall *vc, ofono_voicecall_cb_t cb, void *data)
{
    static const int states[] = { OFONO_CALL_STATUS_WAITING, OFONO_CALL_STATUS_INCOMING };
    VcReq *r;

    (void)vc;
    if (!vc_up()) {
        vc_answer(cb, data, FALSE);
        return;
    }
    r = vc_req_new(cb, data);
    vc_hangup_where(r, states, G_N_ELEMENTS(states), "busy");
    vc_req_sent(r, FALSE);
}

static void vc_release_specific(struct ofono_voicecall *vc, int id,
                                ofono_voicecall_cb_t cb, void *data)
{
    VcCall *c;
    VcReq *r;

    (void)vc;
    c = vc_up() ? vc_find(vc_link, (unsigned int)id) : NULL;
    if (!c) {
        vc_answer(cb, data, FALSE);
        return;
    }
    r = vc_req_new(cb, data);
    vc_req_send(r, "Hangup", g_variant_new("(us)", c->imsd_id,
                (c->status == OFONO_CALL_STATUS_INCOMING || c->status == OFONO_CALL_STATUS_WAITING)
                ? "decline" : "terminate"));
}

/* CHLD=2 and CHLD=1: imsd holds (or ends) the active call and takes the
 * waiting or held one, answering once both steps are through */
static void vc_swap(ofono_voicecall_cb_t cb, void *data, gboolean hangup_active)
{
    VcReq *r;

    if (!vc_up()) {
        vc_answer(cb, data, FALSE);
        return;
    }
    r = vc_req_new(cb, data);
    vc_req_send(r, "Swap", g_variant_new("(b)", hangup_active));
}

static void vc_hold_all_active(struct ofono_voicecall *vc, ofono_voicecall_cb_t cb,
                               void *data)
{
    (void)vc;
    vc_swap(cb, data, FALSE);
}

static void vc_release_all_active(struct ofono_voicecall *vc, ofono_voicecall_cb_t cb,
                                  void *data)
{
    (void)vc;
    vc_swap(cb, data, TRUE);
}

static void vc_create_multiparty(struct ofono_voicecall *vc, ofono_voicecall_cb_t cb,
                                 void *data)
{
    VcReq *r;

    (void)vc;
    if (!vc_up()) {
        vc_answer(cb, data, FALSE);
        return;
    }
    r = vc_req_new(cb, data);
    r->conference = TRUE;
    vc_req_send(r, "Conference", NULL);
}

static void vc_send_tones(struct ofono_voicecall *vc, const char *tones,
                          ofono_voicecall_cb_t cb, void *data)
{
    VcReq *r;

    (void)vc;
    if (!vc_up()) {
        vc_answer(cb, data, FALSE);
        return;
    }
    r = vc_req_new(cb, data);
    vc_req_send(r, "SendTones", g_variant_new("(s)", tones));
}

static const struct ofono_voicecall_driver vc_ops = {
    .name = "imsd",
    .dial = vc_dial,
    .answer = vc_answer_call,
    .hangup_active = vc_hangup_active,
    .hangup_all = vc_hangup_all,
    .hold_all_active = vc_hold_all_active,
    .release_all_held = vc_release_all_held,
    .set_udub = vc_set_udub,
    .release_all_active = vc_release_all_active,
    .release_specific = vc_release_specific,
    .create_multiparty = vc_create_multiparty,
    .send_tones = vc_send_tones,
};

/* ===================================================== imsd's registration */

static void vc_update_reg(VcLink *link, GVariant *props)
{
    GVariantIter it;
    const char *key;
    GVariant *v;

    g_variant_iter_init(&it, props);
    while (g_variant_iter_next(&it, "{&sv}", &key, &v)) {
        if (!strcmp(key, "State") && g_variant_is_of_type(v, G_VARIANT_TYPE_STRING))
            link->registered = !g_strcmp0(g_variant_get_string(v, NULL), "registered");
        else if (!strcmp(key, "Voice") && g_variant_is_of_type(v, G_VARIANT_TYPE_BOOLEAN))
            link->voice = g_variant_get_boolean(v);
        else if (!strcmp(key, "Bearer") && g_variant_is_of_type(v, G_VARIANT_TYPE_STRING))
            link->cellular = !g_strcmp0(g_variant_get_string(v, NULL), "cellular");
        g_variant_unref(v);
    }
}

static void vc_got_props(GVariant *reply, const GError *error, gpointer data)
{
    GVariant *props;

    (void)error; (void)data;
    if (!reply || !vc_link)
        return;
    props = g_variant_get_child_value(reply, 0);
    vc_update_reg(vc_link, props);
    g_variant_unref(props);
}

static void vc_got_calls(GVariant *reply, const GError *error, gpointer data)
{
    GVariant *list;

    (void)error; (void)data;
    if (!reply || !vc_link)
        return;
    list = g_variant_get_child_value(reply, 0);
    vc_set_calls(vc_link, list);
    g_variant_unref(list);
}

/* where imsd is up and the atom is there: what it has */
static void vc_sync(VcLink *link)
{
    if (!link->bus || !link->present)
        return;
    vc_bus_call(link->bus, "org.freedesktop.DBus.Properties", "GetAll",
                g_variant_new("(s)", IMSD_REG), G_VARIANT_TYPE("(a{sv})"),
                link->cancel, vc_got_props, NULL);
    if (link->vc)
        vc_bus_call(link->bus, IMSD_CALLS, "GetCalls", NULL,
                    G_VARIANT_TYPE("(a(usbssb))"), link->cancel, vc_got_calls, NULL);
}

static void vc_signal(GDBusConnection *c, const char *sender, const char *path,
                      const char *iface, const char *signal, GVariant *params,
                      gpointer data)
{
    VcLink *link = data;

    (void)c; (void)sender; (void)path;
    if (!strcmp(iface, "org.freedesktop.DBus.Properties")) {
        const char *which;
        GVariant *changed = NULL;

        g_variant_get(params, "(&s@a{sv}@as)", &which, &changed, NULL);
        if (!strcmp(which, IMSD_REG))
            vc_update_reg(link, changed);
        g_variant_unref(changed);
    } else if (!strcmp(signal, "CallsChanged")) {
        GVariant *list = g_variant_get_child_value(params, 0);

        vc_set_calls(link, list);
        g_variant_unref(list);
    } else if (!strcmp(signal, "Disconnected")) {
        guint id;
        const char *why;

        /* before the list without the call, so the reason is known */
        g_variant_get(params, "(u&s)", &id, &why);
        vc_ended(link, id,
                 !strcmp(why, "local") ? OFONO_DISCONNECT_REASON_LOCAL_HANGUP :
                 !strcmp(why, "remote") ? OFONO_DISCONNECT_REASON_REMOTE_HANGUP :
                 OFONO_DISCONNECT_REASON_ERROR);
    } else if (!strcmp(signal, "RemoteHeld")) {
        guint id;
        gboolean held;
        VcCall *call;

        g_variant_get(params, "(ub)", &id, &held);
        call = g_hash_table_lookup(link->calls, GUINT_TO_POINTER(id));
        if (call && link->vc)
            ofono_voicecall_ssn_mt_notify(link->vc, call->id,
                                          held ? SSN_MT_HELD : SSN_MT_RETRIEVED, 0, NULL);
    }
}

static void vc_appeared(GDBusConnection *c, const char *name, const char *owner,
                        gpointer data)
{
    VcLink *link = data;

    (void)c; (void)name; (void)owner;
    DBG("%s", "luneos-imsd is up");
    link->present = TRUE;
    vc_sync(link);
}

static void vc_gone(VcLink *link)
{
    link->present = link->registered = link->voice = link->cellular = FALSE;
    vc_end_all(link);
}

static void vc_vanished(GDBusConnection *c, const char *name, gpointer data)
{
    VcLink *link = data;

    (void)c; (void)name;
    if (!link->present)
        return;
    DBG("%s", "luneos-imsd is gone");
    vc_gone(link);
}

/* ================================================== the voicecall extension */

static int vc_probe(struct ofono_voicecall *vc, const char *driver)
{
    /* ofono-binder-plugin's modems have imsd_plugin.c */
    if (!g_strcmp0(driver, BINDER_DRIVER))
        return -1;
    if (!vc_link || vc_link->vc)
        return -1;                      /* one atom */

    DBG("on %s", driver ? driver : "(unknown)");
    vc_link->vc = vc;
    vc_sync(vc_link);
    return 0;
}

static void vc_remove(struct ofono_voicecall *vc)
{
    if (!vc_link || vc_link->vc != vc)
        return;
    DBG("%s", "");
    /* the core ends the calls; the requests are nobody's now */
    g_cancellable_cancel(vc_link->cancel);
    g_object_unref(vc_link->cancel);
    vc_link->cancel = g_cancellable_new();
    g_hash_table_remove_all(vc_link->calls);
    vc_link->vc = NULL;
}

/* only where imsd is registered with voice; while the modem has a call or
 * for an emergency number oFono does not ask */
static ofono_bool_t vc_dial_here(struct ofono_voicecall *vc,
                                 const struct ofono_phone_number *ph)
{
    (void)vc; (void)ph;
    /* both false while imsd is not there */
    return vc_link && vc_link->registered && vc_link->voice;
}

static const struct ofono_voicecall_ext vc_ext = {
    .name = "imsd",
    .probe = vc_probe,
    .remove = vc_remove,
    .dial_here = vc_dial_here,
    .ops = &vc_ops,
};

/* ================================================================ the link */

static VcLink *vc_link_alloc(void)
{
    VcLink *link = g_new0(VcLink, 1);

    link->calls = g_hash_table_new_full(g_direct_hash, g_direct_equal, NULL, g_free);
    link->cancel = g_cancellable_new();
    return link;
}

static void vc_link_watch(VcLink *link)
{
    GError *e = NULL;

    link->bus = g_bus_get_sync(G_BUS_TYPE_SYSTEM, NULL, &e);
    if (!link->bus) {
        ofono_error("imsd: system bus: %s", e->message);
        g_error_free(e);
        return;
    }
    link->sub_props = g_dbus_connection_signal_subscribe(link->bus, IMSD_NAME,
        "org.freedesktop.DBus.Properties", "PropertiesChanged", IMSD_PATH, NULL,
        G_DBUS_SIGNAL_FLAGS_NONE, vc_signal, link, NULL);
    link->sub_calls = g_dbus_connection_signal_subscribe(link->bus, IMSD_NAME,
        IMSD_CALLS, "CallsChanged", IMSD_PATH, NULL, G_DBUS_SIGNAL_FLAGS_NONE,
        vc_signal, link, NULL);
    link->sub_disc = g_dbus_connection_signal_subscribe(link->bus, IMSD_NAME,
        IMSD_CALLS, "Disconnected", IMSD_PATH, NULL, G_DBUS_SIGNAL_FLAGS_NONE,
        vc_signal, link, NULL);
    link->sub_remote_held = g_dbus_connection_signal_subscribe(link->bus, IMSD_NAME,
        IMSD_CALLS, "RemoteHeld", IMSD_PATH, NULL, G_DBUS_SIGNAL_FLAGS_NONE,
        vc_signal, link, NULL);
    link->watch = g_bus_watch_name_on_connection(link->bus, IMSD_NAME,
        G_BUS_NAME_WATCHER_FLAGS_NONE, vc_appeared, vc_vanished, link, NULL);
}

static void vc_link_free(VcLink *link)
{
    if (link->bus) {
        if (link->watch)
            g_bus_unwatch_name(link->watch);
        g_dbus_connection_signal_unsubscribe(link->bus, link->sub_props);
        g_dbus_connection_signal_unsubscribe(link->bus, link->sub_calls);
        g_dbus_connection_signal_unsubscribe(link->bus, link->sub_disc);
        g_dbus_connection_signal_unsubscribe(link->bus, link->sub_remote_held);
        g_object_unref(link->bus);
    }
    g_cancellable_cancel(link->cancel);
    g_object_unref(link->cancel);
    g_hash_table_destroy(link->calls);
    g_free(link);
}

static int vc_plugin_init(void)
{
    int err;

    DBG("%s", "");
    vc_link = vc_link_alloc();
    vc_link_watch(vc_link);
    err = ofono_voicecall_ext_register(&vc_ext);
    if (err < 0) {
        ofono_error("imsd: voicecall extension: %s", g_strerror(-err));
        vc_link_free(vc_link);
        vc_link = NULL;
        return err;
    }
    return 0;
}

static void vc_plugin_exit(void)
{
    DBG("%s", "");
    ofono_voicecall_ext_unregister(&vc_ext);
    if (vc_link) {
        vc_link_free(vc_link);
        vc_link = NULL;
    }
}

OFONO_PLUGIN_DEFINE(imsdvoicecall, "luneos-imsd calls beside the modem's",
                    OFONO_VERSION, OFONO_PLUGIN_PRIORITY_DEFAULT,
                    vc_plugin_init, vc_plugin_exit)
