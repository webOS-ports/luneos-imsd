/*
 * IMS voice calls (TS 24.229 5.1.3/5.1.4, RFC 3261/3262/3311)
 *
 * Mobile originated: INVITE with an SDP offer through the P-CSCF; PRACK
 * for reliable provisional responses; early media from a 183 with SDP;
 * ACK and media on 2xx. Mobile terminated: 100, 180 (reliable when the
 * network requires it), 200 with the SDP answer once answered. BYE,
 * CANCEL, UPDATE and re-INVITE inside the dialog. DTMF as RFC 4733
 * telephone-events.
 *
 * Hold (TS 24.610 4.5.2): we hold our side with a re-INVITE whose SDP is
 * sendonly (inactive when the far end holds us too) and resume it with
 * sendrecv; the call's media runs only while it is active. A far end that
 * holds us is answered recvonly and the call stays active; it is
 * reported (remote_hold) when its offer holds or resumes us.
 *
 * Two calls at most: an INVITE while a call is up waits (180) until it is
 * answered with the active call held or ended; a dial while a call is
 * active holds that call first.
 *
 * Conference (TS 24.147, RFC 4579): our own dialog with the network's focus
 * (an INVITE to the conference factory), into which each call is REFERred
 * with Replaces; the network then ends the calls' own dialogs and they stay
 * as the conference's parties, with its state and its media. The focus's
 * conference-info (RFC 4575, subscribed to inside that dialog) tells which
 * party has left. The focus's dialog is not one of the calls the API lists.
 *
 * Preconditions (RFC 3312) are not supported: we do not list them and
 * refuse an INVITE that requires them.
 *
 * Copyright (C) 2026 Herman van Hazendonk <github.com@herrie.org>
 * SPDX-License-Identifier: Apache-2.0
 */
#include "imsd.h"

#include <osipparser2/osip_parser.h>
#include <stdlib.h>
#include <string.h>

#define MMTEL_ICSI "urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel"
#define MMTEL_SERVICE "urn:urn-7:3gpp-service.ims.icsi.mmtel"
#define CALL_ALLOW "INVITE, ACK, CANCEL, BYE, UPDATE, PRACK, NOTIFY, OPTIONS, INFO, REFER"
#define DTMF_TONE_MS 160
#define DTMF_GAP_MS 80

typedef struct {
    ImsCalls *calls;
    guint id;
    ImsCallState state;
    gboolean incoming;
    char *number;
    char *name;

    char *call_id;
    char *from_hdr;                  /* our side, with our tag */
    char *invite_resp;               /* our last response to its INVITE (MT) */
    char *to_hdr;                    /* their side; tag once known */
    char *remote_target;
    char *route;                     /* the route set as one header value */
    char *request_uri;               /* MO: the INVITE's */
    char *invite_branch;
    guint32 local_cseq;
    guint32 invite_cseq;
    gboolean confirmed;
    gboolean cancelled;              /* MO: CANCEL sent */
    guint timer_b;                   /* MO: the INVITE has heard nothing yet */
    GHashTable *pracked;             /* MO: "to-tag rseq" already PRACKed */

    /* MT: the INVITE, for its responses */
    osip_message_t *invite;
    ImsTpKind kind;
    char *peer;
    guint16 peer_port, local_port;
    guint32 rseq;
    gboolean reliable_18x;

    ImsMedia *media;
    ImsSdpMedia remote;
    gboolean media_on;
    gboolean remote_held;            /* the far end holds us (its last offer) */
    char *media_key;                 /* what the running media was started for */
    char *routed_peer;               /* media address given a host route */
    guint64 sdp_id;
    guint sdp_ver;
    /* our offer went in a 200 to a re-INVITE without one: the far end's
     * answer comes in its ACK (RFC 3264 5) */
    gboolean offer_in_ok;

    /* our re-INVITE in flight (hold or resume): its branch is set while it is */
    char *reinvite_branch;
    guint32 reinvite_cseq;
    gboolean reinvite_hold;
    guint32 acked_cseq;              /* the last re-INVITE whose 2xx we ACKed */
    char *pending_invite;            /* MO: sent once the active call is held */
    ImsCallsDoneFunc op_done;
    gpointer op_data;

    /* conference */
    gboolean is_conf;                /* our dialog with the focus, not a call */
    gboolean joining;                /* a party: REFERred, its REFER accepted */
    gboolean in_conf;                /* a party: its own dialog replaced */
    guint32 refer_cseq;              /* a party: the REFER that brings it in */
    char *party_uri;                 /* a party: the far end, for the REFER */
    gboolean subscribed;             /* the focus: conference-info asked for */
    guint sub_timer;                 /* the focus: the subscription's refresh */
    GQueue focus_q;                  /* the focus: REFERs, SUBSCRIBEs waiting */
    guint32 focus_cseq;              /* the focus: the one out, 0: none */
    gboolean focus_refer;            /* ... and it is a REFER */
    guint focus_timer;               /* ... its Timer F */
} Call;

typedef struct _Merge Merge;

struct _ImsCalls {
    ImsReg *reg;
    GList *calls;
    Call *conf;                      /* the focus's dialog, while there is one */
    Merge *merge;                    /* a conference being made */
    char *factory;                   /* NULL: the SIM's (ims_conf_factory) */
    ImsCallsFunc changed;
    ImsCallsDisconnectFunc disconnected;
    ImsCallsFunc ring;
    gpointer user_data;
    ImsCallsRemoteHoldFunc remote_hold;
    gpointer remote_hold_data;
    char *audiod_last;
    GString *dtmf_queue;
    guint dtmf_timer;
    gboolean dtmf_down;
    guint ringback_call;              /* the call the local ringback is for; 0: none */
};

/* ----------------------------------------------------------- helpers */

static char *hdr(osip_message_t *msg, const char *name, int idx)
{
    osip_header_t *h = NULL;
    int pos = 0;

    for (int n = 0; ; n++) {
        pos = osip_message_header_get_byname(msg, name, pos, &h);
        if (pos < 0 || !h)
            return NULL;
        if (n == idx)
            return h->hvalue ? g_strdup(h->hvalue) : NULL;
        pos++;
    }
}

/* whether a comma-separated option header (Require, Supported) lists tag */
static gboolean has_option(osip_message_t *msg, const char *name, const char *alt,
                           const char *tag)
{
    for (int pass = 0; pass < 2; pass++) {
        const char *n = pass ? alt : name;
        char *v;

        if (!n)
            continue;
        for (int i = 0; (v = hdr(msg, n, i)); i++) {
            g_auto(GStrv) parts = g_strsplit(v, ",", -1);
            gboolean found = FALSE;

            for (char **p = parts; *p && !found; p++)
                found = !g_ascii_strcasecmp(g_strstrip(*p), tag);
            g_free(v);
            if (found)
                return TRUE;
        }
    }
    return FALSE;
}

static char *body_of(osip_message_t *msg)
{
    osip_body_t *b = NULL;

    if (osip_message_get_body(msg, 0, &b) != 0 || !b || !b->body)
        return NULL;
    return g_strndup(b->body, b->length);
}

static gboolean has_sdp(osip_message_t *msg)
{
    osip_content_type_t *ct = msg->content_type;

    return ct && ct->type && ct->subtype && !g_ascii_strcasecmp(ct->type, "application") &&
           !g_ascii_strcasecmp(ct->subtype, "sdp");
}

static char *to_str_from(osip_from_t *f)
{
    char *s = NULL, *r;

    if (!f || osip_from_to_str(f, &s) != 0)
        return NULL;
    r = g_strdup(s);
    osip_free(s);
    return r;
}

static char *contact_uri(osip_message_t *msg)
{
    osip_contact_t *c = NULL;
    char *s = NULL, *r;

    if (osip_message_get_contact(msg, 0, &c) != 0 || !c || !c->url ||
        osip_uri_to_str(c->url, &s) != 0)
        return NULL;
    r = g_strdup(s);
    osip_free(s);
    return r;
}

/* Record-Route as a Route value: in order (UAS) or reversed (UAC) */
static char *route_set(osip_message_t *msg, gboolean reverse)
{
    GPtrArray *a = g_ptr_array_new_with_free_func(g_free);
    osip_record_route_t *rr = NULL;
    GString *s = g_string_new(NULL);

    for (int i = 0; !osip_message_get_record_route(msg, i, &rr) && rr; i++) {
        char *v = NULL;

        if (osip_record_route_to_str(rr, &v) == 0) {
            g_ptr_array_add(a, g_strdup(v));
            osip_free(v);
        }
    }
    for (guint i = 0; i < a->len; i++) {
        guint j = reverse ? a->len - 1 - i : i;

        if (s->len)
            g_string_append(s, ", ");
        g_string_append(s, g_ptr_array_index(a, j));
    }
    g_ptr_array_free(a, TRUE);
    return g_string_free(s, s->len == 0);
}

/* the number to show: from P-Asserted-Identity (its tel: entry when there
 * are several), else From */
static void caller_id(osip_message_t *msg, char **number, char **name)
{
    g_autofree char *pick = NULL;
    osip_from_t *f = NULL;
    osip_from_t *src = msg->from;

    for (int i = 0; ; i++) {
        g_autofree char *v = hdr(msg, "p-asserted-identity", i);
        g_auto(GStrv) parts = NULL;

        if (!v)
            break;
        parts = g_strsplit(v, ",", -1);
        for (char **p = parts; *p; p++) {
            char *e = g_strstrip(*p);

            if (!pick || (strstr(e, "tel:") && !strstr(pick, "tel:"))) {
                g_free(pick);
                pick = g_strdup(e);
            }
        }
    }
    if (pick && osip_from_init(&f) == 0 && osip_from_parse(f, pick) == 0)
        src = f;
    if (src && src->url) {
        const char *user = src->url->username;

        /* libosip2 keeps a URI it does not know (tel:) whole in string */
        if (!user && src->url->string) {
            const char *colon = strchr(src->url->string, ':');

            user = colon ? colon + 1 : src->url->string;
        }
        if (user) {
            const char *semi = strchr(user, ';');

            *number = semi ? g_strndup(user, semi - user) : g_strdup(user);
        }
        if (src->displayname) {
            char *d = g_strdup(src->displayname);

            g_strdelimit(d, "\"", ' ');
            *name = g_strdup(g_strstrip(d));
            g_free(d);
        }
    }
    if (f)
        osip_from_free(f);
    if (!*number)
        *number = g_strdup("");
}

static Call *find(ImsCalls *calls, const char *call_id)
{
    for (GList *l = calls->calls; l; l = l->next) {
        Call *c = l->data;

        if (!g_strcmp0(c->call_id, call_id))
            return c;
    }
    return NULL;
}

/* a party of the conference (or one on its way in) */
static gboolean party(const Call *c)
{
    return c->in_conf || c->joining;
}

static Call *find_id(ImsCalls *calls, guint id)
{
    for (GList *l = calls->calls; l; l = l->next) {
        Call *c = l->data;

        if (c->id == id)
            return c;
    }
    return NULL;
}

static Call *find_state(ImsCalls *calls, ImsCallState state)
{
    for (GList *l = calls->calls; l; l = l->next) {
        Call *c = l->data;

        if (c->state == state && !c->is_conf)
            return c;
    }
    return NULL;
}

/* calls as the user sees them: a conference counts once */
static guint call_groups(ImsCalls *calls)
{
    guint n = 0;
    gboolean conf = FALSE;

    for (GList *l = calls->calls; l; l = l->next) {
        Call *c = l->data;

        if (c->is_conf || party(c))
            conf = TRUE;
        else
            n++;
    }
    return n + conf;
}

/* a call not set up yet: one at a time */
static gboolean have_setup(ImsCalls *calls)
{
    return find_state(calls, IMS_CALL_INCOMING) || find_state(calls, IMS_CALL_WAITING) ||
           find_state(calls, IMS_CALL_DIALING) || find_state(calls, IMS_CALL_ALERTING);
}

static guint free_id(ImsCalls *calls)
{
    for (guint id = 1; ; id++)
        if (!find_id(calls, id))
            return id;
}

/* ------------------------------------------------------------ state */

static void report_audiod(ImsCalls *calls)
{
    GString *s = g_string_new("[");

    for (GList *l = calls->calls; l; l = l->next) {
        Call *c = l->data;

        const char *state;

        if (c->is_conf)
            continue;                  /* its parties are the calls */
        /* Outgoing calls are reported from the dial on: the phone app
         * tells audiod "in call" then, and without a host-media line audiod
         * would take it for a modem call and switch the card's profile.
         * A ringing incoming call is no call yet to audiod. */
        switch (c->state) {
        case IMS_CALL_DIALING:
        case IMS_CALL_ALERTING: state = "dialing"; break;
        case IMS_CALL_ACTIVE:   state = "active"; break;
        case IMS_CALL_HELD:     state = "onHold"; break;
        default:                continue;
        }
        if (s->len > 1)
            g_string_append_c(s, ',');
        g_string_append_printf(s, "{\"state\":\"%s\",\"calls\":[{\"id\":\"ims-%u\","
                                  "\"transport\":\"com.palm.ims\",\"hostMedia\":true}]}",
                               state, c->id);
    }
    g_string_append_c(s, ']');
    if (g_strcmp0(s->str, calls->audiod_last)) {
        g_free(calls->audiod_last);
        calls->audiod_last = g_strdup(s->str);
        ims_audiod_report(s->str);
    }
    g_string_free(s, TRUE);
}

static void changed(ImsCalls *calls)
{
    report_audiod(calls);
    if (calls->changed)
        calls->changed(calls, calls->user_data);
}

/* The local ringback belongs to one call: another call's changes leave it */
static void ringback_on(Call *c)
{
    c->calls->ringback_call = c->id;
    ims_tones_ringback(TRUE);
}

static void ringback_off(Call *c)
{
    if (c->calls->ringback_call != c->id)
        return;
    c->calls->ringback_call = 0;
    ims_tones_ringback(FALSE);
}

static void set_state(Call *c, ImsCallState s)
{
    if (c->state == s)
        return;
    g_message("%s %u: %s -> %s", c->is_conf ? "conference" : "call", c->id,
              ims_call_state_name(c->state), ims_call_state_name(s));
    c->state = s;
    if (s != IMS_CALL_ALERTING)
        ringback_off(c);
    if (c->is_conf && (s == IMS_CALL_ACTIVE || s == IMS_CALL_HELD)) {
        /* the parties go with it */
        for (GList *l = c->calls->calls; l; l = l->next) {
            Call *p = l->data;

            if (party(p))
                p->state = s;
        }
    }
    changed(c->calls);
}

/* the end of the request in flight on this call, if one is */
static void op_finish(Call *c, gboolean ok)
{
    ImsCallsDoneFunc done = c->op_done;
    gpointer data = c->op_data;

    g_clear_pointer(&c->reinvite_branch, g_free);
    c->op_done = NULL;
    c->op_data = NULL;
    if (done)
        done(c->calls, ok, data);
}

/* a REFER or SUBSCRIBE waiting for the focus's previous one */
typedef struct {
    char *method;
    char *extra;
    guint party;                       /* a REFER that brings a call in, else 0 */
} FocusReq;

static void focus_req_free(gpointer p)
{
    FocusReq *r = p;

    g_free(r->method);
    g_free(r->extra);
    g_free(r);
}

static void call_free(Call *c)
{
    op_finish(c, FALSE);
    ims_media_free(c->media);
    ims_netcfg_unroute_peer(c->routed_peer);
    g_free(c->routed_peer);
    ims_sdp_media_clear(&c->remote);
    g_free(c->media_key);
    if (c->pracked)
        g_hash_table_destroy(c->pracked);
    if (c->invite)
        osip_message_free(c->invite);
    g_free(c->number);
    g_free(c->name);
    g_free(c->call_id);
    g_free(c->from_hdr);
    g_free(c->invite_resp);
    g_free(c->to_hdr);
    g_free(c->remote_target);
    g_free(c->route);
    g_free(c->request_uri);
    g_free(c->invite_branch);
    g_free(c->peer);
    g_free(c->pending_invite);
    g_free(c->party_uri);
    if (c->sub_timer)
        g_source_remove(c->sub_timer);
    if (c->timer_b)
        g_source_remove(c->timer_b);
    if (c->focus_timer)
        g_source_remove(c->focus_timer);
    g_queue_clear_full(&c->focus_q, focus_req_free);
    g_free(c);
}

static void merge_call_gone(ImsCalls *calls, Call *c);

static void end_call(Call *c, ImsCallEnd why)
{
    ImsCalls *calls = c->calls;
    guint id = c->id;
    gboolean conf = c->is_conf;

    g_message("%s %u ended (%s)", conf ? "conference" : "call", id,
              why == IMS_CALL_END_LOCAL ? "local" :
              why == IMS_CALL_END_REMOTE ? "remote" : "error");
    if (conf)
        calls->conf = NULL;
    calls->calls = g_list_remove(calls->calls, c);
    /* out of the list first: a failed merge's undo must not find it */
    merge_call_gone(calls, c);
    ringback_off(c);
    call_free(c);                     /* fails a request still in flight */
    if (!calls->calls)
        ims_tones_stop();
    if (conf) {
        /* the parties were the conference */
        GList *l = calls->calls;

        while (l) {
            Call *p = l->data;

            l = l->next;
            if (party(p)) {
                end_call(p, why == IMS_CALL_END_LOCAL ? IMS_CALL_END_LOCAL :
                            IMS_CALL_END_REMOTE);
                l = calls->calls;      /* the list changed */
            }
        }
        changed(calls);
        return;
    }
    /* why it ended before the list without it: ofono-binder-plugin takes a
     * call that leaves the list unexplained as dropped (it asks the modem,
     * which knows nothing of an IMS call) and then ignores the reason */
    if (calls->disconnected)
        calls->disconnected(calls, id, why, calls->user_data);
    changed(calls);
}

/* RFC 3261 17.1.1.2, Timer B: an INVITE that has heard nothing, not even a
 * 100 Trying, in 64*T1 has failed. The P-CSCF answers one in some 20 ms,
 * and over TCP nothing is sent again, so that much silence means the flow
 * to it is gone though the registration still looks good (Odido, after
 * the ePDG tunnel was set up anew: "dialing" for 2.5 min, then a 480).
 * The call fails, and the registration is made anew. */
#ifndef TIMER_B_S
#define TIMER_B_S 32
#endif

static gboolean timer_b_fired(gpointer data)
{
    Call *c = data;
    ImsReg *reg = c->calls->reg;

    c->timer_b = 0;
    g_message("call %u: no answer to the INVITE in %d s", c->id, TIMER_B_S);
    end_call(c, c->cancelled ? IMS_CALL_END_LOCAL : IMS_CALL_END_ERROR);
    ims_reg_flow_failed(reg, "an INVITE went unanswered");
    return G_SOURCE_REMOVE;
}

static void start_timer_b(Call *c)
{
    if (c->timer_b)
        g_source_remove(c->timer_b);
    c->timer_b = g_timeout_add_seconds(TIMER_B_S, timer_b_fired, c);
}

/* everything the media pipeline is built from */
static char *media_key(const ImsSdpMedia *m)
{
    return g_strdup_printf("%s:%u pt %d %s/%u oa %d dtmf %d", m->addr ? m->addr : "",
                           m->port, m->pt, m->codec ? m->codec : "", m->clock,
                           m->octet_align, m->dtmf_pt);
}

/* (Re)start the media for the remote's SDP. The same SDP again (early media
 * that the answer confirms, a session refresh) leaves it running: a restart
 * drops a second or more of audio and reopens the call's streams. */
static void start_media(Call *c)
{
    GError *e = NULL;
    g_autofree char *key = NULL;

    if (!c->remote.codec)
        return;
    key = media_key(&c->remote);
    if (c->media_on && !g_strcmp0(key, c->media_key))
        return;
    g_free(c->media_key);
    c->media_key = g_steal_pointer(&key);
    /* a kernel without policy routing needs a route to the media peer over
     * the IMS PDN; the main default route may go elsewhere */
    if (g_strcmp0(c->routed_peer, c->remote.addr)) {
        ims_netcfg_unroute_peer(c->routed_peer);
        g_clear_pointer(&c->routed_peer, g_free);
        if (ims_netcfg_route_peer(c->remote.addr, &e)) {
            c->routed_peer = g_strdup(c->remote.addr);
        } else {
            g_warning("call %u: media route: %s", c->id, e->message);
            g_clear_error(&e);
        }
    }
    if (!ims_media_start(c->media, &c->remote, &e)) {
        g_warning("call %u: media: %s", c->id, e->message);
        g_error_free(e);
        return;
    }
    c->media_on = TRUE;
}

/* a held call plays and sends nothing: the active one has the audio */
static void stop_media(Call *c)
{
    if (!c->media_on)
        return;
    ims_media_stop(c->media);
    c->media_on = FALSE;
}

static gboolean take_sdp(Call *c, osip_message_t *msg)
{
    g_autofree char *sdp = NULL;
    GError *e = NULL;
    ImsSdpMedia m;

    if (!has_sdp(msg) || !(sdp = body_of(msg)))
        return FALSE;
    if (!ims_sdp_parse(sdp, &m, &e)) {
        g_warning("call %u: SDP: %s", c->id, e->message);
        g_error_free(e);
        return FALSE;
    }
    ims_sdp_media_clear(&c->remote);
    c->remote = m;
    return TRUE;
}

/* The far end's offer holds us (sendonly or inactive: it takes nothing
 * from us) or resumes us (sendrecv or recvonly), TS 24.610 4.5.2.4.
 * Only its offers say so: its answer to our own hold is not a hold. The
 * focus's dialog is not a call anyone sees, so it is not reported. */
static void remote_hold_changed(Call *c)
{
    ImsCalls *calls = c->calls;
    gboolean held = !c->remote.send;

    if (c->is_conf || held == c->remote_held)
        return;
    c->remote_held = held;
    g_message("call %u: %s by the far end", c->id, held ? "held" : "resumed");
    if (calls->remote_hold)
        calls->remote_hold(calls, c->id, held, calls->remote_hold_data);
}

/* ---------------------------------------------------------- requests */

static char *build_request(Call *c, const char *method, const char *ruri,
                           guint32 cseq, const char *branch, const char *route,
                           const char *extra, const char *sdp)
{
    ImsReg *reg = c->calls->reg;
    GString *m = g_string_new(NULL);
    g_autofree char *b = branch ? NULL : ims_random_token(8);
    g_autofree char *host = ims_sip_host(ims_reg_vip(reg));

    g_string_append_printf(m, "%s %s SIP/2.0\r\n", method, ruri);
    g_string_append_printf(m, "Via: SIP/2.0/TCP %s:%u;branch=z9hG4bK%s;rport\r\n",
                           host, ims_reg_port_us(reg), branch ? branch : b);
    g_string_append(m, "Max-Forwards: 70\r\n");
    if (route)
        g_string_append_printf(m, "Route: %s\r\n", route);
    g_string_append_printf(m, "From: %s\r\nTo: %s\r\nCall-ID: %s\r\nCSeq: %u %s\r\n",
                           c->from_hdr, c->to_hdr, c->call_id, cseq, method);
    if (!strcmp(method, "INVITE") || !strcmp(method, "UPDATE") ||
        !strcmp(method, "REFER") || !strcmp(method, "SUBSCRIBE")) {
        g_autofree char *contact = ims_reg_contact(reg);

        g_string_append_printf(m, "Contact: %s\r\n", contact);
    }
    if (strcmp(method, "ACK") && strcmp(method, "CANCEL")) {
        g_autofree char *pani = ims_reg_pani(reg);

        g_string_append_printf(m, "P-Access-Network-Info: %s\r\n", pani);
    }
    {
        g_autofree char *sec = ims_reg_sec_agree_headers(reg);

        g_string_append(m, sec);
    }
    if (extra)
        g_string_append(m, extra);
    g_string_append(m, "User-Agent: luneos-imsd/" IMSD_VERSION "\r\n");
    if (sdp)
        g_string_append_printf(m, "Content-Type: application/sdp\r\n"
                                  "Content-Length: %zu\r\n\r\n%s", strlen(sdp), sdp);
    else
        g_string_append(m, "Content-Length: 0\r\n\r\n");
    return g_string_free(m, FALSE);
}

static gboolean send_in_dialog(Call *c, const char *method, const char *extra,
                               const char *sdp)
{
    g_autofree char *msg = build_request(c, method, c->remote_target, ++c->local_cseq,
                                         NULL, c->route, extra, sdp);
    GError *e = NULL;

    if (!ims_reg_send(c->calls->reg, msg, &e)) {
        g_warning("call %u: %s: %s", c->id, method, e->message);
        g_error_free(e);
        return FALSE;
    }
    return TRUE;
}

/* ACK for a final response to our INVITE. A 2xx's ACK is a new transaction
 * to the remote target over the route set; a failure's reuses the INVITE's
 * branch and route. */
static void send_ack(Call *c, gboolean ok)
{
    g_autofree char *initial_route = NULL;
    g_autofree char *msg = NULL;
    GError *e = NULL;

    if (ok) {
        msg = build_request(c, "ACK", c->remote_target, c->invite_cseq, NULL,
                            c->route, NULL, NULL);
    } else {
        initial_route = ims_reg_route(c->calls->reg);
        msg = build_request(c, "ACK", c->request_uri, c->invite_cseq,
                            c->invite_branch, initial_route, NULL, NULL);
    }
    if (!ims_reg_send(c->calls->reg, msg, &e)) {
        g_warning("call %u: ACK: %s", c->id, e->message);
        g_error_free(e);
    }
}

static void send_cancel(Call *c)
{
    g_autofree char *route = ims_reg_route(c->calls->reg);
    /* CANCEL's To is the INVITE's, without the tag a 1xx added */
    g_autofree char *to = g_strdup(c->to_hdr);
    char *tag = strstr(to, ";tag=");
    g_autofree char *msg = NULL;
    GError *e = NULL;

    if (tag)
        *tag = '\0';
    {
        char *saved = c->to_hdr;

        c->to_hdr = to;
        msg = build_request(c, "CANCEL", c->request_uri, c->invite_cseq,
                            c->invite_branch, route, NULL, NULL);
        c->to_hdr = saved;
    }
    c->cancelled = TRUE;
    if (!ims_reg_send(c->calls->reg, msg, &e)) {
        g_warning("call %u: CANCEL: %s", c->id, e->message);
        g_error_free(e);
    }
}

/* ACK for a final response to our re-INVITE: a 2xx's is a new transaction,
 * a failure's reuses the re-INVITE's branch; both inside the dialog */
static void send_reinvite_ack(Call *c, guint32 cseq, const char *branch)
{
    g_autofree char *msg = build_request(c, "ACK", c->remote_target, cseq, branch,
                                         c->route, NULL, NULL);
    GError *e = NULL;

    if (!ims_reg_send(c->calls->reg, msg, &e)) {
        g_warning("call %u: ACK: %s", c->id, e->message);
        g_error_free(e);
    }
}

/* our new offer: sendonly to hold, sendrecv to resume, never sending to a
 * far end that holds us */
static gboolean send_reinvite(Call *c, gboolean hold)
{
    g_autofree char *sdp = ims_sdp_reoffer(ims_reg_vip(c->calls->reg),
                                           ims_media_port(c->media), &c->remote,
                                           c->sdp_id, ++c->sdp_ver, hold,
                                           !c->remote.send);
    g_autofree char *branch = ims_random_token(8);
    g_autofree char *msg = NULL;
    guint32 cseq = ++c->local_cseq;
    GError *e = NULL;

    msg = build_request(c, "INVITE", c->remote_target, cseq, branch, c->route,
                        "Allow: " CALL_ALLOW "\r\n", sdp);
    if (!ims_reg_send(c->calls->reg, msg, &e)) {
        g_warning("call %u: re-INVITE: %s", c->id, e->message);
        g_error_free(e);
        return FALSE;
    }
    c->reinvite_branch = g_steal_pointer(&branch);
    c->reinvite_cseq = cseq;
    c->reinvite_hold = hold;
    g_message("call %u: %s", c->id, hold ? "holding" : "resuming");
    return TRUE;
}

/* --------------------------------------------------------- conference */

static const char *local_tag(Call *c);

struct _Merge {
    guint pending;                     /* REFERs not answered yet */
    gboolean failed;
    GArray *ids;                       /* the calls being merged */
    guint held;                        /* the call the merge put on hold, 0: none */
    guint focus;                       /* the focus the merge set up, 0: none */
    ImsCallsDoneFunc done;
    gpointer user_data;
};

static gboolean any_party(ImsCalls *calls)
{
    for (GList *l = calls->calls; l; l = l->next)
        if (party(l->data))
            return TRUE;
    return FALSE;
}

/* a failed merge puts things back as they were: the focus it set up goes
 * if nobody joined it, and the call it held is resumed if it is still
 * ours and nothing else has the audio */
static void merge_undo(ImsCalls *calls, Merge *m)
{
    Call *focus = m->focus ? find_id(calls, m->focus) : NULL;
    Call *held = m->held ? find_id(calls, m->held) : NULL;
    GError *e = NULL;

    if (focus && focus == calls->conf && !any_party(calls)) {
        g_message("conference: dropping the focus, call %u", focus->id);
        ims_calls_hangup(calls, focus->id, IMS_CALL_HANGUP_TERMINATE, NULL);
    }
    if (!held || held->is_conf || party(held) || held->state != IMS_CALL_HELD)
        return;
    if (ims_calls_hold(calls, held->id, FALSE, NULL, NULL, &e)) {
        g_message("conference: resuming call %u", held->id);
    } else {
        g_message("conference: call %u stays held: %s", held->id, e->message);
        g_error_free(e);
    }
}

static void merge_finish(ImsCalls *calls, gboolean ok)
{
    Merge *m = calls->merge;

    if (!m)
        return;
    calls->merge = NULL;
    g_message("conference: %s", ok ? "merged" : "merge failed");
    if (!ok)
        merge_undo(calls, m);
    if (m->done)
        m->done(calls, ok, m->user_data);
    g_array_free(m->ids, TRUE);
    g_free(m);
}

/* a call of the merge (or the focus) ended before it was through */
static void merge_call_gone(ImsCalls *calls, Call *c)
{
    Merge *m = calls->merge;

    if (!m)
        return;
    if (c->is_conf) {
        merge_finish(calls, FALSE);
        return;
    }
    for (guint i = 0; i < m->ids->len; i++)
        if (g_array_index(m->ids, guint, i) == c->id && !party(c)) {
            merge_finish(calls, FALSE);
            return;
        }
}

/* the URI part of a name-addr: <uri>;params or a bare uri */
static char *addr_uri(const char *na)
{
    const char *lt = na ? strchr(na, '<') : NULL;

    if (lt) {
        const char *gt = strchr(lt, '>');

        return gt ? g_strndup(lt + 1, gt - lt - 1) : NULL;
    }
    if (!na)
        return NULL;
    {
        const char *semi = strchr(na, ';');

        return semi ? g_strndup(na, semi - na) : g_strdup(na);
    }
}

static char *tag_of(const char *na)
{
    const char *t = na ? strstr(na, ";tag=") : NULL;
    const char *e;

    if (!t)
        return NULL;
    t += 5;
    e = t + strcspn(t, ";>, ");
    return g_strndup(t, e - t);
}

/* a header value as a URI header (RFC 3261 19.1.1): unreserved stays */
static void uri_escape(GString *out, const char *v)
{
    for (const char *p = v; *p; p++) {
        if (g_ascii_isalnum(*p) || strchr("-_.!~*'()[]/:+$", *p))
            g_string_append_c(out, *p);
        else
            g_string_append_printf(out, "%%%02X", (guchar)*p);
    }
}

/* the digits of a number or a URI's user part, to match parties by */
static char *digits_of(const char *s)
{
    GString *d = g_string_new(NULL);
    const char *p = s;

    if (!p)
        return g_string_free(d, FALSE);
    if (g_str_has_prefix(p, "sip:") || g_str_has_prefix(p, "tel:"))
        p += 4;
    else if (g_str_has_prefix(p, "sips:"))
        p += 5;
    for (; *p && *p != '@' && *p != ';'; p++)
        if (g_ascii_isdigit(*p))
            g_string_append_c(d, *p);
    return g_string_free(d, FALSE);
}

/* the same subscriber: the national number, whatever the prefix */
static gboolean same_number(const char *a, const char *b)
{
    g_autofree char *da = digits_of(a), *db = digits_of(b);
    gsize la = strlen(da), lb = strlen(db);

    if (la < 6 || lb < 6)
        return la && !strcmp(da, db);
    if (la >= 9 && lb >= 9)
        return !strcmp(da + la - 9, db + lb - 9);
    return !strcmp(da, db);
}

/* the far end as a SIP URI the REFER can carry ?Replaces= in: a tel URI
 * takes no headers (RFC 3966), so tel:+316... becomes
 * sip:+316...@<home domain>;user=phone (RFC 3261 19.1.6) */
static char *refer_uri(ImsCalls *calls, const char *na)
{
    g_autofree char *uri = addr_uri(na);
    g_autofree char *number = NULL;

    if (!uri || g_ascii_strncasecmp(uri, "tel:", 4))
        return g_steal_pointer(&uri);
    number = g_strndup(uri + 4, strcspn(uri + 4, ";"));
    if (!*number)
        return NULL;
    return g_strdup_printf("sip:%s@%s;user=phone", number, ims_reg_domain(calls->reg));
}

/* Requests inside the focus dialog go one at a time: the next only once the
 * focus has answered the one before (or Timer F, 64*T1, ran out). Vodafone
 * NL answers a SUBSCRIBE sent while REFERs are out 500 "Invalid CSeq
 * number". The BYE and re-INVITEs do not wait. */
#ifndef FOCUS_TIMER_F_S                /* the tests shorten it */
#define FOCUS_TIMER_F_S 32
#endif

static void focus_next(ImsCalls *calls, guint conf_id);
static void refer_answered(Call *conf, guint32 cseq, int code);

static gboolean focus_timeout(gpointer data)
{
    Call *conf = data;
    ImsCalls *calls = conf->calls;
    guint id = conf->id;
    guint32 cseq = conf->focus_cseq;
    gboolean refer = conf->focus_refer;

    conf->focus_timer = 0;
    conf->focus_cseq = 0;
    g_message("conference: no answer to CSeq %u from the focus", cseq);
    if (refer)
        refer_answered(conf, cseq, 408);    /* may end the focus */
    focus_next(calls, id);
    return G_SOURCE_REMOVE;
}

/* send r now; FALSE if it could not be */
static gboolean focus_send(Call *conf, FocusReq *r)
{
    Call *p = r->party ? find_id(conf->calls, r->party) : NULL;

    if (r->party && !p)
        return FALSE;                   /* gone while it waited */
    if (!send_in_dialog(conf, r->method, r->extra, NULL))
        return FALSE;
    conf->focus_cseq = conf->local_cseq;
    conf->focus_refer = !strcmp(r->method, "REFER");
    conf->focus_timer = g_timeout_add_seconds(FOCUS_TIMER_F_S, focus_timeout, conf);
    if (p)
        p->refer_cseq = conf->local_cseq;
    return TRUE;
}

/* send what waits, while the focus has nothing out; a REFER that cannot go
 * fails as a refused one would */
static void focus_next(ImsCalls *calls, guint conf_id)
{
    Call *conf;
    FocusReq *r;

    while ((conf = find_id(calls, conf_id)) && conf->is_conf && !conf->focus_cseq &&
           (r = g_queue_pop_head(&conf->focus_q))) {
        if (!focus_send(conf, r) && r->party) {
            Call *p = find_id(calls, r->party);
            Merge *m = calls->merge;

            if (p)
                p->refer_cseq = 0;
            if (m) {
                m->failed = TRUE;
                if (m->pending && !--m->pending)
                    merge_finish(calls, FALSE);   /* may end the focus */
            }
        }
        focus_req_free(r);
    }
}

/* the focus answered the request that was out */
static void focus_answered(Call *conf, guint32 cseq)
{
    if (!conf->focus_cseq || cseq != conf->focus_cseq)
        return;
    conf->focus_cseq = 0;
    if (conf->focus_timer) {
        g_source_remove(conf->focus_timer);
        conf->focus_timer = 0;
    }
}

/* a REFER or SUBSCRIBE to the focus, now or once it is free; FALSE only if
 * it was to go now and could not */
static gboolean focus_request(Call *conf, const char *method, const char *extra,
                              guint party)
{
    FocusReq *r = g_new0(FocusReq, 1);

    r->method = g_strdup(method);
    r->extra = g_strdup(extra);
    r->party = party;
    if (!conf->focus_cseq && g_queue_is_empty(&conf->focus_q)) {
        gboolean ok = focus_send(conf, r);

        focus_req_free(r);
        return ok;
    }
    g_queue_push_tail(&conf->focus_q, r);
    return TRUE;
}

/* REFER the call into the focus, replacing its own dialog (RFC 4579 5.4,
 * RFC 3891): Replaces carries the dialog as the far end sees it */
static gboolean merge_refer(ImsCalls *calls, Call *p)
{
    Call *conf = calls->conf;
    g_autofree char *remote_tag = tag_of(p->to_hdr);
    g_autofree char *replaces = NULL, *extra = NULL;
    GString *rt = g_string_new("Refer-To: <");

    g_free(p->party_uri);
    p->party_uri = refer_uri(calls, p->to_hdr);
    if (!conf || !p->party_uri || !remote_tag || !local_tag(p)) {
        g_string_free(rt, TRUE);
        return FALSE;
    }
    replaces = g_strdup_printf("%s;to-tag=%s;from-tag=%s", p->call_id, remote_tag,
                               local_tag(p));
    g_string_append_printf(rt, "%s?Replaces=", p->party_uri);
    uri_escape(rt, replaces);
    g_string_append_printf(rt, ">\r\nReferred-By: <%s>\r\n", ims_reg_public_uri(calls->reg));
    extra = g_string_free(rt, FALSE);
    if (!focus_request(conf, "REFER", extra, p->id))
        return FALSE;
    calls->merge->pending++;
    g_message("conference: REFER call %u", p->id);
    return TRUE;
}

#define CONF_SUB_EXPIRES 3600

/* conference-info (RFC 4575) inside the focus's own dialog: Vodafone NL
 * refuses one out of it (403; its MBN has confEvtSubOutOfDialog=0) */
static void conf_subscribe(Call *conf)
{
    if (focus_request(conf, "SUBSCRIBE", "Event: conference\r\n"
                       "Accept: application/conference-info+xml\r\n"
                       "Expires: " G_STRINGIFY(CONF_SUB_EXPIRES) "\r\n", 0))
        conf->subscribed = TRUE;
}

static gboolean conf_resubscribe(gpointer data)
{
    Call *conf = data;

    conf->sub_timer = 0;
    conf_subscribe(conf);
    return G_SOURCE_REMOVE;
}

/* the focus's answer to the SUBSCRIBE: refresh a minute before it runs
 * out, or halfway through a short one */
static void conf_sub_response(Call *conf, osip_message_t *msg)
{
    g_autofree char *exp = NULL;
    guint expires = CONF_SUB_EXPIRES, delay;

    if (msg->status_code < 200)
        return;
    if (msg->status_code >= 300) {
        g_message("conference: SUBSCRIBE refused: %d", msg->status_code);
        return;
    }
    exp = hdr(msg, "expires", 0);
    if (exp)
        expires = (guint)strtoul(exp, NULL, 10);
    if (!expires)
        return;                         /* over at once */
    delay = expires > 120 ? expires - 60 : MAX(expires / 2, 1);
    if (conf->sub_timer)
        g_source_remove(conf->sub_timer);
    conf->sub_timer = g_timeout_add_seconds(delay, conf_resubscribe, conf);
}

static void conf_up(Call *conf)
{
    ImsCalls *calls = conf->calls;
    Merge *m = calls->merge;
    guint id = conf->id;

    /* the REFERs first, the merge is what the user waits for; the
     * SUBSCRIBE after them, one at a time (focus_request) */
    for (guint i = 0; m && i < m->ids->len; i++) {
        Call *p = find_id(calls, g_array_index(m->ids, guint, i));

        if (!p || !merge_refer(calls, p))
            m->failed = TRUE;
    }
    if (m && !m->pending)
        merge_finish(calls, FALSE);     /* may end the focus */
    conf = find_id(calls, id);
    if (conf)
        conf_subscribe(conf);
}

/* the focus's answer to a REFER */
static void refer_answered(Call *conf, guint32 cseq, int code)
{
    ImsCalls *calls = conf->calls;
    Merge *m = calls->merge;
    Call *p = NULL;

    if (code < 200)
        return;
    for (GList *l = calls->calls; l && !p; l = l->next) {
        Call *c = l->data;

        if (!c->is_conf && c->refer_cseq == cseq)
            p = c;
    }
    if (!p)
        return;                         /* a party's removal, or done with */
    if (code < 300) {
        p->joining = TRUE;
        p->state = conf->state;
        g_message("conference: call %u joining", p->id);
        changed(calls);
    } else {
        g_message("conference: REFER of call %u refused: %d", p->id, code);
        p->refer_cseq = 0;
        if (m)
            m->failed = TRUE;
    }
    if (m && m->pending && !--m->pending)
        merge_finish(calls, !m->failed);
}

/* the parties left in the conference, but this one */
static guint parties_but(ImsCalls *calls, Call *but)
{
    guint n = 0;

    for (GList *l = calls->calls; l; l = l->next) {
        Call *c = l->data;

        if (c != but && party(c))
            n++;
    }
    return n;
}

/* no party left: end our dialog with the focus too */
static void conf_end_if_empty(ImsCalls *calls)
{
    Call *conf = calls->conf;

    if (!conf || parties_but(calls, NULL) || calls->merge)
        return;
    send_in_dialog(conf, "BYE", NULL, NULL);
    end_call(conf, IMS_CALL_END_LOCAL);
}

typedef struct {
    GPtrArray *gone;                   /* entities that left */
    char *user;                        /* the <user> we are in */
    gboolean user_deleted;
    gboolean in_status;
} ConfInfo;

static void ci_start(GMarkupParseContext *ctx, const char *name, const char **attrs,
                     const char **values, gpointer data, GError **error)
{
    ConfInfo *ci = data;
    const char *local = strchr(name, ':') ? strchr(name, ':') + 1 : name;

    (void)ctx; (void)error;
    if (!strcmp(local, "user")) {
        g_free(ci->user);
        ci->user = NULL;
        ci->user_deleted = FALSE;
        for (int i = 0; attrs[i]; i++) {
            if (!strcmp(attrs[i], "entity"))
                ci->user = g_strdup(values[i]);
            else if (!strcmp(attrs[i], "state") && !strcmp(values[i], "deleted"))
                ci->user_deleted = TRUE;
        }
    } else if (!strcmp(local, "status")) {
        ci->in_status = TRUE;
    }
}

static void ci_text(GMarkupParseContext *ctx, const char *text, gsize len, gpointer data,
                    GError **error)
{
    ConfInfo *ci = data;

    (void)ctx; (void)error;
    if (ci->in_status && ci->user) {
        g_autofree char *t = g_strstrip(g_strndup(text, len));

        if (!strcmp(t, "disconnected") || !strcmp(t, "deleted"))
            ci->user_deleted = TRUE;
    }
}

static void ci_end(GMarkupParseContext *ctx, const char *name, gpointer data,
                   GError **error)
{
    ConfInfo *ci = data;
    const char *local = strchr(name, ':') ? strchr(name, ':') + 1 : name;

    (void)ctx; (void)error;
    if (!strcmp(local, "status")) {
        ci->in_status = FALSE;
    } else if (!strcmp(local, "user")) {
        if (ci->user && ci->user_deleted)
            g_ptr_array_add(ci->gone, g_steal_pointer(&ci->user));
        g_clear_pointer(&ci->user, g_free);
        ci->user_deleted = FALSE;
    }
}

/* conference-info (RFC 4575): the parties whose user went or whose
 * endpoint is disconnected have left */
static void conf_info(ImsCalls *calls, const char *xml)
{
    static const GMarkupParser parser = { ci_start, ci_end, ci_text, NULL, NULL };
    ConfInfo ci = { g_ptr_array_new_with_free_func(g_free), NULL, FALSE, FALSE };
    GMarkupParseContext *ctx = g_markup_parse_context_new(&parser, 0, &ci, NULL);
    GError *e = NULL;

    if (!g_markup_parse_context_parse(ctx, xml, -1, &e) ||
        !g_markup_parse_context_end_parse(ctx, &e)) {
        g_warning("conference-info: %s", e->message);
        g_error_free(e);
    }
    g_markup_parse_context_free(ctx);
    g_free(ci.user);
    for (guint i = 0; i < ci.gone->len; i++) {
        const char *who = g_ptr_array_index(ci.gone, i);
        GList *l = calls->calls;

        while (l) {
            Call *p = l->data;

            l = l->next;
            if (party(p) && (same_number(who, p->party_uri) || same_number(who, p->number))) {
                g_message("conference: call %u left", p->id);
                end_call(p, IMS_CALL_END_REMOTE);
                l = calls->calls;
            }
        }
    }
    g_ptr_array_free(ci.gone, TRUE);
    conf_end_if_empty(calls);
}

/* ------------------------------------------------------- responses (UAS) */

static char *build_response(osip_message_t *req, int code, const char *to_tag,
                            const char *extra, const char *sdp)
{
    GString *m = g_string_new(NULL);
    g_autofree char *from = to_str_from(req->from);
    g_autofree char *to = to_str_from((osip_from_t *)req->to);
    char *cid = NULL;
    osip_generic_param_t *tagp = NULL;

    g_string_append_printf(m, "SIP/2.0 %d %s\r\n", code, osip_message_get_reason(code));
    for (int i = 0; ; i++) {
        osip_via_t *v = NULL;
        char *s = NULL;

        if (osip_message_get_via(req, i, &v) != 0 || !v)
            break;
        if (osip_via_to_str(v, &s) == 0) {
            g_string_append_printf(m, "Via: %s\r\n", s);
            osip_free(s);
        }
    }
    g_string_append_printf(m, "From: %s\r\n", from ? from : "");
    if (to_tag && osip_to_get_tag(req->to, &tagp) != 0)
        g_string_append_printf(m, "To: %s;tag=%s\r\n", to ? to : "", to_tag);
    else
        g_string_append_printf(m, "To: %s\r\n", to ? to : "");
    if (osip_call_id_to_str(req->call_id, &cid) == 0) {
        g_string_append_printf(m, "Call-ID: %s\r\n", cid);
        osip_free(cid);
    }
    g_string_append_printf(m, "CSeq: %s %s\r\n", req->cseq->number, req->cseq->method);
    if (extra)
        g_string_append(m, extra);
    g_string_append(m, "User-Agent: luneos-imsd/" IMSD_VERSION "\r\n");
    if (sdp)
        g_string_append_printf(m, "Content-Type: application/sdp\r\n"
                                  "Content-Length: %zu\r\n\r\n%s", strlen(sdp), sdp);
    else
        g_string_append(m, "Content-Length: 0\r\n\r\n");
    return g_string_free(m, FALSE);
}

static void respond(ImsCalls *calls, osip_message_t *req, int code, const char *to_tag,
                    const char *extra, const char *sdp, ImsTpKind kind,
                    const char *peer, guint16 pport, guint16 lport)
{
    g_autofree char *msg = build_response(req, code, to_tag, extra, sdp);
    GError *e = NULL;

    if (!ims_reg_reply(calls->reg, kind, peer, pport, lport, msg, &e)) {
        g_warning("responding %d: %s", code, e->message);
        g_error_free(e);
    }
}

static const char *local_tag(Call *c)
{
    const char *t = strstr(c->from_hdr, ";tag=");

    return t ? t + 5 : NULL;
}

/* the last response to the INVITE we received, as it was: for a
 * retransmission of that INVITE too (RFC 3261 17.2.1) */
static void resend_invite_resp(Call *c)
{
    GError *e = NULL;

    if (c->invite_resp &&
        !ims_reg_reply(c->calls->reg, c->kind, c->peer, c->peer_port, c->local_port,
                       c->invite_resp, &e)) {
        g_warning("call %u: responding: %s", c->id, e->message);
        g_error_free(e);
    }
}

/* 18x/2xx to the INVITE we received */
static void invite_response(Call *c, int code, const char *sdp)
{
    ImsReg *reg = c->calls->reg;
    g_autofree char *contact = ims_reg_contact(reg);
    g_autofree char *rr = route_set(c->invite, FALSE);
    GString *extra = g_string_new(NULL);

    if (rr)
        g_string_append_printf(extra, "Record-Route: %s\r\n", rr);
    g_string_append_printf(extra, "Contact: %s\r\nAllow: " CALL_ALLOW "\r\n", contact);
    if (code > 100 && code < 200 && c->reliable_18x)
        g_string_append_printf(extra, "Require: 100rel\r\nRSeq: %u\r\n", ++c->rseq);
    /* TS 24.229 5.1.4.1: in every response to the INVITE but the 100; AT&T
     * CANCELs a call whose 180 lacks it ("480 Invalid Location") */
    if (code > 100 && code < 300) {
        g_autofree char *pani = ims_reg_pani(c->calls->reg);

        g_string_append_printf(extra, "P-Access-Network-Info: %s\r\n", pani);
    }
    g_free(c->invite_resp);
    c->invite_resp = build_response(c->invite, code, local_tag(c), extra->str, sdp);
    resend_invite_resp(c);
    g_string_free(extra, TRUE);
}

/* ------------------------------------------------------ MO responses */

/* PRACK a reliable provisional response in its own early dialog: a forked
 * INVITE (a forwarded call, voicemail) has one per To-tag, each with its
 * own RSeq, Contact and Record-Route (RFC 3262 4, RFC 3261 12.1.2) */
static void send_prack(Call *c, osip_message_t *msg, guint32 rseq)
{
    osip_generic_param_t *tag = NULL;
    g_autofree char *key = NULL, *to = NULL, *target = NULL, *route = NULL;
    g_autofree char *rack = NULL, *text = NULL;
    char *saved_to;
    GError *e = NULL;

    if (osip_to_get_tag(msg->to, &tag) != 0 || !tag || !tag->gvalue)
        return;
    key = g_strdup_printf("%s %u", tag->gvalue, rseq);
    if (!c->pracked)
        c->pracked = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    if (g_hash_table_contains(c->pracked, key))
        return;                        /* a retransmission we answered */
    to = to_str_from((osip_from_t *)msg->to);
    target = contact_uri(msg);
    route = route_set(msg, TRUE);
    if (!to || !target) {
        g_warning("call %u: reliable %d without To or Contact", c->id, msg->status_code);
        return;
    }
    rack = g_strdup_printf("RAck: %u %u INVITE\r\n", rseq, c->invite_cseq);
    saved_to = c->to_hdr;
    c->to_hdr = to;
    text = build_request(c, "PRACK", target, ++c->local_cseq, NULL, route, rack, NULL);
    c->to_hdr = saved_to;
    if (ims_reg_send(c->calls->reg, text, &e))
        g_hash_table_add(c->pracked, g_steal_pointer(&key));
    else {
        g_warning("call %u: PRACK: %s", c->id, e->message);
        g_error_free(e);
    }
}

/* the answer to our hold or resume */
static void reinvite_response(Call *c, osip_message_t *msg)
{
    int code = msg->status_code;
    guint32 cseq = (guint32)strtoul(msg->cseq->number, NULL, 10);

    if (code < 200)
        return;
    if (!c->reinvite_branch || cseq != c->reinvite_cseq) {
        /* a 2xx sent again after we ACKed it: ACK it again */
        if (code < 300 && cseq == c->acked_cseq)
            send_reinvite_ack(c, cseq, NULL);
        return;
    }
    if (code >= 300) {
        send_reinvite_ack(c, cseq, c->reinvite_branch);
        g_message("call %u: %s refused: %d", c->id, c->reinvite_hold ? "hold" : "resume",
                  code);
        /* the dialog is gone (RFC 3261 14.1) */
        if (code == 408 || code == 481) {
            end_call(c, IMS_CALL_END_ERROR);
            return;
        }
        op_finish(c, FALSE);
        return;
    }
    send_reinvite_ack(c, cseq, NULL);
    c->acked_cseq = cseq;
    take_sdp(c, msg);
    if (c->reinvite_hold) {
        stop_media(c);
        set_state(c, IMS_CALL_HELD);
    } else {
        set_state(c, IMS_CALL_ACTIVE);
        start_media(c);
    }
    op_finish(c, TRUE);
}

static void mo_response(Call *c, osip_message_t *msg)
{
    int code = msg->status_code;
    osip_generic_param_t *tag = NULL;

    if (g_strcmp0(msg->cseq->method, "INVITE")) {
        if (!g_strcmp0(msg->cseq->method, "BYE") || !g_strcmp0(msg->cseq->method, "CANCEL"))
            g_message("call %u: %s: %d", c->id, msg->cseq->method, code);
        return;
    }
    if ((guint32)strtoul(msg->cseq->number, NULL, 10) != c->invite_cseq)
        return;
    if (c->timer_b) {
        g_source_remove(c->timer_b);   /* heard: the transaction proceeds */
        c->timer_b = 0;
    }
    if (code > 100 && !strstr(c->to_hdr, ";tag=") &&
        osip_to_get_tag(msg->to, &tag) == 0 && tag && tag->gvalue) {
        char *t = g_strdup_printf("%s;tag=%s", c->to_hdr, tag->gvalue);

        g_free(c->to_hdr);
        c->to_hdr = t;
    }
    if (code > 100 && code < 200) {
        g_autofree char *target = contact_uri(msg);
        g_autofree char *rseq = hdr(msg, "rseq", 0);

        if (target) {
            g_free(c->remote_target);
            c->remote_target = g_steal_pointer(&target);
            g_free(c->route);
            c->route = route_set(msg, TRUE);
        }
        if (take_sdp(c, msg) && !c->media_on)
            start_media(c);            /* early media: the network's ringback */
        if (rseq && has_option(msg, "require", NULL, "100rel"))
            send_prack(c, msg, (guint32)strtoul(rseq, NULL, 10));
        if (code == 180 || code == 183)
            set_state(c, IMS_CALL_ALERTING);
        {
            /* 3GPP TS 24.628: the UE plays the ringing tone itself on a
             * 180 unless the network authorizes early media; a later 18x
             * that authorizes it (a 183 with the network's announcement)
             * takes over from ours */
            g_autofree char *pem = hdr(msg, "p-early-media", 0);
            gboolean early = pem && (strstr(pem, "sendrecv") || strstr(pem, "sendonly"));

            if (early)
                ringback_off(c);
            else if (code == 180)
                ringback_on(c);
        }
        return;
    }
    if (code >= 200 && code < 300) {
        g_autofree char *target = contact_uri(msg);

        if (target) {
            g_free(c->remote_target);
            c->remote_target = g_steal_pointer(&target);
        }
        g_free(c->route);
        c->route = route_set(msg, TRUE);
        if (!c->remote_target) {
            g_warning("call %u: 2xx without a Contact", c->id);
            end_call(c, IMS_CALL_END_ERROR);
            return;
        }
        send_ack(c, TRUE);
        c->confirmed = TRUE;
        if (c->cancelled) {
            /* answered while we were cancelling */
            send_in_dialog(c, "BYE", NULL, NULL);
            end_call(c, IMS_CALL_END_LOCAL);
            return;
        }
        take_sdp(c, msg);
        if (!c->remote.codec) {
            g_warning("call %u: answered without usable media", c->id);
            send_in_dialog(c, "BYE", NULL, NULL);
            end_call(c, IMS_CALL_END_ERROR);
            return;
        }
        /* the call is up now: its start time is the answer's, not when
         * the media pipeline is ready */
        set_state(c, IMS_CALL_ACTIVE);
        start_media(c);
        if (c->is_conf && !c->subscribed)
            conf_up(c);
        return;
    }
    if (code >= 300) {
        send_ack(c, FALSE);
        g_message("call %u: %d %s", c->id, code, msg->reason_phrase ? msg->reason_phrase : "");
        end_call(c, c->cancelled ? IMS_CALL_END_LOCAL :
                    (code == 486 || code == 600 || code == 603 || code == 480 ||
                     code == 404 || code == 487) ? IMS_CALL_END_REMOTE :
                    IMS_CALL_END_ERROR);
    }
}

/* ------------------------------------------------------- requests in */

static void new_invite(ImsCalls *calls, osip_message_t *msg, ImsTpKind kind,
                       const char *peer, guint16 pport, guint16 lport)
{
    GError *e = NULL;
    Call *c;
    char *cid = NULL;
    g_autofree char *tag = ims_random_token(6);

    if (has_option(msg, "require", NULL, "precondition")) {
        respond(calls, msg, 420, NULL, "Unsupported: precondition\r\n", NULL,
                kind, peer, pport, lport);
        return;
    }
    if (call_groups(calls) >= 2 || have_setup(calls)) {
        respond(calls, msg, 486, tag, NULL, NULL, kind, peer, pport, lport);
        return;
    }
    c = g_new0(Call, 1);
    c->calls = calls;
    c->id = free_id(calls);
    c->incoming = TRUE;
    c->state = calls->calls ? IMS_CALL_WAITING : IMS_CALL_INCOMING;
    if (osip_call_id_to_str(msg->call_id, &cid) == 0) {
        c->call_id = g_strdup(cid);
        osip_free(cid);
    }
    osip_message_clone(msg, &c->invite);
    c->kind = kind;
    c->peer = g_strdup(peer);
    c->peer_port = pport;
    c->local_port = lport;
    {
        g_autofree char *to = to_str_from((osip_from_t *)msg->to);

        c->from_hdr = g_strdup_printf("%s;tag=%s", to ? to : "", tag);
    }
    c->to_hdr = to_str_from(msg->from);
    c->remote_target = contact_uri(msg);
    c->route = route_set(msg, FALSE);
    c->reliable_18x = has_option(msg, "require", NULL, "100rel");
    caller_id(msg, &c->number, &c->name);
    c->sdp_id = (guint64)g_get_real_time();
    c->media = ims_media_new(ims_reg_vip(calls->reg), &e);
    if (!c->media || !c->remote_target || !take_sdp(c, msg)) {
        g_warning("incoming call refused: %s", e ? e->message :
                  !c->remote_target ? "no Contact" : "no usable SDP offer");
        g_clear_error(&e);
        respond(calls, msg, c->remote_target ? 488 : 400, tag, NULL, NULL, kind,
                peer, pport, lport);
        call_free(c);
        return;
    }
    calls->calls = g_list_append(calls->calls, c);
    respond(calls, msg, 100, NULL, NULL, NULL, kind, peer, pport, lport);
    invite_response(c, 180, NULL);
    g_message("call %u: %s", c->id, ims_call_state_name(c->state));
    changed(calls);
    if (calls->ring)
        calls->ring(calls, calls->user_data);
}

static void in_dialog(Call *c, osip_message_t *msg, ImsTpKind kind,
                      const char *peer, guint16 pport, guint16 lport)
{
    ImsCalls *calls = c->calls;
    const char *m = msg->sip_method;

    if (!strcmp(m, "ACK")) {
        if (c->incoming && c->state == IMS_CALL_ACTIVE)
            c->confirmed = TRUE;
        /* the answer to our offer: an answer, so not a hold of its own */
        if (c->offer_in_ok && take_sdp(c, msg)) {
            c->offer_in_ok = FALSE;
            if (c->media_on)
                start_media(c);        /* the far end moved */
        }
        return;
    }
    if (!strcmp(m, "BYE")) {
        respond(calls, msg, 200, NULL, NULL, NULL, kind, peer, pport, lport);
        if (!c->is_conf && calls->conf && (party(c) || c->refer_cseq)) {
            /* replaced by its leg into the conference: the call goes on there */
            c->joining = FALSE;
            c->in_conf = TRUE;
            c->state = calls->conf->state;
            stop_media(c);
            g_message("call %u: in the conference", c->id);
            changed(calls);
            return;
        }
        end_call(c, IMS_CALL_END_REMOTE);
        return;
    }
    if (!strcmp(m, "NOTIFY") && c->is_conf) {
        g_autofree char *event = hdr(msg, "event", 0);

        respond(calls, msg, 200, NULL, NULL, NULL, kind, peer, pport, lport);
        if (event && g_str_has_prefix(g_strstrip(event), "conference")) {
            g_autofree char *xml = body_of(msg);

            if (xml)
                conf_info(calls, xml);
        }
        return;
    }
    if (!strcmp(m, "CANCEL")) {
        respond(calls, msg, 200, NULL, NULL, NULL, kind, peer, pport, lport);
        if (c->incoming && (c->state == IMS_CALL_INCOMING || c->state == IMS_CALL_WAITING)) {
            invite_response(c, 487, NULL);
            end_call(c, IMS_CALL_END_REMOTE);
        }
        return;
    }
    if (!strcmp(m, "PRACK")) {
        respond(calls, msg, 200, NULL, NULL, NULL, kind, peer, pport, lport);
        return;
    }
    if (c->incoming && !strcmp(m, "INVITE") && c->invite && c->invite->cseq &&
        !g_strcmp0(msg->cseq->number, c->invite->cseq->number)) {
        /* the INVITE again (a UDP retransmission): what we last said,
         * not a 200 to it as if it were a re-INVITE */
        if (c->invite_resp)
            resend_invite_resp(c);
        else
            respond(calls, msg, 100, NULL, NULL, NULL, kind, peer, pport, lport);
        return;
    }
    if (!strcmp(m, "UPDATE") || !strcmp(m, "INVITE")) {
        g_autofree char *answer = NULL;
        g_autofree char *contact = ims_reg_contact(calls->reg);
        g_autofree char *extra = g_strdup_printf("Contact: %s\r\nAllow: " CALL_ALLOW "\r\n",
                                                 contact);
        gboolean held;

        if (!strcmp(m, "INVITE") && c->reinvite_branch) {
            /* both ends offering at once (RFC 3261 14.2) */
            respond(calls, msg, 491, NULL, "Retry-After: 2\r\n", NULL, kind, peer,
                    pport, lport);
            return;
        }
        /* what we hold stays held whatever the far end offers */
        held = c->state == IMS_CALL_HELD;
        if (take_sdp(c, msg)) {
            answer = ims_sdp_answer(ims_reg_vip(calls->reg), ims_media_port(c->media),
                                    &c->remote, c->sdp_id, ++c->sdp_ver, held);
            if (c->media_on)
                start_media(c);        /* the far end moved */
            respond(calls, msg, 200, NULL, extra, answer, kind, peer, pport, lport);
            remote_hold_changed(c);
            return;
        }
        if (!strcmp(m, "INVITE")) {
            /* A re-INVITE without an offer asks for ours, in the 200
             * (RFC 3261 14.2): the call as it is, held or not. Odido sends
             * one to a call we have just held when a second call is
             * dialled, and ended the held call with a BYE when the 200
             * came without SDP (2026-12-08). */
            g_autofree char *offer = ims_sdp_reoffer(ims_reg_vip(calls->reg),
                                                     ims_media_port(c->media), &c->remote,
                                                     c->sdp_id, ++c->sdp_ver, held,
                                                     !c->remote.send);

            c->offer_in_ok = TRUE;
            respond(calls, msg, 200, NULL, extra, offer, kind, peer, pport, lport);
            return;
        }
        /* an UPDATE without an offer: a session refresh */
        respond(calls, msg, 200, NULL, extra, NULL, kind, peer, pport, lport);
        return;
    }
    respond(calls, msg, !strcmp(m, "OPTIONS") || !strcmp(m, "NOTIFY") ||
                        !strcmp(m, "INFO") ? 200 : 501,
            NULL, NULL, NULL, kind, peer, pport, lport);
}

void ims_calls_sip(ImsReg *reg, void *message, ImsTpKind kind, const char *peer,
                   guint16 pport, guint16 lport, gpointer user_data)
{
    ImsCalls *calls = user_data;
    osip_message_t *msg = message;
    char *cid = NULL;
    Call *c = NULL;

    (void)reg;
    if (!msg->call_id || !msg->cseq || osip_call_id_to_str(msg->call_id, &cid) != 0)
        return;
    c = find(calls, cid);
    osip_free(cid);
    if (MSG_IS_RESPONSE(msg)) {
        if (!c)
            return;
        if (c->is_conf && (!g_strcmp0(msg->cseq->method, "REFER") ||
                           !g_strcmp0(msg->cseq->method, "SUBSCRIBE"))) {
            guint32 cseq = (guint32)strtoul(msg->cseq->number, NULL, 10);
            guint id = c->id;

            if (msg->status_code >= 200)
                focus_answered(c, cseq);
            if (!g_strcmp0(msg->cseq->method, "REFER"))
                refer_answered(c, cseq, msg->status_code);     /* may end the focus */
            else
                conf_sub_response(c, msg);
            focus_next(calls, id);
            return;
        }
        if (!g_strcmp0(msg->cseq->method, "INVITE") &&
            (guint32)strtoul(msg->cseq->number, NULL, 10) != c->invite_cseq)
            reinvite_response(c, msg);
        else if (!c->incoming)
            mo_response(c, msg);
        return;
    }
    if (c) {
        in_dialog(c, msg, kind, peer, pport, lport);
        return;
    }
    if (!strcmp(msg->sip_method, "INVITE")) {
        new_invite(calls, msg, kind, peer, pport, lport);
        return;
    }
    if (!strcmp(msg->sip_method, "ACK"))
        return;
    /* out of dialog: OPTIONS keep-alives and the like */
    respond(calls, msg, !strcmp(msg->sip_method, "OPTIONS") ||
                        !strcmp(msg->sip_method, "NOTIFY") ? 200 :
                        !strcmp(msg->sip_method, "BYE") ||
                        !strcmp(msg->sip_method, "CANCEL") ? 481 : 501,
            NULL, NULL, NULL, kind, peer, pport, lport);
}

/* -------------------------------------------------------------- API */

const char *ims_call_state_name(ImsCallState s)
{
    switch (s) {
    case IMS_CALL_DIALING: return "dialing";
    case IMS_CALL_ALERTING: return "alerting";
    case IMS_CALL_INCOMING: return "incoming";
    case IMS_CALL_ACTIVE: return "active";
    case IMS_CALL_HELD: return "held";
    case IMS_CALL_WAITING: return "waiting";
    }
    return "unknown";
}

ImsCalls *ims_calls_new(ImsReg *reg, ImsCallsFunc changed_cb,
                        ImsCallsDisconnectFunc disconnected, ImsCallsFunc ring,
                        gpointer user_data)
{
    ImsCalls *calls = g_new0(ImsCalls, 1);

    calls->reg = reg;
    calls->changed = changed_cb;
    calls->disconnected = disconnected;
    calls->ring = ring;
    calls->user_data = user_data;
    calls->dtmf_queue = g_string_new(NULL);
    ims_reg_set_sip_handler(reg, ims_calls_sip, calls);
    return calls;
}

void ims_calls_free(ImsCalls *calls)
{
    if (!calls)
        return;
    ims_reg_set_sip_handler(calls->reg, NULL, NULL);
    if (calls->dtmf_timer)
        g_source_remove(calls->dtmf_timer);
    calls->conf = NULL;
    if (calls->merge)
        calls->merge->held = calls->merge->focus = 0;   /* nothing to put back */
    merge_finish(calls, FALSE);
    /* one by one: a request's failure can end another call */
    while (calls->calls) {
        Call *c = calls->calls->data;

        calls->calls = g_list_remove(calls->calls, c);
        call_free(c);
    }
    g_string_free(calls->dtmf_queue, TRUE);
    g_free(calls->audiod_last);
    g_free(calls->factory);
    g_free(calls);
}

/* the number as a request URI: tel:+... or a local number in the home
 * network's context (TS 24.229 5.1.2A.1.5, RFC 3966) */
static char *dial_uri(ImsCalls *calls, const char *number, GError **error)
{
    GString *digits = g_string_new(NULL);
    gboolean intl = FALSE;

    for (const char *p = number; *p; p++) {
        if (*p == '+' && !digits->len && !intl)
            intl = TRUE;
        else if (g_ascii_isdigit(*p) || *p == '*' || *p == '#')
            g_string_append_c(digits, *p);
        else if (*p != ' ' && *p != '-' && *p != '(' && *p != ')' && *p != '.') {
            g_string_free(digits, TRUE);
            g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                        "not a phone number");
            return NULL;
        }
    }
    if (!digits->len) {
        g_string_free(digits, TRUE);
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "empty number");
        return NULL;
    }
    if (intl) {
        char *r = g_strdup_printf("tel:+%s", digits->str);

        g_string_free(digits, TRUE);
        return r;
    }
    {
        char *r = g_strdup_printf("tel:%s;phone-context=%s", digits->str,
                                  ims_reg_domain(calls->reg));

        g_string_free(digits, TRUE);
        return r;
    }
}

/* the active call is held (or not): send the second call's INVITE */
static void dial_held(ImsCalls *calls, gboolean ok, gpointer data)
{
    Call *c = find_id(calls, GPOINTER_TO_UINT(data));
    g_autofree char *msg = NULL;
    GError *e = NULL;

    if (!c || !c->pending_invite)
        return;                         /* hung up meanwhile */
    msg = g_steal_pointer(&c->pending_invite);
    if (!ok) {
        g_message("call %u: the active call could not be held", c->id);
        end_call(c, IMS_CALL_END_ERROR);
        return;
    }
    if (!ims_reg_send(calls->reg, msg, &e)) {
        g_warning("call %u: INVITE: %s", c->id, e->message);
        g_error_free(e);
        end_call(c, IMS_CALL_END_ERROR);
        return;
    }
    start_timer_b(c);
    g_message("call %u: dialing", c->id);
}

guint ims_calls_dial(ImsCalls *calls, const char *number, GError **error)
{
    ImsReg *reg = calls->reg;
    g_autofree char *ruri = NULL, *sdp = NULL, *msg = NULL, *route = NULL;
    g_autofree char *tag = ims_random_token(6), *cid = ims_random_token(12);
    g_autofree char *extra = NULL;
    Call *c, *hold;

    if (ims_reg_state(reg) != IMS_REG_REGISTERED || !ims_reg_voice(reg)) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_NOT_CONNECTED,
                    "IMS voice is not registered");
        return 0;
    }
    /* a second call: next to a held one, or after holding the active one */
    hold = find_state(calls, IMS_CALL_ACTIVE);
    if (call_groups(calls) >= 2 || have_setup(calls) || calls->merge ||
        (hold && (hold->reinvite_branch || !hold->confirmed))) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_BUSY, "no room for another call");
        return 0;
    }
    if (!(ruri = dial_uri(calls, number, error)))
        return 0;
    c = g_new0(Call, 1);
    c->calls = calls;
    c->id = free_id(calls);
    c->state = IMS_CALL_DIALING;
    c->number = g_strdup(number);
    c->media = ims_media_new(ims_reg_vip(reg), error);
    if (!c->media) {
        call_free(c);
        return 0;
    }
    c->call_id = g_strdup_printf("%s@%s", cid, ims_reg_vip(reg));
    c->from_hdr = g_strdup_printf("<%s>;tag=%s", ims_reg_public_uri(reg), tag);
    c->to_hdr = g_strdup_printf("<%s>", ruri);
    c->request_uri = g_strdup(ruri);
    c->remote_target = g_strdup(ruri);
    c->invite_branch = ims_random_token(8);
    c->invite_cseq = c->local_cseq = 1;
    c->sdp_id = (guint64)g_get_real_time();
    sdp = ims_sdp_offer(ims_reg_vip(reg), ims_media_port(c->media), c->sdp_id, 0);
    route = ims_reg_route(reg);
    /* the ICSI holds %3A: an argument, never part of a format */
    extra = g_strdup_printf("P-Preferred-Identity: <%s>\r\n"
                            "Accept-Contact: *;+g.3gpp.icsi-ref=\"%s\"\r\n"
                            "P-Preferred-Service: %s\r\n"
                            "Supported: 100rel, replaces\r\n"
                            "Allow: %s\r\n",
                            ims_reg_public_uri(reg), MMTEL_ICSI, MMTEL_SERVICE,
                            CALL_ALLOW);
    msg = build_request(c, "INVITE", ruri, c->invite_cseq, c->invite_branch, route,
                        extra, sdp);
    if (hold) {
        /* the INVITE goes out once the active call is held */
        c->pending_invite = g_steal_pointer(&msg);
        calls->calls = g_list_append(calls->calls, c);
        if (!ims_calls_hold(calls, hold->id, TRUE, dial_held, GUINT_TO_POINTER(c->id),
                            error)) {
            calls->calls = g_list_remove(calls->calls, c);
            call_free(c);
            return 0;
        }
        g_message("call %u: dialing once call %u is held", c->id, hold->id);
        changed(calls);
        return c->id;
    }
    if (!ims_reg_send(reg, msg, error)) {
        call_free(c);
        return 0;
    }
    calls->calls = g_list_append(calls->calls, c);
    start_timer_b(c);
    g_message("call %u: dialing", c->id);
    changed(calls);
    return c->id;
}

gboolean ims_calls_answer(ImsCalls *calls, guint id, GError **error)
{
    Call *c = find_id(calls, id);
    g_autofree char *answer = NULL;

    if (!c || !c->incoming ||
        (c->state != IMS_CALL_INCOMING && c->state != IMS_CALL_WAITING)) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_NOT_FOUND, "no call %u to answer", id);
        return FALSE;
    }
    if (find_state(calls, IMS_CALL_ACTIVE)) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_BUSY,
                    "hold or end the active call first");
        return FALSE;
    }
    answer = ims_sdp_answer(ims_reg_vip(calls->reg), ims_media_port(c->media),
                            &c->remote, c->sdp_id, 0, FALSE);
    invite_response(c, 200, answer);
    set_state(c, IMS_CALL_ACTIVE);
    start_media(c);
    return TRUE;
}

gboolean ims_calls_hangup(ImsCalls *calls, guint id, ImsCallHangup how, GError **error)
{
    Call *c = find_id(calls, id);

    if (!c) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_NOT_FOUND, "no call %u", id);
        return FALSE;
    }
    if (c->incoming && (c->state == IMS_CALL_INCOMING || c->state == IMS_CALL_WAITING)) {
        invite_response(c, how == IMS_CALL_HANGUP_BUSY ? 486 : 603, NULL);
        end_call(c, IMS_CALL_END_LOCAL);
        return TRUE;
    }
    if (c->pending_invite) {
        /* its INVITE never went out */
        end_call(c, IMS_CALL_END_LOCAL);
        return TRUE;
    }
    if (party(c) && calls->conf) {
        if (parties_but(calls, c)) {
            /* out of the conference (RFC 4579 5.11), the rest stay */
            g_autofree char *extra = g_strdup_printf("Refer-To: <%s;method=BYE>\r\n"
                                                     "Referred-By: <%s>\r\n",
                                                     c->party_uri,
                                                     ims_reg_public_uri(calls->reg));

            focus_request(calls->conf, "REFER", extra, 0);
            end_call(c, IMS_CALL_END_LOCAL);
        } else {
            Call *conf = calls->conf;

            send_in_dialog(conf, "BYE", NULL, NULL);
            end_call(conf, IMS_CALL_END_LOCAL);
        }
        return TRUE;
    }
    if (!c->incoming && !c->confirmed) {
        /* the call ends with the 487 to our INVITE, or a 2xx we then BYE */
        if (!c->cancelled)
            send_cancel(c);
        return TRUE;
    }
    send_in_dialog(c, "BYE", NULL, NULL);
    end_call(c, IMS_CALL_END_LOCAL);
    return TRUE;
}

gboolean ims_calls_hold(ImsCalls *calls, guint id, gboolean hold,
                        ImsCallsDoneFunc done, gpointer user_data, GError **error)
{
    Call *c = find_id(calls, id);

    if (c && party(c))
        c = calls->conf;                /* the conference is held, not a party */
    if (!c || c->state != (hold ? IMS_CALL_ACTIVE : IMS_CALL_HELD) || !c->confirmed) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_NOT_FOUND, "no %s call %u",
                    hold ? "active" : "held", id);
        return FALSE;
    }
    if (c->reinvite_branch) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_BUSY, "call %u: a request is in flight", id);
        return FALSE;
    }
    if (!hold && find_state(calls, IMS_CALL_ACTIVE)) {
        /* two calls with the audio at once */
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_BUSY, "hold or end the active call first");
        return FALSE;
    }
    if (!send_reinvite(c, hold)) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_FAILED, "call %u: re-INVITE not sent", id);
        return FALSE;
    }
    c->op_done = done;
    c->op_data = user_data;
    return TRUE;
}

typedef struct {
    guint next;                        /* the call to take, 0: none */
    gboolean answer;                   /* next waits for an answer, else is held */
    ImsCallsDoneFunc done;
    gpointer user_data;
} Swap;

static void swap_finish(ImsCalls *calls, Swap *sw, gboolean ok)
{
    if (sw->done)
        sw->done(calls, ok, sw->user_data);
    g_free(sw);
}

static void swap_resumed(ImsCalls *calls, gboolean ok, gpointer data)
{
    swap_finish(calls, data, ok);
}

/* the second half: take the waiting call or the held one */
static void swap_take(ImsCalls *calls, Swap *sw)
{
    Call *n;

    if (!sw->next) {
        swap_finish(calls, sw, TRUE);
        return;
    }
    n = find_id(calls, sw->next);
    if (!n) {
        swap_finish(calls, sw, FALSE);  /* it ended meanwhile */
        return;
    }
    if (sw->answer) {
        swap_finish(calls, sw, ims_calls_answer(calls, n->id, NULL));
        return;
    }
    if (!ims_calls_hold(calls, n->id, FALSE, swap_resumed, sw, NULL))
        swap_finish(calls, sw, FALSE);
}

static void swap_held(ImsCalls *calls, gboolean ok, gpointer data)
{
    if (!ok)
        swap_finish(calls, data, FALSE);
    else
        swap_take(calls, data);
}

gboolean ims_calls_swap(ImsCalls *calls, gboolean hangup_active,
                        ImsCallsDoneFunc done, gpointer user_data, GError **error)
{
    Call *a = find_state(calls, IMS_CALL_ACTIVE);
    Call *h = find_state(calls, IMS_CALL_HELD);
    Call *w = find_state(calls, IMS_CALL_WAITING);
    Swap *sw;

    if (!w)
        w = find_state(calls, IMS_CALL_INCOMING);
    if (!a && !h && !w) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_NOT_FOUND, "no call to swap");
        return FALSE;
    }
    if (a && !hangup_active && (a->reinvite_branch || !a->confirmed)) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_BUSY, "call %u: a request is in flight",
                    a->id);
        return FALSE;
    }
    sw = g_new0(Swap, 1);
    sw->next = w ? w->id : h ? h->id : 0;
    sw->answer = w != NULL;
    sw->done = done;
    sw->user_data = user_data;
    if (!a) {
        swap_take(calls, sw);
        return TRUE;
    }
    if (hangup_active) {
        if (party(a) && calls->conf) {
            /* every active call: the whole conference */
            Call *conf = calls->conf;

            send_in_dialog(conf, "BYE", NULL, NULL);
            end_call(conf, IMS_CALL_END_LOCAL);
        } else {
            ims_calls_hangup(calls, a->id, IMS_CALL_HANGUP_TERMINATE, NULL);
        }
        swap_take(calls, sw);
        return TRUE;
    }
    if (!ims_calls_hold(calls, a->id, TRUE, swap_held, sw, error)) {
        g_free(sw);
        return FALSE;
    }
    return TRUE;
}

/* the conference's own dialog: an INVITE to the factory */
static gboolean merge_focus(ImsCalls *calls)
{
    ImsReg *reg = calls->reg;
    g_autofree char *factory = g_strdup(calls->factory ? calls->factory :
                                        ims_reg_conf_factory(reg));
    g_autofree char *tag = ims_random_token(6), *cid = ims_random_token(12);
    g_autofree char *sdp = NULL, *route = NULL, *extra = NULL, *msg = NULL;
    GError *e = NULL;
    Call *c;

    if (!factory)
        return FALSE;                   /* no SIM read yet */
    c = g_new0(Call, 1);
    c->calls = calls;
    c->id = free_id(calls);
    c->is_conf = TRUE;
    c->state = IMS_CALL_DIALING;
    c->media = ims_media_new(ims_reg_vip(reg), &e);
    if (!c->media) {
        g_warning("conference: media: %s", e ? e->message : "?");
        g_clear_error(&e);
        call_free(c);
        return FALSE;
    }
    c->call_id = g_strdup_printf("%s@%s", cid, ims_reg_vip(reg));
    c->from_hdr = g_strdup_printf("<%s>;tag=%s", ims_reg_public_uri(reg), tag);
    c->to_hdr = g_strdup_printf("<%s>", factory);
    c->request_uri = g_strdup(factory);
    c->remote_target = g_strdup(factory);
    c->invite_branch = ims_random_token(8);
    c->invite_cseq = c->local_cseq = 1;
    c->sdp_id = (guint64)g_get_real_time();
    sdp = ims_sdp_offer(ims_reg_vip(reg), ims_media_port(c->media), c->sdp_id, 0);
    route = ims_reg_route(reg);
    extra = g_strdup_printf("P-Preferred-Identity: <%s>\r\n"
                            "Accept-Contact: *;+g.3gpp.icsi-ref=\"%s\"\r\n"
                            "P-Preferred-Service: %s\r\n"
                            "Supported: 100rel, replaces\r\n"
                            "Allow: %s\r\n",
                            ims_reg_public_uri(reg), MMTEL_ICSI, MMTEL_SERVICE,
                            CALL_ALLOW);
    msg = build_request(c, "INVITE", factory, c->invite_cseq, c->invite_branch, route,
                        extra, sdp);
    if (!ims_reg_send(reg, msg, &e)) {
        g_warning("conference: INVITE: %s", e->message);
        g_error_free(e);
        call_free(c);
        return FALSE;
    }
    calls->calls = g_list_append(calls->calls, c);
    calls->conf = c;
    start_timer_b(c);
    g_message("conference: INVITE to %s", factory);
    return TRUE;
}

static void merge_go(ImsCalls *calls);

static void merge_step(ImsCalls *calls, gboolean ok, gpointer data)
{
    (void)data;
    if (!calls->merge)
        return;
    if (!ok)
        merge_finish(calls, FALSE);
    else
        merge_go(calls);
}

/* one step at a time: no call active but the conference, then the focus,
 * then the REFERs */
static void merge_go(ImsCalls *calls)
{
    Merge *m = calls->merge;
    Call *conf = calls->conf;

    for (guint i = 0; i < m->ids->len; i++) {
        Call *c = find_id(calls, g_array_index(m->ids, guint, i));

        if (!c) {
            merge_finish(calls, FALSE);
            return;
        }
        if (c->state == IMS_CALL_ACTIVE) {
            if (!ims_calls_hold(calls, c->id, TRUE, merge_step, NULL, NULL))
                merge_finish(calls, FALSE);
            else
                m->held = c->id;
            return;
        }
    }
    if (!conf) {
        if (!merge_focus(calls))
            merge_finish(calls, FALSE);
        else if (calls->conf)
            m->focus = calls->conf->id;
        return;                         /* conf_up() goes on */
    }
    if (conf->state == IMS_CALL_HELD) {
        if (!ims_calls_hold(calls, conf->id, FALSE, merge_step, NULL, NULL))
            merge_finish(calls, FALSE);
        return;
    }
    if (conf->state != IMS_CALL_ACTIVE)
        return;                         /* still being set up */
    for (guint i = 0; i < m->ids->len; i++) {
        Call *p = find_id(calls, g_array_index(m->ids, guint, i));

        if (!merge_refer(calls, p))
            m->failed = TRUE;
    }
    if (!m->pending)
        merge_finish(calls, FALSE);
}

gboolean ims_calls_conference(ImsCalls *calls, ImsCallsDoneFunc done,
                              gpointer user_data, GError **error)
{
    GArray *ids = g_array_new(FALSE, FALSE, sizeof(guint));

    for (GList *l = calls->calls; l; l = l->next) {
        Call *c = l->data;

        if (c->is_conf || party(c))
            continue;
        if ((c->state != IMS_CALL_ACTIVE && c->state != IMS_CALL_HELD) || !c->confirmed ||
            c->reinvite_branch) {
            g_set_error(error, G_IO_ERROR, G_IO_ERROR_BUSY, "call %u is not ready", c->id);
            g_array_free(ids, TRUE);
            return FALSE;
        }
        g_array_append_val(ids, c->id);
    }
    if (calls->merge || (calls->conf && (calls->conf->reinvite_branch ||
                                         (calls->conf->state != IMS_CALL_ACTIVE &&
                                          calls->conf->state != IMS_CALL_HELD))) ||
        ids->len != (calls->conf ? 1u : 2u)) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_NOT_FOUND, "no two calls to merge");
        g_array_free(ids, TRUE);
        return FALSE;
    }
    calls->merge = g_new0(Merge, 1);
    calls->merge->ids = ids;
    calls->merge->done = done;
    calls->merge->user_data = user_data;
    merge_go(calls);
    return TRUE;
}

void ims_calls_set_remote_hold_handler(ImsCalls *calls, ImsCallsRemoteHoldFunc func,
                                       gpointer user_data)
{
    calls->remote_hold = func;
    calls->remote_hold_data = user_data;
}

void ims_calls_set_conference_factory(ImsCalls *calls, const char *uri)
{
    g_free(calls->factory);
    calls->factory = uri && *uri ? g_strdup(uri) : NULL;
}

void ims_calls_drop_all(ImsCalls *calls)
{
    while (calls->calls)
        end_call(calls->calls->data, IMS_CALL_END_ERROR);
}

static Call *active_call(ImsCalls *calls)
{
    for (GList *l = calls->calls; l; l = l->next) {
        Call *c = l->data;

        if (c->state == IMS_CALL_ACTIVE && c->media_on)
            return c;
    }
    return NULL;
}

static gboolean dtmf_step(gpointer data)
{
    ImsCalls *calls = data;
    Call *c = active_call(calls);

    calls->dtmf_timer = 0;
    if (!c) {
        /* the call went with a key down: its RTP event went with the
         * media, but the local tone would keep sounding */
        if (calls->dtmf_down)
            ims_tones_dtmf(0, FALSE);
        g_string_truncate(calls->dtmf_queue, 0);
        calls->dtmf_down = FALSE;
        return G_SOURCE_REMOVE;
    }
    if (calls->dtmf_down) {
        ims_media_dtmf(c->media, 0, FALSE);
        ims_tones_dtmf(0, FALSE);
        calls->dtmf_down = FALSE;
        if (calls->dtmf_queue->len)
            calls->dtmf_timer = g_timeout_add(DTMF_GAP_MS, dtmf_step, calls);
        return G_SOURCE_REMOVE;
    }
    while (calls->dtmf_queue->len) {
        char key = calls->dtmf_queue->str[0];

        g_string_erase(calls->dtmf_queue, 0, 1);
        if (ims_media_dtmf(c->media, key, TRUE)) {
            g_message("call %u: DTMF %c", c->id, key);
            ims_tones_dtmf(key, TRUE);
            calls->dtmf_down = TRUE;
            calls->dtmf_timer = g_timeout_add(DTMF_TONE_MS, dtmf_step, calls);
            break;
        }
    }
    return G_SOURCE_REMOVE;
}

gboolean ims_calls_send_tones(ImsCalls *calls, const char *tones, GError **error)
{
    if (!active_call(calls)) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_NOT_FOUND, "no active call");
        return FALSE;
    }
    for (const char *p = tones; *p; p++)
        if (strchr("0123456789*#ABCDabcd", *p))
            g_string_append_c(calls->dtmf_queue, *p);
    if (!calls->dtmf_timer && !calls->dtmf_down)
        dtmf_step(calls);
    return TRUE;
}

GVariant *ims_calls_list(ImsCalls *calls)
{
    GVariantBuilder b;

    g_variant_builder_init(&b, G_VARIANT_TYPE("a(usbssb)"));
    for (GList *l = calls->calls; l; l = l->next) {
        Call *c = l->data;

        if (c->is_conf)
            continue;
        g_variant_builder_add(&b, "(usbssb)", c->id, ims_call_state_name(c->state),
                              c->incoming, c->number ? c->number : "",
                              c->name ? c->name : "", party(c));
    }
    return g_variant_builder_end(&b);
}
