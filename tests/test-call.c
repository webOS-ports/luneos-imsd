/*
 * Call handling (call.c) against a fake registration and fake media: what
 * goes out on the wire, what the call's state does, and when the media
 * pipeline is started
 *
 * Copyright (C) 2026 Herman van Hazendonk <github.com@herrie.org>
 * SPDX-License-Identifier: Apache-2.0
 */
#include "imsd.h"

#include <osipparser2/osip_parser.h>
#include <string.h>

/* ------------------------------------------------------------- fakes */

struct _ImsReg { int unused; };
struct _ImsMedia { int unused; };

static struct _ImsReg fake_reg;
static struct _ImsMedia fake_media;
static ImsRegSipFunc sip_cb;
static gpointer sip_data;
static GPtrArray *sent;           /* requests and responses, in order */
/* ids in the last list changed() reported; a Disconnected for a call no
 * longer in it reaches oFono after the call vanished from CallsChanged,
 * and oFono has already taken that as a dropped call */
static GArray *listed;
static guint disc_unlisted;
static GString *events;           /* "state:<s> " and "media-start " in order */
static guint media_starts;
static guint16 media_port;          /* the far end's, as media last started */
static guint media_stops;

const char *ims_reg_vip(ImsReg *r) { (void)r; return "10.0.0.2"; }
guint16 ims_reg_port_us(ImsReg *r) { (void)r; return 5060; }
const char *ims_reg_domain(ImsReg *r) { (void)r; return "ims.example.org"; }
const char *ims_reg_conf_factory(ImsReg *r) { (void)r; return "sip:conference@conference.ims.example.org"; }
char *ims_reg_pani(ImsReg *r) { (void)r; return g_strdup("IEEE-802.11"); }
const char *ims_reg_public_uri(ImsReg *r) { (void)r; return "sip:me@ims.example.org"; }
char *ims_reg_contact(ImsReg *r) { (void)r; return g_strdup("<sip:me@10.0.0.2:5060>"); }
char *ims_reg_route(ImsReg *r) { (void)r; return g_strdup("<sip:10.0.0.1:5060;lr>"); }
char *ims_reg_sec_agree_headers(ImsReg *r) { (void)r; return g_strdup(""); }
ImsRegState ims_reg_state(ImsReg *r) { (void)r; return IMS_REG_REGISTERED; }
gboolean ims_reg_voice(ImsReg *r) { (void)r; return TRUE; }

void ims_reg_set_sip_handler(ImsReg *r, ImsRegSipFunc cb, gpointer data)
{
    (void)r;
    sip_cb = cb;
    sip_data = data;
}

gboolean ims_reg_send(ImsReg *r, const char *msg, GError **error)
{
    (void)r; (void)error;
    g_ptr_array_add(sent, g_strdup(msg));
    return TRUE;
}

gboolean ims_reg_reply(ImsReg *r, ImsTpKind kind, const char *peer, guint16 pport,
                       guint16 lport, const char *msg, GError **error)
{
    (void)r; (void)kind; (void)peer; (void)pport; (void)lport; (void)error;
    g_ptr_array_add(sent, g_strdup(msg));
    return TRUE;
}

static guint flow_failures;

void ims_reg_flow_failed(ImsReg *r, const char *why)
{
    (void)r; (void)why;
    flow_failures++;
}

ImsMedia *ims_media_new(const char *vip, GError **error)
{
    (void)vip; (void)error;
    return &fake_media;
}

guint16 ims_media_port(ImsMedia *m) { (void)m; return 40000; }

gboolean ims_media_start(ImsMedia *m, const ImsSdpMedia *remote, GError **error)
{
    (void)m; (void)error;
    media_starts++;
    media_port = remote->port;
    g_string_append(events, "media-start ");
    return TRUE;
}

gboolean ims_media_dtmf(ImsMedia *m, char key, gboolean start)
{
    (void)m; (void)key; (void)start;
    return TRUE;
}

void ims_media_stop(ImsMedia *m)
{
    (void)m;
    media_stops++;
    g_string_append(events, "media-stop ");
}
void ims_media_free(ImsMedia *m) { (void)m; }

/* the local tones (tones.c) play through GStreamer: their state here */
static gboolean ringback_playing;
static char keypad_key;            /* the keypad tone sounding, 0: none */

void ims_tones_ringback(gboolean on) { ringback_playing = on; }
void ims_tones_dtmf(char key, gboolean start) { keypad_key = start ? key : 0; }
void ims_tones_stop(void) { ringback_playing = FALSE; keypad_key = 0; }
void ims_audiod_report(const char *lines_json) { (void)lines_json; }

/* --------------------------------------------------------- the calls */

static void changed(ImsCalls *calls, gpointer data)
{
    GVariant *list = ims_calls_list(calls);
    GVariantIter it;
    guint id;
    const char *state, *number, *name;
    gboolean incoming;

    (void)data;
    g_array_set_size(listed, 0);
    g_variant_iter_init(&it, list);
    while (g_variant_iter_next(&it, "(u&sb&s&sb)", &id, &state, &incoming, &number, &name, NULL)) {
        g_string_append_printf(events, "state:%s ", state);
        g_array_append_val(listed, id);
    }
    g_variant_unref(g_variant_ref_sink(list));
}

static void disconnected(ImsCalls *calls, guint id, ImsCallEnd why, gpointer data)
{
    gboolean was_listed = FALSE;

    (void)calls; (void)data;
    for (guint i = 0; i < listed->len; i++)
        if (g_array_index(listed, guint, i) == id)
            was_listed = TRUE;
    if (!was_listed)
        disc_unlisted++;
    g_string_append_printf(events, "disc:%u:%s ", id, why == IMS_CALL_END_LOCAL ? "local" :
                           why == IMS_CALL_END_REMOTE ? "remote" : "error");
}

static ImsCalls *setup(void)
{
    sent = g_ptr_array_new_with_free_func(g_free);
    events = g_string_new(NULL);
    listed = g_array_new(FALSE, FALSE, sizeof(guint));
    disc_unlisted = 0;
    flow_failures = 0;
    media_starts = 0;
    media_stops = 0;
    ringback_playing = FALSE;
    keypad_key = 0;
    return ims_calls_new(&fake_reg, changed, disconnected, NULL, NULL);
}

static void teardown(ImsCalls *calls)
{
    ims_calls_free(calls);
    g_assert_cmpuint(disc_unlisted, ==, 0);
    g_array_free(listed, TRUE);
    g_ptr_array_free(sent, TRUE);
    g_string_free(events, TRUE);
}

/* hand a SIP message to the call module as the transport would */
static void feed(const char *text)
{
    osip_message_t *msg = NULL;

    g_assert_cmpint(osip_message_init(&msg), ==, 0);
    g_assert_cmpint(osip_message_parse(msg, text, strlen(text)), ==, 0);
    sip_cb(&fake_reg, msg, IMS_TP_TCP, "10.0.0.1", 5060, 5060, sip_data);
    osip_message_free(msg);
}

static const char *last_sent(void)
{
    g_assert_cmpuint(sent->len, >, 0);
    return g_ptr_array_index(sent, sent->len - 1);
}

/* a header's value from a message we sent */
static char *sent_header(const char *msg, const char *name)
{
    g_autofree char *key = g_strdup_printf("\r\n%s: ", name);
    const char *p = strstr(msg, key), *e;

    g_assert_nonnull(p);
    p += strlen(key);
    e = strstr(p, "\r\n");
    return g_strndup(p, e - p);
}

static char *sdp(guint16 port, const char *dir)
{
    return g_strdup_printf("v=0\r\no=- 1 1 IN IP4 10.9.9.9\r\ns=-\r\nc=IN IP4 10.9.9.9\r\n"
                           "t=0 0\r\nm=audio %u RTP/AVP 97 100\r\n"
                           "a=rtpmap:97 AMR-WB/16000\r\na=fmtp:97 octet-align=1\r\n"
                           "a=rtpmap:100 telephone-event/16000\r\na=%s\r\n", port, dir);
}

/* a response to our INVITE, from the far end's dialog (To-tag "far") */
static char *invite_response(const char *invite, int code, const char *reason,
                             const char *extra, const char *body)
{
    g_autofree char *via = sent_header(invite, "Via");
    g_autofree char *from = sent_header(invite, "From");
    g_autofree char *to = sent_header(invite, "To");
    g_autofree char *cid = sent_header(invite, "Call-ID");
    g_autofree char *cseq = sent_header(invite, "CSeq");

    return g_strdup_printf("SIP/2.0 %d %s\r\nVia: %s\r\nFrom: %s\r\nTo: %s;tag=far\r\n"
                           "Call-ID: %s\r\nCSeq: %s\r\n"
                           "Contact: <sip:far@10.0.0.1:5060>\r\n%s"
                           "%s"
                           "Content-Length: %zu\r\n\r\n%s",
                           code, reason, via, from, to, cid, cseq, extra ? extra : "",
                           body ? "Content-Type: application/sdp\r\n" : "",
                           body ? strlen(body) : 0, body ? body : "");
}

/* a final response to a request we sent inside a dialog: To as it was */
static char *response_to(const char *req, int code, const char *reason, const char *body)
{
    g_autofree char *via = sent_header(req, "Via");
    g_autofree char *from = sent_header(req, "From");
    g_autofree char *to = sent_header(req, "To");
    g_autofree char *cid = sent_header(req, "Call-ID");
    g_autofree char *cseq = sent_header(req, "CSeq");

    return g_strdup_printf("SIP/2.0 %d %s\r\nVia: %s\r\nFrom: %s\r\nTo: %s\r\n"
                           "Call-ID: %s\r\nCSeq: %s\r\n"
                           "Contact: <sip:far@10.0.0.1:5060>\r\n"
                           "%s"
                           "Content-Length: %zu\r\n\r\n%s",
                           code, reason, via, from, to, cid, cseq,
                           body ? "Content-Type: application/sdp\r\n" : "",
                           body ? strlen(body) : 0, body ? body : "");
}

/* an outgoing call through early media (a reliable 183) to its 200 OK */
static void dial_to_answer(ImsCalls *calls, guint16 early_port, guint16 answer_port)
{
    g_autofree char *invite = NULL, *early = NULL, *ok = NULL;
    g_autofree char *s183 = sdp(early_port, "sendrecv"), *s200 = sdp(answer_port, "sendrecv");

    g_assert_cmpuint(ims_calls_dial(calls, "+31600000000", NULL), ==, 1);
    invite = g_strdup(last_sent());
    g_assert_true(g_str_has_prefix(invite, "INVITE tel:+31600000000 "));

    early = invite_response(invite, 183, "Session Progress",
                            "Require: 100rel\r\nRSeq: 1\r\n", s183);
    feed(early);
    g_assert_cmpuint(media_starts, ==, 1);          /* early media */
    g_assert_true(g_str_has_prefix(last_sent(), "PRACK "));

    ok = invite_response(invite, 200, "OK", NULL, s200);
    feed(ok);
    g_assert_true(g_str_has_prefix(last_sent(), "ACK "));
}

/* The answer's SDP is the early media's: the pipeline keeps running. A
 * restart dropped over a second of audio at every answer. */
static void test_early_media_runs_on(void)
{
    ImsCalls *calls = setup();

    dial_to_answer(calls, 30000, 30000);
    g_assert_cmpuint(media_starts, ==, 1);
    g_assert_nonnull(strstr(events->str, "state:active"));
    teardown(calls);
}

/* The answer moved the media: restarted, and only after the call is
 * reported active, so its start time is the answer's. */
static void test_answer_reported_before_media(void)
{
    ImsCalls *calls = setup();
    const char *active, *restart;

    dial_to_answer(calls, 30000, 30002);
    g_assert_cmpuint(media_starts, ==, 2);
    active = strstr(events->str, "state:active");
    g_assert_nonnull(active);
    restart = strstr(strstr(events->str, "media-start") + 1, "media-start");
    g_assert_nonnull(restart);
    g_assert_true(active < restart);
    teardown(calls);
}

/* an incoming call, answered */
static void incoming_answered(ImsCalls *calls)
{
    g_autofree char *offer = sdp(30000, "sendrecv");
    g_autofree char *invite = g_strdup_printf(
        "INVITE sip:me@10.0.0.2:5060 SIP/2.0\r\n"
        "Via: SIP/2.0/TCP 10.0.0.1:5060;branch=z9hG4bKin1\r\n"
        "From: <sip:+31611111111@ims.example.org>;tag=far\r\n"
        "To: <sip:me@ims.example.org>\r\nCall-ID: in1@far\r\nCSeq: 1 INVITE\r\n"
        "Contact: <sip:far@10.0.0.1:5060>\r\nContent-Type: application/sdp\r\n"
        "Content-Length: %zu\r\n\r\n%s", strlen(offer), offer);

    feed(invite);
    g_assert_nonnull(strstr(events->str, "state:incoming"));
    g_assert_cmpuint(media_starts, ==, 0);
    g_assert_true(ims_calls_answer(calls, 1, NULL));
    g_assert_true(g_str_has_prefix(last_sent(), "SIP/2.0 200 "));
    feed("ACK sip:me@10.0.0.2:5060 SIP/2.0\r\n"
         "Via: SIP/2.0/TCP 10.0.0.1:5060;branch=z9hG4bKin2\r\n"
         "From: <sip:+31611111111@ims.example.org>;tag=far\r\n"
         "To: <sip:me@ims.example.org>;tag=x\r\nCall-ID: in1@far\r\nCSeq: 1 ACK\r\n"
         "Content-Length: 0\r\n\r\n");
}

static void test_incoming_answer_reported_before_media(void)
{
    ImsCalls *calls = setup();
    const char *active;

    incoming_answered(calls);
    g_assert_cmpuint(media_starts, ==, 1);
    active = strstr(events->str, "state:active");
    g_assert_nonnull(active);
    g_assert_true(active < strstr(events->str, "media-start"));
    teardown(calls);
}

/* the INVITE again over UDP (the P-CSCF heard nothing from us): it gets
 * our last response again, never a 200 as if it were a re-INVITE; after
 * the answer, the 200 again */
static void test_incoming_retransmission(void)
{
    ImsCalls *calls = setup();
    g_autofree char *offer = sdp(30000, "sendrecv");
    g_autofree char *invite = g_strdup_printf(
        "INVITE sip:me@10.0.0.2:5060 SIP/2.0\r\n"
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bKre1\r\n"
        "From: <sip:+31611111111@ims.example.org>;tag=far\r\n"
        "To: <sip:me@ims.example.org>\r\nCall-ID: re1@far\r\nCSeq: 7 INVITE\r\n"
        "Contact: <sip:far@10.0.0.1:5060>\r\nContent-Type: application/sdp\r\n"
        "Content-Length: %zu\r\n\r\n%s", strlen(offer), offer);
    g_autofree char *ringing = NULL, *ok = NULL;
    guint n;

    feed(invite);
    ringing = g_strdup(last_sent());
    g_assert_true(g_str_has_prefix(ringing, "SIP/2.0 180 "));
    n = sent->len;
    feed(invite);
    g_assert_cmpuint(sent->len, ==, n + 1);
    g_assert_cmpstr(last_sent(), ==, ringing);
    g_assert_true(ims_calls_answer(calls, 1, NULL));
    ok = g_strdup(last_sent());
    g_assert_true(g_str_has_prefix(ok, "SIP/2.0 200 "));
    g_assert_nonnull(strstr(ok, ";tag="));
    feed(invite);
    g_assert_cmpstr(last_sent(), ==, ok);
    teardown(calls);
}

/* the far end holds the call: a re-INVITE with sendonly is answered
 * recvonly (RFC 3264 6.1), and the unchanged media keeps running */
static void test_remote_hold_answered_recvonly(void)
{
    ImsCalls *calls = setup();
    g_autofree char *held = sdp(30000, "sendonly");
    g_autofree char *reinvite = g_strdup_printf(
        "INVITE sip:me@10.0.0.2:5060 SIP/2.0\r\n"
        "Via: SIP/2.0/TCP 10.0.0.1:5060;branch=z9hG4bKin3\r\n"
        "From: <sip:+31611111111@ims.example.org>;tag=far\r\n"
        "To: <sip:me@ims.example.org>;tag=x\r\nCall-ID: in1@far\r\nCSeq: 2 INVITE\r\n"
        "Contact: <sip:far@10.0.0.1:5060>\r\nContent-Type: application/sdp\r\n"
        "Content-Length: %zu\r\n\r\n%s", strlen(held), held);

    incoming_answered(calls);
    feed(reinvite);
    g_assert_true(g_str_has_prefix(last_sent(), "SIP/2.0 200 "));
    g_assert_nonnull(strstr(last_sent(), "a=recvonly\r\n"));
    g_assert_null(strstr(last_sent(), "a=sendrecv"));
    g_assert_cmpuint(media_starts, ==, 1);
    teardown(calls);
}

/* the sargo's hold on the A3 (2026-12-01): a=sendonly at session level,
 * before the m= line. imsd answered sendrecv, and the network sent ACK and
 * then BYE. It is answered recvonly (inactive for inactive) now, the call
 * stays, and resuming at session level is answered sendrecv again. */
static char *session_reinvite(guint cseq, const char *dir)
{
    g_autofree char *body = g_strdup_printf(
        "v=0\r\no=- 1 2 IN IP4 10.9.9.9\r\ns=-\r\nc=IN IP4 10.9.9.9\r\nt=0 0\r\n"
        "a=%s\r\nm=audio 30000 RTP/AVP 97 100\r\n"
        "a=rtpmap:97 AMR-WB/16000\r\na=fmtp:97 octet-align=1\r\n"
        "a=rtpmap:100 telephone-event/16000\r\n", dir);

    return g_strdup_printf(
        "INVITE sip:me@10.0.0.2:5060 SIP/2.0\r\n"
        "Via: SIP/2.0/TCP 10.0.0.1:5060;branch=z9hG4bKse%u\r\n"
        "From: <sip:+31611111111@ims.example.org>;tag=far\r\n"
        "To: <sip:me@ims.example.org>;tag=x\r\nCall-ID: in1@far\r\nCSeq: %u INVITE\r\n"
        "Contact: <sip:far@10.0.0.1:5060>\r\nContent-Type: application/sdp\r\n"
        "Content-Length: %zu\r\n\r\n%s", cseq, cseq, strlen(body), body);
}

static void test_remote_hold_session_level(void)
{
    static const struct { const char *offer, *answer; } t[] = {
        { "sendonly", "recvonly" }, { "sendrecv", "sendrecv" },
        { "inactive", "inactive" }, { "recvonly", "sendonly" },
    };
    ImsCalls *calls = setup();

    incoming_answered(calls);
    for (guint i = 0; i < G_N_ELEMENTS(t); i++) {
        g_autofree char *msg = session_reinvite(2 + i, t[i].offer);
        g_autofree char *want = g_strdup_printf("a=%s\r\n", t[i].answer);

        feed(msg);
        g_assert_true(g_str_has_prefix(last_sent(), "SIP/2.0 200 "));
        if (!strstr(last_sent(), want))
            g_error("offer %s: want %s in\n%s", t[i].offer, t[i].answer, last_sent());
    }
    g_assert_null(strstr(events->str, "state:held"));
    {
        GVariant *list = g_variant_ref_sink(ims_calls_list(calls));

        g_assert_cmpuint(g_variant_n_children(list), ==, 1);   /* still up */
        g_variant_unref(list);
    }
    teardown(calls);
}

/* ------------------------------------------------------------- hold */

static int done_ok = -1;           /* -1: not called; else the result */

static void op_done(ImsCalls *calls, gboolean ok, gpointer data)
{
    (void)calls; (void)data;
    done_ok = ok;
}

/* a re-INVITE from the far end in the incoming call's dialog */
static char *far_reinvite(guint cseq, const char *dir)
{
    g_autofree char *body = sdp(30000, dir);

    return g_strdup_printf(
        "INVITE sip:me@10.0.0.2:5060 SIP/2.0\r\n"
        "Via: SIP/2.0/TCP 10.0.0.1:5060;branch=z9hG4bKre%u\r\n"
        "From: <sip:+31611111111@ims.example.org>;tag=far\r\n"
        "To: <sip:me@ims.example.org>;tag=x\r\nCall-ID: in1@far\r\nCSeq: %u INVITE\r\n"
        "Contact: <sip:far@10.0.0.1:5060>\r\nContent-Type: application/sdp\r\n"
        "Content-Length: %zu\r\n\r\n%s", cseq, cseq, strlen(body), body);
}

/* hold: a re-INVITE in the dialog with sendonly; the 2xx is ACKed with the
 * re-INVITE's CSeq, the call is held and its media stopped. Resume:
 * sendrecv, active again, media started again. */
static void test_hold_and_resume(void)
{
    ImsCalls *calls = setup();
    g_autofree char *reinvite = NULL, *ok = NULL, *resume = NULL, *ok2 = NULL;
    g_autofree char *cseq = NULL, *ackcseq = NULL;
    g_autofree char *far_recvonly = sdp(30000, "recvonly"), *far_sendrecv = sdp(30000, "sendrecv");

    incoming_answered(calls);
    g_assert_cmpuint(media_starts, ==, 1);
    done_ok = -1;
    g_assert_true(ims_calls_hold(calls, 1, TRUE, op_done, NULL, NULL));
    reinvite = g_strdup(last_sent());
    g_assert_true(g_str_has_prefix(reinvite, "INVITE sip:far@10.0.0.1:5060 SIP/2.0\r\n"));
    g_assert_nonnull(strstr(reinvite, "a=sendonly\r\n"));
    g_assert_nonnull(strstr(reinvite, "\r\nTo: <sip:+31611111111@ims.example.org>;tag=far\r\n"));
    cseq = sent_header(reinvite, "CSeq");
    g_assert_cmpstr(cseq, ==, "1 INVITE");
    /* nothing changes before the answer */
    g_assert_cmpint(done_ok, ==, -1);
    g_assert_cmpuint(media_stops, ==, 0);
    /* a second request on the call meanwhile is refused */
    g_assert_false(ims_calls_hold(calls, 1, TRUE, NULL, NULL, NULL));

    ok = response_to(reinvite, 200, "OK", far_recvonly);
    feed(ok);
    g_assert_true(g_str_has_prefix(last_sent(), "ACK sip:far@10.0.0.1:5060 "));
    ackcseq = sent_header(last_sent(), "CSeq");
    g_assert_cmpstr(ackcseq, ==, "1 ACK");
    g_assert_cmpint(done_ok, ==, 1);
    g_assert_cmpuint(media_stops, ==, 1);
    g_assert_nonnull(strstr(events->str, "state:held"));
    /* DTMF needs an active call */
    g_assert_false(ims_calls_send_tones(calls, "1", NULL));

    done_ok = -1;
    g_assert_true(ims_calls_hold(calls, 1, FALSE, op_done, NULL, NULL));
    resume = g_strdup(last_sent());
    g_assert_nonnull(strstr(resume, "a=sendrecv\r\n"));
    g_clear_pointer(&cseq, g_free);
    cseq = sent_header(resume, "CSeq");
    g_assert_cmpstr(cseq, ==, "2 INVITE");
    ok2 = response_to(resume, 200, "OK", far_sendrecv);
    feed(ok2);
    g_assert_cmpint(done_ok, ==, 1);
    g_assert_cmpuint(media_starts, ==, 2);
    g_assert_true(g_str_has_suffix(events->str, "state:active media-start "));
    teardown(calls);
}

static void feed_free(char *msg);

/* a re-INVITE from the far end without SDP: it asks for our offer */
static char *far_reinvite_no_sdp(guint cseq)
{
    return g_strdup_printf(
        "INVITE sip:me@10.0.0.2:5060 SIP/2.0\r\n"
        "Via: SIP/2.0/TCP 10.0.0.1:5060;branch=z9hG4bKns%u\r\n"
        "From: <sip:+31611111111@ims.example.org>;tag=far\r\n"
        "To: <sip:me@ims.example.org>;tag=x\r\nCall-ID: in1@far\r\nCSeq: %u INVITE\r\n"
        "Contact: <sip:far@10.0.0.1:5060>\r\nSession-Expires: 7200;refresher=uac\r\n"
        "Content-Length: 0\r\n\r\n", cseq, cseq);
}

/* the far end's ACK to our 200, with its answer when given */
static char *far_ack(guint cseq, const char *body)
{
    return g_strdup_printf(
        "ACK sip:me@10.0.0.2:5060 SIP/2.0\r\n"
        "Via: SIP/2.0/TCP 10.0.0.1:5060;branch=z9hG4bKack%u\r\n"
        "From: <sip:+31611111111@ims.example.org>;tag=far\r\n"
        "To: <sip:me@ims.example.org>;tag=x\r\nCall-ID: in1@far\r\nCSeq: %u ACK\r\n"
        "%sContent-Length: %zu\r\n\r\n%s", cseq, cseq,
        body ? "Content-Type: application/sdp\r\n" : "", body ? strlen(body) : 0,
        body ? body : "");
}

/* Odido, 2026-12-08: a call held, a second one dialled, and the network
 * sent a re-INVITE without SDP on the held call. imsd's 200 had no SDP
 * either, and the network ended the held call with a BYE. The 200 carries
 * our offer, still holding the call; the answer in the ACK is taken. */
static void test_reinvite_without_offer_held(void)
{
    ImsCalls *calls = setup();
    g_autofree char *reinvite = NULL, *ok = NULL;
    g_autofree char *far_recvonly = sdp(30000, "recvonly");
    g_autofree char *far_moved = sdp(30010, "recvonly");

    incoming_answered(calls);
    g_assert_true(ims_calls_hold(calls, 1, TRUE, NULL, NULL, NULL));
    reinvite = g_strdup(last_sent());
    ok = response_to(reinvite, 200, "OK", far_recvonly);
    feed(ok);
    g_assert_nonnull(strstr(events->str, "state:held"));
    g_string_truncate(events, 0);

    feed_free(far_reinvite_no_sdp(2));
    g_assert_true(g_str_has_prefix(last_sent(), "SIP/2.0 200 "));
    g_assert_nonnull(strstr(last_sent(), "Content-Type: application/sdp\r\n"));
    g_assert_nonnull(strstr(last_sent(), "m=audio 40000 "));
    g_assert_nonnull(strstr(last_sent(), "a=sendonly\r\n"));
    g_assert_null(strstr(last_sent(), "a=sendrecv"));

    /* the answer: taken, the call stays held, nothing started or ended */
    feed_free(far_ack(2, far_moved));
    g_assert_cmpstr(events->str, ==, "");
    g_assert_cmpuint(media_starts, ==, 1);
    {
        GVariant *list = ims_calls_list(calls);

        g_assert_cmpuint(g_variant_n_children(list), ==, 1);
        g_variant_unref(list);
    }

    /* resumed: media to where the answer moved it */
    g_assert_true(ims_calls_hold(calls, 1, FALSE, NULL, NULL, NULL));
    g_clear_pointer(&reinvite, g_free);
    g_clear_pointer(&ok, g_free);
    reinvite = g_strdup(last_sent());
    ok = response_to(reinvite, 200, "OK", NULL);
    feed(ok);
    g_assert_cmpuint(media_starts, ==, 2);
    g_assert_cmpuint(media_port, ==, 30010);
    teardown(calls);
}

/* the same on an active call: our offer sendrecv, and media moves to the
 * port in the far end's answer; an ACK without SDP after it changes nothing */
static void test_reinvite_without_offer_active(void)
{
    ImsCalls *calls = setup();
    g_autofree char *far_moved = sdp(30020, "sendrecv");
    g_autofree char *far_moved_again = sdp(30030, "sendrecv");

    incoming_answered(calls);
    g_assert_cmpuint(media_starts, ==, 1);
    feed_free(far_reinvite_no_sdp(2));
    g_assert_true(g_str_has_prefix(last_sent(), "SIP/2.0 200 "));
    g_assert_nonnull(strstr(last_sent(), "a=sendrecv\r\n"));
    feed_free(far_ack(2, far_moved));
    g_assert_cmpuint(media_starts, ==, 2);
    g_assert_cmpuint(media_port, ==, 30020);
    /* only the answer to our offer is taken from an ACK */
    feed_free(far_ack(3, far_moved_again));
    g_assert_cmpuint(media_starts, ==, 2);
    g_assert_cmpuint(media_port, ==, 30020);
    teardown(calls);
}

/* ------------------------------------------------------- remote hold */

static GString *remote_holds;      /* "<id>:held " / "<id>:resumed " */

static void on_remote_hold(ImsCalls *calls, guint id, gboolean held, gpointer data)
{
    (void)calls;
    g_assert_true(data == &remote_holds);
    g_string_append_printf(remote_holds, "%u:%s ", id, held ? "held" : "resumed");
}

/* an UPDATE from the far end with an SDP offer, in the incoming call's dialog */
static char *far_update(guint cseq, const char *dir)
{
    g_autofree char *body = sdp(30000, dir);

    return g_strdup_printf(
        "UPDATE sip:me@10.0.0.2:5060 SIP/2.0\r\n"
        "Via: SIP/2.0/TCP 10.0.0.1:5060;branch=z9hG4bKup%u\r\n"
        "From: <sip:+31611111111@ims.example.org>;tag=far\r\n"
        "To: <sip:me@ims.example.org>;tag=x\r\nCall-ID: in1@far\r\nCSeq: %u UPDATE\r\n"
        "Contact: <sip:far@10.0.0.1:5060>\r\nContent-Type: application/sdp\r\n"
        "Content-Length: %zu\r\n\r\n%s", cseq, cseq, strlen(body), body);
}

static void feed_free(char *msg)
{
    feed(msg);
    g_assert_true(g_str_has_prefix(last_sent(), "SIP/2.0 200 "));
    g_free(msg);
}

/* the far end's offers hold us (sendonly, inactive) and resume us
 * (sendrecv, recvonly): each change is reported once, with the call */
static void test_remote_hold_reported(void)
{
    ImsCalls *calls = setup();

    remote_holds = g_string_new(NULL);
    ims_calls_set_remote_hold_handler(calls, on_remote_hold, &remote_holds);
    incoming_answered(calls);
    g_assert_cmpstr(remote_holds->str, ==, "");
    feed_free(far_reinvite(2, "sendonly"));
    g_assert_cmpstr(remote_holds->str, ==, "1:held ");
    feed_free(far_reinvite(3, "sendonly"));             /* no change */
    g_assert_cmpstr(remote_holds->str, ==, "1:held ");
    feed_free(far_reinvite(4, "sendrecv"));
    g_assert_cmpstr(remote_holds->str, ==, "1:held 1:resumed ");
    feed_free(far_reinvite(5, "inactive"));
    feed_free(far_reinvite(6, "recvonly"));             /* resumed, holding us is over */
    g_assert_cmpstr(remote_holds->str, ==, "1:held 1:resumed 1:held 1:resumed ");
    feed_free(far_update(7, "sendonly"));
    feed_free(far_update(8, "sendrecv"));
    g_assert_cmpstr(remote_holds->str, ==,
                    "1:held 1:resumed 1:held 1:resumed 1:held 1:resumed ");
    /* at session level, as the sargo holds */
    g_string_truncate(remote_holds, 0);
    feed_free(session_reinvite(9, "sendonly"));
    feed_free(session_reinvite(10, "sendrecv"));
    g_assert_cmpstr(remote_holds->str, ==, "1:held 1:resumed ");
    /* still active all along: the far end's hold is not ours */
    g_assert_null(strstr(events->str, "state:held"));
    teardown(calls);
    g_string_free(remote_holds, TRUE);
}

/* our own hold, answered recvonly or inactive, is not the far end's */
static void test_own_hold_not_remote(void)
{
    ImsCalls *calls = setup();
    g_autofree char *ok = NULL, *ok2 = NULL, *resume = NULL, *reinvite = NULL;
    g_autofree char *far_recvonly = sdp(30000, "recvonly"), *far_inactive = sdp(30000, "inactive");

    remote_holds = g_string_new(NULL);
    ims_calls_set_remote_hold_handler(calls, on_remote_hold, &remote_holds);
    incoming_answered(calls);
    g_assert_true(ims_calls_hold(calls, 1, TRUE, NULL, NULL, NULL));
    reinvite = g_strdup(last_sent());
    ok = response_to(reinvite, 200, "OK", far_recvonly);
    feed(ok);
    g_assert_nonnull(strstr(events->str, "state:held"));
    g_assert_true(ims_calls_hold(calls, 1, FALSE, NULL, NULL, NULL));
    resume = g_strdup(last_sent());
    ok2 = response_to(resume, 200, "OK", far_inactive);
    feed(ok2);
    g_assert_cmpstr(remote_holds->str, ==, "");
    /* the far end's own offer then holds us: that is reported */
    feed_free(far_reinvite(9, "inactive"));
    g_assert_cmpstr(remote_holds->str, ==, "1:held ");
    teardown(calls);
    g_string_free(remote_holds, TRUE);
}

/* the far end refuses the hold: the failure is ACKed in the re-INVITE's
 * transaction (same branch), the call stays active, the request fails */
static void test_hold_refused(void)
{
    ImsCalls *calls = setup();
    g_autofree char *reinvite = NULL, *fail = NULL, *via = NULL, *ackvia = NULL;

    incoming_answered(calls);
    done_ok = -1;
    g_assert_true(ims_calls_hold(calls, 1, TRUE, op_done, NULL, NULL));
    reinvite = g_strdup(last_sent());
    fail = response_to(reinvite, 488, "Not Acceptable Here", NULL);
    feed(fail);
    g_assert_true(g_str_has_prefix(last_sent(), "ACK "));
    via = sent_header(reinvite, "Via");
    ackvia = sent_header(last_sent(), "Via");
    g_assert_cmpstr(via, ==, ackvia);
    g_assert_cmpint(done_ok, ==, 0);
    g_assert_cmpuint(media_stops, ==, 0);
    g_assert_null(strstr(events->str, "state:held"));
    /* and the call can be held again */
    g_assert_true(ims_calls_hold(calls, 1, TRUE, NULL, NULL, NULL));
    teardown(calls);
}

/* 481 to the re-INVITE: the dialog is gone, so is the call */
static void test_hold_481_ends_call(void)
{
    ImsCalls *calls = setup();
    g_autofree char *reinvite = NULL, *fail = NULL;

    incoming_answered(calls);
    done_ok = -1;
    g_assert_true(ims_calls_hold(calls, 1, TRUE, op_done, NULL, NULL));
    reinvite = g_strdup(last_sent());
    fail = response_to(reinvite, 481, "Call/Transaction Does Not Exist", NULL);
    feed(fail);
    g_assert_cmpint(done_ok, ==, 0);
    {
        GVariant *list = ims_calls_list(calls);

        g_assert_cmpuint(g_variant_n_children(list), ==, 0);
        g_variant_unref(g_variant_ref_sink(list));
    }
    teardown(calls);
}

/* the far end offers while our hold is in flight: 491 (RFC 3261 14.2) */
static void test_hold_glare(void)
{
    ImsCalls *calls = setup();
    g_autofree char *re = far_reinvite(2, "sendrecv");

    incoming_answered(calls);
    g_assert_true(ims_calls_hold(calls, 1, TRUE, NULL, NULL, NULL));
    feed(re);
    g_assert_true(g_str_has_prefix(last_sent(), "SIP/2.0 491 "));
    teardown(calls);
}

/* held by us, the far end re-offers sendrecv: our answer keeps it held
 * (sendonly) and starts no media */
static void test_far_reinvite_while_held(void)
{
    ImsCalls *calls = setup();
    g_autofree char *reinvite = NULL, *ok = NULL, *re = far_reinvite(2, "sendrecv");
    g_autofree char *far_recvonly = sdp(30000, "recvonly");

    incoming_answered(calls);
    g_assert_true(ims_calls_hold(calls, 1, TRUE, NULL, NULL, NULL));
    reinvite = g_strdup(last_sent());
    ok = response_to(reinvite, 200, "OK", far_recvonly);
    feed(ok);
    feed(re);
    g_assert_true(g_str_has_prefix(last_sent(), "SIP/2.0 200 "));
    g_assert_nonnull(strstr(last_sent(), "a=sendonly\r\n"));
    g_assert_cmpuint(media_starts, ==, 1);
    teardown(calls);
}

/* the 2xx to a re-INVITE sent again: ACKed again, nothing else happens */
static void test_reinvite_2xx_retransmission(void)
{
    ImsCalls *calls = setup();
    g_autofree char *reinvite = NULL, *ok = NULL;
    g_autofree char *far_recvonly = sdp(30000, "recvonly");
    guint n;

    incoming_answered(calls);
    done_ok = -1;
    g_assert_true(ims_calls_hold(calls, 1, TRUE, op_done, NULL, NULL));
    reinvite = g_strdup(last_sent());
    ok = response_to(reinvite, 200, "OK", far_recvonly);
    feed(ok);
    n = sent->len;
    done_ok = -1;
    feed(ok);
    g_assert_cmpuint(sent->len, ==, n + 1);
    g_assert_true(g_str_has_prefix(last_sent(), "ACK "));
    g_assert_cmpint(done_ok, ==, -1);
    g_assert_cmpuint(media_stops, ==, 1);
    teardown(calls);
}

/* the call ends while a hold is in flight: the request fails */
static void test_hold_fails_when_call_ends(void)
{
    ImsCalls *calls = setup();

    incoming_answered(calls);
    done_ok = -1;
    g_assert_true(ims_calls_hold(calls, 1, TRUE, op_done, NULL, NULL));
    feed("BYE sip:me@10.0.0.2:5060 SIP/2.0\r\n"
         "Via: SIP/2.0/TCP 10.0.0.1:5060;branch=z9hG4bKbye\r\n"
         "From: <sip:+31611111111@ims.example.org>;tag=far\r\n"
         "To: <sip:me@ims.example.org>;tag=x\r\nCall-ID: in1@far\r\nCSeq: 3 BYE\r\n"
         "Content-Length: 0\r\n\r\n");
    g_assert_cmpint(done_ok, ==, 0);
    teardown(calls);
}

/* The far end hangs up: the reason goes out while the call is still in the
 * list, then the list without it. In the other order ofono-binder-plugin
 * saw the call vanish, asked the modem why (GENERIC_FAILURE for an IMS
 * call) and showed "call dropped", and dropped the reason that followed. */
static void test_remote_hangup_reason_first(void)
{
    ImsCalls *calls = setup();
    const char *disc;

    incoming_answered(calls);
    feed("BYE sip:me@10.0.0.2:5060 SIP/2.0\r\n"
         "Via: SIP/2.0/TCP 10.0.0.1:5060;branch=z9hG4bKbye\r\n"
         "From: <sip:+31611111111@ims.example.org>;tag=far\r\n"
         "To: <sip:me@ims.example.org>;tag=x\r\nCall-ID: in1@far\r\nCSeq: 3 BYE\r\n"
         "Content-Length: 0\r\n\r\n");
    disc = strstr(events->str, "disc:1:remote ");
    g_assert_nonnull(disc);
    g_assert_cmpuint(disc_unlisted, ==, 0);
    g_assert_cmpuint(listed->len, ==, 0);      /* and the list after it */
    teardown(calls);
}

static void test_local_hangup_reason_first(void)
{
    ImsCalls *calls = setup();

    incoming_answered(calls);
    g_assert_true(ims_calls_hangup(calls, 1, IMS_CALL_HANGUP_TERMINATE, NULL));
    g_assert_nonnull(strstr(events->str, "disc:1:local "));
    g_assert_cmpuint(disc_unlisted, ==, 0);
    g_assert_cmpuint(listed->len, ==, 0);
    teardown(calls);
}

/* ------------------------------------------------- two calls, swap */

/* a second incoming call, from another number in its own dialog */
static char *second_invite(const char *call_id, const char *number)
{
    g_autofree char *offer = sdp(31000, "sendrecv");

    return g_strdup_printf(
        "INVITE sip:me@10.0.0.2:5060 SIP/2.0\r\n"
        "Via: SIP/2.0/TCP 10.0.0.1:5060;branch=z9hG4bK%s\r\n"
        "From: <sip:%s@ims.example.org>;tag=far2\r\n"
        "To: <sip:me@ims.example.org>\r\nCall-ID: %s\r\nCSeq: 1 INVITE\r\n"
        "Contact: <sip:far2@10.0.0.1:5060>\r\nContent-Type: application/sdp\r\n"
        "Content-Length: %zu\r\n\r\n%s", call_id, number, call_id, strlen(offer), offer);
}

static const char *state_of(ImsCalls *calls, guint want)
{
    static char state[16];
    GVariant *list = ims_calls_list(calls);
    GVariantIter it;
    guint id;
    const char *st, *number, *name;
    gboolean incoming;

    state[0] = '\0';
    g_variant_iter_init(&it, list);
    while (g_variant_iter_next(&it, "(u&sb&s&sb)", &id, &st, &incoming, &number, &name, NULL))
        if (id == want)
            g_strlcpy(state, st, sizeof(state));
    g_variant_unref(g_variant_ref_sink(list));
    return state;
}

/* the hold re-INVITE we just sent, answered */
static void answer_last_reinvite(const char *dir)
{
    g_autofree char *reinvite = g_strdup(last_sent());
    g_autofree char *body = sdp(30000, dir);
    g_autofree char *ok = NULL;

    g_assert_true(g_str_has_prefix(reinvite, "INVITE sip:far"));
    ok = response_to(reinvite, 200, "OK", body);
    feed(ok);
}

/* an INVITE while a call is up waits: 180, state waiting; a third is busy */
static void test_call_waiting(void)
{
    ImsCalls *calls = setup();
    g_autofree char *in2 = second_invite("in2@far", "+31622222222");
    g_autofree char *in3 = second_invite("in3@far", "+31633333333");

    incoming_answered(calls);
    feed(in2);
    g_assert_true(g_str_has_prefix(last_sent(), "SIP/2.0 180 "));
    g_assert_cmpstr(state_of(calls, 2), ==, "waiting");
    g_assert_cmpstr(state_of(calls, 1), ==, "active");
    /* answering it while the first is active is refused */
    g_assert_false(ims_calls_answer(calls, 2, NULL));
    feed(in3);
    g_assert_true(g_str_has_prefix(last_sent(), "SIP/2.0 486 "));
    teardown(calls);
}

/* HoldAndAnswer: the active call is held, then the waiting one answered;
 * the audio moves with it */
static void test_hold_and_answer(void)
{
    ImsCalls *calls = setup();
    g_autofree char *in2 = second_invite("in2@far", "+31622222222");

    incoming_answered(calls);
    feed(in2);
    done_ok = -1;
    g_assert_true(ims_calls_swap(calls, FALSE, op_done, NULL, NULL));
    g_assert_nonnull(strstr(last_sent(), "a=sendonly\r\n"));
    g_assert_cmpint(done_ok, ==, -1);
    answer_last_reinvite("recvonly");
    g_assert_true(g_str_has_prefix(last_sent(), "SIP/2.0 200 "));
    g_assert_nonnull(strstr(last_sent(), "Call-ID: in2@far\r\n"));
    g_assert_cmpint(done_ok, ==, 1);
    g_assert_cmpstr(state_of(calls, 1), ==, "held");
    g_assert_cmpstr(state_of(calls, 2), ==, "active");
    /* each change lists both calls: held + waiting, then held + active */
    g_assert_true(g_str_has_suffix(events->str, "media-stop state:held state:waiting "
                                                "state:held state:active media-start "));
    teardown(calls);
}

/* SwapCalls: active held, held resumed, one after the other */
static void test_swap_active_and_held(void)
{
    ImsCalls *calls = setup();
    g_autofree char *in2 = second_invite("in2@far", "+31622222222");

    incoming_answered(calls);
    feed(in2);
    g_assert_true(ims_calls_swap(calls, FALSE, NULL, NULL, NULL));
    answer_last_reinvite("recvonly");
    feed("ACK sip:me@10.0.0.2:5060 SIP/2.0\r\n"
         "Via: SIP/2.0/TCP 10.0.0.1:5060;branch=z9hG4bKin2a\r\n"
         "From: <sip:+31622222222@ims.example.org>;tag=far2\r\n"
         "To: <sip:me@ims.example.org>;tag=x\r\nCall-ID: in2@far\r\nCSeq: 1 ACK\r\n"
         "Content-Length: 0\r\n\r\n");
    /* call 2 active, call 1 held: swap them back */
    done_ok = -1;
    g_assert_true(ims_calls_swap(calls, FALSE, op_done, NULL, NULL));
    g_assert_nonnull(strstr(last_sent(), "Call-ID: in2@far\r\n"));
    g_assert_nonnull(strstr(last_sent(), "a=sendonly\r\n"));
    answer_last_reinvite("recvonly");
    /* then the resume of call 1 */
    g_assert_nonnull(strstr(last_sent(), "Call-ID: in1@far\r\n"));
    g_assert_nonnull(strstr(last_sent(), "a=sendrecv\r\n"));
    g_assert_cmpint(done_ok, ==, -1);
    answer_last_reinvite("sendrecv");
    g_assert_cmpint(done_ok, ==, 1);
    g_assert_cmpstr(state_of(calls, 1), ==, "active");
    g_assert_cmpstr(state_of(calls, 2), ==, "held");
    teardown(calls);
}

/* ReleaseAndAnswer: the active call ends, the waiting one is answered */
static void test_release_and_answer(void)
{
    ImsCalls *calls = setup();
    g_autofree char *in2 = second_invite("in2@far", "+31622222222");
    gboolean saw_bye = FALSE;

    incoming_answered(calls);
    feed(in2);
    done_ok = -1;
    g_assert_true(ims_calls_swap(calls, TRUE, op_done, NULL, NULL));
    for (guint i = 0; i < sent->len; i++)
        if (g_str_has_prefix(g_ptr_array_index(sent, i), "BYE sip:far@"))
            saw_bye = TRUE;
    g_assert_true(saw_bye);
    g_assert_true(g_str_has_prefix(last_sent(), "SIP/2.0 200 "));
    g_assert_nonnull(strstr(last_sent(), "Call-ID: in2@far\r\n"));
    g_assert_cmpint(done_ok, ==, 1);
    g_assert_cmpstr(state_of(calls, 1), ==, "");
    g_assert_cmpstr(state_of(calls, 2), ==, "active");
    teardown(calls);
}

/* the hold is refused: the waiting call keeps waiting, the swap fails */
static void test_swap_hold_refused(void)
{
    ImsCalls *calls = setup();
    g_autofree char *in2 = second_invite("in2@far", "+31622222222");
    g_autofree char *reinvite = NULL, *fail = NULL;

    incoming_answered(calls);
    feed(in2);
    done_ok = -1;
    g_assert_true(ims_calls_swap(calls, FALSE, op_done, NULL, NULL));
    reinvite = g_strdup(last_sent());
    fail = response_to(reinvite, 488, "Not Acceptable Here", NULL);
    feed(fail);
    g_assert_cmpint(done_ok, ==, 0);
    g_assert_cmpstr(state_of(calls, 1), ==, "active");
    g_assert_cmpstr(state_of(calls, 2), ==, "waiting");
    teardown(calls);
}

/* a dial while a call is active holds it first; the INVITE follows the 2xx */
static void test_dial_holds_active_first(void)
{
    ImsCalls *calls = setup();
    guint n;

    incoming_answered(calls);
    g_assert_cmpuint(ims_calls_dial(calls, "+31633333333", NULL), ==, 2);
    g_assert_nonnull(strstr(last_sent(), "a=sendonly\r\n"));
    g_assert_cmpstr(state_of(calls, 2), ==, "dialing");
    n = sent->len;
    answer_last_reinvite("recvonly");
    g_assert_cmpuint(sent->len, ==, n + 2);         /* the ACK, then the INVITE */
    g_assert_true(g_str_has_prefix(last_sent(), "INVITE tel:+31633333333 "));
    g_assert_cmpstr(state_of(calls, 1), ==, "held");
    /* a third is no room */
    g_assert_cmpuint(ims_calls_dial(calls, "+31644444444", NULL), ==, 0);
    teardown(calls);
}

/* the hold for a dial is refused: the new call ends, its INVITE never goes */
static void test_dial_hold_refused(void)
{
    ImsCalls *calls = setup();
    g_autofree char *reinvite = NULL, *fail = NULL;

    incoming_answered(calls);
    g_assert_cmpuint(ims_calls_dial(calls, "+31633333333", NULL), ==, 2);
    reinvite = g_strdup(last_sent());
    fail = response_to(reinvite, 488, "Not Acceptable Here", NULL);
    feed(fail);
    g_assert_cmpstr(state_of(calls, 2), ==, "");
    g_assert_cmpstr(state_of(calls, 1), ==, "active");
    for (guint i = 0; i < sent->len; i++)
        g_assert_false(g_str_has_prefix(g_ptr_array_index(sent, i), "INVITE tel:"));
    teardown(calls);
}

/* hung up before its INVITE went out: no CANCEL, no INVITE after the hold */
static void test_dial_hangup_before_invite(void)
{
    ImsCalls *calls = setup();

    incoming_answered(calls);
    g_assert_cmpuint(ims_calls_dial(calls, "+31633333333", NULL), ==, 2);
    g_assert_true(ims_calls_hangup(calls, 2, IMS_CALL_HANGUP_TERMINATE, NULL));
    g_assert_cmpstr(state_of(calls, 2), ==, "");
    answer_last_reinvite("recvonly");
    for (guint i = 0; i < sent->len; i++) {
        g_assert_false(g_str_has_prefix(g_ptr_array_index(sent, i), "INVITE tel:"));
        g_assert_false(g_str_has_prefix(g_ptr_array_index(sent, i), "CANCEL "));
    }
    teardown(calls);
}

/* the waiting caller gives up: 487 to its INVITE */
static void test_waiting_cancelled(void)
{
    ImsCalls *calls = setup();
    g_autofree char *in2 = second_invite("in2@far", "+31622222222");

    incoming_answered(calls);
    feed(in2);
    feed("CANCEL sip:me@10.0.0.2:5060 SIP/2.0\r\n"
         "Via: SIP/2.0/TCP 10.0.0.1:5060;branch=z9hG4bKin2@far\r\n"
         "From: <sip:+31622222222@ims.example.org>;tag=far2\r\n"
         "To: <sip:me@ims.example.org>\r\nCall-ID: in2@far\r\nCSeq: 1 CANCEL\r\n"
         "Content-Length: 0\r\n\r\n");
    g_assert_true(g_str_has_prefix(last_sent(), "SIP/2.0 487 "));
    g_assert_cmpstr(state_of(calls, 2), ==, "");
    teardown(calls);
}

/* two calls up, the hold of the active one refused: the held one is not
 * resumed (two calls with the audio) and the swap fails */
static void test_swap_hold_refused_keeps_held(void)
{
    ImsCalls *calls = setup();
    g_autofree char *in2 = second_invite("in2@far", "+31622222222");
    g_autofree char *reinvite = NULL, *fail = NULL;
    guint n;

    incoming_answered(calls);
    feed(in2);
    g_assert_true(ims_calls_swap(calls, FALSE, NULL, NULL, NULL));
    answer_last_reinvite("recvonly");             /* 1 held, 2 active */
    feed("ACK sip:me@10.0.0.2:5060 SIP/2.0\r\n"
         "Via: SIP/2.0/TCP 10.0.0.1:5060;branch=z9hG4bKin2b\r\n"
         "From: <sip:+31622222222@ims.example.org>;tag=far2\r\n"
         "To: <sip:me@ims.example.org>;tag=x\r\nCall-ID: in2@far\r\nCSeq: 1 ACK\r\n"
         "Content-Length: 0\r\n\r\n");
    done_ok = -1;
    g_assert_true(ims_calls_swap(calls, FALSE, op_done, NULL, NULL));
    reinvite = g_strdup(last_sent());
    fail = response_to(reinvite, 488, "Not Acceptable Here", NULL);
    n = sent->len;
    feed(fail);
    g_assert_cmpuint(sent->len, ==, n + 1);         /* the ACK, no resume */
    g_assert_cmpint(done_ok, ==, 0);
    g_assert_cmpstr(state_of(calls, 1), ==, "held");
    g_assert_cmpstr(state_of(calls, 2), ==, "active");
    /* and resuming call 1 by itself is refused while 2 is active */
    g_assert_false(ims_calls_hold(calls, 1, FALSE, NULL, NULL, NULL));
    teardown(calls);
}

/* one call held, another waiting: the swap answers the waiting one */
static void test_swap_held_and_waiting(void)
{
    ImsCalls *calls = setup();
    g_autofree char *in2 = second_invite("in2@far", "+31622222222");

    incoming_answered(calls);
    g_assert_true(ims_calls_hold(calls, 1, TRUE, NULL, NULL, NULL));
    answer_last_reinvite("recvonly");
    feed(in2);
    g_assert_cmpstr(state_of(calls, 2), ==, "waiting");
    done_ok = -1;
    g_assert_true(ims_calls_swap(calls, FALSE, op_done, NULL, NULL));
    g_assert_true(g_str_has_prefix(last_sent(), "SIP/2.0 200 "));
    g_assert_nonnull(strstr(last_sent(), "Call-ID: in2@far\r\n"));
    g_assert_cmpint(done_ok, ==, 1);
    g_assert_cmpstr(state_of(calls, 1), ==, "held");
    g_assert_cmpstr(state_of(calls, 2), ==, "active");
    teardown(calls);
}

/* ------------------------------------------------------- conference */

/* the last message we sent that starts with prefix and holds text */
static const char *find_sent(const char *prefix, const char *text)
{
    for (guint i = sent->len; i > 0; i--) {
        const char *m = g_ptr_array_index(sent, i - 1);

        if (g_str_has_prefix(m, prefix) && (!text || strstr(m, text)))
            return m;
    }
    return NULL;
}

static gboolean mpty_of(ImsCalls *calls, guint want)
{
    GVariant *list = ims_calls_list(calls);
    GVariantIter it;
    guint id;
    const char *st, *number, *name;
    gboolean incoming, mpty, found = FALSE;

    g_variant_iter_init(&it, list);
    while (g_variant_iter_next(&it, "(u&sb&s&sb)", &id, &st, &incoming, &number, &name, &mpty))
        if (id == want)
            found = mpty;
    g_variant_unref(g_variant_ref_sink(list));
    return found;
}

static void ack_in2(void)
{
    feed("ACK sip:me@10.0.0.2:5060 SIP/2.0\r\n"
         "Via: SIP/2.0/TCP 10.0.0.1:5060;branch=z9hG4bKin2c\r\n"
         "From: <sip:+31622222222@ims.example.org>;tag=far2\r\n"
         "To: <sip:me@ims.example.org>;tag=x\r\nCall-ID: in2@far\r\nCSeq: 1 ACK\r\n"
         "Content-Length: 0\r\n\r\n");
}

/* call 1 held, call 2 active; in2: call 2's INVITE, NULL for the plain one */
static void two_calls_with(ImsCalls *calls, const char *in2_text)
{
    g_autofree char *in2 = in2_text ? g_strdup(in2_text) :
                           second_invite("in2@far", "+31622222222");

    incoming_answered(calls);
    feed(in2);
    g_assert_true(ims_calls_swap(calls, FALSE, NULL, NULL, NULL));
    answer_last_reinvite("recvonly");
    ack_in2();
}

static void two_calls(ImsCalls *calls)
{
    two_calls_with(calls, NULL);
}

/* the network's BYE of a call's own dialog, once it is in the conference */
static void bye_dialog(const char *call_id, const char *from)
{
    g_autofree char *bye = g_strdup_printf(
        "BYE sip:me@10.0.0.2:5060 SIP/2.0\r\n"
        "Via: SIP/2.0/TCP 10.0.0.1:5060;branch=z9hG4bKbye%s\r\n"
        "From: %s\r\nTo: <sip:me@ims.example.org>;tag=x\r\nCall-ID: %s\r\nCSeq: 9 BYE\r\n"
        "Content-Length: 0\r\n\r\n", call_id, from, call_id);

    feed(bye);
}

/* the merge up to the two REFERs answered 202 and both dialogs replaced;
 * in2/user2: call 2's INVITE and its URI's user (NULL: the plain one) */
static void merged_with(ImsCalls *calls, const char *in2, const char *user2)
{
    g_autofree char *invite = NULL, *ok = NULL, *body = sdp(32000, "sendrecv");
    g_autofree char *r1 = NULL, *r2 = NULL, *a1 = NULL, *a2 = NULL, *sub_ok = NULL;
    const char *m;

    g_autofree char *refer2 = g_strdup_printf("Refer-To: <sip:%s@ims.example.org?Replaces=in2%%40far%%3Bto-tag%%3Dfar2%%3Bfrom-tag%%3D",
                                              user2 ? user2 : "+31622222222");
    g_autofree char *from2 = g_strdup_printf("<sip:%s@ims.example.org>;tag=far2",
                                             user2 ? user2 : "+31622222222");

    two_calls_with(calls, in2);
    done_ok = -1;
    g_assert_true(ims_calls_conference(calls, op_done, NULL, NULL));
    /* call 2 is held first */
    g_assert_nonnull(strstr(last_sent(), "Call-ID: in2@far\r\n"));
    g_assert_nonnull(strstr(last_sent(), "a=sendonly\r\n"));
    answer_last_reinvite("recvonly");
    /* then the INVITE to the SIM's conference factory (ims_reg_conf_factory) */
    invite = g_strdup(last_sent());
    g_assert_true(g_str_has_prefix(invite,
                  "INVITE sip:conference@conference.ims.example.org SIP/2.0\r\n"));
    ok = invite_response(invite, 200, "OK", NULL, body);
    feed(ok);
    g_assert_nonnull(find_sent("ACK sip:far@10.0.0.1:5060 ", NULL));
    /* a REFER per call, replacing its dialog as the far end sees it, one at
     * a time: the second once the first is answered, then the SUBSCRIBE */
    r1 = g_strdup(find_sent("REFER sip:far@10.0.0.1:5060 ",
                            "Refer-To: <sip:+31611111111@ims.example.org?Replaces=in1%40far%3Bto-tag%3Dfar%3Bfrom-tag%3D"));
    g_assert_nonnull(r1);
    g_assert_null(find_sent("REFER sip:far@10.0.0.1:5060 ", refer2));
    g_assert_null(find_sent("SUBSCRIBE ", NULL));
    g_assert_cmpint(done_ok, ==, -1);
    a1 = response_to(r1, 202, "Accepted", NULL);
    feed(a1);
    g_assert_cmpint(done_ok, ==, -1);
    r2 = g_strdup(find_sent("REFER sip:far@10.0.0.1:5060 ", refer2));
    g_assert_nonnull(r2);
    g_assert_null(find_sent("SUBSCRIBE ", NULL));
    a2 = response_to(r2, 202, "Accepted", NULL);
    feed(a2);
    g_assert_cmpint(done_ok, ==, 1);
    m = find_sent("SUBSCRIBE sip:far@10.0.0.1:5060 ", "\r\nEvent: conference\r\n");
    g_assert_nonnull(m);
    sub_ok = response_to(m, 200, "OK", NULL);
    feed(sub_ok);
    /* the network ends the old dialogs: the calls stay, as parties */
    bye_dialog("in1@far", "<sip:+31611111111@ims.example.org>;tag=far");
    bye_dialog("in2@far", from2);
    g_assert_true(g_str_has_prefix(last_sent(), "SIP/2.0 200 "));
    g_assert_null(strstr(events->str, "disc:"));
}

static void merged(ImsCalls *calls)
{
    merged_with(calls, NULL, NULL);
}

static void test_conference_merge(void)
{
    ImsCalls *calls = setup();

    merged(calls);
    g_assert_cmpstr(state_of(calls, 1), ==, "active");
    g_assert_cmpstr(state_of(calls, 2), ==, "active");
    g_assert_true(mpty_of(calls, 1));
    g_assert_true(mpty_of(calls, 2));
    /* the focus's dialog is not a call */
    {
        GVariant *list = ims_calls_list(calls);

        g_assert_cmpuint(g_variant_n_children(list), ==, 2);
        g_variant_unref(g_variant_ref_sink(list));
    }
    /* DTMF goes on in the conference */
    g_assert_true(ims_calls_send_tones(calls, "1", NULL));
    teardown(calls);
}

/* one party hung up: a REFER with method=BYE, the other stays; the last
 * one ends the conference with a BYE to the focus */
static void test_conference_drop_party(void)
{
    ImsCalls *calls = setup();

    merged(calls);
    g_assert_true(ims_calls_hangup(calls, 1, IMS_CALL_HANGUP_TERMINATE, NULL));
    g_assert_true(g_str_has_prefix(last_sent(), "REFER sip:far@10.0.0.1:5060 "));
    g_assert_nonnull(strstr(last_sent(),
                     "\r\nRefer-To: <sip:+31611111111@ims.example.org;method=BYE>\r\n"));
    g_assert_cmpstr(state_of(calls, 1), ==, "");
    g_assert_cmpstr(state_of(calls, 2), ==, "active");
    g_assert_nonnull(strstr(events->str, "disc:1:local "));
    g_assert_true(ims_calls_hangup(calls, 2, IMS_CALL_HANGUP_TERMINATE, NULL));
    g_assert_true(g_str_has_prefix(last_sent(), "BYE sip:far@10.0.0.1:5060 "));
    g_assert_nonnull(strstr(events->str, "disc:2:local "));
    {
        GVariant *list = ims_calls_list(calls);

        g_assert_cmpuint(g_variant_n_children(list), ==, 0);
        g_variant_unref(g_variant_ref_sink(list));
    }
    teardown(calls);
}

/* conference-info says a party left: that call ends; the last leaving
 * ends the conference */
static void test_conference_party_leaves(void)
{
    ImsCalls *calls = setup();
    const char *sub;
    g_autofree char *sub_cid = NULL, *notify = NULL, *notify2 = NULL;
    static const char xml1[] =
        "<?xml version=\"1.0\"?>\n<conference-info xmlns=\"urn:ietf:params:xml:ns:conference-info\""
        " entity=\"sip:conf1@ims.example.org\" state=\"partial\" version=\"2\">"
        "<users><user entity=\"tel:+31611111111\" state=\"deleted\"/>"
        "<user entity=\"sip:+31622222222@ims.example.org\" state=\"full\"><endpoint entity=\"x\">"
        "<status>connected</status></endpoint></user></users></conference-info>";
    static const char xml2[] =
        "<conference-info xmlns=\"urn:ietf:params:xml:ns:conference-info\" state=\"partial\">"
        "<users><user entity=\"sip:0622222222@ims.example.org\"><endpoint>"
        "<status>disconnected</status></endpoint></user></users></conference-info>";

    merged(calls);
    sub = find_sent("SUBSCRIBE ", NULL);
    sub_cid = sent_header(sub, "Call-ID");
    notify = g_strdup_printf("NOTIFY sip:me@10.0.0.2:5060 SIP/2.0\r\n"
        "Via: SIP/2.0/TCP 10.0.0.1:5060;branch=z9hG4bKn1\r\n"
        "From: <sip:conf1@ims.example.org>;tag=f1\r\nTo: <sip:me@ims.example.org>;tag=s\r\n"
        "Call-ID: %s\r\nCSeq: 1 NOTIFY\r\nEvent: conference\r\n"
        "Subscription-State: active;expires=3600\r\n"
        "Content-Type: application/conference-info+xml\r\n"
        "Content-Length: %zu\r\n\r\n%s", sub_cid, strlen(xml1), xml1);
    feed(notify);
    g_assert_true(g_str_has_prefix(last_sent(), "SIP/2.0 200 "));
    g_assert_nonnull(strstr(events->str, "disc:1:remote "));
    g_assert_cmpstr(state_of(calls, 2), ==, "active");
    notify2 = g_strdup_printf("NOTIFY sip:me@10.0.0.2:5060 SIP/2.0\r\n"
        "Via: SIP/2.0/TCP 10.0.0.1:5060;branch=z9hG4bKn2\r\n"
        "From: <sip:conf1@ims.example.org>;tag=f1\r\nTo: <sip:me@ims.example.org>;tag=s\r\n"
        "Call-ID: %s\r\nCSeq: 2 NOTIFY\r\nEvent: conference\r\n"
        "Subscription-State: active;expires=3600\r\n"
        "Content-Type: application/conference-info+xml\r\n"
        "Content-Length: %zu\r\n\r\n%s", sub_cid, strlen(xml2), xml2);
    feed(notify2);
    g_assert_nonnull(strstr(events->str, "disc:2:remote "));
    g_assert_nonnull(find_sent("BYE sip:far@10.0.0.1:5060 ", NULL));
    teardown(calls);
}

/* the conference is held as one: a re-INVITE in the focus's dialog, and
 * both parties follow */
static void test_conference_hold(void)
{
    ImsCalls *calls = setup();

    merged(calls);
    done_ok = -1;
    g_assert_true(ims_calls_swap(calls, FALSE, op_done, NULL, NULL));
    g_assert_true(g_str_has_prefix(last_sent(), "INVITE sip:far@10.0.0.1:5060 "));
    g_assert_null(strstr(last_sent(), "Call-ID: in1@far"));
    g_assert_null(strstr(last_sent(), "Call-ID: in2@far"));
    g_assert_nonnull(strstr(last_sent(), "a=sendonly\r\n"));
    answer_last_reinvite("recvonly");
    g_assert_cmpint(done_ok, ==, 1);
    g_assert_cmpstr(state_of(calls, 1), ==, "held");
    g_assert_cmpstr(state_of(calls, 2), ==, "held");
    teardown(calls);
}

/* the factory refuses: the merge fails, both calls stay as they are */
static void test_conference_factory_refused(void)
{
    ImsCalls *calls = setup();
    g_autofree char *invite = NULL, *fail = NULL;

    two_calls(calls);
    done_ok = -1;
    g_assert_true(ims_calls_conference(calls, op_done, NULL, NULL));
    answer_last_reinvite("recvonly");
    invite = g_strdup(last_sent());
    g_assert_true(g_str_has_prefix(invite, "INVITE sip:conference@conference."));
    /* Vodafone NL answers its default factory name so */
    fail = invite_response(invite, 502, "Bad DNS Request", NULL, NULL);
    feed(fail);
    g_assert_cmpint(done_ok, ==, 0);
    /* the focus's INVITE is over: nothing to CANCEL */
    g_assert_null(find_sent("CANCEL ", NULL));
    /* call 2, active before the merge, is resumed; call 1 stays held */
    g_assert_nonnull(strstr(last_sent(), "Call-ID: in2@far\r\n"));
    g_assert_nonnull(strstr(last_sent(), "a=sendrecv\r\n"));
    answer_last_reinvite("sendrecv");
    g_assert_cmpstr(state_of(calls, 1), ==, "held");
    g_assert_cmpstr(state_of(calls, 2), ==, "active");
    g_assert_false(mpty_of(calls, 1));
    g_assert_null(strstr(events->str, "disc:"));
    /* and they can be merged again */
    g_assert_true(ims_calls_conference(calls, NULL, NULL, NULL));
    teardown(calls);
}

/* freed mid-merge: nothing is resumed on the way out */
static void test_conference_freed_mid_merge(void)
{
    ImsCalls *calls = setup();
    guint before;

    two_calls(calls);
    g_assert_true(ims_calls_conference(calls, NULL, NULL, NULL));
    answer_last_reinvite("recvonly");
    g_assert_true(g_str_has_prefix(last_sent(), "INVITE sip:conference@conference."));
    before = sent->len;
    ims_calls_free(calls);
    for (guint i = before; i < sent->len; i++)
        g_assert_null(strstr(g_ptr_array_index(sent, i), "a=sendrecv\r\n"));
    g_array_free(listed, TRUE);
    g_ptr_array_free(sent, TRUE);
    g_string_free(events, TRUE);
}

/* --conference-factory wins over the SIM's */
static void test_conference_factory_option(void)
{
    ImsCalls *calls = setup();

    ims_calls_set_conference_factory(calls, "sip:conf@factory.example.net");
    two_calls(calls);
    g_assert_true(ims_calls_conference(calls, NULL, NULL, NULL));
    answer_last_reinvite("recvonly");
    g_assert_true(g_str_has_prefix(last_sent(), "INVITE sip:conf@factory.example.net SIP/2.0\r\n"));
    teardown(calls);
}

/* both REFERs refused: the focus nobody joined goes, call 2 is resumed */
static void test_conference_refers_refused(void)
{
    ImsCalls *calls = setup();
    g_autofree char *invite = NULL, *ok = NULL, *r1 = NULL, *r2 = NULL;
    g_autofree char *f1 = NULL, *f2 = NULL, *body = sdp(32000, "sendrecv");

    two_calls(calls);
    done_ok = -1;
    g_assert_true(ims_calls_conference(calls, op_done, NULL, NULL));
    answer_last_reinvite("recvonly");
    invite = g_strdup(last_sent());
    ok = invite_response(invite, 200, "OK", NULL, body);
    feed(ok);
    r1 = g_strdup(find_sent("REFER ", "Replaces=in1%40far"));
    f1 = response_to(r1, 403, "Forbidden", NULL);
    feed(f1);
    r2 = g_strdup(find_sent("REFER ", "Replaces=in2%40far"));
    f2 = response_to(r2, 403, "Forbidden", NULL);
    feed(f2);
    g_assert_cmpint(done_ok, ==, 0);
    g_assert_nonnull(find_sent("BYE sip:far@10.0.0.1:5060 ", NULL));
    g_assert_cmpstr(state_of(calls, 3), ==, "");      /* the focus is gone */
    g_assert_nonnull(strstr(last_sent(), "Call-ID: in2@far\r\n"));
    g_assert_nonnull(strstr(last_sent(), "a=sendrecv\r\n"));
    answer_last_reinvite("sendrecv");
    g_assert_cmpstr(state_of(calls, 1), ==, "held");
    g_assert_cmpstr(state_of(calls, 2), ==, "active");
    teardown(calls);
}

/* one REFER refused: the merge fails; that call is no party */
static void test_conference_refer_refused(void)
{
    ImsCalls *calls = setup();
    g_autofree char *invite = NULL, *ok = NULL, *r1 = NULL, *r2 = NULL;
    g_autofree char *a1 = NULL, *f2 = NULL, *body = sdp(32000, "sendrecv");

    two_calls(calls);
    done_ok = -1;
    g_assert_true(ims_calls_conference(calls, op_done, NULL, NULL));
    answer_last_reinvite("recvonly");
    invite = g_strdup(last_sent());
    ok = invite_response(invite, 200, "OK", NULL, body);
    feed(ok);
    r1 = g_strdup(find_sent("REFER ", "Replaces=in1%40far"));
    a1 = response_to(r1, 202, "Accepted", NULL);
    feed(a1);
    r2 = g_strdup(find_sent("REFER ", "Replaces=in2%40far"));
    f2 = response_to(r2, 403, "Forbidden", NULL);
    feed(f2);
    g_assert_cmpint(done_ok, ==, 0);
    g_assert_true(mpty_of(calls, 1));
    g_assert_false(mpty_of(calls, 2));
    /* the conference has the audio: call 2 stays held, the focus stays */
    g_assert_cmpstr(state_of(calls, 2), ==, "held");
    g_assert_null(strstr(last_sent(), "a=sendrecv\r\n"));
    g_assert_null(find_sent("BYE sip:far@10.0.0.1:5060 ", NULL));
    teardown(calls);
}

/* merging needs two calls */
static void test_conference_needs_two(void)
{
    ImsCalls *calls = setup();

    incoming_answered(calls);
    g_assert_false(ims_calls_conference(calls, NULL, NULL, NULL));
    teardown(calls);
}

/* a party whose URI is a name, with its number asserted: conference-info
 * that names the number still ends it */
static void test_conference_party_by_asserted_number(void)
{
    ImsCalls *calls = setup();
    g_autofree char *offer = sdp(31000, "sendrecv");
    g_autofree char *in2 = g_strdup_printf(
        "INVITE sip:me@10.0.0.2:5060 SIP/2.0\r\n"
        "Via: SIP/2.0/TCP 10.0.0.1:5060;branch=z9hG4bKin2@far\r\n"
        "From: <sip:bob@ims.example.org>;tag=far2\r\n"
        "To: <sip:me@ims.example.org>\r\nCall-ID: in2@far\r\nCSeq: 1 INVITE\r\n"
        "P-Asserted-Identity: <tel:+31622222222>\r\n"
        "Contact: <sip:far2@10.0.0.1:5060>\r\nContent-Type: application/sdp\r\n"
        "Content-Length: %zu\r\n\r\n%s", strlen(offer), offer);
    g_autofree char *sub_cid = NULL, *notify = NULL;
    static const char xml[] =
        "<conference-info xmlns=\"urn:ietf:params:xml:ns:conference-info\" state=\"partial\">"
        "<users><user entity=\"tel:+31622222222\" state=\"deleted\"/></users></conference-info>";

    merged_with(calls, in2, "bob");
    sub_cid = sent_header(find_sent("SUBSCRIBE ", NULL), "Call-ID");
    notify = g_strdup_printf("NOTIFY sip:me@10.0.0.2:5060 SIP/2.0\r\n"
        "Via: SIP/2.0/TCP 10.0.0.1:5060;branch=z9hG4bKn3\r\n"
        "From: <sip:conf1@ims.example.org>;tag=f1\r\nTo: <sip:me@ims.example.org>;tag=s\r\n"
        "Call-ID: %s\r\nCSeq: 1 NOTIFY\r\nEvent: conference\r\n"
        "Content-Type: application/conference-info+xml\r\n"
        "Content-Length: %zu\r\n\r\n%s", sub_cid, strlen(xml), xml);
    feed(notify);
    g_assert_nonnull(strstr(events->str, "disc:2:remote "));
    g_assert_cmpstr(state_of(calls, 1), ==, "active");
    teardown(calls);
}

/* a header of a message we sent, or NULL */
static char *opt_header(const char *msg, const char *name)
{
    g_autofree char *key = g_strdup_printf("\r\n%s: ", name);

    return strstr(msg, key) ? sent_header(msg, name) : NULL;
}

/* up to the focus answering and taking both REFERs (one at a time), call
 * 2 from tel:+31622222222; the SUBSCRIBE is left out; the factory INVITE
 * is returned */
static char *focus_up_tel(ImsCalls *calls)
{
    g_autofree char *offer = sdp(31000, "sendrecv"), *body = sdp(32000, "sendrecv");
    g_autofree char *in2 = g_strdup_printf(
        "INVITE sip:me@10.0.0.2:5060 SIP/2.0\r\n"
        "Via: SIP/2.0/TCP 10.0.0.1:5060;branch=z9hG4bKin2@far\r\n"
        "From: <tel:+31622222222;noa=international>;tag=far2\r\n"
        "To: <sip:me@ims.example.org>\r\nCall-ID: in2@far\r\nCSeq: 1 INVITE\r\n"
        "Contact: <sip:far2@10.0.0.1:5060>\r\nContent-Type: application/sdp\r\n"
        "Content-Length: %zu\r\n\r\n%s", strlen(offer), offer);
    g_autofree char *ok = NULL;
    char *invite;

    two_calls_with(calls, in2);
    g_assert_true(ims_calls_conference(calls, op_done, NULL, NULL));
    answer_last_reinvite("recvonly");
    invite = g_strdup(last_sent());
    g_assert_true(g_str_has_prefix(invite, "INVITE sip:conference@conference."));
    ok = invite_response(invite, 200, "OK", NULL, body);
    feed(ok);
    for (int i = 0; i < 2; i++) {
        g_autofree char *a = response_to(last_sent(), 202, "Accepted", NULL);

        g_assert_true(g_str_has_prefix(last_sent(), "REFER "));
        feed(a);
    }
    g_assert_true(g_str_has_prefix(last_sent(), "SUBSCRIBE "));
    return invite;
}

/* a tel: far end is REFERred as a SIP URI: a tel URI takes no ?Replaces= */
static void test_conference_refer_tel_party(void)
{
    ImsCalls *calls = setup();
    g_autofree char *invite = focus_up_tel(calls);

    g_assert_nonnull(find_sent("REFER ",
        "\r\nRefer-To: <sip:+31622222222@ims.example.org;user=phone?Replaces=in2%40far%3Bto-tag%3Dfar2%3Bfrom-tag%3D"));
    g_assert_null(find_sent("REFER ", "Refer-To: <tel:"));
    /* a SIP far end is left as it is */
    g_assert_nonnull(find_sent("REFER ",
        "\r\nRefer-To: <sip:+31611111111@ims.example.org?Replaces=in1%40far"));
    teardown(calls);
}

/* run the main loop until we send more than n messages, or for up to
 * secs: g_timeout_add_seconds() may fire up to a second late */
static void run_until_sent(guint n, guint secs)
{
    gint64 end = g_get_monotonic_time() + (gint64)secs * G_USEC_PER_SEC;

    while (sent->len <= n && g_get_monotonic_time() < end)
        if (!g_main_context_iteration(NULL, FALSE))
            g_usleep(10000);
}

/* run the main loop for secs */
static void run_for(guint secs)
{
    gint64 end = g_get_monotonic_time() + (gint64)secs * G_USEC_PER_SEC;

    while (g_get_monotonic_time() < end)
        if (!g_main_context_iteration(NULL, FALSE))
            g_usleep(10000);
}

/* An INVITE that hears nothing, not even a 100, fails at Timer B, and the
 * registration is made anew: on Odido the flow to the P-CSCF had gone,
 * and the call stayed "dialing" for 2.5 min. */
static void test_invite_unanswered(void)
{
    ImsCalls *calls = setup();

    g_assert_cmpuint(ims_calls_dial(calls, "+31600000000", NULL), ==, 1);
    run_for(TIMER_B_TEST_S + 2);
    g_assert_nonnull(strstr(events->str, "disc:1:error "));
    g_assert_cmpuint(listed->len, ==, 0);
    g_assert_cmpuint(flow_failures, ==, 1);
    teardown(calls);
}

/* A 100 Trying is an answer: the call rings on as long as it likes. */
static void test_invite_heard(void)
{
    ImsCalls *calls = setup();
    g_autofree char *invite = NULL, *trying = NULL;

    g_assert_cmpuint(ims_calls_dial(calls, "+31600000000", NULL), ==, 1);
    invite = g_strdup(last_sent());
    trying = invite_response(invite, 100, "Trying", NULL, NULL);
    feed(trying);
    run_for(TIMER_B_TEST_S + 2);
    g_assert_null(strstr(events->str, "disc:"));
    g_assert_cmpuint(listed->len, ==, 1);
    g_assert_cmpuint(flow_failures, ==, 0);
    teardown(calls);
}

/* the conference-info SUBSCRIBE goes inside the focus's dialog, and is
 * refreshed before it runs out */
static void test_conference_subscribe_in_dialog(void)
{
    ImsCalls *calls = setup();
    g_autofree char *invite = focus_up_tel(calls);
    g_autofree char *sub = g_strdup(find_sent("SUBSCRIBE ", NULL));
    const char *refer = find_sent("REFER ", NULL);
    g_autofree char *inv_cid = sent_header(invite, "Call-ID");
    g_autofree char *inv_from = sent_header(invite, "From");
    g_autofree char *cid = sent_header(sub, "Call-ID"), *from = sent_header(sub, "From");
    g_autofree char *to = sent_header(sub, "To"), *refer_to = sent_header(refer, "To");
    g_autofree char *cseq = sent_header(sub, "CSeq"), *refer_cseq = sent_header(refer, "CSeq");
    g_autofree char *route = opt_header(sub, "Route"), *refer_route = opt_header(refer, "Route");
    g_autofree char *ok = NULL, *cseq2 = NULL, *plain = NULL;
    const char *cl;
    gint64 start;
    guint n;

    g_assert_cmpstr(cid, ==, inv_cid);
    g_assert_cmpstr(from, ==, inv_from);
    g_assert_cmpstr(to, ==, refer_to);
    g_assert_nonnull(strstr(to, ";tag="));
    g_assert_cmpstr(route, ==, refer_route);
    /* after the REFERs (CSeq 2 and 3), not alongside them */
    g_assert_cmpstr(refer_cseq, ==, "3 REFER");
    g_assert_cmpstr(cseq, ==, "4 SUBSCRIBE");
    g_assert_nonnull(strstr(sub, "\r\nExpires: 3600\r\n"));
    g_assert_nonnull(strstr(sub, "\r\nEvent: conference\r\n"));
    /* the focus grants 4 s: the refresh comes halfway, well before the end
     * (g_timeout_add_seconds() may be up to a second late) */
    plain = response_to(sub, 200, "OK", NULL);
    cl = strstr(plain, "Content-Length:");
    ok = g_strdup_printf("%.*sExpires: 4\r\n%s", (int)(cl - plain), plain, cl);
    n = sent->len;
    feed(ok);
    g_assert_cmpuint(sent->len, ==, n);
    start = g_get_monotonic_time();
    run_until_sent(n, 6);
    g_assert_cmpuint(sent->len, ==, n + 1);
    g_assert_cmpint(g_get_monotonic_time() - start, >=, 3 * G_USEC_PER_SEC / 2);
    g_assert_cmpint(g_get_monotonic_time() - start, <, 7 * G_USEC_PER_SEC / 2);
    g_assert_true(g_str_has_prefix(last_sent(), "SUBSCRIBE "));
    cseq2 = sent_header(last_sent(), "CSeq");
    g_assert_cmpuint(strtoul(cseq2, NULL, 10), >, strtoul(refer_cseq, NULL, 10));
    teardown(calls);
}

/* a REFER the focus never answers: after Timer F the next goes, and the
 * merge fails as if it was refused (FOCUS_TIMER_F_S is 1 s here) */
static void test_conference_refer_unanswered(void)
{
    ImsCalls *calls = setup();
    g_autofree char *invite = NULL, *ok = NULL, *r2 = NULL, *a2 = NULL;
    g_autofree char *body = sdp(32000, "sendrecv");
    guint n;

    two_calls(calls);
    done_ok = -1;
    g_assert_true(ims_calls_conference(calls, op_done, NULL, NULL));
    answer_last_reinvite("recvonly");
    invite = g_strdup(last_sent());
    ok = invite_response(invite, 200, "OK", NULL, body);
    feed(ok);
    g_assert_nonnull(find_sent("REFER ", "Replaces=in1%40far"));
    n = sent->len;
    run_until_sent(n, 4);
    r2 = g_strdup(find_sent("REFER ", "Replaces=in2%40far"));
    g_assert_nonnull(r2);
    a2 = response_to(r2, 202, "Accepted", NULL);
    feed(a2);
    g_assert_cmpint(done_ok, ==, 0);
    g_assert_false(mpty_of(calls, 1));
    g_assert_true(mpty_of(calls, 2));
    teardown(calls);
}

/* a refused SUBSCRIBE is not refreshed */
static void test_conference_subscribe_refused(void)
{
    ImsCalls *calls = setup();
    g_autofree char *invite = focus_up_tel(calls);
    g_autofree char *sub = g_strdup(find_sent("SUBSCRIBE ", NULL));
    g_autofree char *plain = response_to(sub, 403, "Forbidden", NULL);
    const char *cl = strstr(plain, "Content-Length:");
    g_autofree char *no = g_strdup_printf("%.*sExpires: 2\r\n%s", (int)(cl - plain), plain, cl);
    guint n = sent->len;

    feed(no);
    run_until_sent(n, 3);
    g_assert_cmpuint(sent->len, ==, n);
    teardown(calls);
}

/* ------------------------------------------------------- local tones */

static gboolean quit_cb_tones(gpointer data)
{
    *(gboolean *)data = TRUE;
    return G_SOURCE_REMOVE;
}

/* our ringback on a plain 180; a later 183 that authorizes early media
 * (the network's own ringback or announcement) takes over */
static void test_ringback_then_early_media(void)
{
    ImsCalls *calls = setup();
    g_autofree char *invite = NULL, *r180 = NULL, *r183 = NULL;
    g_autofree char *s183 = sdp(30000, "sendrecv");

    g_assert_cmpuint(ims_calls_dial(calls, "+31600000000", NULL), ==, 1);
    invite = g_strdup(last_sent());
    r180 = invite_response(invite, 180, "Ringing", NULL, NULL);
    feed(r180);
    g_assert_true(ringback_playing);
    r183 = invite_response(invite, 183, "Session Progress",
                           "P-Early-Media: sendrecv\r\n", s183);
    feed(r183);
    g_assert_false(ringback_playing);
    g_assert_cmpuint(media_starts, ==, 1);
    teardown(calls);
}

/* a 180 that authorizes early media itself: no ringback of ours */
static void test_no_ringback_with_early_media(void)
{
    ImsCalls *calls = setup();
    g_autofree char *invite = NULL, *r180 = NULL;
    g_autofree char *s180 = sdp(30000, "sendrecv");

    g_assert_cmpuint(ims_calls_dial(calls, "+31600000000", NULL), ==, 1);
    invite = g_strdup(last_sent());
    r180 = invite_response(invite, 180, "Ringing", "P-Early-Media: sendonly\r\n", s180);
    feed(r180);
    g_assert_false(ringback_playing);
    teardown(calls);
}

/* the ringback is the ringing call's: the held call's far end hanging up
 * leaves it */
static void test_ringback_owned_by_call(void)
{
    ImsCalls *calls = setup();
    g_autofree char *invite = NULL, *r180 = NULL;

    incoming_answered(calls);
    g_assert_cmpuint(ims_calls_dial(calls, "+31633333333", NULL), ==, 2);
    answer_last_reinvite("recvonly");               /* call 1 held, the INVITE goes */
    invite = g_strdup(last_sent());
    g_assert_true(g_str_has_prefix(invite, "INVITE tel:+31633333333 "));
    r180 = invite_response(invite, 180, "Ringing", NULL, NULL);
    feed(r180);
    g_assert_true(ringback_playing);
    feed("BYE sip:me@10.0.0.2:5060 SIP/2.0\r\n"
         "Via: SIP/2.0/TCP 10.0.0.1:5060;branch=z9hG4bKbye\r\n"
         "From: <sip:+31611111111@ims.example.org>;tag=far\r\n"
         "To: <sip:me@ims.example.org>;tag=x\r\nCall-ID: in1@far\r\nCSeq: 3 BYE\r\n"
         "Content-Length: 0\r\n\r\n");
    g_assert_cmpstr(state_of(calls, 1), ==, "");
    g_assert_true(ringback_playing);
    teardown(calls);
}

static void run_ms(guint ms)
{
    gboolean done = FALSE;
    guint id = g_timeout_add(ms, quit_cb_tones, &done);

    while (!done)
        g_main_context_iteration(NULL, TRUE);
    (void)id;
}

/* a key held when the call goes (another call stays, so the keypad
 * pipeline is not torn down with the last call): its tone stops */
static void test_keypad_tone_stops_with_call(void)
{
    ImsCalls *calls = setup();
    g_autofree char *in2 = second_invite("in2@far", "+31622222222");

    incoming_answered(calls);
    feed(in2);                                       /* waiting: stays */
    g_assert_true(ims_calls_send_tones(calls, "5", NULL));
    run_ms(20);
    g_assert_cmpint(keypad_key, ==, '5');
    g_assert_true(ims_calls_hangup(calls, 1, IMS_CALL_HANGUP_TERMINATE, NULL));
    run_ms(400);
    g_assert_cmpint(keypad_key, ==, 0);
    teardown(calls);
}

int main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);
    parser_init();
    g_test_add_func("/call/early-media-runs-on", test_early_media_runs_on);
    g_test_add_func("/call/answer-reported-before-media", test_answer_reported_before_media);
    g_test_add_func("/call/incoming-answer-reported-before-media",
                    test_incoming_answer_reported_before_media);
    g_test_add_func("/call/incoming-retransmission", test_incoming_retransmission);
    g_test_add_func("/call/remote-hold-answered-recvonly", test_remote_hold_answered_recvonly);
    g_test_add_func("/call/remote-hold-session-level", test_remote_hold_session_level);
    g_test_add_func("/call/remote-hold-reported", test_remote_hold_reported);
    g_test_add_func("/call/own-hold-not-remote", test_own_hold_not_remote);
    g_test_add_func("/call/hold-and-resume", test_hold_and_resume);
    g_test_add_func("/call/reinvite-without-offer-held", test_reinvite_without_offer_held);
    g_test_add_func("/call/reinvite-without-offer-active", test_reinvite_without_offer_active);
    g_test_add_func("/call/hold-refused", test_hold_refused);
    g_test_add_func("/call/hold-481-ends-call", test_hold_481_ends_call);
    g_test_add_func("/call/hold-glare", test_hold_glare);
    g_test_add_func("/call/far-reinvite-while-held", test_far_reinvite_while_held);
    g_test_add_func("/call/reinvite-2xx-retransmission", test_reinvite_2xx_retransmission);
    g_test_add_func("/call/hold-fails-when-call-ends", test_hold_fails_when_call_ends);
    g_test_add_func("/call/remote-hangup-reason-first", test_remote_hangup_reason_first);
    g_test_add_func("/call/local-hangup-reason-first", test_local_hangup_reason_first);
    g_test_add_func("/call/waiting", test_call_waiting);
    g_test_add_func("/call/hold-and-answer", test_hold_and_answer);
    g_test_add_func("/call/swap-active-and-held", test_swap_active_and_held);
    g_test_add_func("/call/release-and-answer", test_release_and_answer);
    g_test_add_func("/call/swap-hold-refused", test_swap_hold_refused);
    g_test_add_func("/call/dial-holds-active-first", test_dial_holds_active_first);
    g_test_add_func("/call/dial-hold-refused", test_dial_hold_refused);
    g_test_add_func("/call/dial-hangup-before-invite", test_dial_hangup_before_invite);
    g_test_add_func("/call/waiting-cancelled", test_waiting_cancelled);
    g_test_add_func("/call/swap-hold-refused-keeps-held", test_swap_hold_refused_keeps_held);
    g_test_add_func("/call/swap-held-and-waiting", test_swap_held_and_waiting);
    g_test_add_func("/call/conference-merge", test_conference_merge);
    g_test_add_func("/call/conference-drop-party", test_conference_drop_party);
    g_test_add_func("/call/conference-party-leaves", test_conference_party_leaves);
    g_test_add_func("/call/conference-hold", test_conference_hold);
    g_test_add_func("/call/conference-factory-refused", test_conference_factory_refused);
    g_test_add_func("/call/conference-refer-refused", test_conference_refer_refused);
    g_test_add_func("/call/conference-refers-refused", test_conference_refers_refused);
    g_test_add_func("/call/conference-factory-option", test_conference_factory_option);
    g_test_add_func("/call/conference-freed-mid-merge", test_conference_freed_mid_merge);
    g_test_add_func("/call/conference-refer-tel-party", test_conference_refer_tel_party);
    g_test_add_func("/call/conference-subscribe-in-dialog", test_conference_subscribe_in_dialog);
    g_test_add_func("/call/conference-subscribe-refused", test_conference_subscribe_refused);
    g_test_add_func("/call/conference-refer-unanswered", test_conference_refer_unanswered);
    g_test_add_func("/call/conference-needs-two", test_conference_needs_two);
    g_test_add_func("/call/conference-party-by-asserted-number",
                    test_conference_party_by_asserted_number);
    g_test_add_func("/call/invite-unanswered", test_invite_unanswered);
    g_test_add_func("/call/invite-heard", test_invite_heard);
    g_test_add_func("/call/ringback-then-early-media", test_ringback_then_early_media);
    g_test_add_func("/call/no-ringback-with-early-media", test_no_ringback_with_early_media);
    g_test_add_func("/call/ringback-owned-by-call", test_ringback_owned_by_call);
    g_test_add_func("/call/keypad-tone-stops-with-call", test_keypad_tone_stops_with_call);
    return g_test_run();
}
