/*
 * IMS registration with IMS-AKA and sec-agree (TS 24.229 5.1.1, TS 33.203)
 *
 *   REGISTER (unprotected, Security-Client)  -> 401 + challenge + Security-Server
 *   AKA on the USIM (resync once with AUTS)  -> IPsec SAs to the P-CSCF
 *   REGISTER (protected, TCP, Security-Verify) -> 200 OK
 *   refresh before expiry; de-REGISTER on stop
 *
 * Failures back off (60 s doubling to 1 h). Two final rejections in a row
 * (403 and the like) stop registration until the tunnel changes, so a
 * misconfiguration cannot get the SIM barred.
 *
 * Copyright (C) 2026 Herman van Hazendonk <github.com@herrie.org>
 * SPDX-License-Identifier: Apache-2.0
 */
#include "imsd.h"

#include <osipparser2/osip_parser.h>
#include <stdlib.h>
#include <string.h>

#define UDP_LIMIT 1300                 /* TS 24.229 / RFC 3261 18.1.1 */
#define RESPONSE_TIMEOUT_S 32          /* 64*T1 */
/* The first REGISTER over an ePDG tunnel nothing has been heard over yet.
 * Odido answers it with a 401 in under 0.5 s; a tunnel with no ESP
 * downlink (it happens) answers never, and 32 s of waiting for that was
 * most of the ~46 s unregistered before the tunnel was set up again.
 * 10 s is 20 times the usual answer and leaves room for a slow ePDG, while
 * a tunnel that has carried an answer keeps the full 64*T1. */
#ifndef FRESH_TIMEOUT_S
#define FRESH_TIMEOUT_S 10
#endif
#define BACKOFF_MIN_S 60
#define BACKOFF_MAX_S 3600
/* a modem or SIM that became usable: retry after this, so the burst of
 * oFono changes that comes with it (Powered, Online, SIM read) is in */
#ifndef MODEM_KICK_MS
#define MODEM_KICK_MS 1000
#endif
#define MAX_REJECTIONS 2
/* the SIM busy with another authentication: the REGISTER again this soon,
 * so many times, before it counts as a failure */
#ifndef SIM_BUSY_MS
#define SIM_BUSY_MS 3000
#endif
#define SIM_BUSY_TRIES 5
/* the card's ISIM identities not all read by oFono: look again this often,
 * for this long, then register as without an ISIM (oFono leaves one unset
 * for good when its read fails) */
#ifndef ISIM_RETRY_MS
#define ISIM_RETRY_MS 3000
#endif
#ifndef ISIM_WAIT_MS
#define ISIM_WAIT_MS 30000
#endif
/* back on LTE: an early retry at most this often */
#ifndef COVERAGE_RETRY_MIN_S
#define COVERAGE_RETRY_MIN_S 60
#endif
#define DEFAULT_EXPIRES 600000
#define SA_REQID_BASE 0x4d530000u      /* our reqids, apart from charon's */

typedef enum {
    STEP_NONE,
    STEP_INITIAL,         /* unprotected REGISTER outstanding */
    STEP_PROTECTED,       /* protected REGISTER outstanding */
    STEP_REFRESH,         /* protected re-REGISTER outstanding */
    STEP_DEREGISTER,
    STEP_AKA              /* waiting for the SIM */
} Step;

struct _ImsReg {
    GDBusConnection *bus;
    char *modem;
    ImsModemWatch *modem_watch;       /* retries at once when it is usable */
    ImsRegStateFunc changed;
    gpointer user_data;
    ImsRegState state;

    ImsEnv *env;
    ImsSim *sim;
    int pcscf_idx;
    char *domain, *impi, *impu, *instance;
    char *conf_factory;               /* the SIM's, ims_conf_factory() */

    ImsTransport *tp;
    guint16 port_uc, port_us;
    guint32 spi_uc, spi_us;
    ImsSaSet *sa;
    ImsSecMech chosen;
    char *security_verify;            /* the Security-Server value, verbatim */

    char *call_id, *from_tag;
    guint32 cseq;
    Step step;
    guint32 pending_cseq;
    ImsChallenge chal;
    guint8 res[16];
    gsize res_len;
    guint32 nc;
    gboolean resynced;
    guint sim_busy;                   /* busy answers in a row */
    gint64 isim_wait_since;           /* monotonic us; 0: not waiting */
    gboolean isim_waiting;            /* the timer is the ISIM's next look */
    gint64 coverage_retry_at;         /* monotonic us of the last one; 0: none */
    char *fw_addr;                    /* the firewall hole is open to this... */
    guint16 fw_port;                  /* ... server port; NULL: none */
    gboolean heard;                   /* any answer over this env */
    guint aka_serial;                 /* drops stale AKA replies */

    char **assoc;
    char *service_route;
    guint expires;

    guint timeout;                    /* response timeout */
    guint timer;                      /* refresh / retry */
    guint backoff;
    int rejections;
    gboolean halted;

    GCallback stop_done;
    gpointer stop_data;
    ImsEnv *next_env;                 /* to register over once de-registered */

    gboolean voice;                   /* advertise MMTel: calls come here */
    gboolean sms;                     /* advertise SMS over IP (TS 24.341) */
    ImsCell cell;                     /* the LTE cell, for PANI */
    gboolean has_cell;
    ImsRegSipFunc sip_cb;             /* everything that is not REGISTER */
    gpointer sip_data;
};

#define MMTEL_ICSI "urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel"

static void send_register(ImsReg *reg, Step step);

const char *ims_reg_state_name(ImsRegState s)
{
    switch (s) {
    case IMS_REG_IDLE: return "idle";
    case IMS_REG_REGISTERING: return "registering";
    case IMS_REG_REGISTERED: return "registered";
    case IMS_REG_FAILED: return "failed";
    }
    return "unknown";
}

static void set_state(ImsReg *reg, ImsRegState s)
{
    if (reg->state == s)
        return;
    g_message("registration: %s -> %s", ims_reg_state_name(reg->state),
              ims_reg_state_name(s));
    reg->state = s;
    if (reg->changed)
        reg->changed(reg, s, reg->user_data);
}

static void clear_timer(guint *id)
{
    if (*id) {
        g_source_remove(*id);
        *id = 0;
    }
}

static gboolean free_transport_idle(gpointer data)
{
    ims_transport_free(data);
    return G_SOURCE_REMOVE;
}

/* the SAs and the firewall hole for their server port go together */
static void fw_close(ImsReg *reg)
{
    if (!reg->fw_addr)
        return;
    ims_fw_allow(reg->fw_addr, reg->fw_port, FALSE, NULL);
    g_clear_pointer(&reg->fw_addr, g_free);
    reg->fw_port = 0;
}

static void fw_open(ImsReg *reg)
{
    GError *e = NULL;

    if (!g_strcmp0(reg->fw_addr, reg->env->vip) && reg->fw_port == reg->port_us)
        return;
    fw_close(reg);
    if (!ims_fw_allow(reg->env->vip, reg->port_us, TRUE, &e)) {
        g_warning("firewall: %s; requests from the P-CSCF (incoming calls) may not "
                  "get in", e->message);
        g_error_free(e);
        return;
    }
    reg->fw_addr = g_strdup(reg->env->vip);
    reg->fw_port = reg->port_us;
}

static void drop_sa(ImsReg *reg)
{
    if (reg->sa) {
        ims_sa_set_free(reg->sa);
        reg->sa = NULL;
    }
    fw_close(reg);
}

static void teardown(ImsReg *reg)
{
    clear_timer(&reg->timeout);
    clear_timer(&reg->timer);
    reg->isim_waiting = FALSE;
    reg->aka_serial++;
    reg->step = STEP_NONE;
    drop_sa(reg);
    /* teardown can run from inside the transport's receive callback, so the
     * transport goes away from an idle callback; on_recv ignores it until */
    if (reg->tp) {
        g_idle_add(free_transport_idle, reg->tp);
        reg->tp = NULL;
    }
    ims_sec_mech_clear(&reg->chosen);
    g_clear_pointer(&reg->security_verify, g_free);
    ims_challenge_clear(&reg->chal);
    memset(reg->res, 0, sizeof(reg->res));
    g_clear_pointer(&reg->call_id, g_free);
    g_clear_pointer(&reg->from_tag, g_free);
    g_clear_pointer(&reg->assoc, g_strfreev);
    g_clear_pointer(&reg->service_route, g_free);
    ims_sim_free(reg->sim);
    reg->sim = NULL;
    g_clear_pointer(&reg->domain, g_free);
    g_clear_pointer(&reg->conf_factory, g_free);
    g_clear_pointer(&reg->impi, g_free);
    g_clear_pointer(&reg->impu, g_free);
    g_clear_pointer(&reg->instance, g_free);
}

static const char *pcscf(ImsReg *reg)
{
    return reg->env->pcscf[reg->pcscf_idx % reg->env->n_pcscf];
}

/* ------------------------------------------------------------ retries */

static gboolean retry_cb(gpointer data)
{
    ImsReg *reg = data;
    ImsEnv *env = reg->env;

    reg->timer = 0;
    reg->isim_waiting = FALSE;
    reg->env = NULL;
    teardown(reg);
    reg->env = env;
    ims_reg_start(reg, NULL);
    return G_SOURCE_REMOVE;
}

/* The modem or its SIM became usable (airplane mode off, the SIM read):
 * a registration waiting out its backoff tries again now, from the
 * shortest backoff. One rejected too often has no retry timer: it waits
 * for a new tunnel. */
void ims_reg_retry_now(ImsReg *reg, const char *why)
{
    if (!reg || (reg->state != IMS_REG_FAILED && !reg->isim_waiting) || !reg->timer)
        return;
    g_message("%s: retrying now", why);
    clear_timer(&reg->timer);
    reg->backoff = BACKOFF_MIN_S;
    reg->timer = g_timeout_add(MODEM_KICK_MS, retry_cb, reg);
}

/* back in coverage: as ims_reg_retry_now, unless the last failure was the
 * network refusing the registration (that waits out its backoff), or the
 * last such retry is under a minute old */
void ims_reg_retry_on_coverage(ImsReg *reg)
{
    gint64 now = g_get_monotonic_time();

    if (!reg || reg->state != IMS_REG_FAILED || !reg->timer)
        return;
    if (reg->rejections) {
        g_message("on LTE again: the network refused the last registration; "
                  "keeping the backoff");
        return;
    }
    if (reg->coverage_retry_at &&
        now - reg->coverage_retry_at < (gint64)COVERAGE_RETRY_MIN_S * G_USEC_PER_SEC)
        return;
    reg->coverage_retry_at = now;
    ims_reg_retry_now(reg, "on LTE again");
}

static void modem_usable(gpointer data)
{
    ims_reg_retry_now(data, "modem or SIM usable");
}

static void fail(ImsReg *reg, gboolean rejection, const char *why)
{
    clear_timer(&reg->timeout);
    drop_sa(reg);
    reg->step = STEP_NONE;
    set_state(reg, IMS_REG_FAILED);
    if (rejection && ++reg->rejections >= MAX_REJECTIONS) {
        g_warning("registration rejected %d times (%s); not retrying until "
                  "the tunnel changes", reg->rejections, why);
        reg->halted = TRUE;
        return;
    }
    if (!rejection)
        reg->pcscf_idx++;              /* try the next P-CSCF */
    g_warning("registration failed (%s); retrying in %u s", why, reg->backoff);
    clear_timer(&reg->timer);
    reg->timer = g_timeout_add_seconds(reg->backoff, retry_cb, reg);
    reg->backoff = MIN(reg->backoff * 2, BACKOFF_MAX_S);
}

static void start_next(ImsReg *reg);

/* how long to wait for the answer to a REGISTER sent as step */
static guint response_wait(const ImsReg *reg, Step step)
{
    if (step == STEP_DEREGISTER)
        return 4;
    /* nothing heard over the tunnel: only the first REGISTER can be out */
    if (!reg->heard && reg->env && reg->env->bearer == IMS_BEARER_EPDG)
        return FRESH_TIMEOUT_S;
    return RESPONSE_TIMEOUT_S;
}

static gboolean response_timeout(gpointer data)
{
    ImsReg *reg = data;

    reg->timeout = 0;
    if (reg->step == STEP_DEREGISTER) {
        GCallback cb = reg->stop_done;

        /* registered no longer, answer or not: a stop without a callback
         * (the tunnel went away) stayed "registered" here for good */
        g_message("no answer to de-REGISTER");
        reg->step = STEP_NONE;
        reg->stop_done = NULL;
        teardown(reg);
        set_state(reg, IMS_REG_IDLE);
        if (cb)
            ((void (*)(gpointer))cb)(reg->stop_data);
        else
            start_next(reg);
        return G_SOURCE_REMOVE;
    }
    fail(reg, FALSE, "no response from the P-CSCF");
    return G_SOURCE_REMOVE;
}

/* ------------------------------------------------------------ message */

static char *security_client(ImsReg *reg)
{
    /* two offers keep the unprotected REGISTER under the UDP limit */
    return g_strdup_printf(
        "ipsec-3gpp;alg=hmac-sha-1-96;ealg=null;spi-c=%u;spi-s=%u;port-c=%u;port-s=%u, "
        "ipsec-3gpp;alg=hmac-sha-1-96;ealg=aes-cbc;spi-c=%u;spi-s=%u;port-c=%u;port-s=%u",
        reg->spi_uc, reg->spi_us, reg->port_uc, reg->port_us,
        reg->spi_uc, reg->spi_us, reg->port_uc, reg->port_us);
}

static char *build_register(ImsReg *reg, const char *transport,
                            const char *authorization, gboolean verify,
                            guint expires)
{
    GString *m = g_string_new(NULL);
    g_autofree char *branch = ims_random_token(8);
    g_autofree char *sec = security_client(reg);
    g_autofree char *host = ims_sip_host(reg->env->vip);

    reg->cseq++;
    g_string_append_printf(m, "REGISTER sip:%s SIP/2.0\r\n", reg->domain);
    g_string_append_printf(m, "Via: SIP/2.0/%s %s:%u;branch=z9hG4bK%s;rport\r\n",
                           transport, host, reg->port_us, branch);
    g_string_append(m, "Max-Forwards: 70\r\n");
    g_string_append_printf(m, "From: <%s>;tag=%s\r\n", reg->impu, reg->from_tag);
    g_string_append_printf(m, "To: <%s>\r\n", reg->impu);
    g_string_append_printf(m, "Call-ID: %s\r\n", reg->call_id);
    g_string_append_printf(m, "CSeq: %u REGISTER\r\n", reg->cseq);
    g_string_append_printf(m, "Contact: <sip:%s@%s:%u>;expires=%u",
                           reg->sim->imsi, host, reg->port_us, expires);
    if (reg->instance)
        g_string_append_printf(m, ";+sip.instance=\"<%s>\"", reg->instance);
    /* MMTel only with voice on: without it the network keeps calls on the
     * CS side; likewise SMS over IP (TS 24.341 5.3.1.1) only with it on */
    if (reg->sms)
        g_string_append(m, ";+g.3gpp.smsip");
    if (reg->voice)
        g_string_append(m, ";+g.3gpp.icsi-ref=\"" MMTEL_ICSI "\";audio");
    g_string_append(m, "\r\n");
    g_string_append_printf(m, "Expires: %u\r\n", expires);
    g_string_append_printf(m, "Authorization: %s\r\n", authorization);
    g_string_append_printf(m, "Security-Client: %s\r\n", sec);
    if (verify && reg->security_verify)
        g_string_append_printf(m, "Security-Verify: %s\r\n", reg->security_verify);
    /* TS 24.229 5.1.1.2.1, over either bearer: IEEE-802.11 over the ePDG */
    {
        g_autofree char *pani = ims_reg_pani(reg);

        g_string_append_printf(m, "P-Access-Network-Info: %s\r\n", pani);
    }
    g_string_append(m, "Require: sec-agree\r\nProxy-Require: sec-agree\r\n"
                       "Supported: path, sec-agree\r\n"
                       "Allow: INVITE, ACK, CANCEL, BYE, UPDATE, PRACK, NOTIFY, MESSAGE, OPTIONS\r\n"
                       "User-Agent: luneos-imsd/" IMSD_VERSION "\r\n"
                       "Content-Length: 0\r\n\r\n");
    return g_string_free(m, FALSE);
}

static char *initial_authorization(ImsReg *reg)
{
    return g_strdup_printf("Digest username=\"%s\",realm=\"%s\",uri=\"sip:%s\","
                           "nonce=\"\",response=\"\"",
                           reg->impi, reg->domain, reg->domain);
}

static gboolean transmit(ImsReg *reg, const char *msg, gboolean protected_path,
                         GError **error)
{
    gsize len = strlen(msg);

    ims_log_redacted(">> ", msg);
    if (protected_path)
        return ims_transport_send_tcp(reg->tp, pcscf(reg), reg->chosen.port_s,
                                      msg, len, error);
    if (len <= UDP_LIMIT)
        return ims_transport_send_udp(reg->tp, FALSE, pcscf(reg), 5060, msg,
                                      len, error);
    return ims_transport_send_tcp(reg->tp, pcscf(reg), 5060, msg, len, error);
}

static void send_register(ImsReg *reg, Step step)
{
    g_autofree char *auth = NULL, *msg = NULL, *uri = NULL, *cnonce = NULL;
    GError *error = NULL;
    gboolean prot = step != STEP_INITIAL;
    guint expires = step == STEP_DEREGISTER ? 0 : DEFAULT_EXPIRES;
    const char *transport;

    if (step == STEP_INITIAL) {
        auth = initial_authorization(reg);
    } else {
        uri = g_strdup_printf("sip:%s", reg->domain);
        cnonce = ims_random_token(8);
        auth = ims_digest_authorization(&reg->chal, reg->impi, "REGISTER", uri,
                                        reg->res, reg->res_len, ++reg->nc,
                                        cnonce, NULL);
    }
    /* the Via transport has to say what the message really travels over */
    if (prot) {
        transport = "TCP";
    } else {
        g_autofree char *probe = build_register(reg, "UDP", auth, FALSE, expires);

        reg->cseq--;
        transport = strlen(probe) <= UDP_LIMIT ? "UDP" : "TCP";
    }
    msg = build_register(reg, transport, auth, prot, expires);
    reg->step = step;
    reg->pending_cseq = reg->cseq;
    if (!transmit(reg, msg, prot, &error)) {
        g_warning("sending REGISTER: %s", error->message);
        g_error_free(error);
        if (step == STEP_DEREGISTER) {
            response_timeout(reg);
            return;
        }
        fail(reg, FALSE, "send failed");
        return;
    }
    clear_timer(&reg->timeout);
    reg->timeout = g_timeout_add_seconds(response_wait(reg, step), response_timeout, reg);
}

static void send_resync(ImsReg *reg, const guint8 auts[14])
{
    g_autofree char *b64 = g_base64_encode(auts, 14);
    g_autofree char *extra = g_strdup_printf("auts=\"%s\"", b64);
    g_autofree char *uri = g_strdup_printf("sip:%s", reg->domain);
    g_autofree char *cnonce = ims_random_token(8);
    g_autofree char *auth = NULL, *probe = NULL, *msg = NULL;
    GError *error = NULL;

    /* RFC 3310 3.4: response computed over an empty password */
    auth = ims_digest_authorization(&reg->chal, reg->impi, "REGISTER", uri,
                                    NULL, 0, 1, cnonce, extra);
    probe = build_register(reg, "UDP", auth, FALSE, DEFAULT_EXPIRES);
    reg->cseq--;
    msg = build_register(reg, strlen(probe) <= UDP_LIMIT ? "UDP" : "TCP", auth,
                         FALSE, DEFAULT_EXPIRES);
    reg->step = STEP_INITIAL;
    reg->pending_cseq = reg->cseq;
    if (!transmit(reg, msg, FALSE, &error)) {
        g_warning("sending resync REGISTER: %s", error->message);
        g_error_free(error);
        fail(reg, FALSE, "send failed");
        return;
    }
    clear_timer(&reg->timeout);
    reg->timeout = g_timeout_add_seconds(RESPONSE_TIMEOUT_S, response_timeout, reg);
}

/* ---------------------------------------------------------------- AKA */

typedef struct {
    ImsReg *reg;
    guint serial;
} AkaCtx;

static void aka_done(const ImsAka *aka, gpointer data)
{
    AkaCtx *ctx = data;
    ImsReg *reg = ctx->reg;
    GError *error = NULL;
    ImsSaSet *set;

    if (ctx->serial != reg->aka_serial) {
        g_free(ctx);
        return;
    }
    g_free(ctx);
    if (aka->result == IMS_AKA_SYNC_FAILURE) {
        if (reg->resynced) {
            fail(reg, TRUE, "second AKA sync failure");
            return;
        }
        reg->resynced = TRUE;
        g_message("SIM reports an AKA sequence failure; resynchronising");
        send_resync(reg, aka->auts);
        return;
    }
    if (aka->result != IMS_AKA_OK && aka->busy && ++reg->sim_busy <= SIM_BUSY_TRIES) {
        g_message("SIM busy with another authentication; registering again in %d ms",
                  SIM_BUSY_MS);
        clear_timer(&reg->timeout);
        reg->step = STEP_NONE;
        clear_timer(&reg->timer);
        reg->timer = g_timeout_add(SIM_BUSY_MS, retry_cb, reg);
        return;
    }
    if (aka->result != IMS_AKA_OK) {
        reg->sim_busy = 0;
        fail(reg, FALSE, aka->error ? aka->error : "AKA failed");
        return;
    }
    reg->sim_busy = 0;
    memcpy(reg->res, aka->res, aka->res_len);
    reg->res_len = aka->res_len;
    reg->nc = 0;

    set = g_new0(ImsSaSet, 1);
    set->ue = g_strdup(reg->env->vip);
    set->pcscf = g_strdup(pcscf(reg));
    if (reg->env->bearer == IMS_BEARER_EPDG) {
        /* nested in the tunnel; over LTE they stand alone */
        set->tunnel_local = g_strdup(reg->env->local);
        set->tunnel_remote = g_strdup(reg->env->epdg);
        set->tunnel_reqid = reg->env->reqid;
    }
    set->port_uc = reg->port_uc;
    set->port_us = reg->port_us;
    set->port_pc = reg->chosen.port_c;
    set->port_ps = reg->chosen.port_s;
    set->spi_uc = reg->spi_uc;
    set->spi_us = reg->spi_us;
    set->spi_pc = reg->chosen.spi_c;
    set->spi_ps = reg->chosen.spi_s;
    set->alg = g_strdup(reg->chosen.alg);
    set->ealg = g_strdup(reg->chosen.ealg);
    memcpy(set->ik, aka->ik, 16);
    memcpy(set->ck, aka->ck, 16);
    set->reqid_base = SA_REQID_BASE;
    if (reg->sa) {
        ims_sa_set_free(reg->sa);
        reg->sa = NULL;
    }
    if (!ims_xfrm_install(set, &error)) {
        g_warning("installing the IMS SAs: %s", error->message);
        g_error_free(error);
        ims_sa_set_free(set);
        fail(reg, FALSE, "xfrm");
        return;
    }
    reg->sa = set;
    g_message("IMS SAs installed (%s/%s, P-CSCF ports %u/%u)", set->alg,
              set->ealg, set->port_pc, set->port_ps);
    fw_open(reg);
    send_register(reg, STEP_PROTECTED);
}

/* --------------------------------------------------------- responses */

static char *header(osip_message_t *msg, const char *name, int idx)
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

static char *all_headers(osip_message_t *msg, const char *name)
{
    GString *s = g_string_new(NULL);
    char *v;

    for (int i = 0; (v = header(msg, name, i)); i++) {
        if (s->len)
            g_string_append(s, ", ");
        g_string_append(s, v);
        g_free(v);
    }
    return g_string_free(s, s->len == 0);
}

static void handle_401(ImsReg *reg, osip_message_t *msg)
{
    osip_www_authenticate_t *wa = NULL;
    char *wastr = NULL;
    g_autofree char *secsrv = NULL;
    GArray *mechs;
    gsize nlen = 0;
    guchar *nonce;
    AkaCtx *ctx;

    ims_challenge_clear(&reg->chal);
    if (osip_message_get_www_authenticate(msg, 0, &wa) < 0 || !wa ||
        osip_www_authenticate_to_str(wa, &wastr) != 0 ||
        !ims_challenge_parse(wastr, &reg->chal)) {
        osip_free(wastr);
        fail(reg, TRUE, "401 without a usable challenge");
        return;
    }
    osip_free(wastr);
    if (reg->chal.algorithm && g_ascii_strcasecmp(reg->chal.algorithm, "AKAv1-MD5")) {
        fail(reg, TRUE, "challenge is not AKAv1-MD5");
        return;
    }
    secsrv = all_headers(msg, "security-server");
    if (!secsrv) {
        fail(reg, TRUE, "401 without Security-Server");
        return;
    }
    mechs = ims_sec_parse(secsrv);
    ims_sec_mech_clear(&reg->chosen);
    for (guint i = 0; i < mechs->len; i++) {
        ImsSecMech *m = &g_array_index(mechs, ImsSecMech, i);

        if (ims_sec_supported(m) && (!reg->chosen.alg || m->q > reg->chosen.q)) {
            ims_sec_mech_clear(&reg->chosen);
            reg->chosen = *m;
            reg->chosen.alg = g_strdup(m->alg);
            reg->chosen.ealg = g_strdup(m->ealg);
        }
    }
    g_array_free(mechs, TRUE);
    if (!reg->chosen.alg) {
        fail(reg, TRUE, "no supported Security-Server mechanism");
        return;
    }
    g_free(reg->security_verify);
    reg->security_verify = g_strdup(secsrv);

    nonce = g_base64_decode(reg->chal.nonce, &nlen);
    if (nlen < 32) {
        g_free(nonce);
        fail(reg, TRUE, "AKA nonce too short");
        return;
    }
    ctx = g_new0(AkaCtx, 1);
    ctx->reg = reg;
    ctx->serial = ++reg->aka_serial;
    reg->step = STEP_AKA;
    clear_timer(&reg->timeout);
    ims_sim_aka(reg->bus, reg->sim, nonce, nonce + 16, aka_done, ctx);
    g_free(nonce);
}

static guint contact_expires(ImsReg *reg, osip_message_t *msg)
{
    osip_contact_t *c = NULL;
    for (int i = 0; !osip_message_get_contact(msg, i, &c) && c; i++) {
        osip_generic_param_t *p = NULL;

        if (!c->url || !ims_sip_host_is(c->url->host, reg->env->vip) ||
            !c->url->port || strtoul(c->url->port, NULL, 10) != reg->port_us)
            continue;
        if (!osip_contact_param_get_byname(c, "expires", &p) && p && p->gvalue)
            return (guint)strtoul(p->gvalue, NULL, 10);
    }
    {
        g_autofree char *e = header(msg, "expires", 0);

        if (e)
            return (guint)strtoul(e, NULL, 10);
    }
    return 0;
}

static gboolean refresh_cb(gpointer data)
{
    ImsReg *reg = data;

    reg->timer = 0;
    send_register(reg, STEP_REFRESH);
    return G_SOURCE_REMOVE;
}

static void handle_200(ImsReg *reg, osip_message_t *msg)
{
    GPtrArray *uris = g_ptr_array_new();
    char *v;
    guint refresh;

    reg->expires = contact_expires(reg, msg);
    if (!reg->expires) {
        g_ptr_array_free(uris, TRUE);
        fail(reg, FALSE, "200 OK without our contact's expiry");
        return;
    }
    for (int i = 0; (v = header(msg, "p-associated-uri", i)); i++) {
        g_auto(GStrv) parts = g_strsplit(v, ",", -1);

        for (char **p = parts; *p; p++) {
            char *u = g_strstrip(*p);
            char *lt = strchr(u, '<'), *gt = lt ? strchr(lt, '>') : NULL;

            g_ptr_array_add(uris, lt && gt ? g_strndup(lt + 1, gt - lt - 1)
                                           : g_strdup(u));
        }
        g_free(v);
    }
    g_ptr_array_add(uris, NULL);
    g_strfreev(reg->assoc);
    reg->assoc = (char **)g_ptr_array_free(uris, FALSE);
    g_free(reg->service_route);
    reg->service_route = all_headers(msg, "service-route");

    reg->rejections = 0;
    reg->backoff = BACKOFF_MIN_S;
    reg->resynced = FALSE;
    reg->step = STEP_NONE;
    /* TS 24.229 5.1.1.4: refresh 600 s before expiry, or at half the
     * time for short registrations */
    refresh = reg->expires > 1200 ? reg->expires - 600 : reg->expires / 2;
    clear_timer(&reg->timer);
    reg->timer = g_timeout_add_seconds(MAX(refresh, 30), refresh_cb, reg);
    g_message("registered for %u s, refresh in %u s", reg->expires,
              MAX(refresh, 30));
    set_state(reg, IMS_REG_REGISTERED);
}

static void handle_response(ImsReg *reg, osip_message_t *msg)
{
    int code = msg->status_code;
    Step step = reg->step;

    if (!msg->cseq || !msg->cseq->number || !msg->call_id ||
        g_strcmp0(msg->cseq->method, "REGISTER") ||
        (guint32)strtoul(msg->cseq->number, NULL, 10) != reg->pending_cseq)
        return;
    if (!reg->call_id || !msg->call_id->number ||
        !g_str_has_prefix(reg->call_id, msg->call_id->number))
        return;
    /* nothing outstanding (a failure, or waiting out a busy SIM): a late
     * or repeated answer is stale */
    reg->heard = TRUE;
    if (code < 200 || step == STEP_NONE)
        return;
    clear_timer(&reg->timeout);

    if (step == STEP_DEREGISTER) {
        GCallback cb = reg->stop_done;

        g_message("de-REGISTER: %d", code);
        reg->stop_done = NULL;
        teardown(reg);
        set_state(reg, IMS_REG_IDLE);
        if (cb)
            ((void (*)(gpointer))cb)(reg->stop_data);
        else
            start_next(reg);
        return;
    }
    if (code == 401 && step == STEP_INITIAL) {
        handle_401(reg, msg);
    } else if (code == 401 && step == STEP_REFRESH) {
        /* re-authentication: start over with a fresh registration */
        g_message("network re-authenticates; registering afresh");
        retry_cb(reg);
    } else if (code >= 200 && code < 300 &&
               (step == STEP_PROTECTED || step == STEP_REFRESH)) {
        handle_200(reg, msg);
    } else {
        g_autofree char *why = g_strdup_printf("%d %s", code,
                                               msg->reason_phrase ? msg->reason_phrase : "");
        /* 5xx/408/480/503: the P-CSCF's trouble, not ours */
        fail(reg, code == 403 || code == 404 || code == 494 || code == 401 ||
                  (code >= 400 && code < 500 && code != 408 && code != 480),
             why);
    }
}

static void reply(ImsReg *reg, osip_message_t *req, int code, ImsTpKind kind,
                  const char *peer, guint16 pport, guint16 lport)
{
    osip_message_t *resp = NULL;
    char *text = NULL;
    size_t len = 0;

    if (osip_message_init(&resp) != 0)
        return;
    osip_message_set_version(resp, osip_strdup("SIP/2.0"));
    osip_message_set_status_code(resp, code);
    osip_message_set_reason_phrase(resp, osip_strdup(osip_message_get_reason(code)));
    for (int i = 0; ; i++) {
        osip_via_t *via = NULL, *copy = NULL;

        if (osip_message_get_via(req, i, &via) < 0 || !via)
            break;
        osip_via_clone(via, &copy);
        osip_list_add(&resp->vias, copy, -1);
    }
    osip_from_clone(req->from, &resp->from);
    osip_to_clone(req->to, &resp->to);
    osip_call_id_clone(req->call_id, &resp->call_id);
    osip_cseq_clone(req->cseq, &resp->cseq);
    osip_message_set_content_length(resp, "0");
    if (!osip_message_to_str(resp, &text, &len)) {
        ims_transport_reply(reg->tp, kind, peer, pport, lport, text, len, NULL);
        osip_free(text);
    }
    osip_message_free(resp);
}

static void handle_request(ImsReg *reg, osip_message_t *msg, ImsTpKind kind,
                           const char *peer, guint16 pport, guint16 lport)
{
    const char *m = msg->sip_method;

    if (!g_strcmp0(m, "ACK"))
        return;
    if (!g_strcmp0(m, "OPTIONS") || !g_strcmp0(m, "NOTIFY")) {
        reply(reg, msg, 200, kind, peer, pport, lport);
        return;
    }
    /* calls and messages are not handled yet */
    reply(reg, msg, !g_strcmp0(m, "INVITE") ? 480 : 501, kind, peer, pport, lport);
}

static void on_recv(ImsTransport *tp, const char *data, gsize len,
                    ImsTpKind kind, const char *peer, guint16 pport,
                    guint16 lport, gpointer user_data)
{
    ImsReg *reg = user_data;
    osip_message_t *msg = NULL;

    if (tp != reg->tp)
        return;                        /* a transport being torn down */
    ims_log_redacted("<< ", data);
    if (osip_message_init(&msg) != 0)
        return;
    if (osip_message_parse(msg, data, len) != 0) {
        g_warning("unparsable SIP message from %s:%u", peer, pport);
        osip_message_free(msg);
        return;
    }
    if (MSG_IS_RESPONSE(msg) && msg->cseq &&
        !g_strcmp0(msg->cseq->method, "REGISTER"))
        handle_response(reg, msg);
    else if (reg->sip_cb && reg->state == IMS_REG_REGISTERED)
        reg->sip_cb(reg, msg, kind, peer, pport, lport, reg->sip_data);
    else if (MSG_IS_REQUEST(msg))
        handle_request(reg, msg, kind, peer, pport, lport);
    osip_message_free(msg);
}

/* ------------------------------------------------------------- public */

ImsReg *ims_reg_new(GDBusConnection *bus, const char *modem,
                    ImsRegStateFunc changed, gpointer user_data)
{
    static gboolean osip_ready;
    ImsReg *reg = g_new0(ImsReg, 1);

    if (!osip_ready) {
        parser_init();
        osip_ready = TRUE;
    }
    reg->bus = g_object_ref(bus);
    reg->modem = g_strdup(modem);
    reg->changed = changed;
    reg->user_data = user_data;
    reg->backoff = BACKOFF_MIN_S;
    reg->modem_watch = ims_modem_watch_new(bus, modem, modem_usable, reg);
    return reg;
}

void ims_reg_free(ImsReg *reg)
{
    if (!reg)
        return;
    ims_modem_watch_free(reg->modem_watch);
    teardown(reg);
    ims_env_free(reg->env);
    ims_env_free(reg->next_env);
    g_object_unref(reg->bus);
    g_free(reg->modem);
    g_free(reg);
}

/* env NULL: restart with the current one (retry) */
void ims_reg_start(ImsReg *reg, const ImsEnv *env)
{
    GError *error = NULL;

    if (env) {
        if (reg->env && ims_env_equal(reg->env, env) &&
            (reg->state == IMS_REG_REGISTERED || reg->state == IMS_REG_REGISTERING ||
             reg->halted || reg->timer))
            return;
        teardown(reg);
        ims_env_free(reg->env);
        reg->env = ims_env_copy(env);
        reg->heard = FALSE;
        reg->halted = FALSE;
        reg->rejections = 0;
        reg->backoff = BACKOFF_MIN_S;
        reg->pcscf_idx = 0;
        reg->isim_wait_since = 0;
    }
    if (!reg->env || reg->halted)
        return;

    reg->sim = ims_sim_read(reg->bus, reg->modem, &error);
    if (!reg->sim) {
        g_warning("SIM: %s", error->message);
        g_error_free(error);
        fail(reg, FALSE, "SIM not ready");
        return;
    }
    if (reg->sim->isim_pending) {
        gint64 now = g_get_monotonic_time();

        if (!reg->isim_wait_since)
            reg->isim_wait_since = now;
        if (now - reg->isim_wait_since < (gint64)ISIM_WAIT_MS * 1000) {
            /* not a failure: no backoff, no next P-CSCF, and still
             * registering for the bearer choice (a VoWiFi tunnel is not
             * wanted for it); oFono signalling an identity looks at once */
            g_message("SIM: ISIM identities not all read yet; looking again in %d ms",
                      ISIM_RETRY_MS);
            g_clear_pointer(&reg->sim, ims_sim_free);
            set_state(reg, IMS_REG_REGISTERING);
            clear_timer(&reg->timer);
            reg->isim_waiting = TRUE;
            reg->timer = g_timeout_add(ISIM_RETRY_MS, retry_cb, reg);
            return;
        }
        g_warning("SIM: ISIM identities still not all read after %d s; registering with "
                  "the IMSI-derived identities and AKA on the USIM", ISIM_WAIT_MS / 1000);
        ims_sim_drop_isim(reg->sim);
    } else {
        reg->isim_wait_since = 0;
    }
    reg->domain = ims_home_domain(reg->sim);
    reg->conf_factory = ims_conf_factory(reg->sim);
    reg->impi = ims_impi(reg->sim);
    reg->impu = ims_temp_impu(reg->sim);
    reg->instance = ims_instance_urn(reg->sim);

    /* protected ports and SPIs, fresh for every registration */
    for (int tries = 0; tries < 8 && !reg->tp; tries++) {
        g_clear_error(&error);
        reg->port_uc = (guint16)g_random_int_range(40000, 59998);
        reg->port_us = reg->port_uc + 1;
        reg->tp = ims_transport_new(reg->env->vip, reg->port_uc, reg->port_us,
                                    on_recv, reg, &error);
    }
    if (!reg->tp) {
        g_warning("transport: %s", error->message);
        g_error_free(error);
        fail(reg, FALSE, "no sockets");
        return;
    }
    /* SPIs 256 and up (RFC 4303 reserves 1-255) */
    do {
        ims_random_bytes(&reg->spi_uc, sizeof(reg->spi_uc));
        ims_random_bytes(&reg->spi_us, sizeof(reg->spi_us));
    } while (reg->spi_uc < 256 || reg->spi_us < 256 || reg->spi_uc == reg->spi_us);
    {
        g_autofree char *tok = ims_random_token(12);

        reg->call_id = g_strdup_printf("%s@%s", tok, reg->env->vip);
    }
    reg->from_tag = ims_random_token(6);
    reg->cseq = 0;
    reg->resynced = FALSE;
    set_state(reg, IMS_REG_REGISTERING);
    g_message("registering with P-CSCF %s as %s", pcscf(reg), reg->domain);
    send_register(reg, STEP_INITIAL);
}

/* a bearer switch, the old binding de-registered: the new registration */
static void start_next(ImsReg *reg)
{
    ImsEnv *next = reg->next_env;

    if (!next)
        return;
    reg->next_env = NULL;
    ims_reg_start(reg, next);
    ims_env_free(next);
}

void ims_reg_switch(ImsReg *reg, const ImsEnv *env, gboolean old_reachable)
{
    if (reg->step == STEP_DEREGISTER && !reg->stop_done) {
        /* switching already: register over the latest once done */
        ims_env_free(reg->next_env);
        reg->next_env = env ? ims_env_copy(env) : NULL;
        return;
    }
    if (!old_reachable || reg->state != IMS_REG_REGISTERED || !reg->sa || !reg->tp ||
        reg->stop_done) {
        /* no new bearer: just off the old one */
        if (env)
            ims_reg_start(reg, env);
        else
            ims_reg_abandon(reg);
        return;
    }
    /* TS 24.229 5.1.1.6: the binding over the old bearer goes first, so the
     * S-CSCF does not keep a contact nobody answers on until it expires */
    g_message("de-registering over the old bearer first");
    reg->next_env = env ? ims_env_copy(env) : NULL;
    clear_timer(&reg->timer);
    send_register(reg, STEP_DEREGISTER);
}

void ims_reg_stop(ImsReg *reg, GCallback done, gpointer user_data)
{
    /* stopping during a switch: no new registration after the de-REGISTER */
    g_clear_pointer(&reg->next_env, ims_env_free);
    if (reg->step == STEP_DEREGISTER && reg->tp) {
        reg->stop_done = done;
        reg->stop_data = user_data;
        return;
    }
    if (reg->state == IMS_REG_REGISTERED && reg->sa && reg->tp) {
        reg->stop_done = done;
        reg->stop_data = user_data;
        clear_timer(&reg->timer);
        send_register(reg, STEP_DEREGISTER);
        return;
    }
    teardown(reg);
    ims_env_free(reg->env);
    reg->env = NULL;
    set_state(reg, IMS_REG_IDLE);
    if (done)
        ((void (*)(gpointer))done)(user_data);
}

void ims_reg_abandon(ImsReg *reg)
{
    GCallback cb = reg->stop_done;

    /* the tunnel is gone: nothing can reach the P-CSCF, so no de-REGISTER */
    g_clear_pointer(&reg->next_env, ims_env_free);
    clear_timer(&reg->timer);
    clear_timer(&reg->timeout);
    reg->step = STEP_NONE;
    reg->stop_done = NULL;
    teardown(reg);
    ims_env_free(reg->env);
    reg->env = NULL;
    set_state(reg, IMS_REG_IDLE);
    if (cb)
        ((void (*)(gpointer))cb)(reg->stop_data);
}

ImsRegState ims_reg_state(ImsReg *reg)
{
    return reg->state;
}

const char *const *ims_reg_associated_uris(ImsReg *reg)
{
    return (const char *const *)reg->assoc;
}

const char *ims_reg_pcscf(ImsReg *reg)
{
    return reg->env && reg->state == IMS_REG_REGISTERED ? pcscf(reg) : NULL;
}

/* ------------------------------------------------- for the call module */

const char *ims_bearer_name(ImsBearer bearer)
{
    return bearer == IMS_BEARER_LTE ? "cellular" : "iwlan";
}

gboolean ims_reg_heard(ImsReg *reg)
{
    return reg->heard;
}

/* The P-CSCF left a request over our registration unanswered: the flow to
 * it (the TCP connection, the IPsec SAs) is gone though the registration
 * looks good. Register anew, as a restart of imsd would: new SAs, ports and
 * connection. Not a failure of the registration, so no backoff and the same
 * P-CSCF. From an idle callback: the caller may be in the middle of a call's
 * teardown, and a new registration drops every call. */
void ims_reg_flow_failed(ImsReg *reg, const char *why)
{
    if (reg->state != IMS_REG_REGISTERED || reg->step != STEP_NONE || !reg->env)
        return;
    g_warning("%s: registering anew", why);
    clear_timer(&reg->timer);           /* the refresh */
    reg->timer = g_idle_add(retry_cb, reg);
}

ImsBearer ims_reg_bearer(ImsReg *reg)
{
    return reg->env ? reg->env->bearer : IMS_BEARER_EPDG;
}

void ims_reg_set_cell(ImsReg *reg, const ImsCell *cell)
{
    reg->has_cell = cell != NULL;
    if (cell)
        reg->cell = *cell;
}

char *ims_reg_pani(ImsReg *reg)
{
    return ims_pani(ims_reg_bearer(reg), reg->has_cell ? &reg->cell : NULL);
}

void ims_reg_set_voice(ImsReg *reg, gboolean voice)
{
    reg->voice = voice;
}

gboolean ims_reg_voice(ImsReg *reg)
{
    return reg->voice;
}

/* the oFono modem: as given, else the one the SIM was read from */
const char *ims_reg_modem(ImsReg *reg)
{
    return reg->sim ? reg->sim->modem : reg->modem;
}

void ims_reg_set_sms(ImsReg *reg, gboolean sms)
{
    reg->sms = sms;
}

gboolean ims_reg_sms(ImsReg *reg)
{
    return reg->sms;
}

ImsRegSipFunc ims_reg_sip_handler(ImsReg *reg, gpointer *data)
{
    *data = reg->sip_data;
    return reg->sip_cb;
}

void ims_reg_set_sip_handler(ImsReg *reg, ImsRegSipFunc cb, gpointer data)
{
    reg->sip_cb = cb;
    reg->sip_data = data;
}

/* the log gets the text up to a binary body's first NUL */
gboolean ims_reg_send_len(ImsReg *reg, const char *msg, gsize len, GError **error)
{
    if (reg->state != IMS_REG_REGISTERED || !reg->sa || !reg->tp) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_NOT_CONNECTED, "not registered");
        return FALSE;
    }
    ims_log_redacted(">> ", msg);
    return ims_transport_send_tcp(reg->tp, pcscf(reg), reg->chosen.port_s, msg,
                                  len, error);
}

gboolean ims_reg_send(ImsReg *reg, const char *msg, GError **error)
{
    return ims_reg_send_len(reg, msg, strlen(msg), error);
}

guint16 ims_sip_via_port(const char *msg)
{
    const char *p = msg;

    /* the first Via (or v) header line */
    while (p && *p) {
        const char *eol = strchr(p, '\n');

        if (p != msg && (*p == '\r' || *p == '\n'))
            break;                      /* the end of the headers */
        if (!g_ascii_strncasecmp(p, "via:", 4) || !g_ascii_strncasecmp(p, "v:", 2)) {
            const char *v = strchr(p, ':') + 1, *host, *end;
            guint64 port = 0;

            /* SIP/2.0/UDP sent-by */
            v += strspn(v, " \t");
            host = strpbrk(v, " \t");
            if (!host || (eol && host > eol))
                return 0;
            host += strspn(host, " \t");
            if (*host == '[') {
                end = strchr(host, ']');
                if (!end || (eol && end > eol))
                    return 0;
                end++;
            } else {
                end = host + strcspn(host, ":;, \t\r\n");
            }
            if (*end != ':')
                return 0;               /* no port: 5060, but not ours to guess */
            end++;
            while (g_ascii_isdigit(*end) && port <= 65535)
                port = port * 10 + (guint64)(*end++ - '0');
            return port && port <= 65535 ? (guint16)port : 0;
        }
        p = eol ? eol + 1 : NULL;
    }
    return 0;
}

gboolean ims_reg_reply(ImsReg *reg, ImsTpKind kind, const char *peer,
                       guint16 pport, guint16 lport, const char *msg,
                       GError **error)
{
    guint16 via;

    if (!reg->tp) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_NOT_CONNECTED, "no transport");
        return FALSE;
    }
    ims_log_redacted(">> ", msg);
    /* UDP: to the top Via's sent-by port (RFC 3261 18.2.2). A P-CSCF that
     * sends from its protected client port may name its protected server
     * port there (Odido's Alcatel-Lucent does), and answers to our
     * server port's responses only there: that is the client SA pair's,
     * so from our protected client port */
    via = kind == IMS_TP_UDP ? ims_sip_via_port(msg) : 0;
    if (via && via != pport && reg->sa && lport == reg->port_us &&
        via == reg->chosen.port_s)
        return ims_transport_send_udp(reg->tp, FALSE, peer, via, msg, strlen(msg), error);
    return ims_transport_reply(reg->tp, kind, peer, pport, lport, msg,
                               strlen(msg), error);
}

const char *ims_reg_vip(ImsReg *reg)
{
    return reg->env ? reg->env->vip : NULL;
}

guint16 ims_reg_port_us(ImsReg *reg)
{
    return reg->port_us;
}

const char *ims_reg_domain(ImsReg *reg)
{
    return reg->domain;
}

const char *ims_reg_conf_factory(ImsReg *reg)
{
    return reg->conf_factory;
}

/* The Contact we registered, with the MMTel tag a call's Contact carries */
char *ims_reg_contact(ImsReg *reg)
{
    GString *c = g_string_new(NULL);
    g_autofree char *host = ims_sip_host(reg->env->vip);

    g_string_append_printf(c, "<sip:%s@%s:%u>", reg->sim->imsi, host, reg->port_us);
    if (reg->instance)
        g_string_append_printf(c, ";+sip.instance=\"<%s>\"", reg->instance);
    g_string_append(c, ";+g.3gpp.icsi-ref=\"" MMTEL_ICSI "\";audio");
    return g_string_free(c, FALSE);
}

/* The public identity to call from: the first SIP URI the network
 * associated with us, else the temporary one */
const char *ims_reg_public_uri(ImsReg *reg)
{
    for (char **u = reg->assoc; u && *u; u++)
        if (g_str_has_prefix(*u, "sip:"))
            return *u;
    return reg->impu;
}

/* Route for a new dialog: the Service-Route, which starts at our P-CSCF's
 * protected port; without one, that port alone (TS 24.229 5.1.2A.1.1) */
char *ims_reg_route(ImsReg *reg)
{
    g_autofree char *host = NULL;

    if (reg->service_route)
        return g_strdup(reg->service_route);
    host = ims_sip_host(pcscf(reg));
    return g_strdup_printf("<sip:%s:%u;transport=tcp;lr>", host, reg->chosen.port_s);
}

/* RFC 3329 2.3.1: every request after the registration repeats the
 * server's Security-Server as Security-Verify and requires sec-agree */
char *ims_reg_sec_agree_headers(ImsReg *reg)
{
    if (!reg->security_verify)
        return g_strdup("");
    return g_strdup_printf("Security-Verify: %s\r\nRequire: sec-agree\r\n"
                           "Proxy-Require: sec-agree\r\n", reg->security_verify);
}
