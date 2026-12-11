/*
 * The registration (reg.c) against a fake SIM, a fake transport and a fake
 * modem watch: what it does when the modem or SIM becomes usable while it
 * waits out its backoff
 *
 * Copyright (C) 2026 Herman van Hazendonk <github.com@herrie.org>
 * SPDX-License-Identifier: Apache-2.0
 */
#include "imsd.h"

#include <string.h>

/* ------------------------------------------------------------- fakes */

static gboolean sim_ok;           /* ims_sim_read finds a SIM */
static guint sim_reads;
static gboolean sim_isim_pending; /* ... with ISIM identities not all read */
static guint isim_drops;
static gboolean tp_ok;            /* ims_transport_new gives sockets */
static guint sends;
static GString *last_sent;        /* the last message reg.c sent */
static ImsTpRecvFunc tp_recv;
static gpointer tp_data;
static ImsTransport *tp_last;
static ImsModemFunc watch_func;
static gpointer watch_data;
static guint watches, watches_freed;
static char *watch_modem;
static GString *logged;           /* the warnings and messages, in order */

ImsSim *ims_sim_read(GDBusConnection *bus, const char *modem, GError **error)
{
    ImsSim *sim;

    (void)bus;
    sim_reads++;
    if (!sim_ok) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_NOT_FOUND,
                    "no powered modem with a ready SIM");
        return NULL;
    }
    sim = g_new0(ImsSim, 1);
    sim->modem = g_strdup(modem ? modem : "/ril_0");
    sim->imsi = g_strdup("001010123456789");
    sim->mcc = g_strdup("001");
    sim->mnc = g_strdup("01");
    sim->usim = g_strdup("/ril_0/usim");
    if (sim_isim_pending) {
        sim->isim = g_strdup("/ril_0/isim");
        sim->isim_pending = TRUE;
    }
    return sim;
}

void ims_sim_drop_isim(ImsSim *sim)
{
    isim_drops++;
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
    g_free(sim);
}

static guint aka_busy;             /* answers InProgress this many times */
static guint aka_fail;             /* fails (not busy) this many times */

void ims_sim_aka(GDBusConnection *bus, const ImsSim *sim, const guint8 rand[16],
                 const guint8 autn[16], ImsAkaFunc done, gpointer user_data)
{
    ImsAka aka = { 0 };

    (void)bus; (void)sim; (void)rand; (void)autn;
    if (aka_fail) {
        aka_fail--;
        aka.result = IMS_AKA_FAILED;
        aka.error = (char *)"GDBus.Error:org.ofono.Error.Failed: the SIM said no";
        done(&aka, user_data);
        return;
    }
    if (aka_busy) {
        aka_busy--;
        aka.result = IMS_AKA_FAILED;
        aka.busy = TRUE;
        aka.error = (char *)"GDBus.Error:org.ofono.Error.InProgress: Operation already in progress";
        done(&aka, user_data);
        return;
    }
    aka.result = IMS_AKA_OK;
    aka.res_len = 8;
    memset(aka.res, 0x11, sizeof(aka.res));
    memset(aka.ck, 0x22, sizeof(aka.ck));
    memset(aka.ik, 0x33, sizeof(aka.ik));
    done(&aka, user_data);
}

ImsModemWatch *ims_modem_watch_new(GDBusConnection *bus, const char *modem,
                                   ImsModemFunc func, gpointer user_data)
{
    (void)bus;
    watches++;
    g_free(watch_modem);
    watch_modem = g_strdup(modem);
    watch_func = func;
    watch_data = user_data;
    return (ImsModemWatch *)&watch_func;
}

void ims_modem_watch_free(ImsModemWatch *w)
{
    g_assert_true(w == (ImsModemWatch *)&watch_func);
    watches_freed++;
    watch_func = NULL;
}

struct _ImsTransport { int unused; };

ImsTransport *ims_transport_new(const char *addr, guint16 port_c, guint16 port_s,
                                ImsTpRecvFunc recv, gpointer user_data,
                                GError **error)
{
    (void)addr; (void)port_c; (void)port_s;
    if (!tp_ok) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_FAILED, "no sockets here");
        return NULL;
    }
    tp_recv = recv;
    tp_data = user_data;
    tp_last = g_new0(ImsTransport, 1);
    return tp_last;
}

void ims_transport_free(ImsTransport *tp) { g_free(tp); }

static gboolean udp_from_server;
static guint16 udp_dport, reply_pport;
static guint replies;

gboolean ims_transport_send_udp(ImsTransport *tp, gboolean from_server,
                                const char *dst, guint16 dport,
                                const char *data, gsize len, GError **error)
{
    (void)tp; (void)dst; (void)error;
    udp_from_server = from_server;
    udp_dport = dport;
    sends++;
    g_string_assign(last_sent, "");
    g_string_append_len(last_sent, data, (gssize)len);
    return TRUE;
}

gboolean ims_transport_send_tcp(ImsTransport *tp, const char *dst, guint16 dport,
                                const char *data, gsize len, GError **error)
{
    (void)tp; (void)dst; (void)dport; (void)error;
    sends++;
    g_string_assign(last_sent, "");
    g_string_append_len(last_sent, data, (gssize)len);
    return TRUE;
}

gboolean ims_transport_reply(ImsTransport *tp, ImsTpKind kind, const char *peer,
                             guint16 peer_port, guint16 local_port,
                             const char *data, gsize len, GError **error)
{
    (void)tp; (void)kind; (void)peer; (void)local_port;
    (void)data; (void)len; (void)error;
    replies++;
    reply_pport = peer_port;
    return TRUE;
}

static char *xfrm_ue, *xfrm_pcscf;     /* of the last SAs installed */

gboolean ims_xfrm_install(ImsSaSet *set, GError **error)
{
    (void)error;
    g_free(xfrm_ue);
    g_free(xfrm_pcscf);
    xfrm_ue = g_strdup(set->ue);
    xfrm_pcscf = g_strdup(set->pcscf);
    return TRUE;
}

static guint fw_opens, fw_closes;
static char *fw_addr;                  /* of the last hole opened */
static guint16 fw_port;

gboolean ims_fw_allow(const char *addr, guint16 port, gboolean add, GError **error)
{
    (void)error;
    if (add) {
        fw_opens++;
        g_free(fw_addr);
        fw_addr = g_strdup(addr);
        fw_port = port;
    } else {
        fw_closes++;
        g_assert_cmpstr(addr, ==, fw_addr);
        g_assert_cmpuint(port, ==, fw_port);
    }
    return TRUE;
}

void ims_sa_set_free(ImsSaSet *set)
{
    if (!set)
        return;
    g_free(set->ue);
    g_free(set->pcscf);
    g_free(set->tunnel_local);
    g_free(set->tunnel_remote);
    g_free(set->alg);
    g_free(set->ealg);
    g_free(set);
}

/* ------------------------------------------------------------ helpers */

/* the value of a header of the last message sent, NULL if none */
static char *sent_header(const char *name)
{
    g_autofree char *key = g_strdup_printf("\r\n%s: ", name);
    const char *h = strstr(last_sent->str, key), *end;

    if (!h)
        return NULL;
    h += strlen(key);
    end = strstr(h, "\r\n");
    return end ? g_strndup(h, (gsize)(end - h)) : NULL;
}

/* the P-CSCF answers the last REGISTER */
static void answer(int code, const char *reason, const char *extra)
{
    g_autofree char *via = sent_header("Via"), *from = sent_header("From");
    g_autofree char *to = sent_header("To"), *cid = sent_header("Call-ID");
    g_autofree char *cseq = sent_header("CSeq");
    g_autofree char *msg = NULL;

    g_assert_nonnull(via);
    g_assert_nonnull(cid);
    g_assert_nonnull(cseq);
    msg = g_strdup_printf("SIP/2.0 %d %s\r\nVia: %s\r\nFrom: %s\r\nTo: %s;tag=pcscf\r\n"
                          "Call-ID: %s\r\nCSeq: %s\r\n%sContent-Length: 0\r\n\r\n",
                          code, reason, via, from, to, cid, cseq, extra ? extra : "");
    tp_recv(tp_last, msg, strlen(msg), IMS_TP_UDP, "10.0.0.1", 5060, 5060, tp_data);
}

/* 401 with an AKA challenge, which the fake SIM answers */
static void challenge(void)
{
    guint8 nonce[32];
    g_autofree char *b64 = NULL, *chal = NULL;

    memset(nonce, 0x5a, sizeof(nonce));
    b64 = g_base64_encode(nonce, sizeof(nonce));
    chal = g_strdup_printf("WWW-Authenticate: Digest realm=\"ims.example.org\", "
                           "nonce=\"%s\", algorithm=AKAv1-MD5, qop=\"auth\"\r\n"
                           "Security-Server: ipsec-3gpp;alg=hmac-sha-1-96;ealg=null;"
                           "spi-c=1111;spi-s=2222;port-c=5062;port-s=5064;q=0.1\r\n", b64);
    answer(401, "Unauthorized", chal);
}

/* the challenge, then 200 OK */
static void register_fully(void)
{
    challenge();
    answer(200, "OK", "Expires: 600000\r\n");
}

static void log_handler(const char *domain, GLogLevelFlags level,
                        const char *message, gpointer data)
{
    (void)domain; (void)level; (void)data;
    g_string_append_printf(logged, "%s\n", message);
}

static GDBusConnection *fake_bus(void)
{
    /* reg.c only refs it and hands it to the fakes */
    return (GDBusConnection *)g_object_new(G_TYPE_OBJECT, NULL);
}

static ImsEnv *tunnel(void)
{
    ImsEnv *env = ims_env_parse("VOWIFI_REQID=1\nVOWIFI_LOCAL=192.168.1.234\n"
                                "VOWIFI_EPDG=192.0.2.1\nVOWIFI_VIP4_1=10.0.0.2\n"
                                "VOWIFI_PCSCF4_1=10.0.0.1\n", NULL);

    g_assert_nonnull(env);
    return env;
}

static gboolean quit_cb(gpointer data)
{
    *(gboolean *)data = TRUE;
    return G_SOURCE_REMOVE;
}

/* iterate for ms, or until the SIM was read reads times */
static void run_until_reads(guint reads, guint ms)
{
    gboolean done = FALSE;
    guint id = g_timeout_add(ms, quit_cb, &done);

    while (!done && sim_reads < reads)
        g_main_context_iteration(NULL, TRUE);
    if (!done)
        g_source_remove(id);
}

static ImsReg *setup(const char *modem)
{
    GDBusConnection *bus = fake_bus();
    ImsReg *reg;

    sim_ok = FALSE;
    tp_ok = FALSE;
    sim_isim_pending = FALSE;
    sim_reads = sends = watches = watches_freed = isim_drops = 0;
    fw_opens = fw_closes = 0;
    g_string_truncate(logged, 0);
    reg = ims_reg_new(bus, modem, NULL, NULL);
    g_object_unref(bus);
    return reg;
}

static void teardown_reg(ImsReg *reg)
{
    ims_reg_free(reg);
    /* the transport goes from an idle */
    while (g_main_context_iteration(NULL, FALSE))
        ;
}

/* ------------------------------------------------------------- tests */

/* the registration watches the modem it was given, or any */
static void test_watch_lifetime(void)
{
    ImsReg *reg = setup("/ril_1");

    g_assert_cmpuint(watches, ==, 1);
    g_assert_cmpstr(watch_modem, ==, "/ril_1");
    g_assert_nonnull(watch_func);
    g_assert_true(watch_data == reg);
    teardown_reg(reg);
    g_assert_cmpuint(watches_freed, ==, 1);

    reg = setup(NULL);
    g_assert_null(watch_modem);
    teardown_reg(reg);
    g_assert_cmpuint(watches_freed, ==, 1);
}

/* Airplane mode off: the SIM was not usable, the registration waits out
 * its 60 s backoff; the modem coming online retries it at once */
static void test_usable_retries_now(void)
{
    ImsReg *reg = setup(NULL);
    ImsEnv *env = tunnel();

    ims_reg_start(reg, env);
    g_assert_cmpuint(sim_reads, ==, 1);
    g_assert_cmpint(ims_reg_state(reg), ==, IMS_REG_FAILED);
    g_assert_nonnull(strstr(logged->str, "retrying in 60 s"));

    /* meanwhile nothing happens by itself */
    run_until_reads(2, 600);
    g_assert_cmpuint(sim_reads, ==, 1);

    sim_ok = TRUE;
    watch_func(watch_data);
    run_until_reads(2, 3000);
    g_assert_cmpuint(sim_reads, ==, 2);
    g_assert_cmpint(ims_reg_state(reg), ==, IMS_REG_FAILED);   /* no sockets */
    g_assert_nonnull(strstr(logged->str, "modem or SIM usable: retrying now"));

    ims_env_free(env);
    teardown_reg(reg);
}

/* back on LTE after losing coverage: a failed registration retries now,
 * and only a failed one */
static void test_retry_now(void)
{
    ImsReg *reg = setup(NULL);
    ImsEnv *env = tunnel();

    ims_reg_retry_now(reg, "on LTE again");          /* idle: nothing */
    g_assert_null(strstr(logged->str, "on LTE again"));
    ims_reg_start(reg, env);
    g_assert_cmpint(ims_reg_state(reg), ==, IMS_REG_FAILED);
    run_until_reads(2, 600);
    g_assert_cmpuint(sim_reads, ==, 1);
    sim_ok = TRUE;
    ims_reg_retry_now(reg, "on LTE again");
    run_until_reads(2, 3000);
    g_assert_cmpuint(sim_reads, ==, 2);
    g_assert_nonnull(strstr(logged->str, "on LTE again: retrying now"));

    ims_env_free(env);
    teardown_reg(reg);
}

/* A burst of changes is one retry, and the backoff starts over */
static void test_usable_resets_backoff(void)
{
    ImsReg *reg = setup(NULL);
    ImsEnv *env = tunnel();
    const char *last;

    ims_reg_start(reg, env);              /* fails: retry in 60, next 120 */
    watch_func(watch_data);
    watch_func(watch_data);
    watch_func(watch_data);
    run_until_reads(3, 600);
    g_assert_cmpuint(sim_reads, ==, 2);
    last = g_strrstr(logged->str, "retrying in");
    g_assert_nonnull(last);
    g_assert_true(g_str_has_prefix(last, "retrying in 60 s"));

    ims_env_free(env);
    teardown_reg(reg);
}

/* without a tunnel there is nothing to register over */
static void test_usable_without_tunnel(void)
{
    ImsReg *reg = setup(NULL);

    sim_ok = TRUE;
    watch_func(watch_data);
    run_until_reads(1, 600);
    g_assert_cmpuint(sim_reads, ==, 0);
    g_assert_cmpint(ims_reg_state(reg), ==, IMS_REG_IDLE);
    teardown_reg(reg);
}

/* a registration under way is left alone */
static void test_usable_while_registering(void)
{
    ImsReg *reg = setup(NULL);
    ImsEnv *env = tunnel();

    sim_ok = TRUE;
    tp_ok = TRUE;
    ims_reg_start(reg, env);
    g_assert_cmpint(ims_reg_state(reg), ==, IMS_REG_REGISTERING);
    g_assert_cmpuint(sends, ==, 1);
    watch_func(watch_data);
    run_until_reads(2, 600);
    g_assert_cmpuint(sim_reads, ==, 1);
    g_assert_cmpuint(sends, ==, 1);
    g_assert_cmpint(ims_reg_state(reg), ==, IMS_REG_REGISTERING);

    ims_env_free(env);
    teardown_reg(reg);
}

/* registered, with its refresh timer: left alone */
static void test_usable_while_registered(void)
{
    ImsReg *reg = setup(NULL);
    ImsEnv *env = tunnel();
    guint before;

    sim_ok = TRUE;
    tp_ok = TRUE;
    ims_reg_start(reg, env);
    register_fully();
    g_assert_cmpint(ims_reg_state(reg), ==, IMS_REG_REGISTERED);
    before = sends;
    watch_func(watch_data);
    run_until_reads(2, 600);
    g_assert_cmpuint(sim_reads, ==, 1);
    g_assert_cmpuint(sends, ==, before);
    g_assert_cmpint(ims_reg_state(reg), ==, IMS_REG_REGISTERED);

    ims_env_free(env);
    teardown_reg(reg);
}

/* over an IPv6-only LTE IMS PDN: hosts in brackets, our contact's expiry
 * found in the 200 OK whichever way the P-CSCF writes the address */
static void test_register_ipv6(void)
{
    ImsReg *reg = setup(NULL);
    ImsEnv *env = g_new0(ImsEnv, 1);
    g_autofree char *via = NULL, *contact = NULL, *ok = NULL;
    g_autofree char *route = NULL, *rc = NULL;
    guint8 nonce[32];
    g_autofree char *b64 = NULL, *chal = NULL;
    const char *port;

    env->bearer = IMS_BEARER_LTE;
    env->vip = g_strdup("2001:db8:1:2::3");
    env->pcscf[0] = g_strdup("2001:db8::66");
    env->n_pcscf = 1;
    env->iface = g_strdup("rmnet1");
    env->prefix = 64;
    sim_ok = TRUE;
    tp_ok = TRUE;
    ims_reg_start(reg, env);
    g_assert_cmpint(ims_reg_state(reg), ==, IMS_REG_REGISTERING);
    via = sent_header("Via");
    contact = sent_header("Contact");
    g_assert_nonnull(via);
    g_assert_nonnull(contact);
    g_assert_true(g_str_has_prefix(via, "SIP/2.0/UDP [2001:db8:1:2::3]:"));
    g_assert_nonnull(strstr(contact, "@[2001:db8:1:2::3]:"));
    port = strstr(contact, "]:") + 2;

    memset(nonce, 0x5a, sizeof(nonce));
    b64 = g_base64_encode(nonce, sizeof(nonce));
    chal = g_strdup_printf("WWW-Authenticate: Digest realm=\"ims.example.org\", "
                           "nonce=\"%s\", algorithm=AKAv1-MD5, qop=\"auth\"\r\n"
                           "Security-Server: ipsec-3gpp;alg=hmac-sha-1-96;ealg=null;"
                           "spi-c=1111;spi-s=2222;port-c=5062;port-s=5064;q=0.1\r\n", b64);
    answer(401, "Unauthorized", chal);
    g_assert_cmpstr(xfrm_ue, ==, "2001:db8:1:2::3");
    g_assert_cmpstr(xfrm_pcscf, ==, "2001:db8::66");
    /* the expiry only on our contact, its address spelt out in full */
    ok = g_strdup_printf("Contact: <sip:001010123456789@[2001:db8:1:2:0:0:0:3]:%.*s>;"
                         "expires=600\r\n", (int)strspn(port, "0123456789"), port);
    answer(200, "OK", ok);
    g_assert_cmpint(ims_reg_state(reg), ==, IMS_REG_REGISTERED);
    route = ims_reg_route(reg);
    g_assert_cmpstr(route, ==, "<sip:[2001:db8::66]:5064;transport=tcp;lr>");
    rc = ims_reg_contact(reg);
    g_assert_true(g_str_has_prefix(rc, "<sip:"));
    g_assert_nonnull(strstr(rc, "@[2001:db8:1:2::3]:"));

    g_clear_pointer(&xfrm_ue, g_free);
    g_clear_pointer(&xfrm_pcscf, g_free);
    ims_env_free(env);
    teardown_reg(reg);
}

static ImsEnv *lte6(void)
{
    ImsEnv *env = g_new0(ImsEnv, 1);

    env->bearer = IMS_BEARER_LTE;
    env->vip = g_strdup("2001:db8:1:2::3");
    env->pcscf[0] = g_strdup("2001:db8::66");
    env->n_pcscf = 1;
    env->iface = g_strdup("rmnet1");
    env->prefix = 64;
    return env;
}

static gboolean sent_is_deregister(void)
{
    g_autofree char *contact = sent_header("Contact");

    return g_str_has_prefix(last_sent->str, "REGISTER ") && contact &&
           strstr(contact, ";expires=0");
}

static void stop_cb(gpointer data)
{
    (*(int *)data)++;
}

/* registered over the ePDG, LTE preferred: the ePDG binding is
 * de-registered over the ePDG first, then LTE registers */
static void test_switch_deregisters(void)
{
    ImsReg *reg = setup(NULL);
    ImsEnv *epdg = tunnel(), *lte = lte6();
    g_autofree char *via = NULL, *via2 = NULL, *pani = NULL, *pani2 = NULL;
    guint before;

    sim_ok = TRUE;
    tp_ok = TRUE;
    ims_reg_start(reg, epdg);
    /* the access named over either bearer */
    pani = sent_header("P-Access-Network-Info");
    g_assert_cmpstr(pani, ==, "IEEE-802.11");
    register_fully();
    g_assert_cmpint(ims_reg_state(reg), ==, IMS_REG_REGISTERED);
    before = sends;
    ims_reg_switch(reg, lte, TRUE);
    g_assert_cmpuint(sends, ==, before + 1);
    g_assert_true(sent_is_deregister());
    via = sent_header("Via");
    g_assert_nonnull(strstr(via, " 10.0.0.2:"));
    /* nothing new until the network has answered */
    g_assert_cmpint(ims_reg_state(reg), ==, IMS_REG_REGISTERED);
    answer(200, "OK", NULL);
    g_assert_cmpuint(sends, ==, before + 2);
    g_assert_false(sent_is_deregister());
    via2 = sent_header("Via");
    g_assert_nonnull(strstr(via2, " [2001:db8:1:2::3]:"));
    pani2 = sent_header("P-Access-Network-Info");
    g_assert_cmpstr(pani2, ==, "3GPP-E-UTRAN-FDD");
    g_assert_cmpint(ims_reg_state(reg), ==, IMS_REG_REGISTERING);
    g_assert_cmpint(ims_reg_bearer(reg), ==, IMS_BEARER_LTE);

    ims_env_free(epdg);
    ims_env_free(lte);
    teardown_reg(reg);
}

/* the old bearer is gone: nothing can carry a de-REGISTER */
static void test_switch_old_gone(void)
{
    ImsReg *reg = setup(NULL);
    ImsEnv *epdg = tunnel(), *lte = lte6();
    guint before;

    sim_ok = TRUE;
    tp_ok = TRUE;
    ims_reg_start(reg, epdg);
    register_fully();
    before = sends;
    ims_reg_switch(reg, lte, FALSE);
    g_assert_cmpuint(sends, ==, before + 1);
    g_assert_false(sent_is_deregister());
    g_assert_cmpint(ims_reg_bearer(reg), ==, IMS_BEARER_LTE);

    ims_env_free(epdg);
    ims_env_free(lte);
    teardown_reg(reg);
}

/* not registered yet: no binding to remove */
static void test_switch_unregistered(void)
{
    ImsReg *reg = setup(NULL);
    ImsEnv *epdg = tunnel(), *lte = lte6();

    sim_ok = TRUE;
    tp_ok = TRUE;
    ims_reg_start(reg, epdg);
    g_assert_cmpint(ims_reg_state(reg), ==, IMS_REG_REGISTERING);
    ims_reg_switch(reg, lte, TRUE);
    g_assert_false(sent_is_deregister());
    g_assert_cmpint(ims_reg_bearer(reg), ==, IMS_BEARER_LTE);

    ims_env_free(epdg);
    ims_env_free(lte);
    teardown_reg(reg);
}

/* off the ePDG with nothing to go to yet (LTE first, its PDN coming):
 * de-registered, then idle; nothing registers again */
static void test_switch_to_nothing(void)
{
    ImsReg *reg = setup(NULL);
    ImsEnv *epdg = tunnel();
    guint before;

    sim_ok = TRUE;
    tp_ok = TRUE;
    ims_reg_start(reg, epdg);
    register_fully();
    before = sends;
    ims_reg_switch(reg, NULL, TRUE);
    g_assert_cmpuint(sends, ==, before + 1);
    g_assert_true(sent_is_deregister());
    g_assert_cmpint(ims_reg_state(reg), ==, IMS_REG_REGISTERED);
    answer(200, "OK", NULL);
    g_assert_cmpuint(sends, ==, before + 1);
    g_assert_cmpint(ims_reg_state(reg), ==, IMS_REG_IDLE);

    ims_env_free(epdg);
    teardown_reg(reg);
}

/* still registering: dropped, no de-REGISTER and no new REGISTER */
static void test_switch_to_nothing_unregistered(void)
{
    ImsReg *reg = setup(NULL);
    ImsEnv *epdg = tunnel();
    guint before;

    sim_ok = TRUE;
    tp_ok = TRUE;
    ims_reg_start(reg, epdg);
    g_assert_cmpint(ims_reg_state(reg), ==, IMS_REG_REGISTERING);
    before = sends;
    ims_reg_switch(reg, NULL, TRUE);
    g_assert_cmpuint(sends, ==, before);
    g_assert_cmpint(ims_reg_state(reg), ==, IMS_REG_IDLE);

    ims_env_free(epdg);
    teardown_reg(reg);
}

static gboolean sends_reach(guint n) { return sends >= n; }

static gboolean spin_for(gboolean (*cond)(guint), guint n)
{
    gint64 end = g_get_monotonic_time() + (gint64)5 * G_USEC_PER_SEC;

    while (!cond(n) && g_get_monotonic_time() < end)
        g_main_context_iteration(NULL, FALSE) || (g_usleep(1000), TRUE);
    return cond(n);
}
#define spin_until(cond, n) g_assert_true(spin_for((cond), (n)))

static void run_for(guint ms);

/* A request over the registration went unanswered (an INVITE's Timer B):
 * registered anew at once, with a new Call-ID, as a restart of imsd would,
 * not after a backoff; and the new registration goes through. */
static void test_flow_failed(void)
{
    ImsReg *reg = setup(NULL);
    ImsEnv *env = tunnel();
    g_autofree char *old_cid = NULL, *new_cid = NULL;
    guint before;

    sim_ok = TRUE;
    tp_ok = TRUE;
    ims_reg_start(reg, env);
    register_fully();
    g_assert_cmpint(ims_reg_state(reg), ==, IMS_REG_REGISTERED);
    old_cid = sent_header("Call-ID");
    before = sends;
    ims_reg_flow_failed(reg, "an INVITE went unanswered");
    /* from an idle: the caller may be ending a call */
    g_assert_cmpint(ims_reg_state(reg), ==, IMS_REG_REGISTERED);
    g_assert_cmpuint(sends, ==, before);
    spin_until(sends_reach, before + 1);
    g_assert_cmpint(ims_reg_state(reg), ==, IMS_REG_REGISTERING);
    g_assert_nonnull(strstr(logged->str, "an INVITE went unanswered: registering anew"));
    new_cid = sent_header("Call-ID");
    g_assert_cmpstr(new_cid, !=, old_cid);
    g_assert_null(sent_header("Security-Verify"));  /* an initial REGISTER */
    register_fully();
    g_assert_cmpint(ims_reg_state(reg), ==, IMS_REG_REGISTERED);

    ims_env_free(env);
    teardown_reg(reg);
}

/* Not registered, or a REGISTER already out: nothing to do. */
static void test_flow_failed_not_registered(void)
{
    ImsReg *reg = setup(NULL);
    ImsEnv *env = tunnel();
    guint before;

    sim_ok = TRUE;
    tp_ok = TRUE;
    ims_reg_flow_failed(reg, "nothing");        /* no tunnel yet */
    ims_reg_start(reg, env);
    g_assert_cmpint(ims_reg_state(reg), ==, IMS_REG_REGISTERING);
    before = sends;
    ims_reg_flow_failed(reg, "registering");
    run_for(200);
    g_assert_cmpuint(sends, ==, before);
    g_assert_cmpint(ims_reg_state(reg), ==, IMS_REG_REGISTERING);
    g_assert_null(strstr(logged->str, "registering anew"));

    ims_env_free(env);
    teardown_reg(reg);
}

/* the SIM busy with luneos-vowifi's EAP-AKA: not a failure, the REGISTER
 * again shortly (50 ms here); too often, a failure after all */
static void test_sim_busy(void)
{
    ImsReg *reg = setup(NULL);
    ImsEnv *env = lte6();
    guint before;

    sim_ok = TRUE;
    tp_ok = TRUE;
    aka_busy = 1;
    ims_reg_start(reg, env);
    before = sends;
    challenge();
    /* the 401 answered with nothing: no failure, registering still */
    g_assert_cmpint(ims_reg_state(reg), ==, IMS_REG_REGISTERING);
    g_assert_cmpuint(sends, ==, before);
    g_assert_null(strstr(logged->str, "registration failed"));
    /* the 401 again meanwhile (a retransmission): nothing to answer */
    challenge();
    g_assert_cmpuint(sends, ==, before);
    spin_until(sends_reach, before + 1);
    g_assert_cmpint(ims_reg_state(reg), ==, IMS_REG_REGISTERING);
    register_fully();
    g_assert_cmpint(ims_reg_state(reg), ==, IMS_REG_REGISTERED);
    teardown_reg(reg);

    /* the tries count busy answers in a row: a success starts over */
    reg = setup(NULL);
    sim_ok = TRUE;
    tp_ok = TRUE;
    ims_reg_start(reg, env);
    for (guint round = 0; round < 2; round++) {
        aka_busy = 5;
        for (guint i = 0; i < 5; i++) {
            before = sends;
            challenge();
            g_assert_cmpint(ims_reg_state(reg), ==, IMS_REG_REGISTERING);
            spin_until(sends_reach, before + 1);
        }
        register_fully();
        g_assert_cmpint(ims_reg_state(reg), ==, IMS_REG_REGISTERED);
        if (!round) {
            /* a new address: registering afresh, the same reg */
            ImsEnv *moved = lte6();

            g_free(moved->vip);
            moved->vip = g_strdup("2001:db8:1:2::4");
            ims_reg_start(reg, moved);
            ims_env_free(moved);
        }
    }
    teardown_reg(reg);

    /* the SIM failing outright: a failure at once */
    reg = setup(NULL);
    sim_ok = TRUE;
    tp_ok = TRUE;
    aka_fail = 1;
    ims_reg_start(reg, env);
    challenge();
    g_assert_cmpint(ims_reg_state(reg), ==, IMS_REG_FAILED);
    g_assert_nonnull(strstr(logged->str, "the SIM said no"));
    teardown_reg(reg);

    /* busy for good: a failure once the tries are used up */
    reg = setup(NULL);
    sim_ok = TRUE;
    tp_ok = TRUE;
    aka_busy = 100;
    ims_reg_start(reg, env);
    for (guint i = 0; i < 5; i++) {
        before = sends;
        challenge();
        g_assert_cmpint(ims_reg_state(reg), ==, IMS_REG_REGISTERING);
        spin_until(sends_reach, before + 1);
    }
    challenge();
    g_assert_cmpint(ims_reg_state(reg), ==, IMS_REG_FAILED);
    aka_busy = 0;
    ims_env_free(env);
    teardown_reg(reg);
}

static ImsReg *timed_reg;

static gboolean reg_failed(guint unused)
{
    (void)unused;
    return ims_reg_state(timed_reg) == IMS_REG_FAILED;
}

/* the main loop run for ms */
static void run_for(guint ms)
{
    gint64 end = g_get_monotonic_time() + (gint64)ms * 1000;

    while (g_get_monotonic_time() < end)
        g_main_context_iteration(NULL, FALSE) || (g_usleep(1000), TRUE);
}

/* the first REGISTER over a fresh ePDG tunnel gives up after
 * FRESH_TIMEOUT_S (1 s here); over LTE, or a tunnel that has answered,
 * the full RESPONSE_TIMEOUT_S */
static void test_fresh_timeout(void)
{
    ImsEnv *epdg = tunnel(), *lte = lte6();
    gint64 t0;
    guint before;

    timed_reg = setup(NULL);
    sim_ok = TRUE;
    tp_ok = TRUE;
    t0 = g_get_monotonic_time();
    ims_reg_start(timed_reg, epdg);
    g_assert_cmpint(ims_reg_state(timed_reg), ==, IMS_REG_REGISTERING);
    spin_until(reg_failed, 0);
    /* g_timeout_add_seconds() rounds down to a whole second when within
     * 250 ms of one: 1 s can be 750 ms */
    g_assert_cmpint(g_get_monotonic_time() - t0, >=, (gint64)740 * 1000);
    g_assert_nonnull(strstr(logged->str, "no response from the P-CSCF"));
    g_assert_false(ims_reg_heard(timed_reg));
    teardown_reg(timed_reg);

    /* over LTE: still waiting well past it */
    timed_reg = setup(NULL);
    sim_ok = TRUE;
    tp_ok = TRUE;
    ims_reg_start(timed_reg, lte);
    run_for(2500);
    g_assert_cmpint(ims_reg_state(timed_reg), ==, IMS_REG_REGISTERING);
    teardown_reg(timed_reg);

    /* the tunnel answered once: its next first REGISTER waits in full */
    timed_reg = setup(NULL);
    sim_ok = TRUE;
    tp_ok = TRUE;
    ims_reg_start(timed_reg, epdg);
    answer(503, "Service Unavailable", NULL);
    g_assert_cmpint(ims_reg_state(timed_reg), ==, IMS_REG_FAILED);
    /* the retry, brought forward as a usable modem does */
    before = sends;
    watch_func(watch_data);
    spin_until(sends_reach, before + 1);
    g_assert_cmpint(ims_reg_state(timed_reg), ==, IMS_REG_REGISTERING);
    g_assert_true(ims_reg_heard(timed_reg));
    run_for(2500);
    g_assert_cmpint(ims_reg_state(timed_reg), ==, IMS_REG_REGISTERING);
    teardown_reg(timed_reg);

    /* and so does the protected REGISTER after the 401 */
    timed_reg = setup(NULL);
    sim_ok = TRUE;
    tp_ok = TRUE;
    ims_reg_start(timed_reg, epdg);
    challenge();
    g_assert_cmpint(ims_reg_state(timed_reg), ==, IMS_REG_REGISTERING);
    run_for(2500);
    g_assert_cmpint(ims_reg_state(timed_reg), ==, IMS_REG_REGISTERING);
    teardown_reg(timed_reg);
    ims_env_free(epdg);
    ims_env_free(lte);
}

/* any answer over the bearer counts as heard, until another is given */
static void test_heard(void)
{
    ImsReg *reg = setup(NULL);
    ImsEnv *env = tunnel(), *moved = lte6();

    sim_ok = TRUE;
    tp_ok = TRUE;
    ims_reg_start(reg, env);
    g_assert_false(ims_reg_heard(reg));
    answer(503, "Service Unavailable", NULL);
    g_assert_true(ims_reg_heard(reg));
    g_assert_cmpint(ims_reg_state(reg), ==, IMS_REG_FAILED);
    /* the same tunnel again: still heard */
    ims_reg_start(reg, env);
    g_assert_true(ims_reg_heard(reg));
    /* another: not yet */
    ims_reg_start(reg, moved);
    g_assert_false(ims_reg_heard(reg));
    challenge();
    g_assert_true(ims_reg_heard(reg));
    ims_env_free(env);
    ims_env_free(moved);
    teardown_reg(reg);
}

/* a second switch while de-registering: the latest bearer wins, and the
 * de-REGISTER is not sent twice */
static void test_switch_twice(void)
{
    ImsReg *reg = setup(NULL);
    ImsEnv *epdg = tunnel(), *lte = lte6(), *lte2 = lte6();
    g_autofree char *via = NULL;
    guint before;

    g_free(lte2->vip);
    lte2->vip = g_strdup("2001:db8:1:9::3");
    sim_ok = TRUE;
    tp_ok = TRUE;
    ims_reg_start(reg, epdg);
    register_fully();
    before = sends;
    ims_reg_switch(reg, lte, TRUE);
    ims_reg_switch(reg, lte2, TRUE);
    g_assert_cmpuint(sends, ==, before + 1);
    answer(200, "OK", NULL);
    via = sent_header("Via");
    g_assert_nonnull(strstr(via, " [2001:db8:1:9::3]:"));

    ims_env_free(epdg);
    ims_env_free(lte);
    ims_env_free(lte2);
    teardown_reg(reg);
}

/* imsd stops while de-registering for a switch: the stop's callback,
 * and no registration over the new bearer */
static void test_switch_then_stop(void)
{
    ImsReg *reg = setup(NULL);
    ImsEnv *epdg = tunnel(), *lte = lte6();
    int stopped = 0;
    guint before;

    sim_ok = TRUE;
    tp_ok = TRUE;
    ims_reg_start(reg, epdg);
    register_fully();
    before = sends;
    ims_reg_switch(reg, lte, TRUE);
    ims_reg_stop(reg, G_CALLBACK(stop_cb), &stopped);
    g_assert_cmpuint(sends, ==, before + 1);
    answer(200, "OK", NULL);
    g_assert_cmpint(stopped, ==, 1);
    g_assert_cmpuint(sends, ==, before + 1);
    g_assert_cmpint(ims_reg_state(reg), ==, IMS_REG_IDLE);

    ims_env_free(epdg);
    ims_env_free(lte);
    teardown_reg(reg);
}

/* no answer to the de-REGISTER: LTE registers all the same */
static void test_switch_no_answer(void)
{
    ImsReg *reg = setup(NULL);
    ImsEnv *epdg = tunnel(), *lte = lte6();
    gboolean done = FALSE;
    guint before, id;

    sim_ok = TRUE;
    tp_ok = TRUE;
    ims_reg_start(reg, epdg);
    register_fully();
    before = sends;
    ims_reg_switch(reg, lte, TRUE);
    /* the de-REGISTER waits 4 s */
    id = g_timeout_add(6000, quit_cb, &done);
    while (!done && sends < before + 2)
        g_main_context_iteration(NULL, TRUE);
    if (!done)
        g_source_remove(id);
    g_assert_cmpuint(sends, ==, before + 2);
    g_assert_false(sent_is_deregister());
    g_assert_cmpint(ims_reg_bearer(reg), ==, IMS_BEARER_LTE);

    ims_env_free(epdg);
    ims_env_free(lte);
    teardown_reg(reg);
}

static void test_via_port(void)
{
    static const struct { const char *msg; guint16 port; } t[] = {
        { "SIP/2.0 180 Ringing\r\nVia: SIP/2.0/UDP [2001:db8::66]:6000;branch=z9hG4bK1\r\n", 6000 },
        { "SIP/2.0 180 Ringing\r\nVia: SIP/2.0/UDP 10.0.0.1:5064;branch=z9hG4bK1\r\n", 5064 },
        { "SIP/2.0 180 Ringing\r\nv: SIP/2.0/UDP 10.0.0.1:5062\r\n", 5062 },
        { "SIP/2.0 180 Ringing\r\nVIA:SIP/2.0/UDP pcscf.example:7;rport\r\n", 7 },
        { "SIP/2.0 180 Ringing\r\nVia: SIP/2.0/UDP 10.0.0.1;branch=z9hG4bK1\r\n", 0 },
        { "SIP/2.0 180 Ringing\r\nVia: SIP/2.0/UDP [2001:db8::66];branch=x\r\n", 0 },
        { "SIP/2.0 180 Ringing\r\nVia: SIP/2.0/UDP 10.0.0.1:70000\r\n", 0 },
        { "SIP/2.0 180 Ringing\r\nVia: SIP/2.0/UDP [2001:db8::66\r\n", 0 },
        { "SIP/2.0 180 Ringing\r\nVia: garbage\r\n", 0 },
        { "SIP/2.0 180 Ringing\r\nTo: <sip:a@b>\r\n\r\nVia: SIP/2.0/UDP 1.2.3.4:9\r\n", 0 },
        /* the top one counts */
        { "SIP/2.0 180 Ringing\r\nVia: SIP/2.0/UDP 10.0.0.1:1\r\nVia: SIP/2.0/UDP 10.0.0.2:2\r\n", 1 },
    };

    for (gsize i = 0; i < G_N_ELEMENTS(t); i++)
        g_assert_cmpuint(ims_sip_via_port(t[i].msg), ==, t[i].port);
}

/* a request in on our protected server port from the P-CSCF's protected
 * client port, its Via naming the P-CSCF's protected server port (Odido's
 * Alcatel-Lucent): the response goes there from our protected client port;
 * a Via naming the source port gets the answer back to the source */
static void test_reply_to_via_port(void)
{
    ImsReg *reg = setup(NULL);
    ImsEnv *env = tunnel();
    g_autofree char *contact = NULL;
    const char *at, *colon;
    guint16 us;
    GError *e = NULL;
    static const char to_ps[] = "SIP/2.0 180 Ringing\r\n"
                                "Via: SIP/2.0/UDP 10.0.0.1:5064;branch=z9hG4bKa\r\n\r\n";
    static const char to_pc[] = "SIP/2.0 180 Ringing\r\n"
                                "Via: SIP/2.0/UDP 10.0.0.1:5062;branch=z9hG4bKa\r\n\r\n";

    sim_ok = TRUE;
    tp_ok = TRUE;
    ims_reg_start(reg, env);
    contact = sent_header("Contact");
    g_assert_nonnull(contact);
    at = strstr(contact, "@");
    g_assert_nonnull(at);
    colon = strrchr(at, ':');
    g_assert_nonnull(colon);
    us = (guint16)strtoul(colon + 1, NULL, 10);
    register_fully();
    g_assert_cmpint(ims_reg_state(reg), ==, IMS_REG_REGISTERED);

    replies = 0;
    g_assert_true(ims_reg_reply(reg, IMS_TP_UDP, "10.0.0.1", 5062, us, to_ps, &e));
    g_assert_no_error(e);
    g_assert_cmpuint(replies, ==, 0);
    g_assert_false(udp_from_server);
    g_assert_cmpuint(udp_dport, ==, 5064);
    /* the Via names the source: back where it came from */
    g_assert_true(ims_reg_reply(reg, IMS_TP_UDP, "10.0.0.1", 5062, us, to_pc, &e));
    g_assert_cmpuint(replies, ==, 1);
    g_assert_cmpuint(reply_pport, ==, 5062);
    /* over TCP the connection it came on, whatever the Via */
    g_assert_true(ims_reg_reply(reg, IMS_TP_TCP, "10.0.0.1", 5062, us, to_ps, &e));
    g_assert_cmpuint(replies, ==, 2);
    /* not on our protected server port: as before */
    g_assert_true(ims_reg_reply(reg, IMS_TP_UDP, "10.0.0.1", 5062, (guint16)(us - 1), to_ps,
                                &e));
    g_assert_cmpuint(replies, ==, 3);

    ims_env_free(env);
    teardown_reg(reg);
}

/* rejected: the retry comes at once, the rejections still count, and
 * after the second the registration waits for a new tunnel */
static void test_usable_after_rejections(void)
{
    ImsReg *reg = setup(NULL);
    ImsEnv *env = tunnel();

    sim_ok = TRUE;
    tp_ok = TRUE;
    ims_reg_start(reg, env);
    answer(403, "Forbidden", NULL);
    g_assert_cmpint(ims_reg_state(reg), ==, IMS_REG_FAILED);
    watch_func(watch_data);
    run_until_reads(2, 3000);
    g_assert_cmpuint(sim_reads, ==, 2);

    answer(403, "Forbidden", NULL);                /* the second: halted */
    g_assert_cmpint(ims_reg_state(reg), ==, IMS_REG_FAILED);
    g_assert_nonnull(strstr(logged->str, "rejected 2 times"));
    watch_func(watch_data);
    run_until_reads(3, 600);
    g_assert_cmpuint(sim_reads, ==, 2);
    /* and it does not claim to retry: the first kick was the only one */
    g_assert_true(strstr(logged->str, "retrying now") ==
                  g_strrstr(logged->str, "retrying now"));

    ims_env_free(env);
    teardown_reg(reg);
}

/* after a stop the backoff timer is gone: nothing to retry */
static void test_usable_after_stop(void)
{
    ImsReg *reg = setup(NULL);
    ImsEnv *env = tunnel();

    ims_reg_start(reg, env);
    g_assert_cmpint(ims_reg_state(reg), ==, IMS_REG_FAILED);
    ims_reg_abandon(reg);
    sim_ok = TRUE;
    watch_func(watch_data);
    run_until_reads(2, 600);
    g_assert_cmpuint(sim_reads, ==, 1);
    g_assert_cmpint(ims_reg_state(reg), ==, IMS_REG_IDLE);

    ims_env_free(env);
    teardown_reg(reg);
}

/* the firewall hole for the protected server port: opened with the SAs,
 * to the IMS address, closed with them */
static void test_firewall(void)
{
    ImsReg *reg = setup(NULL);
    ImsEnv *env = tunnel();

    sim_ok = TRUE;
    tp_ok = TRUE;
    ims_reg_start(reg, env);
    g_assert_cmpuint(fw_opens, ==, 0);
    register_fully();
    g_assert_cmpint(ims_reg_state(reg), ==, IMS_REG_REGISTERED);
    g_assert_cmpuint(fw_opens, ==, 1);
    g_assert_cmpstr(fw_addr, ==, "10.0.0.2");
    g_assert_cmpuint(fw_port, ==, ims_reg_port_us(reg));
    g_assert_cmpuint(fw_closes, ==, 0);
    ims_reg_abandon(reg);
    g_assert_cmpuint(fw_closes, ==, 1);

    ims_env_free(env);
    teardown_reg(reg);
    g_assert_cmpuint(fw_closes, ==, 1);
}

/* an ISIM whose identities oFono has not all read: looked at again soon,
 * not counted as a failure; after a while, the derived identities */
static void test_isim_wait(void)
{
    ImsReg *reg = setup(NULL);
    ImsEnv *env = tunnel();

    sim_ok = TRUE;
    sim_isim_pending = TRUE;
    ims_reg_start(reg, env);
    g_assert_cmpuint(sim_reads, ==, 1);
    g_assert_cmpint(ims_reg_state(reg), ==, IMS_REG_REGISTERING);   /* not failed */
    g_assert_nonnull(strstr(logged->str, "ISIM identities not all read yet"));
    g_assert_null(strstr(logged->str, "retrying in"));
    run_until_reads(3, 1000);
    g_assert_cmpuint(sim_reads, ==, 3);
    g_assert_cmpuint(isim_drops, ==, 0);

    /* oFono signalling an identity: at once */
    watch_func(watch_data);
    run_until_reads(4, 1000);
    g_assert_cmpuint(sim_reads, ==, 4);

    /* past ISIM_WAIT_MS: registered as without an ISIM (here: no sockets) */
    run_until_reads(100, 600);
    g_assert_cmpuint(isim_drops, ==, 1);
    g_assert_nonnull(strstr(logged->str, "registering with the IMSI-derived identities"));
    g_assert_nonnull(strstr(logged->str, "no sockets"));

    ims_env_free(env);
    teardown_reg(reg);
}

/* back on LTE: an early retry, but not after a rejection and not twice in
 * a minute */
static void test_coverage_retry(void)
{
    ImsReg *reg = setup(NULL);
    ImsEnv *env = tunnel();

    ims_reg_start(reg, env);                       /* no SIM: not a rejection */
    g_assert_cmpint(ims_reg_state(reg), ==, IMS_REG_FAILED);
    ims_reg_retry_on_coverage(reg);
    run_until_reads(2, 3000);
    g_assert_cmpuint(sim_reads, ==, 2);
    ims_reg_retry_on_coverage(reg);                /* again at once: no */
    run_until_reads(3, 600);
    g_assert_cmpuint(sim_reads, ==, 2);
    ims_env_free(env);
    teardown_reg(reg);

    reg = setup(NULL);
    env = tunnel();
    sim_ok = TRUE;
    tp_ok = TRUE;
    ims_reg_start(reg, env);
    answer(403, "Forbidden", NULL);
    g_assert_cmpint(ims_reg_state(reg), ==, IMS_REG_FAILED);
    ims_reg_retry_on_coverage(reg);
    run_until_reads(2, 600);
    g_assert_cmpuint(sim_reads, ==, 1);
    g_assert_nonnull(strstr(logged->str, "keeping the backoff"));

    ims_env_free(env);
    teardown_reg(reg);
}

int main(int argc, char **argv)
{
    int rc;

    g_test_init(&argc, &argv, NULL);
    logged = g_string_new(NULL);
    last_sent = g_string_new(NULL);
    /* the registration warns when it fails: that is expected here */
    g_log_set_always_fatal(G_LOG_FATAL_MASK | G_LOG_LEVEL_CRITICAL);
    g_log_set_handler(G_LOG_DOMAIN, G_LOG_LEVEL_WARNING | G_LOG_LEVEL_MESSAGE,
                      log_handler, NULL);
    g_test_add_func("/reg/watch-lifetime", test_watch_lifetime);
    g_test_add_func("/reg/usable-retries-now", test_usable_retries_now);
    g_test_add_func("/reg/retry-now", test_retry_now);
    g_test_add_func("/reg/usable-resets-backoff", test_usable_resets_backoff);
    g_test_add_func("/reg/usable-without-tunnel", test_usable_without_tunnel);
    g_test_add_func("/reg/usable-while-registering", test_usable_while_registering);
    g_test_add_func("/reg/usable-while-registered", test_usable_while_registered);
    g_test_add_func("/reg/usable-after-rejections", test_usable_after_rejections);
    g_test_add_func("/reg/usable-after-stop", test_usable_after_stop);
    g_test_add_func("/reg/register-ipv6", test_register_ipv6);
    g_test_add_func("/reg/via-port", test_via_port);
    g_test_add_func("/reg/reply-to-via-port", test_reply_to_via_port);
    g_test_add_func("/reg/switch-deregisters", test_switch_deregisters);
    g_test_add_func("/reg/switch-old-gone", test_switch_old_gone);
    g_test_add_func("/reg/switch-unregistered", test_switch_unregistered);
    g_test_add_func("/reg/switch-twice", test_switch_twice);
    g_test_add_func("/reg/switch-to-nothing", test_switch_to_nothing);
    g_test_add_func("/reg/sim-busy", test_sim_busy);
    g_test_add_func("/reg/heard", test_heard);
    g_test_add_func("/reg/fresh-timeout", test_fresh_timeout);
    g_test_add_func("/reg/flow-failed", test_flow_failed);
    g_test_add_func("/reg/flow-failed-not-registered", test_flow_failed_not_registered);
    g_test_add_func("/reg/switch-to-nothing-unregistered", test_switch_to_nothing_unregistered);
    g_test_add_func("/reg/switch-then-stop", test_switch_then_stop);
    g_test_add_func("/reg/switch-no-answer", test_switch_no_answer);
    g_test_add_func("/reg/firewall", test_firewall);
    g_test_add_func("/reg/isim-wait", test_isim_wait);
    g_test_add_func("/reg/coverage-retry", test_coverage_retry);
    rc = g_test_run();
    g_free(watch_modem);
    g_free(fw_addr);
    g_string_free(logged, TRUE);
    g_string_free(last_sent, TRUE);
    return rc;
}
