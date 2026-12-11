/*
 * Tests for the pure helpers: digest, challenge, sec-agree, ims.env, framing
 *
 * Copyright (C) 2026 Herman van Hazendonk <github.com@herrie.org>
 * SPDX-License-Identifier: Apache-2.0
 */
#include "imsd.h"

#include <arpa/inet.h>
#include <linux/fib_rules.h>
#include <linux/rtnetlink.h>
#include <net/if.h>

#include <glib/gstdio.h>
#include <string.h>
#include <unistd.h>

static void test_digest_rfc2617(void)
{
    /* RFC 2617 section 3.5 */
    const char *pw = "Circle Of Life";
    g_autofree char *r = ims_digest_response("Mufasa", "testrealm@host.com",
                                             (const guint8 *)pw, strlen(pw),
                                             "GET", "/dir/index.html",
                                             "dcd98b7102dd2f0e8b11d0f600bfb0c093",
                                             "00000001", "0a4f113b", TRUE);

    g_assert_cmpstr(r, ==, "6629fae49393a05397450978507c4ef1");
}

static void test_digest_binary_password(void)
{
    /* RES is an octet string and may contain NUL and high bytes: the hash
     * must cover all of it, not stop at the first NUL */
    const guint8 a[4] = { 0x00, 0xff, 0x10, 0x00 };
    const guint8 b[4] = { 0x00, 0xff, 0x10, 0x01 };
    g_autofree char *ra = ims_digest_response("u", "r", a, 4, "REGISTER",
                                              "sip:x", "n", "00000001", "c", TRUE);
    g_autofree char *rb = ims_digest_response("u", "r", b, 4, "REGISTER",
                                              "sip:x", "n", "00000001", "c", TRUE);
    g_autofree char *rnone = ims_digest_response("u", "r", NULL, 0, "REGISTER",
                                                 "sip:x", "n", "00000001", "c", TRUE);

    g_assert_cmpstr(ra, !=, rb);
    g_assert_cmpstr(ra, !=, rnone);
    g_assert_cmpuint(strlen(ra), ==, 32);
}

static void test_challenge(void)
{
    ImsChallenge c;

    g_assert_true(ims_challenge_parse(
        "Digest realm=\"ims.vodafone.nl\",nonce=\"QUJDREVGR0g=\","
        "algorithm=AKAv1-MD5,qop=\"auth\"", &c));
    g_assert_cmpstr(c.realm, ==, "ims.vodafone.nl");
    g_assert_cmpstr(c.nonce, ==, "QUJDREVGR0g=");
    g_assert_cmpstr(c.algorithm, ==, "AKAv1-MD5");
    g_assert_true(c.qop_auth);
    g_assert_null(c.opaque);
    ims_challenge_clear(&c);

    g_assert_true(ims_challenge_parse(
        "Digest   nonce=\"x\", realm=\"r\", qop=\"auth-int,auth\", opaque=\"o\"", &c));
    g_assert_true(c.qop_auth);
    g_assert_cmpstr(c.opaque, ==, "o");
    ims_challenge_clear(&c);

    g_assert_false(ims_challenge_parse("Basic realm=\"r\"", &c));
    g_assert_false(ims_challenge_parse("Digest realm=\"r\"", &c));
    g_assert_false(ims_challenge_parse("Digestrealm=\"r\",nonce=\"n\"", &c));
}

static void test_authorization(void)
{
    ImsChallenge c = { 0 };
    g_autofree char *a = NULL, *b = NULL;

    c.realm = g_strdup("r");
    c.nonce = g_strdup("n");
    c.algorithm = g_strdup("AKAv1-MD5");
    c.qop_auth = TRUE;
    a = ims_digest_authorization(&c, "imsi@d", "REGISTER", "sip:d",
                                 (const guint8 *)"\x01\x02\x03\x04", 4, 1,
                                 "abc", NULL);
    g_assert_nonnull(strstr(a, "username=\"imsi@d\""));
    g_assert_nonnull(strstr(a, "qop=auth,nc=00000001,cnonce=\"abc\""));
    g_assert_nonnull(strstr(a, "algorithm=AKAv1-MD5"));
    g_assert_null(strstr(a, "auts="));
    b = ims_digest_authorization(&c, "imsi@d", "REGISTER", "sip:d", NULL, 0, 1,
                                 "abc", "auts=\"AAAA\"");
    g_assert_true(g_str_has_suffix(b, ",auts=\"AAAA\""));
    ims_challenge_clear(&c);
}

static void test_sec_vodafone(void)
{
    /* as received from Vodafone NL's P-CSCF, 2026-11-30 */
    GArray *m = ims_sec_parse(
        "ipsec-3gpp;q=0.5;alg=hmac-sha-1-96;prot=esp;mod=trans;ealg=aes-cbc;"
        "spi-c=1947385147;spi-s=1558190275;port-c=5064;port-s=5063");
    ImsSecMech *x;

    g_assert_cmpuint(m->len, ==, 1);
    x = &g_array_index(m, ImsSecMech, 0);
    g_assert_cmpstr(x->alg, ==, "hmac-sha-1-96");
    g_assert_cmpstr(x->ealg, ==, "aes-cbc");
    g_assert_cmpuint(x->spi_c, ==, 1947385147u);
    g_assert_cmpuint(x->spi_s, ==, 1558190275u);
    g_assert_cmpuint(x->port_c, ==, 5064);
    g_assert_cmpuint(x->port_s, ==, 5063);
    g_assert_cmpfloat_with_epsilon(x->q, 0.5, 1e-9);
    g_assert_true(ims_sec_supported(x));
    g_array_free(m, TRUE);
}

static void test_sec_list(void)
{
    GArray *m = ims_sec_parse(
        "digest;q=0.1, ipsec-3gpp;alg=hmac-md5-96;spi-c=1;spi-s=2;port-c=3;port-s=4,"
        " ipsec-3gpp;alg=hmac-sha-1-96;ealg=des-ede3-cbc;spi-c=5;spi-s=6;port-c=7;port-s=8,"
        " ipsec-3gpp;alg=hmac-sha-1-96;spi-c=9;spi-s=10;port-c=0;port-s=8,"
        " ipsec-3gpp;alg=hmac-sha-1-96;spi-c=99999999999;spi-s=1;port-c=1;port-s=2");
    ImsSecMech *a, *b;

    /* port-c=0 and an SPI over 32 bits are dropped */
    g_assert_cmpuint(m->len, ==, 2);
    a = &g_array_index(m, ImsSecMech, 0);
    b = &g_array_index(m, ImsSecMech, 1);
    g_assert_cmpstr(a->ealg, ==, "null");    /* absent ealg is NULL */
    g_assert_true(ims_sec_supported(a));
    g_assert_cmpstr(b->ealg, ==, "des-ede3-cbc");
    g_assert_false(ims_sec_supported(b));
    g_array_free(m, TRUE);

    m = ims_sec_parse("");
    g_assert_cmpuint(m->len, ==, 0);
    g_array_free(m, TRUE);
}

static void test_env(void)
{
    GError *e = NULL;
    ImsEnv *env = ims_env_parse(
        "VOWIFI_REQID=1\nVOWIFI_UNIQUEID=3\nVOWIFI_LOCAL=192.168.1.234\n"
        "VOWIFI_EPDG=109.39.144.148\nVOWIFI_UDP_ENC=4500\n"
        "VOWIFI_VIP4_1=10.205.215.209\nVOWIFI_PCSCF4_1=10.36.184.19\n"
        "VOWIFI_PCSCF4_2=10.36.170.147\nVOWIFI_PCSCF6_1=::10.36.184.19\n", &e);
    ImsEnv *same, *bad;

    g_assert_no_error(e);
    g_assert_nonnull(env);
    g_assert_cmpstr(env->vip, ==, "10.205.215.209");
    g_assert_cmpint(env->n_pcscf, ==, 2);
    g_assert_cmpstr(env->pcscf[1], ==, "10.36.170.147");
    g_assert_cmpuint(env->reqid, ==, 1);
    same = ims_env_parse("VOWIFI_REQID=1\nVOWIFI_LOCAL=192.168.1.234\n"
                         "VOWIFI_EPDG=109.39.144.148\nVOWIFI_VIP4_1=10.205.215.209\n"
                         "VOWIFI_PCSCF4_1=10.36.184.19\nVOWIFI_PCSCF4_2=10.36.170.147\n",
                         NULL);
    g_assert_true(ims_env_equal(env, same));
    g_assert_false(ims_env_equal(env, NULL));
    bad = ims_env_parse("VOWIFI_REQID=1\nVOWIFI_VIP4_1=10.0.0.1\n", &e);
    g_assert_null(bad);
    g_assert_error(e, G_IO_ERROR, G_IO_ERROR_INVALID_DATA);
    g_clear_error(&e);
    g_assert_cmpint(env->bearer, ==, IMS_BEARER_EPDG);
    ims_env_free(env);
    ims_env_free(same);
}

static GVariant *pdn_settings(const char *method, const char *addr, const char *mask,
                              const char *const *proxies)
{
    GVariantBuilder b;

    g_variant_builder_init(&b, G_VARIANT_TYPE("a{sv}"));
    g_variant_builder_add(&b, "{sv}", "Interface", g_variant_new_string("rmnet1"));
    if (method)
        g_variant_builder_add(&b, "{sv}", "Method", g_variant_new_string(method));
    if (addr)
        g_variant_builder_add(&b, "{sv}", "Address", g_variant_new_string(addr));
    if (mask)
        g_variant_builder_add(&b, "{sv}", "Netmask", g_variant_new_string(mask));
    g_variant_builder_add(&b, "{sv}", "Gateway", g_variant_new_string("10.1.2.1"));
    if (proxies)
        g_variant_builder_add(&b, "{sv}", "ProxyCSCF", g_variant_new_strv(proxies, -1));
    return g_variant_ref_sink(g_variant_builder_end(&b));
}

/* the LTE IMS PDN from oFono's context settings */
static void test_env_pdn(void)
{
    static const char *const fallback[] = { "10.9.9.9", "fe80::1", NULL };
    static const char *const proxies[] = { "10.8.8.8", "10.8.8.9", NULL };
    GVariant *s = pdn_settings("static", "10.1.2.3", "255.255.255.0", NULL);
    GVariant *s2 = pdn_settings("static", "10.1.2.3", "255.255.255.252", proxies);
    GVariant *dhcp = pdn_settings("dhcp", NULL, NULL, NULL);
    GVariant *odd = pdn_settings("static", "10.1.2.3", "255.0.255.0", NULL);
    GError *e = NULL;
    ImsEnv *env = ims_env_from_pdn(s, NULL, fallback, &e), *env2, *copy, *env3;

    g_assert_no_error(e);
    g_assert_cmpint(env->bearer, ==, IMS_BEARER_LTE);
    g_assert_cmpstr(env->iface, ==, "rmnet1");
    g_assert_cmpstr(env->vip, ==, "10.1.2.3");
    g_assert_cmpstr(env->gateway, ==, "10.1.2.1");
    g_assert_cmpuint(env->prefix, ==, 24);
    /* the IPv6 one is skipped: the PDN's address is IPv4 */
    g_assert_cmpint(env->n_pcscf, ==, 1);
    g_assert_cmpstr(env->pcscf[0], ==, "10.9.9.9");
    g_assert_cmpuint(env->reqid, ==, 0);
    /* the context's own P-CSCFs come first */
    env2 = ims_env_from_pdn(s2, NULL, fallback, NULL);
    g_assert_cmpint(env2->n_pcscf, ==, 2);
    g_assert_cmpstr(env2->pcscf[1], ==, "10.8.8.9");
    g_assert_cmpuint(env2->prefix, ==, 30);
    g_assert_false(ims_env_equal(env, env2));
    copy = ims_env_copy(env2);
    g_assert_true(ims_env_equal(copy, env2));
    copy->bearer = IMS_BEARER_EPDG;
    g_assert_false(ims_env_equal(copy, env2));
    /* a mask with holes: taken as a host */
    env3 = ims_env_from_pdn(odd, NULL, fallback, NULL);
    g_assert_cmpuint(env3->prefix, ==, 32);
    /* no P-CSCF, no address, no settings */
    g_assert_null(ims_env_from_pdn(s, NULL, NULL, &e));
    g_assert_error(e, G_IO_ERROR, G_IO_ERROR_NOT_FOUND);
    g_clear_error(&e);
    g_assert_null(ims_env_from_pdn(dhcp, NULL, fallback, NULL));
    /* an address oFono got by DHCP is not one to configure */
    {
        GVariant *dhcp_addr = pdn_settings("dhcp", "10.1.2.3", NULL, NULL);

        g_assert_null(ims_env_from_pdn(dhcp_addr, NULL, fallback, NULL));
        g_variant_unref(dhcp_addr);
    }
    g_assert_null(ims_env_from_pdn(NULL, NULL, fallback, &e));
    g_assert_error(e, G_IO_ERROR, G_IO_ERROR_INVALID_DATA);
    g_clear_error(&e);
    ims_env_free(env);
    ims_env_free(env2);
    ims_env_free(env3);
    ims_env_free(copy);
    g_variant_unref(s);
    g_variant_unref(s2);
    g_variant_unref(dhcp);
    g_variant_unref(odd);
}

/* oFono's IPv6.Settings of an IPv6-only IMS PDN, as Odido's on the A3 */
static GVariant *pdn6_settings(const char *addr, int plen, const char *const *proxies)
{
    GVariantBuilder b;

    g_variant_builder_init(&b, G_VARIANT_TYPE("a{sv}"));
    g_variant_builder_add(&b, "{sv}", "Interface", g_variant_new_string("rmnet1"));
    if (addr)
        g_variant_builder_add(&b, "{sv}", "Address", g_variant_new_string(addr));
    if (plen >= 0)
        g_variant_builder_add(&b, "{sv}", "PrefixLength", g_variant_new_byte((guint8)plen));
    g_variant_builder_add(&b, "{sv}", "Gateway", g_variant_new_string("fe80::a1:b2ff:fec3:d4e5"));
    if (proxies)
        g_variant_builder_add(&b, "{sv}", "ProxyCSCF", g_variant_new_strv(proxies, -1));
    return g_variant_ref_sink(g_variant_builder_end(&b));
}

static void test_env_pdn6(void)
{
    static const char *const found[] = { "10.9.9.9", "2001:db8:0:3120::66",
                                         "2001:db8:0:3220::66", NULL };
    static const char *const own[] = { "2001:db8::5", NULL };
    /* IPv4 settings as Odido's: an interface and a method, no address */
    GVariant *s4 = pdn_settings("static", NULL, NULL, NULL);
    GVariant *s6 = pdn6_settings("2001:db8:1:2::3", 64, NULL);
    GVariant *s6own = pdn6_settings("2001:db8:1:2::3", 64, own);
    GVariant *s6noplen = pdn6_settings("2001:db8:1:2::3", -1, NULL);
    GVariant *s6bad = pdn6_settings("2001:db8:1:2::3", 200, NULL);
    GVariant *s4full = pdn_settings("static", "10.1.2.3", "255.255.255.0", NULL);
    GError *e = NULL;
    ImsEnv *env = ims_env_from_pdn(s4, s6, found, &e), *env2, *env3, *copy;

    g_assert_no_error(e);
    g_assert_cmpint(env->bearer, ==, IMS_BEARER_LTE);
    g_assert_cmpstr(env->iface, ==, "rmnet1");
    g_assert_cmpstr(env->vip, ==, "2001:db8:1:2::3");
    g_assert_cmpuint(env->prefix, ==, 64);
    /* no gateway: the link-local one changes with every activation */
    g_assert_null(env->gateway);
    /* the IPv4 P-CSCF is skipped */
    g_assert_cmpint(env->n_pcscf, ==, 2);
    g_assert_cmpstr(env->pcscf[0], ==, "2001:db8:0:3120::66");
    g_assert_cmpstr(env->pcscf[1], ==, "2001:db8:0:3220::66");
    g_assert_false(env->addr_added);
    /* addr_added survives a copy: netcfg_down needs it */
    env->addr_added = TRUE;
    copy = ims_env_copy(env);
    g_assert_true(copy->addr_added);
    g_assert_true(ims_env_equal(copy, env));
    /* the context's own come first */
    env2 = ims_env_from_pdn(NULL, s6own, found, NULL);
    g_assert_cmpint(env2->n_pcscf, ==, 1);
    g_assert_cmpstr(env2->pcscf[0], ==, "2001:db8::5");
    ims_env_free(env2);
    /* no prefix length: 64; one past 128: 64 */
    env2 = ims_env_from_pdn(NULL, s6noplen, found, NULL);
    g_assert_cmpuint(env2->prefix, ==, 64);
    env3 = ims_env_from_pdn(NULL, s6bad, found, NULL);
    g_assert_cmpuint(env3->prefix, ==, 64);
    ims_env_free(env2);
    ims_env_free(env3);
    /* IPv6 address but no IPv6 P-CSCF yet: NOT_FOUND, so DHCPv6 is asked */
    g_assert_null(ims_env_from_pdn(s4, s6, NULL, &e));
    g_assert_error(e, G_IO_ERROR, G_IO_ERROR_NOT_FOUND);
    g_clear_error(&e);
    /* a dual-stack PDN: IPv4, as before */
    env2 = ims_env_from_pdn(s4full, s6, found, NULL);
    g_assert_cmpstr(env2->vip, ==, "10.1.2.3");
    g_assert_cmpstr(env2->pcscf[0], ==, "10.9.9.9");
    ims_env_free(env2);
    /* a dual-stack PDN with no IPv4 P-CSCF anywhere (Odido): IPv6 */
    {
        static const char *const only6[] = { "2001:db8:0:3120::66", NULL };

        env2 = ims_env_from_pdn(s4full, s6, only6, NULL);
        g_assert_nonnull(env2);
        g_assert_cmpstr(env2->iface, ==, "rmnet1");
        g_assert_cmpstr(env2->vip, ==, "2001:db8:1:2::3");
        g_assert_null(env2->gateway);
        g_assert_cmpint(env2->n_pcscf, ==, 1);
        g_assert_cmpstr(env2->pcscf[0], ==, "2001:db8:0:3120::66");
        ims_env_free(env2);
        /* ... and none yet for IPv6 either: NOT_FOUND, so DHCPv6 is asked */
        g_assert_null(ims_env_from_pdn(s4full, s6, NULL, &e));
        g_assert_error(e, G_IO_ERROR, G_IO_ERROR_NOT_FOUND);
        g_assert_nonnull(strstr(e->message, "IPv6"));
        g_clear_error(&e);
        /* IPv4 only and no P-CSCF: still NOT_FOUND for IPv4 */
        g_assert_null(ims_env_from_pdn(s4full, NULL, only6, &e));
        g_assert_error(e, G_IO_ERROR, G_IO_ERROR_NOT_FOUND);
        g_assert_nonnull(strstr(e->message, "IPv4"));
        g_clear_error(&e);
    }
    /* link-local, multicast, loopback, unspecified or IPv4: no usable address */
    {
        static const char *const bad[] = { "fe80::1", "ff02::1", "::1", "::", "10.1.2.3",
                                           "nonsense", NULL };

        for (const char *const *b = bad; *b; b++) {
            GVariant *v = pdn6_settings(*b, 64, NULL);

            g_assert_null(ims_env_from_pdn(s4, v, found, &e));
            g_assert_error(e, G_IO_ERROR, G_IO_ERROR_INVALID_DATA);
            g_clear_error(&e);
            g_variant_unref(v);
        }
    }
    ims_env_free(env);
    ims_env_free(copy);
    g_variant_unref(s4);
    g_variant_unref(s6);
    g_variant_unref(s6own);
    g_variant_unref(s6noplen);
    g_variant_unref(s6bad);
    g_variant_unref(s4full);
}

/* hosts in SIP, and socket addresses, for either family */
static void test_addr(void)
{
    struct sockaddr_storage ss;
    socklen_t len = 0;
    guint16 port = 0;
    g_autofree char *h4 = ims_sip_host("10.1.2.3"), *h6 = ims_sip_host("2001:db8::1");
    g_autofree char *hname = ims_sip_host("pcscf.example");
    char *a;

    g_assert_cmpint(ims_addr_family("10.1.2.3"), ==, AF_INET);
    g_assert_cmpint(ims_addr_family("2001:db8::1"), ==, AF_INET6);
    g_assert_cmpint(ims_addr_family("[2001:db8::1]"), ==, 0);
    g_assert_cmpint(ims_addr_family("pcscf.example"), ==, 0);
    g_assert_cmpint(ims_addr_family(NULL), ==, 0);
    g_assert_cmpstr(h4, ==, "10.1.2.3");
    g_assert_cmpstr(h6, ==, "[2001:db8::1]");
    g_assert_cmpstr(hname, ==, "pcscf.example");
    g_assert_true(ims_sip_host_is("10.1.2.3", "10.1.2.3"));
    g_assert_false(ims_sip_host_is("10.1.2.4", "10.1.2.3"));
    g_assert_true(ims_sip_host_is("[2001:DB8:0::1]", "2001:db8::1"));
    g_assert_true(ims_sip_host_is("2001:db8:0:0::1", "2001:db8::1"));
    g_assert_false(ims_sip_host_is("[2001:db8::2]", "2001:db8::1"));
    g_assert_false(ims_sip_host_is("[]", "2001:db8::1"));
    g_assert_false(ims_sip_host_is(NULL, "10.1.2.3"));
    g_assert_false(ims_sip_host_is("10.1.2.3", NULL));

    g_assert_true(ims_addr_to_sockaddr("10.1.2.3", 5060, &ss, &len));
    g_assert_cmpint(ss.ss_family, ==, AF_INET);
    g_assert_cmpuint(len, ==, sizeof(struct sockaddr_in));
    a = ims_addr_from_sockaddr(&ss, &port);
    g_assert_cmpstr(a, ==, "10.1.2.3");
    g_assert_cmpuint(port, ==, 5060);
    g_free(a);
    g_assert_true(ims_addr_to_sockaddr("2001:db8::1", 5061, &ss, &len));
    g_assert_cmpint(ss.ss_family, ==, AF_INET6);
    g_assert_cmpuint(len, ==, sizeof(struct sockaddr_in6));
    a = ims_addr_from_sockaddr(&ss, &port);
    g_assert_cmpstr(a, ==, "2001:db8::1");
    g_assert_cmpuint(port, ==, 5061);
    g_free(a);
    /* a bracketed host or a name is not an address */
    g_assert_false(ims_addr_to_sockaddr("[2001:db8::1]", 1, &ss, &len));
    g_assert_false(ims_addr_to_sockaddr("pcscf.example", 1, &ss, &len));
    /* an IPv4-mapped IPv6 peer is the IPv4 one */
    g_assert_true(ims_addr_to_sockaddr("::ffff:10.1.2.3", 7, &ss, &len));
    a = ims_addr_from_sockaddr(&ss, NULL);
    g_assert_cmpstr(a, ==, "10.1.2.3");
    g_free(a);
    memset(&ss, 0, sizeof(ss));
    ss.ss_family = AF_UNIX;
    g_assert_null(ims_addr_from_sockaddr(&ss, &port));
}

/* one IMS PDN at a time */
static void test_lte_pdn_wanted(void)
{
    /* ePDG first. No ePDG: LTE is all there is */
    g_assert_true(ims_lte_pdn_wanted(FALSE, FALSE, IMS_BEARER_EPDG, FALSE, FALSE));
    /* the ePDG up: not while IMS is over it, registered or not */
    g_assert_false(ims_lte_pdn_wanted(TRUE, FALSE, IMS_BEARER_EPDG, TRUE, FALSE));
    g_assert_false(ims_lte_pdn_wanted(TRUE, FALSE, IMS_BEARER_EPDG, FALSE, FALSE));
    /* still over LTE: kept for its de-REGISTER */
    g_assert_true(ims_lte_pdn_wanted(TRUE, FALSE, IMS_BEARER_LTE, TRUE, FALSE));
    /* and let go once that is done */
    g_assert_false(ims_lte_pdn_wanted(TRUE, FALSE, IMS_BEARER_LTE, FALSE, FALSE));
    /* LTE first: not while a registration over the ePDG is on */
    g_assert_false(ims_lte_pdn_wanted(TRUE, TRUE, IMS_BEARER_EPDG, TRUE, FALSE));
    g_assert_false(ims_lte_pdn_wanted(FALSE, TRUE, IMS_BEARER_EPDG, TRUE, FALSE));
    /* once it is off (de-registered, or never started) */
    g_assert_true(ims_lte_pdn_wanted(TRUE, TRUE, IMS_BEARER_EPDG, FALSE, FALSE));
    g_assert_true(ims_lte_pdn_wanted(TRUE, TRUE, IMS_BEARER_LTE, TRUE, FALSE));
    g_assert_true(ims_lte_pdn_wanted(FALSE, TRUE, IMS_BEARER_LTE, FALSE, FALSE));
    /* LTE first but given up on: not at all */
    g_assert_false(ims_lte_pdn_wanted(FALSE, TRUE, IMS_BEARER_LTE, FALSE, TRUE));
    g_assert_false(ims_lte_pdn_wanted(TRUE, TRUE, IMS_BEARER_EPDG, FALSE, TRUE));
    /* given up means nothing with the ePDG first */
    g_assert_true(ims_lte_pdn_wanted(FALSE, FALSE, IMS_BEARER_EPDG, FALSE, TRUE));
}

static void test_wait_for_lte(void)
{
    /* LTE first, LTE there, its PDN not up yet */
    g_assert_true(ims_wait_for_lte(TRUE, TRUE, FALSE, FALSE, FALSE));
    /* not with the ePDG first, without LTE, or once it is up */
    g_assert_false(ims_wait_for_lte(FALSE, TRUE, FALSE, FALSE, FALSE));
    g_assert_false(ims_wait_for_lte(TRUE, FALSE, FALSE, FALSE, FALSE));
    g_assert_false(ims_wait_for_lte(TRUE, TRUE, TRUE, FALSE, FALSE));
    /* not after the wait ran out, nor with calls up */
    g_assert_false(ims_wait_for_lte(TRUE, TRUE, FALSE, TRUE, FALSE));
    g_assert_false(ims_wait_for_lte(TRUE, TRUE, FALSE, FALSE, TRUE));
}

/* the ePDG tunnel held down while imsd goes for LTE or is on it */
static void test_epdg_hold(void)
{
    /* waiting for, activating or with the LTE context up */
    g_assert_true(ims_epdg_hold(FALSE, IMS_REG_IDLE, TRUE, FALSE));
    g_assert_true(ims_epdg_hold(TRUE, IMS_REG_REGISTERING, TRUE, FALSE));
    g_assert_true(ims_epdg_hold(TRUE, IMS_REG_IDLE, TRUE, FALSE));
    /* registered over LTE, even as the context reads down a moment */
    g_assert_true(ims_epdg_hold(TRUE, IMS_REG_REGISTERED, FALSE, FALSE));
    /* none of it */
    g_assert_false(ims_epdg_hold(TRUE, IMS_REG_REGISTERING, FALSE, FALSE));
    g_assert_false(ims_epdg_hold(TRUE, IMS_REG_IDLE, FALSE, FALSE));
    g_assert_false(ims_epdg_hold(FALSE, IMS_REG_REGISTERED, FALSE, FALSE));
    /* the registration over LTE failed, or LTE given up on: let go */
    g_assert_false(ims_epdg_hold(TRUE, IMS_REG_FAILED, TRUE, FALSE));
    g_assert_true(ims_epdg_hold(FALSE, IMS_REG_FAILED, TRUE, FALSE));
    g_assert_false(ims_epdg_hold(TRUE, IMS_REG_REGISTERED, TRUE, TRUE));
    g_assert_false(ims_epdg_hold(FALSE, IMS_REG_IDLE, TRUE, TRUE));
}

static void test_wait_for_epdg(void)
{
    /* the ePDG first, Wi-Fi there, the tunnel held down */
    g_assert_true(ims_wait_for_epdg(FALSE, TRUE, FALSE, FALSE));
    /* not with LTE first, without Wi-Fi, once the tunnel is up, or with calls */
    g_assert_false(ims_wait_for_epdg(TRUE, TRUE, FALSE, FALSE));
    g_assert_false(ims_wait_for_epdg(FALSE, FALSE, FALSE, FALSE));
    g_assert_false(ims_wait_for_epdg(FALSE, TRUE, TRUE, FALSE));
    g_assert_false(ims_wait_for_epdg(FALSE, TRUE, FALSE, TRUE));
}

static void test_hold_write(void)
{
    g_autofree char *tmp = g_dir_make_tmp("imsd-hold-XXXXXX", NULL);
    g_autofree char *path = NULL, *dir = NULL, *got = NULL, *want = NULL;
    GError *e = NULL;

    g_assert_nonnull(tmp);
    /* its directory made if luneos-vowifi has not yet */
    dir = g_build_filename(tmp, "luneos-vowifi", NULL);
    path = g_build_filename(dir, "hold", NULL);
    g_assert_true(ims_hold_write(path, TRUE, &e));
    g_assert_no_error(e);
    g_assert_true(g_file_get_contents(path, &got, NULL, NULL));
    want = g_strdup_printf("%ld\n", (long)getpid());
    g_assert_cmpstr(got, ==, want);
    g_assert_true(ims_hold_write(path, FALSE, &e));
    g_assert_no_error(e);
    g_assert_false(g_file_test(path, G_FILE_TEST_EXISTS));
    /* none to remove is no error */
    g_assert_true(ims_hold_write(path, FALSE, &e));
    g_assert_no_error(e);
    /* a directory that cannot be made */
    g_assert_cmpint(g_rmdir(dir), ==, 0);
    g_assert_true(g_file_set_contents(dir, "x", 1, NULL));
    g_assert_false(ims_hold_write(path, TRUE, &e));
    g_assert_nonnull(e);
    g_clear_error(&e);
    g_assert_cmpint(g_remove(dir), ==, 0);
    g_assert_cmpint(g_rmdir(tmp), ==, 0);
}

/* asking luneos-vowifi for the tunnel again: our pid and its address */
static void test_restart_write(void)
{
    g_autofree char *tmp = g_dir_make_tmp("imsd-restart-XXXXXX", NULL);
    g_autofree char *path = NULL, *dir = NULL, *got = NULL, *want = NULL;
    GError *e = NULL;

    g_assert_nonnull(tmp);
    dir = g_build_filename(tmp, "luneos-vowifi", NULL);
    path = g_build_filename(dir, "restart", NULL);
    g_assert_true(ims_restart_write(path, "10.11.252.8", &e));
    g_assert_no_error(e);
    g_assert_true(g_file_get_contents(path, &got, NULL, NULL));
    want = g_strdup_printf("%ld\n10.11.252.8\n", (long)getpid());
    g_assert_cmpstr(got, ==, want);
    g_assert_cmpint(g_remove(path), ==, 0);
    g_assert_cmpint(g_rmdir(dir), ==, 0);
    g_assert_true(g_file_set_contents(dir, "x", 1, NULL));
    g_assert_false(ims_restart_write(path, "10.11.252.8", &e));
    g_assert_nonnull(e);
    g_clear_error(&e);
    g_assert_cmpint(g_remove(dir), ==, 0);
    g_assert_cmpint(g_rmdir(tmp), ==, 0);
}

/* the tunnel set up again: a failure over the ePDG with nothing heard */
static void test_tunnel_restart_wanted(void)
{
    g_assert_true(ims_tunnel_restart_wanted(IMS_BEARER_EPDG, IMS_REG_FAILED, FALSE, 0));
    g_assert_true(ims_tunnel_restart_wanted(IMS_BEARER_EPDG, IMS_REG_FAILED, FALSE,
                                            IMS_RESTART_TRIES - 1));
    g_assert_false(ims_tunnel_restart_wanted(IMS_BEARER_EPDG, IMS_REG_FAILED, FALSE,
                                             IMS_RESTART_TRIES));
    /* the P-CSCF answered (a rejection, say): the tunnel works */
    g_assert_false(ims_tunnel_restart_wanted(IMS_BEARER_EPDG, IMS_REG_FAILED, TRUE, 0));
    /* LTE has no tunnel; not failed is nothing to do */
    g_assert_false(ims_tunnel_restart_wanted(IMS_BEARER_LTE, IMS_REG_FAILED, FALSE, 0));
    g_assert_false(ims_tunnel_restart_wanted(IMS_BEARER_EPDG, IMS_REG_REGISTERING, FALSE, 0));
    g_assert_false(ims_tunnel_restart_wanted(IMS_BEARER_EPDG, IMS_REG_IDLE, FALSE, 0));
}

/* ePDG first: LTE once the new tunnels are used up, never with LTE first */
static void test_give_up_epdg(void)
{
    g_assert_true(ims_give_up_epdg(FALSE, IMS_BEARER_EPDG, IMS_REG_FAILED, FALSE,
                                   IMS_RESTART_TRIES));
    g_assert_false(ims_give_up_epdg(FALSE, IMS_BEARER_EPDG, IMS_REG_FAILED, FALSE,
                                    IMS_RESTART_TRIES - 1));
    g_assert_false(ims_give_up_epdg(TRUE, IMS_BEARER_EPDG, IMS_REG_FAILED, FALSE,
                                    IMS_RESTART_TRIES));
    g_assert_false(ims_give_up_epdg(FALSE, IMS_BEARER_EPDG, IMS_REG_FAILED, TRUE,
                                    IMS_RESTART_TRIES));
    g_assert_false(ims_give_up_epdg(FALSE, IMS_BEARER_LTE, IMS_REG_FAILED, FALSE,
                                    IMS_RESTART_TRIES));
    g_assert_false(ims_give_up_epdg(FALSE, IMS_BEARER_EPDG, IMS_REG_REGISTERING, FALSE,
                                    IMS_RESTART_TRIES));
}

static void test_pani(void)
{
    ImsCell cell = { "204", "16", 0x1234, 0x0abcdef };
    ImsCell nocell = { "", "", 0, 0 };
    g_autofree char *wifi = ims_pani(IMS_BEARER_EPDG, &cell);
    g_autofree char *lte = ims_pani(IMS_BEARER_LTE, &cell);
    g_autofree char *bare = ims_pani(IMS_BEARER_LTE, NULL);
    g_autofree char *bare2 = ims_pani(IMS_BEARER_LTE, &nocell);
    g_autofree char *wide = NULL;

    g_assert_cmpstr(wifi, ==, "IEEE-802.11");
    /* MCC MNC, TAC in 4 hex digits, ECI in 7 */
    g_assert_cmpstr(lte, ==, "3GPP-E-UTRAN-FDD; utran-cell-id-3gpp=2041612340ABCDEF");
    g_assert_cmpstr(bare, ==, "3GPP-E-UTRAN-FDD");
    g_assert_cmpstr(bare2, ==, "3GPP-E-UTRAN-FDD");
    cell.tac = 0x12345;
    cell.eci = 0x1abcdef0;
    wide = ims_pani(IMS_BEARER_LTE, &cell);
    g_assert_cmpstr(wide, ==, "3GPP-E-UTRAN-FDD; utran-cell-id-3gpp=204162345ABCDEF0");
}

static void test_frame(void)
{
    const char *a = "SIP/2.0 200 OK\r\nCSeq: 1 REGISTER\r\nContent-Length: 0\r\n\r\nSIP/2.0";
    const char *b = "SIP/2.0 200 OK\r\nl: 4\r\n\r\nabcdEXTRA";
    const char *c = "SIP/2.0 200 OK\r\ncontent-length: 10\r\n\r\nabc";
    const char *d = "SIP/2.0 200 OK\r\nContent-Length: 0\r\n";
    const char *e = "SIP/2.0 200 OK\r\nContent-Length: -5\r\n\r\n";

    g_assert_cmpuint(ims_sip_frame_length(a, strlen(a)), ==, strlen(a) - 7);
    g_assert_cmpuint(ims_sip_frame_length(b, strlen(b)), ==, strlen(b) - 5);
    g_assert_cmpuint(ims_sip_frame_length(c, strlen(c)), ==, 0);
    g_assert_cmpuint(ims_sip_frame_length(d, strlen(d)), ==, 0);
    g_assert_cmpuint(ims_sip_frame_length(e, strlen(e)), ==, 0);
}

static void test_identities(void)
{
    ImsSim sim = { 0 };
    g_autofree char *dom = NULL, *impi = NULL, *impu = NULL, *urn = NULL;

    sim.imsi = (char *)"204041234567890";
    sim.mcc = (char *)"204";
    sim.mnc = (char *)"04";
    sim.imei = (char *)"356713012345678";
    dom = ims_home_domain(&sim);
    impi = ims_impi(&sim);
    impu = ims_temp_impu(&sim);
    urn = ims_instance_urn(&sim);
    g_assert_cmpstr(dom, ==, "ims.mnc004.mcc204.3gppnetwork.org");
    g_assert_cmpstr(impi, ==, "204041234567890@ims.mnc004.mcc204.3gppnetwork.org");
    g_assert_cmpstr(impu, ==, "sip:204041234567890@ims.mnc004.mcc204.3gppnetwork.org");
    g_assert_cmpstr(urn, ==, "urn:gsma:imei:35671301-234567-0");
    /* the conference factory: Vodafone NL's own, else TS 23.003 13.10 */
    {
        g_autofree char *vf = ims_conf_factory(&sim), *other = NULL, *three = NULL;
        ImsSim kpn = sim, mnc3 = sim, us = sim;

        g_assert_cmpstr(vf, ==, "sip:conference@conference.ims.mnc004.mcc204.3gppnetwork.org");
        kpn.mnc = (char *)"08";
        other = ims_conf_factory(&kpn);
        g_assert_cmpstr(other, ==, "sip:mmtel@conf-factory.ims.mnc008.mcc204.3gppnetwork.org");
        /* the same MNC digits in another country are not Vodafone NL */
        us.mcc = (char *)"310";
        mnc3.mcc = (char *)"310";
        mnc3.mnc = (char *)"004";
        g_free(other);
        other = ims_conf_factory(&us);
        three = ims_conf_factory(&mnc3);
        g_assert_cmpstr(other, ==, "sip:mmtel@conf-factory.ims.mnc004.mcc310.3gppnetwork.org");
        g_assert_cmpstr(three, ==, other);
    }
    sim.imei = (char *)"35671";
    g_assert_null(ims_instance_urn(&sim));
}

/* An ISIM's own identities win over the IMSI-derived ones (TS 24.229 5.1.1.1A) */
static void test_isim_identities(void)
{
    ImsSim sim = { 0 };
    g_autofree char *dom = NULL, *impi = NULL, *impu = NULL;

    sim.imsi = (char *)"310410123456789";
    sim.mcc = (char *)"310";
    sim.mnc = (char *)"410";
    sim.impi = (char *)"310410123456789@private.att.net";
    sim.impu = (char *)"sip:310410123456789@one.att.net";
    sim.domain = (char *)"one.att.net";
    dom = ims_home_domain(&sim);
    impi = ims_impi(&sim);
    impu = ims_temp_impu(&sim);
    g_assert_cmpstr(dom, ==, "one.att.net");
    g_assert_cmpstr(impi, ==, "310410123456789@private.att.net");
    g_assert_cmpstr(impu, ==, "sip:310410123456789@one.att.net");

    /* only the domain from the ISIM: the derived names use it */
    sim.impi = sim.impu = NULL;
    g_clear_pointer(&impi, g_free);
    g_clear_pointer(&impu, g_free);
    impi = ims_impi(&sim);
    impu = ims_temp_impu(&sim);
    g_assert_cmpstr(impi, ==, "310410123456789@one.att.net");
    g_assert_cmpstr(impu, ==, "sip:310410123456789@one.att.net");
}

/* ------------------------------------------------- rtnetlink requests */


/* the attribute of type in a request whose fixed header is hdr_len long */
static const void *rt_attr(const guint8 *buf, gsize hdr_len, guint16 type, gsize *len)
{
    const struct nlmsghdr *nh = (const void *)buf;
    gsize at = NLMSG_ALIGN(NLMSG_LENGTH(hdr_len));

    while (at + sizeof(struct rtattr) <= nh->nlmsg_len) {
        const struct rtattr *a = (const void *)(buf + at);

        if (a->rta_type == type) {
            *len = RTA_PAYLOAD(a);
            return RTA_DATA(a);
        }
        at += RTA_ALIGN(a->rta_len);
    }
    return NULL;
}

static guint32 rt_u32(const guint8 *buf, gsize hdr_len, guint16 type)
{
    gsize len = 0;
    const void *v = rt_attr(buf, hdr_len, type, &len);
    guint32 r;

    g_assert_nonnull(v);
    g_assert_cmpuint(len, ==, 4);
    memcpy(&r, v, 4);
    return r;
}

static char *rt_ip6(const guint8 *buf, gsize hdr_len, guint16 type)
{
    gsize len = 0;
    const void *v = rt_attr(buf, hdr_len, type, &len);
    char s[INET6_ADDRSTRLEN];

    if (!v)
        return NULL;
    g_assert_cmpuint(len, ==, 16);
    return g_strdup(inet_ntop(AF_INET6, v, s, sizeof(s)));
}

static char *rt_ip4(const guint8 *buf, gsize hdr_len, guint16 type)
{
    gsize len = 0;
    const void *v = rt_attr(buf, hdr_len, type, &len);
    char s[INET_ADDRSTRLEN];

    if (!v)
        return NULL;
    g_assert_cmpuint(len, ==, 4);
    return g_strdup(inet_ntop(AF_INET, v, s, sizeof(s)));
}

static void test_rtnl(void)
{
    guint8 buf[512] __attribute__((aligned(4)));
    const struct nlmsghdr *nh = (const void *)buf;
    gsize n;

    n = ims_rtnl_link_up(buf, sizeof(buf), 7);
    g_assert_cmpuint(n, ==, nh->nlmsg_len);
    g_assert_cmpuint(nh->nlmsg_type, ==, RTM_NEWLINK);
    g_assert_cmpuint(nh->nlmsg_flags & (NLM_F_REQUEST | NLM_F_ACK), ==,
                     NLM_F_REQUEST | NLM_F_ACK);
    {
        const struct ifinfomsg *i = NLMSG_DATA(nh);

        g_assert_cmpint(i->ifi_index, ==, 7);
        g_assert_cmpuint(i->ifi_flags & IFF_UP, ==, IFF_UP);
        g_assert_cmpuint(i->ifi_change & IFF_UP, ==, IFF_UP);
    }

    n = ims_rtnl_addr(buf, sizeof(buf), TRUE, 7, "10.1.2.3", 24);
    g_assert_cmpuint(n, >, 0);
    g_assert_cmpuint(nh->nlmsg_type, ==, RTM_NEWADDR);
    g_assert_cmpuint(nh->nlmsg_flags & NLM_F_CREATE, ==, NLM_F_CREATE);
    {
        const struct ifaddrmsg *a = NLMSG_DATA(nh);
        g_autofree char *local = rt_ip4(buf, sizeof(*a), IFA_LOCAL);
        g_autofree char *addr = rt_ip4(buf, sizeof(*a), IFA_ADDRESS);

        g_assert_cmpuint(a->ifa_family, ==, AF_INET);
        g_assert_cmpuint(a->ifa_prefixlen, ==, 24);
        g_assert_cmpuint(a->ifa_index, ==, 7);
        g_assert_cmpstr(local, ==, "10.1.2.3");
        g_assert_cmpstr(addr, ==, "10.1.2.3");
        /* EXCL: an address already there is the RIL's, and is left alone */
        g_assert_cmpuint(nh->nlmsg_flags & (NLM_F_EXCL | NLM_F_REPLACE), ==, NLM_F_EXCL);
        g_assert_cmpuint(a->ifa_flags & IFA_F_NODAD, ==, 0);
    }
    n = ims_rtnl_addr(buf, sizeof(buf), FALSE, 7, "10.1.2.3", 24);
    g_assert_cmpuint(n, ==, nh->nlmsg_len);
    g_assert_cmpuint(nh->nlmsg_type, ==, RTM_DELADDR);
    g_assert_cmpuint(nh->nlmsg_flags & NLM_F_CREATE, ==, 0);
    /* not an address; past the family's host length */
    g_assert_cmpuint(ims_rtnl_addr(buf, sizeof(buf), TRUE, 7, "rmnet1", 24), ==, 0);
    g_assert_cmpuint(ims_rtnl_addr(buf, sizeof(buf), TRUE, 7, NULL, 24), ==, 0);
    g_assert_cmpuint(ims_rtnl_rule(buf, sizeof(buf), TRUE, "rmnet1", 1771, 1771), ==, 0);
    g_assert_cmpuint(ims_rtnl_default_route(buf, sizeof(buf), TRUE, 7, NULL, "rmnet1", 1771),
                     ==, 0);
    g_assert_cmpuint(ims_rtnl_addr(buf, sizeof(buf), TRUE, 7, "10.1.2.3", 33), ==, 0);
    g_assert_cmpuint(ims_rtnl_addr(buf, sizeof(buf), TRUE, 7, "2001:db8::3", 129), ==, 0);
    /* a gateway of the other family */
    g_assert_cmpuint(ims_rtnl_default_route(buf, sizeof(buf), TRUE, 7, "fe80::1", "10.1.2.3",
                                            1771), ==, 0);

    n = ims_rtnl_rule(buf, sizeof(buf), TRUE, "10.1.2.3", 1771, 1771);
    g_assert_cmpuint(n, >, 0);
    g_assert_cmpuint(nh->nlmsg_type, ==, RTM_NEWRULE);
    {
        const struct fib_rule_hdr *r = NLMSG_DATA(nh);
        g_autofree char *src = rt_ip4(buf, sizeof(*r), FRA_SRC);

        g_assert_cmpuint(r->family, ==, AF_INET);
        g_assert_cmpuint(r->src_len, ==, 32);
        g_assert_cmpuint(r->action, ==, FR_ACT_TO_TBL);
        g_assert_cmpstr(src, ==, "10.1.2.3");
        g_assert_cmpuint(rt_u32(buf, sizeof(*r), FRA_TABLE), ==, 1771);
        g_assert_cmpuint(rt_u32(buf, sizeof(*r), FRA_PRIORITY), ==, 1771);
    }
    ims_rtnl_rule(buf, sizeof(buf), FALSE, "10.1.2.3", 1771, 1771);
    g_assert_cmpuint(nh->nlmsg_type, ==, RTM_DELRULE);

    n = ims_rtnl_default_route(buf, sizeof(buf), TRUE, 7, "10.1.2.1", "10.1.2.3", 1771);
    g_assert_cmpuint(n, >, 0);
    g_assert_cmpuint(nh->nlmsg_type, ==, RTM_NEWROUTE);
    {
        const struct rtmsg *r = NLMSG_DATA(nh);
        g_autofree char *gw = rt_ip4(buf, sizeof(*r), RTA_GATEWAY);
        g_autofree char *src = rt_ip4(buf, sizeof(*r), RTA_PREFSRC);

        g_assert_cmpuint(r->rtm_family, ==, AF_INET);
        g_assert_cmpuint(r->rtm_dst_len, ==, 0);
        g_assert_cmpuint(r->rtm_scope, ==, RT_SCOPE_UNIVERSE);
        g_assert_cmpstr(gw, ==, "10.1.2.1");
        g_assert_cmpstr(src, ==, "10.1.2.3");
        g_assert_cmpuint(rt_u32(buf, sizeof(*r), RTA_TABLE), ==, 1771);
        g_assert_cmpuint(rt_u32(buf, sizeof(*r), RTA_OIF), ==, 7);
    }
    /* no gateway: a route on the link */
    ims_rtnl_default_route(buf, sizeof(buf), TRUE, 7, NULL, "10.1.2.3", 1771);
    {
        const struct rtmsg *r = NLMSG_DATA(nh);
        g_autofree char *gw = rt_ip4(buf, sizeof(*r), RTA_GATEWAY);

        g_assert_cmpuint(r->rtm_scope, ==, RT_SCOPE_LINK);
        g_assert_null(gw);
    }
    /* the main-table host route of the fallback without policy routing:
     * a /32 (/128) to the peer, in the main table, never a default route */
    n = ims_rtnl_host_route(buf, sizeof(buf), TRUE, 7, "10.9.8.7", "10.1.2.1", "10.1.2.3");
    g_assert_cmpuint(n, ==, nh->nlmsg_len);
    g_assert_cmpuint(nh->nlmsg_type, ==, RTM_NEWROUTE);
    {
        const struct rtmsg *r = NLMSG_DATA(nh);
        g_autofree char *dst = rt_ip4(buf, sizeof(*r), RTA_DST);
        g_autofree char *gw = rt_ip4(buf, sizeof(*r), RTA_GATEWAY);
        g_autofree char *src = rt_ip4(buf, sizeof(*r), RTA_PREFSRC);

        g_assert_cmpuint(r->rtm_family, ==, AF_INET);
        g_assert_cmpuint(r->rtm_dst_len, ==, 32);
        g_assert_cmpuint(r->rtm_table, ==, RT_TABLE_MAIN);
        g_assert_cmpstr(dst, ==, "10.9.8.7");
        g_assert_cmpstr(gw, ==, "10.1.2.1");
        g_assert_cmpstr(src, ==, "10.1.2.3");
        g_assert_cmpuint(rt_u32(buf, sizeof(*r), RTA_OIF), ==, 7);
    }
    n = ims_rtnl_host_route(buf, sizeof(buf), FALSE, 7, "2001:db8::5", NULL, "2001:db8:1:2::3");
    g_assert_cmpuint(n, ==, nh->nlmsg_len);
    g_assert_cmpuint(nh->nlmsg_type, ==, RTM_DELROUTE);
    g_assert_cmpuint(nh->nlmsg_flags & NLM_F_CREATE, ==, 0);
    {
        const struct rtmsg *r = NLMSG_DATA(nh);
        g_autofree char *dst = rt_ip6(buf, sizeof(*r), RTA_DST);
        g_autofree char *src = rt_ip6(buf, sizeof(*r), RTA_PREFSRC);

        g_assert_cmpuint(r->rtm_family, ==, AF_INET6);
        g_assert_cmpuint(r->rtm_dst_len, ==, 128);
        g_assert_cmpstr(dst, ==, "2001:db8::5");
        g_assert_cmpstr(src, ==, "2001:db8:1:2::3");
    }
    /* not an address; a source or gateway of the other family */
    g_assert_cmpuint(ims_rtnl_host_route(buf, sizeof(buf), TRUE, 7, "pcscf", NULL, "10.1.2.3"),
                     ==, 0);
    g_assert_cmpuint(ims_rtnl_host_route(buf, sizeof(buf), TRUE, 7, "2001:db8::5", NULL,
                                         "10.1.2.3"), ==, 0);
    g_assert_cmpuint(ims_rtnl_host_route(buf, sizeof(buf), TRUE, 7, "10.9.8.7", "fe80::1",
                                         "10.1.2.3"), ==, 0);

    /* too small a buffer */
    g_assert_cmpuint(ims_rtnl_default_route(buf, 40, TRUE, 7, "10.1.2.1", "10.1.2.3",
                                            1771), ==, 0);
    g_assert_cmpuint(ims_rtnl_link_up(buf, 8, 7), ==, 0);

    /* IPv6, as the A3's rmnet1 on Odido */
    n = ims_rtnl_addr(buf, sizeof(buf), TRUE, 7, "2001:db8:1:2::3", 64);
    g_assert_cmpuint(n, ==, nh->nlmsg_len);
    g_assert_cmpuint(nh->nlmsg_type, ==, RTM_NEWADDR);
    g_assert_cmpuint(nh->nlmsg_flags & (NLM_F_CREATE | NLM_F_EXCL | NLM_F_REPLACE), ==,
                     NLM_F_CREATE | NLM_F_EXCL);
    {
        const struct ifaddrmsg *a = NLMSG_DATA(nh);
        g_autofree char *local = rt_ip6(buf, sizeof(*a), IFA_LOCAL);
        g_autofree char *addr = rt_ip6(buf, sizeof(*a), IFA_ADDRESS);

        g_assert_cmpuint(a->ifa_family, ==, AF_INET6);
        g_assert_cmpuint(a->ifa_prefixlen, ==, 64);
        g_assert_cmpuint(a->ifa_flags & IFA_F_NODAD, ==, IFA_F_NODAD);
        g_assert_cmpstr(local, ==, "2001:db8:1:2::3");
        g_assert_cmpstr(addr, ==, "2001:db8:1:2::3");
    }
    n = ims_rtnl_rule(buf, sizeof(buf), TRUE, "2001:db8:1:2::3", 1771, 1771);
    g_assert_cmpuint(n, >, 0);
    {
        const struct fib_rule_hdr *r = NLMSG_DATA(nh);
        g_autofree char *src = rt_ip6(buf, sizeof(*r), FRA_SRC);

        g_assert_cmpuint(r->family, ==, AF_INET6);
        g_assert_cmpuint(r->src_len, ==, 128);
        g_assert_cmpstr(src, ==, "2001:db8:1:2::3");
    }
    /* no gateway: out of the interface, universe scope as ip(8) sets */
    n = ims_rtnl_default_route(buf, sizeof(buf), TRUE, 7, NULL, "2001:db8:1:2::3", 1771);
    g_assert_cmpuint(n, >, 0);
    {
        const struct rtmsg *r = NLMSG_DATA(nh);
        g_autofree char *gw = rt_ip6(buf, sizeof(*r), RTA_GATEWAY);
        g_autofree char *src = rt_ip6(buf, sizeof(*r), RTA_PREFSRC);

        g_assert_cmpuint(r->rtm_family, ==, AF_INET6);
        g_assert_cmpuint(r->rtm_scope, ==, RT_SCOPE_UNIVERSE);
        g_assert_null(gw);
        g_assert_cmpstr(src, ==, "2001:db8:1:2::3");
        g_assert_cmpuint(rt_u32(buf, sizeof(*r), RTA_OIF), ==, 7);
    }
    n = ims_rtnl_default_route(buf, sizeof(buf), TRUE, 7, "fe80::1", "2001:db8:1:2::3", 1771);
    g_assert_cmpuint(n, ==, nh->nlmsg_len);
    {
        const struct rtmsg *r = NLMSG_DATA(nh);
        g_autofree char *gw = rt_ip6(buf, sizeof(*r), RTA_GATEWAY);

        g_assert_cmpuint(r->rtm_family, ==, AF_INET6);
        g_assert_cmpstr(gw, ==, "fe80::1");
    }
}

static GVariant *netreg(const char *status, const char *tech, const char *mnc)
{
    GVariantBuilder b;

    g_variant_builder_init(&b, G_VARIANT_TYPE("a{sv}"));
    g_variant_builder_add(&b, "{sv}", "Status", g_variant_new_string(status));
    g_variant_builder_add(&b, "{sv}", "Technology", g_variant_new_string(tech));
    g_variant_builder_add(&b, "{sv}", "MobileCountryCode", g_variant_new_string("204"));
    g_variant_builder_add(&b, "{sv}", "MobileNetworkCode", g_variant_new_string(mnc));
    g_variant_builder_add(&b, "{sv}", "LocationAreaCode", g_variant_new_uint16(0x1234));
    g_variant_builder_add(&b, "{sv}", "CellId", g_variant_new_uint32(0x0abcdef));
    return g_variant_ref_sink(g_variant_builder_end(&b));
}

static void test_cell(void)
{
    static const struct { const char *status, *tech, *mnc; gboolean ok; } t[] = {
        { "registered", "lte", "16", TRUE },
        { "roaming", "lte", "016", TRUE },
        { "registered", "umts", "16", FALSE },
        { "searching", "lte", "16", FALSE },
        { "registered", "lte", "1", FALSE },
        { "registered", "lte", "1234", FALSE },
    };
    ImsCell cell;

    for (gsize i = 0; i < G_N_ELEMENTS(t); i++) {
        GVariant *p = netreg(t[i].status, t[i].tech, t[i].mnc);

        g_assert_cmpint(ims_cell_from_netreg(p, &cell), ==, t[i].ok);
        if (t[i].ok) {
            g_assert_cmpstr(cell.mcc, ==, "204");
            g_assert_cmpstr(cell.mnc, ==, t[i].mnc);
            g_assert_cmpuint(cell.tac, ==, 0x1234);
            g_assert_cmpuint(cell.eci, ==, 0x0abcdef);
        }
        g_variant_unref(p);
    }
    g_assert_false(ims_cell_from_netreg(NULL, &cell));
    /* without the cell id */
    {
        GVariant *p = g_variant_ref_sink(g_variant_new_parsed(
            "{'Status': <'registered'>, 'Technology': <'lte'>, "
            "'MobileCountryCode': <'204'>, 'MobileNetworkCode': <'16'>, "
            "'LocationAreaCode': <uint16 1>}"));

        g_assert_false(ims_cell_from_netreg(p, &cell));
        g_variant_unref(p);
    }
}

/* on LTE by the registration and the technology alone: the A3's Samsung
 * RIL leaves out the cell part of the time */
static void test_on_lte(void)
{
    static const struct { const char *status, *tech; gboolean lte; } t[] = {
        { "registered", "lte", TRUE },
        { "roaming", "lte", TRUE },
        { "registered", "umts", FALSE },
        { "roaming", "gsm", FALSE },
        { "searching", "lte", FALSE },
        { "unregistered", "lte", FALSE },
        { "denied", "lte", FALSE },
    };
    ImsCell cell;

    for (gsize i = 0; i < G_N_ELEMENTS(t); i++) {
        GVariant *p = netreg(t[i].status, t[i].tech, "16");

        g_assert_cmpint(ims_netreg_on_lte(p), ==, t[i].lte);
        g_variant_unref(p);
    }
    g_assert_false(ims_netreg_on_lte(NULL));
    {
        GVariant *bare = g_variant_ref_sink(g_variant_new_parsed(
            "{'Status': <'registered'>, 'Technology': <'lte'>}"));
        GVariant *notech = g_variant_ref_sink(g_variant_new_parsed(
            "{'Status': <'registered'>}"));
        GVariant *nostatus = g_variant_ref_sink(g_variant_new_parsed(
            "{'Technology': <'lte'>}"));

        g_assert_true(ims_netreg_on_lte(bare));
        g_assert_false(ims_cell_from_netreg(bare, &cell));
        g_assert_false(ims_netreg_on_lte(notech));
        g_assert_false(ims_netreg_on_lte(nostatus));
        g_variant_unref(bare);
        g_variant_unref(notech);
        g_variant_unref(nostatus);
    }
}

static void test_pdn_find(void)
{
    GVariant *ctxs = g_variant_ref_sink(g_variant_new_parsed(
        "[(objectpath '/m/context1', {'Type': <'internet'>, 'Active': <true>}),"
        " (objectpath '/m/context2', {'Type': <'ims'>, 'Active': <true>,"
        "   'Settings': <{'Interface': <'rmnet1'>}>,"
        "   'IPv6.Settings': <{'Interface': <'rmnet1'>, 'Address': <'2001:db8::3'>}>}),"
        " (objectpath '/m/context3', {'Type': <'ims'>, 'Active': <false>})]"));
    GVariant *none = g_variant_ref_sink(g_variant_new_parsed(
        "[(objectpath '/m/context1', {'Type': <'internet'>})]"));
    GVariant *bare = g_variant_ref_sink(g_variant_new_parsed(
        "[(objectpath '/m/context4', {'Type': <'ims'>})]"));
    g_autofree char *path = NULL, *path2 = NULL, *path3 = NULL;
    gboolean active = FALSE;
    GVariant *settings = NULL, *settings6 = NULL;
    const char *iface = NULL;

    g_assert_true(ims_pdn_find(ctxs, &path, &active, &settings, &settings6));
    g_assert_cmpstr(path, ==, "/m/context2");
    g_assert_true(active);
    g_assert_nonnull(settings);
    g_assert_true(g_variant_lookup(settings, "Interface", "&s", &iface));
    g_assert_cmpstr(iface, ==, "rmnet1");
    g_variant_unref(settings);
    g_assert_nonnull(settings6);
    g_assert_true(g_variant_lookup(settings6, "Address", "&s", &iface));
    g_assert_cmpstr(iface, ==, "2001:db8::3");
    g_variant_unref(settings6);
    g_assert_false(ims_pdn_find(none, &path2, &active, &settings, &settings6));
    g_assert_null(path2);
    g_assert_true(ims_pdn_find(bare, &path3, &active, &settings, &settings6));
    g_assert_cmpstr(path3, ==, "/m/context4");
    g_assert_false(active);
    g_assert_null(settings);
    g_assert_null(settings6);
    g_variant_unref(ctxs);
    g_variant_unref(none);
    g_variant_unref(bare);
}

/* an inactive ims context ahead of the active one: the active one, its
 * settings with it, and the first active one of two */
static void test_pdn_find_active(void)
{
    GVariant *ctxs = g_variant_ref_sink(g_variant_new_parsed(
        "[(objectpath '/m/context3', {'Type': <'ims'>, 'Active': <false>,"
        "   'Settings': <{'Interface': <'old'>}>}),"
        " (objectpath '/m/context4', {'Type': <'ims'>, 'Active': <true>,"
        "   'IPv6.Settings': <{'Interface': <'rmnet1'>}>}),"
        " (objectpath '/m/context5', {'Type': <'ims'>, 'Active': <true>})]"));
    g_autofree char *path = NULL;
    gboolean active = FALSE;
    GVariant *settings = NULL, *settings6 = NULL;
    const char *iface = NULL;

    g_assert_true(ims_pdn_find(ctxs, &path, &active, &settings, &settings6));
    g_assert_cmpstr(path, ==, "/m/context4");
    g_assert_true(active);
    g_assert_null(settings);
    g_assert_nonnull(settings6);
    g_assert_true(g_variant_lookup(settings6, "Interface", "&s", &iface));
    g_assert_cmpstr(iface, ==, "rmnet1");
    g_variant_unref(settings6);
    g_variant_unref(ctxs);
}

static void test_bearer_choose(void)
{
    ImsEnv e = { .bearer = IMS_BEARER_EPDG }, l = { .bearer = IMS_BEARER_LTE };

    g_assert_true(ims_bearer_choose(&e, &l, FALSE) == &e);
    g_assert_true(ims_bearer_choose(&e, &l, TRUE) == &l);
    g_assert_true(ims_bearer_choose(NULL, &l, FALSE) == &l);
    g_assert_true(ims_bearer_choose(&e, NULL, TRUE) == &e);
    g_assert_null(ims_bearer_choose(NULL, NULL, TRUE));
}

/* --voice/--no-voice, --sms/--no-sms over the build's default */
static void test_feature_on(void)
{
    /* with the oFono extension: on, unless --no-x */
    g_assert_true(ims_feature_on(TRUE, FALSE, FALSE));
    g_assert_true(ims_feature_on(TRUE, TRUE, FALSE));      /* the old --voice */
    g_assert_false(ims_feature_on(TRUE, FALSE, TRUE));
    /* without: off, unless --x */
    g_assert_false(ims_feature_on(FALSE, FALSE, FALSE));
    g_assert_true(ims_feature_on(FALSE, TRUE, FALSE));
    g_assert_false(ims_feature_on(FALSE, FALSE, TRUE));
    /* both given: --no-x wins */
    g_assert_false(ims_feature_on(TRUE, TRUE, TRUE));
    g_assert_false(ims_feature_on(FALSE, TRUE, TRUE));
}

/* the firewall hole: exactly our address, the server port, IPsec
 * transport mode; iptables by the address's family */
static void test_fw_argv(void)
{
    g_auto(GStrv) v6 = ims_fw_argv("2001:db8::2", 45001, "udp", TRUE);
    g_auto(GStrv) v4 = ims_fw_argv("10.0.0.2", 45001, "tcp", FALSE);
    g_autofree char *j6 = NULL, *j4 = NULL;

    g_assert_nonnull(v6);
    j6 = g_strjoinv(" ", v6);
    g_assert_cmpstr(j6, ==, "/usr/sbin/ip6tables -w -I INPUT -d 2001:db8::2 -p udp "
                    "--dport 45001 -m policy --dir in --pol ipsec --mode transport -j ACCEPT");
    g_assert_nonnull(v4);
    j4 = g_strjoinv(" ", v4);
    g_assert_cmpstr(j4, ==, "/usr/sbin/iptables -w -D INPUT -d 10.0.0.2 -p tcp "
                    "--dport 45001 -m policy --dir in --pol ipsec --mode transport -j ACCEPT");
    g_assert_null(ims_fw_argv("pcscf.example", 45001, "udp", TRUE));
    g_assert_null(ims_fw_argv("10.0.0.2", 0, "udp", TRUE));
    g_assert_null(ims_fw_argv("10.0.0.2", 45001, "sctp", TRUE));
}

int main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);
    g_test_add_func("/digest/rfc2617", test_digest_rfc2617);
    g_test_add_func("/digest/binary-password", test_digest_binary_password);
    g_test_add_func("/digest/challenge", test_challenge);
    g_test_add_func("/digest/authorization", test_authorization);
    g_test_add_func("/sec/vodafone", test_sec_vodafone);
    g_test_add_func("/sec/list", test_sec_list);
    g_test_add_func("/env/parse", test_env);
    g_test_add_func("/env/pdn", test_env_pdn);
    g_test_add_func("/env/pdn6", test_env_pdn6);
    g_test_add_func("/env/addr", test_addr);
    g_test_add_func("/env/pani", test_pani);
    g_test_add_func("/env/lte-pdn-wanted", test_lte_pdn_wanted);
    g_test_add_func("/env/wait-for-lte", test_wait_for_lte);
    g_test_add_func("/env/pdn-find-active", test_pdn_find_active);
    g_test_add_func("/env/epdg-hold", test_epdg_hold);
    g_test_add_func("/env/wait-for-epdg", test_wait_for_epdg);
    g_test_add_func("/env/hold-write", test_hold_write);
    g_test_add_func("/env/restart-write", test_restart_write);
    g_test_add_func("/env/tunnel-restart-wanted", test_tunnel_restart_wanted);
    g_test_add_func("/env/give-up-epdg", test_give_up_epdg);
    g_test_add_func("/env/rtnl", test_rtnl);
    g_test_add_func("/env/cell", test_cell);
    g_test_add_func("/env/on-lte", test_on_lte);
    g_test_add_func("/env/pdn-find", test_pdn_find);
    g_test_add_func("/env/bearer-choose", test_bearer_choose);
    g_test_add_func("/env/feature-on", test_feature_on);
    g_test_add_func("/sip/frame", test_frame);
    g_test_add_func("/ids/derive", test_identities);
    g_test_add_func("/ids/isim-identities", test_isim_identities);
    g_test_add_func("/fw/argv", test_fw_argv);
    return g_test_run();
}
