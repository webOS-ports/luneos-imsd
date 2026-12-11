/*
 * Identities, digest AKA, sec-agree parsing and small helpers
 *
 * Copyright (C) 2026 Herman van Hazendonk <github.com@herrie.org>
 * SPDX-License-Identifier: Apache-2.0
 */
#include "imsd.h"

#include <errno.h>
#include <sys/random.h>

#include <string.h>
#include <stdlib.h>

/* ---------------------------------------------------------- identities */

static char *mnc3(const ImsSim *sim)
{
    return strlen(sim->mnc) == 2 ? g_strconcat("0", sim->mnc, NULL)
                                 : g_strdup(sim->mnc);
}

char *ims_home_domain(const ImsSim *sim)
{
    g_autofree char *m = mnc3(sim);

    if (sim->domain)
        return g_strdup(sim->domain);
    return g_strdup_printf("ims.mnc%s.mcc%s.3gppnetwork.org", m, sim->mcc);
}

/* Conference factories that are not the default, by home network. The
 * default (TS 23.003 13.10) is sip:mmtel@conf-factory.<home domain>. */
static const struct {
    const char *mcc, *mnc;              /* the MNC with three digits */
    const char *uri;
} conf_factories[] = {
    /* Vodafone NL: from its Qualcomm MBN; the default name does not
     * resolve there (502 Bad DNS Request) */
    { "204", "004", "sip:conference@conference.ims.mnc004.mcc204.3gppnetwork.org" },
};

char *ims_conf_factory(const ImsSim *sim)
{
    g_autofree char *m = mnc3(sim), *domain = NULL;

    for (gsize i = 0; i < G_N_ELEMENTS(conf_factories); i++)
        if (!strcmp(sim->mcc, conf_factories[i].mcc) && !strcmp(m, conf_factories[i].mnc))
            return g_strdup(conf_factories[i].uri);
    domain = ims_home_domain(sim);
    return g_strdup_printf("sip:mmtel@conf-factory.%s", domain);
}

char *ims_impi(const ImsSim *sim)
{
    g_autofree char *d = NULL;

    if (sim->impi)
        return g_strdup(sim->impi);
    d = ims_home_domain(sim);
    return g_strdup_printf("%s@%s", sim->imsi, d);
}

char *ims_temp_impu(const ImsSim *sim)
{
    g_autofree char *d = NULL;

    if (sim->impu)
        return g_strdup(sim->impu);
    d = ims_home_domain(sim);
    return g_strdup_printf("sip:%s@%s", sim->imsi, d);
}

char *ims_instance_urn(const ImsSim *sim)
{
    /* RFC 7254: urn:gsma:imei:<TAC 8>-<SNR 6>-0 */
    if (!sim->imei || strlen(sim->imei) < 14)
        return NULL;
    for (int i = 0; i < 14; i++)
        if (!g_ascii_isdigit(sim->imei[i]))
            return NULL;
    return g_strdup_printf("urn:gsma:imei:%.8s-%.6s-0", sim->imei,
                           sim->imei + 8);
}

/* ------------------------------------------------------------- params */

/* Walk name=value pairs separated by commas (auth) or semicolons
 * (sec-agree); quoted values are unquoted. Stops at the first separator
 * listed in 'stop' outside quotes, returning where it stopped. */
typedef void (*ParamFunc)(const char *name, const char *value, gpointer data);

static const char *parse_params(const char *s, char sep, char stop,
                                ParamFunc func, gpointer data)
{
    while (*s) {
        GString *name = g_string_new(NULL), *val = g_string_new(NULL);

        while (*s == ' ' || *s == '\t' || *s == sep)
            s++;
        while (*s && *s != '=' && *s != sep && *s != stop && *s != ' ')
            g_string_append_c(name, g_ascii_tolower(*s++));
        while (*s == ' ')
            s++;
        if (*s == '=') {
            s++;
            while (*s == ' ')
                s++;
            if (*s == '"') {
                s++;
                while (*s && *s != '"') {
                    if (*s == '\\' && s[1])
                        s++;
                    g_string_append_c(val, *s++);
                }
                if (*s == '"')
                    s++;
            } else {
                while (*s && *s != sep && *s != stop && *s != ' ')
                    g_string_append_c(val, *s++);
            }
        }
        if (name->len)
            func(name->str, val->str, data);
        g_string_free(name, TRUE);
        g_string_free(val, TRUE);
        while (*s == ' ')
            s++;
        if (stop && *s == stop)
            return s;
        if (*s && *s != sep) {
            /* junk: skip to the next separator */
            while (*s && *s != sep && *s != stop)
                s++;
        }
    }
    return s;
}

/* ---------------------------------------------------------- challenge */

static void chal_param(const char *n, const char *v, gpointer data)
{
    ImsChallenge *c = data;

    if (!strcmp(n, "realm")) {
        g_free(c->realm);
        c->realm = g_strdup(v);
    } else if (!strcmp(n, "nonce")) {
        g_free(c->nonce);
        c->nonce = g_strdup(v);
    } else if (!strcmp(n, "algorithm")) {
        g_free(c->algorithm);
        c->algorithm = g_strdup(v);
    } else if (!strcmp(n, "opaque")) {
        g_free(c->opaque);
        c->opaque = g_strdup(v);
    } else if (!strcmp(n, "qop")) {
        g_auto(GStrv) opts = g_strsplit(v, ",", -1);

        for (char **o = opts; *o; o++)
            if (!g_ascii_strcasecmp(g_strstrip(*o), "auth"))
                c->qop_auth = TRUE;
    }
}

gboolean ims_challenge_parse(const char *hdr, ImsChallenge *out)
{
    memset(out, 0, sizeof(*out));
    while (*hdr == ' ')
        hdr++;
    if (g_ascii_strncasecmp(hdr, "Digest", 6) || (hdr[6] != ' ' && hdr[6] != '\t'))
        return FALSE;
    parse_params(hdr + 7, ',', '\0', chal_param, out);
    if (!out->nonce || !out->realm) {
        ims_challenge_clear(out);
        return FALSE;
    }
    return TRUE;
}

void ims_challenge_clear(ImsChallenge *c)
{
    g_free(c->realm);
    g_free(c->nonce);
    g_free(c->algorithm);
    g_free(c->opaque);
    memset(c, 0, sizeof(*c));
}

static char *md5_hex(const guint8 *data, gsize len)
{
    return g_compute_checksum_for_data(G_CHECKSUM_MD5, data, len);
}

char *ims_digest_response(const char *username, const char *realm,
                          const guint8 *password, gsize password_len,
                          const char *method, const char *uri,
                          const char *nonce, const char *nc,
                          const char *cnonce, gboolean qop_auth)
{
    GByteArray *a1 = g_byte_array_new();
    g_autofree char *ha1 = NULL, *ha2 = NULL, *a2 = NULL, *kd = NULL;

    /* RFC 3310: the password is RES as an octet string */
    g_byte_array_append(a1, (const guint8 *)username, (guint)strlen(username));
    g_byte_array_append(a1, (const guint8 *)":", 1);
    g_byte_array_append(a1, (const guint8 *)realm, (guint)strlen(realm));
    g_byte_array_append(a1, (const guint8 *)":", 1);
    if (password_len)
        g_byte_array_append(a1, password, (guint)password_len);
    ha1 = md5_hex(a1->data, a1->len);
    g_byte_array_free(a1, TRUE);

    a2 = g_strdup_printf("%s:%s", method, uri);
    ha2 = md5_hex((const guint8 *)a2, strlen(a2));
    if (qop_auth)
        kd = g_strdup_printf("%s:%s:%s:%s:auth:%s", ha1, nonce, nc, cnonce, ha2);
    else
        kd = g_strdup_printf("%s:%s:%s", ha1, nonce, ha2);
    return md5_hex((const guint8 *)kd, strlen(kd));
}

char *ims_digest_authorization(const ImsChallenge *c, const char *username,
                               const char *method, const char *uri,
                               const guint8 *password, gsize password_len,
                               guint32 nc, const char *cnonce,
                               const char *extra)
{
    char ncs[9];
    g_autofree char *resp = NULL;
    GString *s;

    g_snprintf(ncs, sizeof(ncs), "%08x", nc);
    resp = ims_digest_response(username, c->realm, password, password_len,
                               method, uri, c->nonce, ncs, cnonce, c->qop_auth);
    s = g_string_new("Digest ");
    g_string_append_printf(s, "username=\"%s\",realm=\"%s\",uri=\"%s\","
                           "nonce=\"%s\",algorithm=%s",
                           username, c->realm, uri, c->nonce,
                           c->algorithm ? c->algorithm : "AKAv1-MD5");
    if (c->qop_auth)
        g_string_append_printf(s, ",qop=auth,nc=%s,cnonce=\"%s\"", ncs, cnonce);
    g_string_append_printf(s, ",response=\"%s\"", resp);
    if (c->opaque)
        g_string_append_printf(s, ",opaque=\"%s\"", c->opaque);
    if (extra)
        g_string_append_printf(s, ",%s", extra);
    return g_string_free(s, FALSE);
}

/* ---------------------------------------------------------- sec-agree */

static gboolean parse_u32(const char *v, guint32 *out)
{
    guint64 n;

    if (!g_ascii_string_to_unsigned(v, 10, 0, G_MAXUINT32, &n, NULL))
        return FALSE;
    *out = (guint32)n;
    return TRUE;
}

typedef struct {
    ImsSecMech m;
    gboolean ok;
} SecParse;

static void sec_param(const char *n, const char *v, gpointer data)
{
    SecParse *p = data;
    guint32 u;

    if (!strcmp(n, "alg")) {
        g_free(p->m.alg);
        p->m.alg = g_strdup(v);
    } else if (!strcmp(n, "ealg")) {
        g_free(p->m.ealg);
        p->m.ealg = g_strdup(v);
    } else if (!strcmp(n, "q")) {
        p->m.q = g_ascii_strtod(v, NULL);
    } else if (!strcmp(n, "spi-c") && parse_u32(v, &u)) {
        p->m.spi_c = u;
    } else if (!strcmp(n, "spi-s") && parse_u32(v, &u)) {
        p->m.spi_s = u;
    } else if (!strcmp(n, "port-c") && parse_u32(v, &u) && u && u < 65536) {
        p->m.port_c = (guint16)u;
    } else if (!strcmp(n, "port-s") && parse_u32(v, &u) && u && u < 65536) {
        p->m.port_s = (guint16)u;
    }
}

GArray *ims_sec_parse(const char *value)
{
    GArray *out = g_array_new(FALSE, TRUE, sizeof(ImsSecMech));
    const char *s = value;

    g_array_set_clear_func(out, (GDestroyNotify)ims_sec_mech_clear);
    while (s && *s) {
        SecParse p = { { 0 }, FALSE };

        while (*s == ' ' || *s == ',')
            s++;
        if (g_ascii_strncasecmp(s, "ipsec-3gpp", 10)) {
            /* another mechanism: skip it */
            s = strchr(s, ',');
            continue;
        }
        s += 10;
        s = parse_params(s, ';', ',', sec_param, &p);
        if (p.m.alg && p.m.spi_c && p.m.spi_s && p.m.port_c && p.m.port_s) {
            if (!p.m.ealg)
                p.m.ealg = g_strdup("null");   /* TS 33.203: absent = NULL */
            g_array_append_val(out, p.m);
        } else {
            ims_sec_mech_clear(&p.m);
        }
    }
    return out;
}

void ims_sec_mech_clear(ImsSecMech *m)
{
    g_free(m->alg);
    g_free(m->ealg);
    memset(m, 0, sizeof(*m));
}

gboolean ims_sec_supported(const ImsSecMech *m)
{
    return (!g_strcmp0(m->alg, "hmac-sha-1-96") ||
            !g_strcmp0(m->alg, "hmac-md5-96")) &&
           (!g_strcmp0(m->ealg, "null") || !g_strcmp0(m->ealg, "aes-cbc"));
}

/* ------------------------------------------------------------ helpers */

/* unpredictable bytes (cnonce, branch, tags, SPIs): the kernel CSPRNG,
 * not GLib's Mersenne Twister */
void ims_random_bytes(void *buf, gsize len)
{
    guint8 *p = buf;

    while (len) {
        ssize_t n = getrandom(p, len, 0);

        if (n < 0) {
            if (errno == EINTR)
                continue;
            g_error("getrandom: %s", g_strerror(errno));
        }
        p += n;
        len -= (gsize)n;
    }
}

char *ims_random_token(gsize bytes)
{
    guint8 *raw = g_malloc(bytes);
    GString *s = g_string_sized_new(bytes * 2);

    ims_random_bytes(raw, bytes);
    for (gsize i = 0; i < bytes; i++)
        g_string_append_printf(s, "%02x", raw[i]);
    g_free(raw);
    return g_string_free(s, FALSE);
}

static GPtrArray *secrets;

void ims_redact_add(const char *secret)
{
    if (!secret || !*secret)
        return;
    if (!secrets)
        secrets = g_ptr_array_new_with_free_func(g_free);
    g_ptr_array_add(secrets, g_strdup(secret));
}

void ims_log_redacted(const char *prefix, const char *text)
{
    GString *s = g_string_new(text);

    for (guint i = 0; secrets && i < secrets->len; i++) {
        const char *sec = secrets->pdata[i];
        gsize sl = strlen(sec);
        char *p;

        while ((p = strstr(s->str, sec))) {
            gssize pos = p - s->str;

            g_string_erase(s, pos, sl);
            g_string_insert(s, pos, "<redacted>");
        }
    }
    /* phone numbers: keep the first three and last two digits */
    for (gsize i = 0; i < s->len; i++) {
        gsize j = i;

        if (s->str[i] != '+')
            continue;
        while (j + 1 < s->len && g_ascii_isdigit(s->str[j + 1]))
            j++;
        if (j - i >= 9)
            for (gsize k = i + 4; k + 2 <= j; k++)
                s->str[k] = 'X';
        i = j;
    }
    g_message("%s%s", prefix, s->str);
    g_string_free(s, TRUE);
}

gsize ims_sip_frame_length(const char *buf, gsize len)
{
    const char *end = g_strstr_len(buf, len, "\r\n\r\n");
    gsize head;
    long clen = 0;

    if (!end)
        return 0;
    head = (gsize)(end - buf) + 4;
    /* Content-Length (or l) header, case-insensitive, at a line start */
    for (const char *p = buf; p && p < end; ) {
        const char *nl = g_strstr_len(p, end - p, "\r\n");
        gsize ll = nl ? (gsize)(nl - p) : (gsize)(end - p);

        if ((ll > 15 && !g_ascii_strncasecmp(p, "Content-Length:", 15)) ||
            (ll > 2 && !g_ascii_strncasecmp(p, "l:", 2))) {
            const char *v = (const char *)memchr(p, ':', ll) + 1;
            char *e;

            clen = strtol(v, &e, 10);
            if (clen < 0 || clen > 1 << 20)
                return 0;
        }
        p = nl ? nl + 2 : NULL;
    }
    if (len < head + (gsize)clen)
        return 0;
    return head + (gsize)clen;
}
