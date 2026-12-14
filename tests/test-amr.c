/*
 * AMR payload format conversion (RFC 4867 4.3/4.4) and the SDP choice
 * between the octet-aligned and bandwidth-efficient formats
 *
 * Copyright (C) 2026 Herman van Hazendonk <github.com@herrie.org>
 * SPDX-License-Identifier: Apache-2.0
 */
#include "imsd.h"

#include <string.h>

/* A bit string ("1011 0...", spaces ignored) packed MSB first, zero padded:
 * the vectors are written out bit by bit as RFC 4867 lays them out. */
static GByteArray *bits(const char *s)
{
    GByteArray *a = g_byte_array_new();
    guint n = 0;

    for (; *s; s++) {
        if (*s == ' ')
            continue;
        g_assert_true(*s == '0' || *s == '1');
        if (n % 8 == 0) {
            guint8 z = 0;

            g_byte_array_append(a, &z, 1);
        }
        if (*s == '1')
            a->data[n / 8] |= (guint8)(0x80u >> (n % 8));
        n++;
    }
    return a;
}

/* n speech bits of a fixed, non-repeating-at-octets pattern */
static char *speech(guint n, guint seed)
{
    GString *s = g_string_new(NULL);

    for (guint i = 0; i < n; i++)
        g_string_append_c(s, ((i * 7 + seed) % 3) ? '1' : '0');
    return g_string_free(s, FALSE);
}

/* the same speech bits, zero padded to an octet */
static char *speech_padded(guint n, guint seed)
{
    GString *s = g_string_new(NULL);
    g_autofree char *sp = speech(n, seed);

    g_string_append(s, sp);
    while (s->len % 8)
        g_string_append_c(s, '0');
    return g_string_free(s, FALSE);
}

static void assert_bytes(const guint8 *got, gssize n, const GByteArray *want)
{
    g_assert_cmpint(n, ==, (gssize)want->len);
    g_assert_cmpmem(got, (gsize)n, want->data, want->len);
}

/* AMR SID (frame type 8, 39 bits), all ones, CMR 15, Q 1: worked by hand.
 * BE: 1111 | 0 1000 1 | 39 x 1 | 7 bits padding -> F4 7F FF FF FF FF 80
 * OA: 1111 0000 | 0 1000 1 00 | 39 x 1, 1 bit padding -> F0 44 FF FF FF FF FE */
static void test_sid_by_hand(void)
{
    static const guint8 be[] = { 0xf4, 0x7f, 0xff, 0xff, 0xff, 0xff, 0x80 };
    static const guint8 oa[] = { 0xf0, 0x44, 0xff, 0xff, 0xff, 0xff, 0xfe };
    guint8 out[32];
    gssize n;

    n = ims_amr_be_to_oa(FALSE, be, sizeof(be), out, sizeof(out));
    g_assert_cmpint(n, ==, sizeof(oa));
    g_assert_cmpmem(out, (gsize)n, oa, sizeof(oa));
    n = ims_amr_oa_to_be(FALSE, oa, sizeof(oa), out, sizeof(out));
    g_assert_cmpint(n, ==, sizeof(be));
    g_assert_cmpmem(out, (gsize)n, be, sizeof(be));
}

/* AMR-WB 12.65 kbit/s (frame type 2, 253 bits), CMR 2, Q 1 */
static void test_wb_one_frame(void)
{
    g_autofree char *sp = speech(253, 1), *spp = speech_padded(253, 1);
    g_autofree char *be_s = g_strconcat("0010 0 0010 1 ", sp, NULL);
    g_autofree char *oa_s = g_strconcat("0010 0000 0 0010 1 00 ", spp, NULL);
    g_autoptr(GByteArray) be = bits(be_s), oa = bits(oa_s);
    guint8 out[128];

    g_assert_cmpuint(be->len, ==, (4 + 6 + 253 + 7) / 8);
    assert_bytes(out, ims_amr_be_to_oa(TRUE, be->data, be->len, out, sizeof(out)), oa);
    assert_bytes(out, ims_amr_oa_to_be(TRUE, oa->data, oa->len, out, sizeof(out)), be);
}

/* AMR 12.2 then NO_DATA then 4.75 (frame types 7, 15, 0), CMR 7 */
static void test_nb_three_frames(void)
{
    g_autofree char *a = speech(244, 2), *c = speech(95, 5);
    g_autofree char *ap = speech_padded(244, 2), *cp = speech_padded(95, 5);
    g_autofree char *be_s = g_strconcat("0111 1 0111 1 1 1111 0 0 0000 1 ", a, c, NULL);
    g_autofree char *oa_s = g_strconcat("0111 0000 1 0111 1 00 1 1111 0 00 0 0000 1 00 ",
                                        ap, cp, NULL);
    g_autoptr(GByteArray) be = bits(be_s), oa = bits(oa_s);
    guint8 out[256];

    assert_bytes(out, ims_amr_be_to_oa(FALSE, be->data, be->len, out, sizeof(out)), oa);
    assert_bytes(out, ims_amr_oa_to_be(FALSE, oa->data, oa->len, out, sizeof(out)), be);
}

/* every frame type of both codecs survives the round trip both ways */
static void test_round_trip_all_types(void)
{
    for (int wb = 0; wb < 2; wb++) {
        for (guint ft = 0; ft < 16; ft++) {
            int nbits = ims_amr_frame_bits(wb, ft);
            g_autofree char *sp = NULL, *ft_s = NULL, *be_s = NULL;
            g_autoptr(GByteArray) be = NULL;
            guint8 oa[128], back[128];
            gssize n, m;

            if (nbits < 0)
                continue;
            sp = speech((guint)nbits, ft);
            ft_s = g_strdup_printf("%u%u%u%u", (ft >> 3) & 1, (ft >> 2) & 1,
                                   (ft >> 1) & 1, ft & 1);
            be_s = g_strconcat("1111 0 ", ft_s, " 1 ", sp, NULL);
            be = bits(be_s);
            n = ims_amr_be_to_oa(wb, be->data, be->len, oa, sizeof(oa));
            g_assert_cmpint(n, ==, 2 + (nbits + 7) / 8);
            m = ims_amr_oa_to_be(wb, oa, (gsize)n, back, sizeof(back));
            assert_bytes(back, m, be);
        }
    }
}

static void test_rejects(void)
{
    guint8 out[64];
    /* reserved frame types: AMR 12, AMR-WB 10 */
    g_autoptr(GByteArray) nb12 = bits("1111 0 1100 1");
    g_autoptr(GByteArray) wb10 = bits("1111 0 1010 1");
    /* SID with its last speech bit missing */
    static const guint8 short_be[] = { 0xf4, 0x7f, 0xff, 0xff, 0xff, 0xff };
    /* SID followed by a stray octet */
    static const guint8 long_be[] = { 0xf4, 0x7f, 0xff, 0xff, 0xff, 0xff, 0x80, 0x00 };
    /* octet-aligned: TOC says more frames than there are; short frame; extra byte */
    static const guint8 oa_no_toc[] = { 0xf0, 0xc4 };
    static const guint8 oa_short[] = { 0xf0, 0x44, 0xff, 0xff };
    static const guint8 oa_long[] = { 0xf0, 0x44, 0xff, 0xff, 0xff, 0xff, 0xfe, 0x00 };
    /* 17 TOC entries */
    guint8 oa_many[40];

    g_assert_cmpint(ims_amr_be_to_oa(FALSE, nb12->data, nb12->len, out, sizeof(out)), <, 0);
    g_assert_cmpint(ims_amr_be_to_oa(TRUE, wb10->data, wb10->len, out, sizeof(out)), <, 0);
    g_assert_cmpint(ims_amr_be_to_oa(FALSE, short_be, sizeof(short_be), out, sizeof(out)), <, 0);
    g_assert_cmpint(ims_amr_be_to_oa(FALSE, long_be, sizeof(long_be), out, sizeof(out)), <, 0);
    g_assert_cmpint(ims_amr_be_to_oa(FALSE, NULL, 0, out, sizeof(out)), <, 0);
    g_assert_cmpint(ims_amr_oa_to_be(FALSE, oa_no_toc, sizeof(oa_no_toc), out, sizeof(out)), <, 0);
    g_assert_cmpint(ims_amr_oa_to_be(FALSE, oa_short, sizeof(oa_short), out, sizeof(out)), <, 0);
    g_assert_cmpint(ims_amr_oa_to_be(FALSE, oa_long, sizeof(oa_long), out, sizeof(out)), <, 0);
    g_assert_cmpint(ims_amr_oa_to_be(FALSE, oa_long, 0, out, sizeof(out)), <, 0);
    memset(oa_many, 0xfc, sizeof(oa_many));  /* F=1, NO_DATA, Q=1 */
    oa_many[0] = 0xf0;
    g_assert_cmpint(ims_amr_oa_to_be(FALSE, oa_many, sizeof(oa_many), out, sizeof(out)), <, 0);
    /* output too small */
    {
        static const guint8 oa[] = { 0xf0, 0x44, 0xff, 0xff, 0xff, 0xff, 0xfe };
        static const guint8 be[] = { 0xf4, 0x7f, 0xff, 0xff, 0xff, 0xff, 0x80 };

        g_assert_cmpint(ims_amr_oa_to_be(FALSE, oa, sizeof(oa), out, 6), <, 0);
        g_assert_cmpint(ims_amr_be_to_oa(FALSE, be, sizeof(be), out, 6), <, 0);
    }
}

/* the RTP header, CSRCs and extension are kept; padding is dropped */
static void test_rtp(void)
{
    static const guint8 be[] = { 0xf4, 0x7f, 0xff, 0xff, 0xff, 0xff, 0x80 };
    static const guint8 oa[] = { 0xf0, 0x44, 0xff, 0xff, 0xff, 0xff, 0xfe };
    guint8 pkt[64];
    gsize len = 0;
    g_autoptr(GBytes) out = NULL;
    const guint8 *d;
    gsize n;

    /* V=2 P=1 X=1 CC=1, M=0 PT=99, seq, ts, ssrc, one CSRC */
    static const guint8 hdr[] = { 0xb1, 0x63, 0x12, 0x34, 0, 0, 1, 0x40,
                                  0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4,
                                  0xbe, 0xde, 0x00, 0x01, 9, 9, 9, 9 };
    memcpy(pkt, hdr, sizeof(hdr));
    len = sizeof(hdr);
    memcpy(pkt + len, be, sizeof(be));
    len += sizeof(be);
    pkt[len++] = 0;
    pkt[len++] = 0;
    pkt[len++] = 3;     /* 3 bytes of padding */
    out = ims_amr_rtp_convert(FALSE, TRUE, pkt, len);
    g_assert_nonnull(out);
    d = g_bytes_get_data(out, &n);
    g_assert_cmpuint(n, ==, sizeof(hdr) + sizeof(oa));
    g_assert_cmpuint(d[0], ==, 0x91);   /* P cleared */
    g_assert_cmpmem(d + 1, sizeof(hdr) - 1, hdr + 1, sizeof(hdr) - 1);
    g_assert_cmpmem(d + sizeof(hdr), sizeof(oa), oa, sizeof(oa));

    /* not RTP version 2; too short; padding longer than the payload */
    pkt[0] = 0x31;
    g_assert_null(ims_amr_rtp_convert(FALSE, TRUE, pkt, len));
    pkt[0] = 0x80;
    g_assert_null(ims_amr_rtp_convert(FALSE, TRUE, pkt, 11));
    pkt[0] = 0xa0;
    pkt[12] = 0x01;
    g_assert_null(ims_amr_rtp_convert(FALSE, TRUE, pkt, 13));
    pkt[12] = 0x02;
    g_assert_null(ims_amr_rtp_convert(FALSE, TRUE, pkt, 13));
    /* extension header length past the end */
    pkt[0] = 0x90;
    pkt[12] = 0xbe; pkt[13] = 0xde; pkt[14] = 0xff; pkt[15] = 0xff;
    g_assert_null(ims_amr_rtp_convert(FALSE, TRUE, pkt, 20));
}

#define OFFER_HEAD "v=0\r\no=- 1 1 IN IP4 10.0.0.1\r\ns=-\r\nc=IN IP4 10.0.0.1\r\nt=0 0\r\n"

/* Vodafone NL's incoming offer had bandwidth-efficient AMR only */
static void test_sdp_be_only(void)
{
    const char *sdp = OFFER_HEAD
        "m=audio 40000 RTP/AVP 116 118 111 110\r\n"
        "a=rtpmap:116 AMR-WB/16000/1\r\n"
        "a=fmtp:116 mode-change-capability=2;max-red=0\r\n"
        "a=rtpmap:118 AMR/8000/1\r\n"
        "a=fmtp:118 mode-change-capability=2;max-red=0\r\n"
        "a=rtpmap:111 telephone-event/16000\r\n"
        "a=rtpmap:110 telephone-event/8000\r\n";
    ImsSdpMedia m;
    g_autofree char *ans = NULL;

    g_assert_true(ims_sdp_parse(sdp, &m, NULL));
    g_assert_cmpint(m.pt, ==, 116);
    g_assert_cmpstr(m.codec, ==, "AMR-WB");
    g_assert_false(m.octet_align);
    g_assert_cmpint(m.dtmf_pt, ==, 111);
    ans = ims_sdp_answer("10.0.0.2", 30000, &m, 2, 1, FALSE);
    g_assert_nonnull(strstr(ans, "a=fmtp:116 mode-change-capability=2;max-red=0\r\n"));
    g_assert_null(strstr(ans, "octet-align"));
    ims_sdp_media_clear(&m);
}

/* octet-aligned is preferred where both are offered, even listed second;
 * octet-align=0 is bandwidth-efficient */
static void test_sdp_prefers_octet_aligned(void)
{
    const char *sdp = OFFER_HEAD
        "m=audio 40000 RTP/AVP 116 97 118\r\n"
        "a=rtpmap:116 AMR-WB/16000/1\r\n"
        "a=fmtp:116 octet-align=0\r\n"
        "a=rtpmap:97 AMR-WB/16000/1\r\n"
        "a=fmtp:97 octet-align=1;mode-change-capability=2\r\n"
        "a=rtpmap:118 AMR/8000/1\r\n";
    const char *be_only = OFFER_HEAD
        "m=audio 40000 RTP/AVP 118\r\n"
        "a=rtpmap:118 AMR/8000/1\r\n";
    ImsSdpMedia m;
    g_autofree char *ans = NULL;

    g_assert_true(ims_sdp_parse(sdp, &m, NULL));
    g_assert_cmpint(m.pt, ==, 97);
    g_assert_true(m.octet_align);
    ans = ims_sdp_answer("10.0.0.2", 30000, &m, 2, 1, FALSE);
    g_assert_nonnull(strstr(ans, "a=fmtp:97 octet-align=1;mode-change-capability=2\r\n"));
    ims_sdp_media_clear(&m);

    g_assert_true(ims_sdp_parse(be_only, &m, NULL));
    g_assert_cmpint(m.pt, ==, 118);
    g_assert_cmpstr(m.codec, ==, "AMR");
    g_assert_false(m.octet_align);
    g_clear_pointer(&ans, g_free);
    ans = ims_sdp_answer("10.0.0.2", 30000, &m, 2, 1, FALSE);
    g_assert_null(strstr(ans, "a=fmtp:118"));
    ims_sdp_media_clear(&m);
}

/* answers follow the offer's direction (RFC 3264 6.1); a call we hold
 * ourselves takes nothing in */
static void test_sdp_answer_direction(void)
{
    static const struct { const char *offer; gboolean hold; const char *answer; } t[] = {
        { "sendrecv", FALSE, "sendrecv" }, { "sendonly", FALSE, "recvonly" },
        { "recvonly", FALSE, "sendonly" }, { "inactive", FALSE, "inactive" },
        { "sendrecv", TRUE, "sendonly" },  { "sendonly", TRUE, "inactive" },
    };

    for (gsize i = 0; i < G_N_ELEMENTS(t); i++) {
        g_autofree char *offer = g_strdup_printf(
            "v=0\r\no=- 1 1 IN IP4 10.0.0.1\r\ns=-\r\nc=IN IP4 10.0.0.1\r\nt=0 0\r\n"
            "m=audio 30000 RTP/AVP 97\r\na=rtpmap:97 AMR-WB/16000\r\n"
            "a=fmtp:97 octet-align=1\r\na=%s\r\n", t[i].offer);
        g_autofree char *want = g_strdup_printf("a=%s\r\n", t[i].answer);
        g_autofree char *ans = NULL;
        ImsSdpMedia m;

        g_assert_true(ims_sdp_parse(offer, &m, NULL));
        ans = ims_sdp_answer("10.0.0.2", 30000, &m, 2, 1, t[i].hold);
        g_assert_nonnull(strstr(ans, want));
        ims_sdp_media_clear(&m);
    }
}

/* a direction at session level (before any m=) is the default for the
 * audio (RFC 4566 6), as the sargo's hold offer on 2026-12-01 had it; the
 * audio's own wins, and another stream's says nothing about the audio */
static void test_sdp_session_direction(void)
{
    static const struct { const char *session, *audio, *video; const char *answer; } t[] = {
        { "sendonly", NULL, NULL, "recvonly" },
        { "inactive", NULL, NULL, "inactive" },
        { "recvonly", NULL, NULL, "sendonly" },
        { "sendrecv", NULL, NULL, "sendrecv" },
        { "sendonly", "sendrecv", NULL, "sendrecv" },
        { "sendrecv", "inactive", NULL, "inactive" },
        { "sendrecv", "sendonly", NULL, "recvonly" },
        { NULL, "recvonly", NULL, "sendonly" },
        { NULL, NULL, "sendonly", "sendrecv" },
        { "inactive", NULL, "sendrecv", "inactive" },
    };

    for (gsize i = 0; i < G_N_ELEMENTS(t); i++) {
        g_autofree char *sess = t[i].session ? g_strdup_printf("a=%s\r\n", t[i].session)
                                             : g_strdup("");
        g_autofree char *aud = t[i].audio ? g_strdup_printf("a=%s\r\n", t[i].audio)
                                          : g_strdup("");
        g_autofree char *vid = t[i].video ? g_strdup_printf("m=video 30002 RTP/AVP 99\r\n"
                                                            "a=%s\r\n", t[i].video)
                                          : g_strdup("");
        g_autofree char *offer = g_strdup_printf(
            "v=0\r\no=- 1 1 IN IP4 10.0.0.1\r\ns=-\r\nc=IN IP4 10.0.0.1\r\nt=0 0\r\n%s"
            "%sm=audio 30000 RTP/AVP 97\r\na=rtpmap:97 AMR-WB/16000\r\n"
            "a=fmtp:97 octet-align=1\r\n%s", sess, vid, aud);
        g_autofree char *want = g_strdup_printf("a=%s\r\n", t[i].answer);
        g_autofree char *ans = NULL;
        ImsSdpMedia m;

        g_assert_true(ims_sdp_parse(offer, &m, NULL));
        ans = ims_sdp_answer("10.0.0.2", 30000, &m, 2, 1, FALSE);
        if (!strstr(ans, want))
            g_error("case %" G_GSIZE_FORMAT ": want %s in\n%s", i, t[i].answer, ans);
        ims_sdp_media_clear(&m);
    }
}

/* re-offers: sendonly holds, sendrecv resumes; a remote that holds us
 * gets nothing sent (inactive / recvonly) */
static void test_sdp_reoffer_direction(void)
{
    static const struct { gboolean hold, remote_hold; const char *dir; } t[] = {
        { TRUE, FALSE, "sendonly" }, { FALSE, FALSE, "sendrecv" },
        { TRUE, TRUE, "inactive" },  { FALSE, TRUE, "recvonly" },
    };
    ImsSdpMedia m = { 0 };

    m.addr = g_strdup("10.0.0.1");
    m.port = 30000;
    m.pt = 97;
    m.codec = g_strdup("AMR-WB");
    m.clock = 16000;
    m.octet_align = TRUE;
    m.dtmf_pt = 100;
    for (gsize i = 0; i < G_N_ELEMENTS(t); i++) {
        g_autofree char *want = g_strdup_printf("a=%s\r\n", t[i].dir);
        g_autofree char *o = ims_sdp_reoffer("10.0.0.2", 30000, &m, 2, 3,
                                             t[i].hold, t[i].remote_hold);

        g_assert_nonnull(strstr(o, want));
        g_assert_nonnull(strstr(o, "o=- 2 3 IN IP4 10.0.0.2\r\n"));
        g_assert_nonnull(strstr(o, "m=audio 30000 RTP/AVP 97 100\r\n"));
    }
    ims_sdp_media_clear(&m);
}

/* RFC 4733 telephone-event packets: key, end bit, timestamp */
static void test_dtmf_event(void)
{
    /* V=2, pt 101, seq 7, ts 0x01020304, ssrc; event 5, E bit, volume 10 */
    guint8 p[] = { 0x80, 101, 0, 7, 1, 2, 3, 4, 9, 9, 9, 9, 5, 0x8a, 0x03, 0x20 };
    /* with a CSRC and a one-word header extension: event 11 (#), no E */
    guint8 q[] = { 0x91, 101, 0, 8, 0, 0, 0, 9, 9, 9, 9, 9, 7, 7, 7, 7,
                   0xbe, 0xde, 0, 1, 1, 1, 1, 1, 11, 0x0a, 0, 0xa0 };
    char key = 0;
    gboolean end = FALSE;
    guint32 ts = 0;

    g_assert_true(ims_rtp_dtmf_event(p, sizeof(p), 101, &key, &end, &ts));
    g_assert_cmpint(key, ==, '5');
    g_assert_true(end);
    g_assert_cmpuint(ts, ==, 0x01020304);
    g_assert_true(ims_rtp_dtmf_event(q, sizeof(q), 101, &key, &end, &ts));
    g_assert_cmpint(key, ==, '#');
    g_assert_false(end);
    g_assert_cmpuint(ts, ==, 9);
    p[12] = 10;
    g_assert_true(ims_rtp_dtmf_event(p, sizeof(p), 101, &key, &end, &ts));
    g_assert_cmpint(key, ==, '*');
    p[12] = 15;
    g_assert_true(ims_rtp_dtmf_event(p, sizeof(p), 101, &key, &end, &ts));
    g_assert_cmpint(key, ==, 'D');

    /* not an event: other payload type, none, short, bad version or event */
    g_assert_false(ims_rtp_dtmf_event(p, sizeof(p), 100, &key, &end, &ts));
    g_assert_false(ims_rtp_dtmf_event(p, sizeof(p), -1, &key, &end, &ts));
    g_assert_false(ims_rtp_dtmf_event(p, sizeof(p) - 1, 101, &key, &end, &ts));
    {
        /* cut inside the extension header, on the heap: nothing read past it */
        guint8 *cut = g_memdup2(q, 18);

        g_assert_false(ims_rtp_dtmf_event(cut, 18, 101, &key, &end, &ts));
        g_free(cut);
    }
    g_assert_false(ims_rtp_dtmf_event(q, sizeof(q) - 1, 101, &key, &end, &ts));
    p[12] = 16;
    g_assert_false(ims_rtp_dtmf_event(p, sizeof(p), 101, &key, &end, &ts));
    p[12] = 5;
    p[0] = 0x40;
    g_assert_false(ims_rtp_dtmf_event(p, sizeof(p), 101, &key, &end, &ts));
}

int main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);
    g_test_add_func("/amr/sid-by-hand", test_sid_by_hand);
    g_test_add_func("/amr/wb-one-frame", test_wb_one_frame);
    g_test_add_func("/amr/nb-three-frames", test_nb_three_frames);
    g_test_add_func("/amr/round-trip-all-types", test_round_trip_all_types);
    g_test_add_func("/amr/rejects", test_rejects);
    g_test_add_func("/amr/dtmf-event", test_dtmf_event);
    g_test_add_func("/amr/rtp", test_rtp);
    g_test_add_func("/sdp/be-only", test_sdp_be_only);
    g_test_add_func("/sdp/prefers-octet-aligned", test_sdp_prefers_octet_aligned);
    g_test_add_func("/sdp/answer-direction", test_sdp_answer_direction);
    g_test_add_func("/sdp/session-direction", test_sdp_session_direction);
    g_test_add_func("/sdp/reoffer-direction", test_sdp_reoffer_direction);
    return g_test_run();
}
