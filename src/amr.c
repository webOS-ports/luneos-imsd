/*
 * AMR and AMR-WB RTP payload: bandwidth-efficient <-> octet-aligned
 * (RFC 4867 section 4.3 and 4.4, single channel, no interleaving, no CRC)
 *
 * GStreamer's rtpamrpay/rtpamrdepay speak the octet-aligned format only.
 * Networks that offer the bandwidth-efficient one alone get it converted
 * at the UDP boundary: the pipeline stays octet-aligned inside.
 *
 * Copyright (C) 2026 Herman van Hazendonk <github.com@herrie.org>
 * SPDX-License-Identifier: Apache-2.0
 */
#include "imsd.h"

#include <string.h>

/* Speech bits per frame type, -1 for a frame type that is reserved.
 * AMR: TS 26.101 table 1a; AMR-WB: TS 26.201 table 1a. */
static const int amr_bits[16] = {
    95, 103, 118, 134, 148, 159, 204, 244, /* 4.75 .. 12.2 kbit/s */
    39, 43, 38, 37,                       /* AMR, GSM-EFR, TDMA-EFR, PDC-EFR SID */
    -1, -1, -1, 0                         /* reserved; NO_DATA */
};
static const int amrwb_bits[16] = {
    132, 177, 253, 285, 317, 365, 397, 461, 477, /* 6.60 .. 23.85 kbit/s */
    40,                                          /* SID */
    -1, -1, -1, -1,                              /* reserved */
    0, 0                                         /* SPEECH_LOST, NO_DATA */
};

/* more frames than this in one packet is not a 20 ms ptime stream */
#define MAX_FRAMES 16

int ims_amr_frame_bits(gboolean wb, guint ft)
{
    return ft < 16 ? (wb ? amrwb_bits : amr_bits)[ft] : -1;
}

typedef struct {
    const guint8 *p;
    gsize len, bit;     /* in bytes; read position in bits */
} BitReader;

static gboolean br_get(BitReader *r, guint n, guint *v)
{
    *v = 0;
    if (n > 32 || r->bit + n > r->len * 8)
        return FALSE;
    for (guint i = 0; i < n; i++, r->bit++)
        *v = (*v << 1) | ((r->p[r->bit / 8] >> (7 - r->bit % 8)) & 1u);
    return TRUE;
}

typedef struct {
    guint8 *p;
    gsize size, bit;
} BitWriter;

static gboolean bw_put(BitWriter *w, guint n, guint v)
{
    if (n > 32 || w->bit + n > w->size * 8)
        return FALSE;
    for (guint i = 0; i < n; i++, w->bit++) {
        guint8 mask = (guint8)(0x80u >> (w->bit % 8));

        if ((v >> (n - 1 - i)) & 1u)
            w->p[w->bit / 8] |= mask;
        else
            w->p[w->bit / 8] &= (guint8)~mask;
    }
    return TRUE;
}

/* copy n bits from a reader to a writer */
static gboolean copy_bits(BitReader *r, BitWriter *w, guint n)
{
    while (n) {
        guint chunk = n > 8 ? 8 : n, v;

        if (!br_get(r, chunk, &v) || !bw_put(w, chunk, v))
            return FALSE;
        n -= chunk;
    }
    return TRUE;
}

gssize ims_amr_be_to_oa(gboolean wb, const guint8 *in, gsize len,
                        guint8 *out, gsize size)
{
    BitReader r = { in, len, 0 };
    BitWriter w = { out, size, 0 };
    guint cmr, f = 1, ft[MAX_FRAMES], q[MAX_FRAMES], n = 0;

    if (!br_get(&r, 4, &cmr) || !bw_put(&w, 8, cmr << 4))
        return -1;
    while (f) {
        if (n == MAX_FRAMES || !br_get(&r, 1, &f) || !br_get(&r, 4, &ft[n]) ||
            !br_get(&r, 1, &q[n]) || ims_amr_frame_bits(wb, ft[n]) < 0)
            return -1;
        if (!bw_put(&w, 8, (f << 7) | (ft[n] << 3) | (q[n] << 2)))
            return -1;
        n++;
    }
    for (guint i = 0; i < n; i++) {
        guint bits = (guint)ims_amr_frame_bits(wb, ft[i]);

        if (!copy_bits(&r, &w, bits))
            return -1;
        /* each frame padded to a whole octet */
        if (w.bit % 8 && !bw_put(&w, (guint)(8 - w.bit % 8), 0))
            return -1;
    }
    /* what is left in the input is the final padding: fewer than 8 bits */
    if (len * 8 - r.bit >= 8)
        return -1;
    return (gssize)(w.bit / 8);
}

gssize ims_amr_oa_to_be(gboolean wb, const guint8 *in, gsize len,
                        guint8 *out, gsize size)
{
    BitWriter w = { out, size, 0 };
    guint ft[MAX_FRAMES], n = 0;
    gsize pos = 1;
    gboolean more = TRUE;

    if (len < 1 || !bw_put(&w, 4, in[0] >> 4))
        return -1;
    while (more) {
        guint toc, q;

        if (n == MAX_FRAMES || pos >= len)
            return -1;
        toc = in[pos++];
        more = (toc & 0x80u) != 0;
        ft[n] = (toc >> 3) & 0x0fu;
        q = (toc >> 2) & 1u;
        if (ims_amr_frame_bits(wb, ft[n]) < 0 ||
            !bw_put(&w, 6, (more ? 0x20u : 0) | (ft[n] << 1) | q))
            return -1;
        n++;
    }
    for (guint i = 0; i < n; i++) {
        guint bits = (guint)ims_amr_frame_bits(wb, ft[i]);
        gsize bytes = (bits + 7) / 8;
        BitReader r = { in + pos, len - pos, 0 };

        if (bytes > len - pos || !copy_bits(&r, &w, bits))
            return -1;
        pos += bytes;
    }
    if (pos != len)
        return -1;
    /* zero padding up to the next octet */
    if (w.bit % 8 && !bw_put(&w, (guint)(8 - w.bit % 8), 0))
        return -1;
    return (gssize)(w.bit / 8);
}

/* RTP header length (RFC 3550 5.1, 5.3.1) and payload end without padding */
static gboolean rtp_payload(const guint8 *pkt, gsize len, gsize *start, gsize *end)
{
    gsize hdr, stop = len;

    if (len < 12 || (pkt[0] >> 6) != 2)
        return FALSE;
    hdr = 12 + 4u * (pkt[0] & 0x0fu);
    if (pkt[0] & 0x10u) {
        if (len < hdr + 4)
            return FALSE;
        hdr += 4 + 4u * (((gsize)pkt[hdr + 2] << 8) | pkt[hdr + 3]);
    }
    if (pkt[0] & 0x20u) {
        if (!pkt[len - 1] || pkt[len - 1] > len - hdr)
            return FALSE;
        stop = len - pkt[len - 1];
    }
    if (hdr > stop)
        return FALSE;
    *start = hdr;
    *end = stop;
    return TRUE;
}

GBytes *ims_amr_rtp_convert(gboolean wb, gboolean to_octet_aligned,
                            const guint8 *pkt, gsize len)
{
    gsize start, end, size;
    guint8 *out;
    gssize n;

    if (!rtp_payload(pkt, len, &start, &end))
        return NULL;
    /* the octet-aligned form is at most one byte per TOC entry and one
     * per frame longer than the bandwidth-efficient one */
    size = start + 2 * (end - start) + 2 * MAX_FRAMES + 2;
    out = g_malloc0(size);
    memcpy(out, pkt, start);
    out[0] &= (guint8)~0x20u;   /* the padding was dropped */
    if (to_octet_aligned)
        n = ims_amr_be_to_oa(wb, pkt + start, end - start, out + start, size - start);
    else
        n = ims_amr_oa_to_be(wb, pkt + start, end - start, out + start, size - start);
    if (n < 0) {
        g_free(out);
        return NULL;
    }
    return g_bytes_new_take(out, start + (gsize)n);
}

/* RFC 4733 2.3: the event (0-9, *, #, A-D) in the first payload octet, the
 * E bit at the top of the second; every packet of one event has the
 * event's start as its RTP timestamp. The payload begins after the CSRCs
 * and a header extension (RFC 3550 5.1, 5.3.1). */
gboolean ims_rtp_dtmf_event(const guint8 *pkt, gsize len, int pt, char *key,
                            gboolean *end, guint32 *ts)
{
    static const char keys[] = "0123456789*#ABCD";
    gsize off;

    if (pt < 0 || len < 12 || (pkt[0] >> 6) != 2 || (pkt[1] & 0x7f) != pt)
        return FALSE;
    off = 12 + (gsize)(pkt[0] & 0x0f) * 4;
    if (pkt[0] & 0x10) {
        if (len < off + 4)
            return FALSE;
        off += 4 + (gsize)((pkt[off + 2] << 8) | pkt[off + 3]) * 4;
    }
    if (len < off + 4 || pkt[off] > 15)
        return FALSE;
    *key = keys[pkt[off]];
    *end = (pkt[off + 1] & 0x80) != 0;
    *ts = (guint32)pkt[4] << 24 | (guint32)pkt[5] << 16 | (guint32)pkt[6] << 8 | pkt[7];
    return TRUE;
}
