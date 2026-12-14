/*
 * Call media: AMR-WB or AMR over RTP, through GStreamer
 *
 * One UDP socket on the tunnel's inner address carries both directions
 * (symmetric RTP). Audio goes to and comes from the PulseAudio call
 * devices the messenger calls use (voipcall/webcall); audiod routes those
 * to the earpiece, speaker or headset.
 *
 * Copyright (C) 2026 Herman van Hazendonk <github.com@herrie.org>
 * SPDX-License-Identifier: Apache-2.0
 */
#include "imsd.h"
#include "aec.h"

#include <gst/gst.h>
#include <stdio.h>
#include <string.h>

#define PLAYBACK_DEVICE "voipcall"
#define CAPTURE_DEVICE "webcall"
#define RTP_PORT_MIN 30000
#define RTP_PORT_MAX 39998

struct _ImsMedia {
    char *vip;
    GSocket *sock;
    guint16 port;
    GstElement *pipe;
    guint bus_watch;
    int dtmf_pt;
    gboolean dtmf_on;
    /* the far end's last event logged, by its RTP timestamp (rx thread) */
    gboolean rx_dtmf_seen;
    guint32 rx_dtmf_ts;
    /* RTP packets each way, written by the streaming threads */
    gint rx_packets, tx_packets;
    guint stats_timer;
    /* bandwidth-efficient AMR on the wire: converted at the UDP elements */
    int amr_pt;
    gboolean amr_wb;
    gint bad_packets;
    /* echo canceller between what is played and the mic; NULL when off */
    ImsAec *aec;
    FILE *rx_dump, *tx_dump;    /* IMSD_RX_DUMP, IMSD_TX_DUMP: RTP, for analysis */
};

/* AMR payload format conversion at the UDP boundary. Other payload types
 * (telephone-event) pass; a packet that does not convert is dropped. */
static GstPadProbeReturn convert(ImsMedia *m, GstPadProbeInfo *info, gboolean to_oa)
{
    GstBuffer *buf = GST_PAD_PROBE_INFO_BUFFER(info);
    GstMapInfo map;
    GBytes *conv;

    if (!gst_buffer_map(buf, &map, GST_MAP_READ))
        return GST_PAD_PROBE_DROP;
    if (map.size < 2 || (map.data[1] & 0x7f) != m->amr_pt) {
        gst_buffer_unmap(buf, &map);
        return GST_PAD_PROBE_OK;
    }
    conv = ims_amr_rtp_convert(m->amr_wb, to_oa, map.data, map.size);
    gst_buffer_unmap(buf, &map);
    if (!conv) {
        if (g_atomic_int_add(&m->bad_packets, 1) == 0)
            g_warning("media: dropping an AMR packet that does not convert");
        return GST_PAD_PROBE_DROP;
    }
    {
        GstBuffer *out = gst_buffer_new_wrapped_bytes(conv);

        g_bytes_unref(conv);
        gst_buffer_copy_into(out, buf, GST_BUFFER_COPY_METADATA, 0, (gsize)-1);
        gst_buffer_unref(buf);
        GST_PAD_PROBE_INFO_DATA(info) = out;
    }
    return GST_PAD_PROBE_OK;
}

static GstPadProbeReturn rx_convert_cb(GstPad *pad, GstPadProbeInfo *info, gpointer data)
{
    (void)pad;
    return convert(data, info, TRUE);
}

static GstPadProbeReturn tx_convert_cb(GstPad *pad, GstPadProbeInfo *info, gpointer data)
{
    (void)pad;
    return convert(data, info, FALSE);
}

/* The far end's keys: logged once each, at the first packet that ends the
 * event (it comes three times, RFC 4733 2.5.1.4). Not played: they arrive
 * as events, not sound, and the jitter buffer and the demuxer pass only
 * the voice on. */
static GstPadProbeReturn rx_dtmf_cb(GstPad *pad, GstPadProbeInfo *info, gpointer data)
{
    ImsMedia *m = data;
    GstBuffer *buf = GST_PAD_PROBE_INFO_BUFFER(info);
    GstMapInfo map;
    gboolean end, event;
    guint32 ts;
    char key;

    (void)pad;
    if (m->dtmf_pt < 0 || !gst_buffer_map(buf, &map, GST_MAP_READ))
        return GST_PAD_PROBE_OK;
    event = ims_rtp_dtmf_event(map.data, map.size, m->dtmf_pt, &key, &end, &ts);
    gst_buffer_unmap(buf, &map);
    if (event && end && (!m->rx_dtmf_seen || ts != m->rx_dtmf_ts)) {
        m->rx_dtmf_seen = TRUE;
        m->rx_dtmf_ts = ts;
        g_message("media: DTMF %c from the far end", key);
    }
    return GST_PAD_PROBE_OK;
}

static void add_probe(GstElement *el, const char *pad_name, GstPadProbeCallback cb,
                      gpointer data)
{
    GstPad *pad = gst_element_get_static_pad(el, pad_name);

    if (pad) {
        gst_pad_add_probe(pad, GST_PAD_PROBE_TYPE_BUFFER, cb, data, NULL);
        gst_object_unref(pad);
    }
}

/* The far end's voice on its way to the speaker: the canceller's reference,
 * by its play time: the speaker plays gaps (the far end's silence, lost
 * packets) as silence, and the reference has to as well. Without that a
 * real call's echo came back: 1890 packets arrived in 70 s on the A3. */
static GstPadProbeReturn aec_far_cb(GstPad *pad, GstPadProbeInfo *info, gpointer data)
{
    ImsMedia *m = data;
    GstBuffer *buf = GST_PAD_PROBE_INFO_BUFFER(info);
    GstMapInfo map;

    (void)pad;
    if (buf && gst_buffer_map(buf, &map, GST_MAP_READ)) {
        ims_aec_far_at(m->aec, GST_BUFFER_PTS_IS_VALID(buf) ? GST_BUFFER_PTS(buf) : UINT64_MAX,
                       (const int16_t *)map.data, map.size / 2);
        gst_buffer_unmap(buf, &map);
    }
    return GST_PAD_PROBE_OK;
}

/* The mic on its way to the encoder: the echo taken out in place */
static GstPadProbeReturn aec_near_cb(GstPad *pad, GstPadProbeInfo *info, gpointer data)
{
    ImsMedia *m = data;
    GstBuffer *buf = GST_PAD_PROBE_INFO_BUFFER(info);
    GstMapInfo map;

    (void)pad;
    if (!buf)
        return GST_PAD_PROBE_OK;
    buf = gst_buffer_make_writable(buf);
    GST_PAD_PROBE_INFO_DATA(info) = buf;
    if (gst_buffer_map(buf, &map, GST_MAP_READWRITE)) {
        ims_aec_near(m->aec, (int16_t *)map.data, map.size / 2);
        gst_buffer_unmap(buf, &map);
    }
    return GST_PAD_PROBE_OK;
}

/* IMSD_RX_DUMP=file, IMSD_TX_DUMP=file: each packet received or sent as
 * the time (us, 8 bytes), length (2 bytes) and the RTP packet, little
 * endian: to compare what was received with what was played, and to
 * measure the echo in what was sent. */
static GstPadProbeReturn dump_cb(GstPad *pad, GstPadProbeInfo *info, gpointer data)
{
    FILE *f = data;
    GstBuffer *buf = GST_PAD_PROBE_INFO_BUFFER(info);
    GstMapInfo map;

    (void)pad;
    if (f && buf && gst_buffer_map(buf, &map, GST_MAP_READ)) {
        guint64 t = GUINT64_TO_LE((guint64)g_get_monotonic_time());
        guint16 n = (guint16)MIN(map.size, G_MAXUINT16), le = GUINT16_TO_LE(n);

        fwrite(&t, sizeof(t), 1, f);
        fwrite(&le, sizeof(le), 1, f);
        fwrite(map.data, 1, n, f);
        gst_buffer_unmap(buf, &map);
    }
    return GST_PAD_PROBE_OK;
}

static GstPadProbeReturn count_cb(GstPad *pad, GstPadProbeInfo *info, gpointer data)
{
    (void)pad; (void)info;
    g_atomic_int_inc((gint *)data);
    return GST_PAD_PROBE_OK;
}

static void count_packets(GstElement *el, const char *pad_name, gint *counter)
{
    GstPad *pad = gst_element_get_static_pad(el, pad_name);

    if (pad) {
        gst_pad_add_probe(pad, GST_PAD_PROBE_TYPE_BUFFER, count_cb, counter, NULL);
        gst_object_unref(pad);
    }
}

void ims_media_rx_stats(ImsMedia *m, guint *received, guint64 *played)
{
    GstElement *jb = m->pipe ? gst_bin_get_by_name(GST_BIN(m->pipe), "jb") : NULL;
    GstStructure *st = NULL;

    *received = (guint)g_atomic_int_get(&m->rx_packets);
    *played = 0;
    if (jb) {
        g_object_get(jb, "stats", &st, NULL);
        gst_object_unref(jb);
    }
    if (st) {
        gst_structure_get_uint64(st, "num-pushed", played);
        gst_structure_free(st);
    }
}

static void log_stats(ImsMedia *m, const char *when)
{
    GstElement *jb = m->pipe ? gst_bin_get_by_name(GST_BIN(m->pipe), "jb") : NULL;
    GstStructure *st = NULL;
    guint64 pushed = 0, lost = 0, late = 0, dup = 0, jitter = 0;

    g_message("media %s: %d RTP packets sent, %d received, %d dropped", when,
              g_atomic_int_get(&m->tx_packets), g_atomic_int_get(&m->rx_packets),
              g_atomic_int_get(&m->bad_packets));
    /* what the jitter buffer made of the far end's packets: lost and late
     * ones are gaps in what is played */
    if (jb) {
        g_object_get(jb, "stats", &st, NULL);
        gst_object_unref(jb);
    }
    if (st) {
        gst_structure_get_uint64(st, "num-pushed", &pushed);
        gst_structure_get_uint64(st, "num-lost", &lost);
        gst_structure_get_uint64(st, "num-late", &late);
        gst_structure_get_uint64(st, "num-duplicates", &dup);
        gst_structure_get_uint64(st, "avg-jitter", &jitter);
        g_message("media %s: jitter buffer %" G_GUINT64_FORMAT " played, %" G_GUINT64_FORMAT
                  " lost, %" G_GUINT64_FORMAT " late, %" G_GUINT64_FORMAT
                  " duplicates, jitter %" G_GUINT64_FORMAT " ms",
                  when, pushed, lost, late, dup, jitter / GST_MSECOND);
        gst_structure_free(st);
    }
    {
        double erle;
        int delay;

        if (ims_aec_stats(m->aec, &erle, &delay))
            g_message("media %s: echo canceller %.1f dB, echo delay %d ms", when, erle, delay);
    }
}

static gboolean stats_cb(gpointer data)
{
    ImsMedia *m = data;

    log_stats(m, "now");
    /* then every 30 s, for what changes during a call */
    m->stats_timer = g_timeout_add_seconds(30, stats_cb, m);
    return G_SOURCE_REMOVE;
}

ImsMedia *ims_media_new(const char *vip, GError **error)
{
    ImsMedia *m = g_new0(ImsMedia, 1);
    GInetAddress *ia = g_inet_address_new_from_string(vip);

    if (!ia) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "bad address %s", vip);
        g_free(m);
        return NULL;
    }
    m->vip = g_strdup(vip);
    m->dtmf_pt = -1;
    /* IPv4 or IPv6, as our address on the bearer is */
    m->sock = g_socket_new(g_inet_address_get_family(ia), G_SOCKET_TYPE_DATAGRAM,
                           G_SOCKET_PROTOCOL_UDP, error);
    for (int tries = 0; m->sock && tries < 16 && !m->port; tries++) {
        guint16 port = (guint16)(g_random_int_range(RTP_PORT_MIN / 2, RTP_PORT_MAX / 2) * 2);
        GSocketAddress *sa = g_inet_socket_address_new(ia, port);

        g_clear_error(error);
        if (g_socket_bind(m->sock, sa, FALSE, error))
            m->port = port;
        g_object_unref(sa);
    }
    g_object_unref(ia);
    if (!m->port) {
        ims_media_free(m);
        return NULL;
    }
    return m;
}

guint16 ims_media_port(ImsMedia *m)
{
    return m->port;
}

static gboolean bus_cb(GstBus *bus, GstMessage *msg, gpointer data)
{
    (void)bus; (void)data;
    if (GST_MESSAGE_TYPE(msg) == GST_MESSAGE_ERROR) {
        GError *e = NULL;
        g_autofree char *dbg = NULL;

        gst_message_parse_error(msg, &e, &dbg);
        g_warning("media: %s (%s)", e->message, dbg ? dbg : "");
        g_error_free(e);
    } else if (GST_MESSAGE_TYPE(msg) == GST_MESSAGE_WARNING) {
        GError *e = NULL;

        gst_message_parse_warning(msg, &e, NULL);
        g_message("media: %s", e->message);
        g_error_free(e);
    }
    return G_SOURCE_CONTINUE;
}

gboolean ims_media_start(ImsMedia *m, const ImsSdpMedia *remote, GError **error)
{
    gboolean wb = !g_strcmp0(remote->codec, "AMR-WB");
    const char *jb_env = g_getenv("IMSD_JITTER_MS");
    guint jb_ms = jb_env ? (guint)CLAMP(g_ascii_strtoll(jb_env, NULL, 10), 20, 1000) : 80;
    g_autofree char *desc = NULL, *dtmf = NULL;
    GstElement *rx, *tx;

    if (m->pipe)
        ims_media_stop(m);
    /* everything that goes into the pipeline text is checked first: the
     * address is set as a property, not parsed */
    {
        GInetAddress *ia = remote->addr ? g_inet_address_new_from_string(remote->addr) : NULL;
        /* the far end's address of our socket's family */
        gboolean fam = ia && g_inet_address_get_family(ia) == g_socket_get_family(m->sock);

        if (ia)
            g_object_unref(ia);
        if (!fam || !remote->port || remote->pt < 0 || remote->pt > 127 ||
            remote->dtmf_pt > 127 || (remote->clock != 8000 && remote->clock != 16000) ||
            (!wb && g_strcmp0(remote->codec, "AMR"))) {
            g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                        "unusable remote media description");
            return FALSE;
        }
    }
    if (remote->dtmf_pt >= 0)
        /* The caps pin the event clock to the voice's: unpinned, the
         * source took 8000 from the mux on an AMR-WB call. The priority pad
         * holds the voice back while a key is down (RFC 4733 2.5.1.2). The
         * final packet of an event goes out three times (2.5.1.4); the
         * element's default sent it once. */
        dtmf = g_strdup_printf(" rtpdtmfsrc name=dtmf clock-rate=%u pt=%d packet-redundancy=3 ! "
                               "application/x-rtp,clock-rate=%u ! mux.priority_sink_0",
                               remote->clock, remote->dtmf_pt, remote->clock);
    /* The jitter buffer does not drop on latency: it measures what it holds
     * by RTP timestamps, and across the far end's silences (SID every
     * 160 ms) that ran past the latency with only a few packets held, so it
     * threw speech away that was on time: 236 of 1620 packets in a 50 s
     * call (A3 2015), choppy on the A3, none of it counted as lost or late.
     * Replayed on the A3 with the call's own packet timing: 48 of 774
     * thrown away with it, 0 of 792 without.
     * transmit: mic -> AMR -> RTP (+ DTMF events) -> udp
     * receive: udp -> jitter buffer -> only the voice payload -> speaker
     * The speaker plays by the timestamps (sync=true): unsynced, every gap
     * (a lost packet, the far end's silence) ran PulseAudio's buffer dry and
     * it waited to refill, so 20% loss silenced a third of the call in
     * dropouts up to 340 ms (A3 2015); synced, a gap is only as long as it
     * is. A steady play-out delay is also what the echo canceller needs.
     * Not slaved to the pipeline clock (slave-method=none): slaved, the
     * switch to the speaker (the droid sink suspends and comes back with
     * another latency) left the sink resyncing for seconds, 30-70 ms of
     * silence every 80 ms after the switch in a real call (A3 2015, 15:16);
     * with a steady test tone, a 40 ms hole every ~300 ms for six seconds.
     * Unslaved, the switch left one hole and 20% packet loss played the
     * same as slaved (11.5% silent, none over 50 ms). */
    desc = g_strdup_printf(
        "pulsesrc device=" CAPTURE_DEVICE " ! audioconvert ! audioresample ! "
        "capsfilter name=near caps=audio/x-raw,format=S16LE,rate=%u,channels=1 ! %s ! "
        "rtpamrpay pt=%d ! rtpdtmfmux name=mux ! "
        "udpsink name=tx sync=false async=false%s "
        "udpsrc name=rx caps=\"application/x-rtp,media=audio,clock-rate=%u,"
        "encoding-name=%s,octet-align=(string)1,payload=%d\" ! "
        "rtpjitterbuffer name=jb latency=%u ! rtpptdemux name=demux "
        "demux.src_%d ! rtpamrdepay ! %s ! audioconvert ! audioresample ! "
        "capsfilter name=far caps=audio/x-raw,format=S16LE,rate=%u,channels=1 ! "
        "pulsesink device=" PLAYBACK_DEVICE " sync=true buffer-time=100000 latency-time=10000 "
        "slave-method=none",
        remote->clock, wb ? "voamrwbenc" : "amrnbenc", remote->pt,
        dtmf ? dtmf : "",
        remote->clock, remote->codec, remote->pt, jb_ms,
        remote->pt, wb ? "amrwbdec" : "amrnbdec", remote->clock);
    m->pipe = gst_parse_launch(desc, error);
    if (!m->pipe)
        return FALSE;
    rx = gst_bin_get_by_name(GST_BIN(m->pipe), "rx");
    tx = gst_bin_get_by_name(GST_BIN(m->pipe), "tx");
    g_object_set(rx, "socket", m->sock, "close-socket", FALSE, NULL);
    g_object_set(tx, "socket", m->sock, "close-socket", FALSE,
                 "host", remote->addr, "port", (int)remote->port, NULL);
    g_atomic_int_set(&m->rx_packets, 0);
    g_atomic_int_set(&m->tx_packets, 0);
    count_packets(rx, "src", &m->rx_packets);
    if (g_getenv("IMSD_RX_DUMP")) {
        m->rx_dump = fopen(g_getenv("IMSD_RX_DUMP"), "wb");
        if (m->rx_dump)
            add_probe(rx, "src", dump_cb, m->rx_dump);
    }
    if (g_getenv("IMSD_TX_DUMP")) {
        m->tx_dump = fopen(g_getenv("IMSD_TX_DUMP"), "wb");
        if (m->tx_dump)
            add_probe(tx, "sink", dump_cb, m->tx_dump);
    }
    count_packets(tx, "sink", &m->tx_packets);
    m->amr_pt = remote->pt;
    m->amr_wb = wb;
    m->dtmf_pt = remote->dtmf_pt;
    m->rx_dtmf_seen = FALSE;
    if (remote->dtmf_pt >= 0)
        add_probe(rx, "src", rx_dtmf_cb, m);
    g_atomic_int_set(&m->bad_packets, 0);
    if (!remote->octet_align) {
        add_probe(rx, "src", rx_convert_cb, m);
        add_probe(tx, "sink", tx_convert_cb, m);
    }
    gst_object_unref(rx);
    gst_object_unref(tx);
    {
        const char *mode = g_getenv("IMSD_AEC"), *delay = g_getenv("IMSD_AEC_DELAY_MS");
        GstElement *near = gst_bin_get_by_name(GST_BIN(m->pipe), "near");
        GstElement *far = gst_bin_get_by_name(GST_BIN(m->pipe), "far");

        m->aec = ims_aec_new(ims_aec_mode_from_string(mode), (int)remote->clock,
                             delay ? (int)g_ascii_strtoll(delay, NULL, 10) : 0);
        if (m->aec && near && far) {
            add_probe(far, "src", aec_far_cb, m);
            add_probe(near, "src", aec_near_cb, m);
        } else {
            ims_aec_free(m->aec);
            m->aec = NULL;
        }
        g_message("media: echo canceller %s", m->aec ? (mode ? mode : "full") : "off");
        if (near)
            gst_object_unref(near);
        if (far)
            gst_object_unref(far);
    }
    {
        GstBus *bus = gst_element_get_bus(m->pipe);

        m->bus_watch = gst_bus_add_watch(bus, bus_cb, m);
        gst_object_unref(bus);
    }
    if (gst_element_set_state(m->pipe, GST_STATE_PLAYING) == GST_STATE_CHANGE_FAILURE) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_FAILED, "media pipeline did not start");
        ims_media_stop(m);
        return FALSE;
    }
    g_message("media: %s%s pt %d to %s:%u from %s:%u", remote->codec,
              remote->octet_align ? "" : " (bandwidth-efficient)", remote->pt,
              remote->addr, remote->port, m->vip, m->port);
    m->stats_timer = g_timeout_add_seconds(5, stats_cb, m);
    return TRUE;
}

/* RFC 4733 event for one key, start or stop */
gboolean ims_media_dtmf(ImsMedia *m, char key, gboolean start)
{
    static const char keys[] = "0123456789*#ABCD";
    const char *k = strchr(keys, g_ascii_toupper(key));
    GstElement *src;
    GstPad *pad;
    GstStructure *s;
    gboolean ok;

    if (!m->pipe || m->dtmf_pt < 0 || (start && (!k || !key)))
        return FALSE;
    if (!start && !m->dtmf_on)
        return TRUE;
    src = gst_bin_get_by_name(GST_BIN(m->pipe), "dtmf");
    if (!src)
        return FALSE;
    if (start)
        s = gst_structure_new("dtmf-event", "type", G_TYPE_INT, 1,
                              "number", G_TYPE_INT, (int)(k - keys),
                              "volume", G_TYPE_INT, 10,
                              "start", G_TYPE_BOOLEAN, TRUE, NULL);
    else
        s = gst_structure_new("dtmf-event", "type", G_TYPE_INT, 1,
                              "start", G_TYPE_BOOLEAN, FALSE, NULL);
    /* On its source pad: gst_element_send_event() on a base source turns
     * an upstream event down (FALSE) without the element seeing it, and
     * no key was ever sent. */
    pad = gst_element_get_static_pad(src, "src");
    gst_object_unref(src);
    if (!pad) {
        gst_structure_free(s);
        return FALSE;
    }
    ok = gst_pad_send_event(pad, gst_event_new_custom(GST_EVENT_CUSTOM_UPSTREAM, s));
    gst_object_unref(pad);
    if (ok)
        m->dtmf_on = start;
    return ok;
}

void ims_media_stop(ImsMedia *m)
{
    if (!m->pipe)
        return;
    if (m->stats_timer)
        g_source_remove(m->stats_timer);
    m->stats_timer = 0;
    gst_element_set_state(m->pipe, GST_STATE_NULL);
    log_stats(m, "stopped");
    if (m->bus_watch)
        g_source_remove(m->bus_watch);
    m->bus_watch = 0;
    gst_object_unref(m->pipe);
    m->pipe = NULL;
    /* after the pipeline: its streaming threads used the canceller */
    ims_aec_free(m->aec);
    m->aec = NULL;
    if (m->rx_dump)
        fclose(m->rx_dump);
    if (m->tx_dump)
        fclose(m->tx_dump);
    m->rx_dump = m->tx_dump = NULL;
    m->dtmf_on = FALSE;
}

void ims_media_free(ImsMedia *m)
{
    if (!m)
        return;
    ims_media_stop(m);
    if (m->sock) {
        g_socket_close(m->sock, NULL);
        g_object_unref(m->sock);
    }
    g_free(m->vip);
    g_free(m);
}
