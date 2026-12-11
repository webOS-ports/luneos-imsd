/*
 * Local call tones: ringback and keypad (DTMF) feedback
 *
 * A VoLTE phone plays these itself. Ringback: on a 180 Ringing the UE
 * generates the ringing tone unless the network authorizes early media
 * (3GPP TS 24.628 / 24.229, P-Early-Media); AT&T sends a plain 180. Keypad:
 * the keys go out as RFC 4733 events only, which the caller never hears.
 * On a circuit-switched call the modem played both; here they are ours.
 *
 * Both play into the call's playback device (voipcall), which audiod
 * routes to the earpiece or the loudspeaker with the call itself.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "imsd.h"

#include <gst/gst.h>
#include <string.h>

/* the call's playback device; tests play into a fakesink */
#ifndef TONE_SINK
#define TONE_SINK "pulsesink device=voipcall"
#endif
/* North American ringback: 440 + 480 Hz, 2 s on, 4 s off */
#ifndef RINGBACK_ON_MS
#define RINGBACK_ON_MS 2000
#endif
#ifndef RINGBACK_OFF_MS
#define RINGBACK_OFF_MS 4000
#endif

static GstElement *ringback, *keypad;
static guint ringback_timer;
static gboolean ringback_sounding;

static GstElement *tone_pipeline(const char *desc)
{
    GError *e = NULL;
    GstElement *p = gst_parse_launch(desc, &e);

    if (!p || e) {
        g_warning("tones: %s", e ? e->message : "no pipeline");
        g_clear_error(&e);
        if (p)
            gst_object_unref(p);
        return NULL;
    }
    return p;
}

static gboolean ringback_cadence(gpointer data)
{
    GstElement *gate;

    (void)data;
    if (!ringback) {
        ringback_timer = 0;
        return G_SOURCE_REMOVE;
    }
    ringback_sounding = !ringback_sounding;
    gate = gst_bin_get_by_name(GST_BIN(ringback), "gate");
    if (gate) {
        g_object_set(gate, "mute", !ringback_sounding, NULL);
        gst_object_unref(gate);
    }
    ringback_timer = g_timeout_add(ringback_sounding ? RINGBACK_ON_MS : RINGBACK_OFF_MS,
                                   ringback_cadence, NULL);
    return G_SOURCE_REMOVE;
}

void ims_tones_ringback(gboolean on)
{
    if (on == (ringback != NULL))
        return;
    if (!on) {
        if (ringback_timer)
            g_source_remove(ringback_timer);
        ringback_timer = 0;
        gst_element_set_state(ringback, GST_STATE_NULL);
        gst_object_unref(ringback);
        ringback = NULL;
        g_message("tones: ringback off");
        return;
    }
    ringback = tone_pipeline(
        "audiomixer name=mix ! volume name=gate ! audioconvert ! audioresample ! "
        TONE_SINK " "
        "audiotestsrc is-live=true wave=sine freq=440 volume=0.12 ! "
        "audio/x-raw,rate=16000,channels=1 ! mix. "
        "audiotestsrc is-live=true wave=sine freq=480 volume=0.12 ! "
        "audio/x-raw,rate=16000,channels=1 ! mix.");
    if (!ringback)
        return;
    ringback_sounding = TRUE;
    gst_element_set_state(ringback, GST_STATE_PLAYING);
    ringback_timer = g_timeout_add(RINGBACK_ON_MS, ringback_cadence, NULL);
    g_message("tones: ringback on");
}

/* The keypad tone for one key, start or stop (as ims_media_dtmf) */
void ims_tones_dtmf(char key, gboolean start)
{
    static const char keys[] = "0123456789*#ABCD";
    const char *k = key ? strchr(keys, g_ascii_toupper(key)) : NULL;
    GstElement *src;
    GstPad *pad;
    GstStructure *s;

    if (start && !k)
        return;
    if (!keypad) {
        if (!start)
            return;
        keypad = tone_pipeline("dtmfsrc name=dtmf ! audio/x-raw,rate=16000,channels=1 ! "
                               "audioconvert ! audioresample ! "
                               TONE_SINK);
        if (!keypad)
            return;
        gst_element_set_state(keypad, GST_STATE_PLAYING);
    }
    if (start)
        /* volume is dB below full scale (0-36) */
        s = gst_structure_new("dtmf-event", "type", G_TYPE_INT, 1,
                              "number", G_TYPE_INT, (int)(k - keys),
                              "volume", G_TYPE_INT, 18,
                              "start", G_TYPE_BOOLEAN, TRUE, NULL);
    else
        s = gst_structure_new("dtmf-event", "type", G_TYPE_INT, 1,
                              "start", G_TYPE_BOOLEAN, FALSE, NULL);
    /* on the source pad, as for rtpdtmfsrc in media.c */
    src = gst_bin_get_by_name(GST_BIN(keypad), "dtmf");
    pad = src ? gst_element_get_static_pad(src, "src") : NULL;
    if (src)
        gst_object_unref(src);
    if (!pad) {
        gst_structure_free(s);
        return;
    }
    gst_pad_send_event(pad, gst_event_new_custom(GST_EVENT_CUSTOM_UPSTREAM, s));
    gst_object_unref(pad);
}

/* No call left: drop both pipelines (the keypad one stays up during a call) */
void ims_tones_stop(void)
{
    ims_tones_ringback(FALSE);
    if (keypad) {
        gst_element_set_state(keypad, GST_STATE_NULL);
        gst_object_unref(keypad);
        keypad = NULL;
    }
}
