/*
 * The local call tones (tones.c) into a fakesink: ringback on and off,
 * its cadence, the keypad tone's start and stop, and the teardown with
 * the last call
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "imsd.h"

#include <gst/gst.h>
#include <string.h>

static GString *logged;

static void log_handler(const char *domain, GLogLevelFlags level,
                        const char *message, gpointer data)
{
    (void)domain; (void)level; (void)data;
    g_string_append_printf(logged, "%s\n", message);
}

static guint count(const char *what)
{
    guint n = 0;

    for (const char *p = logged->str; (p = strstr(p, what)); p += strlen(what))
        n++;
    return n;
}

static gboolean quit_cb(gpointer data)
{
    *(gboolean *)data = TRUE;
    return G_SOURCE_REMOVE;
}

static void run_ms(guint ms)
{
    gboolean done = FALSE;

    g_timeout_add(ms, quit_cb, &done);
    while (!done)
        g_main_context_iteration(NULL, TRUE);
}

static gboolean have_elements(void)
{
    static const char *const need[] = { "audiotestsrc", "audiomixer", "volume", "dtmfsrc",
                                        "audioconvert", "audioresample", "fakesink" };

    for (gsize i = 0; i < G_N_ELEMENTS(need); i++) {
        GstElementFactory *f = gst_element_factory_find(need[i]);

        if (!f) {
            g_test_skip(need[i]);
            return FALSE;
        }
        gst_object_unref(f);
    }
    return TRUE;
}

/* on once however often asked, through its cadence, off once */
static void test_ringback(void)
{
    if (!have_elements())
        return;
    g_string_truncate(logged, 0);
    ims_tones_ringback(FALSE);                      /* off when off: nothing */
    g_assert_cmpuint(count("ringback"), ==, 0);
    ims_tones_ringback(TRUE);
    ims_tones_ringback(TRUE);
    g_assert_cmpuint(count("tones: ringback on"), ==, 1);
    run_ms(150);                                    /* a few on/off periods */
    g_assert_null(strstr(logged->str, "tones: "  "no pipeline"));
    ims_tones_ringback(FALSE);
    ims_tones_ringback(FALSE);
    g_assert_cmpuint(count("tones: ringback off"), ==, 1);
    run_ms(100);                                    /* the cadence timer is gone */
    ims_tones_ringback(TRUE);
    g_assert_cmpuint(count("tones: ringback on"), ==, 2);
    ims_tones_stop();
    g_assert_cmpuint(count("tones: ringback off"), ==, 2);
}

/* keys: a start, its stop; a stop with nothing playing, an unknown key */
static void test_keypad(void)
{
    if (!have_elements())
        return;
    g_string_truncate(logged, 0);
    ims_tones_dtmf(0, FALSE);                       /* nothing up: nothing */
    ims_tones_dtmf('x', TRUE);                      /* not a key */
    ims_tones_dtmf('5', TRUE);
    run_ms(50);
    ims_tones_dtmf(0, FALSE);
    ims_tones_dtmf('#', TRUE);
    ims_tones_dtmf('d', TRUE);                      /* a new start: the last one sounds */
    run_ms(50);
    ims_tones_dtmf(0, FALSE);
    ims_tones_stop();
    ims_tones_stop();                               /* twice: fine */
    ims_tones_dtmf(0, FALSE);
    g_assert_null(strstr(logged->str, "tones: "));
}

int main(int argc, char **argv)
{
    int rc;

    gst_init(&argc, &argv);
    g_test_init(&argc, &argv, NULL);
    logged = g_string_new(NULL);
    g_log_set_always_fatal(G_LOG_FATAL_MASK | G_LOG_LEVEL_CRITICAL);
    g_log_set_handler(G_LOG_DOMAIN, G_LOG_LEVEL_WARNING | G_LOG_LEVEL_MESSAGE,
                      log_handler, NULL);
    g_test_add_func("/tones/ringback", test_ringback);
    g_test_add_func("/tones/keypad", test_keypad);
    rc = g_test_run();
    g_string_free(logged, TRUE);
    return rc;
}
