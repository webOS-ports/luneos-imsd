/*
 * The modem's own IMS (modemims.c, --modem-ims) against a fake oFono on a
 * private bus, and the Wi-Fi calling preference's decisions (env.c)
 *
 * Copyright (C) 2026 Herman van Hazendonk <github.com@herrie.org>
 * SPDX-License-Identifier: Apache-2.0
 */
#include "imsd.h"

#include <string.h>

#define MODEM "/gobi_0"
#define IMS_IFACE "org.ofono.IpMultimediaSystem"
#define VCM_IFACE "org.ofono.VoiceCallManager"

/* ------------------------------------------------- the decisions alone */

static void test_wfc_parse(void)
{
    ImsWfc wfc = IMS_WFC_WIFI;

    g_assert_true(ims_wfc_parse("cellular", &wfc));
    g_assert_cmpint(wfc, ==, IMS_WFC_CELLULAR);
    g_assert_true(ims_wfc_parse("wifi-only", &wfc));
    g_assert_cmpint(wfc, ==, IMS_WFC_WIFI_ONLY);
    g_assert_true(ims_wfc_parse("wifi", &wfc));
    g_assert_cmpint(wfc, ==, IMS_WFC_WIFI);
    /* none: left as it was */
    wfc = IMS_WFC_CELLULAR;
    g_assert_false(ims_wfc_parse("unknown", &wfc));
    g_assert_false(ims_wfc_parse("Wifi", &wfc));
    g_assert_false(ims_wfc_parse("", &wfc));
    g_assert_false(ims_wfc_parse(NULL, &wfc));
    g_assert_cmpint(wfc, ==, IMS_WFC_CELLULAR);

    g_assert_cmpstr(ims_wfc_name(IMS_WFC_WIFI), ==, "wifi");
    g_assert_cmpstr(ims_wfc_name(IMS_WFC_CELLULAR), ==, "cellular");
    g_assert_cmpstr(ims_wfc_name(IMS_WFC_WIFI_ONLY), ==, "wifi-only");
    g_assert_cmpstr(ims_wfc_name((ImsWfc)7), ==, "unknown");
}

static void test_wanted(void)
{
    /* Wi-Fi first: off while the tunnel is up */
    g_assert_true(ims_modem_ims_wanted(IMS_WFC_WIFI, FALSE));
    g_assert_false(ims_modem_ims_wanted(IMS_WFC_WIFI, TRUE));
    /* cellular first: on */
    g_assert_true(ims_modem_ims_wanted(IMS_WFC_CELLULAR, FALSE));
    g_assert_true(ims_modem_ims_wanted(IMS_WFC_CELLULAR, TRUE));
    /* Wi-Fi only: off */
    g_assert_false(ims_modem_ims_wanted(IMS_WFC_WIFI_ONLY, FALSE));
    g_assert_false(ims_modem_ims_wanted(IMS_WFC_WIFI_ONLY, TRUE));
}

static void test_switch_now(void)
{
    /* off: not while the modem has calls; imsd's don't matter */
    g_assert_true(ims_modem_ims_switch_now(FALSE, FALSE, FALSE));
    g_assert_true(ims_modem_ims_switch_now(FALSE, FALSE, TRUE));
    g_assert_false(ims_modem_ims_switch_now(FALSE, TRUE, FALSE));
    /* on: not while imsd has calls */
    g_assert_true(ims_modem_ims_switch_now(TRUE, FALSE, FALSE));
    g_assert_true(ims_modem_ims_switch_now(TRUE, TRUE, FALSE));
    g_assert_false(ims_modem_ims_switch_now(TRUE, FALSE, TRUE));
}

static void test_hold(void)
{
    g_assert_true(ims_modem_ims_hold(IMS_WFC_CELLULAR, TRUE));
    g_assert_false(ims_modem_ims_hold(IMS_WFC_CELLULAR, FALSE));
    g_assert_false(ims_modem_ims_hold(IMS_WFC_WIFI, TRUE));
    g_assert_false(ims_modem_ims_hold(IMS_WFC_WIFI_ONLY, TRUE));

    /* imsd off the ePDG with it, but not during one of its calls */
    g_assert_true(ims_modem_ims_leave_epdg(IMS_WFC_CELLULAR, TRUE, FALSE));
    g_assert_false(ims_modem_ims_leave_epdg(IMS_WFC_CELLULAR, TRUE, TRUE));
    g_assert_false(ims_modem_ims_leave_epdg(IMS_WFC_CELLULAR, FALSE, FALSE));
    g_assert_false(ims_modem_ims_leave_epdg(IMS_WFC_WIFI, TRUE, FALSE));
    g_assert_false(ims_modem_ims_leave_epdg(IMS_WFC_WIFI_ONLY, TRUE, FALSE));
}

/* ------------------------------------------------------- the fake oFono */

static GMutex lock;                /* the modem: the fake runs in its own thread */
static struct {
    gboolean registered;
    char *wfc;                     /* WfcPreference, NULL: none */
    guint calls;
    guint registers, unregisters;  /* asked for */
    guint refuse;                  /* this many more are answered Failed */
    guint reads;                   /* GetProperties of the IMS answered */
} fake;

static GThread *fake_thread;
static GMainLoop *fake_loop;
static GDBusConnection *fake_conn;
static GTestDBus *test_bus;
static gboolean fake_ready;
static GCond ready_cond;

static const char fake_xml[] =
    "<node>"
    " <interface name='org.ofono.Manager'>"
    "  <method name='GetModems'><arg type='a(oa{sv})' direction='out'/></method>"
    " </interface>"
    " <interface name='" IMS_IFACE "'>"
    "  <method name='GetProperties'><arg type='a{sv}' direction='out'/></method>"
    "  <method name='Register'/>"
    "  <method name='Unregister'/>"
    " </interface>"
    " <interface name='" VCM_IFACE "'>"
    "  <method name='GetCalls'><arg type='a(oa{sv})' direction='out'/></method>"
    " </interface>"
    "</node>";

static void emit(const char *iface, const char *signal, GVariant *args)
{
    GError *error = NULL;

    g_dbus_connection_emit_signal(fake_conn, NULL, MODEM, iface, signal, args, &error);
    g_assert_no_error(error);
    g_dbus_connection_flush_sync(fake_conn, NULL, &error);
    g_assert_no_error(error);
}

static void registered_changed(void)
{
    gboolean registered;

    g_mutex_lock(&lock);
    registered = fake.registered;
    g_mutex_unlock(&lock);
    emit(IMS_IFACE, "PropertyChanged",
         g_variant_new("(sv)", "Registered", g_variant_new_boolean(registered)));
}

static GVariant *ims_props(void)
{
    GVariantBuilder b;

    g_variant_builder_init(&b, G_VARIANT_TYPE("a{sv}"));
    g_variant_builder_add(&b, "{sv}", "Registered", g_variant_new_boolean(fake.registered));
    if (fake.wfc)
        g_variant_builder_add(&b, "{sv}", "WfcPreference", g_variant_new_string(fake.wfc));
    return g_variant_new("(a{sv})", &b);
}

static GVariant *calls(void)
{
    GVariantBuilder b;
    guint i;

    g_variant_builder_init(&b, G_VARIANT_TYPE("a(oa{sv})"));
    for (i = 0; i < fake.calls; i++) {
        g_autofree char *path = g_strdup_printf(MODEM "/voicecall%02u", i + 1);

        g_variant_builder_add(&b, "(o@a{sv})", path, g_variant_new("a{sv}", NULL));
    }
    return g_variant_new("(a(oa{sv}))", &b);
}

static void fake_method(GDBusConnection *c, const char *sender, const char *path,
                        const char *iface, const char *method, GVariant *params,
                        GDBusMethodInvocation *inv, gpointer data)
{
    GVariant *r = NULL;
    gboolean changed = FALSE;

    (void)c; (void)sender; (void)path; (void)params; (void)data;
    g_mutex_lock(&lock);
    if (!g_strcmp0(iface, "org.ofono.Manager")) {
        r = g_variant_new_parsed("([(objectpath '/hfp_0', {'Interfaces': <['org.ofono.Handsfree']>}),"
                                 "  (objectpath '" MODEM "', {'Interfaces': <['" VCM_IFACE "',"
                                 "   '" IMS_IFACE "']>})],)");
    } else if (!g_strcmp0(iface, VCM_IFACE)) {
        r = calls();
    } else if (!g_strcmp0(method, "GetProperties")) {
        fake.reads++;
        r = ims_props();
    } else {
        gboolean on = !g_strcmp0(method, "Register");

        if (on)
            fake.registers++;
        else
            fake.unregisters++;
        if (fake.refuse) {
            fake.refuse--;
            g_mutex_unlock(&lock);
            g_dbus_method_invocation_return_dbus_error(inv, "org.ofono.Error.Failed",
                                                       "Operation failed");
            return;
        }
        changed = fake.registered != on;
        fake.registered = on;
        r = g_variant_new("()");
    }
    g_mutex_unlock(&lock);
    g_dbus_method_invocation_return_value(inv, r);
    if (changed)
        registered_changed();
}

static const GDBusInterfaceVTable fake_vtable = { fake_method, NULL, NULL, { 0 } };

static gpointer fake_main(gpointer data)
{
    GMainContext *mc = g_main_context_new();
    GDBusNodeInfo *info = g_dbus_node_info_new_for_xml(fake_xml, NULL);
    const char *paths[] = { "/", MODEM, MODEM };
    GError *error = NULL;
    GVariant *r;

    (void)data;
    g_main_context_push_thread_default(mc);
    fake_conn = g_dbus_connection_new_for_address_sync(
        g_test_dbus_get_bus_address(test_bus),
        G_DBUS_CONNECTION_FLAGS_AUTHENTICATION_CLIENT |
        G_DBUS_CONNECTION_FLAGS_MESSAGE_BUS_CONNECTION, NULL, NULL, &error);
    g_assert_no_error(error);
    for (int j = 0; info->interfaces[j]; j++) {
        g_dbus_connection_register_object(fake_conn, paths[j], info->interfaces[j],
                                          &fake_vtable, NULL, NULL, &error);
        g_assert_no_error(error);
    }
    g_dbus_node_info_unref(info);
    r = g_dbus_connection_call_sync(fake_conn, "org.freedesktop.DBus", "/org/freedesktop/DBus",
                                    "org.freedesktop.DBus", "RequestName",
                                    g_variant_new("(su)", "org.ofono", 0),
                                    G_VARIANT_TYPE("(u)"), G_DBUS_CALL_FLAGS_NONE,
                                    -1, NULL, &error);
    g_assert_no_error(error);
    g_variant_unref(r);
    fake_loop = g_main_loop_new(mc, FALSE);
    g_mutex_lock(&lock);
    fake_ready = TRUE;
    g_cond_signal(&ready_cond);
    g_mutex_unlock(&lock);
    g_main_loop_run(fake_loop);
    g_main_loop_unref(fake_loop);
    g_dbus_connection_close_sync(fake_conn, NULL, NULL);
    g_object_unref(fake_conn);
    g_main_context_pop_thread_default(mc);
    g_main_context_unref(mc);
    return NULL;
}

/* the modem: registered or not, its preference, its calls; no signal */
static void set_modem(gboolean registered, const char *wfc, guint ncalls)
{
    g_mutex_lock(&lock);
    fake.registered = registered;
    g_free(fake.wfc);
    fake.wfc = g_strdup(wfc);
    fake.calls = ncalls;
    fake.registers = fake.unregisters = fake.refuse = 0;
    g_mutex_unlock(&lock);
}

static void set_wfc(const char *wfc)
{
    g_mutex_lock(&lock);
    g_free(fake.wfc);
    fake.wfc = g_strdup(wfc);
    g_mutex_unlock(&lock);
    emit(IMS_IFACE, "PropertyChanged",
         g_variant_new("(sv)", "WfcPreference", g_variant_new_string(wfc)));
}

static void set_calls(guint n)
{
    g_mutex_lock(&lock);
    fake.calls = n;
    g_mutex_unlock(&lock);
    if (n)
        emit(VCM_IFACE, "CallAdded",
             g_variant_new("(o@a{sv})", MODEM "/voicecall01", g_variant_new("a{sv}", NULL)));
    else
        emit(VCM_IFACE, "CallRemoved", g_variant_new("(o)", MODEM "/voicecall01"));
}

/* the modem's IMS on again by itself (modem restart) */
static void modem_registers(void)
{
    g_mutex_lock(&lock);
    fake.registered = TRUE;
    g_mutex_unlock(&lock);
    registered_changed();
}

static guint count(const guint *field)
{
    guint n;

    g_mutex_lock(&lock);
    n = *field;
    g_mutex_unlock(&lock);
    return n;
}

/* ------------------------------------------------------------ the client */

static guint changes;

static void changed(ImsModemIms *mims, gpointer data)
{
    (void)mims; (void)data;
    changes++;
}

static void run_until(gboolean (*cond)(guint), guint arg)
{
    /* long: under TSan on a loaded machine a round takes a while */
    gint64 end = g_get_monotonic_time() + (gint64)20 * G_USEC_PER_SEC;

    while (!cond(arg) && g_get_monotonic_time() < end)
        g_main_context_iteration(NULL, FALSE) || (g_usleep(1000), TRUE);
    g_assert_true(cond(arg));
}

/* the main loop run for ms */
static void spin(guint ms)
{
    gint64 end = g_get_monotonic_time() + (gint64)ms * 1000;

    while (g_get_monotonic_time() < end)
        g_main_context_iteration(NULL, FALSE) || (g_usleep(1000), TRUE);
}

static gboolean reads_reach(guint n) { return count(&fake.reads) >= n; }
static gboolean registers_reach(guint n) { return count(&fake.registers) >= n; }
static gboolean unregisters_reach(guint n) { return count(&fake.unregisters) >= n; }
static gboolean changes_reach(guint n) { return changes >= n; }

static ImsModemIms *mims_seen;

static gboolean registered_is(guint want)
{
    return ims_modem_ims_registered(mims_seen) == (gboolean)want;
}

static gboolean calls_is(guint want)
{
    return ims_modem_ims_calls(mims_seen) == (gboolean)want;
}

/* started and the modem read once */
static ImsModemIms *start(ImsWfc fallback)
{
    GError *error = NULL;
    GDBusConnection *bus = g_dbus_connection_new_for_address_sync(
        g_test_dbus_get_bus_address(test_bus),
        G_DBUS_CONNECTION_FLAGS_AUTHENTICATION_CLIENT |
        G_DBUS_CONNECTION_FLAGS_MESSAGE_BUS_CONNECTION, NULL, NULL, &error);
    ImsModemIms *mims;
    guint reads = count(&fake.reads);

    g_assert_no_error(error);
    changes = 0;
    mims = ims_modem_ims_new(bus, NULL, fallback, changed, NULL);
    g_object_unref(bus);
    mims_seen = mims;
    run_until(reads_reach, reads + 1);
    spin(100);
    return mims;
}

static void stop(ImsModemIms *mims)
{
    ims_modem_ims_free(mims);
    mims_seen = NULL;
    while (g_main_context_iteration(NULL, FALSE))
        ;
}

/* found and read: the first modem with the IMS interface */
static void test_reads(void)
{
    ImsModemIms *mims;

    set_modem(TRUE, NULL, 0);
    mims = start(IMS_WFC_WIFI);
    g_assert_true(ims_modem_ims_registered(mims));
    g_assert_false(ims_modem_ims_calls(mims));
    /* no WfcPreference: the fallback */
    g_assert_cmpint(ims_modem_ims_preference(mims), ==, IMS_WFC_WIFI);
    stop(mims);

    set_modem(FALSE, "cellular", 1);
    mims = start(IMS_WFC_WIFI);
    g_assert_false(ims_modem_ims_registered(mims));
    g_assert_true(ims_modem_ims_calls(mims));
    g_assert_cmpint(ims_modem_ims_preference(mims), ==, IMS_WFC_CELLULAR);
    stop(mims);

    /* "unknown" is none */
    set_modem(FALSE, "unknown", 0);
    mims = start(IMS_WFC_CELLULAR);
    g_assert_cmpint(ims_modem_ims_preference(mims), ==, IMS_WFC_CELLULAR);
    stop(mims);
}

/* off once, on once: asked only when it changes */
static void test_off_and_on(void)
{
    ImsModemIms *mims;

    set_modem(TRUE, NULL, 0);
    mims = start(IMS_WFC_WIFI);

    ims_modem_ims_set_wanted(mims, FALSE, FALSE);
    run_until(unregisters_reach, 1);
    run_until(registered_is, FALSE);
    ims_modem_ims_set_wanted(mims, FALSE, FALSE);
    ims_modem_ims_set_wanted(mims, FALSE, TRUE);
    spin(300);
    g_assert_cmpuint(count(&fake.unregisters), ==, 1);

    ims_modem_ims_set_wanted(mims, TRUE, FALSE);
    run_until(registers_reach, 1);
    run_until(registered_is, TRUE);
    ims_modem_ims_set_wanted(mims, TRUE, FALSE);
    spin(300);
    g_assert_cmpuint(count(&fake.registers), ==, 1);
    g_assert_cmpuint(count(&fake.unregisters), ==, 1);

    stop(mims);
}

/* at start-up it is asked to be on: an imsd that died may have left it off */
static void test_start_up(void)
{
    ImsModemIms *mims;

    set_modem(FALSE, NULL, 0);
    mims = start(IMS_WFC_WIFI);
    ims_modem_ims_set_wanted(mims, TRUE, FALSE);
    run_until(registers_reach, 1);
    run_until(registered_is, TRUE);
    stop(mims);
}

/* not off while the modem has a call: once it is over */
static void test_modem_call(void)
{
    ImsModemIms *mims;

    set_modem(TRUE, NULL, 1);
    mims = start(IMS_WFC_WIFI);

    ims_modem_ims_set_wanted(mims, FALSE, FALSE);
    spin(300);
    g_assert_cmpuint(count(&fake.unregisters), ==, 0);

    set_calls(0);
    run_until(unregisters_reach, 1);
    g_assert_cmpuint(changes, >=, 1);
    stop(mims);
}

/* not on while imsd has a call: once it is over */
static void test_imsd_call(void)
{
    ImsModemIms *mims;

    set_modem(FALSE, NULL, 0);
    mims = start(IMS_WFC_WIFI);
    ims_modem_ims_set_wanted(mims, FALSE, FALSE);
    run_until(unregisters_reach, 1);

    ims_modem_ims_set_wanted(mims, TRUE, TRUE);
    spin(300);
    g_assert_cmpuint(count(&fake.registers), ==, 0);

    ims_modem_ims_set_wanted(mims, TRUE, FALSE);
    run_until(registers_reach, 1);
    stop(mims);
}

/* told of a changed preference, calls or registration */
static void test_told(void)
{
    ImsModemIms *mims;

    set_modem(FALSE, NULL, 0);
    mims = start(IMS_WFC_WIFI);
    g_assert_cmpuint(changes, ==, 0);

    set_wfc("cellular");
    run_until(changes_reach, 1);
    g_assert_cmpint(ims_modem_ims_preference(mims), ==, IMS_WFC_CELLULAR);

    set_calls(1);
    run_until(changes_reach, 2);
    g_assert_true(ims_modem_ims_calls(mims));
    set_calls(0);
    run_until(calls_is, FALSE);

    modem_registers();
    run_until(registered_is, TRUE);
    g_assert_cmpuint(changes, ==, 4);

    /* the same again: nothing new */
    set_wfc("cellular");
    spin(300);
    g_assert_cmpuint(changes, ==, 4);
    stop(mims);
}

/* refused: asked again in the next round */
static void test_refused(void)
{
    ImsModemIms *mims;

    set_modem(TRUE, NULL, 0);
    g_mutex_lock(&lock);
    fake.refuse = 1;
    g_mutex_unlock(&lock);
    mims = start(IMS_WFC_WIFI);

    ims_modem_ims_set_wanted(mims, FALSE, FALSE);
    run_until(unregisters_reach, 1);
    spin(100);
    g_assert_true(ims_modem_ims_registered(mims));
    /* MODEM_IMS_RETRY_S is 1 here, MODEM_IMS_POLL_S 60: the retry's */
    run_until(unregisters_reach, 2);
    run_until(registered_is, FALSE);
    stop(mims);
}

/* switched off, then on again by itself: off again */
static void test_on_again(void)
{
    ImsModemIms *mims;

    set_modem(TRUE, NULL, 0);
    mims = start(IMS_WFC_WIFI);
    ims_modem_ims_set_wanted(mims, FALSE, FALSE);
    run_until(unregisters_reach, 1);
    run_until(registered_is, FALSE);

    modem_registers();
    run_until(unregisters_reach, 2);
    stop(mims);
}

/* stopping: back on if imsd switched it off, else left alone */
static void test_restore(void)
{
    ImsModemIms *mims;

    set_modem(TRUE, NULL, 0);
    mims = start(IMS_WFC_WIFI);
    ims_modem_ims_set_wanted(mims, TRUE, FALSE);
    run_until(registers_reach, 1);
    ims_modem_ims_restore(mims);
    g_assert_cmpuint(count(&fake.registers), ==, 1);
    stop(mims);

    set_modem(TRUE, NULL, 0);
    mims = start(IMS_WFC_WIFI);
    ims_modem_ims_set_wanted(mims, FALSE, FALSE);
    run_until(unregisters_reach, 1);
    ims_modem_ims_restore(mims);
    g_assert_cmpuint(count(&fake.registers), ==, 1);
    g_mutex_lock(&lock);
    g_assert_true(fake.registered);
    g_mutex_unlock(&lock);
    stop(mims);

    /* never started: nothing */
    ims_modem_ims_restore(NULL);
    ims_modem_ims_set_wanted(NULL, FALSE, FALSE);
    g_assert_false(ims_modem_ims_registered(NULL));
    g_assert_false(ims_modem_ims_calls(NULL));
}

int main(int argc, char **argv)
{
    int r;

    g_test_init(&argc, &argv, NULL);
    test_bus = g_test_dbus_new(G_TEST_DBUS_NONE);
    g_test_dbus_up(test_bus);
    fake_thread = g_thread_new("fake-ofono", fake_main, NULL);
    g_mutex_lock(&lock);
    while (!fake_ready)
        g_cond_wait(&ready_cond, &lock);
    g_mutex_unlock(&lock);

    g_test_add_func("/modemims/wfc-parse", test_wfc_parse);
    g_test_add_func("/modemims/wanted", test_wanted);
    g_test_add_func("/modemims/switch-now", test_switch_now);
    g_test_add_func("/modemims/hold", test_hold);
    g_test_add_func("/modemims/reads", test_reads);
    g_test_add_func("/modemims/off-and-on", test_off_and_on);
    g_test_add_func("/modemims/start-up", test_start_up);
    g_test_add_func("/modemims/modem-call", test_modem_call);
    g_test_add_func("/modemims/imsd-call", test_imsd_call);
    g_test_add_func("/modemims/told", test_told);
    g_test_add_func("/modemims/refused", test_refused);
    g_test_add_func("/modemims/on-again", test_on_again);
    g_test_add_func("/modemims/restore", test_restore);
    r = g_test_run();

    g_main_loop_quit(fake_loop);
    g_thread_join(fake_thread);
    g_test_dbus_down(test_bus);
    g_object_unref(test_bus);
    g_free(fake.wfc);
    return r;
}
