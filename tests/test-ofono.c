/*
 * The SIM through oFono (ofono.c) against a fake oFono on a private bus:
 * which modem is used, and which oFono changes count as the modem or its
 * SIM becoming usable
 *
 * Copyright (C) 2026 Herman van Hazendonk <github.com@herrie.org>
 * SPDX-License-Identifier: Apache-2.0
 */
#include "imsd.h"

#include <string.h>

/* ------------------------------------------------------- the fake oFono */

typedef struct {
    const char *path;
    gboolean powered;
    gboolean online;
    gboolean present;
    const char *imsi;              /* NULL: not read yet */
    const char *mcc;               /* NULL: not read yet */
    const char *mnc;               /* NULL: not read yet */
} FakeModem;

/* /ril_0's card: an ISIM, and what oFono has read of it so far */
typedef struct {
    gboolean present;
    const char *impi, *domain, *impu;
} FakeIsim;

static FakeIsim isim_card;         /* under lock */

#define MAX_MODEMS 2

static GMutex lock;                /* the modems: the fake runs in its own thread */
static FakeModem modems[MAX_MODEMS];
static int n_modems;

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
    " <interface name='org.ofono.Modem'>"
    "  <method name='GetProperties'><arg type='a{sv}' direction='out'/></method>"
    " </interface>"
    " <interface name='org.ofono.SimManager'>"
    "  <method name='GetProperties'><arg type='a{sv}' direction='out'/></method>"
    " </interface>"
    " <interface name='org.ofono.SimAuthentication'>"
    "  <method name='GetApplications'><arg type='a{oa{sv}}' direction='out'/></method>"
    " </interface>"
    " <interface name='org.ofono.USimApplication'>"
    "  <method name='UmtsAuthenticate'><arg type='ay' direction='in'/>"
    "   <arg type='ay' direction='in'/><arg type='a{say}' direction='out'/></method>"
    " </interface>"
    " <interface name='org.ofono.ISimApplication'>"
    "  <method name='ImsAuthenticate'><arg type='ay' direction='in'/>"
    "   <arg type='ay' direction='in'/><arg type='a{say}' direction='out'/></method>"
    " </interface>"
    "</node>";

static const char *aka_error;      /* UmtsAuthenticate's error, NULL: answered */
static const char *isim_error;     /* ImsAuthenticate's error, NULL: answered */
static guint usim_akas, isim_akas; /* the calls each got */

static const FakeModem *modem_at(const char *path)
{
    for (int i = 0; i < n_modems; i++)
        if (!g_strcmp0(modems[i].path, path))
            return &modems[i];
    return NULL;
}

static GVariant *get_modems(void)
{
    GVariantBuilder b;

    g_variant_builder_init(&b, G_VARIANT_TYPE("a(oa{sv})"));
    for (int i = 0; i < n_modems; i++) {
        GVariantBuilder p;

        g_variant_builder_init(&p, G_VARIANT_TYPE("a{sv}"));
        g_variant_builder_add(&p, "{sv}", "Powered", g_variant_new_boolean(modems[i].powered));
        g_variant_builder_add(&p, "{sv}", "Online", g_variant_new_boolean(modems[i].online));
        g_variant_builder_add(&b, "(o@a{sv})", modems[i].path, g_variant_builder_end(&p));
    }
    return g_variant_new("(a(oa{sv}))", &b);
}

static GVariant *sim_props(const FakeModem *m)
{
    GVariantBuilder p;

    g_variant_builder_init(&p, G_VARIANT_TYPE("a{sv}"));
    g_variant_builder_add(&p, "{sv}", "Present", g_variant_new_boolean(m->present));
    /* as told, even what oFono would not say, so each check is seen */
    if (m->imsi)
        g_variant_builder_add(&p, "{sv}", "SubscriberIdentity", g_variant_new_string(m->imsi));
    if (m->mcc)
        g_variant_builder_add(&p, "{sv}", "MobileCountryCode", g_variant_new_string(m->mcc));
    if (m->mnc)
        g_variant_builder_add(&p, "{sv}", "MobileNetworkCode", g_variant_new_string(m->mnc));
    if (isim_card.present && !g_strcmp0(m->path, "/ril_0")) {
        const FakeIsim *c = &isim_card;

        if (c->impi)
            g_variant_builder_add(&p, "{sv}", "ImsPrivateIdentity", g_variant_new_string(c->impi));
        if (c->domain)
            g_variant_builder_add(&p, "{sv}", "ImsHomeDomain", g_variant_new_string(c->domain));
    }
    if (isim_card.present && !g_strcmp0(m->path, "/ril_0") && isim_card.impu) {
        const char *impus[] = { isim_card.impu, NULL };

        g_variant_builder_add(&p, "{sv}", "ImsPublicIdentities", g_variant_new_strv(impus, -1));
    }
    return g_variant_new("(a{sv})", &p);
}

static GVariant *modem_props(void)
{
    GVariantBuilder p;

    g_variant_builder_init(&p, G_VARIANT_TYPE("a{sv}"));
    g_variant_builder_add(&p, "{sv}", "Serial", g_variant_new_string("356938035643809"));
    return g_variant_new("(a{sv})", &p);
}

static GVariant *applications(const FakeModem *m)
{
    GVariantBuilder b, p;
    g_autofree char *app = g_strdup_printf("%s/usim", m->path);

    g_variant_builder_init(&b, G_VARIANT_TYPE("a{oa{sv}}"));
    g_variant_builder_init(&p, G_VARIANT_TYPE("a{sv}"));
    g_variant_builder_add(&p, "{sv}", "Type", g_variant_new_string("Umts"));
    g_variant_builder_add(&b, "{o@a{sv}}", app, g_variant_builder_end(&p));
    if (isim_card.present && !g_strcmp0(m->path, "/ril_0")) {
        g_autofree char *isim = g_strdup_printf("%s/isim", m->path);

        g_variant_builder_init(&p, G_VARIANT_TYPE("a{sv}"));
        g_variant_builder_add(&p, "{sv}", "Type", g_variant_new_string("Ims"));
        g_variant_builder_add(&b, "{o@a{sv}}", isim, g_variant_builder_end(&p));
    }
    return g_variant_new("(a{oa{sv}})", &b);
}

static GVariant *aka_answer(void)
{
    static const guint8 res[8] = { 1, 2, 3, 4, 5, 6, 7, 8 }, key[16] = { 9 };
    GVariantBuilder b;

    g_variant_builder_init(&b, G_VARIANT_TYPE("a{say}"));
    g_variant_builder_add(&b, "{s@ay}", "RES",
                          g_variant_new_fixed_array(G_VARIANT_TYPE_BYTE, res, 8, 1));
    g_variant_builder_add(&b, "{s@ay}", "CK",
                          g_variant_new_fixed_array(G_VARIANT_TYPE_BYTE, key, 16, 1));
    g_variant_builder_add(&b, "{s@ay}", "IK",
                          g_variant_new_fixed_array(G_VARIANT_TYPE_BYTE, key, 16, 1));
    return g_variant_new("(a{say})", &b);
}

static void fake_method(GDBusConnection *c, const char *sender, const char *path,
                        const char *iface, const char *method, GVariant *params,
                        GDBusMethodInvocation *inv, gpointer data)
{
    const FakeModem *m;
    GVariant *r = NULL;

    (void)c; (void)sender; (void)method; (void)params; (void)data;
    g_mutex_lock(&lock);
    m = modem_at(path);
    if (!g_strcmp0(iface, "org.ofono.Manager"))
        r = get_modems();
    else if (m && !g_strcmp0(iface, "org.ofono.SimManager"))
        r = sim_props(m);
    else if (m && !g_strcmp0(iface, "org.ofono.Modem"))
        r = modem_props();
    else if (m && !g_strcmp0(iface, "org.ofono.SimAuthentication"))
        r = applications(m);
    else if (!g_strcmp0(iface, "org.ofono.USimApplication") ||
             !g_strcmp0(iface, "org.ofono.ISimApplication")) {
        gboolean isim = !g_strcmp0(iface, "org.ofono.ISimApplication");
        const char *name = isim ? isim_error : aka_error;

        if (isim)
            isim_akas++;
        else
            usim_akas++;
        if (name) {
            g_mutex_unlock(&lock);
            g_dbus_method_invocation_return_dbus_error(inv, name, "the SIM said no");
            return;
        }
        r = aka_answer();
    }
    g_mutex_unlock(&lock);
    if (r)
        g_dbus_method_invocation_return_value(inv, r);
    else
        g_dbus_method_invocation_return_dbus_error(inv, "org.ofono.Error.Failed",
                                                   "no such modem");
}

static const GDBusInterfaceVTable fake_vtable = { fake_method, NULL, NULL, { 0 } };

static gpointer fake_main(gpointer data)
{
    GMainContext *ctx = g_main_context_new();
    GDBusNodeInfo *info = g_dbus_node_info_new_for_xml(fake_xml, NULL);
    const char *paths[] = { "/", "/ril_0", "/ril_1" };
    GError *error = NULL;
    GVariant *r;

    (void)data;
    g_main_context_push_thread_default(ctx);
    fake_conn = g_dbus_connection_new_for_address_sync(
        g_test_dbus_get_bus_address(test_bus),
        G_DBUS_CONNECTION_FLAGS_AUTHENTICATION_CLIENT |
        G_DBUS_CONNECTION_FLAGS_MESSAGE_BUS_CONNECTION, NULL, NULL, &error);
    g_assert_no_error(error);
    for (gsize i = 0; i < G_N_ELEMENTS(paths); i++)
        for (int j = 0; info->interfaces[j]; j++) {
            /* the Manager is on /, the USIM on its own, the rest on the modems */
            if ((i == 0) != (j == 0) ||
                !g_strcmp0(info->interfaces[j]->name, "org.ofono.USimApplication") ||
                !g_strcmp0(info->interfaces[j]->name, "org.ofono.ISimApplication"))
                continue;
            g_dbus_connection_register_object(fake_conn, paths[i], info->interfaces[j],
                                              &fake_vtable, NULL, NULL, &error);
            g_assert_no_error(error);
        }
    g_dbus_connection_register_object(fake_conn, "/ril_0/usim",
                                      g_dbus_node_info_lookup_interface(info,
                                          "org.ofono.USimApplication"),
                                      &fake_vtable, NULL, NULL, &error);
    g_assert_no_error(error);
    g_dbus_connection_register_object(fake_conn, "/ril_0/isim",
                                      g_dbus_node_info_lookup_interface(info,
                                          "org.ofono.ISimApplication"),
                                      &fake_vtable, NULL, NULL, &error);
    g_assert_no_error(error);
    g_dbus_node_info_unref(info);
    r = g_dbus_connection_call_sync(fake_conn, "org.freedesktop.DBus", "/org/freedesktop/DBus",
                                    "org.freedesktop.DBus", "RequestName",
                                    g_variant_new("(su)", "org.ofono", 0),
                                    G_VARIANT_TYPE("(u)"), G_DBUS_CALL_FLAGS_NONE,
                                    -1, NULL, &error);
    g_assert_no_error(error);
    g_variant_unref(r);
    fake_loop = g_main_loop_new(ctx, FALSE);
    g_mutex_lock(&lock);
    fake_ready = TRUE;
    g_cond_signal(&ready_cond);
    g_mutex_unlock(&lock);
    g_main_loop_run(fake_loop);
    g_main_loop_unref(fake_loop);
    g_dbus_connection_close_sync(fake_conn, NULL, NULL);
    g_object_unref(fake_conn);
    g_main_context_pop_thread_default(ctx);
    g_main_context_unref(ctx);
    return NULL;
}

static void set_modems(const FakeModem *m, int n)
{
    g_mutex_lock(&lock);
    memcpy(modems, m, (gsize)n * sizeof(*m));
    n_modems = n;
    g_mutex_unlock(&lock);
}

static void set_isim(gboolean present, const char *impi, const char *domain, const char *impu)
{
    g_mutex_lock(&lock);
    isim_card.present = present;
    isim_card.impi = impi;
    isim_card.domain = domain;
    isim_card.impu = impu;
    g_mutex_unlock(&lock);
}

/* a PropertyChanged from oFono */
static void emit(const char *path, const char *iface, const char *name, GVariant *value)
{
    GError *error = NULL;

    g_dbus_connection_emit_signal(fake_conn, NULL, path, iface, "PropertyChanged",
                                  g_variant_new("(sv)", name, value), &error);
    g_assert_no_error(error);
    g_dbus_connection_flush_sync(fake_conn, NULL, &error);
    g_assert_no_error(error);
}

static GDBusConnection *client(void)
{
    GError *error = NULL;
    GDBusConnection *c = g_dbus_connection_new_for_address_sync(
        g_test_dbus_get_bus_address(test_bus),
        G_DBUS_CONNECTION_FLAGS_AUTHENTICATION_CLIENT |
        G_DBUS_CONNECTION_FLAGS_MESSAGE_BUS_CONNECTION, NULL, NULL, &error);

    g_assert_no_error(error);
    return c;
}

/* --------------------------------------------------------- modem choice */

static void test_online_modem(void)
{
    const FakeModem m[] = { { "/ril_0", TRUE, TRUE, TRUE, "001010123456789", "001", "01" } };
    GDBusConnection *bus = client();
    GError *error = NULL;
    ImsSim *sim;

    set_modems(m, 1);
    sim = ims_sim_read(bus, NULL, &error);
    g_assert_no_error(error);
    g_assert_cmpstr(sim->modem, ==, "/ril_0");
    g_assert_cmpstr(sim->imsi, ==, "001010123456789");
    g_assert_cmpstr(sim->usim, ==, "/ril_0/usim");
    ims_sim_free(sim);
    g_object_unref(bus);
}

/* airplane mode: the radio is off, the SIM still answers */
static void test_airplane_modem(void)
{
    const FakeModem m[] = { { "/ril_0", TRUE, FALSE, TRUE, "001010123456789", "001", "01" } };
    GDBusConnection *bus = client();
    GError *error = NULL;
    ImsSim *sim;

    set_modems(m, 1);
    sim = ims_sim_read(bus, NULL, &error);
    g_assert_no_error(error);
    g_assert_cmpstr(sim->modem, ==, "/ril_0");
    g_assert_cmpstr(sim->mnc, ==, "01");
    ims_sim_free(sim);
    g_object_unref(bus);
}

/* the first powered modem with a ready SIM, as luneos-vowifi picks it */
static void test_skips_unusable(void)
{
    const FakeModem off[] = {
        { "/ril_0", FALSE, FALSE, TRUE, "001010123456789", "001", "01" },   /* not powered */
        { "/ril_1", TRUE, FALSE, TRUE, "001010987654321", "001", "01" },
    };
    const FakeModem nosim[] = {
        { "/ril_0", TRUE, TRUE, FALSE, NULL, NULL, NULL },             /* no SIM */
        { "/ril_1", TRUE, FALSE, TRUE, "001010987654321", "001", "01" },
    };
    const FakeModem unread[] = {
        { "/ril_0", TRUE, TRUE, TRUE, NULL, NULL, NULL },              /* SIM not read */
        { "/ril_1", TRUE, TRUE, TRUE, "001010987654321", "001", "01" },
    };
    const FakeModem gone[] = {
        { "/ril_0", TRUE, TRUE, FALSE, "001010123456789", "001", "01" }, /* Present false */
        { "/ril_1", TRUE, TRUE, TRUE, "001010987654321", "001", "01" },
    };
    const FakeModem no_imsi[] = {
        { "/ril_0", TRUE, TRUE, TRUE, NULL, "001", "01" },             /* IMSI not yet */
        { "/ril_1", TRUE, TRUE, TRUE, "001010987654321", "001", "01" },
    };
    const FakeModem no_mcc[] = {
        { "/ril_0", TRUE, TRUE, TRUE, "001010123456789", NULL, "01" },  /* MCC not yet */
        { "/ril_1", TRUE, TRUE, TRUE, "001010987654321", "001", "01" },
    };
    const FakeModem no_mnc[] = {
        { "/ril_0", TRUE, TRUE, TRUE, "001010123456789", "001", NULL }, /* MNC not yet */
        { "/ril_1", TRUE, TRUE, TRUE, "001010987654321", "001", "01" },
    };
    const FakeModem *sets[] = { off, nosim, unread, gone, no_imsi, no_mcc, no_mnc };
    GDBusConnection *bus = client();

    for (gsize i = 0; i < G_N_ELEMENTS(sets); i++) {
        GError *error = NULL;
        ImsSim *sim;

        set_modems(sets[i], 2);
        sim = ims_sim_read(bus, NULL, &error);
        g_assert_no_error(error);
        g_assert_cmpstr(sim->modem, ==, "/ril_1");
        g_assert_cmpstr(sim->imsi, ==, "001010987654321");
        ims_sim_free(sim);
    }
    g_object_unref(bus);
}

static void test_no_usable_modem(void)
{
    const FakeModem m[] = {
        { "/ril_0", FALSE, FALSE, TRUE, "001010123456789", "001", "01" },
        { "/ril_1", TRUE, TRUE, FALSE, NULL, NULL, NULL },
    };
    GDBusConnection *bus = client();
    GError *error = NULL;

    set_modems(m, 2);
    g_assert_null(ims_sim_read(bus, NULL, &error));
    g_assert_error(error, G_IO_ERROR, G_IO_ERROR_NOT_FOUND);
    g_assert_cmpstr(error->message, ==, "no powered modem with a ready SIM");
    g_clear_error(&error);

    set_modems(m, 0);
    g_assert_null(ims_sim_read(bus, NULL, &error));
    g_assert_error(error, G_IO_ERROR, G_IO_ERROR_NOT_FOUND);
    g_clear_error(&error);
    g_object_unref(bus);
}

/* -------------------------------------------------------------- changes */

static void test_change_usable(void)
{
    const char *with_auth[] = { "org.ofono.SimManager", "org.ofono.SimAuthentication", NULL };
    const char *without[] = { "org.ofono.SimManager", NULL };
    const char *impus[] = { "sip:u@ims.example", NULL };
    const char *none[] = { NULL };
    struct {
        const char *iface, *name;
        GVariant *value;
        gboolean usable;
    } c[] = {
        { "org.ofono.Modem", "Powered", g_variant_new_boolean(TRUE), TRUE },
        { "org.ofono.Modem", "Powered", g_variant_new_boolean(FALSE), FALSE },
        { "org.ofono.Modem", "Online", g_variant_new_boolean(TRUE), TRUE },
        { "org.ofono.Modem", "Online", g_variant_new_boolean(FALSE), FALSE },
        { "org.ofono.Modem", "Online", g_variant_new_string("true"), FALSE },
        { "org.ofono.Modem", "Interfaces", g_variant_new_strv(with_auth, -1), TRUE },
        { "org.ofono.Modem", "Interfaces", g_variant_new_strv(without, -1), FALSE },
        { "org.ofono.Modem", "Interfaces", g_variant_new_string("org.ofono.SimAuthentication"), FALSE },
        { "org.ofono.Modem", "Lockdown", g_variant_new_boolean(TRUE), FALSE },
        { "org.ofono.SimManager", "Present", g_variant_new_boolean(TRUE), TRUE },
        { "org.ofono.SimManager", "Present", g_variant_new_boolean(FALSE), FALSE },
        { "org.ofono.SimManager", "SubscriberIdentity", g_variant_new_string("001010123456789"), TRUE },
        { "org.ofono.SimManager", "SubscriberIdentity", g_variant_new_string(""), FALSE },
        { "org.ofono.SimManager", "SubscriberIdentity", g_variant_new_boolean(TRUE), FALSE },
        { "org.ofono.SimManager", "Powered", g_variant_new_boolean(TRUE), FALSE },
        /* the ISIM's identities, as oFono reads them after the SIM */
        { "org.ofono.SimManager", "ImsPrivateIdentity", g_variant_new_string("u@ims.example"), TRUE },
        { "org.ofono.SimManager", "ImsPrivateIdentity", g_variant_new_string(""), FALSE },
        { "org.ofono.SimManager", "ImsHomeDomain", g_variant_new_string("ims.example"), TRUE },
        { "org.ofono.SimManager", "ImsPublicIdentities", g_variant_new_strv(impus, -1), TRUE },
        { "org.ofono.SimManager", "ImsPublicIdentities", g_variant_new_strv(none, 0), FALSE },
        { "org.ofono.SimManager", "ImsPublicIdentities", g_variant_new_string("sip:u@ims.example"), FALSE },
        { "org.ofono.NetworkRegistration", "Strength", g_variant_new_byte(80), FALSE },
        { "org.ofono.NetworkRegistration", "Online", g_variant_new_boolean(TRUE), FALSE },
    };

    for (gsize i = 0; i < G_N_ELEMENTS(c); i++) {
        g_variant_ref_sink(c[i].value);
        if (ims_modem_change_usable(c[i].iface, c[i].name, c[i].value) != c[i].usable)
            g_error("case %" G_GSIZE_FORMAT ": %s %s", i, c[i].iface, c[i].name);
        g_variant_unref(c[i].value);
    }
    g_assert_false(ims_modem_change_usable(NULL, "Online", NULL));
}

static guint kicks;
static gboolean synced;

static void kicked(gpointer data)
{
    (void)data;
    kicks++;
}

static void sync_seen(GDBusConnection *c, const char *sender, const char *path,
                      const char *iface, const char *signal, GVariant *params,
                      gpointer data)
{
    (void)c; (void)sender; (void)path; (void)iface; (void)signal; (void)params;
    (void)data;
    synced = TRUE;
}

static gboolean timed_out(gpointer data)
{
    *(gboolean *)data = TRUE;
    return G_SOURCE_REMOVE;
}

/* one round trip to the bus: match rules added before it are in place */
static void bus_round_trip(GDBusConnection *bus)
{
    GVariant *r = g_dbus_connection_call_sync(bus, "org.freedesktop.DBus",
                                              "/org/freedesktop/DBus",
                                              "org.freedesktop.DBus", "GetId",
                                              NULL, NULL, G_DBUS_CALL_FLAGS_NONE,
                                              -1, NULL, NULL);

    g_assert_nonnull(r);
    g_variant_unref(r);
}

/* every signal oFono sent so far has been handled: the fake's signals
 * arrive in order, so once a last marker signal is in, so are they */
static void sync_signals(void)
{
    gboolean late = FALSE;
    guint id = g_timeout_add_seconds(5, timed_out, &late);

    synced = FALSE;
    emit("/", "org.example.Test", "Sync", g_variant_new_boolean(TRUE));
    while (!late && !synced)
        g_main_context_iteration(NULL, TRUE);
    g_assert_false(late);
    g_source_remove(id);
}

/* the signals that count reach the function; the others do not */
static void test_watch(void)
{
    GDBusConnection *bus = client();
    guint sync_id = g_dbus_connection_signal_subscribe(bus, "org.ofono", "org.example.Test",
                                                       "PropertyChanged", "/", NULL,
                                                       G_DBUS_SIGNAL_FLAGS_NONE,
                                                       sync_seen, NULL, NULL);
    ImsModemWatch *w = ims_modem_watch_new(bus, "/ril_0", kicked, NULL);
    ImsModemWatch *any;

    kicks = 0;
    bus_round_trip(bus);

    emit("/ril_0", "org.ofono.Modem", "Powered", g_variant_new_boolean(TRUE));
    sync_signals();
    g_assert_cmpuint(kicks, ==, 1);
    emit("/ril_0", "org.ofono.Modem", "Online", g_variant_new_boolean(FALSE));
    emit("/ril_1", "org.ofono.Modem", "Online", g_variant_new_boolean(TRUE));      /* not ours */
    emit("/ril_1", "org.ofono.SimManager", "Present", g_variant_new_boolean(TRUE)); /* not ours */
    emit("/ril_0", "org.ofono.NetworkRegistration", "Strength", g_variant_new_byte(80));
    sync_signals();
    g_assert_cmpuint(kicks, ==, 1);
    emit("/ril_0", "org.ofono.SimManager", "Present", g_variant_new_boolean(TRUE));
    sync_signals();
    g_assert_cmpuint(kicks, ==, 2);
    emit("/ril_0", "org.ofono.SimManager", "SubscriberIdentity",
         g_variant_new_string("001010123456789"));
    emit("/ril_0", "org.ofono.Modem", "Online", g_variant_new_boolean(TRUE));
    sync_signals();
    g_assert_cmpuint(kicks, ==, 4);

    /* freed: no more calls from it; a watch on any modem sees both */
    ims_modem_watch_free(w);
    any = ims_modem_watch_new(bus, NULL, kicked, NULL);
    bus_round_trip(bus);
    emit("/ril_1", "org.ofono.Modem", "Online", g_variant_new_boolean(TRUE));
    emit("/ril_0", "org.ofono.Modem", "Online", g_variant_new_boolean(TRUE));
    emit("/ril_0", "org.ofono.SimManager", "Present", g_variant_new_boolean(TRUE));
    sync_signals();
    g_assert_cmpuint(kicks, ==, 7);

    ims_modem_watch_free(any);
    ims_modem_watch_free(NULL);
    emit("/ril_0", "org.ofono.Modem", "Online", g_variant_new_boolean(TRUE));
    sync_signals();
    g_assert_cmpuint(kicks, ==, 7);
    g_dbus_connection_signal_unsubscribe(bus, sync_id);
    g_object_unref(bus);
}

/* AKA through the USIM: answered, refused, and busy with another
 * (luneos-vowifi's EAP-AKA), which the registration retries soon */
typedef struct {
    gboolean done;
    ImsAkaResult result;
    gboolean busy;
    gsize res_len;
} AkaSeen;

static void aka_seen(const ImsAka *aka, gpointer data)
{
    AkaSeen *seen = data;

    seen->done = TRUE;
    seen->result = aka->result;
    seen->busy = aka->busy;
    seen->res_len = aka->res_len;
}

static void aka_once(GDBusConnection *bus, const ImsSim *sim, const char *error, AkaSeen *seen)
{
    const guint8 rnd[16] = { 0 }, autn[16] = { 0 };

    g_mutex_lock(&lock);
    aka_error = error;
    g_mutex_unlock(&lock);
    memset(seen, 0, sizeof(*seen));
    ims_sim_aka(bus, sim, rnd, autn, aka_seen, seen);
    while (!seen->done)
        g_main_context_iteration(NULL, TRUE);
}

static void test_aka(void)
{
    const FakeModem m[] = { { "/ril_0", TRUE, TRUE, TRUE, "001010123456789", "001", "01" } };
    GDBusConnection *bus = client();
    GError *error = NULL;
    ImsSim *sim;
    AkaSeen seen;

    set_modems(m, 1);
    sim = ims_sim_read(bus, NULL, &error);
    g_assert_no_error(error);
    aka_once(bus, sim, NULL, &seen);
    g_assert_cmpint(seen.result, ==, IMS_AKA_OK);
    g_assert_cmpuint(seen.res_len, ==, 8);
    g_assert_false(seen.busy);
    aka_once(bus, sim, "org.ofono.Error.InProgress", &seen);
    g_assert_cmpint(seen.result, ==, IMS_AKA_FAILED);
    g_assert_true(seen.busy);
    aka_once(bus, sim, "org.ofono.Error.Failed", &seen);
    g_assert_cmpint(seen.result, ==, IMS_AKA_FAILED);
    g_assert_false(seen.busy);
    ims_sim_free(sim);
    g_object_unref(bus);
}

/* the ISIM: its identities used only once all three are read; until then
 * pending (the registration waits a while, then drops the ISIM) */
static void test_isim_identities(void)
{
    const FakeModem m[] = { { "/ril_0", TRUE, TRUE, TRUE, "001010123456789", "001", "01" } };
    GDBusConnection *bus = client();
    GError *error = NULL;
    ImsSim *sim;

    /* EF_IMPU not read (yet) */
    set_modems(m, 1);
    set_isim(TRUE, "u@ims.example", "ims.example", NULL);
    sim = ims_sim_read(bus, NULL, &error);
    g_assert_no_error(error);
    g_assert_cmpstr(sim->isim, ==, "/ril_0/isim");
    g_assert_true(sim->isim_pending);
    /* dropped: as a card without an ISIM */
    ims_sim_drop_isim(sim);
    g_assert_false(sim->isim_pending);
    g_assert_null(sim->isim);
    g_assert_null(sim->impi);
    g_assert_null(sim->domain);
    g_assert_cmpstr(sim->usim, ==, "/ril_0/usim");
    ims_sim_free(sim);

    /* all three in */
    set_isim(TRUE, "u@ims.example", "ims.example", "sip:u@ims.example");
    sim = ims_sim_read(bus, NULL, &error);
    g_assert_no_error(error);
    g_assert_false(sim->isim_pending);
    g_assert_cmpstr(sim->impi, ==, "u@ims.example");
    g_assert_cmpstr(sim->domain, ==, "ims.example");
    g_assert_cmpstr(sim->impu, ==, "sip:u@ims.example");
    ims_sim_free(sim);

    /* no ISIM: never pending */
    set_isim(FALSE, NULL, NULL, NULL);
    sim = ims_sim_read(bus, NULL, &error);
    g_assert_no_error(error);
    g_assert_false(sim->isim_pending);
    g_assert_null(sim->isim);
    ims_sim_free(sim);
    g_object_unref(bus);
}

static void count_reset(const char *isim_err)
{
    g_mutex_lock(&lock);
    usim_akas = isim_akas = 0;
    isim_error = isim_err;
    g_mutex_unlock(&lock);
}

/* IMS AKA on the ISIM; the USIM when the ISIM cannot (no ISimApplication,
 * the card refusing); not when it is only busy */
static void test_isim_aka(void)
{
    const FakeModem m[] = { { "/ril_0", TRUE, TRUE, TRUE, "001010123456789", "001", "01" } };
    GDBusConnection *bus = client();
    GError *error = NULL;
    ImsSim *sim;
    AkaSeen seen;

    set_modems(m, 1);
    set_isim(TRUE, "u@ims.example", "ims.example", "sip:u@ims.example");
    sim = ims_sim_read(bus, NULL, &error);
    g_assert_no_error(error);

    count_reset(NULL);
    aka_once(bus, sim, NULL, &seen);
    g_assert_cmpint(seen.result, ==, IMS_AKA_OK);
    g_assert_cmpuint(isim_akas, ==, 1);
    g_assert_cmpuint(usim_akas, ==, 0);

    count_reset("org.freedesktop.DBus.Error.UnknownMethod");
    aka_once(bus, sim, NULL, &seen);
    g_assert_cmpint(seen.result, ==, IMS_AKA_OK);
    g_assert_cmpuint(isim_akas, ==, 1);
    g_assert_cmpuint(usim_akas, ==, 1);

    count_reset("org.ofono.Error.Failed");
    aka_once(bus, sim, "org.ofono.Error.Failed", &seen);
    g_assert_cmpint(seen.result, ==, IMS_AKA_FAILED);
    g_assert_false(seen.busy);
    g_assert_cmpuint(usim_akas, ==, 1);

    count_reset("org.ofono.Error.InProgress");
    aka_once(bus, sim, NULL, &seen);
    g_assert_cmpint(seen.result, ==, IMS_AKA_FAILED);
    g_assert_true(seen.busy);
    g_assert_cmpuint(usim_akas, ==, 0);

    count_reset(NULL);
    set_isim(FALSE, NULL, NULL, NULL);
    ims_sim_free(sim);
    g_object_unref(bus);
}

int main(int argc, char **argv)
{
    int rc;

    g_test_init(&argc, &argv, NULL);
    test_bus = g_test_dbus_new(G_TEST_DBUS_NONE);
    g_test_dbus_up(test_bus);
    fake_thread = g_thread_new("fake-ofono", fake_main, NULL);
    g_mutex_lock(&lock);
    while (!fake_ready)
        g_cond_wait(&ready_cond, &lock);
    g_mutex_unlock(&lock);

    g_test_add_func("/ofono/online-modem", test_online_modem);
    g_test_add_func("/ofono/airplane-modem", test_airplane_modem);
    g_test_add_func("/ofono/skips-unusable", test_skips_unusable);
    g_test_add_func("/ofono/no-usable-modem", test_no_usable_modem);
    g_test_add_func("/ofono/change-usable", test_change_usable);
    g_test_add_func("/ofono/watch", test_watch);
    g_test_add_func("/ofono/aka", test_aka);
    g_test_add_func("/ofono/isim-identities", test_isim_identities);
    g_test_add_func("/ofono/isim-aka", test_isim_aka);
    rc = g_test_run();

    g_main_loop_quit(fake_loop);
    g_thread_join(fake_thread);
    g_test_dbus_down(test_bus);
    g_object_unref(test_bus);
    return rc;
}
