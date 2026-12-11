/*
 * The LTE IMS PDN (pdn.c) against a fake oFono on a private bus: an
 * IPv6-only context as Odido's, its P-CSCF from the context, from DHCPv6
 * (faked here) or from configuration, and what is handed up when the
 * context changes
 *
 * Copyright (C) 2026 Herman van Hazendonk <github.com@herrie.org>
 * SPDX-License-Identifier: Apache-2.0
 */
#include "imsd.h"

#include <string.h>

#define CTX "/ril_0/context4"

/* ------------------------------------------------------- the fake oFono */

static GMutex lock;                /* the context: the fake runs in its own thread */
static struct {
    gboolean active;
    char *addr6;                   /* NULL: no IPv6.Settings */
    char *proxy6;                  /* ProxyCSCF in IPv6.Settings, or NULL */
    char *addr4;                   /* an IPv4 address in Settings, or NULL */
    guint activations;             /* SetProperty Active true seen */
    guint deactivations;           /* SetProperty Active false seen */
    gboolean slow_off;             /* Active false answered, the context still active */
    gboolean refuse_off;           /* Active false answered InProgress */
    gboolean refuse_on;            /* Active true answered InProgress */
    gboolean detached;             /* ConnectionManager Attached false */
    guint rounds;                  /* GetContexts answered */
    gboolean umts;                 /* registered on UMTS, not LTE */
    gboolean no_cell;              /* LTE without LocationAreaCode/CellId */
} ctx;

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
    " <interface name='org.ofono.NetworkRegistration'>"
    "  <method name='GetProperties'><arg type='a{sv}' direction='out'/></method>"
    " </interface>"
    " <interface name='org.ofono.ConnectionManager'>"
    "  <method name='GetProperties'><arg type='a{sv}' direction='out'/></method>"
    "  <method name='GetContexts'><arg type='a(oa{sv})' direction='out'/></method>"
    " </interface>"
    " <interface name='org.ofono.ConnectionContext'>"
    "  <method name='SetProperty'><arg type='s' direction='in'/>"
    "   <arg type='v' direction='in'/></method>"
    " </interface>"
    "</node>";

static GVariant *contexts(void)
{
    GVariantBuilder b, p, s4, s6;

    g_variant_builder_init(&b, G_VARIANT_TYPE("a(oa{sv})"));
    g_variant_builder_init(&p, G_VARIANT_TYPE("a{sv}"));
    g_variant_builder_add(&p, "{sv}", "Type", g_variant_new_string("ims"));
    g_variant_builder_add(&p, "{sv}", "Active", g_variant_new_boolean(ctx.active));
    if (ctx.active) {
        /* Odido's: IPv4 settings with no address */
        g_variant_builder_init(&s4, G_VARIANT_TYPE("a{sv}"));
        g_variant_builder_add(&s4, "{sv}", "Interface", g_variant_new_string("rmnet1"));
        g_variant_builder_add(&s4, "{sv}", "Method", g_variant_new_string("static"));
        if (ctx.addr4) {
            g_variant_builder_add(&s4, "{sv}", "Address", g_variant_new_string(ctx.addr4));
            g_variant_builder_add(&s4, "{sv}", "Netmask",
                                  g_variant_new_string("255.255.255.0"));
        }
        g_variant_builder_add(&p, "{sv}", "Settings", g_variant_builder_end(&s4));
        if (ctx.addr6) {
            g_variant_builder_init(&s6, G_VARIANT_TYPE("a{sv}"));
            g_variant_builder_add(&s6, "{sv}", "Interface", g_variant_new_string("rmnet1"));
            g_variant_builder_add(&s6, "{sv}", "Address", g_variant_new_string(ctx.addr6));
            g_variant_builder_add(&s6, "{sv}", "PrefixLength", g_variant_new_byte(64));
            g_variant_builder_add(&s6, "{sv}", "Gateway",
                                  g_variant_new_string("fe80::a1:b2ff:fec3:d4e5"));
            if (ctx.proxy6) {
                const char *l[] = { ctx.proxy6, NULL };

                g_variant_builder_add(&s6, "{sv}", "ProxyCSCF", g_variant_new_strv(l, -1));
            }
            g_variant_builder_add(&p, "{sv}", "IPv6.Settings", g_variant_builder_end(&s6));
        }
    }
    g_variant_builder_add(&b, "(o@a{sv})", CTX, g_variant_builder_end(&p));
    return g_variant_new("(a(oa{sv}))", &b);
}

static void fake_method(GDBusConnection *c, const char *sender, const char *path,
                        const char *iface, const char *method, GVariant *params,
                        GDBusMethodInvocation *inv, gpointer data)
{
    GVariant *r = NULL;

    (void)c; (void)sender; (void)path; (void)data;
    g_mutex_lock(&lock);
    if (!g_strcmp0(iface, "org.ofono.Manager")) {
        r = g_variant_new_parsed("([(objectpath '/ril_0', {'Online': <true>})],)");
    } else if (!g_strcmp0(iface, "org.ofono.NetworkRegistration")) {
        if (ctx.umts)
            r = g_variant_new_parsed("({'Status': <'registered'>, 'Technology': <'umts'>,"
                                     " 'MobileCountryCode': <'204'>,"
                                     " 'MobileNetworkCode': <'16'>},)");
        else if (ctx.no_cell)
            /* the A3's Samsung RIL, part of the time */
            r = g_variant_new_parsed("({'Status': <'registered'>, 'Technology': <'lte'>,"
                                     " 'MobileCountryCode': <'204'>,"
                                     " 'MobileNetworkCode': <'16'>},)");
        else
            r = g_variant_new_parsed("({'Status': <'registered'>, 'Technology': <'lte'>,"
                                     " 'MobileCountryCode': <'204'>,"
                                     " 'MobileNetworkCode': <'16'>,"
                                     " 'LocationAreaCode': <uint16 1>,"
                                     " 'CellId': <uint32 2>},)");
    } else if (!g_strcmp0(iface, "org.ofono.ConnectionManager") &&
               !g_strcmp0(method, "GetProperties")) {
        r = ctx.detached ? g_variant_new_parsed("({'Attached': <false>},)")
                         : g_variant_new_parsed("({'Attached': <true>},)");
    } else if (!g_strcmp0(iface, "org.ofono.ConnectionManager")) {
        ctx.rounds++;
        r = contexts();
    } else if (!g_strcmp0(iface, "org.ofono.ConnectionContext")) {
        const char *name;
        g_autoptr(GVariant) v = NULL;

        g_variant_get(params, "(&sv)", &name, &v);
        if (!g_strcmp0(name, "Active") && g_variant_get_boolean(v)) {
            ctx.activations++;
            if (ctx.refuse_on) {
                g_mutex_unlock(&lock);
                g_dbus_method_invocation_return_dbus_error(inv, "org.ofono.Error.InProgress",
                                                           "Operation already in progress");
                return;
            }
        } else if (!g_strcmp0(name, "Active")) {
            ctx.deactivations++;
            if (ctx.refuse_off) {
                g_mutex_unlock(&lock);
                g_dbus_method_invocation_return_dbus_error(inv, "org.ofono.Error.InProgress",
                                                           "Operation already in progress");
                return;
            }
            if (!ctx.slow_off)
                ctx.active = FALSE;
        }
        r = g_variant_new("()");
    }
    g_mutex_unlock(&lock);
    g_dbus_method_invocation_return_value(inv, r);
}

static const GDBusInterfaceVTable fake_vtable = { fake_method, NULL, NULL, { 0 } };

static gpointer fake_main(gpointer data)
{
    GMainContext *mc = g_main_context_new();
    GDBusNodeInfo *info = g_dbus_node_info_new_for_xml(fake_xml, NULL);
    /* the Manager on /, the modem's on /ril_0, the context's on its path */
    const char *paths[] = { "/", "/ril_0", "/ril_0", CTX };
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

static void set_ctx(gboolean active, const char *addr6, const char *proxy6, const char *addr4)
{
    g_mutex_lock(&lock);
    ctx.active = active;
    g_free(ctx.addr6);
    g_free(ctx.proxy6);
    g_free(ctx.addr4);
    ctx.addr6 = g_strdup(addr6);
    ctx.proxy6 = g_strdup(proxy6);
    ctx.addr4 = g_strdup(addr4);
    g_mutex_unlock(&lock);
}

/* pdn.c reads oFono every 60 s here (POLL_S), so whatever happens in a
 * test happens on a signal */

/* the context changed: oFono's PropertyChanged */
static void ctx_changed(void)
{
    GError *error = NULL;

    g_dbus_connection_emit_signal(fake_conn, NULL, CTX, "org.ofono.ConnectionContext",
                                  "PropertyChanged",
                                  g_variant_new("(sv)", "Settings", g_variant_new("a{sv}", NULL)),
                                  &error);
    g_assert_no_error(error);
    g_dbus_connection_flush_sync(fake_conn, NULL, &error);
    g_assert_no_error(error);
}

static void set_netreg(gboolean umts, gboolean no_cell)
{
    GError *error = NULL;

    g_mutex_lock(&lock);
    ctx.umts = umts;
    ctx.no_cell = no_cell;
    g_mutex_unlock(&lock);
    g_dbus_connection_emit_signal(fake_conn, NULL, "/ril_0", "org.ofono.NetworkRegistration",
                                  "PropertyChanged",
                                  g_variant_new("(sv)", "Technology",
                                                g_variant_new_string(umts ? "umts" : "lte")),
                                  &error);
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

/* ------------------------------------------- fake DHCPv6 and interfaces */

static struct {
    guint queries, freed;
    char *iface;
    ImsDhcp6Func done;
    gpointer data;
    gboolean pending;
} dh;

static int fake_query;              /* its address is the handle */

ImsDhcp6 *ims_dhcp6_query(const char *iface, ImsDhcp6Func done, gpointer user_data,
                          GError **error)
{
    (void)error;
    dh.queries++;
    g_free(dh.iface);
    dh.iface = g_strdup(iface);
    dh.done = done;
    dh.data = user_data;
    dh.pending = TRUE;
    return (ImsDhcp6 *)&fake_query;
}

void ims_dhcp6_free(ImsDhcp6 *q)
{
    g_assert_true(q == (ImsDhcp6 *)&fake_query);
    dh.freed++;
    dh.pending = FALSE;
}

/* the network answers: addrs NULL-terminated, or NULL for no answer */
static void dhcp6_answer(const char *const *addrs)
{
    g_assert_true(dh.pending);
    dh.done((ImsDhcp6 *)&fake_query, g_strdupv((char **)addrs), dh.data);
}

static guint ups, downs;

gboolean ims_netcfg_up(ImsEnv *env, GError **error)
{
    (void)env; (void)error;
    ups++;
    return TRUE;
}

static gboolean addr_gone;

gboolean ims_netcfg_addr_present(const ImsEnv *env)
{
    (void)env;
    return !addr_gone;
}

void ims_netcfg_down(const ImsEnv *env)
{
    (void)env;
    downs++;
}

/* ------------------------------------------------------------ the PDN */

static guint changes;
static ImsEnv *last;                /* as handed up, NULL if down */
static guint cell_changes;
static gboolean cell_known, cell_lte;   /* as last handed up */
static ImsCell last_cell;

static void cell_cb(ImsPdn *pdn, const ImsCell *cell, gpointer data)
{
    (void)pdn; (void)data;
    cell_changes++;
    cell_lte = cell != NULL;
    cell_known = cell && cell->mcc[0];
    if (cell)
        last_cell = *cell;
}

static void changed(ImsPdn *pdn, const ImsEnv *env, gpointer data)
{
    (void)pdn; (void)data;
    changes++;
    ims_env_free(last);
    last = env ? ims_env_copy(env) : NULL;
}

static void run_until(gboolean (*cond)(guint), guint arg)
{
    /* long: under TSan on a loaded machine a round takes a while */
    gint64 end = g_get_monotonic_time() + (gint64)20 * G_USEC_PER_SEC;

    while (!cond(arg) && g_get_monotonic_time() < end)
        g_main_context_iteration(NULL, FALSE) || (g_usleep(1000), TRUE);
    g_assert_true(cond(arg));
}

static gboolean changes_reach(guint n) { return changes >= n; }
static gboolean queries_reach(guint n) { return dh.queries >= n; }

static gboolean rounds_reach(guint n)
{
    guint r;

    g_mutex_lock(&lock);
    r = ctx.rounds;
    g_mutex_unlock(&lock);
    return r >= n;
}

/* a whole round of reading oFono done: pdn.c reads the contexts again only
 * once the round before is over, so when a second read after a change
 * has been answered, the first has been acted on */
static void settle(void)
{
    guint n;

    g_mutex_lock(&lock);
    n = ctx.rounds;
    g_mutex_unlock(&lock);
    ctx_changed();
    run_until(rounds_reach, n + 1);
    ctx_changed();
    run_until(rounds_reach, n + 2);
}

/* the main loop run for ms, timers due in it fired */
static void spin(guint ms)
{
    gint64 end = g_get_monotonic_time() + (gint64)ms * 1000;

    while (g_get_monotonic_time() < end)
        g_main_context_iteration(NULL, FALSE) || (g_usleep(1000), TRUE);
}

/* the last round's answer acted on too: nothing more is asked after it */
static void drain(void)
{
    gint64 end = g_get_monotonic_time() + (gint64)300 * 1000;

    while (g_get_monotonic_time() < end)
        g_main_context_iteration(NULL, FALSE) || (g_usleep(1000), TRUE);
}

static ImsPdn *start(const char *const *pcscf)
{
    GDBusConnection *bus = client();
    ImsPdn *pdn;

    changes = ups = downs = cell_changes = 0;
    cell_known = cell_lte = FALSE;
    set_netreg(FALSE, FALSE);
    g_clear_pointer(&last, ims_env_free);
    g_free(dh.iface);
    memset(&dh, 0, sizeof(dh));
    pdn = ims_pdn_new(bus, NULL, "ims", pcscf, changed, cell_cb, NULL);
    g_object_unref(bus);
    return pdn;
}

static void stop(ImsPdn *pdn)
{
    ims_pdn_free(pdn);
    g_clear_pointer(&last, ims_env_free);
    while (g_main_context_iteration(NULL, FALSE))
        ;
}

/* the context's own P-CSCF: no DHCPv6 */
static void test_own_pcscf(void)
{
    ImsPdn *pdn;

    set_ctx(TRUE, "2001:db8:1:2::3", "2001:db8::5", NULL);
    pdn = start(NULL);
    run_until(changes_reach, 1);
    g_assert_nonnull(last);
    g_assert_cmpstr(last->vip, ==, "2001:db8:1:2::3");
    g_assert_cmpstr(last->iface, ==, "rmnet1");
    g_assert_cmpint(last->n_pcscf, ==, 1);
    g_assert_cmpstr(last->pcscf[0], ==, "2001:db8::5");
    g_assert_null(last->gateway);
    g_assert_cmpuint(ups, ==, 1);
    settle();
    g_assert_cmpuint(dh.queries, ==, 0);
    stop(pdn);
    g_assert_cmpuint(downs, ==, 1);
}

/* none in the context: DHCPv6 first, before a configured IPv6 one */
static void test_dhcp6_pcscf(void)
{
    static const char *const conf[] = { "10.9.9.9", "2001:db8::77", NULL };
    static const char *const found[] = { "2001:db8:0:3120::66", "2001:db8:0:3220::66", NULL };
    ImsPdn *pdn;

    set_ctx(TRUE, "2001:db8:1:2::3", NULL, NULL);
    pdn = start(conf);
    run_until(queries_reach, 1);
    g_assert_cmpstr(dh.iface, ==, "rmnet1");
    settle();
    /* nothing up while it asks, and asked once */
    g_assert_null(last);
    g_assert_cmpuint(ups, ==, 0);
    g_assert_cmpuint(dh.queries, ==, 1);
    dhcp6_answer(found);
    run_until(changes_reach, 1);
    g_assert_nonnull(last);
    g_assert_cmpint(last->n_pcscf, ==, 2);
    g_assert_cmpstr(last->pcscf[0], ==, "2001:db8:0:3120::66");
    g_assert_cmpstr(last->pcscf[1], ==, "2001:db8:0:3220::66");
    /* the same activation: not asked again, nothing handed up again */
    ctx_changed();
    settle();
    g_assert_cmpuint(dh.queries, ==, 1);
    g_assert_cmpuint(changes, ==, 1);

    /* a new activation, a new address: down, and asked anew */
    set_ctx(TRUE, "2001:db8:1:9::3", NULL, NULL);
    ctx_changed();
    run_until(queries_reach, 2);
    run_until(changes_reach, 2);
    g_assert_null(last);
    g_assert_cmpuint(downs, ==, 1);
    dhcp6_answer(found);
    run_until(changes_reach, 3);
    g_assert_cmpstr(last->vip, ==, "2001:db8:1:9::3");
    g_assert_cmpstr(last->pcscf[0], ==, "2001:db8:0:3120::66");
    stop(pdn);
}

/* no answer: the configured IPv6 one, and no asking again for a while */
static void test_dhcp6_silent(void)
{
    static const char *const conf[] = { "10.9.9.9", "2001:db8::77", NULL };
    ImsPdn *pdn;

    set_ctx(TRUE, "2001:db8:1:2::3", NULL, NULL);
    pdn = start(conf);
    run_until(queries_reach, 1);
    dhcp6_answer(NULL);
    run_until(changes_reach, 1);
    g_assert_cmpint(last->n_pcscf, ==, 1);
    g_assert_cmpstr(last->pcscf[0], ==, "2001:db8::77");
    ctx_changed();
    settle();
    g_assert_cmpuint(dh.queries, ==, 1);
    stop(pdn);
}

/* no answer and nothing configured: down, and not asked in a loop */
static void test_dhcp6_nothing(void)
{
    ImsPdn *pdn;

    set_ctx(TRUE, "2001:db8:1:2::3", NULL, NULL);
    pdn = start(NULL);
    run_until(queries_reach, 1);
    dhcp6_answer(NULL);
    ctx_changed();
    settle();
    g_assert_null(last);
    g_assert_cmpuint(ups, ==, 0);
    g_assert_cmpuint(dh.queries, ==, 1);
    stop(pdn);
}

/* the context goes while DHCPv6 asks: the query is dropped */
static void test_dhcp6_context_gone(void)
{
    ImsPdn *pdn;

    set_ctx(TRUE, "2001:db8:1:2::3", NULL, NULL);
    pdn = start(NULL);
    run_until(queries_reach, 1);
    set_ctx(FALSE, NULL, NULL, NULL);
    ctx_changed();
    settle();
    g_assert_false(dh.pending);
    g_assert_cmpuint(dh.freed, ==, 1);
    g_assert_null(last);
    stop(pdn);
    g_assert_cmpuint(dh.freed, ==, 1);
}

/* freed while DHCPv6 asks */
static void test_dhcp6_freed(void)
{
    ImsPdn *pdn;

    set_ctx(TRUE, "2001:db8:1:2::3", NULL, NULL);
    pdn = start(NULL);
    run_until(queries_reach, 1);
    stop(pdn);
    g_assert_false(dh.pending);
    g_assert_cmpuint(dh.freed, ==, 1);
}

/* an IPv4 PDN: the configured IPv4 one, no DHCPv6 */
static void test_ipv4(void)
{
    static const char *const conf[] = { "10.9.9.9", "2001:db8::77", NULL };
    ImsPdn *pdn;

    set_ctx(TRUE, NULL, NULL, "10.1.2.3");
    pdn = start(conf);
    run_until(changes_reach, 1);
    g_assert_cmpstr(last->vip, ==, "10.1.2.3");
    g_assert_cmpint(last->n_pcscf, ==, 1);
    g_assert_cmpstr(last->pcscf[0], ==, "10.9.9.9");
    settle();
    g_assert_cmpuint(dh.queries, ==, 0);
    stop(pdn);
}

/* LTE with no cell ids: the PDN comes up, the cell is handed up empty */
static void test_no_cell_ids(void)
{
    ImsPdn *pdn;

    set_ctx(TRUE, "2001:db8:1:2::3", "2001:db8::5", NULL);
    pdn = start(NULL);
    set_netreg(FALSE, TRUE);
    settle();
    run_until(changes_reach, 1);
    g_assert_nonnull(last);
    g_assert_true(cell_lte);
    g_assert_false(cell_known);
    /* the cell later: handed up, the PDN as it was */
    set_netreg(FALSE, FALSE);
    settle();
    g_assert_true(cell_known);
    g_assert_cmpuint(last_cell.eci, ==, 2);
    g_assert_cmpuint(changes, ==, 1);
    stop(pdn);
}

static gboolean pdn_down(guint unused) { (void)unused; return last == NULL; }

/* LTE leaves the registration for a moment: the PDN stays, and goes when
 * the grace (1 s here) is over */
static void test_flicker(void)
{
    ImsPdn *pdn;
    gint64 t0;

    set_ctx(TRUE, "2001:db8:1:2::3", "2001:db8::5", NULL);
    pdn = start(NULL);
    run_until(changes_reach, 1);
    set_netreg(TRUE, FALSE);
    t0 = g_get_monotonic_time();
    settle();
    g_assert_false(cell_lte);
    g_assert_nonnull(last);
    g_assert_cmpuint(changes, ==, 1);
    /* back on LTE within the grace: nothing happened */
    set_netreg(FALSE, FALSE);
    settle();
    g_assert_nonnull(last);
    g_assert_cmpuint(changes, ==, 1);
    g_assert_cmpint(g_get_monotonic_time() - t0, <, G_USEC_PER_SEC);
    /* gone for good: down once the grace is over */
    set_netreg(TRUE, FALSE);
    settle();
    g_assert_nonnull(last);
    g_usleep((gulong)1200 * 1000);
    settle();
    g_assert_null(last);
    g_assert_cmpuint(changes, ==, 2);
    stop(pdn);
}

/* a call on it: kept past the grace while the context is active, and let
 * go when the calls are over */
static void test_flicker_in_call(void)
{
    static const char *const found[] = { "2001:db8:0:3120::66", NULL };
    ImsPdn *pdn;
    gint64 t0;

    /* the P-CSCF from DHCPv6: kept too, not asked for again */
    set_ctx(TRUE, "2001:db8:1:2::3", NULL, NULL);
    pdn = start(NULL);
    run_until(queries_reach, 1);
    dhcp6_answer(found);
    run_until(changes_reach, 1);
    ims_pdn_set_busy(pdn, TRUE);
    set_netreg(TRUE, FALSE);
    settle();
    g_usleep((gulong)1200 * 1000);
    settle();
    g_assert_nonnull(last);
    g_assert_cmpuint(changes, ==, 1);
    g_assert_cmpuint(dh.queries, ==, 1);
    drain();
    g_assert_nonnull(last);
    /* the calls over: down at once, not at the next poll */
    t0 = g_get_monotonic_time();
    ims_pdn_set_busy(pdn, FALSE);
    run_until(pdn_down, 0);
    g_assert_cmpint(g_get_monotonic_time() - t0, <, (gint64)3 * G_USEC_PER_SEC);
    g_assert_cmpuint(changes, ==, 2);
    stop(pdn);
}

/* the context deactivated, call or not: down at once */
static void test_deactivated_in_call(void)
{
    ImsPdn *pdn;

    set_ctx(TRUE, "2001:db8:1:2::3", "2001:db8::5", NULL);
    pdn = start(NULL);
    run_until(changes_reach, 1);
    ims_pdn_set_busy(pdn, TRUE);
    set_netreg(TRUE, FALSE);
    set_ctx(FALSE, NULL, NULL, NULL);
    settle();
    g_assert_null(last);
    stop(pdn);
}

/* an inactive context is activated */
static void test_activates(void)
{
    ImsPdn *pdn;
    guint before;

    g_mutex_lock(&lock);
    before = ctx.activations;
    g_mutex_unlock(&lock);
    set_ctx(FALSE, NULL, NULL, NULL);
    pdn = start(NULL);
    settle();
    g_mutex_lock(&lock);
    g_assert_cmpuint(ctx.activations, >, before);
    g_mutex_unlock(&lock);
    g_assert_cmpuint(dh.queries, ==, 0);
    stop(pdn);
}

static guint count(const guint *field)
{
    guint n;

    g_mutex_lock(&lock);
    n = *field;
    g_mutex_unlock(&lock);
    return n;
}

static guint off_target;
static gboolean deactivations_reach(guint n) { (void)n; return count(&ctx.deactivations) >= off_target; }

/* IMS over the ePDG: an inactive context is left so, and activated once
 * the PDN is wanted again */
static void test_not_wanted(void)
{
    ImsPdn *pdn;
    guint before = count(&ctx.activations);

    set_ctx(FALSE, NULL, NULL, NULL);
    pdn = start(NULL);
    ims_pdn_set_wanted(pdn, FALSE);
    settle();
    drain();
    g_assert_cmpuint(count(&ctx.activations), ==, before);
    g_assert_cmpuint(changes, ==, 0);
    ims_pdn_set_wanted(pdn, TRUE);
    settle();
    g_assert_cmpuint(count(&ctx.activations), >, before);
    stop(pdn);
}

/* an active one is deactivated, and the PDN handed up as gone */
static void test_released(void)
{
    ImsPdn *pdn;
    guint before = count(&ctx.deactivations), acts = count(&ctx.activations);

    set_ctx(TRUE, "2001:db8:1:2::3", "2001:db8::5", NULL);
    pdn = start(NULL);
    run_until(changes_reach, 1);
    /* at once, not at the next poll or signal */
    ims_pdn_set_wanted(pdn, FALSE);
    off_target = before + 1;
    run_until(deactivations_reach, 0);
    settle();
    g_assert_cmpuint(count(&ctx.deactivations), ==, before + 1);
    g_assert_null(last);
    g_assert_cmpuint(changes, ==, 2);
    /* and not activated again behind the ePDG's back */
    drain();
    g_assert_cmpuint(count(&ctx.activations), ==, acts);
    stop(pdn);
}

/* with a call on it, not until the call is over */
static void test_released_after_call(void)
{
    ImsPdn *pdn;
    guint before = count(&ctx.deactivations);

    set_ctx(TRUE, "2001:db8:1:2::3", "2001:db8::5", NULL);
    pdn = start(NULL);
    run_until(changes_reach, 1);
    ims_pdn_set_busy(pdn, TRUE);
    ims_pdn_set_wanted(pdn, FALSE);
    settle();
    drain();
    g_assert_cmpuint(count(&ctx.deactivations), ==, before);
    g_assert_nonnull(last);
    g_assert_cmpuint(changes, ==, 1);
    ims_pdn_set_busy(pdn, FALSE);
    settle();
    settle();
    g_assert_cmpuint(count(&ctx.deactivations), ==, before + 1);
    g_assert_null(last);
    stop(pdn);
}

static void set_off(gboolean slow, gboolean refuse)
{
    g_mutex_lock(&lock);
    ctx.slow_off = slow;
    ctx.refuse_off = refuse;
    g_mutex_unlock(&lock);
}

/* oFono answers before the context is down: asked once, not every round */
static void test_released_once(void)
{
    ImsPdn *pdn;
    guint before = count(&ctx.deactivations);

    set_ctx(TRUE, "2001:db8:1:2::3", "2001:db8::5", NULL);
    set_off(TRUE, FALSE);
    pdn = start(NULL);
    run_until(changes_reach, 1);
    ims_pdn_set_wanted(pdn, FALSE);
    settle();
    settle();
    settle();
    g_assert_cmpuint(count(&ctx.deactivations), ==, before + 1);
    /* down now; once active again it may be asked anew */
    set_ctx(FALSE, NULL, NULL, NULL);
    settle();
    g_assert_null(last);
    set_ctx(TRUE, "2001:db8:1:2::3", "2001:db8::5", NULL);
    settle();
    g_assert_cmpuint(count(&ctx.deactivations), ==, before + 2);
    set_off(FALSE, FALSE);
    stop(pdn);
}

/* DHCPv6 still asking: given up with the PDN, before the context is down */
static void test_released_drops_dhcp6(void)
{
    ImsPdn *pdn;

    set_ctx(TRUE, "2001:db8:1:2::3", NULL, NULL);
    set_off(TRUE, FALSE);
    pdn = start(NULL);
    run_until(queries_reach, 1);
    g_assert_true(dh.pending);
    ims_pdn_set_wanted(pdn, FALSE);
    settle();
    g_assert_false(dh.pending);
    g_assert_cmpuint(dh.freed, ==, 1);
    g_assert_null(last);
    set_off(FALSE, FALSE);
    stop(pdn);
}

/* one already active (an earlier imsd's) is taken up, not activated again */
static void test_adopts_active(void)
{
    ImsPdn *pdn;
    guint before = count(&ctx.activations);

    set_ctx(TRUE, "2001:db8:1:2::3", "2001:db8::5", NULL);
    pdn = start(NULL);
    run_until(changes_reach, 1);
    settle();
    g_assert_cmpuint(count(&ctx.activations), ==, before);
    g_assert_nonnull(last);
    stop(pdn);
}

/* on exit, the context we used is deactivated */
static void test_release(void)
{
    ImsPdn *pdn;
    guint before = count(&ctx.deactivations);

    set_ctx(TRUE, "2001:db8:1:2::3", "2001:db8::5", NULL);
    pdn = start(NULL);
    run_until(changes_reach, 1);
    ims_pdn_release(pdn);
    g_assert_cmpuint(count(&ctx.deactivations), ==, before + 1);
    stop(pdn);
    set_ctx(FALSE, NULL, NULL, NULL);
}

/* one we never used, or one already down, is left alone */
static void test_release_unused(void)
{
    ImsPdn *pdn;
    guint before = count(&ctx.deactivations), acts = count(&ctx.activations);

    set_ctx(FALSE, NULL, NULL, NULL);
    pdn = start(NULL);
    ims_pdn_set_wanted(pdn, FALSE);
    settle();
    g_assert_cmpuint(count(&ctx.activations), ==, acts);
    /* someone else's, active now (no round runs before the release) */
    set_ctx(TRUE, "2001:db8:1:2::3", "2001:db8::5", NULL);
    ims_pdn_release(pdn);
    g_assert_cmpuint(count(&ctx.deactivations), ==, before);
    stop(pdn);
    /* used, but down already */
    set_ctx(TRUE, "2001:db8:1:2::3", "2001:db8::5", NULL);
    pdn = start(NULL);
    run_until(changes_reach, 1);
    set_ctx(FALSE, NULL, NULL, NULL);
    ims_pdn_release(pdn);
    g_assert_cmpuint(count(&ctx.deactivations), ==, before);
    stop(pdn);
}

static guint ready_calls;

static void ready_cb(ImsPdn *pdn, gpointer data)
{
    (void)pdn; (void)data;
    ready_calls++;
}

static gboolean ready_reach(guint n) { return ready_calls >= n; }

/* attached on LTE, or not known yet; told when that changes */
static void test_lte_ready(void)
{
    ImsPdn *pdn;

    set_ctx(FALSE, NULL, NULL, NULL);
    ready_calls = 0;
    g_assert_false(ims_pdn_lte_ready(NULL));
    pdn = start(NULL);
    ims_pdn_set_ready_func(pdn, ready_cb, NULL);
    ims_pdn_set_wanted(pdn, FALSE);
    g_assert_true(ims_pdn_lte_ready(pdn));
    settle();
    g_assert_true(ims_pdn_lte_ready(pdn));
    g_assert_cmpuint(ready_calls, ==, 0);
    set_netreg(TRUE, FALSE);
    settle();
    g_assert_false(ims_pdn_lte_ready(pdn));
    g_assert_cmpuint(ready_calls, ==, 1);
    set_netreg(FALSE, FALSE);
    settle();
    g_assert_true(ims_pdn_lte_ready(pdn));
    g_assert_cmpuint(ready_calls, ==, 2);
    /* on LTE but not attached: no PDN to be had */
    g_mutex_lock(&lock);
    ctx.detached = TRUE;
    g_mutex_unlock(&lock);
    settle();
    g_assert_false(ims_pdn_lte_ready(pdn));
    g_assert_cmpuint(ready_calls, ==, 3);
    g_mutex_lock(&lock);
    ctx.detached = FALSE;
    g_mutex_unlock(&lock);
    stop(pdn);
}

/* oFono answers the activation before the context shows active: asked
 * once, not every round; a refusal is asked again */
static void test_activated_once(void)
{
    ImsPdn *pdn;
    guint before = count(&ctx.activations);

    set_ctx(FALSE, NULL, NULL, NULL);
    pdn = start(NULL);
    settle();
    settle();
    settle();
    g_assert_cmpuint(count(&ctx.activations), ==, before + 1);
    /* up now: taken, and once down again asked anew */
    set_ctx(TRUE, "2001:db8:1:2::3", "2001:db8::5", NULL);
    settle();
    g_assert_nonnull(last);
    set_ctx(FALSE, NULL, NULL, NULL);
    settle();
    g_assert_cmpuint(count(&ctx.activations), ==, before + 2);
    stop(pdn);
}

static void test_activate_refused(void)
{
    ImsPdn *pdn;
    guint before = count(&ctx.activations);

    set_ctx(FALSE, NULL, NULL, NULL);
    g_mutex_lock(&lock);
    ctx.refuse_on = TRUE;
    g_mutex_unlock(&lock);
    pdn = start(NULL);
    settle();
    drain();
    settle();
    g_assert_cmpuint(count(&ctx.activations), >=, before + 2);
    g_mutex_lock(&lock);
    ctx.refuse_on = FALSE;
    g_mutex_unlock(&lock);
    stop(pdn);
}

/* the context going up or down is told too */
static void test_active_told(void)
{
    ImsPdn *pdn;
    gint64 t0, t1;

    set_ctx(FALSE, NULL, NULL, NULL);
    set_off(TRUE, FALSE);
    ready_calls = 0;
    pdn = start(NULL);
    ims_pdn_set_ready_func(pdn, ready_cb, NULL);
    ims_pdn_set_wanted(pdn, FALSE);
    settle();
    g_assert_false(ims_pdn_active(pdn));
    g_assert_false(ims_pdn_active(NULL));
    g_assert_cmpuint(ready_calls, ==, 0);
    set_ctx(TRUE, "2001:db8:1:2::3", "2001:db8::5", NULL);
    settle();
    g_assert_true(ims_pdn_active(pdn));
    g_assert_cmpuint(ready_calls, ==, 1);
    settle();
    g_assert_cmpuint(ready_calls, ==, 1);
    /* gone: active a while yet (the network moving the PDN), then told */
    set_ctx(FALSE, NULL, NULL, NULL);
    settle();
    g_assert_true(ims_pdn_active(pdn));
    g_assert_cmpuint(ready_calls, ==, 1);
    run_until(ready_reach, 2);
    g_assert_false(ims_pdn_active(pdn));
    g_assert_cmpuint(ready_calls, ==, 2);
    /* back while settling: active all along, the settling over */
    set_ctx(TRUE, "2001:db8:1:2::3", "2001:db8::5", NULL);
    settle();
    g_assert_cmpuint(ready_calls, ==, 3);
    /* gone, back and gone again within PDN_SETTLE_MS (1000 here): the
     * settling counts from the last, not the first */
    t0 = g_get_monotonic_time();
    set_ctx(FALSE, NULL, NULL, NULL);
    settle();
    set_ctx(TRUE, "2001:db8:1:2::3", "2001:db8::5", NULL);
    settle();
    g_usleep((gulong)400 * 1000);
    set_ctx(FALSE, NULL, NULL, NULL);
    settle();
    /* past the first's end, short of the last's */
    t1 = g_get_monotonic_time();
    if (t1 - t0 < (gint64)900 * 1000)
        g_usleep((gulong)(t0 + (gint64)1200 * 1000 - t1));
    spin(20);
    if (g_get_monotonic_time() - t1 < (gint64)900 * 1000) {
        g_assert_true(ims_pdn_active(pdn));
        g_assert_cmpuint(ready_calls, ==, 3);
    } else {
        g_test_message("too slow here to tell the settlings apart");
    }
    run_until(ready_reach, 4);
    g_assert_false(ims_pdn_active(pdn));
    set_off(FALSE, FALSE);
    stop(pdn);
}

/* stopping: neither activated nor deactivated any more */
static void test_frozen(void)
{
    ImsPdn *pdn;
    guint acts = count(&ctx.activations), offs = count(&ctx.deactivations);

    set_ctx(FALSE, NULL, NULL, NULL);
    pdn = start(NULL);
    ims_pdn_freeze(pdn);
    ims_pdn_freeze(NULL);
    settle();
    drain();
    g_assert_cmpuint(count(&ctx.activations), ==, acts);
    stop(pdn);
    set_ctx(TRUE, "2001:db8:1:2::3", "2001:db8::5", NULL);
    pdn = start(NULL);
    run_until(changes_reach, 1);
    ims_pdn_freeze(pdn);
    ims_pdn_set_wanted(pdn, FALSE);
    settle();
    drain();
    g_assert_cmpuint(count(&ctx.deactivations), ==, offs);
    stop(pdn);
    set_ctx(FALSE, NULL, NULL, NULL);
}

/* being activated counts as active (the tunnel is held down from then),
 * and is told */
static void test_activating_is_active(void)
{
    ImsPdn *pdn;

    set_ctx(FALSE, NULL, NULL, NULL);
    ready_calls = 0;
    pdn = start(NULL);
    ims_pdn_set_ready_func(pdn, ready_cb, NULL);
    g_assert_false(ims_pdn_active(pdn));
    settle();
    g_assert_true(ims_pdn_active(pdn));
    g_assert_cmpuint(ready_calls, ==, 1);
    stop(pdn);
}

/* a refusal: asked again in a later round */
static void test_release_refused(void)
{
    ImsPdn *pdn;
    guint before = count(&ctx.deactivations);

    set_ctx(TRUE, "2001:db8:1:2::3", "2001:db8::5", NULL);
    set_off(FALSE, TRUE);
    pdn = start(NULL);
    run_until(changes_reach, 1);
    ims_pdn_set_wanted(pdn, FALSE);
    settle();
    drain();
    settle();
    g_assert_cmpuint(count(&ctx.deactivations), >=, before + 2);
    set_off(FALSE, FALSE);
    settle();
    drain();
    settle();
    g_assert_null(last);
    stop(pdn);
}

/* the address taken off the interface under us (the modem gave the bearer
 * a new one): the PDN goes down and the context is deactivated, to come
 * back with the new address; while it is there, nothing happens */
static void test_addr_gone(void)
{
    ImsPdn *pdn;
    guint before = count(&ctx.deactivations);

    set_ctx(TRUE, "2001:db8:1:2::3", "2001:db8::5", NULL);
    pdn = start(NULL);
    run_until(changes_reach, 1);
    g_assert_nonnull(last);
    set_ctx(TRUE, "2001:db8:1:2::3", "2001:db8::5", NULL);
    settle();
    drain();
    g_assert_nonnull(last);
    g_assert_cmpuint(count(&ctx.deactivations), ==, before);

    addr_gone = TRUE;
    set_ctx(TRUE, "2001:db8:1:2::3", "2001:db8::5", NULL);
    settle();
    drain();
    addr_gone = FALSE;
    g_assert_null(last);
    g_assert_cmpuint(count(&ctx.deactivations), ==, before + 1);
    stop(pdn);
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

    g_test_add_func("/pdn/own-pcscf", test_own_pcscf);
    g_test_add_func("/pdn/addr-gone", test_addr_gone);
    g_test_add_func("/pdn/dhcp6-pcscf", test_dhcp6_pcscf);
    g_test_add_func("/pdn/dhcp6-silent", test_dhcp6_silent);
    g_test_add_func("/pdn/dhcp6-nothing", test_dhcp6_nothing);
    g_test_add_func("/pdn/dhcp6-context-gone", test_dhcp6_context_gone);
    g_test_add_func("/pdn/dhcp6-freed", test_dhcp6_freed);
    g_test_add_func("/pdn/ipv4", test_ipv4);
    g_test_add_func("/pdn/activates", test_activates);
    g_test_add_func("/pdn/no-cell-ids", test_no_cell_ids);
    g_test_add_func("/pdn/flicker", test_flicker);
    g_test_add_func("/pdn/flicker-in-call", test_flicker_in_call);
    g_test_add_func("/pdn/deactivated-in-call", test_deactivated_in_call);
    g_test_add_func("/pdn/not-wanted", test_not_wanted);
    g_test_add_func("/pdn/released", test_released);
    g_test_add_func("/pdn/released-after-call", test_released_after_call);
    g_test_add_func("/pdn/released-once", test_released_once);
    g_test_add_func("/pdn/adopts-active", test_adopts_active);
    g_test_add_func("/pdn/activated-once", test_activated_once);
    g_test_add_func("/pdn/activate-refused", test_activate_refused);
    g_test_add_func("/pdn/release", test_release);
    g_test_add_func("/pdn/release-unused", test_release_unused);
    g_test_add_func("/pdn/lte-ready", test_lte_ready);
    g_test_add_func("/pdn/active-told", test_active_told);
    g_test_add_func("/pdn/frozen", test_frozen);
    g_test_add_func("/pdn/activating-is-active", test_activating_is_active);
    g_test_add_func("/pdn/released-drops-dhcp6", test_released_drops_dhcp6);
    g_test_add_func("/pdn/release-refused", test_release_refused);
    r = g_test_run();

    g_main_loop_quit(fake_loop);
    g_thread_join(fake_thread);
    g_test_dbus_down(test_bus);
    g_object_unref(test_bus);
    set_ctx(FALSE, NULL, NULL, NULL);
    g_free(dh.iface);
    return r;
}
