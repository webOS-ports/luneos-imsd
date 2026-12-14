/*
 * The oFono voicecall extension for luneos-imsd (ofono/imsd_voicecall.c):
 * what oFono's voicecall core is told of imsd's calls, and what imsd is
 * asked for oFono's requests. The extension is built in, with oFono's side
 * stubbed and imsd's bus faked: the test answers each call to imsd itself.
 *
 * Copyright (C) 2026 Herman van Hazendonk <github.com@herrie.org>
 * SPDX-License-Identifier: Apache-2.0
 */
#include "../ofono/imsd_voicecall.c"

void ofono_debug(const char *format, ...) { (void)format; }
void ofono_warn(const char *format, ...) { (void)format; }
void ofono_error(const char *format, ...) { (void)format; }
void ofono_info(const char *format, ...) { (void)format; }

/* ============================================== oFono's voicecall core */

static const struct ofono_voicecall_ext *registered;
static int fake_vc;
#define VC ((struct ofono_voicecall *)&fake_vc)

/* what the core was told, per oFono id */
typedef struct {
    int status;
    int direction;
    char number[OFONO_MAX_PHONE_NUMBER_LENGTH + 1];
    int type;
    char name[OFONO_MAX_CALLER_NAME_LENGTH + 1];
    int cnap;
    gboolean ims;
    enum ofono_voicecall_bearer bearer;
    int notified;
} Told;

static Told told[32];
static gboolean held_ids[32];
static GString *events;                 /* disconnects and SSNs, in order */

void ofono_call_init(struct ofono_call *call)
{
    memset(call, 0, sizeof(*call));
    call->cnap_validity = OFONO_CNAP_VALIDITY_NOT_AVAILABLE;
    call->clip_validity = OFONO_CLIP_VALIDITY_NOT_AVAILABLE;
}

int ofono_voicecall_ext_register(const struct ofono_voicecall_ext *ext)
{
    if (registered)
        return -EBUSY;
    registered = ext;
    return 0;
}

void ofono_voicecall_ext_unregister(const struct ofono_voicecall_ext *ext)
{
    if (registered == ext)
        registered = NULL;
}

int ofono_voicecall_ext_next_callid(struct ofono_voicecall *vc)
{
    g_assert_true(vc == VC);
    for (int id = 31; id > 15; id--)
        if (!held_ids[id])
            return id;
    return 0;
}

void ofono_voicecall_ext_notify(struct ofono_voicecall *vc, const struct ofono_call *call,
                                enum ofono_voicecall_bearer bearer)
{
    Told *t;

    g_assert_true(vc == VC);
    g_assert_cmpuint(call->id, <, 32);
    t = &told[call->id];
    held_ids[call->id] = TRUE;
    t->status = call->status;
    t->direction = call->direction;
    g_strlcpy(t->number, call->phone_number.number, sizeof(t->number));
    t->type = call->phone_number.type;
    g_strlcpy(t->name, call->name, sizeof(t->name));
    t->cnap = call->cnap_validity;
    t->ims = call->ims;
    t->bearer = bearer;
    t->notified++;
}

void ofono_voicecall_disconnected(struct ofono_voicecall *vc, int id,
                                  enum ofono_disconnect_reason reason,
                                  const struct ofono_error *error)
{
    (void)error;
    g_assert_true(vc == VC);
    g_assert_true(held_ids[id]);
    held_ids[id] = FALSE;
    memset(&told[id], 0, sizeof(told[id]));
    g_string_append_printf(events, "end %d %s; ", id,
        reason == OFONO_DISCONNECT_REASON_LOCAL_HANGUP ? "local" :
        reason == OFONO_DISCONNECT_REASON_REMOTE_HANGUP ? "remote" : "error");
}

void ofono_voicecall_ssn_mt_notify(struct ofono_voicecall *vc, unsigned int id, int code,
                                   int index, const struct ofono_phone_number *ph)
{
    (void)index; (void)ph;
    g_assert_true(vc == VC);
    g_string_append_printf(events, "ssn %u %d; ", id, code);
}

/* ============================================================ imsd's bus */

static int fake_bus;

typedef struct {
    char *method;
    char *args;
    VcReplyFunc done;
    gpointer data;
} Sent;

static GPtrArray *sent;                 /* Sent*, not yet answered */
static GString *asked;                  /* every call, in order */

static void sent_free(gpointer p)
{
    Sent *s = p;

    g_free(s->method);
    g_free(s->args);
    g_free(s);
}

static void fake_bus_call(GDBusConnection *bus, const char *iface, const char *method,
                          GVariant *args, const GVariantType *reply, GCancellable *cancel,
                          VcReplyFunc done, gpointer data)
{
    Sent *s = g_new0(Sent, 1);

    (void)iface; (void)reply; (void)cancel;
    g_assert_true(bus == (GDBusConnection *)&fake_bus);
    s->method = g_strdup(method);
    if (args) {
        g_variant_ref_sink(args);
        s->args = g_variant_print(args, FALSE);
        g_variant_unref(args);
    } else {
        s->args = g_strdup("()");
    }
    s->done = done;
    s->data = data;
    g_string_append_printf(asked, "%s %s ", method, s->args);
    g_ptr_array_add(sent, s);
}

static void check_asked(const char *expected)
{
    g_assert_cmpstr(asked->str, ==, expected);
    g_string_truncate(asked, 0);
}

/* the oldest call to imsd that has no answer yet, answered */
static void reply(GVariant *v)
{
    Sent *s;

    g_assert_cmpuint(sent->len, >, 0);
    s = g_ptr_array_steal_index(sent, 0);
    if (v)
        g_variant_ref_sink(v);
    s->done(v, NULL, s->data);
    if (v)
        g_variant_unref(v);
    sent_free(s);
}

static void reply_error(GQuark domain, int code)
{
    Sent *s;
    GError *e = g_error_new_literal(domain, code, "fake");

    g_assert_cmpuint(sent->len, >, 0);
    s = g_ptr_array_steal_index(sent, 0);
    s->done(NULL, e, s->data);
    g_error_free(e);
    sent_free(s);
}

/* the replies to the calls GetAll and GetCalls a sync makes */
static void drop_sync(void)
{
    while (sent->len) {
        Sent *s = g_ptr_array_index(sent, 0);

        g_assert_true(!strcmp(s->method, "GetAll") || !strcmp(s->method, "GetCalls"));
        reply(NULL);
    }
    g_string_truncate(asked, 0);
}

/* ==================================================== oFono's callbacks */

static int answers, answer_errors;

static void answered(const struct ofono_error *error, void *data)
{
    g_assert_true(data == &answers);
    if (error->type == OFONO_ERROR_TYPE_NO_ERROR)
        answers++;
    else
        answer_errors++;
}

/* ============================================================== fixture */

static void setup(void)
{
    memset(told, 0, sizeof(told));
    memset(held_ids, 0, sizeof(held_ids));
    events = g_string_new(NULL);
    asked = g_string_new(NULL);
    sent = g_ptr_array_new_with_free_func(sent_free);
    answers = answer_errors = 0;
    vc_bus_call = fake_bus_call;

    /* as vc_plugin_init, with the fake bus in place of the system bus */
    vc_link = vc_link_alloc();
    vc_link->bus = (GDBusConnection *)&fake_bus;
    g_assert_cmpint(ofono_voicecall_ext_register(&vc_ext), ==, 0);
}

static void teardown(void)
{
    if (registered && vc_link->vc)
        registered->remove(vc_link->vc);
    ofono_voicecall_ext_unregister(&vc_ext);
    /* calls cancelled with the atom come back cancelled */
    while (sent->len)
        reply_error(G_IO_ERROR, G_IO_ERROR_CANCELLED);
    vc_link->bus = NULL;
    vc_link_free(vc_link);
    vc_link = NULL;
    g_ptr_array_unref(sent);
    g_string_free(asked, TRUE);
    g_string_free(events, TRUE);
    g_assert_cmpint(answer_errors + answers, >=, 0);
}

static void props(const char *state, gboolean voice, const char *bearer)
{
    GVariantBuilder b;
    GVariant *v;

    g_variant_builder_init(&b, G_VARIANT_TYPE("a{sv}"));
    g_variant_builder_add(&b, "{sv}", "State", g_variant_new_string(state));
    g_variant_builder_add(&b, "{sv}", "Voice", g_variant_new_boolean(voice));
    if (bearer)
        g_variant_builder_add(&b, "{sv}", "Bearer", g_variant_new_string(bearer));
    v = g_variant_ref_sink(g_variant_builder_end(&b));
    vc_update_reg(vc_link, v);
    g_variant_unref(v);
}

/* imsd there, registered for voice over Wi-Fi, and the atom attached */
static void up(void)
{
    vc_appeared(NULL, IMSD_NAME, ":1.1", vc_link);
    drop_sync();
    props("registered", TRUE, "iwlan");
    g_assert_cmpint(registered->probe(VC, "qmimodem"), ==, 0);
    check_asked("GetAll ('org.webosports.Ims.Registration',) GetCalls () ");
    drop_sync();
}

/* a CallsChanged signal; calls: "(u s b s s b)" entries in GVariant text */
static void calls_changed(const char *calls)
{
    char *text = g_strdup_printf("(@a(usbssb) [%s],)", calls);
    GVariant *v = g_variant_ref_sink(g_variant_new_parsed(text));

    vc_signal(NULL, IMSD_NAME, IMSD_PATH, IMSD_CALLS, "CallsChanged", v, vc_link);
    g_variant_unref(v);
    g_free(text);
}

static void signal_(const char *name, GVariant *params)
{
    g_variant_ref_sink(params);
    vc_signal(NULL, IMSD_NAME, IMSD_PATH, IMSD_CALLS, name, params, vc_link);
    g_variant_unref(params);
}

static void check_events(const char *expected)
{
    g_assert_cmpstr(events->str, ==, expected);
    g_string_truncate(events, 0);
}

static void number(struct ofono_phone_number *ph, const char *n, int type)
{
    g_strlcpy(ph->number, n, sizeof(ph->number));
    ph->type = type;
}

/* ================================================================= tests */

/* Not on ofono-binder-plugin's modems, and on one atom only */
static void test_probe(void)
{
    setup();
    g_assert_true(registered == &vc_ext);
    g_assert_cmpint(registered->probe(VC, "binder"), <, 0);
    g_assert_null(vc_link->vc);
    /* imsd not up yet: nothing asked */
    g_assert_cmpint(registered->probe(VC, "qmimodem"), ==, 0);
    check_asked("");
    g_assert_cmpint(registered->probe((struct ofono_voicecall *)&fake_bus, "qmimodem"),
                    <, 0);
    /* imsd comes: its registration and calls are asked for */
    vc_appeared(NULL, IMSD_NAME, ":1.1", vc_link);
    check_asked("GetAll ('org.webosports.Ims.Registration',) GetCalls () ");
    teardown();
}

/* Dials go here only while imsd is registered with voice */
static void test_dial_here(void)
{
    struct ofono_phone_number ph;

    setup();
    number(&ph, "0612345678", 129);
    g_assert_cmpint(registered->probe(VC, "qmimodem"), ==, 0);
    g_assert_false(registered->dial_here(VC, &ph));
    vc_appeared(NULL, IMSD_NAME, ":1.1", vc_link);
    drop_sync();
    g_assert_false(registered->dial_here(VC, &ph));
    props("registered", FALSE, "iwlan");
    g_assert_false(registered->dial_here(VC, &ph));
    props("registering", TRUE, "iwlan");
    g_assert_false(registered->dial_here(VC, &ph));
    props("registered", TRUE, "iwlan");
    g_assert_true(registered->dial_here(VC, &ph));
    vc_vanished(NULL, IMSD_NAME, vc_link);
    g_assert_false(registered->dial_here(VC, &ph));
    teardown();
}

/* A dial: its call reported, as dialled, before oFono hears it went */
static void test_dial(void)
{
    struct ofono_phone_number ph;

    setup();
    up();
    number(&ph, "31612345678", 145);
    registered->ops->dial(VC, &ph, OFONO_CLIR_OPTION_DEFAULT, answered, &answers);
    check_asked("Dial ('+31612345678',) ");
    g_assert_cmpint(told[31].notified, ==, 0);
    reply(g_variant_new("(u)", 7));
    g_assert_cmpint(answers, ==, 1);
    g_assert_cmpint(told[31].notified, ==, 1);
    g_assert_cmpint(told[31].status, ==, OFONO_CALL_STATUS_DIALING);
    g_assert_cmpint(told[31].direction, ==, OFONO_CALL_DIRECTION_MOBILE_ORIGINATED);
    g_assert_cmpstr(told[31].number, ==, "31612345678");
    g_assert_cmpint(told[31].type, ==, 145);
    g_assert_true(told[31].ims);
    g_assert_cmpint(told[31].bearer, ==, OFONO_VOICECALL_BEARER_IWLAN);

    /* imsd's list: the same call */
    calls_changed("(7, 'alerting', false, '+31612345678', '', false)");
    g_assert_cmpint(told[31].status, ==, OFONO_CALL_STATUS_ALERTING);
    g_assert_cmpint(told[30].notified, ==, 0);

    /* a national number as it is */
    number(&ph, "0612345678", 129);
    registered->ops->dial(VC, &ph, OFONO_CLIR_OPTION_DEFAULT, answered, &answers);
    check_asked("Dial ('0612345678',) ");
    teardown();
}

/* The list before the answer to Dial: one call, not two */
static void test_dial_listed_first(void)
{
    struct ofono_phone_number ph;

    setup();
    up();
    number(&ph, "0612345678", 129);
    registered->ops->dial(VC, &ph, OFONO_CLIR_OPTION_DEFAULT, answered, &answers);
    calls_changed("(3, 'dialing', false, '0612345678', '', false)");
    g_assert_cmpint(told[31].notified, ==, 1);
    reply(g_variant_new("(u)", 3));
    g_assert_cmpint(answers, ==, 1);
    g_assert_cmpint(told[31].notified, ==, 1);
    g_assert_cmpint(told[30].notified, ==, 0);
    teardown();
}

/* A dial imsd refuses: no call, oFono hears it failed */
static void test_dial_fails(void)
{
    struct ofono_phone_number ph;

    setup();
    up();
    number(&ph, "0612345678", 129);
    registered->ops->dial(VC, &ph, OFONO_CLIR_OPTION_DEFAULT, answered, &answers);
    reply_error(G_DBUS_ERROR, G_DBUS_ERROR_FAILED);
    g_assert_cmpint(answer_errors, ==, 1);
    g_assert_cmpint(told[31].notified, ==, 0);

    /* nor without imsd: not even asked */
    vc_vanished(NULL, IMSD_NAME, vc_link);
    registered->ops->dial(VC, &ph, OFONO_CLIR_OPTION_DEFAULT, answered, &answers);
    g_assert_cmpint(answer_errors, ==, 2);
    check_asked("Dial ('0612345678',) ");
    teardown();
}

/* An incoming call, with the caller's name; its end with the reason */
static void test_incoming(void)
{
    setup();
    up();
    calls_changed("(4, 'incoming', true, '+31611111111', 'Alice', false)");
    g_assert_cmpint(told[31].status, ==, OFONO_CALL_STATUS_INCOMING);
    g_assert_cmpint(told[31].direction, ==, OFONO_CALL_DIRECTION_MOBILE_TERMINATED);
    g_assert_cmpstr(told[31].name, ==, "Alice");
    g_assert_cmpint(told[31].cnap, ==, OFONO_CNAP_VALIDITY_VALID);

    registered->ops->answer(VC, answered, &answers);
    check_asked("Answer (4,) ");
    reply(NULL);
    g_assert_cmpint(answers, ==, 1);
    calls_changed("(4, 'active', true, '+31611111111', 'Alice', false)");
    g_assert_cmpint(told[31].status, ==, OFONO_CALL_STATUS_ACTIVE);

    /* imsd says why before the list without it: told once */
    signal_("Disconnected", g_variant_new("(us)", 4, "remote"));
    calls_changed("");
    check_events("end 31 remote; ");
    teardown();
}

/* A call that leaves the list unexplained ended in error */
static void test_dropped(void)
{
    setup();
    up();
    calls_changed("(4, 'active', true, '+31611111111', '', false),"
                  "(5, 'held', false, '0622222222', '', false)");
    g_assert_cmpint(told[31].status, ==, OFONO_CALL_STATUS_ACTIVE);
    g_assert_cmpint(told[30].status, ==, OFONO_CALL_STATUS_HELD);
    g_assert_cmpint(told[31].cnap, ==, OFONO_CNAP_VALIDITY_NOT_AVAILABLE);
    calls_changed("(5, 'held', false, '0622222222', '', false)");
    check_events("end 31 error; ");
    signal_("Disconnected", g_variant_new("(us)", 5, "local"));
    check_events("end 30 local; ");
    /* unknown states are left out */
    calls_changed("(6, 'ringing', true, '0633333333', '', false)");
    g_assert_cmpint(told[31].notified, ==, 0);
    teardown();
}

/* Answer with nothing incoming: failed, imsd not asked */
static void test_answer_none(void)
{
    setup();
    up();
    calls_changed("(4, 'active', true, '0611111111', '', false)");
    registered->ops->answer(VC, answered, &answers);
    g_assert_cmpint(answer_errors, ==, 1);
    check_asked("");
    teardown();
}

/* HangupAll: each call, declining the incoming; answered after the last */
static void test_hangup_all(void)
{
    setup();
    up();
    calls_changed("(4, 'active', true, '0611111111', '', false),"
                  "(5, 'waiting', true, '0622222222', '', false)");
    registered->ops->hangup_all(VC, answered, &answers);
    g_assert_nonnull(strstr(asked->str, "Hangup (4, 'terminate')"));
    g_assert_nonnull(strstr(asked->str, "Hangup (5, 'decline')"));
    g_string_truncate(asked, 0);
    reply(NULL);
    g_assert_cmpint(answers, ==, 0);
    reply_error(G_DBUS_ERROR, G_DBUS_ERROR_FAILED);
    g_assert_cmpint(answers, ==, 0);
    g_assert_cmpint(answer_errors, ==, 1);

    /* with no calls there is nothing to do */
    calls_changed("");
    registered->ops->hangup_all(VC, answered, &answers);
    g_assert_cmpint(answers, ==, 1);
    check_asked("");
    teardown();
}

/* HangupActive: the active, dialing or ringing one, not the held */
static void test_hangup_active(void)
{
    setup();
    up();
    calls_changed("(4, 'held', true, '0611111111', '', false),"
                  "(5, 'alerting', false, '0622222222', '', false)");
    registered->ops->hangup_active(VC, answered, &answers);
    check_asked("Hangup (5, 'terminate') ");
    reply(NULL);
    g_assert_cmpint(answers, ==, 1);

    /* nothing active: failed */
    calls_changed("(4, 'held', true, '0611111111', '', false)");
    registered->ops->hangup_active(VC, answered, &answers);
    g_assert_cmpint(answer_errors, ==, 1);
    check_asked("");

    /* held ones: ReleaseAllHeld */
    registered->ops->release_all_held(VC, answered, &answers);
    check_asked("Hangup (4, 'terminate') ");
    teardown();
}

/* One call by oFono's id: imsd's id for it */
static void test_release_specific(void)
{
    setup();
    up();
    calls_changed("(4, 'active', true, '0611111111', '', false),"
                  "(9, 'incoming', true, '0622222222', '', false)");
    g_assert_cmpint(told[30].status, ==, OFONO_CALL_STATUS_INCOMING);
    registered->ops->release_specific(VC, 30, answered, &answers);
    check_asked("Hangup (9, 'decline') ");
    registered->ops->release_specific(VC, 31, answered, &answers);
    check_asked("Hangup (4, 'terminate') ");
    reply(NULL);
    reply(NULL);
    g_assert_cmpint(answers, ==, 2);
    /* one it does not have */
    registered->ops->release_specific(VC, 1, answered, &answers);
    registered->ops->release_specific(VC, -1, answered, &answers);
    g_assert_cmpint(answer_errors, ==, 2);
    check_asked("");
    teardown();
}

/* A waiting call refused: busy */
static void test_udub(void)
{
    setup();
    up();
    calls_changed("(4, 'active', true, '0611111111', '', false),"
                  "(5, 'waiting', true, '0622222222', '', false)");
    registered->ops->set_udub(VC, answered, &answers);
    check_asked("Hangup (5, 'busy') ");
    reply(NULL);
    g_assert_cmpint(answers, ==, 1);
    teardown();
}

/* CHLD=2 and CHLD=1 are imsd's Swap */
static void test_swap(void)
{
    setup();
    up();
    registered->ops->hold_all_active(VC, answered, &answers);
    registered->ops->release_all_active(VC, answered, &answers);
    check_asked("Swap (false,) Swap (true,) ");
    reply(NULL);
    reply(NULL);
    g_assert_cmpint(answers, ==, 2);
    registered->ops->send_tones(VC, "1#", answered, &answers);
    check_asked("SendTones ('1#',) ");
    teardown();
}

/* A conference answered with two calls up; with fewer it failed */
static void test_conference(void)
{
    setup();
    up();
    calls_changed("(4, 'active', true, '0611111111', '', false),"
                  "(5, 'held', false, '0622222222', '', false)");
    registered->ops->create_multiparty(VC, answered, &answers);
    check_asked("Conference () ");
    reply(NULL);
    g_assert_cmpint(answers, ==, 1);

    calls_changed("(4, 'active', true, '0611111111', '', true)");
    check_events("end 30 error; ");
    registered->ops->create_multiparty(VC, answered, &answers);
    reply(NULL);
    g_assert_cmpint(answer_errors, ==, 1);
    teardown();
}

/* The far end holds and retrieves: oFono's SSN for oFono's id */
static void test_remote_held(void)
{
    setup();
    up();
    calls_changed("(4, 'active', true, '0611111111', '', false)");
    signal_("RemoteHeld", g_variant_new("(ub)", 4, TRUE));
    signal_("RemoteHeld", g_variant_new("(ub)", 4, FALSE));
    signal_("RemoteHeld", g_variant_new("(ub)", 8, TRUE));
    check_events("ssn 31 2; ssn 31 3; ");
    teardown();
}

/* imsd gone: its calls ended; back: what it has asked for */
static void test_vanished(void)
{
    setup();
    up();
    calls_changed("(4, 'active', true, '0611111111', '', false),"
                  "(5, 'held', false, '0622222222', '', false)");
    vc_vanished(NULL, IMSD_NAME, vc_link);
    g_assert_nonnull(strstr(events->str, "end 31 error; "));
    g_assert_nonnull(strstr(events->str, "end 30 error; "));
    g_string_truncate(events, 0);
    /* once */
    vc_vanished(NULL, IMSD_NAME, vc_link);
    check_events("");
    registered->ops->hangup_all(VC, answered, &answers);
    g_assert_cmpint(answer_errors, ==, 1);
    check_asked("");

    vc_appeared(NULL, IMSD_NAME, ":1.2", vc_link);
    check_asked("GetAll ('org.webosports.Ims.Registration',) GetCalls () ");
    reply(g_variant_new_parsed("(@a{sv} {'State': <'registered'>, 'Voice': <true>,"
                               " 'Bearer': <'cellular'>},)"));
    reply(g_variant_new_parsed("(@a(usbssb) [(2, 'active', true, '0611111111', '', false)],)"));
    g_assert_cmpint(told[31].status, ==, OFONO_CALL_STATUS_ACTIVE);
    /* over LTE now */
    g_assert_cmpint(told[31].bearer, ==, OFONO_VOICECALL_BEARER_CELLULAR);
    teardown();
}

/* The atom goes with requests open: they are not answered, nor leaked */
static void test_removed(void)
{
    struct ofono_phone_number ph;

    setup();
    up();
    calls_changed("(4, 'active', true, '0611111111', '', false)");
    number(&ph, "0612345678", 129);
    registered->ops->dial(VC, &ph, OFONO_CLIR_OPTION_DEFAULT, answered, &answers);
    registered->ops->hangup_all(VC, answered, &answers);
    /* not its atom: nothing changes */
    registered->remove((struct ofono_voicecall *)&fake_bus);
    g_assert_true(vc_link->vc == VC);
    g_assert_cmpuint(g_hash_table_size(vc_link->calls), ==, 1);
    registered->remove(VC);
    g_assert_null(vc_link->vc);
    g_assert_cmpuint(g_hash_table_size(vc_link->calls), ==, 0);
    while (sent->len)
        reply_error(G_IO_ERROR, G_IO_ERROR_CANCELLED);
    g_assert_cmpint(answers + answer_errors, ==, 0);
    /* signals while there is no atom change nothing */
    calls_changed("(4, 'active', true, '0611111111', '', false)");
    signal_("Disconnected", g_variant_new("(us)", 4, "remote"));
    check_events("");
    /* imsd anew with no atom: no calls asked for, there is nowhere to put them */
    vc_vanished(NULL, IMSD_NAME, vc_link);
    g_string_truncate(asked, 0);
    vc_appeared(NULL, IMSD_NAME, ":1.3", vc_link);
    check_asked("GetAll ('org.webosports.Ims.Registration',) ");
    drop_sync();
    /* and it can attach again */
    g_assert_cmpint(registered->probe(VC, "qmimodem"), ==, 0);
    teardown();
}

/* Properties of the wrong type are left alone */
static void test_bad_props(void)
{
    GVariant *v;

    setup();
    up();
    v = g_variant_ref_sink(g_variant_new_parsed(
        "{'State': <true>, 'Voice': <'yes'>, 'Bearer': <7>}"));
    vc_update_reg(vc_link, v);
    g_variant_unref(v);
    g_assert_true(vc_link->registered);
    g_assert_true(vc_link->voice);
    g_assert_false(vc_link->cellular);
    teardown();
}

int main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);
    g_test_add_func("/voicecall-plugin/probe", test_probe);
    g_test_add_func("/voicecall-plugin/dial-here", test_dial_here);
    g_test_add_func("/voicecall-plugin/dial", test_dial);
    g_test_add_func("/voicecall-plugin/dial-listed-first", test_dial_listed_first);
    g_test_add_func("/voicecall-plugin/dial-fails", test_dial_fails);
    g_test_add_func("/voicecall-plugin/incoming", test_incoming);
    g_test_add_func("/voicecall-plugin/dropped", test_dropped);
    g_test_add_func("/voicecall-plugin/answer-none", test_answer_none);
    g_test_add_func("/voicecall-plugin/hangup-all", test_hangup_all);
    g_test_add_func("/voicecall-plugin/hangup-active", test_hangup_active);
    g_test_add_func("/voicecall-plugin/release-specific", test_release_specific);
    g_test_add_func("/voicecall-plugin/udub", test_udub);
    g_test_add_func("/voicecall-plugin/swap", test_swap);
    g_test_add_func("/voicecall-plugin/conference", test_conference);
    g_test_add_func("/voicecall-plugin/remote-held", test_remote_held);
    g_test_add_func("/voicecall-plugin/vanished", test_vanished);
    g_test_add_func("/voicecall-plugin/removed", test_removed);
    g_test_add_func("/voicecall-plugin/bad-props", test_bad_props);
    return g_test_run();
}
