/*
 * luneos-imsd - userspace IMS client for modems that do no IMS
 *
 * Copyright (C) 2026 Herman van Hazendonk <github.com@herrie.org>
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef IMSD_H
#define IMSD_H

#include <glib.h>
#include <gio/gio.h>
#include <stdint.h>
#include <netinet/in.h>
#include <sys/socket.h>

#define IMSD_MAX_PCSCF 4

/* socket addresses (addr.c) from and to text, IPv4 or IPv6 */
gboolean ims_addr_to_sockaddr(const char *s, guint16 port, struct sockaddr_storage *ss,
                              socklen_t *len);
/* the address (an IPv4-mapped IPv6 one as IPv4), and its port if asked */
char *ims_addr_from_sockaddr(const struct sockaddr_storage *ss, guint16 *port);

/* What luneos-vowifi publishes in /run/luneos-vowifi/ims.env */
/* what the registration runs over: the ePDG tunnel over Wi-Fi, or the
 * LTE IMS PDN */
typedef enum {
    IMS_BEARER_EPDG,
    IMS_BEARER_LTE
} ImsBearer;

typedef struct {
    ImsBearer bearer;
    char *vip;                      /* our IMS address, bound by every
                                     * socket: the tunnel's inner one
                                     * (IPv4), or the PDN's (IPv4 or IPv6) */
    char *pcscf[IMSD_MAX_PCSCF];
    int n_pcscf;
    /* the ePDG tunnel */
    char *local;                    /* outer (Wi-Fi) address */
    char *epdg;                     /* ePDG outer address */
    guint32 reqid;                  /* the tunnel CHILD_SA's reqid */
    /* the LTE IMS PDN */
    char *iface;
    char *gateway;                  /* may be NULL */
    guint prefix;                   /* of vip */
    gboolean addr_added;            /* by imsd, so to take off again */
} ImsEnv;

ImsEnv *ims_env_load(const char *path, GError **error);
void ims_env_free(ImsEnv *env);
gboolean ims_env_equal(const ImsEnv *a, const ImsEnv *b);
/* Parse the KEY=VALUE text itself (exposed for the tests) */
ImsEnv *ims_env_parse(const char *text, GError **error);
/* the LTE IMS PDN from oFono's ConnectionContext Settings and IPv6.Settings
 * (a{sv}, either may be NULL): an IPv4 Interface and Address (Method
 * static) if there is one, else a global IPv6 Address. The P-CSCFs are
 * those of the address's family from the settings' ProxyCSCF, else from
 * pcscf. G_IO_ERROR_NOT_FOUND: an address but no P-CSCF for it. */
ImsEnv *ims_env_from_pdn(GVariant *settings, GVariant *settings6, const char *const *pcscf,
                         GError **error);
ImsEnv *ims_env_copy(const ImsEnv *env);

/* addresses: AF_INET, AF_INET6 or 0 for neither */
int ims_addr_family(const char *s);
/* an address as a SIP URI or Via host: IPv6 in brackets (RFC 3261 25.1) */
char *ims_sip_host(const char *addr);
/* a URI's host (bracketed or not) is addr */
gboolean ims_sip_host_is(const char *host, const char *addr);

/* the LTE IMS PDN's interface: link up, address (unless it is there
 * already), a source rule and a default route in imsd's own table, or on a
 * kernel without policy routing host routes to the P-CSCFs in the main
 * table; and undone, host routes included */
gboolean ims_netcfg_up(ImsEnv *env, GError **error);
void ims_netcfg_down(const ImsEnv *env);
/* without policy routing, a main-table host route to a media peer for as
 * long as it has users (each route_peer needs an unroute_peer); otherwise
 * nothing to do. Only after ims_netcfg_up and before ims_netcfg_down. */
gboolean ims_netcfg_route_peer(const char *addr, GError **error);
void ims_netcfg_unroute_peer(const char *addr);

/* the firewall hole for the sec-agree server port (fw.c): udp and tcp to
 * addr:port, IPsec transport mode only; add or remove */
gboolean ims_fw_allow(const char *addr, guint16 port, gboolean add, GError **error);
char **ims_fw_argv(const char *addr, guint16 port, const char *proto, gboolean add);
/* the PDN's address (vip) still on its interface: the modem may hand the
 * bearer a new one, and whoever owns the interface swaps it under us */
gboolean ims_netcfg_addr_present(const ImsEnv *env);
/* the rtnetlink requests, IPv4 or IPv6 by the addresses, exposed for the
 * tests; 0 if they do not fit or the addresses are not of one family */
gsize ims_rtnl_link_up(guint8 *buf, gsize size, int ifindex);
gsize ims_rtnl_addr(guint8 *buf, gsize size, gboolean add, int ifindex, const char *addr,
                    guint prefix);
gsize ims_rtnl_rule(guint8 *buf, gsize size, gboolean add, const char *from, guint32 table,
                    guint32 priority);
gsize ims_rtnl_default_route(guint8 *buf, gsize size, gboolean add, int ifindex,
                             const char *gateway, const char *src, guint32 table);
gsize ims_rtnl_host_route(guint8 *buf, gsize size, gboolean add, int ifindex,
                          const char *dst, const char *gateway, const char *src);

/* a feature (voice, SMS) from its default and its --x / --no-x switches;
 * --no-x wins */
gboolean ims_feature_on(gboolean by_default, gboolean on, gboolean off);

/* the serving LTE cell, for P-Access-Network-Info */
typedef struct {
    char mcc[4];
    char mnc[4];
    guint tac;                      /* 16 bits */
    guint eci;                      /* 28 bits */
} ImsCell;

/* P-Access-Network-Info's value (TS 24.229 7.2A.4): IEEE-802.11 over the
 * ePDG, 3GPP-E-UTRAN-FDD with the cell (if known) over LTE */
char *ims_pani(ImsBearer bearer, const ImsCell *cell);
/* oFono's NetworkRegistration properties: registered (or roaming) on
 * LTE, whatever else is known */
gboolean ims_netreg_on_lte(GVariant *props);
/* the same: the cell, if registered on LTE and oFono gives all of it
 * (LocationAreaCode is the TAC there; a Samsung RIL leaves the cell out
 * part of the time) */
gboolean ims_cell_from_netreg(GVariant *props, ImsCell *cell);
/* ConnectionManager.GetContexts' a(oa{sv}): the first context of Type
 * "ims", with whether it is active and its Settings and IPv6.Settings
 * (a{sv}, to unref) */
gboolean ims_pdn_find(GVariant *contexts, char **path, gboolean *active,
                      GVariant **settings, GVariant **settings6);

/* DHCPv6 (RFC 8415) for the P-CSCF of an IPv6 IMS PDN (RFC 3319, TS 24.229
 * 9.2.1): an Information-Request asking for options 21 and 22, and its
 * Reply's P-CSCF addresses. The builder and parser are exposed for the
 * tests. */
gsize ims_dhcp6_info_request(guint8 *buf, gsize size, guint32 xid, const guint8 *duid,
                             gsize duid_len, guint16 elapsed_cs);
/* the addresses (NULL-terminated, to g_strfreev) of a Reply to xid; NULL
 * if it is not one or carries no usable address. domains, if not NULL,
 * gets option 21's names (to g_strfreev, or NULL; always NULL with no
 * address). */
char **ims_dhcp6_parse_reply(const guint8 *msg, gsize len, guint32 xid, char ***domains);
/* whether msg is a Reply to xid, P-CSCF or not */
gboolean ims_dhcp6_is_reply(const guint8 *msg, gsize len, guint32 xid);
typedef struct _ImsDhcp6 ImsDhcp6;
/* addrs (the callback's, to g_strfreev) NULL: a Reply with no usable
 * P-CSCF, or no answer in about a minute. The callback may free q. */
typedef void (*ImsDhcp6Func)(ImsDhcp6 *q, char **addrs, gpointer user_data);
/* NULL (with error) if no socket could be had; done runs once, unless
 * the query is freed first */
ImsDhcp6 *ims_dhcp6_query(const char *iface, ImsDhcp6Func done, gpointer user_data,
                          GError **error);
/* the same to a given server and ports, iface NULL for any: for the tests */
ImsDhcp6 *ims_dhcp6_query_to(const char *iface, const char *server, guint16 server_port,
                             guint16 client_port, ImsDhcp6Func done, gpointer user_data,
                             GError **error);
void ims_dhcp6_free(ImsDhcp6 *q);
/* the environment to register in: either there is, the LTE PDN first if
 * prefer_lte, else the ePDG; NULL for none */
const ImsEnv *ims_bearer_choose(const ImsEnv *epdg, const ImsEnv *lte, gboolean prefer_lte);
gboolean ims_lte_pdn_wanted(gboolean epdg_up, gboolean prefer_lte, ImsBearer registered_over,
                            gboolean reg_active, gboolean given_up);
gboolean ims_wait_for_lte(gboolean prefer_lte, gboolean lte_ready, gboolean lte_up,
                          gboolean given_up, gboolean in_call);
gboolean ims_wait_for_epdg(gboolean prefer_lte, gboolean epdg_pending, gboolean epdg_up,
                           gboolean in_call);

/* The Wi-Fi calling preference (oFono's IMS WfcPreference) */
typedef enum {
    IMS_WFC_WIFI,                     /* Wi-Fi first */
    IMS_WFC_CELLULAR,                 /* cellular first */
    IMS_WFC_WIFI_ONLY,
} ImsWfc;
gboolean ims_wfc_parse(const char *str, ImsWfc *wfc);
const char *ims_wfc_name(ImsWfc wfc);
/* a modem with its own IMS over LTE (--modem-ims): whether that is to be
 * on, with the ePDG tunnel up and usable or not */
gboolean ims_modem_ims_wanted(ImsWfc wfc, gboolean epdg_up);
/* whether to switch it now: not while a call is up on the side that
 * would lose it */
gboolean ims_modem_ims_switch_now(gboolean on, gboolean modem_calls, gboolean imsd_calls);
/* cellular first: the ePDG tunnel held down while the modem is registered */
gboolean ims_modem_ims_hold(ImsWfc wfc, gboolean modem_registered);
/* and imsd off the ePDG at once, not when the tunnel is gone */
gboolean ims_modem_ims_leave_epdg(ImsWfc wfc, gboolean modem_registered, gboolean imsd_calls);

/* The modem's own IMS through oFono (modemims.c). changed runs when its
 * registration, the preference or the modem's calls change. */
typedef struct _ImsModemIms ImsModemIms;
typedef void (*ImsModemImsFunc)(ImsModemIms *m, gpointer data);
ImsModemIms *ims_modem_ims_new(GDBusConnection *bus, const char *modem, ImsWfc fallback,
                               ImsModemImsFunc changed, gpointer data);
void ims_modem_ims_free(ImsModemIms *m);
/* oFono's WfcPreference, the fallback while it has none */
ImsWfc ims_modem_ims_preference(const ImsModemIms *m);
gboolean ims_modem_ims_registered(const ImsModemIms *m);
gboolean ims_modem_ims_calls(const ImsModemIms *m);
/* switch it on or off, now or once no call is in the way (imsd_calls:
 * imsd's are up); asked again until oFono has done it */
void ims_modem_ims_set_wanted(ImsModemIms *m, gboolean on, gboolean imsd_calls);
/* stopping: switch it back on, if imsd switched it off, and wait for that */
void ims_modem_ims_restore(ImsModemIms *m);

/* the LTE IMS PDN through oFono: changed runs with the environment once
 * it is up (its interface set up) and with NULL when it goes; cell_changed
 * with the LTE cell or NULL off LTE */
typedef struct _ImsPdn ImsPdn;
typedef void (*ImsPdnFunc)(ImsPdn *pdn, const ImsEnv *env, gpointer user_data);
typedef void (*ImsPdnCellFunc)(ImsPdn *pdn, const ImsCell *cell, gpointer user_data);
ImsPdn *ims_pdn_new(GDBusConnection *bus, const char *modem, const char *apn,
                    const char *const *pcscf, ImsPdnFunc changed,
                    ImsPdnCellFunc cell_changed, gpointer user_data);
void ims_pdn_free(ImsPdn *pdn);
typedef void (*ImsPdnReadyFunc)(ImsPdn *pdn, gpointer user_data);
gboolean ims_pdn_lte_ready(const ImsPdn *pdn);
gboolean ims_pdn_active(const ImsPdn *pdn);
/* func: told when ims_pdn_lte_ready() or ims_pdn_active() changes */
void ims_pdn_set_ready_func(ImsPdn *pdn, ImsPdnReadyFunc func, gpointer user_data);
void ims_pdn_release(ImsPdn *pdn);
void ims_pdn_freeze(ImsPdn *pdn);
/* calls are up over the PDN: while the context stays active it is kept,
 * whatever the registration with the network says for a moment */
void ims_pdn_set_busy(ImsPdn *pdn, gboolean busy);
/* FALSE: the context is not activated, and deactivated unless calls are on it */
void ims_pdn_set_wanted(ImsPdn *pdn, gboolean wanted);

/* The SIM, from oFono */
typedef struct {
    char *modem;
    char *imsi;
    char *mcc;
    char *mnc;
    char *imei;
    char *usim;                     /* USimApplication object path */
    /* the ISIM's identities, where oFono read them (TS 31.103 4.2.2-4.2.4);
     * NULL: the ones derived from the IMSI (TS 23.003 13.3-13.4B) */
    char *impi;
    char *impu;
    char *domain;
    char *isim;                     /* ISimApplication object path, if the card has one */
    /* the card has an ISIM, but oFono has not read all three of its
     * identities (yet): registering now would mix the ISIM's with derived
     * ones, which the network rejects. Wait, or ims_sim_drop_isim(). */
    gboolean isim_pending;
} ImsSim;

/* register as a card without an ISIM: the identities derived from the IMSI,
 * and AKA on the USIM (for an ISIM whose identities cannot be read) */
void ims_sim_drop_isim(ImsSim *sim);

ImsSim *ims_sim_read(GDBusConnection *bus, const char *modem, GError **error);
void ims_sim_free(ImsSim *sim);

/* calls func when a modem or its SIM may have become usable: powered or
 * online, the SIM present or read, SimAuthentication up. modem NULL: any */
typedef void (*ImsModemFunc)(gpointer user_data);
typedef struct _ImsModemWatch ImsModemWatch;
ImsModemWatch *ims_modem_watch_new(GDBusConnection *bus, const char *modem,
                                   ImsModemFunc func, gpointer user_data);
void ims_modem_watch_free(ImsModemWatch *w);
gboolean ims_modem_change_usable(const char *iface, const char *name, GVariant *value);

typedef enum {
    IMS_AKA_OK,
    IMS_AKA_SYNC_FAILURE,           /* auts is set */
    IMS_AKA_FAILED
} ImsAkaResult;

typedef struct {
    ImsAkaResult result;
    guint8 res[16];
    gsize res_len;
    guint8 ck[16];
    guint8 ik[16];
    guint8 auts[14];
    char *error;
    gboolean busy;                    /* the SIM answering another (InProgress) */
} ImsAka;

typedef void (*ImsAkaFunc)(const ImsAka *aka, gpointer user_data);
void ims_sim_aka(GDBusConnection *bus, const ImsSim *sim,
                 const guint8 rand[16], const guint8 autn[16],
                 ImsAkaFunc done, gpointer user_data);

/* Identities derived from the USIM (TS 23.003 13.3, 13.4B) */
char *ims_home_domain(const ImsSim *sim);
/* the conference factory URI for the SIM's home network: a known one, else
 * TS 23.003 13.10's sip:mmtel@conf-factory.<home domain> */
char *ims_conf_factory(const ImsSim *sim);
char *ims_impi(const ImsSim *sim);
char *ims_temp_impu(const ImsSim *sim);
char *ims_instance_urn(const ImsSim *sim);  /* NULL without an IMEI */

/* Digest (RFC 2617 / 3310 AKAv1-MD5) */
typedef struct {
    char *realm;
    char *nonce;
    char *algorithm;
    char *opaque;
    gboolean qop_auth;
} ImsChallenge;

gboolean ims_challenge_parse(const char *www_authenticate, ImsChallenge *out);
void ims_challenge_clear(ImsChallenge *c);
/* returns the Authorization header value; password is the raw RES (or empty
 * for a resync), extra is appended as is (e.g. auts="...") or NULL */
char *ims_digest_authorization(const ImsChallenge *c, const char *username,
                               const char *method, const char *uri,
                               const guint8 *password, gsize password_len,
                               guint32 nc, const char *cnonce,
                               const char *extra);
/* the bare response hash, exposed for the tests */
char *ims_digest_response(const char *username, const char *realm,
                          const guint8 *password, gsize password_len,
                          const char *method, const char *uri,
                          const char *nonce, const char *nc,
                          const char *cnonce, gboolean qop_auth);

/* sec-agree (RFC 3329, TS 33.203) */
typedef struct {
    char *alg;
    char *ealg;
    guint32 spi_c;
    guint32 spi_s;
    guint16 port_c;
    guint16 port_s;
    double q;
} ImsSecMech;

/* Parse Security-Server values (one or several, comma separated) */
GArray *ims_sec_parse(const char *value);         /* of ImsSecMech */
void ims_sec_mech_clear(ImsSecMech *m);
gboolean ims_sec_supported(const ImsSecMech *m);

/* XFRM: the four IMS SAs with their policies, nested in the ePDG tunnel */
typedef struct {
    char *ue;                        /* inner address */
    char *pcscf;
    char *tunnel_local;
    char *tunnel_remote;
    guint32 tunnel_reqid;
    guint16 port_uc, port_us, port_pc, port_ps;
    guint32 spi_uc, spi_us, spi_pc, spi_ps;
    char *alg;
    char *ealg;
    guint8 ik[16];
    guint8 ck[16];
    guint32 reqid_base;
    gboolean installed;
} ImsSaSet;

/* where the XFRM netlink messages go: the kernel, or (for the tests) a
 * function that returns 0 or -errno; NULL puts the kernel back */
struct nlmsghdr;
typedef int (*ImsXfrmSender)(struct nlmsghdr *nh, GError **error);
void ims_xfrm_set_sender(ImsXfrmSender send);
gboolean ims_xfrm_install(ImsSaSet *set, GError **error);
void ims_xfrm_remove(ImsSaSet *set);
void ims_sa_set_free(ImsSaSet *set);

/* SIP transport: UDP and TCP on the inner address */
typedef struct _ImsTransport ImsTransport;
typedef enum { IMS_TP_UDP, IMS_TP_TCP } ImsTpKind;
typedef void (*ImsTpRecvFunc)(ImsTransport *tp, const char *data, gsize len,
                              ImsTpKind kind, const char *peer_addr,
                              guint16 peer_port, guint16 local_port,
                              gpointer user_data);

ImsTransport *ims_transport_new(const char *addr, guint16 port_c,
                                guint16 port_s, ImsTpRecvFunc recv,
                                gpointer user_data, GError **error);
void ims_transport_free(ImsTransport *tp);
/* UDP from port_c (or from port_s if from_server) */
gboolean ims_transport_send_udp(ImsTransport *tp, gboolean from_server,
                                const char *dst, guint16 dport,
                                const char *data, gsize len, GError **error);
/* TCP from port_c to dst:dport, connecting on first use */
gboolean ims_transport_send_tcp(ImsTransport *tp, const char *dst,
                                guint16 dport, const char *data, gsize len,
                                GError **error);
/* send a response back the way the request came */
gboolean ims_transport_reply(ImsTransport *tp, ImsTpKind kind,
                             const char *peer, guint16 peer_port,
                             guint16 local_port, const char *data, gsize len,
                             GError **error);
guint16 ims_transport_port_c(ImsTransport *tp);
guint16 ims_transport_port_s(ImsTransport *tp);
/* Split complete SIP messages off a TCP stream buffer; exposed for tests.
 * Returns the length of the first complete message or 0. */
gsize ims_sip_frame_length(const char *buf, gsize len);

/* Registration */
typedef enum {
    IMS_REG_IDLE,
    IMS_REG_REGISTERING,
    IMS_REG_REGISTERED,
    IMS_REG_FAILED
} ImsRegState;

const char *ims_reg_state_name(ImsRegState s);
gboolean ims_epdg_hold(gboolean over_lte, ImsRegState state, gboolean lte_going,
                       gboolean given_up);
gboolean ims_hold_write(const char *path, gboolean on, GError **error);
#define IMS_RESTART_TRIES 2
gboolean ims_restart_write(const char *path, const char *vip, GError **error);
gboolean ims_give_up_epdg(gboolean prefer_lte, ImsBearer bearer, ImsRegState state,
                          gboolean heard, guint restarts);
gboolean ims_tunnel_restart_wanted(ImsBearer bearer, ImsRegState state, gboolean heard,
                                   guint restarts);

typedef struct _ImsReg ImsReg;
typedef void (*ImsRegStateFunc)(ImsReg *reg, ImsRegState state,
                                gpointer user_data);

ImsReg *ims_reg_new(GDBusConnection *bus, const char *modem,
                    ImsRegStateFunc changed, gpointer user_data);
void ims_reg_free(ImsReg *reg);
void ims_reg_start(ImsReg *reg, const ImsEnv *env);
/* de-register (if registered) and drop the SAs; done() runs when finished */
void ims_reg_stop(ImsReg *reg, GCallback done, gpointer user_data);
/* register over env instead: when registered over a bearer that is still
 * there (old_reachable), de-register over it first, then register anew */
void ims_reg_switch(ImsReg *reg, const ImsEnv *env, gboolean old_reachable);
/* the network is back (LTE regained): a registration waiting out its
 * backoff tries again now, from the shortest backoff */
void ims_reg_retry_now(ImsReg *reg, const char *why);
/* the same on regaining LTE, but not after the network refused the last
 * registration, and at most once a minute */
void ims_reg_retry_on_coverage(ImsReg *reg);
/* the tunnel went away: drop the registration without a de-REGISTER */
void ims_reg_abandon(ImsReg *reg);
ImsRegState ims_reg_state(ImsReg *reg);
const char *const *ims_reg_associated_uris(ImsReg *reg);
const char *ims_reg_pcscf(ImsReg *reg);

/* For the call module: everything the transport hands up that is not REGISTER
 * traffic, while registered. msg is libosip2's osip_message_t. */
typedef void (*ImsRegSipFunc)(ImsReg *reg, void *msg, ImsTpKind kind,
                              const char *peer, guint16 peer_port,
                              guint16 local_port, gpointer user_data);
/* "iwlan" or "cellular", as oFono's IpMultimediaSystem names them */
const char *ims_bearer_name(ImsBearer bearer);
ImsBearer ims_reg_bearer(ImsReg *reg);
/* any answer over the current bearer since it was given */
gboolean ims_reg_heard(ImsReg *reg);
/* a request over the registration's flow went unanswered: register anew */
void ims_reg_flow_failed(ImsReg *reg, const char *why);
/* the cell we are on, NULL when not known; and P-Access-Network-Info */
void ims_reg_set_cell(ImsReg *reg, const ImsCell *cell);
char *ims_reg_pani(ImsReg *reg);
void ims_reg_set_voice(ImsReg *reg, gboolean voice);
void ims_reg_set_sms(ImsReg *reg, gboolean sms);
const char *ims_reg_modem(ImsReg *reg);
gboolean ims_reg_sms(ImsReg *reg);
/* the handler set now, for a module that takes what is its own first */
ImsRegSipFunc ims_reg_sip_handler(ImsReg *reg, gpointer *data);
gboolean ims_reg_voice(ImsReg *reg);
void ims_reg_set_sip_handler(ImsReg *reg, ImsRegSipFunc cb, gpointer data);
/* a new request over the protected TCP connection to the P-CSCF */
gboolean ims_reg_send(ImsReg *reg, const char *msg, GError **error);
/* the same with a body that may hold NULs */
gboolean ims_reg_send_len(ImsReg *reg, const char *msg, gsize len, GError **error);
/* a response the way its request came */
/* the port of a SIP message's top Via sent-by, 0 if none is given */
guint16 ims_sip_via_port(const char *msg);
gboolean ims_reg_reply(ImsReg *reg, ImsTpKind kind, const char *peer,
                       guint16 pport, guint16 lport, const char *msg,
                       GError **error);
const char *ims_reg_vip(ImsReg *reg);
guint16 ims_reg_port_us(ImsReg *reg);
const char *ims_reg_domain(ImsReg *reg);
/* the SIM's conference factory (ims_conf_factory), once the SIM is read */
const char *ims_reg_conf_factory(ImsReg *reg);
char *ims_reg_contact(ImsReg *reg);
const char *ims_reg_public_uri(ImsReg *reg);
char *ims_reg_route(ImsReg *reg);
char *ims_reg_sec_agree_headers(ImsReg *reg);

/* SDP for voice: AMR-WB/AMR, telephone-event */
typedef struct {
    char *addr;                      /* remote media address */
    guint16 port;
    int pt;
    char *codec;                     /* "AMR-WB" or "AMR" */
    guint clock;
    gboolean octet_align;            /* FALSE: bandwidth-efficient */
    char *fmtp;                      /* the remote's, echoed in an answer */
    int dtmf_pt;                     /* -1: none */
    gboolean send, recv;             /* from our side */
} ImsSdpMedia;

char *ims_sdp_offer(const char *vip, guint16 port, guint64 id, guint ver);
char *ims_sdp_answer(const char *vip, guint16 port, const ImsSdpMedia *m,
                     guint64 id, guint ver, gboolean hold);
char *ims_sdp_reoffer(const char *vip, guint16 port, const ImsSdpMedia *m,
                      guint64 id, guint ver, gboolean hold, gboolean remote_hold);
gboolean ims_sdp_parse(const char *sdp, ImsSdpMedia *out, GError **error);
void ims_sdp_media_clear(ImsSdpMedia *m);

/* AMR RTP payload formats (RFC 4867 4.3/4.4) */
int ims_amr_frame_bits(gboolean wb, guint ft);
gssize ims_amr_be_to_oa(gboolean wb, const guint8 *in, gsize len,
                        guint8 *out, gsize size);
gssize ims_amr_oa_to_be(gboolean wb, const guint8 *in, gsize len,
                        guint8 *out, gsize size);
GBytes *ims_amr_rtp_convert(gboolean wb, gboolean to_octet_aligned,
                            const guint8 *pkt, gsize len);
/* an RTP packet of telephone-event payload type pt (RFC 4733 2.3): its
 * key, whether it ends the event, and the event's RTP timestamp */
gboolean ims_rtp_dtmf_event(const guint8 *pkt, gsize len, int pt, char *key,
                            gboolean *end, guint32 *ts);

/* RTP media through GStreamer */
typedef struct _ImsMedia ImsMedia;
ImsMedia *ims_media_new(const char *vip, GError **error);
guint16 ims_media_port(ImsMedia *m);
gboolean ims_media_start(ImsMedia *m, const ImsSdpMedia *remote, GError **error);
gboolean ims_media_dtmf(ImsMedia *m, char key, gboolean start);
void ims_media_stop(ImsMedia *m);
/* RTP packets received, and how many of them the jitter buffer played */
void ims_media_rx_stats(ImsMedia *m, guint *received, guint64 *played);
void ims_media_free(ImsMedia *m);

/* tones.c: ringback and keypad tones played on the phone itself */
void ims_tones_ringback(gboolean on);
void ims_tones_dtmf(char key, gboolean start);
void ims_tones_stop(void);

/* Voice calls */
typedef enum {
    IMS_CALL_DIALING,
    IMS_CALL_ALERTING,
    IMS_CALL_INCOMING,
    IMS_CALL_ACTIVE,
    IMS_CALL_HELD,
    IMS_CALL_WAITING                  /* incoming while another call is up */
} ImsCallState;

typedef enum {
    IMS_CALL_END_LOCAL,
    IMS_CALL_END_REMOTE,
    IMS_CALL_END_ERROR
} ImsCallEnd;

typedef enum {
    IMS_CALL_HANGUP_TERMINATE,
    IMS_CALL_HANGUP_BUSY,             /* an incoming call: 486 */
    IMS_CALL_HANGUP_DECLINE           /* an incoming call: 603 */
} ImsCallHangup;

typedef struct _ImsCalls ImsCalls;
typedef void (*ImsCallsFunc)(ImsCalls *calls, gpointer user_data);
/* the end of a request that takes a SIP round trip (hold, resume, swap) */
typedef void (*ImsCallsDoneFunc)(ImsCalls *calls, gboolean ok, gpointer user_data);
typedef void (*ImsCallsDisconnectFunc)(ImsCalls *calls, guint id, ImsCallEnd why,
                                       gpointer user_data);
/* the far end held (held TRUE) or resumed call id */
typedef void (*ImsCallsRemoteHoldFunc)(ImsCalls *calls, guint id, gboolean held,
                                       gpointer user_data);

const char *ims_call_state_name(ImsCallState s);
ImsCalls *ims_calls_new(ImsReg *reg, ImsCallsFunc changed,
                        ImsCallsDisconnectFunc disconnected, ImsCallsFunc ring,
                        gpointer user_data);
void ims_calls_free(ImsCalls *calls);
void ims_calls_set_remote_hold_handler(ImsCalls *calls, ImsCallsRemoteHoldFunc func,
                                       gpointer user_data);
guint ims_calls_dial(ImsCalls *calls, const char *number, GError **error);
gboolean ims_calls_answer(ImsCalls *calls, guint id, GError **error);
gboolean ims_calls_hangup(ImsCalls *calls, guint id, ImsCallHangup how, GError **error);
gboolean ims_calls_send_tones(ImsCalls *calls, const char *tones, GError **error);
/* hold (or resume) our side of a call: a re-INVITE with sendonly (sendrecv),
 * TS 24.610 4.5.2. The state follows the 2xx; done runs then, or with FALSE
 * on a failure. Only one such request per call at a time. */
gboolean ims_calls_hold(ImsCalls *calls, guint id, gboolean hold,
                        ImsCallsDoneFunc done, gpointer user_data, GError **error);
/* TS 22.030 CHLD 2 (hangup_active FALSE) and CHLD 1 (TRUE), as oFono's
 * HoldAndAnswer, SwapCalls and ReleaseAndAnswer want them: hold (or end)
 * the active call, then answer the waiting call or else resume the held
 * one. done runs once all of it is through. */
gboolean ims_calls_swap(ImsCalls *calls, gboolean hangup_active,
                        ImsCallsDoneFunc done, gpointer user_data, GError **error);
/* merge the two calls into a network conference (TS 24.147 5.3.1.5.3,
 * RFC 4579): an INVITE to the conference factory, then a REFER with Replaces
 * for each call. The calls stay, as the conference's parties: their state is
 * the conference's, a hang-up takes one party out (REFER with method=BYE),
 * the last one ends it. With a conference already up, the other call joins
 * it. done runs once every REFER is answered. */
gboolean ims_calls_conference(ImsCalls *calls, ImsCallsDoneFunc done,
                              gpointer user_data, GError **error);
/* the factory URI; NULL for the default of TS 23.003 13.10,
 * sip:mmtel@conf-factory.<home domain> */
void ims_calls_set_conference_factory(ImsCalls *calls, const char *uri);
void ims_calls_drop_all(ImsCalls *calls);
/* a(usbssb): id, state, incoming, number, name, in a conference */
GVariant *ims_calls_list(ImsCalls *calls);
void ims_calls_sip(ImsReg *reg, void *msg, ImsTpKind kind, const char *peer,
                   guint16 pport, guint16 lport, gpointer user_data);

/* SMS over IP (TS 24.341): the relay layer it carries (TS 24.011 7.3) */
typedef enum {
    IMS_RP_DATA_MS = 0,               /* MS -> network */
    IMS_RP_DATA_N = 1,
    IMS_RP_ACK_MS = 2,
    IMS_RP_ACK_N = 3,
    IMS_RP_ERROR_MS = 4,
    IMS_RP_ERROR_N = 5,
    IMS_RP_SMMA = 6
} ImsRpType;

typedef struct {
    ImsRpType type;
    guint8 mr;                        /* RP-Message Reference */
    GBytes *oa;                       /* RP-DATA N->MS: the SC address, as
                                       * oFono's PDU starts (length, TOA, BCD) */
    GBytes *ud;                       /* the TPDU, if there is one */
    int cause;                        /* RP-ERROR: RP-Cause, else -1 */
} ImsRp;

/* the SC address as oFono gives it, "+digits", digits or +CSCA's "<n>",<type>,
 * as "+digits" or digits; NULL if it has no closing quote */
char *ims_rp_sc_number(const char *raw);
/* the SC address (+E.164 or national digits) as length, TOA, BCD */
GBytes *ims_rp_address(const char *number, GError **error);
/* and back: "+316..." or the digits; NULL if malformed */
char *ims_rp_address_str(const guint8 *addr, gsize len);
GBytes *ims_rp_data_ms(guint8 mr, const char *smsc, const guint8 *tpdu, gsize tpdu_len,
                       GError **error);
/* RP-ACK with an empty SMS-DELIVER-REPORT; RP-ERROR with its cause */
GBytes *ims_rp_ack_ms(guint8 mr);
GBytes *ims_rp_error_ms(guint8 mr, guint8 cause);
gboolean ims_rp_parse(const guint8 *data, gsize len, ImsRp *out, GError **error);
void ims_rp_clear(ImsRp *rp);

/* SMS over IP: sending and receiving, over the registration */
typedef struct _ImsSms ImsSms;
/* a message or a status report in: pdu is the SC address (length first,
 * 0 for none) then the TPDU, as oFono takes it; acknowledge the token */
typedef void (*ImsSmsPduFunc)(ImsSms *sms, guint token, const guint8 *pdu, gsize len,
                              gpointer user_data);
typedef enum {
    IMS_SMS_SENT,                     /* the SC's RP-ACK */
    IMS_SMS_RP_ERROR,                 /* the SC's RP-ERROR: final */
    IMS_SMS_SIP_REFUSED,              /* the MESSAGE refused: CS may do */
    IMS_SMS_TIMEOUT,                  /* no RP-ACK in time */
    IMS_SMS_DROPPED                   /* the registration went */
} ImsSmsResult;

/* an SMS-SUBMIT's fate; tp_mr is its TP-MR */
typedef void (*ImsSmsSentFunc)(ImsSms *sms, ImsSmsResult result, guint8 tp_mr,
                               gpointer user_data);

/* takes the MESSAGEs from the registration's SIP handler, passing the rest
 * on to the one set before (calls); adds +g.3gpp.smsip to the REGISTER */
ImsSms *ims_sms_new(ImsReg *reg, ImsSmsPduFunc incoming, ImsSmsPduFunc report,
                    gpointer user_data);
/* before the calls module is freed */
void ims_sms_free(ImsSms *sms);
/* the SC's PSI (TS 24.341 5.3.1.2); without one the SC number's SIP URI */
void ims_sms_set_psi(ImsSms *sms, const char *psi);
/* how long to wait for the SC's RP-ACK (default 40 s) */
void ims_sms_set_timeout(ImsSms *sms, guint ms);
/* smsc: "+E.164"; tpdu an SMS-SUBMIT, whose TP-MR is set here; done once
 * the SC's RP-ACK or RP-ERROR is in, the MESSAGE refused or 40 s pass */
gboolean ims_sms_send(ImsSms *sms, const char *smsc, const guint8 *tpdu, gsize len,
                      ImsSmsSentFunc done, gpointer user_data, GError **error);
/* RP-ACK (ok) or RP-ERROR for an incoming message or report */
gboolean ims_sms_ack(ImsSms *sms, guint token, gboolean ok, GError **error);
/* the registration is gone: sends in flight fail */
void ims_sms_drop_all(ImsSms *sms);

/* audiod: the call mode for calls whose audio is on the host */
void ims_audiod_init(GMainContext *ctx);
/* lines_json: the "lines" array of phone/CallStatusUpdate */
void ims_audiod_report(const char *lines_json);

/* small helpers */
void ims_random_bytes(void *buf, gsize len);
char *ims_random_token(gsize bytes);
void ims_log_redacted(const char *prefix, const char *text);
void ims_redact_add(const char *secret);

#endif /* IMSD_H */
