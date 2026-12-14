# luneos-imsd

IMS client for LuneOS phones whose modem does no IMS itself (for example
the Samsung Galaxy A3 2015). It rides on the VoWiFi ePDG tunnel that
`luneos-vowifi` brings up with strongSwan, or (with `--lte`) on the LTE
IMS PDN through oFono, and does the IMS side on the host:

- IMS-AKA on the USIM through oFono (`SimAuthentication.UmtsAuthenticate`),
  including the AUTS resynchronisation (RFC 3310)
- sec-agree (RFC 3329, TS 33.203): the four IPsec transport SAs to the
  P-CSCF, installed over netlink XFRM and nested in the ePDG tunnel
- registration, refresh before expiry, de-registration on stop
  (TS 24.229 5.1.1), with a back-off and a stop after two rejections so a
  misconfiguration cannot get the SIM barred; a retry comes at once when
  oFono reports the modem powered or online or the SIM read
- in airplane mode (radio off, Wi-Fi on): the SIM of a powered modem is
  used whether or not the modem is online
- voice calls: dial, answer, hang up, DTMF, AMR-WB/AMR media,
  hold and resume, a waiting call, swapping between two calls, and
  conference calls (TS 24.147 / RFC 4579) with a party dropped on its own;
  the conference factory is the operator's where imsd knows it (Vodafone
  NL), else TS 23.003's sip:mmtel@conf-factory.<home domain>, or
  `--conference-factory`
- SMS over IP (TS 24.341): sending with the service centre's
  RP-ACK, receiving with our RP-ACK, and status reports
- the LTE IMS PDN (`--lte`): the modem's "ims" context activated through
  oFono, IPv4 or IPv6 (Odido's is IPv6 only), its interface set up by
  imsd (an address the RIL put there is left alone); the P-CSCF from the
  context's settings, else on IPv6 from DHCPv6 (an Information-Request,
  RFC 3319), else from `--pcscf`; registration over the ePDG or LTE
  (`--prefer-lte`), registering anew when the one in use goes or changes
- one IMS PDN at a time: the network takes a second PDN to the IMS APN
  for a handover and stops the first (Odido's ePDG deleted its tunnel
  0.3 s after the LTE one was activated). So the LTE context is
  activated only while no registration runs over the ePDG, the old
  binding is de-registered before a switch, and while IMS is registered
  over LTE, `/run/luneos-vowifi/hold` keeps luneos-vowifi's tunnel down.
  luneos-vowifi shows in `/run/luneos-vowifi/pending` that it would
  bring the tunnel up; with the ePDG first, imsd then de-registers over
  LTE, deactivates the context and lets the tunnel come up. With LTE
  first, imsd waits up to 20 s for the LTE PDN before the ePDG. No switch
  happens during a call. On exit the context imsd used is deactivated.
- a modem that registers to IMS over LTE itself (`--modem-ims`, the
  PinePhone Pro's EG25-G): it and imsd over the ePDG cannot both be
  registered, for the same reason. oFono's IMS `WfcPreference` decides
  (without one: Wi-Fi first, or cellular with `--prefer-lte`). Wi-Fi
  first, imsd switches the modem's IMS off (oFono's `Unregister`) while
  the tunnel is up and on (`Register`) when it goes; cellular first, the
  modem's IMS stays on and the tunnel is held down while it is registered;
  Wi-Fi only, it is off. The modem's IMS is not switched off during one of
  its calls, nor on during one of imsd's, and it is switched back on when
  imsd stops.

The registration is published on the system bus:

    org.webosports.Ims  /org/webosports/Ims
    org.webosports.Ims.Registration: State, AssociatedUris, Pcscf, Voice,
        Bearer ("iwlan" or "cellular")
    org.webosports.Ims.Calls: Dial, Answer, Hangup, SendTones, Hold, Swap,
        Conference, GetCalls; CallsChanged, Disconnected, Ring, RemoteHeld
    org.webosports.Ims.Sms: SendSms, AckSms; IncomingSms, StatusReport

`ofono/` has the ofono-binder-plugin extension (`extPlugin = imsd`) that
shows imsd's registration (with its technology), calls and SMS to oFono
as the modem's own IMS.

The tunnel is described by `/run/luneos-vowifi/ims.env`, written by the
`luneos-vowifi` updown hook (inner address, P-CSCFs, ePDG, tunnel reqid).

## Building

    meson setup build && ninja -C build && meson test -C build

Needs GLib 2.66+ and libosip2; the `ofono` test also needs dbus-daemon.

## Status

On Vodafone NL over Wi-Fi (Galaxy A3 2015), registration, calls in and
out, hold and resume, SMS over IP both ways with delivery reports, and the
fall back to circuit-switched SMS have been tried. Conference calls merge
on the network; their oFono side is unit-tested only so far. On Odido
(Galaxy A3 2015) IMS registers over the IPv6-only LTE IMS PDN with the
P-CSCFs from DHCPv6, and calls in and out work over it.
oFono keeps the P-CSCFs the modem reports but does not publish them,
hence DHCPv6 and `--pcscf`. Calls do not survive a switch between Wi-Fi
and LTE yet.

Built with the oFono extension, imsd does voice and SMS unless started
with `--no-voice` or `--no-sms` (`--voice` and `--sms` are still taken).
Built without it, voice and SMS are off unless asked for. Without them the
REGISTER does not advertise them, so the network keeps them on the
circuit-switched side.

## License

Apache-2.0
