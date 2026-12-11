project('luneos-imsd', 'c', 'cpp',
  version : '0.1.0',
  license : 'Apache-2.0',
  meson_version : '>= 0.60',
  default_options : ['c_std=gnu11', 'cpp_std=c++17', 'warning_level=2', 'buildtype=debugoptimized'])

add_project_arguments('-DIMSD_VERSION="@0@"'.format(meson.project_version()),
                      '-DG_LOG_DOMAIN="luneos-imsd"', language : 'c')

cc = meson.get_compiler('c')
glib = dependency('glib-2.0', version : '>= 2.66')
gio = dependency('gio-2.0')
giounix = dependency('gio-unix-2.0')
osip = dependency('libosip2')
gst = dependency('gstreamer-1.0')
ls2 = dependency('luna-service2')
# the call's echo canceller; without it calls go out with the echo
apm = dependency('webrtc-audio-processing-1', required : get_option('aec'))
aec_args = apm.found() ? ['-DHAVE_WEBRTC_APM'] : []
aec = static_library('imsdaec', 'src/aec.cc', cpp_args : aec_args, dependencies : apm)

# The oFono extension that shows imsd's calls and SMS as the modem's own;
# with it, imsd does voice and SMS unless told not to
ofono = dependency('ofono', required : get_option('ofono_plugin'))
binderext = dependency('libofonobinderpluginext', required : get_option('ofono_plugin'))
with_plugin = ofono.found() and binderext.found()
# The oFono plugin that shows imsd's calls beside the modem's own where
# there is no ofono-binder-plugin (qmimodem): needs oFono's voicecall
# extension API
ofono_headers = ofono.partial_dependency(compile_args : true)
with_vc_plugin = ofono.found() and cc.has_header_symbol('ofono/voicecall.h',
  'ofono_voicecall_ext_register', dependencies : ofono_headers,
  prefix : '#include <ofono/types.h>')

core = static_library('imsdcore', 'src/addr.c', 'src/auth.c', 'src/env.c', 'src/sdp.c', 'src/amr.c', 'src/rp.c', 'src/netcfg.c', 'src/fw.c',
  dependencies : [glib, gio])

executable('luneos-imsd',
  'src/main.c', 'src/dhcp6.c', 'src/ofono.c', 'src/pdn.c', 'src/reg.c', 'src/sms.c', 'src/transport.c', 'src/xfrm.c',
  'src/call.c', 'src/media.c', 'src/audiod.c', 'src/modemims.c', 'src/tones.c',
  c_args : with_plugin ? ['-DIMSD_OFONO_PLUGIN=1'] : [],
  link_with : [core, aec],
  dependencies : [glib, gio, giounix, osip, gst, ls2],
  install : true,
  install_dir : get_option('sbindir'))

install_data('data/org.webosports.Ims.conf',
  install_dir : get_option('datadir') / 'dbus-1' / 'system.d')
ls2dir = get_option('datadir') / 'luna-service2'
install_data('data/ls2/org.webosports.ims.role.json', install_dir : ls2dir / 'roles.d')
install_data('data/ls2/org.webosports.ims.perm.json',
  install_dir : ls2dir / 'client-permissions.d')
install_data('data/ls2/org.webosports.ims.manifest.json', install_dir : ls2dir / 'manifests.d')
install_data('data/luneos-imsd.service',
  install_dir : get_option('prefix') / 'lib' / 'systemd' / 'system')

# a check of the call media on a device, without a call
executable('media-loop', 'tools/media-loop.c', 'src/media.c',
  link_with : [core, aec], dependencies : [glib, gio, gst],
  include_directories : include_directories('src'))

# the oFono extension itself
if with_plugin
  shared_module('imsd', 'ofono/imsd_plugin.c',
    name_prefix : '',
    # ofono.pc's Libs carry libtool flags (-module -avoid-version): headers only
    dependencies : [glib, gio, ofono.partial_dependency(compile_args : true), binderext],
    install : true,
    install_dir : ofono.get_variable(pkgconfig : 'plugindir'))
  # the extension itself, built into the test with oFono's log stubbed
  test_plugin = executable('test-plugin', 'tests/test-plugin.c',
    dependencies : [glib, gio, ofono.partial_dependency(compile_args : true), binderext])
  test('plugin', test_plugin)
endif

# imsd's calls in oFono's voicecall atom of other modems
if with_vc_plugin
  shared_module('imsdvoicecall', 'ofono/imsd_voicecall.c',
    name_prefix : '',
    dependencies : [glib, gio, ofono_headers],
    install : true,
    install_dir : ofono.get_variable(pkgconfig : 'plugindir'))
  # built into the test with oFono's side stubbed
  test_vc_plugin = executable('test-voicecall-plugin', 'tests/test-voicecall-plugin.c',
    dependencies : [glib, gio, ofono_headers])
  test('voicecall-plugin', test_vc_plugin)
endif

test_auth = executable('test-auth', 'tests/test-auth.c',
  link_with : core, dependencies : [glib, gio],
  include_directories : include_directories('src'))
test('auth', test_auth)

test_amr = executable('test-amr', 'tests/test-amr.c',
  link_with : core, dependencies : [glib, gio],
  include_directories : include_directories('src'))
test('amr', test_amr)

test_sms = executable('test-sms', 'tests/test-sms.c', 'src/sms.c',
  link_with : core, dependencies : [glib, gio, osip],
  include_directories : include_directories('src'))
test('sms', test_sms)

# call.c with a fake registration and fake media
test_call = executable('test-call', 'tests/test-call.c', 'src/call.c',
  c_args : ['-DFOCUS_TIMER_F_S=1', '-DTIMER_B_S=1', '-DTIMER_B_TEST_S=1'],
  link_with : core, dependencies : [glib, gio, osip],
  include_directories : include_directories('src'))
test('call', test_call)

# the local call tones into a fakesink, with a quick ringback cadence
test_tones = executable('test-tones', 'tests/test-tones.c', 'src/tones.c',
  c_args : ['-DTONE_SINK="fakesink sync=true"', '-DRINGBACK_ON_MS=30', '-DRINGBACK_OFF_MS=30'],
  link_with : core, dependencies : [glib, gio, gst],
  include_directories : include_directories('src'))
test('tones', test_tones)

# the registration's retries with a fake SIM, transport and modem watch
test_reg = executable('test-reg', 'tests/test-reg.c', 'src/reg.c',
  c_args : ['-DMODEM_KICK_MS=100', '-DSIM_BUSY_MS=50', '-DFRESH_TIMEOUT_S=1',
    '-DISIM_RETRY_MS=50', '-DISIM_WAIT_MS=300'],
  link_with : core, dependencies : [glib, gio, osip],
  include_directories : include_directories('src'))
test('reg', test_reg)

# IPv6 on the IMS PDN: DHCPv6 against a fake server (retransmitting
# quickly), the XFRM messages, SIP sockets on ::1, SDP
test_net = executable('test-net', 'tests/test-net.c', 'src/dhcp6.c', 'src/transport.c',
  'src/xfrm.c',
  c_args : '-DDHCP6_IRT_MS=20',
  link_with : core, dependencies : [glib, gio],
  include_directories : include_directories('src'))
test('net', test_net)

# the LTE IMS PDN against a fake oFono (needs dbus-daemon), DHCPv6 and
# the interface set-up faked
test_pdn = executable('test-pdn', 'tests/test-pdn.c', 'src/pdn.c',
  c_args : ['-DLTE_GRACE_S=1', '-DPOLL_S=60', '-DPDN_SETTLE_MS=1000'],
  link_with : core, dependencies : [glib, gio],
  include_directories : include_directories('src'))
test('pdn', test_pdn)

# the modem's own IMS through a fake oFono on a private bus (needs dbus-daemon)
test_modemims = executable('test-modemims', 'tests/test-modemims.c', 'src/modemims.c',
  c_args : ['-DMODEM_IMS_POLL_S=60', '-DMODEM_IMS_RETRY_S=1'],
  link_with : core, dependencies : [glib, gio],
  include_directories : include_directories('src'))
test('modemims', test_modemims)

# the SIM through a fake oFono on a private bus (needs dbus-daemon)
test_ofono = executable('test-ofono', 'tests/test-ofono.c', 'src/ofono.c',
  link_with : core, dependencies : [glib, gio],
  include_directories : include_directories('src'))
test('ofono', test_ofono)

# the canceller against a simulated echo: needs webrtc-audio-processing
if apm.found()
  test_aec = executable('test-aec', 'tests/test-aec.c',
    link_with : aec, dependencies : [glib, cc.find_library('m', required : false)],
    include_directories : include_directories('src'))
  test('aec', test_aec, timeout : 120)
endif
