import copy
import glob
import http.client as http_client
import os
import xml.etree.cElementTree
from enigma import eTimer
from Components.ActionMap import ActionMap
from Components.config import ConfigSelection, ConfigSubsection, ConfigText, ConfigYesNo, getConfigListEntry
from Components.ConfigList import ConfigListScreen
from Components.Network import iNetwork
from Components.Sources.List import List
from Components.Sources.StaticText import StaticText
from Screens.MessageBox import MessageBox
from Screens.Screen import Screen
from Screens.Standby import TryQuitMainloop
from twisted.internet import reactor
from twisted.internet.protocol import DatagramProtocol
from Plugins.Plugin import PluginDescriptor
Update plugin.py
from . import _


def is_empty(x):
	return len(x) == 0


def clean_caids(value):
	# a config line is split on ',' and ':', so a caid list can use neither
	out = []
	for caid in value.replace(",", ";").replace(":", ";").split(";"):
		caid = caid.strip()
		if caid[:2].lower() == "0x":
			caid = caid[2:]
		caid = "".join(c for c in caid if c in "0123456789abcdefABCDEF")
		if caid:
			out.append(caid)
	return ";".join(out)


def getVtunerList():
	data = []
	for x in glob.glob('/dev/misc/vtuner*'):
		x = x.strip('/dev/misc/vtuner')
		data.append(x)
	data = [int(x) for x in data]
	data.sort()
	return data


VTUNER_IDX_LIST = getVtunerList()

# Discovery v3.2: all cache mutations run on the reactor/UI thread.
import ipaddress
import re
import socket
import time
from urllib.parse import urlsplit
from twisted.internet import threads

SSDP_ADDR = '239.255.255.250'
SSDP_PORT = 1900
MAN = 'ssdp:discover'
MX = 2
ST = 'urn:ses-com:device:SatIPServer:1'
MS = ('M-SEARCH * HTTP/1.1\r\nHOST: %s:%d\r\nMAN: "%s"\r\nMX: %d\r\nST: %s\r\n\r\n' %
      (SSDP_ADDR, SSDP_PORT, MAN, MX, ST)).encode('ascii')
SATIPSERVERDATA = {}
DEVICE_ATTR = ['friendlyName', 'manufacturer', 'manufacturerURL', 'modelDescription',
               'modelName', 'modelNumber', 'modelURL', 'serialNumber', 'presentationURL']
discoveryTimeoutMS = 5000
_DEV = '{urn:schemas-upnp-org:device-1-0}'
_CAP = '{urn:ses-com:satip}X_SATIPCAP'


def _satip_type(value):
    return bool(re.fullmatch(r'urn:ses-com:device:satipserver:[1-9](?a:\d)*', value.strip(), re.I))


def _uuid(value):
    value = value.strip()
    return value[5:].lower() if value.lower().startswith('uuid:') else ''


def _ipv4(value):
    addr = ipaddress.IPv4Address(value)
    if addr.is_unspecified or addr.is_multicast or addr.is_loopback or int(addr) == 0xffffffff:
        raise ValueError('Invalid server address')
    return str(addr)


def _manual_ip_default(configured=''):
    """Use configured server first; otherwise suggest a /24 LAN prefix only."""
    if configured:
        try:
            return _ipv4(configured)
        except ValueError:
            pass
    candidates = []
    try:
        for iface in iNetwork.getAdapterList():
            try:
                if iface == 'lo' or iNetwork.getAdapterAttribute(iface, 'up') is False:
                    continue
                raw = iNetwork.getAdapterAttribute(iface, 'ip')
                address = _ipv4(raw if isinstance(raw, str) else '%d.%d.%d.%d' % tuple(raw))
                raw_mask = iNetwork.getAdapterAttribute(iface, 'netmask')
                mask = raw_mask if isinstance(raw_mask, str) else '%d.%d.%d.%d' % tuple(raw_mask)
                network = ipaddress.IPv4Network((address, mask), strict=False)
                if network.prefixlen == 24 and not ipaddress.IPv4Address(address).is_link_local:
                    prefix = address.rsplit('.', 1)[0] + '.'
                    if prefix not in candidates:
                        candidates.append(prefix)
            except (TypeError, ValueError, OSError):
                continue
    except Exception as err:
        print('[SATIPClient] IP suggestion:', err)
    # Do not guess if multiple different LANs are available.
    return candidates[0] if len(candidates) == 1 else ''


def _description(location, source):
    """Worker thread: bounded HTTP request; never follow redirects or foreign SSDP URLs."""
    url = urlsplit(location)
    if url.scheme.lower() != 'http' or url.username or url.password or not url.hostname:
        raise ValueError('Invalid description URL')
    # SSDP descriptions must refer to the announcing server. DNS is not needed.
    address = _ipv4(source)
    if url.hostname != address:
        raise ValueError('Description host differs from sender')
    port = url.port or 80
    request = url.path or '/'
    if url.query:
        request += '?' + url.query
    conn = http_client.HTTPConnection(address, port, timeout=3)
    try:
        conn.request('GET', request)
        res = conn.getresponse()
        if res.status != 200:
            raise ValueError('HTTP %s' % res.status)
        body = res.read(262145)
        if len(body) > 262144:
            raise ValueError('Description too large')
    finally:
        conn.close()
    root = xml.etree.cElementTree.fromstring(body)
    device = root.find(_DEV + 'device')
    if device is None:
        raise ValueError('No UPnP device')
    def field(name):
        return device.findtext(_DEV + name)
    kind = (field('deviceType') or '').strip()
    if not _satip_type(kind):
        raise ValueError('Not a SAT>IP server')
    uid = _uuid(field('UDN') or '')
    if not uid or any(c in uid for c in ',:\r\n'):
        raise ValueError('Invalid UUID')
    cap = device.findtext(_CAP)
    # Keep the original legacy DVB-S fallback for absent capabilities, but reject malformed counts.
    if cap is not None:
        values = []
        for item in cap.upper().split(','):
            item = item.strip()
            m = re.fullmatch(r'(DVBS2?|DVBC2?|DVBCB|DVBT2?)-((?a:\d){1,3})', item)
            if m and int(m.group(2)) > 0:
                values.append(item)
        if not values:
            raise ValueError('No supported tuner capacity')
        cap = ','.join(values)
    attrs = {name: field(name) for name in DEVICE_ATTR}
    # The existing vtuner.conf format cannot encode comma, colon or line breaks.
    attrs['modelName'] = re.sub(r'[,\r\n:]', ' ', attrs['modelName'] or attrs['friendlyName'] or address)
    attrs['X_SATIPCAP'] = cap
    spec = root.find(_DEV + 'specVersion')
    return uid, {'ipaddress': address, 'device': attrs,
                 'specVersion': {k: spec.findtext(_DEV + k) if spec is not None else None
                                 for k in ('major', 'minor')}}


def _manual_description(address):
    for path in ('/rootDescr', '/desc.xml', '/description.xml'):
        location = 'http://' + address + path
        try:
            uid, data = _description(location, address)
            return uid, data, location
        except Exception as err:
            last_error = err
    raise ValueError('No SAT>IP description found (%s)' % last_error)


class SSDPServerDiscovery(DatagramProtocol):
    def __init__(self, owner, passive=False):
        self.owner = owner
        self.passive = passive

    def datagramReceived(self, datagram, address):
        self.owner.dataReceive(datagram, address, self.passive)


class SATIPDiscovery:
    def __init__(self):
        self.discoveryStartTimer = eTimer()
        self.discoveryStartTimer.callback.append(self.DiscoveryStart)
        self.discoveryStopTimer = eTimer()
        self.discoveryStopTimer.callback.append(self.DiscoveryStop)
        self.updateCallback = []
        self.change_callback = []
        self._running = False
        self._generation = 0
        self._passive = None
        self._interfaces = ()
        self._joined = set()
        self._joining = set()
        self._maintenance = None
        self._retry = None
        self._active = []
        self._pending = {}
        self._meta = {}
        self._failed = {}
        self._versions = {}
        self.scanning = False

    def _addresses(self):
        addresses = []
        try:
            for iface in iNetwork.getAdapterList():
                try:
                    if iface == 'lo' or iNetwork.getAdapterAttribute(iface, 'up') is False:
                        continue
                    addr = iNetwork.getAdapterAttribute(iface, 'ip')
                    value = _ipv4('%d.%d.%d.%d' % tuple(addr))
                    if value not in addresses:
                        addresses.append(value)
                except (TypeError, ValueError, OSError):
                    continue
        except Exception as err:
            print('[SATIPClient] Network enumeration:', err)
        return tuple(sorted(addresses))

    def start(self):
        if self._running:
            return
        self._running = True
        self._generation += 1
        self._maintain()

    def stop(self):
        self._running = False
        self._generation += 1
        self.discoveryStartTimer.stop()
        self.discoveryStopTimer.stop()
        self.DiscoveryStop(False)
        for call in (self._maintenance, self._retry):
            if call is not None and call.active():
                call.cancel()
        self._maintenance = self._retry = None
        self._close_passive()
        self._interfaces = ()
        self._pending.clear()
        self._meta.clear()
        self._failed.clear()
        self._versions.clear()
        SATIPSERVERDATA.clear()

    def _close_passive(self):
        port, self._passive = self._passive, None
        self._joined.clear()
        self._joining.clear()
        if port is not None:
            try:
                result = port.stopListening()
                if result is not None:
                    result.addErrback(lambda failure: None)
            except Exception as err:
                print('[SATIPClient] SSDP close:', err)

    def _join_ok(self, result, port, address):
        if port is self._passive:
            self._joining.discard(address)
            self._joined.add(address)
        return result

    def _join_failed(self, failure, port, address):
        if port is self._passive:
            self._joining.discard(address)
        print('[SATIPClient] SSDP multicast join:', address, failure.getErrorMessage())
        return None

    def _maintain(self):
        if not self._running:
            return
        try:
            addresses = self._addresses()
            if addresses != self._interfaces:
                self._close_passive()
                self._interfaces = addresses
            if addresses and self._passive is None:
                try:
                    port = reactor.listenMulticast(SSDP_PORT, SSDPServerDiscovery(self, True),
                                                   interface='', listenMultiple=True)
                    self._passive = port
                    print('[SATIPClient] Discovery v3.2 listening on UDP 1900:', addresses)
                except Exception as err:
                    print('[SATIPClient] SSDP listener unavailable:', err)
                    self._close_passive()
            if self._passive is not None:
                for addr in addresses:
                    if addr in self._joined or addr in self._joining:
                        continue
                    self._joining.add(addr)
                    try:
                        port = self._passive
                        job = port.joinGroup(SSDP_ADDR, interface=addr)
                        job.addCallbacks(self._join_ok, self._join_failed,
                                         callbackArgs=(port, addr), errbackArgs=(port, addr))
                    except Exception as err:
                        self._joining.discard(addr)
                        print('[SATIPClient] SSDP join:', addr, err)
            self._prune()
            now = time.monotonic()
            self._failed = {k: v for k, v in self._failed.items() if v > now}
        finally:
            if self._running:
                self._maintenance = reactor.callLater(15, self._maintain)

    def _prune(self):
        # Do not invalidate an in-progress tuner setup; expire when it closes.
        if self.change_callback:
            return
        now = time.monotonic()
        # Iterate over a snapshot because expired entries are removed below.
        for uid, meta in self._meta.copy().items():
            if meta['expires'] <= now:
                SATIPSERVERDATA.pop(uid, None)
                self._meta.pop(uid, None)
                # Snapshot the keys before removing obsolete versions.
                for key in self._versions.copy():
                    if key[0] == uid and not any(p[:2] == key for p in self._pending):
                        self._versions.pop(key, None)

    def DiscoveryTimerStart(self):
        self.discoveryStartTimer.start(10, True)

    def DiscoveryStart(self, stop_timeout=discoveryTimeoutMS):
        self.start()
        self.discoveryStopTimer.stop()
        self.DiscoveryStop(False)
        self.scanning = True
        self._send_search()
        self._retry = reactor.callLater(1, self._repeat_search)
        self.discoveryStopTimer.start(stop_timeout, True)

    def _send_search(self):
        for addr in self._addresses() or ('',):
            try:
                port = reactor.listenUDP(0, SSDPServerDiscovery(self), interface=addr)
                self._active.append(port)
                if addr:
                    port.getHandle().setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF,
                                                socket.inet_aton(addr))
                port.write(MS, (SSDP_ADDR, SSDP_PORT))
            except Exception as err:
                print('[SATIPClient] SSDP search:', err)

    def _repeat_search(self):
        self._retry = None
        if self.scanning:
            for port in self._active:
                try:
                    port.write(MS, (SSDP_ADDR, SSDP_PORT))
                except Exception as err:
                    print('[SATIPClient] SSDP retry:', err)

    def DiscoveryStop(self, notify=True):
        self.scanning = False
        if self._retry is not None and self._retry.active():
            self._retry.cancel()
        self._retry = None
        self.discoveryStopTimer.stop()
        for port in self._active:
            try:
                result = port.stopListening()
                if result is not None:
                    result.addErrback(lambda failure: None)
            except Exception as err:
                print('[SATIPClient] SSDP search close:', err)
        self._active = []
        if notify:
            # Callbacks may unregister themselves while being invoked.
            for cb in self.updateCallback.copy():
                cb()

    def dataReceive(self, raw, address, passive=False):
        if not self._running or (not passive and not self.scanning):
            return
        lines = raw.decode('utf-8', errors='replace').splitlines()
        if not lines:
            return
        headers = {}
        for line in lines[1:]:
            if ':' in line:
                key, value = line.split(':', 1)
                headers.setdefault(key.strip().upper(), value.strip())
        first = lines[0].strip().upper()
        if passive and first != 'NOTIFY * HTTP/1.1':
            return
        if not passive and not re.match(r'^HTTP/1\.[01] 200(?: |$)', first):
            return
        if not _satip_type(headers.get('NT' if passive else 'ST', '')):
            return  # Ignore unrelated UPnP devices before any HTTP request.
        uid = _uuid(headers.get('USN', '').split('::', 1)[0])
        if not uid:
            return
        source = address[0]
        state = headers.get('NTS', '').lower() if passive else 'ssdp:alive'
        if state == 'ssdp:byebye':
            meta = self._meta.get(uid)
            if meta and SATIPSERVERDATA[uid]['ipaddress'] == source:
                meta['expires'] = 0
            # Invalidate outstanding description fetches for this sender.
            if any(k[:2] == (uid, source) for k in self._pending):
                self._versions[(uid, source)] = self._versions.get((uid, source), 0) + 1
            self._prune()
            return
        if state not in ('ssdp:alive', 'ssdp:update'):
            return
        location = headers.get('LOCATION', '')
        if not location:
            return
        match = re.search(r'max-age\s*=\s*(\d+)', headers.get('CACHE-CONTROL', ''), re.I)
        ttl = min(86400, max(1, int(match.group(1)))) if match else 1800
        expires = time.monotonic() + ttl
        meta = self._meta.get(uid)
        if meta and meta['location'] == location and SATIPSERVERDATA[uid]['ipaddress'] == source and meta['expires'] > time.monotonic():
            meta['expires'] = expires
            return
        key = (uid, source, location)
        if key in self._pending or self._failed.get(key, 0) > time.monotonic() or len(self._pending) >= 8:
            return
        version_key = (uid, source)
        version = self._versions.get(version_key, 0)
        generation = self._generation
        job = threads.deferToThread(_description, location, source)
        self._pending[key] = job
        def success(result):
            if self._pending.get(key) is job:
                self._pending.pop(key, None)
            if not self._running or generation != self._generation or version != self._versions.get(version_key, 0):
                return
            actual, data = result
            if actual.lower() != uid.lower() or expires <= time.monotonic():
                return
            self._remember(actual, data, location, expires)
        def failure(err):
            if self._pending.get(key) is job:
                self._pending.pop(key, None)
            if self._running and generation == self._generation:
                self._failed[key] = time.monotonic() + 15
                print('[SATIPClient] Description rejected:', source, err.getErrorMessage())
        job.addCallbacks(success, failure)

    def _remember(self, uid, data, location, expires):
        if uid not in SATIPSERVERDATA and len(SATIPSERVERDATA) >= 128:
            self._prune()
            if len(SATIPSERVERDATA) >= 128:
                return False
        SATIPSERVERDATA[uid] = data
        self._meta[uid] = {'location': location, 'expires': expires}
        print('[SATIPClient] Discovery v3.2 found:', data['ipaddress'], data['device']['modelName'])
        # Callbacks may unregister themselves while being invoked.
        for cb in self.change_callback.copy():
            try:
                cb()
            except Exception as err:
                print('[SATIPClient] Discovery UI callback:', err)
        return True

    def manual(self, address, callback):
        self.start()
        generation = self._generation
        job = threads.deferToThread(_manual_description, _ipv4(address))
        def success(result):
            if not self._running or generation != self._generation:
                return
            uid, data, location = result
            if self._remember(uid, data, location, time.monotonic() + 1800):
                print('[SATIPClient] Manual HTTP verification successful:', data['ipaddress'], uid)
                callback(uid, None)
            else:
                callback(None, 'Server cache full')
        def failure(err):
            if self._running and generation == self._generation:
                callback(None, err.getErrorMessage())
        job.addCallbacks(success, failure)

    def is_empty_server_data(self):
        self._prune()
        return not SATIPSERVERDATA

    def getServerData(self):
        return SATIPSERVERDATA

    def getServerKeys(self):
        return SATIPSERVERDATA.keys()

    def getServerInfo(self, uuid, attr):
        if attr == 'ipaddress':
            return SATIPSERVERDATA[uuid][attr]
        if attr in DEVICE_ATTR + ['X_SATIPCAP']:
            return SATIPSERVERDATA[uuid]['device'][attr]
        if attr in ('major', 'minor'):
            return SATIPSERVERDATA[uuid]['specVersion'][attr]
        return 'Unknown'

    def getServerDescFromIP(self, ip):
        for uid, data in SATIPSERVERDATA.items():
            if data.get('ipaddress') == ip:
                return data['device'].get('modelName')
        return 'Unknown'

    def getUUIDFromIP(self, ip):
        for uid, data in SATIPSERVERDATA.items():
            if data.get('ipaddress') == ip:
                return uid
        return None


satipdiscovery = SATIPDiscovery()
SATIP_CONF_CHANGED = False


class SATIPTuner(ConfigListScreen, Screen):
	skin = """
		<screen position="center,center" size="590,370">
			<ePixmap pixmap="skin_default/buttons/red.png" position="40,0" size="140,40" alphatest="on" />
			<ePixmap pixmap="skin_default/buttons/green.png" position="230,0" size="140,40" alphatest="on" />
			<ePixmap pixmap="skin_default/buttons/yellow.png" position="420,0" size="140,40" alphatest="on" />
			<widget source="key_red" render="Label" position="40,0" zPosition="1" size="140,40" font="Regular;20" halign="center" valign="center" backgroundColor="#9f1313" foregroundColor="#ffffff" transparent="1" />
			<widget source="key_green" render="Label" position="230,0" zPosition="1" size="140,40" font="Regular;20" halign="center" valign="center" backgroundColor="#1f771f" foregroundColor="#ffffff" transparent="1" />
			<widget source="key_yellow" render="Label" position="420,0" zPosition="1" size="140,40" font="Regular;20" halign="center" valign="center" backgroundColor="#a08500" foregroundColor="#ffffff" transparent="1" />
			<widget name="config" zPosition="2" position="20,60" size="550,50" scrollbarMode="showOnDemand" transparent="1" />
			<widget source="description" render="Label" position="20,170" size="550,210" font="Regular;20" halign="left" valign="center" />
			<widget source="choices" render="Label" position="20,120" size="550,40" font="Regular;18" halign="left" valign="center" />
		</screen>
	"""

	def __init__(self, session, vtuner_idx, vtuner_uuid, vtuner_type, current_satipConfig):
		Screen.__init__(self, session)
		self.setTitle(_("SAT>IP Client Tuner Setup"))
		self.skin = SATIPTuner.skin
		self.session = session
		self.vtuner_idx = vtuner_idx
		self.vtuner_uuid = vtuner_uuid
		self.vtuner_type = vtuner_type
		self.current_satipConfig = current_satipConfig
		self._discovery_closed = False
		self._manual_busy = False

		current_vtuner = {}
		try:
			current_vtuner = self.current_satipConfig[int(self.vtuner_idx)]
		except Exception:
			pass

		self._manual_default = _manual_ip_default(current_vtuner.get("ipaddr", ""))
		self.port_default = current_vtuner.get("port", "554")
		if not self.port_default:
			self.port_default = "554"

		self.tcpdata_default = current_vtuner.get("tcpdata") == "1"
		self.force_plts_default = current_vtuner.get("force_plts") == "1"
		self.fe_default = current_vtuner.get("fe", "none")
		self.ca_pids_default = current_vtuner.get("ca_pids") == "1"
		self.ca_emm_default = current_vtuner.get("ca_emm", "1") == "1"
		self.ca_caids_default = current_vtuner.get("ca_caids", "")

		self["key_red"] = StaticText(_("Cancel"))
		self["key_green"] = StaticText(_("Ok"))
		self["key_yellow"] = StaticText(_("Discover"))
		self["description"] = StaticText(_("Starting..."))
		self["choices"] = StaticText(_(" "))

		self["shortcuts"] = ActionMap(["SATIPCliActions"],
		{
			"ok": self.keySave,
			"cancel": self.keyCancel,
			"red": self.keyCancel,
			"green": self.keySave,
			"yellow": self.discoveryMenu,
		}, -2)

		self.list = []
		ConfigListScreen.__init__(self, self.list, session=self.session)
		self.satipconfig = ConfigSubsection()
		self.server_entry = None

		satipdiscovery._prune()
		if self.discoveryEnd not in satipdiscovery.updateCallback:
			satipdiscovery.updateCallback.append(self.discoveryEnd)
		satipdiscovery.change_callback.append(self.discoveryChanged)

		self.onClose.append(self.OnClose)

		if satipdiscovery.is_empty_server_data():
			self.onLayoutFinish.append(self.DiscoveryStart)
		else:
			self.createServerConfig()
			self.createSetup()

	def OnClose(self):
		self._discovery_closed = True
		if self.discoveryEnd in satipdiscovery.updateCallback:
			satipdiscovery.updateCallback.remove(self.discoveryEnd)
		if self.discoveryChanged in satipdiscovery.change_callback:
			satipdiscovery.change_callback.remove(self.discoveryChanged)
		satipdiscovery.DiscoveryStop(False)
		satipdiscovery._prune()

	def discoveryChanged(self):
		# A late announcement may populate an empty screen, but must not reset edits.
		if not self._discovery_closed and not self._manual_busy and not satipdiscovery.scanning and not self.hasServerConfig():
			self.discoveryEnd()

	def discoveryMenu(self):
		from Screens.ChoiceBox import ChoiceBox
		self.session.openWithCallback(self.discoveryMenuCB, ChoiceBox,
			title=_("SAT>IP server discovery"),
			list=[(_("Automatic discovery"), "auto"),
			      (_("Enter server IP"), "manual")])

	def discoveryMenuCB(self, choice):
		if not choice or self._discovery_closed:
			return
		if choice[1] == "auto":
			self.DiscoveryStart()
		elif choice[1] == "manual":
			from Screens.VirtualKeyBoard import VirtualKeyBoard
			self.session.openWithCallback(self.manualAddressCB, VirtualKeyBoard,
				title=_("SAT>IP server IPv4 address"),
				text=self._manual_default)

	def manualAddressCB(self, value):
		if value is None or self._discovery_closed:
			return
		try:
			address = _ipv4(value.strip())
		except ValueError:
			self.session.open(MessageBox, _("Invalid IPv4 address"), MessageBox.TYPE_ERROR)
			return
		self._manual_default = address
		self._manual_busy = True
		self["shortcuts"].setEnabled(False)
		self["description"].setText(_("Reading server description..."))
		satipdiscovery.manual(address, self.manualResult)

	def manualResult(self, uuid, error):
		if self._discovery_closed:
			return
		self._manual_busy = False
		self["shortcuts"].setEnabled(True)
		if error:
			print("[SATIPClient] Manual discovery failed:", error)
			self.selectionChanged() if self.hasServerConfig() else self.discoveryEnd()
			self.session.open(MessageBox, _("Server not found or not a valid SAT>IP server."), MessageBox.TYPE_ERROR)
			return
		if not self.hasServerConfig() or self.satipconfig.server.value != uuid:
			self.createServerConfig(preferred=uuid)
			self.createSetup()
		else:
			self.selectionChanged()
		name = satipdiscovery.getServerInfo(uuid, "modelName")
		ip = satipdiscovery.getServerInfo(uuid, "ipaddress")
		self.session.open(MessageBox, _("Server verified via HTTP: %s (%s)") % (name, ip), MessageBox.TYPE_INFO, timeout=5)

	def DiscoveryStart(self):
		self["shortcuts"].setEnabled(False)
		# self["config_actions"].setEnabled(False)
		self["description"].setText(_("SAT>IP server discovering for %d seconds...") % (discoveryTimeoutMS / 1000))
		satipdiscovery.DiscoveryStart()

	def discoveryEnd(self):
		self["shortcuts"].setEnabled(True)
		# self["config_actions"].setEnabled(True)
		if not satipdiscovery.is_empty_server_data():
			self.createServerConfig()
			self.createSetup()
		else:
			self["description"].setText(_("No server found yet. Background discovery is active.\nSome servers may take several minutes to appear.\nYellow: search again or enter server IP."))

	def createServerConfig(self, preferred=None):
		if satipdiscovery.is_empty_server_data():
			return

		server_choices = []

		server_default = None
		for uuid in satipdiscovery.getServerKeys():
			description = satipdiscovery.getServerInfo(uuid, "modelName")
			server_choices.append((uuid, description))
			if self.vtuner_uuid == uuid:
				server_default = uuid

		if preferred in satipdiscovery.getServerKeys():
			server_default = preferred
		if server_default is None:
			server_default = server_choices[0][0]

		self.satipconfig.server = ConfigSelection(default=server_default, choices=server_choices)

	def hasServerConfig(self):
		# ConfigSubsection raises AttributeError for unset entries
		return getattr(self.satipconfig, "server", None) is not None

	def createSetup(self):
		if not self.hasServerConfig():
			return

		self.list = []
		self.server_entry = getConfigListEntry(_("SAT>IP Server : "), self.satipconfig.server)
		self.list.append(self.server_entry)

		self.createTypeConfig(self.satipconfig.server.value)
		self.type_entry = getConfigListEntry(_("SAT>IP Tuner Type : "), self.satipconfig.tunertype)
		self.list.append(self.type_entry)

		self.satipconfig.port = ConfigText(default=self.port_default, fixed_size=False)
		self.port_entry = getConfigListEntry(_("RTSP Port : "), self.satipconfig.port)
		self.list.append(self.port_entry)

		self.satipconfig.tcpdata = ConfigYesNo(default=self.tcpdata_default)
		self.tcpdata_entry = getConfigListEntry(_("Use TCP Data : "), self.satipconfig.tcpdata)
		self.list.append(self.tcpdata_entry)

		self.satipconfig.force_plts = ConfigYesNo(default=self.force_plts_default)
		self.force_plts_entry = getConfigListEntry(_("Force PLTS : "), self.satipconfig.force_plts)
		self.list.append(self.force_plts_entry)

		fe_choices = [("none", _("Auto")), ("0", "0"), ("1", "1"), ("2", "2"), ("3", "3"), ("4", "4"), ("5", "5"), ("6", "6"), ("7", "7")]
		fe_def = self.fe_default if self.fe_default in [x[0] for x in fe_choices] else "none"
		self.satipconfig.fe = ConfigSelection(default=fe_def, choices=fe_choices)
		self.fe_entry = getConfigListEntry(_("Force FE (Adapter) : "), self.satipconfig.fe)
		self.list.append(self.fe_entry)

		self.satipconfig.ca_pids = ConfigYesNo(default=self.ca_pids_default)
		self.ca_pids_entry = getConfigListEntry(_("Request CA (ECM/EMM) pids : "), self.satipconfig.ca_pids)
		self.list.append(self.ca_pids_entry)

		self.satipconfig.ca_emm = ConfigYesNo(default=self.ca_emm_default)
		self.ca_emm_entry = getConfigListEntry(_("Request EMM pids : "), self.satipconfig.ca_emm)
		self.list.append(self.ca_emm_entry)

		self.satipconfig.ca_caids = ConfigText(default=self.ca_caids_default, fixed_size=False)
		self.ca_caids_entry = getConfigListEntry(_("Limit to CAIDs (e.g. 4AFC;0500) : "), self.satipconfig.ca_caids)
		self.list.append(self.ca_caids_entry)

		self["config"].list = self.list
		self["config"].l.setList(self.list)

		if self.showChoices not in self["config"].onSelectionChanged:
			self["config"].onSelectionChanged.append(self.showChoices)

		self.selectionChanged()

	def createTypeConfig(self, uuid):
		# type_choices = [ ("DVB-S", _("DVB-S")), ("DVB-C", _("DVB-C")), ("DVB-T", _("DVB-T"))]
		type_choices = []
		type_default = None
		capability = self.getCapability(uuid)

		for (t, n) in capability.items():
			if n != 0:
				type_choices.append((t, _(t)))
				if self.vtuner_type == t:
					type_default = t

		if is_empty(type_choices):
			type_choices = [("DVB-S", _("DVB-S"))]

		self.satipconfig.tunertype = ConfigSelection(default=type_default, choices=type_choices)

	def selectionChanged(self):
		if not self.hasServerConfig():
			return

		uuid = self.satipconfig.server.value

# ipaddress = satipdiscovery.getServerInfo(uuid, "ipaddress")
		modelDescription = satipdiscovery.getServerInfo(uuid, "modelDescription")
		manufacturer = satipdiscovery.getServerInfo(uuid, "manufacturer")
# specversion = "%s.%s" % (satipdiscovery.getServerInfo(uuid, "major"), satipdiscovery.getServerInfo(uuid, "minor"))
		modelURL = satipdiscovery.getServerInfo(uuid, "modelURL")
		presentationURL = satipdiscovery.getServerInfo(uuid, "presentationURL")
# satipcap = satipdiscovery.getServerInfo(uuid, "X_SATIPCAP")
# serialNumber = satipdiscovery.getServerInfo(uuid, "serialNumber")

		capability = self.getCapability(uuid)
		satipcap_list = []
		for (t, n) in capability.items():
			if n != 0:
				satipcap_list.append("%d x %s" % (n, t))

		satipcap = ",".join(satipcap_list)

		friendly = satipdiscovery.getServerInfo(uuid, "friendlyName")
		address = satipdiscovery.getServerInfo(uuid, "ipaddress")
		fields = [(_("Description"), modelDescription or friendly),
		          (_("Manufacturer"), manufacturer),
		          (_("Server IP"), address),
		          (_("Model URL"), modelURL), (_("Presentation URL"), presentationURL),
		          (_("UUID"), uuid), (_("SAT>IP Capability"), satipcap)]
		description = "\n".join("%s : %s" % (label, value) for label, value in fields if value and str(value).strip())

		self["description"].setText(description)

	def showChoices(self):
		currentConfig = self["config"].getCurrent()[1]
		if hasattr(currentConfig, 'choices') and hasattr(currentConfig.choices, 'choices'):
			text_list = []
			for choice in currentConfig.choices.choices:
				text_list.append(str(choice[1]))

			text = _("Select") + " : " + ",".join(text_list)
			self["choices"].setText(text)
		else:
			self["choices"].setText("")

	def getCapability(self, uuid):
		capability = {'DVB-S': 0, 'DVB-C': 0, 'DVB-T': 0}
		data = satipdiscovery.getServerInfo(uuid, "X_SATIPCAP")
		if data is not None:
			for x in data.split(','):
				if x.upper().find("DVBS") != -1:
					capability['DVB-S'] = int(x.split('-')[1])
				elif x.upper().find("DVBC") != -1:
					capability['DVB-C'] = int(x.split('-')[1])
				elif x.upper().find("DVBT") != -1:
					capability['DVB-T'] = int(x.split('-')[1])
		else:
			capability = {'DVB-S': 1, 'DVB-C': 0, 'DVB-T': 0}

		return capability

	def checkTunerCapacity(self, uuid, tunertype):
		capability = self.getCapability(uuid)
		t_cap = capability[tunertype]

		t_count = 0

		for idx in VTUNER_IDX_LIST:
			if self.vtuner_idx == idx:
				continue

			vtuner = self.current_satipConfig[int(idx)]
			if vtuner["vtuner_type"] == "satip_client" and vtuner["uuid"] == uuid and vtuner["tuner_type"] == tunertype:
# print "[checkTunerCapacity] tuner %d use type %s" % (int(idx), tunertype)
				t_count += 1

# print "[checkTunerCapacity] capability : ", capability
# print "[checkTunerCapacity] t_cap : %d, t_count %d" % (t_cap, t_count)

		if int(t_cap) > t_count:
			return True

		return False

	def keyLeft(self):
		ConfigListScreen.keyLeft(self)
		if self["config"].getCurrent() == self.server_entry:
			self.createSetup()
		self.selectionChanged()

	def keyRight(self):
		ConfigListScreen.keyRight(self)
		if self["config"].getCurrent() == self.server_entry:
			self.createSetup()
		self.selectionChanged()

	def keySave(self):
		if not self.hasServerConfig():
			self.keyCancel()
			return

		uuid = self.satipconfig.server.value
		tunertype = self.satipconfig.tunertype.value

		if not self.checkTunerCapacity(uuid, tunertype):
			self.session.open(MessageBox, _("Server capacity is fulled."), MessageBox.TYPE_ERROR)

		else:
			data = {}
			data['idx'] = self.vtuner_idx
			data['ip'] = satipdiscovery.getServerInfo(uuid, 'ipaddress')
			data['desc'] = satipdiscovery.getServerInfo(uuid, "modelName")
			data['tuner_type'] = tunertype
			data['uuid'] = uuid
			data['port'] = self.satipconfig.port.value if self.satipconfig.port.value else "554"
			data['tcpdata'] = "1" if self.satipconfig.tcpdata.value else "0"
			data['force_plts'] = "1" if self.satipconfig.force_plts.value else "0"
			if self.satipconfig.fe.value and self.satipconfig.fe.value != "none":
				data['fe'] = str(self.satipconfig.fe.value)
			data['ca_pids'] = "1" if self.satipconfig.ca_pids.value else "0"
			data['ca_emm'] = "1" if self.satipconfig.ca_emm.value else "0"
			data['ca_caids'] = clean_caids(self.satipconfig.ca_caids.value)

			self.close(data)

	def keyCancel(self):
		self.close()


SATIP_CONFFILE = "/etc/vtuner.conf"


class SATIPClient(Screen):
	skin = """
		<screen position="center,center" size="590,370">
			<ePixmap pixmap="skin_default/buttons/red.png" position="20,0" size="140,40" alphatest="on" />
			<ePixmap pixmap="skin_default/buttons/green.png" position="160,0" size="140,40" alphatest="on" />
			<ePixmap pixmap="skin_default/buttons/yellow.png" position="300,0" size="140,40" alphatest="on" />
			<ePixmap pixmap="skin_default/buttons/blue.png" position="440,0" size="140,40" alphatest="on" />

			<widget source="key_red" render="Label" position="20,0" zPosition="1" size="140,40" font="Regular;20" halign="center" valign="center" foregroundColor="#ffffff" backgroundColor="#9f1313" transparent="1" />
			<widget source="key_green" render="Label" position="160,0" zPosition="1" size="140,40" font="Regular;20" halign="center" valign="center" foregroundColor="#ffffff" backgroundColor="#1f771f" transparent="1" />
			<widget source="key_yellow" render="Label" position="300,0" zPosition="1" size="140,40" font="Regular;20" halign="center" valign="center" foregroundColor="#ffffff" backgroundColor="#a08500" transparent="1" />
			<widget source="key_blue" render="Label" position="440,0" zPosition="1" size="140,40" font="Regular;20" halign="center" valign="center" foregroundColor="#ffffff" backgroundColor="#18188b" transparent="1" />

			<widget source="vtunerList" render="Listbox" position="30,60" size="540,272" scrollbarMode="showOnDemand">
				<convert type="TemplatedMultiContent">
				{"templates":
					{"default": (68,[
							MultiContentEntryText(pos = (20, 0), size = (200, 28), font=0, flags = RT_HALIGN_LEFT|RT_VALIGN_CENTER, text = 0),
							MultiContentEntryText(pos = (50, 28), size = (140, 20), font=1, flags = RT_HALIGN_LEFT|RT_VALIGN_CENTER, text = 1),
							MultiContentEntryText(pos = (210, 28), size = (140, 20), font=1, flags = RT_HALIGN_LEFT|RT_VALIGN_CENTER, text = 2),
							MultiContentEntryText(pos = (370, 28), size = (140, 20), font=1, flags = RT_HALIGN_LEFT|RT_VALIGN_CENTER, text = 3),
							MultiContentEntryText(pos = (50, 48), size = (490, 20), font=1, flags = RT_HALIGN_LEFT|RT_VALIGN_CENTER, text = 4),


					]),
					},
					"fonts": [gFont("Regular", 24),gFont("Regular", 16)],
					"itemHeight": 68
				}
				</convert>
			</widget>
			<widget source="description" render="Label" position="0,340" size="590,30" font="Regular;20" halign="center" valign="center" />
		</screen>
	"""

	def __init__(self, session):
		Screen.__init__(self, session)
		self.setTitle(_("SAT>IP Client Setup"))
		self.skin = SATIPClient.skin
		self.session = session

		self["key_red"] = StaticText(_("Cancel"))
		self["key_green"] = StaticText(_("Save"))
		self["key_yellow"] = StaticText(_("Setup"))
		self["key_blue"] = StaticText(_("Disable"))
		self["description"] = StaticText(_("Select tuner and press setup key (Yellow)"))

		self.configList = []
		self["vtunerList"] = List(self.configList)

		self["shortcuts"] = ActionMap(["SATIPCliActions"],
		{
			"ok": self.keySetup,
			"cancel": self.keyCancel,
			"red": self.keyCancel,
			"green": self.KeySave,
			"yellow": self.keySetup,
			"blue": self.keyDisable,
		}, -2)

		self.vtunerIndex = VTUNER_IDX_LIST
		self.vtunerConfig = self.loadConfig()
		self.sortVtunerConfig()
		self.old_vtunerConfig = copy.deepcopy(self.vtunerConfig)
		self.createSetup()
		self.onShown.append(self.checkVTuner)

	def checkVTuner(self):
		if not VTUNER_IDX_LIST:
			self.session.open(MessageBox, _("No vtuner found."), MessageBox.TYPE_ERROR, close_on_any_key=True)
			self.close()

	def isChanged(self):
		for vtuner_idx in self.vtunerIndex:
			vtuner = self.vtunerConfig[int(vtuner_idx)]
			old_vtuner = self.old_vtunerConfig[int(vtuner_idx)]
			if (vtuner['vtuner_type'] != old_vtuner['vtuner_type']
        			or (vtuner['vtuner_type'] == "satip_client" and vtuner != old_vtuner)):
    			return True
		return False

	def KeySave(self):
		if self.isChanged():
			msg = "You should now reboot your STB to change SAT>IP Configuration.\n\nReboot now ?\n\n"
			self.session.openWithCallback(self.keySaveCB, MessageBox, (_(msg)))

		else:
			self.close()

	def keySaveCB(self, res):
		if res:
			self.saveConfig()
			self.doReboot()

	def doReboot(self):
		self.session.open(TryQuitMainloop, 2)

	def cancelConfirm(self, result):
		if not result:
			return

		self.close()

	def keyCancel(self):
		if self.isChanged():
			self.session.openWithCallback(self.cancelConfirm, MessageBox, _("Really close without saving settings?"))
		else:
			self.close()

	def createSetup(self):
# print "vtunerIndex : ", self.vtunerIndex
# print "vtunerConfig : ", self.vtunerConfig
		self.configList = []
		for vtuner_idx in self.vtunerIndex:
			vtuner = self.vtunerConfig[int(vtuner_idx)]

			if vtuner['vtuner_type'] == "satip_client":
				entry = (
				_("VIRTUAL TUNER %s") % vtuner_idx,
				_("TYPE : %s") % vtuner['vtuner_type'].replace('_', ' ').upper(),
				_("IP : %s") % vtuner['ipaddr'],
				_("TUNER TYPE : %s") % vtuner['tuner_type'],
				_("SAT>IP SERVER : %s") % vtuner['desc'],
				vtuner_idx,
				vtuner['tuner_type'],
				vtuner['uuid'],
				)

			else:
				entry = (
				_("VIRTUAL TUNER %s") % vtuner_idx,
				_("TYPE : %s") % vtuner['vtuner_type'].replace('_', ' ').upper(),
				"",
				"",
				"",
				vtuner_idx,
				"",
				"",
				)

			self.configList.append(entry)
# self.configList.sort()
		self["vtunerList"].setList(self.configList)

	def keyDisable(self):
		idx = self["vtunerList"].getCurrent()[5]

		self.vtunerConfig[int(idx)] = copy.deepcopy(self.old_vtunerConfig[int(idx)])
		if self.vtunerConfig[int(idx)] and self.vtunerConfig[int(idx)]['vtuner_type'] == "satip_client":
			self.vtunerConfig[int(idx)] = {'vtuner_type': "usb_tuner"}

		self.sortVtunerConfig()
		self.createSetup()

	def keySetup(self):
		vtuner_idx = self["vtunerList"].getCurrent()[5]
		vtuner_type = self["vtunerList"].getCurrent()[6]
		vtuner_uuid = self["vtunerList"].getCurrent()[7]
		self.session.openWithCallback(self.SATIPTunerCB, SATIPTuner, vtuner_idx, vtuner_uuid, vtuner_type, self.vtunerConfig)

	def SATIPTunerCB(self, data=None):
		if data is not None:
			self.setConfig(data)

	def setConfig(self, data):
		if data['uuid'] is not None:
			vtuner = self.vtunerConfig[int(data['idx'])]
			vtuner['vtuner_type'] = "satip_client"
			vtuner['ipaddr'] = data['ip']
			vtuner['desc'] = data['desc']
			vtuner['uuid'] = data['uuid']
			vtuner['tuner_type'] = data['tuner_type']
			if 'port' in data and data['port']:
				vtuner['port'] = data['port']
			elif 'port' in vtuner:
				del vtuner['port']
			if 'tcpdata' in data and data['tcpdata'] == "1":
				vtuner['tcpdata'] = "1"
			elif 'tcpdata' in vtuner:
				del vtuner['tcpdata']
			if 'force_plts' in data and data['force_plts'] == "1":
				vtuner['force_plts'] = "1"
			elif 'force_plts' in vtuner:
				del vtuner['force_plts']
			if 'fe' in data and data['fe'] and data['fe'] != "none":
				vtuner['fe'] = data['fe']
			elif 'fe' in vtuner:
				del vtuner['fe']
			if 'ca_pids' in data and data['ca_pids'] == "1":
				vtuner['ca_pids'] = "1"
			elif 'ca_pids' in vtuner:
				del vtuner['ca_pids']
			if 'ca_emm' in data and data['ca_emm'] == "0":
				vtuner['ca_emm'] = "0"
			elif 'ca_emm' in vtuner:
				del vtuner['ca_emm']
			if 'ca_caids' in data and data['ca_caids']:
				vtuner['ca_caids'] = data['ca_caids']
			elif 'ca_caids' in vtuner:
				del vtuner['ca_caids']

		self.sortVtunerConfig()
		self.createSetup()
# else:
# self.keyDisable()

	def sortVtunerConfig(self):
		# FIXME What should be sorted here ???
		# self.vtunerConfig.sort(reverse=True)
		pass

	def saveConfig(self):
		data = ""

		for idx in self.vtunerIndex:
			conf = self.vtunerConfig[int(idx)]
			if not conf:
				continue

# print "conf : ", conf

			attr = []
			for k in sorted(conf):
				attr.append("%s:%s" % (k, conf[k]))

			data += str(idx) + '=' + ",".join(attr) + "\n"

		if data:
			fd = open(SATIP_CONFFILE, 'w')
			fd.write(data)
			fd.close()

	def loadConfig(self):
		vtunerConfig = []

		for idx in self.vtunerIndex:
			vtunerConfig.append({'vtuner_type': "usb_tuner"})

		if os.access(SATIP_CONFFILE, os.R_OK):
			fd = open(SATIP_CONFFILE)
			confData = fd.read()
			fd.close()

			if confData:
				for line in confData.splitlines():
					if len(line) == 0 or line[0] == '#':
						continue

					data = line.split('=')
					if len(data) != 2:
						continue
					idx = data[0]

					try:
						vtunerConfig[int(idx)]
					except Exception:
						continue

					data = data[1].split(',')

					for x in data:
						s = x.split(':')
						if len(s) != 2:
							continue

						attr = s[0]
						value = s[1]
						vtunerConfig[int(idx)][attr] = value

		return vtunerConfig


def main(session, **kwargs):
	session.open(SATIPClient)


def menu(menuid, **kwargs):
	if menuid == "scan":
		return [(_("SAT>IP Client"), main, "sat_ip_client", 55)]
	return []


def discovery_lifecycle(reason, **kwargs):
	if reason == 0 and kwargs.get('session') is not None:
		satipdiscovery.start()
	elif reason == 1:
		satipdiscovery.stop()


def Plugins(**kwargs):
	pList = []
	pList.append(PluginDescriptor(where=[PluginDescriptor.WHERE_SESSIONSTART, PluginDescriptor.WHERE_AUTOSTART], needsRestart=False, fnc=discovery_lifecycle))
	pList.append(PluginDescriptor(name=_("SAT>IP Client"), description=_("SAT>IP Client attached to vtuner."), where=PluginDescriptor.WHERE_MENU, needsRestart=False, fnc=menu))
	return pList
