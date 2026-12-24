# Search for SAT>IP servers: SSDP search, SSDP announcements and the question to a known address.
# It only runs while the plugin is open. Everything that can block runs in a thread.
from http.client import HTTPConnection
from ipaddress import IPv4Address
from re import findall
from socket import AF_INET, IP_MULTICAST_IF, IPPROTO_IP, SOCK_DGRAM, gethostbyname, inet_aton, socket
from urllib.parse import urlsplit
from xml.etree.ElementTree import fromstring

from enigma import eTimer
from twisted.internet import reactor
from twisted.internet.protocol import DatagramProtocol
from twisted.internet.threads import deferToThread

from Components.Network import iNetwork

from .vtuner import validPort

SSDP_ADDR = "239.255.255.250"
SSDP_PORT = 1900
DEVICE_TYPE = "urn:ses-com:device:satipserver:"
SEARCH_SECONDS = 5
TIMEOUT = 3
MAX_SIZE = 256 * 1024  # of a description
MAX_LOOKUPS = 8  # at the same time

# Where servers have their description, for those that do not answer a search.
DESCRIPTIONS = (
	(80, ("/rootDescr", "/desc.xml", "/description.xml", "/octoserve/octonet.xml")),
	(8080, ("/desc.xml",)),  # minisatip
	(49000, ("/satipdesc.xml",))  # FRITZ!Box
)


def searchMessage(host=SSDP_ADDR):
	return f'M-SEARCH * HTTP/1.1\r\nHOST: {host}:{SSDP_PORT}\r\nMAN: "ssdp:discover"\r\nMX: 2\r\nST: urn:ses-com:device:SatIPServer:1\r\n\r\n'.encode()


def getLocation(datagram):
	"""The address of the description, if the datagram is an answer to a search or the announcement of a server."""
	lines = datagram.decode("utf-8", "replace").splitlines()
	headers = {}
	for line in lines[1:]:
		name, separator, value = line.partition(":")
		if separator:
			headers.setdefault(name.strip().upper(), value.strip())
	first = lines[0].upper().split() if lines else []
	if first[:1] == ["NOTIFY"]:  # Every UPnP device of the network announces itself.
		if not headers.get("NT", "").lower().startswith(DEVICE_TYPE) or headers.get("NTS", "").lower() == "ssdp:byebye":
			return None
	elif first[:1] not in (["HTTP/1.1"], ["HTTP/1.0"]) or first[1:2] != ["200"]:
		return None
	return headers.get("LOCATION") or None


def getCapability(text):
	"""Number of tuners for each type, None if the server does not tell it."""
	capability = {}
	for system, count in findall(r"DVB([SCT])[^,-]*-(\d+)", (text or "").upper()):
		name = f"DVB-{system}"
		capability[name] = capability.get(name, 0) + int(count)
	return {name: count for name, count in capability.items() if count} or None


def readDescription(address, port, path):
	connection = HTTPConnection(address, port, timeout=TIMEOUT)
	try:
		connection.request("GET", path)
		response = connection.getresponse()
		if response.status != 200:
			raise ValueError(f"HTTP status {response.status}")
		data = response.read(MAX_SIZE + 1)
		rtspPort = response.getheader("X-SATIP-RTSP-Port", "")
	finally:
		connection.close()
	if len(data) > MAX_SIZE or b"<!DOCTYPE" in data:  # A description has no DTD, it could blow up the memory.
		raise ValueError("no description of a server")
	return parseDescription(data, address, validPort(rtspPort))


def parseDescription(data, address, rtspPort):
	# Only the local names: not every server is exact with the namespaces.
	device = next((element for element in fromstring(data) if element.tag.rpartition("}")[2] == "device"), None)
	values = {} if device is None else {element.tag.rpartition("}")[2]: (element.text or "").strip() for element in device}
	if not values.get("deviceType", "").lower().startswith(DEVICE_TYPE):
		raise ValueError("no SAT>IP server")
	uuid = values.get("UDN", "")
	uuid = uuid[5:] if uuid.lower().startswith("uuid:") else uuid
	if not uuid or any(char in uuid for char in ",:=\r\n"):
		raise ValueError("no valid UDN")
	return {
		"uuid": uuid,
		"ip": address,
		"port": rtspPort,
		"name": values.get("modelName") or values.get("friendlyName") or address,
		"description": values.get("modelDescription") or values.get("friendlyName"),
		"manufacturer": values.get("manufacturer"),
		"modelURL": values.get("modelURL"),
		"presentationURL": values.get("presentationURL"),
		"capability": getCapability(values.get("X_SATIPCAP"))
	}


def readServer(location):
	url = urlsplit(location)
	if url.scheme != "http" or not url.hostname:
		raise ValueError("no http address")
	path = f"{url.path or '/'}?{url.query}" if url.query else url.path or "/"
	return readDescription(gethostbyname(url.hostname), url.port or 80, path)  # satipclient needs the number.


def askServer(address):
	"""The location from a search that is only sent to this address."""
	with socket(AF_INET, SOCK_DGRAM) as sock:
		sock.settimeout(TIMEOUT)
		try:
			sock.connect((address, SSDP_PORT))
			sock.send(searchMessage(address))
			return getLocation(sock.recv(4096))
		except OSError:
			return None


def findServer(address):
	location = askServer(address)
	if location:
		try:
			return readServer(location)
		except Exception as err:
			print(f"[SatipClient] {location}: {err}")
	for port, paths in DESCRIPTIONS:
		for path in paths:
			try:
				return readDescription(address, port, path)
			except OSError:  # Nobody listens on this port.
				break
			except Exception as err:
				print(f"[SatipClient] {address}:{port}{path}: {err}")
	raise ValueError("no SAT>IP server found")


def validAddress(text):
	try:
		address = IPv4Address(text.strip())
	except ValueError:
		return None
	return None if address.is_unspecified or address.is_multicast or address.is_loopback or address == IPv4Address("255.255.255.255") else str(address)


def getLocalAddresses():
	addresses = []
	for iface in iNetwork.getAdapterList():
		value = iNetwork.getAdapterAttribute(iface, "ip")
		if iface == "lo" or not value or iNetwork.getAdapterAttribute(iface, "up") is False:
			continue
		address = validAddress(value if isinstance(value, str) else ".".join(str(part) for part in value))
		if address and address not in addresses:
			addresses.append(address)
	return addresses


class SSDPProtocol(DatagramProtocol):
	def __init__(self, received):
		self.received = received

	def datagramReceived(self, datagram, addr):
		self.received(datagram)


class Discovery:
	def __init__(self):
		self.servers = {}  # Kept until enigma2 ends.
		self.onChanged = []  # Called for a new server and at the end of a search.
		self.listener = None
		self.ports = []
		self.lookups = set()
		self.done = set()
		self.searching = False
		self.searched = False  # A search was completed since the plugin was opened.
		self.repeatTimer = eTimer()
		self.repeatTimer.callback.append(self.sendSearch)
		self.stopTimer = eTimer()
		self.stopTimer.callback.append(self.searchEnd)

	def start(self):
		"""Listen to the announcements, some servers do not answer a search."""
		if self.listener:
			return
		try:
			self.listener = reactor.listenMulticast(SSDP_PORT, SSDPProtocol(self.received), listenMultiple=True)
		except Exception as err:
			print(f"[SatipClient] No announcements, port {SSDP_PORT}: {err}")
			return
		for address in getLocalAddresses():
			self.listener.joinGroup(SSDP_ADDR, address).addErrback(lambda failure: print(f"[SatipClient] joinGroup: {failure.getErrorMessage()}"))

	def stop(self):
		self.closeSearch()
		self.searched = False
		if self.listener:
			self.listener.stopListening()
			self.listener = None

	def search(self):
		self.closeSearch()
		self.done.clear()
		for address in getLocalAddresses() or [""]:
			try:
				port = reactor.listenUDP(0, SSDPProtocol(self.received), interface=address)
				self.ports.append(port)
				if address:
					port.getHandle().setsockopt(IPPROTO_IP, IP_MULTICAST_IF, inet_aton(address))
			except Exception as err:
				print(f"[SatipClient] Search on '{address}': {err}")
		self.searching = True
		self.sendSearch()
		self.repeatTimer.start(1000, True)  # UDP: the first one can get lost.
		self.stopTimer.start(SEARCH_SECONDS * 1000, True)

	def sendSearch(self):
		for port in self.ports:
			try:
				port.write(searchMessage(), (SSDP_ADDR, SSDP_PORT))
			except OSError as err:
				print(f"[SatipClient] Search: {err}")

	def closeSearch(self):
		self.searching = False
		self.repeatTimer.stop()
		self.stopTimer.stop()
		for port in self.ports:
			port.stopListening()
		self.ports = []

	def searchEnd(self):
		self.closeSearch()
		self.searched = True
		self.changed()

	def changed(self):
		for callback in self.onChanged[:]:
			callback()

	def received(self, datagram):
		location = getLocation(datagram)
		if location and location not in self.done and location not in self.lookups and len(self.lookups) < MAX_LOOKUPS:
			self.lookups.add(location)
			deferToThread(readServer, location).addCallbacks(self.found, self.failed, callbackArgs=(location,), errbackArgs=(location,))

	def found(self, server, location):
		self.lookups.discard(location)
		self.done.add(location)
		self.add(server)

	def failed(self, failure, location):
		self.lookups.discard(location)
		if not failure.check(OSError):  # Not reachable: the next announcement tries it again.
			self.done.add(location)
		print(f"[SatipClient] {location}: {failure.getErrorMessage()}")

	def add(self, server):
		self.servers[server["uuid"]] = server
		self.changed()

	def ask(self, address, callback=None):
		"""callback(server), None if there is no server at this address."""
		def found(server):
			self.add(server)
			if callback:
				callback(server)

		def failed(failure):
			print(f"[SatipClient] {address}: {failure.getErrorMessage()}")
			if callback:
				callback(None)

		deferToThread(findServer, address).addCallbacks(found, failed)


discovery = Discovery()
