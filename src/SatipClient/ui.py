# The screens, loaded when the plugin is opened.
from copy import deepcopy

from enigma import getDesktop
from skin import AttributeParser

from Components.ActionMap import HelpableActionMap
from Components.config import ConfigInteger, ConfigSelection, ConfigText, ConfigYesNo, getConfigListEntry
from Components.ConfigList import ConfigListScreen
from Components.Sources.List import List
from Components.Sources.StaticText import StaticText
from Screens.HelpMenu import HelpableScreen
from Screens.MessageBox import MessageBox
from Screens.Screen import Screen
from Screens.Standby import TryQuitMainloop
from Screens.VirtualKeyBoard import VirtualKeyBoard

from . import _, __version__
from .discovery import SEARCH_SECONDS, discovery, getLocalAddresses, validAddress
from .vtuner import DEFAULT_PORT, SATIP, USB, cleanCaids, cleanValue, getClientState, getVtuners, loadConfig, sameUuid, saveConfig, validPort

TUNER_TYPES = ("DVB-S", "DVB-C", "DVB-T")
VALUE_FONT = "valueFont" if hasattr(AttributeParser, "valueFont") else "secondfont"  # OpenViX has the old name.


def scale(value):
	return value * max(1280, getDesktop(0).size().width()) // 1280  # The screens are drawn for HD.


def area(*values):
	x, y, width, height = [scale(value) for value in values]
	return f'position="{x},{y}" size="{width},{height}"'


def buttons():
	lines = []
	for index, (name, color) in enumerate((("red", "#c00000"), ("green", "#00a000"), ("yellow", "#c0a000"), ("blue", "#0050d0"))):
		x = 20 + index * 190
		lines.append(f'<widget source="key_{name}" render="Label" {area(x, 503, 180, 32)} font="Regular;{scale(20)}" halign="center" valign="center" />')
		lines.append(f'<eLabel {area(x, 538, 180, 4)} backgroundColor="{color}" />')
	return "\n".join(lines)


class SATIPScreen(Screen, HelpableScreen):
	"""The own skin is only used if the skin of the image has no screen for it."""

	def __init__(self, session):
		Screen.__init__(self, session)
		HelpableScreen.__init__(self)
		self.skin = self.buildSkin()

	def buildSkin(self):
		raise NotImplementedError

	def reloadSkin(self):  # The skin was changed while the screen is open.
		self.skin = self.buildSkin()
		self.parsedSkin = None
		Screen.reloadSkin(self)


class SATIPTuner(ConfigListScreen, SATIPScreen):
	def buildSkin(self):
		return f"""
		<screen name="SATIPTuner" position="center,center" size="{scale(790)},{scale(550)}">
			<widget name="config" {area(20, 10, 750, 270)} itemHeight="{scale(30)}" font="Regular;{scale(20)}" {VALUE_FONT}="Regular;{scale(18)}" scrollbarMode="showOnDemand" />
			<widget source="choices" render="Label" {area(20, 285, 750, 30)} font="Regular;{scale(18)}" valign="center" />
			<widget source="description" render="Label" {area(20, 320, 750, 175)} font="Regular;{scale(18)}" valign="top" />
			{buttons()}
		</screen>"""

	def __init__(self, session, idx, vtuners):
		SATIPScreen.__init__(self, session)
		self.setTitle(_("SAT>IP Client Tuner Setup"))
		self.idx = idx
		self.vtuners = vtuners
		self.saved = vtuners[idx] if vtuners[idx]["vtuner_type"] == SATIP else {}
		self.asking = False
		self.servers = {}
		self.server = None
		self.savedServer = None
		self.tunertype = None

		self.savedPort = validPort(self.saved.get("port", ""))
		self.proposedPort = self.savedPort or DEFAULT_PORT
		self.port = ConfigInteger(default=self.proposedPort, limits=(1, 65535))
		self.tcpdata = ConfigYesNo(default=self.saved.get("tcpdata") == "1")
		self.force_plts = ConfigYesNo(default=self.saved.get("force_plts") == "1")
		adapter = self.saved.get("fe", "none")
		adapters = [str(number) for number in range(8)]
		if adapter != "none" and adapter not in adapters:
			adapters.append(adapter)  # Written into the file by hand.
		self.fe = ConfigSelection(default=adapter, choices=[("none", _("Auto"))] + [(number, number) for number in adapters])
		self.ca_pids = ConfigYesNo(default=self.saved.get("ca_pids") == "1")
		self.ca_emm = ConfigYesNo(default=self.saved.get("ca_emm", "1") == "1")
		self.ca_caids = ConfigText(default=self.saved.get("ca_caids", ""), fixed_size=False)

		self["key_red"] = StaticText(_("Cancel"))
		self["key_green"] = StaticText(_("Ok"))
		self["key_yellow"] = StaticText(_("Discover"))
		self["key_blue"] = StaticText(_("Enter IP"))
		self["description"] = StaticText(_("Starting..."))
		self["choices"] = StaticText()
		ConfigListScreen.__init__(self, [], session=session, on_change=self.valueChanged)
		self["shortcuts"] = HelpableActionMap(self, ["OkCancelActions", "ColorActions"], {
			"ok": (self.keySave, _("Use these settings")),
			"green": (self.keySave, _("Use these settings")),
			"cancel": (self.keyCancel, _("Cancel")),
			"red": (self.keyCancel, _("Cancel")),
			"yellow": (self.search, _("Search for servers in the network")),
			"blue": (self.enterAddress, _("Enter the IP address of a server"))
		}, prio=-2)
		self["config"].onSelectionChanged.append(self.showChoices)
		discovery.onChanged.append(self.serversChanged)
		self.onClose.append(self.stopDiscovery)
		self.onLayoutFinish.append(self.firstSearch)

	def stopDiscovery(self):
		discovery.onChanged.remove(self.serversChanged)
		discovery.closeSearch()

	def firstSearch(self):
		self.updateServers()
		if not discovery.searched:  # Also if a server is known from its announcement: there can be more.
			if discovery.servers:
				discovery.search()
			else:
				self.search()
		address = self.saved.get("ipaddr")
		if address and self.savedServer not in discovery.servers:  # The server in use, also without an answer to the search.
			discovery.ask(address)

	def search(self):
		self["description"].setText(_("Searching for SAT>IP servers for %d seconds...") % SEARCH_SECONDS)
		discovery.search()

	def enterAddress(self):
		address = self.saved.get("ipaddr")
		if not address:
			local = getLocalAddresses()
			address = f"{local[0].rpartition('.')[0]}." if local else ""
		self.session.openWithCallback(self.addressEntered, VirtualKeyBoard, title=_("IP address of the SAT>IP server"), text=address)

	def addressEntered(self, text):
		if text is None or self.asking:
			return
		address = validAddress(text)
		if address:
			self.asking = True
			self["description"].setText(_("Asking %s...") % address)
			discovery.ask(address, self.answer)
		else:
			self.session.open(MessageBox, _("This is no valid IP address."), MessageBox.TYPE_ERROR)

	def answer(self, server):
		self.asking = False
		if self.serversChanged not in discovery.onChanged:
			return  # Closed in the meantime.
		if server:
			self.updateServers(server["uuid"])
		else:
			self["description"].setText(_("No SAT>IP server found at this address."))

	def serversChanged(self):
		self.updateServers()
		if not self.servers and not discovery.searching and not self.asking:
			self["description"].setText(_("SAT>IP server is not detected.") + "\n\n" + _("Some servers only announce themselves every few minutes. Leave this screen open or enter the IP address (blue)."))

	def updateServers(self, selected=None):
		servers = dict(discovery.servers)
		self.savedServer = self.findSaved(servers)
		if self.savedServer is None and self.saved.get("ipaddr"):
			# Not found (yet): its settings can be changed nevertheless.
			uuid = self.savedServer = self.saved.get("uuid", "")
			servers[uuid] = {"uuid": uuid, "ip": self.saved["ipaddr"], "port": None, "name": self.saved.get("desc") or self.saved["ipaddr"], "capability": None}
		if not servers:
			return
		self.servers = servers
		current = selected if selected is not None else self.server and self.server.value
		if current not in servers:  # The first call or the entry of the file was replaced by the server.
			current = next(iter(servers)) if self.savedServer is None else self.savedServer
		choices = [(uuid, f"{server['name']} ({server['ip']})") for uuid, server in servers.items()]
		if self.server:  # The same element: its selection menu can be open.
			self.server.setChoices(choices, default=current)
			self.server.value = current
		else:
			self.server = ConfigSelection(default=current, choices=choices)
		self.updateServer()

	def findSaved(self, servers):
		"""The server of the file. One that was written by hand may only have an address."""
		uuid = self.saved.get("uuid")
		if uuid:
			return next((name for name in servers if sameUuid(name, uuid)), None)
		return next((name for name, server in servers.items() if server["ip"] == self.saved.get("ipaddr")), None)

	def updateServer(self):
		"""Another server: its tuner types and its port."""
		server = self.servers[self.server.value]
		types = [name for name in TUNER_TYPES if name in (server["capability"] or TUNER_TYPES)]
		current = self.tunertype.value if self.tunertype else self.saved.get("tuner_type")
		self.tunertype = ConfigSelection(default=current if current in types else types[0], choices=[(name, name) for name in types])
		if self.port.value == self.proposedPort:  # Not changed by the user.
			savedPort = self.savedPort if self.server.value == self.savedServer else None
			self.port.value = self.proposedPort = savedPort or server["port"] or DEFAULT_PORT
		self.updateList()
		self.showServer()

	def updateList(self):
		entries = [
			(_("SAT>IP Server : "), self.server),
			(_("SAT>IP Tuner Type : "), self.tunertype),
			(_("RTSP Port : "), self.port),
			(_("Use TCP Data : "), self.tcpdata),
			(_("Force PLTS : "), self.force_plts),
			(_("Force FE (Adapter) : "), self.fe),
			(_("Request CA (ECM/EMM) pids : "), self.ca_pids)
		]
		if self.ca_pids.value:
			entries += [
				(_("Request EMM pids : "), self.ca_emm),
				(_("Limit to CAIDs (e.g. 4AFC;0500) : "), self.ca_caids)
			]
		self["config"].setList([getConfigListEntry(*entry) for entry in entries])
		self.showChoices()

	def showServer(self):
		server = self.servers[self.server.value]
		capability = ", ".join(f"{count} x {name}" for name, count in (server["capability"] or {}).items())
		lines = [
			(_("Description"), server.get("description")),
			(_("Manufacturer"), server.get("manufacturer")),
			(_("Model URL"), server.get("modelURL")),
			(_("Presentation URL"), server.get("presentationURL")),
			("UUID", server["uuid"]),
			(_("SAT>IP Capability"), capability)
		]
		self["description"].setText("\n".join(f"{name} : {value}" for name, value in lines if value))

	def getCurrentDescription(self):  # OpenViX writes it into "description" with every step in the list.
		return self["description"].text

	def showChoices(self):
		current = self["config"].getCurrent()
		texts = [current[1].description[choice] for choice in current[1].choices] if current and isinstance(current[1], ConfigSelection) else []
		self["choices"].setText(f"{_('Select')} : {', '.join(texts)}" if texts else "")

	def valueChanged(self):  # With every key, also from the selection menu.
		current = self["config"].getCurrent()
		if current and current[1] is self.server:
			self.updateServer()
		elif current and current[1] is self.ca_pids:
			self.updateList()

	def isFull(self, server, tunertype):
		if not server["capability"]:
			return False
		used = [conf for idx, conf in self.vtuners.items() if idx != self.idx and conf["vtuner_type"] == SATIP and conf.get("tuner_type") == tunertype and sameUuid(conf.get("uuid", ""), server["uuid"])]
		return len(used) >= server["capability"].get(tunertype, 0)

	def keySave(self):
		if not self.server:
			self.close()
			return
		server = self.servers[self.server.value]
		if self.isFull(server, self.tunertype.value):
			self.session.open(MessageBox, _("The capacity of the server is exhausted."), MessageBox.TYPE_ERROR)
			return
		conf = dict(self.saved)  # Keeps the options this plugin does not know.
		conf.update({
			"vtuner_type": SATIP,
			"ipaddr": server["ip"],
			"desc": cleanValue(server["name"]),
			"uuid": server["uuid"],
			"tuner_type": self.tunertype.value
		})
		options = {  # Value for the file, None: the default of satipclient.
			"port": str(self.port.value) if self.port.value != DEFAULT_PORT or "port" in self.saved else None,
			"tcpdata": "1" if self.tcpdata.value else None,
			"force_plts": "1" if self.force_plts.value else None,
			"fe": self.fe.value if self.fe.value != "none" else None,
			"ca_pids": "1" if self.ca_pids.value else None,
			"ca_emm": None if self.ca_emm.value else "0",
			"ca_caids": cleanCaids(self.ca_caids.value) or None
		}
		for name, value in options.items():
			if value is None:
				conf.pop(name, None)
			else:
				conf[name] = value
		self.close(conf)

	def keyCancel(self):
		self.close()


class SATIPClient(SATIPScreen):
	def buildSkin(self):
		def text(index, x, y, width, height, font):
			x, y, width, height = [scale(value) for value in (x, y, width, height)]
			return f"MultiContentEntryText(pos=({x},{y}), size=({width},{height}), font={font}, flags=RT_HALIGN_LEFT|RT_VALIGN_CENTER, text={index})"

		template = ", ".join((text(0, 10, 2, 400, 30, 0), text(1, 35, 32, 205, 24, 1), text(2, 243, 32, 188, 24, 1), text(3, 435, 32, 305, 24, 1), text(4, 40, 56, 680, 24, 1)))
		return f"""
		<screen name="SATIPClient" position="center,center" size="{scale(790)},{scale(550)}">
			<widget source="vtunerList" render="Listbox" {area(20, 10, 750, 420)} scrollbarMode="showOnDemand">
				<convert type="TemplatedMultiContent">
					{{"template": [{template}],
					"fonts": [gFont("Regular", {scale(24)}), gFont("Regular", {scale(18)})],
					"itemHeight": {scale(84)}}}
				</convert>
			</widget>
			<widget source="description" render="Label" {area(20, 438, 560, 55)} font="Regular;{scale(18)}" valign="center" />
			<widget source="key_info" render="Label" {area(590, 445, 180, 40)} font="Regular;{scale(18)}" halign="right" valign="center" />
			{buttons()}
		</screen>"""

	def __init__(self, session):
		SATIPScreen.__init__(self, session)
		self.setTitle(_("SAT>IP Client Setup"))
		self.vtuners = loadConfig(getVtuners())
		self.oldVtuners = deepcopy(self.vtuners)
		self["key_red"] = StaticText(_("Cancel"))
		self["key_green"] = StaticText(_("Save"))
		self["key_yellow"] = StaticText(_("Setup"))
		self["key_blue"] = StaticText(_("Disable"))
		self["key_info"] = StaticText(f"{_('INFO')}: {_('About')}")
		self["description"] = StaticText(_("Select tuner and press setup key (Yellow)"))
		self["vtunerList"] = List([])
		self["shortcuts"] = HelpableActionMap(self, ["OkCancelActions", "ColorActions", "InfoActions"], {
			"info": (self.keyInfo, _("About SAT>IP Client")),
			"ok": (self.keySetup, _("Setup of the selected tuner")),
			"yellow": (self.keySetup, _("Setup of the selected tuner")),
			"cancel": (self.keyCancel, _("Cancel")),
			"red": (self.keyCancel, _("Cancel")),
			"green": (self.keySave, _("Save")),
			"blue": (self.keyDisable, _("Disable the selected tuner"))
		}, prio=-2)
		self.updateList()
		if self.vtuners:
			discovery.start()
			self.onClose.append(discovery.stop)
		else:
			self.onFirstExecBegin.append(self.noVtuner)

	def noVtuner(self):
		self.session.openWithCallback(lambda *_answer: self.close(), MessageBox, _("No vtuner found."), MessageBox.TYPE_ERROR)

	def updateList(self):
		entries = []
		for idx, conf in self.vtuners.items():
			name = _("VIRTUAL TUNER %s") % idx
			vtunerType = _("TYPE : %s") % conf["vtuner_type"].replace("_", " ").upper()
			if conf["vtuner_type"] == SATIP:
				entries.append((name, vtunerType, _("IP : %s") % conf.get("ipaddr", ""), _("TUNER TYPE : %s") % conf.get("tuner_type", ""), _("SAT>IP SERVER : %s") % conf.get("desc", ""), idx))
			else:
				entries.append((name, vtunerType, "", "", "", idx))
		index = self["vtunerList"].index or 0
		self["vtunerList"].setList(entries)
		if index < len(entries):
			self["vtunerList"].index = index

	def selectedTuner(self):
		current = self["vtunerList"].getCurrent()
		return current[5] if current else None

	def keySetup(self):
		idx = self.selectedTuner()
		if idx is not None:
			def setupDone(conf=None):
				if conf:
					self.vtuners[idx] = conf
					self.updateList()

			self.session.openWithCallback(setupDone, SATIPTuner, idx, self.vtuners)

	def keyInfo(self):
		self.session.open(SATIPAbout, len(self.vtuners))

	def keyDisable(self):
		idx = self.selectedTuner()
		if idx is not None:
			self.vtuners[idx] = {"vtuner_type": USB} if self.oldVtuners[idx]["vtuner_type"] == SATIP else deepcopy(self.oldVtuners[idx])
			self.updateList()

	def keySave(self):
		if self.vtuners == self.oldVtuners:
			self.close()
			return
		try:
			saveConfig(self.vtuners)
		except OSError as err:
			self.session.open(MessageBox, f"{_('The settings could not be saved.')}\n\n{err}", MessageBox.TYPE_ERROR)
			return
		self.oldVtuners = deepcopy(self.vtuners)
		self.session.openWithCallback(self.reboot, MessageBox, _("The settings are saved. They are used after a reboot of the receiver.\n\nReboot now?"))

	def reboot(self, answer):
		if answer:
			self.session.open(TryQuitMainloop, 2)
		else:
			self.close()

	def keyCancel(self):
		if self.vtuners == self.oldVtuners:
			self.close()
		else:
			self.session.openWithCallback(self.cancelConfirmed, MessageBox, _("Really close without saving settings?"))

	def cancelConfirmed(self, answer):
		if answer:
			self.close()


class SATIPAbout(SATIPScreen):
	def buildSkin(self):
		return f"""
		<screen name="SATIPAbout" position="center,center" size="{scale(790)},{scale(480)}">
			<widget source="names" render="Label" {area(20, 10, 210, 415)} font="Regular;{scale(20)}" />
			<widget source="values" render="Label" {area(240, 10, 530, 415)} font="Regular;{scale(20)}" />
			<widget source="key_red" render="Label" {area(20, 433, 180, 32)} font="Regular;{scale(20)}" halign="center" valign="center" />
			<eLabel {area(20, 468, 180, 4)} backgroundColor="#c00000" />
		</screen>"""

	def __init__(self, session, vtuners):
		SATIPScreen.__init__(self, session)
		self.setTitle(_("About SAT>IP Client"))
		state = {None: _("not installed"), False: _("not running"), True: _("running")}[getClientState()]
		lines = (
			(_("Version"), __version__),
			(_("License"), "GNU GPL 3"),
			("", ""),
			("satipclient", state),
			(_("Virtual tuners"), str(vtuners)),
			("", ""),
			(_("Authors"), "Vu+, OE-Alliance"),
			(_("Contributors"), "Captain, jbleyel, catalinii, WXbet,"),
			("", "skullmonkey911, Masta2002"),
			(_("Translators"), "openspateam (ca, es), Manfred Aabye (de),"),
			("", "Massimo Pissarello (it), Vytenis P. (lt),"),
			("", "Rob van der Does (nl), Kos (pl),"),
			("", "Ladislav Zilizi (sk), esmos (tr)"),
			("", ""),
			(_("Source code"), "github.com/oe-alliance-plugins/SatipClient")
		)
		self["names"] = StaticText("\n".join(name for name, _value in lines))
		self["values"] = StaticText("\n".join(value for _name, value in lines))
		self["key_red"] = StaticText(_("Close"))
		self["actions"] = HelpableActionMap(self, ["OkCancelActions", "ColorActions"], {
			"ok": (self.close, _("Close")),
			"cancel": (self.close, _("Close")),
			"red": (self.close, _("Close"))
		}, prio=-1)
