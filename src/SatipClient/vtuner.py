# The virtual tuners and /etc/vtuner.conf, the settings of the program satipclient.
from glob import glob
from os.path import isfile
from re import search

CONF_FILE = "/etc/vtuner.conf"
CLIENT = "/usr/bin/satipclient"
DEFAULT_PORT = 554
SATIP = "satip_client"
USB = "usb_tuner"


def getVtuners():
	found = [search(r"vtuner(\d+)$", path) for path in glob("/dev/misc/vtuner*")]
	return sorted(int(match.group(1)) for match in found if match)


def getClientState():
	"""None: satipclient is not installed, otherwise if it is running."""
	if not isfile(CLIENT):
		return None
	for path in glob("/proc/[0-9]*/comm"):
		try:
			with open(path, encoding="utf-8", errors="replace") as fd:
				if fd.read().strip() == "satipclient":
					return True
		except OSError:  # Ended in the meantime.
			pass
	return False


def validPort(text):
	return int(text) if text.isdecimal() and 0 < int(text) < 65536 else None


def cleanValue(value):
	# The file has no escaping: these characters separate its fields.
	return " ".join("".join(" " if char in ",:=\r\n" else char for char in value or "").split())


def cleanCaids(value):
	caids = []
	for caid in value.replace(",", ";").replace(":", ";").split(";"):
		caid = caid.strip().lower().removeprefix("0x")
		caid = "".join(char for char in caid if char in "0123456789abcdef").upper()
		if caid:
			caids.append(caid)
	return ";".join(caids)


def sameUuid(uuid1, uuid2):
	# Up to version 1.0 leading and trailing "u", "i" and "d" were cut off before the uuid was saved.
	return uuid1.lower().strip("uid:") == uuid2.lower().strip("uid:")


def loadConfig(vtuners):
	config = {idx: {"vtuner_type": USB} for idx in vtuners}
	if isfile(CONF_FILE):
		with open(CONF_FILE, encoding="utf-8", errors="replace") as fd:
			lines = fd.read().splitlines()
		for line in lines:
			idx, _separator, values = line.partition("=")
			idx = idx.strip()
			if not (idx.isdecimal() and int(idx) in config):
				continue
			for value in values.split(","):
				name, separator, value = value.partition(":")
				if separator and ":" not in value:
					config[int(idx)][name.strip()] = value.strip()
	return config


def saveConfig(config):
	lines = [f"{idx}={','.join(f'{name}:{value}' for name, value in sorted(values.items()))}\n" for idx, values in sorted(config.items())]
	with open(CONF_FILE, "w", encoding="utf-8") as fd:
		fd.write("".join(lines))
