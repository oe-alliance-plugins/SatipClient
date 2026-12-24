# Loaded at the start of enigma2: only the menu entry. ui.py is loaded when the plugin is opened.
from Plugins.Plugin import PluginDescriptor

from . import _


def main(session, **kwargs):
	from .ui import SATIPClient
	session.open(SATIPClient)


def menu(menuid, **kwargs):
	return [(_("SAT>IP Client"), main, "sat_ip_client", 55)] if menuid == "scan" else []


def Plugins(**kwargs):
	return [PluginDescriptor(name=_("SAT>IP Client"), description=_("SAT>IP Client attached to vtuner."), where=PluginDescriptor.WHERE_MENU, needsRestart=False, fnc=menu)]
