"""SPECTRA check 6: network activity, read from a full memory image."""

from volatility3.framework import exceptions, interfaces
from volatility3.framework.configuration import requirements
from volatility3.framework.symbols.windows.extensions import network
from volatility3.plugins import spectra_common as common
from volatility3.plugins import spectra_rules as rules
from volatility3.plugins.windows import netscan


class SpectraNetActivity(interfaces.plugins.PluginInterface):
    """Lists sockets owned by the target, including ones that already closed."""

    _required_framework_version = (2, 22, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls):
        return common.base_requirements() + [
            requirements.VersionRequirement(name="netscan", component=netscan.NetScan, version=(2, 0, 0)),
        ]

    def _generator(self):
        targets = {int(p.UniqueProcessId): common.process_name(p) for p in common.processes(self)}
        for pid, name in targets.items():
            yield common.present(pid, name)
        table = netscan.NetScan.create_netscan_symbol_table(self.context, self.config["kernel"], self.config_path)
        for item in netscan.NetScan.scan(self.context, self.config["kernel"], table):
            try:
                if not item.is_valid():
                    continue
                pid = item.get_owner_pid()
                pid = int(pid) if pid is not None else -1
                if pid not in targets:
                    continue
                remote, port, state = "", 0, "LISTEN/UDP"
                if isinstance(item, network._TCP_ENDPOINT):
                    remote = f"{item.get_remote_address()}"
                    port, state = int(item.RemotePort), item.State.description
                    detail = f"{item.get_local_address()}:{int(item.LocalPort)} -> {remote}:{int(item.RemotePort)} {state}"
                else:
                    detail = f"port {int(item.Port)} {state}"
            except (exceptions.InvalidAddressException, ValueError):
                continue
            found = rules.assess_connection(remote, state, targets[pid], port)
            yield common.row(pid, targets[pid], found["severity"], found["reason"], detail)

    def run(self):
        return common.grid(self._generator())
