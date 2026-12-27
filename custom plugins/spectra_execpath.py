"""SPECTRA check 2: execution path, read from a full memory image."""

from volatility3.framework import interfaces
from volatility3.plugins import spectra_common as common
from volatility3.plugins import spectra_rules as rules


class SpectraExecPath(interfaces.plugins.PluginInterface):
    """Flags system names in the wrong folder and programs in user-writable folders."""

    _required_framework_version = (2, 22, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls):
        return common.base_requirements()

    def _generator(self):
        for proc in common.processes(self):
            pid, name = int(proc.UniqueProcessId), common.process_name(proc)
            path = common.image_path(self, proc)
            yield common.present(pid, name, path or "image path not readable")
            found = rules.assess_path(name, path)
            if found:
                yield common.row(pid, name, found["severity"], found["reason"], path)

    def run(self):
        return common.grid(self._generator())
