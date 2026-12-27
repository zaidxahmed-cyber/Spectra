"""SPECTRA check 1: parent-child relationships, read from a full memory image."""

from volatility3.framework import interfaces
from volatility3.plugins import spectra_common as common
from volatility3.plugins import spectra_rules as rules


class SpectraParentChild(interfaces.plugins.PluginInterface):
    """Flags processes whose parent is not the one Windows would use."""

    _required_framework_version = (2, 22, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls):
        return common.base_requirements()

    def _generator(self):
        everyone = {}
        for proc in common.processes(self, only_targets=False):
            everyone[int(proc.UniqueProcessId)] = (common.process_name(proc), proc.get_create_time())
        for proc in common.processes(self):
            pid, name = int(proc.UniqueProcessId), common.process_name(proc)
            ppid = int(proc.InheritedFromUniqueProcessId)
            parent_name, parent_created = everyone.get(ppid, (None, None))
            # A "parent" that started after its child only reuses the old PID.
            try:
                if parent_name and parent_created > proc.get_create_time():
                    parent_name = None
            except TypeError:
                pass
            detail = f"parent PID {ppid} ({parent_name or 'exited'})"
            yield common.present(pid, name, detail)
            found = rules.assess_parent(name, parent_name)
            if found:
                yield common.row(pid, name, found["severity"], found["reason"], detail)

    def run(self):
        return common.grid(self._generator())
