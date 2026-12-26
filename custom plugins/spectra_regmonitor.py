"""SPECTRA check 3: registry persistence, read from a full memory image."""

from volatility3.framework import exceptions, interfaces
from volatility3.framework.configuration import requirements
from volatility3.framework.layers import registry as registry_layer
from volatility3.plugins import spectra_common as common
from volatility3.plugins import spectra_rules as rules
from volatility3.plugins.windows.registry import hivelist

SOFTWARE_KEYS = (
    "Microsoft\\Windows\\CurrentVersion\\Run",
    "Microsoft\\Windows\\CurrentVersion\\RunOnce",
    "Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
)
USER_KEYS = (
    "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
    "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
)
IFEO = "Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options"
_UNREADABLE = (exceptions.InvalidAddressException, registry_layer.RegistryException, KeyError, ValueError)


def _text(value) -> str:
    data = value.decode_data()
    if isinstance(data, bytes):
        return data.decode("utf-16-le", errors="replace").rstrip("\x00")
    return str(data)


class SpectraRegMonitor(interfaces.plugins.PluginInterface):
    """Lists autorun and debugger registry entries and links them to the target."""

    _required_framework_version = (2, 22, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls):
        return common.base_requirements() + [
            requirements.VersionRequirement(name="hivelist", component=hivelist.HiveList, version=(2, 0, 0)),
        ]

    def _entries(self):
        """Yield (location, value name, value text) for every entry that can start a program."""
        for hive in hivelist.HiveList.list_hives(
                context=self.context, base_config_path=self.config_path,
                kernel_module_name=self.config["kernel"]):
            hive_name = (hive.get_name() or "").lower()
            if hive_name.endswith("\\software"):
                keys = SOFTWARE_KEYS
            elif hive_name.endswith("ntuser.dat"):
                keys = USER_KEYS
            else:
                continue
            for key in keys:
                try:
                    values = list(hive.get_key(key).get_values())
                except _UNREADABLE:
                    continue
                for value in values:
                    try:
                        yield f"{hive_name}\\{key}", str(value.get_name()), _text(value)
                    except _UNREADABLE:
                        continue
            if keys is SOFTWARE_KEYS:
                yield from self._debuggers(hive, hive_name)

    @staticmethod
    def _debuggers(hive, hive_name):
        try:
            programs = list(hive.get_key(IFEO).get_subkeys())
        except _UNREADABLE:
            return
        for program in programs:
            try:
                for value in program.get_values():
                    if str(value.get_name()).lower() == "debugger":
                        yield f"{hive_name}\\{IFEO}\\{program.get_name()}", "Debugger", _text(value)
            except _UNREADABLE:
                continue

    def _generator(self):
        entries = list(self._entries())
        for proc in common.processes(self):
            pid, name = int(proc.UniqueProcessId), common.process_name(proc)
            path = common.image_path(self, proc)
            yield common.present(pid, name, f"{len(entries)} autorun entries read")
            for location, value_name, data in entries:
                found = rules.assess_autorun(data, name, path)
                yield common.row(pid, name, found["severity"], found["reason"], f"{location} -> {value_name} = {data[:300]}")

    def run(self):
        return common.grid(self._generator())
