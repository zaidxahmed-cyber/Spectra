"""SPECTRA check 4: injected code, read from a full memory image.

Uses Volatility's malfind to find private executable memory that was written to, then
looks for a PE header in it. This is real memory evidence, unlike the live
check of the same name, which can only read the command line.
"""

from volatility3.framework import exceptions, interfaces
from volatility3.framework.configuration import requirements
from volatility3.plugins import spectra_common as common
from volatility3.plugins import spectra_rules as rules
from volatility3.plugins.windows import vadinfo
from volatility3.plugins.windows.malware import malfind

SCAN_BYTES = 0x100000


class SpectraCodeInjection(interfaces.plugins.PluginInterface):
    """Flags private executable memory that has content but no backing file."""

    _required_framework_version = (2, 22, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls):
        return common.base_requirements() + [
            requirements.VersionRequirement(name="malfind", component=malfind.Malfind, version=(1, 1, 0)),
            requirements.VersionRequirement(name="vadinfo", component=vadinfo.VadInfo, version=(2, 0, 0)),
        ]

    @staticmethod
    def _modules(proc):
        try:
            for module in proc.load_order_modules():
                try:
                    yield module.BaseDllName.get_string()
                except exceptions.InvalidAddressException:
                    continue
        except exceptions.InvalidAddressException:
            return

    def _generator(self):
        kernel = self.context.modules[self.config["kernel"]]
        protections = vadinfo.VadInfo.protect_values(self.context, kernel.layer_name, kernel.symbol_table_name)
        for proc in common.processes(self):
            pid, name = int(proc.UniqueProcessId), common.process_name(proc)
            yield common.present(pid, name)
            makes_code = rules.code_generators(self._modules(proc))
            for vad, site in malfind.Malfind.list_injection_sites(
                    self.context, kernel.layer_name, kernel.symbol_table_name, proc):
                # The first page can be paged out. Padding keeps one such region from ending the whole check.
                size = min(vad.get_size(), SCAN_BYTES)
                data = self.context.layers[site.layer_name].read(site.offset, size, pad=True)
                protection = vad.get_protection(protections, vadinfo.winnt_protections)
                # malfind only lists regions that were allocated writable and executable in one piece.
                found = rules.assess_private_code(f"{protection} memory without a program file", data, makes_code, whole_block=True)
                if not found:
                    continue
                detail = f"{vad.get_start():#x}-{vad.get_end():#x} first bytes {data[:16].hex()}"
                yield common.row(pid, name, found["severity"], found["reason"], detail)

    def run(self):
        return common.grid(self._generator())
