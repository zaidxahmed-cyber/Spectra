"""SPECTRA check 5: process hollowing, read from a full memory image."""

from volatility3.framework import exceptions, interfaces
from volatility3.framework.configuration import requirements
from volatility3.plugins import spectra_common as common
from volatility3.plugins import spectra_rules as rules
from volatility3.plugins.windows import vadinfo


class SpectraHollowing(interfaces.plugins.PluginInterface):
    """Compares the image a process claims to run with the one mapped in its memory."""

    _required_framework_version = (2, 22, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls):
        return common.base_requirements() + [
            requirements.VersionRequirement(name="vadinfo", component=vadinfo.VadInfo, version=(2, 0, 0)),
        ]

    def _generator(self):
        kernel = self.context.modules[self.config["kernel"]]
        protections = vadinfo.VadInfo.protect_values(self.context, kernel.layer_name, kernel.symbol_table_name)
        for proc in common.processes(self):
            pid, name = int(proc.UniqueProcessId), common.process_name(proc)
            peb = common.read_peb(self, proc)
            section_base = common.as_int(proc.SectionBaseAddress)
            if peb is None or not section_base:
                # Kernel processes and processes that already exited have no user image.
                yield common.present(pid, name, "no user-mode image to compare")
                continue
            try:
                peb_base = common.as_int(peb.ImageBaseAddress)
                region = next((v for v in proc.get_vad_root().traverse() if v.get_start() == section_base), None)
                mapped = region.get_file_name() if region else None
                protection = region.get_protection(protections, vadinfo.winnt_protections) if region else ""
            except exceptions.InvalidAddressException:
                yield common.present(pid, name, "image mapping is paged out, not compared")
                continue
            mapped = mapped if isinstance(mapped, str) else None
            yield common.present(pid, name, f"image base {section_base:#x} maps {mapped or 'no file'}")
            for found in rules.assess_image_mapping(name, peb_base, section_base, mapped, region is not None, protection):
                yield common.row(pid, name, found["severity"], found["reason"], mapped or "")

    def run(self):
        return common.grid(self._generator())
