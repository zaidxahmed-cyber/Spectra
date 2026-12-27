"""Shared plumbing for the SPECTRA Volatility 3 plugins (not a plugin itself).

Volatility imports every file in a plugin folder. Outside Volatility this file
is not used.
"""

from typing import Iterator, List, Optional, Tuple

from volatility3.framework import constants, exceptions, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.objects import utility
from volatility3.plugins.windows import pslist

COLUMNS = [("PID", int), ("Process", str), ("Severity", str), ("Reason", str), ("Detail", str)]
PRESENT = "Process found in the memory image"


def base_requirements() -> List:
    return [
        requirements.ModuleRequirement(name="kernel", description="Windows kernel",
                                       architectures=["Intel32", "Intel64"]),
        requirements.VersionRequirement(name="pslist", component=pslist.PsList, version=(3, 0, 0)),
        requirements.ListRequirement(name="pid", element_type=int, optional=True,
                                     description="Process IDs to include (all other processes are excluded)"),
    ]


def processes(plugin, only_targets: bool = True) -> Iterator:
    pids = plugin.config.get("pid", None) if only_targets else None
    return pslist.PsList.list_processes(
        context=plugin.context,
        kernel_module_name=plugin.config["kernel"],
        filter_func=pslist.PsList.create_pid_filter(pids),
    )


def process_name(proc) -> str:
    try:
        return utility.array_to_string(proc.ImageFileName)
    except exceptions.InvalidAddressException:
        return ""


def read_peb(plugin, proc):
    """Return the process PEB, or None if it is paged out or absent."""
    try:
        layer = proc.add_process_layer()
        if not proc.Peb:
            return None
        kernel = plugin.context.modules[plugin.config["kernel"]]
        return plugin.context.object(kernel.symbol_table_name + constants.BANG + "_PEB",
                                     layer_name=layer, offset=proc.Peb)
    except exceptions.InvalidAddressException:
        return None


def image_path(plugin, proc) -> str:
    peb = read_peb(plugin, proc)
    if peb is None:
        return ""
    try:
        return peb.ProcessParameters.ImagePathName.get_string()
    except exceptions.InvalidAddressException:
        return ""


def row(pid: int, name: str, severity: str, reason: str, detail: str = "") -> Tuple[int, Tuple]:
    return 0, (int(pid), name, severity, reason, detail)


def present(pid: int, name: str, detail: str = "") -> Tuple[int, Tuple]:
    """Proof that the target was examined, so an empty result means "clean"."""
    return row(pid, name, "INFO", PRESENT, detail)


def grid(rows) -> renderers.TreeGrid:
    return renderers.TreeGrid(COLUMNS, rows)


def as_int(value) -> Optional[int]:
    try:
        return int(value)
    except (TypeError, ValueError, exceptions.InvalidAddressException):
        return None
