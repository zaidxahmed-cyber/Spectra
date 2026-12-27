"""Helps Volatility 3 find the page table of Windows in a raw RAM image (not a plugin itself).

Volatility looks for it in two small address ranges. Windows with virtualization-based security can keep it
elsewhere, and then Volatility says that the image is not valid. The WinPmem driver knows the right address
(CR3), and SPECTRA passes it on in SPECTRA_CR3. Without it, a wider range is searched after Volatility gave up.
"""

import os

from volatility3.framework import interfaces
from volatility3.framework.automagic import windows
from volatility3.framework.layers import intel

ADDRESS_BITS = 0xFFFFFFFFFF000


class SpectraKnownPageTable(interfaces.automagic.StackerLayerInterface):
    stack_order = windows.WindowsIntelStacker.stack_order - 1
    exclusion_list = ["mac", "linux"]

    @classmethod
    def stack(cls, context, layer_name, progress_callback=None):
        address = int(os.environ.get("SPECTRA_CR3") or "0", 16) & ADDRESS_BITS
        base = context.layers[layer_name]
        if not address or isinstance(base, intel.Intel) or base.metadata.get("page_map_offset"):
            return None
        table = base.read(address, 0x1000, pad=True)
        # One entry of the top table points to the table itself.
        if not any(int.from_bytes(table[i:i + 8], "little") & ADDRESS_BITS == address for i in range(0x800, 0x1000, 8)):
            return None
        name = context.layers.free_layer_name("IntelLayer")
        path = interfaces.configuration.path_join("IntelHelper", name)
        context.config[interfaces.configuration.path_join(path, "memory_layer")] = layer_name
        context.config[interfaces.configuration.path_join(path, "page_map_offset")] = address
        return intel.WindowsIntel32e(context, config_path=path, name=name, metadata={"os": "Windows"})


class SpectraWiderSearch(windows.WindowsIntelStacker):
    stack_order = windows.WindowsIntelStacker.stack_order + 1
    test_sets = [("SPECTRA: wider search for the page table", [windows.DtbSelfRef64bit()], [(0x100000, 0xF00000)])]
