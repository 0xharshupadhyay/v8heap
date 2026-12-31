# This file is licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement
"""V8 JavaScript heap forensics for Linux memory images (``linux.v8heap.*``).

The same fifteen plugins as ``windows.v8heap`` -- V8Info, V8Types, V8Strings,
V8Functions, V8Scripts, V8Modules, V8Closures, V8Eval, V8Buffers, V8Wasm,
V8ExtractObjects, V8ExtractProps, V8InstanceTypeAddr, V8JSONExporter and
V8Referrers -- on a Linux task list.  A V8 heap's layout is a property of the
V8 version and build flags, not of the operating system, so every decoder is
shared; what differs is how processes are listed, how their address spaces
are walked and how their command lines and loaded files are read, and that
is :class:`_LinuxProcesses`, the OS adapter the shared code asks.

Most Node in production runs on Linux servers and in containers, which is
where these plugins are needed.  Each class carries its Windows twin's
documentation, options and columns.
"""
import logging
from typing import List, Optional

from volatility3.framework import exceptions, interfaces
from volatility3.framework.configuration import requirements
from volatility3.framework.objects import utility
from volatility3.plugins.linux import pslist as linux_pslist
from volatility3.plugins.windows import v8heap as _w

vollog = logging.getLogger(__name__)

#: ``vm_flags`` bits (mm.h): a mapping shared with other processes, and the
#: access bits a PROT_NONE reservation lacks.
VM_READ = 0x1
VM_WRITE = 0x2
VM_EXEC = 0x4
VM_SHARED = 0x8
#: Longest command line read from ``mm.arg_start..arg_end`` (psaux's cap).
CMDLINE_MAX_BYTES = 4096


class _LinuxProcesses:
    """What the suite asks the OS for, on a Linux image.

    Processes are the thread-group leaders with a user address space
    (kernel threads have no ``mm``); a process's mappings are its VMAs,
    private when anonymous and not ``VM_SHARED``, committed for their whole
    size when readable and not at all when they are a PROT_NONE
    reservation (V8 reserves its cage that way and commits pieces of it by
    ``mprotect``, which splits the VMA).  Loaded files are the file-backed
    VMAs, grouped by path.  Swapped pages are not told from never-written
    ones: the Intel layer raises the same exception for both on Linux.
    """

    name = "linux"
    swap_detectable = False

    def __init__(self):
        self.context = None
        self._files = {}

    def requirements(self):
        return [
            requirements.ModuleRequirement(
                name="kernel", description="Linux kernel", architectures=["Intel32", "Intel64"]
            ),
            requirements.VersionRequirement(
                name="pslist", component=linux_pslist.PsList, version=(4, 0, 0)
            ),
        ]

    def iter_processes(self, context, kernel_module_name, pids=None):
        """Yield ``(pid, comm, task_struct)`` for every user process."""
        self.context = context
        filter_func = linux_pslist.PsList.create_pid_filter(list(pids) if pids else None)
        for task in linux_pslist.PsList.list_tasks(
            context, kernel_module_name, filter_func=filter_func
        ):
            try:
                if not task.mm:
                    continue  # a kernel thread
                yield int(task.tgid), utility.array_to_string(task.comm), task
            except exceptions.InvalidAddressException as exc:
                vollog.debug(f"Skipping a task whose fields are not readable: {exc}")

    #: Exclusive upper bound of user space with four-level paging (bit 47):
    #: the half above it is the kernel, including its direct map of all RAM.
    USER_ADDRESS_LIMIT = _w.USER_SPACE_END

    @classmethod
    def process_layer_name(cls, task):
        name = task.add_process_layer()
        if name:
            # Scans that pass no range of their own stay in user space.
            _w.SCAN_ADDRESS_LIMITS[name] = cls.USER_ADDRESS_LIMIT
        return name

    @staticmethod
    def has_memory_compression(context, kernel_module_name) -> bool:
        return False

    def image_path(self, context, kernel_module_name, task) -> Optional[str]:
        """The kernel's record of the executable (``mm.exe_file``, what
        /proc/PID/exe names), which the program cannot rewrite, or None."""
        try:
            exe = task.mm.exe_file
            if not exe:
                return None
            from volatility3.framework.symbols import linux as linux_symbols

            return linux_symbols.LinuxUtilities.path_for_file(context, task, exe) or None
        except Exception:
            return None

    def cmdline(self, context, kernel_module_name, task) -> Optional[str]:
        """The process's argv from its stack (``mm.arg_start..arg_end``),
        NULs turned into spaces, or None when it is not readable."""
        try:
            start = int(task.mm.arg_start)
            size = int(task.mm.arg_end) - start
        except exceptions.InvalidAddressException:
            return None
        if not 0 < size <= CMDLINE_MAX_BYTES:
            return None
        layer_name = task.add_process_layer()
        if not layer_name:
            return None
        try:
            raw = context.layers[layer_name].read(start, size)
        except exceptions.InvalidAddressException:
            return None
        return " ".join(raw.decode("utf-8", "replace").split("\x00")).strip()

    @staticmethod
    def regions(task):
        """The process's VMAs as :class:`volatility3.plugins.windows.v8heap.Region` records."""
        for vma in task.mm.get_vma_iter():
            try:
                start, end = int(vma.vm_start), int(vma.vm_end)
                flags = int(vma.vm_flags)
                private = int(vma.vm_file) == 0 and not flags & VM_SHARED
            except exceptions.InvalidAddressException:
                continue
            if end <= start:
                continue
            size = end - start
            committed = size if flags & (VM_READ | VM_WRITE | VM_EXEC) else 0
            yield _w.Region(start, size, private, committed)

    def _file_mappings(self, task):
        """``{path: lowest vm_start}`` of the file-backed VMAs, read once per task."""
        key = int(task.vol.offset)
        if key in self._files:
            return self._files[key]
        files = {}
        for vma in task.mm.get_vma_iter():
            try:
                if int(vma.vm_file) == 0:
                    continue
                path = vma.get_name(self.context, task) if self.context is not None else None
                if not path:
                    continue
                start, end = int(vma.vm_start), int(vma.vm_end)
            except exceptions.InvalidAddressException:
                continue
            base, spans = files.get(path, (start, []))
            spans.append((start, end))
            files[path] = (min(base, start), spans)
        self._files[key] = files
        return files

    def module_for_address(self, task, addr) -> str:
        """``name+offset`` for the mapped file containing ``addr``, or "";
        the offset is from the file's lowest mapping, as a loader would
        report it."""
        for path, (base, spans) in self._file_mappings(task).items():
            for start, end in spans:
                if start <= addr < end:
                    return f"{path.rsplit('/', 1)[-1]}+{hex(addr - base)}"
        return ""

    @staticmethod
    def exe_name(cmdline: str) -> str:
        """The executable's base name from a Linux command line (``/usr/bin/node app.js`` -> ``node``)."""
        first = cmdline.strip().split(" ", 1)[0] if cmdline else ""
        return first.rsplit("/", 1)[-1].lower()


class _LinuxMixin:
    """Swap the Windows adapter and its requirements for the Linux ones."""

    _adapter = _LinuxProcesses()

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        shared = [r for r in super().get_requirements() if r.name not in ("kernel", "pslist")]
        return cls._adapter.requirements() + shared


def _port(cls):
    """A ``linux.v8heap`` twin of a Windows plugin class."""
    port = type(cls.__name__, (_LinuxMixin, cls), {"__doc__": cls.__doc__, "__module__": __name__})
    return port


V8Info = _port(_w.V8Info)
V8Types = _port(_w.V8Types)
V8Scripts = _port(_w.V8Scripts)
V8Modules = _port(_w.V8Modules)
V8Strings = _port(_w.V8Strings)
V8Functions = _port(_w.V8Functions)
V8Closures = _port(_w.V8Closures)
V8Eval = _port(_w.V8Eval)
V8Buffers = _port(_w.V8Buffers)
V8Wasm = _port(_w.V8Wasm)
V8ExtractObjects = _port(_w.V8ExtractObjects)
V8ExtractProps = _port(_w.V8ExtractProps)
V8InstanceTypeAddr = _port(_w.V8InstanceTypeAddr)
V8JSONExporter = _port(_w.V8JSONExporter)
V8Referrers = _port(_w.V8Referrers)

PLUGINS = (
    V8Info, V8Types, V8Scripts, V8Modules, V8Strings, V8Functions, V8Closures, V8Eval,
    V8Buffers, V8Wasm, V8ExtractObjects, V8ExtractProps, V8InstanceTypeAddr, V8JSONExporter,
    V8Referrers,
)
