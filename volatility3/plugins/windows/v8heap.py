# This file is licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement
"""Forensic analysis of the V8 JavaScript engine heap in Windows memory images.

Recovers JavaScript objects, source, modules, strings, functions and binary
buffers from the heap of any V8-hosting process -- Node.js, Electron, Chromium,
or a packaged binary calling itself whatever it likes -- without symbols and
without a matching V8 build.

How it works
------------
V8 gives every heap object a leading *map word* pointing at its ``Map``, which
describes the object's type and layout.  One map is self-referential -- the
*meta map* -- and every other map points at it.  So the whole heap can be
recovered from a memory image alone:

1. :func:`find_metamap` seeds candidate sites from two independent anchors (the
   ``bit_field3`` sentinel and the interned strings "null"/"undefined"),
   confirms the self-referential map, and decides whether the build uses
   pointer compression.
2. :func:`get_maps` finds every map by scanning for references to the meta map.
3. :func:`iter_objects_multi` finds instances by scanning for references to a
   map -- batching many maps into one pass over memory.

Every version-dependent value is *detected per dump* rather than hardcoded: the
instance-type numbering (which moved when V8 added the shared-string tag), the
elements-kind and PropertyDetails bit positions, the Map bitfield layout, the
ArrayBuffer layout, the SharedFunctionInfo offsets, the DescriptorArray header.
:class:`V8ABI` holds them and says how each was decided.  That is what lets one
code base read V8 8.x through 15.x.

Plugins
-------
``V8Info``             which processes host V8, and what kind of V8 it is
``V8Types``            the JavaScript types present, with map and object counts
``V8InstanceTypeAddr`` the objects of one instance type
``V8ExtractProps``     object properties in bulk, by type name or instance type
``V8ExtractObjects``   one object, or every instance sharing a prototype
``V8JSONExporter``     objects as JSON for external analysis
``V8Scripts``          the JavaScript source the process compiled
``V8Modules``          the modules a Node or Electron process had loaded
``V8Strings``          heap strings matched against forensic patterns
``V8Functions``        functions and their source
``V8Buffers``          ArrayBuffer/TypedArray payloads, with entropy
``V8Referrers``        which objects hold a reference to an address
``V8Closures``         the variables each closure captured, by name
``V8Eval``             code compiled from a string: eval, new Function, vm
``V8Wasm``             WebAssembly modules, instances and memories, and carved binaries

Every plugin accepts ``--pid`` and ``--process-name``, and ``--mcache <db>`` /
``--fcache <db>`` to store and replay results without re-scanning.

Requires ``yara-python``.  Volatility renders requirement names with hyphens,
so ``type_name`` is passed as ``--type-name`` on the command line.
"""

import base64
import bisect
import collections
import contextlib
import functools
import hashlib
import importlib
import io
import itertools
import json
import logging
import math
import os
import sys
import re
import sqlite3
import struct
import unicodedata
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse, unquote
from urllib.request import pathname2url, url2pathname
from typing import NamedTuple, List, Dict, Set, Tuple, Optional, Any

from volatility3.framework import constants, exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.objects import utility
from volatility3.plugins.windows import pslist

vollog = logging.getLogger(__name__)


def _import_yara(importer=importlib.import_module):
    """Import yara-python, or return ``None`` -- quietly.

    Two packages on PyPI are called ``yara``.  The wrong one prints
    ``Failed to import '...' PATH = ...`` to *stdout* before raising
    ``OSError`` when libyara.so is missing -- which corrupts ``-r json``
    output and leaks the PATH into it -- and when the library is present
    it imports fine and has no ``compile``.  Volatility imports every plugin
    at startup, so neither the noise nor the exception may escape: the
    import runs with stdout captured, must raise nothing, and must look
    like yara-python (``YARA_VERSION``) to count.
    """
    captured = io.StringIO()
    try:
        with contextlib.redirect_stdout(captured):
            module = importer("yara")
    except (ImportError, OSError) as exc:
        vollog.debug(f"yara is not importable: {exc}")
        return None
    if not hasattr(module, "YARA_VERSION") or not hasattr(module, "compile"):
        vollog.debug(
            "The importable 'yara' is not yara-python (no YARA_VERSION); "
            "pip install yara-python"
        )
        return None
    noise = captured.getvalue().strip()
    if noise:
        vollog.debug(f"yara printed on import: {noise[:200]}")
    return module


yara = _import_yara()
HAS_YARA = yara is not None

_OPCODE_RULES = None


def _opcode_rules():
    """The compiled meta-map seed rules, built once per interpreter.

    They were compiled afresh for every process scanned; the sources never
    change, and on an image with hundreds of processes that is hundreds of
    identical compilations before the first byte is read.
    """
    global _OPCODE_RULES
    if _OPCODE_RULES is None:
        _OPCODE_RULES = yara.compile(sources=YARA_opcodes)
    return _OPCODE_RULES

# Constants
# Fallback tagged size, used only when an object carries no profile.
DEFAULT_TAGGED_SIZE = 8
PAGE_SIZE = 0x1000

# Limits for expensive string handling (configurable)
DEFAULT_DEOBFUSCATE_LIMIT = 65_536
DEFAULT_LOWER_COPY_THRESHOLD = 65_536
DEOBFUSCATE_CACHEABLE_LENGTH = 4_096
LOWER_COPY_THRESHOLD = DEFAULT_LOWER_COPY_THRESHOLD

# Default limits for string previews (can be overridden by analysis settings)
DEFAULT_STRING_PREVIEW_CHARS = 65_536
STRING_PREVIEW_CHAR_LIMIT = DEFAULT_STRING_PREVIEW_CHARS

# Bounds on string-graph traversal.  Sliced/thin strings form a chain, so a
# depth cap is enough; cons strings (ropes) form a tree that can legitimately be
# thousands of nodes deep, so those are walked iteratively under a node budget.
# Both exist to survive corrupt or cyclic links in a memory image.
STRING_MAX_DEPTH = 100
CONS_MAX_NODES = 100_000
#: A rope of N characters has at most 2N - 1 nodes, so a longer one may take
#: that many, up to this ceiling.  A string built by 1,000,002 appends leans
#: to the left: the walk descends its whole left edge before the first
#: character, and the fixed budget of 100,000 was spent there, so the string
#: came back empty with only a debug message (S7-19).
CONS_HARD_MAX_NODES = 8_000_000

# A transition tree gains one Map per property added to an object, so resolving
# a constructor by walking back pointers to the root has to tolerate chains as
# long as an object has properties -- not the handful a hidden-class chain was
# once assumed to need.
MAX_TRANSITION_DEPTH = 256
#: Hard ceiling on *nested* parse_map calls, independent of the per-parse
#: ``recursion_depth`` budget.  The budget is threaded by hand through a dozen
#: readers, and one forwarded-without-incrementing argument was enough to make
#: the parse cycle unbounded and abort the interpreter.  This counter cannot be
#: forgotten: it is incremented by parse_map itself, so the worst a future
#: mistake can cost is a declined parse instead of a dead process.
MAX_NESTED_MAP_PARSES = 64
#: How far back a reference scan will step looking for the object that owns a
#: slot.  V8 stores no back link, so this is a bounded search, not a lookup.
MAX_BACKWALK_WORDS = 64
#: Digits a BigInt may claim before the length is treated as garbage.  V8's own
#: maximum is far lower than this; the point is only to refuse a corrupt
#: bitfield before it asks for a gigabyte-long read.
BIGINT_MAX_DIGITS = 1 << 12

# Upper bound on a *name* (property key, function name, script path).  Real
# names are far shorter; a length beyond this means the bytes are not a name,
# and treating it as one hands a bogus multi-gigabyte length to the string
# decoder, which does not bound itself when the preview limit is disabled.
NAME_MAX_CHARS = 0x10000

# Deobfuscation thresholds.  Short inputs are where the false positives live:
# any 8-character identifier is valid Base64 and decodes to 6 arbitrary bytes,
# so "function", "document" and "toString" were all reported as encoded
# payloads and their garbage re-scanned for sensitive patterns.
MIN_BASE64_LENGTH = 16
MIN_HEX_LENGTH = 16
MIN_DEOBFUSCATED_LENGTH = 6

# ElementsKind values (src/objects/elements-kind.h).  The order of the fast
# kinds has been stable for many years: PACKED_SMI, HOLEY_SMI, PACKED, HOLEY,
# PACKED_DOUBLE, HOLEY_DOUBLE, then the non-extensible/sealed/frozen variants,
# with DICTIONARY_ELEMENTS after them.  Only the double and dictionary kinds
# change how the backing store must be read, so only those are named here.
PACKED_DOUBLE_ELEMENTS = 4
HOLEY_DOUBLE_ELEMENTS = 5
DOUBLE_ELEMENTS_KINDS = frozenset((PACKED_DOUBLE_ELEMENTS, HOLEY_DOUBLE_ELEMENTS))
#: HOLEY_FROZEN_ELEMENTS: kinds 0 to 11 are the fast kinds, whose store is a
#: FixedArray (or FixedDoubleArray for 4 and 5) on every version considered
#: (8.4 to 15.6).  The kinds after them -- dictionary, sloppy arguments,
#: string wrappers, typed arrays -- keep other stores.
FAST_TAGGED_ELEMENTS_LAST = 11
# DICTIONARY_ELEMENTS is 12 to V8 10.2 and 13 from 11.3; it is detected per
# heap (V8ABI.dictionary_elements_candidates), not named here: the constant
# that used to sit here said 15, which no version has (F30).
# FixedDoubleArray stores a hole as a canonical quiet NaN:
# kHoleNanInt64 = (kHoleNanUpper32 << 32) | kHoleNanLower32, and both halves
# are 0xFFF7FFFF (src/common/globals.h, unchanged 8.4 -> 15.1).  Reading the
# low half as all-ones never matches, so holes were emitted as the float
# -3.0965e-231 -- fabricated data in a forensic report.
FIXED_DOUBLE_HOLE_NAN = 0xFFF7FFFFFFF7FFFF
# V8 13.7+ can also store `undefined` in a double array, under its own NaN.
FIXED_DOUBLE_UNDEFINED_NAN = 0xFFF6FFFFFFF6FFFF

# How many leading tagged slots of a FunctionTemplateInfo to scan for its
# class_name.  The field's offset drifts between V8 versions, so it is found by
# shape rather than hardcoded; templates are small, so this covers them.
TEMPLATE_SCAN_SLOTS = 12

# Descriptor keys included in a map's shape signature.
SHAPE_SIGNATURE_KEYS = 6

# Array bounds.  These are two different questions that used to share one
# number: how long an array may plausibly be before the length is treated as
# corrupt, and how much of it is worth decoding.  Conflating them at 4096 meant
# an ordinary 10k-element array -- a parsed log, a request queue, the things
# worth finding -- was reported as "too long or could not be parsed", which
# reads as corruption rather than as a cap.
ARRAY_HARD_MAX_LENGTH = 1 << 24  # beyond this the Smi is not a length
ARRAY_MAX_ELEMENTS = 0x10000  # decoded per array; the rest is flagged
OBJECT_MAX_ELEMENTS = 256  # indexed properties shown on a non-array object

# A byte_length beyond this is not a length -- it is a wrong offset or a
# corrupt field, and must be rejected outright rather than capped, which would
# turn garbage into a plausible-looking payload of exactly --max-size bytes.
BUFFER_LENGTH_CEILING = 1 << 32

# Ceiling on a single decoded string, independent of the preview limit.  The
# limit is a display choice the user can disable; this is a guard against a
# corrupt uint32 length, which would otherwise become a multi-gigabyte read.
# 1 << 24 cut real sources: VS Code 1.146's workbench.desktop.main.js is
# 22,318,006 characters and came back with 16,777,216 of them, reported as
# missing from the image (X-09).  V8's own maximum (below) would allow a 1 GB
# read and a 2 GB Python string from one corrupt word; 64 Mi characters
# (128 MB as two-byte) is three times the largest source seen and stays well
# inside the memory an analysis machine gives Volatility.  A longer string is
# cut, and the cut is reported as the decoder's, not the image's.
STRING_HARD_MAX_CHARS = 1 << 26
#: V8's String::kMaxLength on 64-bit builds ((1 << 28) - 16 on 32-bit): no
#: string is longer, whatever a word that looks like one says (P3-26).
V8_STRING_MAX_LENGTH = (1 << 29) - 24
#: The longest string whose hash field can mark it as an integer index:
#: Name::kMaxIntegerIndexSize (16 digits, up to 2**53 - 1); an array index,
#: V8 8.x's only kind, has at most 10 (S7-06).
INTEGER_INDEX_MAX_CHARS = 16
#: Above any index of V8's string forwarding table, which holds the strings
#: being internalized or externalized in place (a few thousand at most).
FORWARDING_INDEX_MAX = 1 << 24

# Lower bound of the JS receiver instance-type range.  V8 assigns receivers the
# highest instance types, with JS_OBJECT_TYPE (0x421, ABI-locked) inside the
# range and JSProxy/global objects just below it.  Used only as a backstop when
# the registry has not learned a type and the map's own bits say nothing.
JS_RECEIVER_TYPE_FLOOR = 0x400
#: No real instance type reaches this.  V8 assigns them densely from zero and
#: the JS receiver range ends the list; the highest seen across the test corpus
#: is 0x855 (a Chromium renderer), so this leaves ample headroom for future
#: versions while still rejecting nonsense.  It matters because the map-word
#: scan looks for a few specific bytes: under pointer compression *any*
#: occurrence of them anywhere in memory decompresses to the meta map and so
#: passes the identity check for free, and on the Edge renderer that produced
#: 660 "maps" carrying instance types like 0x97d7.
INSTANCE_TYPE_CEILING = 0x1000


def set_string_preview_limit(limit: Optional[int]) -> None:
    """Adjusts the maximum number of characters decoded for V8 strings."""

    global STRING_PREVIEW_CHAR_LIMIT
    if limit is None or limit <= 0:
        STRING_PREVIEW_CHAR_LIMIT = 0
    else:
        STRING_PREVIEW_CHAR_LIMIT = max(1_024, limit)


def get_string_preview_limit() -> int:
    """Returns the current maximum number of characters decoded per string."""

    return STRING_PREVIEW_CHAR_LIMIT


def _align_up(value: int, align: int) -> int:
    return (value + align - 1) & ~(align - 1)


def _as_int(value: Any, default: int = 0) -> int:
    """Coerce a config value to int, accepting decimal and 0x-prefixed text."""
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip():
        try:
            return int(value, 0)
        except ValueError:
            return default
    return default


#: C0 controls and DEL, and (X-12) the C1 controls and Unicode's line and
#: paragraph separators: U+0085, U+2028 and U+2029 sat raw in 125 cells of the
#: VS Code and Chrome captures' outputs, and every Unicode-aware reader
#: (Python's splitlines, editors) broke those rows in two.
_CONTROL_CHARS_RE = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029]")


#: Characters that reorder or hide the text around them (S7-26): the
#: bidirectional embeddings, overrides and isolates and the marks U+061C,
#: U+200E and U+200F, and the zero-width and invisible U+200B-U+200D,
#: U+2060 and U+FEFF.  Printed raw, a name `S20<U+202E>gnp.exe` showed in a
#: terminal with its tail reversed.  They are shown as ``<U+XXXX>``.
_HIDDEN_CHARS_RE = re.compile("[\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]")


def _note_limit(pid, shown: int, limit: int, option: str = "--max-objects") -> None:
    """Say on standard error that a listing stopped at its limit.  At the
    default 100 a listing of a type with thousands of instances ended at the
    hundredth row, exit 0, nothing said (R-108, S8-12)."""
    if limit and shown >= limit:
        vollog.warning(
            f"PID {pid}: the listing stopped at {option} {limit}; there may be more ({option} 0 lists all)"
        )


def _one_line(value, limit: int = 0) -> str:
    """Flatten decoded heap text into a single printable table cell.

    Heap strings hold real newlines and tabs, and sources written on Windows use
    CRLF.  A bare carriage return sent to a terminal returns the cursor to
    column zero, so the rest of the row overwrites what was already drawn and
    perfectly good output looks scrambled.  Fold every control character to a
    space before the value reaches a cell.  Only the display is affected --
    text written to files keeps its original bytes.
    """
    text = _coerce_text(value)
    if not text:
        return ""
    text = _CONTROL_CHARS_RE.sub(" ", text.replace("\r\n", "\n"))
    text = text.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    text = _HIDDEN_CHARS_RE.sub(lambda m: "<U+%04X>" % ord(m.group()), text)
    if limit and len(text) > limit:
        text = text[:limit] + "…"
    return text


def _is_probably_text(text: str, threshold: float = 0.9, sample: int = 2048) -> bool:
    """True if ``text`` is mostly printable, i.e. plausibly source code.

    Guards the recovery paths that follow a pointer whose target type can't be
    confirmed: a wrong guess usually lands on binary that still decodes as a
    "string", and reporting that as JavaScript would be worse than reporting
    nothing.
    """
    if not text:
        return False
    head = text[:sample]
    printable = sum(1 for c in head if not _is_binary_char(c))
    return printable / len(head) >= threshold


#: Characters that text keeps although Python does not call them printable:
#: layout controls, and every format character and space of Unicode.  A
#: script hiding its payload in zero-width characters or no-break spaces
#: failed the test and had no row at all (S8-18).
_TEXT_CONTROLS = frozenset("\t\n\r\x0b\x0c")


def _is_binary_char(c: str) -> bool:
    """A character binary data decodes to and text does not hold: a control
    character other than layout, a surrogate, a private-use or unassigned
    code point."""
    if c.isprintable() or c in _TEXT_CONTROLS:
        return False
    return unicodedata.category(c) in ("Cc", "Cs", "Co", "Cn")


def _shannon_entropy(data: bytes) -> float:
    """Shannon entropy in bits/byte; ~8.0 means encrypted or compressed."""
    if not data:
        return 0.0
    counts = collections.Counter(data)
    total = len(data)
    entropy = -sum((c / total) * math.log2(c / total) for c in counts.values())
    # Uniform data sums to exactly 0.0, and negating that yields -0.0.
    return entropy if entropy else 0.0


def _abi_attr(name: str, writable: bool = False) -> property:
    """A :class:`V8Profile` attribute whose value lives on its :class:`V8ABI`.

    Keeps the historical attribute names working unchanged while moving the
    version-dependent values behind one detected object.
    """

    def getter(self):
        return getattr(self.abi, name)

    if not writable:
        return property(getter)

    def setter(self, value):
        setattr(self.abi, name, value)

    return property(getter, setter)


class V8Profile:
    """Describes the in-memory layout of a particular V8 build.

    A single source of truth for the tagged-pointer size (``8`` for full
    pointers, ``4`` when pointer compression is enabled), SMI decoding,
    pointer (de)compression and every structure offset the parsers need.

    All offsets are *computed* from ``tagged_size`` to match the actual field
    alignment of V8 15.1.0.  In particular the ``Map`` and ``DescriptorArray``
    layouts contain an ``optional_padding`` word that only exists when
    ``TAGGED_SIZE_8_BYTES`` (uncompressed), so the tagged-field section does not
    sit at a uniform ``N * tagged_size`` in both builds -- ``Map.prototype`` is 3
    tagged words in (offset 24) when uncompressed but 4 tagged words in (offset
    16) when compressed.  Verified against v8-main/src/objects/{map,
    descriptor-array,js-function,shared-function-info}.tq|h.
    """

    HEAP_OBJECT_TAG = 1

    def __init__(self, tagged_size: int, cage_base: int = 0, meta_map_value: int = 0):
        if tagged_size not in (4, 8):
            raise ValueError(f"tagged_size must be 4 or 8, got {tagged_size}")
        self.tagged_size = tagged_size
        self.compressed = tagged_size == 4
        # Cage base: the high bits shared by every heap object under pointer
        # compression.  Unused (and meaningless) for uncompressed builds.
        self.cage_base = cage_base
        self.meta_map_value = meta_map_value
        self.meta_map_addr = 0
        #: Per-native-context meta maps, besides the read-only one above.  Since
        #: V8 12.1 (not 11: P5-03) each native context owns a self-referential meta map, and the
        #: maps of that context's JS objects point at *it* -- so a census keyed
        #: on ``meta_map_addr`` alone sees only the built-in maps.  Filled by
        #: ``find_context_meta_maps``; empty on older builds, which have one.
        self.context_meta_maps: Tuple[int, ...] = ()
        #: Where the trusted pointer table of a sandboxed build is, once
        #: :func:`find_trusted_pointer_table` has found and verified it; 0
        #: when unknown.  A process address, not a property of the build.
        self.trusted_pointer_table = 0
        #: Every trusted pointer table of the process, the chosen one first.
        #: One per isolate: a renderer or an extension process with a worker
        #: runs two isolates in one cage, and a handle resolves in its own
        #: isolate's table only (P5-09).
        self.trusted_pointer_tables: Tuple[int, ...] = ()
        #: The external pointer table of a sandboxed build, once
        #: :func:`find_external_pointer_table` has confirmed it through the
        #: strings whose characters it leads to; 0 when unknown.  Located
        #: lazily, the first time a handle is resolved, by the callable the
        #: heap installs in ``external_pointer_table_locator``.
        self.external_pointer_table = 0
        self.external_pointer_table_searched = False
        self.external_pointer_table_locator = None
        #: The tags the table's entries carried for an ExternalString's
        #: ``resource`` and ``resource_data`` (measured: 2 and 3 on V8
        #: 15.6 and 15.7), for the log and for checking later resolutions.
        self.external_pointer_tags: Dict[str, int] = {}
        #: Every isolate's external pointer table, the one above first: like
        #: the trusted tables, one per isolate (an Edge page beside its
        #: service worker, two Node environments in one utility process), and
        #: a string's handle indexes its own isolate's (decoder-31 recheck).
        self.external_pointer_tables: Tuple[int, ...] = ()
        #: Heap page (address >> V8_PAGE_SHIFT) -> the table of the isolate
        #: that page belongs to, where the strings on it decided it.
        self.external_table_pages: Dict[int, int] = {}
        #: (data handle, pointer) -> the length of the string that keeps a
        #: table entry several strings of different lengths claim.
        self.external_entry_lengths: Dict[Tuple[int, int], int] = {}
        #: How the meta map was found: votes, runner-up candidates, seed
        #: counts, sites examined, whether the cap or the early exit ended
        #: the scan.  Filled by ``find_metamap``; see ``_detection_summary``.
        self.detection: Dict[str, Any] = {}
        #: Set when the heap was found but its layout is one this code cannot
        #: decode (see ``_validated_metamap_profile``).  Plugins skip such a
        #: process rather than emit values derived from the wrong offsets; the
        #: text says what was wrong so the report can name it.
        self.unsupported = ""
        #: Version-dependent facts about this build.  Starts at the historical
        #: defaults, so behaviour is unchanged until detection refines it.
        self.abi = V8ABI(tagged_size)
        self._compute_offsets()

    def _compute_offsets(self) -> None:
        t = self.tagged_size

        # ---- Map (map.tq) ----
        # [0] map word (meta map); then the uint8/uint16/uint32 int-field block.
        self.map_int1_off = t  # instance_size_in_words (u8) etc.
        self.map_instance_type_off = t + 4  # instance_type (u16)
        self.map_bit_field_off = t + 6  # bit_field  (MapBitFields1, u8)
        self.map_bit_field2_off = t + 7  # bit_field2 (MapBitFields2, u8)
        self.map_bit_field3_off = t + 8  # bit_field3 (MapBitFields3, u32)
        # The int-field block is 12 bytes; the tagged section follows the
        # alignment padding (optional_padding exists only for tagged_size==8).
        ptr0 = t + _align_up(12, t)
        self._map_ptr0 = ptr0
        self.map_prototype_off = ptr0
        self.map_constructor_off = ptr0 + 1 * t
        self.map_instance_descriptors_off = ptr0 + 2 * t
        # dependent_code, prototype_validity_cell, transitions and the size
        # follow as properties: V8 8.0 and earlier (uncompressed) keep a
        # ``layout_descriptor`` word after ``instance_descriptors``, which
        # pushes the three of them, and the Map's size, one word along.

        # ---- DescriptorArray (descriptor-array.tq) ----
        # The header size moved between versions, so it lives on the ABI (and
        # is probed per array by _detect_descriptor_header); only the entry
        # stride is version-independent.
        self.descriptor_entry_size = 3 * t  # key, details, value

        # ---- JSFunction (js-function.tq) ----
        # JSObject header (map, properties, elements) = 3 tagged words; then
        # dispatch_handle (int32) + optional padding -> shared_function_info.
        self.jsfunction_sfi_off = 3 * t + _align_up(4, t)  # leaptiering build
        self.jsfunction_sfi_off_legacy = 3 * t  # no-leaptiering build

        # ---- JSObject / JSArray / FixedArray ----
        self.jsobject_properties_off = 1 * t  # properties_or_hash backing store
        self.jsobject_elements_off = 2 * t  # elements backing store
        self.jsobject_inobject_off = 3 * t  # first in-object property slot
        self.jsarray_length_off = 3 * t  # JSArray.length (Smi), after elements
        self.array_length_off = 1 * t  # FixedArrayBase.length (Smi)
        self.array_data_off = 2 * t  # FixedArray element data

        # ---- String (string.tq) ----
        # HeapObject map word; Name.raw_hash_field (u32); String.length (u32);
        # then the character data / indirect pointers (tagged-aligned).
        self.string_length_off = t + 4  # length (uint32)
        self.string_data_off = t + 8  # SeqString character data
        self.cons_first_off = t + 8  # ConsString first
        self.cons_second_off = 2 * t + 8  # ConsString second
        self.indirect_parent_off = t + 8  # Sliced/Thin parent string
        # ExternalString (string.tq): the C++ resource object, then a cached
        # pointer straight to the characters.  Both are external pointers, so
        # they are system-word sized and 8-byte aligned even when tagged values
        # are 4 bytes -- and on a sandboxed build they are table handles rather
        # than addresses, which is why reading them is gated on the ABI.
        self.external_resource_off = _align_up(t + 8, 8)
        self.external_resource_data_off = _align_up(t + 8, 8) + 8

        # ---- Symbol (name.tq): map; raw_hash(u32); flags(u32); description ----
        self.symbol_description_off = t + 8

        # ---- SharedFunctionInfo.script (4th tagged) / Script.name (2nd tagged) ----
        self.sfi_function_data_off = 1 * t  # trusted/untrusted function_data
        self.script_source_off = 1 * t  # Script.source (String)
        self.script_name_off = 2 * t

        # ---- UncompiledData (shared-function-info.tq) ----
        # map; inferred_name; start_position (int32); end_position (int32).
        # Present as SFI.function_data for functions that were never compiled,
        # which is where a function's own source range can be read directly.
        self.uncompiled_start_off = 2 * t
        self.uncompiled_end_off = 2 * t + 4

        # ---- JSArrayBuffer / JSTypedArray (js-array-buffer.tq) ----
        # ---- JSArrayBuffer / JSTypedArray / JSDataView ----
        # These layouts moved repeatedly across versions, so they live on the
        # ABI as a selectable model (V8ABI._apply_buffer_model).

    @property
    def _map_tail_shift(self) -> int:
        return self.tagged_size if self.abi.map_layout_descriptor else 0

    @property
    def map_dependent_code_off(self) -> int:
        return self._map_ptr0 + 3 * self.tagged_size + self._map_tail_shift

    @property
    def map_validity_cell_off(self) -> int:
        return self._map_ptr0 + 4 * self.tagged_size + self._map_tail_shift

    @property
    def map_transitions_off(self) -> int:
        return self._map_ptr0 + 5 * self.tagged_size + self._map_tail_shift

    @property
    def map_size(self) -> int:
        """72 uncompressed / 40 compressed; 80 with a layout descriptor."""
        return self._map_ptr0 + 6 * self.tagged_size + self._map_tail_shift

    # ------------------------------------------------------------------
    # Version-dependent layout, delegated to the per-dump ABI.
    #
    # These used to be plain attributes computed from `tagged_size` alone,
    # which is only half the story: the same tagged size occurs in V8 builds
    # whose field order differs.  They keep their original names so the
    # existing call sites are untouched, but the value now comes from
    # `self.abi` -- which starts at the historical defaults and is refined
    # once the heap has been sampled.
    # ------------------------------------------------------------------
    descriptor_entries_off = _abi_attr("descriptor_entries_off")
    sfi_name_off = _abi_attr("sfi_name_off")
    sfi_script_off = _abi_attr("sfi_script_off")
    arraybuffer_byte_length_off = _abi_attr("arraybuffer_byte_length_off")
    arraybuffer_max_byte_length_off = _abi_attr("arraybuffer_max_byte_length_off")
    arraybuffer_backing_store_off = _abi_attr("arraybuffer_backing_store_off")
    typedarray_buffer_off = _abi_attr("typedarray_buffer_off")
    typedarray_byte_offset_off = _abi_attr("typedarray_byte_offset_off")
    typedarray_byte_length_off = _abi_attr("typedarray_byte_length_off")
    typedarray_length_off = _abi_attr("typedarray_length_off")
    typedarray_external_pointer_off = _abi_attr("typedarray_external_pointer_off")
    typedarray_base_pointer_off = _abi_attr("typedarray_base_pointer_off")
    dataview_data_pointer_off = _abi_attr("dataview_data_pointer_off")

    #: PropertyDetails bit positions.  `kind` is bit 0 and the field index sits
    #: at bit 19 in every version considered; only `location` moved.
    details_location_shift = _abi_attr("property_location_shift")
    details_field_index_shift = _abi_attr("property_field_index_shift")
    details_field_index_mask = _abi_attr("property_field_index_mask")

    #: Oddball (undefined/null/true/false/the_hole) instance type, and the
    #: offset of its `to_string` field.
    oddball_type = _abi_attr("oddball_type")
    oddball_to_string_off = _abi_attr("oddball_to_string_off")

    #: Set by read_function_sfi once an offset resolves a real function name.
    jsfunction_sfi_off_detected = _abi_attr(
        "jsfunction_sfi_off_detected", writable=True
    )

    @property
    def external_pointers_are_handles(self) -> bool:
        """True when off-heap pointers are sandbox handles, not addresses.

        Pointer compression usually implies the V8 sandbox, where fields like
        ``backing_store`` hold an index into an external pointer table rather
        than an address -- so raw payload extraction cannot work.  "Usually" is
        not "always": Chrome 84 compressed without a sandbox and Node does not
        compress at all, so a build that demonstrably stores raw pointers can
        record that; until it does, compression is the assumption.
        """
        handles = self.abi.external_pointers_are_handles
        return self.compressed if handles is None else handles

    # ---------------- tagged value helpers ----------------
    def read_raw_tagged(self, layer, addr: int) -> Optional[int]:
        """Read the raw stored tagged value (4 or 8 bytes) at ``addr``.

        Returns ``None`` if the address is not mapped.  No tag handling is
        performed -- callers decide whether the value is a SMI or a pointer.
        """
        try:
            if not layer.is_valid(addr, self.tagged_size):
                return None
            raw = layer.read(addr, self.tagged_size, pad=True)
        except Exception as exc:
            vollog.debug(f"read_raw_tagged failed at {hex(addr)}: {exc}")
            return None
        return struct.unpack("<I" if self.compressed else "<Q", raw)[0]

    @staticmethod
    def is_smi(raw: int) -> bool:
        """A SMI has its low (heap-object) tag bit clear."""
        return (raw & V8Profile.HEAP_OBJECT_TAG) == 0

    def smi_value(self, raw: int) -> int:
        """Decode a SMI: compressed stores ``value << 1`` in 32 bits, full
        pointers store the value in the high 32 bits."""
        if self.compressed:
            v = raw & 0xFFFFFFFF
            if v & 0x80000000:
                v -= 0x100000000
            return v >> 1
        v = raw & 0xFFFFFFFFFFFFFFFF
        if v & 0x8000000000000000:
            v -= 0x10000000000000000
        return v >> 32

    def encode_smi(self, value: int) -> int:
        """Encode an integer as the raw tagged SMI for this build."""
        if self.compressed:
            return (value << 1) & 0xFFFFFFFF
        return (value << 32) & 0xFFFFFFFFFFFFFFFF

    @property
    def cage_range(self):
        """The window every heap object lies in, or ``None`` if there isn't one.

        Pointer compression puts the whole heap in one 4 GiB reservation, so a
        scan for heap objects has no reason to read anything outside it --
        mapped images, stacks and non-V8 allocations included.  Uncompressed
        builds have no such reservation, so callers scan everything.
        """
        if not self.compressed or not self.cage_base:
            return None
        return (self.cage_base, self.cage_base + (1 << 32))

    @property
    def meta_map_addrs(self) -> frozenset:
        """Every meta map known for this heap: a Map's map word is one of these."""
        extra = frozenset(self.context_meta_maps)
        return extra | {self.meta_map_addr} if self.meta_map_addr else extra

    def cage_base_for(self, anchor_addr: int) -> int:
        """Cage base used to decompress a tagged value.  Prefer the detected
        base; otherwise derive it from a known in-cage address."""
        if self.cage_base:
            return self.cage_base
        return anchor_addr & ~0xFFFFFFFF

    def to_object_address(self, raw: int, anchor_addr: int) -> int:
        """Convert a heap-object tagged value to its untagged base address."""
        if self.compressed:
            base = self.cage_base_for(anchor_addr)
            return base + (raw & 0xFFFFFFFF) - self.HEAP_OBJECT_TAG
        return raw - self.HEAP_OBJECT_TAG

    def read_pointer(self, layer, addr: int) -> int:
        """Read a tagged field expected to hold a heap pointer; return the
        untagged object address, or 0 for SMI/null/unmapped."""
        raw = self.read_raw_tagged(layer, addr)
        if raw is None or raw == 0 or self.is_smi(raw):
            return 0
        return self.to_object_address(raw, addr)

    def read_weak_pointer(self, layer, addr: int) -> int:
        """Read a field that may hold a *weak* reference (tag ``11``): the
        untagged target address, or 0 for a Smi, null, the cleared-weak
        sentinel (``3``, what a collected target leaves) or an unmapped slot."""
        raw = self.read_raw_tagged(layer, addr)
        if raw is None or raw == 0 or self.is_smi(raw):
            return 0
        if raw & 3 == 3:
            if (raw & 0xFFFFFFFF if self.compressed else raw) == 3:
                return 0
            raw -= 2  # weak -> strong tag
        return self.to_object_address(raw, addr)

    def decode_value(self, raw: int, anchor_addr: int):
        """Decode a raw tagged value to a stable representation: SMI -> int,
        heap pointer -> untagged full address, a zero word -> 0.  Keeps stored
        property values uniform across compressed/uncompressed builds.

        A slot that could not be read (``raw`` None) is :data:`NOT_CAPTURED`,
        never 0: an object across a page that is not in the image showed
        ``secret = 0, port = 0`` as if the program had stored them (R-006)."""
        if raw is None:
            return NOT_CAPTURED
        if raw == 0:
            return 0
        if self.is_smi(raw):
            return self.smi_value(raw)
        if raw & 3 == 3:
            # A weak reference (P5-14): objects are aligned, so a strong
            # pointer always ends in binary 01.
            if (raw & 0xFFFFFFFF if self.compressed else raw) == 3:
                return CLEARED_WEAK
            return WeakHeapRef(self.to_object_address(raw - 2, anchor_addr))
        return HeapRef(self.to_object_address(raw, anchor_addr))

    def read_uint16(self, layer, addr: int) -> int:
        try:
            if not layer.is_valid(addr, 2):
                return 0
            return struct.unpack("<H", layer.read(addr, 2, pad=True))[0]
        except Exception:
            return 0

    def read_uint32(self, layer, addr: int) -> int:
        try:
            if not layer.is_valid(addr, 4):
                return 0
            return struct.unpack("<I", layer.read(addr, 4, pad=True))[0]
        except Exception:
            return 0

    def read_array_length(self, layer, base: int) -> Optional[int]:
        """``FixedArrayBase.length`` -- a Smi up to V8 13.7, a raw uint32 in 15.1.

        In 15.1 the field became a plain ``uint32`` followed by padding when
        tagged values are 8 bytes, so reading the word as a Smi gives
        ``raw >> 32`` -- zero for every even length, and a heap-pointer-shaped
        value for every odd one.  Which form a build uses is detected once per
        dump; see :meth:`V8ABI.fixed_array_length_is_smi`.
        """
        if self.abi.fixed_array_length_is_smi:
            raw = self.read_raw_tagged(layer, base + self.array_length_off)
            if raw is None or not self.is_smi(raw):
                return None
            return self.smi_value(raw)
        if not layer.is_valid(base + self.array_length_off, 4):
            return None  # read_uint32 answers 0 for that (R-031)
        return self.read_uint32(layer, base + self.array_length_off)

    def read_uint64(self, layer, addr: int) -> int:
        """Read a raw 64-bit word (sizes and off-heap pointers are uintptr,
        so they are 8 bytes wide even on pointer-compressed builds)."""
        try:
            if not layer.is_valid(addr, 8):
                return 0
            return struct.unpack("<Q", layer.read(addr, 8, pad=True))[0]
        except Exception:
            return 0


#: Seeds for the meta-map hunt.  Two independent anchors, because neither is
#: reliable alone:
#:
#: ``$m`` is ``Map.bit_field3`` reading 0x002003FF or 0x004003FF -- an invalid
#: enum-length sentinel with no own descriptors, which the meta map, the oddball
#: maps and (on newer builds) the string maps all carry.  The rule used to
#: require four zero bytes after it, being ``Map.optional_padding``.  That word
#: only exists on uncompressed builds: with pointer compression the Map is 40
#: bytes and the four bytes after ``bit_field3`` are the compressed
#: ``prototype``, which is never zero.  So every Chromium, Edge and modern
#: Electron heap -- all of which compress -- was invisible to the scan, and the
#: four-byte check is now made in Python against the model being tested.
#:
#: ``$null``/``$undef`` are the internalized strings "null" and "undefined",
#: matched as ``[length uint32][characters]``.  Every V8 isolate has them in
#: read-only space, they are anchors even on a heap whose maps were not
#: captured, and they confirm through a different path (string -> its map ->
#: the meta map) so a build that moves ``bit_field3`` is still found.
YARA_opcodes = {
    "opcodes": "rule opcodes { \
        strings: \
            $m = { ff 03 (20 | 40) 00 } \
            $null = { 04 00 00 00 6e 75 6c 6c } \
            $undef = { 09 00 00 00 75 6e 64 65 66 69 6e 65 64 } \
        condition: any of them \
    }"
}


# Helper functions
# A resolved JS type name must look like an identifier (plus '.' for namespaced
# names).  '_' and '$' are legal identifier characters and are everywhere in
# minified/bundled code, so rejecting them throws away correct class names.
_NON_IDENTIFIER_RE = re.compile(r"[^A-Za-z0-9_$.]")
# Shortest accepted type name.  Minified builds routinely produce 1-2 character
# class names ('S', 'a1'), so anything non-empty that looks like an identifier
# is kept.
MIN_TYPE_NAME_LENGTH = 1


def validate_string(string):
    """Returns a match for the first character that can't appear in a JS identifier."""
    return _NON_IDENTIFIER_RE.search(string)


def kind_name(instance_type, mp=None):
    """A V8 *kind* label for a map with no recoverable JavaScript name.

    Not every heap object has a JS-level name -- an anonymous object literal
    genuinely has none, and internal structures never did.  But every object
    has a kind, and the map knows it.  Naming these ``JSObject`` rather than
    ``InvalidName_421`` keeps the type histogram meaningful: 0x421 is
    JS_OBJECT_TYPE, a well-known type, not a parse failure, and encoding the
    raw instance type into the name splits one kind across a bucket per type.

    The classification uses the map's own bits and the registry rather than a
    table of instance-type numbers, which are Torque-assigned and drift between
    V8 versions.
    """
    abi = abi_for(getattr(mp, "profile", None))
    if abi.is_string(instance_type):
        return "String"
    if abi.is_symbol(instance_type):
        return "Symbol"
    if abi.is_oddball(instance_type):
        return "Oddball"
    if abi.is_heap_number(instance_type):
        return "HeapNumber"
    if abi.is_bigint(instance_type):
        return "BigInt"
    if instance_type == abi.map_type:
        # V8's own name is Map, which is also JavaScript's Map: '--type-name
        # Map' returned these hidden classes by the thousand and buried the
        # collections (P4-11).
        return "V8Map"
    if mp is not None:
        if getattr(mp, "is_callable", 0):
            return "Function"
        if getattr(mp, "is_proto", False):
            return "Prototype"
    if is_array(instance_type):
        if instance_type >= JS_RECEIVER_TYPE_FLOOR:
            return "Array"
        # The engine's own arrays (FixedArray, WeakFixedArray, ...) are no
        # JavaScript value: on Node-RED V8Types had four rows named Array, and
        # a stale reference to one read `<Array @ ...>` (S7-18).
        return f"V8Internal_{instance_type:X}"
    if is_object(instance_type):
        return "JSObject"
    if instance_type >= JS_RECEIVER_TYPE_FLOOR:
        # In the JS receiver range but not a type the registry learned -- the
        # API-object types next to JS_OBJECT_TYPE land here.  It is still a JS
        # object, so say so instead of calling it internal.
        return "JSObject"
    # Genuinely unknown: keep the type visible so it can still be looked up,
    # but say what it is rather than implying the parse failed.
    return f"V8Internal_{instance_type:X}"


def is_valid_type_name(name: Optional[str]) -> bool:
    """True if ``name`` is usable as a resolved JS type name."""
    if not name:
        return False
    stripped = name.strip()
    return len(stripped) >= MIN_TYPE_NAME_LENGTH and not validate_string(stripped)


# --- V8 string instance-type bit masks (src/objects/instance-type.h) ---
# These are derived from stable bit masks and are version-independent.
STRING_REPRESENTATION_MASK = 0x7
SEQ_STRING_TAG = 0x0
CONS_STRING_TAG = 0x1
EXTERNAL_STRING_TAG = 0x2
SLICED_STRING_TAG = 0x3
THIN_STRING_TAG = 0x5
STRING_ENCODING_MASK = 0x8
ONE_BYTE_STRING_TAG = 0x8  # bit set => one-byte, clear => two-byte
#: An ExternalString without the second slot (kUncachedExternalStringTag):
#: its object was too short for ``resource_data`` when the embedder turned an
#: existing string external in place, so it keeps the resource alone.  Chrome
#: does this to every short string a script hands to the document (`div`,
#: `span`, `role`, a class name).
UNCACHED_EXTERNAL_STRING_MASK = 0x10
#: Where V8's API resource object caches the address of its characters for
#: such a string: the member after the vtable pointer (include/v8-primitive.h,
#: ``cached_data_``; ExternalString::update_data_cache fills it).
EXTERNAL_RESOURCE_CACHED_DATA_OFF = 8
#: Blink's string record (WTF::StringImpl) in front of the characters:
#: reference count, length, hash and flags -- four bytes each.
STRING_IMPL_HEADER_BYTES = 12
STRING_IMPL_LENGTH_BEFORE_CHARS = 8
# Instance-type numbering *defaults* (include/v8-internal.h).  These are NOT
# ABI-locked across the versions this plugin has to read: V8 8.4 reserves six
# instance-type bits for strings, which puts the boundary at 0x40 and the
# oddball at 0x43, while a later version added kSharedStringTag as bit 6 and
# moved them to 0x80/0x83.  The values below are the modern ones and are only
# a fallback -- V8ABI detects the real pair per dump.  SYMBOL_TYPE coincides
# with FIRST_NONSTRING_TYPE; ODDBALL_TYPE covers undefined/null/the_hole/
# true/false.
FIRST_NONSTRING_TYPE = 0x80
SYMBOL_TYPE = 0x80
ODDBALL_TYPE = 0x83
JS_OBJECT_TYPE = 0x421
#: A JSArray is map, properties, elements, length, on every version considered.
JSARRAY_SIZE_WORDS = 4

# PropertyArray.length_and_hash packs the element count into LengthField
# (kLengthFieldSize == 10 bits) with the identity hash in the bits above it.
PROPERTY_ARRAY_LENGTH_MASK = 0x3FF

# Bounds for walking a dictionary-mode property store whose capacity could not
# be read (SwissNameDictionary derives it from the object size).
DICTIONARY_MAX_ENTRIES = 4096
DICTIONARY_MAX_MISSES = 64
# A capacity past this is not a capacity.  A real store may well exceed
# DICTIONARY_MAX_ENTRIES (a 300-key config is ordinary; a cache is larger);
# it is decoded to the cap and marked `__truncated__`.
DICTIONARY_HARD_MAX_CAPACITY = 1 << 24
# Search space and sample size for inferring a dictionary's entry layout.
DICTIONARY_MAX_START_SLOT = 16
#: Longest NameDictionary prefix accepted when the layout is read from the
#: header: 2 words to V8 11.2, 3 from 11.3 (v8dbg namedictionaryshape_prefix_size).
DICTIONARY_MAX_PREFIX_SLOTS = 4
DICTIONARY_PROBE_SLOTS = 128
# A layout that mostly yields unnamed keys is a misread, not a dictionary:
# reporting invented properties is worse than reporting none.
DICTIONARY_MIN_NAMED_RATIO = 0.6
# Share of a 3-slot candidate's entries whose details slot must be a Smi for it
# to count as a NameDictionary.  This is the only signal that separates the two
# strides, so it has to be demanding.
DICTIONARY_MIN_DETAILS_RATIO = 0.8
# Names that belong to oddballs (`undefined`, `the_hole`, ...) rather than to
# anything real.  Their instance type is not stable enough to filter on across
# builds -- in some, `undefined` even reads back as a string -- so they are
# recognised by the text they decode to.  Used both to spot free dictionary
# buckets and to reject a bogus function name.
_ODDBALL_NAMES = frozenset(
    {
        "undefined",
        "null",
        "hole",
        "the_hole",
        "uninitialized",
        "exception",
        "optimized_out",
        "stale_register",
        "arguments_marker",
        "termination_exception",
        "self_reference_marker",
    }
)

# These words are what an oddball's own text reads as.  They are NOT a test
# for "no name here": `undefined`, `null`, `hole` and `exception` are ordinary
# property and function names, and a test on the text dropped the property
# `undefined: 'grey'` of util.inspect.styles, showed the function `null` of
# Node-RED's switch node as anonymous, and declined the whole table of global
# variables whenever the global property `undefined` stood among its first
# buckets -- one process in eight (S7-04, S7-05).  An empty bucket and a
# missing name are told by what the object IS: see _is_free_bucket_key.

# Constructor names of the objects that own an off-heap binary backing store.
_BUFFER_NAME_RE = re.compile(
    r"^(?:Shared)?ArrayBuffer$|^(?:Big)?(?:Ui|I)nt(?:8|16|32|64)(?:Clamped)?Array$"
    r"|^Float(?:16|32|64)Array$|^Uint8ClampedArray$|^DataView$"
)

# Meta-map model arbitration (see find_metamap): the uncompressed (8-byte)
# reading is only tried first when it has at least this many votes and is within
# this factor of the compressed tally.
METAMAP_WIDE_MIN_VOTES = 3
#: Ceiling on seed sites examined before the hunt gives up.  Real processes in
#: the test corpus yield tens to a couple of hundred; the rest is noise.
METAMAP_MAX_SEED_SITES = 10_000
#: Votes a candidate needs before the scan will stop without finishing.  Real
#: heaps in the test corpus poll far above this (43-61 on two Chromium
#: renderers, 61 on a packaged Node binary), while coincidental self-references
#: come in ones and twos.
METAMAP_EARLY_EXIT_VOTES = 12
#: How often to test for that, in seed sites.  Validation parses a Map and
#: walks the oddball chain, so it is not free enough to run on every site.
METAMAP_EARLY_EXIT_INTERVAL = 25
METAMAP_WIDE_VOTE_RATIO = 4

# Map pointers packed into one batched object-enumeration rule.  Each batch is
# one full pass over process memory, so bigger is better; this stays well under
# YARA's per-rule string limit.
YARA_MAX_STRINGS_PER_RULE = 1000

#: Bump whenever a shared decoder changes what a row *says* -- type naming,
#: function names, value rendering -- without any plugin's column list
#: moving.  Every plugin's cache key includes it, so a --fcache database
#: written by the previous decoders is not replayed as if nothing changed.
#: Per-plugin ``_version`` still covers column changes.
#:
#: 3: hit validation (phantom instances), full-source function slicing, Date,
#:    hole, WeakMap, Buffer selection, string categories, dictionary bounds,
#:    BigInt digits, ScopeInfo placement, undecodable heaps in V8Info.
#: 4: Promise, Proxy, Error, Symbol and primitive-wrapper values render as
#:    themselves wherever a value is shown.
#: 5: the view's bit_field and the 12.x ArrayBuffer layout: buffers on V8
#:    9-13 read from the right offsets.
#: 6: --depth keeps numbers and symbols as values and opens arrays known only
#:    by their constructor name.
#: 7: an array's object elements are decoded (and followed with --depth), and
#:    a Buffer subclass is a buffer without the census.
#: 8: in-heap TypedArrays confirm the view layout; V8Strings' Length is the
#:    string's own length; the oddball era sets elements kinds and the
#:    property location bit before (and without) the census.
#: 9: the V8 14+ meta map (instance size kVariableSizeSentinel) is accepted.
#: 10: V8 13.7+/15.x (Electron 45): ScopeInfo flags read as a raw uint32, so
#:    compiled functions have names, ranges and scopes; ScopeType names by
#:    the build's numbering; field offsets in PropertyDetails; the BigInt
#:    count in the top bits; sandboxed buffers decoded; RegExp sources and
#:    uncompiled ranges through the trusted pointer table; unsorted
#:    descriptor arrays, map slots and page-crossing strings no longer
#:    misread.
#: 11: a V8 9.4/10.2 large-object string starts at chunk + 0x1118 (F15).
#: 12: V8 12.9+ buffer views (the embedder slot shifts them; model C) are
#:    read from in-heap TypedArrays and from DataViews, so they summarise
#:    instead of rendering as <Int8Array @ 0x...>; a view addressed directly
#:    renders its bytes; V8 14.x TypedArrays, which store no element count,
#:    confirm the layout (V8Buffers listed nothing on Node 26) (F16).
#: 13: the type registry no longer learns the legacy 8.x array numbers from
#:    kind_name()'s fallback label and learns FixedArray from a prototype's
#:    empty elements store (F31: V8Types named V8 12.x job tasks "Array");
#:    a variable-size tagged array parses as one with a registry active;
#:    a NameDictionary's layout comes from its header, so its leading
#:    entries are never skipped (F32) and a one-entry dictionary decodes
#:    (F18); an element that is an array is known by its map (F20).
#:    A map whose transitions slot is a cleared weak reference validates
#:    (F33); bound functions name their target (F21); class constructors'
#:    ScopeInfos decode (F23); the 8.x legacy array range no longer claims
#:    an Error or ArrayBuffer the heap has named (F26); dictionary elements
#:    decode and an object's indexed properties are shown (F19, F17); an
#:    ArrayBuffer settles its own layout (F22).
#: 14: with no enum caches to measure, the FixedArray length form follows
#:    the measured PropertyDetails form (F34: V8 15 browser renderers read
#:    uint32 lengths as Smis, halving every array).
#: 15: a module namespace shows its exports (F24); WebAssembly.Memory shows
#:    its buffer (F22); external strings on a sandboxed build read through
#:    the external pointer table (F27); residency counts written bytes.
#: 16: a default class constructor's empty source range is accepted on the
#:    positions-first ScopeInfo form too (V8 15.6 class instances named);
#:    a product token's version in a user agent is not an ipv4 (F2).
#: 17: WebAssembly.Module renders its wire bytes' length and exports and
#:    WebAssembly.Instance its exports (V8Wasm; K133, K134).
#: 18: a WebAssembly.Instance's module and exports are found however many
#:    raw words precede them (word 26 of 40 on V8 9.4; F38: Node 16 showed no instance).
#: 19: an external string whose resource buffer is only partly captured
#:    yields its captured prefix and says what is missing (F39).
#: 20: a V8 14.6 ArrayBuffer (views_or_detach_key 0 or a views list) settles
#:    model C, so bare buffers and WebAssembly.Memory show their bytes (F40).
#: 21: V8Strings reports GitHub and npm access tokens (github_token, npm_token;
#:    F3) and payment card numbers that pass the Luhn check (card_number), for
#:    the supply-chain, extension, wallet and skimmer scenarios (S14-S17).
#: 22: first Linux images (Ubuntu 24.04, Node 14 and 24).  A lone ArrayBuffer
#:    whose backing store sits below 4 GiB (a non-PIE Node's malloc heap on
#:    Linux) is layout A, not B, so its bytes show instead of the extension
#:    struct's.  Scan windows are bounded whatever a layer's mapping reports,
#:    and a Linux process layer's default scan stays below bit 47, out of the
#:    kernel's direct map of all RAM (plugins were killed at 4 GB before).
#: 23: a Windows process layer no longer translates through a "large page"
#:    that its walk found in an entry which is not present
#:    (guard_absent_large_pages; F45).  On the Windows 10 images whose page
#:    tables were trimmed this brings back the built-in scripts that were
#:    dropped (2 of 121 on one of them, 25 of about 105 on three
#:    others) and removes the strings of binary data and the objects that a
#:    scan found a second time.
#: 24: a Windows process layer's default scan stays below bit 47, out of the
#:    kernel's half (code review R-066): the seed scan, the census, the
#:    instance scans, the version-string search and the wasm carving read
#:    532 MiB of kernel memory per scan on a Windows 10 image, and what they
#:    found there was reported as the process's.
#: 25: memory that is not in the image is never a value (code review): a
#:    slot, an element or a number that cannot be read is ``<not captured>``
#:    (R-006, R-055, R-072, R-031); a dictionary goes on past a bucket that
#:    is not in the image and says how many were missing (R-008); a Context
#:    whose outer Context is missing keeps its own variables (R-013); the
#:    placeholder of an external string is never text (R-005); a script
#:    partly in the image says so and gets no hash (N07-01, R-082); a name
#:    is not padded with NULs (R-071); only the fast elements kinds are read
#:    as tagged words, sloppy arguments through their store (R-007).
#: 26: a name is not trusted alone (code review): Array is learned only from
#:    a map with a JSArray's size and a type of its own (R-001); a plain
#:    object (a program's class) named Promise, Date, Map, a wrapper or a
#:    buffer type is read as the object it is (N08-01, R-021); a bound
#:    function is recognised before the SFI search (R-014).
#: 27: wasm sections are checked in the format's order, not by number
#:    (R-015); the email and JWT patterns are linear (R-002); an expansion
#:    opens each object once and at most EXPAND_MAX_OBJECTS of them, --depth
#:    is capped (R-017).  V8Strings searches up to --max-chars (N10-01).
#: 28: third code review, repairs: a placeholder is a flag of the string,
#:    not a test of its text, so a real string that reads like one is kept
#:    in a rope and behind a thin string (P3-03); a string's completeness is
#:    judged in UTF-16 units, so an emoji does not make it partial (P3-19,
#:    R-050); an object met again with more depth left is opened deeper
#:    (P3-11), and one command shares one expansion budget, --proto-address
#:    included (P3-13); email and JWT patterns without the bounds that
#:    refused real indicators (P3-15), shell_cmd linear (P3-14); V8Strings'
#:    Searched column is the last one (P3-01).  The instance scan tests a
#:    JS object's elements word as well, so words inside tables of map
#:    pointers are no longer objects (P3-12: 223 of 3,201 Object rows on a
#:    Windows 10 image); an instance of a subclass of Map, Set, Promise, Date,
#:    RegExp or a wrapper is read as the built-in up its prototype chain
#:    (P3-04); the name Array needs a JSArray's shape (P3-02); a buffer type
#:    is not learned from a name another built-in's type carries (P3-05).
#:    Slow sloppy arguments are read as their NumberDictionary, a string is
#:    no elements store, a String wrapper's own elements are read and shown
#:    (P3-06); number dictionaries go on past a missing bucket and say so
#:    (P3-07); a dictionary key or a global's cell not in the image is
#:    counted as not captured (P3-08); a name only partly in the image is no
#:    name (P3-09); a named Script whose source header is missing is a row
#:    (P3-10); V8Functions marks a partial script ('.partial', no hash;
#:    P3-16) and lists a function whose source is in the missing part
#:    (P3-23).  A string longer than V8's maximum is no string (P3-26);
#:    --instance-type is hexadecimal in every plugin (P3-18); an image's
#:    undecodable heap no longer keeps results out of --mcache (P3-17);
#:    leftovers: the bound-function test at any depth, unreadable in-object
#:    slots marked, marker keys are no wasm export names, --deobfuscate as
#:    far as the search (P3-20).  Two open majors of the first passes: the
#:    variable-size sentinel needs no oddball chain (R-010); on a modern heap
#:    `location` stays at bit 5 whatever the descriptors suggest (R-004).
#:    V8Info's `process` and `process.versions` objects are the candidates
#:    with most text answers, not the first instance a scan returns.
#: 29: fourth code review, by plugin.
#: 30: fifth code review, against the engines' own sources: a closure
#:    variable in a V8 14+ context cell is read (P5-01); a JSProxy of V8 14+
#:    (five words) is a Proxy (P5-02); an engine object opened by address is
#:    not parsed as a JS object (P5-06); accessors of dictionary-mode and
#:    global objects are accessors (P5-05); ES modules are listed (P5-08);
#:    every isolate's trusted pointer table is used (P5-09); growable shared
#:    buffers and length-tracking views have a length (P5-10); weak
#:    references are read as such, and a WeakRef shows its target (P5-14);
#:    the external pointer table's tag bits (P5-15); every Function
#:    constructor's script is `new Function` (S07-05).
#: 31: sixth code review, on images the campaign did not make and on real VS Code and
#:    Chrome sessions: the external pointer table is confirmed by strings with
#:    well-formed handles only (X-07); a string is no properties or elements store
#:    (X-02); strings up to 64 Mi characters are read whole, and a longer one's cut
#:    is the decoder's, not the image's (X-09); a rope's text is reused, so every
#:    node is read once (X-11); a reused table entry is not read as the string
#:    (X-10); unused in-object slots are no values (X-01); a Map shown as a value is
#:    an engine object (X-03); Role from process.type and the image name (X-04,
#:    X-06); the V8 version string when there is no process.versions (X-05); C1
#:    controls and U+2028/9 are folded in cells (X-12).
#: 32: seventh check, against the engine's own answer: the descriptor table's newer
#:    header with the older Map bitfields (S7-27, S7-32); uncached external strings
#:    (S7-29); the scope of an ES module (S7-14); names that are an Oddball's text
#:    (S7-04, S7-05); one-line Owner and Field cells, UTF-8 streams, the cut for
#:    -r pretty (S7-24, S7-02, S7-03).
#: 33: the trusted pointer table is found when its read-only first segment is not
#:    in the image (V8 15.0, S7-22).
#: 34: a function of a script with no text in the image keeps its range (S7-23).
#: 35: the seventh check's remaining findings: false strings by their hash field (S7-06), one row
#:    per function definition and per default-constructor class (S7-07, S7-08), arrays' named properties
#:    (S7-10), the loaded Module (S7-15), UTF-16 lengths (S7-16), engine arrays not named Array (S7-18),
#:    long ropes (S7-19), the kernel's exec path (S7-20), cut marks (S7-21), large element indices
#:    (S7-25), hidden characters (S7-26), Electron's modules (S7-28).
#: 36: stale closure values marked (S7-17); classes named by a stored name and Symbol.toStringTag
#:    as V8 names them (S7-30).
#: 37: the stored name only from V8 14.2; up to 14.1 V8 names a class by its source name (S7-30).
#: 38: decoder 36's note on closure values is withdrawn (S7-17): a value printed as an unnamed engine
#:    object may be a Proxy the shape test does not recognise (VS Code, V8 15.0), in a live context.
#: 39: the eighth check, images with missing pages: a rope stops at its first missing piece (S8-10); a
#:    Map whose objects are paged out is kept and says so (S8-14); a string whose length is missing,
#:    an object whose PropertyArray is missing, and an array with missing slots or store say so (S8-15,
#:    S8-16, S8-25); a closure scope keeps its names when one is paged out (S8-17).  Hostile input:
#:    wasm names on one line, carving bounded (S8-19, S8-20); disagreeing version tables said (S8-21).
#:    Cut marks under --depth (S8-22), Searched in UTF-16 units (S8-13), `__` names kept (S8-23),
#:    WeakMap values and dates (S8-24), listings that stop at a limit say so (S8-12), scripts in
#:    invisible characters listed (S8-18).
#: 40: the ninth review: a decimal array's values in the bulk plugins (P9-01); functions, buffers and other
#:    objects inside an array under --depth (P9-03).  Missing pages: a string element or Map entry that was not
#:    read (P9-04), an indexed value (P9-05), an array's elements pointer (P9-06) and a property table (P9-09)
#:    say so, and so does a Map or Set whose entries are missing (P9-16); V8's hole is known when its own page
#:    is missing (P9-17).  A Map or Set cell says when it shows fewer entries than it read (P9-08).
_DECODER_VERSION = 40

# Default forensic content patterns for V8Strings (category, regex). Matched
# against decoded V8 string contents to surface endpoints/secrets/identifiers.
#: Octet 0-255, for the IPv4 pattern.  Without the range check any four
#: dot-separated numbers match, so version strings are reported as addresses --
#: measured: V8's own "8.4.371.19-node.17" came back as the IP 8.4.371.19.
_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"

FORENSIC_PATTERNS = [
    # V8's own version string, e.g. "8.4.371.19-node.17".  First, and the
    # IPv4 pattern below refuses a "-node"/"-electron" suffix: on a modern
    # build the version is four valid octets ("12.4.254.21-node.57"), and it
    # was reported as an IP address while this category never fired.
    (
        "v8_version",
        r"(?<![\d.])\d{1,2}\.\d{1,2}\.\d{1,4}\.\d{1,4}-(?:node|electron)\.\d+",
    ),
    # Database and message-broker addresses carry their credentials in the
    # URL (mongodb://user:pass@host); only web schemes were matched (P4-23).
    (
        "url",
        r"(?:wss?|https?|ftp|mongodb(?:\+srv)?|postgres(?:ql)?|mysql|rediss?|amqps?|mqtts?)://[^\s\"'<>]+",
    ),
    # Bounded so a valid quad cannot be lifted out of the middle of a longer
    # dotted-numeric run: no digit or dot before, no digit or ".digit" after.
    # (A bare "." after is allowed: an address ends a sentence too.)  A
    # product version is not an address either: "Chrome/135.0.0.0" in every
    # Chromium user agent read as one (F2), so a quad that follows
    # "<letter>/" -- a product token's version -- is refused; "http://1.2.3.4"
    # follows "//" and still counts.  A quad followed by "-<letter>" is a
    # tagged version too ("12.4.254.21-node.57", "1.3.2.1-motley" on
    # Electron 45), while "10.0.0.1-10.0.0.9" is still a range of addresses.
    (
        "ipv4",
        rf"(?<![\d.])(?<![A-Za-z]/){_OCTET}(?:\.{_OCTET}){{3}}(?!\d|\.\d|-[A-Za-z])",
    ),
    # The domain's first label may not be "<digits>x": "logo@2x.png" is an
    # asset name, and bundles are full of them.
    # Both start only at the start of a run of their characters: without
    # that, a long run of name characters with no '@' (hex, base64url) or of
    # repeated 'eyJ' made the search quadratic -- 3.3 s per 65,536-character
    # string, 105 s for a V8Strings run on 30 such strings (R-002).  That
    # look-behind alone makes them linear; the length bounds and the closing
    # \b that came with it refused real addresses and tokens (an address
    # followed by a digit or '_', one after a URL-encoded run of over 64
    # name characters, a JWT with a large header) and are gone (P3-15).
    ("email", r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@(?!\d+x\b)[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
    ("jwt", r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+"),
    ("private_key", r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    # AKIA: a long-term access key; ASIA: a temporary one from STS (P4-23).
    ("aws_key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    # --- developer and supply-chain credentials ----------------------------
    # What an npm post-install worm harvests (Shai-Hulud, September 2025):
    # GitHub's prefixed tokens (ghp_ personal, gho_ OAuth, ghu_/ghs_ app,
    # ghr_ refresh: 36 characters after the prefix; github_pat_ fine-grained:
    # 22 + "_" + 59) and npm's granular tokens (npm_ + 36).  The prefixes are
    # GitHub's and npm's own, chosen to be scannable, so a bare regex is
    # enough; the length is exact, so a prefix inside a longer identifier
    # does not count.
    (
        "github_token",
        r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59})\b",
    ),
    ("npm_token", r"\bnpm_[A-Za-z0-9]{36}\b"),
    # --- payment cards -----------------------------------------------------
    # A web skimmer's working set is card numbers.  A candidate is 13-19
    # digits with a known issuer prefix (Visa 4, Mastercard 51-55 and
    # 2221-2720, American Express 34/37, Discover 6011/65, JCB 35), not part
    # of a longer digit run, and must pass the Luhn check
    # (_card_is_plausible): a millisecond timestamp is 13 digits too, but
    # starts with 1, and a random 16-digit number fails Luhn nine times in
    # ten.
    (
        "card_number",
        r"(?<!\d)(?:4\d{12}(?:\d{3})?(?:\d{3})?|5[1-5]\d{14}|2(?:2[2-9]\d|[3-6]\d\d|7[01]\d|720)\d{12}"
        r"|3[47]\d{13}|6(?:011|5\d\d)\d{12}(?:\d{3})?|35\d{14}"
        # The same numbers as typed into a form, in groups (P4-23).
        r"|(?:4\d{3}|5[1-5]\d\d|2[2-7]\d\d|6011|65\d\d|35\d\d)(?:[ -]\d{4}){3}"
        r"|3[47]\d\d[ -]\d{6}[ -]\d{5})(?!\d)",
    ),
    (
        "secret_kw",
        # Requires the keyword to be *used* as one -- assigned, quoted as a
        # key, or sent as a header -- not merely present.  The bare word made
        # this category pure noise on any Node heap: it matched Node's own API
        # names (createSecretKey, checkIsHttpToken, URL_FLAGS_HAS_PASSWORD)
        # and mime-db entries (application/vnd.uplanet.bearer-choice), with no
        # real secrets among them.
        #
        # The third form -- the keyword followed by a bare value -- is only
        # the credential schemes ("Bearer <token>", "Basic <b64>"), and the
        # value must be 16+ characters with a digit in it.  "<keyword>
        # followed by any 8+ word characters" matched prose: "Authorization
        # required", "token generation".
        r"(?i)(?:(?:api[_-]?key|secret|passwd|password|token|bearer|authorization)"
        r"(?:\s*[:=]\s*|\\?\"\s*:\s*)"
        r"|\b(?:bearer|basic)\s+(?=[A-Za-z0-9._~+/=-]*\d)[A-Za-z0-9._~+/=-]{16,})",
    ),
    ("eth_addr", r"\b0x[a-fA-F0-9]{40}\b"),
    # Base58 excludes 0, O, I and l.  The old class allowed 0 and l, so every
    # git commit hash / npm shasum beginning 1 or 3 matched -- measured: the
    # SHA-1 137918d6d78283f7df7a6b7c5a63e140e69425e6 was reported as a wallet.
    # An all-hex candidate is rejected outright by _btc_is_plausible below.
    # bech32 has its own 32-character alphabet (no 1, b, i, o); both forms
    # are then checked by their checksum in _btc_is_plausible.
    (
        "btc_addr",
        r"\b(?:bc1[02-9ac-hj-np-z]{25,87}|[13][1-9A-HJ-NP-Za-km-z]{25,34})\b",
    ),
    # --- exfiltration channels ---------------------------------------------
    # A Discord webhook is a complete, ready-to-use exfil endpoint: anyone
    # holding it can read what was sent and send more.
    (
        "discord_webhook",
        r"https://(?:\w+\.)?discord(?:app)?\.com/api/(?:v\d+/)?webhooks/\d+/[\w-]+",
    ),
    # Telegram bot tokens carry the bot id and secret in one string.
    ("telegram_bot", r"(?:api\.telegram\.org/)?bot\d{6,}:[A-Za-z0-9_-]{30,}"),
    ("onion", r"\b[a-z2-7]{16}\.onion\b|\b[a-z2-7]{56}\.onion\b"),
    # --- mining ------------------------------------------------------------
    ("stratum", r"stratum\+(?:tcp|ssl)://[^\s\"\'<>]+"),
    # Monero: 4/8 prefix, 95 chars of base58.  Distinct enough not to need a
    # validator, unlike the Bitcoin pattern.
    ("xmr_addr", r"\b[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b"),
    ("trx_addr", r"\bT[1-9A-HJ-NP-Za-km-z]{33}\b"),
    # --- host commands and paths -------------------------------------------
    # An encoded PowerShell command line is the payload, not a reference to it.
    (
        "shell_cmd",
        # Other switches may sit between the executable and the encoded
        # command ("-nop -w hidden -enc ...", "-ExecutionPolicy Bypass
        # -EncodedCommand ..."); the old form required -e to come first.
        # A switch's value is never 'powershell' itself: otherwise every
        # occurrence of 'powershell -a powershell -a ...' walked on to the
        # end of the string, and the search was quadratic (P3-14).
        r"(?i)(?:powershell(?:\.exe)?(?:\s+-[a-z]+(?:\s+(?!-|powershell)[a-z0-9]+)?)*"
        r"\s+-e(?:c|nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{16,}"
        r"|cmd(?:\.exe)?\s+/c\s+\S+)",
    ),
    (
        "windows_path",
        # One or two backslashes: a path held as a string value has single
        # separators, while the same path written in JS source (or re-read from
        # JSON) carries doubled ones, and both turn up on a heap.
        r"(?i)(?:[A-Z]:\\{1,2}(?:Users|Windows|ProgramData)\\{1,2}[^\s\"\'<>|]{3,}"
        r"|%(?:APPDATA|LOCALAPPDATA|TEMP|USERPROFILE|PROGRAMDATA)%[^\s\"\'<>|]*)",
    ),
    # --- JavaScript capabilities that malware needs and ordinary code rarely
    # combines with the above.  Reported so an analyst can see *how* a script
    # was built, not as evidence on its own.
    (
        "js_eval_idiom",
        r"(?:\beval\s*\(|new\s+Function\s*\(|String\.fromCharCode\s*\(|\batob\s*\(|"
        r"child_process|require\s*\(\s*[\"\']child_process[\"\']\s*\))",
    ),
    # The user agent names the browser build, which is how a renderer heap
    # identifies its own version.
    ("user_agent", r"Mozilla/5\.0 \([^)]{5,120}\)[^\"\'<>]{0,200}"),
]

#: \xNN and \uNNNN escape sequences left un-interpreted in a stored string.
_ESCAPE_RE = re.compile(r"\\x([0-9a-fA-F]{2})|\\u([0-9a-fA-F]{4})")
#: Percent-encoding.  Whether it is doing real work is decided by
#: _escapes_do_real_work, like the other escape forms.
_PERCENT_RE = re.compile(r"%[0-9a-fA-F]{2}")
#: String.fromCharCode(104, 116, ...) with the numbers still in the call.
_FROMCHARCODE_RE = re.compile(
    r"fromCharCode\s*\(\s*((?:\d{1,7}\s*,\s*){7,}\d{1,7})\s*\)"
)

#: An escape form is "doing real work" when it covers at least this share of
#: the string, or appears in a run at least ESCAPE_MIN_RUN long.  One \u001b
#: or one %E2%80%99 in a page of prose is punctuation, not obfuscation.
ESCAPE_MIN_COVERAGE = 0.3
ESCAPE_MIN_RUN = 4


def _escapes_do_real_work(s: str, spans) -> bool:
    """Do the escape matches at ``spans`` justify decoding the whole string?"""
    spans = list(spans)
    if not spans:
        return False
    covered = sum(end - start for start, end in spans)
    if covered / max(1, len(s)) >= ESCAPE_MIN_COVERAGE:
        return True
    run = longest = 1
    for (_, prev_end), (start, _) in zip(spans, spans[1:]):
        run = run + 1 if start == prev_end else 1
        longest = max(longest, run)
    return longest >= ESCAPE_MIN_RUN


def _repair_surrogates(decoded: str) -> Optional[str]:
    r"""Pair up UTF-16 surrogates decoded one at a time; ``None`` if one is lone.

    ``\uD83D\uDE00`` and ``fromCharCode(55357, 56832)`` both spell one
    character as two code units, and decoding each unit with ``chr`` left
    two lone surrogates in the result -- which ``--output-file`` and stdout,
    both strict UTF-8, refused with ``UnicodeEncodeError``, killing the run.
    A surrogate with no partner is not text at all.
    """
    if not any("\ud800" <= c <= "\udfff" for c in decoded):
        return decoded
    paired = decoded.encode("utf-16", "surrogatepass").decode("utf-16", "replace")
    if paired.count("\ufffd") != decoded.count("\ufffd"):
        return None
    return paired


def _text_digest(text: str) -> bytes:
    """The identity of a string's whole text, for dedup."""
    return hashlib.blake2b(text.encode("utf-8", "surrogatepass"), digest_size=16).digest()


#: Returned by _first_match when the string was already reported, which is a
#: different answer from "no pattern matched".
_DUPLICATE = object()

#: Categories whose match needs a second, non-regex check before it is trusted.
_MATCH_VALIDATORS = {}


_BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BECH32_ALPHABET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _base58check_payload(text: str) -> Optional[bytes]:
    """The payload of a Base58Check string, or None if its checksum fails.

    Every legacy Bitcoin address (1..., 3...) and every Tron address (T...)
    carries a 4-byte double-SHA-256 checksum, so a candidate that passes the
    character class but not the checksum -- a hash digest, a random id -- is
    rejected with certainty rather than by a heuristic.
    """
    value = 0
    for ch in text:
        digit = _BASE58_ALPHABET.find(ch)
        if digit < 0:
            return None
        value = value * 58 + digit
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big") if value else b""
    leading = len(text) - len(text.lstrip("1"))
    raw = b"\x00" * leading + raw
    if len(raw) < 5:
        return None
    payload, checksum = raw[:-4], raw[-4:]
    if hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4] != checksum:
        return None
    return payload


def _bech32_is_valid(text: str) -> bool:
    """BIP-173 / BIP-350 checksum for a bc1 address (bech32 or bech32m)."""
    text = text.lower()
    hrp, sep, data = text.rpartition("1")
    if hrp != "bc" or not sep or len(data) < 6:
        return False
    values = []
    for ch in data:
        v = _BECH32_ALPHABET.find(ch)
        if v < 0:
            return False
        values.append(v)
    chk = 1
    for v in [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i, gen in enumerate((0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)):
            if (top >> i) & 1:
                chk ^= gen
    return chk in (1, 0x2BC830A3)


def _btc_is_plausible(text: str) -> bool:
    """A Bitcoin address candidate is accepted only if its checksum holds.

    The base58 character class alone let through every hash digest without
    a 0/O/I/l, and hashes vastly outnumber wallets in a heap full of npm
    metadata.  The checksum settles it.
    """
    if text.lower().startswith("bc1"):
        return _bech32_is_valid(text)
    payload = _base58check_payload(text)
    return payload is not None and len(payload) == 21 and payload[0] in (0x00, 0x05)


def _trx_is_plausible(text: str) -> bool:
    """A Tron address is Base58Check over 0x41 plus a 20-byte hash."""
    payload = _base58check_payload(text)
    return payload is not None and len(payload) == 21 and payload[0] == 0x41


def _luhn_is_valid(digits: str) -> bool:
    """The Luhn check digit (ISO/IEC 7812) holds for this digit string."""
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = ord(ch) - 48
        if i % 2:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _card_is_plausible(text: str) -> bool:
    """A card-number candidate is accepted only if its Luhn check holds and
    its digits are not one digit repeated up to the check digit
    (4444 4444 4444 4448 passes Luhn and turns up as padding, not as a
    card)."""
    digits = text.replace(" ", "").replace("-", "")
    return 13 <= len(digits) <= 19 and _luhn_is_valid(digits) and len(set(digits[:-1])) > 1


_MATCH_VALIDATORS["btc_addr"] = _btc_is_plausible
_MATCH_VALIDATORS["trx_addr"] = _trx_is_plausible
_MATCH_VALIDATORS["card_number"] = _card_is_plausible


def is_string(instance_type):
    """True if this instance type is a String on the dump being scanned.

    The boundary is not fixed across V8 versions -- see :class:`V8ABI` -- so
    it comes from the detected ABI rather than from a constant.
    """
    return abi_for().is_string(instance_type)


def string_representation(instance_type):
    """Return the representation tag (seq/cons/external/sliced/thin)."""
    return instance_type & STRING_REPRESENTATION_MASK


def string_is_one_byte(instance_type):
    return (instance_type & STRING_ENCODING_MASK) == ONE_BYTE_STRING_TAG


# Instance-type values for array/object kinds are Torque-assigned and drift
# between V8 versions, so they are *learned* at runtime into a per-process
# V8TypeRegistry (see below).  When no registry is active the legacy hard-coded
# ranges are used as a best-effort fallback.
ACTIVE_REGISTRY: "Optional[V8TypeRegistry]" = None


def _is_basic_array_legacy(instance_type):
    return (
        0x75 <= instance_type <= 0x77
        or 0x80 <= instance_type <= 0x82
        or instance_type == 0x84
        or instance_type == 0xAB
    )


def _is_array_legacy(instance_type):
    true = (
        instance_type == 0x57
        or 0x75 <= instance_type <= 0x87
        or 0x98 <= instance_type <= 0x99
    )
    true = (
        true
        or 0x9E <= instance_type <= 0x9F
        or instance_type == 0xA4
        or instance_type == 0xAE
    )
    true = (
        true or instance_type == 0xB5 or instance_type == 0xB8 or instance_type == 0x41B
    )
    true = (
        true
        or 0x437 <= instance_type <= 0x438
        or instance_type == 0x43D
        or 0x424 <= instance_type <= 0x42F
    )
    return _is_basic_array_legacy(instance_type) or true


def is_array(instance_type):
    # An installed-but-empty registry used to answer False for everything,
    # which is worse than the legacy tables it replaced.
    if ACTIVE_REGISTRY is not None and ACTIVE_REGISTRY.array_types:
        return ACTIVE_REGISTRY.is_array(instance_type)
    return _is_array_legacy(instance_type)


def is_object(instance_type):
    if ACTIVE_REGISTRY is not None:
        return ACTIVE_REGISTRY.is_object(instance_type)
    return instance_type == JS_OBJECT_TYPE


def is_variable_size(mp) -> bool:
    """True if ``mp`` describes a variable-length object (array/string family).

    V8 stores ``kVariableSizeSentinel`` (0) in ``Map::instance_size_in_words``
    for types whose size isn't fixed by the map.  Unlike the instance-type
    ranges this is version-independent, so it classifies FixedArray-family
    objects without the runtime type registry.  Strings are variable-size too,
    so rule those out with :func:`is_string` first.
    """
    return getattr(mp, "instance_size", 0) == 0


class V8TypeRegistry:
    """Learns array/object instance-type values from the maps in a dump.

    Strings are identified by the version-independent bit-mask rule (``is_string``)
    and ``JS_OBJECT_TYPE`` is ABI-locked, so only the version-fragile array-family
    types need to be derived.  Two signals are used:

    * the object referenced by each map's ``instance_descriptors`` field is a
      DescriptorArray (an array-family object), so its map's instance type is an
      array type -- a reliable structural anchor present on every valid map;
    * any map whose resolved ``type_name`` contains "Array" (e.g. JSArray's
      "Array" constructor) contributes its own instance type.
    """

    def __init__(self):
        self.array_types = set()
        self.object_types = {JS_OBJECT_TYPE}

    def learn(self, valid_maps, profile, proc_layer):
        for mp in valid_maps:
            try:
                da = getattr(mp, "descriptor_array", 0)
                if da:
                    da_map = profile.read_pointer(proc_layer, da)
                    if da_map:
                        it = profile.read_uint16(
                            proc_layer, da_map + profile.map_instance_type_off
                        )
                        if not is_string(it) and it < (1 << 15):
                            # A DescriptorArray is variable-size; a wrongly
                            # followed pointer almost never is.
                            size = (
                                profile.read_uint32(
                                    proc_layer, da_map + profile.map_int1_off
                                )
                                & 0xFF
                            )
                            if size == 0:
                                self.array_types.add(it)
                tn = getattr(mp, "type_name", "") or ""
                # Exact match only.  As a substring this also learned
                # "ArrayBuffer" and every "...Array" typed array, which are
                # JSObjects -- routing them to V8Array made each one decode as
                # an empty array.
                #
                # And only a name that came from the heap (a constructor).
                # The maps are parsed before any registry is active, so
                # kind_name() labelled them by the legacy 8.x tables, and
                # learning *that* "Array" carried the 8.x numbers into every
                # version: on V8 12.4 the registry held PromiseReactionJobTask,
                # CallableTask, CodeWrapper and InterceptorInfo as arrays and
                # had never learned FixedDoubleArray or PropertyArray (F31).
                #
                # And only from a map shaped like a JSArray: four words (map,
                # properties, elements, length) of a type of its own.  A
                # program's class named Array has the plain-object type, and
                # learning it made every plain object of the process an array
                # whose properties vanished (R-001, live on Node 22 and 14).
                if (
                    tn == "Array"
                    and not is_string(mp.instance_type)
                    and getattr(mp, "name_source", "") != "instance_type"
                    and mp.instance_type not in self.object_types
                    and getattr(mp, "instance_size", 0) == JSARRAY_SIZE_WORDS
                ):
                    self.array_types.add(mp.instance_type)
                self._learn_fixed_array(mp, profile, proc_layer)
            except Exception as exc:
                vollog.debug(
                    f"Registry learn failed for map {hex(getattr(mp, 'address', 0))}: {exc}"
                )
        vollog.info(
            f"Type registry learned {len(self.array_types)} array instance types"
        )

    def _learn_fixed_array(self, mp, profile, proc_layer):
        """FIXED_ARRAY_TYPE from the one FixedArray a map alone leads to.

        A prototype object's ``elements`` is the shared empty FixedArray on
        every build (length 0, variable-size map), so its map's instance
        type is FIXED_ARRAY_TYPE -- the type the registry most needs and,
        before this, learned only by coincidence: 12.4's number (0xAE) is
        8.4's SmiBox, which the legacy tables list.
        """
        proto = getattr(mp, "prototype", 0)
        if not proto or not proc_layer.is_valid(proto, profile.tagged_size * 3):
            return
        elems = profile.read_pointer(proc_layer, proto + profile.jsobject_elements_off)
        if not elems or not proc_layer.is_valid(elems, profile.tagged_size * 2):
            return
        if profile.read_array_length(proc_layer, elems) != 0:
            return
        emap = profile.read_pointer(proc_layer, elems)
        if not emap or not proc_layer.is_valid(emap, profile.map_int1_off + 4):
            return
        it = profile.read_uint16(proc_layer, emap + profile.map_instance_type_off)
        size = profile.read_uint32(proc_layer, emap + profile.map_int1_off) & 0xFF
        if size == 0 and not is_string(it) and it < (1 << 15):
            self.array_types.add(it)

    def is_array(self, instance_type):
        return instance_type in self.array_types

    def is_object(self, instance_type):
        return instance_type in self.object_types


# Memoized Map parses: {(layer key, address): (layer, V8Map)}.  See parse_map.
# Holding the layer keeps its id() alive, so an id-keyed entry cannot be
# mistaken for a different layer that reused the id.
#: LRU rather than a plain dict: with a hard cap and no eviction, the cache
#: simply stopped accepting entries once full -- turning the memo off exactly
#: on the largest heaps, which are the ones that need it.
_MAP_CACHE: "collections.OrderedDict[Tuple[Any, int], Tuple[Any, V8Map]]" = (
    collections.OrderedDict()
)
MAP_CACHE_MAX_ENTRIES = 200_000

#: Live count of parse_map frames on the stack; see MAX_NESTED_MAP_PARSES.
_NESTED_MAP_PARSES = 0


#: Prototype address -> the constructor found on it.  Hundreds of maps in one
#: transition tree share a prototype, and resolving it is the single most
#: expensive step of naming a map.
_PROTO_CTOR_CACHE: "Dict[Tuple[Any, int], Tuple[Any, int]]" = {}
#: Constructor address -> the string the program stored as its own ``name``
#: ("" when none), and prototype address -> the ``Symbol.toStringTag`` string
#: found from it up the chain ("" when none) (S7-30).
_DEBUG_NAME_CACHE: "Dict[Tuple[Any, int], Tuple[Any, str]]" = {}
_TO_STRING_TAG_CACHE: "Dict[Tuple[Any, int], Tuple[Any, str]]" = {}
#: Internalized name strings by (layer, address).  Every descriptor key, every
#: function name and every script name is such a string, shared by every map
#: and function that uses it, and each was decoded again for every user.
_NAME_CACHE: "Dict[Tuple[Any, int], Tuple[Any, str]]" = {}
#: Flattened ConsStrings by (layer, address, read limit) -> (text, cut short).
#: Every node of a rope is itself a string the scans list, and each was
#: flattened from scratch, so a chain of n nodes cost about n*n/2 reads: on
#: the YouTube tab's renderer (109,775 ropes, a median of 2,727 nodes under
#: each) V8Strings ran out of 40 minutes (X-11).  With the text of a rope
#: already read reused, each node is read once.  Bounded by characters held.
_CONS_TEXT_CACHE: "collections.OrderedDict[Tuple[Any, int, int], Tuple[str, bool]]" = collections.OrderedDict()
_CONS_TEXT_CACHE_CHARS = [0]
CONS_TEXT_CACHE_MAX_CHARS = 64 << 20
#: Maps have agreed on the probed DescriptorArray header this many times
#: before the probe is skipped for the rest of the process.
DESCRIPTOR_HEADER_LATCH_VOTES = 3
#: Dictionaries have agreed on a details-confirmed layout this many times
#: before the full search is skipped for the rest of the process.
DICTIONARY_LAYOUT_LATCH_VOTES = 3

#: Dictionary address -> its detected (entry offset, stride).  The detector
#: scores ~30 candidate layouts, each walking up to DICTIONARY_PROBE_SLOTS
#: slots and decoding a string per slot, so repeating it per map is the
#: dominant cost of a scan.
_DICT_LAYOUT_CACHE: "Dict[Tuple[Any, int], Tuple[Any, Any]]" = {}


def clear_map_cache() -> None:
    """Drop memoized Map parses.  Call when switching process layers."""
    _MAP_CACHE.clear()
    _PROTO_CTOR_CACHE.clear()
    _DEBUG_NAME_CACHE.clear()
    _TO_STRING_TAG_CACHE.clear()
    _DICT_LAYOUT_CACHE.clear()


# ===========================================================================
# Per-dump V8 ABI
# ===========================================================================
class V8ABI:
    """Version-dependent facts about the V8 build a dump came from.

    ``V8Profile`` derives every offset from the tagged-pointer size, which is
    only half of what decides a layout: the same tagged size occurs in builds
    whose field order, bitfield positions and instance-type numbering differ.
    The most consequential example is the string/non-string boundary.  V8 8.4
    reserves six bits of the instance type for strings
    (``kIsNotStringMask = ~((1 << 6) - 1)``), so ``FIRST_NONSTRING_TYPE`` is
    ``0x40`` and ``ODDBALL_TYPE`` is ``0x43``; a later version added
    ``kSharedStringTag`` as bit 6, moving the boundary to ``0x80`` and the
    oddball to ``0x83``.  Hardcoding either set silently misreads the other:
    with the modern values, every 8.4 Symbol, HeapNumber, Oddball, Map,
    FixedArray and Context passes ``is_string`` and gets decoded as text.

    So these values are *detected per dump* rather than assumed.  Every field
    starts at the value the plugin used historically, which means a profile
    that never runs detection behaves exactly as before; detection only moves
    a field when the heap provides evidence.

    The values are grouped by when they can be established:

    ``A`` from the meta map alone, before any other object is parsed;
    ``B`` from a census of raw map bytes, before the maps are parsed;
    ``C`` lazily, latched the first time a relevant object is decoded.
    """

    def __init__(self, tagged_size: int):
        t = self.tagged_size = tagged_size
        self.compressed = tagged_size == 4

        # -- A: instance-type numbering ---------------------------------
        #: "v8_8x" | "modern" | None.  Set from the oddball type, and used as
        #: the fallback for any later detector that finds no evidence.
        self.era_prior: Optional[str] = None
        self.first_nonstring_type = FIRST_NONSTRING_TYPE
        self.symbol_type = SYMBOL_TYPE
        self.oddball_type = ODDBALL_TYPE
        #: Torque numbers the four non-string primitives consecutively, ending
        #: at the pinned ODDBALL_TYPE, and orders unconstrained siblings
        #: alphabetically -- so BigInt precedes HeapNumber.  Confirmed on V8
        #: 8.4 (0x40/0x41/0x42/0x43) and 12.4 (0x80/0x81/0x82/0x83).  Both are
        #: re-checked against the maps themselves before use, because an
        #: alphabetical tiebreak is a weak thing to decode a float on.
        self.bigint_type = ODDBALL_TYPE - 2
        self.heap_number_type = ODDBALL_TYPE - 1
        #: Set once the two have been checked against a real map.
        self.number_types_confirmed = False
        #: The meta map's own instance type, i.e. MAP_TYPE for this dump.
        self.map_type: Optional[int] = None
        #: Oddball: `to_number_raw` (float64) at `t`, then `to_string`.
        self.oddball_to_string_off = t + 8
        #: The map of V8's hole objects once one has been recognised (the
        #: separate Hole type of V8 11.5+), and every hole address seen so
        #: far, whichever way it was recognised.  See :func:`is_hole`.
        self.hole_map: Optional[int] = None
        self.hole_addrs: Set[int] = set()

        # -- B: map bitfields and array lengths --------------------------
        #: MapBitFields2.elements_kind.  V8 8.x has an unused bit before it
        #: (shift 3, width 5); later versions widened it to 6 bits at shift 2.
        self.elements_kind_shift = 2
        self.elements_kind_width = 6
        #: PropertyDetails.  `kind` is bit 0 and the field index is at bit 19
        #: in every version considered; only `location` moved (8.4: bit 1,
        #: where later versions put the top of `attributes`).
        self.property_location_shift = 5
        self.property_field_index_shift = 19
        self.property_field_index_mask = 0x3FF
        #: V8 15.1 replaced FieldIndexField (the property's index, 10 bits)
        #: with OffsetInWordsField (11 bits) and InObjectField (bit 30): the
        #: slot's offset in words from the object, or from the PropertyArray
        #: (whose first element is word 2), and which of the two it is in.
        #: Read as an index, a spilled `constructor` (offset 2, out of
        #: object) named every FastBuffer map on Electron 45 after the third
        #: spilled method, readBigUInt64BE.  Measured by the census from the
        #: in-object bit, which the index form never sets.
        self.property_field_offsets = False
        #: MapBitFields1.  V8 15.1 dropped `has_non_instance_prototype` and
        #: `has_prototype_slot`, shifting `is_callable` to bit 0.
        self.bf1_callable_shift = 1
        self.bf1_ctor_shift = 6
        self.bf1_has_proto_slot_shift: Optional[int] = 7
        #: FixedArrayBase.length is a Smi up to V8 13.7 and a raw uint32 in
        #: 15.1 (followed by padding when tagged values are 8 bytes).
        #:
        #: Measured by _detect_fixed_array_length from the EnumCache keys
        #: arrays the maps' descriptors point at -- real FixedArrays whose
        #: entries are all strings, so the count of strings says what the
        #: length word must read.  An earlier detector sampled the
        #: DescriptorArray itself, which is not a FixedArray (at +tagged_size
        #: it holds four packed uint16 counts), and concluded "uint32" on a
        #: V8 8.4 image where the field is a Smi.  The default is right for
        #: 8.4, 12.4 and 13.7; the detector is what makes 15.1 right.
        self.fixed_array_length_is_smi = True
        self.fixed_array_length_votes: Dict[bool, int] = {}
        #: V8 8.0 and earlier, uncompressed: Map carries a ``layout_descriptor``
        #: word after ``instance_descriptors`` (the unboxed-double-fields
        #: build), so the Map is ten words and an in-object field whose
        #: PropertyDetails representation is Double holds a raw float64
        #: rather than a HeapNumber pointer.  Set from the meta map's own
        #: instance size; V8 8.4 (Node 14) is already nine words and boxes
        #: its doubles, so this is off there.
        self.map_layout_descriptor = False
        #: The meta map's instance size is kVariableSizeSentinel (0), not
        #: Map::kSize: V8 14 and later.
        self.meta_map_variable_size = False

        # -- DescriptorArray header -------------------------------------
        # 8.4-13.6: map, two u16 counts, u32, enum_cache       -> 24 / 16.
        # 14.6+ inserts `flags` (and padding when uncompressed) -> 32 / 20.
        # The default is the older value; the probe moves it one word on
        # (it used to compute the newer one while its comment said this,
        # F28).
        self.descriptor_entries_off = t + _align_up(8 + 4, t)
        #: Latched once DESCRIPTOR_HEADER_LATCH_VOTES maps have agreed on the
        #: probed header; after that the probe is skipped.
        self.descriptor_header_latched = False
        self.descriptor_header_votes: Dict[int, int] = {}
        #: The ``(entry start, stride)`` of a NameDictionary on this build, in
        #: bytes, once DICTIONARY_LAYOUT_LATCH_VOTES dictionaries have agreed
        #: with the Smi details column confirming it.
        self.dictionary_layout: Optional[Tuple[int, int]] = None
        self.dictionary_layout_votes: Dict[Tuple[int, int], int] = {}

        # -- C: lazily latched -------------------------------------------
        #: DICTIONARY_ELEMENTS is 12 before SHARED_ARRAY_ELEMENTS was
        #: inserted and 13 after.  That change is not tied to the string
        #: boundary, so neither the era nor the elements-kind width settles
        #: it; a candidate is only accepted once a backing store is confirmed
        #: to be a NumberDictionary.
        self.dictionary_elements_candidates = frozenset((12, 13))
        self.dictionary_elements_kind: Optional[int] = None
        #: SharedFunctionInfo: `name_or_scope_info` is field 2 in 8.4 and
        #: field 3 once `trusted_function_data` was inserted; `script`
        #: follows two tagged words later in both.
        self.sfi_name_off = 2 * t
        self.sfi_script_off = 4 * t
        #: False once `function_data` is a 4-byte trusted-pointer handle
        #: rather than a tagged field (the UncompiledData source path then
        #: cannot be followed).
        #: Chosen by read_function_sfi's scoring; a property of the build.
        self.jsfunction_sfi_off_detected = 0
        #: Evidence behind the two offsets above, one tally per candidate.
        #: Each is a property of the build, so a single object's say-so used
        #: to be enough to switch -- and on a Node 22 image the two candidates
        #: swapped back and forth for the whole run, one stray hit at a time.
        #: Now the offset with the most decisive confirmations wins, and a
        #: lone dissenter cannot unseat it.
        self.sfi_layout_votes: Dict[int, int] = {}
        self.jsfunction_sfi_votes: Dict[int, int] = {}
        #: ScopeInfo header: one tagged word (the map) before ``flags`` since
        #: V8 9, two on the FixedArray-derived layout before it (map, length).
        #: None until enough ScopeInfos have decoded under one form.
        self.scope_info_header_words: Optional[int] = None
        self.scope_info_form_votes: Dict[int, int] = {}
        #: Where a ScopeInfo keeps its position pair: in the tail after the
        #: locals (to 12.4) or ahead of them (12.9+).  None until latched.
        self.scope_info_positions_first: Optional[bool] = None
        self.scope_info_placement_votes: Dict[bool, int] = {}
        #: ScopeInfo.flags: a Smi to 12.4 (``SmiTagged<ScopeFlags>``), a raw
        #: uint32 from 12.9 (``flags: ScopeFlags``, then padding when tagged
        #: values are 8 bytes).  None until flags words that cannot be Smis
        #: have latched the raw form; until then a Smi-shaped word is read
        #: as a Smi.  See :func:`_scope_info_flags`.
        self.scope_info_flags_raw: Optional[bool] = None
        self.scope_info_flags_votes: Dict[bool, int] = {}
        #: FUNCTION_SCOPE's number, which says how ScopeType is numbered: 2
        #: to 12.x, 4 on 13.7, 5 on 15.1.  Voted on by the ScopeInfos that
        #: SharedFunctionInfos hold; see :func:`note_function_scope_type`.
        self.function_scope_type: Optional[int] = None
        self.function_scope_type_votes: Dict[int, int] = {}
        #: The JSArrayBuffer layout a buffer met on its own settled, before
        #: any view confirmed the whole model; see detect_arraybuffer_model.
        self.arraybuffer_model: Optional[str] = None
        #: "A" (8.x), "B" (resizable ArrayBuffer added), "D" (detach key
        #: added, 12.x), "C" (embedder slot too, 13+).  None until an
        #: instance validates one.
        self.buffer_model: Optional[str] = None
        #: Where JSArrayBufferView keeps its uint32 bit_field: absent
        #: ("plain", 8.x), after byte_length ("flags_after", 9-12.x) or
        #: before byte_offset ("flags_before", 13+).  None until latched with
        #: the buffer model; read as "plain".
        self.view_layout: Optional[str] = None
        #: Tri-state; None means "assume compression implies a sandbox".
        self.external_pointers_are_handles: Optional[bool] = None
        #: JSDate.value: a tagged Number (to 12.4) or an inline float64
        #: (12.9 and later: js-objects.tq; the Node 23 capture, P5-11).  None until a Date settles it; see read_date.
        self.date_value_is_tagged: Optional[bool] = None
        #: Buffer sizes and data pointers are sandbox-encoded: sizes are
        #: ``BoundedSize`` (``value << 29``), pointers ``SandboxedPointer``
        #: (the offset from the sandbox base, ``<< 24``; the pointer cage
        #: starts the sandbox, so the base is the cage base).  The backing
        #: store is *not* an external-pointer-table handle -- only the
        #: ArrayBuffer's ``extension`` is -- so the bytes are reachable.
        #: None until a TypedArray confirms a layout; see detect_buffer_model.
        self.buffer_sandboxed: Optional[bool] = None
        self._apply_buffer_model(None)

        # -- known-version mode (--layout-table), off by default -----------
        #: The column of a layout table this ABI was seeded from ("12.4"),
        #: or None when every value is this heap's own (the default).
        self.table_version: Optional[str] = None
        #: Why no column was applied, when the analyst asked for one.
        self.table_status: Optional[str] = None
        #: Whether V8 names a class by the ``name`` the program stored on its
        #: constructor (V8 14.2 and later) or by the source name (up to
        #: 14.1); None until a constructor with such a stored name is met.
        #: See :func:`stored_name_names_class` (S7-30).
        self.stored_name_rule: Optional[bool] = None
        self.stored_name_evidence = ""
        #: Field -> value the table gave as a starting point; detectors still
        #: run and overwrite it.  See :meth:`apply_table`.
        self.table_seeds: Dict[str, Any] = {}
        #: Values for detectors that only run while their field is unset:
        #: never written to the field, only tried first or used as their
        #: fallback.  Keys: dictionary_layout, scope_info_positions_first,
        #: dictionary_elements_kind, buffer.
        self.table_hints: Dict[str, Any] = {}

    # ---------------- known-version mode ----------------
    #: Measured before the table is consulted (oddball chain, meta map): a
    #: column that disagrees on these describes another build, so nothing
    #: from it is used.
    TABLE_GATE_FIELDS = ("oddball_type", "first_nonstring_type", "heap_number_type", "map_type")

    def apply_table(self, column: Dict[str, int], version: str) -> str:
        """Seed this ABI from one column of a V8 layout table.

        The table is a hypothesis, not an authority.  Values the oddball
        chain and the meta map have already measured are compared, and any
        disagreement rejects the whole column.  Census-time values become the
        starting point and the era fallback, and the census detectors still
        overwrite them when they find evidence.  Lazy layouts whose detectors
        only run while unset are kept as hints, tried first, never latched.
        Returns a one-line status.
        """
        seeds, hints = layout_table_seeds(column, self.tagged_size)
        if column.get("TaggedSize") not in (None, self.tagged_size):
            self.table_status = (
                f"table {version}: rejected (tagged size {column.get('TaggedSize')}, "
                f"heap {self.tagged_size})"
            )
            return self.table_status
        clashes = [
            f"{name} {hex(seeds[name])} vs heap {hex(getattr(self, name))}"
            for name in self.TABLE_GATE_FIELDS
            if name in seeds and getattr(self, name) is not None and getattr(self, name) != seeds[name]
        ]
        if clashes:
            self.table_status = f"table {version}: rejected ({'; '.join(clashes)})"
            return self.table_status
        for name, value in seeds.items():
            if name not in self.TABLE_GATE_FIELDS:
                setattr(self, name, value)
        self.table_seeds = dict(seeds)
        self.table_hints = dict(hints)
        self.table_version = version
        self.table_status = None
        return f"table {version}: {len(seeds)} values seeded, {len(hints)} hints"

    def table_verdict(self) -> Tuple[int, List[Tuple[str, Any, Any]]]:
        """``(values compared, [(field, table, now)])`` for every seed or
        hint whose current value differs from the table's -- i.e. what the
        detectors measured otherwise since the column was applied.  A lazy
        hint counts only once its detector has latched a value."""
        if not self.table_version:
            return 0, []
        compared, overrides = 0, []
        for name, value in self.table_seeds.items():
            compared += 1
            now = getattr(self, name)
            if now != value:
                overrides.append((name, value, now))
        latched = {
            "dictionary_layout": self.dictionary_layout,
            "scope_info_positions_first": self.scope_info_positions_first,
            "dictionary_elements_kind": self.dictionary_elements_kind,
            "buffer": (self.buffer_model, self.view_layout or "plain") if self.buffer_model else None,
        }
        for name, value in self.table_hints.items():
            now = latched.get(name)
            if now is None:
                continue
            compared += 1
            if isinstance(value, (tuple, list)):
                differs = tuple(now) != tuple(value)
            else:
                differs = now != value
            if differs:
                overrides.append((name, value, now))
        return compared, overrides

    def table_cell(self) -> str:
        """V8Info's Layout cell: where this ABI's values came from."""
        if self.table_status:
            return self.table_status
        if not self.table_version:
            return "detected"
        compared, overrides = self.table_verdict()
        text = f"table {self.table_version}: {compared} compared, {len(overrides)} overridden"
        if overrides:
            text += " (" + ", ".join(
                f"{name} {_fmt_layout_value(was)}->{_fmt_layout_value(now)}"
                for name, was, now in overrides[:3]
            ) + (", ..." if len(overrides) > 3 else "") + ")"
        return text

    def buffer_layout_for(self, column: Dict[str, int]) -> Optional[Tuple[str, str]]:
        """The ``(buffer model, view layout)`` whose offsets equal a table
        column's JSArrayBuffer / JSArrayBufferView / JSTypedArray offsets,
        or None unless exactly one does.  Unsandboxed models only: the
        tables come from Node's builds."""
        want = {
            "ab_len": column.get("JSArrayBuffer.byte_length"),
            "ab_backing": column.get("JSArrayBuffer.backing_store"),
            "byte_offset": column.get("JSArrayBufferView.byte_offset"),
            "byte_length": column.get("JSArrayBufferView.byte_length"),
            "length": column.get("JSTypedArray.length"),
            "external": column.get("JSTypedArray.external_pointer"),
        }
        if want["ab_len"] is None or want["ab_backing"] is None or want["byte_offset"] is None:
            return None
        fits = []
        for model in ("A", "B", "D", "C"):
            ab_len, ab_backing = self.arraybuffer_offsets(model)
            for layout in self.VIEW_LAYOUTS:
                v = self.view_offsets(model, layout, sandboxed=False)
                have = {"ab_len": ab_len, "ab_backing": ab_backing, **v}
                if all(want[k] is None or have[k] == want[k] for k in want):
                    fits.append((model, layout))
        return fits[0] if len(fits) == 1 else None

    # ---------------- buffer layouts ----------------
    #: How JSArrayBuffer lays out its uintptr block, by era.  Offsets are from
    #: the end of the JSObject header; None means the field does not exist.
    #:
    #: A  V8 ~8.x:    byte_length, backing_store, [extension], bit_field
    #: B  V8 ~9-11.x: byte_length, max_byte_length, backing_store
    #:               (resizable ArrayBuffers added max_byte_length)
    #: D  V8 12.x:    a detach key precedes the block (measured on Node
    #:               22.23 / V8 12.4)
    #: C  V8 13+:     an embedder slot and detach key precede the block
    #: E  V8 15.x with the sandbox (Electron 45 / V8 15.6, measured): the
    #:               4-byte ``cpp_heap_wrappable`` handle and the detach key
    #:               precede a block that is *not* 8-aligned (byte_length at
    #:               +20 under compression), and its values are encoded --
    #:               see :attr:`buffer_sandboxed`
    #:
    #: Getting this wrong is not a failed read: on model A, offset +16 is the
    #: `extension` pointer, which is mapped and passes every sanity check, so
    #: the plugin cheerfully dumps V8's own bookkeeping struct as the buffer's
    #: contents.
    BUFFER_MODELS = {
        "A": {"len": 0, "max": None, "backing": 8, "view_shift": 0},
        "B": {"len": 0, "max": 8, "backing": 16, "view_shift": 0},
        "C": {"len": 16, "max": 24, "backing": 32, "view_shift": 8},
        "D": {"len": 8, "max": 16, "backing": 24, "view_shift": 0},
        "E": {"len": 8, "max": 16, "backing": 24, "view_shift": 4, "aligned": False},
    }

    #: Where JSArrayBufferView's uint32 bit_field (padded to a word when
    #: tagged values are 8 bytes) sits.  It arrived with resizable buffers
    #: after ``byte_length`` and later moved ahead of ``byte_offset``; 8.x
    #: has none.  Measured on 12.4: ``buffer, byte_offset, byte_length,
    #: bit_field, length, external_pointer, base_pointer``.
    VIEW_LAYOUTS = ("plain", "flags_after", "flags_before")

    #: Used until an instance proves otherwise.  This is what the plugin
    #: assumed before detection existed, so behaviour is unchanged by default.
    DEFAULT_BUFFER_MODEL = "B"

    def view_offsets(
        self, model: Optional[str], view_layout: Optional[str], sandboxed: Optional[bool] = None
    ) -> Dict[str, int]:
        """The JSArrayBufferView / JSTypedArray / JSDataView field offsets
        for one buffer model and view layout, without applying them.

        A sandboxed ``external_pointer`` is a full 8-byte SandboxedPointer
        even under compression, so ``base_pointer`` follows it at +8."""
        t, uintptr = self.tagged_size, 8
        if sandboxed is None:
            sandboxed = bool(self.buffer_sandboxed)
        ext_ptr = 8 if sandboxed or not self.compressed else 4
        spec = self.BUFFER_MODELS[model or self.DEFAULT_BUFFER_MODEL]
        header = 3 * t
        # The historical offsets were computed from an unaligned 3*t header.
        # Keep that until a model is actually confirmed, so nothing shifts
        # under a build we have not measured.
        base = header if model is None else self._block_base(spec)
        view = base + spec["view_shift"]
        pre = t if view_layout == "flags_before" else 0
        mid = t if view_layout == "flags_after" else 0
        external = view + t + pre + 3 * uintptr + mid
        return {
            "buffer": header + spec["view_shift"],
            "byte_offset": view + t + pre,
            "byte_length": view + t + pre + uintptr,
            "length": view + t + pre + 2 * uintptr + mid,
            "external": external,
            "base": external + ext_ptr,
            # JSDataView shares the view header, then `data_pointer`.
            "data_pointer": view + t + pre + 2 * uintptr + mid,
        }

    def _block_base(self, spec) -> int:
        """Where a confirmed model's uintptr block is counted from: the
        JSObject header rounded up to 8, except on model E, which is not."""
        header = 3 * self.tagged_size
        return _align_up(header, 8) if spec.get("aligned", True) else header

    def _apply_buffer_model(
        self,
        model: Optional[str],
        view_layout: Optional[str] = None,
        sandboxed: Optional[bool] = None,
    ) -> None:
        """Set the JSArrayBuffer/JSTypedArray/JSDataView offsets.

        Sizes and off-heap addresses in these objects are ``uintptr``: 8 bytes
        on x64 whatever the tagged size is, so unlike the tagged fields they do
        not scale with ``t`` -- and the block is 8-aligned, which matters when
        the 3-word JSObject header is only 12 bytes under compression.
        """
        t, uintptr = self.tagged_size, 8
        spec = self.BUFFER_MODELS[model or self.DEFAULT_BUFFER_MODEL]
        self.buffer_model = model
        self.view_layout = view_layout
        if sandboxed is not None:
            self.buffer_sandboxed = sandboxed

        header = 3 * t
        base = header if model is None else self._block_base(spec)

        self.arraybuffer_byte_length_off = base + spec["len"]
        self.arraybuffer_max_byte_length_off = (
            base + spec["max"] if spec["max"] is not None else base + uintptr
        )
        self.arraybuffer_backing_store_off = base + spec["backing"]

        # JSArrayBufferView: buffer (tagged), byte_offset, byte_length, and
        # a bit_field before or after the two; JSTypedArray then adds
        # length, external_pointer, base_pointer.
        offs = self.view_offsets(model, view_layout)
        self.typedarray_buffer_off = offs["buffer"]
        self.typedarray_byte_offset_off = offs["byte_offset"]
        self.typedarray_byte_length_off = offs["byte_length"]
        self.typedarray_length_off = offs["length"]
        self.typedarray_external_pointer_off = offs["external"]
        self.typedarray_base_pointer_off = offs["base"]
        self.dataview_data_pointer_off = offs["data_pointer"]

    def arraybuffer_offsets(self, model: str):
        """(byte_length, backing_store) offsets for one model, without applying it."""
        spec = self.BUFFER_MODELS[model]
        base = self._block_base(spec)
        return base + spec["len"], base + spec["backing"]

    # ---------------- instance-type predicates ----------------
    def is_string(self, instance_type: int) -> bool:
        return 0 <= instance_type < self.first_nonstring_type

    def is_symbol(self, instance_type: int) -> bool:
        return instance_type == self.symbol_type

    def is_oddball(self, instance_type: int) -> bool:
        return instance_type == self.oddball_type

    def is_heap_number(self, instance_type: int) -> bool:
        return instance_type == self.heap_number_type

    def is_bigint(self, instance_type: int) -> bool:
        return instance_type == self.bigint_type

    def is_name(self, instance_type: int) -> bool:
        """A Name is a String or a Symbol -- the two things that key a property."""
        return self.is_string(instance_type) or self.is_symbol(instance_type)

    # ---------------- decoded bitfields ----------------
    def elements_kind(self, bit_field2: int) -> int:
        mask = (1 << self.elements_kind_width) - 1
        return (bit_field2 >> self.elements_kind_shift) & mask

    @staticmethod
    def details_kind(details: int) -> int:
        """0 = data, 1 = accessor.  Bit 0 in every version."""
        return details & 0x1

    def details_is_descriptor(self, details: int) -> bool:
        """True when the value lives in the descriptor, not in a field slot."""
        return bool((details >> self.property_location_shift) & 0x1)

    @staticmethod
    def details_pointer(details: int) -> int:
        """``DescriptorPointer`` -- bits 9-18, in every version considered.

        Not the entry's own index: ``DescriptorArray::Append`` writes into
        entry *i* the index of the descriptor that sorts *i*-th, so the values
        form a permutation of ``[0, number_of_descriptors)``.  That makes them
        a bound-and-distinctness check rather than an equality one.
        """
        return (details >> 9) & 0x3FF

    def details_field_index(
        self, details: int, inobject_start: int = 0, inobject_count: int = 0
    ) -> int:
        """The property index of this data field -- in-object slots first,
        then the PropertyArray -- as V8's FieldIndex::ForDetails reads it.

        On the 15.1 form that index is derived from the offset: in-object
        it is counted from the map's first in-object slot
        (``inobject_start``, in words), and out of object it follows the
        ``inobject_count`` in-object ones.
        """
        if not self.property_field_offsets:
            return (
                details >> self.property_field_index_shift
            ) & self.property_field_index_mask
        offset = (details >> self.property_field_index_shift) & PROPERTY_OFFSET_IN_WORDS_MASK
        if (details >> PROPERTY_IN_OBJECT_BIT) & 1:
            return offset - inobject_start
        return inobject_count + offset - PROPERTY_ARRAY_FIRST_OFFSET_WORDS

    # ---------------- reporting ----------------
    def snapshot(self) -> Dict[str, Any]:
        """The detected values, as JSON-able scalars, for the census cache.

        Vote tallies are left out: once a value is latched the tally has
        done its job, and a restored ABI must not be moved by stale votes.
        """
        out = {}
        for name, value in self.__dict__.items():
            if name.endswith("_votes"):
                continue
            if isinstance(value, (bool, int, float, str)) or value is None:
                out[name] = value
            elif isinstance(value, tuple):
                out[name] = list(value)
            elif name == "hole_addrs":
                out[name] = sorted(value)
            elif isinstance(value, frozenset):
                out[name] = sorted(value)
        return out

    def restore(self, values: Dict[str, Any]) -> None:
        """Apply a :meth:`snapshot`; unknown names are ignored."""
        for name, value in values.items():
            if name not in self.__dict__:
                continue
            current = self.__dict__[name]
            if name == "hole_addrs":
                self.hole_addrs = set(value)
            elif isinstance(current, tuple) or (
                current is None and isinstance(value, list)
            ):
                setattr(self, name, tuple(value) if value is not None else None)
            elif isinstance(current, frozenset):
                setattr(self, name, frozenset(value))
            else:
                setattr(self, name, value)

    def describe(self, compressed: Optional[bool] = None) -> str:
        """One line of every detected value, for the log.

        ``ext`` is tri-state: latched handles, latched raw, or not yet
        measured -- in which case the value in force is the pointer model's
        (compressed builds are assumed sandboxed), and printing ``raw`` for
        an unmeasured compressed build described the opposite of what every
        buffer reader was about to do.  Pass the profile's ``compressed`` to
        have the effective value shown, marked as assumed.
        """
        if self.external_pointers_are_handles is None:
            if compressed is None:
                ext = "?"
            else:
                ext = f"{'handles' if compressed else 'raw'} (assumed)"
        else:
            ext = "handles" if self.external_pointers_are_handles else "raw"
        return (
            f"era={self.era_prior or 'unknown'} "
            f"oddball={hex(self.oddball_type)} "
            f"first_nonstring={hex(self.first_nonstring_type)} "
            f"map_type={hex(self.map_type) if self.map_type is not None else '?'} "
            f"ek=shift{self.elements_kind_shift}/w{self.elements_kind_width} "
            f"loc=bit{self.property_location_shift} "
            f"{'pd=offsets ' if self.property_field_offsets else ''}"
            f"bf1=callable{self.bf1_callable_shift} "
            f"fal={'smi' if self.fixed_array_length_is_smi else 'u32'} "
            f"{'map=10w ' if self.map_layout_descriptor else ''}"
            f"hdr={self.descriptor_entries_off} "
            f"sfi={self.sfi_name_off}/{self.sfi_script_off} "
            f"si={self.scope_info_header_words or '?'}"
            f"{'' if self.scope_info_positions_first is None else ('/pos-first' if self.scope_info_positions_first else '/pos-tail')}"
            f"{'/flags-u32' if self.scope_info_flags_raw else ''} "
            f"buf={self.buffer_model or 'default'}"
            f"{'/' + self.view_layout if self.view_layout else ''} "
            f"ext={ext}"
            f"{' table=' + self.table_version if self.table_version else ''}"
        )


# ---------------------------------------------------------------------------
# Known-version mode: a V8 layout table as the starting hypothesis
# ---------------------------------------------------------------------------
#: A V8 version string as embedders stamp it: "12.4.254.21-node.22",
#: "15.6.75.19-electron.0".  Chromium's own builds carry no suffix, and the
#: tables hold Node's builds only, so a browser heap finds no column anyway.
V8_VERSION_RE = re.compile(rb"(?<![\d.])(\d{1,2}\.\d{1,2}\.\d{1,4}\.\d{1,4})-(?:node|electron)\.\d{1,4}")

_V8_VERSION_YARA = r"""
rule v8_version_string {
    strings:
        $v = /[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,4}\.[0-9]{1,4}-(node|electron)\.[0-9]{1,4}/
    condition:
        $v
}
"""
_V8_VERSION_RULES = None

#: Hits read before the tally is taken.  The string sits in the binary's
#: read-only data and in the heap's process.versions; a few dozen copies
#: settle it, and stopping early keeps the scan short.
V8_VERSION_SCAN_HITS = 64


def find_v8_version_string(proc_layer, max_hits: int = V8_VERSION_SCAN_HITS, accept=None):
    """``(V8 version, hits)`` from the version strings in a process, or
    ``(None, 0)``.  One YARA pass, no census; the most frequent wins.
    ``accept(address)``, when given, says which hits count: a program can
    write a version string into its own heap as often as it likes (S8-21)."""
    global _V8_VERSION_RULES
    if _V8_VERSION_RULES is None:
        _V8_VERSION_RULES = yara.compile(source=_V8_VERSION_YARA)
    tally: Dict[str, int] = {}
    hits = 0
    for address, _rule, _ident, _off in scan_process_for_yara(proc_layer, [_V8_VERSION_RULES]):
        try:
            data = proc_layer.read(max(address - 1, 0), 40, pad=True)
        except Exception:
            continue
        match = V8_VERSION_RE.search(data)
        if not match:
            continue
        if accept is not None and not accept(address):
            continue
        version = match.group(1).decode("ascii")
        tally[version] = tally.get(version, 0) + 1
        hits += 1
        if hits >= max_hits:
            break
    if not tally:
        return None, 0
    version = max(tally, key=lambda v: (tally[v], v))
    if len(tally) > 1:
        vollog.info(f"V8 version strings in the process: {tally}; using {version}")
    return version, tally[version]


def short_v8_version(version: str) -> str:
    """"12.4.254.21-node.22" -> "12.4", the key of a layout table column."""
    return ".".join(str(version).split("-")[0].split(".")[:2])


def _fmt_layout_value(value) -> str:
    if isinstance(value, bool) or value is None:
        return str(value)
    if isinstance(value, int):
        return str(value)
    if isinstance(value, (tuple, list)):
        return "/".join(_fmt_layout_value(v) for v in value)
    return str(value)


def layout_table_seeds(column: Dict[str, int], tagged_size: int):
    """``(seeds, hints)`` for :meth:`V8ABI.apply_table` from one column of
    ``samples/layouts/v8-layouts.json``, whose rows are named after V8's
    ``v8dbg_*`` constants (one name for a constant in every version).  A row
    the column lacks gives no value: the detectors then decide as they do
    without a table."""
    t = tagged_size
    g = column.get
    seeds: Dict[str, Any] = {}
    hints: Dict[str, Any] = {}

    def put(target, name, value):
        if value is not None:
            target[name] = value

    put(seeds, "oddball_type", g("ODDBALL_TYPE"))
    put(seeds, "first_nonstring_type", g("FirstNonstringType"))
    put(seeds, "heap_number_type", g("HEAP_NUMBER_TYPE"))
    put(seeds, "map_type", g("MAP_TYPE"))
    put(seeds, "elements_kind_shift", g("bit_field2_elements_kind_shift"))
    mask = g("bit_field2_elements_kind_mask")
    put(seeds, "elements_kind_width", bin(mask).count("1") if mask else None)
    put(seeds, "property_location_shift", g("prop_location_shift"))
    shift = g("prop_index_shift")
    put(seeds, "property_field_index_shift", shift)
    index_mask = g("prop_index_mask")
    if index_mask is not None and shift is not None:
        seeds["property_field_index_mask"] = index_mask >> shift
    put(seeds, "descriptor_entries_off", g("DescriptorArray.header_size"))
    name_off = g("SharedFunctionInfo.name_or_scope_info")
    put(seeds, "sfi_name_off", name_off)
    script_off = g("SharedFunctionInfo.script")
    if script_off is None and name_off is not None:
        # Not exported before 12.4; `script` follows `name_or_scope_info`
        # two tagged words later in every version the plugin knows.
        script_off = name_off + 2 * t
    put(seeds, "sfi_script_off", script_off)
    put(seeds, "jsfunction_sfi_off_detected", g("JSFunction.shared"))

    parts = [g(k) for k in ("FixedArray.data", "namedictionary_prefix_start_index",
                            "namedictionaryshape_prefix_size", "namedictionaryshape_entry_size")]
    if None not in parts:
        data, start_index, prefix, entry = parts
        hints["dictionary_layout"] = (data + (start_index + prefix) * t, entry * t)
    put(hints, "dictionary_elements_kind", g("elements_dictionary_elements"))
    first_vars = g("scopeinfo_idx_first_vars")
    if first_vars is not None:
        # The position pair moved ahead of the locals in 12.9, which is
        # where V8's own index of the first variable moved from 3 to 5.
        hints["scope_info_positions_first"] = first_vars > 3
    layout = V8ABI(t).buffer_layout_for(column)
    put(hints, "buffer", layout)
    return seeds, hints


class V8LayoutTable:
    """``samples/layouts/v8-layouts.json``: per V8 major.minor, the values of
    V8's postmortem constants, taken from Node's release binaries.
    Used only when the analyst passes ``--layout-table``."""

    def __init__(self, path: str, data: Dict[str, Any]):
        self.path = path
        self.rows: Dict[str, Dict[str, int]] = data["rows"]
        self.versions = [str(v["v8"]) for v in data.get("versions", [])]
        digest = hashlib.sha1(json.dumps(data, sort_keys=True).encode("utf-8")).hexdigest()
        self.digest = digest[:12]

    @classmethod
    def load(cls, path: str) -> "V8LayoutTable":
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, dict) or not isinstance(data.get("rows"), dict) or not data.get("versions"):
            raise ValueError(f"{path} is not a V8 layout table (no rows/versions)")
        return cls(path, data)

    def column(self, version: str) -> Optional[Dict[str, int]]:
        key = short_v8_version(version)
        if key not in self.versions:
            return None
        return {name: by_version[key] for name, by_version in self.rows.items() if key in by_version}


#: Historical values, used when nothing has been detected: a caller with no
#: profile and no scan behind it (single-object mode, library use, tests).
DEFAULT_ABI = V8ABI(DEFAULT_TAGGED_SIZE)

#: The ABI in force for the process being scanned.  Set by find_metamap, and
#: consulted by the helpers that receive an instance type but no profile.
ACTIVE_ABI: Optional[V8ABI] = None


def abi_for(profile=None) -> V8ABI:
    """The ABI to interpret a value with: the caller's, the active one, or defaults."""
    if profile is not None:
        abi = getattr(profile, "abi", None)
        if abi is not None:
            return abi
    if ACTIVE_ABI is not None:
        return ACTIVE_ABI
    return DEFAULT_ABI


def reset_process_state() -> None:
    """Drop everything learned from the previous process layer."""
    global ACTIVE_REGISTRY, ACTIVE_ABI
    clear_map_cache()
    _NAME_CACHE.clear()
    _CONS_TEXT_CACHE.clear()
    _CONS_TEXT_CACHE_CHARS[0] = 0
    _SCOPE_INFO_CACHE.clear()
    _SFI_INFO_CACHE.clear()
    _SCRIPT_SOURCE_CACHE.clear()
    _HIT_REJECTIONS.clear()
    _BUFFER_FAMILY_BY_TYPE.clear()
    _BUILTIN_BY_MAP.clear()
    _BUFFER_MODEL_TRIES.clear()
    _NOT_CONTEXT_META_MAPS.clear()
    ACTIVE_REGISTRY = None
    ACTIVE_ABI = None


def detect_instance_type_numbering(profile, proc_layer, meta_addr) -> bool:
    """Find this build's Oddball instance type, and the string boundary with it.

    The numbering is not ABI-locked: V8 8.4 reserves six bits of the instance
    type for strings, putting ``FIRST_NONSTRING_TYPE`` at ``0x40`` and
    ``ODDBALL_TYPE`` at ``0x43``; a later version added ``kSharedStringTag`` as
    bit 6 and moved them to ``0x80``/``0x83``.  Guessing wrong is not a near
    miss -- with the modern values every 8.4 Symbol, HeapNumber, Oddball, Map,
    FixedArray and Context satisfies ``is_string`` and gets decoded as text.

    So read it off the heap instead, following a chain that needs no instance
    type to walk (which is the point -- the types are what we are trying to
    learn)::

        meta map --prototype--> null --map--> Oddball map --prototype--> null

    ``null`` is an Oddball whose ``to_string`` is the four characters "null",
    which is the confirmation that the chain landed where it should.  Its map's
    instance type is then ``ODDBALL_TYPE`` by definition, and
    ``FIRST_NONSTRING_TYPE == SYMBOL_TYPE == ODDBALL_TYPE - 3`` holds in both
    eras (0x43-3 = 0x40; 0x83-3 = 0x80).

    Returns True when the ABI was updated.
    """
    p, abi = profile, profile.abi
    t = p.tagged_size
    try:
        # meta map -> null (FinalizePartialMap points every partial map's
        # prototype at the null oddball).
        null_addr = p.read_pointer(proc_layer, meta_addr + p.map_prototype_off)
        if not null_addr or not proc_layer.is_valid(null_addr, 6 * t):
            vollog.debug("ABI: the meta map's prototype is not readable")
            return False

        # null's map must itself be a Map, i.e. its map word is the meta map.
        null_map = p.read_pointer(proc_layer, null_addr)
        if not null_map or p.read_pointer(proc_layer, null_map) != meta_addr:
            vollog.debug("ABI: the null candidate's map is not a Map")
            return False

        # The Oddball map's own prototype is null again -- a closed loop a
        # wrong-model candidate does not reproduce by accident.
        if p.read_pointer(proc_layer, null_map + p.map_prototype_off) != null_addr:
            vollog.debug("ABI: the oddball map's prototype is not the null oddball")
            return False

        # Oddball: to_number_raw (float64) then to_string.  Read the string's
        # length and bytes directly -- is_string() is exactly what is unknown.
        to_string = p.read_pointer(proc_layer, null_addr + abi.oddball_to_string_off)
        if not to_string:
            vollog.debug("ABI: the null oddball has no to_string")
            return False
        if p.read_uint32(proc_layer, to_string + p.string_length_off) != 4:
            vollog.debug("ABI: the null oddball's to_string is not 4 characters")
            return False
        if not proc_layer.is_valid(to_string + p.string_data_off, 4):
            return False
        if proc_layer.read(to_string + p.string_data_off, 4, pad=True) != b"null":
            vollog.debug("ABI: the null oddball's to_string does not read 'null'")
            return False

        oddball_type = p.read_uint16(proc_layer, null_map + p.map_instance_type_off)
        # FIRST_NONSTRING_TYPE = oddball - 3 is where the string tag bits
        # end, so it is a power of two: 0x40 with six string bits, 0x80 with
        # seven.  Anything else is not an oddball type but a coincidence,
        # and "< 4" let any of them through to decide the string boundary.
        first_nonstring = oddball_type - 3
        if first_nonstring < 0x20 or first_nonstring & (first_nonstring - 1):
            vollog.debug(f"ABI: implausible oddball type {hex(oddball_type)}")
            return False

        abi.oddball_type = oddball_type
        abi.first_nonstring_type = abi.symbol_type = oddball_type - 3
        abi.bigint_type = oddball_type - 2
        abi.heap_number_type = oddball_type - 1
        abi.number_types_confirmed = False
        if oddball_type in (0x43, 0x83):
            abi.era_prior = "v8_8x" if oddball_type == 0x43 else "modern"
            if oddball_type == 0x43 and profile.compressed:
                # The old numbering is V8 8.x, older than the sandbox: an
                # external pointer is an address, not a table handle, and it
                # is packed after the 12-byte header.  Measured on a Chrome
                # renderer of that numbering (monero.vmem, PID 2012): the
                # ExternalString's resource at +12, its cached characters at
                # +20, both raw 64-bit pointers.  Taking compression for the
                # sandbox read every such script as "sandboxed handle,
                # pointer table not located" (S8-11).
                abi.external_pointers_are_handles = False
                profile.external_resource_off = profile.tagged_size + 8
                profile.external_resource_data_off = profile.tagged_size + 16
            # Provisional until the census measures them, and the only
            # values single-object mode (--address) ever gets: it skips the
            # census, so on an 8.x heap it read elements kinds at the modern
            # shift and decoded an array of strings as float64 (S1 on Node
            # 14: upstreams [6.8369e-312, ...]).
            _era_fallback(abi, "elements_kind", "before the census")
            _era_fallback(abi, "property_location", "before the census")
        else:
            # Still authoritative -- it is what this heap says -- but worth
            # saying out loud, since every later fallback keys off the era.
            vollog.warning(
                f"V8 ABI: unfamiliar oddball instance type {hex(oddball_type)}; "
                f"deriving the string boundary from it anyway"
            )
        return True
    except Exception as exc:
        vollog.debug(f"ABI: instance-type detection failed: {exc}")
        return False


#: How many candidate maps to sample when measuring bitfield layouts.
ABI_CENSUS_MAX_MAPS = 4000
#: Largest Map.instance_size (in words) a candidate may claim; a real Map
#: never exceeds a few dozen words, so beyond this the bytes are not a Map.
CENSUS_MAX_INSTANCE_WORDS = 64


def _map_bytes_plausible(profile, proc_layer, addr) -> bool:
    """Cheap pre-filter for a map candidate: a readable int block with an
    instance type below the ceiling and an instance size a Map could have."""
    p = profile
    if not proc_layer.is_valid(addr + p.map_int1_off, 8):
        return False
    instance_type = p.read_uint16(proc_layer, addr + p.map_instance_type_off)
    if instance_type >= INSTANCE_TYPE_CEILING:
        return False
    size = p.read_uint32(proc_layer, addr + p.map_int1_off) & 0xFF
    return 0 < size <= CENSUS_MAX_INSTANCE_WORDS


def census_sample(profile, proc_layer, addresses):
    """The candidates the ABI detectors measure: spread across the heap, and
    pre-filtered on the cheap checks.

    The sample used to be the lowest ``ABI_CENSUS_MAX_MAPS`` addresses,
    which on every heap is the read-only and old space -- the built-in and
    internal maps -- while the JS-object maps the detectors are really
    about come later.  A stride across the whole list reaches every region.
    Unvalidated hits also went into the census; a word that merely matched
    the meta-map bytes is filtered out here before any detector reads it.
    """
    if not addresses:
        return []
    stride = max(1, len(addresses) // ABI_CENSUS_MAX_MAPS)
    sample = []
    for addr in addresses[::stride]:
        if _map_bytes_plausible(profile, proc_layer, addr):
            sample.append(addr)
        if len(sample) >= ABI_CENSUS_MAX_MAPS:
            break
    return sample
#: How many descriptor entries to read per sampled map.
ABI_CENSUS_MAX_ENTRIES = 8


def _descriptor_header_candidates(profile):
    """Where a DescriptorArray's first entry may stand, likeliest first: the
    offset in force, then one and two words either side of it.  Once enough
    maps have agreed (``descriptor_header_latched``) only that offset."""
    p = profile
    t = p.tagged_size
    base = p.abi.descriptor_entries_off
    if p.abi.descriptor_header_latched:
        return [base]
    candidates = []
    for delta in (0, -t, -2 * t, t, 2 * t):
        cand = base + delta
        if cand >= t and cand not in candidates:
            candidates.append(cand)
    return candidates


def _raw_descriptor_details(profile, proc_layer, arr_start, num):
    """Yield the PropertyDetails Smis of a DescriptorArray, header and all.

    Used before any Map has been parsed, so it cannot lean on ``V8Map``.  The
    header size is itself version-dependent, so each candidate is tried until
    one puts real Name objects in the key slots and Smis whose
    ``DescriptorPointer`` fits the array in the details slots -- the same
    invariant ``V8Map._detect_descriptor_header`` uses.

    The candidates used to be the default offset and the word before it.
    VS Code 1.146 (Electron 43, V8 15.0.245.31) has the newer header -- the
    entries one word *after* the default -- with the older Map bitfields, so
    nothing had moved the default yet when the census ran: no candidate held,
    the census sampled "0 data descriptors", and the two facts it measures
    from them kept their older values.  Array lengths were then read as Smis
    (halved, S7-27) and field offsets as field indices (S7-32).
    """
    p, abi = profile, profile.abi
    t = p.tagged_size
    entry_size = p.descriptor_entry_size
    probe = min(num, ABI_CENSUS_MAX_ENTRIES)
    # The two u16 counts sit at the head of the array in every version.
    declared = (
        p.read_uint16(proc_layer, arr_start + t)
        if proc_layer.is_valid(arr_start + t, 2)
        else 0
    )
    check_pointers = 0 < declared <= 1024
    for header in _descriptor_header_candidates(p):
        if not proc_layer.is_valid(arr_start + header, probe * entry_size):
            continue
        details = []
        ok = True
        for i in range(probe):
            entry = arr_start + header + i * entry_size
            key = p.read_pointer(proc_layer, entry)
            if not key:
                ok = False
                break
            key_map = p.read_pointer(proc_layer, key)
            if not key_map or not proc_layer.is_valid(
                key_map + p.map_instance_type_off, 2
            ):
                ok = False
                break
            if not abi.is_name(
                p.read_uint16(proc_layer, key_map + p.map_instance_type_off)
            ):
                ok = False
                break
            raw = p.read_raw_tagged(proc_layer, entry + t)
            if raw is None or not p.is_smi(raw):
                ok = False
                break
            details.append(p.smi_value(raw))
        if not ok or not details:
            continue
        if check_pointers:
            # Distinct and inside the array, or all zero (V8 15 leaves the
            # pointers at 0 until it sorts an array).
            pointers = [abi.details_pointer(d) for d in details]
            if any(pointer >= declared for pointer in pointers):
                continue
            if len(set(pointers)) != len(pointers) and any(pointers):
                continue
        return details
    return []


#: Confirmations _detect_map_bitfields1 needs before it moves the callable
#: bit, and the ratio the winning layout must have over the other.
MAP_BF1_MIN_VOTES = 4
MAP_BF1_MAJORITY = 3


def _detect_map_bitfields1(profile, proc_layer, addresses) -> None:
    """Where MapBitFields1 keeps `is_callable` and `is_constructor`.

    Up to V8 13.7 the byte begins with ``has_non_instance_prototype``, putting
    `is_callable` at bit 1 and `is_constructor` at bit 6.  V8 15.1 removed that
    field and ``has_prototype_slot``, shifting them to bits 0 and 5.  Read the
    wrong way round, `is_callable` actually reports `has_named_interceptor`, so
    almost nothing is recognised as a function: `kind_name` stops returning
    "Function", the receiver gate loses its callable backstop, and V8Functions
    enumerates the wrong maps.

    The oracle needs no instance type: a map's ``constructor_or_back_pointer``
    slot holds a JSFunction at the root of each transition tree, and a function
    is exactly an object whose SFI yields an identifier-shaped name.  Score the
    two candidate layouts over those, and take the majority.
    """
    p, abi = profile, profile.abi
    legacy = modern = 0
    seen = set()
    for addr in addresses:
        if legacy + modern >= 64:
            break
        ctor = p.read_pointer(proc_layer, addr + p.map_constructor_off)
        if not ctor or ctor in seen:
            continue
        seen.add(ctor)
        ctor_map = p.read_pointer(proc_layer, ctor)
        if not ctor_map or p.read_pointer(proc_layer, ctor_map) == ctor_map:
            continue  # a Map (back pointer), not a function
        sfi = read_function_sfi(p, proc_layer, ctor)
        if not sfi:
            continue
        name = _function_name_from_sfi(p, proc_layer, sfi).strip()
        if not name or validate_string(name):
            continue  # not confidently a named function
        bit_field = p.read_uint32(proc_layer, ctor_map + p.map_bit_field_off) & 0xFF
        # A constructable function sets callable and is_constructor in both
        # layouts; only their positions differ.
        if (bit_field >> 1) & 1 and (bit_field >> 6) & 1:
            legacy += 1
        elif bit_field & 1 and (bit_field >> 5) & 1:
            modern += 1

    # A property of the build is decided by a majority, not by one map: the
    # detector used to switch on a single vote (legacy=1, modern=0), while
    # its siblings demand 8 maps or 16 descriptors.  One mis-scored
    # constructor -- a stale pointer, a function whose map page is half
    # captured -- must not set is_callable for the whole process.
    winner, loser = max(legacy, modern), min(legacy, modern)
    if winner < MAP_BF1_MIN_VOTES or winner < MAP_BF1_MAJORITY * max(loser, 1):
        vollog.debug(
            f"ABI: MapBitFields1 inconclusive (legacy={legacy} modern={modern}); "
            f"keeping is_callable at bit {abi.bf1_callable_shift}"
        )
        return
    if modern > legacy:
        abi.bf1_callable_shift, abi.bf1_ctor_shift = 0, 5
        abi.bf1_has_proto_slot_shift = None
    else:
        abi.bf1_callable_shift, abi.bf1_ctor_shift = 1, 6
        abi.bf1_has_proto_slot_shift = 7
    vollog.info(
        f"V8 ABI: MapBitFields1 is_callable at bit {abi.bf1_callable_shift}, "
        f"is_constructor at bit {abi.bf1_ctor_shift} "
        f"(legacy-shaped {legacy}, 15.1-shaped {modern})"
    )


def read_number_dictionary(profile, proc_layer, store, limit=ARRAY_MAX_ELEMENTS, stats=None):
    """``[(index, raw value, value slot address)]`` of the NumberDictionary
    at ``store``, sorted by index, or None when its header is not one.

    A NumberDictionary is a HashTable: three counts, a one-word prefix
    (``max_number_key``; none on a SimpleNumberDictionary) and ``{key,
    value, details}`` buckets whose key is a Smi index.  Which prefix the
    build has follows from the length, as for a NameDictionary.  A sparse
    array and an object with many indexed properties keep their elements
    this way, and rendered as ``<dictionary elements @ ...; sparse array,
    not decoded>`` (F19).
    """
    p = profile
    t = p.tagged_size
    length = p.read_array_length(proc_layer, store)
    if length is None or length <= 0:
        return None
    counts = []
    for i in range(3):
        raw = p.read_raw_tagged(proc_layer, store + p.array_data_off + i * t)
        if raw is None or not p.is_smi(raw):
            return None
        counts.append(p.smi_value(raw))
    live, deleted, capacity = counts
    if capacity <= 0 or capacity & (capacity - 1):
        return None
    if not 0 <= live <= capacity or not 0 <= deleted <= capacity:
        return None
    prefix = length - 3 - 3 * capacity
    if prefix not in (0, 1):
        return None
    entries = []
    missing = 0
    base = store + p.array_data_off + (3 + prefix) * t
    for i in range(min(capacity, DICTIONARY_HARD_MAX_CAPACITY)):
        entry = base + i * 3 * t
        if not proc_layer.is_valid(entry, 3 * t):
            # Go on, and count it: the walk stopped here and the elements
            # looked complete (P3-07, the sibling of R-008).
            missing += 1
            continue
        key = p.read_raw_tagged(proc_layer, entry)
        if key is None:
            continue
        if p.is_smi(key):
            index = p.smi_value(key)
        else:
            # An index above the Smi range (2**31 - 1, or 2**30 - 1 with
            # 31-bit Smis) is kept as a HeapNumber: element 4,000,000,000 of a
            # sparse array was not shown (S7-25).  Anything else here is an
            # empty (undefined) or deleted (the hole) bucket.
            index = _heap_number_index(p, proc_layer, key, entry)
            if index is None:
                continue
        details = p.read_raw_tagged(proc_layer, entry + 2 * t)
        if index < 0 or details is None or not p.is_smi(details):
            continue
        entries.append((index, p.read_raw_tagged(proc_layer, entry + t), entry + t))
        if len(entries) >= limit:
            break
    entries.sort()
    if stats is not None:
        stats["missing"] = missing
        stats["capacity"] = capacity
        stats["live"] = live
        # Stopped at ``limit`` with more entries in the table: the ones kept
        # are the first in table order, and the cut was not said (R-057,
        # R-045, S8-25).
        stats["cut"] = len(entries) >= limit and live > len(entries)
    return entries


#: The largest array index: 2**32 - 2 (an array's length is at most 2**32 - 1).
ARRAY_MAX_INDEX = 2**32 - 2


def _heap_number_index(profile, proc_layer, raw, slot):
    """The array index a NumberDictionary key that is not a Smi stands for,
    or None: a HeapNumber holding a whole number from 0 to ARRAY_MAX_INDEX."""
    p = profile
    try:
        addr = p.to_object_address(raw, slot)
        if not proc_layer.is_valid(addr, p.tagged_size):
            return None
        map_addr = p.read_pointer(proc_layer, addr)
        if not map_addr or not proc_layer.is_valid(map_addr + p.map_instance_type_off, 2):
            return None
        it = p.read_uint16(proc_layer, map_addr + p.map_instance_type_off)
        _confirm_number_types(p, proc_layer, map_addr, it)
        if not abi_for(p).is_heap_number(it):
            return None
        value = read_heap_number(p, proc_layer, addr)
    except Exception:
        return None
    if not isinstance(value, float) or not value.is_integer() or not 0 <= value <= ARRAY_MAX_INDEX:
        return None
    return int(value)


def looks_like_number_dictionary(profile, proc_layer, store) -> bool:
    """Does ``store`` have the shape of a NumberDictionary?

    DICTIONARY_ELEMENTS is 12 before SHARED_ARRAY_ELEMENTS was inserted and 13
    after, and that change is tied neither to the string boundary nor to the
    elements-kind widening -- so neither the era nor the shift settles it and a
    hardcoded number is wrong for one side or the other.  The store's own shape
    does settle it: a HashTable keeps {elements, deleted, capacity} Smis in its
    first slots, the capacity is a power of two, and the array is exactly
    ``kElementsStartIndex + capacity * kEntrySize`` long.  That layout is
    identical in every version considered.
    """
    p = profile
    try:
        length = p.read_array_length(proc_layer, store)
        if not length or length <= 0:
            return False
        slots = []
        for i in range(3):
            raw = p.read_raw_tagged(
                proc_layer, store + p.array_data_off + i * p.tagged_size
            )
            if raw is None or not p.is_smi(raw):
                return False
            slots.append(p.smi_value(raw))
        elements, deleted, capacity = slots
        if capacity <= 0 or capacity & (capacity - 1):
            return False  # capacities are powers of two
        if not 0 <= elements <= capacity or not 0 <= deleted <= capacity:
            return False
        # kPrefixStartIndex(3) + NameDictionaryShape prefix, then 3 per entry.
        return length in (4 + 3 * capacity, 5 + 3 * capacity)
    except Exception:
        return False


def detect_abi_from_maps(profile, proc_layer, addresses) -> None:
    """Measure the bitfield layouts from the raw bytes of candidate maps.

    Runs between the address scan and the parse loop, because ``V8Map`` decodes
    exactly the fields being measured here.  Every detector falls back to the
    era established from the oddball chain rather than to a fixed guess, and
    each logs what it decided and on how much evidence.
    """
    abi = profile.abi
    if not addresses:
        return
    sample = census_sample(profile, proc_layer, addresses)
    _detect_elements_kind_shift(profile, proc_layer, sample)
    _detect_property_location_bit(profile, proc_layer, sample)
    _detect_map_bitfields1(profile, proc_layer, sample)
    _detect_fixed_array_length(profile, proc_layer, sample)
    vollog.info(f"V8 ABI (detected): {abi.describe(profile.compressed)}")


def _era_fallback(abi, field: str, why: str) -> None:
    """Set ``field`` from the era the oddball chain established, when a
    detector found no evidence of its own.

    ``era_prior`` was documented as this fallback and never consulted: an
    inconclusive detector kept the modern default, so an 8.x heap with too
    few maps or descriptors in the census read elements kinds at the wrong
    shift and `location` at the wrong bit.  The oddball era is weaker
    evidence than a measurement, which is why the measurement runs first,
    but it is this heap's own evidence and beats a fixed guess.
    """
    era = abi.era_prior
    seeds = getattr(abi, "table_seeds", None) or {}
    table_fields = {
        "elements_kind": ("elements_kind_shift", "elements_kind_width"),
        "property_location": ("property_location_shift",),
    }.get(field, ())
    if table_fields and all(name in seeds for name in table_fields):
        # Known-version mode: the analyst's layout table names this build's
        # value, which is more specific than the era.  Still second to a
        # measurement, which is why this is the fallback.
        for name in table_fields:
            setattr(abi, name, seeds[name])
        if field == "elements_kind" and era == "v8_8x":
            abi.dictionary_elements_candidates = frozenset((12,))
        setting = ", ".join(f"{name} {seeds[name]}" for name in table_fields)
        vollog.info(f"V8 ABI: {why}; {field} from layout table {abi.table_version}: {setting}")
        return
    if era not in ("v8_8x", "modern"):
        vollog.debug(f"ABI: {why}; no era known, keeping the {field} default")
        return
    if field == "elements_kind":
        if era == "v8_8x":
            abi.elements_kind_shift, abi.elements_kind_width = 3, 5
            abi.dictionary_elements_candidates = frozenset((12,))
        else:
            abi.elements_kind_shift, abi.elements_kind_width = 2, 6
        setting = f"shift {abi.elements_kind_shift} width {abi.elements_kind_width}"
    elif field == "property_location":
        abi.property_location_shift = 1 if era == "v8_8x" else 5
        setting = f"bit {abi.property_location_shift}"
    else:
        return
    vollog.info(f"V8 ABI: {why}; {field} from the {era} era: {setting}")


def _detect_elements_kind_shift(profile, proc_layer, addresses) -> None:
    """Find where MapBitFields2 keeps `elements_kind`.

    V8 8.x has an unused bit between `is_immutable_prototype` and the kind
    (shift 3, width 5); later versions dropped it and widened the field
    (shift 2, width 6).  Reading it at the wrong shift doubles every value:
    PACKED_ELEMENTS (2) reads as 4, which is PACKED_DOUBLE -- so ordinary
    object arrays get decoded as raw float64.

    Bit 2 is the giveaway.  Under the old layout it is the unused bit and is
    always clear; under the new one it is the kind's low bit, and the default
    kind for a plain object is HOLEY_ELEMENTS (3), so it is set on most maps.
    """
    p, abi = profile, profile.abi
    seen = set_bit2 = 0
    kinds_narrow = collections.Counter()
    kinds_wide = collections.Counter()
    for addr in addresses:
        if not proc_layer.is_valid(addr + p.map_bit_field2_off, 1):
            continue
        b2 = proc_layer.read(addr + p.map_bit_field2_off, 1, pad=True)[0]
        seen += 1
        if b2 & 0x4:
            set_bit2 += 1
        kinds_narrow[(b2 >> 3) & 0x1F] += 1
        kinds_wide[(b2 >> 2) & 0x3F] += 1

    if seen < 8:
        if set_bit2:
            # Under the old layout bit 2 is the unused bit and is never set,
            # so one map with it set is proof of the wide field -- proof the
            # era cannot give: V8 9.4 (Node 16) keeps 8.x's oddball numbering
            # and has the 6-bit field, and the era fallback read it at 8.4's
            # shift (F29).
            abi.elements_kind_shift, abi.elements_kind_width = 2, 6
            vollog.info(
                f"V8 ABI: elements_kind at shift 2 width 6 (bit 2 set on "
                f"{set_bit2} of only {seen} maps; decisive)"
            )
            return
        _era_fallback(abi, "elements_kind", f"only {seen} maps readable")
        return

    ratio = set_bit2 / seen
    narrow = ratio < 0.005
    # Corroborate with the distribution: HOLEY_ELEMENTS (3) is the default kind
    # for a plain object, so it should be the most common value.
    mode_narrow = kinds_narrow.most_common(1)[0][0]
    mode_wide = kinds_wide.most_common(1)[0][0]
    if narrow and mode_narrow != 3 and mode_wide == 3:
        narrow = False
    elif not narrow and mode_wide != 3 and mode_narrow == 3:
        narrow = True

    abi.elements_kind_shift, abi.elements_kind_width = (3, 5) if narrow else (2, 6)
    # SHARED_ARRAY_ELEMENTS was inserted at 12 well after the 6-bit widening,
    # so a 5-bit field means DICTIONARY_ELEMENTS is still 12.
    if narrow:
        abi.dictionary_elements_candidates = frozenset((12,))
    vollog.info(
        f"V8 ABI: elements_kind at shift {abi.elements_kind_shift} "
        f"width {abi.elements_kind_width} "
        f"(bit 2 set on {set_bit2}/{seen} maps, mode {mode_narrow if narrow else mode_wide})"
    )


#: PropertyDetails on 15.1+ (property-details.h): OffsetInWordsField is 11
#: bits at the field-index position, InObjectField the bit after it, and an
#: out-of-object offset counts the PropertyArray's two header words.
PROPERTY_OFFSET_IN_WORDS_MASK = 0x7FF
PROPERTY_IN_OBJECT_BIT = 30
PROPERTY_ARRAY_FIRST_OFFSET_WORDS = 2
#: In-object data descriptors the census must see before it reads field
#: positions as offsets.
PROPERTY_OFFSETS_MIN_VOTES = 8


def _detect_property_location_bit(profile, proc_layer, addresses) -> None:
    """Find where PropertyDetails keeps `location`.

    V8 8.4 orders the bits kind(0) location(1) constness(2) attributes(3-5);
    later versions order them kind(0) constness(1) attributes(2-4) location(5).
    Reading `location` at the wrong bit is not harmless: on 8.4 bit 5 is the
    top of `attributes` (DONT_DELETE), so every non-configurable data property
    is mistaken for a constant.

    Both layouts put a *set* bit where the other puts `location`: constness is
    set on most fresh data fields, while `location` is clear for essentially
    every fast-mode data field.  So whichever of bits 1 and 2 is set far more
    often is `constness`, and `location` is the other candidate.
    """
    p, abi = profile, profile.abi
    bit1 = bit2 = total = maps_used = in_object = 0
    for addr in addresses:
        if maps_used >= 256:
            break
        if not proc_layer.is_valid(addr + p.map_bit_field3_off, 4):
            continue
        bf3 = p.read_uint32(proc_layer, addr + p.map_bit_field3_off)
        num = (bf3 >> V8Map.bit_field3_shift("num_own_desc")) & V8Map.TEN_BIT_MASK
        if not 1 <= num <= 8:
            continue
        arr = p.read_pointer(proc_layer, addr + p.map_instance_descriptors_off)
        if not arr:
            continue
        details = _raw_descriptor_details(p, proc_layer, arr, num)
        if not details:
            continue
        maps_used += 1
        for d in details:
            if d & 0x1:
                continue  # accessor: location is always `descriptor`
            total += 1
            bit1 += (d >> 1) & 0x1
            bit2 += (d >> 2) & 0x1
            in_object += (d >> PROPERTY_IN_OBJECT_BIT) & 0x1

    # The index form tops out at bit 28; only the 15.1 form sets bit 30.
    if in_object >= PROPERTY_OFFSETS_MIN_VOTES:
        abi.property_field_offsets = True
        vollog.info(
            f"V8 ABI: PropertyDetails hold field offsets, not indices "
            f"(in-object bit set on {in_object} of {total} data descriptors)"
        )

    if total < 16:
        _era_fallback(
            abi, "property_location", f"only {total} data descriptors sampled"
        )
        return

    r1, r2 = bit1 / total, bit2 / total
    if r2 > r1 + 0.2:
        chosen, rate = 1, r1  # bit 2 is constness -> 8.4 ordering
    elif r1 > r2 + 0.2:
        chosen, rate = 5, None  # bit 1 is constness -> modern ordering
    else:
        _era_fallback(
            abi, "property_location", f"location bit inconclusive (bit1={r1:.2f} bit2={r2:.2f})"
        )
        return
    if rate is not None and rate > 0.05:
        vollog.debug(
            f"ABI: candidate location bit {chosen} is set on {rate:.0%} of data "
            f"fields, which is too many to be `location`; keeping the default"
        )
        return
    if chosen == 1 and getattr(abi, "era_prior", None) == "modern":
        # Bit 1 is `location` only on 8.x heaps (V8's own constants: 8.4 and
        # 9.4 have prop_location_mask 2, 10.2 to 14.6 have 32).  A modern
        # heap full of frozen shapes whose fields were reassigned first has
        # bit 2 (read-only) set and bit 1 (const) clear on most descriptors,
        # and read every const field as 'in the descriptor' (R-004, live on
        # Node 22: 100,000 such shapes).  The oddball era decides.
        vollog.info(
            f"V8 ABI: the descriptors point at location bit 1 (bit1 set {r1:.0%}, "
            f"bit2 set {r2:.0%}), but the heap's era is modern; keeping bit 5"
        )
        return

    abi.property_location_shift = chosen
    vollog.info(
        f"V8 ABI: PropertyDetails location at bit {chosen} "
        f"(bit1 set {r1:.0%}, bit2 set {r2:.0%} over {total} data descriptors)"
    )


#: Strings counted in an EnumCache keys array before giving up; a cache this
#: long says nothing about the length word either way.
ENUM_CACHE_KEYS_MAX = 64
FIXED_ARRAY_LENGTH_LATCH_VOTES = 3


def _enum_cache_keys(profile, proc_layer, map_addr) -> int:
    """The ``keys`` FixedArray of a map's descriptor EnumCache, or 0.

    ``DescriptorArray``: map, two uint16 counts, a uint32, then
    ``enum_cache`` -- or, where the header has grown a ``flags`` word, that
    word first and ``enum_cache`` after it (VS Code 1.146, V8 15.0.245.31:
    flags at +12, enum_cache at +16 under compression; S7-27).  Both places
    are tried.  ``EnumCache`` is a Struct: map, ``keys``, ``indices``; the
    place that holds it is the one whose word is a strong pointer to an
    object that is no Name and whose ``keys`` array begins with a string --
    a ``flags`` word is a raw number, and the word after a real enum cache is
    the first entry's key, a Name.
    """
    p = profile
    t = p.tagged_size
    da = p.read_pointer(proc_layer, map_addr + p.map_instance_descriptors_off)
    if not da:
        return 0
    for off in (t + 8, t + 8 + t):
        if not proc_layer.is_valid(da + off, t):
            continue
        raw = p.read_raw_tagged(proc_layer, da + off)
        if raw is None or p.is_smi(raw) or (raw & 0x3) != p.HEAP_OBJECT_TAG:
            continue  # a number, or a weak reference: not the struct
        cache = p.to_object_address(raw, da + off)
        if not cache or not proc_layer.is_valid(cache, 3 * t):
            continue
        cache_map = p.read_pointer(proc_layer, cache)
        if not cache_map or not proc_layer.is_valid(
            cache_map + p.map_instance_type_off, 2
        ):
            continue  # no map word: not a struct
        if p.abi.is_name(p.read_uint16(proc_layer, cache_map + p.map_instance_type_off)):
            continue  # the first entry's key, one word past a real enum cache
        keys = p.read_pointer(proc_layer, cache + t)
        if (
            not keys
            or not proc_layer.is_valid(keys, 2 * t)
            or not p.read_pointer(proc_layer, keys)
        ):
            continue
        first = _tagged_kind(p, proc_layer, keys + p.array_data_off)
        if first is None or first[0] != "str":
            continue  # an empty enum cache, or not one at all
        return keys
    return 0


def _detect_fixed_array_length(profile, proc_layer, addresses) -> None:
    """Decide whether ``FixedArrayBase.length`` is a Smi or a raw uint32.

    The oracle is the EnumCache ``keys`` array of a map's descriptors: a
    plain FixedArray holding exactly the map's enumerable property names,
    all of them strings.  Counting the leading run of string words gives
    the length the array must declare; the Smi reading and the uint32
    reading of the length word are then compared with it, and only a
    reading that matches while the other does not casts a vote.  On an
    uncompressed Smi build the uint32 reading of ``N << 32`` is 0; on a
    compressed one it is ``2N``; on a uint32 build the Smi reading is the
    padding, or not a Smi at all -- so the two never agree by accident.
    """
    p, abi = profile, profile.abi
    t = p.tagged_size
    votes = abi.fixed_array_length_votes
    sampled = 0
    for addr in addresses:
        if sampled >= 256:
            break
        try:
            keys = _enum_cache_keys(p, proc_layer, addr)
        except Exception:
            continue
        if not keys:
            continue
        data = keys + p.array_data_off
        count = 0
        while count < ENUM_CACHE_KEYS_MAX:
            w = _tagged_kind(p, proc_layer, data + count * t)
            if w is None or w[0] != "str":
                break
            count += 1
        if count == 0 or count >= ENUM_CACHE_KEYS_MAX:
            continue
        sampled += 1
        raw = p.read_raw_tagged(proc_layer, keys + p.array_length_off)
        if raw is None:
            continue
        as_smi = p.smi_value(raw) if p.is_smi(raw) else None
        as_u32 = p.read_uint32(proc_layer, keys + p.array_length_off)
        if as_smi == count and as_u32 != count:
            votes[True] = votes.get(True, 0) + 1
        elif as_u32 == count and as_smi != count:
            votes[False] = votes.get(False, 0) + 1
    smi, u32 = votes.get(True, 0), votes.get(False, 0)
    leader, other = (True, u32) if smi >= u32 else (False, smi)
    best = max(smi, u32)
    if best < FIXED_ARRAY_LENGTH_LATCH_VOTES or best < 3 * other:
        # No enum caches to measure: a small heap that never enumerated an
        # object's keys, like a browser renderer showing one page (F34: Edge
        # 156, zero enum caches, `upstreams` read as one element of two).
        # The uint32 length arrived in V8 15.1 with the offset form of
        # PropertyDetails, which the census measures from the maps: on every
        # build measured (8.4 to 14.6 Smi and index form, 15.6 uint32 and
        # offset form) the two go together, so follow it.
        if abi.property_field_offsets and abi.fixed_array_length_is_smi:
            abi.fixed_array_length_is_smi = False
            _layout_latched("FixedArray length form from the PropertyDetails form")
            vollog.info(
                f"V8 ABI: FixedArray length form inconclusive (smi={smi}, uint32={u32} "
                f"over {sampled} enum caches); raw uint32, as on every build whose "
                f"PropertyDetails use the offset form (measured here)"
            )
            return
        vollog.debug(
            f"ABI: FixedArray length form inconclusive (smi={smi}, uint32={u32} "
            f"over {sampled} enum caches); keeping "
            f"{'Smi' if abi.fixed_array_length_is_smi else 'uint32'}"
        )
        return
    if abi.fixed_array_length_is_smi != leader:
        _layout_latched("FixedArray length form changed")
    abi.fixed_array_length_is_smi = leader
    vollog.info(
        f"V8 ABI: FixedArrayBase.length is a {'Smi' if leader else 'raw uint32'} "
        f"({best} of {smi + u32} enum caches agree)"
    )


def activate_registry(valid_maps, profile, proc_layer):
    """Build a V8TypeRegistry from the dump's maps and install it as active."""
    global ACTIVE_REGISTRY
    registry = V8TypeRegistry()
    try:
        registry.learn(valid_maps, profile, proc_layer)
    except Exception as exc:
        vollog.debug(f"Registry activation failed: {exc}")
    if not registry.array_types:
        vollog.warning(
            "Type registry learned no array instance types; keeping the "
            "legacy tables rather than classifying nothing as an array"
        )
        ACTIVE_REGISTRY = None
        return None
    ACTIVE_REGISTRY = registry

    # get_maps parsed and memoized every map before this point, so any map that
    # fell back to a kind label did so under the legacy tables.  Re-derive just
    # those: a receiver exits at the first gate, so this is cheap.
    for mp in valid_maps:
        if getattr(mp, "name_source", "") == "instance_type":
            try:
                mp._get_type_name(proc_layer)
            except Exception as exc:
                vollog.debug(
                    f"Could not re-derive the name of the map at "
                    f"{hex(getattr(mp, 'address', 0))}: {exc}"
                )
    return registry


def _deobfuscate_string_impl(s: str, limit: int) -> Optional[Tuple[str, str]]:
    """
    Attempts to deobfuscate a string using common encoding schemes.
    Returns a tuple of (decoded_string, method) or None.
    """
    use_limit = limit if limit and limit > 0 else None
    if use_limit is not None and len(s) > use_limit:
        return None

    def _plausible(decoded: str, raw: str, ratio: float) -> bool:
        """Is ``decoded`` real plaintext, or just what garbage bytes look like?

        ``errors="ignore"`` drops every byte that is not valid UTF-8, so the
        printable ratio was measured over only the bytes that survived -- and a
        decode that threw away most of its input scored 1.0.  That is why
        ordinary identifiers came back "deobfuscated": "function" decoded to
        "~\u06b6*'", "document" to "v.", "toString" to ")".  Require the decode
        to keep most of its bytes, to be long enough to be worth reporting, and
        to look like text rather than a handful of symbols.
        """
        if not decoded:
            return False
        expected = int(len(raw) * ratio)
        if len(decoded) < max(MIN_DEOBFUSCATED_LENGTH, expected * 0.6):
            return False
        printable = sum(c.isprintable() or c in "\r\n\t" for c in decoded)
        if printable / len(decoded) < 0.9:
            return False
        # Real decoded payloads (URLs, JSON, commands, keys) are mostly letters,
        # digits and the usual punctuation; random bytes that happen to be
        # printable are not.
        texty = sum(c.isalnum() or c in " _-./:@?=&+{}\"'," for c in decoded)
        return texty / len(decoded) >= 0.8

    # Try Base64
    try:
        if (
            len(s) % 4 == 0
            and len(s) >= MIN_BASE64_LENGTH
            and re.match(r"^[A-Za-z0-9+/]*={0,2}$", s)
        ):
            decoded = base64.b64decode(s).decode("utf-8", errors="ignore")
            if _plausible(decoded, s, 3 / 4):
                return decoded, "Base64"
    except Exception:
        pass

    # Try Hex
    try:
        if (
            len(s) % 2 == 0
            and len(s) >= MIN_HEX_LENGTH
            and re.match(r"^[0-9a-fA-F]+$", s)
        ):
            decoded = bytes.fromhex(s).decode("utf-8", errors="ignore")
            if _plausible(decoded, s, 1 / 2):
                return decoded, "Hex"
    except Exception:
        pass

    # Escape sequences.  A string that reached the heap still spelled \x68\x74
    # was built to be assembled at run time; the characters an analyst wants
    # are the ones it decodes to.
    #
    # The plausibility gate's length test is vacuous for the in-place codecs
    # (the decode is its own baseline), so they carry a gate of their own:
    # the escapes must cover enough of the string, or run long enough, to be
    # the point of it.  One \u001b in a page of code is not obfuscation.
    try:
        if _escapes_do_real_work(s, (m.span() for m in _ESCAPE_RE.finditer(s))):
            decoded = _ESCAPE_RE.sub(
                lambda m: chr(int(m.group(1) or m.group(2), 16)), s
            )
            decoded = _repair_surrogates(decoded)
            if decoded and decoded != s and _plausible(decoded, decoded, 1.0):
                return decoded, "Escapes"
    except Exception:
        pass

    # Percent-encoding, the same idea through a different codec.
    try:
        if _escapes_do_real_work(s, (m.span() for m in _PERCENT_RE.finditer(s))):
            decoded = unquote(s, errors="strict")
            if decoded != s and _plausible(decoded, decoded, 1.0):
                return decoded, "URL"
    except Exception:
        pass

    # String.fromCharCode(104,116,...) -- the numbers are the payload, and the
    # call is usually all that is left of it on the heap.
    try:
        m = _FROMCHARCODE_RE.search(s)
        if m:
            codes = [int(n) for n in re.findall(r"\d+", m.group(1))]
            if len(codes) >= MIN_DEOBFUSCATED_LENGTH and all(
                0 < c < 0x110000 for c in codes
            ):
                decoded = _repair_surrogates("".join(chr(c) for c in codes))
                if decoded and _plausible(decoded, decoded, 1.0):
                    return decoded, "fromCharCode"
    except Exception:
        pass

    return None


@functools.lru_cache(maxsize=512)
def _deobfuscate_string_cached(s: str, limit: int) -> Optional[Tuple[str, str]]:
    return _deobfuscate_string_impl(s, limit)


def deobfuscate_string(s: str, limit: Optional[int]) -> Optional[Tuple[str, str]]:
    """Wrapper around cached deobfuscation that respects configurable limits."""
    cache_limit = limit if limit is not None else 0
    if cache_limit > 0 and len(s) > cache_limit:
        return None
    if len(s) > DEOBFUSCATE_CACHEABLE_LENGTH:
        return _deobfuscate_string_impl(s, cache_limit)
    # Below the cacheable length the limit cannot change the result, so it is
    # not part of the key.  Including it meant the default limit (65536) always
    # exceeded DEOBFUSCATE_CACHEABLE_LENGTH and every call took the uncached
    # branch -- on the one code path the cache exists for.
    return _deobfuscate_string_cached(s, 0)


# Heap-object model: Map, Descriptor, String, Array, Object
class V8Map:
    """Represents a V8 Map structure in memory.

    Layout is driven entirely by a :class:`V8Profile` so the same code parses
    both pointer-compressed (4-byte tagged) and full-pointer (8-byte tagged)
    V8 builds.  Pointer fields are stored as *untagged* object addresses.
    """

    # Bit masks
    BIT_MASK = 0x1
    THREE_BIT_MASK = 0x7
    SIX_BIT_MASK = 0x3F
    BYTE_MASK = 0xFF
    TEN_BIT_MASK = 0x3FF

    # MapBitFields1 (bit_field) -- map.tq.  has_non_instance_prototype occupies
    # bit 0; omitting it shifts every following flag by one, which silently
    # turns is_callable into has_non_instance_prototype and is_constructor into
    # is_access_check_needed.
    NON_INST_PROTO_SHIFT = 0
    IS_CALLABLE_SHIFT = 1
    NAMED_INTER_SHIFT = 2
    INDEX_INTER_SHIFT = 3
    IS_UNDETECT_SHIFT = 4
    ACCESS_CHECK_SHIFT = 5
    IS_CTOR_SHIFT = 6
    HAS_PROTO_SLOT_SHIFT = 7

    # MapBitFields2 (bit_field2) -- map.tq
    NEW_TARGET_SHIFT = 0
    IS_IMMUT_PROT_SHIFT = 1
    ELEMENTS_KIND_SHIFT = 2  # 6 bits

    #: MapBitFields3 (``bit_field3``), in declaration order, as
    #: ``(attribute, width)``.  Written as the bitfield V8 declares in
    #: ``map.tq`` rather than as a dozen hand-computed shifts: the shifts are
    #: then derived, so a field that changes width cannot leave the ones after
    #: it silently reading the wrong bits.  Verified against V8 8.4, 13.7 and
    #: 15.1, which all agree on this word.
    BIT_FIELD3_LAYOUT = (
        ("enum_length", 10),
        ("num_own_desc", 10),
        ("is_proto", 1),
        ("is_dict", 1),
        ("owns_desc", 1),
        ("is_retained", 1),
        ("is_deprecated", 1),
        ("is_unstable", 1),
        ("is_migrate_target", 1),
        ("is_extensible", 1),
        ("interesting_sym", 1),
        ("constructed_ctr", 3),
    )

    @classmethod
    def bit_field3_fields(cls):
        """Yield ``(attribute, shift, width)`` for each MapBitFields3 field."""
        shift = 0
        for name, width in cls.BIT_FIELD3_LAYOUT:
            yield name, shift, width
            shift += width

    @classmethod
    def bit_field3_shift(cls, name: str) -> int:
        """The bit position of one MapBitFields3 field."""
        for field, shift, _ in cls.bit_field3_fields():
            if field == name:
                return shift
        raise KeyError(name)

    def __init__(self, address, profile, proc_layer, recursion_depth=0):
        """Parse a Map living at ``address`` using ``profile`` for its layout."""
        vollog.debug(f"Parsing map at: {hex(address)}")
        self.address = address
        self.profile = profile
        self.edge_case_descriptors = (
            0  # descriptors whose value isn't a sequential field
        )
        self.type_name = ""
        self.field_index_reliable = False
        self.name_source = ""
        self.unresolved_reason = ""
        self.instance_type = 0
        self.valid = False
        self.descriptors = []
        self.num_own_desc = 0
        self.is_proto = False
        self.recursion_depth = recursion_depth
        #: Pointer fields whose object is not in the image (S8-14).
        self.fields_not_captured: Tuple[str, ...] = ()

        try:
            # This read only ever served as a readability probe -- the bytes
            # were never consumed, but were pinned for the life of the cache
            # entry (~14 MB across a full cache).  Probe the map word instead:
            # requiring the *whole* map to be mapped would be stricter than
            # before and would drop maps whose tail runs past a captured
            # region, which the field-by-field reads below already tolerate.
            if not proc_layer.is_valid(address, profile.tagged_size):
                raise ValueError("map word is not mapped")
        except Exception as e:
            vollog.debug(f"Error reading map data at {hex(address)}: {str(e)}")
            self.valid = False
            return

        try:
            self._parse_pointers(proc_layer)
            self._parse_intfields(proc_layer)
            vollog.debug(
                f"Map at {hex(self.address)} - instance type: {hex(self.instance_type)}"
            )
            vollog.debug(f"Map at {hex(self.address)} - meta_map: {hex(self.meta_map)}")

            if not self.validate(proc_layer):
                vollog.debug(f"Map at {hex(address)} failed validation")
                self.valid = False
                return

            vollog.debug(f"Map at {hex(address)} passed validation")

            # Attempt to parse descriptors
            self._parse_descriptors(proc_layer)

            # If we get here, mark as valid
            self.valid = True

            # Get type name last
            self._get_type_name(proc_layer)
            self._apply_to_string_tag(proc_layer)

            vollog.debug(f"Map at {hex(address)} type: {self.type_name}")
        except Exception as e:
            vollog.debug(f"Error parsing map: {str(e)}")
            self.valid = False

    # Map methods
    def _parse_pointers(self, proc_layer):
        p = self.profile
        addr = self.address
        rp = p.read_pointer

        # The map word stores the (tagged) meta map; keep the untagged address.
        self.meta_map = rp(proc_layer, addr + 0)
        self.prototype = rp(proc_layer, addr + p.map_prototype_off)
        self.ctor = rp(proc_layer, addr + p.map_constructor_off)
        self.descriptor_array = rp(proc_layer, addr + p.map_instance_descriptors_off)
        self.dependent_code = rp(proc_layer, addr + p.map_dependent_code_off)
        self.validity_cell = rp(proc_layer, addr + p.map_validity_cell_off)
        # ``raw_transitions`` is a weak field: one transition is a weak
        # reference to its target Map (tag 11), and a collected target leaves
        # the cleared-weak sentinel (3).  Read as a strong pointer the sentinel
        # became address 2, which failed the mapped-pointer check, and every
        # map whose only transition had died -- a bound function's map on
        # Node 22, for one -- was rejected as not a Map (F33).
        self.transitions = p.read_weak_pointer(proc_layer, addr + p.map_transitions_off)

        vollog.debug(f"Meta map: {hex(self.meta_map)}")
        vollog.debug(f"Map address: {hex(self.address)}")

    def _parse_intfields(self, proc_layer):
        p = self.profile
        addr = self.address
        self._parse_intfield1(p.read_uint32(proc_layer, addr + p.map_int1_off))
        self.instance_type = p.read_uint16(proc_layer, addr + p.map_instance_type_off)
        self._parse_intfield_bits(
            p.read_uint32(proc_layer, addr + p.map_bit_field_off) & 0xFF,
            p.read_uint32(proc_layer, addr + p.map_bit_field2_off) & 0xFF,
        )
        self._parse_intfield3(p.read_uint32(proc_layer, addr + p.map_bit_field3_off))

    def _parse_intfield1(self, word):
        self.instance_size = word & V8Map.BYTE_MASK
        self.in_obj_prop = (word >> 8) & V8Map.BYTE_MASK
        self.used_or_unused = (word >> 16) & V8Map.BYTE_MASK
        self.visitor_id = (word >> 24) & V8Map.BYTE_MASK

    def _parse_intfield_bits(self, bit_field, bit_field2):
        # MapBitFields1
        self.non_inst_prot = (bit_field >> V8Map.NON_INST_PROTO_SHIFT) & V8Map.BIT_MASK
        # V8 15.1 removed has_non_instance_prototype and has_prototype_slot,
        # shifting these two; the positions are detected per dump.
        abi = self.profile.abi
        self.is_callable = (bit_field >> abi.bf1_callable_shift) & V8Map.BIT_MASK
        self.named_inter = (bit_field >> V8Map.NAMED_INTER_SHIFT) & V8Map.BIT_MASK
        self.index_inter = (bit_field >> V8Map.INDEX_INTER_SHIFT) & V8Map.BIT_MASK
        self.is_undetect = (bit_field >> V8Map.IS_UNDETECT_SHIFT) & V8Map.BIT_MASK
        self.access_check = (bit_field >> V8Map.ACCESS_CHECK_SHIFT) & V8Map.BIT_MASK
        self.is_ctor = (bit_field >> abi.bf1_ctor_shift) & V8Map.BIT_MASK
        self.has_proto_slot = (
            0
            if abi.bf1_has_proto_slot_shift is None
            else (bit_field >> abi.bf1_has_proto_slot_shift) & V8Map.BIT_MASK
        )
        # MapBitFields2
        self.new_target = (bit_field2 >> V8Map.NEW_TARGET_SHIFT) & V8Map.BIT_MASK
        self.is_immut_prot = (bit_field2 >> V8Map.IS_IMMUT_PROT_SHIFT) & V8Map.BIT_MASK
        # Position and width are version-dependent; see V8ABI.
        self.elements_kind = self.profile.abi.elements_kind(bit_field2)

    def _parse_intfield3(self, word):
        for name, shift, width in V8Map.bit_field3_fields():
            setattr(self, name, (word >> shift) & ((1 << width) - 1))

    def validate(self, proc_layer):
        """Validate that this is a V8 map.

        Pointer fields are already untagged object addresses; each must either be
        null/SMI (stored as 0) or point at mapped memory.  The meta map must be
        present, and the instance_descriptors field must not itself be a Map.

        The decisive check is identity: every Map's map word points at a known
        meta map -- the read-only one, or since V8 12.1 its native context's own.
        Without it, any tagged-aligned address whose six pointer slots happen
        to be null-or-mapped passed as a valid Map -- which is how a random word
        acquired an instance type read out of unrelated bytes and was then
        rendered as a string or an object.
        """
        expected = getattr(self.profile, "meta_map_addrs", frozenset())
        if expected:
            if self.meta_map not in expected and not (
                hasattr(self.profile, "context_meta_maps")
                and adopt_context_meta_map(self.profile, proc_layer, self.meta_map)
            ):
                vollog.debug(
                    f"Map word {hex(self.meta_map)} is not a known meta map "
                    f"({', '.join(hex(a) for a in sorted(expected))})"
                )
                return False
        elif not self.meta_map or not proc_layer.is_valid(self.meta_map, 1):
            # No meta map known yet: the bootstrap parse inside
            # _validated_metamap_profile, and library callers.
            vollog.debug(f"Invalid meta map: {hex(self.meta_map)}")
            return False

        if not proc_layer.is_valid(self.address + self.profile.map_instance_type_off, 2):
            # The integer fields are on a page that is not in the image: the
            # instance type read as 0, a string type, and the Map was taken
            # for one (R-048, S8-25).  Its type is not known.
            vollog.debug(f"Map at {hex(self.address)}: instance type not in the image")
            return False

        if not 0 <= self.instance_type < INSTANCE_TYPE_CEILING:
            vollog.debug(
                f"Map at {hex(self.address)} has instance type "
                f"{hex(self.instance_type)}, which is not one V8 assigns"
            )
            return False

        ptrs = [
            ("prototype", self.prototype),
            ("constructor", self.ctor),
            ("descriptor_array", self.descriptor_array),
            ("dependent_code", self.dependent_code),
            ("validity_cell", self.validity_cell),
            ("transitions", self.transitions),
        ]

        missing = []
        for field, ptr in ptrs:
            if ptr and not proc_layer.is_valid(ptr, 1):
                # Its map word is a known meta map, so this is a Map; an
                # object it points at may be on a page that is not in the
                # image.  Refusing the Map then dropped every instance of it
                # from every listing (S8-14: 1,013 Maps on the VS Code
                # window, 900 of them of plain objects).  Memory the process
                # never had still refuses it: that is a word that only
                # happens to equal the meta map.
                if expected and page_not_captured(proc_layer, ptr):
                    missing.append(field)
                    continue
                vollog.debug(f"Invalid pointer: {hex(ptr)}")
                return False
        #: The fields whose object is on a page the image lacks (S8-14).
        self.fields_not_captured = tuple(missing)

        # Check if descriptor array is a map (it shouldn't be)
        if (
            self.descriptor_array
            and "descriptor_array" not in missing
            and self.is_map(self.descriptor_array, proc_layer)
        ):
            vollog.debug(
                f"Descriptor array is a map (shouldn't be): {hex(self.descriptor_array)}"
            )
            return False

        vollog.debug(f"Map at {hex(self.address)} is valid")
        return True

    def _parse_descriptors(self, proc_layer):
        """Parse the DescriptorArray for this map's own descriptors.

        Each entry is ``{key, details, value}``.  A Smi(1)/Smi(2) value marks an
        ordinary (in-object or backing-store) data field; a heap-pointer value
        marks a constant/accessor stored in the descriptor itself, which is not
        read as a sequential property slot (``unknown``).
        """
        p = self.profile
        t = p.tagged_size
        try:
            num = self.num_own_desc
            arr_start = self.descriptor_array
            if num <= 0 or not arr_start:
                self.descriptors = []
                return

            entry_size = p.descriptor_entry_size
            # The DescriptorArray header size shifts between V8 versions; locate
            # the offset at which the entries' keys are actually Name objects so
            # the plugin stays correct across builds (not just v15.1.0).
            header = self._detect_descriptor_header(
                proc_layer, arr_start, num, entry_size
            )
            self.descriptors = []
            smi1 = p.encode_smi(1)
            smi2 = p.encode_smi(2)
            for index in range(num):
                unknown = None
                field_index = None
                entry_addr = arr_start + header + index * entry_size

                # Validate per entry rather than all-or-nothing: a descriptor
                # array that runs into an uncaptured page used to discard every
                # name on the map, which reads as "this type has no named
                # properties" instead of "the tail was not captured".
                if not proc_layer.is_valid(entry_addr, entry_size):
                    vollog.debug(
                        f"Descriptor {index} of the array at {hex(arr_start)} "
                        f"is not mapped; keeping the {index} entries before it"
                    )
                    self.descriptors.append(
                        V8Descriptor(f"<field_{index}>", 0, unknown=None)
                    )
                    continue

                key_addr = p.read_pointer(proc_layer, entry_addr)
                # Every descriptor must be recorded so the sequential in-object
                # slot counter stays aligned -- skipping one shifts every later
                # property to the wrong slot.  Names: String key -> the string;
                # Symbol key -> Symbol(description); otherwise a positional
                # placeholder.
                key_name = ""
                if key_addr and proc_layer.is_valid(key_addr, t):
                    key_name = self._read_string(
                        key_addr, proc_layer
                    ) or self._read_symbol_name(key_addr, proc_layer)
                if not key_name:
                    key_name = f"<field_{index}>"

                value_raw = p.read_raw_tagged(proc_layer, entry_addr + 2 * t) or 0
                is_accessor = False
                # Classify via PropertyDetails (the 'details' Smi, slot 1):
                # kind bit0 (0=data,1=accessor), location bit5 (0=field,1=descriptor).
                # Only a plain data field (data + field) consumes a sequential
                # in-object/backing slot; everything else stores its value in the
                # descriptor itself, so it must NOT advance the slot counter.
                details_raw = p.read_raw_tagged(proc_layer, entry_addr + 1 * t)
                representation = None
                if details_raw is not None and p.is_smi(details_raw):
                    details = p.smi_value(details_raw)
                    representation = (details >> REPRESENTATION_SHIFT) & 0x7
                    is_accessor = V8ABI.details_kind(details) == 1
                    location_descriptor = p.abi.details_is_descriptor(details)
                    if is_accessor or location_descriptor:
                        unknown = True
                        self.edge_case_descriptors += 1
                    else:
                        field_index = p.abi.details_field_index(
                            details,
                            getattr(self, "in_obj_prop", 0) or 0,
                            V8Object.inobject_property_count(self),
                        )
                else:
                    # Fallback to the value-slot tag heuristic if details isn't a Smi.
                    if value_raw not in (smi1, smi2):
                        nibble = value_raw & 0xF
                        if nibble in (0x1, 0x9) or value_raw == 0:
                            unknown = True
                            self.edge_case_descriptors += 1

                desc_value = p.decode_value(value_raw, entry_addr + 2 * t)
                self.descriptors.append(
                    V8Descriptor(
                        key_name,
                        desc_value,
                        unknown=unknown,
                        is_accessor=is_accessor,
                        field_index=field_index,
                        representation=representation,
                    )
                )
            self._grade_field_indices()
        except Exception as e:
            vollog.debug(
                f"Error parsing descriptors for map at {hex(self.address)}: {str(e)}"
            )
            self.descriptors = []

    def _grade_field_indices(self):
        """Decide whether this map's descriptors carry usable field indices.

        A real V8 map gives every data field a distinct slot below the
        descriptor count.  Garbage bits, all-zero details (which synthetic
        fixtures produce) or a misread location bit break one of those, and
        the caller falls back to counting descriptors in order -- which is
        what V8 itself guarantees for a well-formed map anyway.
        """
        indices = [d.field_index for d in self.descriptors if not d.unknown]
        self.field_index_reliable = bool(indices) and (
            None not in indices
            and len(set(indices)) == len(indices)
            and max(indices) < len(self.descriptors)
        )

    def _is_name(self, proc_layer, key_addr):
        """True if ``key_addr`` points at a Name (String or Symbol)."""
        if not key_addr:
            return False
        p = self.profile
        map_addr = p.read_pointer(proc_layer, key_addr)
        if not map_addr:
            return False
        # read_uint16 returns 0 for an unmapped page, and 0 is itself a valid
        # instance type (INTERNALIZED_TWO_BYTE_STRING_TYPE) below
        # FIRST_NONSTRING_TYPE -- so without this check "could not read" scored
        # as "is a Name", and a wrong descriptor-header or dictionary-stride
        # candidate could win on unreadable slots alone.
        if not proc_layer.is_valid(map_addr + p.map_instance_type_off, 2):
            return False
        it = p.read_uint16(proc_layer, map_addr + p.map_instance_type_off)
        return p.abi.is_name(it)

    def _detect_descriptor_header(self, proc_layer, arr_start, num, entry_size):
        """Find the byte offset of the first descriptor entry.

        The DescriptorArray header grew across V8 versions (``raw_gc_state`` /
        ``flags`` were added), so the computed offset may be off by a slot on
        other builds.  Probe a few candidates and take the first that holds up.

        "Keys look like Names" is necessary but weak on its own: an off-by-one
        candidate lands on the previous entry's value slot, which is often a
        Name too.  So each candidate also has to satisfy an invariant that
        needs no instance type at all -- every entry's details must be a Smi
        whose ``DescriptorPointer`` is inside the array and distinct from its
        neighbours', because those pointers are a permutation of the entry
        indices.  A shifted candidate reads details out of a key or value slot
        and fails that almost immediately.
        """
        p = self.profile
        t = p.tagged_size
        base = p.descriptor_entries_off
        if p.abi.descriptor_header_latched:
            return base
        candidates = []
        for delta in (0, -t, -2 * t, t, 2 * t):
            cand = base + delta
            if cand >= t and cand not in candidates:
                candidates.append(cand)

        # The two u16 counts sit at the head of the array in every version.
        declared = p.read_uint16(proc_layer, arr_start + t)
        check_pointers = 0 < declared <= 1024

        probes = min(num, 4)
        for header in candidates:
            ok = True
            pointers = []
            for i in range(probes):
                entry = arr_start + header + i * entry_size
                if not proc_layer.is_valid(entry, entry_size):
                    ok = False
                    break
                if not self._is_name(proc_layer, p.read_pointer(proc_layer, entry)):
                    ok = False
                    break
                if not check_pointers:
                    continue
                raw = p.read_raw_tagged(proc_layer, entry + t)
                if raw is None or not p.is_smi(raw):
                    ok = False
                    break
                pointer = p.abi.details_pointer(p.smi_value(raw))
                if pointer >= declared:
                    ok = False
                    break
                pointers.append(pointer)
            # Distinct, or all zero: V8 15 leaves DescriptorPointer at 0 until
            # it sorts an array, and most arrays are never sorted (Electron 45
            # / V8 15.6: 2215 of 2312 sampled arrays all zero, the rest
            # permutations).  Requiring distinct pointers rejected every
            # candidate there, and the config object of S1 was read at the
            # default header, one word off -- in single-object mode, where no
            # census had latched the header first.  Keys that are Names and
            # details that are Smis still rule out a shift within an entry.
            if ok and len(set(pointers)) != len(pointers) and any(pointers):
                ok = False
            if ok:
                if header != base:
                    vollog.debug(
                        f"DescriptorArray header detected at {header} (computed {base})"
                    )
                # Probed with the pointer invariant on at least two entries:
                # strong enough to count towards latching the header for
                # the process, after which the probe is skipped.
                if check_pointers and probes >= 2:
                    votes = p.abi.descriptor_header_votes
                    votes[header] = votes.get(header, 0) + 1
                    if votes[header] >= DESCRIPTOR_HEADER_LATCH_VOTES:
                        p.abi.descriptor_entries_off = header
                        p.abi.descriptor_header_latched = True
                        vollog.info(
                            f"V8 ABI: DescriptorArray entries at +{header} "
                            f"(latched after {votes[header]} maps)"
                        )
                return header
        return base

    def _read_symbol_name(self, addr, proc_layer):
        """If ``addr`` is a Symbol, return ``Symbol(<description>)``, else ""."""
        return read_symbol_text(self.profile, proc_layer, addr, self.recursion_depth)

    def _get_type_name(self, proc_layer):
        """Resolve this map's JavaScript type name.

        Several independent routes lead to a name, and a map that fails one may
        still succeed on another, so they are tried in order of reliability:

        1. the prototype's own ``constructor`` property;
        2. this map's constructor, found by walking back pointers to the root
           of its transition tree;
        3. the ``class_name`` of a ``FunctionTemplateInfo`` -- how objects
           created from a C++ API template are named, which covers most of a
           Node.js heap's native handles and has no JSFunction at all.

        When none produces a name, the map still has a *kind* -- the instance
        type says whether it is an ordinary object, a function, a string.
        Reporting that (``JSObject``) beats reporting ``InvalidName_421``, which
        reads as a parse failure, hides the fact that 0x421 is a perfectly
        well-known type, and splits one type across as many histogram buckets as
        the heap has instance types.  The reason a name could not be recovered
        is kept on :attr:`unresolved_reason` for debugging instead of being
        encoded into the name every consumer then has to display.
        """
        p = self.profile
        self.name_source = ""
        self.unresolved_reason = ""
        try:
            # Strings, symbols, oddballs and V8's internal structures are not
            # JSReceivers: they have no prototype chain and no constructor, so
            # every route below is inapplicable and any name it produced would
            # be an artefact.  Measured: without this gate the template scan
            # named 76,723 string instances "object" (instance types 0x43,
            # 0x4C, 0x55, 0x75 ...), 79% of the heap.
            if not self._is_js_receiver():
                self._set_fallback_name("not a JS receiver")
                return

            if not self.is_proto:
                if self.recursion_depth >= 5:
                    self._set_fallback_name("recursion limit reached")
                    return

                if not self.prototype:
                    self._set_fallback_name("map has no prototype pointer")
                    return

                # The constructor is remembered per prototype, and every
                # map of a transition tree shares one prototype: ask before
                # parsing the prototype's map, which is only needed on a
                # miss.
                hit, proto_ctor = _cached_prototype_constructor(
                    proc_layer, self.prototype
                )
                if not hit:
                    # The prototype object's own map.
                    proto_map_addr = p.read_pointer(proc_layer, self.prototype)
                    if not proto_map_addr:
                        self._set_fallback_name("prototype has no map word")
                        return

                    prototype_map = parse_map(
                        proto_map_addr, p, proc_layer, self.recursion_depth + 1
                    )
                    if not prototype_map or not prototype_map.valid:
                        self._set_fallback_name("prototype's map did not parse")
                        return

                    # Get constructor from prototype
                    proto_ctor = _prototype_constructor(
                        self.profile, proc_layer, self.prototype, prototype_map
                    )
                if proto_ctor:
                    self.ctor = proto_ctor
                    name = self._name_from_constructor(self.ctor, proc_layer)
                    if is_valid_type_name(name):
                        self.type_name = name.strip()
                        self.name_source = "prototype.constructor"
                        return
                    # The prototype named a constructor but it did not yield a
                    # name.  Falling straight through to a placeholder here was
                    # the single largest source of unnamed maps: the transition
                    # tree still holds the real constructor, and nothing had
                    # tried it because this branch skipped the back-pointer walk.
                    self.ctor = p.read_pointer(
                        proc_layer, self.address + p.map_constructor_off
                    )
                vollog.debug(f"Walking back pointers for map at {hex(self.address)}")
                self._walk_back_pointers(proc_layer)

            if not self.ctor:
                self._set_fallback_name("no constructor found")
                return

            name = self._name_from_constructor(self.ctor, proc_layer)
            if is_valid_type_name(name):
                self.type_name = name.strip()
                self.name_source = "constructor"
                return

            # Not a JSFunction, or one with no usable name.  Objects built from
            # a C++ API template keep a FunctionTemplateInfo here instead.
            name = self._name_from_template(self.ctor, proc_layer)
            if is_valid_type_name(name):
                self.type_name = name.strip()
                self.name_source = "template.class_name"
                return

            self._set_fallback_name("constructor yielded no name")
        except Exception as e:
            vollog.debug(
                f"Error getting type name for map at {hex(self.address)}: {str(e)}"
            )
            self._set_fallback_name(f"error: {e}")

    def _apply_to_string_tag(self, proc_layer):
        """Name an object by ``Symbol.toStringTag`` where V8 would: when its
        constructor gives no name, or only ``Object`` (S7-30)."""
        try:
            if self.is_proto or self.type_name not in ("Object", "JSObject"):
                return
            if not self._is_js_receiver():
                return
            # The object's own tag first, as V8 starts at the receiver: a
            # module namespace has a null prototype and its "Module" in its
            # own map's descriptors.
            tag = ""
            for d in getattr(self, "descriptors", None) or []:
                if d.name == TO_STRING_TAG_KEY and getattr(d, "unknown", False):
                    tag = _heap_string_value(self.profile, proc_layer, d.desc_value).strip()
                    break
            if not tag and self.prototype:
                tag = _to_string_tag(self.profile, proc_layer, self.prototype, self.recursion_depth + 1)
            if tag and tag != "Object":
                self.type_name = tag
                self.name_source = "Symbol.toStringTag"
        except Exception as exc:
            vollog.debug(f"Symbol.toStringTag for map at {hex(self.address)} not applied: {exc}")

    def _set_fallback_name(self, reason):
        """Name this map by its V8 *kind* when no JS name could be recovered."""
        self.unresolved_reason = reason
        self.name_source = "instance_type"
        self.type_name = kind_name(self.instance_type, self)

    def _is_js_receiver(self):
        """True if this map describes a JS object (something with a prototype).

        JS receiver instance types are the highest ones V8 assigns, above every
        string, symbol, oddball and internal struct.  ``JS_OBJECT_TYPE`` is
        ABI-locked (include/v8-internal.h), and the receiver range begins below
        it -- JSProxy and the global objects sort first -- so the registry's
        learned object/array types and the callable bit fill in the rest rather
        than a hardcoded FIRST_JS_RECEIVER_TYPE that drifts between versions.
        """
        abi = self.profile.abi
        it = self.instance_type
        if abi.is_string(it) or abi.is_symbol(it) or abi.is_oddball(it):
            return False
        if abi.map_type is not None and it == abi.map_type:
            return False  # a Map is not a JS object
        if is_object(it) or is_array(it):
            return True
        if self.is_callable or self.is_proto:
            return True
        return it >= JS_RECEIVER_TYPE_FLOOR

    def _name_from_template(self, addr, proc_layer):
        """Read ``FunctionTemplateInfo.class_name``, or "".

        ``Map::constructor_or_back_pointer`` does not always hold a JSFunction:
        for an object created from a C++ API template it holds a
        ``FunctionTemplateInfo``, whose ``class_name`` is the name the object
        should be reported under.  On a Node.js heap that is most of the native
        surface -- ``TCPWrap``, ``Pipe``, ``FSReqCallback`` and friends -- none
        of which the JSFunction path can ever name.

        The field's offset moves between versions (``TemplateInfo`` has gained
        and lost fields), so rather than hardcode one, scan the object's first
        few tagged slots for an identifier-shaped String.  This mirrors how the
        DescriptorArray header and the dictionary layout are already detected.
        """
        p = self.profile
        try:
            if not addr or not proc_layer.is_valid(addr, p.tagged_size):
                return ""
            map_addr = p.read_pointer(proc_layer, addr)
            if not map_addr:
                return ""
            tmpl_map = parse_map(map_addr, p, proc_layer, self.recursion_depth + 1)
            if not tmpl_map or not tmpl_map.valid:
                return ""
            # A template is neither a JSFunction nor a Map; those are handled by
            # the other routes and must not be re-read as templates.
            if tmpl_map.is_callable or tmpl_map.is_meta_map():
                return ""
            # TemplateInfo begins with Smi fields (serial_number,
            # number_of_properties).  Without this check the slot scan below
            # runs against *any* object that happens to sit in the constructor
            # slot and reports the first identifier-shaped string it finds --
            # which is how unrelated internal structures acquired names.
            if not self._looks_like_template_info(addr, proc_layer):
                return ""
            for slot in range(1, TEMPLATE_SCAN_SLOTS):
                cand = p.read_pointer(proc_layer, addr + slot * p.tagged_size)
                if not cand or not proc_layer.is_valid(cand, p.tagged_size):
                    continue
                # Require a real Name before decoding.  Without this, a stale
                # pointer at whatever identifier-shaped bytes happen to follow
                # is enough to name the map.
                if not self._is_name(proc_layer, cand):
                    continue
                text = _read_seq_name(p, proc_layer, cand, self.recursion_depth + 1)
                if is_valid_type_name(text) and text.strip() not in _ODDBALL_NAMES:
                    return text
        except Exception as e:
            vollog.debug(f"Error reading template class_name at {hex(addr)}: {e}")
        return ""

    def _looks_like_template_info(self, addr, proc_layer):
        """Structural test for a TemplateInfo header.

        The leading fields are small Smis (a serial number and a property
        count), but ``is_smi(0)`` is true, so a run of zeroes passes that test
        alone -- and zero-filled memory with a stale pointer further along is
        exactly what fabricates a class name.  So also require the counts to be
        plausible, and at least one later slot to be a real pointer: every
        template points its property list and class name somewhere, even if
        only at `undefined`.
        """
        p = self.profile
        for slot in (1, 2):
            raw = p.read_raw_tagged(proc_layer, addr + slot * p.tagged_size)
            if raw is None or not p.is_smi(raw):
                return False
            if not 0 <= p.smi_value(raw) < (1 << 20):
                return False
        for slot in range(3, 7):
            raw = p.read_raw_tagged(proc_layer, addr + slot * p.tagged_size)
            if raw is None or raw == 0 or p.is_smi(raw):
                continue
            if proc_layer.is_valid(
                p.to_object_address(raw, addr + slot * p.tagged_size), p.tagged_size
            ):
                return True
        return False

    def shape_signature(self, limit=SHAPE_SIGNATURE_KEYS):
        """``Object{host,port,path}`` -- this map's own descriptor keys.

        A last-resort identity for an anonymous object literal, which has no
        constructor to be named after but does have a distinctive set of
        properties.  Deliberately *not* folded into :attr:`type_name`: every
        distinct shape would become its own histogram bucket.
        """
        names = []
        for desc in self.descriptors or []:
            name = getattr(desc, "name", "")
            if name and not name.startswith("<"):
                names.append(name)
            if len(names) >= limit:
                break
        if not names:
            return ""
        # Count only descriptors that could contribute a name: `<field_N>`
        # placeholders are skipped above, so including them in the total
        # implies keys that do not exist.
        nameable = sum(
            1
            for d in (self.descriptors or [])
            if getattr(d, "name", "") and not d.name.startswith("<")
        )
        truncated = nameable > len(names)
        return f"{self.type_name}{{{','.join(names)}{',...' if truncated else ''}}}"

    def _is_constructor(self, addr, proc_layer):
        """True if the object at ``addr`` is callable *and* usable with ``new``.

        MapBitFields1 carries is_callable (bit 1) and is_constructor (bit 6).
        Prototype methods like ``__lookupGetter__`` are callable but are not
        constructors, so requiring both stops the back-pointer walk from
        landing on a method and reporting its name as the object's type.
        """
        p = self.profile
        try:
            map_addr = p.read_pointer(proc_layer, addr)
            if not map_addr:
                return False
            bit_field = p.read_uint32(proc_layer, map_addr + p.map_bit_field_off) & 0xFF
        except Exception:
            return False
        return bool(
            (bit_field >> p.abi.bf1_callable_shift) & 1
            and (bit_field >> p.abi.bf1_ctor_shift) & 1
        )

    def _name_from_constructor(self, ctor_addr, proc_layer):
        """Resolve the JS type name from a constructor JSFunction.

        Delegates the JSFunction -> SharedFunctionInfo step to
        :func:`read_function_sfi`, which scores the candidate offsets rather
        than taking the first that dereferences.  Keeping a second copy of that
        decision here is how the two paths drifted before: the offset depends on
        whether the build enables leaptiering, and guessing wrong yields another
        pointer-shaped object rather than an error.
        """
        if not self._is_constructor(ctor_addr, proc_layer):
            return None
        sfi_addr = read_function_sfi(
            self.profile, proc_layer, ctor_addr, self.recursion_depth + 1
        )
        if not sfi_addr:
            return None
        # Use the SFI just resolved: read_function_name would score the
        # candidate offsets all over again, and this runs once per map.
        candidate = _function_name_from_sfi(
            self.profile, proc_layer, sfi_addr, self.recursion_depth + 1
        )
        # The name the program stored on the function wins from V8 14.2, as
        # in its GetDebugName; up to 14.1 the source name stands (S7-30).
        own = _own_name_property(self.profile, proc_layer, ctor_addr, self.recursion_depth + 1)
        if own and own != (candidate or "").strip() and stored_name_names_class(self.profile, proc_layer):
            return own
        if not is_valid_type_name(candidate):
            return None
        # is_valid_type_name validates the *stripped* name, so store that:
        # otherwise "Foo\n" is accepted and then never matches --type-name and
        # puts a newline into --dump-dir filenames.
        return candidate.strip()

    def is_meta_map(self):
        """Check if this map is the meta map (its map word points to itself)."""
        return bool(self.meta_map) and self.address == self.meta_map

    def is_map(self, addr, proc_layer):
        """Check whether the object at ``addr`` is itself a Map (map word == a meta map)."""
        try:
            word = self.profile.read_pointer(proc_layer, addr)
            return word == self.meta_map or word in self.profile.meta_map_addrs
        except Exception as e:
            vollog.debug(f"Error in is_map: {str(e)}")
            return False

    def _read_string(self, addr, layer):
        """Read a name string at ``addr`` -- used for descriptor keys and names.

        Delegates to :func:`_read_seq_name`.  These were two byte-for-byte
        copies of the same decoder and had to be patched in lockstep twice
        (UTF-8 -> Latin-1, then the full-representation fallback); the next
        divergence would decode descriptor keys differently from function names.
        """
        return _read_seq_name(self.profile, layer, addr, self.recursion_depth + 1)

    def _walk_back_pointers(self, proc_layer):
        """Resolve the constructor by walking a transition tree to its root.

        ``Map::constructor_or_back_pointer`` holds the constructor only for the
        *root* map of a transition tree; every other map in the tree holds a
        back pointer to its parent.  V8 resolves this with::

            Object c = constructor_or_back_pointer();
            while (IsMap(c)) c = Map::cast(c).constructor_or_back_pointer();

        -- that is, while the value is a Map, read *that map's own* constructor
        slot.  Reading the map word of the value instead walks to the meta map
        (every Map's map word points there), whose constructor slot is one
        heap-wide constant, so every map entering the walk converged on the same
        wrong answer and reported ``InvalidName_<type>``; and when the value was
        already the right JSFunction it got replaced by the constructor of the
        *function's* map, i.e. ``Function``.

        A transition chain gains one map per property added, so the iteration
        bound has to allow for ordinary objects with many properties rather than
        the handful a hidden-class chain was assumed to need.
        """
        vollog.debug(f"Walking back pointers for map at {hex(self.address)}")
        p = self.profile
        try:
            current = self.ctor  # untagged constructor/back-pointer address
            seen = {current}
            for _ in range(MAX_TRANSITION_DEPTH):
                if not current or not proc_layer.is_valid(current, p.tagged_size):
                    break
                if not self.is_map(current, proc_layer):
                    break  # a non-Map value is the constructor itself
                next_ctor = p.read_pointer(proc_layer, current + p.map_constructor_off)
                if not next_ctor or next_ctor in seen:
                    break
                seen.add(next_ctor)
                self.ctor = next_ctor
                current = next_ctor
        except Exception as e:
            vollog.debug(f"Error in _walk_back_pointers: {str(e)}")


class NotCaptured(str):
    """A value whose memory is not in the image.

    A ``str`` subclass, so it renders, serialises and flattens like text
    (``<not captured>``, without quotes: :func:`describe_heap_value` prints a
    non-integer with ``str()``), while every consumer that looks for a number
    or a heap reference (``isinstance(value, int)``) passes it by.  Before
    it, a missing slot, number or bucket came out as 0, 0.0 or nothing.
    """

    __slots__ = ()


NOT_CAPTURED = NotCaptured("<not captured>")
#: The entry a decoded dictionary gets when buckets were not in the image,
#: next to ``__truncated__`` (a capacity over the cap).
NOT_CAPTURED_KEY = "__not_captured__"
#: How many of a dictionary's properties have a name that is an external
#: string whose characters were not read (stage-3 recheck of decoder 31).
UNNAMED_KEY = "__unnamed__"
#: Nothing is missing from the image, but a word that must be a pointer is
#: none: mostly memory that only looks like an object (P3-12, P9-09).
INVALID_KEY = "__invalid__"
#: Every key the decoder itself adds to an object's properties.  A filter
#: for "starts with __" took real names too: `__esModule` of an ES module,
#: `__wasm_call_ctors` and `__heap_base` of a WebAssembly instance (S8-23).
MARKER_KEYS = frozenset(
    {"__truncated__", NOT_CAPTURED_KEY, UNNAMED_KEY, INVALID_KEY,
     "__elements_not_captured__", "__elements_truncated__"}
)


def _is_marker_key(key) -> bool:
    return str(key) in MARKER_KEYS


def _unnamed_note(count: int) -> str:
    """The value under UNNAMED_KEY: properties that are there and whose name
    gave no text -- an external string whose characters were not read, a name
    longer than NAME_MAX_CHARS, or one whose characters are not in the image."""
    return f"{count} propert{'y' if count == 1 else 'ies'} whose name was not read"


def _is_external_string_at(profile, proc_layer, addr) -> bool:
    """Is the object at ``addr`` an ExternalString?"""
    p = profile
    if not addr or not proc_layer.is_valid(addr, p.tagged_size):
        return False
    map_addr = p.read_pointer(proc_layer, addr)
    if not map_addr or not proc_layer.is_valid(map_addr + p.map_instance_type_off, 2):
        return False
    it = p.read_uint16(proc_layer, map_addr + p.map_instance_type_off)
    return is_string(it) and string_representation(it) == EXTERNAL_STRING_TAG


class HeapRef(int):
    """An untagged heap-object address stored as a property value.

    ``V8Object.data`` keeps object-valued properties as plain addresses and
    Smis as plain ints, and the renderers had to guess which was which --
    probing an odd Smi as a tagged pointer and reporting whatever object
    happened to sit at ``value - 1``.  A pointer is now this ``int``
    subclass: it compares and serialises as the same number, and a renderer
    that sees one knows it is an address and nothing else.
    """

    __slots__ = ()


class AccessorRef(HeapRef):
    """The address of an AccessorPair, stored under the property it defines."""

    __slots__ = ()


class WeakHeapRef(HeapRef):
    """The target of a weak reference (tag bits ``11``): V8's internal lists
    -- a script's functions, a map's transitions, feedback -- hold these, and
    the object may be collected at any time.  Decoded as a strong pointer it
    was the address 2 bytes past the object (P5-14)."""

    __slots__ = ()


class ClearedWeak(str):
    """What a weak slot holds once its target was collected."""


#: The value of a cleared weak slot.
CLEARED_WEAK = ClearedWeak("<cleared weak reference>")


#: ``PropertyDetails.representation`` -- bits 6-8 on every layout considered
#: (after kind, location/constness and the three attribute bits in either
#: order); ``kDouble`` is 2 throughout.
REPRESENTATION_SHIFT = 6
REPRESENTATION_DOUBLE = 2


class V8Descriptor:
    def __init__(
        self,
        name,
        desc_value,
        unknown=None,
        is_accessor=False,
        field_index=None,
        representation=None,
    ):
        self.name = name
        self.desc_value = desc_value
        #: PropertyDetails.representation (None when details were unreadable).
        self.representation = representation
        self.unknown = unknown  # value lives in the descriptor, not a slot
        self.is_accessor = is_accessor  # getter/setter (AccessorPair) rather than data
        #: Which field slot this data property occupies, straight out of
        #: PropertyDetails.  V8 itself binds values this way
        #: (FieldIndex::ForDetails), so it is exact even when a neighbouring
        #: descriptor is misread -- counting positions instead makes one bad
        #: entry shift every property after it.
        self.field_index = field_index


#: What a string reads as when its length word is not in the image (S8-15).
STRING_LENGTH_NOT_CAPTURED = "<string not captured, length not in the image>"


def _utf16_units(text: str) -> int:
    """The length of ``text`` as V8 counts it: UTF-16 code units.

    A character outside the basic plane (an emoji) is one Python character
    and two units, so comparing ``len(text)`` with a string's declared length
    took a complete string holding one for a truncated one (R-050, P3-19).
    """
    if text.isascii():
        return len(text)
    return len(text) + sum(1 for ch in text if ord(ch) > 0xFFFF)


def _coerce_text(value) -> str:
    """Coerce a string preview (str or bytes) to text."""
    if isinstance(value, bytes):
        try:
            return value.decode("utf-8", "replace")
        except Exception:
            return value.decode("latin-1", "replace")
    return value if isinstance(value, str) else ("" if value is None else str(value))


class V8String:
    """Decodes a V8 String of any representation.

    Dispatch is by the *representation* and *encoding* bits of the instance type
    (seq/cons/sliced/thin/external x one-byte/two-byte), derived from stable bit
    masks rather than hard-coded enum values, so it works across V8 versions and
    both tagged sizes.
    """

    def __init__(self, address, mp, proc_layer, depth: int = 0):
        self.address = address
        self.proc_layer = proc_layer
        self.profile = getattr(mp, "profile", None)
        self.data_truncated = False
        self.data = ""
        self.length = 0
        # True when ``data`` is the decoder's own "<... len=N>" text for a
        # string whose characters are not in the image.  Decided where that
        # text is made, never from the text: a real string may read the same
        # (P3-03).
        self.placeholder = False
        self._string_metadata: Optional[Dict[str, Any]] = None
        self._preview_limit = get_string_preview_limit()
        # How many indirect strings were followed to reach this one; bounds
        # sliced/thin chains so corrupt links can't exhaust the Python stack.
        self._depth = depth

        # Ensure map has a numeric address
        if hasattr(mp, "address"):
            if isinstance(mp.address, str):
                try:
                    mp.address = int(mp.address, 16)
                except ValueError:
                    mp.address = 0
        else:
            mp.address = 0

        self.map = mp
        if self.profile is None:
            self._set_preview("", {"kind": "no-profile"})
            return
        self._parse_start(proc_layer)

    def _set_preview(
        self,
        preview: Any,
        metadata: Optional[Dict[str, Any]] = None,
        truncated: bool = False,
        placeholder: bool = False,
    ) -> None:
        """Stores the preview data and associated metadata."""
        self.data = preview
        self.data_truncated = truncated
        self.placeholder = placeholder
        if metadata:
            metadata.setdefault("length", getattr(self, "length", 0))
        self._string_metadata = metadata

    def _contiguous_preview(
        self,
        proc_layer,
        data_start: int,
        total_chars: int,
        char_size: int = 1,
        decode: bool = True,
    ) -> None:
        """Reads a contiguous (sequential) string, respecting the preview limit.

        One-byte strings are Latin-1; two-byte strings are UTF-16LE.
        """
        if total_chars < 0:
            total_chars = 0
        preview_limit = self._preview_limit
        if preview_limit and preview_limit > 0:
            preview_chars = min(total_chars, preview_limit)
        else:
            # 0 disables the *display* limit, not the sanity bound: a corrupt
            # length field would otherwise drive a multi-gigabyte page walk.
            preview_chars = min(total_chars, STRING_HARD_MAX_CHARS)

        bytes_to_read = preview_chars * char_size
        data_bytes = bytearray()
        curr_len = 0
        while curr_len < bytes_to_read:
            chunk_limit = PAGE_SIZE - ((data_start + curr_len) % PAGE_SIZE)
            chunk_len = min(bytes_to_read - curr_len, chunk_limit)
            # read(pad=True) fills unmapped pages with zeros instead of
            # raising, so the layer has to be asked directly -- otherwise a
            # string running off the end of the captured region comes back
            # padded and is reported as if it were complete.
            if not proc_layer.is_valid(data_start + curr_len, chunk_len):
                vollog.debug(
                    f"String at {hex(self.address)} runs into unmapped memory "
                    f"at {hex(data_start + curr_len)}; keeping the first "
                    f"{curr_len} byte(s)"
                )
                break
            try:
                data_bytes.extend(
                    proc_layer.read(data_start + curr_len, chunk_len, pad=True)
                )
            except Exception as exc:
                vollog.debug(
                    f"Failed reading string segment at {hex(data_start + curr_len)}: {exc}"
                )
                break
            curr_len += chunk_len

        raw_bytes = bytes(data_bytes)
        if decode:
            codec = "utf-16-le" if char_size == 2 else "latin-1"
            preview = raw_bytes.decode(codec, "replace")
        else:
            preview = raw_bytes

        # Short reads count as truncation too: claiming a string is complete
        # when part of it was never captured is the one thing a forensic tool
        # must not do.
        truncated = total_chars > preview_chars or curr_len < bytes_to_read
        if truncated:
            vollog.debug(
                f"String at {hex(self.address)} truncated to {preview_chars} characters (original {total_chars})"
            )

        self._set_preview(
            preview,
            {
                "kind": "contiguous",
                "start": data_start,
                "char_size": char_size,
                "decode": decode,
            },
            truncated,
        )

    def _parse_start(self, proc_layer):
        p = self.profile
        if not proc_layer.is_valid(self.address + p.string_length_off, 4):
            # The map word is the last word of a page and the next page is
            # not in the image: read_uint32 answers 0 there, and the string
            # was printed as a complete "" (S8-15: 14 on the VS Code window).
            self._set_preview(
                STRING_LENGTH_NOT_CAPTURED,
                {"kind": "unknown", "reason": "length not in the capture"},
                truncated=True,
                placeholder=True,
            )
            return
        self.length = p.read_uint32(proc_layer, self.address + p.string_length_off)
        it = self.map.instance_type
        rep = string_representation(it)
        one_byte = string_is_one_byte(it)

        if rep == SEQ_STRING_TAG:
            self._parse_seq(proc_layer, one_byte)
        elif rep == CONS_STRING_TAG:
            self._parse_cons(proc_layer)
        elif rep == SLICED_STRING_TAG:
            self._parse_sliced(proc_layer)
        elif rep == THIN_STRING_TAG:
            self._parse_indirect(proc_layer, "thin")
        elif rep == EXTERNAL_STRING_TAG:
            self._parse_external(proc_layer, one_byte)
        else:
            self._set_preview("", {"kind": "unknown"})

    def _parse_external(self, proc_layer, one_byte):
        """Read the characters of an ExternalString, or say why we cannot.

        Node keeps its built-in module sources, and anything handed to V8 as an
        external resource, outside the heap: the string object holds a pointer
        to a C++ resource and a cached pointer straight to the characters.  On
        a build with the sandbox those are indices into the external pointer
        table, which is not reachable from the tagged heap, so there the honest
        answer is still a placeholder.
        """
        p = self.profile
        handle = 0
        uncached = string_is_uncached_external(self.map.instance_type)
        if uncached:
            # One slot, not two: the characters are reached through the
            # resource object (S7-29).
            data_ptr, handle, reason = uncached_external_string_data(
                p, proc_layer, self.address, self.length
            )
            if not data_ptr:
                self._set_preview(
                    f"<external string, len={self.length}>",
                    {"kind": "external", "reason": reason, "handle": handle,
                     "uncached": True},
                    truncated=True,
                    placeholder=True,
                )
                return
        elif p.external_pointers_are_handles:
            _resource, handle = external_string_handles(p, proc_layer, self.address)
            data_ptr = resolve_string_data(p, proc_layer, handle, owner=self.address)
            if not data_ptr:
                reason = (
                    "sandboxed: external pointer table not located"
                    if not getattr(p, "external_pointer_table", 0)
                    else f"sandboxed: handle {hex(handle)} not resolved"
                )
                self._set_preview(
                    f"<external string, len={self.length}>",
                    {"kind": "external", "reason": reason, "handle": handle},
                    truncated=True,
                    placeholder=True,
                )
                return
        try:
            if not handle and not uncached:
                data_ptr = p.read_uint64(
                    proc_layer, self.address + p.external_resource_data_off
                )
            width = 1 if one_byte else 2
            limit = min(
                self.length, get_string_preview_limit() or STRING_HARD_MAX_CHARS
            )
            want = limit * width
            # The resource is a C++ buffer outside the heap, and an image may
            # hold only its first pages (F39: 1 of 293 on a 1.2 MB string).
            # Read the captured prefix, as V8Buffers does, and say what is
            # missing, rather than demanding the whole range.
            readable = (
                _readable_prefix(proc_layer, data_ptr, want)
                if data_ptr and want and data_ptr % 2 == 0
                else 0
            )
            readable -= readable % width
            if readable >= width:
                raw = proc_layer.read(data_ptr, readable, pad=True)
                if handle and (
                    not _external_bytes_belong(raw, one_byte)
                    or (
                        not uncached
                        and _external_entry_taken(p, handle, data_ptr, self.length)
                    )
                ):
                    # The table entry now serves another string (X-10).
                    self._set_preview(
                        f"<external string, len={self.length}>",
                        {"kind": "external", "handle": handle,
                         "reason": EXTERNAL_ENTRY_REUSED},
                        truncated=True,
                        placeholder=True,
                    )
                    return
                text = (
                    raw.decode("latin-1")
                    if one_byte
                    else raw.decode("utf-16-le", errors="replace")
                )
                meta = {"kind": "external", "resource_data": data_ptr}
                if uncached:
                    meta["uncached"] = True
                if handle:
                    meta["handle"] = handle
                partial = readable < self.length * width
                if readable < want:
                    meta["partial"] = (readable, self.length * width)
                    meta["reason"] = f"partial: {readable} of {self.length * width} bytes captured"
                self._set_preview(text, meta, truncated=partial)
                return
        except Exception as exc:
            vollog.debug(f"External string read failed at {hex(self.address)}: {exc}")
        self._set_preview(
            f"<external string, len={self.length}>",
            {"kind": "external", "reason": "characters not in the capture"},
            truncated=True,
            placeholder=True,
        )

    def _parse_seq(self, proc_layer, one_byte):
        try:
            data_start = self.address + self.profile.string_data_off
            char_size = 1 if one_byte else 2
            self._contiguous_preview(
                proc_layer, data_start, self.length, char_size=char_size, decode=True
            )
        except Exception as e:
            vollog.debug(f"Error parsing seq string at {hex(self.address)}: {str(e)}")
            self._set_preview("", {"kind": "contiguous"})

    def _read_child(self, addr, proc_layer):
        """Parse a child/parent string at ``addr`` and return its text."""
        # A string that points at itself is corruption; following it would spin.
        if not addr or addr == self.address:
            return ""
        if self._depth >= STRING_MAX_DEPTH:
            vollog.debug(
                f"String at {hex(self.address)} hit the indirection depth limit"
            )
            self.data_truncated = True
            return ""
        p = self.profile
        map_addr = p.read_pointer(proc_layer, addr)
        if not map_addr:
            return ""
        child_map = parse_map(map_addr, p, proc_layer)
        if (
            not child_map
            or not child_map.valid
            or not is_string(child_map.instance_type)
        ):
            return ""
        child = V8String(addr, child_map, proc_layer, depth=self._depth + 1)
        if child.data_truncated:
            self.data_truncated = True
        if child.placeholder:
            # The placeholder of an external string whose characters are not
            # in the image is not text: a slice of it read "rnal string, "
            # as the property's value (R-005).  Asked of the child, not of
            # its text, which may really read like that (P3-03).
            self.data_truncated = True
            self._child_placeholder = True
            return ""
        return _coerce_text(child.data)

    def _parse_cons(self, proc_layer):
        """Flatten a ConsString (rope) with an explicit stack.

        Ropes built by repeated concatenation are left-leaning and can be
        thousands of nodes deep, so the tree is walked iteratively instead of
        recursing through ``_read_child``.  A node budget bounds the walk if the
        links turn out to be cyclic.
        """
        p = self.profile
        limit = self._preview_limit
        layer_key = getattr(proc_layer, "name", id(proc_layer))
        own_key = (layer_key, self.address, limit)
        cached = _CONS_TEXT_CACHE.get(own_key)
        if cached is not None:
            self._set_preview(
                cached[0], {"kind": "cons"}, truncated=cached[1] or self.data_truncated
            )
            return
        parts: List[str] = []
        total_chars = 0
        nodes = 0
        budget = min(max(CONS_MAX_NODES, 2 * int(self.length or 0) + 1), CONS_HARD_MAX_NODES)
        truncated = False
        stack = [self.address]
        try:
            while stack:
                if limit and limit > 0 and total_chars >= limit:
                    truncated = True
                    break
                addr = stack.pop()
                if not addr:
                    # A half is never null in V8; 0 is a word not in the image.
                    truncated = True
                    break
                nodes += 1
                if nodes > budget:
                    vollog.warning(
                        f"Concatenated string at {hex(self.address)} ({self.length} characters) "
                        f"has more than {budget} pieces; the first {total_chars} characters were read"
                    )
                    truncated = True
                    break
                if addr != self.address:
                    # A rope already flattened in this process, with the same
                    # limit: its text stands for its whole subtree (X-11).  A
                    # child cut short (by the limit or a missing page) cuts its
                    # parent short too, so its flag carries over unchanged.
                    sub = _CONS_TEXT_CACHE.get((layer_key, addr, limit))
                    if sub is not None:
                        if sub[0]:
                            parts.append(sub[0])
                            total_chars += len(sub[0])
                        if sub[1]:
                            # That subtree stopped at a gap: what follows it
                            # would be spliced on (S8-10).
                            truncated = True
                            break
                        continue

                # A piece that cannot be read ends the text here.  Walking on
                # joined what stood before the gap to what stood after it:
                # `var(--vscode-)` for `var(--vscode-widget-border)` on a
                # window with paged-out pages (S8-10).  Only the prefix up to
                # the first gap is a text the program held.
                map_addr = p.read_pointer(proc_layer, addr)
                if not map_addr:
                    truncated = True
                    break
                node_map = parse_map(map_addr, p, proc_layer)
                if (
                    not node_map
                    or not node_map.valid
                    or not is_string(node_map.instance_type)
                ):
                    truncated = True
                    break

                if string_representation(node_map.instance_type) == CONS_STRING_TAG:
                    # Push the right half first so the left half is consumed first.
                    stack.append(p.read_pointer(proc_layer, addr + p.cons_second_off))
                    stack.append(p.read_pointer(proc_layer, addr + p.cons_first_off))
                    continue

                # A leaf (seq/sliced/thin/external): decode it normally.
                leaf = V8String(addr, node_map, proc_layer, depth=self._depth + 1)
                if leaf.placeholder:
                    truncated = True  # R-005: not part of the text (P3-03: asked of the leaf)
                    break  # S8-10: nothing after a missing piece
                text = _coerce_text(leaf.data)
                if text:
                    parts.append(text)
                    total_chars += len(text)
                if leaf.data_truncated:
                    # The piece itself stops short: the rest of the rope
                    # would not follow on from its text (S8-10).
                    truncated = True
                    break

            combined = "".join(parts)
            if limit and limit > 0 and len(combined) > limit:
                combined = combined[:limit]
                truncated = True
            elif _utf16_units(combined) < self.length:
                truncated = True
            _CONS_TEXT_CACHE[own_key] = (combined, truncated)
            _CONS_TEXT_CACHE_CHARS[0] += len(combined)
            while _CONS_TEXT_CACHE_CHARS[0] > CONS_TEXT_CACHE_MAX_CHARS and _CONS_TEXT_CACHE:
                _key, (old, _flag) = _CONS_TEXT_CACHE.popitem(last=False)
                _CONS_TEXT_CACHE_CHARS[0] -= len(old)
            self._set_preview(
                combined, {"kind": "cons"}, truncated=truncated or self.data_truncated
            )
        except Exception as e:
            vollog.debug(f"Error parsing cons string at {hex(self.address)}: {str(e)}")
            self._set_preview("", {"kind": "cons"}, truncated=True)

    def _parse_sliced(self, proc_layer):
        try:
            p = self.profile
            parent_addr = p.read_pointer(
                proc_layer, self.address + p.indirect_parent_off
            )
            off_raw = p.read_raw_tagged(
                proc_layer, self.address + p.indirect_parent_off + p.tagged_size
            )
            start = (
                p.smi_value(off_raw)
                if (off_raw is not None and p.is_smi(off_raw))
                else 0
            )
            if start < 0:
                start = 0
            if self._read_slice_of_flat_parent(proc_layer, parent_addr, start):
                return
            parent_text = self._read_child(parent_addr, proc_layer)
            # `offset` and `length` are UTF-16 code units.  Slicing the decoded
            # Python string indexes code points, so every astral character
            # (an emoji, a CJK extension) before the offset shifts the window
            # left by one and the slice starts mid-word.
            if parent_text:
                units = parent_text.encode("utf-16-le", "surrogatepass")
                text = units[2 * start : 2 * (start + self.length)].decode(
                    "utf-16-le", "replace"
                )
            else:
                text = ""
            if not text and self.data_truncated:
                # Its parent's characters are not in the image (R-005).
                self._set_preview(
                    f"<string not captured, len={self.length}>",
                    {"kind": "sliced", "reason": "the parent's characters are not in the image"},
                    truncated=True,
                    placeholder=True,
                )
                return
            self._apply_limit_and_set(text, {"kind": "sliced"})
        except Exception as e:
            vollog.debug(
                f"Error parsing sliced string at {hex(self.address)}: {str(e)}"
            )
            self._set_preview("", {"kind": "sliced"}, truncated=True)

    def _read_slice_of_flat_parent(self, proc_layer, parent_addr, start) -> bool:
        """Read ``[start, start + length)`` straight out of a flat parent.

        V8 flattens before it slices, so a SlicedString's parent is always a
        sequential or an external string -- never a cons, a slice or a thin
        one.  The slice used to be taken from the parent decoded as a whole
        *under the preview limit*, so a substring whose range lay past the
        first 64K characters of a large source or body came back empty, and
        every slice re-decoded up to 64K characters to yield a few.  Reading
        the parent's characters at the offset costs one short read and has
        no window to fall outside of.

        Returns False when the parent is not flat (or unreadable), leaving
        the caller to its general path.
        """
        p = self.profile
        if not parent_addr or parent_addr == self.address:
            return False
        map_addr = p.read_pointer(proc_layer, parent_addr)
        if not map_addr:
            return False
        parent_map = parse_map(map_addr, p, proc_layer)
        if not parent_map or not parent_map.valid or not is_string(parent_map.instance_type):
            return False
        it = parent_map.instance_type
        rep = string_representation(it)
        char_size = 1 if string_is_one_byte(it) else 2
        parent_length = p.read_uint32(proc_layer, parent_addr + p.string_length_off)
        if parent_length > STRING_HARD_MAX_CHARS or start > parent_length:
            return False
        length = min(self.length, parent_length - start)

        if rep == SEQ_STRING_TAG:
            data_start = parent_addr + p.string_data_off + start * char_size
            self._contiguous_preview(proc_layer, data_start, length, char_size=char_size)
            self._string_metadata["kind"] = "sliced"
            self.data_truncated = self.data_truncated or length < self.length
            return True

        if rep == EXTERNAL_STRING_TAG:
            if string_is_uncached_external(parent_map.instance_type):
                data_ptr, _handle, _reason = uncached_external_string_data(
                    p, proc_layer, parent_addr,
                    p.read_uint32(proc_layer, parent_addr + p.string_length_off),
                )
            elif p.external_pointers_are_handles:
                _resource, handle = external_string_handles(p, proc_layer, parent_addr)
                data_ptr = resolve_string_data(p, proc_layer, handle, owner=parent_addr)
                parent_length = p.read_uint32(proc_layer, parent_addr + p.string_length_off)
                if data_ptr and _external_entry_taken(p, handle, data_ptr, parent_length):
                    return False
            else:
                data_ptr = p.read_uint64(
                    proc_layer, parent_addr + p.external_resource_data_off
                )
            if not data_ptr or data_ptr % 2:
                return False
            self._contiguous_preview(
                proc_layer, data_ptr + start * char_size, length, char_size=char_size
            )
            self._string_metadata["kind"] = "sliced"
            self.data_truncated = self.data_truncated or length < self.length
            return True
        return False

    def _parse_indirect(self, proc_layer, kind):
        try:
            p = self.profile
            target_addr = p.read_pointer(
                proc_layer, self.address + p.indirect_parent_off
            )
            text = self._read_child(target_addr, proc_layer)
            if not text and getattr(self, "_child_placeholder", False):
                # Its target's characters are not in the image: say so, as
                # a sliced string does, rather than show an empty string.
                self._set_preview(
                    f"<string not captured, len={self.length}>",
                    {"kind": kind, "reason": "the target's characters are not in the image"},
                    truncated=True,
                    placeholder=True,
                )
                return
            self._apply_limit_and_set(text, {"kind": kind})
        except Exception as e:
            vollog.debug(
                f"Error parsing {kind} string at {hex(self.address)}: {str(e)}"
            )
            self._set_preview("", {"kind": kind}, truncated=True)

    def _apply_limit_and_set(self, text, metadata):
        limit = self._preview_limit
        truncated = self.data_truncated or _utf16_units(text) < self.length
        if limit and limit > 0 and len(text) > limit:
            text = text[:limit]
            truncated = True
        self._set_preview(text, metadata, truncated=truncated)


#: What a FixedDoubleArray's hole and stored ``undefined`` are kept as.
DOUBLE_HOLE_TEXT = "<hole>"
DOUBLE_UNDEFINED_TEXT = "<undefined>"


def _is_bare_element(item) -> bool:
    """Is ``item`` of :attr:`V8Array.data` an element of a decimal array?

    Those are kept as the number itself (or the word for a hole), in order
    from index 0; every other element is a ``[name, kind, value, ...]``
    record, and any other text is a note of the decoder's.
    """
    return isinstance(item, float) or item in (DOUBLE_HOLE_TEXT, DOUBLE_UNDEFINED_TEXT)


class V8Array:
    """Parses V8 array-shaped objects into a list of decoded elements.

    Two distinct layouts are handled:

    * a **FixedArray** backing store -- a Smi length at ``array_length_off``
      followed by tagged element slots; and
    * a **JSArray**, whose own slots are ``{map, properties, elements, length}``.
      Its elements live in a *separate* FixedArray reached through the
      ``elements`` pointer, so reading a JSArray as a FixedArray finds
      ``properties_or_hash`` where the length should be and decodes nothing.

    Element classification (smi/string/array/object) uses the instance-type
    registry.
    """

    def __init__(self, address, mp, proc_layer, assume_array=False):
        self.address = address
        self.map = mp
        self.profile = getattr(mp, "profile", None)
        #: Set by a caller that already established this is array-shaped by
        #: other means (a variable-size map with no registry to consult).
        self.assume_array = assume_array
        self.length = 0
        self.data = []
        #: Set when the length field held an implausible value, so `length` is
        #: 0 rather than the garbage read and must not be used as a size.
        self.length_unreliable = False
        self.declared_length = 0
        #: True when the array is longer than ARRAY_MAX_ELEMENTS and only its
        #: first elements were decoded.
        self.data_truncated = False
        # For a JSArray this is the FixedArray the elements were read from.
        self.elements_address = 0
        if self.profile is None:
            return
        self._parse_start(proc_layer)

    def _parse_start(self, proc_layer):
        # `assume_array` matters: get_object_by_addr builds a V8Array for a
        # variable-size map when no registry is active, and this check used to
        # reject it straight back -- so single-object mode returned an empty
        # array for exactly the case the branch exists to handle.
        if not (self.assume_array or _is_array_map(self.map)):
            self.data = []
            return
        # A JSArray has a fixed instance size; FixedArray-family objects carry
        # the variable-size sentinel.  Only the former has a separate elements
        # store to follow.
        if not is_variable_size(self.map):
            self._parse_js_array(proc_layer)
        else:
            self._parse_basic(proc_layer)

    def _parse_js_array(self, proc_layer):
        """Decode a JSArray by following its ``elements`` backing store."""
        p = self.profile
        try:
            elements_at = self.address + p.jsobject_elements_off
            elements = p.read_pointer(proc_layer, elements_at)
            raw_len = p.read_raw_tagged(proc_layer, self.address + p.jsarray_length_off)
            declared = (
                p.smi_value(raw_len)
                if (raw_len is not None and p.is_smi(raw_len))
                else -1
            )

            if not elements or not proc_layer.is_valid(elements, p.tagged_size):
                self.length = max(declared, 0)
                self.data = []
                if elements and declared:
                    # Said, not shown as an empty array (R-059, S8-25).
                    self.data = [f"<elements store {hex(elements)} not in the image>"]
                elif not proc_layer.is_valid(elements_at, p.tagged_size):
                    # The array starts in the last words of a page and the
                    # next page is missing: its elements and its length are
                    # unknown.  It printed as [] (P9-06).
                    self.data = ["<the array's elements pointer is not in the image>"]
                    self.length_unreliable = True
                return

            self.elements_address = elements

            # Only the fast *object* kinds keep tagged values in a FixedArray.
            # Doubles live in a FixedDoubleArray as raw IEEE-754 (8 bytes each,
            # regardless of tagged size), dictionary elements in a
            # NumberDictionary whose header slots are not elements at all, and a
            # typed array's store is a ByteArray whose Smi length counts bytes.
            # Decoding any of those as tagged slots yields invented values and,
            # for the ByteArray case, reads far past the object.
            kind = getattr(self.map, "elements_kind", None)
            if kind is not None and kind in DOUBLE_ELEMENTS_KINDS:
                self._parse_double_elements(proc_layer, elements, declared)
                return
            # DICTIONARY_ELEMENTS is 12 before SHARED_ARRAY_ELEMENTS was added
            # and 13 after, and neither the era nor the elements-kind width
            # decides which -- so confirm from the store's own shape before
            # declaring the array sparse.  Getting this wrong either walks a
            # NumberDictionary's hash buckets as if they were elements, or
            # refuses to decode an ordinary array.
            if kind is not None and kind in p.abi.dictionary_elements_candidates:
                if looks_like_number_dictionary(p, proc_layer, elements):
                    p.abi.dictionary_elements_kind = kind
                    self.length = max(declared, 0)
                    self.sparse = True
                    stats: Dict[str, int] = {}
                    entries = read_number_dictionary(p, proc_layer, elements, stats=stats)
                    self.data = [
                        [f"[{index}]"] + self._parse_property(raw, slot, proc_layer)
                        for index, raw, slot in entries or []
                    ]
                    if stats.get("cut"):
                        self.data.append(
                            f"<{len(entries)} of {stats['live']} entries shown, in table order>"
                        )
                        self.data_truncated = True
                    if stats.get("missing"):
                        self.data.append(
                            f"<{stats['missing']} of {stats['capacity']} buckets not in the image>"
                        )
                        self.data_truncated = True
                    if not self.data:
                        self.data = [f"<dictionary elements @ {hex(elements)}: no entries>"]
                    return

            # The backing store is a FixedArray: reuse the plain path against
            # it, passing the JSArray's own length so the spare capacity is
            # never decoded.  Trimming afterwards by list position was wrong
            # whenever a slot had been skipped, and a declared length of 0
            # silently replaced the corruption marker with an empty list.
            self._parse_basic(
                proc_layer, base=elements, count=declared if declared >= 0 else None
            )
        except Exception as e:
            vollog.debug(f"Error parsing JSArray at {hex(self.address)}: {str(e)}")
            self.data = ["Error parsing array"]

    def _parse_double_elements(self, proc_layer, elements, declared):
        """Decode a FixedDoubleArray backing store.

        Its values are raw doubles, always 8 bytes, not tagged words -- so the
        element count comes from the Smi length slot but the stride does not
        scale with ``tagged_size``.  A hole is the canonical quiet NaN
        0xFFF7FFFFFFF7FFFF.

        The bounds are the same two as for every other array: a length past
        ``ARRAY_HARD_MAX_LENGTH`` is not a length, and ``ARRAY_MAX_ELEMENTS``
        are decoded with the rest flagged.  A 4,096-element cap used to sit
        here, so an ordinary numeric array -- a sample buffer, a price
        series -- read as corrupt.  Pages are checked as they are read, since
        ``read(pad=True)`` turns an uncaptured page into a run of ``0.0``
        values that look exactly like data.
        """
        p = self.profile
        try:
            length = p.read_array_length(proc_layer, elements)
            capacity = -1 if length is None else length
            if capacity < 0 or capacity > ARRAY_HARD_MAX_LENGTH:
                self.data = [
                    f"elements store declares {capacity} entries; "
                    f"unreadable or beyond the plausible bound"
                ]
                self.length = max(declared, 0)
                self.length_unreliable = True
                return
            count = declared if 0 <= declared <= capacity else capacity
            self.length = count
            decoded = min(count, ARRAY_MAX_ELEMENTS)
            base = elements + p.array_data_off
            values = []
            for i in range(decoded):
                at = base + i * 8
                if not proc_layer.is_valid(at, 8):
                    vollog.debug(
                        f"FixedDoubleArray at {hex(elements)} runs into unmapped "
                        f"memory at element {i}; keeping the first {i}"
                    )
                    break
                raw = proc_layer.read(at, 8, pad=True)
                (bits,) = struct.unpack("<Q", raw)
                if bits == FIXED_DOUBLE_HOLE_NAN:
                    values.append(DOUBLE_HOLE_TEXT)
                elif bits == FIXED_DOUBLE_UNDEFINED_NAN:
                    values.append(DOUBLE_UNDEFINED_TEXT)
                else:
                    values.append(struct.unpack("<d", raw)[0])
            self.data = values
            self.data_truncated = len(values) < count
        except Exception as e:
            vollog.debug(f"Error parsing FixedDoubleArray at {hex(elements)}: {e}")
            self.data = ["Error parsing array"]
            self.length = max(declared, 0)

    def _decline_length(self, base, why):
        vollog.debug(
            f"Implausible array length {self.length} at {hex(base)}; treating as unknown"
        )
        self.length_unreliable = True
        self.declared_length = self.length
        self.length = 0
        self.data = [f"length field reads {self.declared_length}, {why}"]

    def _parse_basic(self, proc_layer, base=None, count=None):
        """Decode a FixedArray-shaped store.

        ``count`` is the authoritative element count when the caller knows it
        (a JSArray's own ``length``); the backing store is usually longer.
        """
        p = self.profile
        if base is None:
            base = self.address
        self.length_unreliable = False
        try:
            length = p.read_array_length(proc_layer, base)
            if length is None and not proc_layer.is_valid(base + p.array_length_off, 4):
                self.length = max(count or 0, 0)
                self.length_unreliable = count is None
                self.data = [f"<the length of the elements store {hex(base)} is not in the image>"]
                return
            self.length = -1 if length is None else length
            data_start = base + p.array_data_off
            if not 0 <= self.length <= ARRAY_HARD_MAX_LENGTH:
                # Callers read `length` as a real element count, so a corrupt
                # Smi must not survive as one.
                self._decline_length(base, "which no elements store could hold")
                return

            if count is not None and 0 <= count < self.length:
                # JSArray.length is authoritative; the backing store carries
                # spare capacity beyond it.
                self.length = count
            decoded = min(self.length, ARRAY_MAX_ELEMENTS)
            self.data_truncated = decoded < self.length
            # Only the prefix that will be decoded has to be in the capture.
            # Requiring the whole backing store meant an array whose unused
            # tail capacity -- which V8 over-allocates -- fell on a missing
            # page was reported as corrupt, elements and all.
            if decoded and not proc_layer.is_valid(data_start, decoded * p.tagged_size):
                gap = _first_missing_address(proc_layer, data_start, decoded * p.tagged_size)
                if gap is None or not page_not_captured(proc_layer, gap):
                    self._decline_length(
                        base, f"but the first {decoded} element slot(s) are not mapped"
                    )
                    return
                # A page of the slots was paged out: the others are read and
                # the missing ones keep their places (R-058, S8-25: one
                # missing page of four declined all 2,000 elements).
            if self.data_truncated:
                vollog.debug(
                    f"Array at {hex(base)} has {self.length} elements; "
                    f"decoding the first {decoded}"
                )

            self.data = []
            for index in range(decoded):
                item_offset = data_start + index * p.tagged_size
                raw = p.read_raw_tagged(proc_layer, item_offset)
                if raw is None:
                    # Keep the position: skipping shifts every later element
                    # to the wrong index.
                    self.data.append(
                        ["Property " + str(index), "unreadable", hex(item_offset)]
                    )
                    continue
                self.data.append(
                    ["Property " + str(index)]
                    + self._parse_property(raw, item_offset, proc_layer)
                )
        except Exception as e:
            vollog.debug(f"Error parsing array at {hex(self.address)}: {str(e)}")
            self.data = ["Error parsing array"]

    def _parse_property(self, raw, item_offset, proc_layer):
        p = self.profile
        try:
            if p.is_smi(raw):
                return ["smi", p.smi_value(raw)]
            if raw & 3 == 3:
                # A weak element (a WeakFixedArray, a WeakArrayList): the
                # target, said to be weak; or a collected one (P5-14).
                if (raw & 0xFFFFFFFF if p.compressed else raw) == 3:
                    return ["value", 0, CLEARED_WEAK]
                item = self._parse_property(raw - 2, item_offset, proc_layer)
                if item and item[0] in ("object", "array", "unknown object"):
                    ref = item[1] if isinstance(item[1], int) else int(str(item[1]), 16)
                    return ["value", ref, "weak " + describe_heap_value(p, proc_layer, HeapRef(ref))]
                if item and item[0] == "value" and len(item) > 2:
                    return ["value", item[1], f"weak {item[2]}"]
                return item

            addr = p.to_object_address(raw, item_offset)
            if not proc_layer.is_valid(addr, p.tagged_size):
                if is_hole(p, proc_layer, addr):
                    return ["hole", addr]  # its own page is missing (P9-17)
                return ["invalid address", hex(addr)]

            item_map_addr = p.read_pointer(proc_layer, addr)
            if not item_map_addr or not proc_layer.is_valid(
                item_map_addr, p.tagged_size
            ):
                return ["invalid map pointer", hex(addr)]

            if self.map.is_map(item_map_addr, proc_layer):
                item_map = parse_map(item_map_addr, p, proc_layer)
                if not item_map or not item_map.valid:
                    return ["invalid map", hex(addr)]
                if is_hole(p, proc_layer, addr, item_map_addr):
                    return ["hole", addr]  # HOLEY_ELEMENTS: no element here
                it = item_map.instance_type
                if is_string(it):
                    string_obj = V8String(addr, item_map, proc_layer)
                    text = _coerce_text(getattr(string_obj, "data", ""))
                    if not text:
                        unread = _unread_string_text(p, proc_layer, addr)
                        if unread is not None:
                            # Not the empty string: said as a property says
                            # it.  255 strings of the VS Code window read
                            # "" here (P9-04).
                            return ["value", addr, unread]
                    # The mark of a cut text rides along, not in the text
                    # itself, which other readers use as it is (S7-21).
                    return ["string", addr, text, _string_cut(string_obj, text)]
                # Oddballs, HeapNumbers and BigInts render as their value, the
                # way a property slot does; every HOLEY array used to list
                # them as ["unknown object", hex].  They come before the
                # array/object ranges because their types are exact (read
                # from the ABI) while the ranges are learned or, with no
                # registry, legacy guesses that an oddball type can fall in.
                _confirm_number_types(p, proc_layer, item_map_addr, it)
                if p.abi.is_oddball(it):
                    name = read_oddball_name(p, proc_layer, addr)
                    if name:
                        return ["value", addr, name]
                number = read_number(p, proc_layer, addr, it)
                if number is not None:
                    return ["value", addr, number]
                if _is_array_map(item_map):
                    return ["array", addr]
                elif is_object(it):
                    return ["object", addr]
                rich = _rich_value_text(p, proc_layer, addr, item_map)
                if rich is not None:
                    return ["value", addr, rich]
                return ["unknown object", hex(addr)]
            return ["not a v8 object", hex(addr)]
        except Exception as e:
            vollog.debug(
                f"Error parsing array property at {hex(item_offset)}: {str(e)}"
            )
            return ["error", hex(item_offset)]


class V8Object:
    """Parses a fast-mode JSObject's in-object and backing-store properties.

    Pointer property values are returned as untagged object addresses, SMIs as
    integers.  Dictionary-mode (slow) objects are reported best-effort.
    """

    def __init__(self, address, mp, proc_layer):
        self.address = address
        self.map = mp
        self.profile = getattr(mp, "profile", None)
        self.overflow_ptr = 0
        #: PropertyArray capacity -- a bound, not a live count.  V8 grows the
        #: array in blocks of kFieldsAdded (3) and records the slack in
        #: Map.used_or_unused_instance_size_in_words, so the length routinely
        #: exceeds the number of live out-of-object properties.
        self._overflow_num = 0
        self._in_obj_count = self.inobject_property_count(mp)
        self._field_cursor = 0
        self._use_field_index = bool(getattr(mp, "field_index_reliable", False))
        self.slow = False
        #: True once a dictionary-mode object proved to be an ES module
        #: namespace and its accessor entries were replaced by the exports.
        self.module_namespace = False
        self.data = {}

        if self.profile is None:
            return
        self._parse_start(proc_layer)
        if not self.slow:
            self._parse_properties(proc_layer)
            # Fall back to a raw in-object slot dump when no named fast
            # properties were recovered (e.g. all keys are Symbols or the map
            # carries no descriptors), so the object's values are still visible.
            if not self.data:
                self._dump_inobject_slots(proc_layer)
            if "descriptor_array" in getattr(mp, "fields_not_captured", ()):
                # The names are in the Map's descriptor array, which is not
                # in the image: the values above are unnamed slots (S8-14).
                self.data[NOT_CAPTURED_KEY] = "property names: the map's descriptor array is not in the image"
        else:
            self._parse_slow_properties(proc_layer)
        self._parse_elements(proc_layer)

    def _has_object_header(self) -> bool:
        """Is this a JavaScript object, with the three header words (map,
        properties, elements)?  The bulk plugins read V8's own structures
        through this class as well; those can be one or two words long, and
        one that ends with its page is whole, not cut (P9-06)."""
        receiver = getattr(self.map, "_is_js_receiver", None)
        return bool(receiver and receiver()) and (getattr(self.map, "instance_size", 0) or 0) >= 3

    def _parse_elements(self, proc_layer):
        """Add the object's indexed properties as ``[index]`` entries.

        Indexed properties live in the elements store, never in the
        descriptors: ``{0: v}``, the ``arguments`` object, an object used as a
        sparse table.  None of them was shown (F17).  The store is a
        FixedArray or a NumberDictionary; double-element stores (rare on an
        object) are left alone.

        Only the fast kinds 0 to 11 keep a FixedArray of tagged words.  A
        typed array keeps raw bytes, a sloppy ``arguments`` object a
        SloppyArgumentsElements; read as tagged words they listed the
        neighbouring objects' words -- another object's string among them --
        and the arguments' context and store as ``[0]`` and ``[1]`` (R-007).
        """
        p = self.profile
        elems = getattr(self, "element_ptr", 0)
        try:
            if not elems or not proc_layer.is_valid(elems, 2 * p.tagged_size):
                if not self._has_object_header():
                    return  # the third word of a structure of V8's own is no elements pointer
                if elems and (
                    page_not_captured(proc_layer, elems)
                    or page_not_captured(proc_layer, elems + p.array_length_off)
                ):
                    # R-059, S8-25: the store was there and was paged out.
                    self._record("__elements_not_captured__", "the elements store is not in the image")
                elif not elems and not proc_layer.is_valid(
                    self.address + p.jsobject_elements_off, p.tagged_size
                ):
                    # The object starts in the last words of a page and the
                    # next page is missing: 30 objects of the VS Code window
                    # printed as if they had no elements, some as {} (P9-06).
                    self._record("__elements_not_captured__", "the elements pointer is not in the image")
                return
            kind = getattr(self.map, "elements_kind", None)
            if kind is not None and kind in DOUBLE_ELEMENTS_KINDS:
                return
            if kind is not None and kind > FAST_TAGGED_ELEMENTS_LAST:
                if kind in p.abi.dictionary_elements_candidates and looks_like_number_dictionary(
                    p, proc_layer, elems
                ):
                    pass  # read below, as a NumberDictionary
                elif self._parse_sloppy_arguments(proc_layer, elems):
                    return
                elif _builtin_name(self.map, p, proc_layer) in _WRAPPER_NAMES:
                    # A String wrapper's own elements (FAST_ and
                    # SLOW_STRING_WRAPPER_ELEMENTS) are a FixedArray or a
                    # NumberDictionary like any object's (P3-06).
                    pass
                else:
                    return  # typed-array bytes: not tagged words
            emap = p.read_pointer(proc_layer, elems)
            if not emap or not proc_layer.is_valid(emap, p.map_int1_off + 4):
                return
            if (p.read_uint32(proc_layer, emap + p.map_int1_off) & 0xFF) != 0:
                return  # not a FixedArray-family store
            if is_string(p.read_uint16(proc_layer, emap + p.map_instance_type_off)):
                # Variable-size too, but characters, not tagged words: seen
                # on a non-object the scan let through (P3-06, P3-12).
                return
            if looks_like_number_dictionary(p, proc_layer, elems):
                stats: Dict[str, int] = {}
                entries = read_number_dictionary(
                    p, proc_layer, elems, limit=OBJECT_MAX_ELEMENTS, stats=stats
                ) or []
                for index, raw, slot in entries:
                    self._record(f"[{index}]", p.decode_value(raw, slot))
                if stats.get("cut"):
                    self._record(
                        "__elements_truncated__",
                        f"{len(entries)} of {stats['live']} indexed properties, in table order",
                    )
                if stats.get("missing"):
                    self._record(
                        "__elements_not_captured__",
                        f"{stats['missing']} of {stats['capacity']} buckets not in the image",
                    )
                return
            length = p.read_array_length(proc_layer, elems)
            if length is None or not 0 < length <= ARRAY_HARD_MAX_LENGTH:
                return
            shown = min(length, OBJECT_MAX_ELEMENTS)
            for index in range(shown):
                slot = elems + p.array_data_off + index * p.tagged_size
                raw = p.read_raw_tagged(proc_layer, slot)
                if raw is None:
                    self._record(f"[{index}]", NOT_CAPTURED)
                    continue
                if not p.is_smi(raw):
                    target = p.to_object_address(raw, slot)
                    if not proc_layer.is_valid(target, p.tagged_size):
                        if (
                            self._has_object_header()
                            and page_not_captured(proc_layer, target)
                            and not is_hole(p, proc_layer, target)
                        ):
                            # A value that is there and was not captured is
                            # listed by its address, as a named property's
                            # is; it was left out (P9-05).
                            self._record(f"[{index}]", p.decode_value(raw, slot))
                        continue
                    if is_hole(p, proc_layer, target) or read_oddball_name(
                        p, proc_layer, target
                    ) == "undefined":
                        continue  # a holey or unused slot
                self._record(f"[{index}]", p.decode_value(raw, slot))
            if length > shown:
                self._record("__elements_truncated__", f"first {shown} of {length} elements")
        except Exception as exc:
            vollog.debug(f"Elements of object at {hex(self.address)} not read: {exc}")

    def _parse_sloppy_arguments(self, proc_layer, elems) -> bool:
        """The values of a sloppy ``arguments`` object, or False when the
        store is not SloppyArgumentsElements.

        Its store is ``context, arguments, mapped_entries[length]``
        (arguments.tq): a parameter that a closure captured lives in the
        context, at the slot its mapped entry names; every other one is in
        the ``arguments`` FixedArray.  Recognised by that shape, not by the
        elements-kind number, which moves between versions."""
        p = self.profile
        t = p.tagged_size
        base = elems + p.array_data_off
        if not proc_layer.is_valid(base, 2 * t):
            return False
        context = p.read_pointer(proc_layer, base)
        store = p.read_pointer(proc_layer, base + t)
        if not context or not store or _looks_like_context(p, proc_layer, context) is None:
            return False
        mapped = p.read_array_length(proc_layer, elems)
        if mapped is not None and 0 <= mapped <= OBJECT_MAX_ELEMENTS and looks_like_number_dictionary(
            p, proc_layer, store
        ):
            # SLOW_SLOPPY_ARGUMENTS_ELEMENTS: the arguments are a
            # NumberDictionary, keyed by index.  Read as a FixedArray its
            # counts and bucket words were listed as [2]=4, [3]=undefined,
            # [4]=5000, and the argument at 5000 as [5] (P3-06, S18).
            stats: Dict[str, int] = {}
            entries = read_number_dictionary(p, proc_layer, store, limit=OBJECT_MAX_ELEMENTS, stats=stats) or []
            values: Dict[int, Tuple[Any, int]] = {}
            # The mapped parameters first: their values live in the
            # function's context, at the slot the mapped entry names, and are
            # not in the dictionary (S18 on Node 22: [0] and [1] were missing).
            for index in range(mapped):
                entry = p.read_raw_tagged(proc_layer, base + (2 + index) * t)
                if entry is not None and p.is_smi(entry):
                    slot = context + (2 + p.smi_value(entry)) * t
                    values[index] = (p.read_raw_tagged(proc_layer, slot), slot)
            for index, raw, slot in entries:
                values.setdefault(index, (raw, slot))
            for index in sorted(values):
                raw, slot = values[index]
                self._record(f"[{index}]", p.decode_value(raw, slot))
            if stats.get("cut"):
                self._record(
                    "__elements_truncated__",
                    f"{len(entries)} of {stats['live']} indexed properties, in table order",
                )
            if stats.get("missing"):
                self._record(
                    "__elements_not_captured__",
                    f"{stats['missing']} of {stats['capacity']} buckets not in the image",
                )
            return True
        if not _looks_like_tagged_array(p, proc_layer, store):
            return False
        count = p.read_array_length(proc_layer, store)
        if mapped is None or count is None or not 0 <= count <= OBJECT_MAX_ELEMENTS:
            return False
        for index in range(count):
            slot = store + p.array_data_off + index * t
            if index < mapped:
                entry = p.read_raw_tagged(proc_layer, base + (2 + index) * t)
                if entry is not None and p.is_smi(entry):
                    slot = context + (2 + p.smi_value(entry)) * t  # the context slot it aliases
            raw = p.read_raw_tagged(proc_layer, slot)
            self._record(f"[{index}]", p.decode_value(raw, slot))
        return True

    @classmethod
    def read_named_property(cls, profile, proc_layer, address, mp, name):
        """Read one named property without decoding the rest of the object.

        Returns the decoded value, or None when the object does not carry the
        property.  Fast-mode objects are served straight from the descriptor
        that names it; dictionary-mode objects still need their layout worked
        out, but that result is memoized per dictionary.
        """
        if mp is None or getattr(mp, "profile", None) is None:
            return None
        if getattr(mp, "is_dict", 0):
            # Slow mode: no descriptors to index, so fall back to the full
            # decode.  _detect_dictionary_layout is memoized, which is what
            # made that affordable.
            obj = cls(address, mp, proc_layer)
            return (getattr(obj, "data", None) or {}).get(name)

        descriptors = getattr(mp, "descriptors", None) or []
        if not any(d.name == name for d in descriptors):
            return None

        probe = cls.__new__(cls)
        probe.address = address
        probe.map = mp
        probe.profile = profile
        probe.overflow_ptr = 0
        probe._overflow_num = 0
        probe._in_obj_count = cls.inobject_property_count(mp)
        probe._field_cursor = 0
        probe._use_field_index = bool(getattr(mp, "field_index_reliable", False))
        probe.slow = False
        probe.data = {}
        probe._parse_start(proc_layer)
        if probe.slow:
            obj = cls(address, mp, proc_layer)
            return (getattr(obj, "data", None) or {}).get(name)

        for descriptor in descriptors:
            if descriptor.unknown:
                if descriptor.name == name:
                    return descriptor.desc_value
                continue
            k = (
                descriptor.field_index
                if probe._use_field_index
                else probe._field_cursor
            )
            probe._field_cursor += 1
            if descriptor.name != name:
                continue
            offset = probe._field_slot_address(k)
            if offset is None:
                if k >= probe._in_obj_count and getattr(probe, "_store_not_captured", False):
                    return NOT_CAPTURED  # S8-16
                return None
            return probe._read_value(proc_layer, offset)
        return None

    @staticmethod
    def inobject_property_count(mp):
        """``Map::GetInObjectProperties()`` -- how many properties fit inline.

        ``instance_size`` and ``in_obj_prop`` are both in tagged words.  For a
        map that is not a JSObject the second byte is the constructor function
        index rather than a slot start, which this rejects by range.
        """
        size = getattr(mp, "instance_size", 0) or 0
        start = getattr(mp, "in_obj_prop", 0) or 0
        if size <= 0 or start <= 0 or start > size:
            return 0
        return size - start

    def _field_slot_address(self, k):
        """``FieldIndex::ForPropertyIndex(map, k)`` -- the address of field *k*.

        V8 fills the in-object slots first and spills the rest into the
        PropertyArray (src/objects/field-index-inl.h)::

            is_inobject = k < map->GetInObjectProperties()
            offset = is_inobject ? map->GetInObjectPropertyOffset(k)
                                 : PropertyArray::OffsetOfElementAt(k - inobject)

        Reading the PropertyArray first -- as this did -- binds descriptor 0 to
        the first *spilled* property.  On a prototype that V8 migrated back to
        fast mode that means `constructor` resolves to whichever method spilled
        first, which is how `assignSocket` and `_addHeaderLines` came to be
        reported as JavaScript types.
        """
        p = self.profile
        if k < 0:
            return None
        if k < self._in_obj_count:
            start = getattr(self.map, "in_obj_prop", 0) or 0
            return self.address + (start + k) * p.tagged_size
        k -= self._in_obj_count
        if self.overflow_ptr and k < self._overflow_num:
            return self.overflow_ptr + p.array_data_off + k * p.tagged_size
        return None

    def _describe_value(self, proc_layer, raw, anchor):
        """Render a tagged value: SMI -> int; String -> text; other heap object
        -> ``<TypeName @ addr>``.  Returns None for null/undefined/the-hole."""
        return describe_tagged(self.profile, proc_layer, raw, anchor, hide_absent=True)

    def _dump_inobject_slots(self, proc_layer):
        """Best-effort: dump in-object property slots when names are unavailable."""
        p = self.profile
        try:
            start = getattr(self.map, "in_obj_prop", 0)
            total = getattr(self.map, "instance_size", 0)
            if not (0 < start <= total <= 0x100):
                return
            for i in range(total - start):
                off = self.address + (start + i) * p.tagged_size
                raw = p.read_raw_tagged(proc_layer, off)
                if raw is None:
                    # Not in the image: said, not dropped (P3-20, R-006).
                    self.data[f"slot_{i}"] = NOT_CAPTURED
                    continue
                if _is_one_pointer_filler(p, proc_layer, raw, off):
                    # Unused in-object space: V8 fills it with its one-pointer
                    # filler map while the object's final size is still being
                    # decided (slack tracking).  It holds no value (X-01: the
                    # sample's K093 generator showed slot_0..9 = <V8Map>).
                    continue
                value = self._describe_value(proc_layer, raw, off)
                # `0` and `False` are values, not absences -- and False == 0
                # in Python, so a membership test drops both.
                if value is not None and value != "":
                    self.data[f"slot_{i}"] = value
        except Exception as e:
            vollog.debug(
                f"Error dumping in-object slots at {hex(self.address)}: {str(e)}"
            )

    def _parse_start(self, proc_layer):
        p = self.profile
        try:
            self.overflow_ptr = p.read_pointer(
                proc_layer, self.address + p.jsobject_properties_off
            )
            self.element_ptr = p.read_pointer(
                proc_layer, self.address + p.jsobject_elements_off
            )

            # MapBitFields3.is_dictionary_map is V8's own answer to "is this
            # object in slow mode", so trust it rather than guessing from the
            # shape of the backing store: a NameDictionary is a FixedArray
            # subclass, so its length slot is a Smi and looks exactly like a
            # fast PropertyArray's length_and_hash.
            if self._has_object_header() and not proc_layer.is_valid(
                self.address + p.jsobject_properties_off, p.tagged_size
            ):
                # Cut after its first word by the end of a page (P9-06): what
                # is kept outside the object is unknown, not absent.
                if getattr(self.map, "is_dict", 0):
                    self.slow = True
                    self.properties_dict_ptr = 0
                else:
                    self._store_not_captured = True
            elif getattr(self.map, "is_dict", 0) and self.overflow_ptr:
                self.slow = True
                self.properties_dict_ptr = self.overflow_ptr
                vollog.debug(
                    f"Object at {hex(self.address)} uses slow properties (dictionary mode)"
                )
            elif (
                self.overflow_ptr
                and self.overflow_ptr != self.element_ptr
                and not proc_layer.is_valid(
                    self.overflow_ptr + p.array_length_off, p.tagged_size
                )
            ):
                # The PropertyArray is on a page that is not in the image:
                # the properties kept there are said to be missing, not left
                # out (S8-16: 354 objects on the VS Code window).
                self._store_not_captured = True
            elif (
                self.overflow_ptr
                and self.overflow_ptr != self.element_ptr
                and proc_layer.is_valid(
                    self.overflow_ptr + p.array_length_off, p.tagged_size
                )
            ):
                raw = p.read_raw_tagged(
                    proc_layer, self.overflow_ptr + p.array_length_off
                )
                if raw is not None and p.is_smi(raw):
                    # PropertyArray stores length_and_hash: the element count is
                    # LengthField (bits 0-9) and the identity hash occupies the
                    # bits above it (property-array.h).  Reading the raw Smi as a
                    # length breaks for every object that carries a hash.
                    # Masked to LengthField, so it is already in range; this
                    # is the array's capacity, and the live count is derived
                    # from the field indices rather than from it.
                    self._overflow_num = p.smi_value(raw) & PROPERTY_ARRAY_LENGTH_MASK
                else:
                    # Not a Smi at all: a SwissNameDictionary keeps its
                    # meta-table pointer here, so this is slow mode too.
                    self.slow = True
                    self.properties_dict_ptr = self.overflow_ptr
                    vollog.debug(
                        f"Object at {hex(self.address)} uses slow properties (dictionary mode)"
                    )

        except Exception as e:
            vollog.debug(f"Error parsing object at {hex(self.address)}: {str(e)}")
            self.slow = True
            self.data = {"error": f"Error parsing object: {str(e)}"}

    def _parse_slow_properties(self, proc_layer):
        """Decode dictionary-mode (slow) properties.

        Objects used as dictionaries -- which is what most configuration and
        lookup-table objects become -- keep their properties in a
        ``NameDictionary`` (open-addressed hash table, entries of
        ``{key, value, details}``) or a ``SwissNameDictionary`` (a leading
        data table of ``{key, value}`` pairs).  Which one a build uses is a
        compile-time flag, and both layouts have shifted between V8 versions,
        so rather than hardcode either the entry stride and start offset are
        detected structurally by :meth:`_detect_dictionary_layout`.

        This is deliberately conservative: it declines whenever the store
        doesn't clearly match either shape, or when the decoded keys don't look
        like property names, and falls back to the summary below.  Reporting
        nothing beats putting fabricated property names in front of an analyst.
        """
        p = self.profile
        try:
            dptr = getattr(self, "properties_dict_ptr", 0)
            # Its header can be the end of a page, and all the rest missing.
            cut = bool(dptr) and page_not_captured(proc_layer, dptr + p.array_data_off)
            if not dptr or cut or not proc_layer.is_valid(dptr, p.tagged_size):
                # Under a marker key: as `error` it read like a property the
                # object has, and 528 objects of the VS Code window had it (P9-09).
                if not dptr:
                    self.data = {NOT_CAPTURED_KEY: "the pointer to the property table is not in the image"}
                elif cut or page_not_captured(proc_layer, dptr):
                    self.data = {NOT_CAPTURED_KEY: f"the property table {hex(dptr)} is not in the image"}
                else:
                    self.data = {
                        INVALID_KEY: "the pointer to the property table leads to no memory of the process; "
                        "this may be no object"
                    }
                return

            dict_map_addr = p.read_pointer(proc_layer, dptr)
            dict_map = (
                parse_map(dict_map_addr, p, proc_layer) if dict_map_addr else None
            )
            dict_type = (
                dict_map.type_name if (dict_map and dict_map.valid) else "Unknown"
            )

            properties = self._decode_dictionary(proc_layer, dptr)
            if not properties:
                # The global object keeps its variables in a GlobalDictionary,
                # whose buckets hold PropertyCells rather than key/value
                # pairs; the stride search above cannot see it.
                properties = self._decode_global_dictionary(proc_layer, dptr)
                if properties:
                    dict_type = "GlobalDictionary"
            if properties:
                properties = self._resolve_module_namespace(proc_layer, properties)
                self.data = properties
                self.dictionary_address = dptr
                self.dictionary_type = dict_type
                return

            self.data = {
                "slow_properties": True,
                "dictionary_type": dict_type,
                "dictionary_address": hex(dptr),
                "note": "Dictionary-mode (slow) properties - no entries decoded",
            }
        except Exception as e:
            vollog.debug(f"Error parsing slow properties: {str(e)}")
            self.data = {"error": f"Slow properties parsing failed: {str(e)}"}

    def _detect_dictionary_layout(self, proc_layer, dptr):
        """Memoized wrapper around :meth:`_detect_dictionary_layout_uncached`.

        The layout is a property of the build, not of the dictionary, so
        once DICTIONARY_LAYOUT_LATCH_VOTES dictionaries have agreed on a
        details-confirmed layout it is latched on the ABI and every later
        dictionary is only *verified* against it -- one candidate instead
        of the 15 offsets x 2 strides x 128 probes of the full search -- and
        searched in full only when it does not fit.
        """
        key = (getattr(proc_layer, "name", None) or id(proc_layer), dptr)
        cached = _DICT_LAYOUT_CACHE.get(key)
        if cached is not None and cached[0] is proc_layer:
            return cached[1]
        abi = self.profile.abi
        result = None
        # A latched layout, or else the analyst's layout table's (known-version
        # mode): verified on this dictionary, and searched for in full when it
        # does not fit.  Only a latched one stops the voting.
        only = abi.dictionary_layout
        if only is None:
            only = (getattr(abi, "table_hints", None) or {}).get("dictionary_layout")
        if only is not None:
            result = self._detect_dictionary_layout_uncached(
                proc_layer, dptr, only=tuple(only)
            )
        if result is None:
            result = self._detect_dictionary_layout_uncached(proc_layer, dptr)
        # Votes come from the full search, or from a table hint this
        # dictionary's details column confirmed; never once latched.
        if result is not None and result[2] and abi.dictionary_layout is None:
            votes = abi.dictionary_layout_votes
            layout = (result[0], result[1])
            votes[layout] = votes.get(layout, 0) + 1
            if votes[layout] >= DICTIONARY_LAYOUT_LATCH_VOTES:
                abi.dictionary_layout = layout
                vollog.info(
                    f"V8 ABI: NameDictionary entries at +{layout[0]}, "
                    f"stride {layout[1]} (latched after {votes[layout]} "
                    f"dictionaries)"
                )
        if len(_DICT_LAYOUT_CACHE) < MAP_CACHE_MAX_ENTRIES:
            _DICT_LAYOUT_CACHE[key] = (proc_layer, result)
        return result

    def _detect_dictionary_layout_uncached(self, proc_layer, dptr, only=None):
        """Score candidate ``(entry_start, stride)`` layouts against the data.

        Two shapes are in use: NameDictionary (``{key, value, details}``, where
        *details* is always a Smi) and SwissNameDictionary (``{key, value}``
        pairs).  Header sizes have also moved between V8 versions, so the start
        offset is searched rather than assumed.

        The two strides cannot be compared on how many Name keys they find:
        scanning a NameDictionary at a 2-slot stride lands alternately on keys
        and on *values*, and a string value is as much a Name as a key is, so
        the wrong stride can score at least as well as the right one.  The
        deciding evidence is the Smi details slot, which only a 3-slot stride
        can produce and which is very hard to hit by accident across many
        entries.  So a qualifying 3-slot layout always wins, and the 2-slot
        shape is only considered when no 3-slot layout qualifies.
        """
        p = self.profile
        t = p.tagged_size

        def extent_slots():
            """How many slots this dictionary actually occupies.

            A NameDictionary is a FixedArray, so slot 1 is its length and the
            object ends at ``2 + length``.  Bounding the probe matters: a fixed
            window runs off the end of a short dictionary into the neighbouring
            heap objects and harvests *their* strings as keys, which is enough
            to make a wrong layout outscore the right one.
            """
            length = p.read_array_length(proc_layer, dptr)
            if length is not None and 0 < length <= DICTIONARY_MAX_ENTRIES:
                return min(2 + length, DICTIONARY_PROBE_SLOTS)
            return DICTIONARY_PROBE_SLOTS

        limit_slots = extent_slots()

        def resolve_key(entry):
            """Decoded property name at ``entry``, or None if the bucket is free.

            A live bucket holds a Name whose text we can read.  Empty and
            deleted buckets hold `undefined` or the hole, which are told by
            the object they are (S7-05: not by the words they decode to,
            which are also ordinary property names).  Counting free buckets
            as keys is what previously let a wrong stride look well populated.
            """
            key = p.read_pointer(proc_layer, entry)
            if not key or not self.map._is_name(proc_layer, key):
                return None
            if _is_free_bucket_key(p, proc_layer, key):
                return None
            name = self.map._read_string(key, proc_layer) or self.map._read_symbol_name(
                key, proc_layer
            )
            if not name:
                return None
            return name

        def evaluate(start, stride):
            """Return (identifiers, named, details_ok) for one candidate.

            ``identifiers`` counts keys that are identifier-shaped, which is
            what separates the real key column from the value column one slot
            over: property names are overwhelmingly identifiers, while string
            *values* are URLs, paths and sentences.
            """
            named = details_ok = identifiers = 0
            for slot in range(start, limit_slots, stride):
                entry = dptr + slot * t
                if not proc_layer.is_valid(entry, stride * t):
                    break
                name = resolve_key(entry)
                if name is None:
                    continue
                named += 1
                if not validate_string(name.strip()):
                    identifiers += 1
                if stride == 3:
                    details = p.read_raw_tagged(proc_layer, entry + 2 * t)
                    # PropertyDetails in a NameDictionary carries a 1-based
                    # enumeration index, so a live entry's details are never
                    # zero.  Accepting zero would let any run of empty slots
                    # masquerade as the details column.
                    if details and p.is_smi(details):
                        details_ok += 1
            return identifiers, named, details_ok

        # A NameDictionary says where its entries start: it is a FixedArray
        # of 3 counts, a prefix and 3 slots per bucket, so the prefix follows
        # from the length and the capacity.  That beats the search in two
        # ways.  The search anchored on the first *live* bucket (its tie-break
        # takes the latest congruent start), so on an image whose first
        # dictionaries began with empty buckets it latched a start two
        # entries late and every later dictionary lost its leading entries
        # (F32); and it wanted two live entries, so a dictionary holding one
        # property decoded as "no entries" (F18).
        derived = self._dictionary_layout_from_header(proc_layer, dptr)
        if derived is not None:
            start, stride = derived
            identifiers, named, details_ok = evaluate(start, stride)
            if named == 0 or details_ok == named:
                vollog.debug(
                    f"Dictionary at {hex(dptr)}: entries at offset {start * t}, "
                    f"stride {stride * t} (from its header; {named} named)"
                )
                return start * t, stride * t, True

        if only is not None:
            # Verify the latched layout only (bytes -> slots).
            candidates = [(only[1] // t, only[0] // t)]
        else:
            candidates = [
                (stride, start)
                for stride in (3, 2)
                for start in range(1, DICTIONARY_MAX_START_SLOT)
            ]
        best, best_score = None, ()
        for stride, start in candidates:
            if True:
                identifiers, named, details_ok = evaluate(start, stride)
                # A 3-slot candidate must also pass the details check, so it can
                # afford a lower bar on entry count; real dictionaries are often
                # sparse and hold only two or three live properties.
                if named < (2 if stride == 3 else 3):
                    continue
                if stride == 3 and details_ok / named < DICTIONARY_MIN_DETAILS_RATIO:
                    continue
                # A details column of Smis proves the 3-slot layout on its own,
                # and then the keys may be anything: the lookup tables that go
                # dictionary-mode -- headers, URLs, paths, mime types -- are
                # keyed by strings that are not identifiers, and the identifier
                # test used to reject exactly those.
                confirmed = stride == 3
                if not confirmed and identifiers / named < DICTIONARY_MIN_NAMED_RATIO:
                    continue
                # Rank on how many identifier-shaped keys the layout yields
                # (every named key, once the details column has confirmed
                # it); the Smi details column is corroborating evidence, so a
                # 3-slot candidate takes a tie.
                # The start breaks ties upwards.  An earlier start that is
                # congruent to the real one (mod the stride) reaches every
                # key too -- its extra probes land on the header's Smis --
                # so it ties, and taking it made the decoder's capacity-
                # bounded walk start up to five slots early and drop the
                # last entries of every full dictionary.
                score = (
                    named if confirmed else identifiers,
                    named,
                    1 if confirmed else 0,
                    start,
                )
                if score > best_score:
                    best, best_score = (start * t, stride * t, confirmed), score
        if best is not None:
            vollog.debug(
                f"Dictionary at {hex(dptr)}: entries at offset {best[0]}, "
                f"stride {best[1]} ({best_score[0]} "
                f"{'confirmed' if best[2] else 'identifier'} keys of "
                f"{best_score[1]} named)"
            )
            return best
        return None

    def _dictionary_layout_from_header(self, proc_layer, dptr):
        """``(first entry slot, slots per entry)`` of the NameDictionary at
        ``dptr`` from its header, or None when the header is not one.

        ``length = 3 + prefix + 3 * capacity`` (HashTable counts, the
        NameDictionary prefix -- two words to V8 11.2, three from 11.3 --
        and ``{key, value, details}`` buckets), with the capacity a power of
        two and the live and deleted counts within it.  Slots count from the
        object start: map, length, then the data.  A SwissNameDictionary is
        not a FixedArray and a GlobalDictionary's buckets are single cells,
        so neither adds up and both are left to the other decoders.
        """
        p = self.profile
        t = p.tagged_size
        length = p.read_array_length(proc_layer, dptr)
        if length is None or not 3 < length <= 3 * DICTIONARY_HARD_MAX_CAPACITY + 8:
            return None
        counts = []
        for i in range(3):
            raw = p.read_raw_tagged(proc_layer, dptr + p.array_data_off + i * t)
            if raw is None or not p.is_smi(raw):
                return None
            counts.append(p.smi_value(raw))
        live, deleted, capacity = counts
        if capacity <= 0 or capacity & (capacity - 1) or live < 0 or deleted < 0:
            return None
        if live + deleted > capacity:
            return None
        prefix = length - 3 - 3 * capacity
        if not 0 <= prefix <= DICTIONARY_MAX_PREFIX_SLOTS:
            return None
        return 2 + 3 + prefix, 3

    def _decode_dictionary(self, proc_layer, dptr):
        """Read ``{name: value}`` out of a dictionary-mode property store."""
        p = self.profile
        layout = self._detect_dictionary_layout(proc_layer, dptr)
        if layout is None:
            return {}
        start, stride, details_confirmed = layout

        # Never read past the end of the store: a FixedArray-based dictionary
        # declares its length in slot 1, and walking beyond it would pull
        # properties out of whatever object happens to sit next in the heap.
        # The length is read the way the build stores it (a Smi, or a raw
        # uint32 from V8 15.1); reading the 15.1 form as a Smi halved the
        # bound on compressed builds and dropped half the properties.
        end = dptr + DICTIONARY_MAX_ENTRIES * stride
        length = p.read_array_length(proc_layer, dptr)
        if length is not None and 0 < length <= DICTIONARY_HARD_MAX_CAPACITY * 3:
            end = dptr + (2 + length) * p.tagged_size

        # NameDictionary keeps its capacity in the third HashTable slot; when
        # that is not readable (SwissNameDictionary), walk until the entries
        # stop looking like Names.  Any power of two is a capacity; a store
        # larger than DICTIONARY_MAX_ENTRIES is decoded that far and marked,
        # where a capacity over the cap used to be treated as unreadable and
        # the partial decode went out unmarked.
        capacity = 0
        raw_cap = p.read_raw_tagged(
            proc_layer, dptr + p.array_data_off + 2 * p.tagged_size
        )
        if raw_cap is not None and p.is_smi(raw_cap):
            value = p.smi_value(raw_cap)
            if 0 < value <= DICTIONARY_HARD_MAX_CAPACITY and (value & (value - 1)) == 0:
                capacity = value
        limit = min(capacity, DICTIONARY_MAX_ENTRIES) if capacity else DICTIONARY_MAX_ENTRIES

        properties: Dict[str, Any] = {}
        named = unusual = misses = not_captured = unnamed = 0
        walk_stopped = False
        for index in range(limit):
            entry = dptr + start + index * stride
            if entry + stride > end:
                break
            if not proc_layer.is_valid(entry, stride):
                # With the capacity known, the buckets after a page that is
                # not in the image are still read; without it the end of the
                # table cannot be told from the gap.  Either way it is said:
                # the walk used to stop here and the object looked complete
                # (R-008: 1,500 keys came out as 111).
                if capacity:
                    not_captured += 1
                    continue
                walk_stopped = True
                break
            key_addr = p.read_pointer(proc_layer, entry)
            if (
                capacity
                and key_addr
                and not proc_layer.is_valid(key_addr, p.tagged_size)
                and not is_hole(p, proc_layer, key_addr)  # a deleted bucket (P9-17)
            ):
                # The bucket is here, its key string is not: a property we
                # cannot name, not an empty bucket (P3-08).  Only with the
                # capacity known, where every bucket is a bucket; without
                # it a word past the table would count.
                not_captured += 1
                continue
            name = None
            empty_name = False
            if (
                key_addr
                and self.map._is_name(proc_layer, key_addr)
                and not _is_free_bucket_key(p, proc_layer, key_addr)
            ):
                name = self.map._read_string(
                    key_addr, proc_layer
                ) or self.map._read_symbol_name(key_addr, proc_layer)
                if not name and _is_empty_string_at(p, proc_layer, key_addr):
                    name, empty_name = "", True  # the property is named ''
                if not name and not empty_name and (
                    capacity or _is_external_string_at(p, proc_layer, key_addr)
                ):
                    # A key that is an external string whose characters were
                    # not read (not in the image, or its table entry now
                    # another string's): a property whose name is unknown, not
                    # a free bucket.  Counted and said, never named -- on
                    # WebView2 three keys that read as binary junk on decoder
                    # 30 are refused by decoder 31 and had vanished.  The same
                    # for any other Name that gives no text in a table whose
                    # capacity is known (a name longer than NAME_MAX_CHARS, or
                    # one whose characters are not in the image): S7-05.
                    unnamed += 1
                    misses = 0
                    continue
            if not name and not empty_name:
                # Empty and deleted buckets are normal in an open-addressed
                # table; so is a key whose text can't be read.  Either way there
                # is no property here -- inventing a `<key_N>` for it would put
                # a fabricated name in front of an analyst.
                misses += 1
                if not capacity and misses > DICTIONARY_MAX_MISSES:
                    break
                continue
            misses = 0
            named += 1
            if validate_string(name.strip()):
                unusual += 1
            raw_value = p.read_raw_tagged(proc_layer, entry + p.tagged_size)
            value = p.decode_value(raw_value, entry + p.tagged_size)
            if stride == 3 * p.tagged_size and isinstance(value, HeapRef):
                # PropertyDetails' kind bit (bit 0, every version) says the
                # value is an AccessorPair or AccessorInfo: a getter, not a
                # value.  Only the fast path read it, so every accessor of a
                # dictionary-mode object was '<V8Internal_8C @ ...>' (P5-05).
                details = p.read_raw_tagged(proc_layer, entry + 2 * p.tagged_size)
                if details is not None and p.is_smi(details) and p.smi_value(details) & 1:
                    value = AccessorRef(value)
            properties[name] = value

        # Property names are overwhelmingly identifiers.  If most of what came
        # out is not, the layout was misidentified: decline so the caller falls
        # back to the honest dictionary summary -- unless the details column
        # has already proved the layout, in which case the keys are whatever
        # the program used (URLs, header names, paths).
        if (
            not details_confirmed
            and named
            and (named - unusual) / named < DICTIONARY_MIN_NAMED_RATIO
        ):
            vollog.debug(
                f"Dictionary at {hex(dptr)}: only {named - unusual}/{named} keys "
                f"look like property names; treating the layout as unrecognised"
            )
            return {}
        if properties and capacity > limit:
            properties["__truncated__"] = (
                f"first {limit} of {capacity} buckets decoded"
            )
        if unnamed:
            properties[UNNAMED_KEY] = _unnamed_note(unnamed)
        if not_captured:
            properties[NOT_CAPTURED_KEY] = (
                f"{not_captured} of {limit} buckets not in the image"
            )
        elif walk_stopped and properties:
            properties[NOT_CAPTURED_KEY] = (
                f"the walk stopped at bucket {index}, which is not in the image"
            )
        return properties

    def _resolve_module_namespace(self, proc_layer, properties):
        """An ES module namespace's entries are AccessorInfos: replace them
        with the exported values (F24).

        A ``JSModuleNamespace`` is a dictionary-mode object with a null
        prototype whose ``Symbol.toStringTag`` is "Module" and whose every
        export is an accessor; the values live in the module's exports
        table, which the word after the JSObject header leads to.  Only an
        object of that shape is looked at, and nothing is replaced unless
        the table's keys are the object's own names.
        """
        tag = properties.get("Symbol(Symbol.toStringTag)")
        if not isinstance(tag, int) or tag <= 0:
            return properties
        if self.map._read_string(tag, proc_layer) != "Module":
            return properties
        names = {k for k in properties if not _is_marker_key(k)}
        exports = read_module_namespace_exports(self.profile, proc_layer, self.address, names, self.map)
        if not exports:
            return properties
        self.module_namespace = True
        resolved = dict(properties)
        resolved.update(exports)
        return resolved

    def _property_cell(self, proc_layer, cell):
        """``(name, value)`` for the PropertyCell at ``cell``, or None when
        it is not one.  ``name`` is None when the cell's name gave no text.

        The name is whatever the program called its global: `undefined`,
        `NaN` and `Infinity` are properties of every global object, and a
        cell named `undefined` used to be refused as "not a cell" -- with it
        among the first 32 buckets the whole table was declined and no global
        variable was listed (S7-04: where the cell lands follows a hash
        seeded per process; one process in eight for a table of 256).

        ``PropertyCell``: map, ``name`` (a Name), ``property_details_raw``
        (a Smi), ``value``, ``dependent_code`` -- the same on every layout
        modelled (property-cell.tq, 13.7 and 15.1; believed the same on
        8.4 and 12.4).
        """
        p = self.profile
        t = p.tagged_size
        if not cell or not proc_layer.is_valid(cell, 4 * t):
            return None
        if not p.read_pointer(proc_layer, cell):
            return None
        key_addr = p.read_pointer(proc_layer, cell + t)
        if not key_addr or not self.map._is_name(proc_layer, key_addr):
            return None
        details = p.read_raw_tagged(proc_layer, cell + 2 * t)
        if details is None or not p.is_smi(details):
            return None
        name = self.map._read_string(key_addr, proc_layer) or self.map._read_symbol_name(
            key_addr, proc_layer
        )
        if not name:
            # Still a cell.  Its name is '' or was not read; saying "not a
            # cell" here made the caller decline the whole table (S7-04).
            name = "" if _is_empty_string_at(p, proc_layer, key_addr) else None
        raw_value = p.read_raw_tagged(proc_layer, cell + 3 * t)
        value = p.decode_value(raw_value, cell + 3 * t)
        if isinstance(value, HeapRef) and p.smi_value(details) & 1:
            value = AccessorRef(value)  # an accessor of the global object (P5-05)
        return name, value

    def _cell_not_captured(self, proc_layer, cell) -> bool:
        """Whether the PropertyCell at ``cell``, or the name it holds, is on a
        page that is not in the image: a global that is there and cannot be
        read, not something else than a cell (P9-10)."""
        p = self.profile
        t = p.tagged_size
        if any(page_not_captured(proc_layer, at) for at in (cell, cell + 4 * t - 1)):
            return True
        if not proc_layer.is_valid(cell, 4 * t):
            return False
        details = p.read_raw_tagged(proc_layer, cell + 2 * t)
        name = p.read_pointer(proc_layer, cell + t)
        return bool(name) and details is not None and p.is_smi(details) and page_not_captured(proc_layer, name)

    def _decode_global_dictionary(self, proc_layer, dptr):
        """``{name: value}`` out of a GlobalDictionary, or ``{}``.

        ``globalThis`` -- the variables a script declared at top level, the
        functions a payload installed on the global object -- lives in a
        GlobalDictionary whose entry size is one: each bucket is a pointer
        to a PropertyCell holding the name, the details and the value, or
        ``undefined``/the hole for an empty or deleted bucket.  The
        NameDictionary layout search scores strides of two and three, so
        this store came out as "no entries decoded".

        The bucket start is probed over the plausible prefix sizes and
        accepted only when every occupied bucket in the first probe is a
        cell: one pointer at a non-cell is enough to decline.  A bucket, a
        cell or a name that is not in the image says neither yes nor no; one
        of them among the first 32 buckets gave up the whole global object
        (P9-10).
        """
        p = self.profile
        t = p.tagged_size
        data = dptr + p.array_data_off
        raw_cap = p.read_raw_tagged(proc_layer, data + 2 * t)
        if raw_cap is None or not p.is_smi(raw_cap):
            return {}
        capacity = p.smi_value(raw_cap)
        if not 0 < capacity <= DICTIONARY_HARD_MAX_CAPACITY or capacity & (capacity - 1):
            return {}
        limit = min(capacity, DICTIONARY_MAX_ENTRIES)
        probe = min(capacity, 32)
        for prefix in (5, 4, 3, 6):
            start = data + prefix * t
            cells = bad = 0
            for index in range(probe):
                slot = start + index * t
                if not proc_layer.is_valid(slot, t):
                    if page_not_captured(proc_layer, slot):
                        continue
                    bad += 1
                    break
                ref = p.read_pointer(proc_layer, slot)
                if not ref:
                    continue
                if is_oddball(p, proc_layer, ref) or is_hole(p, proc_layer, ref):
                    continue
                if self._property_cell(proc_layer, ref) is None:
                    if self._cell_not_captured(proc_layer, ref):
                        continue
                    bad += 1
                    break
                cells += 1
            if bad:
                # A pointer at something that is not a cell: this is not a
                # GlobalDictionary at any prefix, since a later start would
                # only skip past the evidence.
                return {}
            if not cells:
                continue
            properties: Dict[str, Any] = {}
            not_captured = unnamed = 0
            for index in range(limit):
                slot = start + index * t
                if not proc_layer.is_valid(slot, t):
                    not_captured += 1  # R-008: go on, and say so
                    continue
                ref = p.read_pointer(proc_layer, slot)
                if not ref:
                    continue
                if not proc_layer.is_valid(ref, 4 * t):
                    if not is_hole(p, proc_layer, ref):  # a deleted bucket (P9-17)
                        not_captured += 1  # the global's PropertyCell (P3-08)
                    continue
                cell = self._property_cell(proc_layer, ref)
                if cell is None:
                    if self._cell_not_captured(proc_layer, ref):
                        not_captured += 1  # its name (P9-10)
                    continue
                name, value = cell
                if isinstance(value, HeapRef) and is_hole(p, proc_layer, int(value)):
                    continue  # a deleted global: the cell outlives the binding
                if name is None:
                    unnamed += 1
                    continue
                properties[name] = value
            if properties and capacity > limit:
                properties["__truncated__"] = f"first {limit} of {capacity} buckets decoded"
            if unnamed:
                properties[UNNAMED_KEY] = _unnamed_note(unnamed)
            if not_captured:
                properties[NOT_CAPTURED_KEY] = f"{not_captured} of {limit} buckets not in the image"
            vollog.debug(
                f"GlobalDictionary at {hex(dptr)}: {len(properties)} cell(s), "
                f"buckets at +{prefix} words"
            )
            return properties
        return {}

    def _record(self, name, value):
        """Store one decoded property under its name."""
        self.data[name] = value

    def _parse_properties(self, proc_layer):
        """Bind each descriptor to the field slot V8 stored its value in."""
        try:
            for descriptor in self.map.descriptors:
                if descriptor.unknown:
                    # Accessor or constant: the value is in the descriptor
                    # itself and occupies no field slot.  An accessor's value
                    # is its AccessorPair; marking it lets a renderer show
                    # the getter and setter instead of an internal struct.
                    value = descriptor.desc_value
                    if descriptor.is_accessor and isinstance(value, int) and value > 0:
                        value = AccessorRef(value)
                    self._record(descriptor.name, value)
                    continue
                if self._use_field_index:
                    k = descriptor.field_index
                else:
                    k = self._field_cursor
                self._field_cursor += 1
                offset = self._field_slot_address(k)
                if offset is None:
                    if k >= self._in_obj_count and getattr(self, "_store_not_captured", False):
                        self._record(descriptor.name, NOT_CAPTURED)  # S8-16
                    # Past both stores: report nothing rather than invent a
                    # value out of whatever follows the object.
                    continue
                if (
                    self.profile.abi.map_layout_descriptor
                    and k < self._in_obj_count
                    and descriptor.representation == REPRESENTATION_DOUBLE
                ):
                    # Unboxed double field: the eight bytes are the value.
                    value = self._read_unboxed_double(proc_layer, offset)
                else:
                    value = self._read_value(proc_layer, offset)
                if value is not None:
                    self._record(descriptor.name, value)
        except Exception as e:
            vollog.debug(
                f"Error parsing properties for object at {hex(self.address)}: {str(e)}"
            )
            self.data["error"] = f"Error parsing properties: {str(e)}"

    @staticmethod
    def _read_unboxed_double(proc_layer, offset):
        """A raw float64 in an in-object slot (V8 8.0 and earlier, uncompressed)."""
        try:
            if not proc_layer.is_valid(offset, 8):
                return NOT_CAPTURED
            return struct.unpack("<d", proc_layer.read(offset, 8, pad=True))[0]
        except Exception:
            return None

    def _read_value(self, proc_layer, offset):
        """Read a tagged property value: SMI -> int, heap pointer -> untagged addr."""
        p = self.profile
        return p.decode_value(p.read_raw_tagged(proc_layer, offset), offset)


# Core functions
def _read_tagged_raw(proc_layer, addr, tagged_size):
    """Read a raw tagged value of ``tagged_size`` bytes, or None if unmapped."""
    try:
        if addr < 0 or not proc_layer.is_valid(addr, tagged_size):
            return None
        raw = proc_layer.read(addr, tagged_size, pad=True)
        return struct.unpack("<I" if tagged_size == 4 else "<Q", raw)[0]
    except Exception:
        return None


def _deref_same_model(raw, anchor, tagged_size):
    """Untag a heap-pointer tagged value under the given model (None for SMI)."""
    if raw is None or (raw & 1) == 0:
        return None
    if tagged_size == 4:
        return (anchor & ~0xFFFFFFFF) + (raw & 0xFFFFFFFF) - 1
    return raw - 1


def _model_name(tagged_size: int) -> str:
    return "compressed" if tagged_size == 4 else "uncompressed"


def _record_vote(votes, meta_addr, tagged_size, raw) -> None:
    key = (meta_addr, tagged_size, raw)
    votes[key] = votes.get(key, 0) + 1


def _vote_from_map_site(proc_layer, o, votes, reasons) -> None:
    """Confirm a ``bit_field3`` seed: back to the map word, one hop to meta.

    The site is a Map's ``bit_field3``, which every layout we model keeps at
    ``tagged_size + 8`` -- after the map word and the eight-byte int block
    -- so the object's own map word, which points at the meta map, is at a
    known offset before it.  The meta map is the one Map whose map word
    points at itself, so a single dereference settles it.

    Only that one offset is probed.  The walk-back that tried every aligned
    word in the 40 bytes before the site read ``bit_field3`` itself
    (``0x002003FF``, odd) and the int block as tagged pointers, and every
    one of those that landed on an uncaptured page was tallied as
    "meta-map page not captured" -- drowning the diagnostic that separates
    "pages missing" from "layout unknown" in noise from words that were
    never pointers.  A build that moves ``bit_field3`` is still found
    through the string seed, which does not depend on this offset.
    """
    for tagged_size in (8, 4):
        # A map word is tagged-size aligned, and so is bit_field3 at
        # tagged_size + 8, so an unaligned site cannot be this model's.
        if o % tagged_size:
            continue
        if tagged_size == 8:
            # Map.optional_padding, the four zero bytes the old YARA rule
            # required.  It exists only on uncompressed builds, so checking it
            # here keeps the wide model exactly as selective as it used to be
            # while letting the compressed model see the same sites.
            if _read_tagged_raw(proc_layer, o + 4, 4) != 0:
                reasons["no padding after bit_field3 (8-byte model)"] = (
                    reasons.get("no padding after bit_field3 (8-byte model)", 0) + 1
                )
                continue
        addr = o - (tagged_size + 8)  # V8Profile.map_bit_field3_off
        raw = _read_tagged_raw(proc_layer, addr, tagged_size)
        meta_addr = _deref_same_model(raw, addr, tagged_size)
        if meta_addr is None or meta_addr < 0:
            reasons["no map word at the site's map start"] = (
                reasons.get("no map word at the site's map start", 0) + 1
            )
            continue
        raw2 = _read_tagged_raw(proc_layer, meta_addr, tagged_size)
        if raw2 is None:
            reasons["meta-map page not captured"] = (
                reasons.get("meta-map page not captured", 0) + 1
            )
            continue
        if raw2 == raw:
            _record_vote(votes, meta_addr, tagged_size, raw)
        else:
            reasons["map word does not point at a self-referential map"] = (
                reasons.get("map word does not point at a self-referential map", 0)
                + 1
            )


def _vote_from_string_site(proc_layer, o, votes, reasons) -> None:
    """Confirm a ``"null"``/``"undefined"`` seed: string -> its map -> meta map.

    The hit is on the string's ``length`` field, which sits one tagged word plus
    one uint32 hash into the object, so the string starts at a known offset back
    from it under each model.  Unlike a Map site this needs two hops: a string's
    map word points at the *string* map, and it is that map's map word which
    points at the meta map.  Worth the extra hop -- these strings live in
    read-only space and are present even when the rest of the heap is not.
    """
    for tagged_size in (8, 4):
        base = o - (tagged_size + 4)  # profile.string_length_off
        if base < 0:
            continue
        raw = _read_tagged_raw(proc_layer, base, tagged_size)
        string_map = _deref_same_model(raw, base, tagged_size)
        if string_map is None or string_map < 0:
            continue
        raw2 = _read_tagged_raw(proc_layer, string_map, tagged_size)
        meta_addr = _deref_same_model(raw2, string_map, tagged_size)
        if meta_addr is None or meta_addr < 0:
            reasons["string map page not captured"] = (
                reasons.get("string map page not captured", 0) + 1
            )
            continue
        if _read_tagged_raw(proc_layer, meta_addr, tagged_size) == raw2:
            _record_vote(votes, meta_addr, tagged_size, raw2)


def _validated_metamap_profile(
    proc_layer, meta_addr: int, tagged_size: int, meta_value: int
) -> Optional[V8Profile]:
    """Build a :class:`V8Profile` for a meta-map candidate, or ``None``.

    A self-reference alone is weak evidence -- under the wrong tagged size a
    value can look self-referential by coincidence.  So the candidate is parsed
    as a Map under its own model: that only succeeds if the surrounding
    tagged-pointer fields land on mapped memory and the instance type is
    plausible, which a wrong-model guess almost never manages.
    """
    cage_base = (meta_addr & ~0xFFFFFFFF) if tagged_size == 4 else 0
    profile = V8Profile(tagged_size, cage_base=cage_base, meta_map_value=meta_value)
    profile.meta_map_addr = meta_addr

    try:
        candidate = V8Map(meta_addr, profile, proc_layer)
    except Exception as exc:
        vollog.debug(f"Meta-map candidate {hex(meta_addr)} did not parse: {exc}")
        return None

    if not candidate.valid or not candidate.is_meta_map():
        return None

    # Sanity-check the candidate without reference to any instance-type number.
    # The old gate required the type to sit above FIRST_NONSTRING_TYPE, which
    # begs the question this function is about to answer -- and MAP_TYPE is
    # Torque-assigned, so no fixed value is safe.  A Map's own size is not:
    # every version lays it out as the map word, the int-field block and six
    # tagged fields.
    expected_words = profile.map_size // profile.tagged_size
    if tagged_size == 8 and candidate.instance_size == expected_words + 1:
        # One extra word on an uncompressed build is the layout_descriptor
        # of V8 8.0 and earlier: the three fields after instance_descriptors
        # move along, and in-object Double fields are raw float64s.
        profile.abi.map_layout_descriptor = True
        expected_words += 1
        vollog.info(
            f"V8 ABI: Map at {hex(meta_addr)} is {candidate.instance_size} words; "
            "modelling the layout_descriptor word (V8 8.0 or earlier, unboxed "
            "double fields)"
        )
    if candidate.instance_size == 0:
        # kVariableSizeSentinel: from V8 14 the meta map is set up with it
        # instead of Map::kSize (setup-heap-internal.cc:
        # InitializePartialMap(meta_map, meta_map, MAP_TYPE,
        # kVariableSizeSentinel) from V8 14.9; 14.8 and Node 26's 14.6 still
        # pass Map::kSize (P5-04).  Measured on Electron 45 / V8 15.6.  The self-reference was checked above, and
        # the oddball chain below still has to confirm the numbering.
        profile.abi.meta_map_variable_size = True
        vollog.info(
            f"V8 ABI: meta map at {hex(meta_addr)} gives Maps a variable size "
            "(kVariableSizeSentinel, V8 14.9 or later)"
        )
    elif candidate.instance_size != expected_words:
        # A build that gained or lost a Map field would fail an equality test,
        # and rejecting the meta map means the whole scan yields nothing, so
        # fall back to a loose bound rather than a hard failure.
        if not 0 < candidate.instance_size <= 64:
            vollog.debug(
                f"Meta-map candidate {hex(meta_addr)} has implausible "
                f"instance size {candidate.instance_size}"
            )
            return None
        vollog.debug(
            f"Meta map at {hex(meta_addr)} is {candidate.instance_size} words, "
            f"expected {expected_words}; accepting on the self-reference alone"
        )

    # The meta map's own instance type IS this build's MAP_TYPE, which makes it
    # a free anchor for the rest of the run.
    profile.abi.map_type = candidate.instance_type
    numbering_read = detect_instance_type_numbering(profile, proc_layer, meta_addr)
    if not numbering_read:
        vollog.info(
            "V8 ABI: could not read the oddball chain; assuming the modern "
            "instance-type numbering (strings below "
            f"{hex(profile.abi.first_nonstring_type)})"
        )

    # The variable-size sentinel (0) of V8 14+ is a known layout, recognised
    # above: a thin image whose oddball chain is not captured declared every
    # Node 26 / Electron 45 / Edge / Chrome heap 'V8 7.x or earlier?' (R-010).
    size_known = candidate.instance_size == expected_words or bool(
        getattr(profile.abi, "meta_map_variable_size", False)
    )
    if not size_known and not numbering_read:
        # Two independent signals both say this is not a layout we model: the
        # Map is a different size *and* the oddball chain -- which is how every
        # instance-type number is derived -- could not be walked.  Scanning on
        # would apply V8 >= 8.0 offsets to something else and report whatever
        # they happened to land on.  V8 7.x and earlier put an extra two words
        # in Map; supporting them is a separate piece of work.
        profile.unsupported = (
            f"Map is {candidate.instance_size} words, not {expected_words}, "
            "and the oddball chain could not be walked (V8 7.x or earlier?)"
        )
        vollog.warning(
            f"V8 heap at {hex(meta_addr)}: {profile.unsupported}. "
            "Reporting the heap but not decoding it."
        )
    return profile


def _select_metamap(
    proc_layer, votes, quiet: bool, min_votes: int = 0, rejected=None
):
    """Pick the best-supported meta map from a vote tally and validate it.

    Split out of ``find_metamap`` so the same arbitration can run *during* the
    scan as well as after it -- see ``METAMAP_EARLY_EXIT_VOTES``.  ``rejected``
    remembers the ``(address, model)`` pairs that failed validation, so the
    early-exit check does not parse the same loser again every 25 sites.
    """
    rejected = rejected if rejected is not None else set()
    # Best candidate per pointer model, by vote count.
    best: Dict[int, Tuple[Tuple[int, int, int], int]] = {}
    for key, count in votes.items():
        model = key[1]
        if count > best.get(model, ((0, 0, 0), 0))[1]:
            best[model] = (key, count)

    if not quiet:
        for model in sorted(best):
            (cand_addr, _, _), cand_votes = best[model]
            vollog.info(
                f"Meta-map candidate ({_model_name(model)}): "
                f"{hex(cand_addr)} with {cand_votes} vote(s)"
            )

    # A full-pointer (8-byte) self-reference is the stronger signal, but only
    # with real support behind it.  Under pointer compression every object
    # shares one 4 GiB cage, so an uncompressed dump reliably confirms under the
    # 8-byte model -- while a compressed dump can still throw off a handful of
    # coincidental 8-byte hits.  Those must not outvote a broad 4-byte
    # consensus, so the wide model only goes first when it clears a floor and
    # stays within range of the narrow tally.  Structural validation below
    # settles whatever ambiguity is left.
    wide, narrow = best.get(8), best.get(4)
    if wide and (
        not narrow
        or (
            wide[1] >= METAMAP_WIDE_MIN_VOTES
            and wide[1] * METAMAP_WIDE_VOTE_RATIO >= narrow[1]
        )
    ):
        order = [wide, narrow]
    else:
        order = [narrow, wide]

    for candidate in order:
        if candidate is None:
            continue
        (meta_addr, tagged_size, meta_value), count = candidate
        if count < min_votes or (meta_addr, tagged_size) in rejected:
            continue
        profile = _validated_metamap_profile(
            proc_layer, meta_addr, tagged_size, meta_value
        )
        if profile is None:
            rejected.add((meta_addr, tagged_size))
            if not quiet:
                vollog.info(
                    f"Meta-map candidate {hex(meta_addr)} "
                    f"({_model_name(tagged_size)}) failed structural "
                    f"validation; trying the other model"
                )
            continue
        return profile, meta_addr, tagged_size, meta_value, count
    return None


def _detection_summary(votes, selected, seeds, processed, cap_hit, early_exit):
    """What the scan saw, for ``V8Profile.detection``.

    The runner-ups are the diagnostic: a second candidate with real support
    is usually a second isolate or cage in the process -- a worker thread, a
    second V8 embedded by an extension -- and only one of them is analysed.
    """
    meta_addr, tagged_size, _ = selected
    runner_ups = sorted(
        (
            (count, addr, model)
            for (addr, model, _raw), count in votes.items()
            if (addr, model) != (meta_addr, tagged_size)
        ),
        reverse=True,
    )[:3]
    return {
        "votes": votes.get(selected, 0),
        "runner_ups": [
            {"address": addr, "model": _model_name(model), "votes": count}
            for count, addr, model in runner_ups
        ],
        "seeds": dict(seeds),
        "sites": processed,
        "cap_hit": cap_hit,
        "early_exit": early_exit,
    }


def _detection_note(profile) -> str:
    """The part of the detection worth a column: strong runner-ups."""
    strong = [
        r
        for r in (getattr(profile, "detection", None) or {}).get("runner_ups", [])
        if r["votes"] >= METAMAP_EARLY_EXIT_VOTES
    ]
    if not strong:
        return ""
    return "; runner-up " + ", ".join(
        f"{hex(r['address'])} ({r['model']}, {r['votes']} votes)" for r in strong
    ) + " -- another isolate?"


def _install_metamap(
    profile, meta_addr, tagged_size, meta_value, count, detection=None
):
    """Make a validated profile the active one and report it."""
    vollog.info(
        f"Meta map at {hex(meta_addr)} value {hex(meta_value)} "
        f"({_model_name(tagged_size)}, votes={count})"
    )
    profile.detection = detection or {}
    for runner in profile.detection.get("runner_ups", []):
        if runner["votes"] >= METAMAP_EARLY_EXIT_VOTES:
            vollog.warning(
                f"A second meta-map candidate at {hex(runner['address'])} "
                f"({runner['model']}) had {runner['votes']} votes: the process "
                f"may host more than one V8 isolate, and only the one at "
                f"{hex(meta_addr)} is analysed"
            )
    global ACTIVE_ABI
    ACTIVE_ABI = profile.abi
    # Only the oddball chain has been read at this point; the map census has
    # not run, so the Phase-B fields still hold their defaults.  The final
    # values are logged again by ``detect_abi_from_maps``.
    vollog.info(f"V8 ABI (initial): {profile.abi.describe(profile.compressed)}")
    return profile


def find_metamap(proc_layer, rulesets):
    """Locate the V8 meta map and detect the tagged-pointer size.

    Candidate map sites are seeded from the opcode YARA scan, then confirmed by
    finding the self-referential meta map -- a Map whose map word points to
    itself -- under both the uncompressed (8-byte) and pointer-compressed
    (4-byte) models.  Returns a configured :class:`V8Profile`, or ``None``.
    """
    # Every plugin calls this once per process before anything else, so it's
    # the natural place to drop state carried over from the previous process:
    # memoized Map parses, the instance-type registry learned from its maps,
    # and the detected ABI.
    reset_process_state()

    votes: Dict[Tuple[int, int, int], int] = {}
    reasons: Dict[str, int] = {}
    rejected: Set[Tuple[int, int]] = set()
    # The cap bounds the scan, not just the loop after it.  It is generous
    # because the four-byte seed matches more often than the eight-byte one it
    # replaced: measured across the test corpus a real process yields tens to a
    # couple of hundred sites, so the cap only ever bites on noise.
    matches = itertools.islice(
        scan_process_for_yara(proc_layer, rulesets), METAMAP_MAX_SEED_SITES
    )

    processed = 0
    seeds: Dict[str, int] = {}
    for match in matches:
        processed += 1
        o = match[0]
        identifier = match[2] if len(match) > 2 else "$m"
        seeds[identifier] = seeds.get(identifier, 0) + 1
        if identifier in ("$null", "$undef"):
            _vote_from_string_site(proc_layer, o, votes, reasons)
        else:
            _vote_from_map_site(proc_layer, o, votes, reasons)

        # Stop as soon as the answer is settled.  The tally used to be built
        # from the whole address space before anything was decided, so finding
        # a heap that sits in the first few hundred MB still cost a full pass
        # over several GB -- on a 4 GB Edge renderer that ran past 40 minutes.
        # The bar is deliberately the same arbitration used at the end, plus a
        # vote floor and full structural validation, so an early answer is one
        # that a complete scan would have reached anyway.
        if (
            processed % METAMAP_EARLY_EXIT_INTERVAL == 0
            and max(votes.values(), default=0) >= METAMAP_EARLY_EXIT_VOTES
        ):
            settled = _select_metamap(
                proc_layer,
                votes,
                quiet=True,
                min_votes=METAMAP_EARLY_EXIT_VOTES,
                rejected=rejected,
            )
            if settled is not None:
                vollog.info(
                    f"Meta map settled after {processed} seed site(s); "
                    f"stopping the scan early"
                )
                profile, meta_addr, tagged_size, meta_value, count = settled
                detection = _detection_summary(
                    votes, (meta_addr, tagged_size, meta_value), seeds, processed,
                    cap_hit=False, early_exit=True,
                )
                return _install_metamap(*settled, detection=detection)

    cap_hit = processed >= METAMAP_MAX_SEED_SITES
    vollog.info(
        f"Meta-map scan examined {processed} candidate site(s): "
        + (", ".join(f"{k} x{v}" for k, v in sorted(seeds.items())) or "none")
    )
    if cap_hit:
        vollog.warning(
            f"The meta-map scan stopped at its cap of {METAMAP_MAX_SEED_SITES} "
            f"seed sites without a settled answer; the heap, if any, may lie "
            f"past the part of the address space examined"
        )
    if not votes:
        # Saying only "not found" leaves the two cases that need opposite
        # responses looking identical: a heap whose pages were not captured
        # (nothing to do) and a layout this code does not recognise (a bug to
        # fix).  The tally of how far each candidate got separates them.
        vollog.info(
            "No self-referential meta map found. Candidates fell out at: "
            + (", ".join(f"{k} x{v}" for k, v in sorted(reasons.items())) or "none")
        )
        return None

    selected = _select_metamap(proc_layer, votes, quiet=False, rejected=rejected)
    if selected is None:
        vollog.info("No meta-map candidate passed structural validation")
        return None
    profile, meta_addr, tagged_size, meta_value, count = selected
    detection = _detection_summary(
        votes, (meta_addr, tagged_size, meta_value), seeds, processed,
        cap_hit=cap_hit, early_exit=False,
    )
    return _install_metamap(*selected, detection=detection)


#: Contiguous mapped regions are read and matched in windows of about this
#: size.  One YARA call per 4 KiB page cost a Python round trip per page,
#: and a pattern crossing a page boundary -- the 13-byte "undefined" seed,
#: a tagged pointer at the end of a page -- was never seen by either side.
SCAN_WINDOW_BYTES = 16 << 20
#: Bytes of the previous window carried into the next when they are
#: contiguous, so a match crossing the window boundary is still found.
#: Longer than any pattern the suite scans for.
SCAN_OVERLAP_BYTES = 64
#: ``{process layer name: exclusive upper address}`` registered by an OS
#: adapter for scans that pass no range of their own (see
#: :func:`scan_process_for_yara`).
SCAN_ADDRESS_LIMITS: Dict[str, int] = {}
#: Exclusive end of user space with four-level paging (bit 47).  Above it a
#: process layer maps the kernel: on Linux the direct map of all RAM, on
#: Windows the drivers, the pool and the file cache (532 MiB mapped in a
#: Node process of a Windows 10 image against 54 MiB of its own; R-066).  No V8 heap,
#: pointer table or wasm binary of a process lives there.
USER_SPACE_END = 1 << 47


def _mapping_pieces(proc_layer, low, high):
    """The layer's mapping entries over ``[low, high)`` as ``(offset, size)``,
    with any entry larger than ``SCAN_WINDOW_BYTES`` cut into pieces of that
    size, so that no single entry can make a window -- and the read that
    follows -- bigger than the window size.  A Linux process layer hands back
    the kernel's direct map of all RAM as one run of gigabytes (3 GiB on the
    first Ubuntu image); read whole, that was the 4 GB allocation that the
    OOM killer ended every plugin for (2026-11-10)."""
    for entry in proc_layer.mapping(low, high - low, ignore_errors=True):
        if not isinstance(entry, tuple) or len(entry) < 2:
            continue
        offset, size = entry[0], entry[1]
        if size <= 0:
            continue
        while size > SCAN_WINDOW_BYTES:
            yield offset, SCAN_WINDOW_BYTES
            offset += SCAN_WINDOW_BYTES
            size -= SCAN_WINDOW_BYTES
        yield offset, size


def _scan_windows(proc_layer, low, high):
    """Yield ``(start, end, regions)`` windows of virtually contiguous mapped
    memory; ``regions`` are the mapping entries the window was built from.
    A window never exceeds ``SCAN_WINDOW_BYTES`` by more than one piece."""
    start = end = None
    regions = []
    for offset, size in _mapping_pieces(proc_layer, low, high):
        if start is not None and offset == end and end - start < SCAN_WINDOW_BYTES:
            end = offset + size
            regions.append((offset, size))
            continue
        if start is not None:
            yield start, end, regions
        start, end, regions = offset, offset + size, [(offset, size)]
    if start is not None:
        yield start, end, regions


def _match_window(rules, data, read_from, start):
    """Yield the scanner's hit tuples for one block of memory read from
    ``read_from``; hits before ``start`` are the carried overlap and count
    only when they cross into this window."""
    for rule in rules:
        match_results = rule.match(data=data)
        for match in match_results or ():
            for string_match in match.strings:
                identifier = getattr(string_match, "identifier", None)
                if identifier is None and isinstance(string_match, tuple):
                    identifier = string_match[1]
                for offset, length in _match_instances(string_match):
                    address = read_from + offset
                    if address < start and (length is None or address + length <= start):
                        continue  # wholly inside the previous window: reported there
                    yield (address, match.rule, identifier, address - start)


def _match_instances(string_match):
    """``(offset, matched length or None)`` for each instance of a string
    match, across yara-python's two result shapes."""
    if hasattr(string_match, "instances"):
        for instance in string_match.instances:
            yield instance.offset, getattr(instance, "matched_length", None)
    elif isinstance(string_match, tuple) and len(string_match) == 3:
        for offset in string_match[2]:
            yield offset, None


def scan_process_for_yara(proc_layer, rules, address_range=None):
    """Yield ``(address, rule, string id, window offset)`` for every YARA hit.

    A generator, so a consumer that has seen enough can stop the scan.  While
    this returned a list, every caller's early exit -- the meta-map site cap,
    the per-map saturation limit behind ``--max-objects`` -- only skipped
    Python work: the whole address space had already been read and matched
    before the first hit was handed over.

    ``address_range`` narrows the sweep to ``(low, high)``.  Every caller that
    is looking for heap objects passes the pointer-compression cage, because
    nothing it wants can be outside it -- see ``V8Profile.cage_range``.

    Contiguous regions are matched in windows of ``SCAN_WINDOW_BYTES`` with
    ``SCAN_OVERLAP_BYTES`` of the previous window carried into the next: a
    match that starts in the overlap and ends inside the previous window was
    reported there and is skipped; one that crosses the boundary is new.
    """
    low, high = address_range or (0x0, proc_layer.maximum_address + 1)
    if address_range is None and getattr(proc_layer, "name", None) in SCAN_ADDRESS_LIMITS:
        # The OS adapter can keep a default scan out of the kernel half: a
        # Linux process layer maps the kernel's direct map of every physical
        # page, so an unbounded scan would read all of RAM (and find every
        # user-space hit a second time at its physical alias) for a heap that
        # lives in the 70 MiB of user space below bit 47.
        high = min(high, SCAN_ADDRESS_LIMITS[proc_layer.name])
    errors = 0
    previous_end = None
    # mapping() takes (offset, length), not (low, high).  Passing the upper
    # bound as the length ran every "caged" scan from the cage base for
    # cage-base-plus-4-GiB bytes, so the cage never restricted anything.
    for start, end, regions in _scan_windows(proc_layer, low, high):
        read_from = start
        if previous_end == start:
            read_from = max(start - SCAN_OVERLAP_BYTES, low)
        previous_end = end
        try:
            data = proc_layer.read(read_from, end - read_from, pad=True)
            yield from _match_window(rules, data, read_from, start)
            continue
        except Exception as exc:
            vollog.debug(f"Window {hex(read_from)}-{hex(end)} failed ({exc}); by region")
        # One bad page must not cost the whole window: fall back to the
        # regions it was built from, one at a time, and count the losers.
        previous_end = None
        for offset, size in regions:
            try:
                data = proc_layer.read(offset, size, pad=True)
                yield from _match_window(rules, data, offset, offset)
            except Exception as exc:
                errors += 1
                vollog.debug(f"Could not scan {hex(offset)}-{hex(offset + size)}: {exc}")
    if errors:
        vollog.warning(
            f"{errors} memory region(s) could not be read or matched during the "
            f"scan; hits inside them are missing (see -vv for the addresses)"
        )


def _meta_map_pattern(profile):
    """Byte pattern (correct width) for the meta map's tagged value."""
    mask = (1 << (profile.tagged_size * 8)) - 1
    packed = struct.pack(
        "<I" if profile.compressed else "<Q", profile.meta_map_value & mask
    )
    return " ".join(f"{b:02x}" for b in packed)


def _tagged_ref_pattern(profile, obj_addr, weak=False):
    """Byte pattern for a tagged value that points at ``obj_addr`` (i.e. the
    map-word an object carries when its Map lives at ``obj_addr``); with
    ``weak``, the weak reference to it (tag bits 11)."""
    mask = (1 << (profile.tagged_size * 8)) - 1
    low = obj_addr & 0xFFFFFFFF if profile.compressed else obj_addr
    value = (low + (3 if weak else profile.HEAP_OBJECT_TAG)) & mask
    packed = struct.pack("<I" if profile.compressed else "<Q", value)
    return " ".join(f"{b:02x}" for b in packed)


#: A sanity bound on per-context meta maps, not an expectation.  A Node
#: process has a handful of native contexts; a browser renderer has one per
#: frame and isolated world, and a tab with many iframes and extensions can
#: run to hundreds.  The bound was 64 and exceeding it discarded *every*
#: candidate -- the validated ones included -- which put such a renderer
#: straight back into the "180 built-in maps and no JS ones" failure mode.
MAX_CONTEXT_META_MAPS = 4096


#: Addresses already found not to be a context meta map, per process, so a
#: candidate map with a garbage map word is not re-tested every time.
_NOT_CONTEXT_META_MAPS: Set[int] = set()
NOT_CONTEXT_META_MAPS_MAX = 4096


def _is_context_meta_map(profile, proc_layer, addr) -> bool:
    """Is ``addr`` a per-context meta map: pointing at itself, with the
    read-only meta map's int-field header and prototype?  (Each is allocated
    as a copy of the read-only one; see :func:`find_context_meta_maps`.)"""
    root = profile.meta_map_addr
    if not root or not addr or addr == root or addr % profile.tagged_size:
        return False
    try:
        if profile.read_pointer(proc_layer, addr) != addr:
            return False
        start = profile.map_int1_off
        length = profile.map_instance_type_off + 2 - start
        if proc_layer.read(addr + start, length) != proc_layer.read(root + start, length):
            return False
        return profile.read_pointer(
            proc_layer, addr + profile.map_prototype_off
        ) == profile.read_pointer(proc_layer, root + profile.map_prototype_off)
    except Exception:
        return False


def adopt_context_meta_map(profile, proc_layer, addr) -> bool:
    """Record ``addr`` as a context meta map if it is one.

    The census finds them all with one scan, but ``--address`` lookups,
    V8Referrers and V8Closures ``--address`` skip the census; without this
    every JS object's map on V8 12.1+ was "invalid" to them.
    """
    if addr in _NOT_CONTEXT_META_MAPS:
        return False
    if len(profile.context_meta_maps) < MAX_CONTEXT_META_MAPS and _is_context_meta_map(
        profile, proc_layer, addr
    ):
        profile.context_meta_maps = profile.context_meta_maps + (addr,)
        vollog.info(f"Per-context meta map {hex(addr)} recognised from a map that uses it")
        return True
    if len(_NOT_CONTEXT_META_MAPS) < NOT_CONTEXT_META_MAPS_MAX:
        _NOT_CONTEXT_META_MAPS.add(addr)
    return False


def find_context_meta_maps(profile, proc_layer):
    """Find the per-native-context meta maps, and record them on ``profile``.

    Since V8 12.1 every native context owns a meta map of its own: a Map whose
    map word points to itself, exactly like the read-only meta map, and which
    the maps of that context's JS objects point at.  Measured on Node 22 / V8
    12.4: 975 maps on the read-only meta map, 4686 on the main context's --
    every JSFunction, JSObject and JSArray map among them.

    Each is allocated as a copy of the read-only meta map, so they share its
    int-field block and instance type byte for byte.  That header, read from
    the meta map already found, is the scan pattern; a hit is accepted only if
    it is self-referential and has the same prototype.  Builds that predate
    per-context meta maps simply yield nothing.
    """
    root = profile.meta_map_addr
    if not root:
        return ()
    header_len = profile.map_instance_type_off + 2 - profile.map_int1_off
    try:
        header = proc_layer.read(root + profile.map_int1_off, header_len)
    except Exception as exc:
        vollog.debug(f"Cannot read the meta map header: {exc}")
        return ()
    pattern = " ".join(f"{b:02x}" for b in header)
    try:
        rules = yara.compile(
            sources={
                "ctx_meta": f"rule ctx_meta {{ strings: $h = {{ {pattern} }} condition: $h }}"
            }
        )
    except Exception as exc:
        vollog.error(f"Error creating YARA scanner: {exc}")
        return ()

    found = []
    for match in scan_process_for_yara(proc_layer, [rules], profile.cage_range):
        addr = match[0] - profile.map_int1_off
        if addr in found or not _is_context_meta_map(profile, proc_layer, addr):
            continue
        found.append(addr)
        if len(found) >= MAX_CONTEXT_META_MAPS:
            # Every entry passed the self-reference and prototype checks, so
            # they are kept; the scan just stops here.
            vollog.warning(
                f"{MAX_CONTEXT_META_MAPS} per-context meta maps found; "
                "stopping the search there"
            )
            break

    profile.context_meta_maps = tuple(found)
    if found:
        vollog.info(
            f"Found {len(found)} per-context meta map(s): "
            + ", ".join(hex(a) for a in found)
        )
    return profile.context_meta_maps


def scan_map_addresses(profile, proc_layer, limit: Optional[int] = None):
    """Addresses that carry a reference to a meta map, i.e. every Map.

    ``limit`` stops the scan once that many have been found (see
    :func:`measure_abi_from_some_maps`); the census itself takes them all.
    """
    find_context_meta_maps(profile, proc_layer)
    metas = [profile.meta_map_addr] + list(profile.context_meta_maps)
    vollog.info(
        f"Scanning for maps using meta map value {hex(profile.meta_map_value)}"
        + (f" and {len(metas) - 1} per-context meta map(s)" if len(metas) > 1 else "")
    )
    patterns = [_meta_map_pattern(profile)] + [
        _tagged_ref_pattern(profile, m) for m in metas[1:]
    ]
    strings = " ".join(f"$p{i} = {{ {p} }}" for i, p in enumerate(patterns))
    rule_text = {
        "metamap_refs": f"rule metamap_refs {{ strings: {strings} condition: any of them }}"
    }
    vollog.debug(f"Searching for byte patterns: {patterns}")

    addresses = []
    try:
        rules_compiled = yara.compile(sources=rule_text)
    except Exception as e:
        vollog.error(f"Error creating YARA scanner: {str(e)}")
        return addresses

    seen = set()
    for match in scan_process_for_yara(
        proc_layer, [rules_compiled], profile.cage_range
    ):
        if len(match) < 4:
            continue
        # The match sits at an object's map word -> the object starts here.
        map_addr = match[0]
        # Maps are tagged-size aligned; an unaligned hit is coincidental bytes,
        # so skipping it avoids a pointless full Map parse.
        if map_addr % profile.tagged_size or map_addr in seen:
            continue
        seen.add(map_addr)
        addresses.append(map_addr)
        if limit and len(addresses) >= limit:
            break
    return addresses


def parse_maps(addresses, profile, proc_layer):
    """Parse each candidate address as a Map, keeping the ones that validate."""
    maps = []
    for map_addr in addresses:
        try:
            maybe_map = parse_map(map_addr, profile, proc_layer)
            if maybe_map and maybe_map.valid:
                maps.append(maybe_map)
        except Exception as e:
            vollog.debug(f"Error parsing map at {hex(map_addr)}: {str(e)}")
    return maps


def census_addresses(profile, proc_layer):
    """The expensive half of a map census: find every map address and
    measure the ABI from the raw bytes of the candidates.

    Split from the parse because the middle step has to happen in between:
    the bitfield positions and PropertyDetails layout that ``V8Map`` decodes
    are themselves version-dependent, so they are measured *before* any
    candidate is parsed.  This is also the half worth caching: it reads the
    whole cage, where the parse reads a few thousand small objects.
    """
    addresses = scan_map_addresses(profile, proc_layer)
    detect_abi_from_maps(profile, proc_layer, addresses)
    return addresses


#: Maps a run without a census measures the ABI from.  The detectors sample
#: at most ABI_CENSUS_MAX_MAPS of them; the first maps in the cage are the
#: read-only and old-space ones, which hold the built-in constructors and
#: their enum caches -- what the bitfield and array-length detectors read.
ABI_QUICK_SCAN_MAPS = 2 * ABI_CENSUS_MAX_MAPS


def measure_abi_from_some_maps(profile, proc_layer) -> None:
    """Measure the census-time ABI (Phase B) from the first maps in the cage.

    ``--address`` and the referrer search skip the map census, which is
    where the bitfield, PropertyDetails and FixedArray-length layouts are
    measured -- so they decoded with the defaults, which are 12.4's.  On
    Electron 45 (V8 15.6) that read ``is_callable`` from the wrong bit: no
    constructor was recognised, every map was named by its instance type,
    and the S9 ``KEEP`` array came back as a ``JSObject`` with one
    ``length`` accessor instead of its twenty elements.  FixedArray lengths
    were read as Smis there too (a raw uint32 on 15.x).  The same detectors
    run here over a bounded scan, which stops after ABI_QUICK_SCAN_MAPS
    maps instead of reading the cage.
    """
    addresses = scan_map_addresses(profile, proc_layer, limit=ABI_QUICK_SCAN_MAPS)
    detect_abi_from_maps(profile, proc_layer, addresses)


def census_key(image: str, pid: int, profile) -> str:
    """The identity of one process's map census in the store."""
    blob = (
        f"{image}|{pid}|{profile.meta_map_addr}|{profile.tagged_size}|"
        f"{getattr(profile, 'cage_base', 0)}|{_DECODER_VERSION}"
    )
    # A census taken with a layout table seeded in records the ABI as seeded;
    # a run without one must not replay it, nor the other way round.
    table = getattr(getattr(profile, "abi", None), "table_version", None)
    if table:
        blob += f"|layout={table}"
    return hashlib.sha1(blob.encode("utf-8", "replace")).hexdigest()


def census_snapshot(profile, addresses) -> Dict[str, Any]:
    """What a later run needs to skip the scan: the addresses, the
    per-context meta maps and the ABI as detected."""
    return {
        "decoder": _DECODER_VERSION,
        "meta_map": profile.meta_map_addr,
        "tagged_size": profile.tagged_size,
        "context_meta_maps": list(profile.context_meta_maps),
        "addresses": list(addresses),
        "abi": profile.abi.snapshot(),
    }


def census_restore(profile, census) -> Optional[List[int]]:
    """Apply a stored census to ``profile``; the addresses, or None if it
    does not fit this profile (another build, another decoder)."""
    try:
        if (
            census.get("decoder") != _DECODER_VERSION
            or census.get("meta_map") != profile.meta_map_addr
            or census.get("tagged_size") != profile.tagged_size
        ):
            return None
        addresses = [int(a) for a in census["addresses"]]
        profile.context_meta_maps = tuple(int(a) for a in census.get("context_meta_maps", ()))
        profile.abi.restore(census.get("abi", {}))
    except Exception as exc:
        vollog.debug(f"Stored census is unusable: {exc}")
        return None
    return addresses


def get_maps(profile, proc_layer, addresses=None):
    """Find every Map in the process.

    ``addresses`` are a census replayed from the store; without them the
    scan runs (see :func:`census_addresses`).
    """
    if addresses is None:
        addresses = census_addresses(profile, proc_layer)
    maps = parse_maps(addresses, profile, proc_layer)
    vollog.info(f"Found {len(maps)} valid maps")
    return maps


# ===========================================================================
# Acquisition quality: how much of the heap did the image capture?
# ===========================================================================
#: Maps whose pointer slots are sampled; beyond this the fraction is stable.
RESIDENCY_SAMPLE_MAPS = 2048
#: Below this many distinct target pages the fraction is noise.
RESIDENCY_MIN_PAGES = 64
RESIDENCY_OK_POINTER_FRACTION = 0.90
RESIDENCY_THIN_POINTER_FRACTION = 0.50
RESIDENCY_OK_VAD_FRACTION = 0.50
PAGE_SIZE = 0x1000


class Residency(NamedTuple):
    """What a residency sample measured.

    ``pointer_pages`` distinct pages the sampled maps point at, of which
    ``pointer_present`` are in the image; of the private VADs that hold the
    heap, ``vad_committed`` bytes are committed, ``vad_present`` are in the
    image and ``vad_swapped`` were written and then paged out (all 0 when
    the VAD tree was not walked).  What is committed but neither present
    nor swapped was never written: V8 commits whole 256 KiB chunks and
    fills them from the front, so a small heap is mostly such pages, and
    counting them as missing called an Edge renderer "thin" when 74% of
    the pages that ever held data were present (2026-10-24).
    """

    pointer_present: int
    pointer_pages: int
    vad_present: int = 0
    vad_committed: int = 0
    vad_swapped: int = 0
    #: False when the OS layer cannot tell a swapped page from a never-written one (Linux).
    swap_known: bool = True

    @property
    def pointer_fraction(self) -> Optional[float]:
        if not self.pointer_pages:
            return None
        return self.pointer_present / self.pointer_pages

    @property
    def vad_written(self) -> int:
        """Bytes that held data at some point: present or paged out."""
        return self.vad_present + self.vad_swapped

    @property
    def vad_fraction(self) -> Optional[float]:
        """The share of the written bytes that are in the image."""
        if not self.vad_written:
            return None
        return self.vad_present / self.vad_written


def residency_verdict(pointer_fraction, pointer_pages, vad_fraction=None) -> str:
    """One word for how much of a heap the image holds.

    ``ok``: nine in ten pages the heap's own maps point at are present and,
    when measured, at least half of the committed bytes of its VADs.
    ``thin``: between half and nine tenths of the pointer targets (or the
    pages are there but the VADs are mostly not).  ``mostly missing``:
    under half.  ``unknown``: too few pages were sampled to say.

    Read-only space is always resident, which inflates the pointer fraction
    on a thin image; new space is under-sampled because maps rarely point
    into it.  Both biases run the same way, so ``thin`` is the floor of the
    truth, not its ceiling.
    """
    if pointer_fraction is None or pointer_pages < RESIDENCY_MIN_PAGES:
        return "unknown"
    if pointer_fraction < RESIDENCY_THIN_POINTER_FRACTION:
        return "mostly missing"
    if pointer_fraction < RESIDENCY_OK_POINTER_FRACTION:
        return "thin"
    if vad_fraction is not None and vad_fraction < RESIDENCY_OK_VAD_FRACTION:
        return "thin"
    return "ok"


def _residency_sample(profile, proc_layer, map_addrs, limit=RESIDENCY_SAMPLE_MAPS):
    """Up to ``limit`` map addresses, spread over the census, with the maps
    of the per-context meta maps first.

    The read-only meta map's maps are the built-ins, which live in read-only
    space and are always resident; the maps on a context's own meta map are
    the ones whose instances carry the evidence, so they are the better
    sample when there are more candidates than the limit.
    """
    addrs = [a for a in map_addrs if a]
    if len(addrs) <= limit:
        return addrs
    contexts = frozenset(profile.context_meta_maps)
    preferred, rest = [], []
    for addr in addrs:
        try:
            on_context = contexts and profile.read_pointer(proc_layer, addr) in contexts
        except Exception:
            on_context = False
        (preferred if on_context else rest).append(addr)
    sample = preferred[:: max(1, len(preferred) // limit)][:limit]
    if len(sample) < limit:
        sample += rest[:: max(1, len(rest) // (limit - len(sample)))][: limit - len(sample)]
    return sample


def sample_pointer_residency(profile, proc_layer, map_addrs) -> Residency:
    """Count the pages the sampled maps point at, and how many are present.

    Each Map carries six pointer slots (prototype, constructor or back
    pointer, descriptors, dependent code, validity cell, transitions), and
    their targets are spread over the whole heap.  A page is "present" when
    the layer can translate it, which is a page-table walk, not a read.
    """
    p = profile
    t = p.tagged_size
    slots = (
        p.map_prototype_off,
        p.map_constructor_off,
        p.map_instance_descriptors_off,
        p.map_dependent_code_off,
        p.map_validity_cell_off,
        p.map_transitions_off,
    )
    pages: Set[int] = set()
    for addr in _residency_sample(p, proc_layer, map_addrs):
        try:
            if not proc_layer.is_valid(addr, p.map_size):
                continue
            raw = proc_layer.read(addr, p.map_size, pad=True)
        except Exception:
            continue
        for off in slots:
            word = struct.unpack_from("<I" if p.compressed else "<Q", raw, off)[0]
            if word == 0 or p.is_smi(word):
                continue
            target = p.to_object_address(word, addr + off)
            if target <= 0:
                continue
            pages.add(target & ~(PAGE_SIZE - 1))
    present = 0
    for page in pages:
        try:
            if proc_layer.is_valid(page, 1):
                present += 1
        except Exception:
            pass
    return Residency(present, len(pages))


def _present_runs(proc_layer, start, length) -> List[Tuple[int, int]]:
    """``(offset, size)`` of every run of ``[start, start+length)`` the layer
    can translate."""
    runs = []
    try:
        for off, size, _mapped, _msize, _layer in proc_layer.mapping(
            start, length, ignore_errors=True
        ):
            runs.append((off, size))
    except Exception as exc:
        vollog.debug(f"VAD walk stopped at {hex(start)}: {exc}")
    return runs


def _present_bytes(proc_layer, start, length) -> int:
    """Bytes of ``[start, start+length)`` the layer can translate."""
    return sum(size for _off, size in _present_runs(proc_layer, start, length))


#: V8 allocates its heap in 256 KiB chunks and writes a chunk's header page
#: first, so a chunk whose first page was never touched holds nothing.
HEAP_CHUNK_BYTES = 0x40000
#: VADs up to this size have every page classified; larger ones (the
#: pointer cage: 4 GiB reserved, a few MiB used) are probed one page per
#: chunk first and only the live chunks walked.
RESIDENCY_FULL_WALK_BYTES = 8 << 20


#: Bits that make a Windows page-table entry something else than a software
#: entry: valid, a pointer to a prototype entry, in transition.
_PTE_NOT_SOFTWARE = 1 << 0 | 1 << 10 | 1 << 11


def _page_state(proc_layer, addr, pagefile_bit=None) -> str:
    """``present``, ``swapped`` (its page-table entry names a place that is
    allocated in a paging file: the data existed and is not in the image)
    or ``absent`` (never written, or no longer mapped).

    ``pagefile_bit`` is the entry's ``PageFileAllocated`` bit
    (:meth:`_WindowsProcesses.pagefile_bit`).  The framework's own answer,
    ``SwappedInvalidAddressException``, is used only without it: it takes
    any entry with a non-zero upper half and bit 7 set for a paged-out one.
    Windows sets a bit of the upper half (``InvalidPteMask``) in every
    entry that is not valid, so committed pages that were never written
    were counted as "in the pagefile" (188 pages, 752 KiB, of a Node process
    on Windows 11); and bit 7 is part of the page protection, so paged-out
    pages that are not writable were missed.

    A page that Windows combined with an equal one has an entry that points
    to a shared prototype entry; it held data and reads ``absent`` here.
    """
    try:
        for _ in proc_layer.mapping(addr, PAGE_SIZE, ignore_errors=False):
            pass
        return "present"
    except exceptions.PagedInvalidAddressException as exc:
        if pagefile_bit is None:
            swapped = isinstance(exc, exceptions.SwappedInvalidAddressException)
        else:
            entry = getattr(exc, "entry", None) or 0
            swapped = bool(entry & pagefile_bit) and not entry & _PTE_NOT_SOFTWARE
        return "swapped" if swapped else "absent"
    except Exception:
        return "absent"


def _swapped_bytes(proc_layer, start, length, present_runs, pagefile_bit=None) -> int:
    """Bytes of ``[start, start+length)`` whose pages are in the pagefile.

    Small ranges are walked page by page.  A large one is probed one page
    per 256 KiB chunk: a chunk is live when it holds a present run or its
    header page is swapped, and only live chunks are walked.
    """
    present = set()
    for off, size in present_runs:
        for page in range(off & ~(PAGE_SIZE - 1), off + size, PAGE_SIZE):
            present.add(page)
    end = start + length
    if length <= RESIDENCY_FULL_WALK_BYTES:
        pages = range(start, end, PAGE_SIZE)
    else:
        live = set()
        for off, size in present_runs:
            for chunk in range(off & ~(HEAP_CHUNK_BYTES - 1), off + size, HEAP_CHUNK_BYTES):
                live.add(chunk)
        for chunk in range(start & ~(HEAP_CHUNK_BYTES - 1), end, HEAP_CHUNK_BYTES):
            if chunk in live or chunk < start:
                continue
            if _page_state(proc_layer, chunk, pagefile_bit) == "swapped":
                live.add(chunk)
        pages = (
            page
            for chunk in sorted(live)
            for page in range(max(chunk, start), min(chunk + HEAP_CHUNK_BYTES, end), PAGE_SIZE)
        )
    swapped = 0
    for page in pages:
        if page in present:
            continue
        if _page_state(proc_layer, page, pagefile_bit) == "swapped":
            swapped += PAGE_SIZE
    return swapped


class Region(NamedTuple):
    """One mapping of a process's address space, as the OS adapter reports
    it: ``start``, its ``size`` in bytes, whether it is ``private``
    (anonymous, not file-backed or shared), and how many bytes are
    ``committed`` (Windows: the VAD's commit charge; Linux: the size of a
    readable anonymous mapping, 0 for a PROT_NONE reservation)."""

    start: int
    size: int
    private: bool
    committed: int


#: Name of the attribute that marks a layer carrying the guard below; its
#: value maps the start of every range the guard refused to the entry found.
ABSENT_LARGE_PAGE_GUARD = "_v8heap_absent_large_pages"


def _first_missing_address(layer, start: int, length: int) -> Optional[int]:
    """The first address of [start, start + length) that ``layer`` cannot
    read, page by page, or None."""
    page = 0x1000
    at = start
    end = start + length
    while at < end:
        step = min(end, (at // page + 1) * page) - at
        if not layer.is_valid(at, step):
            return at
        at += step
    return None


def page_not_captured(layer, address: int) -> bool:
    """Whether ``address`` is memory the process had that the image lacks.

    A page the system moved to the pagefile, or whose page table it trimmed,
    still has a page-table entry: not present, but not zero.  Memory the
    process never had ends the walk on a zero entry.  Only the first kind
    can hold an object a Map points at (S8-14).  A committed page that was
    never written can have an entry too; no such page was met (in a V8Types
    run on the VS Code window all 1,237 answers of this kind were for pages
    with a place in the pagefile).  A layer without a page
    walk (a test fixture, a file) answers False, as before.
    """
    try:
        if layer.is_valid(address, 1):
            return False
    except Exception:
        return False
    walk = getattr(layer, "_translate", None)
    if not callable(walk):
        return False
    low = getattr(layer, "minimum_address", None)
    high = getattr(layer, "maximum_address", None)
    if isinstance(low, int) and isinstance(high, int) and not low <= address <= high:
        return False
    try:
        walk(address)
    except exceptions.PagedInvalidAddressException as exc:
        return bool(getattr(exc, "entry", 0))
    except Exception:
        return False
    # Translated, but the frame is not in the image file.
    return True


def guard_absent_large_pages(layer) -> bool:
    """Make ``layer`` refuse a "large page" that its page-table walk found in
    an entry which is not present.  Returns whether the layer carries the
    guard afterwards.

    Windows trims the pages that hold page tables like any other page.  The
    page-directory entry that points to a trimmed page table is then *in
    transition*: Valid is clear, bit 11 is set, bit 10 is clear, and bits 5
    to 9 hold the page protection, which for read-write is 4 and so sets
    bit 7.  Volatility's Windows Intel layer accepts an entry in transition
    as usable, rightly, since the page it names is still in memory; but its
    walk then reads bit 7 as the large-page flag without asking whether the
    entry is present (2.26.0 to 2.28.2; upstream pull requests 518 and 2043
    correct it).  The 2 MiB behind such an entry then translate to the
    physical memory at the frame of the page table, which belongs to
    something else.

    On the campaign's Windows 10 guest (2 GiB of RAM) fourteen of the
    fifteen scenario processes examined had 1 to 53 such entries, 143 of the
    146 inside the image of the process's executable, where Node keeps the
    text of its built-in modules (91 of 92 in the thirteen Node processes);
    none of 26 processes on the Windows 11 guest had one.
    A scan found objects there that the process does not have, and, worse,
    a read through a pointer succeeded with foreign bytes where it should
    have failed: ``read_script`` took the text of a built-in module for
    binary data and dropped the script, and ``V8Strings`` listed that data
    as strings.

    The guard wraps the walk of this one layer object.  A walk that ends
    above the page-table level on an entry whose Valid bit is clear is
    answered with the exception the layer raises for any address it cannot
    translate, so scans, reads and ``is_valid`` all see the range as not
    present.  The page table that the entry names is not walked: on a
    framework that has the correction, pages which that table still maps
    are read, and here they are not.  A real large page is present and is
    left alone, and on a framework that has the correction, or on a layer
    whose walk never returns such an entry (Linux), the guard never fires.
    """
    walk = getattr(layer, "_translate_entry", None)
    page_size = getattr(layer, "page_size", None)
    if not callable(walk) or not isinstance(page_size, int) or page_size <= 0:
        return False
    if isinstance(getattr(layer, ABSENT_LARGE_PAGE_GUARD, None), dict):
        return True
    refused: Dict[int, int] = {}

    def translate_entry(page_address):
        found = walk(page_address)
        try:
            entry, position = found
            size = 1 << (position + 1)
        except (TypeError, ValueError):
            return found
        if size > page_size and not entry & 1:
            start = page_address & ~(size - 1)
            if start not in refused:
                refused[start] = entry
                vollog.info(
                    f"{getattr(layer, 'name', 'layer')}: {hex(start)} to {hex(start + size)} lies behind "
                    f"an entry that is not present ({hex(entry)}); the framework would read it as a "
                    f"large page, so the range is taken as not in the image"
                )
            raise exceptions.PagedInvalidAddressException(
                getattr(layer, "name", ""),
                page_address,
                position + 1,
                entry,
                f"Entry {hex(entry)} is not present: its bit 7 is not a large-page flag",
            )
        return found

    try:
        setattr(layer, "_translate_entry", translate_entry)
        setattr(layer, ABSENT_LARGE_PAGE_GUARD, refused)
    except (AttributeError, TypeError):
        return False
    return True


class _WindowsProcesses:
    """Everything the suite asks the OS for, on a Windows image.

    The decoders work on ``(profile, layer, address)`` alone; this is the
    whole of what touches the process object, so a port to another OS
    replaces this class and nothing else (``linux.v8heap`` does).
    """

    name = "windows"
    #: A Windows page-table entry says whether its page has a place in a paging
    #: file, so swapped bytes can be counted; the Linux layer does not tell.
    swap_detectable = True

    def requirements(self):
        return [
            requirements.ModuleRequirement(name="kernel", description="Windows kernel"),
            requirements.VersionRequirement(
                name="pslist", component=pslist.PsList, version=(3, 0, 0)
            ),
        ]

    def iter_processes(self, context, kernel_module_name, pids=None):
        """Yield ``(pid, name, process object)`` for the processes to scan."""
        filter_func = pslist.PsList.create_pid_filter(list(pids) if pids else None)
        for proc in pslist.PsList.list_processes(
            context=context, kernel_module_name=kernel_module_name, filter_func=filter_func
        ):
            yield int(proc.UniqueProcessId), utility.array_to_string(proc.ImageFileName), proc

    @staticmethod
    def process_layer_name(proc):
        name = proc.add_process_layer()
        if name:
            # Scans that pass no range of their own stay in user space: the
            # seed scan, the census, the instance scans, the version-string
            # search and the wasm carving read the kernel's half too, and what
            # matched there was put down to the process (R-066, R-022).
            SCAN_ADDRESS_LIMITS[name] = USER_SPACE_END
        return name

    @staticmethod
    def prepare_layer(layer) -> None:
        """Called once on a process layer before anything is read through it."""
        guard_absent_large_pages(layer)

    @staticmethod
    def pagefile_bit(proc) -> Optional[int]:
        """The mask of ``PageFileAllocated`` in a software page-table entry of
        this image's kernel, from its symbols, or None when they have no such
        field.

        The kernel sets it when the page has a place in a paging file.  On a
        Windows 10 and a Windows 11 image all 173,927 entries with this bit
        name a place that the kernel's allocation bitmap has in use, each a
        different one; the 82,363 without it name none, one and the same for
        many pages, or one that is not allocated to them (2026-12-24).
        """
        try:
            template = proc._context.symbol_space.get_type(
                proc.get_symbol_table_name() + constants.BANG + "_MMPTE_SOFTWARE"
            )
            offset, member = template.vol.members["PageFileAllocated"]
            return 1 << (offset * 8 + member.vol.start_bit)
        except Exception as exc:
            vollog.debug(f"No PageFileAllocated in this kernel's page-table entries: {exc}")
            return None

    def has_memory_compression(self, context, kernel_module_name) -> bool:
        """Whether the image has Windows 10's ``MemCompression`` process:
        pages trimmed from a working set sit compressed there, out of
        reach of any translation."""
        for proc in pslist.PsList.list_processes(context=context, kernel_module_name=kernel_module_name):
            if utility.array_to_string(proc.ImageFileName).lower() == "memcompression":
                return True
        return False

    @staticmethod
    def image_path(context, kernel_module_name, proc) -> Optional[str]:
        """The kernel's own record of the executable
        (``SeAuditProcessCreationInfo``, ``\\Device\\HarddiskVolumeN\\...``),
        which the program cannot rewrite, or None."""
        try:
            return proc.SeAuditProcessCreationInfo.ImageFileName.Name.get_string() or None
        except Exception:
            return None

    @staticmethod
    def cmdline(context, kernel_module_name, proc) -> Optional[str]:
        from volatility3.plugins.windows import cmdline as _cmdline

        kernel = context.modules[kernel_module_name]
        return _cmdline.CmdLine.get_cmdline(context, kernel.symbol_table_name, proc)

    @staticmethod
    def regions(proc):
        """The process's VADs as :class:`Region` records."""
        for vad in proc.get_vad_root().traverse():
            try:
                start, end = vad.get_start(), vad.get_end()
                if end <= start:
                    continue
                yield Region(
                    start,
                    end - start + 1,
                    bool(vad.get_private_memory()),
                    int(vad.get_commit_charge()) * PAGE_SIZE,
                )
            except Exception:
                continue

    @staticmethod
    def module_for_address(proc, addr) -> str:
        """``name+rva`` for the loaded module containing ``addr``, or ""."""
        for entry in proc.load_order_modules():
            base = int(entry.DllBase)
            size = int(entry.SizeOfImage)
            if base and base <= addr < base + size:
                try:
                    name = entry.BaseDllName.get_string()
                except Exception:
                    name = hex(base)
                return f"{name}+{hex(addr - base)}"
        return ""

    @staticmethod
    def exe_name(cmdline: str) -> str:
        """The executable's base name from a command line, lower-cased and
        without its ``.exe``, so roles compare the same on every OS."""
        name = _cmdline_exe(cmdline)
        return name[:-4] if name.endswith(".exe") else name


#: The OS adapter every Windows plugin uses; ``linux.v8heap`` supplies its own.
_WINDOWS = _WindowsProcesses()


def vad_residency(proc, proc_layer, ranges, anchors=(), adapter=None) -> Tuple[int, int, int]:
    """``(present, committed, swapped)`` bytes of the private VADs that hold
    the heap.

    A VAD counts when it intersects one of ``ranges`` (the cage, on a
    compressed build) or contains one of ``anchors`` (sampled map addresses,
    on an uncompressed build where there is no cage).  The second rule leaves
    out V8 pages in which no sampled map lies and lets in a segment of the
    process's ordinary heap in which a stray map address lies.  Committed bytes come
    from the VAD's commit charge, present bytes from the page tables, and
    swapped bytes from the page-table entries that have a place in a paging
    file (:func:`_page_state`).
    """
    anchors = sorted(set(anchors))
    present = committed = swapped = 0
    adapter = adapter or _WINDOWS
    pagefile_bit = adapter.pagefile_bit(proc) if adapter.swap_detectable else None
    try:
        regions = list(adapter.regions(proc))
    except Exception as exc:
        vollog.debug(f"Cannot walk the process's mappings: {exc}")
        return 0, 0, 0
    for region in regions:
        if not region.private or region.committed <= 0:
            continue
        start, size, charge = region.start, region.size, region.committed
        end = start + size - 1
        hit = any(lo < end and start < hi for lo, hi in ranges)
        if not hit and anchors:
            i = bisect.bisect_left(anchors, start)
            hit = i < len(anchors) and anchors[i] <= end
        if not hit:
            continue
        committed += min(charge, size)
        runs = _present_runs(proc_layer, start, size)
        present += sum(run_size for _off, run_size in runs)
        if adapter.swap_detectable:
            swapped += _swapped_bytes(proc_layer, start, size, runs, pagefile_bit)
    return present, committed, swapped


def measure_residency(heap, map_addrs=None, with_vads=True) -> Residency:
    """Residency of one heap: pointer-page sample, plus the VAD measure
    when the OS process object is at hand."""
    profile, layer = heap.profile, heap.layer
    if map_addrs is None:
        map_addrs = heap.map_addresses()
    sample = sample_pointer_residency(profile, layer, map_addrs)
    proc = getattr(heap, "proc", None)
    adapter = getattr(heap, "adapter", None) or _WINDOWS
    if not with_vads or proc is None:
        return sample
    ranges = [profile.cage_range] if profile.cage_range else []
    anchors = () if ranges else _residency_sample(profile, layer, map_addrs)
    present, committed, swapped = vad_residency(proc, layer, ranges, anchors, adapter)
    return Residency(
        sample.pointer_present, sample.pointer_pages, present, committed, swapped,
        adapter.swap_detectable,
    )


def _fmt_bytes(n: int) -> str:
    if n >= (1 << 20):
        return f"{n / (1 << 20):.1f} MiB"
    return f"{n // (1 << 10)} KiB"


def residency_text(res: Residency) -> str:
    """The ``Captured`` cell: pointer pages, and the heap's written bytes
    when the VADs were measured: how much of what ever held data is in the
    image, how much is in the pagefile, and how much was committed but
    never written (no data to miss)."""
    if not res.pointer_pages:
        return "no pointer pages sampled"
    text = (
        f"{res.pointer_fraction:.0%} of {res.pointer_pages} pointer pages"
    )
    if res.vad_committed:
        if res.vad_written:
            text += f"; {res.vad_fraction:.0%} of {_fmt_bytes(res.vad_written)} written"
            if res.vad_swapped:
                text += f" ({_fmt_bytes(res.vad_swapped)} in the pagefile)"
        else:
            text += "; none of the committed bytes written"
        never = max(res.vad_committed - res.vad_written, 0)
        if never and res.swap_known:
            text += f"; {_fmt_bytes(never)} committed, never written"
        elif never:
            text += f"; {_fmt_bytes(never)} committed, not present (never written or swapped: not told apart on this OS)"
    return text


#: Buckets of a module's exports table examined (ObjectHashTable capacity).
MODULE_EXPORTS_MAX_CAPACITY = 4096


def read_module_namespace_exports(profile, proc_layer, addr, names, mp) -> Dict[str, Any]:
    """``{export name: value}`` for the JSModuleNamespace at ``addr``, or ``{}``.

    JSModuleNamespace (js-objects.tq): map, properties, elements, then
    ``module`` -- the first in-object word on Node 22 / V8 12.4 (S10 K131:
    ``0x2898731de8b1`` -> ``0x2898731f42d1``), the second on Electron 45 /
    V8 15.6, where a Smi precedes it (``0x2a2011fa09c``: Smi 0, then the
    SourceTextModule).  Module (module.tq): map, ``exports`` -- an
    ObjectHashTable from export name to Cell -- then hash, status and the
    rest; ``exports`` has been the first field since the module records
    were introduced, and a Cell is map then ``value``.  V8's postmortem
    constants export none of this, so the table proves itself: a FixedArray
    whose length is ``3 + 2 * capacity`` for a power-of-two capacity, whose
    three counts are Smis, and whose keys are the names the namespace
    itself lists.  The first in-object word that leads to such a table is
    the module.
    """
    p = profile
    t = p.tagged_size
    for slot in range(p.jsobject_inobject_off, p.jsobject_inobject_off + 3 * t, t):
        raw = p.read_raw_tagged(proc_layer, addr + slot)
        if raw is None or p.is_smi(raw):
            continue
        module = p.to_object_address(raw, addr + slot)
        if not module or not proc_layer.is_valid(module, 2 * t):
            continue
        found = _module_exports_named(p, proc_layer, module, names, mp)
        if found:
            vollog.debug(f"Module namespace at {hex(addr)}: {len(found)} exports via +{slot}")
            return found
    return {}


def _module_exports_named(profile, proc_layer, module, names, mp) -> Dict[str, Any]:
    """``{name: value}`` from the exports table of the Module at ``module``
    for the ``names`` given, or ``{}`` when it holds no such table."""
    p = profile
    t = p.tagged_size
    table = p.read_pointer(proc_layer, module + t)
    if not table or not proc_layer.is_valid(table, p.array_data_off + 3 * t):
        return {}
    length = p.read_array_length(proc_layer, table)
    if length is None or length < 5:
        return {}
    data = table + p.array_data_off
    counts = [p.read_raw_tagged(proc_layer, data + i * t) for i in range(3)]
    if any(c is None or not p.is_smi(c) for c in counts):
        return {}
    elements, _deleted, capacity = (p.smi_value(c) for c in counts)
    if (
        not 0 < capacity <= MODULE_EXPORTS_MAX_CAPACITY
        or capacity & (capacity - 1)
        or length != 3 + 2 * capacity
        or not 0 <= elements <= capacity
    ):
        return {}
    found: Dict[str, Any] = {}
    for i in range(capacity):
        key = p.read_pointer(proc_layer, data + (3 + 2 * i) * t)
        if not key or not mp._is_name(proc_layer, key):
            continue
        name = mp._read_string(key, proc_layer) or mp._read_symbol_name(key, proc_layer)
        if not name or name not in names:
            continue
        cell = p.read_pointer(proc_layer, data + (4 + 2 * i) * t)
        if not cell or not proc_layer.is_valid(cell, 2 * t):
            continue
        cell_map = p.read_pointer(proc_layer, cell)
        if not cell_map or not mp.is_map(cell_map, proc_layer):
            continue
        raw = p.read_raw_tagged(proc_layer, cell + t)
        if raw is None:
            continue
        found[name] = p.decode_value(raw, cell + t)
    return found


#: How the plugins name a symbol key: ``Symbol(<description>)``.
TO_STRING_TAG_KEY = "Symbol(Symbol.toStringTag)"
#: Prototypes followed up a chain in search of ``Symbol.toStringTag``.
TO_STRING_TAG_MAX_DEPTH = 8


def _heap_string_value(profile, proc_layer, value) -> str:
    """The text of ``value`` when it refers to a String, else ""."""
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        return ""
    p = profile
    try:
        map_addr = p.read_pointer(proc_layer, value)
        if not map_addr or not is_string(p.read_uint16(proc_layer, map_addr + p.map_instance_type_off)):
            return ""
        return _read_full_string(p, proc_layer, value) or ""
    except Exception:
        return ""


def _own_name_property(profile, proc_layer, ctor_addr, recursion_depth=0) -> str:
    """The string a program stored as a constructor's own ``name``, or "".

    V8 names an object's class by ``JSFunction::GetDebugName`` of its
    constructor: the function's own ``name`` data property when it is a
    String -- a class renamed after minification, Zod's ``ZodObject`` behind
    the class ``p`` -- else the name in the source (js-function.cc,
    GetDebugName).  The native ``name`` accessor every function starts with
    is no String and leaves the source name in place.  The plugins printed
    ``p`` 723 times on the Guardian page where the engine and the developer
    tools say ``ZodObject`` (S7-30)."""
    key = (getattr(proc_layer, "name", None) or id(proc_layer), ctor_addr)
    cached = _DEBUG_NAME_CACHE.get(key)
    if cached is not None and cached[0] is proc_layer:
        return cached[1]
    name = ""
    try:
        fmap = parse_map(profile.read_pointer(proc_layer, ctor_addr), profile, proc_layer, recursion_depth + 1)
        if fmap is not None and fmap.valid:
            value = V8Object.read_named_property(profile, proc_layer, ctor_addr, fmap, "name")
            name = _heap_string_value(profile, proc_layer, value).strip()
    except Exception as exc:
        vollog.debug(f"Own name of the function at {hex(ctor_addr)} not read: {exc}")
    if not is_valid_type_name(name):
        name = ""
    if len(_DEBUG_NAME_CACHE) < MAP_CACHE_MAX_ENTRIES:
        _DEBUG_NAME_CACHE[key] = (proc_layer, name)
    return name


#: The first V8 version whose GetConstructorHelper names a class by
#: ``JSFunction::GetDebugName`` (a stored ``name`` first); up to 14.1 it calls
#: ``SharedFunctionInfo::DebugName``, the name in the source (js-objects.cc,
#: branch-heads 14.1 and 14.2).
STORED_NAME_FIRST_VERSION = (14, 2)


def stored_name_names_class(profile, proc_layer) -> bool:
    """Does this process's V8 name a class by the ``name`` stored on its
    constructor?  Decided once per process, when the first constructor whose
    stored name differs from its source name is met, from (in this order):
    the layout table's column; a layout only V8 14.6 and later has (the
    DescriptorArray's ``flags`` word, the meta map's variable size); the V8
    version string a Node or Electron binary carries.  With none of these --
    a browser build of V8 14.2 to 14.5 -- the source name is kept.

    Decoder 36 applied the stored name on every version: Node-RED on Node 24
    (V8 13.6) printed ``TstNode`` for 939 objects the engine calls
    ``_TstNode`` (esbuild's ``__name(_TstNode, "TstNode")``)."""
    abi = getattr(profile, "abi", None)
    if abi is None:
        return False
    if abi.stored_name_rule is not None:
        return abi.stored_name_rule
    version, evidence = None, ""
    t = profile.tagged_size
    if abi.table_version:
        version, evidence = abi.table_version, f"layout table column {abi.table_version}"
    elif getattr(abi, "meta_map_variable_size", False):
        rule, evidence = True, "the meta map's variable size (V8 14.9 or later)"
    elif abi.descriptor_header_latched and abi.descriptor_entries_off > t + _align_up(8 + 4, t):
        rule, evidence = True, "the DescriptorArray flags word (V8 14.6 or later)"
    else:
        found, hits = find_v8_version_string(proc_layer)
        if found:
            version, evidence = found, f"V8 {found} ({hits} version strings)"
    if version:
        try:
            rule = tuple(int(x) for x in short_v8_version(version).split(".")) >= STORED_NAME_FIRST_VERSION
        except ValueError:
            version, evidence = None, ""
    if not version and not evidence:
        rule, evidence = False, "no V8 version found: the source name is kept, as up to V8 14.1"
    abi.stored_name_rule, abi.stored_name_evidence = rule, evidence
    vollog.info(
        f"Class names: {'the name stored on a constructor' if rule else 'the source name'} ({evidence})"
    )
    return rule


def _to_string_tag(profile, proc_layer, proto_addr, recursion_depth=0) -> str:
    """The first own ``Symbol.toStringTag`` String from ``proto_addr`` up its
    prototype chain, or "".

    When the constructor gives no name, or only ``Object``, V8 names an object
    by that tag (js-objects.cc, GetConstructorHelper): a module namespace is
    ``Module``, a generator object ``Generator``.  The plugins called them
    ``Object`` -- 1,015 values on the GitHub page -- or had no row (S7-30).
    An accessor (``get [Symbol.toStringTag]()``) is no String and, as in V8,
    does not count."""
    key = (getattr(proc_layer, "name", None) or id(proc_layer), proto_addr)
    cached = _TO_STRING_TAG_CACHE.get(key)
    if cached is not None and cached[0] is proc_layer:
        return cached[1]
    tag = ""
    addr = proto_addr
    try:
        for _ in range(TO_STRING_TAG_MAX_DEPTH):
            if not addr or not proc_layer.is_valid(addr, profile.tagged_size):
                break
            pmap = parse_map(profile.read_pointer(proc_layer, addr), profile, proc_layer, recursion_depth + 1)
            if pmap is None or not pmap.valid or not pmap._is_js_receiver():
                break  # the end of the chain: null, an oddball
            value = V8Object.read_named_property(profile, proc_layer, addr, pmap, TO_STRING_TAG_KEY)
            tag = _heap_string_value(profile, proc_layer, value).strip()
            if tag:
                break
            addr = getattr(pmap, "prototype", 0)
    except Exception as exc:
        vollog.debug(f"Symbol.toStringTag from {hex(proto_addr)} not read: {exc}")
        tag = ""
    if not is_valid_type_name(tag):
        tag = ""
    if len(_TO_STRING_TAG_CACHE) < MAP_CACHE_MAX_ENTRIES:
        _TO_STRING_TAG_CACHE[key] = (proc_layer, tag)
    return tag


def _cached_prototype_constructor(proc_layer, proto_addr) -> Tuple[bool, int]:
    """``(hit, constructor)`` from the per-prototype cache."""
    key = (getattr(proc_layer, "name", None) or id(proc_layer), proto_addr)
    cached = _PROTO_CTOR_CACHE.get(key)
    if cached is not None and cached[0] is proc_layer:
        return True, cached[1]
    return False, 0


def _prototype_constructor(profile, proc_layer, proto_addr, proto_map):
    """The ``constructor`` property of a prototype object, or 0.

    Naming a map means reading exactly one property off its prototype, but this
    used to build a whole :class:`V8Object` to get it -- decoding every property
    the prototype has, and for a dictionary-mode prototype (the normal state for
    a ``Foo.prototype``) running the layout detector as well.  Since a
    transition tree's maps all share one prototype, that work was then repeated
    once per map.

    Two things fix it: read only the slot wanted, and remember the answer per
    prototype address.
    """
    key = (getattr(proc_layer, "name", None) or id(proc_layer), proto_addr)
    cached = _PROTO_CTOR_CACHE.get(key)
    if cached is not None and cached[0] is proc_layer:
        return cached[1]

    ctor = 0
    try:
        value = V8Object.read_named_property(
            profile, proc_layer, proto_addr, proto_map, "constructor"
        )
        if isinstance(value, int) and value > 0:
            ctor = value
    except Exception as exc:
        vollog.debug(f"Prototype constructor lookup failed at {hex(proto_addr)}: {exc}")

    if len(_PROTO_CTOR_CACHE) < MAP_CACHE_MAX_ENTRIES:
        _PROTO_CTOR_CACHE[key] = (proc_layer, ctor)
    return ctor


def parse_map(addr, profile, proc_layer, recursion_depth=0):
    """Parse a V8 Map from memory with recursion protection.

    Results are memoized per (layer, address): every object parse resolves its
    map word, and building a Map is expensive -- it reads the descriptor array
    and walks the prototype chain to resolve a type name, which itself builds
    another Map and an Object.  A ``V8Map`` is not mutated after construction,
    so the instances are safe to share.  Only depth-0 parses are cached, since
    the resolved type name depends on the recursion budget left.
    """
    global _NESTED_MAP_PARSES
    if recursion_depth > 5:
        vollog.debug(f"Maximum recursion depth reached when parsing map at {hex(addr)}")
        return None
    if addr is None or addr < 0:
        return None
    if _NESTED_MAP_PARSES >= MAX_NESTED_MAP_PARSES:
        vollog.debug(
            f"Refusing to nest more than {MAX_NESTED_MAP_PARSES} map parses "
            f"(at {hex(addr)}); the recursion budget was not being honoured"
        )
        return None

    # A parsed Map is only meaningful for the profile it was parsed with:
    # find_metamap probes candidate profiles and parses maps with the wrong
    # tagged size before rejecting them, and those entries were being served
    # to the real scan afterwards.
    cache_key = (
        getattr(proc_layer, "name", None) or id(proc_layer),
        profile.tagged_size,
        getattr(profile, "cage_base", 0),
        addr,
    )
    cached = _MAP_CACHE.get(cache_key)
    # The entry keeps the layer it was parsed against.  Without that check a
    # layer with no name would key on id(), and CPython reuses ids after
    # collection -- so a later layer could be served another layer's maps.
    # A cached map serves a nested parse as well as a top-level one: nested
    # parses never consulted the cache, so every string read re-parsed the
    # string's map and every object parse its prototype's.
    if cached is not None and cached[0] is proc_layer:
        _MAP_CACHE.move_to_end(cache_key)
        return cached[1]

    _NESTED_MAP_PARSES += 1
    try:
        parsed = V8Map(addr, profile, proc_layer, recursion_depth)
    except Exception as e:
        vollog.debug(f"Error parsing map at {hex(addr)}: {str(e)}")
        return None
    finally:
        _NESTED_MAP_PARSES -= 1

    # A nested parse is cached when its result cannot depend on the depth it
    # was parsed at: a map that is not a JS receiver takes no naming route
    # (strings, arrays, V8's internal structures -- the maps nested parses
    # meet most), and an invalid one failed on structure alone.
    if recursion_depth == 0 or not parsed.valid or not parsed._is_js_receiver():
        if len(_MAP_CACHE) >= MAP_CACHE_MAX_ENTRIES:
            _MAP_CACHE.popitem(last=False)
        _MAP_CACHE[cache_key] = (proc_layer, parsed)
    return parsed


def get_valid_maps(maps, proc_layer):
    """Filter for valid maps only"""
    if not maps:
        vollog.info("No maps to validate")
        return []

    valid = []
    for mp in maps:
        if mp.valid:
            valid.append(mp)

    vollog.info(f"Found {len(valid)} valid maps out of {len(maps)} candidates")
    return valid


def _parse_instance_type_arg(value):
    """Parse an instance type written as a string, always as hexadecimal.

    Every instance type this plugin prints is hex, so a user pasting one back
    writes "421" or "0x421" meaning 0x421.  Trying decimal first turned the
    bare form into 1057 (0x421 read as decimal is 421 = 0x1A5), which then
    matched nothing and reported "no map has instance type 0x1a5".
    """
    if isinstance(value, int):
        return value
    text = str(value).strip()
    return int(text, 16)


def get_objs_by_inst_type(inst_type, valid_maps, proc_layer, max_obj=100):
    """Find objects by instance type"""
    objs = []

    # Convert hex string to int if needed
    if isinstance(inst_type, str):
        inst_type = _parse_instance_type_arg(inst_type)

    # All matching maps are enumerated in one batched pass rather than one
    # whole-memory scan per map.
    matching = [mp for mp in valid_maps if mp.instance_type == inst_type]
    for _, obj in iter_objects_multi(matching, proc_layer):
        objs.append(obj)
        if max_obj and len(objs) >= max_obj:
            break

    vollog.info(f"Found {len(objs)} objects with instance type {hex(inst_type)}")
    return objs, max_obj  # Return max_obj as well


def _is_array_map(mp) -> bool:
    """An array map: by the registry, or by the rule the registry learns
    from -- a constructor named exactly ``Array``.  Single-object mode has no
    registry, and a 12.x JSArray's instance type is in no legacy table.

    Without a registry the legacy tables are 8.4's numbers, and on 8.4 they
    cover more than arrays: the range 0x424-0x42F takes in JS_ERROR_TYPE
    (0x42D) and JS_ARRAY_BUFFER_TYPE (0x425), so an Error opened at depth
    parsed as an empty array and lost its message, and an ArrayBuffer its
    bytes (F26, F22).  A map the heap itself names -- by its constructor --
    as something other than Array is not an array, whatever a table says.
    """
    it = mp.instance_type
    if (
        getattr(mp, "type_name", "") == "Array"
        and not is_string(it)
        and it != JS_OBJECT_TYPE
        and getattr(mp, "instance_size", 0) == JSARRAY_SIZE_WORDS
    ):
        # Only a map shaped like a JSArray, as the registry asks (R-001):
        # an object of a program's own function or class called Array has
        # the plain-object type, and was read as an empty array that hid
        # its properties (P3-02, S18 on real captures).
        return True
    if not is_array(it):
        return False
    if ACTIVE_REGISTRY is not None and ACTIVE_REGISTRY.array_types:
        return True  # learned from this heap
    return getattr(mp, "name_source", "") not in _HEAP_NAME_SOURCES


#: name_source values that come from the heap (a constructor, a template),
#: as opposed to the fallback label kind_name() gives a map.
_HEAP_NAME_SOURCES = frozenset({"prototype.constructor", "constructor", "template.class_name", "Symbol.toStringTag"})


def _build_object_for_map(address, mp, proc_layer):
    """Instantiate the right wrapper for an object whose map is ``mp``."""
    if is_string(mp.instance_type):
        return V8String(address, mp, proc_layer)
    if _is_array_map(mp):
        return V8Array(address, mp, proc_layer, assume_array=True)
    return V8Object(address, mp, proc_layer)


#: Why instance hits were rejected this process, by reason -- see
#: :func:`_instance_hit_is_plausible`.  Cleared by :func:`reset_process_state`.
_HIT_REJECTIONS: Dict[str, int] = collections.Counter()


#: MemoryChunk alignment and regular page size (256 KiB from V8 6 on), and
#: how far into its chunk a large object may start: past the chunk header.
#: Measured with S9's 260,056-character file string: chunk + 0x10 on V8 15.6
#: (Electron 45), + 0x120 on 8.4, + 0x140 on 12.4, and + 0x1118 on 9.4
#: (Node 16), whose large page starts its object a 4 KiB page further in.
#: 0x1000 dropped the 9.4 string (F15); two OS pages still reject the
#: garbage this guards against, which sat 0x1c0b0 and 0x26fc8 in.
V8_PAGE_SIZE = 256 * 1024
LARGE_OBJECT_START_MAX = 0x2000


def _instance_hit_is_plausible(mp, proc_layer, addr) -> Tuple[bool, str]:
    """Is the map reference at ``addr`` an object's map word, or a field that
    merely holds a map?

    A scan for the tagged value of a map finds every strong reference to it,
    and not all of those are instances.  Two kinds of reference are common
    enough to inflate every per-type count:

    * ``Map::constructor_or_back_pointer``: every map but the root of a
      transition tree holds its *parent* there, so each child map added one
      phantom instance of its parent.
    * ``JSFunction::prototype_or_initial_map``: a constructor holds its
      initial map, so each constructor added a phantom instance of what it
      constructs.

    Both holders are recognisable from the hit alone.  A third test uses the
    hit's own layout: a JS object's second word is its properties backing
    store, which is a Smi (the identity hash) or a variable-size object
    (PropertyArray, NameDictionary, the empty FixedArray); anything else there
    means ``addr`` is not the start of a JS object.  Weak holders (transition
    arrays, feedback vectors) never reach here: their tag is ``11``, which the
    ``01`` pattern does not match.

    Never rejects on an unreadable neighbour -- a missing page is not
    evidence either way.  Returns ``(ok, reason)``.
    """
    p = mp.profile
    t = p.tagged_size
    metas = p.meta_map_addrs
    if not metas:
        return True, ""

    # (a) The hit sits in a Map's constructor_or_back_pointer slot.
    holder = addr - p.map_constructor_off
    if holder >= 0 and p.read_pointer(proc_layer, holder) in metas:
        return False, "map-back-pointer"

    it = getattr(mp, "instance_type", 0)

    # (d) A sequential string must fit its page.  V8 allocates every chunk
    # on a V8_PAGE_SIZE boundary, and an object too big for a regular page
    # gets a large page of its own, starting just after the (small) chunk
    # header.  On Electron 45 a word holding the shared-string map
    # (0x370000000b4, SHARED_SEQ_ONE_BYTE_STRING_TYPE) at the end of an
    # object, 0x1c0b0 into its page, read as a 4,563,968-character string
    # swallowing the SFIs and strings after it; V8Strings listed it as a URL.
    if p.abi.is_string(it) and (p.read_uint32(proc_layer, addr + p.string_length_off) or 0) > V8_STRING_MAX_LENGTH:
        # Longer than V8 allows any string to be: a word in native memory
        # that equals a string map's address.  Two such 'strings' of 2.7
        # billion characters gave V8Strings rows on a Linux Node 24 image,
        # what followed them in malloc's heap read as their text (P3-26).
        return False, "string-too-long"
    if p.abi.is_string(it):
        # (e) The hash field's two low bits 00 mark an integer index ("123"),
        # in V8 8.x's encoding (hash computed, an array index) as in the later
        # one (HashFieldType::kIntegerIndex), and an integer index has at most
        # 16 characters.  A word equal to a string map's address followed by
        # an aligned pointer reads its low half as that field and its high
        # half as the length: 714 or 32,759 characters on Windows, in native
        # memory, printed as text (S7-06).  A string whose hash is not yet
        # computed has 11 there, in both encodings.
        hash_field = p.read_uint32(proc_layer, addr + t)
        length = p.read_uint32(proc_layer, addr + p.string_length_off) or 0
        if hash_field is not None and hash_field & 3 == 0 and length > INTEGER_INDEX_MAX_CHARS:
            return False, "string-hash-is-an-index"
        # (f) 01 is a forwarding index in the later encoding (an index into
        # the isolate's string forwarding table, small) and never occurs in
        # V8 8.x's.  The low half of a tagged heap pointer has 01 there and,
        # shifted, a value no table reaches: Node-RED's false strings of
        # 12,954 characters were read from such a pointer (S7-06).
        if hash_field is not None and hash_field & 3 == 1 and hash_field >> 2 >= FORWARDING_INDEX_MAX:
            return False, "string-hash-is-a-pointer"
    if p.abi.is_string(it) and string_representation(it) == SEQ_STRING_TAG:
        length = p.read_uint32(proc_layer, addr + p.string_length_off)
        size = p.string_data_off + length * (1 if string_is_one_byte(it) else 2)
        offset = addr % V8_PAGE_SIZE
        if offset + size > V8_PAGE_SIZE and offset > LARGE_OBJECT_START_MAX:
            return False, "string-overflows-page"
        return True, ""

    receiver = False
    try:
        receiver = bool(mp._is_js_receiver())
    except Exception:
        pass
    if not receiver:
        return True, ""

    # (b) The hit sits in JSFunction::prototype_or_initial_map, word 7 on
    # every layout measured (8.4, 12.4, 15.1; both tagged sizes).  Only a
    # function with a prototype slot has a word 7: a method or getter is
    # seven words long, and seven words before the second of two adjacent
    # methods is the first one's map word.
    func = addr - 7 * t
    if func >= 0:
        fmap = p.read_pointer(proc_layer, func)
        if fmap and p.read_pointer(proc_layer, fmap) in metas:
            raw = p.read_raw_tagged(proc_layer, fmap + p.map_bit_field_off)
            size = p.read_raw_tagged(proc_layer, fmap + p.map_int1_off)
            if (
                raw is not None
                and (raw >> p.abi.bf1_callable_shift) & 1
                and size is not None
                and (size & 0xFF) > 7
            ):
                return False, "initial-map-slot"

    # (c) A JSObject's properties_or_hash slot.  Below JS_OBJECT_TYPE sit
    # JSProxy and the global objects, whose second word is something else.
    if it >= JS_OBJECT_TYPE:
        raw = p.read_raw_tagged(proc_layer, addr + t)
        if raw is not None and raw != 0 and not p.is_smi(raw):
            if _variable_size_store(p, proc_layer, raw, addr + t) is False:
                return False, "bad-properties-slot"
        # (e) Its elements slot, the third word, always points at a store:
        # a FixedArray, FixedDoubleArray, NumberDictionary, the arguments'
        # store or the empty array, all variable-size objects.  Tested like
        # the second word, it rejects the hits inside tables of map
        # pointers (a run of words each holding a map's or a descriptor
        # array's address), whose second word is often such an object too:
        # 334 of the 5,456 objects the scan reported on a Windows 10 image,
        # 2 to 10 in 100 on Node captures, read as objects with values
        # taken from the words that followed (P3-12).
        # A zero word is no store either (a live object's elements word is
        # never empty: two of that image's non-objects had one); a
        # page that is not in the image tells nothing.
        raw = p.read_raw_tagged(proc_layer, addr + p.jsobject_elements_off)
        if raw is not None and (raw == 0 or p.is_smi(raw)):
            return False, "bad-elements-slot"
        if raw and _variable_size_store(
            p, proc_layer, raw, addr + p.jsobject_elements_off
        ) is False:
            return False, "bad-elements-slot"
    return True, ""


def _is_one_pointer_filler(p, proc_layer, raw, slot) -> bool:
    """Is the tagged word ``raw`` (read at ``slot``) V8's one-pointer filler
    map -- a Map (its own map is a meta map) whose instances are one word?
    V8 writes it into every unused in-object field during slack tracking."""
    if raw is None or raw == 0 or p.is_smi(raw):
        return False
    target = p.to_object_address(raw, slot)
    if not proc_layer.is_valid(target, p.map_size):
        return False
    if p.read_pointer(proc_layer, target) not in p.meta_map_addrs:
        return False
    size = p.read_raw_tagged(proc_layer, target + p.map_int1_off)
    return size is not None and (size & 0xFF) == 1


def _variable_size_store(p, proc_layer, raw, slot) -> Optional[bool]:
    """Is the tagged word ``raw`` (read at ``slot``) a pointer to a
    variable-size heap object, as a JS object's properties and elements
    stores are?  ``None`` when that cannot be told because a page is not in
    the image: a missing page is not evidence either way."""
    metas = p.meta_map_addrs
    target = p.to_object_address(raw, slot)
    smap = p.read_pointer(proc_layer, target) if proc_layer.is_valid(target, p.tagged_size) else 0
    if not smap or not proc_layer.is_valid(smap, p.map_size):
        return None
    if p.read_pointer(proc_layer, smap) not in metas:
        return False
    # A Map as the store: its map is a meta map, which on V8 14+ has
    # instance size kVariableSizeSentinel (0) and so would pass the size
    # test below.  On Electron 45 that let a NativeContext's run of
    # typed-array map slots (RAB/GSAB maps, 0x37001069c40..c68 on S1)
    # through as eleven "TypedArrays", each "properties" being the next
    # slot's map.
    if smap in metas:
        return False
    # A String is variable-size too, but no object keeps one as its
    # properties or elements store (X-02).  On DomAttack's Node 22 a run of
    # words -- a map, the real process.versions object's properties store,
    # then its field values from "22.17.0" on -- passed as a second
    # process.versions with every field one slot late, and V8Info named the
    # process Node 8.14.1 (acorn's version).  On three captures 23 accepted
    # "objects" had a String there; read raw, all were tables.
    store_type = p.read_uint16(proc_layer, smap + p.map_instance_type_off)
    if store_type is not None and p.abi.is_string(store_type):
        return False
    size_words = p.read_raw_tagged(proc_layer, smap + p.map_int1_off)
    if size_words is not None and (size_words & 0xFF) != 0:
        return False
    return True


def iter_object_addresses_multi(maps, proc_layer, max_per_map: Optional[int] = None):
    """Yield ``(map, address)`` for the instances of every map in ``maps``.

    The scan half of :func:`iter_objects_multi`, without building a
    :class:`V8Object` for each hit.  Callers that only need to *count*
    instances (or that classify by map alone) pay one memory pass instead of
    one pass plus a full property decode -- and decoding is by far the larger
    cost, since it resolves every string value and probes dictionary layouts.

    Enumerating one map at a time costs a full pass over process memory each
    time, because :func:`scan_process_for_yara` reads and matches every mapped
    region.  Batching the map pointers into a single multi-string rule turns N
    passes into ``ceil(N / YARA_MAX_STRINGS_PER_RULE)`` -- on a multi-GB image
    with thousands of maps that is the difference between minutes and hours.
    Each hit is attributed back to its map through the YARA string identifier.
    """
    maps = [
        mp for mp in maps if mp is not None and getattr(mp, "profile", None) is not None
    ]
    if not maps:
        return

    for chunk_start in range(0, len(maps), YARA_MAX_STRINGS_PER_RULE):
        chunk = maps[chunk_start : chunk_start + YARA_MAX_STRINGS_PER_RULE]
        by_identifier: Dict[str, Any] = {}
        parts = []
        for index, mp in enumerate(chunk):
            pattern = _tagged_ref_pattern(mp.profile, mp.address)
            if not pattern:
                vollog.error(f"Could not create pattern for map at {hex(mp.address)}")
                continue
            identifier = f"m{index}"
            by_identifier[identifier] = mp
            parts.append(f"${identifier} = {{ {pattern} }}")
        if not parts:
            continue

        rule_text = (
            "rule find_objects { strings: "
            + " ".join(parts)
            + " condition: any of them }"
        )
        try:
            rule_compiled = yara.compile(source=rule_text)
        except Exception as e:
            vollog.error(f"Error creating YARA scanner: {str(e)}")
            continue

        vollog.debug(
            f"Scanning for instances of {len(by_identifier)} map(s) in one pass"
        )
        emitted: Dict[str, int] = collections.Counter()
        saturated = set()
        seen_addresses = set()

        # Every map in a batch came from the same process, so any of them
        # carries the profile whose cage bounds where instances can live.
        cage = next(
            (
                mp.profile.cage_range
                for mp in by_identifier.values()
                if getattr(mp, "profile", None) is not None
            ),
            None,
        )
        for match in scan_process_for_yara(proc_layer, [rule_compiled], cage):
            if len(match) < 4:
                continue
            address = match[0]
            identifier = str(match[2]).lstrip("$")
            if identifier in saturated:
                continue
            mp = by_identifier.get(identifier)
            if mp is None:
                continue
            # V8 heap objects are tagged-size aligned, so an unaligned hit is a
            # coincidental byte sequence rather than an object's map word.
            if address % mp.profile.tagged_size:
                continue
            # proc_layer.mapping() can hand back overlapping regions, and
            # count_instances_by_map exists to give an exact count.
            if address in seen_addresses:
                continue
            seen_addresses.add(address)
            ok, reason = _instance_hit_is_plausible(mp, proc_layer, address)
            if not ok:
                _HIT_REJECTIONS[reason] += 1
                continue
            emitted[identifier] += 1
            yield mp, address

            if max_per_map and emitted[identifier] >= max_per_map:
                saturated.add(identifier)
                if len(saturated) >= len(by_identifier):
                    break


def iter_objects_multi(maps, proc_layer, max_per_map: Optional[int] = None, skip=None):
    """Yield ``(map, object)`` for the instances of every map in ``maps``.

    Builds a parsed object per hit; see :func:`iter_object_addresses_multi` for
    the cheaper address-only form.  Addresses in ``skip`` are passed over
    before anything is decoded (V8Strings: the halves of ropes, X-11).
    """
    for mp, address in iter_object_addresses_multi(maps, proc_layer, max_per_map):
        if skip and address in skip:
            continue
        try:
            obj = _build_object_for_map(address, mp, proc_layer)
        except Exception as e:
            vollog.debug(f"Error creating object at {hex(address)}: {str(e)}")
            continue
        yield mp, obj


def count_instances_by_map(maps, proc_layer):
    """Return ``{id(map): instance count}`` for every map in ``maps``.

    Counting is what "how many objects of this type are on the heap" actually
    requires.  Counting *maps* instead answers a different question -- how many
    hidden classes a type has -- and the two diverge wildly: one heavily
    polymorphic type owns hundreds of maps and a handful of objects, while a
    leak is one map with hundreds of thousands of instances.
    """
    counts: Dict[int, int] = collections.Counter()
    for mp, _address in iter_object_addresses_multi(maps, proc_layer, None):
        counts[id(mp)] += 1
    return counts


def iter_objects(mp, proc_layer, max_obj: Optional[int] = None):
    """Yield objects mapped by the provided map without retaining them all in memory."""
    for _, obj in iter_objects_multi([mp], proc_layer, max_obj):
        yield obj


class V8Scalar:
    """A primitive heap object inspected by address: a HeapNumber, BigInt,
    Oddball or Symbol.  Parsing one as a JSObject showed its payload as
    unnamed slots; it has a value and a kind, and that is the whole report."""

    def __init__(self, address, mp, kind, text):
        self.address = address
        self.map = mp
        self.kind = kind
        self.data = text


def _looks_like_tagged_array(profile, proc_layer, addr) -> bool:
    """Do the first elements of the variable-size object at ``addr`` read as
    tagged words?  A FixedArray's do; a ByteArray's, a BytecodeArray's and a
    ScopeInfo's are raw bytes and flag words, and parsing those as elements
    produced a table of nonsense addresses."""
    p = profile
    length = p.read_array_length(proc_layer, addr)
    if length is None or not 0 <= length <= ARRAY_HARD_MAX_LENGTH:
        return False
    for index in range(min(length, 4)):
        raw = p.read_raw_tagged(proc_layer, addr + p.array_data_off + index * p.tagged_size)
        if raw is None:
            return False
        if p.is_smi(raw):
            continue
        if raw & 3 == 3 and (raw & 0xFFFFFFFF if p.compressed else raw) != 3:
            # A weak reference (P5-14) counts when its target is an object.
            # A cleared one (the word 3) is no evidence: a raw 3 is as often
            # a flags word, and a DescriptorArray (counts 0x00050005, flags
            # 3) was taken for an array of 327,685 elements and named the
            # owner of a slot 140 bytes past its end (decoder-30 recheck).
            raw -= 2
        target = p.to_object_address(raw, addr)
        if not target or not proc_layer.is_valid(target, p.tagged_size):
            return False
        if not p.read_pointer(proc_layer, target):
            return False
    return True


def get_object_by_addr(address, profile, proc_layer):
    """Get the V8 object (or Map) living at a specific address.

    Returns None when there is none; why is kept in
    ``get_object_by_addr.last_failure`` and logged at debug level.  Every
    caller looks addresses up that may legitimately not be objects (a
    module's parent, an element, the same address in another process), and
    an error per miss buried results and kept them out of --mcache (P4-16);
    the plugin that was asked for one object says so itself.
    """
    p = profile
    get_object_by_addr.last_failure = ""

    def fail(why):
        get_object_by_addr.last_failure = why
        vollog.debug(why)
        return None

    try:
        if not proc_layer.is_valid(address, p.tagged_size):
            return fail(f"{hex(address)} is not in the image")

        map_ptr = p.read_pointer(proc_layer, address)
        if not map_ptr or not proc_layer.is_valid(map_ptr, p.tagged_size):
            return fail(f"{hex(address)}: its map word {hex(map_ptr or 0)} does not lead to a map in the image")

        # If the object's map word points to a self-referential Map, the address
        # itself is a Map, not an instance.
        maybe_metamap = p.read_pointer(proc_layer, map_ptr)
        if map_ptr == maybe_metamap:
            vollog.info(f"Address {hex(address)} is a map, not an object")
            return parse_map(address, profile, proc_layer)

        map_obj = parse_map(map_ptr, profile, proc_layer)
        if not map_obj or not map_obj.valid:
            return fail(f"{hex(address)}: the word there ({hex(map_ptr)}) is not a valid map, so this is not the start of an object")

        instance_type = map_obj.instance_type
        if is_string(instance_type):
            return V8String(address, map_obj, proc_layer)
        # Primitives first: a HeapNumber, BigInt, Oddball or Symbol parsed
        # as a JSObject came out as a dump of unnamed slots.
        _confirm_number_types(p, proc_layer, map_ptr, instance_type)
        if p.abi.is_oddball(instance_type):
            return V8Scalar(
                address, map_obj, "Oddball",
                read_oddball_name(p, proc_layer, address) or "undefined/null",
            )
        number = read_number(p, proc_layer, address, instance_type)
        if number is not None:
            kind = "BigInt" if p.abi.is_bigint(instance_type) else "HeapNumber"
            return V8Scalar(address, map_obj, kind, str(number))
        if p.abi.is_symbol(instance_type):
            return V8Scalar(
                address, map_obj, "Symbol",
                map_obj._read_symbol_name(address, proc_layer) or "Symbol()",
            )
        # The registry is built from a whole-memory map scan, which the
        # single-object callers skip; without it is_array() falls back to
        # hardcoded legacy type ranges, and with it the FixedArray family
        # the scan happened not to meet (PropertyArray, WeakFixedArray) is
        # unknown.  The variable-size sentinel gives the answer structurally
        # either way -- for arrays of tagged words.  A ByteArray,
        # BytecodeArray or ScopeInfo is variable-size too, so the elements
        # have to look tagged before it is parsed as one.
        if _is_array_map(map_obj) or (
            is_variable_size(map_obj)
            and _looks_like_tagged_array(p, proc_layer, address)
        ):
            return V8Array(address, map_obj, proc_layer, assume_array=True)
        # An engine object that is not a JavaScript value -- a context cell,
        # an accessor pair, the global proxy, any other internal struct --
        # has no properties: parsed as an object, its second word was taken
        # for a property store and other objects' properties were printed
        # under it (P5-06).  It gets its own reading, or its raw words.
        if _looks_like_proxy(p, proc_layer, address, map_obj):
            proxy = read_proxy(p, proc_layer, address)
            if proxy is not None:
                # Its own properties are an empty dictionary: the target and
                # the handler are what it is.
                return V8Scalar(address, map_obj, "Proxy", proxy)
        if not map_obj._is_js_receiver() and not _looks_like_proxy(p, proc_layer, address, map_obj):
            internal = internal_object_text(p, proc_layer, address, map_obj)
            if internal is not None:
                return V8Scalar(address, map_obj, internal[0], internal[1])
            return V8Scalar(
                address, map_obj, f"{map_obj.type_name} (an engine object, not a JavaScript value)",
                _raw_words_text(p, proc_layer, address, map_obj),
            )
        # Everything else parses as an object; V8Object degrades to a raw
        # in-object slot dump when the map carries no usable descriptors.
        return V8Object(address, map_obj, proc_layer)

    except Exception as e:
        vollog.debug("", exc_info=True)
        return fail(f"Error parsing object at {hex(address)}: {str(e)}")


get_object_by_addr.last_failure = ""


def _read_seq_name(profile, proc_layer, addr, recursion_depth=0):
    """Read a name string (names/keys/script paths).

    Takes the cheap one-byte sequential path first, since internalized names are
    almost always stored that way, and falls back to the full representation
    decoder so a two-byte or cons name resolves instead of coming back empty.

    The length is bounded first.  A property, function or script name is never
    ``NAME_MAX_CHARS`` long, so an out-of-range length means this is not a name
    at all -- and handing that to the full decoder is expensive: with the string
    preview limit disabled it will happily try to read the whole bogus length.
    """
    p = profile
    key = (getattr(proc_layer, "name", None) or id(proc_layer), addr)
    cached = _NAME_CACHE.get(key)
    if cached is not None and cached[0] is proc_layer:
        return cached[1]
    try:
        size = p.read_uint32(proc_layer, addr + p.string_length_off)
        if not 0 < size <= NAME_MAX_CHARS:
            return ""
        map_addr = p.read_pointer(proc_layer, addr)
        if map_addr and not proc_layer.is_valid(map_addr + p.map_instance_type_off, 2):
            # The characters are on this page but the Map lives on another that
            # was not captured.  The full decoder needs the Map and would give
            # up; the bytes are right here, so read them rather than losing the
            # name and emitting a `<field_N>` placeholder -- but only when
            # they read as text.  Without the Map nothing says this is a
            # one-byte sequential string: a two-byte or cons string's bytes
            # here are code units with NULs, or pointers, and they used to
            # come back as key names.
            if not proc_layer.is_valid(addr + p.string_data_off, size):
                return ""  # padded with NULs, it was taken as the name (R-071)
            raw = proc_layer.read(addr + p.string_data_off, size, pad=True)
            text = raw.decode("latin-1")
            if "\0" in text or not text.isprintable():
                return ""
            return text
        it = (
            p.read_uint16(proc_layer, map_addr + p.map_instance_type_off)
            if map_addr
            else 0
        )
        if (
            map_addr
            and is_string(it)
            and string_representation(it) == SEQ_STRING_TAG
            and string_is_one_byte(it)
            and proc_layer.is_valid(addr + p.string_data_off, size)
        ):
            # Not all in the image: the full decoder below reads what is
            # there and marks the rest, instead of NUL padding (R-071).
            raw = proc_layer.read(addr + p.string_data_off, size, pad=True)
            # V8 one-byte strings are Latin-1, not UTF-8; decoding them as
            # UTF-8 replaces every non-ASCII byte with U+FFFD, so a name
            # like "café" came back mangled while V8String read it fine.
            text = raw.decode("latin-1")
            # Only this path is cached: it depends on nothing but the bytes,
            # where the full decoder's answer depends on the recursion
            # budget it was given.
            if text and len(_NAME_CACHE) < MAP_CACHE_MAX_ENTRIES:
                _NAME_CACHE[key] = (proc_layer, text)
            return text
    except Exception:
        pass
    # A name only partly in the image is no name: its captured beginning
    # ('passw' of 'password') was returned as the whole (P3-09, R-071).
    return _read_full_string(profile, proc_layer, addr, recursion_depth, require_complete=True)


def is_oddball(profile, proc_layer, addr):
    """True if ``addr`` is undefined/null/the_hole/true/false."""
    if not addr:
        return False
    map_addr = profile.read_pointer(proc_layer, addr)
    if not map_addr:
        return False
    return profile.abi.is_oddball(
        profile.read_uint16(proc_layer, map_addr + profile.map_instance_type_off)
    )


def _is_free_bucket_key(profile, proc_layer, addr) -> bool:
    """Does the key slot of a dictionary bucket hold `undefined` or the hole
    -- an empty or a deleted bucket -- and not a property's name?

    Told by the object, not by the text it decodes to: a String that reads
    "undefined" is a property named ``undefined``; the Oddball is not a Name
    at all.  (An Oddball carries its own text, which is why reading one
    "as a name" yields those words.)
    """
    return is_oddball(profile, proc_layer, addr) or is_hole(profile, proc_layer, addr)


def _is_empty_string_at(profile, proc_layer, addr) -> bool:
    """Is the object at ``addr`` a String of no characters?  ``obj['']`` is
    a property like any other, and its name reads as nothing."""
    p = profile
    map_addr = p.read_pointer(proc_layer, addr) if addr else 0
    if not map_addr or not proc_layer.is_valid(map_addr + p.map_instance_type_off, 2):
        return False
    if not is_string(p.read_uint16(proc_layer, map_addr + p.map_instance_type_off)):
        return False
    return (
        proc_layer.is_valid(addr + p.string_length_off, 4)
        and p.read_uint32(proc_layer, addr + p.string_length_off) == 0
    )


#: Oddballs that stand for "no value here" rather than a JavaScript value.
#: `the_hole` marks an absent array element or an uninitialised slot, and
#: `undefined` is what V8 leaves in the PropertyArray slack.
_ABSENT_ODDBALLS = frozenset({"undefined", "the_hole", "hole", "uninitialized"})

#: The float64 payload V8 gives its hole: kHoleNanInt64, as the bit pattern
#: of `Oddball.to_number_raw` (to V8 11.4) and `Hole.raw_numeric_value`
#: (11.5 to 13.x; gone by 14.6).  Versions from the V8 sources (P5-15).  The second form is the MIPS encoding (globals.h).
_HOLE_NAN_PAYLOADS = frozenset({FIXED_DOUBLE_HOLE_NAN, 0xFFFF7FFFFFFF7FFF})

#: V8 15.1's Hole is a map word followed by this much *unmappable* memory,
#: so that a load through a hole faults (setup-heap-internal.cc,
#: AllocateRawUnmappableAllocation(sizeof(Hole::map_), Hole::kPayloadSize)).
_HOLE_PAYLOAD_SIZE = 64 * 1024


def _is_unread_hole(profile, proc_layer, addr) -> bool:
    """Whether ``addr``, which is not in the image, is V8's hole of 14.6 and
    later: the last word of a page, before 64 KiB that the process never had
    (:func:`is_hole`).

    Nothing ever reads that word, so on a thin image its page is among the
    first to go, and its map cannot tell it.  Its place can: any other value
    is an object of two words or more, which would reach into the page
    behind, and that page was never there.  (A page that was paged out was
    there: a value at the end of a page before it is a value.)  On the VS
    Code window such holes stood in 968 plain objects (P9-05), for 862 array
    elements and 307 deleted Map and Set entries (P9-17).

    This holds for what a live object points at.  Memory that V8 has given
    back leaves no trace either, so a dead object's pointer to the last word
    before such a run would read as the hole too.
    """
    payload = addr + profile.tagged_size
    if addr <= 0 or payload % PAGE_SIZE or proc_layer.is_valid(addr, 1):
        return False
    return page_not_captured(proc_layer, addr) and not any(
        proc_layer.is_valid(page, 1) or page_not_captured(proc_layer, page)
        for page in range(payload, payload + _HOLE_PAYLOAD_SIZE, PAGE_SIZE)
    )


def is_hole(profile, proc_layer, addr, map_addr=0) -> bool:
    """True if the object at ``addr`` is V8's hole -- an absent value.

    What a hole *is* has changed three times, and none of the forms is an
    instance type that can be pinned:

    * to V8 11.4 it is an Oddball whose ``to_string`` reads ``"hole"``;
    * from 11.5 it is a separate ``Hole`` type (``HOLE_TYPE``, Torque-
      numbered) that still carries the hole NaN as ``raw_numeric_value``;
    * by 14.6 (Node 26) the payload is gone: a ``Hole`` is a lone map word on a
      variable-size map, followed by 64 KiB that is deliberately unmapped.

    So the test is the value's own shape: the word after the map is the
    hole NaN (both oddball and 11.3+ forms), or the object ends on a page
    boundary and the whole payload behind it is unmapped (15.1).  A
    recognised 11.3+ map is latched so every later hole is one lookup; the
    oddball map is not, because the fixtures (and conceivably a build) let
    several oddballs share one map.

    Deleted Map/Set entries and holey array slots hold this value, and before
    it was recognised on 11.3+ they were listed as live keys and rendered as
    ``<Object @ ...>``.
    """
    p = profile
    abi = p.abi
    t = p.tagged_size
    if not addr:
        return False
    if addr in abi.hole_addrs:
        return True
    if not map_addr:
        map_addr = p.read_pointer(proc_layer, addr)
    if not map_addr:
        if _is_unread_hole(p, proc_layer, addr):
            abi.hole_addrs.add(addr)
            return True
        return False
    if abi.hole_map is not None and map_addr == abi.hole_map:
        abi.hole_addrs.add(addr)
        return True
    if not proc_layer.is_valid(map_addr + p.map_instance_type_off, 2):
        return False
    it = p.read_uint16(proc_layer, map_addr + p.map_instance_type_off)
    if abi.is_string(it) or abi.is_heap_number(it) or abi.is_bigint(it):
        return False
    if (
        abi.map_type is not None and it == abi.map_type
    ) or map_addr in p.meta_map_addrs:
        return False

    payload = addr + t
    if proc_layer.is_valid(payload, 8):
        try:
            bits = struct.unpack("<Q", proc_layer.read(payload, 8, pad=True))[0]
        except Exception:
            return False
        if bits not in _HOLE_NAN_PAYLOADS:
            return False
        if not abi.is_oddball(it):
            abi.hole_map = map_addr
        abi.hole_addrs.add(addr)
        return True

    # 15.1: nothing readable after the map word.  Accept only when the map
    # is variable-size, the payload starts on a page boundary, and every
    # page of it is missing -- a partial capture loses runs of pages too,
    # but not this shape: an object whose second word begins the run.
    if payload % PAGE_SIZE or abi.is_oddball(it):
        return False
    size_raw = p.read_raw_tagged(proc_layer, map_addr + p.map_int1_off)
    if size_raw is None or (size_raw & 0xFF) != 0:
        return False
    for page in range(payload, payload + _HOLE_PAYLOAD_SIZE, PAGE_SIZE):
        if proc_layer.is_valid(page, 1):
            return False
    abi.hole_map = map_addr
    abi.hole_addrs.add(addr)
    return True


def read_oddball_name(profile, proc_layer, addr, recursion_depth=0):
    """The text of an Oddball -- "true", "false", "null", "undefined" -- or "".

    Every oddball carries its own spelling in ``to_string``, so there is no
    need to guess which one this is.  Collapsing them all to "undefined/null"
    loses two ordinary JavaScript values and makes `the_hole`, which means the
    value is *absent*, indistinguishable from `null`, which is a value.
    """
    if not is_oddball(profile, proc_layer, addr):
        return ""
    to_string = profile.read_pointer(proc_layer, addr + profile.oddball_to_string_off)
    if not to_string:
        return ""
    return _read_seq_name(profile, proc_layer, to_string, recursion_depth)


def _confirm_number_types(profile, proc_layer, map_addr, instance_type) -> None:
    """Check BigInt/HeapNumber against a real map the first time one is seen.

    The two numbers come from an alphabetical tiebreak in Torque, which is a
    thin basis for deciding whether to read eight bytes as a float or as a
    digit array.  The maps settle it without reference to any number: a
    HeapNumber is fixed-size, exactly a map word plus a float64, while a BigInt
    is variable-size because it carries as many digits as it needs.  If they
    disagree with the derivation, the derivation is wrong and they swap.
    """
    abi = abi_for(profile)
    if abi.number_types_confirmed:
        return
    if instance_type not in (abi.bigint_type, abi.heap_number_type):
        return
    try:
        words = profile.read_uint32(proc_layer, map_addr + profile.map_int1_off) & 0xFF
    except Exception:
        return
    fixed = (profile.tagged_size + 8 + profile.tagged_size - 1) // profile.tagged_size
    if words == fixed:
        looks_like = abi.heap_number_type
    elif words == 0:
        looks_like = abi.bigint_type
    else:
        return  # neither shape: not one of these after all, learn nothing
    abi.number_types_confirmed = True
    if looks_like != instance_type:
        abi.bigint_type, abi.heap_number_type = (
            abi.heap_number_type,
            abi.bigint_type,
        )
        vollog.info(
            f"V8 ABI: BigInt and HeapNumber are the other way round on this "
            f"build (bigint={hex(abi.bigint_type)}, "
            f"heap_number={hex(abi.heap_number_type)})"
        )


def read_heap_number(profile, proc_layer, addr):
    """The float64 a HeapNumber holds, or ``None``.

    Only Smis are stored inline in a tagged slot; every other number -- a
    float, and any integer that does not fit -- is a HeapNumber on the heap.
    They were rendered as ``<V8Internal_82 @ 0x...>``, so a config's port,
    timestamp or amount was visible as an address and not as its value.
    """
    try:
        if not proc_layer.is_valid(addr + profile.tagged_size, 8):
            return None  # a padded read gave 0.0 for a page not in the image (R-072)
        raw = proc_layer.read(addr + profile.tagged_size, 8, pad=True)
        return struct.unpack("<d", raw)[0]
    except Exception as exc:
        vollog.debug(f"HeapNumber read failed at {hex(addr)}: {exc}")
        return None


#: BigInt bitfield on 15.1+: sign, then padding, then the digit count in the
#: top kLengthFieldBits = kMaxBitsBits (30) - 3 - 3 = 24 bits (bigint.h).
BIGINT_LENGTH_SHIFT = 8
BIGINT_PADDING_MASK = ((1 << BIGINT_LENGTH_SHIFT) - 1) & ~1


def _starts_heap_object(profile, proc_layer, addr) -> bool:
    """True if ``addr`` holds a map word: a pointer to a Map (whose own map
    word is a meta map) -- i.e. a heap object begins there."""
    map_addr = profile.read_pointer(proc_layer, addr)
    if not map_addr:
        return False
    return profile.read_pointer(proc_layer, map_addr) in profile.meta_map_addrs


def read_bigint(profile, proc_layer, addr):
    """The value of a BigInt, or ``None``.

    Layout is a uint32 bitfield after the map word, then 64-bit digits,
    little-endian, two tagged words in: the four bytes of padding after the
    bitfield exist only on uncompressed 64-bit builds (``BIGINT_NEEDS_PADDING``
    in bigint.h, ``POINTER_SIZE_PADDING`` before it), where they bring the
    digits to 16; on a compressed build the digits follow the bitfield at 8.
    Aligning the digits to the next 8-byte boundary instead read the first
    digit four bytes late for every compressed BigInt at an address that is
    4 mod 8 -- half of them.  The bitfield packs the sign in bit 0 and the
    digit count above it up to V8 13.7 (``LengthBits = SignBits::Next``);
    15.1 puts padding bits after the sign and the count in the top
    ``kLengthFieldBits`` (24 on 64-bit), so the count is ``bitfield >> 8``.
    The second form used to be read as ``bitfield >> 2``: Electron 45's
    ``9007199254740993n`` (bitfield 0x100, one digit) came back as a 175-digit
    decimal, read from the words that followed its one digit.

    A 15.x bitfield has its padding bits clear, and that reading is tried
    first when they are; a legacy count that happens to be a multiple of
    128 also leaves them clear, so whichever reading ends where another heap
    object begins wins.
    """
    try:
        if not proc_layer.is_valid(addr + profile.tagged_size, 4):
            return None  # read_uint32 gives 0, which read as the BigInt 0n (R-072)
        bitfield = profile.read_uint32(proc_layer, addr + profile.tagged_size)
        sign = bitfield & 1
        candidates = []
        if not bitfield & BIGINT_PADDING_MASK and bitfield >> BIGINT_LENGTH_SHIFT:
            candidates.append(bitfield >> BIGINT_LENGTH_SHIFT)
        candidates.append((bitfield >> 1) & 0x3FFFFFFF)
        digits_off = addr + 2 * profile.tagged_size
        fallback = None
        for length in candidates:
            if not 0 < length <= BIGINT_MAX_DIGITS:
                continue
            if not proc_layer.is_valid(digits_off, length * 8):
                continue
            value = 0
            raw = proc_layer.read(digits_off, length * 8, pad=True)
            for i in range(length):
                value |= struct.unpack_from("<Q", raw, i * 8)[0] << (64 * i)
            value = -value if sign else value
            if _starts_heap_object(profile, proc_layer, digits_off + length * 8):
                return value
            if fallback is None:
                fallback = value
        if fallback is not None:
            return fallback
        if bitfield == 0:
            return 0  # a zero BigInt carries no digits at all
    except Exception as exc:
        vollog.debug(f"BigInt read failed at {hex(addr)}: {exc}")
    return None


def read_number(profile, proc_layer, addr, instance_type):
    """Decode ``addr`` as whichever number ``instance_type`` says it is."""
    abi = abi_for(profile)
    if abi.is_heap_number(instance_type):
        return read_heap_number(profile, proc_layer, addr)
    if abi.is_bigint(instance_type):
        value = read_bigint(profile, proc_layer, addr)
        return None if value is None else f"{value}n"
    return None


#: JSRegExpFlags, low to high (js-regexp.tq).  The first six have been in this
#: order since well before V8 8.4; linear, has_indices and unicode_sets were
#: appended later, so reading the low bits is safe across every version here.
_REGEXP_FLAG_LETTERS = (
    (1 << 0, "g"),
    (1 << 1, "i"),
    (1 << 2, "m"),
    (1 << 3, "y"),
    (1 << 4, "u"),
    (1 << 5, "s"),
    (1 << 6, "l"),
    (1 << 7, "d"),
    (1 << 8, "v"),
)


#: TrustedPointerTable (include/v8-internal.h, sandbox/indirect-pointer-tag.h):
#: a handle is the entry index << 9; an entry is a tagged pointer in its low
#: 48 bits, with the tag and mark bit above.
TRUSTED_POINTER_HANDLE_SHIFT = 9
TRUSTED_POINTER_PAYLOAD_MASK = (1 << 48) - 1
#: Each of V8's pointer tables outside the sandbox (external, trusted,
#: dispatch) begins with a 64 KiB read-only segment of its own VAD, the
#: rest of the reservation following in separate VADs.  Measured on
#: Electron 45 (S1, PID 8044): tables at 0x2b958870000, 0x2b978870000,
#: 0x2b998870000 (trusted, 64 MiB), 0x2b99c870000, 0x2b9ac870000,
#: 0x2b9cc870000.
POINTER_TABLE_SEGMENT = 0x10000
#: Entries sampled, and how many must refer back to themselves, before a
#: candidate is taken for the trusted pointer table.
TRUSTED_TABLE_PROBE_ENTRIES = 2048
TRUSTED_TABLE_MIN_SELF_REFERENCES = 16
#: How many segments of POINTER_TABLE_SEGMENT bytes from a candidate's start
#: are sampled (TRUSTED_TABLE_PROBE_ENTRIES from the start of each).  The
#: first 64 KiB of a table are its read-only segment
#: (segmented-table.h: kNumReadOnlySegments = 64 KiB / kSegmentSize), and
#: the live entries may all lie after it.  Measured on VS Code 1.146 (V8
#: 15.0.245.31, S7-22): in the extension host, the main process and the
#: editor window the first segment of the table is not in the image at all,
#: and segments 1 to 3 hold 401/194/311, 2048/2048/- and 1994/1843/1628
#: self-referencing entries of 2,048.
TRUSTED_TABLE_PROBE_SEGMENTS = 4


#: ExternalPointerTable (sandbox/external-pointer-table.h): a handle is the
#: entry index << 6 on desktop builds; an entry is the pointer in its low 48
#: bits, then the GC's mark bit and a 7-bit tag: mark bit 48 and tag bits
#: 49-55 on V8 15.6 (v8-internal.h), mark bit 56 and tag bits 57-63 on an
#: x64 build of V8 15.7 with LA57 support, which Chrome 157 is.  The comment
#: here used to put an 8-bit tag at 48 and the mark bit at 62, and the
#: tags read 0 on Chrome (P5-15).  Measured on Edge 156 and Electron 45
#: (V8 15.6): an ExternalString's ``resource`` handle at +12 selects an
#: entry of tag 2 (the C++ resource object), its ``resource_data`` handle at
#: +16 one of tag 3 whose pointer is the characters -- the page's own
#: script source, the URL, the marker; Chrome 157 gives the same tags in
#: the high byte.  The index runs on past the first 64 KiB segment into the
#: reservation's following VADs (Edge: entry 8197 at base + 0x10028).
EXTERNAL_POINTER_INDEX_SHIFT = 6
EXTERNAL_POINTER_PAYLOAD_MASK = (1 << 48) - 1
EXTERNAL_POINTER_TAG_SHIFT = 48
EXTERNAL_POINTER_TAG_MASK = 0x7F


def external_pointer_tag(entry: int) -> int:
    """The tag of an external pointer table entry, whichever of the two
    layouts the build uses (see EXTERNAL_POINTER_INDEX_SHIFT)."""
    high = entry >> EXTERNAL_POINTER_TAG_SHIFT
    if high & 0xFF00:
        return (high >> 9) & EXTERNAL_POINTER_TAG_MASK  # LA57: tag 57-63
    return (high >> 1) & EXTERNAL_POINTER_TAG_MASK  # tag 49-55
#: Read-only space scanned, from the meta map's page, for the built-in maps.
READ_ONLY_MAP_SCAN_BYTES = 0x4000
#: External strings sampled to confirm a candidate external pointer table,
#: and the confirmations a candidate needs.
EXTERNAL_TABLE_SAMPLE_STRINGS = 24
EXTERNAL_TABLE_MIN_CONFIRMED = 2
#: External strings looked at per map while the sample fills: enough to get
#: past the ones with ill-formed handles (X-07: VS Code's main process has
#: 215 real ones in its eleventh map), bounded so a scan stays cheap.
EXTERNAL_TABLE_SCAN_PER_MAP = 4000
#: Searches for the external pointer table that may fail with an error
#: before the plugin stops trying for the process.
EXTERNAL_TABLE_SEARCH_ATTEMPTS = 3
#: A V8 heap page: 256 KiB (kPageSizeBits = 18 on x64, src/base/
#: build_config.h of V8 13.5).  Every object on a page belongs to one
#: isolate's heap, so every external string on it to one isolate's table.
V8_PAGE_SHIFT = 18
#: One external pointer table's reservation (kExternalPointerTableReservation
#: Size, include/v8-internal.h, desktop): a candidate inside a kept table's
#: reservation is one of that table's later 64 KiB segments, not a table.
EXTERNAL_TABLE_RESERVATION = 512 << 20
#: Strings the best table does not explain, at most four per page, scored
#: against the other candidates when looking for further isolates' tables.
EXTERNAL_TABLE_OTHER_SAMPLE = 64
#: External strings judged when each heap page is given its table.
EXTERNAL_TABLE_PAGE_VOTE_STRINGS = 20000
#: Bytes of a string's resource object searched for its pointer and length.
EXTERNAL_RESOURCE_PROBE_BYTES = 64


def _external_handle_well_formed(handle) -> bool:
    """A handle into a pointer table: non-zero, its index shifted past the
    low bits, which are zero.  A read-only-space string's slot (0x8be on
    V8 15.0) or a word that only holds a string map's value is not one."""
    return bool(handle) and not handle & ((1 << EXTERNAL_POINTER_INDEX_SHIFT) - 1)


#: Why an external string whose table entry resolves is still not read.
EXTERNAL_ENTRY_REUSED = (
    "sandboxed: the table entry now holds another string's characters"
)


def _external_bytes_belong(raw: bytes, one_byte: bool) -> bool:
    """Do the bytes a resolved table entry points at fit the string?

    A Script the page has dropped keeps its strings' handles, but V8 frees
    their table entries and hands them to new strings: in VS Code's renderer
    a dropped Script's name read 'chrome-appe\\0\\0\\0...void 0unchQueuel' and
    its two-byte source pointed at workbench.js's one-byte text (X-10).  Two
    tests, measured on 5,582 resolved external strings of VS Code, Chrome and
    Edge renderers, refuse only such cases:

    * a two-byte string whose bytes read as one-byte ASCII text (real
      two-byte text of ASCII characters has a zero byte in every pair);
    * bytes with a NUL that are not text.  The NUL is required: xterm's
      reply '\\x1b[?61;4c' is a real string and fails the text test alone.

    Only the bytes in the image are judged; too few to tell is a yes.
    """
    width = 1 if one_byte else 2
    sample = raw[: EXTERNAL_BELONG_SAMPLE_CHARS * width]
    sample = sample[: len(sample) - len(sample) % width]
    if len(sample) < 2:
        return True
    if not one_byte:
        odd = sample[1::2]
        if (
            len(odd) >= 4
            and odd.count(0) < len(odd) * 0.1
            and all(32 <= b < 127 or b in (9, 10, 13) for b in sample[:64])
        ):
            return False
        text = sample.decode("utf-16-le", errors="replace")
    else:
        text = sample.decode("latin-1")
    return "\x00" not in text or _is_probably_text(text)


#: Characters of an external string judged by :func:`_external_bytes_belong`.
EXTERNAL_BELONG_SAMPLE_CHARS = 2048


def rope_parts(profile, proc_layer, string_maps) -> Set[int]:
    """Addresses of the ConsStrings that are the first or second half of
    another ConsString on the heap.

    A rope's halves are strings too, and a scan meets every one: ``s = s +
    piece`` leaves a chain in which each rope's text is the start of the
    next one's.  The YouTube tab's renderer held 109,775 ropes, 95,237 of
    them halves of another; decoding them all gave 273 million characters
    and V8Strings did not finish in 40 minutes (X-11).  A half's text lies
    whole inside the rope that contains it, so a search of that rope finds
    everything a search of the half would (and what spans the joint, too)."""
    p = profile
    cons_maps = [
        m for m in string_maps
        if is_string(m.instance_type) and string_representation(m.instance_type) == CONS_STRING_TAG
    ]
    if not cons_maps:
        return set()
    ropes, halves = set(), set()
    for _mp, address in iter_object_addresses_multi(cons_maps, proc_layer):
        ropes.add(address)
        for off in (p.cons_first_off, p.cons_second_off):
            child = p.read_pointer(proc_layer, address + off)
            if child:
                halves.add(child)
    return ropes & halves


def sample_external_strings(profile, proc_layer, hits, limit=None):
    """``(strings, ill_formed)``: up to ``limit`` (default
    EXTERNAL_TABLE_SAMPLE_STRINGS) ``(address, length, one_byte)`` of the
    ExternalStrings among ``hits`` (``(map, address)`` pairs) whose handles
    are well formed, and how many were skipped for ill-formed handles.

    Only well-formed handles (X-07): on VS Code's main process (V8 15.0) the
    first external-string maps hold read-only-space strings whose slot is no
    handle (0x8be, 0xd14, ...) and words that merely hold a string map's
    value; taking eight per map in map order filled the sample with them
    before the map with the 215 real strings was reached, and no candidate
    table scored -- 214 scripts, VS Code's own main program among them, were
    reported 'not captured' although their text was in the image."""
    p = profile
    limit = limit or EXTERNAL_TABLE_SAMPLE_STRINGS
    strings, ill_formed = [], 0
    for mp, address in hits:
        if string_is_uncached_external(mp.instance_type):
            # No ``resource_data`` slot: the word read there belongs to the
            # next object (S7-29).
            continue
        length = p.read_uint32(proc_layer, address + p.string_length_off)
        if not length or not 0 < length <= STRING_HARD_MAX_CHARS:
            continue
        resource, data = external_string_handles(p, proc_layer, address)
        if not _external_handle_well_formed(data) or (
            resource and not _external_handle_well_formed(resource)
        ):
            ill_formed += 1
            continue
        strings.append((address, length, string_is_one_byte(mp.instance_type)))
        if len(strings) >= limit:
            break
    return strings, ill_formed
#: Characters compared when a string's bytes are checked for being text.
EXTERNAL_TABLE_TEXT_CHARS = 64


def string_is_uncached_external(instance_type) -> bool:
    """An ExternalString that holds its resource and no ``resource_data``."""
    return (
        string_representation(instance_type) == EXTERNAL_STRING_TAG
        and bool(instance_type & UNCACHED_EXTERNAL_STRING_MASK)
    )


def uncached_external_string_data(profile, proc_layer, addr, length) -> Tuple[int, int, str]:
    """``(characters, resource handle, reason)`` for the *uncached*
    ExternalString at ``addr``; ``characters`` is 0 when they cannot be
    reached, and ``reason`` then says at which step.

    Such a string has one slot, the resource, where a cached one has two.
    Reading the second slot regardless took the next object's first word for
    a handle and gave no text: on a web page the names `div`, `span`, `role`
    and every class or function named like a word the page hands to the
    document came out empty, as ``(anonymous)``, ``<local N>``, ``<field_N>``
    or ``<external string, len=N>`` -- one plain object in six on GitHub and
    the Guardian (S7-29).

    The way to the characters: the resource slot (a handle into the external
    pointer table on a sandboxed build, a pointer otherwise) -> V8's resource
    object -> its ``cached_data_`` member.  The text is taken only when the
    record in front of the characters confirms it: Blink keeps a string as
    reference count, length, hash, characters, and the length there must be
    this string's.  That held for every such string whose resource resolved
    on the four Chrome 157 pages measured (177); it refuses an entry that was
    freed and given to another string.
    """
    p = profile
    handle = 0
    if p.external_pointers_are_handles:
        handle = p.read_uint32(proc_layer, addr + p.string_length_off + 4)
        if not _ensure_external_pointer_table(p):
            return 0, handle, "sandboxed: external pointer table not located"
        table = _external_table_for(p, proc_layer, addr)
        resource, tag = resolve_external_pointer(p, proc_layer, handle, table)
        want = getattr(p, "external_pointer_tags", {}).get("resource")
        if not resource or (want is not None and tag != want):
            return 0, handle, f"sandboxed: handle {hex(handle)} not resolved"
    else:
        resource = p.read_uint64(proc_layer, addr + p.external_resource_off)
    if not resource or resource % 8 or not proc_layer.is_valid(resource, 16):
        return 0, handle, "uncached: resource object not in the capture"
    vtable = p.read_uint64(proc_layer, resource)
    if not vtable or not proc_layer.is_valid(vtable, 8):
        return 0, handle, "uncached: resource object not recognised"
    data = p.read_uint64(proc_layer, resource + EXTERNAL_RESOURCE_CACHED_DATA_OFF)
    if not data or data % 2:
        return 0, handle, "uncached: the resource caches no address of its characters"
    if not proc_layer.is_valid(data - STRING_IMPL_HEADER_BYTES, STRING_IMPL_HEADER_BYTES):
        return 0, handle, "uncached: characters not in the capture"
    if p.read_uint32(proc_layer, data - STRING_IMPL_LENGTH_BEFORE_CHARS) != length:
        return 0, handle, "uncached: the characters' own record names another length"
    return data, handle, ""


def external_string_handles(profile, proc_layer, addr) -> Tuple[int, int]:
    """``(resource handle, resource_data handle)`` of the ExternalString at
    ``addr`` on a sandboxed build: two 4-byte slots after ``length``."""
    p = profile
    off = addr + p.string_length_off + 4
    return p.read_uint32(proc_layer, off), p.read_uint32(proc_layer, off + 4)


def _ensure_external_pointer_table(profile) -> int:
    """The external pointer table, locating it on first use; 0 if unknown."""
    p = profile
    table = getattr(p, "external_pointer_table", 0)
    if table or getattr(p, "external_pointer_table_searched", False):
        return table
    if getattr(p, "external_pointer_table_searching", False):
        # The locator itself reads strings (the read-only maps it parses
        # are named through their prototypes), some of them external: a
        # handle met on its way resolves to nothing rather than re-entering.
        return 0
    locator = getattr(p, "external_pointer_table_locator", None)
    ran = True
    if locator is not None:
        p.external_pointer_table_searching = True
        try:
            ran = locator() is not False
        except Exception as exc:
            vollog.debug(f"External pointer table not located: {exc}")
        finally:
            p.external_pointer_table_searching = False
    # A locator that could not run yet (the census was reading a string
    # when the first handle came up) is tried again on the next handle.
    p.external_pointer_table_searched = ran
    return getattr(p, "external_pointer_table", 0)


def resolve_external_pointer(profile, proc_layer, handle, table=0) -> Tuple[int, int]:
    """``(pointer, tag)`` the external-pointer ``handle`` selects in
    ``table`` (the profile's, located on first use), or ``(0, 0)``."""
    p = profile
    if not handle or handle & ((1 << EXTERNAL_POINTER_INDEX_SHIFT) - 1):
        return 0, 0
    table = table or _ensure_external_pointer_table(p)
    if not table:
        return 0, 0
    entry_addr = table + (handle >> EXTERNAL_POINTER_INDEX_SHIFT) * 8
    if not proc_layer.is_valid(entry_addr, 8):
        return 0, 0
    entry = p.read_uint64(proc_layer, entry_addr)
    pointer = entry & EXTERNAL_POINTER_PAYLOAD_MASK
    return pointer, external_pointer_tag(entry)


def resolve_string_data(profile, proc_layer, handle, owner=0) -> int:
    """The characters an ExternalString's ``resource_data`` handle selects,
    or 0.  The entry must carry the tag such entries carried when the table
    was confirmed: each isolate has its own table, and a string of another
    isolate in the same process (an extension's service worker beside its
    page) indexes an entry of a different kind here, whose pointer is not
    its text (P5-09).

    ``owner`` is the string's own address: where the process has several
    isolates' tables, it decides which one the handle indexes (see
    :func:`_external_table_for`).  Without it the first table is used."""
    table = 0
    if owner:
        _ensure_external_pointer_table(profile)
        table = _external_table_for(profile, proc_layer, owner)
    pointer, tag = resolve_external_pointer(profile, proc_layer, handle, table)
    want = getattr(profile, "external_pointer_tags", {}).get("resource_data")
    if pointer and want is not None and tag != want:
        return 0
    return pointer


def _external_fits_table(profile, proc_layer, addr, length, one_byte, table, want_tag) -> bool:
    """Does the string at ``addr`` read, through ``table``, as text of its
    width that fits it (:func:`_external_bytes_belong`), from an entry with
    the text tag?"""
    p = profile
    _resource, data = external_string_handles(p, proc_layer, addr)
    pointer, tag = resolve_external_pointer(p, proc_layer, data, table=table)
    if not pointer or (want_tag is not None and tag != want_tag):
        return False
    if not _external_chars_look_like_text(proc_layer, pointer, length, one_byte):
        return False
    width = 1 if one_byte else 2
    readable = _readable_prefix(proc_layer, pointer, min(length, EXTERNAL_BELONG_SAMPLE_CHARS) * width)
    return readable < 2 or _external_bytes_belong(proc_layer.read(pointer, readable, pad=True), one_byte)


def _external_resource_names_string(profile, proc_layer, addr, length, table) -> int:
    """The string's character pointer through ``table`` when its resource
    object, through the same table, holds that pointer (or one at most 32
    bytes before it: an object keeping the characters inline) and the
    string's length; else 0.

    Node's resources are {vtable, data, length}: in VS Code's utility process
    two Node environments' tables gave 178 of 392 strings different text at
    the same index, and only this told which table was the string's (in the
    other 162 both tables named the same characters).  Blink's resources do
    not hold the pointer, so a renderer's strings go by their page."""
    p = profile
    resource, data = external_string_handles(p, proc_layer, addr)
    pointer, _tag = resolve_external_pointer(p, proc_layer, data, table=table)
    obj, _rtag = resolve_external_pointer(p, proc_layer, resource, table=table)
    if not pointer or not obj or not proc_layer.is_valid(obj, 8):
        return 0
    raw = proc_layer.read(obj, EXTERNAL_RESOURCE_PROBE_BYTES, pad=True)
    words = struct.unpack_from(f"<{len(raw) // 8}Q", raw)
    halves = struct.unpack_from(f"<{len(raw) // 4}I", raw)
    if any(w == pointer or 0 < pointer - w <= 32 for w in words) and (length in words or length in halves):
        return pointer
    return 0


def _external_table_for(profile, proc_layer, addr) -> int:
    """The table the ExternalString at ``addr`` indexes: with one table
    known, that one; with several, the one whose resource object names the
    string (Node), else the one its heap page was given
    (:func:`external_table_pages`), else the first."""
    p = profile
    tables = getattr(p, "external_pointer_tables", ()) or ()
    first = getattr(p, "external_pointer_table", 0)
    if len(tables) < 2 or not first:
        return first
    page_table = getattr(p, "external_table_pages", {}).get(addr >> V8_PAGE_SHIFT)
    length = p.read_uint32(proc_layer, addr + p.string_length_off)
    named = [t for t in tables if _external_resource_names_string(p, proc_layer, addr, length, t)]
    if named:
        return page_table if page_table in named else named[0]
    return page_table or first


def find_other_external_pointer_tables(
    profile, proc_layer, candidates, strings, best, proc=None, adapter=None
) -> List[int]:
    """The external pointer tables of the process's other isolates.

    ``strings`` are ``(address, length, one_byte)``; those that do not read
    as fitting text through ``best`` (at most four per heap page, at most
    EXTERNAL_TABLE_OTHER_SAMPLE) are tried against every other candidate.
    A table is kept when, for EXTERNAL_TABLE_MIN_CONFIRMED of them each,
    its data entry carries the best table's text tag and leads to fitting
    text, and its resource entry to an object whose vtable is in a loaded
    module; a candidate within a kept table's reservation is that table's
    later segment and is skipped.  Measured: an Edge page beside its service
    worker (two tables, 215 and 93 strings), VS Code's utility process (two
    Node environments), renderers with workers (YouTube: 217 strings of a
    second isolate)."""
    p = profile
    want = getattr(p, "external_pointer_tags", {}).get("resource_data")
    unexplained, per_page = [], collections.Counter()
    for addr, length, one_byte in strings:
        if _external_fits_table(p, proc_layer, addr, length, one_byte, best, want):
            continue
        page = addr >> V8_PAGE_SHIFT
        if per_page[page] >= 4:
            continue
        per_page[page] += 1
        unexplained.append((addr, length, one_byte))
        if len(unexplained) >= EXTERNAL_TABLE_OTHER_SAMPLE:
            break
    scored = []
    for base in candidates if unexplained else ():
        if abs(base - best) < EXTERNAL_TABLE_RESERVATION:
            continue
        fits = vtables = 0
        for addr, length, one_byte in unexplained:
            if _external_fits_table(p, proc_layer, addr, length, one_byte, base, want):
                fits += 1
            resource, _data = external_string_handles(p, proc_layer, addr)
            rptr, _rtag = resolve_external_pointer(p, proc_layer, resource, table=base)
            if rptr and proc is not None and proc_layer.is_valid(rptr, 8):
                vtable = p.read_uint64(proc_layer, rptr)
                if vtable and _module_for_address(proc, vtable, adapter):
                    vtables += 1
        if fits >= EXTERNAL_TABLE_MIN_CONFIRMED and vtables >= EXTERNAL_TABLE_MIN_CONFIRMED:
            scored.append((2 * fits + vtables, base))
    kept: List[int] = []
    for _score, base in sorted(scored, reverse=True):
        if all(abs(base - t) >= EXTERNAL_TABLE_RESERVATION for t in kept):
            kept.append(base)
    return kept


def external_table_pages(profile, proc_layer, strings, tables) -> Dict[int, int]:
    """Heap page -> table, for a process with several isolates' tables.

    A page's strings vote: those whose resource object names them through
    exactly one table (Node), or, on a page with none of those, those that
    read as fitting text through exactly one (Blink).  The leading table
    takes the page when it has at least two votes and more than twice the
    runner-up's; otherwise the page is left to each string's own test and
    the first table.  On Node, text alone does not decide -- two
    environments load the same built-ins in the same order, and on VS
    Code's utility process 30 of 123 content votes went against the
    resource test -- so it is used only where the resource test is silent."""
    p = profile
    want = getattr(p, "external_pointer_tags", {}).get("resource_data")
    named: Dict[int, collections.Counter] = collections.defaultdict(collections.Counter)
    fitted: Dict[int, collections.Counter] = collections.defaultdict(collections.Counter)
    for addr, length, one_byte in strings[:EXTERNAL_TABLE_PAGE_VOTE_STRINGS]:
        page = addr >> V8_PAGE_SHIFT
        by_name = [t for t in tables if _external_resource_names_string(p, proc_layer, addr, length, t)]
        if by_name:
            if len(by_name) == 1:
                named[page][by_name[0]] += 1
            continue
        by_text = [t for t in tables if _external_fits_table(p, proc_layer, addr, length, one_byte, t, want)]
        if len(by_text) == 1:
            fitted[page][by_text[0]] += 1
    pages = {}
    for page in set(named) | set(fitted):
        votes = named.get(page) or fitted.get(page)
        ranked = votes.most_common(2)
        lead = ranked[0][1]
        runner = ranked[1][1] if len(ranked) > 1 else 0
        if lead >= 2 and lead > 2 * runner:
            pages[page] = ranked[0][0]
    return pages


def external_entry_owner_lengths(profile, proc_layer, strings) -> Dict[Tuple[int, int], int]:
    """``(data handle, pointer) -> length`` of the string that keeps a table
    entry claimed by strings of different lengths.

    A live string owns its entry; a dead one's is freed (its tag changes,
    and it is refused) or handed to a new string.  Two string objects of one
    isolate that resolve the same handle to the same characters with
    different lengths are therefore a dead string and the entry's present
    owner.  A shorter dead string reads a prefix of the owner's text: on the
    Guardian tab 'https://i.gu' (12) out of a 102-character image URL and
    'max-heigh' out of 'max-height' (31 entries); the X-10 test sees text and
    lets it through.  Kept by: the one claimant whose resource object names
    it; else the longest whose characters fit and hold no NUL (a longer dead
    string runs into the zero bytes after the owner's text).  Undecided
    entries are left to each string's own tests.  Claimants of the kept
    length all read (a scavenged copy is the same string)."""
    p = profile
    want = getattr(p, "external_pointer_tags", {}).get("resource_data")
    claims: Dict[Tuple[int, int], List[Tuple[int, int, bool, int]]] = collections.defaultdict(list)
    for addr, length, one_byte in strings[:EXTERNAL_TABLE_PAGE_VOTE_STRINGS]:
        table = _external_table_for(p, proc_layer, addr)
        _resource, data = external_string_handles(p, proc_layer, addr)
        pointer, tag = resolve_external_pointer(p, proc_layer, data, table)
        if pointer and (want is None or tag == want):
            claims[(data, pointer)].append((addr, length, one_byte, table))
    owners = {}
    for key, claimants in claims.items():
        if len({c[1] for c in claimants}) < 2:
            continue
        named = {c[1] for c in claimants
                 if _external_resource_names_string(p, proc_layer, c[0], c[1], c[3])}
        if len(named) == 1:
            owners[key] = named.pop()
            continue
        clean = []
        for addr, length, one_byte, table in claimants:
            if not _external_fits_table(p, proc_layer, addr, length, one_byte, table, want):
                continue
            width = 1 if one_byte else 2
            pointer = key[1]
            readable = _readable_prefix(proc_layer, pointer, min(length, EXTERNAL_BELONG_SAMPLE_CHARS) * width)
            raw = proc_layer.read(pointer, readable - readable % width, pad=True) if readable else b""
            text = raw.decode("latin-1") if one_byte else raw.decode("utf-16-le", errors="replace")
            if "\x00" not in text:
                clean.append(length)
        if clean:
            owners[key] = max(clean)
    return owners


def _external_entry_taken(profile, handle, pointer, length) -> bool:
    """Is the entry ``handle`` -> ``pointer`` kept by a string of another
    length (:func:`external_entry_owner_lengths`)?"""
    kept = getattr(profile, "external_entry_lengths", {}).get((handle, pointer))
    return kept is not None and kept != length


def _external_chars_look_like_text(proc_layer, pointer, length, one_byte) -> bool:
    """The first characters at ``pointer`` read as text of the right width."""
    n = min(length, EXTERNAL_TABLE_TEXT_CHARS)
    width = 1 if one_byte else 2
    if not pointer or pointer % 2 or n <= 0 or not proc_layer.is_valid(pointer, n * width):
        return False
    raw = proc_layer.read(pointer, n * width, pad=True)
    text = raw.decode("latin-1") if one_byte else raw.decode("utf-16-le", errors="replace")
    return _is_probably_text(text)


def find_external_pointer_table(profile, proc_layer, candidates, strings, proc=None, adapter=None) -> int:
    """The external pointer table among ``candidates``, confirmed, or 0.

    ``strings`` are ``(address, length, one_byte)`` of ExternalStrings with a
    non-zero ``resource_data`` handle.  A candidate scores two for every
    string whose data handle leads to readable text of the right width, and
    one for every string whose ``resource`` handle leads to a C++ object
    whose first word (its vtable) lies in a loaded module -- which is what
    confirms the table on an image where the characters themselves are not
    captured (Electron 45: Node's built-in sources live in electron.exe's
    read-only data, absent from the capture, while the static resource
    objects are present).  The best candidate with
    EXTERNAL_TABLE_MIN_CONFIRMED points wins; the tags its entries carried
    are recorded on the profile.
    """
    p = profile
    best, best_score, best_tags = 0, 0, {}
    for base in candidates:
        score = 0
        tags: Dict[str, Dict[int, int]] = {"resource": {}, "resource_data": {}}
        for addr, length, one_byte in strings:
            resource, data = external_string_handles(p, proc_layer, addr)
            pointer, tag = resolve_external_pointer(p, proc_layer, data, table=base)
            if pointer and _external_chars_look_like_text(proc_layer, pointer, length, one_byte):
                score += 2
                tags["resource_data"][tag] = tags["resource_data"].get(tag, 0) + 1
            rptr, rtag = resolve_external_pointer(p, proc_layer, resource, table=base)
            if rptr and proc is not None and proc_layer.is_valid(rptr, 8):
                vtable = p.read_uint64(proc_layer, rptr)
                if vtable and _module_for_address(proc, vtable, adapter):
                    score += 1
                    tags["resource"][rtag] = tags["resource"].get(rtag, 0) + 1
        if score > best_score:
            best, best_score = base, score
            best_tags = {k: max(v, key=v.get) for k, v in tags.items() if v}
    if best_score < EXTERNAL_TABLE_MIN_CONFIRMED:
        return 0
    p.external_pointer_tags = best_tags
    vollog.info(
        f"V8 sandbox: external pointer table at {hex(best)} "
        f"(score {best_score} over {len(strings)} external strings; tags "
        + ", ".join(f"{k} {hex(v)}" for k, v in sorted(best_tags.items())) + ")"
    )
    return best


def pointer_table_candidates(proc, adapter=None) -> List[int]:
    """Starts of the private, fully committed 64 KiB mappings: where a
    pointer table's segment would be.  Cheap: the mapping list, no reads."""
    starts = []
    try:
        regions = list((adapter or _WINDOWS).regions(proc))
    except Exception as exc:
        vollog.debug(f"Cannot walk the process's mappings for pointer tables: {exc}")
        return starts
    for region in regions:
        if region.private and region.size == POINTER_TABLE_SEGMENT and region.committed == POINTER_TABLE_SEGMENT:
            starts.append(region.start)
    return sorted(starts)


def _trusted_table_self_references(profile, proc_layer, base) -> int:
    """How many of the sampled entries of a table starting at ``base``
    resolve to an object whose ``self_indirect_pointer`` (the word after its
    map) is that entry's own handle -- which every ExposedTrustedObject's is,
    and nothing else's.

    The first TRUSTED_TABLE_PROBE_ENTRIES of each of the first
    TRUSTED_TABLE_PROBE_SEGMENTS segments are sampled, every handle counted
    from ``base``: on V8 15.0 the first segment, read-only, holds no live
    entry and is often not captured (S7-22).  A start that is not the
    table's own still scores nothing, since its handles are off by the
    distance from the true start."""
    p = profile
    good = 0
    per_segment = POINTER_TABLE_SEGMENT // 8
    for segment in range(TRUSTED_TABLE_PROBE_SEGMENTS):
        start = base + segment * POINTER_TABLE_SEGMENT
        try:
            raw = proc_layer.read(start, TRUSTED_TABLE_PROBE_ENTRIES * 8, pad=True)
        except Exception:
            continue
        first = segment * per_segment
        for i in range(1 if segment == 0 else 0, TRUSTED_TABLE_PROBE_ENTRIES):
            payload = struct.unpack_from("<Q", raw, i * 8)[0] & TRUSTED_POINTER_PAYLOAD_MASK
            if not payload & p.HEAP_OBJECT_TAG:
                continue
            obj = payload - p.HEAP_OBJECT_TAG
            if p.read_uint32(proc_layer, obj + 4) == (first + i) << TRUSTED_POINTER_HANDLE_SHIFT:
                good += 1
    return good


def find_trusted_pointer_table(profile, proc_layer, candidates) -> int:
    """The trusted pointer table among ``candidates``, verified, or 0.

    On a sandboxed build every reference to a trusted object -- a
    RegExp's RegExpData, an SFI's bytecode or UncompiledData -- is a handle
    into this table, which lives outside the sandbox.  Its entries point at
    ExposedTrustedObjects, whose ``self_indirect_pointer`` holds the handle
    of the entry pointing at them; on Electron 45 2,532 of the first 4,095
    entries of 0x2b998870000 did, and none of the other five tables' did.
    The entries are sampled in the first segments after a candidate's start,
    not only the first (:func:`_trusted_table_self_references`, S7-22).
    The best candidate with TRUSTED_TABLE_MIN_SELF_REFERENCES wins.
    """
    best, best_score = 0, 0
    qualified = []
    for base in candidates:
        score = _trusted_table_self_references(profile, proc_layer, base)
        if score >= TRUSTED_TABLE_MIN_SELF_REFERENCES:
            qualified.append(base)
        if score > best_score:
            best, best_score = base, score
    if best_score < TRUSTED_TABLE_MIN_SELF_REFERENCES:
        return 0
    profile.trusted_pointer_tables = tuple([best] + [b for b in qualified if b != best])
    vollog.info(
        f"V8 sandbox: trusted pointer table at {hex(best)} "
        f"({best_score} self-referencing entries)"
        + (
            f"; {len(qualified) - 1} more of another isolate in this process: "
            + ", ".join(hex(b) for b in qualified if b != best)
            if len(qualified) > 1 else ""
        )
    )
    return best


def resolve_trusted_pointer(profile, proc_layer, handle) -> int:
    """The object a trusted-pointer handle names, or 0 (table unknown, the
    entry free, or the object not referring back to the handle)."""
    p = profile
    table = getattr(p, "trusted_pointer_table", 0)
    if not table or not handle or handle & ((1 << TRUSTED_POINTER_HANDLE_SHIFT) - 1):
        return 0
    # Each isolate has its own table, and the object's self_indirect_pointer
    # must name the handle, so trying the other isolates' tables cannot
    # return a wrong object (P5-09: on S14 every trusted handle of the
    # extension's service worker resolved in the second table only).
    for base in getattr(p, "trusted_pointer_tables", ()) or (table,):
        entry = p.read_uint64(proc_layer, base + (handle >> TRUSTED_POINTER_HANDLE_SHIFT) * 8)
        payload = entry & TRUSTED_POINTER_PAYLOAD_MASK
        if not payload & p.HEAP_OBJECT_TAG:
            continue
        obj = payload - p.HEAP_OBJECT_TAG
        if p.read_uint32(proc_layer, obj + 4) == handle:
            return obj
    return 0


#: RegExpData (js-regexp.tq) under compression: map, self_indirect_pointer,
#: type_tag, original_source, escaped_source, flags, wrapper -- measured on
#: Electron 45 (0x6a1e010a9014: 0x1c09, 0x5d9800, Smi 1, the source twice,
#: Smi 3 = "gi", the wrapper).  The source shown is the escaped one, as
#: JSRegExp::source() returns it (js-regexp-inl.h: data->escaped_source())
#: and as the JSRegExp itself held it before 15.1; the two differ where the
#: pattern has a bare "/" (VS Code 1.146: ``^(\/|\/\/|...)`` was printed
#: from the original source as ``^(/|//|...)``, S7-22).
REGEXP_DATA_ORIGINAL_SOURCE_OFF = 12
REGEXP_DATA_SOURCE_OFF = 16
REGEXP_DATA_FLAGS_OFF = 20


def _regexp_source_from_trusted_space(profile, proc_layer, addr, flags) -> str:
    """A V8 15 JSRegExp's source, through the trusted pointer table, or "".

    The source moved out of the JSRegExp into its RegExpData, in trusted
    space; ``data`` (the word after the JSObject header) is its handle.
    The RegExpData's own flags must match the JSRegExp's.  Its escaped
    source is read (REGEXP_DATA_SOURCE_OFF), the source JavaScript shows.
    """
    p = profile
    handle = p.read_uint32(proc_layer, addr + 3 * p.tagged_size)
    data = resolve_trusted_pointer(p, proc_layer, handle)
    if not data:
        return ""
    raw = p.read_uint32(proc_layer, data + REGEXP_DATA_FLAGS_OFF)
    if not p.is_smi(raw) or p.smi_value(raw) != flags:
        return ""
    source = p.read_uint32(proc_layer, data + REGEXP_DATA_SOURCE_OFF)
    if not source or p.is_smi(source):
        return ""
    return _read_full_string(p, proc_layer, p.cage_base + source - p.HEAP_OBJECT_TAG)


def read_regexp(profile, proc_layer, addr):
    """Render a JSRegExp as ``/source/flags``, or ``None``.

    A regular expression is worth reading in its own right: clipboard hijackers
    carry wallet-address patterns, credential scrapers carry field patterns,
    and both are the clearest statement of what the malware was looking for.

    The layout moved.  Up to V8 13.7 the object holds ``data``, ``source`` and
    ``flags``; 15.1 removed ``source``, which now lives in the RegExpData in
    trusted space and is not reachable through a tagged pointer.  Rather than
    key on a version, the source slot is *tested*: if it holds a String this is
    the older shape and the flags follow it, otherwise the flags sit where the
    source used to.  ``data`` is then a trusted-pointer handle, followed
    through the trusted pointer table when it was found
    (:func:`_regexp_source_from_trusted_space`); otherwise the source is
    reported as unavailable.
    """
    p = profile
    t = p.tagged_size
    try:
        source = _read_full_string(
            p, proc_layer, p.read_pointer(proc_layer, addr + 4 * t)
        )
        flags_slot = addr + (5 * t if source else 4 * t)
        raw = p.read_raw_tagged(proc_layer, flags_slot)
        if raw is None or not p.is_smi(raw):
            return None
        flags = p.smi_value(raw)
        if not 0 <= flags < (1 << 9):
            return None
        letters = "".join(ch for bit, ch in _REGEXP_FLAG_LETTERS if flags & bit)
        if not source and p.compressed:
            source = _regexp_source_from_trusted_space(p, proc_layer, addr, flags)
        if source:
            return f"/{source}/{letters}"
        return f"/<source in trusted space>/{letters}"
    except Exception as exc:
        vollog.debug(f"RegExp read failed at {hex(addr)}: {exc}")
        return None


#: ECMAScript's own limit on a time value, in milliseconds either side of the
#: epoch; anything outside it is not a JSDate's value at all.
DATE_MAX_ABS_MS = 8.64e15


def _days_to_civil(days: int) -> Tuple[int, int, int]:
    """(year, month, day) of a day count from 1970-01-01, proleptic Gregorian
    (H. Hinnant's civil_from_days), for any year."""
    days += 719468
    era = days // 146097  # Python's // floors, as the C original's adjustment does
    doe = days - era * 146097
    yoe = (doe - doe // 1460 + doe // 36524 - doe // 146096) // 365
    year = yoe + era * 400
    doy = doe - (365 * yoe + yoe // 4 - yoe // 100)
    mp = (5 * doy + 2) // 153
    day = doy - (153 * mp + 2) // 5 + 1
    month = mp + 3 if mp < 10 else mp - 9
    return (year + (month <= 2), month, day)


def _format_extended_date_ms(ms: float) -> str:
    """ECMAScript's expanded-year form, as Date.prototype.toISOString gives
    it: a sign and six digits."""
    ms = int(ms)
    days, rest = divmod(ms, 86400000)
    year, month, day = _days_to_civil(days)
    hours, rest = divmod(rest, 3600000)
    minutes, rest = divmod(rest, 60000)
    seconds, millis = divmod(rest, 1000)
    # Years 0 to 9999 in four digits, the others signed in six.
    lead = f"{year:04d}" if 0 <= year <= 9999 else f"{'-' if year < 0 else '+'}{abs(year):06d}"
    return (
        f"{lead}-{month:02d}-{day:02d}T"
        f"{hours:02d}:{minutes:02d}:{seconds:02d}.{millis:03d}Z"
    )


def _format_date_ms(ms: float) -> Optional[str]:
    """ISO-8601 for a time value, "Invalid Date" for NaN, None if impossible."""
    if ms != ms:  # NaN: V8's own "invalid date"
        return "Invalid Date"
    if abs(ms) > DATE_MAX_ABS_MS:
        return None
    # Not utcfromtimestamp: it rejects negative values on Windows hosts and is
    # deprecated.  Python's dates end at the years 1 and 9999, ECMAScript's at
    # about 271821 BC and AD 275760: `new Date(8.64e15)`, the usual "never
    # expires", printed no value (S8-24).  Outside Python's range the year is
    # counted here, as ECMAScript writes it (+275760, -000001).
    try:
        when = datetime(1970, 1, 1) + timedelta(milliseconds=ms)
        return when.isoformat(timespec="milliseconds") + "Z"
    except OverflowError:
        return _format_extended_date_ms(ms)


def _inline_date_is_plausible(bits: int, ms: float) -> bool:
    """Could these eight bytes be a JSDate's inline float64 ``value``?

    A tagged pointer read as a double is a denormal (its top twelve bits are
    zero), which is exactly how every Date on a tagged-value build rendered as
    1970.  A real time value is an integer -- V8 stores it through TimeClip --
    and NaN is the one non-integer V8 writes.
    """
    if ms != ms:
        return True
    exponent = (bits >> 52) & 0x7FF
    if exponent == 0:
        return bits == 0  # +0.0 is the epoch; a denormal is a pointer
    return ms == int(ms) and abs(ms) <= DATE_MAX_ABS_MS


def read_date(profile, proc_layer, addr):
    """The timestamp a JSDate holds, as ISO-8601, or ``None``.

    ``value`` sits right after the JSObject header, but what it *is* changed:
    on V8 8.4 and 12.4 it is a tagged Number -- a Smi, or a pointer to a
    HeapNumber (``%DebugPrint`` on Node 14 and Node 22 both show ``value:
    <HeapNumber ...>``); V8 13.7 and 15.1 store the float64 inline.  Reading
    the pointer as a double gave a denormal, so every Date on a Node image was
    1970 or "Invalid Date".  So the slot is interpreted by what it holds: a
    pointer to a HeapNumber settles it as tagged, and the inline form is only
    accepted when the eight bytes could not be a pointer.  Either finding is
    latched on the ABI as ``date_value_is_tagged``.

    A date in a recovered object is a timeline entry -- when a payload was
    fetched, when a token expires -- so it is worth more as a date than as
    the eight bytes it was rendered as.
    """
    p = profile
    abi = p.abi
    slot = addr + 3 * p.tagged_size
    try:
        raw = p.read_raw_tagged(proc_layer, slot)
        if raw is None:
            return None
        if not p.is_smi(raw):
            obj = p.to_object_address(raw, slot)
            if obj and proc_layer.is_valid(obj, p.tagged_size + 8):
                map_addr = p.read_pointer(proc_layer, obj)
                if map_addr and proc_layer.is_valid(
                    map_addr + p.map_instance_type_off, 2
                ):
                    it = p.read_uint16(proc_layer, map_addr + p.map_instance_type_off)
                    _confirm_number_types(p, proc_layer, map_addr, it)
                    if abi.is_heap_number(it):
                        ms = read_heap_number(p, proc_layer, obj)
                        if ms is not None:
                            abi.date_value_is_tagged = True
                            return _format_date_ms(ms)
        if abi.date_value_is_tagged is not True:
            bits = struct.unpack("<Q", proc_layer.read(slot, 8, pad=True))[0]
            ms = struct.unpack("<d", struct.pack("<Q", bits))[0]
            if _inline_date_is_plausible(bits, ms):
                if abi.date_value_is_tagged is None and bits:
                    abi.date_value_is_tagged = False
                return _format_date_ms(ms)
        # A Smi (a date within 2^30 ms of the epoch) is only read as one once a
        # HeapNumber has shown the build stores tagged values: the low word of
        # an inline float is Smi-shaped half the time.
        if p.is_smi(raw) and abi.date_value_is_tagged is True:
            return _format_date_ms(float(p.smi_value(raw)))
        return None
    except Exception as exc:
        vollog.debug(f"Date read failed at {hex(addr)}: {exc}")
        return None


#: Entries a JS Map or Set will be walked for before the rest is summarised.
#: A malware config holds tens; a cache can hold millions, and reading one of
#: those into a table cell helps nobody.
COLLECTION_MAX_ENTRIES = 256
#: Entries of them a value cell shows; V8ExtractObjects --address lists all.
COLLECTION_SHOWN_ENTRIES = 8
#: The built-ins that keep their entries in a hash table of their own.
_COLLECTION_NAMES = frozenset({"Map", "Set", "WeakMap", "WeakSet"})


def _collection_not_captured(profile, proc_layer, addr) -> bool:
    """Are the entries of the Map, Set, WeakMap or WeakSet at ``addr`` on a
    page that is not in the image: the word that points at its table, or the
    table's three counts?  739 of the 13,207 collections of the VS Code
    window were listed as {}, like an empty object (P9-16)."""
    p = profile
    t = p.tagged_size
    at = addr + 3 * t
    if not proc_layer.is_valid(at, t):
        return page_not_captured(proc_layer, at)
    table = p.read_pointer(proc_layer, at)
    return bool(table) and any(
        page_not_captured(proc_layer, word)
        for word in (table, table + p.array_data_off + 3 * t - 1)
    )


def read_collection(profile, proc_layer, addr, is_map):
    """Decode a JS Map or Set into its entries, or ``None``.

    Both are a thin JSObject wrapper around an OrderedHashTable held in the
    first slot after the header.  That table is a FixedArray laid out as
    ``[element count][deleted count][bucket count][bucket heads...][entries...]``
    -- three Smis, then one slot per bucket, then the data table.  A Map entry
    is (key, value, chain) and a Set entry is (key, chain), so the stride
    differs by one but nothing else does.  Deleted entries hold the_hole and
    are skipped, which is also the check that tells a real table from three
    coincidental Smis.

    Layout confirmed identical in V8 13.7 and 15.1 (ordered-hash-table.h), and
    against Node 14 and 22 live.
    """
    p = profile
    t = p.tagged_size
    try:
        table = p.read_pointer(proc_layer, addr + 3 * t)
        if not table or not proc_layer.is_valid(table, 4 * t):
            return None
        counts = []
        for i in range(3):
            raw = p.read_raw_tagged(proc_layer, table + p.array_data_off + i * t)
            if raw is None or not p.is_smi(raw):
                return None
            counts.append(p.smi_value(raw))
        n_elements, n_deleted, n_buckets = counts
        if n_elements < 0 or n_deleted < 0 or n_buckets <= 0:
            return None
        if n_buckets > (1 << 24) or n_elements > (1 << 24):
            return None
        # kLoadFactor is 2 in every version checked.
        used = n_elements + n_deleted
        if used > n_buckets * 2:
            return None
        stride = 3 if is_map else 2
        data = table + p.array_data_off + (3 + n_buckets) * t
        entries = []
        truncated = False
        for i in range(used):
            if len(entries) >= COLLECTION_MAX_ENTRIES:
                truncated = True
                break
            slot = data + i * stride * t
            if not proc_layer.is_valid(slot, stride * t):
                break
            key = _describe_slot_value(p, proc_layer, slot)
            if key is _THE_HOLE:
                continue  # a deleted entry
            if key is None:
                # Printed as the word None before (P4-26).
                key = _undecoded_slot_text(p, proc_layer, slot)
            if is_map:
                value = _describe_slot_value(p, proc_layer, slot + t)
                if value is None:
                    value = _undecoded_slot_text(p, proc_layer, slot + t)
                entries.append((key, None if value is _THE_HOLE else value))
            else:
                entries.append((key, None))
        return {
            "size": n_elements,
            "entries": entries,
            "truncated": truncated or n_elements > len(entries),
        }
    except Exception as exc:
        vollog.debug(f"Collection read failed at {hex(addr)}: {exc}")
        return None


def read_weak_collection(profile, proc_layer, addr, is_map):
    """Decode a JS WeakMap or WeakSet into its entries, or ``None``.

    These are not OrderedHashTables.  ``JSWeakCollection.table`` is an
    **EphemeronHashTable**: ``[element count][deleted count][capacity]`` and
    then ``capacity`` entries of ``(key, value)`` with no bucket heads and no
    chain slot -- a WeakSet is the same table with ``true`` for every value.
    Walking one as an OrderedHashTable skipped ``capacity`` slots as bucket
    heads and used a stride of three for a map, so the "entries" it reported
    were misaligned pairs of unrelated words.

    An empty entry's key is ``undefined`` and a deleted entry's is the hole;
    both are skipped.  Layout from hash-table.h (``kPrefixStartIndex = 3``,
    ``ObjectHashTableShapeBase::kEntrySize = 2``), the same in V8 8.4 through
    15.1.
    """
    p = profile
    t = p.tagged_size
    try:
        table = p.read_pointer(proc_layer, addr + 3 * t)
        if not table or not proc_layer.is_valid(table, 4 * t):
            return None
        counts = []
        for i in range(3):
            raw = p.read_raw_tagged(proc_layer, table + p.array_data_off + i * t)
            if raw is None or not p.is_smi(raw):
                return None
            counts.append(p.smi_value(raw))
        n_elements, n_deleted, capacity = counts
        if n_elements < 0 or n_deleted < 0 or capacity <= 0:
            return None
        # Capacity is a power of two, and the live and deleted entries fit.
        if capacity & (capacity - 1) or capacity > (1 << 24):
            return None
        if n_elements + n_deleted > capacity:
            return None
        data = table + p.array_data_off + 3 * t
        entries = []
        truncated = False
        for i in range(capacity):
            if len(entries) >= n_elements:
                break
            if len(entries) >= COLLECTION_MAX_ENTRIES:
                truncated = True
                break
            slot = data + i * 2 * t
            if not proc_layer.is_valid(slot, 2 * t):
                break
            key = _describe_slot_value(p, proc_layer, slot)
            if key is None or key is _THE_HOLE or key == "undefined":
                continue  # empty or deleted
            if is_map:
                value = _describe_slot_value(p, proc_layer, slot + t)
                if value is None:
                    # As read_collection says it (P4-26): it printed `None`
                    # (S8-24).
                    value = _undecoded_slot_text(p, proc_layer, slot + t)
                entries.append((key, None if value is _THE_HOLE else value))
            else:
                entries.append((key, None))
        return {
            "size": n_elements,
            "entries": entries,
            "truncated": truncated or n_elements > len(entries),
        }
    except Exception as exc:
        vollog.debug(f"Weak collection read failed at {hex(addr)}: {exc}")
        return None


#: Distinguishes "this slot holds the_hole" from "this slot holds nothing we
#: could read", which mean different things when walking a hash table.
_THE_HOLE = object()


def describe_tagged(profile, proc_layer, raw, anchor, hide_absent: bool):
    """Render a raw tagged word: Smi -> int, String -> text, number types ->
    their value, oddballs by name, anything else ``<TypeName @ addr>``.

    The one renderer behind a property slot and a collection slot.  They
    were two near-copies with different check orders, and the difference
    that matters is only what to do with "nothing here": a property
    renderer hides ``undefined``/the hole (``hide_absent``) because they
    fill unused slots, while a Map or Set entry must show the hole as the
    deleted entry it is.  Unmapped pointers render as their hex when
    hiding absent values (an unreadable property is still a fact), and as
    None in a collection (where it is just a bucket we cannot read).
    """
    p = profile
    if raw is None:
        return None
    if p.is_smi(raw):
        return p.smi_value(raw)
    addr = p.to_object_address(raw, anchor)
    if not addr or not proc_layer.is_valid(addr, p.tagged_size):
        if addr and is_hole(p, proc_layer, addr):  # its own page is missing (P9-17)
            return None if hide_absent else _THE_HOLE
        return hex(addr) if hide_absent and addr else None
    map_addr = p.read_pointer(proc_layer, addr)
    if not map_addr:
        return hex(addr) if hide_absent else None
    mp = parse_map(map_addr, p, proc_layer)
    if mp is None or not mp.valid:
        return hex(addr) if hide_absent else None
    it = mp.instance_type
    _confirm_number_types(p, proc_layer, map_addr, it)
    if is_hole(p, proc_layer, addr, map_addr):
        return None if hide_absent else _THE_HOLE
    if p.abi.is_oddball(it):
        name = read_oddball_name(p, proc_layer, addr)
        if hide_absent:
            # `undefined` and `the_hole` mean "nothing here" -- they are
            # what fills unused slots -- so they stay hidden.  `true`,
            # `false` and `null` are values and must be reported as such.
            return None if (not name or name in _ABSENT_ODDBALLS) else name
        if name in ("the_hole", "hole", ""):
            return _THE_HOLE
        return name
    number = read_number(p, proc_layer, addr, it)
    if number is not None:
        return number
    if is_string(it):
        text = _coerce_text(getattr(V8String(addr, mp, proc_layer), "data", ""))
        # A key or value of a Map that was not read is no empty text (P9-04).
        return text or _unread_string_text(p, proc_layer, addr) or ""
    if map_addr in (getattr(p, "meta_map_addrs", None) or ()):
        # A Map as a slot's value: never a JavaScript value (X-03), and the
        # same words as describe_heap_value uses.
        return f"<V8Map @ {hex(addr)}> (an engine object, not a JavaScript value)"
    rich = _rich_value_text(p, proc_layer, addr, mp)
    if rich is not None:
        return rich
    return f"<{mp.type_name} @ {hex(addr)}>"


def _undecoded_slot_text(profile, proc_layer, slot) -> str:
    """What a collection slot holds when it could not be decoded: the
    address it points at, and whether that is in the image."""
    raw = profile.read_raw_tagged(proc_layer, slot)
    if raw is None:
        return "<not captured>"
    addr = profile.to_object_address(raw, slot)
    if not addr or not proc_layer.is_valid(addr, profile.tagged_size):
        return f"<not captured @ {hex(addr)}>"
    return f"<not decoded @ {hex(addr)}>"


def _describe_slot_value(profile, proc_layer, slot):
    """Render one tagged slot of a collection's data table."""
    raw = profile.read_raw_tagged(proc_layer, slot)
    return describe_tagged(profile, proc_layer, raw, slot, hide_absent=False)


def read_function_script_object(profile, proc_layer, sfi):
    """Resolve ``SFI.script`` to a real Script object, or 0.

    Native and builtin functions have no script, so the slot holds the
    ``undefined`` oddball.  Following it anyway lands inside the Oddball, whose
    second tagged field is its ``to_string`` -- which is how an unchecked read
    reports every builtin as being defined in a script called "undefined".
    """
    script = profile.read_pointer(proc_layer, sfi + profile.sfi_script_off)
    if not script or not proc_layer.is_valid(script, profile.tagged_size):
        return 0
    if is_oddball(profile, proc_layer, script):
        return 0
    # The oddball check alone let any object through: when the SFI layout
    # offsets were stale, the ScopeInfo or FeedbackMetadata one slot over
    # was taken for the Script.  A readable source slot that holds no String
    # is decisive; an unreadable one is not (the page may be missing).
    if _script_source_verdict(profile, proc_layer, script) is False:
        return 0
    return script


#: What ``SharedFunctionInfo.name_or_scope_info`` says about a function once
#: V8 has compiled it.  ``start``/``end`` are source positions (UTF-16 units)
#: or None when the scope carries none.
#: ``local_count``/``locals_at`` say where the context-local names block
#: sits so ``scope_locals`` can read it on demand; ``function_slot`` is the
#: context slot of the function's own name when it is context-allocated.
ScopeInfoView = collections.namedtuple(
    "ScopeInfoView",
    "address name inferred_name start end scope_type local_count locals_at function_slot "
    "module_variables",
    defaults=(0, 0, None, None),
)

#: ScopeType values whose ScopeInfo carries a source range on the layout
#: that keeps positions in the tail (V8's ``NeedsPositionInfo`` up to 12.x):
#: CLASS 0, EVAL 1, FUNCTION 2, MODULE 3, SCRIPT 4.  The low four bits of
#: ``flags``.  Later builds renumbered the enum (13.7: SCRIPT 0 ... FUNCTION
#: 4, MODULE 5; 15.1: FUNCTION 5) and give every scope a position pair, so
#: on the positions-first layout any value up to SCOPE_TYPE_MAX is accepted.
SCOPE_TYPES_WITH_POSITIONS = frozenset({0, 1, 2, 3, 4})
SCOPE_TYPE_MAX = 9  # SHADOW_REALM_SCOPE on 13.7 and 15.1
#: Most imports and exports one module scope is taken to declare
#: (``module_variable_count``); a larger number there is not that count.
SCOPE_INFO_MAX_MODULE_VARIABLES = 1 << 16
#: Upper bound on ``context_local_count``; anything larger is not a ScopeInfo.
SCOPE_INFO_MAX_LOCALS = 1 << 16
#: Tagged words examined after the locals block: the optional function name
#: pair, inferred name and outer scope around the two position slots.
SCOPE_INFO_TAIL_WORDS = 8
#: A source position beyond this is not one (256 M code units).
MAX_SOURCE_POSITION = 1 << 28
#: Decodes under one header form before the form is fixed for the process.
SCOPE_INFO_FORM_LATCH_VOTES = 3
#: ``SharedFunctionInfo.function_token_offset`` value meaning "not recorded".
FUNCTION_TOKEN_OUT_OF_RANGE = 0xFFFF

#: Per-process memo of ScopeInfo decodes (address -> ScopeInfoView or None)
#: and of what each SharedFunctionInfo's name slot holds.
_SCOPE_INFO_CACHE: Dict[int, Optional[ScopeInfoView]] = {}
_SFI_INFO_CACHE: Dict[int, Tuple[int, Optional[ScopeInfoView], int, str]] = {}
#: Cache sentinel: a ScopeInfo decode result can legitimately be None.
_NO_ENTRY = object()


def _tagged_kind(profile, proc_layer, addr):
    """Classify the tagged word at ``addr`` by what it points at.

    Returns ``("smi", value)``, ``("str", obj)``, ``("odd", obj)`` or
    ``("obj", obj)``; None when the word or its target is unreadable.  This is
    the whole vocabulary a ScopeInfo's variable part is written in, so its
    layout can be parsed by the *kinds* of its words without decoding the
    version-specific flag bits that say which optional fields are present.
    """
    p = profile
    raw = p.read_raw_tagged(proc_layer, addr)
    if raw is None:
        return None
    if p.is_smi(raw):
        return ("smi", p.smi_value(raw))
    obj = p.to_object_address(raw, addr)
    if not obj or not proc_layer.is_valid(obj, p.tagged_size):
        return None
    map_addr = p.read_pointer(proc_layer, obj)
    if not map_addr or not proc_layer.is_valid(map_addr + p.map_instance_type_off, 2):
        return None
    it = p.read_uint16(proc_layer, map_addr + p.map_instance_type_off)
    if p.abi.is_string(it):
        return ("str", obj)
    if p.abi.is_oddball(it):
        return ("odd", obj)
    return ("obj", obj)


def _name_kind(profile, proc_layer, addr):
    """``_tagged_kind`` for a word where a ScopeInfo keeps a variable's name,
    plus ``("missing", obj)`` for a pointer to a page that is not in the
    image.  A scope whose first or last name was paged out was dropped whole,
    with its function's name and range (S8-17); its other names are still
    there, and the missing one is printed ``<local N>``."""
    kind = _tagged_kind(profile, proc_layer, addr)
    if kind is not None:
        return kind
    raw = profile.read_raw_tagged(proc_layer, addr)
    if raw is None or profile.is_smi(raw):
        return None
    obj = profile.to_object_address(raw, addr)
    if obj and page_not_captured(proc_layer, obj):
        return ("missing", obj)
    return None


def _parse_scope_info_tail(tail):
    """Pick the function name, inferred name and positions out of the words
    that follow a ScopeInfo's locals block.

    The variable part ends ``[name, slot]? [inferred]? [start, end] [outer]?``
    where *name* is a String (or the Smi 0 for an anonymous function), *slot*
    a Smi, *inferred* a String or ``undefined`` and *outer* another ScopeInfo
    or the hole.  Four layouts are therefore possible.  Each is tried from the
    most specific down, and one is accepted only when its position pair is
    ordered, in range, and followed by something that is not a Smi -- which
    is what separates ``[name, slot, start, end]`` from ``[inferred, start,
    end]`` read one word off.  Returns ``(name_obj, inferred_obj, start,
    end, function_slot)`` or None; ``function_slot`` is the Smi after the
    name (the context slot holding the function's own name, or a stack slot
    when it is not context-allocated).
    """

    def smi(i):
        w = tail[i]
        return w[1] if w and w[0] == "smi" else None

    def is_smi(i):
        return smi(i) is not None

    def inferred_at(i):
        """The inferred-name slot: a String, or ``undefined`` for none.
        Returns (slot is well-formed, string object or 0).

        Only those two kinds count.  Accepting any non-Smi word let a script
        scope with no outer scope -- whose tail is nothing but ``[0, 0]`` --
        read the next object's map word as its inferred name and the Smis
        after that as its positions."""
        w = tail[i]
        if w is None or w[0] not in ("str", "odd"):
            return False, 0
        return True, (w[1] if w[0] == "str" else 0)

    def positions(i):
        # A default class constructor has an empty source range (start ==
        # end): its ScopeInfo was rejected and the class's instances went
        # nameless (F23).
        s, e = smi(i), smi(i + 1)
        if s is None or e is None or s < 0 or e < s or e > MAX_SOURCE_POSITION:
            return None
        if i + 2 < len(tail) and is_smi(i + 2):
            return None
        return s, e

    w0 = tail[0]
    if w0 is None:
        return None
    # A Smi ahead of the name pair is a receiver or saved-class slot -- V8
    # 8.4 writes one for a class constructor -- and the pair follows it
    # (F23).  A name pair is a String then a Smi; the anonymous form (Smi 0
    # then a Smi) is handled below, so this does not take it.
    if w0[0] == "smi" and tail[1] is not None and tail[1][0] == "str" and is_smi(2):
        parsed = _parse_scope_info_tail(tail[1:] + [None])
        if parsed is not None:
            return parsed
    # (name, inferred, positions, well-formed), most specific layout first.
    layouts = []
    if w0[0] == "str":
        if is_smi(1):
            ok, inferred = inferred_at(2)
            layouts.append((w0[1], inferred, positions(3), ok, smi(1)))
            layouts.append((w0[1], 0, positions(2), True, smi(1)))
        layouts.append((0, w0[1], positions(1), True, None))
    elif w0[0] == "odd":
        # `undefined` in the inferred-name slot.  Any other object here is
        # not a tail word at all -- most likely the object after this one --
        # and must not lend the two Smis behind it as positions.
        layouts.append((0, 0, positions(1), True, None))
    elif w0[0] == "smi":
        if w0[1] == 0 and is_smi(1):
            ok, inferred = inferred_at(2)
            layouts.append((0, inferred, positions(3), ok, smi(1)))
            layouts.append((0, 0, positions(2), True, smi(1)))
        layouts.append((0, 0, positions(0), True, None))
    for name_obj, inferred_obj, pos, well_formed, slot in layouts:
        if pos and well_formed:
            return name_obj, inferred_obj, pos[0], pos[1], slot
    return None


def _parse_scope_info_names(tail):
    """The function name and inferred name from a tail that carries no
    positions -- the 13.7+ layout, where they precede the locals.

    The tail is ``[saved_class]? [name, slot]? [inferred]? [outer]?``: a
    Smi then a String is a saved-class index before a name; a String (or
    the Smi 0 of an anonymous function) followed by a Smi slot is the name
    pair; a String or oddball after that -- or first -- is the inferred
    name.  Returns ``(name_obj, inferred_obj, function_slot)``.
    """

    def kind(i):
        w = tail[i] if i < len(tail) else None
        return w[0] if w else None

    i = 0
    if kind(0) == "smi" and (
        (tail[0][1] > 0 and kind(1) in ("str", "smi"))
        or (kind(1) == "str" and kind(2) == "smi")
    ):
        i = 1  # saved_class_variable_info or receiver_info ahead of the name
    name_obj = 0
    slot = None
    if kind(i) in ("str", "smi") and kind(i + 1) == "smi":
        if kind(i) == "str":
            name_obj = tail[i][1]
        elif tail[i][1] != 0:
            return 0, 0, None
        slot = tail[i + 1][1]
        i += 2
    inferred_obj = tail[i][1] if kind(i) == "str" else 0
    return name_obj, inferred_obj, slot


def _scope_info_flags(profile, proc_layer, at) -> Optional[Tuple[int, bool]]:
    """``ScopeInfo.flags`` at ``at``: ``(flags, read_raw)``, or None.

    Up to 12.x the field is ``SmiTagged<ScopeFlags>``; 13.7 and 15.1 declare
    it ``flags: ScopeFlags`` -- a plain uint32, followed by
    ``optional_padding`` when tagged values are 8 bytes, so every later
    field keeps its offset and only this word changes form.  Read as a Smi,
    a raw word whose low bit is set (V8 15's FUNCTION_SCOPE is 5) is not
    one, and the whole ScopeInfo was rejected: on Electron 45 (V8 15.6) no
    compiled function had a name, so V8Functions reported nothing
    (ScopeInfo of ``authenticateRequest``, flags word 0x6020f1e5).

    A word that cannot be a Smi -- low bit set, or, with 8-byte tagged
    values, anything in the low half where a Smi keeps zeros -- is read as
    the raw uint32 and is the evidence :func:`decode_scope_info` latches the
    raw form on.  A Smi-shaped word is ambiguous (an even raw value looks
    like one) and is read as a Smi until that latch.
    """
    p = profile
    raw = p.read_raw_tagged(proc_layer, at)
    if raw is None:
        return None
    could_be_smi = p.is_smi(raw) and (p.compressed or raw & 0xFFFFFFFF == 0)
    if could_be_smi and not p.abi.scope_info_flags_raw:
        return p.smi_value(raw), False
    if not could_be_smi and p.abi.scope_info_positions_first is False:
        # Positions in the tail: 12.x or earlier, whose flags are a Smi.
        return None
    return raw & 0xFFFFFFFF, True


def _decode_scope_info_form(profile, proc_layer, addr, header_words, positions_first=False):
    """Decode a ScopeInfo whose ``flags`` sits ``header_words`` tagged words in.

    Layout (scope-info.tq): ``flags``, ``parameter_count``,
    ``context_local_count``, then that many local names (or one hash table
    once V8 stopped inlining them), that many local infos, and the tail that
    ``_parse_scope_info_tail`` reads.  Every step is checked, so an object
    that is not a ScopeInfo -- a Code object, a FixedArray -- falls out early.

    ``positions_first`` is the 13.7+ layout, where ``position_info`` comes
    straight after the counts, ahead of the locals, and the tail holds only
    the names.  On those builds a compiled function with context locals
    decoded as None under the tail layout, because the first "local name"
    read was the start position.
    """
    p = profile
    t = p.tagged_size
    flags_word = _scope_info_flags(p, proc_layer, addr + header_words * t)
    if flags_word is None or (flags_word[1] and header_words != 1):
        # The raw form is 13.7+, which has the one-word header only.
        return None
    counts = [
        _tagged_kind(p, proc_layer, addr + (header_words + i) * t) for i in (1, 2)
    ]
    if any(w is None or w[0] != "smi" for w in counts):
        return None
    flags = flags_word[0]
    param_count, local_count = (w[1] for w in counts)
    if flags < 0 or not 0 <= param_count <= 0xFFFF:
        return None
    if not 0 <= local_count <= SCOPE_INFO_MAX_LOCALS:
        return None
    if header_words == 2:
        length = _tagged_kind(p, proc_layer, addr + t)
        if length is None or length[0] != "smi" or length[1] < 3:
            return None
    scope_type = flags & 0xF
    if positions_first:
        if scope_type > SCOPE_TYPE_MAX:
            return None
    elif scope_type not in SCOPE_TYPES_WITH_POSITIONS:
        return None

    pos = addr + (header_words + 3) * t
    start = end = None
    if positions_first:
        s, e = (_tagged_kind(p, proc_layer, pos + i * t) for i in range(2))
        if s is None or e is None or s[0] != "smi" or e[0] != "smi":
            return None
        start, end = s[1], e[1]
        # An empty range is a default class constructor's (F23: fixed for
        # the tail form, and still rejected here, so on V8 15.6 a class with
        # a private field named its instances JSObject -- S10's K011).
        if start < 0 or end < start or end > MAX_SOURCE_POSITION:
            return None
        pos += 2 * t
    locals_at = 0
    module_variables = None
    if local_count:
        first = _name_kind(p, proc_layer, pos)
        if first is None:
            return None
        if first[0] == "smi":
            # A module scope: ``module_variable_count`` stands here, between
            # the counts (and the positions, where they come first) and the
            # local names -- scope-info.tq from V8 12.4 on (Node 22 to 26,
            # Electron, Chrome).  A number in the place of the first name
            # used to end the decode, so no variable of an ES module's scope
            # was listed and a function whose own scope is the module's had
            # no row at all (S7-14: 27 scopes and 144 variables on Node-RED,
            # 23,074 variables in VS Code's editor window).  It is taken for
            # that count only when a name, or the table of names, follows.
            following = _name_kind(p, proc_layer, pos + t)
            if (
                following is None
                or following[0] not in ("str", "obj", "missing")
                or not 0 <= first[1] <= SCOPE_INFO_MAX_MODULE_VARIABLES
            ):
                return None
            module_variables = first[1]
            pos += t
            first = following
        locals_at = pos
        if first[0] in ("str", "missing"):
            last = _name_kind(p, proc_layer, pos + (local_count - 1) * t)
            if last is None or last[0] not in ("str", "missing"):
                return None
            pos += local_count * t
        elif first[0] == "obj":  # NameToIndexHashTable replaces inline names
            pos += t
        else:
            return None
        for k in (0, local_count - 1):
            info = _tagged_kind(p, proc_layer, pos + k * t)
            if info is None or info[0] != "smi":
                return None
        pos += local_count * t

    tail = [
        _tagged_kind(p, proc_layer, pos + i * t) for i in range(SCOPE_INFO_TAIL_WORDS)
    ]
    if positions_first:
        name_obj, inferred_obj, slot = _parse_scope_info_names(tail)
    else:
        parsed = _parse_scope_info_tail(tail)
        if parsed is None:
            return None
        name_obj, inferred_obj, start, end, slot = parsed
    name = _read_seq_name(p, proc_layer, name_obj).strip() if name_obj else ""
    inferred = _read_seq_name(p, proc_layer, inferred_obj).strip() if inferred_obj else ""
    # The function's own name has a context slot only when the Smi is a
    # slot a context of this scope could hold; a stack slot or "none" is
    # -1 or lower.
    function_slot = (
        slot
        if slot is not None and 0 <= slot <= local_count + CONTEXT_EXTENDED_SLOTS
        else None
    )
    return ScopeInfoView(
        addr, name, inferred, start, end, scope_type, local_count, locals_at, function_slot,
        module_variables,
    )


def decode_scope_info(profile, proc_layer, addr):
    """Decode the ScopeInfo at ``addr``, or None if it is not one.

    A compiled function's SharedFunctionInfo no longer holds its name: V8
    replaces ``name_or_scope_info`` with the ScopeInfo, and the name and the
    source range both live in there.  On a Node 22 image that is 64% of all
    functions, so a reader that only recognises a String in that slot never
    sees them.

    The header is one tagged word (the map) before ``flags`` since V8 9, and
    two (map, FixedArray length) on 8.x; both are tried until one form has
    decoded enough objects to be fixed for the process.  Where the position
    pair sits moved too -- in the tail up to 12.x, ahead of the locals from
    13.7 -- and that placement is latched the same way.  While it is still
    open both placements are decoded, and a vote is cast only when they
    disagree in a way that tells them apart (one fails, or only one finds
    a name): a scope with no locals and no name reads the same under both.
    """
    cached = _SCOPE_INFO_CACHE.get(addr, _NO_ENTRY)
    if cached is not _NO_ENTRY:
        return cached
    abi = profile.abi
    header_forms = (
        (abi.scope_info_header_words,) if abi.scope_info_header_words else (1, 2)
    )
    view = None
    for header_words in header_forms:
        if abi.scope_info_positions_first is None and header_words == 1:
            tail_view = _decode_scope_info_form(profile, proc_layer, addr, 1)
            first_view = _decode_scope_info_form(
                profile, proc_layer, addr, 1, positions_first=True
            )
            if tail_view is None and first_view is None:
                continue
            placement = None
            if tail_view is None or first_view is None:
                placement = first_view is not None
            elif bool(first_view.name) != bool(tail_view.name):
                placement = bool(first_view.name)
            if placement is None:
                # Both read the same way: the layout table's placement, when
                # the analyst gave one, else the tail.  Not a vote.
                hinted = (getattr(abi, "table_hints", None) or {}).get(
                    "scope_info_positions_first"
                )
                view = first_view if hinted else tail_view
            else:
                view = first_view if placement else tail_view
            if placement is not None:
                votes = abi.scope_info_placement_votes
                votes[placement] = votes.get(placement, 0) + 1
                if votes[placement] >= SCOPE_INFO_FORM_LATCH_VOTES:
                    abi.scope_info_positions_first = placement
                    vollog.info(
                        "V8 ABI: ScopeInfo positions "
                        f"{'before the locals' if placement else 'in the tail'}"
                    )
                    _layout_latched("ScopeInfo position placement latched")
        else:
            view = _decode_scope_info_form(
                profile,
                proc_layer,
                addr,
                header_words,
                positions_first=header_words == 1 and bool(abi.scope_info_positions_first),
            )
            if view is None:
                continue
        if abi.scope_info_flags_raw is None and header_words == 1:
            flags_word = _scope_info_flags(profile, proc_layer, addr + profile.tagged_size)
            if flags_word is not None and flags_word[1]:
                votes = abi.scope_info_flags_votes
                votes[True] = votes.get(True, 0) + 1
                if votes[True] >= SCOPE_INFO_FORM_LATCH_VOTES:
                    abi.scope_info_flags_raw = True
                    vollog.info(
                        "V8 ABI: ScopeInfo flags are a raw uint32 "
                        f"({votes[True]} ScopeInfos with a non-Smi flags word)"
                    )
                    _layout_latched("ScopeInfo flags form latched")
        if not abi.scope_info_header_words:
            votes = abi.scope_info_form_votes
            votes[header_words] = votes.get(header_words, 0) + 1
            if votes[header_words] >= SCOPE_INFO_FORM_LATCH_VOTES:
                abi.scope_info_header_words = header_words
                vollog.info(
                    f"V8 ABI: ScopeInfo flags at tagged word {header_words} "
                    f"({'FixedArray-derived' if header_words == 2 else 'HeapObject'} layout)"
                )
                _layout_latched("ScopeInfo header form latched")
        break
    _SCOPE_INFO_CACHE[addr] = view
    return view


def _script_source_verdict(profile, proc_layer, script) -> Optional[bool]:
    """Does ``script``'s ``source`` slot hold a String?

    True when it does, False when the slot is readable and holds something
    else (a Smi, an oddball, another object), None when it cannot be read --
    which says nothing either way.
    """
    p = profile
    if not script or not proc_layer.is_valid(script, p.tagged_size):
        return None
    source = _tagged_kind(p, proc_layer, script + p.script_source_off)
    if source is None:
        return None
    return source[0] == "str"


def _looks_like_script(profile, proc_layer, script):
    """True if ``script`` is a Script: a heap object whose ``source`` is a String."""
    if is_oddball(profile, proc_layer, script):
        return False
    return _script_source_verdict(profile, proc_layer, script) is True


def _vote(votes, current, candidate):
    """Record one confirmation of ``candidate``; return the offset that now leads.

    Ties keep ``current``, so the first confirmation of an alternative moves
    an unconfirmed default, while an established majority is not moved by a
    stray hit.
    """
    votes[candidate] = votes.get(candidate, 0) + 1
    leader, best = current, votes.get(current, 0)
    for offset, count in votes.items():
        if count > best:
            leader, best = offset, count
    return leader


def _layout_latched(what: str) -> None:
    """A layout vote has just moved; forget the decisions made before it.

    Both caches are keyed by address alone, so an SFI read while the name
    offset was still the default -- and cached as nameless because its
    String sat at the other offset and was not identifier-shaped -- stayed
    nameless after the vote moved the offset to where its name was.  A
    latch flips once per process, so dropping the caches then is cheap.
    """
    dropped = len(_SFI_INFO_CACHE) + len(_SCOPE_INFO_CACHE)
    _SFI_INFO_CACHE.clear()
    _SCOPE_INFO_CACHE.clear()
    if dropped:
        vollog.debug(
            f"V8 ABI: {what}; {dropped} cached SFI/ScopeInfo decision(s) dropped "
            f"so they are re-read under the new layout"
        )


def _sfi_name_info(profile, proc_layer, sfi):
    """What ``SFI.name_or_scope_info`` holds:
    ``(name_obj, scope_view, offset, name_text)``.

    ``name_text`` is the function's name as decoded while deciding -- from
    the String, or from the ScopeInfo's own or inferred name -- so callers
    do not decode it a second time.

    The field holds the function's name String until the function is
    compiled, and its ScopeInfo afterwards; ``name_obj`` is the former,
    ``scope_view`` the decoded latter, and at most one is set.

    Which slot it is also moved: V8 inserted ``trusted_function_data`` ahead
    of it, pushing the name from the second tagged field to the third and the
    script from the fourth to the fifth.  Reading the old offset on a newer
    build lands on the function data, which is neither a String nor a
    ScopeInfo, so both offsets are tried.  A String counts as evidence for an
    offset when it is identifier-shaped; a ScopeInfo only when the script slot
    that goes with the same offset holds a real Script, since a ScopeInfo
    also sits one field later (``outer_scope_info``) on the older layout.
    Evidence is tallied per offset and the majority wins -- see ``_vote``.
    """
    cached = _SFI_INFO_CACHE.get(sfi)
    if cached is not None:
        return cached
    p, abi = profile, profile.abi
    t = p.tagged_size
    candidates = [abi.sfi_name_off] + [
        off for off in (2 * t, 3 * t) if off != abi.sfi_name_off
    ]
    result = (0, None, abi.sfi_name_off, "")
    for offset in candidates:
        kind = _tagged_kind(p, proc_layer, sfi + offset)
        if kind is None or kind[0] in ("smi", "odd"):
            continue
        view = None
        name_obj = 0
        name_text = ""
        if kind[0] == "str":
            name_obj = kind[1]
            name_text = _read_seq_name(p, proc_layer, name_obj)
            text = name_text.strip()
            decisive = bool(text) and not validate_string(text)
            evidence = text
        else:
            view = decode_scope_info(p, proc_layer, kind[1])
            if view is None:
                continue
            script = p.read_pointer(proc_layer, sfi + offset + 2 * t)
            decisive = _looks_like_script(p, proc_layer, script)
            if not decisive:
                continue
            note_function_scope_type(abi, view.scope_type)
            name_text = view.name or view.inferred_name or ""
            evidence = name_text or f"scope@{hex(view.address)}"
        if offset != abi.sfi_name_off and not decisive:
            # Only move on decisive evidence: an identifier-shaped name, not
            # merely "some String lives here".
            continue
        if decisive:
            leader = _vote(abi.sfi_layout_votes, abi.sfi_name_off, offset)
            if leader != abi.sfi_name_off:
                abi.sfi_name_off = leader
                # script follows the name by two tagged words in both layouts.
                abi.sfi_script_off = leader + 2 * t
                vollog.info(
                    f"V8 ABI: SharedFunctionInfo name at +{leader}, "
                    f"script at +{abi.sfi_script_off} (confirmed by {evidence!r})"
                )
                _layout_latched(f"SFI name offset moved to +{leader}")
        result = (name_obj, view, offset, name_text)
        break
    _SFI_INFO_CACHE[sfi] = result
    return result


def _sfi_name_string(profile, proc_layer, sfi):
    """``SFI.name_or_scope_info`` when it holds a String, else 0."""
    return _sfi_name_info(profile, proc_layer, sfi)[0]


def read_function_sfi(profile, proc_layer, func_addr, recursion_depth=0):
    """Resolve a JSFunction's SharedFunctionInfo address, or 0.

    The offset depends on whether the build enables leaptiering, which inserts a
    ``dispatch_handle`` ahead of the pointer.  Choosing wrong does not fail
    loudly -- it yields another pointer-shaped object -- and the presence of a
    plausible ``script`` slot is far too weak a test to tell the candidates
    apart: on a real image virtually every candidate offset has one.  What does
    discriminate is whether the SFI yields a readable, identifier-shaped
    function name, so candidates are scored on that.

    The winning offset is remembered on the profile and tried first afterwards,
    since it is a property of the build; it is still re-checked per function, so
    one unlucky sample cannot mislead the whole run.
    """
    p = profile
    # Tested at any depth: above 3 the target's map is checked from its raw
    # bit field rather than parsed, so the test costs no recursion; skipped
    # there, a bound function deep in a naming chain got an SFI (P3-20).
    if _bound_target(p, proc_layer, func_addr, recursion_depth):
        return 0  # a bound function has no SharedFunctionInfo (R-014)
    # Order matters because ties keep the earlier candidate: the leaptiering
    # slot is JSFunction.context on a build without leaptiering, and a Context
    # passes the weak "has a plausible script" test, so it used to win ties for
    # anonymous functions and resolve their script from the wrong object.
    candidates = [p.jsfunction_sfi_off_legacy, p.jsfunction_sfi_off]
    detected = getattr(p, "jsfunction_sfi_off_detected", 0)
    if detected:
        candidates = [detected] + [c for c in candidates if c != detected]

    best_sfi = best_off = 0
    best_score = 0
    for sfi_off in candidates:
        sfi = p.read_pointer(proc_layer, func_addr + sfi_off)
        if not sfi or not proc_layer.is_valid(sfi, p.tagged_size):
            continue

        score = 0
        name_obj, scope_view, _, name_text = _sfi_name_info(profile, proc_layer, sfi)
        if scope_view is not None:
            # A ScopeInfo whose companion slot holds a Script: only a real
            # SharedFunctionInfo has that shape.
            score = 3
        elif name_obj:
            text = name_text.strip()
            if is_oddball(p, proc_layer, name_obj):
                score = 1  # an oddball in the name slot, not a function's name
            elif text and not validate_string(text):
                score = 3  # readable and identifier-shaped: decisive
            elif text:
                score = 2
            else:
                score = 1
        elif read_function_script_object(p, proc_layer, sfi):
            score = 1  # weak; most wrong offsets have a plausible script too

        if score > best_score:
            best_sfi, best_score, best_off = sfi, score, sfi_off
        if score == 3:
            break

    if best_score == 3 and best_off:
        leader = _vote(p.abi.jsfunction_sfi_votes, detected, best_off)
        if leader != detected:
            p.jsfunction_sfi_off_detected = leader
            vollog.debug(f"JSFunction->SFI offset resolved to {leader}")
    return best_sfi


def _function_name_from_sfi(profile, proc_layer, sfi, recursion_depth=0):
    """Read a SharedFunctionInfo's function name, or ""."""
    if not sfi:
        return ""
    name_obj, scope_view, _, name = _sfi_name_info(profile, proc_layer, sfi)
    if scope_view is not None:
        # Compiled: the name moved into the ScopeInfo.  An anonymous function
        # has none there, but V8 usually inferred one from the assignment.
        return name
    if not name_obj:
        return ""
    # No name is an Oddball in the name slot, told by the object: a function
    # really named `null` or `undefined` (`{'null': function () {}}`) has a
    # String there, and was shown as anonymous while the test was on the
    # text (S7-05).
    return "" if is_oddball(profile, proc_layer, name_obj) else name


def read_function_name(profile, proc_layer, func_addr, recursion_depth=0):
    """Resolve a JSFunction's own name from its SharedFunctionInfo, or "";
    ``bound <target>`` for a bound function.

    The bound shape is checked first: a bound function has no
    SharedFunctionInfo, and the SFI search took its ``bound_this`` for one
    and returned the String in that object's first slot -- the value of a
    property -- as the function's name (R-014)."""
    bound = _bound_function_name(profile, proc_layer, func_addr, recursion_depth)
    if bound:
        return bound
    sfi = read_function_sfi(profile, proc_layer, func_addr, recursion_depth)
    return _function_name_from_sfi(profile, proc_layer, sfi, recursion_depth)


def _bound_target(profile, proc_layer, func_addr, recursion_depth=0) -> int:
    """The target of the JSBoundFunction at ``func_addr``, or 0 when the
    object does not have a bound function's shape (see below)."""
    p = profile
    t = p.tagged_size
    target = p.read_pointer(proc_layer, func_addr + 3 * t)
    if not target or not proc_layer.is_valid(target, t):
        return 0
    tmap = p.read_pointer(proc_layer, target)
    if not tmap:
        return 0
    if recursion_depth > 3:
        # Deep in a parse: the target's map is a map (its own map is a meta
        # map) whose bit field says callable, read without parsing it.
        if p.read_pointer(proc_layer, tmap) not in p.meta_map_addrs:
            return 0
        raw = p.read_raw_tagged(proc_layer, tmap + p.map_bit_field_off)
        if raw is None or not (raw >> p.abi.bf1_callable_shift) & 1:
            return 0
    else:
        mp = parse_map(tmap, p, proc_layer, recursion_depth + 1)
        if mp is None or not mp.valid or not getattr(mp, "is_callable", 0):
            return 0
    args = p.read_pointer(proc_layer, func_addr + 5 * t)
    if not args or not proc_layer.is_valid(args, 2 * t):
        return 0
    amap = p.read_pointer(proc_layer, args)
    if not amap or not proc_layer.is_valid(amap, p.map_int1_off + 4):
        return 0
    if (p.read_uint32(proc_layer, amap + p.map_int1_off) & 0xFF) != 0:
        return 0  # bound_arguments is a FixedArray: variable-size
    length = p.read_array_length(proc_layer, args)
    if length is None or not 0 <= length <= 0xFFFF:
        return 0
    return target


def _bound_function_name(profile, proc_layer, func_addr, recursion_depth=0) -> str:
    """``bound <target name>`` for the JSBoundFunction at ``func_addr``, else "".

    ``JSBoundFunction`` is the JSObject header, then ``bound_target_function``,
    ``bound_this`` and ``bound_arguments`` (js-function.tq) -- the same three
    words on 8.4 and 12.4: S10's ``s10Target.bind(null, 1)`` is ``[map,
    properties, elements, <JSFunction s10Target>, <null>, <FixedArray[1]>]``
    on both.  Its map is callable, so it reached the JSFunction readers, whose
    SFI slot holds the target function here; the name search scored the
    ``bound_this`` oddball as a SharedFunctionInfo and found no name, and the
    value rendered as a nameless function (F21).  The shape is checked -- a
    callable target and a FixedArray of arguments -- so an ordinary function,
    whose third word is its code or its SFI, is not read this way.
    """
    p = profile
    if recursion_depth > 3:
        return ""
    target = _bound_target(p, proc_layer, func_addr, recursion_depth)
    if not target:
        return ""
    inner = read_function_name(p, proc_layer, target, recursion_depth + 1)
    return f"bound {inner}".rstrip()


def _read_full_string(profile, proc_layer, addr, recursion_depth=0, require_complete=False):
    """Decode any V8 string at ``addr`` (any representation), or ``""``.

    :func:`_read_string_checked` also says whether the text is complete.

    ``recursion_depth`` is the budget of the parse that asked for this string.
    It has to be threaded through: this is reached from ``V8Map`` while that map
    is still being constructed, so it is not yet in ``_MAP_CACHE`` and cannot
    short-circuit a cycle.  Starting a fresh depth-0 parse here would discard
    the caller's budget and let a corrupt or self-referential image recurse
    until Python's own stack limit.
    """
    p = profile
    if not addr or not proc_layer.is_valid(addr, p.tagged_size):
        return ""
    map_addr = p.read_pointer(proc_layer, addr)
    if not map_addr:
        return ""
    # +1, not the caller's budget verbatim: parsing the string's map is a
    # descent into another heap object, and this is the return edge of the
    # cycle V8Map -> _parse_descriptors -> _read_string -> _read_full_string ->
    # parse_map -> V8Map.  Forwarding the budget unchanged left that cycle
    # unbounded, so a heap whose descriptor key pointed back at a map recursed
    # until CPython's stack gave out -- taking the whole Volatility process
    # down with "Fatal Python error: Cannot recover from stack overflow"
    # (observed on the pre-8.0 Electron heaps in monero.vmem, PIDs 5016/1228).
    smap = parse_map(map_addr, p, proc_layer, recursion_depth + 1)
    if not smap or not smap.valid or not is_string(smap.instance_type):
        return ""
    s = V8String(addr, smap, proc_layer)
    if require_complete and getattr(s, "data_truncated", False):
        return ""
    return _string_text(s)


def _read_string_checked(profile, proc_layer, addr) -> Tuple[str, bool, int]:
    """``(text, complete, declared length)`` of the string at ``addr``.

    ``complete`` is False when the decoder read less than the string's own
    length -- a page of it not in the image, a piece whose characters are
    missing -- or stopped at the preview limit.  ``_read_full_string`` keeps
    only the text, and a script whose third page was missing was reported
    with status ``ok``, the length of what was read and its hash (N07-01).
    """
    p = profile
    if not addr or not proc_layer.is_valid(addr, p.tagged_size):
        return "", False, 0
    map_addr = p.read_pointer(proc_layer, addr)
    smap = parse_map(map_addr, p, proc_layer, 1) if map_addr else None
    if not smap or not smap.valid or not is_string(smap.instance_type):
        return "", False, 0
    s = V8String(addr, smap, proc_layer)
    text = _string_text(s)
    declared = int(getattr(s, "length", 0) or 0)
    complete = bool(text) and not getattr(s, "data_truncated", False)
    return text, complete, declared


def _string_text(s) -> str:
    # An external string whose characters were not in the capture yields a
    # human-readable placeholder.  That is right for a preview but must never
    # be mistaken for a real name or source, so callers of this function get ""
    # instead.  When the characters *were* readable, the text is real, even
    # if it reads like a placeholder (P3-03).
    if getattr(s, "placeholder", False):
        return ""
    return _coerce_text(getattr(s, "data", ""))




def read_function_script(profile, proc_layer, func_addr, recursion_depth=0):
    """Resolve the source file/URL a JSFunction was defined in, or ""."""
    sfi = read_function_sfi(profile, proc_layer, func_addr)
    return _script_name_from_sfi(profile, proc_layer, sfi, recursion_depth)


def _script_name_from_sfi(profile, proc_layer, sfi, recursion_depth=0):
    """The name of the Script an SFI belongs to, or ""."""
    if not sfi:
        return ""
    script = read_function_script_object(profile, proc_layer, sfi)
    if not script:
        return ""
    name_obj = profile.read_pointer(proc_layer, script + profile.script_name_off)
    if not name_obj:
        return ""
    nmap = profile.read_pointer(proc_layer, name_obj)
    if nmap and is_string(
        profile.read_uint16(proc_layer, nmap + profile.map_instance_type_off)
    ):
        return _read_seq_name(profile, proc_layer, name_obj, recursion_depth)
    return ""


def read_function_source(profile, proc_layer, func_addr, recursion_depth=0):
    """Recover the JavaScript source of a function.

    Returns ``(text, kind)`` where *kind* is ``"function"`` when the function's
    own source range was recovered, ``"script"`` when only the whole containing
    script could be read, or ``""`` when nothing was found.

    The range comes from the ScopeInfo once the function is compiled (V8's
    ``SharedFunctionInfo::StartPosition`` reads it from there first), and
    from ``UncompiledData`` (``SFI.function_data``) for a function that never
    ran.  Both hold the *body* range, which starts after the name -- so
    ``function_token_offset`` is subtracted to bring the keyword and name back
    in, as V8 does for ``Function.prototype.toString``.  Because the
    UncompiledData instance type is Torque-assigned and drifts between V8
    versions, that candidate is accepted structurally: the two int32s must
    form a plausible range inside the script source.

    Functions with no script (natives and builtins) return ``("", "")``.
    """
    text, kind, _script = read_function_source_and_script(
        profile, proc_layer, func_addr, recursion_depth
    )
    return text, kind


def read_function_source_and_script(profile, proc_layer, func_addr, recursion_depth=0):
    """:func:`read_function_source`, plus the Script's address (or 0).

    The address is what tells two whole-script fallbacks apart: when only
    the containing script could be recovered, every function in it yields
    the same text, and the script -- not the function -- is the unit to
    report and to write out once.
    """
    sfi = read_function_sfi(profile, proc_layer, func_addr)
    return _source_and_script_from_sfi(profile, proc_layer, sfi)[:3]


#: What was recovered for a function: its text, ``kind`` ("function" for
#: its own range, "script" for the whole containing script, "" for
#: nothing), the Script's address, and the range in UTF-16 units (None
#: when only the script came back).
FunctionSource = collections.namedtuple(
    "FunctionSource", "text kind script start end"
)


def _source_and_script_from_sfi(profile, proc_layer, sfi) -> FunctionSource:
    """:func:`read_function_source_and_script` from an SFI already resolved,
    plus the source range.

    ``V8Functions`` resolves each function's SFI once and asks for the
    name, the source and the script from it; the per-function entry points
    above resolved it afresh for each, and the resolution is the expensive
    part (every candidate offset is scored by decoding a name).
    """
    p = profile
    if not sfi:
        return FunctionSource("", "", 0, None, None)

    script = read_function_script_object(p, proc_layer, sfi)
    if not script:
        return FunctionSource("", "", 0, None, None)
    units, complete, declared = _script_source(p, proc_layer, script)
    if units is None and not declared:
        return FunctionSource("", "", script, None, None)

    start = end = -1
    _, scope_view, _, _ = _sfi_name_info(p, proc_layer, sfi)
    if scope_view is not None and scope_view.start is not None:
        start, end = scope_view.start, scope_view.end
    else:
        fields = _uncompiled_fields(p, proc_layer, sfi)
        if fields:
            start = p.read_uint32(proc_layer, fields + p.uncompiled_start_off - p.tagged_size)
            end = p.read_uint32(proc_layer, fields + p.uncompiled_end_off - p.tagged_size)
    # Positions are UTF-16 code units, so the bound and the slice are taken
    # on the encoded units, not on a str: an astral character (emoji, CJK
    # extension) is one code point but two units, and every one of them
    # before `start` would otherwise shift the window.
    if units is not None and 0 <= start < end <= len(units) // 2:
        token_off = _function_token_offset(p, proc_layer, sfi)
        if 0 < token_off <= start and _token_offset_is_plausible(
            units, start, token_off
        ):
            start -= token_off
        text = units[2 * start : 2 * end].decode("utf-16-le", "replace")
        return FunctionSource(text, "function", script, start, end)
    if not complete:
        if 0 <= start < end <= declared:
            # The function's own range is known and lies in the part of the
            # script that is not in the image: no text, rather than the cut
            # script in its place (N07-01) -- but still a function with a
            # name, a script and a range, so it keeps its row (P3-23).  The
            # same when none of the script's text is in the image: the
            # functions of VS Code's extension host bundle (8,986
            # definitions, text external and not captured) had no row at all
            # (S7-23).
            return FunctionSource("", FUNCTION_SOURCE_NOT_CAPTURED, script, start, end)
        if units is None:
            return FunctionSource("", "", script, None, None)
        return FunctionSource(units.decode("utf-16-le", "replace"), "script (partial)", script, None, None)
    if units is None:
        return FunctionSource("", "", script, None, None)

    return FunctionSource(units.decode("utf-16-le", "replace"), "script", script, None, None)


def _class_range(profile, proc_layer, func_addr, mp, script_addr):
    """``FunctionSource`` of a class whose constructor is V8's default one,
    or None.

    Such a class has no range of its own in its SharedFunctionInfo, so it
    fell back to its script's single whole-script row: 22 classes on Node 24
    and 54 on Node-RED had no row of their own (S7-08).  V8 keeps the class's
    range for ``Function.prototype.toString`` under a private symbol on the
    class's function, as a ClassPositions record: a map, then the start and
    end as Smis.  Measured on Node-RED: SafeMap's record holds 12634 and
    12662, ``class SafeMap extends Map {}``, and the engine's snapshot puts
    the class at 12634.  The record's type number is not relied on: it is
    taken when both ends lie in the script and the text there is a class.
    """
    p = profile
    try:
        props = V8Object(func_addr, mp, proc_layer).data
        candidates = [
            v for k, v in (props or {}).items()
            if str(k).startswith("Symbol(") and type(v) is HeapRef and v
        ]
        if not candidates:
            return None
        units, _complete, _declared = _script_source(p, proc_layer, script_addr)
    except Exception as exc:
        vollog.debug(f"Class range of the function at {hex(func_addr)} not read: {exc}")
        return None
    if not units:
        return None
    for value in candidates:
        addr = value
        if not proc_layer.is_valid(addr, 3 * p.tagged_size):
            continue
        r1 = p.read_raw_tagged(proc_layer, addr + p.tagged_size)
        r2 = p.read_raw_tagged(proc_layer, addr + 2 * p.tagged_size)
        if r1 is None or r2 is None or not p.is_smi(r1) or not p.is_smi(r2):
            continue
        start, end = p.smi_value(r1), p.smi_value(r2)
        if not 0 <= start < end <= len(units) // 2:
            continue
        text = units[2 * start : 2 * end].decode("utf-16-le", "replace")
        if not re.match(r"class\b", text):
            continue
        return FunctionSource(text, "function", script_addr, start, end)
    return None


#: V8Functions' Kind for a function whose own source range lies in the part
#: of its script that is not in the image.
FUNCTION_SOURCE_NOT_CAPTURED = "function (source not captured)"


def function_dedup_key(fname, source, kind, addr, script_addr=0, start=None, end=None):
    """What makes one V8Functions row distinct from another.

    A function whose own range is known is keyed by its script and range:
    that is the definition, however many closures share it.  Otherwise a
    recovered body is keyed by its name and its full text.  A whole-script fallback is
    keyed by the *script*: when only the containing script could be read,
    every function in it yields the same text, and keying that by function
    name listed one row -- and wrote one copy of the whole bundle -- per
    distinct name.  With no source at all the address is the key, otherwise
    every same-named sourceless hit collapses into the first.
    """
    if kind.startswith("script") and script_addr:
        return ("script", script_addr)
    if script_addr and start is not None and end is not None and 0 <= start < end:
        # A function definition is its place in its script.  Keyed by name
        # and text, different functions with the same name and text -- the
        # toString of each NodeError class, the get/set pairs of a stream,
        # a package installed twice -- shared one row: 50 of 2,650
        # definitions on Node 24, 514 on Node-RED (S7-07).  The closures of
        # one function were already folded by their SFI.
        return ("definition", script_addr, start, end)
    if source:
        return (
            fname,
            len(source),
            hashlib.blake2b(source.encode("utf-8", "replace"), digest_size=16).hexdigest(),
        )
    return (fname, addr)


#: Script address -> the script's full source as UTF-16-LE bytes, or None
#: when the source is unreadable or not text.  Every function of a script
#: slices the same source, and a bundle is routinely megabytes.  Cleared by
#: :func:`reset_process_state`.
_SCRIPT_SOURCE_CACHE: Dict[int, Tuple[Optional[bytes], bool, int]] = {}


def _script_source_units(profile, proc_layer, script) -> Optional[bytes]:
    """The full source of ``script`` in UTF-16 code units, or None.

    Read without the display preview limit, as :func:`read_script` does: a
    function whose range lies past the first 64K characters of its bundle
    must not fall back to a truncated whole script.
    """
    return _script_source(profile, proc_layer, script)[0]


def _script_source(profile, proc_layer, script) -> Tuple[Optional[bytes], bool, int]:
    """``(units, complete, declared length)`` of a script's source; see
    :func:`_script_source_units`."""
    if script in _SCRIPT_SOURCE_CACHE:
        return _SCRIPT_SOURCE_CACHE[script]
    p = profile
    previous = get_string_preview_limit()
    try:
        set_string_preview_limit(STRING_HARD_MAX_CHARS)
        source, complete, declared = _read_string_checked(
            p, proc_layer, p.read_pointer(proc_layer, script + p.script_source_off)
        )
    finally:
        set_string_preview_limit(previous or None)
    # A wrong-guess pointer can still land on something that parses as a
    # string, so require the result to actually look like source text.
    units = None
    if source and _is_probably_text(source):
        units = source.encode("utf-16-le", "surrogatepass")
    elif source:
        # Read, but not text: a wrong guess, whose length means nothing.  The
        # declared length is kept only for a source with no characters in the
        # image, so its functions keep their ranges (S7-23).
        declared = 0
    _SCRIPT_SOURCE_CACHE[script] = (units, complete, declared)
    return _SCRIPT_SOURCE_CACHE[script]


def _uncompiled_fields(profile, proc_layer, sfi) -> int:
    """Where an UncompiledData's own fields (``inferred_name``, then the two
    int32 positions) start for ``sfi``, or 0.

    In the heap that is one tagged word in, after the map
    (:func:`_uncompiled_data`).  On a sandboxed build UncompiledData is an
    ExposedTrustedObject in trusted space: ``SFI.trusted_function_data``
    is a handle, resolved through the trusted pointer table, and the
    object's ``self_indirect_pointer`` precedes the fields.  Measured on
    Electron 45: ``some`` (SFI 0x37001136694, handle 0x544400) names
    0x6a1e010917b4 = [0x1fc9, 0x544400, empty string, 3753, 3882] inside a
    script of 8,832 units.  The inferred name must be a String or oddball,
    as on every layout.
    """
    p = profile
    if not p.external_pointers_are_handles:
        data = _uncompiled_data(p, proc_layer, sfi)
        return data + p.tagged_size if data else 0
    if not getattr(p, "trusted_pointer_table", 0):
        return 0
    handle = p.read_uint32(proc_layer, sfi + p.sfi_function_data_off)
    data = resolve_trusted_pointer(p, proc_layer, handle)
    if not data or not proc_layer.is_valid(data, 8 + 4 + 8):
        return 0
    fields = data + 8  # map, self_indirect_pointer
    inferred = _tagged_kind(p, proc_layer, fields)
    if inferred is None or inferred[0] not in ("str", "odd"):
        return 0
    return fields


def _uncompiled_data(profile, proc_layer, sfi) -> int:
    """The UncompiledData behind ``SFI.function_data``, or 0.

    A function that never ran keeps its source range in an UncompiledData
    (``inferred_name``, ``start_position``, ``end_position``) that the
    function_data slot points at.  The slot used to be followed on nothing
    more than "it points at mapped memory": on a sandboxed build it is a
    trusted-pointer table handle, not an address, and on any build a stale
    layout lands it on something else -- and a readable int32 pair taken
    from the wrong object is a wrong slice labelled "function".  So the
    slot is not read when external pointers are handles, and the target
    is accepted only if its first field is a String (or the oddball an
    unnamed function carries), as UncompiledData's is on every layout.
    """
    p = profile
    if p.external_pointers_are_handles:
        return 0
    data = p.read_pointer(proc_layer, sfi + p.sfi_function_data_off)
    if not data or not proc_layer.is_valid(data, p.uncompiled_end_off + 4):
        return 0
    inferred = _tagged_kind(p, proc_layer, data + p.tagged_size)
    if inferred is None or inferred[0] not in ("str", "odd"):
        return 0
    return data


def _function_token_offset(profile, proc_layer, sfi):
    """``SFI.function_token_offset``: how far the ``function`` keyword (or the
    method name) precedes the body's start position, or 0 if unknown.

    It is the third uint16 of the int block (``length``,
    ``formal_parameter_count``, ``function_token_offset``) that follows
    ``script`` on every layout -- shared-function-info.tq in 13.7 and 15.1
    as much as the 8.4 and 12.4 layouts measured on images -- so it is read
    relative to the detected script slot.  It used to be read only on the
    layout whose name slot is the second tagged word, which cost every
    13.x+ function the ``function name(`` prefix of its source.
    """
    p = profile
    offset = p.read_uint16(proc_layer, sfi + p.sfi_script_off + p.tagged_size + 4)
    return 0 if offset == FUNCTION_TOKEN_OUT_OF_RANGE else offset


#: What a function literal can start with, once ``function_token_offset``
#: has been backed out of the body position: the ``function`` keyword or
#: an ``async``/``get``/``set``/``static`` prefix (a letter), a method or
#: class-field name (letter, ``_``, ``$``, ``#``, a quote, ``[``), an arrow
#: function's parameter list ``(``, or a generator's ``*``.
_FUNCTION_TOKEN_STARTS = frozenset("(*[\"'#_$")


def _token_offset_is_plausible(units: bytes, start: int, token_off: int) -> bool:
    """Does backing ``start`` up by ``token_off`` land on something that can
    begin a function?  Guards against a stale int block being read on a
    layout where it sits elsewhere, which would slice from mid-word."""
    at = start - token_off
    if at < 0:
        return False
    ch = units[2 * at : 2 * at + 2].decode("utf-16-le", "replace")
    if not ch or not (ch.isalpha() or ch in _FUNCTION_TOKEN_STARTS):
        return False
    # ... and on a token boundary: the unit before it must not continue an
    # identifier, or the slice begins mid-word.
    if at == 0:
        return True
    before = units[2 * at - 2 : 2 * at].decode("utf-16-le", "replace")
    return not (before.isalnum() or before in "_$")


# ===========================================================================
# Closures: a function's context chain and the variables it captured
# ===========================================================================
#: ``Context::MIN_CONTEXT_SLOTS``: scope_info, previous.  A context with an
#: extension slot starts its locals one later.
CONTEXT_MIN_SLOTS = 2
CONTEXT_EXTENDED_SLOTS = 3
#: Longest ``previous`` chain followed before giving up (a cycle guard).
CONTEXT_MAX_DEPTH = 64
#: A context this long with no locals is a NativeContext (239 slots on
#: V8 8.4, 287 on 12.4); the walk stops there.
NATIVE_CONTEXT_MIN_LENGTH = 100
#: Longest context accepted at all; beyond this it is not a Context.
CONTEXT_MAX_LENGTH = 1 << 16

#: ``ScopeType`` by number on the oldest numbering (8.4, 12.4: FUNCTION 2).
SCOPE_TYPE_NAMES = {
    0: "class",
    1: "eval",
    2: "function",
    3: "module",
    4: "script",
    5: "catch",
    6: "block",
    7: "with",
}
#: Every numbering ``ScopeType`` has had, keyed by FUNCTION_SCOPE's number,
#: which is what tells them apart (scope-info.tq): 12.x and before start
#: CLASS, EVAL, FUNCTION; 13.7 put SCRIPT and REPL_MODE first (SCRIPT,
#: REPL_MODE, CLASS, EVAL, FUNCTION, MODULE, ...); 15.1 moved EVAL and
#: MODULE ahead of CLASS (..., EVAL, MODULE, CLASS, FUNCTION, CATCH, ...).
#: Labelling a 15.x scope from the first table called the module wrapper's
#: function scope (5) "catch".
SCOPE_TYPE_TABLES = {
    2: SCOPE_TYPE_NAMES,
    4: dict(enumerate((
        "script", "repl", "class", "eval", "function", "module",
        "catch", "block", "with", "shadow-realm",
    ))),
    5: dict(enumerate((
        "script", "repl", "eval", "module", "class", "function",
        "catch", "block", "with", "shadow-realm",
    ))),
}


def note_function_scope_type(abi, scope_type: int) -> None:
    """Count one SharedFunctionInfo's ScopeInfo towards FUNCTION_SCOPE's number.

    A compiled function's own ScopeInfo is a function scope, except for the
    few top-level scripts, evals and modules, so the scope type most of them
    carry is FUNCTION_SCOPE on this build -- and that one number says which
    numbering :data:`SCOPE_TYPE_TABLES` applies.  Only the numbers FUNCTION
    has had are counted, and once the position placement is latched only
    those of its era: positions in the tail mean 12.x or earlier, where 4
    is SCRIPT, not 13.7's FUNCTION.
    """
    placement = abi.scope_info_positions_first
    if placement is not None and (scope_type == 2) == placement:
        return
    if scope_type in SCOPE_TYPE_TABLES:
        abi.function_scope_type = _vote(
            abi.function_scope_type_votes, abi.function_scope_type, scope_type
        )


def _module_scope_note(scope, scope_name: str) -> str:
    """What a module scope's rows leave out, for the Scope cell.

    A module keeps the variables its inner functions use in its Context, and
    those are listed.  Its imports and exports are cells of the module record,
    not context slots, and are not read; the ScopeInfo says how many there
    are.  Saying so keeps the rows from reading as the whole module (S7-14).
    """
    if scope is None:
        return ""
    count = getattr(scope, "module_variables", None)
    if count:
        return f" ({count} imports and exports not listed)"
    if count is None and scope_name.split(" ")[0] == "module":
        return " (imports and exports not listed)"
    return ""


def scope_type_name(abi, scope_type: int) -> str:
    """The name of ``scope_type`` under this build's numbering; the oldest
    numbering until a function's ScopeInfo has shown which one it is."""
    table = SCOPE_TYPE_TABLES.get(abi.function_scope_type, SCOPE_TYPE_NAMES)
    return table.get(scope_type, f"type {scope_type}")


class ScopeLocals(NamedTuple):
    """The context-allocated variables a ScopeInfo declares.

    ``names`` in context-slot order; ``function_slot`` is the context slot
    holding the function's own name when it is context-allocated (recursive
    closures), else None.
    """

    names: Tuple[str, ...]
    function_slot: Optional[int]


def _names_from_index_table(profile, proc_layer, table, local_count) -> Tuple[str, ...]:
    """The local names a ``NameToIndexHashTable`` holds, in index order.

    Above ``kScopeInfoMaxInlinedLocalNamesSize`` (75 from V8 11.3) V8 keeps the names in a
    hash table instead of inline: FixedArray header, then the three counts,
    then ``capacity`` entries of ``(name, index)``.
    """
    p = profile
    t = p.tagged_size
    names: Dict[int, str] = {}
    try:
        base = table + p.array_data_off
        counts = [_tagged_kind(p, proc_layer, base + i * t) for i in range(3)]
        if any(w is None or w[0] != "smi" for w in counts):
            return ()
        nof, _deleted, capacity = (w[1] for w in counts)
        if not 0 <= nof <= local_count or not 0 < capacity <= SCOPE_INFO_MAX_LOCALS:
            return ()
        entries = base + 3 * t
        for i in range(capacity):
            key = _tagged_kind(p, proc_layer, entries + 2 * i * t)
            if key is None or key[0] != "str":
                continue
            index = _tagged_kind(p, proc_layer, entries + (2 * i + 1) * t)
            if index is None or index[0] != "smi" or not 0 <= index[1] < local_count:
                continue
            names[index[1]] = _read_seq_name(p, proc_layer, key[1])
    except Exception as exc:
        vollog.debug(f"NameToIndexHashTable at {hex(table)} not decoded: {exc}")
        return ()
    return tuple(names.get(i, f"<local {i}>") for i in range(local_count))


def scope_locals(profile, proc_layer, view) -> ScopeLocals:
    """The context locals of a decoded ScopeInfo, read on demand.

    ``decode_scope_info`` records where the locals block sits and how
    many entries it has; the names themselves are only read for the
    functions a caller actually asks about, since every ScopeInfo decode
    on the way to a function name would otherwise pay for them.
    """
    p = profile
    t = p.tagged_size
    count = getattr(view, "local_count", 0) or 0
    at = getattr(view, "locals_at", 0) or 0
    if not count or not at:
        return ScopeLocals((), view.function_slot if hasattr(view, "function_slot") else None)
    first = _name_kind(p, proc_layer, at)  # S8-17: a first name may be paged out
    if first is None:
        names: Tuple[str, ...] = ()
    elif first[0] == "obj":
        names = _names_from_index_table(p, proc_layer, first[1], count)
    else:
        out = []
        for i in range(count):
            w = _tagged_kind(p, proc_layer, at + i * t)
            out.append(_read_seq_name(p, proc_layer, w[1]) if w and w[0] == "str" else "")
        names = tuple(n or f"<local {i}>" for i, n in enumerate(out))
    return ScopeLocals(names, view.function_slot)


class ContextView(NamedTuple):
    """One Context on a chain: where it is, how long, what scope declared
    it, and where its locals start (``first_local``; ``None`` when the
    header could not be settled and ``CONTEXT_MIN_SLOTS`` was assumed)."""

    address: int
    length: int
    scope: Optional[ScopeInfoView]
    first_local: int
    header_certain: bool
    previous: int
    #: ``previous`` is a heap pointer whose target is not in the image: the
    #: chain ends here because the outer scope is missing, not because there
    #: is none.
    outer_not_captured: bool = False


def _looks_like_context(profile, proc_layer, addr) -> Optional[ContextView]:
    """Parse the Context at ``addr`` by shape, or None.

    A Context is a map word, a Smi length (it is not a FixedArrayBase, so
    the length stays a Smi even on 15.1), then ``length`` slots of which
    slot 0 decodes as a ScopeInfo and slot 1 is another Context or
    undefined.  The locals start at slot 2, or 3 when the scope has an
    extension slot; which one is settled from the ScopeInfo's own count:
    ``length - local_count`` must be 2 or 3, and 3 is the extension only
    when the function's own name is not the last slot (V8 allocates that
    one after every other local).
    """
    p = profile
    t = p.tagged_size
    if not addr or not proc_layer.is_valid(addr, 3 * t):
        return None
    map_addr = p.read_pointer(proc_layer, addr)
    mp = parse_map(map_addr, p, proc_layer, 1) if map_addr else None
    if mp is None or not mp.valid or is_string(mp.instance_type):
        return None
    length = _tagged_kind(p, proc_layer, addr + t)
    if length is None or length[0] != "smi" or not CONTEXT_MIN_SLOTS <= length[1] <= CONTEXT_MAX_LENGTH:
        return None
    length = length[1]
    slot0 = _tagged_kind(p, proc_layer, addr + 2 * t)
    if slot0 is None or slot0[0] != "obj":
        return None
    scope = decode_scope_info(p, proc_layer, slot0[1])
    if scope is None:
        return None
    prev = _tagged_kind(p, proc_layer, addr + 3 * t)
    outer_missing = False
    if prev is None:
        # Unreadable is not wrong: a heap pointer whose target is not in the
        # image still lets the Context's own variables be read.  Rejecting
        # the whole Context lost them (R-013); a Smi or a String in this
        # slot still says this is not a Context.
        raw_prev = p.read_raw_tagged(proc_layer, addr + 3 * t)
        if raw_prev is not None and p.is_smi(raw_prev):
            return None
        outer_missing = True
        previous = 0
    elif prev[0] == "smi" or prev[0] == "str":
        return None
    else:
        previous = prev[1] if prev[0] == "obj" else 0
    local_count = getattr(scope, "local_count", 0) or 0
    first = length - local_count
    certain = True
    if first == CONTEXT_MIN_SLOTS:
        pass
    elif first == CONTEXT_EXTENDED_SLOTS:
        fslot = getattr(scope, "function_slot", None)
        if fslot is not None and fslot == length - 1:
            first = CONTEXT_MIN_SLOTS  # the extra slot is the function name, at the end
    else:
        first, certain = CONTEXT_MIN_SLOTS, False
    return ContextView(addr, length, scope, first, certain, previous, outer_missing)


def read_function_context(profile, proc_layer, func_addr) -> Optional[ContextView]:
    """The Context a JSFunction closes over: the slot after its
    SharedFunctionInfo on every layout, checked by shape."""
    p = profile
    sfi_off = getattr(p, "jsfunction_sfi_off_detected", 0)
    candidates = [sfi_off] if sfi_off else [p.jsfunction_sfi_off_legacy, p.jsfunction_sfi_off]
    for off in candidates:
        ctx = p.read_pointer(proc_layer, func_addr + off + p.tagged_size)
        view = _looks_like_context(p, proc_layer, ctx) if ctx else None
        if view is not None:
            return view
    return None


def _is_native_context(view: ContextView) -> bool:
    local_count = getattr(view.scope, "local_count", 0) or 0
    return local_count == 0 and view.length > NATIVE_CONTEXT_MIN_LENGTH


def walk_context_chain(profile, proc_layer, view: ContextView, max_depth=CONTEXT_MAX_DEPTH):
    """Yield ``(depth, ContextView)`` from ``view`` outwards along
    ``previous``, stopping at a cycle, at ``undefined`` and at the native
    context (whose hundreds of slots are the builtins, not variables)."""
    seen = set()
    depth = 0
    current: Optional[ContextView] = view
    while current is not None and depth < max_depth:
        if current.address in seen or _is_native_context(current):
            return
        seen.add(current.address)
        yield depth, current
        depth += 1
        current = _looks_like_context(profile, proc_layer, current.previous) if current.previous else None


#: ``ContextCell`` (contexts.tq, V8 14 and later): map, ``tagged_value``,
#: ``dependent_code``, ``state`` (an int32, then padding when tagged values
#: are 8 bytes) and ``double_value`` (float64; its first four bytes are the
#: int32 of state kInt32).  40 bytes uncompressed, 24 compressed.
CONTEXT_CELL_CONST, CONTEXT_CELL_SMI, CONTEXT_CELL_INT32, CONTEXT_CELL_FLOAT64 = 0, 1, 2, 3


def read_context_cell(profile, proc_layer, addr, map_addr=0) -> Optional[Tuple[int, Any]]:
    """``(state, value)`` of the ContextCell at ``addr``, or None.

    From V8 14 a variable that may be reassigned -- every one of a script
    scope, and those of a function scope with at most two context
    variables -- is not kept in its context slot: the slot points at a
    ContextCell and the cell holds the value (``Context::Get`` in
    contexts.cc unwraps it by state).  The value is the tagged word for
    states kConst and kSmi, the raw int32 or float64 for kInt32 and
    kFloat64.  The cell was shown as ``<V8Internal_109 @ ...>`` instead of
    the counter or flag it holds (P5-01).  It is recognised by shape: an
    internal object of exactly the cell's size, a state of 0 to 3, its
    dependent code a heap object and, uncompressed, zero padding.
    """
    p = profile
    t = p.tagged_size
    try:
        if not addr or not proc_layer.is_valid(addr, 4 * t + 8):
            return None
        if not map_addr:
            map_addr = p.read_pointer(proc_layer, addr)
        if not map_addr or not proc_layer.is_valid(map_addr + p.map_bit_field3_off, 4):
            return None
        size_words = p.read_uint32(proc_layer, map_addr + p.map_int1_off) & 0xFF
        if size_words != (40 if t == 8 else 24) // t:
            return None
        it = p.read_uint16(proc_layer, map_addr + p.map_instance_type_off)
        abi = p.abi
        if (
            it >= JS_RECEIVER_TYPE_FLOOR or abi.is_string(it) or abi.is_symbol(it)
            or abi.is_oddball(it) or abi.is_heap_number(it) or abi.is_bigint(it)
            or (abi.map_type is not None and it == abi.map_type)
        ):
            return None
        bit_field = p.read_uint32(proc_layer, map_addr + p.map_bit_field_off) & 0xFF
        bit_field3 = p.read_uint32(proc_layer, map_addr + p.map_bit_field3_off)
        if (bit_field >> abi.bf1_callable_shift) & 1 or (bit_field3 >> V8Map.bit_field3_shift("is_dict")) & 1:
            return None  # a callable or dictionary-mode map: a JSProxy is 5 words too
        state = p.read_uint32(proc_layer, addr + 3 * t)
        if state > CONTEXT_CELL_FLOAT64:
            return None
        if t == 8 and p.read_uint32(proc_layer, addr + 3 * t + 4) != 0:
            return None
        dependent = p.read_raw_tagged(proc_layer, addr + 2 * t)
        if dependent is None or p.is_smi(dependent):
            return None
        if state in (CONTEXT_CELL_CONST, CONTEXT_CELL_SMI):
            raw = p.read_raw_tagged(proc_layer, addr + t)
            value = p.decode_value(raw, addr + t)
            if state == CONTEXT_CELL_SMI and (raw is None or not p.is_smi(raw)):
                return None
            return state, value
        raw8 = proc_layer.read(addr + 4 * t, 8, pad=True)
        if state == CONTEXT_CELL_INT32:
            return state, struct.unpack_from("<i", raw8)[0]
        return state, struct.unpack("<d", raw8)[0]
    except Exception as exc:
        vollog.debug(f"No context cell at {hex(addr)}: {exc}")
        return None


def context_variables(profile, proc_layer, view: ContextView):
    """``(slot, name, value_text)`` for each local of one Context.

    A hole is a ``let``/``const`` not yet initialised (the TDZ); it is
    reported as ``<uninitialized>`` rather than dropped, since a variable
    that exists but was never assigned is a finding of its own.
    """
    p = profile
    t = p.tagged_size
    locals_ = scope_locals(p, proc_layer, view.scope) if view.scope else ScopeLocals((), None)
    names = list(locals_.names)
    if locals_.function_slot is not None and view.scope and view.scope.name:
        # The function's own name, context-allocated: last slot.
        while len(names) < locals_.function_slot - view.first_local:
            names.append(f"<local {len(names)}>")
        if locals_.function_slot - view.first_local == len(names):
            names.append(view.scope.name)
    for i, name in enumerate(names):
        slot = view.first_local + i
        if slot >= view.length:
            break
        addr = view.address + (2 + slot) * t
        raw = p.read_raw_tagged(proc_layer, addr)
        if raw is None:
            text = "<not captured>"
        else:
            value = p.decode_value(raw, addr)
            cell = read_context_cell(p, proc_layer, int(value)) if isinstance(value, HeapRef) else None
            if cell is not None:
                state, value = cell  # the cell's value replaces the cell (P5-01)
                if state in (CONTEXT_CELL_INT32, CONTEXT_CELL_FLOAT64):
                    yield slot, name, str(value)
                    continue
            if isinstance(value, HeapRef) and is_hole(p, proc_layer, int(value)):
                text = "<uninitialized>"
            else:
                text = describe_heap_value(p, proc_layer, value)
                if text in ("the_hole", "hole"):
                    text = "<uninitialized>"
        yield slot, name, text


# ===========================================================================
# Eval: where a Script came from when it was not a file
# ===========================================================================
#: ``Script.eval_from_shared_or_wrapped_arguments`` and ``eval_from_position``
#: (script.tq: source, name, line_offset, column_offset, context_data,
#: script_type, line_ends, id, eval_from..., eval_from_position) -- slots
#: 9 and 10 on 13.7 and 15.1, and believed the same on 8.4 and 12.4.
SCRIPT_EVAL_FROM_SLOT = 9
SCRIPT_EVAL_POSITION_SLOT = 10
#: Slots that are Smis on every layout: line_offset, column_offset,
#: script_type, id, eval_from_position.
_SCRIPT_SMI_SLOTS = (3, 4, 6, 8, 10)


class EvalOrigin(NamedTuple):
    """How a Script came to be: ``kind`` is ``eval``, ``new Function`` or
    ``wrapped`` (Node's CommonJS wrapper via ``vm.compileFunction``);
    ``outer_sfi`` the SharedFunctionInfo of the calling function for the
    first two, ``position`` the call's source position there, ``params``
    the wrapper's parameter names for the third."""

    kind: str
    outer_sfi: int
    position: Optional[int]
    params: Tuple[str, ...]
    #: The call's bytecode offset in the caller, when V8 had not yet
    #: turned it into a source position (script.h: eval_from_position is
    #: "the code offset ... as negative integer" until then; P4-06).
    bytecode_offset: Optional[int] = None


#: The source V8 gives a function made by a Function constructor.
_DYNAMIC_FUNCTION_RE = re.compile(r"\((?:async )?function\*? anonymous\(")


def _script_slots_are_smis(profile, proc_layer, script) -> bool:
    p = profile
    t = p.tagged_size
    for slot in _SCRIPT_SMI_SLOTS:
        w = _tagged_kind(p, proc_layer, script + slot * t)
        if w is None or w[0] != "smi":
            return False
    return True


def read_eval_origin(profile, proc_layer, script, source="") -> Optional[EvalOrigin]:
    """The eval origin of the Script at ``script``, or None for a script
    that was compiled from a file (or whose layout does not check out)."""
    p = profile
    t = p.tagged_size
    if not script or not _script_slots_are_smis(p, proc_layer, script):
        return None
    origin = _tagged_kind(p, proc_layer, script + SCRIPT_EVAL_FROM_SLOT * t)
    if origin is None or origin[0] != "obj":
        return None  # undefined, a Smi: not an eval
    target = origin[1]
    pos_word = _tagged_kind(p, proc_layer, script + SCRIPT_EVAL_POSITION_SLOT * t)
    position = pos_word[1] if pos_word and pos_word[0] == "smi" and pos_word[1] >= 0 else None
    bytecode_offset = -pos_word[1] if pos_word and pos_word[0] == "smi" and pos_word[1] < 0 else None
    map_addr = p.read_pointer(proc_layer, target)
    mp = parse_map(map_addr, p, proc_layer, 1) if map_addr else None
    if mp is not None and mp.valid and is_string(mp.instance_type):
        return None
    if mp is not None and mp.valid and is_variable_size(mp):
        # wrapped_arguments: the parameter names of the wrapper.
        n = p.read_array_length(proc_layer, target) or 0
        if n > 64:
            return None
        params = []
        for i in range(n):
            w = _tagged_kind(p, proc_layer, target + p.array_data_off + i * t)
            params.append(_read_seq_name(p, proc_layer, w[1]) if w and w[0] == "str" else "?")
        return EvalOrigin("wrapped", 0, None, tuple(params))
    # eval_from_shared: a SharedFunctionInfo.  Its name slot holds a String
    # or a ScopeInfo, which is the check that it is one.
    name_obj, view, _off, _text = _sfi_name_info(p, proc_layer, target)
    if not name_obj and view is None:
        return None
    # The Function, GeneratorFunction, AsyncFunction and AsyncGeneratorFunction
    # constructors all wrap the body as "(<token> anonymous(" (builtins-
    # function.cc CreateDynamicFunction); only the first was recognised and
    # the other three were labelled eval (S07-05).
    kind = "new Function" if _DYNAMIC_FUNCTION_RE.match(source) else "eval"
    return EvalOrigin(kind, target, position, (), bytecode_offset)


def find_script_map(heap):
    """The Map shared by every Script in this isolate, or 0.

    Scripts are not JS objects: they have no constructor and no prototype, so
    the usual name recovery says nothing about them and there is no type name
    to select on.  But every compiled function points at one -- follow any
    callable to its SharedFunctionInfo, then to its script, and read that
    object's map word.  Scripts live in read-only or old space and share a
    single map, so one is enough to find them all.
    """
    profile, layer = heap.profile, heap.layer
    callable_maps = [mp for mp in heap.valid_maps if getattr(mp, "is_callable", 0)]
    if not callable_maps:
        return 0
    # The first callable's "script" used to settle it after only an oddball
    # check, so a stale SFI layout -- which lands one slot over, on the
    # ScopeInfo or FeedbackMetadata -- made *that* object's map "the Script
    # map" and V8Scripts enumerated nothing.  Now only objects whose source
    # slot holds a String count, each distinct script votes once for its
    # map, and the majority over SCRIPT_MAP_PROBES of them is taken.
    votes: Dict[int, int] = collections.Counter()
    seen_scripts = set()
    for _mp, address in iter_object_addresses_multi(
        callable_maps, layer, max_per_map=4
    ):
        try:
            sfi = read_function_sfi(profile, layer, address)
            if not sfi:
                continue
            script = read_function_script_object(profile, layer, sfi)
            if not script or script in seen_scripts:
                continue
            if not _looks_like_script(profile, layer, script):
                continue
            seen_scripts.add(script)
            map_addr = profile.read_pointer(layer, script)
            if (
                map_addr
                and profile.read_pointer(layer, map_addr) in profile.meta_map_addrs
            ):
                votes[map_addr] += 1
                if len(seen_scripts) >= SCRIPT_MAP_PROBES:
                    break
        except Exception as exc:
            vollog.debug(f"Script map probe failed: {exc}")
    if not votes:
        return 0
    leader, count = votes.most_common(1)[0]
    if len(votes) > 1:
        vollog.debug(
            f"Script map: {count} of {sum(votes.values())} probed scripts "
            f"agree on {hex(leader)}; runners-up {[hex(a) for a in votes if a != leader]}"
        )
    return leader


#: Distinct scripts examined before the Script map is settled by majority.
SCRIPT_MAP_PROBES = 16


def read_script(profile, proc_layer, addr, full_source=True):
    """Everything worth knowing about one Script.

    Returns a dict, or ``None`` when this is not a Script after all.  The
    source is read in full rather than to the display preview limit: a bundle
    is routinely megabytes, and truncating it would both lose the code and
    break the per-function slicing that indexes into it.
    """
    p = profile
    source_ptr = p.read_pointer(proc_layer, addr + p.script_source_off)
    if not source_ptr:
        return None
    previous = get_string_preview_limit()
    try:
        if full_source:
            set_string_preview_limit(STRING_HARD_MAX_CHARS)
        source, complete, declared = _read_string_checked(p, proc_layer, source_ptr)
    finally:
        set_string_preview_limit(previous or None)
    name = _read_full_string(
        p, proc_layer, p.read_pointer(proc_layer, addr + p.script_name_off)
    )
    if not source:
        # Node keeps its built-in module sources, and anything handed to V8
        # as an external resource, outside the heap; when those bytes are
        # not in the capture the script still exists, with a name and a
        # declared length, and dropping it silently made 92 of 98 scripts
        # on a Node 22 image vanish without a count.  Report it, with the
        # resource pointer so the text can be pulled from a matching binary.
        external = _external_source_info(p, proc_layer, source_ptr)
        if external is None:
            external = _unread_source_info(p, proc_layer, source_ptr, declared)
        if (
            external is None
            and not proc_layer.is_valid(source_ptr, p.tagged_size)
            and 0 < source_ptr < USER_SPACE_END
            and name
        ):
            # The source String's own header is not in the image -- the
            # common case, since a sequential string keeps its header and
            # first characters on one page.  A Script with a readable name
            # is still a row; one without (a word that merely holds the
            # Script map, P3-12) is not (P3-10, R-082).
            external = {
                "length": 0,
                "status": "source not captured (the source string is not in the image)",
                "data_ptr": 0,
            }
        if external is None:
            return None
        external.update({"address": addr, "name": name, "source": "", "sha256": "", "complete": False})
        return external
    refused = ""
    if not _is_probably_text(source):
        if not (name and complete):
            return None
        # A Script with a name whose source is a whole String is a script,
        # whatever its text: it was dropped without a row, a status or a
        # log line (S8-18).  Listed, and said.
        head = source[:2048]
        share = sum(1 for c in head if _is_binary_char(c)) * 100 // len(head)
        refused = f"; {share}% of the first {len(head):,} characters are not text"
    info = {
        "address": addr,
        "name": name,
        "source": source,
        # In UTF-16 code units, as the engine and JavaScript's .length count
        # and as V8Functions' Start and End are given: a character above
        # U+FFFF is two.  len(source) counted it once (S7-16).
        "length": _utf16_units(source),
        # The hash of the text in hand; a plugin shows it only when that is
        # the whole script (``complete``).
        "sha256": hashlib.sha256(source.encode("utf-8", "replace")).hexdigest(),
        "status": "ok" + refused,
        "data_ptr": 0,
        "complete": complete,
    }
    if not complete:
        units = info["length"]  # declared is in UTF-16 units too
        info["length"] = max(declared, units)
        if declared > STRING_HARD_MAX_CHARS and units >= STRING_HARD_MAX_CHARS:
            # The decoder's ceiling stopped the read, not the image (X-09).
            info["status"] = (
                f"partial: the first {units} of {declared} characters (the decoder "
                f"reads at most {STRING_HARD_MAX_CHARS} characters of one string)"
            )
        else:
            info["status"] = (
                f"partial: {units} of {declared} characters in the image"
                if declared > units
                else "partial: the text stops where a page is not in the image"
            )
    return info


def _unread_source_info(profile, proc_layer, source_ptr, declared):
    """``{"length", "status", "data_ptr"}`` for a source String that is on the
    heap and could not be decoded (its pages not in the image), else None.
    Such a Script was dropped without a row (R-082)."""
    p = profile
    map_addr = p.read_pointer(proc_layer, source_ptr)
    if not map_addr or not proc_layer.is_valid(map_addr + p.map_instance_type_off, 2):
        return None
    if not is_string(p.read_uint16(proc_layer, map_addr + p.map_instance_type_off)):
        return None
    if not 0 < declared <= STRING_HARD_MAX_CHARS:
        return None
    return {
        "length": declared,
        "status": "source not captured (its characters are not in the image)",
        "data_ptr": 0,
    }


def _external_source_info(profile, proc_layer, source_ptr):
    """``{"length", "status", "data_ptr"}`` when ``source_ptr`` is an
    ExternalString whose characters are not in the capture, else None."""
    p = profile
    map_addr = p.read_pointer(proc_layer, source_ptr)
    if not map_addr:
        return None
    it = p.read_uint16(proc_layer, map_addr + p.map_instance_type_off)
    if not is_string(it) or string_representation(it) != EXTERNAL_STRING_TAG:
        return None
    length = p.read_uint32(proc_layer, source_ptr + p.string_length_off)
    if not 0 < length <= STRING_HARD_MAX_CHARS:
        return None
    data_ptr = 0
    if p.external_pointers_are_handles:
        _resource, handle = external_string_handles(p, proc_layer, source_ptr)
        data_ptr = resolve_string_data(p, proc_layer, handle, owner=source_ptr)
        one_byte = string_is_one_byte(it)
        width = 1 if one_byte else 2
        want = min(length, EXTERNAL_BELONG_SAMPLE_CHARS) * width
        readable = (
            _readable_prefix(proc_layer, data_ptr, want) if data_ptr and data_ptr % 2 == 0 else 0
        )
        if data_ptr and (
            (readable >= 2 and not _external_bytes_belong(
                proc_layer.read(data_ptr, readable, pad=True), one_byte))
            or _external_entry_taken(p, handle, data_ptr, length)
        ):
            # The entry serves another string now (X-10): neither its text
            # nor 'not in the capture' would be true.
            status = f"source not captured (external; {EXTERNAL_ENTRY_REUSED[len('sandboxed: '):]})"
            data_ptr = 0
        elif data_ptr:
            status = "source not captured (external; characters not in the capture)"
        elif getattr(p, "external_pointer_table", 0):
            status = f"source not captured (external; handle {hex(handle)} not resolved)"
        else:
            status = "source not captured (external; sandboxed handle, pointer table not located)"
    elif string_is_uncached_external(it):
        # One slot, the resource: the word after it is no address (S8-11:
        # "characters at 0xd1e9238a08002251" on a V8 8.x renderer).
        data_ptr, _handle, reason = uncached_external_string_data(p, proc_layer, source_ptr, length)
        status = (
            "source not captured (external; characters not in the capture)"
            if data_ptr
            else f"source not captured (external; {reason})"
        )
    else:
        data_ptr = p.read_uint64(proc_layer, source_ptr + p.external_resource_data_off)
        status = "source not captured (external)"
    return {"length": length, "status": status, "data_ptr": data_ptr}


def _module_for_address(proc, addr, adapter=None) -> str:
    """``name+rva`` for the loaded module containing ``addr``, or ""."""
    if proc is None or not addr:
        return ""
    try:
        return (adapter or _WINDOWS).module_for_address(proc, addr)
    except Exception as exc:
        vollog.debug(f"Module lookup for {hex(addr)} failed: {exc}")
    return ""


def detect_buffer_model(
    profile, proc_layer, typedarray_addr, family: str = "TypedArray"
) -> Optional[str]:
    """Identify the JSArrayBuffer and view layouts from a TypedArray (or a
    DataView, ``family="DataView"``) that views a buffer.

    An off-heap TypedArray satisfies exactly one equality::

        external_pointer == buffer.backing_store + byte_offset

    That pins both layouts at once, and it is the only test that separates the
    real ``backing_store`` from V8's ``extension`` pointer -- which sits one
    slot further on in the 8.x layout, is mapped, and therefore passes every
    plausibility check the reader used to apply.  Dumping the extension struct
    as the buffer's contents is silent wrong evidence, so this is worth the
    handful of extra reads.

    The view's ``bit_field`` moved between versions, and when it and
    ``byte_offset`` are both zero two placements read the same pointers; the
    one that also reads ``byte_length`` as a whole multiple (1, 2, 4 or 8) of
    ``length`` is the real one.

    On a sandboxed build the sizes and pointers are encoded (see
    :attr:`V8ABI.buffer_sandboxed`), so each candidate is also read decoded
    -- after the plain reading, which is what every unsandboxed build uses.
    Measured on Electron 45 (V8 15.6), the JSTypedArray there holds no
    element count after ``byte_length`` (two ``undefined`` words sit where
    ``length`` was), so the decoded reading does not ask for one; the
    equality, which compares two independently stored pointers, and a
    view that fits inside its buffer are what confirm it.

    A DataView satisfies the same equality with its ``data_pointer``, which
    sits where a TypedArray keeps ``length``; it has no element count, so it
    too must fit inside its buffer.  Every DataView views an ArrayBuffer
    (none is in-heap), so one met before any TypedArray -- on its own, by
    ``--address`` -- still pins the layout.  Measured on Node 23 (V8 12.9):
    S9's DataView(64) at 0x2d361537e78 holds data_pointer 0x1f81861a8c0 at
    +64, and its ArrayBuffer 0x2d3615232f8 the same backing store at +56,
    byte_length 64 at +40 (model C, view flags_before).

    Latches the model and view layout on the profile's ABI and returns the
    model, or None.
    """
    p, abi = profile, profile.abi
    dataview = family == "DataView"
    pointer_field = "data_pointer" if dataview else "external"
    pointer_name = "data_pointer" if dataview else "external_pointer"
    for sandboxed in (False, True) if p.compressed else (False,):
        for view_layout in V8ABI.VIEW_LAYOUTS:
            for model in V8ABI.BUFFER_MODELS:
                try:
                    offs = abi.view_offsets(model, view_layout, sandboxed)
                    buf_tagged = p.read_pointer(proc_layer, typedarray_addr + offs["buffer"])
                    if not buf_tagged or not proc_layer.is_valid(buf_tagged, 4 * 8):
                        continue

                    def size(addr):
                        return _buffer_size(p.read_uint64(proc_layer, addr), sandboxed)

                    def pointer(addr):
                        return _buffer_pointer(p, p.read_uint64(proc_layer, addr), sandboxed)

                    byte_offset = size(typedarray_addr + offs["byte_offset"])
                    external = pointer(typedarray_addr + offs[pointer_field])
                    if not external or byte_offset > (1 << 40):
                        continue
                    view_length = size(typedarray_addr + offs["byte_length"])
                    if not view_length:
                        continue
                    # Without an element count (a DataView; a sandboxed
                    # build; V8 14.x, whose length slot holds no size) the
                    # view must fit inside its buffer instead.
                    must_fit = sandboxed or dataview
                    if not must_fit:
                        length = size(typedarray_addr + offs["length"])
                        if not _element_count_fits(view_length, length):
                            if length and length <= view_length:
                                continue  # a count that disagrees
                            must_fit = True

                    len_off, backing_off = abi.arraybuffer_offsets(model)
                    byte_length = size(buf_tagged + len_off)
                    backing = pointer(buf_tagged + backing_off)
                    if not backing or not (0 < byte_length <= (1 << 32)):
                        continue
                    if must_fit and byte_offset + view_length > byte_length:
                        continue
                    if external - byte_offset != backing:
                        continue
                    if not proc_layer.is_valid(backing, 1):
                        continue

                    abi._apply_buffer_model(model, view_layout, sandboxed)
                    vollog.info(
                        f"V8 ABI: ArrayBuffer layout {model}, view {view_layout}"
                        f"{', sandbox-encoded' if sandboxed else ''} "
                        f"(byte_length at +{len_off}, backing_store at +{backing_off}, "
                        f"{pointer_name} at +{offs[pointer_field]}; confirmed by "
                        f"a {family}'s {pointer_name} == backing_store + byte_offset)"
                    )
                    return model
                except Exception as exc:
                    vollog.debug(f"Buffer model {model}/{view_layout} did not validate: {exc}")
    # An in-heap TypedArray (64 bytes or less) has no backing store to test
    # against, but it pins the view layout on its own; the ArrayBuffer model
    # stays unconfirmed until an off-heap one is met.  Single-object mode on
    # a heap whose only TypedArrays were small read every one of them at
    # the default offsets and reported "backing store not captured".
    found = None if dataview else _onheap_view_layout(p, proc_layer, typedarray_addr)
    if found:
        model, layout, sandboxed = found
        if (
            abi.view_layout != layout
            or (sandboxed and not abi.buffer_sandboxed)
            or (model and abi.buffer_model != model)
        ):
            abi._apply_buffer_model(
                model if model else abi.buffer_model, layout, True if sandboxed else None
            )
            note = ""
            if model:
                note = f" (model {model}{', sandbox-encoded' if sandboxed else ''})"
            vollog.info(f"V8 ABI: view layout {layout}{note}, from an in-heap TypedArray")
    else:
        vollog.debug(
            f"V8 ABI: the {family} at {hex(typedarray_addr)} fits no buffer "
            f"layout{'' if dataview else ', off-heap or in-heap'}"
        )
    return None


def _onheap_view_layout(profile, proc_layer, addr):
    """What an in-heap TypedArray confirms: ``(model, view layout,
    sandboxed)``, or None.

    In-heap, ``base_pointer`` holds the same tagged value as ``elements``
    (the ByteArray carrying the bytes) and ``external_pointer`` the offset
    of its data from that tagged value: the ByteArray header less the tag.
    Only the right layout reads both, and its ``byte_length`` must be a
    whole number of elements that fits the ByteArray.  The model is None
    here: nothing read is an ArrayBuffer field.

    Unless the view itself is shifted.  ``JSArrayBuffer`` and
    ``JSArrayBufferView`` both extend ``JSAPIObjectWithEmbedderSlots``
    (js-array-buffer.tq), whose ``cpp_heap_wrappable`` word pushes every
    view field one slot on; only model C has that shift, so the probe
    tries each view shift a model gives, and a shifted match names its
    model.  Measured on Node 23 (V8 12.9, uncompressed): Int8Array(4) at
    0x2d36153e8f0 is ``[map, props, elements, 0, buffer, bit_field,
    byte_offset 0, byte_length 4, length 4, external 15, base_pointer ==
    elements]`` -- every in-heap TypedArray there fitted no unshifted
    layout, so none was summarised.  Its model is checked on the view's
    own ArrayBuffer, which for an in-heap array is the empty one
    ``AllocateEmptyOnHeapBuffer`` makes (``.buffer`` would have moved the
    bytes off-heap): byte_length 0 and a null backing store at that
    model's offsets.  On Node 23 its detach key (``undefined``) sits where
    model D reads byte_length.

    Compressed builds encode both differently; the sandboxed form is read
    by :func:`_onheap_sandboxed_layout`.
    """
    p = profile
    if p.compressed:
        return _onheap_sandboxed_layout(p, proc_layer, addr)
    t = p.tagged_size
    try:
        elements = p.read_raw_tagged(proc_layer, addr + p.jsobject_elements_off)
    except Exception:
        return None
    if not elements or p.is_smi(elements):
        return None
    store = p.to_object_address(elements, addr + p.jsobject_elements_off)
    for model in _onheap_view_models():
        for view_layout in V8ABI.VIEW_LAYOUTS:
            offs = p.abi.view_offsets(model, view_layout, False)
            try:
                if p.read_raw_tagged(proc_layer, addr + offs["base"]) != elements:
                    continue
                if p.read_uint64(proc_layer, addr + offs["external"]) != 2 * t - p.HEAP_OBJECT_TAG:
                    continue
                view_length = p.read_uint64(proc_layer, addr + offs["byte_length"])
                length = p.read_uint64(proc_layer, addr + offs["length"])
                stored = p.read_raw_tagged(proc_layer, store + t)
            except Exception:
                continue
            if not view_length or view_length > ONHEAP_TYPED_ARRAY_MAX:
                continue
            if not _element_count_fits(view_length, length) and length and length <= view_length:
                continue  # a count that disagrees; none at all is V8 14.x
            if stored is None or not p.is_smi(stored) or p.smi_value(stored) < view_length:
                continue
            if model is not None and not _empty_onheap_buffer(p, proc_layer, addr, offs, model):
                continue
            return model, view_layout, False
    return None


def _element_count_fits(view_length: int, length: int) -> bool:
    """True when ``length`` elements of 1, 2, 4 or 8 bytes make ``view_length``.

    V8 14.x stores no count in JSTypedArray's ``raw_length`` slot (between
    byte_length and external_pointer, where Node 24 / V8 13.6 holds it).
    Measured on Node 26 (V8 14.6, uncompressed): S9's Int8Array(4) at
    0x318a0eb1648 (Snapshot 40, PID 3636) holds 0x15080640011 there --
    ``undefined``, the read-only roots being at 0x15080640000 (the empty
    FixedArray is 0x15080640dd1) -- and each of six TypedArrays dumped from
    S1 (Snapshot 32, PID 1396) holds 0x3b534bc0011, which is not mapped in
    that process.  The detector, which required a count, confirmed nothing
    on any of the 59 it tried there, and V8Buffers listed no buffer.
    Electron 45 (V8 15.6) holds two ``undefined`` words in the same slot.
    A value larger than the byte length is therefore taken as no count;
    a smaller one that does not divide it is a wrong reading."""
    if not length or not view_length or view_length % length:
        return False
    return view_length // length in (1, 2, 4, 8)


def _onheap_view_models() -> List[Optional[str]]:
    """The models an uncompressed in-heap probe tries: None for the
    unshifted view (models A, B and D agree there), then each model
    whose view is shifted.  Model E is the sandboxed, compressed one."""
    shifted = [
        m
        for m, spec in V8ABI.BUFFER_MODELS.items()
        if spec["view_shift"] and spec.get("aligned", True)
    ]
    return [None] + shifted


def _empty_onheap_buffer(p, proc_layer, view_addr, offs, model) -> bool:
    """True when the view's ``buffer`` reads, under ``model``, as the
    empty ArrayBuffer an in-heap TypedArray carries: byte_length 0 and a
    null backing store."""
    try:
        buffer = p.read_pointer(proc_layer, view_addr + offs["buffer"])
        if not buffer or not proc_layer.is_valid(buffer, p.tagged_size):
            return False
        len_off, backing_off = p.abi.arraybuffer_offsets(model)
        return (
            p.read_uint64(proc_layer, buffer + len_off) == 0
            and p.read_uint64(proc_layer, buffer + backing_off) == 0
        )
    except Exception:
        return False


def _onheap_sandboxed_layout(profile, proc_layer, addr):
    """:func:`_onheap_view_layout` on a sandboxed, compressed build.

    ``JSTypedArray::DataPtr()`` is ``external_pointer + (Tagged_t)
    base_pointer``, and in-heap V8 stores the cage base plus the ByteArray
    header less the tag as the SandboxedPointer: decoded, ``external`` is
    ``cage_base + 2 * tagged_size - 1``.  Measured on Electron 45 (V8
    15.6): a 4-byte Int8Array holds 0x07000000 there (offset 7, << 24) and
    ``base_pointer`` == ``elements``, at the offsets model E gives its view
    -- so this pins the model's view fields as well as the layout.
    """
    p = profile
    t = p.tagged_size
    elements = p.read_uint32(proc_layer, addr + p.jsobject_elements_off)
    if not elements or p.is_smi(elements):
        return None
    cage = p.cage_base_for(addr)
    store = cage + elements - p.HEAP_OBJECT_TAG
    for view_layout in V8ABI.VIEW_LAYOUTS:
        offs = p.abi.view_offsets("E", view_layout, True)
        try:
            if p.read_uint32(proc_layer, addr + offs["base"]) != elements:
                continue
            external = _buffer_pointer(
                p, p.read_uint64(proc_layer, addr + offs["external"]), True
            )
            if external != cage + 2 * t - p.HEAP_OBJECT_TAG:
                continue
            view_length = _buffer_size(
                p.read_uint64(proc_layer, addr + offs["byte_length"]), True
            )
            stored = p.read_array_length(proc_layer, store)
        except Exception:
            continue
        if not 0 < view_length <= ONHEAP_TYPED_ARRAY_MAX:
            continue
        if stored is None or stored < view_length:
            continue
        return "E", view_layout, True
    return None


#: read_buffer's status for a sandboxed build whose buffer layout no
#: TypedArray has confirmed: nothing about the buffer could be read.
SANDBOX_LAYOUT_UNCONFIRMED = (
    "sandboxed build: no TypedArray confirmed the buffer layout, so the "
    "size and backing store (sandbox-encoded) were not decoded"
)
#: The same for a compressed build older than the sandbox (V8 8.x), whose
#: buffer layout no image has shown: its fields are packed after a 12-byte
#: header, which no model here describes (S8-11).
PRE_SANDBOX_LAYOUT_UNCONFIRMED = (
    "compressed build without the sandbox: no TypedArray confirmed the buffer "
    "layout, so the size and backing store were not decoded"
)


#: read_buffer's status for a hit whose ``buffer`` slot holds no ArrayBuffer:
#: a map reference that is not a view's map word.
NOT_A_VIEW = "not a buffer view"


def _views_an_arraybuffer(p, proc_layer, addr) -> bool:
    """False when a would-be view's ``buffer`` slot provably holds something
    other than an ArrayBuffer.

    Every JSTypedArray and JSDataView has one, in-heap arrays included.  A
    map reference that is not a map word fails this: on Electron 45 the
    NativeContext's slot for the RAB/GSAB DataView map, followed by other
    context slots, was listed as a DataView of 143,236,264 bytes.  Without
    a learned ArrayBuffer instance type (single-object mode before any
    buffer map was named) nothing is rejected.
    """
    types = {it for it, family in _BUFFER_FAMILY_BY_TYPE.items() if family == "ArrayBuffer"}
    if not types:
        return True
    buffer = p.read_pointer(proc_layer, addr + p.typedarray_buffer_off)
    if not buffer or not proc_layer.is_valid(buffer, p.tagged_size):
        return False
    bmap = p.read_pointer(proc_layer, buffer)
    if not bmap or not proc_layer.is_valid(bmap + p.map_instance_type_off, 2):
        return True  # an unreadable page is not evidence
    return p.read_uint16(proc_layer, bmap + p.map_instance_type_off) in types


class _BufferRead(NamedTuple):
    """What a buffer read found: the declared length, the bytes (``None``
    when nothing could be read), and a status an analyst can act on."""

    byte_length: int
    data: Optional[bytes]
    status: str
    #: Where the bytes live (the backing store, plus any view offset); 0
    #: when unresolved.  A TypedArray, its ArrayBuffer and every view of the
    #: same bytes share it, which is how duplicates are told apart.
    data_addr: int = 0


BUFFER_PAGE = 0x1000


def _readable_prefix(proc_layer, addr, length) -> int:
    """How many of ``length`` bytes from ``addr`` are in the capture.

    Page by page, stopping at the first page that is not: the old halving
    loop reported a 4,196-byte buffer whose second page was missing as 2,098
    bytes, and more generally lost up to half of what was there.
    """
    if length <= 0 or not proc_layer.is_valid(addr, 1):
        return 0
    if proc_layer.is_valid(addr, length):
        return length
    readable = 0
    page_end = (addr // BUFFER_PAGE + 1) * BUFFER_PAGE
    while readable < length:
        step = min(page_end - (addr + readable), length - readable)
        if not proc_layer.is_valid(addr + readable, step):
            break
        readable += step
        page_end += BUFFER_PAGE
    return readable


#: Sandbox encodings (v8-internal.h): a BoundedSize is ``value <<
#: kBoundedSizeShift``; a SandboxedPointer is ``offset << (64 -
#: kSandboxSizeLog2)`` from the sandbox base, with a 1 TB sandbox on desktop.
BOUNDED_SIZE_SHIFT = 29
SANDBOXED_POINTER_SHIFT = 64 - 40
#: JSTypedArray::kMaxSizeInHeap: larger arrays are always off-heap.
ONHEAP_TYPED_ARRAY_MAX = 64


def _buffer_size(raw: int, sandboxed: bool) -> int:
    """A buffer length or offset as stored: plain, or a BoundedSize."""
    return raw >> BOUNDED_SIZE_SHIFT if sandboxed else raw


def _buffer_pointer(p, raw: int, sandboxed: bool) -> int:
    """A buffer data pointer as stored: an address, or a SandboxedPointer
    (an offset from the sandbox base, which is the pointer cage's base)."""
    if not sandboxed or not raw:
        return raw
    return p.cage_base + (raw >> SANDBOXED_POINTER_SHIFT)


def _buffer_data_address(p, proc_layer, addr, family) -> int:
    """Where a buffer object's bytes live, by family; 0 when unresolvable."""
    sandboxed = bool(p.abi.buffer_sandboxed)
    if family == "ArrayBuffer":
        raw = p.read_uint64(proc_layer, addr + p.arraybuffer_backing_store_off)
        return _buffer_pointer(p, raw, sandboxed)
    if family == "DataView":
        raw = p.read_uint64(proc_layer, addr + p.dataview_data_pointer_off)
        return _buffer_pointer(p, raw, sandboxed)
    external = _buffer_pointer(
        p, p.read_uint64(proc_layer, addr + p.typedarray_external_pointer_off), sandboxed
    )
    base_raw = p.read_raw_tagged(proc_layer, addr + p.typedarray_base_pointer_off)
    if sandboxed and base_raw and not p.is_smi(base_raw):
        # DataPtr() adds the *compressed* base_pointer to an external
        # pointer that already holds the cage base.
        return external + (base_raw & 0xFFFFFFFF)
    if base_raw is not None and not p.is_smi(base_raw) and base_raw:
        # On-heap: JSTypedArray::DataPtr() is base_pointer().ptr() +
        # external_pointer(), and base_pointer() is the *tagged* value --
        # so the heap-object tag stays in.  Untagging it here would start
        # the read one byte early.
        return (
            p.to_object_address(base_raw, addr + p.typedarray_base_pointer_off)
            + p.HEAP_OBJECT_TAG
            + external
        )
    return external


#: JSArrayBufferFlags (js-array-buffer.tq, 9.4 and later): is_shared and
#: is_resizable_by_js; JSArrayBufferViewFlags: is_length_tracking and
#: is_backed_by_rab.
ARRAYBUFFER_IS_SHARED = 1 << 4
ARRAYBUFFER_IS_RESIZABLE = 1 << 5
VIEW_IS_LENGTH_TRACKING = 1 << 0
VIEW_IS_BACKED_BY_RAB = 1 << 1


def arraybuffer_flags(profile, proc_layer, addr) -> Optional[int]:
    """``JSArrayBuffer.bit_field`` of the buffer at ``addr``, or None where
    the layout has no settled place for it.  It follows ``backing_store``
    (8 bytes) and ``extension`` (an 8-byte pointer, or a 4-byte table
    handle on a sandboxed build); model A (V8 8.x) is not read."""
    p = profile
    abi = p.abi
    if abi.buffer_model in (None, "A"):
        return None
    extension = 4 if abi.buffer_sandboxed else 8
    off = p.arraybuffer_backing_store_off + 8 + extension
    if not proc_layer.is_valid(addr + off, 4):
        return None
    return p.read_uint32(proc_layer, addr + off)


def view_flags(profile, proc_layer, addr) -> Optional[int]:
    """``JSArrayBufferView.bit_field`` of the view at ``addr``, or None when
    the build has none (V8 8.x) or its place is not settled: right before
    ``byte_offset`` (13+) or right after ``byte_length`` (9-12.x)."""
    p = profile
    layout = p.abi.view_layout
    if layout == "flags_before":
        off = p.typedarray_byte_offset_off - p.tagged_size
    elif layout == "flags_after":
        off = p.typedarray_byte_length_off + 8
    else:
        return None
    if not proc_layer.is_valid(addr + off, 4):
        return None
    return p.read_uint32(proc_layer, addr + off)


def _variable_length(profile, proc_layer, addr, family, sandboxed) -> Tuple[int, str]:
    """``(byte length, note)`` of a buffer or view whose stored length is 0.

    A growable SharedArrayBuffer keeps its length in the C++ backing store,
    not on the heap ('Invariant: byte_length for GSAB is 0',
    js-array-buffer-inl.h), so the bytes up to ``maxByteLength`` are read
    and the note says the length is an upper bound.  A length-tracking view
    -- ``new Uint8Array(resizableBuffer)`` -- has 0 in both its length
    fields (typed-array-createtypedarray.tq) and spans its buffer from its
    offset to the end.  ``(0, "")`` for a buffer that is empty."""
    p = profile
    if family == "ArrayBuffer":
        flags = arraybuffer_flags(p, proc_layer, addr)
        if flags is None or not (flags & ARRAYBUFFER_IS_SHARED and flags & ARRAYBUFFER_IS_RESIZABLE):
            return 0, ""
        maximum = _buffer_size(p.read_uint64(proc_layer, addr + p.arraybuffer_max_byte_length_off), sandboxed)
        if not 0 < maximum <= BUFFER_LENGTH_CEILING:
            return 0, "growable SharedArrayBuffer: its length is kept outside the heap"
        return maximum, (
            f"growable SharedArrayBuffer: its length is kept outside the heap; "
            f"read up to maxByteLength {maximum}"
        )
    flags = view_flags(p, proc_layer, addr)
    if flags is None or not flags & (VIEW_IS_LENGTH_TRACKING | VIEW_IS_BACKED_BY_RAB):
        return 0, ""
    buffer = p.read_pointer(proc_layer, addr + p.typedarray_buffer_off)
    if not buffer:
        return 0, ""
    buffer_length = _buffer_size(p.read_uint64(proc_layer, buffer + p.arraybuffer_byte_length_off), sandboxed)
    offset = _buffer_size(p.read_uint64(proc_layer, addr + p.typedarray_byte_offset_off), sandboxed)
    buffer_flags = arraybuffer_flags(p, proc_layer, buffer) or 0
    if buffer_length == 0 and buffer_flags & ARRAYBUFFER_IS_SHARED and buffer_flags & ARRAYBUFFER_IS_RESIZABLE:
        maximum = _buffer_size(p.read_uint64(proc_layer, buffer + p.arraybuffer_max_byte_length_off), sandboxed)
        if offset < maximum <= BUFFER_LENGTH_CEILING:
            return maximum - offset, (
                "length-tracking view of a growable SharedArrayBuffer, whose length is kept "
                "outside the heap; read up to its maxByteLength"
            )
        return 0, "length-tracking view of a growable SharedArrayBuffer"
    if buffer_length <= offset:
        return 0, "length-tracking view: its buffer ends at or before its offset"
    return buffer_length - offset, "length-tracking view: the length is its buffer's from its offset"


def read_buffer(profile, proc_layer, addr, family, max_bytes=0x100000) -> _BufferRead:
    """Read the bytes behind an ArrayBuffer, TypedArray or DataView.

    Never silent about what it could not do.  The declared length is
    reported even when the bytes are not, and the status says why: the
    backing store sits outside the V8 heap, so it is the part of a buffer
    most often missing from a capture; on a sandboxed build the size and
    the pointer are sandbox-encoded, and cannot be decoded until a
    TypedArray has confirmed the layout (:attr:`V8ABI.buffer_sandboxed`);
    and ``--max-size`` caps the read, which must be visible rather than
    passed off as the buffer's size.

    ``ArrayBuffer`` uses ``backing_store``; a ``TypedArray`` keeps off-heap
    data in ``external_pointer`` with ``base_pointer`` a Smi, or on-heap
    data in a ByteArray at ``base_pointer`` plus ``external_pointer``; a
    ``DataView`` shares the JSArrayBufferView header (so ``byte_length`` is
    in the same place) but stores a single ``data_pointer``.  The DataView
    layout is from the Torque definitions, not confirmed on an image; a
    wrong offset yields a status rather than garbage.
    """
    p = profile
    sandboxed = p.abi.buffer_sandboxed
    if sandboxed is None and p.external_pointers_are_handles:
        # Sizes and pointers are encoded on such a build, and which slots
        # hold them is only known once a TypedArray has confirmed a layout.
        return _BufferRead(0, None, SANDBOX_LAYOUT_UNCONFIRMED)
    if p.compressed and not p.external_pointers_are_handles and p.abi.buffer_model is None:
        return _BufferRead(0, None, PRE_SANDBOX_LAYOUT_UNCONFIRMED)
    if family != "ArrayBuffer" and not _views_an_arraybuffer(p, proc_layer, addr):
        return _BufferRead(0, None, NOT_A_VIEW)
    try:
        if family == "ArrayBuffer":
            raw = p.read_uint64(proc_layer, addr + p.arraybuffer_byte_length_off)
        else:
            raw = p.read_uint64(proc_layer, addr + p.typedarray_byte_length_off)
        byte_length = _buffer_size(raw, bool(sandboxed))
        variable_note = ""
        if byte_length == 0:
            # V8 stores 0 on purpose for a growable SharedArrayBuffer and for
            # a view that tracks its buffer's length, and computes the real
            # length when asked (P5-10).
            byte_length, variable_note = _variable_length(p, proc_layer, addr, family, bool(sandboxed))
            if byte_length == 0:
                return _BufferRead(0, None, variable_note or "empty")
        if byte_length > BUFFER_LENGTH_CEILING:
            return _BufferRead(byte_length, None, "implausible length")
        data_addr = _buffer_data_address(p, proc_layer, addr, family)
        if not data_addr or not proc_layer.is_valid(data_addr, 1):
            return _BufferRead(byte_length, None, "backing store not captured", data_addr)
        # --max-size caps the read; it does not decide whether the buffer is
        # worth reporting.  Dropping anything larger silently loses exactly
        # the multi-megabyte payloads worth finding.
        wanted = byte_length
        notes = [variable_note] if variable_note else []
        if max_bytes and wanted > max_bytes:
            wanted = max_bytes
            notes.append(f"truncated to --max-size {max_bytes}")
        readable = _readable_prefix(proc_layer, data_addr, wanted)
        if readable <= 0:
            return _BufferRead(byte_length, None, "backing store not captured", data_addr)
        if readable < wanted:
            # N is the run from the start to the first page that is not in
            # the image, and the status says so (R-094).
            notes.append(
                f"partial: {readable} of {byte_length} bytes captured "
                f"(read up to the first page not in the image)"
            )
        return _BufferRead(
            byte_length,
            proc_layer.read(data_addr, readable, pad=True),
            "; ".join(notes) or "ok",
            data_addr,
        )
    except Exception as exc:
        vollog.debug(f"{family} payload read failed at {hex(addr)}: {exc}")
        return _BufferRead(0, None, f"unreadable: {exc}")


def read_arraybuffer_payload(profile, proc_layer, addr, max_bytes=0x100000):
    """The bytes behind a JSArrayBuffer, or ``None``; see ``read_buffer``."""
    return read_buffer(profile, proc_layer, addr, "ArrayBuffer", max_bytes).data


def read_typedarray_payload(profile, proc_layer, addr, max_bytes=0x100000):
    """The bytes a JSTypedArray views, or ``None``; see ``read_buffer``."""
    return read_buffer(profile, proc_layer, addr, "TypedArray", max_bytes).data


def read_dataview_payload(profile, proc_layer, addr, max_bytes=0x100000):
    """The bytes a JSDataView exposes, or ``None``; see ``read_buffer``."""
    return read_buffer(profile, proc_layer, addr, "DataView", max_bytes).data


#: Objects one expansion opens at most, and the deepest --depth accepted.
#: Without them the work was the fan-out to the power of the depth: 0.11,
#: 3.4 and 103 seconds at depths 2, 3 and 4 on a small live heap (R-017).
EXPAND_MAX_OBJECTS = 20_000
EXPAND_MAX_DEPTH = 10


def new_expansion_state():
    """The memory one command's expansions share: objects already opened
    (with the depth that was left) and the objects it may still open."""
    return {"budget": EXPAND_MAX_OBJECTS, "opened": {}}


def expand_heap_value(profile, proc_layer, value, depth=1, _seen=None, _state=None):
    """Resolve a property value, following object references ``depth`` levels.

    Every plugin stopped one level down: a property whose value was an object
    rendered as ``<Widget @ 0x...>`` and the analyst had to re-run against that
    address, repeatedly, to see anything.  The interesting structure in a heap
    is nested -- a request holds headers, a socket holds a peer address -- so
    walk it here instead.

    Cycles are the norm in a JS heap (``parent``/``self``/``globalThis``), so
    addresses already on the current path render as ``<cycle -> 0x...>`` rather
    than being followed again.  An object already opened elsewhere in the
    same expansion with at least as much depth left is referred to
    afterwards (``<T @ 0x...: shown above>``); met again with more depth
    left, it is opened again, deeper, so that what --depth promises is shown
    wherever the object is reached (P3-11).  One expansion opens at most
    EXPAND_MAX_OBJECTS objects (R-017); pass the same ``_state`` to several
    expansions to share that budget between them (P3-13).
    """
    p = profile
    if _seen is None:
        _seen = set()
    if _state is None:
        _state = new_expansion_state()
    if not isinstance(value, int):
        return str(value)
    if isinstance(value, AccessorRef):
        return describe_heap_value(p, proc_layer, value)

    for addr in _address_candidates(value):
        if addr <= 0 or not proc_layer.is_valid(addr, p.tagged_size):
            continue
        map_addr = p.read_pointer(proc_layer, addr)
        if not map_addr:
            continue
        vm = parse_map(map_addr, p, proc_layer)
        if not vm or not vm.valid:
            continue

        # Strings, functions, oddballs, holes, numbers and symbols are
        # already terminal: their one-line rendering is the whole value, so
        # depth does not apply.  Opening a HeapNumber printed its float bits
        # as a bogus array length instead of the number.
        it = vm.instance_type
        _confirm_number_types(p, proc_layer, map_addr, it)
        if (
            p.abi.is_oddball(it)
            or is_string(it)
            or getattr(vm, "is_callable", 0)
            or p.abi.is_symbol(it)
            or is_hole(p, proc_layer, addr, map_addr)
            or read_number(p, proc_layer, addr, it) is not None
        ):
            return describe_heap_value(p, proc_layer, value)
        if depth <= 0:
            return describe_heap_value(p, proc_layer, value)
        if addr in _seen:
            return f"<cycle -> {hex(addr)}>"
        if _state["opened"].get(addr, -1) >= depth:
            return f"<{vm.type_name} @ {hex(addr)}: shown above>"
        if _state["budget"] <= 0:
            return f"<{vm.type_name} @ {hex(addr)}: not opened, {EXPAND_MAX_OBJECTS} objects already shown>"
        # A Proxy opened as an object would be parsed as a JSObject whose
        # "properties" are its target and handler words; a Date or Promise
        # has nothing to open.  Their reading is the value.
        wrapped = None
        builtin = _builtin_name(vm, p, proc_layer)
        if (
            builtin in _TERMINAL_RICH_NAMES
            or _buffer_family(vm, p, proc_layer)
            or _looks_like_proxy(p, proc_layer, addr, vm)
        ):
            rich = _rich_value_text(p, proc_layer, addr, vm)
            if rich is not None:
                if builtin not in _WRAPPER_NAMES and not (
                    builtin in _COLLECTION_NAMES and _collection_not_captured(p, proc_layer, addr)
                ):
                    return rich
                # A wrapper may hold elements and properties of its own
                # (new String('abc')[5] = x): shown with its value, below,
                # when it has any (P3-06).  So may a collection whose entries
                # are missing: they are all that is left of it (P9-16).
                wrapped = rich

        try:
            obj = _build_object_for_map(addr, vm, proc_layer)
        except Exception as e:
            vollog.debug(f"Error expanding object at {hex(addr)}: {e}")
            return describe_heap_value(p, proc_layer, value)

        data = getattr(obj, "data", None)
        _state["budget"] -= 1
        _state["opened"][addr] = depth

        if isinstance(data, list):
            # An array's elements are `[name, kind, value, ...]`.  Requiring a
            # dict here meant --depth never followed an array at all, so the
            # nesting an analyst is actually chasing -- a list of request
            # objects, a socket pool -- collapsed to "<Array @ 0x...>".
            _seen = _seen | {addr}
            elements = []
            for item in data:
                if not (isinstance(item, list) and len(item) > 1):
                    elements.append(str(item))
                    continue
                kind = item[1]
                if kind == "smi":
                    elements.append(item[2] if len(item) > 2 else None)
                elif kind == "hole":
                    elements.append("<hole>")
                elif kind == "value":
                    elements.append(item[3])
                elif kind == "string":
                    text = item[3] if len(item) > 3 else item[2]
                    if len(item) > 4 and item[4]:
                        text = f"{text}{item[4]}"  # its cut mark (S8-22)
                    elements.append(text)
                elif len(item) > 2 and isinstance(item[2], int):
                    elements.append(
                        expand_heap_value(p, proc_layer, item[2], depth - 1, _seen, _state)
                    )
                elif kind == "unknown object" and len(item) > 2:
                    # A function, a buffer, any object of a type that is
                    # neither a plain object nor an array: its record holds
                    # the address as text.  Named or opened, as the root
                    # array's listing does; it read <unknown object 0x...>
                    # (P9-03).
                    elements.append(
                        expand_heap_value(
                            p, proc_layer, HeapRef(int(str(item[2]), 16)), depth - 1, _seen, _state
                        )
                    )
                elif len(item) > 2:
                    elements.append(f"<{kind} {item[2]}>")
                else:
                    elements.append(str(item))
            # What the root array's listing marks, a value's listing marks
            # too: an array of 70,000 elements reached with --depth ended at
            # [65535] without a word (S8-22).
            marks = {}
            shown = sum(1 for item in data if isinstance(item, list) or _is_bare_element(item))
            if getattr(obj, "data_truncated", False):
                marks["__truncated__"] = (
                    f"first {shown} of {getattr(obj, 'length', shown)} elements"
                )
            notes = [str(item) for item in data if not isinstance(item, list)]
            if getattr(obj, "sparse", False):
                # Dictionary elements: the position says nothing, the index does.
                if notes:
                    marks[NOT_CAPTURED_KEY] = "; ".join(notes)
                return {
                    "__type__": vm.type_name,
                    "__address__": hex(addr),
                    "__length__": getattr(obj, "length", len(elements)),
                    **{item[0]: rendered for item, rendered in zip(data, elements)
                       if isinstance(item, list)},
                    **marks,
                }
            return {
                "__type__": vm.type_name,
                "__address__": hex(addr),
                "__length__": getattr(obj, "length", len(elements)),
                "elements": elements,
                **marks,
            }

        if wrapped is not None and isinstance(data, dict):
            if builtin in _WRAPPER_NAMES:
                # A String wrapper's own "length" is an accessor, not its own.
                data = {k: v for k, v in data.items() if str(k).startswith("[") or k not in ("length",)}
            else:
                # Its unnamed words are V8's own, as in the bulk listing.
                data = {k: v for k, v in data.items() if not str(k).startswith("slot_")}
        if not isinstance(data, dict) or not data:
            return wrapped if wrapped is not None else describe_heap_value(p, proc_layer, value)

        _seen = _seen | {addr}
        return {
            "__type__": vm.type_name,
            "__address__": hex(addr),
            **({"__value__": wrapped} if wrapped is not None else {}),
            **{
                k: expand_heap_value(p, proc_layer, v, depth - 1, _seen, _state)
                for k, v in data.items()
            },
        }

    return describe_heap_value(p, proc_layer, value)


def _rich_value_text(profile, proc_layer, addr, vm):
    """Render the object at ``addr`` as itself when its type has a reading.

    A RegExp, a Date or a bound function says far more as its value than as
    ``<Type @ 0x...>``.  Selection is by the recovered type name rather than an
    instance-type number, because those are Torque-assigned and drift.
    """
    own = getattr(vm, "type_name", "") or ""
    # Every built-in read here has an instance type of its own; an object of
    # a program's class called Promise, Date or Map is a plain object, and
    # its own properties are what it holds.  By name alone a class Promise
    # rendered as 'Promise {<rejected>: 1}' (N08-01).  An instance of a
    # SUBCLASS (class Cache extends Map; Node's SafeMap) has the built-in's
    # type and layout under its own name: the built-in is found up its
    # prototype chain (P3-04).
    name = _builtin_name(vm, profile, proc_layer)
    if name and name != own and name in _SUBCLASSABLE_BUILTINS:
        rich = _builtin_value_text(profile, proc_layer, addr, vm, name)
        return f"{own} [{rich}]" if rich is not None else None
    return _builtin_value_text(profile, proc_layer, addr, vm, name)


def object_reading(profile, proc_layer, addr, vm) -> Optional[str]:
    """The reading an object has of its own, as its one-line text, or None.

    What a property value shows when it holds the object (a buffer's length
    and bytes, Map and Set entries, a Promise's state, a Date, a RegExp, a
    wrapped primitive, an Error, a wasm object), for the object met by
    itself: at --address, by --proto-address and in the bulk plugins, which
    showed none of it (P4-09).  A plain object, an array, a string or a
    function has none.
    """
    try:
        if vm is None or is_string(vm.instance_type) or getattr(vm, "is_callable", 0):
            return None
        if _buffer_family(vm, profile, proc_layer):
            summary = buffer_summary(profile, proc_layer, addr, vm)
            if summary is not None:
                return summary
        return _rich_value_text(profile, proc_layer, addr, vm)
    except Exception as exc:
        vollog.debug(f"No reading for the object at {hex(addr)}: {exc}")
        return None


def collection_entries(profile, proc_layer, addr, vm) -> List[Tuple[str, str]]:
    """``[(key, value)]`` of the Map, Set, WeakMap or WeakSet at ``addr``,
    every entry read (up to COLLECTION_MAX_ENTRIES): a value cell shows
    eight, and nothing showed the ninth (P4-12).  A Set's value is its
    member, under its position."""
    name = _builtin_name(vm, profile, proc_layer)
    if name not in _COLLECTION_NAMES:
        return []
    reader = read_weak_collection if name.startswith("Weak") else read_collection
    collection = reader(profile, proc_layer, addr, is_map=name.endswith("Map"))
    if not collection:
        return []
    out = []
    for n, (key, value) in enumerate(collection["entries"], 1):
        if name.endswith("Map"):
            out.append((str(key), str(value)))
        else:
            out.append((str(n), str(key)))
    if collection["truncated"]:
        out.append(("...", f"{collection['size']} entries, the first {len(collection['entries'])} read"))
    return out


def element_texts(profile, proc_layer, data) -> List[Tuple[str, str]]:
    """``[(name, text)]`` for an array's decoded element records.

    :class:`V8Array` keeps each element as ``[name, kind, value, ...]``;
    the bulk plugins printed those records as they are, addresses in
    decimal and object elements undescribed (P4-15).  A note the decoder
    added (a store not in the image) keeps an empty name.
    """
    out = []
    for position, item in enumerate(data or []):
        if _is_bare_element(item):
            # A decimal array: without a name of their own all its values
            # went under one key, and only the last was printed (P9-01).
            out.append((f"[{position}]", str(item)))
            continue
        if not (isinstance(item, list) and len(item) >= 2):
            out.append(("", str(item)))
            continue
        name, kind = str(item[0]), item[1]
        if name.startswith("Property "):
            name = f"[{name[len('Property '):]}]"
        if kind == "smi" and len(item) > 2:
            text = str(item[2])
        elif kind == "hole":
            text = "<hole>"
        elif kind == "string" and len(item) > 3:
            text = f'"{_coerce_text(item[3])}"' + (item[4] if len(item) > 4 and item[4] else "")
        elif kind == "value" and len(item) > 3:
            text = str(item[3])
        elif kind in ("object", "array", "unknown object") and len(item) > 2:
            try:
                ref = item[2] if isinstance(item[2], int) else int(str(item[2]), 16)
                text = describe_heap_value(profile, proc_layer, HeapRef(ref))
            except (TypeError, ValueError):
                text = f"<{kind} {item[2]}>"
        elif len(item) > 2:
            ref = item[2]
            text = f"<{kind} {hex(ref) if isinstance(ref, int) else ref}>"
        else:
            text = f"<{kind}>"
        out.append((name, text))
    return out


def array_named_properties(proc_layer, obj):
    """``{name: value}`` of the named properties an array has of its own,
    besides ``length`` and its elements: a template's ``raw``, an object
    stored on an array, ``Array.prototype``'s methods.  The listings showed
    only the elements, and 98 arrays on Node-RED had no listed twin (S7-10).

    The array is read once more as an object, as V8 keeps those properties:
    in the PropertyArray and the map's descriptors, like any object's.  What
    is not a named property (elements, raw slot dumps, markers) is left out.
    """
    mp = getattr(obj, "map", None)
    if mp is None or getattr(mp, "profile", None) is None:
        return {}
    try:
        named = V8Object(int(obj.address), mp, proc_layer).data
    except Exception as exc:
        vollog.debug(f"Named properties of the array at {hex(int(obj.address))} not read: {exc}")
        return {}
    return {
        str(k): v
        for k, v in (named or {}).items()
        if str(k) != "length" and not str(k).startswith(("[", "slot_")) and not _is_marker_key(k)
    }


def bulk_object_data(profile, proc_layer, obj):
    """One object as the bulk plugins print it, JSON-ready: a string's text;
    an array's elements (a list, or a dict by index when the array is
    sparse); else the own properties, each resolved to its reading, with the
    object's own reading first under ``__value__``.

    V8ExtractProps resolved values, V8InstanceTypeAddr printed them raw and
    V8JSONExporter stored an array as one text of internal records; the
    three now print the same thing (P4-15), and a Map or a Date shows what
    it holds instead of ``{}`` (P4-09).
    """
    data = getattr(obj, "data", None)
    mp = getattr(obj, "map", None)
    addr = int(getattr(obj, "address", 0) or 0)
    if profile is None:
        return data  # no process to resolve values in (library use)
    if isinstance(data, (str, bytes)) or data is None:
        if isinstance(data, bytes):
            return data.decode("utf-8", "replace")
        return data + _string_cut(obj, data) if data else data
    if isinstance(data, list):
        texts = element_texts(profile, proc_layer, data)
        if getattr(obj, "data_truncated", False) and int(getattr(obj, "length", 0) or 0) > len(data):
            # The rest was not read (S7-21); the list becomes a dict by index.
            texts.append(("__truncated__", f"first {len(data)} of {obj.length} elements"))
        for k, v in array_named_properties(proc_layer, obj).items():
            # Its own named properties too (S7-10); the list becomes a dict.
            try:
                texts.append((k, describe_heap_value(profile, proc_layer, v)))
            except Exception:
                texts.append((k, str(v)))
        if all(name.startswith("[") and name[1:-1].isdigit() and int(name[1:-1]) == i
               for i, (name, _text) in enumerate(texts)):
            return [text for _name, text in texts]
        return {name or "__note__": text for name, text in texts}
    reading = object_reading(profile, proc_layer, addr, mp) if mp is not None else None
    out = {}
    if reading is not None:
        out["__value__"] = reading
    if isinstance(data, dict):
        for k, v in data.items():
            if reading is not None and str(k).startswith("slot_"):
                continue
            try:
                out[str(k)] = describe_heap_value(profile, proc_layer, v)
            except Exception:
                out[str(k)] = str(v)
    return out


def _builtin_value_text(profile, proc_layer, addr, vm, name):
    """The reading of the object at ``addr`` as the built-in ``name``."""
    if name == "RegExp":
        return read_regexp(profile, proc_layer, addr)
    if name == "Date":
        return read_date(profile, proc_layer, addr)
    if name in _COLLECTION_NAMES:
        # The collection's own shape is the check: three leading Smis whose
        # counts agree with the table size.  A JS object that merely happens to
        # be called Map -- and Node has more than one -- fails it and falls
        # through, the same lesson V8Modules learned the hard way.
        reader = read_weak_collection if name.startswith("Weak") else read_collection
        collection = reader(profile, proc_layer, addr, is_map=name.endswith("Map"))
        if collection is None:
            if _collection_not_captured(profile, proc_layer, addr):
                return f"<{name} @ {hex(addr)}: its entries are not in the image>"
            return None
        entries = collection["entries"]
        shown = []
        for key, value in entries[:COLLECTION_SHOWN_ENTRIES]:
            shown.append(f"{key} => {value}" if name.endswith("Map") else f"{key}")
        # Said whenever the cell holds fewer than were read, not only when
        # the reading itself stopped (P9-08).
        more = ", ..." if collection["truncated"] or len(entries) > len(shown) else ""
        return f"{name}({collection['size']}) {{{', '.join(shown)}{more}}}"
    buffer = buffer_summary(profile, proc_layer, addr, vm)
    if buffer is not None:
        return buffer
    if name == "Promise":
        return read_promise(profile, proc_layer, addr)
    if name == "WeakRef":
        return read_weak_ref(profile, proc_layer, addr, vm)
    if name == "Proxy" or _looks_like_proxy(profile, proc_layer, addr, vm):
        return read_proxy(profile, proc_layer, addr)
    if name in _WRAPPER_NAMES:
        return read_primitive_wrapper(profile, proc_layer, addr, vm, name)
    if _is_error_map(vm):
        return read_error(profile, proc_layer, addr, vm)
    if name in ("Module", "Instance", "Memory"):
        # WebAssembly objects, told from Node's own Module class by their
        # prototypes' Symbol.toStringTag; a Memory is also checked by shape.
        kind = wasm_kind_of_map(profile, proc_layer, vm)
        if kind == "module":
            return _wasm_module_text(profile, proc_layer, addr)
        if kind == "instance":
            return _wasm_instance_text(profile, proc_layer, addr)
        if name == "Memory":
            return read_wasm_memory(profile, proc_layer, addr)
    return None


def read_wasm_memory(profile, proc_layer, addr) -> Optional[str]:
    """``Memory -> ArrayBuffer(65536) [...]`` for a WebAssembly.Memory, or None.

    WasmMemoryObject (wasm-objects.tq) is a JSObject whose first word after
    the header is ``array_buffer``, followed by ``maximum_pages`` (a Smi,
    -1 when unbounded) within the next two words: right after it on Node 22
    / V8 12.4 (S10's K135 DebugPrint), one word later on Electron 45 / V8
    15.6 (measured: ``0x2a201264abc``: buffer, a pointer, then Smi -1).  The
    memory showed as ``<Memory @ 0x...>`` with its bytes one pointer away
    (the rest of F22).  A JS class that happens to be called Memory is told
    apart by the buffer word, which must be an ArrayBuffer by its map's
    family, and by that Smi.
    """
    p = profile
    t = p.tagged_size
    slot = addr + p.jsobject_inobject_off
    if not proc_layer.is_valid(slot, 3 * t):
        return None
    buffer = p.read_pointer(proc_layer, slot)
    following = [p.read_raw_tagged(proc_layer, slot + i * t) for i in (1, 2)]
    if not buffer or not any(w is not None and p.is_smi(w) for w in following):
        return None
    if not proc_layer.is_valid(buffer, t):
        return None
    buffer_map = p.read_pointer(proc_layer, buffer)
    bm = parse_map(buffer_map, p, proc_layer) if buffer_map else None
    if bm is None or not bm.valid or _buffer_family(bm, p, proc_layer) != "ArrayBuffer":
        return None
    summary = buffer_summary(p, proc_layer, buffer, bm)
    return f"Memory -> {summary}" if summary else None

# ---------------------------------------------------------------------------
# WebAssembly: modules carved from memory and the heap objects that own them
# ---------------------------------------------------------------------------

#: A wasm binary starts with the magic and version 1 (binary format 1.0).
WASM_MAGIC = b"\x00asm\x01\x00\x00\x00"
WASM_SECTION_NAMES = {
    0: "custom", 1: "type", 2: "import", 3: "function", 4: "table", 5: "memory",
    6: "global", 7: "export", 8: "start", 9: "element", 10: "code", 11: "data",
    12: "datacount", 13: "tag",
}
#: Position of each section id in the order a module must follow (the core
#: specification with the exception-handling proposal's tag section);
#: custom sections (0) may appear anywhere.
WASM_SECTION_ORDER = {0: 0, 1: 1, 2: 2, 3: 3, 4: 4, 5: 5, 13: 6, 6: 7, 7: 8, 8: 9, 9: 10, 12: 11, 10: 12, 11: 13}
_WASM_EXTERNAL_KINDS = {0: "func", 1: "table", 2: "memory", 3: "global", 4: "tag"}
#: Bytes read first when a module is carved; doubled while the walk says
#: "truncated", up to the caller's cap.
WASM_FIRST_READ = 0x10000
#: A section header: its id byte and a LEB128 u32 length of at most five bytes.
WASM_SECTION_HEADER_MAX = 6
#: The chase from a WasmModuleObject's Managed<NativeModule> to the wire
#: bytes: C++ objects followed breadth-first, this many pointer-sized words
#: per object, this deep, this many objects at most.  Measured on Node 22 /
#: V8 12.4 (2026-10-26): Foreign -> +216 -> +136 -> {data, 36}, three hops.
WASM_CHASE_WIDTH = 48
WASM_CHASE_DEPTH = 4
WASM_CHASE_BUDGET = 3000
#: Symbol.toStringTag of the WebAssembly prototypes (wasm-js.cc), the one
#: thing that tells WebAssembly.Module's map from Node's Module.
WASM_TAGS = {
    "WebAssembly.Module": "module",
    "WebAssembly.Instance": "instance",
    "WebAssembly.Memory": "memory",
}


class WasmModuleInfo:
    """What a walk over a wasm binary found: its exact length, its sections,
    the import and export names, the module name if a `name` section gives
    one; ``status`` is "ok", "truncated" (the bytes end inside a section)
    or why the walk stopped early."""

    __slots__ = ("length", "sections", "imports", "exports", "name", "status",
                 "memory_pages", "functions", "start", "needed")

    def __init__(self):
        self.length = 0
        self.sections: List[Tuple[int, str, int]] = []
        self.imports: List[str] = []
        self.exports: List[str] = []
        self.name = ""
        self.status = "ok"
        self.memory_pages: Optional[Tuple[int, Optional[int]]] = None
        self.functions = 0
        self.start: Optional[int] = None
        #: For a "truncated" walk: how many bytes the section it stopped in
        #: says the binary has at least.
        self.needed = 0

    @property
    def export_names(self) -> List[str]:
        return [e.rsplit(":", 1)[0] for e in self.exports]


def _wasm_leb128(data: bytes, pos: int, limit: int) -> Tuple[int, int]:
    """``(value, next position)`` of the unsigned LEB128 at ``pos``."""
    result = shift = 0
    for _ in range(10):
        if pos >= limit:
            raise ValueError("LEB128 runs past the end")
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            return result, pos
    raise ValueError("LEB128 too long")


def _wasm_name(data: bytes, pos: int, limit: int) -> Tuple[str, int]:
    n, pos = _wasm_leb128(data, pos, limit)
    if pos + n > limit:
        raise ValueError("name runs past the end")
    return data[pos:pos + n].decode("utf-8", "replace"), pos + n


def _wasm_limits(data, pos, limit):
    flags, pos = _wasm_leb128(data, pos, limit)
    lo, pos = _wasm_leb128(data, pos, limit)
    hi = None
    if flags & 1:
        hi, pos = _wasm_leb128(data, pos, limit)
    return (lo, hi), pos


def _wasm_skip_importdesc(body, q, kind):
    if kind == 0:
        _t, q = _wasm_leb128(body, q, len(body))
    elif kind == 1:
        q += 1
        _l, q = _wasm_limits(body, q, len(body))
    elif kind == 2:
        _l, q = _wasm_limits(body, q, len(body))
    elif kind == 3:
        q += 2
    elif kind == 4:
        q += 1
        _t, q = _wasm_leb128(body, q, len(body))
    else:
        raise ValueError(f"import kind {kind}")
    return q


def _wasm_module_name(body: bytes) -> str:
    """The module name from a ``name`` custom section (subsection 0), or ""."""
    try:
        _s, q = _wasm_name(body, 0, len(body))
        while q < len(body):
            sub = body[q]
            q += 1
            size, q = _wasm_leb128(body, q, len(body))
            if sub == 0:
                mname, _ = _wasm_name(body, q, q + size)
                return mname
            q += size
    except (ValueError, IndexError):
        pass
    return ""


def parse_wasm_module(data: bytes, max_len: Optional[int] = None) -> Optional[WasmModuleInfo]:
    """Walk the wasm binary at the start of ``data``.

    Returns None when the magic is absent or no section parses.  The memory
    after a module holds whatever came next, so the walk ends the module at
    the first implausible section header -- an id above 13, a section out of
    order, an empty section, a custom section without a readable name --
    rather than failing it; ``status`` is "truncated" when a section's
    declared size runs past the bytes given.
    """
    if not data.startswith(WASM_MAGIC):
        return None
    info = WasmModuleInfo()
    limit = len(data) if max_len is None else min(len(data), max_len)
    pos = 8
    last_id = 0
    while pos < limit:
        try:
            sid = data[pos]
            size, after = _wasm_leb128(data, pos + 1, limit)
        except (ValueError, IndexError):
            break
        # Section ids are not in the order the format requires: tag (13)
        # comes after memory, datacount (12) before code.  Compared as
        # numbers, a module was cut off at either one, with status ok (R-015;
        # a test module of V8's own was read as 70 of its 287 bytes).
        if (
            sid not in WASM_SECTION_ORDER
            or (sid and WASM_SECTION_ORDER[sid] <= WASM_SECTION_ORDER.get(last_id, 0))
            or size == 0
        ):
            break
        end = after + size
        if end > limit:
            if not info.sections:
                return None
            info.status = "truncated"
            info.length = limit
            info.needed = end
            return info
        body = data[after:end]
        name = WASM_SECTION_NAMES[sid]
        if sid == 0:
            try:
                cname, _ = _wasm_name(body, 0, len(body))
            except (ValueError, IndexError):
                break
            if not cname or not cname.isprintable():
                break
            name = f"custom:{cname}"
            if cname == "name":
                info.name = _wasm_module_name(body)
        try:
            if sid == 2:
                count, q = _wasm_leb128(body, 0, len(body))
                for _ in range(count):
                    mod, q = _wasm_name(body, q, len(body))
                    field, q = _wasm_name(body, q, len(body))
                    kind = body[q]
                    q += 1
                    q = _wasm_skip_importdesc(body, q, kind)
                    info.imports.append(f"{mod}.{field}")
            elif sid == 3:
                info.functions, _ = _wasm_leb128(body, 0, len(body))
            elif sid == 5:
                count, q = _wasm_leb128(body, 0, len(body))
                if count:
                    info.memory_pages, q = _wasm_limits(body, q, len(body))
            elif sid == 7:
                count, q = _wasm_leb128(body, 0, len(body))
                for _ in range(count):
                    field, q = _wasm_name(body, q, len(body))
                    kind = body[q]
                    q += 1
                    _idx, q = _wasm_leb128(body, q, len(body))
                    info.exports.append(f"{field}:{_WASM_EXTERNAL_KINDS.get(kind, kind)}")
            elif sid == 8:
                info.start, _ = _wasm_leb128(body, 0, len(body))
        except (ValueError, IndexError) as exc:
            if not info.sections:
                return None
            info.status = f"malformed {name} section: {exc}"
            break
        info.sections.append((sid, name, size))
        if sid:
            last_id = sid
        pos = end
        info.length = pos
    if not info.sections:
        return None
    return info


def read_wasm_bytes(proc_layer, addr, max_bytes) -> Tuple[bytes, Optional[WasmModuleInfo]]:
    """The wasm binary at ``addr`` (at most ``max_bytes``) and its walk.

    Reads the captured prefix only -- padding a missing page with zeros would
    end the module silently at the page -- in growing chunks while the walk
    says the bytes end inside a section.
    """
    want = min(WASM_FIRST_READ, max_bytes) if max_bytes else WASM_FIRST_READ
    data = b""
    info = None
    while True:
        readable = _readable_prefix(proc_layer, addr, want)
        if readable <= 0:
            return b"", None
        data = proc_layer.read(addr, readable, pad=True)
        info = parse_wasm_module(data)
        if info is None:
            return data, None
        if readable < want or (max_bytes and want >= max_bytes):
            break
        if info.status != "truncated":
            if info.length + WASM_SECTION_HEADER_MAX <= len(data):
                break
            # The walk ended where the bytes read end, or so close to it that
            # the next section's header (an id and a LEB128 length, at most
            # six bytes) was cut: that is the end of a section, not
            # necessarily of the module.  A read that stopped there dropped
            # every later section and still said ok (the sql.js page's
            # 74,132-byte data section; one byte short of a header was
            # enough).
            want *= 4
        elif max_bytes and info.needed > max_bytes:
            # A section that says it is longer than --max-bytes: reading on
            # to --max-bytes cost 21 MiB for a 17-byte header, and a program
            # can plant thousands (R-091, S8-20).  Said, not read.
            info.status = f"truncated: a section needs {info.needed:,} bytes, over --max-bytes"
            break
        else:
            # Past the section that needs more, so that the next section's
            # header is in the bytes read too.
            want = max(want * 4, info.needed + WASM_FIRST_READ)
        want = min(want, max_bytes) if max_bytes else want
    return data[:info.length], info


_WASM_RULES = None


def _wasm_rules():
    global _WASM_RULES
    if _WASM_RULES is None:
        _WASM_RULES = yara.compile(
            source="rule wasm_magic { strings: $m = { 00 61 73 6d 01 00 00 00 } condition: $m }"
        )
    return _WASM_RULES


#: How many wasm binaries the carving walks in one process (S8-20).
WASM_CARVE_MAX_HITS = 10000


def carve_wasm_modules(proc_layer, max_bytes, address_range=None):
    """Yield ``(address, bytes, info)`` for every wasm binary in the process.

    The sweep is the whole address space, not the V8 cage: a NativeModule
    keeps its wire bytes in the C++ heap, and so does the ArrayBuffer the
    script compiled them from.  Every hit is walked; the same bytes at two
    addresses are two hits (the caller folds them by digest).
    """
    hits = 0
    for address, _rule, _ident, _off in scan_process_for_yara(proc_layer, [_wasm_rules()], address_range):
        # Every hit costs a read and a walk, also one whose bytes do not
        # parse: each is counted (the first form counted only those that did).
        hits += 1
        if hits > WASM_CARVE_MAX_HITS:
            # A process holds a handful of wasm binaries; tens of thousands
            # of valid headers were planted (S8-20).  Said, not walked.
            vollog.warning(
                f"More than {WASM_CARVE_MAX_HITS:,} wasm binaries in one process: "
                f"carving stopped at {address:#x}"
            )
            return
        data, info = read_wasm_bytes(proc_layer, address, max_bytes)
        if info is None:
            continue
        yield address, data, info


def wasm_wire_bytes_from(proc_layer, start) -> Tuple[int, int]:
    """``(address, length)`` of the wire bytes a C++ pointer leads to, or
    ``(0, 0)``.

    A WasmModuleObject's first field is a Managed<NativeModule>: a Foreign
    whose address is a C++ object, two or three pointers away from the
    NativeModule's ``wire_bytes_`` -- an owned vector ``{data, size}`` whose
    data starts with the wasm magic.  Those C++ layouts move with every V8
    release and no v8dbg symbol names them, so the chase is breadth-first
    over pointer-sized words with a budget rather than a table of offsets.
    """
    if not start or start & 7 or not proc_layer.is_valid(start, 8):
        return 0, 0
    queue = collections.deque([(start, 0)])
    seen = set()
    while queue and len(seen) < WASM_CHASE_BUDGET:
        cur, depth = queue.popleft()
        if cur in seen or cur & 7 or not proc_layer.is_valid(cur, 8):
            continue
        seen.add(cur)
        try:
            raw = proc_layer.read(cur, 8 * WASM_CHASE_WIDTH, pad=True)
        except Exception:
            continue
        words = struct.unpack(f"<{WASM_CHASE_WIDTH}Q", raw)
        for i, word in enumerate(words):
            if not (0x10000 < word < (1 << 47)) or word & 7 or not proc_layer.is_valid(word, 8):
                continue
            if proc_layer.read(word, 8, pad=True) == WASM_MAGIC:
                length = words[i + 1] if i + 1 < len(words) else 0
                return word, length if 8 < length < (1 << 32) else 0
            if depth < WASM_CHASE_DEPTH:
                queue.append((word, depth + 1))
    return 0, 0


def wasm_wire_bytes_for_foreign(profile, proc_layer, foreign, candidates=()) -> Tuple[int, int, str]:
    """``(address, length, note)`` of the wire bytes behind the Managed
    Foreign at ``foreign``; ``(0, 0, why)`` when they are not reached.

    Unsandboxed, the Foreign holds a raw C++ pointer after its map word.
    Sandboxed, it holds a handle into the isolate's *own* external pointer
    table -- not the shared one that holds external strings' entries, which
    is the table F27 located.  On the Electron 45 and Edge 156 images
    (2026-10-26) the handle's index (8249, 8218) fell in a segment of that
    table that neither capture held, so the table is found the way the
    string table was: the 64 KiB reservation whose entry leads, by the
    chase, to a wasm binary.  Found once, it is kept on the profile.
    """
    p = profile
    t = p.tagged_size
    if not proc_layer.is_valid(foreign + t, 4):
        return 0, 0, "Foreign not captured"
    if not p.external_pointers_are_handles:
        addr, length = wasm_wire_bytes_from(proc_layer, p.read_uint64(proc_layer, foreign + t))
        return (addr, length, "") if addr else (0, 0, "wire bytes not reached from the native module")
    handle = p.read_uint32(proc_layer, foreign + t)
    if not handle or handle & ((1 << EXTERNAL_POINTER_INDEX_SHIFT) - 1):
        return 0, 0, f"sandboxed: {handle:#x} is not an external pointer handle"
    known = getattr(p, "isolate_pointer_table", 0)
    tables = [known] if known else list(candidates)
    for table in tables:
        pointer, _tag = resolve_external_pointer(p, proc_layer, handle, table)
        if not pointer or pointer & 7:
            continue
        addr, length = wasm_wire_bytes_from(proc_layer, pointer)
        if addr:
            if not known:
                p.isolate_pointer_table = table
                vollog.info(f"V8 sandbox: isolate external pointer table at {table:#x} (a wasm module's handle led to its bytes)")
            return addr, length, ""
    where = f"table {known:#x}" if known else f"{len(tables)} candidate table(s)"
    return 0, 0, f"sandboxed: handle {handle:#x} led to no wasm binary through {where}"


def wasm_kind_of_map(profile, proc_layer, mp) -> Optional[str]:
    """``"module"``, ``"instance"`` or ``"memory"`` when ``mp`` is the map of
    a WebAssembly object, by the Symbol.toStringTag its prototype carries
    ("WebAssembly.Module" and so on); None otherwise.  Cached per map: the
    name route says "Module" for Node's CommonJS Module too."""
    p = profile
    cache = getattr(p, "wasm_kinds", None)
    if cache is None:
        cache = p.wasm_kinds = {}
    addr = getattr(mp, "address", 0)
    if addr in cache:
        return cache[addr]
    name = getattr(mp, "type_name", "") or ""
    if name not in ("Module", "Instance", "Memory"):
        return None
    kind = None
    proto = getattr(mp, "prototype", 0)
    try:
        if proto and proc_layer.is_valid(proto, p.tagged_size):
            proto_map = parse_map(p.read_pointer(proc_layer, proto), p, proc_layer)
            if proto_map is not None and proto_map.valid:
                props = V8Object(proto, proto_map, proc_layer).data
                tag = props.get("Symbol(Symbol.toStringTag)")
                if isinstance(tag, int) and tag:
                    text = _read_full_string(p, proc_layer, tag)
                    kind = WASM_TAGS.get(text)
    except Exception as exc:
        vollog.debug(f"toStringTag of map {addr:#x} unreadable: {exc}")
    if kind is not None and kind != name.lower():
        kind = None
    cache[addr] = kind
    return kind


def read_wasm_module_object(profile, proc_layer, addr, max_bytes=0, candidates=()) -> Optional[dict]:
    """The WasmModuleObject at ``addr``: its script name, and its wire bytes
    when the chase reaches them (``note`` says why not).  None when no field
    is a Foreign or a Script.  ``candidates`` are the pointer-table starts a
    sandboxed build's handle is tried against."""
    p = profile
    t = p.tagged_size
    mp = parse_map(p.read_pointer(proc_layer, addr), p, proc_layer)
    if mp is None or not mp.valid:
        return None
    size = getattr(mp, "instance_size", 0) or 0
    result = {"address": addr, "script": "", "data_addr": 0, "length": 0, "bytes": b"", "info": None, "note": ""}
    for i in range(3, min(size, 8)):
        field = p.read_pointer(proc_layer, addr + i * t)
        if not field or not proc_layer.is_valid(field, t):
            continue
        fmap = parse_map(p.read_pointer(proc_layer, field), p, proc_layer)
        if fmap is None or not fmap.valid:
            continue
        if not result["data_addr"] and (getattr(fmap, "instance_size", 0) or 0) <= 3 and not fmap.type_name.startswith(("Script",)):
            # A Foreign: map word and one address.  Chase it.
            data_addr, length, note = wasm_wire_bytes_for_foreign(p, proc_layer, field, candidates)
            if data_addr:
                result["data_addr"] = data_addr
                data, info = read_wasm_bytes(proc_layer, data_addr, max_bytes or length or 0)
                result["bytes"], result["info"] = data, info
                result["length"] = info.length if info else length
            else:
                result["note"] = note
            continue
        if not result["script"]:
            result["script"] = _wasm_script_name(p, proc_layer, field)
    if not result["data_addr"] and not result["script"]:
        return None
    return result


def _wasm_script_name(profile, proc_layer, script) -> str:
    """The ``wasm://wasm/<hash>`` name of a wasm Script, or "".  V8 12.4 and
    15.6 keep it in ``name``; V8 8.4 leaves ``name`` undefined and puts the
    URL in ``source_url`` (word 13 on Node 14), so the Script's words are
    tried in turn."""
    p = profile
    t = p.tagged_size
    slots = [p.script_name_off] + [i * t for i in range(2, 18) if i * t != p.script_name_off]
    for off in slots:
        if not proc_layer.is_valid(script + off, t):
            break
        raw = p.read_raw_tagged(proc_layer, script + off)
        if raw is None or p.is_smi(raw) or not raw:
            continue
        name = p.to_object_address(raw, script)
        if not proc_layer.is_valid(name, t):
            continue
        try:
            text = _read_full_string(p, proc_layer, name)
        except Exception:
            continue
        if text.startswith("wasm://") or text.startswith("wasm-"):
            return text
    return ""


def read_wasm_instance_object(profile, proc_layer, addr) -> Optional[dict]:
    """The WasmInstanceObject at ``addr``: its module object and the names its
    exports object carries.  The module slot is the one whose target's map
    is a WebAssembly.Module map; the exports object follows it on every
    version (wasm-objects.tq, 8.4 to 15.6)."""
    p = profile
    t = p.tagged_size
    mp = parse_map(p.read_pointer(proc_layer, addr), p, proc_layer)
    if mp is None or not mp.valid:
        return None
    # The tagged fields follow the raw ones, and how many raw words come
    # first depends on the version: 3 on 12.4+ (trusted_data), 16 on 8.4,
    # 26 on 9.4 (memory start/size/mask, stack limits, table pointers, ...;
    # measured on Node 16: module at word 26, exports at 27, of 40).
    # So the whole object is searched, bounded by its own instance size.
    size = getattr(mp, "instance_size", 0) or 0
    for i in range(3, min(size, 64) if size else 24):
        field = p.read_pointer(proc_layer, addr + i * t)
        if not field or not proc_layer.is_valid(field, t):
            continue
        fmap = parse_map(p.read_pointer(proc_layer, field), p, proc_layer)
        if fmap is None or not fmap.valid or wasm_kind_of_map(p, proc_layer, fmap) != "module":
            continue
        exports = p.read_pointer(proc_layer, addr + (i + 1) * t)
        names: List[str] = []
        if exports and proc_layer.is_valid(exports, t):
            emap = parse_map(p.read_pointer(proc_layer, exports), p, proc_layer)
            if emap is not None and emap.valid:
                try:
                    # Marker keys (__not_captured__, __truncated__) are no export names (P3-20).
                    names = [
                        k for k in V8Object(exports, emap, proc_layer).data
                        if not k.startswith(("slot_", "[")) and not _is_marker_key(k)  # S8-23
                    ]
                except Exception as exc:
                    vollog.debug(f"exports object {exports:#x} unreadable: {exc}")
        return {"address": addr, "module": field, "exports_object": exports, "exports": names}
    return None


def _wasm_module_text(profile, proc_layer, addr) -> Optional[str]:
    """``Module(36 bytes, exports s10)`` for a WebAssembly.Module."""
    found = read_wasm_module_object(profile, proc_layer, addr)
    if found is None:
        return None
    info = found["info"]
    parts = []
    if found["length"]:
        parts.append(f"{found['length']} bytes")
    if info is not None and info.exports:
        parts.append("exports " + ", ".join(info.export_names[:6]) + (", ..." if len(info.exports) > 6 else ""))
    if info is not None and info.imports:
        parts.append("imports " + ", ".join(info.imports[:4]) + (", ..." if len(info.imports) > 4 else ""))
    if found["script"] and not parts:
        parts.append(found["script"])
    return f"Module({', '.join(parts)})" if parts else "Module(wire bytes not reached)"


def _wasm_instance_text(profile, proc_layer, addr) -> Optional[str]:
    """``Instance(exports s10)`` for a WebAssembly.Instance."""
    found = read_wasm_instance_object(profile, proc_layer, addr)
    if found is None:
        return None
    if found["exports"]:
        shown = ", ".join(found["exports"][:8]) + (", ..." if len(found["exports"]) > 8 else "")
        return f"Instance(exports {shown})"
    return f"Instance(module @ {found['module']:#x})"


def _accessor_side_text(profile, proc_layer, raw, anchor) -> str:
    """One half of an AccessorPair: a function's name, or "" for none."""
    p = profile
    if raw is None or p.is_smi(raw):
        return ""
    addr = p.to_object_address(raw, anchor)
    if not addr or not proc_layer.is_valid(addr, p.tagged_size):
        return ""
    if is_oddball(p, proc_layer, addr):
        return ""  # null/undefined: no getter or no setter
    map_addr = p.read_pointer(proc_layer, addr)
    mp = parse_map(map_addr, p, proc_layer) if map_addr else None
    if mp is None or not mp.valid:
        return ""
    if getattr(mp, "is_callable", 0):
        return read_function_name(p, proc_layer, addr) or f"<function @ {hex(addr)}>"
    return f"<{mp.type_name} @ {hex(addr)}>"


def read_accessor_pair(profile, proc_layer, addr) -> Optional[str]:
    """``{get: name, set: name}`` for the AccessorPair at ``addr``, or None.

    ``AccessorPair extends Struct { getter: Object; setter: Object; }`` --
    the two tagged words after the map word on every layout.
    """
    p = profile
    t = p.tagged_size
    if not addr or not proc_layer.is_valid(addr, 3 * t):
        return None
    # An AccessorInfo -- a native accessor such as a function's length,
    # name and prototype -- keeps its *name* where a pair keeps its getter,
    # and that name was shown as the getter: '{get: <String @ ...>}'
    # (P4-08).  A getter is never a String or a Symbol.
    # V8 14.6 put `data` ahead of `name` (accessors.tq), so the name is the
    # second word there, and Node 26's process.title read '{set: <String
    # @ ...>}' (found while repairing P5-05).  Either word being a Name
    # makes it an AccessorInfo.
    for word in (1, 2):
        raw = p.read_raw_tagged(proc_layer, addr + word * t)
        if raw is None or p.is_smi(raw) or raw & 3 == 3:
            continue
        target = p.to_object_address(raw, addr + word * t)
        if target and proc_layer.is_valid(target, t):
            tmap = p.read_pointer(proc_layer, target)
            if tmap and proc_layer.is_valid(tmap + p.map_instance_type_off, 2):
                it = p.read_uint16(proc_layer, tmap + p.map_instance_type_off)
                if is_string(it) or p.abi.is_symbol(it):
                    return "{native accessor}"
    getter = _accessor_side_text(p, proc_layer, p.read_raw_tagged(proc_layer, addr + t), addr + t)
    setter = _accessor_side_text(
        p, proc_layer, p.read_raw_tagged(proc_layer, addr + 2 * t), addr + 2 * t
    )
    if not getter and not setter:
        return None
    parts = []
    if getter:
        parts.append(f"get: {getter}")
    if setter:
        parts.append(f"set: {setter}")
    return "{" + ", ".join(parts) + "}"


def read_symbol_text(profile, proc_layer, addr, recursion_depth=0) -> str:
    """``Symbol(description)`` for the Symbol at ``addr``, or "" if it is
    not one.  A private symbol carries its C++ name as the description
    (``Symbol(error_stack_symbol)``), which is how V8's own hidden
    properties are told apart."""
    p = profile
    try:
        map_addr = p.read_pointer(proc_layer, addr)
        if not map_addr:
            return ""
        if not p.abi.is_symbol(p.read_uint16(proc_layer, map_addr + p.map_instance_type_off)):
            return ""
        desc_addr = p.read_pointer(proc_layer, addr + p.symbol_description_off)
        if not desc_addr:
            return "Symbol()"
        desc_map = p.read_pointer(proc_layer, desc_addr)
        if desc_map and is_string(p.read_uint16(proc_layer, desc_map + p.map_instance_type_off)):
            name = _read_seq_name(p, proc_layer, desc_addr, recursion_depth + 1)
            if name:
                return f"Symbol({name})"
        return "Symbol()"
    except Exception:
        return ""


#: ``JSPromise::StatusBits`` -- the low two bits of the flags Smi.
_PROMISE_STATUS = {0: "pending", 1: "fulfilled", 2: "rejected"}


def read_promise(profile, proc_layer, addr):
    """``Promise {<fulfilled>: value}`` for the JSPromise at ``addr``, or None.

    ``JSPromise`` is a JSObject header, ``reactions_or_result`` and a
    ``flags`` Smi whose low two bits are the status (checked on Node 14 /
    V8 8.4 and Node 22 / V8 12.4: instance size 48 on both).  The result
    slot holds the reactions list while pending, so it is only read once
    the status says it is a result.  A settled promise is where an async
    fetch left its response, or an async failure its Error.
    """
    p = profile
    t = p.tagged_size
    raw = p.read_raw_tagged(proc_layer, addr + 4 * t)
    if raw is None or not p.is_smi(raw):
        return None
    flags = p.smi_value(raw)
    # status (2) + has_handler + handled_hint + is_silent + async task id (22)
    if flags < 0 or flags >= (1 << 28):
        return None
    status = _PROMISE_STATUS.get(flags & 3)
    if status is None:
        return None
    if status == "pending":
        return "Promise {<pending>}"
    slot = addr + 3 * t
    value = p.decode_value(p.read_raw_tagged(proc_layer, slot), slot)
    return f"Promise {{<{status}>: {describe_heap_value(p, proc_layer, value)}}}"


def read_weak_ref(profile, proc_layer, addr, vm) -> Optional[str]:
    """``WeakRef {target: ...}`` for the JSWeakRef at ``addr``, or None.

    ``JSWeakRef extends JSObject { target }`` (js-weak-refs.tq, every
    version here): the word after the JSObject header, a strong-tagged word
    (measured on the sample), ``undefined`` once the target was collected.
    The planted WeakRef read 'WeakRef' and nothing about its target
    (P5-14)."""
    p = profile
    if getattr(vm, "instance_size", 0) < 4:
        return None
    slot = addr + p.jsobject_inobject_off
    value = p.decode_value(p.read_raw_tagged(proc_layer, slot), slot)
    if not isinstance(value, HeapRef):
        return None
    text = describe_heap_value(p, proc_layer, value)
    if text == "undefined":
        return "WeakRef {<target collected>}"
    return f"WeakRef {{target: {text}}}"


def _receiver_kind(profile, proc_layer, addr) -> Optional[str]:
    """``"receiver"``, ``"null"``, or None for anything else at ``addr``."""
    p = profile
    if not addr or not proc_layer.is_valid(addr, p.tagged_size):
        return None
    if is_oddball(p, proc_layer, addr):
        return "null" if read_oddball_name(p, proc_layer, addr) == "null" else None
    map_addr = p.read_pointer(proc_layer, addr)
    mp = parse_map(map_addr, p, proc_layer, 1) if map_addr else None
    if mp is None or not mp.valid or not mp._is_js_receiver():
        return None
    return "receiver"


def _looks_like_proxy(profile, proc_layer, addr, vm) -> bool:
    """A JSProxy by shape: a four- or five-word dictionary-mode receiver
    whose prototype is null and whose words 2 and 3 are JS receivers (or
    null, once revoked).

    The name route may not reach ``Proxy``: the map's prototype is null,
    so ``prototype.constructor`` yields nothing and the transition root is
    the only chance.  The shape is unambiguous -- a plain object's third
    word is its elements array, never a receiver.
    """
    p = profile
    # Four words to V8 13.6; V8 14.6 appended `flags` (an int32, padded on
    # 8-byte builds), a fifth word, and every proxy of Node 26, Electron 45,
    # Edge and Chrome was an unnamed internal object (P5-02).
    if not getattr(vm, "is_dict", 0) or getattr(vm, "instance_size", 0) not in (4, 5):
        return False
    try:
        proto = p.read_pointer(proc_layer, vm.address + p.map_prototype_off)
        if not proto or read_oddball_name(p, proc_layer, proto) != "null":
            return False
        target = _receiver_kind(p, proc_layer, p.read_pointer(proc_layer, addr + 2 * p.tagged_size))
        handler = _receiver_kind(p, proc_layer, p.read_pointer(proc_layer, addr + 3 * p.tagged_size))
    except Exception:
        return False
    return target is not None and handler is not None


def read_proxy(profile, proc_layer, addr):
    """``Proxy {target: ..., handler: ...}`` for the JSProxy at ``addr``.

    ``JSProxy``: map, ``properties_or_hash``, ``target``, ``handler`` (both
    oracles).  A proxy is how a loader hides what a property read really
    does, so the handler is the object to inspect next.  Both slots are
    checked to be receivers (or null: a revoked proxy), else None.
    """
    p = profile
    t = p.tagged_size
    try:
        target = p.read_pointer(proc_layer, addr + 2 * t)
        handler = p.read_pointer(proc_layer, addr + 3 * t)
    except Exception:
        return None
    kinds = (_receiver_kind(p, proc_layer, target), _receiver_kind(p, proc_layer, handler))
    if None in kinds:
        return None
    if kinds == ("null", "null"):
        return "Proxy {<revoked>}"
    return (
        f"Proxy {{target: {describe_heap_value(p, proc_layer, HeapRef(target))}, "
        f"handler: {describe_heap_value(p, proc_layer, HeapRef(handler))}}}"
    )


#: The private symbol V8 keeps an Error's captured stack under: V8 8.4
#: names it ``stack_trace_symbol``, 12.4 ``error_stack_symbol``.
_ERROR_STACK_KEYS = ("Symbol(error_stack_symbol)", "Symbol(stack_trace_symbol)")


def _error_stack_key(mp) -> str:
    """The descriptor name holding the stack, or ""."""
    names = [d.name for d in getattr(mp, "descriptors", []) if d.name]
    for key in _ERROR_STACK_KEYS:
        if key in names:
            return key
    for name in names:
        if name.startswith("Symbol(") and "stack" in name:
            return name
    return ""


def _is_error_map(mp) -> bool:
    """An Error by shape: it carries the private stack property, or it is
    named like one and has a ``message``."""
    if _error_stack_key(mp):
        return True
    name = getattr(mp, "type_name", "") or ""
    if not name.endswith("Error"):
        return False
    return any(d.name == "message" for d in getattr(mp, "descriptors", []))


def _error_stack_text(profile, proc_layer, value, depth=0) -> str:
    """The stack a private stack property holds: the formatted text, or a
    count of the captured frames when it was never formatted.

    The slot holds a String once ``error.stack`` has been read, a
    FixedArray of call sites before that (both oracles), or on newer
    builds an ``ErrorStackData`` struct whose first field is one of those.
    """
    p = profile
    if not isinstance(value, int) or value <= 0 or not isinstance(value, HeapRef):
        return ""
    addr = int(value)
    try:
        map_addr = p.read_pointer(proc_layer, addr)
        mp = parse_map(map_addr, p, proc_layer, 1) if map_addr else None
        if mp is None or not mp.valid:
            return ""
        if is_string(mp.instance_type):
            return _read_full_string(p, proc_layer, addr)
        if is_variable_size(mp):
            n = p.read_array_length(proc_layer, addr)
            return f"<unformatted stack, {n} entries>" if n else "<unformatted stack>"
        if depth == 0:
            inner = p.read_pointer(proc_layer, addr + p.tagged_size)
            return _error_stack_text(p, proc_layer, HeapRef(inner), 1) if inner else ""
    except Exception as exc:
        vollog.debug(f"Error stack read failed at {hex(addr)}: {exc}")
    return ""


def read_error(profile, proc_layer, addr, mp):
    """``TypeError: message | stack: ...`` for the Error at ``addr``.

    The message is an own data property; the stack sits under a private
    symbol that ``%DebugPrint`` shows and the descriptor keys name.  An
    error that was thrown and caught is often the only trace of what a
    payload tried and failed to do -- the stack names the functions.
    """
    p = profile
    name = getattr(mp, "type_name", "") or "Error"
    try:
        message = V8Object.read_named_property(p, proc_layer, addr, mp, "message")
        key = _error_stack_key(mp)
        stack_value = (
            V8Object.read_named_property(p, proc_layer, addr, mp, key) if key else None
        )
    except Exception as exc:
        vollog.debug(f"Error read failed at {hex(addr)}: {exc}")
        return None
    text = ""
    if isinstance(message, str):
        text = message
    elif isinstance(message, HeapRef):
        text = _read_full_string(p, proc_layer, int(message))
    out = f"{name}: {text}" if text else name
    stack = _error_stack_text(p, proc_layer, stack_value)
    if stack:
        out += f" | stack: {stack}"
    return out


#: Constructors whose instances are ``JSPrimitiveWrapper``: ``new String("x")``.
_WRAPPER_NAMES = frozenset({"String", "Number", "Boolean", "Symbol", "BigInt"})


def read_primitive_wrapper(profile, proc_layer, addr, vm, name=None):
    """``[String: "x"]`` for a ``JSPrimitiveWrapper``, or None.

    The wrapped value is the word after the JSObject header (both
    oracles).  The map is named after the constructor, which is also what
    a user class of that name would be called, so the value's own kind
    must agree with the name before the reading is trusted.
    """
    p = profile
    if name is None:
        name = getattr(vm, "type_name", "") or ""
    if name not in _WRAPPER_NAMES or is_string(vm.instance_type):
        return None
    slot = addr + 3 * p.tagged_size
    raw = p.read_raw_tagged(proc_layer, slot)
    if raw is None or raw == 0:
        return None
    if p.is_smi(raw):
        return f"[Number: {p.smi_value(raw)}]" if name == "Number" else None
    value = p.to_object_address(raw, slot)
    if value <= 0 or not proc_layer.is_valid(value, p.tagged_size):
        return None
    map_addr = p.read_pointer(proc_layer, value)
    if not map_addr:
        return None
    it = p.read_uint16(proc_layer, map_addr + p.map_instance_type_off)
    _confirm_number_types(p, proc_layer, map_addr, it)
    abi = p.abi
    agrees = {
        "String": is_string(it),
        "Number": abi.is_heap_number(it),
        "Boolean": abi.is_oddball(it)
        and read_oddball_name(p, proc_layer, value) in ("true", "false"),
        "Symbol": abi.is_symbol(it),
        "BigInt": abi.is_bigint(it),
    }[name]
    if not agrees:
        return None
    return f"[{name}: {describe_heap_value(p, proc_layer, HeapRef(value))}]"


#: Types whose rich reading is the whole value: ``--depth`` does not open
#: them as objects.  An Error is not here -- its own properties (Node's
#: ``code``, ``syscall``, ``address``, ``port``) are worth expanding.
_TERMINAL_RICH_NAMES = frozenset(
    {"RegExp", "Date", "Map", "Set", "WeakMap", "WeakSet", "Promise", "Proxy"}
) | _WRAPPER_NAMES

#: Built-ins a program can extend whose instances the readers above read.
_SUBCLASSABLE_BUILTINS = frozenset(
    {"RegExp", "Date", "Map", "Set", "WeakMap", "WeakSet", "Promise"}
) | _WRAPPER_NAMES
#: Prototype levels walked to find the built-in a subclass extends.
BUILTIN_PROTOTYPE_LEVELS = 4
#: Map address -> the built-in found up its prototype chain ("" for none).
#: Cleared by ``reset_process_state``.
_BUILTIN_BY_MAP: Dict[int, str] = {}


def _builtin_name(vm, profile=None, proc_layer=None) -> str:
    """The built-in whose reader applies to objects of map ``vm``.

    The map's own name when that is a built-in's, or "" for a plain object
    whatever it is called (N08-01).  Otherwise, given the process, the first
    built-in up the prototype chain: ``class Cache extends Map`` gives an
    instance of the Map type named Cache, whose prototype ``Cache.prototype``
    has the prototype ``Map.prototype`` (constructor ``Map``).  Node's own
    SafeMap, SafeSet and SafePromise are such subclasses.  Before this an
    instance showed none of its contents (P3-04).  Only a map whose type is
    not the plain-object type is walked: ``Object.create(Map.prototype)`` is
    a plain object and stays one.
    """
    name = getattr(vm, "type_name", "") or ""
    it = getattr(vm, "instance_type", None)
    if it == JS_OBJECT_TYPE:
        return ""
    if name in _SUBCLASSABLE_BUILTINS or profile is None or proc_layer is None:
        return name
    if it is None or is_string(it) or is_variable_size(vm) or getattr(vm, "is_callable", 0):
        return name
    key = int(getattr(vm, "address", 0) or 0)
    if key in _BUILTIN_BY_MAP:
        return _BUILTIN_BY_MAP[key] or name
    found = ""
    current = vm
    for _ in range(BUILTIN_PROTOTYPE_LEVELS):
        proto = getattr(current, "prototype", 0)
        if not proto:
            break
        try:
            proto_map = parse_map(profile.read_pointer(proc_layer, proto), profile, proc_layer)
            if not proto_map or not proto_map.valid:
                break
            ctor = _prototype_constructor(profile, proc_layer, proto, proto_map)
            ctor_name = read_function_name(profile, proc_layer, ctor) if ctor else ""
        except Exception:
            break
        if ctor_name in _SUBCLASSABLE_BUILTINS:
            found = ctor_name
            break
        # P4-10: the constructor's own chain.  'class SafeMap extends
        # Map' makes Map the prototype of the function SafeMap, and that link
        # stays when Node cuts the chain of SafeMap.prototype (makeSafe sets
        # its prototype to null), which is where the walk above ends.
        parent = ctor
        for _level in range(BUILTIN_PROTOTYPE_LEVELS):
            if not parent:
                break
            try:
                parent_map = parse_map(profile.read_pointer(proc_layer, parent), profile, proc_layer)
                parent = getattr(parent_map, "prototype", 0) if parent_map and parent_map.valid else 0
                parent_name = read_function_name(profile, proc_layer, parent) if parent else ""
            except Exception:
                break
            if parent_name in _SUBCLASSABLE_BUILTINS:
                found = parent_name
                break
        if found:
            break
        current = proto_map
    if key:
        _BUILTIN_BY_MAP[key] = found
    return found or name


def _address_candidates(value) -> List[int]:
    """Where a stored property value may point.

    A :class:`HeapRef` is an address and nothing else.  A plain int may be
    a Smi or (from older callers) an address, tagged or not, so both
    readings are tried -- which is the guess that made an odd Smi render as
    whatever object sat at ``value - 1``.
    """
    if isinstance(value, HeapRef):
        return [int(value)]
    return [value, value - 1] if value & 1 else [value]


def _is_global_proxy(profile, proc_layer, addr, vm) -> bool:
    """Is ``addr`` the JSGlobalProxy of a context -- what scripts call
    ``globalThis`` (``window`` in a page)?  Its map's prototype is the global
    object, a dictionary-mode object that keeps a pointer back to its proxy
    within the first words after its header (``global_proxy``; the fields
    before it changed between versions)."""
    p = profile
    try:
        proto = p.read_pointer(proc_layer, vm.address + p.map_prototype_off)
        if not proto or proto == addr:
            return False
        proto_map = parse_map(p.read_pointer(proc_layer, proto), p, proc_layer)
        if proto_map is None or not proto_map.valid or not getattr(proto_map, "is_dict", 0):
            return False
        for word in range(3, 7):
            if p.read_pointer(proc_layer, proto + word * p.tagged_size) == addr:
                return True
    except Exception:
        return False
    return False


#: Words of an unrecognised engine object shown when it is opened by address.
RAW_WORDS_SHOWN = 8


def _raw_words_text(profile, proc_layer, addr, vm) -> str:
    """The words after the map of an engine object, each as a Smi, a
    reference or raw bits, for an object that has no reading of its own."""
    p = profile
    size = getattr(vm, "instance_size", 0) or RAW_WORDS_SHOWN
    parts = []
    for i in range(1, min(size, RAW_WORDS_SHOWN + 1)):
        raw = p.read_raw_tagged(proc_layer, addr + i * p.tagged_size)
        if raw is None:
            parts.append(f"word {i}: not captured")
        elif p.is_smi(raw) and (p.compressed or raw & 0xFFFFFFFF == 0):
            parts.append(f"word {i}: Smi {p.smi_value(raw)}")
        else:
            parts.append(f"word {i}: 0x{raw:x}")
    return "; ".join(parts)


def _accessor_side_ok(profile, proc_layer, slot) -> bool:
    """Can the word at ``slot`` be one half of an AccessorPair: nothing, an
    oddball (null, undefined), a function, or an engine object (a
    FunctionTemplateInfo for an API accessor) -- never an array or a plain
    object, which a three-word JS object holds in the same words."""
    p = profile
    raw = p.read_raw_tagged(proc_layer, slot)
    if raw is None:
        return False
    if raw == 0 or p.is_smi(raw):
        return raw == 0
    target = p.to_object_address(raw, slot)
    map_addr = p.read_pointer(proc_layer, target) if target else 0
    mp = parse_map(map_addr, p, proc_layer, 1) if map_addr else None
    if mp is None or not mp.valid:
        return False
    if p.abi.is_oddball(mp.instance_type) or getattr(mp, "is_callable", 0):
        return True
    return not mp._is_js_receiver()


def internal_object_text(profile, proc_layer, addr, vm) -> Optional[Tuple[str, str]]:
    """``(kind, text)`` for an engine object that is not a JavaScript value
    but has a reading: a context cell (its value), an accessor pair (its
    getter and setter), a property cell of the global object (its name and
    value), the global proxy.  None for anything else.

    The plugins print such an object as ``<V8Internal_NNN @ address>``, and
    opening that address parsed it as a JavaScript object, whose "properties"
    were read out of whatever its second word pointed at (P5-06)."""
    p = profile
    t = p.tagged_size
    cell = read_context_cell(p, proc_layer, addr, vm.address)
    if cell is not None:
        state, value = cell
        text = str(value) if state in (CONTEXT_CELL_INT32, CONTEXT_CELL_FLOAT64) else describe_heap_value(p, proc_layer, value)
        return "ContextCell", text
    # The global proxy before the accessor pair: on Node 22 it is three
    # words too, and its elements array read as a setter, '{set: <Array
    # @ ...>}' (decoder-30 recheck).
    if _is_global_proxy(p, proc_layer, addr, vm):
        return "JSGlobalProxy", "globalThis"
    if getattr(vm, "instance_size", 0) == 3 and all(
        _accessor_side_ok(p, proc_layer, addr + word * t) for word in (1, 2)
    ):
        pair = read_accessor_pair(p, proc_layer, addr)
        if pair and pair != "{native accessor}":
            return "AccessorPair", pair
    if getattr(vm, "instance_size", 0) == 5 and proc_layer.is_valid(addr, 5 * t):
        details = p.read_raw_tagged(proc_layer, addr + 2 * t)
        name_addr = p.read_pointer(proc_layer, addr + t)
        if details is not None and p.is_smi(details) and name_addr:
            name_map = parse_map(p.read_pointer(proc_layer, name_addr), p, proc_layer)
            if name_map is not None and name_map.valid and (
                is_string(name_map.instance_type) or p.abi.is_symbol(name_map.instance_type)
            ):
                name = _read_full_string(p, proc_layer, name_addr) or read_symbol_text(p, proc_layer, name_addr)
                if name:
                    raw = p.read_raw_tagged(proc_layer, addr + 3 * t)
                    value = p.decode_value(raw, addr + 3 * t)
                    if p.smi_value(details) & 1:  # PropertyDetails kind: accessor
                        value = AccessorRef(value) if isinstance(value, HeapRef) else value
                    return "PropertyCell", f"{name} = {describe_heap_value(p, proc_layer, value)}"
    return None


def _unread_string_text(profile, proc_layer, addr) -> Optional[str]:
    """``<string @ 0x...>`` for the String at ``addr`` whose text came out
    empty although it has characters (they, or a string it is built from,
    are not in the image); None when it is the empty string (P4-17, P9-04)."""
    if profile.read_uint32(proc_layer, addr + profile.string_length_off) == 0:
        return None
    return f"<string @ {hex(addr)}>"


def _cut_mark(shown, total, what="characters"):
    """What follows a value the decoder stopped reading before its end
    (S7-21): a string of 67,108,864 characters printed as a quoted text of
    65,536 that ended like a whole value, and an array of 5,000,000
    elements stopped at [65535] without a word."""
    return f"\u2026 [first {shown} of {total} {what}]"


def _string_cut(s, text):
    """``_cut_mark`` for the V8String ``s`` whose decoded text is ``text``,
    or "" when the text is whole (or only a placeholder)."""
    if not text or getattr(s, "placeholder", False) or not getattr(s, "data_truncated", False):
        return ""
    shown = _utf16_units(text)
    total = int(getattr(s, "length", 0) or 0)
    return _cut_mark(shown, total) if total > shown else ""


def describe_heap_value(profile, proc_layer, value):
    """Human-readable rendering of a stored property value for display.

    Resolves a heap reference (tagged or untagged) to ``"text"`` for strings or
    ``<TypeName @ addr>`` for other objects; leaves plain numbers as-is.  Used by
    the reporting plugins so property values aren't just bare addresses.
    """
    if not isinstance(value, int):
        return str(value)
    p = profile
    if isinstance(value, WeakHeapRef):
        return "weak " + describe_heap_value(p, proc_layer, HeapRef(int(value)))
    if isinstance(value, AccessorRef):
        text = read_accessor_pair(p, proc_layer, int(value))
        if text:
            return text
    candidates = _address_candidates(value)
    for addr in candidates:
        if addr <= 0 or not proc_layer.is_valid(addr, p.tagged_size):
            if isinstance(value, HeapRef) and is_hole(p, proc_layer, addr):
                return "<hole>"  # its own page is missing (P9-17)
            continue
        map_addr = p.read_pointer(proc_layer, addr)
        if not map_addr:
            continue
        vm = parse_map(map_addr, p, proc_layer)
        if not vm or not vm.valid:
            continue
        it = vm.instance_type
        _confirm_number_types(p, proc_layer, map_addr, it)
        if is_hole(p, proc_layer, addr, map_addr):
            return "<hole>"
        if p.abi.is_oddball(it):
            return read_oddball_name(p, proc_layer, addr) or "undefined/null"
        number = read_number(p, proc_layer, addr, it)
        if number is not None:
            return str(number)
        if p.abi.is_symbol(it):
            return read_symbol_text(p, proc_layer, addr) or f"<Symbol @ {hex(addr)}>"
        rich = _rich_value_text(p, proc_layer, addr, vm)
        if rich is not None:
            return rich
        if is_string(it):
            s = V8String(addr, vm, proc_layer)
            txt = _coerce_text(getattr(s, "data", ""))
            if not txt:  # P4-17: the empty string is a value, not an unread one
                return _unread_string_text(p, proc_layer, addr) or '""'
            return f'"{txt}"{_string_cut(s, txt)}'
        if getattr(vm, "is_callable", 0):  # JSFunction / callable
            fname = read_function_name(p, proc_layer, addr)
            return (
                f"<function {fname} @ {hex(addr)}>"
                if fname
                else f"<function @ {hex(addr)}>"
            )
        if vm.address in (getattr(p, "meta_map_addrs", None) or ()) or vm.type_name == "V8Map":
            # A Map (its own map is a meta map).  A hidden class is never a
            # JavaScript value; where one is found as a variable's or a
            # property's value (X-03: Edge 135, a closure variable V8 itself
            # names 'f') that is said.
            return f"<V8Map @ {hex(addr)}> (an engine object, not a JavaScript value)"
        if (vm.type_name or "").startswith("V8Internal_"):
            internal = internal_object_text(p, proc_layer, addr, vm)
            if internal is not None:
                kind, text = internal
                if kind == "AccessorPair":
                    return text
                if kind == "JSGlobalProxy":
                    return f"<globalThis @ {hex(addr)}>"
                return f"<{kind} @ {hex(addr)}>"
        if vm.type_name in ("Object", "JSObject") and any(
            d.name == TO_STRING_TAG_KEY for d in (getattr(vm, "descriptors", None) or [])
        ):
            # Its own Symbol.toStringTag field: a module namespace keeps
            # "Module" in the object, not in its map (S7-30).
            tag = _heap_string_value(
                p, proc_layer, V8Object.read_named_property(p, proc_layer, addr, vm, TO_STRING_TAG_KEY)
            ).strip()
            if tag and is_valid_type_name(tag):
                return f"<{tag} @ {hex(addr)}>"
        return f"<{vm.type_name} @ {hex(addr)}>"
    # P4-03: only a reference that could not be read is an address; a
    # plain integer is a number whatever its size.
    return hex(value) if isinstance(value, HeapRef) else str(value)


def _reference_slots(heap, addresses) -> Dict[int, List[int]]:
    """Every aligned tagged slot that points at one of ``addresses``, in one
    pass: ``{target address: [slot addresses]}``.

    YARA caps the strings in a *rule* at 1,000, not the rules in a ruleset,
    so the targets are split across rules and the ruleset is scanned once.
    One scan per 1,000 targets -- the previous shape -- re-read the whole
    cage for every batch, and a heap with many hits is exactly the one where
    that matters.
    """
    profile = heap.profile
    targets = sorted({a for a in addresses if a})
    slots: Dict[int, List[int]] = {}
    if not targets:
        return slots
    rules = []
    by_identifier = {}
    for batch_index, batch_start in enumerate(
        range(0, len(targets), YARA_MAX_STRINGS_PER_RULE)
    ):
        batch = targets[batch_start : batch_start + YARA_MAX_STRINGS_PER_RULE]
        rule_name = f"v8_refs_{batch_index}"
        parts = []
        for index, addr in enumerate(batch):
            pattern = _tagged_ref_pattern(profile, addr)
            if not pattern:
                continue
            identifier = f"$s{index}"
            by_identifier[(rule_name, identifier)] = addr
            parts.append(f"{identifier} = {{ {pattern} }}")
        if parts:
            rules.append(
                f"rule {rule_name} {{ strings: {' '.join(parts)} condition: any of them }}"
            )
    if not rules:
        return slots
    try:
        compiled = yara.compile(source="\n".join(rules))
    except Exception as exc:
        vollog.debug(f"Reference scan rules failed to compile: {exc}")
        return slots
    for match in heap.scan([compiled]):
        if len(match) < 3:
            continue
        slot = match[0]
        target = by_identifier.get((match[1], match[2]))
        if target is None or slot % profile.tagged_size:
            continue  # unknown, or unaligned: coincidental bytes, not a slot
        slots.setdefault(target, []).append(slot)
    return slots


_STRING_INDIRECTIONS = {
    CONS_STRING_TAG: "cons",
    SLICED_STRING_TAG: "sliced",
    THIN_STRING_TAG: "thin",
}


def _string_indirection(mp) -> str:
    """``"cons"``/``"sliced"``/``"thin"`` when ``mp`` is such a string's map, else ""."""
    it = getattr(mp, "instance_type", None)
    if it is None or not is_string(it):
        return ""
    return _STRING_INDIRECTIONS.get(string_representation(it), "")


def _owner_rank(mp, field: str) -> int:
    """Lower is better: a JS object naming the field, a JS object, any other
    object, a string (which is a stepping stone, not an owner)."""
    it = getattr(mp, "instance_type", 0) or 0
    if is_string(it):
        return 3
    if it >= JS_RECEIVER_TYPE_FLOOR:
        return 0 if field else 1
    return 2


def _owners_of_slots(heap, slots: Dict[int, List[int]]):
    """``{target: [(owner, map, field, slot)]}`` for the slots of each target."""
    profile, layer = heap.profile, heap.layer
    found: Dict[int, List[Tuple[int, Any, str, int]]] = {}
    for target, slot_list in slots.items():
        owners = []
        seen_owner_slots = set()
        for slot in slot_list:
            if slot in seen_owner_slots:
                continue
            seen_owner_slots.add(slot)
            owner, mp = owner_of_slot(profile, layer, slot)
            if not owner or mp is None:
                continue
            field = field_name_for_offset(mp, slot - owner, profile)
            if not field:
                field = _context_variable_at(profile, layer, owner, slot)
            owners.append((owner, mp, field, slot))
        if owners:
            found[target] = owners
    return found


def _is_store(mp) -> bool:
    """A variable-size object that is not a string and not a JS object: an
    array's elements, a Map's or Set's hash table, a dictionary, a property
    array -- a holder whose own holder is the owner worth naming."""
    try:
        it = mp.instance_type
        profile = getattr(mp, "profile", None)
        if profile is not None and (profile.abi.is_bigint(it) or profile.abi.is_heap_number(it)):
            return False
        return not is_string(it) and it < JS_RECEIVER_TYPE_FLOOR and is_variable_size(mp)
    except Exception:
        return False


def _may_be_store(profile, proc_layer, addr, mp) -> bool:
    """Is the variable-size object at ``addr`` a store of tagged words, as
    an owner may be found in?  Not a string, a BigInt or a number, and its
    first words read as tagged values.  A BigInt's digits, read as a length,
    once 'held' the string after it, and its holder's field (maxBodyBytes)
    was given as the owner of an IP address (S11, decoder-29 recheck)."""
    try:
        it = mp.instance_type
        if is_string(it) or profile.abi.is_bigint(it) or profile.abi.is_heap_number(it):
            return False
        return _looks_like_tagged_array(profile, proc_layer, addr)
    except Exception:
        return False


def _context_variable_at(profile, proc_layer, owner, slot) -> str:
    """``name (closure variable)`` when ``owner`` is a Context and ``slot``
    one of its variables, else "".  The variables a closure keeps live in
    no object, and their owner was reported without a field (P4-13)."""
    try:
        if profile is None or proc_layer is None:
            return ""
        view = _looks_like_context(profile, proc_layer, owner)
        if view is None:
            return ""
        index = (slot - owner) // profile.tagged_size - 2
        for cslot, name, _text in context_variables(profile, proc_layer, view):
            if cslot == index:
                return f"{name} (closure variable)"
    except Exception as exc:
        vollog.debug(f"Context at {hex(owner)} not read for an owner: {exc}")
    return ""


def _store_field(profile, proc_layer, store, slot, owner2, mp2, slot2) -> str:
    """Name the place ``slot`` of the store ``store`` has in the object
    ``owner2`` that holds the store at ``slot2``: an element index, a Map's
    key, a Set member, a dictionary property.  "" when it cannot be told."""
    p = profile
    try:
        t = p.tagged_size
        index = (slot - store - p.array_data_off) // t
        offset2 = slot2 - owner2
        name = _builtin_name(mp2, p, proc_layer) if getattr(mp2, "instance_type", None) is not None else ""
        if name in _COLLECTION_NAMES:
            counts = [p.read_raw_tagged(proc_layer, store + p.array_data_off + i * t) for i in range(3)]
            if any(c is None or not p.is_smi(c) for c in counts):
                return f"({name} entry)"
            weak = name.startswith("Weak")
            first = 3 if weak else 3 + p.smi_value(counts[2])
            stride = 2 if weak or name.endswith("Set") else 3
            position = index - first
            if position < 0:
                return f"({name} entry)"
            if name.endswith("Set"):
                return f"({name} member)"
            if position % stride == 1:
                key = _describe_slot_value(p, proc_layer, slot - t)
                if key is not None and key is not _THE_HOLE:
                    return f"[{key}]"
                return f"({name} value)"
            return f"({name} key)"
        if offset2 == p.jsobject_elements_off:
            if looks_like_number_dictionary(p, proc_layer, store):
                # A sparse array's elements: {key, value, details} buckets,
                # so the slot's position is no index; the key before the
                # value is (S7-25: element 4,000,000,000 was named [11]).
                key = p.read_raw_tagged(proc_layer, slot - t)
                if key is not None and p.is_smi(key):
                    return f"[{p.smi_value(key)}]"
                big = _heap_number_index(p, proc_layer, key, slot - t) if key is not None else None
                return f"[{big}]" if big is not None else "(element)"
            return f"[{index}]"
        if offset2 == t:
            if getattr(mp2, "is_dict", 0):
                # A dictionary-mode object's properties: (key, value, details).
                key = _tagged_kind(p, proc_layer, slot - t)
                if key is not None and key[0] == "str":
                    text = _read_seq_name(p, proc_layer, key[1])
                    if text:
                        return text
                return "(property store)"
            # A fast object's PropertyArray: its fields follow the in-object
            # ones, and the map's descriptors name them.  Reading the word
            # before the slot as a key named process.versions.v8 '0.0.23',
            # the value of the property before it (decoder-29 recheck).
            if getattr(mp2, "field_index_reliable", False):
                wanted = V8Object.inobject_property_count(mp2) + index
                for descriptor in getattr(mp2, "descriptors", None) or []:
                    if not descriptor.unknown and descriptor.field_index == wanted:
                        return descriptor.name or "(property store)"
            return "(property store)"
    except Exception as exc:
        vollog.debug(f"Store at {hex(store)} not placed in its owner: {exc}")
    return ""


def resolve_string_owners(heap, addresses, copies=None):
    """Map each string address to the object and property that holds it.

    A hit tells you a string is on the heap; it does not tell you whose it is,
    and "a C2 URL was in memory somewhere" is a much weaker statement than
    "config.endpoint of this object is that URL".  Finding out means scanning
    for references to the string -- one pass for all the hits together.

    Every referrer is collected and the best is reported: a JS object with a
    named field over a bare JS object, over an internal array, over another
    string.  Two kinds of holder are stepping stones rather than owners, and
    their own referrers are resolved one level further: a cons, sliced or
    thin string that holds the hit, and a store -- an array's elements, a
    Map's or Set's table, a dictionary -- whose holder is named with the
    place the hit has in it (``[2]``, ``[S18-MAP-KEY]``, ``(Set member)``).
    Those were reported as not identified (P4-13).  A closure's variable is
    named from its Context.  ``copies`` maps an address to other addresses
    holding the same text (the same string recovered through several maps,
    or several live copies); their referrers count for it.

    Returns ``{string address: (owner address, type name, property name,
    referrer count)}``; a string nothing points at is simply absent.
    """
    copies = copies or {}
    primaries = [a for a in addresses if a]
    if not primaries:
        return {}
    every = set(primaries)
    for primary in primaries:
        every.update(a for a in copies.get(primary, ()) if a)
    referrers = _owners_of_slots(heap, _reference_slots(heap, every))

    # One more level for owners that are themselves strings, stores or a
    # closure variable's context cell (V8 14+: the Context points at the
    # cell, the cell at the value; P5-01).
    cells = {
        owner
        for found in referrers.values()
        for owner, mp, field, slot in found
        if not field and slot - owner == heap.profile.tagged_size
        and read_context_cell(heap.profile, heap.layer, owner, getattr(mp, "address", 0)) is not None
    }
    stepping_stones = {
        owner
        for found in referrers.values()
        for owner, mp, field, _slot in found
        if _string_indirection(mp) or (not field and _is_store(mp))
    } | cells
    parents = (
        _owners_of_slots(heap, _reference_slots(heap, stepping_stones))
        if stepping_stones
        else {}
    )

    out = {}
    for primary in primaries:
        candidates = []
        count = 0
        for addr in [primary] + list(copies.get(primary, ())):
            for owner, mp, field, slot in referrers.get(addr, []):
                count += 1
                kind = _string_indirection(mp)
                if owner in cells:
                    for owner2, mp2, field2, _slot2 in parents.get(owner, []):
                        if field2:
                            candidates.append((1, owner2, mp2, field2))
                if kind:
                    for owner2, mp2, field2, _slot2 in parents.get(owner, []):
                        via = f"{field2} (via {kind} string)" if field2 else f"(via {kind} string)"
                        candidates.append((_owner_rank(mp2, field2), owner2, mp2, via))
                elif not field and _is_store(mp):
                    for owner2, mp2, field2, slot2 in parents.get(owner, []):
                        place = _store_field(heap.profile, heap.layer, owner, slot, owner2, mp2, slot2)
                        # The store's own field is not the value's: no place,
                        # no candidate.
                        if place:
                            # Several holders are true at once (a Map and the
                            # array literal it was built from): a named
                            # property first, then a Map key or a collection
                            # membership, then an array index.
                            rank = _owner_rank(mp2, place)
                            if place.startswith("[") and place[1:-1].isdigit():
                                rank += 0.5
                            elif place.startswith(("[", "(")):
                                rank += 0.25
                            candidates.append((rank, owner2, mp2, place))
                rank = _owner_rank(mp, field)
                if field.endswith("(closure variable)"):
                    rank = 1  # named, but not an object's property
                candidates.append((rank, owner, mp, field))
        if not candidates:
            continue
        rank, owner, mp, field = min(candidates, key=lambda c: (c[0], c[1]))
        out[primary] = (owner, getattr(mp, "type_name", "") or "", field, count)
    return out


def owner_of_slot(profile, proc_layer, slot_addr, max_words=MAX_BACKWALK_WORDS):
    """Identify the object containing the tagged slot at ``slot_addr``.

    A reference scan finds the *slot*, not the object holding it.  V8 does not
    store a back link, so the containing object is found by stepping back a
    tagged word at a time looking for a valid map word whose object is large
    enough to reach the slot.  That is a search, not a lookup, so it is bounded
    and may legitimately come up empty -- callers report the slot either way
    rather than dropping the hit.
    """
    p = profile
    for words in range(max_words):
        candidate = slot_addr - words * p.tagged_size
        if candidate <= 0 or not proc_layer.is_valid(candidate, p.tagged_size):
            break
        try:
            map_addr = p.read_pointer(proc_layer, candidate)
            if not map_addr or not proc_layer.is_valid(map_addr, p.tagged_size):
                continue
            mp = parse_map(map_addr, p, proc_layer)
            if not mp or not mp.valid:
                continue
            size_words = getattr(mp, "instance_size", 0)
            # A variable-size object has no fixed extent in its map.  Right
            # after the header it is taken as before; further on, a store of
            # tagged words (an array's elements, a hash table, a dictionary,
            # a Context) is taken when its own length reaches the slot.  Only
            # element 0 of an array had an owner, and nothing in a Map, a Set
            # or a closure's context (P4-13).
            if not size_words:
                if words <= 2:
                    return candidate, mp
                if not _may_be_store(p, proc_layer, candidate, mp):
                    continue
                extent = None
                view = _looks_like_context(p, proc_layer, candidate)
                if view is not None:
                    extent = (2 + view.length) * p.tagged_size
                else:
                    length = p.read_array_length(proc_layer, candidate)
                    if length is not None and 0 <= length <= ARRAY_HARD_MAX_LENGTH:
                        extent = p.array_data_off + length * p.tagged_size
                if extent is not None and slot_addr - candidate < extent:
                    return candidate, mp
                continue
            if words < size_words:
                return candidate, mp
        except Exception:
            continue
    return 0, None


def field_name_for_offset(mp, offset, profile):
    """Name the in-object slot at ``offset``, when the map describes one.

    Only plain data fields occupy a slot: an accessor or a constant keeps its
    value in the descriptor itself.  Indexing the descriptor list directly
    therefore reports the wrong name for every field that follows a getter --
    confidently, which is worse than reporting none.  This mirrors the slot
    accounting in :class:`V8Object`.
    """
    if mp is None:
        return ""
    it = getattr(mp, "instance_type", None)
    if it is not None and (is_string(it) or it < JS_RECEIVER_TYPE_FLOOR):
        # For a non-receiver the second int-field byte is the constructor
        # function index, not a property start, so the arithmetic below is
        # meaningless.
        return ""
    start = getattr(mp, "in_obj_prop", 0) or 0
    slot = offset // profile.tagged_size - start
    if slot < 0:
        return ""
    fields = [d for d in (getattr(mp, "descriptors", None) or []) if not d.unknown]
    # Prefer the slot PropertyDetails records; fall back to position.
    if getattr(mp, "field_index_reliable", False):
        for descriptor in fields:
            if descriptor.field_index == slot:
                return descriptor.name or ""
        return ""
    if slot < len(fields):
        return fields[slot].name or ""
    return ""


# ===========================================================================
# One process's heap
# ===========================================================================
class V8Heap:
    """Everything known about the V8 heap of one process.

    Each plugin used to open with the same dozen lines -- check yara, walk the
    processes, detect the layout, scan for maps, validate them, learn the type
    registry -- copied nine times.  They had drifted: one called
    ``activate_registry`` in only one of its two modes, so the same map came
    back with a different type name depending on which flag was passed.  The
    prologue lives here now, and a plugin body starts from a heap rather than
    from a layer plus five loose variables.

    Maps are loaded on demand.  The plugins that work from a single address --
    ``--address``, and the referrer search -- never need the map census, which
    is the most expensive part of a run.
    """

    def __init__(self, pid, name, layer, profile, proc=None, census_store=None, image_id="", adapter=None):
        self.pid = pid
        self.name = name
        self.layer = layer
        self.profile = profile
        #: The OS process object, when the caller had one.  Only used for
        #: things the heap cannot answer, such as the command line.
        self.proc = proc
        #: The OS adapter that reads that object (``_WindowsProcesses`` or
        #: ``linux.v8heap``'s).
        self.adapter = adapter or _WINDOWS
        #: Where a map census can be replayed from and stored to (a
        #: :class:`V8Store`), and the image identity it is keyed under.
        self.census_store = census_store
        self.image_id = image_id
        self._valid_maps = None
        self._map_addresses = None
        self._abi_measured = False

    def measure_abi(self):
        """Settle the census-time ABI without parsing every map.

        From the census when one has run or can be replayed from the store
        (its snapshot carries the ABI), else from a bounded scan; see
        :func:`measure_abi_from_some_maps`.  The partial scan is not stored:
        it is not a census.
        """
        if self._abi_measured:
            return
        self._abi_measured = True
        if self._map_addresses is not None or self._valid_maps is not None:
            return
        if not getattr(self.profile, "meta_map_value", 0):
            return  # nothing to scan for: no meta map was found
        if self.census_store is not None:
            addresses = self._replayed_census(
                census_key(self.image_id, self.pid, self.profile)
            )
            if addresses is not None:
                self._map_addresses = addresses
                return
        try:
            measure_abi_from_some_maps(self.profile, self.layer)
        except Exception as exc:
            # The defaults still decode most builds; losing the heap over a
            # failed measurement would decode none.
            vollog.warning(f"PID {self.pid}: ABI not measured, defaults in use: {exc}")

    def locate_trusted_pointer_table(self):
        """Find the trusted pointer table of a sandboxed build from the VAD
        tree; see :func:`find_trusted_pointer_table`.  Needs the process."""
        p = self.profile
        if not p.compressed or getattr(p, "trusted_pointer_table", 0) or self.proc is None:
            return
        try:
            p.trusted_pointer_table = find_trusted_pointer_table(
                p, self.layer, pointer_table_candidates(self.proc, self.adapter)
            )
        except Exception as exc:
            vollog.debug(f"PID {self.pid}: trusted pointer table not located: {exc}")

    def locate_external_pointer_table(self):
        """Find the external pointer table of a sandboxed build (F27): from
        the VAD tree's 64 KiB candidates, confirmed through the process's
        own external strings.  Needs the maps, which it loads if it must:
        the strings are found through their maps.  Called on first use."""
        p = self.profile
        if not p.external_pointers_are_handles or p.external_pointer_table or self.proc is None:
            return True
        if getattr(self, "_loading_maps", False):
            return False  # a string read by the census came first; later
        try:
            ext_maps = self._external_string_maps()
            strings, ill_formed = sample_external_strings(
                p, self.layer,
                iter_object_addresses_multi(ext_maps, self.layer, EXTERNAL_TABLE_SCAN_PER_MAP),
            )
            if not strings:
                vollog.info(
                    f"PID {self.pid}: no external strings with well-formed handles to confirm "
                    f"a pointer table ({ill_formed} with ill-formed ones skipped)"
                )
                return True
            p.external_pointer_table = find_external_pointer_table(
                p, self.layer, pointer_table_candidates(self.proc, self.adapter), strings,
                self.proc, self.adapter,
            )
            if not p.external_pointer_table:
                vollog.info(
                    f"PID {self.pid}: no pointer-table candidate decodes its "
                    f"{len(strings)} sampled external strings ({ill_formed} with "
                    f"ill-formed handles skipped)"
                )
                return True
        except Exception as exc:
            # Said, and tried again on the next external string: in one of six
            # identical runs on VS Code's main process the search ended
            # without a table and every external source was 'not captured';
            # the five others found it, and debug logging hid the reason.
            self._ept_failures = getattr(self, "_ept_failures", 0) + 1
            vollog.warning(
                f"PID {self.pid}: the external pointer table search failed "
                f"({type(exc).__name__}: {exc}); "
                + ("it is tried again" if self._ept_failures < EXTERNAL_TABLE_SEARCH_ATTEMPTS
                   else "giving up")
            )
            return self._ept_failures >= EXTERNAL_TABLE_SEARCH_ATTEMPTS
        try:
            everything = self._locate_other_external_tables(ext_maps)
        except Exception as exc:
            # The first table stands; strings of other isolates resolve
            # through it, as before decoder 31, and the log says so.
            p.external_pointer_tables = (p.external_pointer_table,)
            p.external_table_pages = {}
            everything = None
            vollog.warning(
                f"PID {self.pid}: other isolates' external pointer tables not searched "
                f"({type(exc).__name__}: {exc}); every string uses {hex(p.external_pointer_table)}"
            )
        try:
            if everything:
                p.external_entry_lengths = external_entry_owner_lengths(p, self.layer, everything)
                if p.external_entry_lengths:
                    vollog.info(
                        f"PID {self.pid}: {len(p.external_entry_lengths)} external pointer table "
                        f"entr(y/ies) claimed by strings of different lengths; the others are not read"
                    )
        except Exception as exc:
            p.external_entry_lengths = {}
            vollog.warning(
                f"PID {self.pid}: table entries shared by several strings not checked "
                f"({type(exc).__name__}: {exc})"
            )
        return True

    def _locate_other_external_tables(self, ext_maps):
        """The other isolates' external pointer tables, and each heap page's
        (see :func:`find_other_external_pointer_tables`).  The decoder had
        kept one table per process: on an Edge page beside its service
        worker, decoder 30 kept the page's and decoder 31 the worker's, and
        each read the other isolate's scripts as 'not resolved' or as another
        string's text."""
        p = self.profile
        first = p.external_pointer_table
        p.external_pointer_tables = (first,)
        p.external_table_pages = {}
        everything, _ill = sample_external_strings(
            p, self.layer,
            iter_object_addresses_multi(ext_maps, self.layer, EXTERNAL_TABLE_SCAN_PER_MAP),
            limit=EXTERNAL_TABLE_PAGE_VOTE_STRINGS,
        )
        others = find_other_external_pointer_tables(
            p, self.layer, pointer_table_candidates(self.proc, self.adapter), everything,
            first, self.proc, self.adapter,
        )
        if not others:
            return everything
        tables = (first,) + tuple(others)
        pages = external_table_pages(p, self.layer, everything, tables)
        # Only now: the votes above judge every table on equal terms.
        p.external_pointer_tables = tables
        p.external_table_pages = pages
        vollog.info(
            f"PID {self.pid}: {len(others)} more external pointer table(s) of other isolates: "
            + ", ".join(hex(t) for t in others)
            + f"; {len(pages)} heap page(s) given their table by their strings"
        )
        return everything

    def retry_external_pointer_table_after_census(self):
        """Search once more when the census has run and nothing was found:
        the census knows every external-string map, not only the ones in the
        first page of read-only space, so the sample is larger."""
        p = self.profile
        if not p.external_pointers_are_handles or p.external_pointer_table or self.proc is None:
            return
        if getattr(self, "_ept_retried", False):
            return
        self._ept_retried = True
        vollog.info(f"PID {self.pid}: external pointer table searched again after the census")
        p.external_pointer_table_searched = False
        _ensure_external_pointer_table(p)

    @property
    def valid_maps(self):
        """Every Map in the process, parsed and validated (loaded on first use)."""
        if self._valid_maps is None:
            self.load_maps()
        return self._valid_maps

    def _replayed_census(self, key):
        store = self.census_store
        if store is None:
            return None
        try:
            census = store.fetch_census(key)
        except Exception as exc:
            vollog.debug(f"Census lookup failed for PID {self.pid}: {exc}")
            return None
        if not census:
            return None
        addresses = census_restore(self.profile, census)
        if addresses is None:
            return None
        vollog.info(
            f"[cache] Replaying the map census of PID {self.pid} "
            f"({len(addresses)} map addresses); no map scan needed"
        )
        return addresses

    def _store_census(self, key, addresses):
        store = self.census_store
        if store is None or getattr(store, "readonly", False):
            return
        try:
            store.store_census(
                key, self.image_id, self.pid, census_snapshot(self.profile, addresses)
            )
            vollog.info(f"[cache] Stored the map census of PID {self.pid}")
        except Exception as exc:
            vollog.debug(f"Census store failed for PID {self.pid}: {exc}")

    def map_addresses(self):
        """Every map address in the process, from the store or a scan --
        the census without the parse.

        Enough for a residency sample, which only reads the maps' pointer
        slots; ``load_maps`` builds on the same addresses when a store is in
        use, so neither path scans twice.
        """
        if self._map_addresses is not None:
            return self._map_addresses
        if self._valid_maps is not None:
            self._map_addresses = [mp.address for mp in self._valid_maps]
            return self._map_addresses
        if self.census_store is None:
            addresses = census_addresses(self.profile, self.layer)
        else:
            key = census_key(self.image_id, self.pid, self.profile)
            addresses = self._replayed_census(key)
            if addresses is None:
                addresses = census_addresses(self.profile, self.layer)
                self._store_census(key, addresses)
        self._map_addresses = addresses
        return addresses

    def load_maps(self):
        """Scan for maps, validate them, and learn the type registry from them.

        The scan is the most expensive step of every plugin and its result
        -- the map addresses, the per-context meta maps and the detected ABI
        -- depends only on the image and the process, so with a cache file
        it is stored by the first plugin to run and replayed by every later
        one on the same image.  The parse still runs: it is cheap, and it
        is what the type registry is learned from.
        """
        if self._valid_maps is not None:
            return self._valid_maps
        self._loading_maps = True
        try:
            if self.census_store is None and self._map_addresses is None:
                maps = get_maps(self.profile, self.layer)
            else:
                maps = get_maps(self.profile, self.layer, self.map_addresses())
            self._valid_maps = get_valid_maps(maps, self.layer)
            activate_registry(self._valid_maps, self.profile, self.layer)
        finally:
            self._loading_maps = False
        return self._valid_maps

    def settle_buffer_model(self, max_views=16):
        """On a sandboxed build, pin the buffer layouts from a TypedArray or
        DataView before any ArrayBuffer is rendered.

        Sizes and backing stores are sandbox-encoded there, and only a view
        -- whose ``external_pointer`` equals its buffer's backing store plus
        its offset -- confirms the model; an ArrayBuffer rendered before any
        view read ``ArrayBuffer(0) <sandboxed build: no TypedArray confirmed
        the buffer layout>`` (S10 K110-K112 on Electron 45, where a dozen
        views sat a few objects further on).  V8Buffers does this for its
        own run; every other plugin gets it here, once per process.
        """
        p = self.profile
        p.buffer_model_settled = True
        if p.abi.buffer_model is not None or not p.external_pointers_are_handles:
            return
        views = [
            (mp, family) for mp, family in select_buffer_maps(self.valid_maps)
            if family in ("TypedArray", "DataView")
        ]
        tried = 0
        for mp, _obj_addr in iter_object_addresses_multi([m for m, _f in views], self.layer, 4):
            family = next(f for m, f in views if m is mp)
            if detect_buffer_model(p, self.layer, _obj_addr, family):
                return
            tried += 1
            if tried >= max_views:
                break
        vollog.info(
            f"PID {self.pid}: no view confirmed the sandboxed buffer layout "
            f"({tried} tried); ArrayBuffers are listed without their bytes"
        )

    def _external_string_maps(self):
        """The maps of external strings, without a census: they are among
        the built-in maps that follow the meta map in read-only space (Edge
        156 and Electron 45: ten of them, 40 bytes apart, within 1 KiB of
        it).  Falls back to the census when it has already run."""
        p = self.profile
        if self._valid_maps is not None:
            return [
                m for m in self._valid_maps
                if is_string(m.instance_type)
                and string_representation(m.instance_type) == EXTERNAL_STRING_TAG
            ]
        found = []
        t = p.tagged_size
        start = p.meta_map_addr & ~(PAGE_SIZE - 1)
        for addr in range(start, start + READ_ONLY_MAP_SCAN_BYTES, t):
            try:
                if p.read_pointer(self.layer, addr) != p.meta_map_addr:
                    continue
                it = p.read_uint16(self.layer, addr + p.map_instance_type_off)
            except Exception:
                continue
            if not is_string(it) or string_representation(it) != EXTERNAL_STRING_TAG:
                continue
            mp = parse_map(addr, p, self.layer)
            if mp is not None and mp.valid:
                found.append(mp)
        return found

    def maps_named(self, type_name):
        """Maps whose recovered JavaScript type name is exactly ``type_name``."""
        return [mp for mp in self.valid_maps if mp.type_name == type_name]

    def maps_with_prototype(self, proto_addr):
        """Maps whose instances delegate to the object at ``proto_addr``."""
        return [
            mp for mp in self.valid_maps if getattr(mp, "prototype", 0) == proto_addr
        ]

    def objects_of_type(self, instance_type, max_objects=100):
        return get_objs_by_inst_type(
            instance_type, self.valid_maps, self.layer, max_objects
        )

    def iter_objects(self, maps=None, max_per_map=None):
        return iter_objects_multi(
            self.valid_maps if maps is None else maps, self.layer, max_per_map
        )

    def object_at(self, address):
        return get_object_by_addr(address, self.profile, self.layer)

    def scan(self, rules):
        """YARA-scan the part of this process a heap object can live in."""
        return scan_process_for_yara(self.layer, rules, self.profile.cage_range)

    def to_row(self):
        """What this heap is, as flat values -- for reporting and for the cache."""
        abi = self.profile.abi
        return {
            "pid": self.pid,
            "process": self.name,
            "meta_map": self.profile.meta_map_addr,
            "tagged_size": self.profile.tagged_size,
            "compressed": self.profile.compressed,
            "cage_base": self.profile.cage_base,
            "era": abi.era_prior,
            "oddball_type": abi.oddball_type,
            "first_nonstring_type": abi.first_nonstring_type,
            "map_type": abi.map_type,
            "buffer_model": abi.buffer_model,
        }


# ===========================================================================
# Result cache (SQLite) + graph export
# ===========================================================================
def _sqlite_uri_path(path: str) -> str:
    """A filesystem path as the body of an SQLite ``file:`` URI.

    ``?`` and ``#`` in a path would otherwise be read as the query string,
    and a space would be rejected; pathname2url percent-encodes them.
    """
    return pathname2url(os.path.abspath(path))


class V8Store:
    """SQLite-backed cache of plugin command results (for --mcache/--fcache).

    Stores a plugin's rendered output rows keyed by command, so an identical
    command can be replayed from the file without re-scanning.
    """

    def __init__(self, path: str, readonly: bool = False):
        self.path = path
        self.readonly = readonly
        if readonly:
            # --fcache only ever reads, and the cache may sit beside the
            # evidence on write-protected media.  Opening it read-write
            # would try to switch the journal mode and migrate the schema,
            # fail on the first write, and report "no cached result" as if
            # the rows were not there.
            self.conn = self._connect_readonly(path)
            return
        # The mcache write lands after a scan that can take minutes; losing it
        # to a briefly locked file would be a poor trade.
        self.conn = sqlite3.connect(path, timeout=30)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self._create_schema()

    @staticmethod
    def _connect_readonly(path: str):
        uri = f"file:{_sqlite_uri_path(path)}"
        conn = sqlite3.connect(f"{uri}?mode=ro", uri=True, timeout=30)
        try:
            # The connect itself succeeds on write-protected media; it is the
            # first read of a WAL-mode database that fails, when SQLite
            # cannot create the -shm file beside it.
            conn.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchall()
            return conn
        except sqlite3.OperationalError:
            conn.close()
        # "immutable" tells SQLite nothing can change the file underneath it,
        # so no locks or shared memory are needed -- true of evidence media
        # by definition.
        return sqlite3.connect(f"{uri}?immutable=1", uri=True, timeout=30)

    def _create_schema(self) -> None:
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS results ("
            "key TEXT PRIMARY KEY, plugin TEXT, image TEXT, rows_json TEXT, created TEXT)"
        )
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS census ("
            "key TEXT PRIMARY KEY, image TEXT, pid INTEGER, created TEXT, "
            "census_json TEXT)"
        )
        # Additive migration: databases written before cells carried a format
        # get format 1, and are then refused by fetch_result.
        columns = {
            row[1] for row in self.conn.execute("PRAGMA table_info(results)").fetchall()
        }
        if "fmt" not in columns:
            self.conn.execute(
                "ALTER TABLE results ADD COLUMN fmt INTEGER NOT NULL DEFAULT 1"
            )
        self.conn.commit()

    def close(self) -> None:
        try:
            self.conn.commit()
            self.conn.close()
        except Exception:
            pass

    # ----- generic command-result cache (mcache/fcache) -----
    def store_result(self, key, plugin, image, rows) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO results(key, plugin, image, rows_json, created, fmt) "
            "VALUES (?,?,?,?,?,?)",
            (
                key,
                plugin,
                image,
                json.dumps(rows, ensure_ascii=False, default=str),
                datetime.now().isoformat(),
                _CELL_FORMAT,
            ),
        )
        self.conn.commit()

    # ----- map census cache -----
    def store_census(self, key, image, pid, census) -> None:
        """Keep one process's map census so later plugins skip the scan."""
        self.conn.execute(
            "INSERT OR REPLACE INTO census(key, image, pid, created, census_json) "
            "VALUES (?,?,?,?,?)",
            (key, image, pid, datetime.now().isoformat(), json.dumps(census)),
        )
        self.conn.commit()

    def fetch_census(self, key):
        try:
            row = self.conn.execute(
                "SELECT census_json FROM census WHERE key=?", (key,)
            ).fetchone()
        except sqlite3.OperationalError as exc:
            if "no such table" not in str(exc):
                raise
            return None  # written before the census table existed
        if not row:
            return None
        try:
            return json.loads(row[0])
        except Exception:
            return None

    def fetch_result(self, key):
        try:
            row = self.conn.execute(
                "SELECT rows_json, fmt FROM results WHERE key=?", (key,)
            ).fetchone()
        except sqlite3.OperationalError as exc:
            if "no such column: fmt" not in str(exc):
                raise
            # Written before cells carried a format, and opened read-only so
            # the additive migration could not run: the rows would be
            # refused anyway, so there is nothing to look up.
            row = (None, 1)
        if not row:
            return None
        if row[1] != _CELL_FORMAT:
            vollog.warning(
                f"[fcache] {self.path} holds rows written in cell format "
                f"{row[1]}, but this version writes {_CELL_FORMAT}; ignoring "
                f"them. Rebuild the cache with --mcache."
            )
            return None
        try:
            return json.loads(row[0])
        except Exception:
            return None


#: Bumped whenever the cell encoding below changes.  Rows written under a
#: different format are refused rather than decoded into the wrong types.
_CELL_FORMAT = 2

#: TreeGrid accepts an absent value in a column of any type, so a cell may hold
#: one of these instead of the declared type.  They must survive the cache as
#: themselves: `str()`-ing one yields "N/A", which a later replay then hands to
#: an int column, and TreeGrid rejects it.
_ABSENT_CELLS = {
    cls.__name__: cls
    for cls in (
        renderers.UnreadableValue,
        renderers.UnparsableValue,
        renderers.NotApplicableValue,
        renderers.NotAvailableValue,
    )
}


def _enc_cell(c):
    """Serialize a TreeGrid cell to JSON-safe form (preserving type)."""
    if isinstance(c, renderers.format_hints.Hex):
        return {"__hex__": int(c)}
    if isinstance(c, interfaces.renderers.BaseAbsentValue):
        return {"__absent__": type(c).__name__}
    if isinstance(c, (bool, int, float, str)) or c is None:
        return c
    return str(c)


def _dec_cell(c):
    if isinstance(c, dict):
        if "__hex__" in c:
            return renderers.format_hints.Hex(c["__hex__"])
        if "__absent__" in c:
            return _ABSENT_CELLS.get(c["__absent__"], renderers.NotAvailableValue)()
    return c


def _validated_cached_rows(cached, columns, plugin_name, source):
    """Decode stored rows, or None if they do not fit the current columns.

    TreeGrid raises on a bad row, so a cache that no longer matches would end
    the run with a traceback instead of the warning every other cache problem
    gets.
    """
    decoded = []
    try:
        for indent, row in cached:
            cells = tuple(_dec_cell(c) for c in row)
            if len(cells) != len(columns):
                raise ValueError(f"row has {len(cells)} cells, expected {len(columns)}")
            for cell, column in zip(cells, columns):
                if not isinstance(
                    cell, (column[1], interfaces.renderers.BaseAbsentValue)
                ):
                    raise ValueError(
                        f"{column[0]} holds {type(cell).__name__}, "
                        f"expected {column[1].__name__}"
                    )
            decoded.append((int(indent), cells))
    except Exception as exc:
        vollog.warning(
            f"[fcache] The stored {plugin_name} rows in {source} do not match "
            f"this plugin's output ({exc}); ignoring them and running normally."
        )
        return None
    return decoded


class _ErrorSeen(logging.Handler):
    """Counts errors this plugin reported while its generator ran.

    Every ``_generator`` bails out of an argument or setup problem by logging
    an error and returning, which produces zero rows -- and the empty-result
    explanation then blamed the PIDs or the filters, naming the wrong cause
    right underneath the real one.  Watching the logger rather than threading a
    flag through ~28 return sites keeps this true for bail-outs added later.
    """

    def __init__(self):
        super().__init__(logging.ERROR)
        self.count = 0

    def emit(self, record):
        # An error that every run on this image gives the same way (a heap
        # this build cannot decode) says nothing against the rows: counted,
        # it kept every whole-image result on such an image out of --mcache,
        # V8Info's -- whose job is to list such heaps -- among them (P3-17).
        if getattr(record, "v8_deterministic", False):
            return
        self.count += 1


class _LazyOutput:
    """A file that comes into existence only once something is written.

    Opening with "w" up front truncates immediately, so a run that then matched
    nothing -- a typo'd --pid, a --type-name that does not exist -- destroyed
    the previous good output and left a zero-byte file in its place.  Writing
    to a sibling temporary and renaming on close means the old file survives an
    empty run, and a reader never sees a half-written one.

    The same promise covers a run that dies part-way: an exception or Ctrl-C
    inside the ``with`` block discards the temporary rather than publishing
    it, so the previous good file is never replaced by a partial one.  Call
    :meth:`commit` explicitly to publish what was written regardless.

    (Bare open() on purpose: routing plugin output through the framework's
    FileHandler is a separate change.)
    """

    def __init__(self, path, encoding="utf-8"):
        self.path = path
        self.encoding = encoding
        self._tmp = f"{path}.part"
        self._fh = None
        self.written = 0

    def write(self, text):
        if self._fh is None:
            self._fh = open(self._tmp, "w", encoding=self.encoding)
        self._fh.write(text)
        self.written += 1

    def flush(self):
        if self._fh is not None:
            self._fh.flush()

    def commit(self):
        """Publish whatever was written; a no-op when nothing was."""
        if self._fh is None:
            return False
        self._fh.close()
        self._fh = None
        # Same directory, so this is an atomic rename rather than a copy.
        os.replace(self._tmp, self.path)
        return True

    def discard(self):
        """Drop whatever was written, leaving the previous output untouched."""
        if self._fh is None:
            return
        self._fh.close()
        self._fh = None
        try:
            os.remove(self._tmp)
        except OSError as exc:
            vollog.debug(f"Could not remove partial output {self._tmp}: {exc}")

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        if exc_type is None:
            self.commit()
        else:
            self.discard()
        return False


#: Categories whose match is an indicator worth hunting for elsewhere:
#: endpoints, wallets, tokens.  Not emails, paths, user agents or eval
#: idioms, which match legitimate text in every process.
YARA_IOC_CATEGORIES = frozenset(
    {
        "url",
        "ipv4",
        "discord_webhook",
        "telegram_bot",
        "onion",
        "stratum",
        "eth_addr",
        "btc_addr",
        "xmr_addr",
        "trx_addr",
        "jwt",
        "aws_key",
        "github_token",
        "npm_token",
        "card_number",
        "secret_kw",
        "custom",
    }
)
#: YARA's limit on strings in one rule.
YARA_MAX_STRINGS_PER_RULE = 1000
YARA_MIN_IOC_LENGTH = 6


def _yara_text_string(text: str) -> Tuple[str, bool]:
    """``(escaped, is_ascii)`` for a YARA text string.  Non-ASCII bytes are
    written as ``\\xNN`` of their UTF-8 encoding, and such a string gets no
    ``wide`` modifier (it would widen the escapes, not the characters)."""
    out = []
    ascii_only = True
    for ch in text:
        code = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\t":
            out.append("\\t")
        elif 0x20 <= code < 0x7F:
            out.append(ch)
        else:
            ascii_only = False
            out.extend(f"\\x{b:02x}" for b in ch.encode("utf-8", "replace"))
    return "".join(out), ascii_only


def yara_rules_text(name: str, strings, meta=None) -> str:
    """One or more YARA rules matching every string in ``strings``.

    Each string is matched ``ascii wide`` (V8 keeps most text as one-byte,
    but a two-byte string, a file on disk or a network capture may hold it
    UTF-16), and YARA caps a rule at 1,000 strings, so a larger set is
    split into ``name``, ``name_2``, ... with the same metadata.
    """
    texts = sorted({s for s in strings if len(s) >= YARA_MIN_IOC_LENGTH})
    if not texts:
        return ""
    meta = meta or {}
    meta_lines = "".join(
        f'        {k} = "{_yara_text_string(str(v))[0]}"\n' for k, v in meta.items()
    )
    rules = []
    for n, start in enumerate(range(0, len(texts), YARA_MAX_STRINGS_PER_RULE), 1):
        chunk = texts[start : start + YARA_MAX_STRINGS_PER_RULE]
        rule_name = name if n == 1 else f"{name}_{n}"
        lines = []
        for i, text in enumerate(chunk):
            escaped, ascii_only = _yara_text_string(text)
            modifiers = "ascii wide" if ascii_only else "ascii"
            lines.append(f'        $s{i} = "{escaped}" {modifiers}\n')
        rules.append(
            f"rule {rule_name}\n{{\n    meta:\n{meta_lines}"
            f"    strings:\n{''.join(lines)}    condition:\n        any of them\n}}\n"
        )
    return "\n".join(rules)


def _dot_quote(text: str) -> str:
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def modules_dot_text(edges, names) -> str:
    """A Graphviz digraph of ``parent -> child`` module edges.

    ``edges`` are ``(parent_path, child_path)``; ``names`` every module path
    seen, so a module with no parent is still a node.  Nodes are labelled by
    file name with the full path as tooltip.
    """
    lines = ["digraph modules {", "    rankdir=LR;", "    node [shape=box, fontname=\"monospace\"];"]
    for path in sorted(set(names) | {a for a, _ in edges} | {b for _, b in edges}):
        label = os.path.basename(path.replace("\\", "/")) or path
        lines.append(
            f"    {_dot_quote(path)} [label={_dot_quote(label)}, tooltip={_dot_quote(path)}];"
        )
    for parent, child in sorted(set(edges)):
        lines.append(f"    {_dot_quote(parent)} -> {_dot_quote(child)};")
    lines.append("}")
    return "\n".join(lines) + "\n"


def _lazy_output_for(path, what):
    """A :class:`_LazyOutput` for ``path``, or None (logged) when its
    directory is not writable."""
    if not path:
        return None
    target_dir = os.path.dirname(os.path.abspath(path)) or "."
    if not os.access(target_dir, os.W_OK):
        vollog.error(f"{what}: output directory '{target_dir}' is not writable.")
        return False
    return _LazyOutput(path)


def ensure_utf8_output() -> None:
    """Make standard output and standard error UTF-8 before a table is
    written, as the source tree's ``vol.py`` does for itself.

    The ``vol`` command that ``pip install volatility3`` provides does not.
    When its output is redirected on Windows, Python encodes it in the
    console's code page, and a row with a character that page lacks -- a
    string of two Chinese characters, or these plugins' own cut mark (the
    ellipsis) in cp437 -- ended the run with a UnicodeEncodeError after some
    of the rows (S7-02: ``V8ExtractObjects`` stopped after 66,812 of 67,073
    rows; ``V8Strings`` and ``V8Functions`` after two or three).  Heap text is
    Unicode; the table that carries it has to be able to hold it.

    Only a stream that can be reconfigured and is not UTF-8 already is
    touched; a stream that refuses is left as it is.
    """
    for stream in (sys.stdout, sys.stderr):
        try:
            encoding = (getattr(stream, "encoding", None) or "").lower()
            if encoding.replace("-", "").replace("_", "") == "utf8":
                continue
            reconfigure = getattr(stream, "reconfigure", None)
            if reconfigure is not None:
                reconfigure(encoding="utf-8")
        except Exception as exc:  # a closed or foreign stream: not ours to break
            vollog.debug(f"Standard stream left as it is: {exc}")


#: Longest text cell handed to the ``pretty`` renderer.  That renderer pads
#: every row of a column to the column's widest cell, so one long cell is paid
#: for by every row.
PRETTY_CELL_MAX_CHARS = 256


def _selected_renderer(argv=None) -> str:
    """The table renderer named on Volatility's command line (``-r`` or
    ``--renderer``), lower case, or "" when none is named.

    A plugin is not told which renderer will draw its rows; the command line
    is the only place that says.  Run as a library there is no such option
    and nothing is cut.
    """
    argv = list(sys.argv[1:] if argv is None else argv)
    for i, arg in enumerate(argv):
        option, eq, value = arg.partition("=")
        # argparse takes any unambiguous abbreviation of a long option:
        # `--render pretty` and `--rend=pretty` chose the pretty renderer
        # and were not recognised here, so long cells were not cut (S8-26).
        if option == "-r" or (option.startswith("--ren") and "--renderer".startswith(option)):
            if eq:
                return value.lower()
            return argv[i + 1].lower() if i + 1 < len(argv) else ""
        if arg.startswith("-r") and not arg.startswith("--") and len(arg) > 2:
            return arg[2:].lstrip("=").lower()
    return ""


def _fit_rows_to_renderer(rows, renderer=None):
    """Pass ``(indent, row)`` pairs through, cutting long text cells when the
    ``pretty`` renderer will draw them.

    ``V8ExtractObjects -r pretty`` on a Windows 10 image wrote 4.4 GB for a
    table of 1.7 MB, with exit 0, and filled the analysis machine's disk: one
    cell held a 65,538-character string, and ``pretty`` padded all 67,073
    rows to that width (S7-03).  For that renderer a text cell is cut at
    PRETTY_CELL_MAX_CHARS and says so, with its full length; the default
    renderer, ``csv``, ``json`` and ``jsonl`` are not touched and print the
    cell whole.
    """
    renderer = _selected_renderer() if renderer is None else renderer
    if renderer != "pretty":
        yield from rows
        return
    warned = False
    for indent, row in rows:
        cells = list(row)
        for i, cell in enumerate(cells):
            if type(cell) is str and len(cell) > PRETTY_CELL_MAX_CHARS:
                if not warned:
                    vollog.warning(
                        "-r pretty pads every row to the widest cell of its column: text "
                        f"cells longer than {PRETTY_CELL_MAX_CHARS} characters are cut and "
                        "marked. The default renderer, csv, json and jsonl print them whole."
                    )
                    warned = True
                cells[i] = (
                    cell[:PRETTY_CELL_MAX_CHARS]
                    + f"… ({len(cell)} characters; cut for -r pretty)"
                )
        yield indent, (tuple(cells) if isinstance(row, tuple) else cells)


class _V8CacheMixin:
    """Adds generic ``--mcache`` (store result) / ``--fcache`` (retrieve result).

    Caches a plugin's *output rows* keyed by (plugin, image, its other config),
    so re-running an identical command with ``--fcache`` replays the stored rows
    without re-scanning.  ``--mcache`` runs normally and stores the rows.
    """

    _CACHE_EXCLUDE = ("mcache", "fcache", "kernel")
    #: The OS adapter: how processes, their mappings, modules and command
    #: lines are read.  ``linux.v8heap`` replaces it.
    _adapter = _WINDOWS
    #: In the result-cache key only when set (see _cache_key).
    _CACHE_IF_SET = ("layout_table", "layout_version")
    #: Config names that narrow *output*, not *matching* -- excluded from the
    #: "active filters" hint shown when a run produces nothing.
    _NON_FILTER_CONFIG = (
        "pid",
        "outdir",
        "output",
        "output_file",
        "dump_dir",
        "status_interval",
        "preview_chars",
        "max_objects",
        "max_results",
        "max_functions",
        "max_buffers",
        # Modes and extras: they change what is shown or done for a match,
        # not which objects match, so they cannot be the reason for an empty
        # table and must not be named as one.
        "depth",
        "dump",
        "versions",
        "count_instances",
        "owners",
        "deobfuscate",
        "anonymous",
        "residency",
        "include_empty",
        "wrapped",
        "max_depth",
        "yara_out",
        "dot",
        "json",
        "max_bytes",
        "no_carve",
        # Known-version mode changes where layout values start, not which
        # objects are asked for.
        "layout_table",
        "layout_version",
    )

    @staticmethod
    def _per_process_path(base_path, proc_id, multi_process):
        """``out.json`` -> ``out_pid1644.json`` when more than one PID is scanned.

        Single-process runs keep the name the user asked for; only the case
        that would otherwise overwrite gets a suffix.
        """
        if not multi_process:
            return base_path
        stem, ext = os.path.splitext(str(base_path))
        return f"{stem}_pid{proc_id}{ext}"

    def _note_empty(self, text):
        """Record why a process produced nothing.

        Kept as an accumulation rather than an assignment: with several
        processes scanned, last-writer-wins reported only the final reason and
        silently dropped the others.
        """
        if text and text not in self._empty_hint:
            self._empty_hint = f"{self._empty_hint} {text}".strip()

    def _stop_after_first_process(self, proc_id):
        """True when a single-target plugin should stop at this process.

        V8ExtractObjects and V8JSONExporter inspect one object/export, so they
        stop at the first process they could scan.  That is right for a bare
        run, but a user who passed several PIDs asked for all of them: the old
        check suppressed its own warning whenever --pid was given, so extra PIDs
        were dropped in silence.  Keep scanning while more requested PIDs remain.
        """
        pids = self.config.get("pid") or []
        if len(pids) > 1:
            return False
        if not pids:
            vollog.warning(
                f"Stopped after the first scannable process (PID {proc_id}). "
                f"Pass --pid to choose a different one."
            )
        return True

    # ----- empty-result diagnostics -----
    def _reset_run_stats(self):
        self._stat_processes = 0
        self._stat_v8_processes = 0
        self._stat_unsupported = 0
        self._empty_hint = ""
        #: Heaps whose map census this run loaded, so an empty result can
        #: be checked against how much of each heap the image holds.
        self._loaded_heaps = []
        self._memcompression = None

    def _memcompression_present(self) -> bool:
        """Whether the image has Windows 10's ``MemCompression`` process.

        When it does, pages trimmed from a process's working set sit
        compressed in that process, where no translation reaches them -- a
        heap that was there at acquisition time can be mostly absent from
        the image.  Checked once per run.
        """
        if self._memcompression is None:
            self._memcompression = False
            try:
                self._memcompression = bool(
                    self._adapter.has_memory_compression(self.context, self.config["kernel"])
                )
            except Exception as exc:
                vollog.debug(f"Could not check for MemCompression: {exc}")
        return self._memcompression

    def _residency_hint(self) -> str:
        """Why an empty result may be the image's fault, not the filters'.

        Only the pointer-page sample is taken, from the maps a plugin has
        already loaded, so this costs a few thousand page lookups and no
        scan.
        """
        notes = []
        for heap in getattr(self, "_loaded_heaps", ()):
            try:
                addrs = heap.map_addresses()
                res = sample_pointer_residency(heap.profile, heap.layer, addrs)
            except Exception as exc:
                vollog.debug(f"Residency sample failed for PID {heap.pid}: {exc}")
                continue
            verdict = residency_verdict(res.pointer_fraction, res.pointer_pages)
            if verdict in ("thin", "mostly missing"):
                notes.append(
                    f"The V8 heap of PID {heap.pid} is {verdict}: only "
                    f"{res.pointer_fraction:.0%} of {res.pointer_pages} sampled "
                    f"heap pages are in the image."
                )
        if notes and self._memcompression_present():
            notes.append(
                "MemCompression is running in this image; trimmed heap pages "
                "are compressed there and unreadable (see V8Info --residency)."
            )
        return " ".join(notes)

    def _active_filters(self):
        """The narrowing options the user actually set, for the empty-result hint."""
        found = []
        for req in self.get_requirements():
            if req.name in self._CACHE_EXCLUDE or req.name in self._NON_FILTER_CONFIG:
                continue
            value = self.config.get(req.name)
            # `in (None, "", False)` would also swallow 0, and 0 is a real
            # instance type (INTERNALIZED_TWO_BYTE_STRING_TYPE) -- the filter
            # that caused an empty table must still be reported.
            if value is None or value == "" or value is False:
                continue
            default = getattr(req, "default", None)
            if type(value) is type(default) and value == default:
                continue
            found.append(f"--{req.name.replace('_', '-')} {value}")
        return found

    def _explain_empty_result(self):
        """Say why a run produced no rows, at a level visible without -v.

        An empty table is the least useful thing a forensic tool can print: it
        looks identical whether the process had no V8 heap, the PID was wrong,
        or a filter simply matched nothing.  Each of those wants a different
        next action, so name which one happened.
        """
        pids = self.config.get("pid")
        if not getattr(self, "_stat_processes", 0):
            target = f" matching --pid {list(pids)}" if pids else ""
            vollog.warning(
                f"No processes{target} were scanned, so there was nothing to analyse."
            )
            return
        if not getattr(self, "_stat_v8_processes", 0):
            vollog.warning(
                f"Scanned {self._stat_processes} process(es); none contained a V8 heap "
                f"(no meta map found). V8 lives in node (node.exe), Electron apps and browser "
                f"renderers -- and only when its heap pages were captured in the image."
            )
            return
        unsupported = getattr(self, "_stat_unsupported", 0)
        if unsupported and unsupported == self._stat_v8_processes:
            # Blaming the PIDs or the filters here would point at the wrong
            # thing entirely: the heap was found, it is the layout that is not
            # modelled, and no filter change will alter that.
            vollog.warning(
                f"Scanned {self._stat_processes} process(es); the {unsupported} V8 "
                f"heap(s) found use a layout this build cannot decode (see the "
                f"error above). Nothing was decoded."
            )
            return
        filters = self._active_filters()
        narrowed = f" Active filters: {', '.join(filters)}." if filters else ""
        hint = f" {self._empty_hint}" if getattr(self, "_empty_hint", "") else ""
        residency = self._residency_hint()
        residency = f" {residency}" if residency else ""
        vollog.warning(
            f"Scanned {self._stat_processes} process(es), {self._stat_v8_processes} with a "
            f"V8 heap, but nothing matched.{narrowed}{hint}{residency}"
        )

    # ----- shared process/profile plumbing -----
    def _process_name_filter(self):
        """Compile ``--process-name`` into a matcher, or ``None`` for no filter.

        Returns ``False`` if the pattern will not compile, which the caller
        treats as a failed run rather than as "matched nothing".
        """
        pattern = self.config.get("process_name")
        if not pattern:
            return None
        try:
            return re.compile(pattern, re.IGNORECASE)
        except re.error as exc:
            vollog.error(f"--process-name is not a valid regular expression: {exc}")
            return False

    def _iter_v8_processes(self, pids=None):
        """Yield ``(pid, name, layer)`` for each process to scan.

        PID filtering is pushed into the framework's own filter rather than
        re-implemented per plugin.  ``--process-name`` is applied here instead,
        because the framework has no equivalent: without it, finding the V8
        process in an image full of browser children means a full YARA pass
        over every unrelated process first.
        """
        name_re = self._process_name_filter()
        if name_re is False:
            return
        for proc_id, proc_name, proc in self._adapter.iter_processes(
            self.context, self.config["kernel"], pids
        ):
            if name_re is not None and not name_re.search(proc_name):
                continue
            try:
                proc_layer_name = self._adapter.process_layer_name(proc)
            except Exception as exc:
                vollog.debug(f"Could not create process layer for PID {proc_id}: {exc}")
                continue
            if not proc_layer_name:
                vollog.warning(f"Could not create process layer for PID: {proc_id}")
                continue
            vollog.info(f"Scanning {proc_name} (PID: {proc_id})")
            self._stat_processes = getattr(self, "_stat_processes", 0) + 1
            # Stashed rather than yielded: only V8Info wants it, and threading a
            # fourth element through every plugin to serve one of them is worse
            # than a documented attribute.
            self._current_proc = proc
            proc_layer = self.context.layers[proc_layer_name]
            prepare = getattr(self._adapter, "prepare_layer", None)
            if prepare is not None:
                prepare(proc_layer)
            yield proc_id, proc_name, proc_layer

    def _iter_v8_heaps(
        self, pids=None, need_maps=True, allow_unsupported=False, measure_abi=True
    ):
        """Yield a :class:`V8Heap` for every process that has one.

        The single entry point every plugin body starts from: it checks that
        yara is available, walks the processes, detects each layout, and --
        unless the caller says otherwise -- loads the maps and installs the
        type registry before handing the heap over.

        A heap whose layout this build cannot decode (``profile.unsupported``)
        is dropped here, after the error has been logged, so no plugin ever
        applies our offsets to it.  ``allow_unsupported`` hands such heaps
        over anyway, undecoded and without a map census, for the one plugin
        whose job is to report them: ``V8Info`` exists to say which processes
        host a V8 heap and what kind, and a heap it cannot decode is the case
        its Status column is for.

        A heap handed over without its maps still has its census-time ABI
        measured (``measure_abi``), from a bounded scan: decoding even one
        object needs the bitfield and array-length layouts.
        """
        if not HAS_YARA:
            # An exception, not an error message: the message and an empty
            # table exited 0, so a script could not tell the run from one
            # that found nothing (S7-13).  vol.py prints this one and exits 1.
            raise exceptions.MissingModuleException(
                "yara",
                "yara-python is not installed; it is required by every V8 plugin",
            )
        for proc_id, proc_name, proc_layer in self._iter_v8_processes(pids):
            try:
                profile = self._profile_for(proc_layer, proc_id)
                if not profile:
                    continue
                if profile.unsupported and not allow_unsupported:
                    continue
                if not profile.unsupported and self._option("layout_table"):
                    self._seed_from_layout_table(proc_layer, proc_id, profile)
                heap = V8Heap(
                    proc_id,
                    proc_name,
                    proc_layer,
                    profile,
                    getattr(self, "_current_proc", None),
                    census_store=getattr(self, "_census_store", None),
                    image_id=getattr(self, "_census_image", ""),
                    adapter=self._adapter,
                )
                if measure_abi and not profile.unsupported:
                    # Before the census: Blink's class names are external
                    # strings, so the maps are named through the table.
                    profile.external_pointer_table_locator = heap.locate_external_pointer_table
                    profile.buffer_model_settler = heap.settle_buffer_model
                    if need_maps and profile.external_pointers_are_handles:
                        _ensure_external_pointer_table(profile)
                if need_maps and not profile.unsupported:
                    heap.load_maps()
                    self._loaded_heaps.append(heap)
                    if profile.external_pointers_are_handles:
                        heap.retry_external_pointer_table_after_census()
                        heap.settle_buffer_model()
                elif measure_abi and not profile.unsupported:
                    heap.measure_abi()
                if measure_abi and not profile.unsupported:
                    heap.locate_trusted_pointer_table()
            except Exception as exc:
                vollog.error(f"Error preparing PID {proc_id}: {exc}")
                continue
            yield heap

    def _option(self, name):
        """A config value, or None for a plugin built without a config (the
        tests' stand-ins, library use)."""
        try:
            return self.config.get(name)
        except Exception:
            return None

    def _layout_table(self):
        """The ``--layout-table`` file, loaded once per run; None if unset or
        unreadable (the reason is logged once)."""
        path = self.config.get("layout_table")
        if not path:
            return None
        cached = getattr(self, "_layout_table_loaded", None)
        if cached is not None and cached[0] == path:
            return cached[1]
        try:
            table = V8LayoutTable.load(path)
            vollog.info(
                f"Known-version mode: layout table {path} ({len(table.versions)} "
                f"versions: {', '.join(table.versions)})"
            )
        except Exception as exc:
            vollog.error(f"Layout table {path} is unusable: {exc}")
            table = None
        self._layout_table_loaded = (path, table)
        return table

    def _seed_from_layout_table(self, proc_layer, proc_id, profile):
        """Known-version mode: seed ``profile.abi`` from the layout table's
        column for this process's V8 version.  Runs after the oddball chain
        and the meta map have been measured and before any census, so those
        measurements can veto the column and the census can overrule it."""
        abi = profile.abi
        table = self._layout_table()
        if table is None:
            abi.table_status = "table: unreadable (see the log)"
            return
        version = self.config.get("layout_version")
        if version:
            source = "given"
        else:
            version, hits = find_v8_version_string(proc_layer)
            if not version:
                abi.table_status = "table: no V8 version string (use --layout-version)"
                vollog.warning(f"PID {proc_id}: {abi.table_status}")
                return
            source = f"{hits} version strings"
        key = short_v8_version(version)
        column = table.column(version)
        if column is None:
            abi.table_status = f"table: no column for {key} ({version})"
            vollog.warning(f"PID {proc_id}: {abi.table_status}; layout detected as usual")
            return
        status = abi.apply_table(column, key)
        if abi.table_version:
            vollog.info(f"PID {proc_id}: V8 {version} ({source}); {status}")
        else:
            vollog.warning(f"PID {proc_id}: V8 {version} ({source}); {status}; layout detected as usual")

    def _profile_for(self, proc_layer, proc_id):
        """Detect the V8 layout for a process, or ``None`` if it has no V8 heap.

        A heap that was found but cannot be decoded comes back with
        ``profile.unsupported`` set (and logged, and counted for the
        empty-result hint); ``_iter_v8_heaps`` decides whether the caller
        gets to see it.
        """
        try:
            profile = find_metamap(proc_layer, [_opcode_rules()])
        except Exception as exc:
            vollog.error(f"Meta-map detection failed for PID {proc_id}: {exc}")
            return None
        if not profile:
            vollog.info(f"No meta map found for PID {proc_id}")
            return None
        self._stat_v8_processes = getattr(self, "_stat_v8_processes", 0) + 1
        if profile.unsupported:
            vollog.error(
                f"PID {proc_id} hosts a V8 heap this build cannot decode: "
                f"{profile.unsupported}",
                extra={"v8_deterministic": True},
            )
            self._stat_unsupported = getattr(self, "_stat_unsupported", 0) + 1
        return profile

    @staticmethod
    def _process_requirements(adapter=None):
        """Requirements every V8 plugin shares: which processes to look at.

        One definition rather than nine copies, so a new option here reaches
        every plugin and none of them can drift.  The OS-specific half -- the
        kernel module and the pslist dependency -- comes from the adapter,
        which is the only part a Linux or macOS port replaces.
        """
        return (adapter or _WINDOWS).requirements() + [
            requirements.ListRequirement(
                name="pid",
                element_type=int,
                description="Process IDs to scan",
                optional=True,
            ),
            requirements.StringRequirement(
                name="process_name",
                description=(
                    "Only scan processes whose name matches this "
                    "case-insensitive regular expression (a plain substring "
                    "works, e.g. node or msedge)"
                ),
                optional=True,
            ),
            requirements.StringRequirement(
                name="layout_table",
                description=(
                    "Known-version mode (off by default): a V8 layout table "
                    "(samples/layouts/v8-layouts.json).  The column for the V8 "
                    "version found in the process seeds the layout; the "
                    "structural detectors still run and win, and V8Info's "
                    "Layout column reports what they overrode"
                ),
                optional=True,
            ),
            requirements.StringRequirement(
                name="layout_version",
                description=(
                    "With --layout-table: use this V8 version's column "
                    "(e.g. 12.4) instead of searching the process for one"
                ),
                optional=True,
            ),
        ]

    @staticmethod
    def _cache_requirements():
        return [
            requirements.StringRequirement(
                name="mcache",
                description="Make cache: store this command's result in this SQLite file",
                optional=True,
            ),
            requirements.StringRequirement(
                name="fcache",
                description="From cache: replay this command's result from this SQLite file if present",
                optional=True,
            ),
        ]

    def _cache_key(self):
        image = _image_id(self.context, self.config["kernel"])
        cfg = {}
        for r in self.get_requirements():
            if r.name in self._CACHE_EXCLUDE:
                continue
            value = self.config.get(r.name)
            if r.name in self._CACHE_IF_SET:
                # Absent unless used, so adding the option did not change
                # the key of every result cached before it existed; the
                # table by content, so an edited table is not replayed.
                if value is None:
                    continue
                if r.name == "layout_table":
                    table = self._layout_table()
                    value = table.digest if table is not None else f"unreadable:{value}"
            cfg[r.name] = value
        # Bump _version in the same commit as any change to run()'s column
        # list (major), or to the tuple a _generator yields / the rows a given
        # command line produces (minor).  _CELL_FORMAT covers the encoding.
        blob = json.dumps(
            {
                "plugin": type(self).__name__,
                # Without the version, an upgraded plugin replays rows produced
                # by the old code for the same command line, with nothing to
                # indicate they are stale.
                "version": getattr(self, "_version", None),
                "decoder": _DECODER_VERSION,
                "os": self._adapter.name,
                "image": image,
                "cfg": cfg,
            },
            sort_keys=True,
            default=str,
        )
        return hashlib.sha1(blob.encode("utf-8", "replace")).hexdigest(), image

    #: Config names whose effect is a written file, not a printed row.  A
    #: --fcache hit replays rows only, so these would silently not happen.
    # P4-02: --dump writes files too (V8Scripts, V8Eval, V8Functions, V8Wasm).
    _FILE_SIDE_EFFECTS = ("output", "output_file", "dump_dir", "outdir", "yara_out", "dot", "json", "dump")

    def _run_cached(self, columns):
        ensure_utf8_output()
        self._reset_run_stats()
        mcache = self.config.get("mcache")
        fcache = self.config.get("fcache")
        # Options that would otherwise do nothing, without a word (P4-18).
        if self._option("layout_version") and not self._option("layout_table"):
            vollog.warning(
                "--layout-version is used only with --layout-table; it is ignored and the "
                "layout is detected as usual"
            )
        if mcache and fcache and os.path.abspath(mcache) != os.path.abspath(fcache):
            vollog.warning(
                f"--mcache {mcache} and --fcache {fcache} name two files: rows are replayed from "
                f"{fcache}, and the map census is read from and stored in {mcache} only"
            )

        def counted(source):
            """Pass rows through, and explain the result if there were none."""
            rows = 0
            reported = _ErrorSeen()
            vollog.addHandler(reported)
            try:
                for indent, row in source:
                    rows += 1
                    yield (indent, row)
            finally:
                vollog.removeHandler(reported)
                self._run_errors = reported.count
            if rows == 0 and not reported.count:
                # An error was already printed for this run, so the generic
                # "nothing matched" advice would only contradict it.
                self._explain_empty_result()

        if not mcache and not fcache:
            return renderers.TreeGrid(
                columns, _fit_rows_to_renderer(counted(self._generator()))
            )

        key, image = self._cache_key()
        plugin_name = type(self).__name__

        if fcache:
            cached = None
            if not os.path.exists(fcache):
                # sqlite3.connect() would create it, so a typo'd path became a
                # new empty database that every later --fcache run then hit.
                vollog.warning(
                    f"[fcache] {fcache} does not exist; running normally. "
                    f"Build it first with --mcache {fcache}."
                )
            else:
                store = None
                try:
                    store = V8Store(fcache, readonly=True)
                    cached = store.fetch_result(key)
                except Exception as exc:
                    # Visible without -v: the user asked for a replay and is
                    # about to get a full scan instead.
                    vollog.warning(
                        f"[fcache] Could not read {fcache} ({exc}); running normally."
                    )
                    cached = None
                finally:
                    if store is not None:
                        try:
                            store.close()
                        except Exception:
                            pass
            if cached is not None:
                vollog.info(
                    f"[fcache] Serving cached {plugin_name} result ({len(cached)} rows) from {fcache}"
                )
                # Replaying rows cannot recreate files the original run wrote.
                skipped = [
                    f"--{name.replace('_', '-')}"
                    for name in self._FILE_SIDE_EFFECTS
                    if self.config.get(name)
                ]
                if skipped:
                    vollog.warning(
                        f"[fcache] Replaying stored rows: {', '.join(skipped)} will NOT be "
                        f"rewritten. Drop --fcache to regenerate the file(s)."
                    )
                if not cached:
                    vollog.warning(
                        f"[fcache] The stored {plugin_name} result is itself empty; the "
                        f"original run found nothing."
                    )

                # Validate the shape before handing it to TreeGrid, which
                # raises rather than warns.  A cache written by an older
                # version, hand-edited, or from another plugin should degrade
                # to a normal run, not a traceback.
                decoded = _validated_cached_rows(cached, columns, plugin_name, fcache)
                if decoded is not None:

                    def replay():
                        for indent, row in decoded:
                            yield (indent, row)

                    return renderers.TreeGrid(columns, _fit_rows_to_renderer(replay()))
            vollog.info(f"[fcache] No cached {plugin_name} result; running normally")

        def gen():
            collected = []
            # The census cache lives in the same file: --mcache reads and
            # writes it, --fcache reads it (a replay that missed the rows
            # may still skip the scan).  Opened for the run, closed after.
            self._census_store = None
            self._census_image = image
            census_path = mcache or fcache
            if census_path and os.path.exists(census_path) or mcache:
                try:
                    self._census_store = V8Store(census_path, readonly=not mcache)
                except Exception as exc:
                    vollog.debug(f"Census cache {census_path} not opened: {exc}")
            try:
                for indent, row in counted(self._generator()):
                    if mcache:
                        collected.append([indent, [_enc_cell(c) for c in row]])
                    yield (indent, row)
            finally:
                if self._census_store is not None:
                    try:
                        self._census_store.close()
                    except Exception:
                        pass
                    self._census_store = None
            if mcache:
                if getattr(self, "_run_errors", 0):
                    # A run that reported errors is incomplete, and --fcache
                    # would replay it with no sign of that (R-018).
                    vollog.warning(
                        f"[mcache] {self._run_errors} error(s) were reported while "
                        f"{plugin_name} ran; its rows are not cached, so a later "
                        f"--fcache run does not replay an incomplete result."
                    )
                    return
                if not collected:
                    vollog.warning(
                        f"[mcache] {plugin_name} produced no rows; not caching. "
                        f"An empty result is usually a failed run, and storing it "
                        f"would make every later --fcache run replay the failure."
                    )
                    return
                store = None
                try:
                    store = V8Store(mcache)
                    store.store_result(key, plugin_name, image, collected)
                    vollog.info(
                        f"[mcache] Stored {len(collected)} {plugin_name} rows in {mcache}"
                    )
                except Exception as exc:
                    vollog.error(f"mcache write failed: {exc}")
                finally:
                    if store is not None:
                        store.close()

        return renderers.TreeGrid(columns, _fit_rows_to_renderer(gen()))


# Plugins
class V8ExtractProps(_V8CacheMixin, interfaces.plugins.PluginInterface):
    """Extract properties from V8 JavaScript objects"""

    _required_framework_version = (2, 0, 0)
    #: fourth review pass (decoder 29, 2026-11-13).
    #: sixth review pass (decoder 31, 2026-11-14).
    #: seventh review pass (decoder 32, 2026-11-15).
    #: S7-22 (decoder 33, 2026-11-16).
    #: S7-23 (decoder 34, 2026-11-16).
    #: seventh check, the remaining findings (decoder 35, 2026-11-16).
    #: S7-17's note withdrawn (decoder 38, 2026-11-19).
    #: the eighth check (decoder 39, 2026-11-23).
    #: the ninth review (decoder 40, 2026-12-22).
    _version = (1, 13, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            *_V8CacheMixin._process_requirements(),
            requirements.StringRequirement(
                name="outdir", description="Output directory", optional=True
            ),
            requirements.ChoiceRequirement(
                name="mode",
                choices=["instance", "all"],
                description="Extraction mode",
                default="instance",
                optional=True,
            ),
            requirements.StringRequirement(
                name="instance_type",
                description="Instance type (hex) when mode=instance",
                optional=True,
            ),
            requirements.StringRequirement(
                name="type_name",
                description="Resolved JS type name to target (e.g. WebSocket); overrides instance_type",
                optional=True,
            ),
            requirements.BooleanRequirement(
                name="instances",
                description="With --type-name: dump the instances of that class found in memory, without its prototype object",
                default=False,
                optional=True,
            ),
            requirements.IntRequirement(
                name="max_objects",
                description="Maximum number of objects to collect (0 for unlimited)",
                default=0,
                optional=True,
            ),
            requirements.IntRequirement(
                name="status_interval",
                description="Number of objects between status updates",
                default=100,
                optional=True,
            ),
            requirements.StringRequirement(
                name="output_file",
                description="Output filename",
                # A real default, not a fallback buried in _generator: the
                # framework copies declared defaults into config, which is what
                # lets the --fcache "this file will not be rewritten" warning
                # know that this plugin writes one.
                default="extractProperties.txt",
                optional=True,
            ),
        ] + cls._cache_requirements()

    def _generator(self):
        mode_value = self.config.get("mode") or "instance"
        mode = str(mode_value).strip().lower()
        if mode not in ("instance", "all"):
            vollog.error(f"Invalid mode selection: {mode_value}")
            return

        # Optional resolved-type-name filter (e.g. WebSocket). When set it
        # targets maps by name and makes --instance_type unnecessary.
        type_name = self.config.get("type_name") or None
        want_instances = bool(self.config.get("instances", False))
        if want_instances and not type_name:
            vollog.warning("--instances is used only with --type-name; it is ignored")
        if mode == "all" and self.config.get("instance_type") not in (None, ""):
            # It was not even read, and nothing said so (S8-26).
            vollog.warning("--instance-type is ignored with --mode all: every type is extracted")
        if mode == "all" and type_name:
            vollog.warning(f"--mode all with --type-name extracts the type {type_name} only")

        status_interval = self.config.get("status_interval", 100)
        try:
            status_interval = int(status_interval)
        except (TypeError, ValueError):
            status_interval = 100
        if status_interval <= 0:
            status_interval = 100

        max_objects = self.config.get("max_objects", 0)
        try:
            max_objects = int(max_objects)
        except (TypeError, ValueError):
            max_objects = 0
        if max_objects < 0:
            max_objects = 0

        # PIDs to scan; when unset, every process is scanned (non-interactive).
        pids = self.config.get("pid")

        instance_type = None
        if mode == "instance" and not type_name:
            instance_source = self.config.get("instance_type")
            if instance_source in (None, ""):
                vollog.error(
                    "--mode instance requires --instance-type (hexadecimal) or --type-name. "
                    "Use --mode all to extract every type."
                )
                return
            try:
                # Hex, as documented and as every instance type is printed.
                # A local parser here tried decimal first, so
                # `--instance-type 421` became 0x1A5 and matched nothing.
                instance_type = _parse_instance_type_arg(instance_source)
            except ValueError:
                vollog.error(f"Invalid instance type: {instance_source}")
                return

        outdir = self.config.get("outdir")
        output_name = self.config.get("output_file") or "extractProperties.txt"
        if outdir and os.path.isabs(output_name):
            vollog.warning(
                f"--output-file {output_name} is an absolute path, so --outdir {outdir} does not apply to it"
            )
        if outdir:
            try:
                os.makedirs(outdir, exist_ok=True)
            except Exception as exc:
                vollog.error(f"Unable to create output directory '{outdir}': {exc}")
                return
            output_path = os.path.join(outdir, output_name)
        else:
            output_path = output_name

        target_dir = os.path.dirname(os.path.abspath(output_path)) or "."
        if not os.access(target_dir, os.W_OK):
            vollog.error(f"Output directory '{target_dir}' is not writable.")
            return
        output_handle = _LazyOutput(output_path)

        def stringify(value: Any) -> str:
            if value is None:
                return ""
            if isinstance(value, bytes):
                try:
                    return value.decode("utf-8", "replace")
                except Exception:
                    return value.hex()
            if isinstance(value, (dict, list)):
                try:
                    return json.dumps(value, ensure_ascii=False)
                except Exception:
                    return str(value)
            return str(value)

        def to_int(value: Any) -> int:
            try:
                if isinstance(value, int):
                    return value
                if isinstance(value, str):
                    value_str = value.strip()
                    if value_str.lower().startswith("0x"):
                        return int(value_str, 16)
                    return int(value_str)
                return int(value)
            except Exception:
                return 0

        total_written = 0
        processed_maps = 0
        done = False

        with output_handle as outfile:
            for heap in self._iter_v8_heaps(pids):
                proc_id, proc_name, proc_layer = heap.pid, heap.name, heap.layer
                profile, valid_maps = heap.profile, heap.valid_maps
                vollog.info(f"Extraction mode: {mode}")

                try:

                    if type_name and want_instances:
                        # The class's instances are the objects of the maps that
                        # carry its name, a prototype object's map excepted; and,
                        # through the prototype, every object that delegates to one
                        # of the named maps' objects.  The second route alone found
                        # nothing for two classes in three, Array, Buffer and Map
                        # among them: V8 gives most prototype objects a map that
                        # is named Object (P9-02).
                        named_maps = [
                            mp for mp in valid_maps if mp.type_name == type_name
                        ]
                        if not named_maps:
                            vollog.info(f"No maps named '{type_name}' in PID {proc_id}")
                            self._note_empty(
                                f"PID {proc_id}: no map resolved to the name "
                                f"'{type_name}'. Run V8Types to see the names present."
                            )
                            continue
                        proto_addrs = {
                            proto_obj.address
                            for _, proto_obj in iter_objects_multi(
                                named_maps, proc_layer, 50
                            )
                        }
                        target_maps = [
                            mp
                            for mp in valid_maps
                            if getattr(mp, "prototype", 0) in proto_addrs
                            or (
                                mp.type_name == type_name
                                and not getattr(mp, "is_proto", False)
                            )
                        ]
                        if not target_maps:
                            vollog.info(
                                f"No instances delegating to a '{type_name}' prototype in PID {proc_id}"
                            )
                            self._note_empty(
                                f"PID {proc_id}: every map named '{type_name}' belongs to a "
                                f"prototype object, and no object's map delegates to one of "
                                f"them. Try without --instances."
                            )
                            continue
                    elif type_name:
                        target_maps = [
                            mp for mp in valid_maps if mp.type_name == type_name
                        ]
                        if not target_maps:
                            vollog.info(f"No maps named '{type_name}' in PID {proc_id}")
                            self._note_empty(
                                f"PID {proc_id}: no map resolved to the name "
                                f"'{type_name}'. Run V8Types to see the names present."
                            )
                            continue
                    elif mode == "instance":
                        target_maps = [
                            mp for mp in valid_maps if mp.instance_type == instance_type
                        ]
                        if not target_maps:
                            vollog.info(
                                f"No maps found for instance type {hex(instance_type)} in PID {proc_id}"
                            )
                            self._note_empty(
                                f"PID {proc_id}: no map has instance type "
                                f"{hex(instance_type)}. Run V8Types to see the types "
                                f"present."
                            )
                            continue
                    else:
                        target_maps = valid_maps

                    # One batched pass over memory for every target map, rather
                    # than a whole-memory scan per map.
                    processed_maps += len(target_maps)
                    for mp, obj in iter_objects_multi(target_maps, proc_layer):
                        data_repr = stringify(bulk_object_data(profile, proc_layer, obj))
                        record = {
                            "pid": proc_id,
                            "process": proc_name,
                            "map_type": getattr(mp, "type_name", ""),
                            "instance_type": hex(to_int(mp.instance_type)),
                            "map_address": hex(to_int(mp.address)),
                            "object_address": hex(to_int(obj.address)),
                            "data": data_repr,
                        }
                        outfile.write(json.dumps(record, ensure_ascii=False) + "\n")
                        total_written += 1

                        if total_written == 1 or total_written % status_interval == 0:
                            status_msg = (
                                f"[{proc_name}] Processed {total_written} objects"
                            )
                            if type_name:
                                status_msg += f" of type {type_name}"
                            elif instance_type is not None:
                                status_msg += f" for instance type {hex(instance_type)}"
                            elif getattr(mp, "type_name", None):
                                status_msg += f"; latest type {mp.type_name}"
                            vollog.info(status_msg)
                            outfile.flush()

                        yield (
                            0,
                            (
                                proc_id,
                                proc_name,
                                renderers.format_hints.Hex(to_int(obj.address)),
                                renderers.format_hints.Hex(to_int(mp.instance_type)),
                                _one_line(data_repr),
                            ),
                        )

                        if max_objects > 0 and total_written >= max_objects:
                            done = True
                            break
                except Exception as exc:
                    vollog.error(f"Error scanning PID {proc_id}: {exc}")
                    vollog.debug("", exc_info=True)

                if done:
                    break

            outfile.flush()

        if total_written == 0:
            vollog.info(
                f"No objects matched the selected criteria; "
                f"{os.path.abspath(output_path)} was not written "
                f"(any existing file there is unchanged)."
            )
        else:
            vollog.info(
                f"Finished writing {total_written} objects to {os.path.abspath(output_path)} (mode={mode}, maps traversed={processed_maps})."
            )

    def run(self):
        return self._run_cached(
            [
                ("PID", int),
                ("Process", str),
                ("Object Address", renderers.format_hints.Hex),
                ("Instance Type", renderers.format_hints.Hex),
                ("Data", str),
            ]
        )


class V8Types(_V8CacheMixin, interfaces.plugins.PluginInterface):
    """List every JavaScript type on the heap, with how many maps each has"""

    _required_framework_version = (2, 0, 0)
    #: 4.0.0: Instance Type in hexadecimal, as the other plugins print it and
    #: as --instance-type reads it (R-020; it was decimal).
    #: fourth review pass (decoder 29, 2026-11-13).
    #: sixth review pass (decoder 31, 2026-11-14).
    #: seventh review pass (decoder 32, 2026-11-15).
    #: S7-22 (decoder 33, 2026-11-16).
    #: S7-23 (decoder 34, 2026-11-16).
    #: seventh check, the remaining findings (decoder 35, 2026-11-16).
    #: S7-17's note withdrawn (decoder 38, 2026-11-19).
    #: the eighth check (decoder 39, 2026-11-23).
    #: the ninth review (decoder 40, 2026-12-22).
    _version = (4, 11, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            *_V8CacheMixin._process_requirements(),
            requirements.BooleanRequirement(
                name="count_instances",
                description=(
                    "Also count the objects of each type found in memory (one extra pass over "
                    "memory); without it only hidden-class (map) counts are shown"
                ),
                default=False,
                optional=True,
            ),
        ] + cls._cache_requirements()

    def _generator(self):
        count_instances = bool(self.config.get("count_instances", False))
        total_maps_found = 0
        total_unique_types = 0
        total_processes_analyzed = 0

        for heap in self._iter_v8_heaps(self.config.get("pid")):
            proc_id, proc_layer, valid_maps = heap.pid, heap.layer, heap.valid_maps
            total_processes_analyzed += 1

            try:

                # Add to total counts
                total_maps_found += len(valid_maps)

                # Process map types.  How each name was recovered is worth
                # reporting: a name from a constructor is ground truth, one from
                # an API template is nearly so, and a bare kind label
                # ("JSObject") means no name existed to be found -- which the
                # analyst should be able to see rather than infer.
                # Instances per type, when asked for.  A map count is not an
                # object count -- one polymorphic type owns many maps and few
                # objects, while a runaway allocation is one map with very many
                # -- so the two are reported as separate columns rather than one
                # being passed off as the other.
                per_map_counts = {}
                if count_instances:
                    vollog.info(
                        f"Counting instances of {len(valid_maps)} map(s) in PID {proc_id}"
                    )
                    try:
                        per_map_counts = count_instances_by_map(valid_maps, proc_layer)
                    except Exception as exc:
                        vollog.warning(f"Instance counting failed: {exc}")
                    if _HIT_REJECTIONS:
                        vollog.info(
                            "Map references that were not instances in PID "
                            f"{proc_id}: "
                            + ", ".join(
                                f"{n} {why}" for why, n in sorted(_HIT_REJECTIONS.items())
                            )
                        )

                type_map = {}
                instance_map = {}
                source_by_key = {}
                shape_by_key = {}
                for mp in valid_maps:
                    key = (mp.type_name, mp.instance_type)
                    type_map[key] = type_map.get(key, 0) + 1
                    if count_instances:
                        instance_map[key] = instance_map.get(
                            key, 0
                        ) + per_map_counts.get(id(mp), 0)
                    source_by_key.setdefault(
                        key, getattr(mp, "name_source", "") or "unknown"
                    )
                    if key not in shape_by_key:
                        shape = ""
                        if getattr(mp, "name_source", "") == "instance_type":
                            # Unnamed: its property set is the only identity it
                            # has, and it is usually a distinctive one.
                            shape = mp.shape_signature()
                        shape_by_key[key] = shape

                # Add to unique types count
                total_unique_types += len(type_map)

                # Print header with proper spacing
                vollog.info(
                    "{:<30} {:<15} {:<10}".format("Name", "Instance Type", "Map Count")
                )
                vollog.info("-" * 55)  # Add separator line

                # Generate output - ONLY yield actual type data
                for (type_name, instance_type), count in sorted(
                    type_map.items(), key=lambda x: x[1], reverse=True
                ):
                    # Format console output with proper spacing
                    vollog.info(
                        "{:<30} {:<15} {:<10}".format(
                            type_name[:30],  # Limit name length to prevent overflow
                            hex(instance_type),
                            count,
                        )
                    )

                    # Yield data for TreeGrid - ONLY the actual V8 type data
                    key = (type_name, instance_type)
                    yield (
                        0,
                        (
                            heap.pid,
                            heap.name,
                            type_name,
                            renderers.format_hints.Hex(instance_type),
                            count,
                            (
                                instance_map.get(key, 0)
                                if count_instances
                                else renderers.NotAvailableValue()
                            ),
                            source_by_key.get(key, ""),
                            _one_line(shape_by_key.get(key, ""), 120),
                        ),
                    )

            except Exception as e:
                vollog.error(f"Error scanning PID {proc_id}: {str(e)}")
                vollog.debug("", exc_info=True)

        # Print summary statistics at the end - CONSOLE ONLY, no yield statements
        vollog.info("=" * 55)
        vollog.info("SUMMARY STATISTICS")
        vollog.info("=" * 55)
        vollog.info(f"Processes analyzed: {total_processes_analyzed}")
        vollog.info(f"Total maps found: {total_maps_found}")
        vollog.info(f"Total unique types found: {total_unique_types}")

    def run(self):
        return self._run_cached(
            [
                ("PID", int),
                ("Process", str),
                ("Name", str),
                ("Instance Type", renderers.format_hints.Hex),
                ("Map Count", int),
                ("Instances", int),
                ("Name Source", str),
                ("Shape", str),
            ]
        )


class V8InstanceTypeAddr(_V8CacheMixin, interfaces.plugins.PluginInterface):
    """List the address of every object of one instance type"""

    _required_framework_version = (2, 0, 0)
    #: 3.0.0: --instance-type is read as hexadecimal, as V8ExtractProps
    #: reads it and V8Types prints it; a bare number was decimal here (P3-18).
    #: fourth review pass (decoder 29, 2026-11-13).
    #: sixth review pass (decoder 31, 2026-11-14).
    #: seventh review pass (decoder 32, 2026-11-15).
    #: S7-22 (decoder 33, 2026-11-16).
    #: S7-23 (decoder 34, 2026-11-16).
    #: seventh check, the remaining findings (decoder 35, 2026-11-16).
    #: S7-17's note withdrawn (decoder 38, 2026-11-19).
    #: the eighth check (decoder 39, 2026-11-23).
    #: the ninth review (decoder 40, 2026-12-22).
    _version = (3, 11, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            *_V8CacheMixin._process_requirements(),
            requirements.StringRequirement(
                name="instance_type",
                description="Instance type to search for (hexadecimal, with or without 0x, as V8Types prints it)",
                optional=True,
            ),
            requirements.IntRequirement(
                name="max_objects",
                description="Maximum number of objects to return",
                default=100,
                optional=True,
            ),
        ] + cls._cache_requirements()

    def _generator(self):
        """Generator for V8InstanceTypeAddr plugin"""
        # PIDs to scan; when unset, every process is scanned (non-interactive).
        pids = self.config.get("pid")

        # The instance type is required (no interactive prompt).
        instance_type = self.config.get("instance_type")
        if instance_type in (None, ""):
            vollog.error("This plugin requires --instance-type (hexadecimal, as V8Types prints it).")
            return
        try:
            instance_type = _parse_instance_type_arg(instance_type)
        except ValueError:
            vollog.error(f"--instance-type {instance_type!r} is not a hexadecimal number.")
            return
        max_objects = self.config.get("max_objects", 100)

        for heap in self._iter_v8_heaps(pids):
            proc_id, proc_layer, valid_maps = heap.pid, heap.layer, heap.valid_maps
            try:

                # Get objects with the specified instance type
                vollog.info(
                    f"Searching for objects with instance type: {hex(instance_type)}"
                )
                objs, _ = get_objs_by_inst_type(
                    instance_type, valid_maps, proc_layer, max_objects
                )

                # A header per process, so multi-process runs stay readable
                vollog.info("Number   Object Address   Instance Type   Data")

                # Generate output.  The values are resolved, as V8ExtractProps
                # and V8JSONExporter print them: true, a string or an object
                # read as a decimal number here (P4-15).
                for i, obj in enumerate(objs, 1):
                    if hasattr(obj, "data"):
                        view = bulk_object_data(getattr(heap, "profile", None), proc_layer, obj)
                        data_str = _one_line(
                            view if isinstance(view, str)
                            else json.dumps(view, ensure_ascii=False, default=str)
                        )
                    else:
                        data_str = "No data available"

                    # One line per object: address, type, then its data
                    vollog.info(
                        f"{i}        {hex(obj.address)}        {hex(obj.map.instance_type)}        {data_str}"
                    )

                    # Also yield for Volatility3 interface
                    yield (
                        0,
                        (
                            heap.pid,
                            heap.name,
                            i,
                            renderers.format_hints.Hex(obj.address),
                            renderers.format_hints.Hex(obj.map.instance_type),
                            data_str,
                        ),
                    )
                _note_limit(proc_id, len(objs), max_objects)

            except Exception as e:
                vollog.error(f"Error scanning PID {proc_id}: {str(e)}")
                vollog.debug("", exc_info=True)

    def run(self):
        return self._run_cached(
            [
                ("PID", int),
                ("Process", str),
                ("Number", int),
                ("Object Address", renderers.format_hints.Hex),
                ("Instance Type", renderers.format_hints.Hex),
                ("Data", str),
            ]
        )


def _expand_depth(value) -> int:
    """--depth, capped at EXPAND_MAX_DEPTH (R-017)."""
    depth = max(0, _as_int(value, 0))
    if depth > EXPAND_MAX_DEPTH:
        vollog.warning(f"--depth {depth} is capped at {EXPAND_MAX_DEPTH}")
        depth = EXPAND_MAX_DEPTH
    return depth


class V8ExtractObjects(_V8CacheMixin, interfaces.plugins.PluginInterface):
    """Inspect one object, or every instance sharing a prototype"""

    _required_framework_version = (2, 0, 0)
    #: fifth review pass (decoder 30, 2026-11-13).
    #: sixth review pass (decoder 31, 2026-11-14).
    #: seventh review pass (decoder 32, 2026-11-15).
    #: S7-22 (decoder 33, 2026-11-16).
    #: S7-23 (decoder 34, 2026-11-16).
    #: seventh check, the remaining findings (decoder 35, 2026-11-16).
    #: S7-17's note withdrawn (decoder 38, 2026-11-19).
    #: the eighth check (decoder 39, 2026-11-23).
    #: the ninth review (decoder 40, 2026-12-22).
    _version = (1, 14, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            *_V8CacheMixin._process_requirements(),
            requirements.IntRequirement(
                name="address", description="Object address to extract", optional=True
            ),
            requirements.IntRequirement(
                name="proto_address",
                description="Prototype address: list/dump its instances instead of a single object",
                optional=True,
            ),
            requirements.IntRequirement(
                name="depth",
                description=(
                    "Follow object-valued properties this many levels deep "
                    "(0 = show addresses only)"
                ),
                default=0,
                optional=True,
            ),
            requirements.IntRequirement(
                name="max_objects",
                description="Maximum instances to dump in proto_address mode",
                default=100,
                optional=True,
            ),
        ] + cls._cache_requirements()

    def _generator(self):
        """Generator for V8ExtractObjects plugin"""
        # PIDs to scan; when unset, every process is scanned (non-interactive).
        pids = self.config.get("pid")
        max_objects = self.config.get("max_objects", 100)

        def _coerce_addr(value):
            if isinstance(value, str):
                return int(value, 16)
            return value

        # Either inspect one object (--address) or dump all instances that
        # delegate to a prototype (--proto-address). The latter is the fast way
        # to recover live instances (e.g. WebSocket connections) without
        # scanning every map of a shared instance type.
        proto_address = self.config.get("proto_address")
        obj_address = self.config.get("address")
        if proto_address in (None, "") and obj_address in (None, ""):
            vollog.error(
                "Provide --address (one object) or --proto-address (its instances)."
            )
            return
        if proto_address not in (None, "") and obj_address not in (None, ""):
            # The proto branch used to win and --address was dropped without a
            # word, so the user got instances of a prototype they had not asked
            # about while believing they were inspecting one object.
            vollog.error(
                "Pass either --address (one object) or --proto-address "
                "(its instances), not both."
            )
            return
        try:
            obj_address = (
                _coerce_addr(obj_address) if obj_address not in (None, "") else None
            )
            proto_address = (
                _coerce_addr(proto_address) if proto_address not in (None, "") else None
            )
        except ValueError:
            vollog.error("Invalid --address / --proto-address (expected hex).")
            return
        # Capped here for --proto-address too: that mode passed --depth on
        # as given, with no cap (P3-13).  Single-object mode reads it in
        # _render_object.
        depth = _expand_depth(self.config.get("depth")) if proto_address is not None else 0

        # --address needs no map census, so the heap is handed over without one
        # and only the prototype branch below pays for it.
        #
        # An address is process-local, so without --pid the object is looked
        # for in each V8 process in turn until one has it.  The processes
        # that do not are noted at debug level and named once at the end if
        # none did: an error per process buried the result and, through the
        # error count, suppressed the empty-result explanation.
        found_in: List[int] = []
        missing_in: List[int] = []
        for heap in self._iter_v8_heaps(pids, need_maps=proto_address is not None):
            proc_id, proc_name, proc_layer = heap.pid, heap.name, heap.layer
            profile = heap.profile
            try:
                # --- prototype -> instances mode (one extra map scan) ---
                if proto_address is not None:
                    valid_maps = heap.valid_maps
                    instance_maps = [
                        m
                        for m in valid_maps
                        if getattr(m, "prototype", 0) == proto_address
                    ]
                    if not instance_maps:
                        vollog.info(
                            f"No instance maps delegate to prototype "
                            f"{hex(proto_address)} in PID {proc_id}"
                        )
                        self._note_empty(
                            f"PID {proc_id}: nothing delegates to {hex(proto_address)}; "
                            f"it may not be a prototype object."
                        )
                        continue
                    vollog.info(
                        f"Found {len(instance_maps)} instance map(s) for "
                        f"prototype {hex(proto_address)}"
                    )
                    emitted = 0
                    # One budget and one memory of opened objects for all the
                    # instances of this process: per property, each value
                    # could open 20,000 objects again (P3-13).
                    expansion = new_expansion_state()
                    for m, inst in iter_objects_multi(instance_maps, proc_layer):
                        prof = getattr(m, "profile", None) or profile
                        emitted += 1
                        # The same renderer as --address: this mode printed
                        # only an instance's named properties, so arrays had
                        # no elements, buffers no bytes and Maps no entries
                        # (P4-09).
                        yield from self._render_object(
                            inst, prof, proc_layer,
                            label=getattr(m, "type_name", "") or "Instance",
                            depth=depth, expansion=expansion,
                        )
                        if max_objects and emitted >= max_objects:
                            _note_limit(proc_id, emitted, max_objects)
                            break
                    # Fall through to the stop-after-first-process check below:
                    # `continue` used to skip it, so --proto-address rescanned
                    # every process in the image for a process-local address.
                    if self._stop_after_first_process(proc_id):
                        break
                    continue

                # --- single object mode: skip the full map scan for speed ---
                # get_object_by_addr only needs the profile; the type registry
                # (a whole-memory scan) isn't required to dump one object.
                obj = get_object_by_addr(obj_address, profile, proc_layer)

                if not obj:
                    why = getattr(get_object_by_addr, "last_failure", "") or "no object"
                    vollog.debug(f"No valid object at {hex(obj_address)} in PID {proc_id}: {why}")
                    missing_in.append((proc_id, why))
                    continue

                found_in.append(proc_id)
                for row in self._render_object(obj, profile, proc_layer):
                    yield row
                if not (self.config.get("pid") and len(self.config.get("pid")) > 1):
                    if not self.config.get("pid"):
                        vollog.warning(
                            f"Stopped at PID {proc_id}, the first V8 process holding an object at "
                            f"{hex(obj_address)}. Pass --pid to choose a different one."
                        )
                    break
                continue

            except Exception as e:
                vollog.error(f"Error processing object: {str(e)}")
                vollog.debug("", exc_info=True)

            if self._stop_after_first_process(proc_id):
                break

        if obj_address is not None and missing_in and not found_in:
            scanned = "; ".join(f"PID {pid}: {why}" for pid, why in missing_in)
            vollog.error(
                f"No valid object at {hex(obj_address)} in any V8 process "
                f"scanned ({scanned}). Addresses are process-local: take "
                f"it from a listing of the same process, and pass --pid."
            )

    def _render_map(self, mp):
        """Yield the rows describing a Map that --address pointed at directly.

        Columns are the object table's, with the Object Address left blank:
        there is no instance here, only the hidden class.
        """
        map_cell = renderers.format_hints.Hex(int(getattr(mp, "address", 0)))
        blank = renderers.format_hints.Hex(0)
        label = getattr(mp, "type_name", "") or "Map"
        yield (0, (f"Map ({label})", map_cell, blank, "", ""))

        fields = [
            ("instance_type", hex(getattr(mp, "instance_type", 0))),
            ("instance_size", str(getattr(mp, "instance_size", 0))),
            ("num_own_descriptors", str(getattr(mp, "num_own_desc", 0))),
            ("is_prototype_map", str(bool(getattr(mp, "is_proto", False)))),
            ("is_dictionary_map", str(bool(getattr(mp, "is_dict", False)))),
            ("is_callable", str(bool(getattr(mp, "is_callable", 0)))),
            ("is_constructor", str(bool(getattr(mp, "is_ctor", 0)))),
            ("prototype", hex(getattr(mp, "prototype", 0) or 0)),
            ("constructor_or_back_pointer", hex(getattr(mp, "ctor", 0) or 0)),
            ("instance_descriptors", hex(getattr(mp, "descriptor_array", 0) or 0)),
        ]
        for name, value in fields:
            yield (0, ("", map_cell, blank, _one_line(name), _one_line(value)))

        for i, desc in enumerate(getattr(mp, "descriptors", []) or [], 1):
            yield (
                0,
                (
                    "",
                    map_cell,
                    blank,
                    _one_line(f"descriptor {i}"),
                    _one_line(getattr(desc, "name", "") or "<unnamed>"),
                ),
            )

    def _render_expanded(self, label, value, blank, indent):
        """Yield an expanded property as a row plus indented child rows.

        A nested object becomes a subtree in the TreeGrid rather than a single
        cell holding a serialised dict, so the structure stays readable at the
        terminal and each level keeps its own address.
        """
        if isinstance(value, dict):
            type_name = value.get("__type__", "object")
            address = value.get("__address__", "")
            yield (
                indent,
                (
                    "",
                    blank,
                    blank,
                    _one_line(label),
                    _one_line(f"<{type_name} {address}>"),
                ),
            )
            elements = value.get("elements")
            if isinstance(elements, list):
                for i, child in enumerate(elements):
                    yield from self._render_expanded(f"[{i}]", child, blank, indent + 1)
                if "__truncated__" in value:  # S8-22
                    yield from self._render_expanded(
                        "__truncated__", value["__truncated__"], blank, indent + 1
                    )
                return
            for key, child in value.items():
                if key in ("__type__", "__address__", "__length__"):
                    continue
                yield from self._render_expanded(str(key), child, blank, indent + 1)
            return
        yield (
            indent,
            ("", blank, blank, _one_line(label), _one_line(str(value))),
        )

    def _render_object(self, obj, profile, proc_layer, label=None, depth=None, expansion=None):
        """Yield the table rows describing one parsed object.

        ``label`` names the header row (--proto-address passes the instance's
        type name); ``depth`` and ``expansion`` let several objects share one
        --depth budget (P3-13).  Without them the command's --depth and a
        fresh budget are used.

        Dispatch is driven by the object's own map and by what the parser
        actually produced, not by the instance-type registry: single-object mode
        deliberately skips the whole-memory map scan, so the registry is either
        empty (leaving the hardcoded legacy type ranges) or left over from a
        different process.  The map's string/callable bits and the shape of
        ``obj.data`` classify correctly without it -- and nothing that was
        successfully parsed gets discarded as "Unknown".

        ``obj`` may itself be a :class:`V8Map`: ``get_object_by_addr`` returns
        one when --address points at a Map rather than an instance.  That is a
        useful thing to inspect, so render the map instead of raising
        AttributeError on ``obj.map`` and yielding an empty table.
        """
        if isinstance(obj, V8Map):
            yield from self._render_map(obj)
            return
        mp = obj.map
        map_addr = int(getattr(mp, "address", 0))
        obj_addr = int(getattr(obj, "address", 0))
        map_cell = renderers.format_hints.Hex(map_addr)
        obj_cell = renderers.format_hints.Hex(obj_addr)
        blank = renderers.format_hints.Hex(0)
        data = getattr(obj, "data", None)

        if depth is None:
            depth = _expand_depth(self.config.get("depth"))
        if expansion is None:
            expansion = new_expansion_state()  # one per object, not per property (P3-13)

        def header(kind):
            shown = label or kind
            vollog.info(
                f"Type: {shown}  Map Address: {hex(map_addr)}  "
                f"Object Address: {hex(obj_addr)}"
            )
            return (0, (shown, map_cell, obj_cell, "", ""))

        def property_rows(items):
            for i, (prop_name, prop_value) in enumerate(items, 1):
                if depth > 0:
                    expanded = expand_heap_value(profile, proc_layer, prop_value, depth, _state=expansion)
                    yield from self._render_expanded(f"{i}. {prop_name}", expanded, blank, 0)
                    continue
                value = describe_heap_value(profile, proc_layer, prop_value)
                vollog.info(f"Number: {i}  Name: {prop_name}  Value: {value}")
                yield (0, ("", blank, blank, _one_line(f"{i}. {prop_name}"), _one_line(value)))

        if isinstance(obj, V8Scalar):
            yield header(obj.kind)
            yield (0, ("", blank, blank, "value", _one_line(str(obj.data))))
            return

        if is_string(mp.instance_type):
            yield header("String")
            text = _coerce_text(data)
            vollog.info(f"String: {text}")
            yield (0, ("", blank, blank, "", _one_line(text) + _string_cut(obj, text)))
            return

        if getattr(mp, "is_callable", 0):
            # Callable -> JSFunction: its name, its defining script, and its
            # own properties -- a class's static fields, Buffer.poolSize --
            # which were not shown here (P4-09).
            fname = read_function_name(profile, proc_layer, obj_addr) or "(anonymous)"
            fscript = read_function_script(profile, proc_layer, obj_addr)
            vollog.info(f"Type: Function  Name: {fname}  Script: {fscript}")
            yield (0, (label or "Function", map_cell, obj_cell, "name", _one_line(fname)))
            if fscript:
                yield (0, ("", blank, blank, "defined in", _one_line(fscript)))
            if isinstance(data, dict):
                yield from property_rows(
                    (k, v) for k, v in data.items() if not str(k).startswith("slot_")
                )
            return

        # An object with a reading of its own -- a buffer's length and bytes,
        # Map and Set entries, a Promise's state, a Date, a RegExp, a wrapped
        # primitive, an Error, a wasm object -- shows it here as it does as a
        # property value.  Addressed directly, S9's Int8Array was a field-less
        # "Object" row, and so were every Map, Set, Promise and Date (P4-09).
        reading = None
        if profile is not None and not isinstance(data, list):
            reading = object_reading(profile, proc_layer, obj_addr, mp)
        if reading is not None:
            yield header(getattr(mp, "type_name", "") or "Object")
            yield (0, ("", blank, blank, "value", _one_line(reading)))
            # Every entry of a Map or Set: the value cell shows eight (P4-12).
            for key, value in collection_entries(profile, proc_layer, obj_addr, mp):
                yield (0, ("", blank, blank, _one_line(f"entry {key}"), _one_line(value)))
            if not isinstance(data, dict):
                return
            # Unused in-object words of a subclass instance are not properties.
            data = {k: v for k, v in data.items() if not str(k).startswith("slot_")}

        if isinstance(data, dict):
            if reading is None:
                yield header("Object")
            yield from property_rows(data.items())
            return

        if isinstance(data, list):
            yield header("Array")
            for item in data:
                if not (isinstance(item, list) and len(item) >= 2):
                    yield (0, ("", blank, blank, "", str(item)))
                    continue
                prop_name, prop_type = str(item[0]), str(item[1])
                if prop_type in ("string", "value") and len(item) > 3:
                    # A decoded string or scalar element carries its text one
                    # slot past its address; showing the address instead
                    # loses the payload the object was opened for.
                    prop_value = _one_line(str(item[3]))
                    if prop_type == "string" and len(item) > 4 and item[4]:
                        prop_value += item[4]  # the text was cut (S7-21)
                elif prop_type == "hole":
                    prop_value = "<hole>"
                elif prop_type == "smi" and len(item) > 2:
                    # A Smi is a number; printing it as hex made every small
                    # integer element read like an address.
                    prop_value = str(item[2])
                elif prop_type in ("object", "array", "unknown object") and len(item) > 2:
                    # An element pointing at a heap object printed as
                    # "unknown object: 0x...", with --depth ignored: an
                    # array of objects, buffers or functions showed only
                    # addresses.  Resolve it the way an object's property is.
                    ref = item[2] if isinstance(item[2], int) else int(str(item[2]), 16)
                    if depth > 0:
                        expanded = expand_heap_value(profile, proc_layer, ref, depth, _state=expansion)
                        yield from self._render_expanded(prop_name, expanded, blank, 0)
                        continue
                    prop_value = describe_heap_value(profile, proc_layer, ref)
                    yield (0, ("", blank, blank, prop_name, _one_line(prop_value)))
                    continue
                elif len(item) > 2:
                    raw_value = item[2]
                    prop_value = (
                        hex(raw_value) if isinstance(raw_value, int) else str(raw_value)
                    )
                else:
                    prop_value = ""
                vollog.info(
                    f"Property: {prop_name}  Type: {prop_type}  Value: {prop_value}"
                )
                yield (0, ("", blank, blank, prop_name, f"{prop_type}: {prop_value}"))
            if getattr(obj, "data_truncated", False) and int(getattr(obj, "length", 0) or 0) > len(data):
                # The elements past ARRAY_MAX_ELEMENTS were not read; an array
                # of 5,000,000 stopped at [65535] without a word (S7-21).
                yield (0, ("", blank, blank, "__truncated__",
                           f"first {len(data)} of {obj.length} elements"))
            named = array_named_properties(proc_layer, obj)
            if named:
                # The array's own named properties, after its elements (S7-10).
                yield from property_rows(named.items())
            return

        vollog.warning(
            f"Object at {hex(obj_addr)} has instance type "
            f"{hex(mp.instance_type)} and no decodable contents"
        )
        yield header("Unknown")

    def run(self):
        return self._run_cached(
            [
                ("Type", str),
                ("Map Address", renderers.format_hints.Hex),
                ("Object Address", renderers.format_hints.Hex),
                ("Property", str),
                ("Value", str),
            ]
        )


class V8JSONExporter(_V8CacheMixin, interfaces.plugins.PluginInterface):
    """Export V8 objects to JSON format for external analysis"""

    _required_framework_version = (2, 0, 0)
    #: 2.0.0: --instance-type is read as hexadecimal, as V8ExtractProps
    #: reads it and V8Types prints it; a bare number was decimal here (P3-18).
    #: fourth review pass (decoder 29, 2026-11-13).
    #: sixth review pass (decoder 31, 2026-11-14).
    #: seventh review pass (decoder 32, 2026-11-15).
    #: S7-22 (decoder 33, 2026-11-16).
    #: S7-23 (decoder 34, 2026-11-16).
    #: seventh check, the remaining findings (decoder 35, 2026-11-16).
    #: S7-17's note withdrawn (decoder 38, 2026-11-19).
    #: the eighth check (decoder 39, 2026-11-23).
    #: the ninth review (decoder 40, 2026-12-22).
    _version = (2, 11, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            *_V8CacheMixin._process_requirements(),
            requirements.StringRequirement(
                name="output",
                description="JSON output file path",
                default="v8_objects.json",
                optional=True,
            ),
            requirements.StringRequirement(
                name="instance_type",
                description="Instance type to search for (hexadecimal, with or without 0x, as V8Types prints it)",
                optional=True,
            ),
            requirements.IntRequirement(
                name="max_objects",
                description="Maximum number of objects to export",
                default=1000,
                optional=True,
            ),
        ] + cls._cache_requirements()

    def _generator(self):
        output_file = self.config.get("output", "v8_objects.json")
        # _stop_after_first_process keeps scanning when several PIDs were named,
        # which is exactly when a shared output path loses data.
        multi_process = len(self.config.get("pid") or []) > 1
        max_objects = self.config.get("max_objects", 1000)

        # PIDs to scan; when unset, every process is scanned (non-interactive).
        pids = self.config.get("pid")

        # Optional instance-type filter; when unset, a sample of all types is exported.
        instance_type = self.config.get("instance_type")
        if instance_type not in (None, ""):
            try:
                instance_type = _parse_instance_type_arg(instance_type)
            except ValueError:
                vollog.error(f"--instance-type {instance_type!r} is not a hexadecimal number.")
                return
        else:
            instance_type = None

        for heap in self._iter_v8_heaps(pids):
            proc_id, proc_name, proc_layer = heap.pid, heap.name, heap.layer
            profile, valid_maps = heap.profile, heap.valid_maps
            try:

                # Prepare JSON structure
                json_data = {
                    "metadata": {
                        "process_id": proc_id,
                        "process_name": proc_name,
                        # UTC with its zone: local time without one could not
                        # be placed (S7-12).
                        "export_date": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                        "meta_map": hex(profile.meta_map_value),
                        "pointer_compression": profile.compressed,
                    },
                    "objects": [],
                }

                # Get objects based on instance type
                objects_to_export = []
                # `if instance_type:` would drop 0, a real V8 type
                # (INTERNALIZED_TWO_BYTE_STRING_TYPE), and silently export a
                # sample of everything instead of the requested filter.
                if instance_type not in (None, ""):
                    objs, _ = get_objs_by_inst_type(
                        instance_type, valid_maps, proc_layer, max_objects
                    )
                    # max_objects == 0 means unlimited here, as it does in
                    # get_objs_by_inst_type; objs[:0] used to throw away a
                    # completed full scan.
                    objects_to_export = objs[:max_objects] if max_objects else objs
                    _note_limit(proc_id, len(objects_to_export), max_objects)
                else:
                    # Export a sample (10) of each type.  Batched into a single
                    # pass over memory -- sampling per map used to cost one
                    # whole-memory scan for every map in the process.
                    for _, obj in iter_objects_multi(valid_maps, proc_layer, 10):
                        objects_to_export.append(obj)
                        if max_objects and len(objects_to_export) >= max_objects:
                            _note_limit(proc_id, len(objects_to_export), max_objects)
                            break

                # Convert objects to JSON-serializable format
                for obj in objects_to_export:
                    obj_data = {
                        "address": hex(obj.address),
                        "map_address": hex(obj.map.address),
                        "instance_type": hex(obj.map.instance_type),
                        "type_name": obj.map.type_name,
                    }

                    if hasattr(obj, "data"):
                        # JSON structure, as the other bulk plugins print it:
                        # an array was stored as one text of the decoder's
                        # internal records (P4-15).
                        obj_data["data"] = bulk_object_data(profile, proc_layer, obj)

                    json_data["objects"].append(obj_data)

                # One file per process when several were asked for.  A single
                # shared path meant each process silently overwrote the last,
                # while the table still showed a row per PID claiming its own
                # object count.
                #
                # And nothing is written when nothing matched: an export of
                # zero objects would replace a previous good file with an
                # empty shell, and is itself the sign of a failed run.
                out_path = self._per_process_path(output_file, proc_id, multi_process)
                if not json_data["objects"]:
                    vollog.warning(
                        f"PID {proc_id}: no objects matched, so {out_path} was "
                        f"not written; a previous file there is untouched."
                    )
                    yield (0, (proc_id, proc_name, 0, renderers.NotAvailableValue()))
                else:
                    with _LazyOutput(out_path) as f:
                        json.dump(json_data, f, indent=2)
                    vollog.info(
                        f"Exported {len(json_data['objects'])} objects to {out_path}"
                    )
                    yield (
                        0,
                        (proc_id, proc_name, len(json_data["objects"]), out_path),
                    )

            except Exception as e:
                vollog.error(f"Error exporting objects: {str(e)}")
                vollog.debug("", exc_info=True)

            if self._stop_after_first_process(proc_id):
                break

    def run(self):
        return self._run_cached(
            [
                ("PID", int),
                ("Process", str),
                ("Objects Exported", int),
                ("Output File", str),
            ]
        )


#: Characters of each string V8Strings decodes and searches by default.
#: The decoder's own preview limit (65,536) left indicators behind it unseen.
STRINGS_SEARCH_DEFAULT_CHARS = 1 << 20
#: Characters of a V8Strings preview, and how many of them precede the match.
STRINGS_PREVIEW_CHARS = 256
STRINGS_PREVIEW_BEFORE = 64


def _match_preview(text: str, match) -> str:
    """Up to STRINGS_PREVIEW_CHARS of ``text`` around ``match``, one line,
    with an ellipsis where the text was cut."""
    # The window is moved back as far as the text's end allows, so that it is
    # always full: a string that fits is shown whole.  Starting it 64
    # characters before the match cut the beginning of a 210-character
    # string, and a search of the rows for a planted text by its start missed
    # it on S15 and S14 (found with decoder 28).
    start = max(0, min(match.start() - STRINGS_PREVIEW_BEFORE, len(text) - STRINGS_PREVIEW_CHARS))
    end = start + STRINGS_PREVIEW_CHARS
    piece = text[start:end]
    return ("…" if start else "") + _one_line(piece) + ("…" if end < len(text) else "")


class V8Strings(_V8CacheMixin, interfaces.plugins.PluginInterface):
    """Search V8 heap strings for forensic patterns (URLs, IPs, secrets, keys).

    Enumerates the canonical string maps and decodes every string instance
    (seq/cons/sliced/thin, one/two-byte) via :class:`V8String`, then regex-matches
    the content against a default forensic pattern set plus an optional custom
    ``--pattern``.  Reports the matched value and its heap address.
    """

    _required_framework_version = (2, 0, 0)
    #: 3.0.0 (code review): strings are searched up to --max-chars (1 Mi by
    #: default) instead of the decoder's 65,536-character preview, and a
    #: Searched column says how much of each was searched (N10-01); the
    #: Preview is the text around the match (R-109).
    #: fifth review pass (decoder 30, 2026-11-13).
    #: sixth review pass (decoder 31, 2026-11-14).
    #: seventh review pass (decoder 32, 2026-11-15).
    #: S7-22 (decoder 33, 2026-11-16).
    #: S7-23 (decoder 34, 2026-11-16).
    #: seventh check, the remaining findings (decoder 35, 2026-11-16).
    #: S7-17's note withdrawn (decoder 38, 2026-11-19).
    #: the eighth check (decoder 39, 2026-11-23).
    #: the ninth review (decoder 40, 2026-12-22).
    _version = (3, 12, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            *_V8CacheMixin._process_requirements(),
            requirements.StringRequirement(
                name="pattern",
                description='Custom regex to search for (adds a "custom" category)',
                optional=True,
            ),
            requirements.IntRequirement(
                name="min_length",
                description="Ignore strings shorter than this",
                default=4,
                optional=True,
            ),
            requirements.IntRequirement(
                name="max_results",
                description="Stop after N matches (0 = unlimited)",
                default=0,
                optional=True,
            ),
            requirements.IntRequirement(
                name="max_chars",
                description=(
                    "Characters of each string decoded and searched (0 = up to the "
                    f"decoder's maximum, {STRING_HARD_MAX_CHARS:,}); the Searched "
                    "column says when a string was searched in part"
                ),
                default=STRINGS_SEARCH_DEFAULT_CHARS,
                optional=True,
            ),
            requirements.StringRequirement(
                name="output_file",
                description="Optional JSON-lines output file",
                optional=True,
            ),
            requirements.BooleanRequirement(
                name="deobfuscate",
                description=(
                    "Also decode each string (Base64, hex, escapes, percent, "
                    "fromCharCode) and search the result (reported with a "
                    '"decoded:" category)'
                ),
                default=False,
                optional=True,
            ),
            requirements.BooleanRequirement(
                name="owners",
                description=(
                    "Also report which object and property holds each hit "
                    "(one extra pass over memory)"
                ),
                default=False,
                optional=True,
            ),
            requirements.StringRequirement(
                name="yara_out",
                description=(
                    "Write a YARA rule matching the recovered indicators "
                    "(URLs, IPs, wallets, tokens, webhooks; ascii and wide)"
                ),
                optional=True,
            ),
        ] + cls._cache_requirements()

    @staticmethod
    def _matches(patterns, haystack, prefix, seen):
        """Every category that hits ``haystack``, each at its first valid
        occurrence, as ``[(category, match)]``.

        ``[]`` when nothing matches; :data:`_DUPLICATE` when something does
        but every such category was already reported for this exact text --
        distinct from "nothing matched", because the caller should then stop
        rather than go on to search the decoded form and report it again.

        One string is reported under every category it matches.  A config
        string holding a URL *and* a token used to report only the URL, the
        first category in the list, and the token went unseen.

        Dedup is on ``(category, digest of the whole text)``, so the same
        string recovered through several maps is reported once.  The key was
        the first 512 characters, which made two long strings sharing a
        prefix -- JSON configs, log lines -- suppress each other's hits.
        """
        digest = _text_digest(haystack)
        hits = []
        duplicate = False
        for category, rx in patterns:
            # Some categories cannot be settled by a regex alone (a base58-safe
            # hex digest still is not a wallet), so a validator gets the last
            # word.  Walk every occurrence: rejecting the first used to abandon
            # the category, so a string holding a digest *and* a real wallet
            # reported neither.
            validator = _MATCH_VALIDATORS.get(category)
            for match in rx.finditer(haystack):
                if validator is not None and not validator(match.group(0)):
                    continue
                labelled = prefix + category
                key = (labelled, digest)
                if key in seen:
                    duplicate = True
                else:
                    seen.add(key)
                    hits.append((labelled, match))
                break
        if hits:
            return hits
        return _DUPLICATE if duplicate else []

    @classmethod
    def _first_match(cls, patterns, haystack, prefix, seen):
        """The first of :meth:`_matches`, or None / :data:`_DUPLICATE`."""
        hits = cls._matches(patterns, haystack, prefix, seen)
        if hits is _DUPLICATE:
            return _DUPLICATE
        return hits[0] if hits else None

    def _generator(self):
        pids = self.config.get("pid")

        try:
            min_length = int(self.config.get("min_length", 4) or 0)
        except (TypeError, ValueError):
            min_length = 4
        try:
            max_results = int(self.config.get("max_results", 0) or 0)
        except (TypeError, ValueError):
            max_results = 0

        # Compile default patterns plus an optional custom one.
        patterns = []
        for category, rx in FORENSIC_PATTERNS:
            try:
                patterns.append((category, re.compile(rx)))
            except re.error as exc:
                vollog.debug(f"Bad default pattern {category}: {exc}")
        custom = self.config.get("pattern")
        if custom:
            try:
                patterns.append(("custom", re.compile(custom)))
            except re.error as exc:
                vollog.error(f"Invalid --pattern regex: {exc}")
                return

        # Lazily: opening "w" here truncated the file before the scan
        # produced anything, so a run that matched nothing -- a typo'd
        # --pid, a pattern with no hits -- wiped the previous good output.
        output_path = self.config.get("output_file")
        outfile = _lazy_output_for(output_path, "--output-file")
        if outfile is False:
            return
        yara_path = self.config.get("yara_out")
        yara_file = _lazy_output_for(yara_path, "--yara-out")
        if yara_file is False:
            return
        iocs: Set[str] = set()
        ioc_pids: Set[int] = set()

        def ioc(category, match):
            if yara_file is None:
                return
            if category.rsplit(":", 1)[-1] in YARA_IOC_CATEGORIES:
                iocs.add(match.group(0)[:256])

        max_chars = _as_int(self.config.get("max_chars"), STRINGS_SEARCH_DEFAULT_CHARS)
        max_chars = STRING_HARD_MAX_CHARS if max_chars <= 0 else min(max_chars, STRING_HARD_MAX_CHARS)
        if max_chars < 1_024:
            # The decoder's floor (set_string_preview_limit); it was applied
            # without a word (P4-18).
            vollog.warning(f"--max-chars {max_chars} is raised to 1024, the least the decoder reads")
            max_chars = 1_024
        deobfuscate = bool(self.config.get("deobfuscate", False))
        want_owners = bool(self.config.get("owners", False))
        # As far as the search goes: at the old 65,536 a string searched to
        # 1 Mi characters was not decoded at all (P3-20).
        deobfuscate_limit = max(DEFAULT_DEOBFUSCATE_LIMIT, max_chars)

        total = 0
        # Scoped outside the process loop: --max-results is a cap on the run,
        # not a cap per process.
        done = False
        # The decoder stops at its preview limit (65,536 characters), and an
        # indicator behind it was not found: a string of 80,029 characters
        # with an address at its end gave no row (N10-01).
        previous_limit = get_string_preview_limit()
        set_string_preview_limit(max_chars)
        try:
            for heap in self._iter_v8_heaps(pids):
                proc_id, proc_name, proc_layer = heap.pid, heap.name, heap.layer
                profile, valid_maps = heap.profile, heap.valid_maps
                pending = []
                try:

                    string_maps = [m for m in valid_maps if is_string(m.instance_type)]
                    vollog.info(
                        f"Searching {len(string_maps)} string types with {len(patterns)} patterns"
                    )

                    seen = set()
                    # With --owners every copy of a text matters: a later
                    # copy may be the live one with a named owner while the
                    # first is dead.  Dedup still reports the text once.
                    copies: Dict[int, List[int]] = {}
                    first_by_digest: Dict[bytes, int] = {}
                    hit_lengths: Set[int] = set()
                    parts = rope_parts(profile, proc_layer, string_maps)
                    if parts:
                        vollog.info(
                            f"PID {proc_id}: {len(parts)} ropes that are part of another rope "
                            f"are searched as part of it, not on their own"
                        )
                    # Every string type is enumerated in a single batched pass.
                    scan = (
                        iter_objects_multi(string_maps, proc_layer, skip=parts)
                        if parts
                        else iter_objects_multi(string_maps, proc_layer)
                    )
                    for _, s in scan:
                        if getattr(s, "placeholder", False):
                            # The decoder's own "<... not captured ...>" is not
                            # the program's text and is not searched.
                            continue
                        text = _coerce_text(getattr(s, "data", ""))
                        if not text or len(text) < min_length:
                            continue
                        # An encoded payload matches no URL or key pattern
                        # until it is decoded, so optionally search both forms.
                        # `shown` is the text reported and previewed, so a hit
                        # inside a decoded payload displays the decoded text
                        # rather than the base64 it came from.
                        haystacks = [("", text)]
                        if deobfuscate:
                            decoded = deobfuscate_string(text, deobfuscate_limit)
                            if decoded:
                                haystacks.append(
                                    (f"decoded[{decoded[1]}]:", decoded[0])
                                )
                        for prefix, shown in haystacks:
                            hits = self._matches(patterns, shown, prefix, seen)
                            if hits is _DUPLICATE:
                                # Already reported in this form; do not go on
                                # to report its decoded form as a second hit.
                                if want_owners:
                                    digest = _text_digest(shown)
                                    first = first_by_digest.get(digest)
                                    if first is not None and first != int(s.address):
                                        copies.setdefault(first, []).append(
                                            int(s.address)
                                        )
                                break
                            if not hits:
                                continue
                            if want_owners:
                                first_by_digest.setdefault(
                                    _text_digest(shown), int(s.address)
                                )
                                if not prefix:
                                    hit_lengths.add(int(getattr(s, "length", 0) or 0))
                            # Counted as V8 counts a length, in UTF-16 units:
                            # a string holding an emoji read Length 50,
                            # Searched 49 although it was searched whole (S8-13).
                            searched = _utf16_units(shown)
                            # The string's own length, not the decoded
                            # text's: a string over the preview limit is
                            # decoded only that far, and its length column
                            # read 65,536 for a 260,056-character string.
                            # A decoded form is reported at its own length.
                            declared = int(getattr(s, "length", 0) or 0)
                            length = declared if not prefix and declared > searched else searched
                            for category, match in hits:
                                # The text around this match, not the start
                                # of the string: a URL at position 600 was
                                # not in its own row (R-109).
                                preview = _match_preview(shown, match)
                                total += 1
                                ioc(category, match)
                                ioc_pids.add(proc_id)
                                record = {
                                    "pid": proc_id,
                                    "process": proc_name,
                                    "address": hex(int(s.address)),
                                    "category": category,
                                    "length": length,
                                    "match": match.group(0)[:256],
                                    "preview": preview,
                                }
                                record["searched"] = searched
                                if want_owners:
                                    # Hold the row back: attributing every hit
                                    # in one pass costs a single scan, where
                                    # resolving them one at a time costs one
                                    # scan each.  The JSON line waits too, so
                                    # it can carry the owner.
                                    pending.append(
                                        (int(s.address), category, length, searched, preview, record)
                                    )
                                else:
                                    if outfile:
                                        outfile.write(json.dumps(record, ensure_ascii=False) + "\n")
                                    yield (
                                        0,
                                        (
                                            proc_id,
                                            proc_name,
                                            renderers.format_hints.Hex(int(s.address)),
                                            category,
                                            length,
                                            preview,
                                            renderers.NotApplicableValue(),
                                            renderers.NotApplicableValue(),
                                            searched,
                                        ),
                                    )
                                if max_results and total >= max_results:
                                    done = True
                                    break
                            if done:
                                break
                        if done:
                            break
                    if pending and parts:
                        # A rope half is not searched, but it is still a copy
                        # of a text reported elsewhere, and an object may hold
                        # it directly: on S9 the path's copy in an array's
                        # element 3 was also half of a longer rope, and the
                        # owner fell back to the rope's holder.  Only halves
                        # of a reported text's length are read.
                        for half in parts:
                            if profile.read_uint32(proc_layer, half + profile.string_length_off) not in hit_lengths:
                                continue
                            text, _complete, _declared = _read_string_checked(profile, proc_layer, half)
                            first = first_by_digest.get(_text_digest(text)) if text else None
                            if first is not None and first != half:
                                copies.setdefault(first, []).append(half)
                    if pending:
                        vollog.info(
                            f"Attributing {len(pending)} hit(s) to their owners "
                            f"in PID {proc_id}"
                        )
                        owners = resolve_string_owners(
                            heap, [addr for addr, _c, _l, _s, _p, _r in pending], copies
                        )
                        for addr, category, length, searched, preview, record in pending:
                            owner, type_name, field, count = owners.get(
                                addr, (0, "", "", 0)
                            )
                            more = f" (+{count - 1} more)" if count > 1 else ""
                            if outfile:
                                record.update(
                                    {
                                        "owner": hex(owner) if owner else None,
                                        "owner_type": type_name or None,
                                        "field": field or None,
                                        "referrers": count,
                                    }
                                )
                                outfile.write(json.dumps(record, ensure_ascii=False) + "\n")
                            yield (
                                0,
                                (
                                    proc_id,
                                    proc_name,
                                    renderers.format_hints.Hex(addr),
                                    category,
                                    length,
                                    preview,
                                    # The owner's class and the field are
                                    # names the program chose: folded to one
                                    # line like every other name cell.  Raw,
                                    # a property name with a line break and
                                    # tabs forged a row of another process,
                                    # and terminal control codes went out
                                    # unchanged (S7-24).  The JSON-lines
                                    # record above keeps the name as it is.
                                    (
                                        f"{_one_line(type_name)}@{hex(owner)}{more}"
                                        if owner
                                        else renderers.NotAvailableValue()
                                    ),
                                    _one_line(field) or renderers.NotAvailableValue(),
                                    searched,
                                ),
                            )
                    if done:
                        vollog.info(
                            f"--max-results {max_results} reached; "
                            f"not scanning further processes"
                        )
                        break
                except Exception as exc:
                    vollog.error(f"Error scanning PID {proc_id}: {exc}")
                    vollog.debug("", exc_info=True)
        except BaseException:
            if outfile:
                outfile.discard()
            if yara_file:
                yara_file.discard()
            raise
        finally:
            set_string_preview_limit(previous_limit or None)
        if outfile and not outfile.commit():
            vollog.info(
                f"No matches, so {output_path} was not written; a previous "
                f"file there is untouched."
            )
        if yara_file is not None:
            text = yara_rules_text(
                "v8heap_iocs",
                iocs,
                {
                    # The plugin that wrote it: linux.v8heap.V8Strings wrote
                    # the Windows name (P4-14).
                    "source": f"{self._adapter.name}.v8heap.V8Strings",
                    "pids": ",".join(str(p) for p in sorted(ioc_pids)),
                    "image": _image_id(self.context, self.config["kernel"]) if getattr(self, "context", None) else "",
                },
            )
            if text:
                yara_file.write(text)
                yara_file.commit()
                vollog.info(f"Wrote {len(iocs)} indicator(s) as YARA to {yara_path}")
            else:
                vollog.info(f"No indicators to write; {yara_path} left untouched")

    def run(self):
        return self._run_cached(
            [
                ("PID", int),
                ("Process", str),
                ("Address", renderers.format_hints.Hex),
                ("Category", str),
                ("Length", int),
                ("Preview", str),
                ("Owner", str),
                ("Field", str),
                # Last, so that every reader of the 2.x columns (a script
                # that takes them by position) finds Preview, Owner and
                # Field where they were (P3-01).
                ("Searched", int),
            ]
        )


class V8Functions(_V8CacheMixin, interfaces.plugins.PluginInterface):
    """Recover JavaScript functions and their source text from the V8 heap.

    Enumerates callable objects (maps with ``MapBitFields1.is_callable``), then
    walks ``JSFunction -> SharedFunctionInfo -> Script`` to recover the defining
    script name and the function's source.  Where the function was never
    compiled its exact source range is read from ``UncompiledData``; otherwise
    the containing script is reported instead.  Use ``--dump`` to write the
    recovered sources to disk for offline review.
    """

    _required_framework_version = (2, 0, 0)
    #: fourth review pass (decoder 29, 2026-11-13).
    #: sixth review pass (decoder 31, 2026-11-14).
    #: seventh review pass (decoder 32, 2026-11-15).
    #: S7-22 (decoder 33, 2026-11-16).
    #: S7-23 (decoder 34, 2026-11-16).
    #: seventh check, the remaining findings (decoder 35, 2026-11-16).
    #: S7-17's note withdrawn (decoder 38, 2026-11-19).
    #: the eighth check (decoder 39, 2026-11-23).
    #: the ninth review (decoder 40, 2026-12-22).
    _version = (2, 11, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            *_V8CacheMixin._process_requirements(),
            requirements.StringRequirement(
                name="name",
                description="Only report functions whose name contains this substring",
                optional=True,
            ),
            requirements.StringRequirement(
                name="pattern",
                description="Only report functions whose source matches this regex",
                optional=True,
            ),
            requirements.BooleanRequirement(
                name="anonymous",
                description="Include functions with no recoverable name",
                default=False,
                optional=True,
            ),
            requirements.BooleanRequirement(
                name="dump",
                description=(
                    "Write each recovered function source to its own .js "
                    "file (in the output directory, like V8Scripts --dump)"
                ),
                default=False,
                optional=True,
            ),
            requirements.IntRequirement(
                name="max_functions",
                description="Stop after N functions (0 = unlimited)",
                default=0,
                optional=True,
            ),
            requirements.IntRequirement(
                name="preview_chars",
                description="Characters of source shown in the table",
                default=200,
                optional=True,
            ),
            requirements.StringRequirement(
                name="json",
                description=(
                    "Write every reported function as a JSON line with its "
                    "full source (the table shows a preview)"
                ),
                optional=True,
            ),
        ] + cls._cache_requirements()

    def _generator(self):
        pids = self.config.get("pid")
        name_filter = self.config.get("name") or None
        include_anonymous = bool(self.config.get("anonymous", False))
        max_functions = _as_int(self.config.get("max_functions"), 0)
        preview_chars = max(0, _as_int(self.config.get("preview_chars"), 200))
        json_path = self.config.get("json")
        json_file = _lazy_output_for(json_path, "--json")
        if json_file is False:
            return

        source_re = None
        custom = self.config.get("pattern")
        if custom:
            try:
                source_re = re.compile(custom)
            except re.error as exc:
                vollog.error(f"Invalid --pattern regex: {exc}")
                return

        want_dump = bool(self.config.get("dump", False))

        total = 0
        try:
            yield from self._rows(
                pids, name_filter, include_anonymous, max_functions, preview_chars,
                source_re, want_dump, json_file,
            )
        except BaseException:
            if json_file:
                json_file.discard()
            raise
        if json_file is not None and not json_file.commit():
            vollog.info(f"No functions reported, so {json_path} was not written")

    def _rows(
        self, pids, name_filter, include_anonymous, max_functions, preview_chars,
        source_re, want_dump, json_file,
    ):
        total = 0
        for heap in self._iter_v8_heaps(pids):
            proc_id, proc_name, proc_layer = heap.pid, heap.name, heap.layer
            profile, valid_maps = heap.profile, heap.valid_maps

            callable_maps = [mp for mp in valid_maps if getattr(mp, "is_callable", 0)]
            vollog.info(
                f"Recovering sources from {len(callable_maps)} callable map type(s)"
            )

            seen_sources = set()
            seen_sfis = set()
            deferred = []
            matched_scripts = set()
            done = False
            scanned = with_name = reported = 0
            for mp, obj in iter_objects_multi(callable_maps, proc_layer):
                addr = obj.address
                scanned += 1
                # One SFI resolution per function, and one decode per SFI:
                # every closure of the same function shares its SFI, and so
                # its name, source and script -- a second closure can only
                # ever produce the row the first one did.
                sfi = read_function_sfi(profile, proc_layer, addr)
                if sfi:
                    if sfi in seen_sfis:
                        continue
                    seen_sfis.add(sfi)
                fname = _function_name_from_sfi(profile, proc_layer, sfi)
                if fname:
                    with_name += 1
                # A source search looks at every function: the ones holding
                # the text are often unnamed -- callbacks, and everything made
                # by new Function -- and were dropped without --anonymous
                # (P4-25).
                if not fname and not include_anonymous and not source_re:
                    continue
                if name_filter and name_filter not in fname:
                    continue

                source, kind, script_addr, start, end = _source_and_script_from_sfi(
                    profile, proc_layer, sfi
                )
                if kind.startswith("script") and script_addr:
                    # A class with V8's default constructor: its range is on
                    # the class's function, not in the SFI (S7-08).
                    found = _class_range(profile, proc_layer, addr, mp, script_addr)
                    if found is not None:
                        source, kind, script_addr, start, end = found
                if source_re:
                    # An explicit source regex can only match recovered source.
                    if not source or not source_re.search(source):
                        continue
                elif not source and not name_filter and kind != FUNCTION_SOURCE_NOT_CAPTURED:
                    # Broad scans list only functions whose source came back;
                    # otherwise the table is thousands of sourceless builtins.
                    # When --name was given the caller asked about specific
                    # functions, so report the hit either way rather than
                    # returning an empty table with no explanation.  A
                    # function whose source is in the part of its script not
                    # in the image is listed: it was dropped unannounced
                    # (P3-23).
                    continue
                if not source and kind != FUNCTION_SOURCE_NOT_CAPTURED:
                    kind = "none"

                key = function_dedup_key(fname, source, kind, addr, script_addr, start, end)
                if key in seen_sources:
                    continue
                seen_sources.add(key)

                if source_re and kind.startswith("script"):
                    # The text is somewhere in the whole script, not
                    # necessarily in this function: listed only when no
                    # function of that script showed it in its own range.
                    # '--pattern S18-FAR' named the class Cache, whose
                    # script holds the text elsewhere (P4-25).
                    deferred.append((addr, fname, source, kind, script_addr, start, end, sfi))
                    continue
                if kind == "function" and script_addr:
                    matched_scripts.add(script_addr)
                total += 1
                reported += 1
                yield self._function_row(
                    heap, addr, fname, source, kind, script_addr, start, end, sfi,
                    want_dump, json_file, preview_chars,
                )
                if max_functions and total >= max_functions:
                    done = True
                    break

            for addr, fname, source, kind, script_addr, start, end, sfi in deferred:
                if done or script_addr in matched_scripts:
                    continue
                total += 1
                reported += 1
                yield self._function_row(
                    heap, addr, fname, source, kind, script_addr, start, end, sfi,
                    want_dump, json_file, preview_chars,
                )
                if max_functions and total >= max_functions:
                    done = True

            summary = (
                f"[{proc_name}] {scanned} callable objects scanned, "
                f"{with_name} with a resolvable name, {reported} reported"
            )
            vollog.info(summary)
            # Hand the detail to the shared empty-result warning rather than
            # emitting a second one of our own -- for the processes that
            # produced nothing.  Noting it after a successful process too
            # made the warning, when it fired, describe the wrong process.
            if not reported:
                self._note_empty(summary)
            if done:
                break

    def _function_row(
        self, heap, addr, fname, source, kind, script_addr, start, end, sfi,
        want_dump, json_file, preview_chars,
    ):
        """One V8Functions row: writes its dump and JSON line, returns the row."""
        profile, proc_layer = heap.profile, heap.layer
        proc_id, proc_name = heap.pid, heap.name
        script = _script_name_from_sfi(profile, proc_layer, sfi) or "<unknown>"

        # A script only partly in the image is marked as V8Scripts
        # and V8Eval mark it: '.partial' in the file name, and no
        # hash of the cut text (P3-16, N07-01).
        partial = kind.endswith("(partial)")
        if want_dump and source:
            if kind.startswith("script"):
                # One file per script, named for it: the text is the
                # whole script, not this function's.
                self._dump_source(proc_id, script_addr or addr, "script", source, partial)
            else:
                self._dump_source(proc_id, addr, fname, source)
        if json_file is not None:
            json_file.write(
                json.dumps(
                    {
                        "pid": proc_id,
                        "process": proc_name,
                        "address": hex(int(addr)),
                        "name": fname or None,
                        "script": script if script != "<unknown>" else None,
                        "script_address": hex(script_addr) if script_addr else None,
                        "start": start,
                        "end": end,
                        "kind": kind,
                        "length": _utf16_units(source),
                        "sha256": (
                            hashlib.sha256(source.encode("utf-8", "replace")).hexdigest()
                            if source and not partial
                            else None
                        ),
                        "complete": bool(source) and not partial,
                        "source": source,
                    },
                    ensure_ascii=False,
                )
                + "\n"
            )

        preview = _one_line(source, preview_chars)
        return (
            0,
            (
                proc_id,
                proc_name,
                renderers.format_hints.Hex(int(addr)),
                _one_line(fname) or "(anonymous)",
                _one_line(script),
                (
                    renderers.format_hints.Hex(script_addr)
                    if script_addr
                    else renderers.NotAvailableValue()
                ),
                start if start is not None else renderers.NotAvailableValue(),
                end if end is not None else renderers.NotAvailableValue(),
                kind,
                _utf16_units(source),
                preview,
            ),
        )

    def _dump_source(self, proc_id, addr, fname, source, partial=False):
        """Write one source through the framework's output handler, like
        V8Scripts: ``v8.<pid>.<name>.<addr>.js`` in the output directory,
        ``.partial.js`` when the text is not the whole script."""
        safe = re.sub(r"[^A-Za-z0-9_.$-]", "_", fname or "anonymous")[:64]
        filename = f"v8.{proc_id}.{safe}.{addr:x}{'.partial' if partial else ''}.js"
        try:
            with self.open(filename) as handle:
                handle.write(source.encode("utf-8", "replace"))
            return filename
        except Exception as exc:
            vollog.error(f"Could not write {filename}: {exc}")
            return ""

    def run(self):
        return self._run_cached(
            [
                ("PID", int),
                ("Process", str),
                ("Address", renderers.format_hints.Hex),
                ("Function", str),
                ("Script", str),
                ("Script Address", renderers.format_hints.Hex),
                ("Start", int),
                ("End", int),
                ("Source", str),
                ("Length", int),
                ("Preview", str),
            ]
        )


class V8Referrers(_V8CacheMixin, interfaces.plugins.PluginInterface):
    """Find which heap objects hold a reference to a given address"""

    _required_framework_version = (2, 0, 0)
    #: fifth review pass (decoder 30, 2026-11-13).
    #: sixth review pass (decoder 31, 2026-11-14).
    #: seventh review pass (decoder 32, 2026-11-15).
    #: S7-22 (decoder 33, 2026-11-16).
    #: S7-23 (decoder 34, 2026-11-16).
    #: seventh check, the remaining findings (decoder 35, 2026-11-16).
    #: S7-17's note withdrawn (decoder 38, 2026-11-19).
    #: the eighth check (decoder 39, 2026-11-23).
    #: the ninth review (decoder 40, 2026-12-22).
    _version = (1, 14, 0)

    #: How far back from a referencing slot to look for the start of the object
    #: that contains it, in tagged words.
    MAX_BACKWALK_WORDS = MAX_BACKWALK_WORDS

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            *_V8CacheMixin._process_requirements(),
            requirements.IntRequirement(
                name="address",
                description="Heap address to find references to",
                optional=False,
            ),
            requirements.IntRequirement(
                name="max_results",
                description="Maximum referrers to report",
                default=100,
                optional=True,
            ),
        ] + cls._cache_requirements()

    def _generator(self):
        target = self.config.get("address")
        if target in (None, ""):
            vollog.error("--address is required: the heap address to find refs to.")
            return
        target = int(target)
        # --max-results is declared with a default of 100, but `or 0` turns a
        # missing key into "unlimited" -- the opposite of the declared cap.
        max_results = _as_int(self.config.get("max_results"), 100)
        pids = self.config.get("pid")

        # Both scoped to the run: every sibling plugin treats --max-* as a cap
        # on the output, not as a cap per process.
        found = 0
        done = False
        # The referrer search works from one address; the map census it would
        # otherwise pay for is the most expensive part of a run.
        for heap in self._iter_v8_heaps(pids, need_maps=False):
            proc_id, proc_name, proc_layer = heap.pid, heap.name, heap.layer
            profile = heap.profile

            cage = profile.cage_range
            if cage is not None:
                # Only the low 32 bits are searched on a compressed heap, so an
                # address outside this process's cage found the referrers of
                # whatever object sits at the same offset inside it (R-019).
                low, high = cage
                if not low <= target < high:
                    vollog.warning(
                        f"{hex(target)} is not in the pointer cage of PID {proc_id} "
                        f"({hex(low)}-{hex(high)}); skipped"
                    )
                    self._note_empty(
                        f"PID {proc_id}: {hex(target)} lies outside its pointer cage, "
                        f"so it is not an object of this process."
                    )
                    continue
            pattern = _tagged_ref_pattern(profile, target)
            if not pattern:
                vollog.error(f"Could not build a search pattern for {hex(target)}")
                continue
            # The weak form too (tag bits 11): V8's own lists -- a script's
            # functions, transitions, feedback -- refer weakly, and were not
            # looked for (P5-14).
            weak = _tagged_ref_pattern(profile, target, weak=True)
            rule_text = (
                "rule v8_referrers { strings: $p = { " + pattern + " } $w = { " + weak
                + " } condition: any of them }"
            )
            try:
                compiled = yara.compile(source=rule_text)
            except Exception as e:
                vollog.error(f"Error creating YARA scanner: {e}")
                continue

            per_process = 0
            # Slot addresses are process-virtual, so this is per process --
            # but proc_layer.mapping() can hand back overlapping regions, and
            # a referrer reported twice reads as two distinct holders.
            seen_slots = set()
            for match in scan_process_for_yara(
                proc_layer, [compiled], profile.cage_range
            ):
                slot = match[0]
                if slot % profile.tagged_size:
                    continue  # unaligned: a coincidental byte sequence
                if slot == target:
                    # Only a self-referential pointer lands here -- the meta
                    # map's own map word.  An ordinary object's map word points
                    # at its Map, never at itself.
                    continue
                if slot in seen_slots:
                    continue
                seen_slots.add(slot)
                is_weak = len(match) > 2 and match[2] == "$w"
                owner, mp = owner_of_slot(profile, proc_layer, slot)
                if owner:
                    offset = slot - owner
                    field = field_name_for_offset(mp, offset, profile)
                    if not field:
                        # A closure's variable, or a place in a store (P4-13).
                        field = _context_variable_at(profile, proc_layer, owner, slot)
                    if not field and _is_store(mp):
                        field = f"element {(offset - profile.array_data_off) // profile.tagged_size}"
                    label = getattr(mp, "type_name", "") or "object"
                    if label.startswith("V8Internal_"):
                        # A context cell holds a closure variable's value: its
                        # referrer is the Context (P5-01); a property cell a
                        # global's (P5-06).
                        internal = internal_object_text(profile, proc_layer, owner, mp)
                        if internal is not None:
                            label = internal[0]
                            if not field and internal[0] == "ContextCell" and offset == profile.tagged_size:
                                field = "value"
                else:
                    offset, field, label = 0, "", "(owner not identified)"
                if is_weak:
                    field = f"{field} (weak)" if field else "(weak reference)"
                found += 1
                per_process += 1
                yield (
                    0,
                    (
                        proc_id,
                        proc_name,
                        renderers.format_hints.Hex(slot),
                        renderers.format_hints.Hex(owner),
                        _one_line(label),
                        offset,
                        _one_line(field),
                    ),
                )
                if max_results and found >= max_results:
                    done = True
                    break

            if not per_process:
                vollog.info(f"No referrers to {hex(target)} in PID {proc_id}")
            else:
                vollog.info(
                    f"{per_process} referrer(s) to {hex(target)} in PID {proc_id}"
                )
            if done:
                vollog.warning(
                    f"PID {proc_id}: the listing stopped at --max-results {max_results}; "
                    f"there may be more referrers, here or in further processes (--max-results 0 lists all)"
                )
                break

        if not found:
            self._note_empty(
                f"No tagged pointer to {hex(target)} was found in any scanned "
                f"V8 heap. --address takes an object's untagged heap address, "
                f"as printed by V8InstanceTypeAddr or V8ExtractObjects."
            )

    def run(self):
        return self._run_cached(
            [
                ("PID", int),
                ("Process", str),
                ("Slot", renderers.format_hints.Hex),
                ("Referrer", renderers.format_hints.Hex),
                ("Referrer Type", str),
                ("Offset", int),
                ("Field", str),
            ]
        )


#: Keys of Node's ``process.versions``.  Two of them are enough to recognise
#: the object: "node" alone also appears on unrelated objects, but nothing
#: else on a heap carries both "node" and "v8" as own properties.
_VERSIONS_REQUIRED_KEYS = frozenset({"node", "v8"})
#: What to report from it, in the order an analyst wants to read them.
_VERSIONS_KEYS = (
    "node",
    "v8",
    "electron",
    "chrome",
    "uv",
    "openssl",
    "modules",
    "napi",
)
#: Own properties of Node's ``process`` object worth reporting.  It is a
#: dictionary-mode object, so these come from the decoded dictionary.
#: ``type`` is Electron's: 'browser' in its main process, the Chromium type
#: in its children, absent when Electron runs as Node (X-06).
_PROCESS_KEYS = ("version", "platform", "arch", "execPath", "pid", "type")


def _path_tail(path: str) -> str:
    """A path without what differs between the program's and the kernel's
    spelling of it: a drive letter, ``\\Device\\HarddiskVolumeN``, ``\\??\\``."""
    tail = (path or "").strip()
    tail = re.sub(r"^\\\?\?\\|^\\Device\\[^\\]+", "", tail, flags=re.I)
    tail = re.sub(r"^[A-Za-z]:", "", tail)
    if "\\" in tail:
        tail = tail.replace("/", "\\").lower()
    return tail


def _exec_path_cell(exec_path: str, kernel_path: Optional[str]) -> str:
    """V8Info's Exec Path: ``process.execPath``, which a program may
    overwrite, checked against the kernel's record of the executable.

    S20 set it to ``C:\\Windows\\System32\\svchost.exe`` on Linux, and the
    cell printed it as the path (S7-20).  When the two disagree the cell says
    whose value it is and gives the kernel's."""
    if not exec_path or not kernel_path:
        return exec_path
    if _path_tail(exec_path) == _path_tail(kernel_path):
        return exec_path
    return f"{exec_path} (the program's own value; the kernel's image: {kernel_path})"


def _property_text(heap, value):
    """Decode a property value that should be a string.

    ``V8Object.data`` keeps object-valued properties as untagged addresses --
    decoding is the renderers' job -- so a caller that wants the text has to
    ask for it.  ``_read_full_string`` handles every representation and returns
    "" for anything that is not a string, which is the answer we want here.
    """
    if isinstance(value, str):
        return value
    if isinstance(value, int) and value > 0:
        return _read_full_string(heap.profile, heap.layer, value)
    return ""


#: Instances of each candidate map (``process``, ``process.versions``) read
#: before the best is chosen.
PROCESS_OBJECT_CANDIDATES = 16


#: A version as process.versions writes one: "24.22.1", "13.6.233.17-node.58".
_VERSION_TEXT_RE = re.compile(r"\d+(\.\d+)+(-[\w.]+)?")  # used with fullmatch
#: The versions two process.versions-shaped objects must agree on (S8-21).
_VERSIONS_CONFLICT_KEYS = ("node", "v8", "electron", "chrome")
#: The key of read_runtime_info's answer that says they did not.
VERSIONS_DISAGREE_KEY = "__disagree__"


def read_runtime_info(heap):
    """Recover the runtime and its version from the heap itself.

    Node and Electron both build a ``process.versions`` object whose own
    property names are the component names and whose values are the version
    strings.  That is the exact build that was running, read out of the heap
    with no symbols, no PDB and no reliance on the executable's name -- which
    matters because a packaged Node binary is called whatever its author chose.

    Returns a dict; empty when the object is not on this heap (a browser
    renderer has no ``process``).

    The first object found used to win, but a heap can hold more than one
    versions-shaped object: Electron 45 run as Node keeps an instance of
    Node's own 29-key map (some versions empty) next to the real
    ``process.versions``, whose map adds ``electron`` and ``chrome`` --
    and taking the first named the process plain Node.  The instance that
    answers the most of :data:`_VERSIONS_KEYS` wins.
    """
    info = {}
    seen: List[Dict[str, str]] = []
    try:
        candidates = [
            mp
            for mp in heap.valid_maps
            if _VERSIONS_REQUIRED_KEYS
            <= {d.name for d in getattr(mp, "descriptors", []) if d.name}
        ]
        # One pass for all of them: each iter_objects call scans the cage.
        # Several instances per map, not the first only: the first hit of a
        # map may be a word inside another object (see read_process_object).
        for _mp, obj in heap.iter_objects(candidates, max_per_map=PROCESS_OBJECT_CANDIDATES) if candidates else ():
            data = getattr(obj, "data", None)
            if not isinstance(data, dict):
                continue
            found = {}
            for key in _VERSIONS_KEYS:
                text = _property_text(heap, data.get(key))
                if text:
                    found[key] = text
            if found:
                seen.append(found)
    except Exception as exc:
        vollog.debug(f"process.versions lookup failed: {exc}")

    # Only tables whose versions read as versions take part, the shown one
    # too: on the sample a word that merely looks like an object gave
    # v8 = "_events".  With none of that shape, the fullest is shown as before.
    shaped = [
        f for f in seen
        if all(_VERSION_TEXT_RE.fullmatch(str(f.get(k, ""))) for k in _VERSIONS_REQUIRED_KEYS)
        and all(_VERSION_TEXT_RE.fullmatch(str(f[k])) for k in ("electron", "chrome") if k in f)
    ]
    for found in shaped or seen:
        if len(found) > len(info):
            info = found
    seen = shaped

    # A program can build objects shaped like process.versions with versions
    # of its choosing, and one with more keys than the real one won (R-119,
    # S8-21).  When two of them give different versions, the one whose V8
    # version is the engine's own version string wins, and the cell says
    # that they disagree.
    conflicting = [
        other for other in seen
        if any(k in other and k in info and other[k] != info[k] for k in _VERSIONS_CONFLICT_KEYS)
    ]
    if info and conflicting:
        # Only a version string inside a loaded module (the executable's
        # read-only data) counts: one in the heap may be the program's own.
        proc = getattr(heap, "proc", None)
        adapter = getattr(heap, "adapter", None)
        in_module = (lambda a: bool(_module_for_address(proc, a, adapter))) if proc is not None else None
        engine, _hits = find_v8_version_string(heap.layer, accept=in_module)
        # The scan gives V8's own four numbers; process.versions.v8 adds the
        # embedder's suffix ("13.6.233.10-node.30").
        matching = [f for f in seen if engine and str(f.get("v8", "")).split("-")[0] == engine]
        if matching:
            info = max(matching, key=len)
        distinct = {tuple(f.get(k) for k in _VERSIONS_CONFLICT_KEYS) for f in seen}
        info = dict(info)
        info[VERSIONS_DISAGREE_KEY] = (
            f"{len(distinct)} process.versions-shaped objects disagree; "
            + (
                f"shown: the one whose v8 is the version string in the executable ({engine})"
                if matching
                else "none has the version string in the executable"
                + (f" ({engine})" if engine else "")
            )
        )

    if info:
        # release.name says node vs electron; absent that, the presence of an
        # "electron" version is the same signal.
        info["runtime"] = "electron" if info.get("electron") else "node"
    return info


def read_process_object(heap):
    """Own properties of Node's ``process`` -- version, platform, argv, path.

    Every instance of the maps named ``process`` is a candidate, and the one
    whose ``version``, ``platform``, ``arch`` and ``execPath`` are most often
    text wins.  The first instance found used to win: on the Ubuntu Node 24
    image that was a word inside another heap object holding the map's
    address, and Platform read 'version/46749491666138' -- the decoder-28
    scan had rightly refused the stale copy of the object that decoder 27
    happened to read first (both point at the real properties dictionary;
    the copy's elements word is a FeedbackCell).
    """
    best, best_score = {}, -1
    try:
        maps = list(heap.maps_named("process"))
        for _mp, obj in heap.iter_objects(maps, max_per_map=PROCESS_OBJECT_CANDIDATES) if maps else ():
            data = getattr(obj, "data", None)
            if not isinstance(data, dict):
                continue
            out, score = {}, 0
            for key in _PROCESS_KEYS:
                value = data.get(key)
                text = _property_text(heap, value)
                if text:
                    out[key] = text
                    score += key != "pid"
                elif isinstance(value, int) and not isinstance(value, HeapRef):
                    out[key] = value
            if out and score > best_score:
                best, best_score = out, score
    except Exception as exc:
        vollog.debug(f"process object lookup failed: {exc}")
    return best


#: Chromium names each child process's job on its command line.  Page and
#: extension JavaScript runs in renderers, and an Electron app's browser
#: process runs Node; a GPU process has no isolate, so reporting which is which saves an analyst a scan per child.
_CHROMIUM_TYPE_RE = re.compile(r"--type=([a-z-]+)")


_UTILITY_SUB_TYPE_RE = re.compile(r"--utility-sub-type=([\w.]+)")
#: Browser executables by base name, without an extension: ``.exe`` on
#: Windows, bare on Linux (``chrome``, ``chromium-browser``, ``google-chrome``).
_BROWSER_NAMES = (
    "chrome", "msedge", "chromium", "brave", "opera",
    "chromium-browser", "google-chrome", "google-chrome-stable", "microsoft-edge", "microsoft-edge-stable",
)


def _cmdline_exe(cmdline: str) -> str:
    """The executable's base name from a Windows command line, lower-cased.

    A line typed at a prompt keeps what was typed (``node  game.js``):
    Windows found ``node.exe`` through PATHEXT, so a name with no extension
    is given ``.exe``.
    """
    text = cmdline.strip()
    if text.startswith('"'):
        end = text.find('"', 1)
        first = text[1:end] if end > 0 else text[1:]
    else:
        first = text.split(" ", 1)[0]
    name = re.split(r"[\\/]", first)[-1].lower()
    if name and "." not in name:
        name += ".exe"
    return name


def _process_role(
    cmdline: Optional[str], runtime_info=None, adapter=None, process_info=None, image_name=None
) -> str:
    """What job this process does, from its command line and, when the heap
    has been read, from its own ``process.versions``.

    Chromium names each child's job with ``--type=``; page JavaScript runs in
    renderers (a Chromium browser process runs none, P5-15), but a ``utility`` child whose
    sub-type is Node's service (VS Code's ``node.mojom.NodeService``) is a
    full Node host and is marked as one.  Without ``--type`` the executable
    name decides -- its base name, not the whole command line: ``node.exe``
    run from a directory called ``electron`` is Node, and the real Electron
    main process is usually called something else entirely (``Code.exe``),
    which is where the heap's own ``process.versions`` settles it.
    """
    info = runtime_info or {}
    if cmdline:
        m = _CHROMIUM_TYPE_RE.search(cmdline)
        if m:
            role = m.group(1)
            sub = _UTILITY_SUB_TYPE_RE.search(cmdline)
            if role == "utility" and sub and "node" in sub.group(1).lower():
                return "utility (node)"
            return role
    # The heap's own process.versions outranks the executable's name, and
    # answers even when no command line could be read.
    if info.get("electron"):
        # Electron run as Node keeps process.versions.electron too: VS Code's
        # four language servers (Code.exe <script> --node-ipc) were all named
        # electron-main beside the real one (X-06).  Electron's main process
        # sets process.type to 'browser'; run as Node there is none.
        ptype = str((process_info or {}).get("type") or "")
        if ptype == "browser":
            return "electron-main"
        if ptype:
            return ptype
        if process_info:
            return "node (Electron run as Node)"
        return "electron"
    if info.get("node"):
        return "node"
    if not cmdline:
        # X-04: no command line in the image -- the image file name still
        # tells a Node process; a browser's child could be any of its types.
        exe = (image_name or "").strip().lower()
        if exe.endswith(".exe"):
            exe = exe[:-4]
        if exe in ("node", "nodejs"):
            return "node"
        return "(command line not in the image)" if exe else ""
    exe = (adapter or _WINDOWS).exe_name(cmdline)
    if exe == "electron":
        return "electron-main"
    if exe in ("node", "nodejs"):
        return "node"
    if exe in _BROWSER_NAMES or "webview" in exe:
        return "browser"
    return ""


#: Own properties every Node CommonJS Module carries.  Used as a shape when the
#: constructor name does not resolve -- on a packaged or minified build it
#: often does not, and the shape is the same either way.
#: Those the Module constructor itself sets (lib/internal/modules/cjs/loader.js:
#: id, path, exports, filename, loaded, children); ``paths`` comes from
#: Module.prototype.load, which the modules Electron makes itself never pass
#: through: `electron`, `electron/common`, `electron/main` were not listed
#: in VS Code's processes (S7-28).  Node before 11 sets no ``path``; such a
#: module has ``paths``, so one of the two is asked for.
_MODULE_SHAPE = frozenset({"id", "filename", "loaded", "children"})
_MODULE_PATH_KEYS = frozenset({"path", "paths"})


def _has_module_shape(names) -> bool:
    """Do these own property names make a CommonJS Module?"""
    names = set(names)
    return _MODULE_SHAPE <= names and bool(_MODULE_PATH_KEYS & names)
#: The classes of Node's ES module loader that hold one imported file each
#: (lib/internal/modules/esm/module_job.js: ModuleJob from Node 12,
#: ModuleJobSync from Node 22).
_ESM_JOB_NAMES = ("ModuleJob", "ModuleJobSync")


def _module_parent_ref(data) -> int:
    """The address of a CommonJS Module's parent, wherever this Node keeps it.

    Node 14 keeps ``parent`` as an own data property.  Node 20 and 23 store
    it under a private symbol described ``node:module_parent``, Node 22, 24
    and 26 under ``node:module_first_parent`` (lib/internal/modules/cjs/
    loader.js and src/env_properties.h of each release, P5-15), and
    ``module.parent`` is a prototype getter, so the own property is gone.
    (Node 16 and 18 hold it in a
    WeakMap inside the loader, where no Module object can lead to it.)
    """
    ref = data.get("parent")
    if isinstance(ref, int) and ref > 0:
        return ref
    for key, value in data.items():
        if (
            isinstance(key, str)
            and key.startswith("Symbol(")
            # P4-07: Node 22, 24 and 26 name it node:module_first_parent.
            and ("module_parent" in key or "module_first_parent" in key or "kModuleParent" in key)
            and isinstance(value, int)
            and value > 0
        ):
            return value
    return 0


def _module_loaded_text(heap, value) -> str:
    """``loaded`` as ``true``/``false``, not the address of the oddball."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return describe_heap_value(heap.profile, heap.layer, value)
    return str(value)


def _module_maps(heap):
    """Candidate maps whose instances may be Node CommonJS Modules.

    The constructor name is *not* sufficient on its own: Node calls its ES
    module objects `Module` too (vm.Module / SourceTextModule), and on the
    Node 14 image all three maps that resolve to that name are ES ones -- they
    carry namespace/evaluate/status/error and not a filename between them.
    Preferring the name found those and stopped, so the CommonJS map, which had
    lost its name and resolved only as `JSObject`, was never looked at.

    So both signals are collected and neither is trusted alone; what settles it
    is the shape of each *instance*, checked as they are read.  That works for
    a dictionary-mode Module too, where the map carries no descriptors at all
    and the property names live in the instance.
    """
    by_name = heap.maps_named("Module")
    by_shape = [
        mp
        for mp in heap.valid_maps
        if _has_module_shape(d.name for d in getattr(mp, "descriptors", []) if d.name)
    ]
    seen = set()
    out = []
    for mp in by_shape + by_name:
        if id(mp) not in seen:
            seen.add(id(mp))
            out.append(mp)
    return out


class V8Scripts(_V8CacheMixin, interfaces.plugins.PluginInterface):
    """Recover the JavaScript source files a process had compiled"""

    _required_framework_version = (2, 0, 0)
    #: fourth review pass (decoder 29, 2026-11-13).
    #: sixth review pass (decoder 31, 2026-11-14).
    #: seventh review pass (decoder 32, 2026-11-15).
    #: S7-22 (decoder 33, 2026-11-16).
    #: S7-23 (decoder 34, 2026-11-16).
    #: seventh check, the remaining findings (decoder 35, 2026-11-16).
    #: S7-17's note withdrawn (decoder 38, 2026-11-19).
    #: the eighth check (decoder 39, 2026-11-23).
    #: the ninth review (decoder 40, 2026-12-22).
    _version = (2, 11, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return (
            _V8CacheMixin._process_requirements()
            + [
                requirements.StringRequirement(
                    name="pattern",
                    description="Only report scripts whose name or source matches this regex",
                    optional=True,
                ),
                requirements.IntRequirement(
                    name="min_length",
                    description="Ignore scripts shorter than this many characters",
                    default=32,
                    optional=True,
                ),
                requirements.BooleanRequirement(
                    name="dump",
                    description="Write each distinct script to its own .js file",
                    default=False,
                    optional=True,
                ),
                requirements.IntRequirement(
                    name="preview_chars",
                    description="Characters of source to show in the table",
                    default=120,
                    optional=True,
                ),
            ]
            + cls._cache_requirements()
        )

    def _generator(self):
        pattern = self.config.get("pattern")
        try:
            rx = re.compile(pattern, re.IGNORECASE) if pattern else None
        except re.error as exc:
            vollog.error(f"--pattern is not a valid regular expression: {exc}")
            return
        min_length = max(0, _as_int(self.config.get("min_length"), 32))
        preview_chars = max(16, _as_int(self.config.get("preview_chars"), 120))
        want_dump = bool(self.config.get("dump", False))

        for heap in self._iter_v8_heaps(self.config.get("pid")):
            script_map = find_script_map(heap)
            if not script_map:
                self._note_empty(
                    f"PID {heap.pid}: no compiled function led to a Script, so "
                    f"there is no Script map to enumerate"
                )
                continue
            mp = parse_map(script_map, heap.profile, heap.layer)
            if mp is None or not mp.valid:
                continue
            vollog.info(
                f"Enumerating scripts from the Script map at {hex(script_map)} "
                f"in PID {heap.pid}"
            )
            seen_digests = set()
            uncaptured = folded = 0
            for _m, address in iter_object_addresses_multi([mp], heap.layer):
                info = read_script(heap.profile, heap.layer, address)
                if info is None or info["length"] < min_length:
                    continue
                captured = bool(info["source"])
                # One row per distinct text; an uncaptured script has no text
                # to be distinct by, so it is one row per Script object.
                key = info["sha256"] if captured else ("uncaptured", info["address"])
                # The pattern first: folding first made a second Script with
                # the same text under the name the pattern asked for match
                # nothing (P4-20).
                if rx is not None and not (
                    rx.search(info["name"] or "") or rx.search(info["source"])
                ):
                    continue
                if key in seen_digests:
                    folded += 1
                    vollog.debug(
                        f"PID {heap.pid}: Script {hex(info['address'])} ({info['name']}) has the same "
                        f"text as one listed; not repeated"
                    )
                    continue
                seen_digests.add(key)
                written = ""
                if want_dump and captured:
                    written = self._dump_script(heap.pid, info)
                status = info.get("status") or "ok"
                if not captured:
                    uncaptured += 1
                    where = _module_for_address(getattr(heap, "proc", None), info.get("data_ptr", 0), getattr(heap, "adapter", None))
                    if info.get("data_ptr"):
                        status += f"; characters at {hex(info['data_ptr'])}"
                        if where:
                            status += f" = {where}"
                yield 0, (
                    heap.pid,
                    heap.name,
                    renderers.format_hints.Hex(info["address"]),
                    _one_line(info["name"]) or renderers.NotAvailableValue(),
                    info["length"],
                    # A hash of a cut text matches no file (N07-01).
                    info["sha256"][:16] if captured and info.get("complete", True) else renderers.NotAvailableValue(),
                    (
                        _one_line(info["source"][:preview_chars])
                        if captured
                        else renderers.NotAvailableValue()
                    ),
                    written or renderers.NotAvailableValue(),
                    status,
                )
            if folded:
                vollog.info(
                    f"PID {heap.pid}: {folded} more Script object(s) hold the same text as a "
                    f"listed one and were folded into it (-vv names them)"
                )
            if uncaptured:
                vollog.info(
                    f"PID {heap.pid}: {uncaptured} script(s) have a source that is "
                    f"not (or not wholly) in the capture; listed with their status "
                    f"(external, not captured, or partial)"
                )

    def _dump_script(self, pid, info):
        """Write one script's source out, named after it, once per digest."""
        stem = re.sub(r"[^A-Za-z0-9_.$-]", "_", (info["name"] or "anonymous"))[-64:]
        partial = "" if info.get("complete", True) else ".partial"
        filename = f"v8.{pid}.{stem}.{info['sha256'][:12]}{partial}.js"
        try:
            handle = self.open(filename)
            with handle as fh:
                fh.write(info["source"].encode("utf-8", "replace"))
            return getattr(handle, "preferred_filename", None) or filename
        except Exception as exc:
            vollog.error(f"Could not write {filename}: {exc}")
            return ""

    def run(self):
        return self._run_cached(
            [
                ("PID", int),
                ("Process", str),
                ("Address", renderers.format_hints.Hex),
                ("Name", str),
                ("Length", int),
                ("SHA256", str),
                ("Preview", str),
                ("Written", str),
                ("Status", str),
            ]
        )


class V8Closures(_V8CacheMixin, interfaces.plugins.PluginInterface):
    """List the variables each function closed over, with their values

    A closure keeps the state of the scope that made it alive -- the API key
    an outer function was called with, the config a module built, the
    counter a loop left behind -- in a Context the function points at.
    Those values belong to no object and no plugin walking objects or
    properties reaches them.  This one follows ``JSFunction -> Context ->
    previous`` outwards, naming each slot from the scope's ScopeInfo.
    """

    _required_framework_version = (2, 0, 0)
    #: fifth review pass (decoder 30, 2026-11-13).
    #: sixth review pass (decoder 31, 2026-11-14).
    #: seventh review pass (decoder 32, 2026-11-15).
    #: S7-22 (decoder 33, 2026-11-16).
    #: S7-23 (decoder 34, 2026-11-16).
    #: seventh check, the remaining findings (decoder 35, 2026-11-16).
    #: S7-17's note withdrawn (decoder 38, 2026-11-19).
    #: the eighth check (decoder 39, 2026-11-23).
    #: the ninth review (decoder 40, 2026-12-22).
    _version = (1, 13, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            *_V8CacheMixin._process_requirements(),
            requirements.StringRequirement(
                name="name",
                description="Only functions whose name contains this substring",
                optional=True,
            ),
            requirements.IntRequirement(
                name="address",
                description="Only the function at this address (skips the map census)",
                optional=True,
            ),
            requirements.IntRequirement(
                name="max_functions",
                description="Stop after N functions (0 = unlimited)",
                default=0,
                optional=True,
            ),
            requirements.IntRequirement(
                name="max_depth",
                description="Follow the context chain this many scopes outwards",
                default=8,
                optional=True,
            ),
            requirements.BooleanRequirement(
                name="anonymous",
                description="Include functions with no recoverable name",
                default=False,
                optional=True,
            ),
            requirements.BooleanRequirement(
                name="include_empty",
                description="Also list functions whose contexts hold no variables",
                default=False,
                optional=True,
            ),
        ] + cls._cache_requirements()

    def _function_rows(self, heap, addr, fname, max_depth, listed=None):
        """Rows for one function's context chain; [] when it has none.

        ``listed`` holds the contexts already reported; they are skipped and
        the new ones added.  Without it the whole chain is reported.
        """
        profile, layer = heap.profile, heap.layer
        ctx = read_function_context(profile, layer, addr)
        if ctx is None:
            return []
        rows = []
        for depth, view in walk_context_chain(profile, layer, ctx, max_depth):
            if listed is not None:
                # Skipped, not stopped at: a context first reached near
                # max_depth may have outer contexts not yet reported.
                if view.address in listed:
                    continue
                listed.add(view.address)
            scope = view.scope
            scope_name = scope_type_name(abi_for(profile), scope.scope_type) if scope else "?"
            if scope and scope.name:
                scope_name += f" {scope.name}"
            scope_name += _module_scope_note(scope, scope_name)
            if not view.header_certain:
                scope_name += " (header uncertain)"
            if view.outer_not_captured:
                scope_name += " (outer scope not captured)"
            for slot, name, text in context_variables(profile, layer, view):
                rows.append(
                    (
                        heap.pid,
                        heap.name,
                        renderers.format_hints.Hex(int(addr)),
                        _one_line(fname) or "(anonymous)",
                        depth,
                        scope_name,
                        renderers.format_hints.Hex(view.address),
                        slot,
                        _one_line(name),
                        _one_line(text),
                    )
                )
        return rows

    def _generator(self):
        pids = self.config.get("pid")
        name_filter = self.config.get("name") or None
        address = self.config.get("address")
        include_anonymous = bool(self.config.get("anonymous", False))
        include_empty = bool(self.config.get("include_empty", False))
        max_functions = _as_int(self.config.get("max_functions"), 0)
        max_depth = max(1, _as_int(self.config.get("max_depth"), 8))

        total = 0
        for heap in self._iter_v8_heaps(pids, need_maps=not address):
            profile, layer = heap.profile, heap.layer
            if address:
                sfi = read_function_sfi(profile, layer, address)
                fname = _function_name_from_sfi(profile, layer, sfi) if sfi else ""
                rows = self._function_rows(heap, address, fname, max_depth)
                if not rows:
                    # Three different answers were one message, false for a
                    # top-level function on both counts (S8-26).
                    if not sfi:
                        why = "not a function, or its header was not captured"
                    elif read_function_context(profile, layer, address) is None:
                        why = "a function whose context was not captured"
                    else:
                        why = "a function that captured no named variable"
                    self._note_empty(f"PID {heap.pid}: no closure variables at {hex(address)} ({why})")
                for row in rows:
                    yield 0, row
                continue

            callable_maps = [mp for mp in heap.valid_maps if getattr(mp, "is_callable", 0)]
            listed = set()
            scanned = reported = 0
            done = False
            for _mp, obj in iter_objects_multi(callable_maps, layer):
                addr = obj.address
                scanned += 1
                sfi = read_function_sfi(profile, layer, addr)
                fname = _function_name_from_sfi(profile, layer, sfi) if sfi else ""
                if not fname and not include_anonymous:
                    continue
                if name_filter and name_filter not in fname:
                    continue
                ctx = read_function_context(profile, layer, addr)
                if ctx is None:
                    continue
                # Every closure made by one call shares a Context, and every
                # function of a module shares the module's: each context is
                # listed once, under the first function that reaches it.
                if ctx.address in listed:
                    continue
                rows = self._function_rows(heap, addr, fname, max_depth, listed)
                if not rows and not include_empty:
                    continue
                if not rows:
                    yield 0, (
                        heap.pid, heap.name, renderers.format_hints.Hex(int(addr)),
                        _one_line(fname) or "(anonymous)", 0, "", renderers.format_hints.Hex(ctx.address),
                        renderers.NotAvailableValue(), renderers.NotAvailableValue(), "<no variables>",
                    )
                for row in rows:
                    yield 0, row
                total += 1
                reported += 1
                if max_functions and total >= max_functions:
                    done = True
                    break
            summary = (
                f"[{heap.name}] {scanned} callable objects scanned, "
                f"{len(listed)} distinct contexts, {reported} reported"
            )
            vollog.info(summary)
            if not reported:
                self._note_empty(summary)
            if done:
                break

    def run(self):
        return self._run_cached(
            [
                ("PID", int),
                ("Process", str),
                ("Function Address", renderers.format_hints.Hex),
                ("Function", str),
                ("Depth", int),
                ("Scope", str),
                ("Context", renderers.format_hints.Hex),
                ("Slot", int),
                ("Variable", str),
                ("Value", str),
            ]
        )


class V8Eval(_V8CacheMixin, interfaces.plugins.PluginInterface):
    """List the scripts that came from eval, new Function or a module wrapper

    A Script that was never a file records where it came from:
    ``eval_from_shared`` names the function that called ``eval`` (or built a
    ``new Function``) and ``eval_from_position`` where in it; Node's
    CommonJS loader compiles each module through a wrapper whose parameter
    names are kept instead.  Code that a payload assembled at run time and
    evaluated is exactly what never reaches disk, so it is listed here with
    its caller.
    """

    _required_framework_version = (2, 0, 0)
    #: 2.0.0: a Status column -- a partly captured script says so, and its
    #: SHA256 is not shown (code review N07-01).
    #: fifth review pass (decoder 30, 2026-11-13).
    #: sixth review pass (decoder 31, 2026-11-14).
    #: seventh review pass (decoder 32, 2026-11-15).
    #: S7-22 (decoder 33, 2026-11-16).
    #: S7-23 (decoder 34, 2026-11-16).
    #: seventh check, the remaining findings (decoder 35, 2026-11-16).
    #: S7-17's note withdrawn (decoder 38, 2026-11-19).
    #: the eighth check (decoder 39, 2026-11-23).
    #: the ninth review (decoder 40, 2026-12-22).
    _version = (2, 12, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return (
            _V8CacheMixin._process_requirements()
            + [
                requirements.StringRequirement(
                    name="pattern",
                    description="Only report scripts whose source matches this regex",
                    optional=True,
                ),
                requirements.BooleanRequirement(
                    name="wrapped",
                    description=(
                        "Also list module-wrapper scripts (Node's CommonJS "
                        "loader compiles every module as one)"
                    ),
                    default=False,
                    optional=True,
                ),
                requirements.BooleanRequirement(
                    name="dump",
                    description="Write each distinct script to its own .js file",
                    default=False,
                    optional=True,
                ),
                requirements.IntRequirement(
                    name="preview_chars",
                    description="Characters of source to show in the table",
                    default=120,
                    optional=True,
                ),
            ]
            + cls._cache_requirements()
        )

    def _generator(self):
        pattern = self.config.get("pattern")
        try:
            rx = re.compile(pattern, re.IGNORECASE) if pattern else None
        except re.error as exc:
            vollog.error(f"--pattern is not a valid regular expression: {exc}")
            return
        want_wrapped = bool(self.config.get("wrapped", False))
        want_dump = bool(self.config.get("dump", False))
        preview_chars = max(16, _as_int(self.config.get("preview_chars"), 120))

        for heap in self._iter_v8_heaps(self.config.get("pid")):
            profile, layer = heap.profile, heap.layer
            script_map = find_script_map(heap)
            if not script_map:
                self._note_empty(
                    f"PID {heap.pid}: no compiled function led to a Script, so "
                    f"there is no Script map to enumerate"
                )
                continue
            mp = parse_map(script_map, profile, layer)
            if mp is None or not mp.valid:
                continue
            seen = set()
            scripts = evals = unmatched = 0
            for _m, address in iter_object_addresses_multi([mp], layer):
                info = read_script(profile, layer, address)
                if info is None:
                    continue
                scripts += 1
                source = info["source"]
                origin = read_eval_origin(profile, layer, address, source)
                if origin is None:
                    continue
                if origin.kind == "wrapped" and not want_wrapped:
                    continue
                key = info["sha256"] or ("uncaptured", address)
                if rx is not None and not rx.search(source):
                    unmatched += 1
                    continue
                if key in seen:
                    vollog.debug(
                        f"PID {heap.pid}: Script {hex(address)} has the same text as one listed; not repeated"
                    )
                    continue
                seen.add(key)
                evals += 1
                outer = outer_script = ""
                if origin.outer_sfi:
                    outer = _function_name_from_sfi(profile, layer, origin.outer_sfi) or "(anonymous)"
                    outer_script = _script_name_from_sfi(profile, layer, origin.outer_sfi) or ""
                elif origin.params:
                    outer = f"wrapper({', '.join(origin.params)})"
                    outer_script = _one_line(info["name"]) or ""
                written = ""
                if want_dump and source:
                    written = V8Scripts._dump_script(self, heap.pid, info)
                yield 0, (
                    heap.pid,
                    heap.name,
                    renderers.format_hints.Hex(address),
                    origin.kind,
                    _one_line(outer) or renderers.NotAvailableValue(),
                    _one_line(outer_script) or renderers.NotAvailableValue(),
                    origin.position if origin.position is not None else renderers.NotAvailableValue(),
                    info["length"],
                    info["sha256"][:16] if source and info.get("complete", True) else renderers.NotAvailableValue(),
                    _one_line(source[:preview_chars]) if source else renderers.NotAvailableValue(),
                    written or renderers.NotAvailableValue(),
                    (info.get("status") or "ok")
                    + (
                        f"; called at bytecode offset {origin.bytecode_offset} of the outer function "
                        f"(V8 had not computed the source position)"
                        if origin.position is None and origin.bytecode_offset is not None
                        else ""
                    ),
                )
            if not evals:
                self._note_empty(
                    f"PID {heap.pid}: {scripts} script(s), "
                    + (
                        # The pattern removed them; "none from eval" was false (R-127).
                        f"{unmatched} from eval or new Function, none matching --pattern"
                        if unmatched
                        else "none from eval or new Function"
                    )
                    + ("" if want_wrapped else " (module wrappers are listed with --wrapped)")
                )

    def run(self):
        return self._run_cached(
            [
                ("PID", int),
                ("Process", str),
                ("Address", renderers.format_hints.Hex),
                ("Kind", str),
                ("Outer Function", str),
                ("Outer Script", str),
                ("Position", int),
                ("Length", int),
                ("SHA256", str),
                ("Preview", str),
                ("Written", str),
                ("Status", str),
            ]
        )


class V8Modules(_V8CacheMixin, interfaces.plugins.PluginInterface):
    """List the JavaScript modules a Node or Electron process had loaded"""

    _required_framework_version = (2, 0, 0)
    #: fifth review pass (decoder 30, 2026-11-13).
    #: sixth review pass (decoder 31, 2026-11-14).
    #: seventh review pass (decoder 32, 2026-11-15).
    #: S7-22 (decoder 33, 2026-11-16).
    #: S7-23 (decoder 34, 2026-11-16).
    #: seventh check, the remaining findings (decoder 35, 2026-11-16).
    #: S7-17's note withdrawn (decoder 38, 2026-11-19).
    #: the eighth check (decoder 39, 2026-11-23).
    #: the ninth review (decoder 40, 2026-12-22).
    _version = (1, 13, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return (
            _V8CacheMixin._process_requirements()
            + [
                requirements.StringRequirement(
                    name="pattern",
                    description="Only report modules whose filename matches this regex",
                    optional=True,
                ),
                requirements.IntRequirement(
                    name="max_modules",
                    description="Stop after this many modules (0 = unlimited)",
                    default=0,
                    optional=True,
                ),
                requirements.StringRequirement(
                    name="dot",
                    description=(
                        "Write the module tree as a Graphviz file (edges from "
                        "each module's parent and children)"
                    ),
                    optional=True,
                ),
            ]
            + cls._cache_requirements()
        )

    @staticmethod
    def _child_filenames(heap, children_ref):
        """The filenames of a Module's ``children`` array, if readable."""
        if not isinstance(children_ref, int) or children_ref <= 0:
            return []
        try:
            arr = heap.object_at(children_ref)
            items = getattr(arr, "data", None)
            if not isinstance(items, list):
                return []
            out = []
            for item in items:
                # P4-01: an element record is [name, kind, address]
                # (V8Array._parse_property); item[1] is the kind.
                if not (
                    isinstance(item, list) and len(item) > 2
                    and item[1] == "object" and isinstance(item[2], int)
                ):
                    continue
                child = heap.object_at(item[2])
                cdata = getattr(child, "data", None)
                if isinstance(cdata, dict):
                    name = _property_text(heap, cdata.get("filename"))
                    if name:
                        out.append(name)
            return out
        except Exception as exc:
            vollog.debug(f"Module children at {hex(children_ref)} not read: {exc}")
            return []

    @staticmethod
    def _esm_rows(heap, maps, name_re):
        """Rows for the ES modules of a process: Node's ESM loader keeps a
        ModuleJob (``url``, and ``module`` once it is linked) for every file
        it imported, and no CommonJS Module object; V8Modules listed none of
        them although the sample imports one (P5-08).  ``Id`` says ES module,
        ``Loaded`` whether the job holds its module, and ``Parent`` is N/A:
        the loader does not keep which module imported which."""
        seen = set()
        for _mp, obj in heap.iter_objects(maps):
            data = getattr(obj, "data", None)
            if not isinstance(data, dict) or "url" not in data:
                continue
            url = _property_text(heap, data.get("url"))
            if not url or url in seen:
                continue
            seen.add(url)
            if name_re is not None and not name_re.search(url):
                continue
            module = data.get("module")
            loaded = "true" if isinstance(module, HeapRef) and not is_oddball(
                heap.profile, heap.layer, int(module)
            ) else "false"
            yield (
                heap.pid,
                heap.name,
                renderers.format_hints.Hex(obj.address),
                "(ES module)",
                _one_line(url),
                loaded,
                renderers.NotAvailableValue(),
            )

    def _generator(self):
        pattern = self.config.get("pattern")
        try:
            name_re = re.compile(pattern, re.IGNORECASE) if pattern else None
        except re.error as exc:
            vollog.error(f"--pattern is not a valid regular expression: {exc}")
            return
        limit = max(0, _as_int(self.config.get("max_modules"), 0))
        emitted = 0
        dot_path = self.config.get("dot")
        dot_file = _lazy_output_for(dot_path, "--dot")
        if dot_file is False:
            return
        edges: Set[Tuple[str, str]] = set()
        nodes: Set[str] = set()

        def finish():
            if dot_file is None:
                return
            if not nodes and not edges:
                vollog.info(f"No modules, so {dot_path} was not written")
                return
            dot_file.write(modules_dot_text(edges, nodes))
            dot_file.commit()
            vollog.info(f"Wrote {len(nodes)} module(s), {len(edges)} edge(s) to {dot_path}")

        for heap in self._iter_v8_heaps(self.config.get("pid")):
            maps = _module_maps(heap)
            maps_named = getattr(heap, "maps_named", None)
            esm_maps = [mp for name in _ESM_JOB_NAMES for mp in maps_named(name)] if maps_named else []
            if not maps and not esm_maps:
                self._note_empty(
                    f"PID {heap.pid} has a V8 heap but no CommonJS Module or ES "
                    f"module objects (a browser renderer has none)"
                )
                continue
            for row in self._esm_rows(heap, esm_maps, name_re):
                yield 0, row
                emitted += 1
                if dot_file is not None:
                    nodes.add(row[4])
                if limit and emitted >= limit:
                    vollog.info(f"Stopping at --max-modules {limit}")
                    finish()
                    return
            if not maps:
                continue
            vollog.info(f"Reading modules from {len(maps)} map(s) in PID {heap.pid}")
            # One row per file name, as before: the collector leaves copies of
            # a Module behind.  But not the first object met: Node-RED's
            # @node-rs/bcrypt/binding.js was shown by the helper that
            # module.createRequire makes (loaded false, no parent), and the
            # module Node had loaded was hidden (S7-15).  The object that says
            # it is loaded and names a parent is the one shown.
            chosen = collections.OrderedDict()
            others = 0
            for _mp, obj in heap.iter_objects(maps):
                data = getattr(obj, "data", None)
                if not isinstance(data, dict):
                    continue
                # The instance decides.  A map named Module may belong to an ES
                # module, which has no filename and no id; a CommonJS Module
                # always carries the whole set.
                if not _has_module_shape(data):
                    continue
                filename = _property_text(heap, data.get("filename"))
                ident = _property_text(heap, data.get("id"))
                if not filename and not ident:
                    continue
                key = filename or ident
                if name_re is not None and not name_re.search(key):
                    continue
                parent = ""
                parent_ref = _module_parent_ref(data)
                if parent_ref:
                    parent_obj = heap.object_at(parent_ref)
                    pdata = getattr(parent_obj, "data", None)
                    if isinstance(pdata, dict):
                        parent = _property_text(heap, pdata.get("filename"))
                loaded = _module_loaded_text(heap, data.get("loaded"))
                rank = (loaded == "true") * 2 + bool(parent)
                if key in chosen:
                    others += 1
                    if rank <= chosen[key][0]:
                        continue
                chosen[key] = (rank, obj, data, ident, filename, loaded, parent)
            if others:
                vollog.info(
                    f"PID {heap.pid}: {others} further Module object(s) carry a file name "
                    f"already listed; each row shows the one that is loaded and has a parent"
                )
            for _rank, obj, data, ident, filename, loaded, parent in chosen.values():
                if dot_file is not None and filename:
                    nodes.add(filename)
                    if parent:
                        edges.add((parent, filename))
                    for child in self._child_filenames(heap, data.get("children")):
                        edges.add((filename, child))
                yield 0, (
                    heap.pid,
                    heap.name,
                    renderers.format_hints.Hex(obj.address),
                    _one_line(ident) or renderers.NotAvailableValue(),
                    _one_line(filename) or renderers.NotAvailableValue(),
                    loaded,
                    _one_line(parent) or renderers.NotAvailableValue(),
                )
                emitted += 1
                if limit and emitted >= limit:
                    vollog.info(f"Stopping at --max-modules {limit}")
                    finish()
                    return
        finish()

    def run(self):
        return self._run_cached(
            [
                ("PID", int),
                ("Process", str),
                ("Address", renderers.format_hints.Hex),
                ("Id", str),
                ("Filename", str),
                ("Loaded", str),
                ("Parent", str),
            ]
        )


class V8Info(_V8CacheMixin, interfaces.plugins.PluginInterface):
    """Report which processes host a V8 heap, and what kind of V8 it is"""

    _required_framework_version = (2, 0, 0)
    # 4.0.0: the Layout column (known-version mode), after Map Type.
    # 4.1.0: Captured reports written bytes (present, in the pagefile,
    # never written) instead of a share of the commit charge.
    #: sixth review pass (decoder 31, 2026-11-14).
    #: seventh review pass (decoder 32, 2026-11-15).
    #: S7-22 (decoder 33, 2026-11-16).
    #: S7-23 (decoder 34, 2026-11-16).
    #: seventh check, the remaining findings (decoder 35, 2026-11-16).
    #: S7-17's note withdrawn (decoder 38, 2026-11-19).
    #: the eighth check (decoder 39, 2026-11-23).
    #: the ninth review (decoder 40, 2026-12-22).
    #: the pagefile figure of --residency (2026-12-24).
    _version = (4, 12, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return (
            _V8CacheMixin._process_requirements()
            + [
                requirements.BooleanRequirement(
                    name="versions",
                    description=(
                        "Also recover the runtime, its version, the platform "
                        "and the executable path from the heap's own process "
                        "object (needs a map census, so it is much slower)"
                    ),
                    default=False,
                    optional=True,
                ),
                requirements.BooleanRequirement(
                    name="residency",
                    description=(
                        "Also measure how much of each heap the image holds: "
                        "the share of sampled heap pages that are present, and "
                        "of the committed bytes of the VADs holding it (needs "
                        "the map addresses: one scan, no parse, free with "
                        "--versions)"
                    ),
                    default=False,
                    optional=True,
                ),
            ]
            + cls._cache_requirements()
        )

    def _residency_cells(self, heap, want):
        """``(Captured, Verdict)`` for one heap, or N/A without --residency."""
        if not want:
            return renderers.NotAvailableValue(), renderers.NotAvailableValue()
        try:
            res = measure_residency(heap)
        except Exception as exc:
            vollog.warning(f"Residency of PID {heap.pid} not measured: {exc}")
            return renderers.NotAvailableValue(), "unknown"
        verdict = residency_verdict(res.pointer_fraction, res.pointer_pages, res.vad_fraction)
        if self._memcompression_present():
            verdict += " (MemCompression present)"
        return residency_text(res), verdict

    def _image_path_for(self, heap):
        proc = getattr(heap, "proc", None)
        image_path = getattr(self._adapter, "image_path", None)
        if proc is None or image_path is None:
            return None
        try:
            return image_path(self.context, self.config["kernel"], proc)
        except Exception as exc:
            vollog.debug(f"Could not read the image path of PID {heap.pid}: {exc}")
            return None

    def _cmdline_for(self, heap):
        proc = getattr(heap, "proc", None)
        if proc is None:
            return None
        try:
            return self._adapter.cmdline(self.context, self.config["kernel"], proc)
        except Exception as exc:
            vollog.debug(f"Could not read the command line of PID {heap.pid}: {exc}")
            return None

    def _generator(self):
        # Triage: the map census is the expensive part of a run and none of
        # these columns need it.  Everything here comes from the meta map and
        # the oddball chain, which the scan finds in seconds.
        #
        # Deliberately not reported: elements-kind shift, PropertyDetails
        # location, bitfield layout, buffer model.  Those are measured from a
        # census of the maps, and printing their defaults in a column that
        # looks detected would be worse than leaving them out.
        #
        # Heaps the suite declines are reported too: that is the one case a
        # triage plugin must not hide, and every other plugin drops them
        # before its body runs.  Their instance-type columns are N/A rather
        # than the assumed defaults, because nothing about them was measured.
        want_versions = bool(self.config.get("versions", False))
        want_residency = bool(self.config.get("residency", False))
        memcompression = self._memcompression_present()
        for heap in self._iter_v8_heaps(
            self.config.get("pid"),
            need_maps=want_versions,
            allow_unsupported=True,
            measure_abi=False,
        ):
            row = heap.to_row()
            unsupported = heap.profile.unsupported
            if unsupported:
                # The pointer model is known, so the residency sample is
                # still meaningful: a declined heap on a thin image is two
                # findings, not one.
                captured, verdict = self._residency_cells(heap, want_residency)
                yield 0, (
                    row["pid"],
                    row["process"],
                    _process_role(self._cmdline_for(heap), None, self._adapter, None, row["process"]),
                    renderers.format_hints.Hex(row["meta_map"]),
                    row["tagged_size"],
                    row["compressed"],
                    renderers.NotAvailableValue(),
                    renderers.NotAvailableValue(),
                    renderers.NotAvailableValue(),
                    renderers.NotAvailableValue(),
                    renderers.NotAvailableValue(),
                    renderers.NotAvailableValue(),
                    renderers.NotAvailableValue(),
                    renderers.NotAvailableValue(),
                    renderers.NotAvailableValue(),
                    memcompression,
                    captured,
                    verdict,
                    f"not decoded: {unsupported}",
                )
                continue
            runtime = version = platform = exec_path = ""
            info = {}
            process = {}
            if want_versions:
                info = read_runtime_info(heap)
                # Node's `process` object names the platform and the binary
                # that was running -- which matters when the executable is
                # called whatever its author chose.
                process = read_process_object(heap)
                platform = str(process.get("platform") or "")
                if process.get("arch"):
                    platform = f"{platform}/{process['arch']}" if platform else str(process["arch"])
                exec_path = _exec_path_cell(
                    str(process.get("execPath") or ""), self._image_path_for(heap)
                )
                runtime = info.get("runtime", "")
                version = info.get("node") or info.get("v8") or ""
                if info.get("electron"):
                    version = f"electron {info['electron']} (node {info.get('node','?')}, v8 {info.get('v8','?')})"
                elif info.get("node"):
                    version = f"node {info['node']} (v8 {info.get('v8','?')})"
                if info.get(VERSIONS_DISAGREE_KEY):
                    version = f"{version}; {info[VERSIONS_DISAGREE_KEY]}"
                if not info:
                    # No process.versions: every browser renderer has none,
                    # and a heap may hold it outside the image.  The engine's
                    # own version string is then the evidence (X-05).
                    found, _hits = find_v8_version_string(heap.layer)
                    version = (
                        f"v8 {found} (from V8's version string in memory)"
                        if found
                        else "not found (no process.versions, no V8 version string in the image)"
                    )
            captured, verdict = self._residency_cells(heap, want_residency)
            yield 0, (
                row["pid"],
                row["process"],
                _process_role(self._cmdline_for(heap), info, self._adapter, process, row["process"]),
                renderers.format_hints.Hex(row["meta_map"]),
                row["tagged_size"],
                row["compressed"],
                row["era"] or "unknown",
                renderers.format_hints.Hex(row["oddball_type"]),
                renderers.format_hints.Hex(row["first_nonstring_type"]),
                (
                    renderers.format_hints.Hex(row["map_type"])
                    if row["map_type"] is not None
                    else renderers.NotAvailableValue()
                ),
                heap.profile.abi.table_cell(),
                runtime or renderers.NotAvailableValue(),
                # Both are text the program itself holds: one line each, as
                # the path already was (R-119).
                _one_line(version) or renderers.NotAvailableValue(),
                _one_line(platform) or renderers.NotAvailableValue(),
                _one_line(exec_path) or renderers.NotAvailableValue(),
                memcompression,
                captured,
                verdict,
                "ok" + _detection_note(heap.profile),
            )

    def run(self):
        return self._run_cached(
            [
                ("PID", int),
                ("Process", str),
                ("Role", str),
                ("Meta Map", renderers.format_hints.Hex),
                ("Tagged Size", int),
                ("Compressed", bool),
                ("Era", str),
                ("Oddball", renderers.format_hints.Hex),
                ("First Nonstring", renderers.format_hints.Hex),
                ("Map Type", renderers.format_hints.Hex),
                ("Layout", str),
                ("Runtime", str),
                ("Version", str),
                ("Platform", str),
                ("Exec Path", str),
                ("MemCompression", bool),
                ("Captured", str),
                ("Verdict", str),
                ("Status", str),
            ]
        )


#: Instance type -> buffer family, learned by ``select_buffer_maps`` from the
#: built-in names so that subclasses (Node's ``FastBuffer``) are recognised
#: wherever a value is rendered.  Cleared by ``reset_process_state``.
_BUFFER_FAMILY_BY_TYPE: Dict[int, str] = {}

#: TypedArrays a value cell has offered the layout detector this process
#: (keyed "n"); capped so a build no layout fits is not probed on every cell.
_BUFFER_MODEL_TRIES: Dict[str, int] = {}
BUFFER_MODEL_MAX_TRIES = 32
#: Bytes shown in a buffer's one-line summary.
BUFFER_SUMMARY_BYTES = 16


def _buffer_family_for_name(name: str) -> str:
    """``ArrayBuffer``/``DataView``/``TypedArray`` for a built-in's name, else ""."""
    if not name or not _BUFFER_NAME_RE.search(name):
        return ""
    if "ArrayBuffer" in name:
        return "ArrayBuffer"
    if name == "DataView":
        return "DataView"
    return "TypedArray"


def _buffer_family_by_name(mp) -> str:
    """``ArrayBuffer``/``DataView``/``TypedArray`` for a map named like one
    of the built-ins, else ""."""
    if is_string(mp.instance_type) or is_variable_size(mp):
        return ""
    if mp.instance_type == JS_OBJECT_TYPE:
        # A program's class named DataView or Uint8Array: a plain object.
        # Learned as a buffer type it made 2,592 maps buffer candidates and
        # listed plain objects as buffers of 4 GiB (R-021).
        return ""
    return _buffer_family_for_name(getattr(mp, "type_name", "") or "")


#: Prototype levels walked to find the built-in a subclass extends.
BUFFER_PROTOTYPE_LEVELS = 4


def _buffer_family(mp, profile=None, proc_layer=None) -> str:
    """The buffer family of ``mp``: by its name, by a learned instance type,
    or -- given the process -- by the built-in its prototype chain leads to.

    The instance types are learned from the census; single-object mode has
    none, and Node's ``Buffer`` rendered as an empty object there.  The chain
    is what JavaScript itself consults: an instance's prototype is
    ``Buffer.prototype`` (constructor ``Buffer``, since Node sets
    ``FastBuffer.prototype = Buffer.prototype``), whose prototype is
    ``Uint8Array.prototype`` (constructor ``Uint8Array``).  Each prototype's
    own ``constructor`` names it; a map's *type name* is not used, because a
    prototype map is named by a different route.
    """
    family = _buffer_family_by_name(mp)
    if family:
        return family
    if is_string(mp.instance_type) or is_variable_size(mp) or mp.instance_type == JS_OBJECT_TYPE:
        return ""
    family = _BUFFER_FAMILY_BY_TYPE.get(mp.instance_type, "")
    if family or profile is None or proc_layer is None:
        return family
    current = mp
    for _ in range(BUFFER_PROTOTYPE_LEVELS):
        proto = getattr(current, "prototype", 0)
        if not proto:
            break
        try:
            proto_map = parse_map(profile.read_pointer(proc_layer, proto), profile, proc_layer)
            if not proto_map or not proto_map.valid:
                break
            ctor = _prototype_constructor(profile, proc_layer, proto, proto_map)
            name = read_function_name(profile, proc_layer, ctor) if ctor else ""
        except Exception:
            break
        family = _buffer_family_for_name(name or "")
        if family:
            _BUFFER_FAMILY_BY_TYPE.setdefault(mp.instance_type, family)
            return family
        current = proto_map
    return ""


def detect_arraybuffer_model(profile, proc_layer, addr) -> Optional[str]:
    """Which JSArrayBuffer layout the buffer at ``addr`` has, from its own
    words: ``"A"``, ``"B"``, ``"D"`` or ``"C"``, or None when none or more
    than one fits.  Latches the ArrayBuffer offsets for the process.

    :func:`detect_buffer_model` needs a view.  A buffer met on its own -- as
    a property value, at ``--address`` -- was read with the default model,
    which on 8.4 took V8's ``extension`` pointer for the backing store and
    showed a C++ struct's bytes as the buffer's contents, and on 12.4 read
    the ``detach_key`` word as the length and showed nothing (F22).  The
    block after the JSObject header tells the models apart without a view::

        A (8.x)     byte_length, backing_store, extension
        B (9-11.x)  byte_length, max_byte_length, backing_store
        D (12.x)    detach_key (tagged), byte_length, max_byte_length, backing_store
        C (12.9+)   cpp_heap_wrappable, detach_key (tagged), byte_length, max_byte_length, backing_store
                    (14.6: views_or_detach_key -- 0, a views list or an oddball)

    A length is a small integer, a backing store a mapped address (or 0 for
    an empty or detached buffer), ``max_byte_length`` is at least the
    length, ``detach_key`` is a tagged oddball, and the extension is a
    pointer where B keeps a size.  Nothing is latched from an empty buffer:
    its zero words fit too many shapes.  The view layout is still learned
    from the first view (model E, sandboxed, is a view-only question).
    """
    p, abi = profile, profile.abi
    if p.compressed or not proc_layer.is_valid(addr, 3 * p.tagged_size + 5 * 8):
        return None
    t = p.tagged_size
    base = addr + 3 * t
    w = [p.read_uint64(proc_layer, base + 8 * i) for i in range(5)]

    def small(x):
        return 0 <= x <= BUFFER_LENGTH_CEILING

    def ptr_ok(x, length):
        return (x == 0 and length == 0) or (x > 0xFFFF and proc_layer.is_valid(x, 1))

    def oddball(x):
        if not x & 1 or x <= 0xFFFF or not proc_layer.is_valid(x - 1, t):
            return False
        m = p.read_pointer(proc_layer, x - 1)
        return bool(m) and abi.is_oddball(p.read_uint16(proc_layer, m + p.map_instance_type_off))

    def key_word(x):
        # ``detach_key`` is an oddball; V8 14.6 renamed it ``views_or_detach_key``
        # and keeps 0 there for a buffer with neither, or a tagged pointer to
        # its views list (F40: measured on Node 26, a bare buffer's words are
        # 0, 0, byte_length, max_byte_length, backing_store, extension, 2).
        return x == 0 or oddball(x) or (x & 1 and x > 0xFFFF and proc_layer.is_valid(x - 1, t))

    fits = []
    if small(w[0]) and not oddball(w[0]) and not small(w[1]) and ptr_ok(w[1], w[0]):
        fits.append(("A", w[0]))
    elif (
        small(w[0]) and not oddball(w[0]) and 0 < w[0] and w[1] != w[0]
        and w[1] > 0xFFFF and proc_layer.is_valid(w[1], w[0])
        and (w[2] == 0 or ptr_ok(w[2], 1))
    ):
        # A backing store below 4 GiB looks like a length: on Linux a
        # non-PIE Node's malloc heap sits there (0x2e309250 on the Node 14
        # guest, 2026-11-10), and model A was refused for B, which showed the
        # extension struct's bytes as the buffer's contents.  A length is
        # never a mapped address and B's ``max_byte_length`` equals the
        # length for an ordinary buffer, so a mapped, different second word
        # is A's pointer.
        fits.append(("A", w[0]))
    if (
        small(w[0]) and not oddball(w[0]) and small(w[1]) and w[1] >= w[0] and ptr_ok(w[2], w[0])
        and not fits
    ):
        fits.append(("B", w[0]))
    if oddball(w[0]) and small(w[1]) and small(w[2]) and w[2] >= w[1] and ptr_ok(w[3], w[1]):
        fits.append(("D", w[1]))
    if key_word(w[1]) and small(w[2]) and small(w[3]) and w[3] >= w[2] and ptr_ok(w[4], w[2]):
        fits.append(("C", w[2]))
    # A fit with a zero length is no evidence (an empty buffer's zero words
    # fit several shapes, and model A reads C's unused first word as one).
    fits = [(model, length) for model, length in fits if length > 0]
    if len(fits) != 1:
        return None
    model, length = fits[0]
    if abi.buffer_model is None and getattr(abi, "arraybuffer_model", None) != model:
        abi.arraybuffer_model = model
        abi.arraybuffer_byte_length_off, abi.arraybuffer_backing_store_off = abi.arraybuffer_offsets(model)
        spec = V8ABI.BUFFER_MODELS[model]
        abi.arraybuffer_max_byte_length_off = abi._block_base(spec) + (
            spec["max"] if spec["max"] is not None else 8
        )
        vollog.info(f"V8 ABI: JSArrayBuffer layout {model} (from the buffer at {hex(addr)})")
    return model


def buffer_summary(profile, proc_layer, addr, vm) -> Optional[str]:
    """``Uint8Array(1024) [de ad be ef ...]`` for a buffer object, or None.

    A property holding a Buffer rendered as ``<FastBuffer @ 0x...>``, which
    said nothing about the bytes it was opened for.  The declared length
    and the first bytes are what tell a key from a ciphertext from a
    header; the whole payload is V8Buffers' job.  Unreadable bytes give
    the status instead (``<backing store not captured>``), and an
    implausible length means this is not a buffer after all.
    """
    family = _buffer_family(vm, profile, proc_layer)
    if not family:
        return None
    # V8Buffers settles the layout before reading; a value cell met in any
    # other plugin may be the first buffer of the process.  A DataView pins
    # it as well as a TypedArray does, and may be the only view in sight.
    abi = getattr(profile, "abi", None)
    if (
        family in ("TypedArray", "DataView")
        and abi is not None
        and getattr(abi, "buffer_model", None) is None
        and _BUFFER_MODEL_TRIES.get("n", 0) < BUFFER_MODEL_MAX_TRIES
    ):
        _BUFFER_MODEL_TRIES["n"] = _BUFFER_MODEL_TRIES.get("n", 0) + 1
        detect_buffer_model(profile, proc_layer, addr, family)
    elif (
        family == "ArrayBuffer"
        and abi is not None
        and getattr(abi, "buffer_model", None) is None
        and getattr(abi, "arraybuffer_model", None) is None
    ):
        # On a sandboxed build only a view can pin the layout (sizes and
        # stores are encoded); single-object mode skipped the census where
        # the heap would have sampled one, so sample now, once.
        settler = getattr(profile, "buffer_model_settler", None)
        if (
            profile.external_pointers_are_handles
            and settler is not None
            and not getattr(profile, "buffer_model_settled", False)
        ):
            profile.buffer_model_settled = True
            try:
                settler()
            except Exception as exc:
                vollog.debug(f"Buffer layout not settled from a view: {exc}")
        if getattr(abi, "buffer_model", None) is None:
            detect_arraybuffer_model(profile, proc_layer, addr)
    read = read_buffer(profile, proc_layer, addr, family, max_bytes=BUFFER_SUMMARY_BYTES)
    name = vm.type_name or family
    if read.status in ("implausible length", NOT_A_VIEW) or read.status.startswith("unreadable"):
        return None
    if read.status == "empty":
        return f"{name}(0)"
    if read.data is None:
        return f"{name}({read.byte_length}) <{read.status}>"
    shown = " ".join(f"{b:02x}" for b in read.data[:BUFFER_SUMMARY_BYTES])
    more = " ..." if read.byte_length > len(read.data) else ""
    return f"{name}({read.byte_length}) [{shown}{more}]"


def select_buffer_maps(valid_maps) -> List[Tuple[Any, str]]:
    """Every map whose instances own a binary backing store, with its family.

    Returns ``[(map, family)]`` where family is ``"ArrayBuffer"``,
    ``"DataView"`` or ``"TypedArray"`` -- the reader to use.

    Selecting by constructor name alone misses subclasses, and the one that
    matters most is Node's: every ``Buffer`` is a ``FastBuffer extends
    Uint8Array``, so its maps are named ``FastBuffer`` and none of a Node
    process's Buffers -- most of its binary evidence -- was ever listed.  A
    subclass shares its parent's instance type (``JS_TYPED_ARRAY_TYPE`` and
    the like are per layout, not per constructor), so the built-in names are
    used only to learn which instance types are buffers on this build, and
    then every map of those types is taken, whatever it is called.
    """
    family_by_type: Dict[int, str] = {}
    # A type whose maps include one named as another built-in (the real Map
    # map, of JS_MAP_TYPE) is that built-in's: a program's 'class Uint8Array
    # extends Map' must not teach the buffer readers the Map type (P3-05).
    other_builtin_types = {
        mp.instance_type
        for mp in valid_maps
        if (getattr(mp, "type_name", "") or "") in _SUBCLASSABLE_BUILTINS
        and mp.instance_type != JS_OBJECT_TYPE
    }
    for mp in valid_maps:
        family = _buffer_family_by_name(mp)
        if family and mp.instance_type not in other_builtin_types:
            family_by_type.setdefault(mp.instance_type, family)
    # Published for the value renderers: a FastBuffer met while rendering a
    # property is a buffer because its instance type was learned here.
    _BUFFER_FAMILY_BY_TYPE.update(family_by_type)
    return [
        (mp, family_by_type[mp.instance_type])
        for mp in valid_maps
        if mp.instance_type in family_by_type
        and not is_string(mp.instance_type)
        and not is_variable_size(mp)
    ]


class V8Buffers(_V8CacheMixin, interfaces.plugins.PluginInterface):
    """Extract the raw bytes behind ArrayBuffer and TypedArray objects.

    Binary payloads -- shellcode, keys, compressed or encrypted blobs -- live in
    a backing store outside the V8 heap, so they are invisible to the object and
    string plugins.  This walks the buffer objects, resolves the backing store,
    and reports size, entropy and a hex preview; ``--dump-dir`` writes the
    bytes that were read (``Read``), with ``.partial`` in the name when that is
    not the whole buffer.

    ``Size`` is the buffer's declared length and ``Read`` how many bytes were
    recovered (``--max-size`` caps it; so does the capture); ``Status`` says
    why they differ.  A buffer whose backing store was not captured is still
    a row, because its size and kind are evidence on their own.  On a
    sandboxed V8 build sizes are BoundedSizes and ``backing_store`` a
    SandboxedPointer (an offset from the sandbox base, not a table handle),
    decoded once a TypedArray has confirmed the layout; until one does,
    buffers are listed without size or bytes.
    """

    _required_framework_version = (2, 0, 0)
    #: fifth review pass (decoder 30, 2026-11-13).
    #: sixth review pass (decoder 31, 2026-11-14).
    #: seventh review pass (decoder 32, 2026-11-15).
    #: S7-22 (decoder 33, 2026-11-16).
    #: S7-23 (decoder 34, 2026-11-16).
    #: seventh check, the remaining findings (decoder 35, 2026-11-16).
    #: S7-17's note withdrawn (decoder 38, 2026-11-19).
    #: the eighth check (decoder 39, 2026-11-23).
    #: the ninth review (decoder 40, 2026-12-22).
    _version = (2, 13, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            *_V8CacheMixin._process_requirements(),
            requirements.StringRequirement(
                name="dump_dir",
                description="Directory to write extracted buffers into",
                optional=True,
            ),
            requirements.IntRequirement(
                name="min_size",
                description="Ignore buffers smaller than this many bytes",
                default=16,
                optional=True,
            ),
            requirements.IntRequirement(
                name="max_size",
                description="Maximum bytes read per buffer",
                default=0x100000,
                optional=True,
            ),
            requirements.IntRequirement(
                name="max_buffers",
                description="Stop after N buffers (0 = unlimited)",
                default=0,
                optional=True,
            ),
        ] + cls._cache_requirements()

    def _generator(self):
        pids = self.config.get("pid")
        min_size = max(0, _as_int(self.config.get("min_size"), 16))
        # 0 means unlimited here, as it does for --max-buffers and every other
        # limit in this plugin; max(1, ...) turned it into "one byte".
        max_size = max(0, _as_int(self.config.get("max_size"), 0x100000))
        max_buffers = _as_int(self.config.get("max_buffers"), 0)

        dump_dir = self.config.get("dump_dir")
        if dump_dir:
            try:
                os.makedirs(dump_dir, exist_ok=True)
            except OSError as exc:
                vollog.error(f"Unable to create dump directory '{dump_dir}': {exc}")
                return

        total = 0
        for heap in self._iter_v8_heaps(pids):
            proc_id, proc_name, proc_layer = heap.pid, heap.name, heap.layer
            profile, valid_maps = heap.profile, heap.valid_maps

            # Buffer objects are fixed-size JSObjects; their type names resolve
            # through the usual constructor walk, and subclasses (Node's
            # FastBuffer) come in through their instance type.
            selected = select_buffer_maps(valid_maps)
            family_by_map = {id(mp): family for mp, family in selected}
            buffer_maps = [mp for mp, _family in selected]
            if not buffer_maps:
                vollog.info(f"No ArrayBuffer/TypedArray maps found in PID {proc_id}")
                self._note_empty(
                    f"PID {proc_id}: no ArrayBuffer/TypedArray/DataView maps in "
                    f"this heap, so there are no binary payloads to extract."
                )
                continue
            vollog.info(f"Extracting from {len(buffer_maps)} buffer map type(s)")

            seen = set()
            # The same bytes reach the table through several objects: a
            # TypedArray and the ArrayBuffer it views, every view of a shared
            # buffer, Node's pool slices.  One row per distinct (address,
            # length) of bytes; the rest are counted.
            seen_bytes = set()
            duplicates = 0
            done = False
            # A TypedArray pins the ArrayBuffer layout: its external_pointer
            # is the buffer's backing_store plus its own byte_offset.  Settle
            # that before reading any payload, so the bytes written to disk are
            # the buffer's contents rather than V8's bookkeeping struct.
            if profile.abi.buffer_model is None:
                for _mp, _obj in iter_objects_multi(
                    [m for m in buffer_maps if family_by_map[id(m)] == "TypedArray"],
                    proc_layer,
                    16,
                ):
                    if detect_buffer_model(profile, proc_layer, _obj.address):
                        break
                else:
                    hinted = (getattr(profile.abi, "table_hints", None) or {}).get("buffer")
                    if hinted and not profile.compressed:
                        model, layout = hinted
                        profile.abi._apply_buffer_model(model, layout, False)
                        vollog.info(
                            "V8 ABI: no TypedArray confirmed the ArrayBuffer layout; "
                            f"model {model}, view {layout} from layout table "
                            f"{profile.abi.table_version}"
                        )
                    else:
                        vollog.info(
                            "V8 ABI: no TypedArray confirmed the ArrayBuffer layout; "
                            f"assuming model {V8ABI.DEFAULT_BUFFER_MODEL}"
                        )
            # The sandbox does not put backing stores out of reach: they are
            # SandboxedPointers (offsets from the cage base), not table
            # handles -- only the ArrayBuffer's `extension` is one.  What a
            # sandboxed build needs is a confirmed layout to decode them by.
            if (
                getattr(profile.abi, "buffer_sandboxed", None) is None
                and profile.external_pointers_are_handles
            ):
                vollog.warning(
                    f"PID {proc_id} is a sandboxed V8 build and no TypedArray "
                    f"confirmed its buffer layout: sizes and backing stores "
                    f"are sandbox-encoded and were not decoded, so buffers are "
                    f"listed without them."
                )
            elif (
                getattr(profile, "compressed", False)
                and not profile.external_pointers_are_handles
                and profile.abi.buffer_model is None
            ):
                vollog.warning(
                    f"PID {proc_id} is a compressed V8 build older than the sandbox "
                    f"and no TypedArray confirmed its buffer layout: sizes and "
                    f"backing stores were not decoded, so buffers are listed "
                    f"without them."
                )

            for mp, obj in iter_objects_multi(buffer_maps, proc_layer):
                addr = obj.address
                if addr in seen:
                    continue
                seen.add(addr)

                family = family_by_map[id(mp)]
                kind = mp.type_name or family
                found = read_buffer(profile, proc_layer, addr, family, max_size)
                # --min-size is on the declared size: a 2 MiB buffer whose
                # backing store was not captured is still a 2 MiB buffer the
                # analyst should know about.  Empty and implausible ones are
                # not evidence (a detached ArrayBuffer has length 0).
                if found.status in ("empty", "implausible length", NOT_A_VIEW):
                    continue
                undecoded = found.status == SANDBOX_LAYOUT_UNCONFIRMED
                if found.byte_length < min_size and not undecoded:
                    continue
                if found.data_addr:
                    bytes_key = (found.data_addr, found.byte_length)
                    if bytes_key in seen_bytes:
                        duplicates += 1
                        continue
                    seen_bytes.add(bytes_key)
                payload = found.data

                total += 1
                status = found.status
                if dump_dir and payload:
                    # The type name comes from the image: only safe
                    # characters go into the path, and a file holding part
                    # of the buffer says so in its name, as a partial
                    # script's does (P4-21, P4-24).
                    safe_kind = re.sub(r"[^A-Za-z0-9_.$-]", "_", kind)[:64] or "buffer"
                    whole = len(payload) >= found.byte_length
                    path = os.path.join(
                        dump_dir, f"pid{proc_id}_{safe_kind}_{addr:x}{'' if whole else '.partial'}.bin"
                    )
                    try:
                        with open(path, "wb") as handle:
                            handle.write(payload)
                    except OSError as exc:
                        # Was a debug line: the row looked written (P4-21).
                        vollog.warning(f"Could not write {path}: {exc}")
                        status += f"; not written ({exc.strerror or exc})"

                yield (
                    0,
                    (
                        proc_id,
                        proc_name,
                        renderers.format_hints.Hex(int(addr)),
                        kind,
                        renderers.NotAvailableValue() if undecoded else found.byte_length,
                        len(payload) if payload else 0,
                        (
                            round(_shannon_entropy(payload), 3)
                            if payload
                            else renderers.NotAvailableValue()
                        ),
                        payload[:32].hex() if payload else renderers.NotAvailableValue(),
                        status,
                    ),
                )

                if max_buffers and total >= max_buffers:
                    done = True
                    break
            if duplicates:
                vollog.info(
                    f"PID {proc_id}: {duplicates} buffer object(s) viewed bytes "
                    f"already listed (a TypedArray and its ArrayBuffer, or a "
                    f"shared pool) and were not repeated"
                )
            if done:
                break

    def run(self):
        return self._run_cached(
            [
                ("PID", int),
                ("Process", str),
                ("Address", renderers.format_hints.Hex),
                ("Kind", str),
                ("Size", int),
                ("Read", int),
                ("Entropy", float),
                ("First Bytes", str),
                ("Status", str),
            ]
        )



class V8Wasm(_V8CacheMixin, interfaces.plugins.PluginInterface):
    """List and extract WebAssembly modules, instances and memories.

    WebAssembly is where in-browser miners and loaders keep the code the
    JavaScript plugins cannot read.  Two routes meet in one table.  The
    heap route walks the WebAssembly.Module, Instance and Memory objects
    (told from Node's own ``Module`` class by the ``Symbol.toStringTag`` of
    their prototypes), follows a Module to the wire bytes its NativeModule
    owns, reads an Instance's exports object and a Memory's ArrayBuffer.
    The carving route sweeps the whole process for the ``\\0asm`` magic and
    walks each binary's sections, so a module whose heap object is gone --
    or was never on a V8 heap at all, such as the modules a runtime embeds
    in its executable -- is still listed, with its length, imports and
    exports.  ``--dump`` writes each distinct binary (``.wasm``) and each
    memory (``.bin``) through the framework's output directory.
    """

    _required_framework_version = (2, 0, 0)
    #: fourth review pass (decoder 29, 2026-11-13).
    #: sixth review pass (decoder 31, 2026-11-14).
    #: seventh review pass (decoder 32, 2026-11-15).
    #: S7-22 (decoder 33, 2026-11-16).
    #: S7-23 (decoder 34, 2026-11-16).
    #: seventh check, the remaining findings (decoder 35, 2026-11-16).
    #: S7-17's note withdrawn (decoder 38, 2026-11-19).
    #: the eighth check (decoder 39, 2026-11-23).
    #: the ninth review (decoder 40, 2026-12-22).
    _version = (1, 11, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return (
            _V8CacheMixin._process_requirements()
            + [
                requirements.BooleanRequirement(
                    name="dump",
                    description="Write each distinct module (.wasm) and memory (.bin) to a file",
                    default=False,
                    optional=True,
                ),
                requirements.IntRequirement(
                    name="max_bytes",
                    description="Maximum bytes read per module or memory (0 = unlimited)",
                    default=16 << 20,
                    optional=True,
                ),
                requirements.BooleanRequirement(
                    name="no_carve",
                    description="Skip the memory sweep for \\0asm headers; list heap objects only",
                    default=False,
                    optional=True,
                ),
            ]
            + cls._cache_requirements()
        )

    def _write(self, filename, payload) -> str:
        try:
            with self.open(filename) as fh:
                fh.write(payload)
            # The handler adds a counter to a name that exists (P9-07).
            return getattr(fh, "preferred_filename", None) or filename
        except Exception as exc:
            vollog.error(f"Could not write {filename}: {exc}")
            return ""

    @staticmethod
    def _names(items, limit=8) -> str:
        # A wasm name is any UTF-8 text the module's author chose: a line
        # break and tabs in one made a forged row, and control codes reached
        # the terminal (R-088, R-120, S8-19).
        return ", ".join(_one_line(i) for i in items[:limit]) + (", ..." if len(items) > limit else "")

    def _generator(self):
        want_dump = bool(self.config.get("dump", False))
        max_bytes = max(0, _as_int(self.config.get("max_bytes"), 16 << 20))
        carve = not bool(self.config.get("no_carve", False))
        for heap in self._iter_v8_heaps(self.config.get("pid")):
            pid, name, layer, profile = heap.pid, heap.name, heap.layer, heap.profile
            proc = getattr(heap, "proc", None)
            written_digests: Dict[str, str] = {}
            rows = 0

            def dump_module(data, digest):
                if not want_dump or not data:
                    return ""
                if digest not in written_digests:
                    written_digests[digest] = self._write(f"v8.{pid}.wasm.{digest[:12]}.wasm", data)
                return written_digests[digest]

            tables: List[int] = []

            def candidates():
                if not tables and proc is not None and profile.external_pointers_are_handles:
                    tables.extend(pointer_table_candidates(proc, getattr(heap, "adapter", None)))
                return tables

            kinds: Dict[int, str] = {}
            for mp in heap.valid_maps:
                kind = wasm_kind_of_map(profile, layer, mp)
                if kind:
                    kinds[id(mp)] = kind
            wasm_maps = [mp for mp in heap.valid_maps if id(mp) in kinds]
            heap_bytes: Dict[int, str] = {}  # wire-bytes address -> digest, from the heap route
            for mp, obj in iter_objects_multi(wasm_maps, layer) if wasm_maps else ():
                kind = kinds[id(mp)]
                addr = obj.address
                if kind == "module":
                    found = read_wasm_module_object(profile, layer, addr, max_bytes, candidates())
                    if found is None:
                        continue
                    info = found["info"]
                    data = found["bytes"]
                    digest = hashlib.sha256(data).hexdigest() if data else ""
                    status = "ok" if data else (found["note"] or "wire bytes not reached")
                    if info is not None and info.status != "ok":
                        status = info.status
                    if found["data_addr"]:
                        heap_bytes[found["data_addr"]] = digest
                        status += f"; bytes at {found['data_addr']:#x}"
                    rows += 1
                    yield 0, (
                        pid, name, renderers.format_hints.Hex(addr), "module",
                        _one_line(found["script"]) or renderers.NotAvailableValue(),
                        found["length"] or (renderers.NotAvailableValue() if not data else len(data)),
                        (self._names(info.export_names) if info else "") or renderers.NotAvailableValue(),
                        (self._names(info.imports, 4) if info else "") or renderers.NotAvailableValue(),
                        digest or renderers.NotAvailableValue(),
                        dump_module(data, digest) or renderers.NotAvailableValue(),
                        status,
                    )
                elif kind == "instance":
                    found = read_wasm_instance_object(profile, layer, addr)
                    if found is None:
                        continue
                    module = read_wasm_module_object(profile, layer, found["module"], max_bytes, candidates()) or {}
                    data = module.get("bytes", b"")
                    digest = hashlib.sha256(data).hexdigest() if data else ""
                    rows += 1
                    yield 0, (
                        pid, name, renderers.format_hints.Hex(addr), "instance",
                        _one_line(module.get("script")) or renderers.NotAvailableValue(),
                        module.get("length") or renderers.NotAvailableValue(),
                        self._names(found["exports"]) if found["exports"] else renderers.NotAvailableValue(),
                        renderers.NotAvailableValue(),
                        digest or renderers.NotAvailableValue(),
                        renderers.NotAvailableValue(),
                        f"module at {found['module']:#x}",
                    )
                elif kind == "memory":
                    buffer = profile.read_pointer(layer, addr + profile.jsobject_inobject_off)
                    text = read_wasm_memory(profile, layer, addr)
                    if text is None:
                        continue
                    got = read_buffer(profile, layer, buffer, "ArrayBuffer", max_bytes)
                    payload = got.data or b""
                    # Only part of the memory is in the image (or under
                    # --max-bytes): the file says so and no hash is shown,
                    # as for a partial script (P4-24).
                    whole = bool(payload) and len(payload) >= got.byte_length
                    written = ""
                    if want_dump and payload:
                        written = self._write(
                            f"v8.{pid}.wasm-memory.{addr:x}{'' if whole else '.partial'}.bin", payload
                        )
                    rows += 1
                    yield 0, (
                        pid, name, renderers.format_hints.Hex(addr), "memory",
                        renderers.NotAvailableValue(),
                        got.byte_length,
                        renderers.NotAvailableValue(),
                        renderers.NotAvailableValue(),
                        hashlib.sha256(payload).hexdigest() if whole else renderers.NotAvailableValue(),
                        written or renderers.NotAvailableValue(),
                        f"{got.status}; buffer at {buffer:#x}",
                    )

            if carve:
                by_digest: Dict[str, dict] = {}
                # The bytes last written for a carved binary: a hit that
                # starts inside them is listed but not written.  On the
                # hostile capture 12,000 headers 17 bytes apart, each
                # declaring a 256 MiB section, became 9,999 files of 64 KiB
                # each, 626 MB from 204 KB of the program's data, nearly
                # all the same bytes (S8-20).
                covered = (0, 0)
                for address, data, info in carve_wasm_modules(layer, max_bytes):
                    digest = hashlib.sha256(data).hexdigest()
                    entry = by_digest.get(digest)
                    if entry is None:
                        # The bytes are written now and not kept: every
                        # distinct binary was held until the sweep ended,
                        # and a program can plant thousands (R-091, S8-20).
                        inside = covered[0] if want_dump and covered[0] <= address < covered[1] else 0
                        entry = by_digest[digest] = {
                            "info": info, "file": "" if inside else dump_module(data, digest),
                            "addrs": [], "inside": inside,
                        }
                        if not inside and data:
                            covered = (address, address + len(data))
                    entry["addrs"].append(address)
                    del data
                for digest, entry in by_digest.items():
                    info, written, addrs = entry["info"], entry["file"], entry["addrs"]
                    first = addrs[0]
                    where = _module_for_address(proc, first, getattr(heap, "adapter", None))
                    status = info.status
                    if where:
                        status += f"; in {where}"
                    if len(addrs) > 1:
                        status += "; also at " + ", ".join(f"{a:#x}" for a in addrs[1:4])
                        if len(addrs) > 4:
                            status += f" (+{len(addrs) - 4})"
                    owners = [a for a in addrs if a in heap_bytes]
                    if owners:
                        status += "; a heap module's bytes"
                    if entry["inside"]:
                        status += (
                            f"; not written: it starts inside the bytes written for "
                            f"the carved binary at {entry['inside']:#x}"
                        )
                    rows += 1
                    yield 0, (
                        pid, name, renderers.format_hints.Hex(first), "carved",
                        _one_line(info.name) or renderers.NotAvailableValue(),
                        info.length,
                        self._names(info.export_names) if info.exports else renderers.NotAvailableValue(),
                        self._names(info.imports, 4) if info.imports else renderers.NotAvailableValue(),
                        digest,
                        written or renderers.NotAvailableValue(),
                        status,
                    )
            if not rows:
                self._note_empty(
                    f"PID {pid}: no WebAssembly object on the heap and no wasm "
                    f"binary in the process's memory"
                )

    def run(self):
        return self._run_cached(
            [
                ("PID", int),
                ("Process", str),
                ("Address", renderers.format_hints.Hex),
                ("Kind", str),
                ("Script", str),
                ("Bytes", int),
                ("Exports", str),
                ("Imports", str),
                ("SHA256", str),
                ("Written", str),
                ("Status", str),
            ]
        )


def _image_content_digest(read, size):
    """SHA-1 over the first and last MiB of an image, by offset.

    Enough to tell two captures apart without reading gigabytes: a
    re-acquisition of the same VM differs in its page tables and process
    list long before it differs in size.
    """
    window = 1 << 20
    digest = hashlib.sha1()
    head = read(0, min(window, size))
    digest.update(head)
    if size > window:
        digest.update(read(size - window, window))
    return digest.hexdigest()[:16]


def _image_id(context, kernel_module_name):
    """Best-effort stable identifier for the source image.

    The name alone is not an identity: separate cases very often both hold a
    ``memory.dmp``, and ``--fcache`` would then serve one case's rows as the
    other's.  Nor is path plus size: a VM re-acquired to the same file is
    the same size with different contents, and a cache written against the
    first capture would replay against the second.  The identity is the
    location, the size, the modification time and a digest of the first and
    last MiB; an image with no file location is identified by that digest
    alone, read through the lowest layer, rather than sharing ``"default"``
    with every other such image.
    """
    try:
        layer_name = context.modules[kernel_module_name].layer_name
        seen, stack, leaf = set(), [layer_name], None
        files = []
        while stack:
            ln = stack.pop()
            if ln in seen:
                continue
            seen.add(ln)
            layer = context.layers[ln]
            loc = getattr(layer, "location", None)
            if loc:
                files.append(str(loc))
                continue
            deps = list(getattr(layer, "dependencies", []))
            if not deps:
                leaf = layer
            stack.extend(deps)
        if files:
            # Every file the image is read from counts, and the largest
            # names it: a VMware snapshot is a .vmem and a .vmsn, and the
            # walk met the small .vmsn first, so the memory itself was not
            # part of the identity and the name was the .vmsn's, still
            # percent-encoded (P4-14).
            parts, named = [], None
            for text in sorted(set(files)):
                size = mtime = content = ""
                path = url2pathname(urlparse(text).path) if text.startswith("file:") else text
                try:
                    # The CLI builds locations with pathname2url, so
                    # "/cases/case 1/mem.raw" arrives as "case%201" --
                    # which getsize cannot open, silently dropping the
                    # size from the identity.
                    size = str(os.path.getsize(path))
                    mtime = str(os.stat(path).st_mtime_ns)
                    with open(path, "rb") as fh:

                        def read(offset, length, fh=fh):
                            fh.seek(offset)
                            return fh.read(length)

                        content = _image_content_digest(read, int(size))
                except Exception as exc:
                    vollog.debug(f"Image identity for {text} is partial: {exc}")
                parts.append(f"{text}|{size}|{mtime}|{content}")
                if named is None or (size and int(size) > named[0]):
                    named = (int(size) if size else -1, os.path.basename(path))
            digest = hashlib.sha1("\n".join(parts).encode("utf-8", "replace"))
            return f"{named[1]}:{digest.hexdigest()[:16]}"
        if leaf is not None:
            size = int(leaf.maximum_address) + 1
            content = _image_content_digest(
                lambda offset, length: leaf.read(offset, length, pad=True), size
            )
            return f"{leaf.name}:{content}"
    except Exception as exc:
        vollog.debug(f"Could not identify the image: {exc}")
    return "default"
