# This file is licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement
"""Chromium browser session artefacts from memory (``windows.chromium.*``).

Edge, Chrome and every other Chromium browser keep the open windows and tabs
as a stream of *session commands* (``components/sessions``): a file
``Sessions\\Session_<timestamp>`` (older: ``Current Session``; app windows:
``Apps_<timestamp>``) of ``SNSS``, a version, then commands of ``uint16 size,
uint8 id, payload``.  The one that matters, ``UpdateTabNavigation`` (id 6),
is a Pickle of the navigation entry: tab id, index, URL, UTF-16 title, page
state, transition, referrer, timestamp, HTTP status.  The browser process
holds those files open, so their cached pages are in the image even when the
profile has since been deleted; the probe of 2026-10-26 on a headless Edge 156
read the one open tab's exact URL, tab and window ids from such a page.

The recently closed tabs and windows are kept the same way in a second kind
of file, ``Tabs_<timestamp>`` (older: ``Current Tabs``), written by another
part of Chromium (``tab_restore_service_impl.cc``) with its own command
numbers: there a navigation is command 1, and a tab entry starts with
command 4.

``Session`` lists that: every navigation of every tab from the files the
browser process holds -- open tabs, tabs closed while the file was written,
entries pruned from a tab's history, and recently closed tabs -- and, as
corroboration from every browser and renderer process, the URL strings and
``<title>`` texts carved from their user-space memory.  Files of versions 1
and 3 are plain; versions 2, 4 and 5 are encrypted (5 with the profile's
OSCrypt key) and are reported as such.
"""
import datetime
import logging
import ntpath
import re
import struct
from typing import Callable, Dict, Iterable, List, NamedTuple, Optional, Tuple

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.plugins.windows import handles, pslist
from volatility3.plugins.windows import v8heap

vollog = logging.getLogger(__name__)

SNSS_MAGIC = b"SNSS"
#: Session command ids (``components/sessions/core/session_service_commands.cc``,
#: read 2026-11-12).  1, 10, 22 and 26 are obsolete, 3 and 4 are not used.
#: 255 is written by ``CommandStorageBackend`` itself.  The real Edge files of
#: the campaign confirm 19, 20, 21, 23 and 25 by the shape of their payloads.
SNSS_COMMANDS = {
    0: "SetTabWindow", 1: "SetWindowBounds", 2: "SetTabIndexInWindow",
    5: "TabNavigationPathPrunedFromBack", 6: "UpdateTabNavigation", 7: "SetSelectedNavigationIndex",
    8: "SetSelectedTabInIndex", 9: "SetWindowType", 10: "SetWindowBounds2",
    11: "TabNavigationPathPrunedFromFront", 12: "SetPinnedState", 13: "SetExtensionAppID",
    14: "SetWindowBounds3", 15: "SetWindowAppName", 16: "TabClosed", 17: "WindowClosed",
    18: "SetTabUserAgentOverride", 19: "SessionStorageAssociated", 20: "SetActiveWindow",
    21: "LastActiveTime", 22: "SetWindowWorkspace", 23: "SetWindowWorkspace2",
    24: "TabNavigationPathPruned", 25: "SetTabGroup", 26: "SetTabGroupMetadata",
    27: "SetTabGroupMetadata2", 28: "SetTabGuid", 29: "SetTabUserAgentOverride2", 30: "SetTabData",
    31: "SetWindowUserTitle", 32: "SetWindowVisibleOnAllWorkspaces", 33: "AddTabExtraData",
    34: "AddWindowExtraData", 35: "SetPlatformSessionId", 36: "SetSplitTab", 37: "SetSplitTabData",
    255: "StorageMarker",
}
#: Command ids of the recently-closed files (``tab_restore_service_impl.cc``).
TAB_RESTORE_COMMANDS = {
    1: "UpdateTabNavigation", 2: "RestoredEntry", 3: "WindowDeprecated", 4: "SelectedNavigationInTab",
    5: "PinnedState", 6: "SetExtensionAppID", 7: "SetWindowAppName", 8: "SetTabUserAgentOverride",
    9: "Window", 10: "SetTabGroupData", 11: "SetTabUserAgentOverride2", 12: "SetWindowUserTitle",
    13: "CreateGroup", 14: "AddTabExtraData", 15: "CreateSplit", 16: "SetTabSplitData",
    255: "StorageMarker",
}
SESSION_NAVIGATION = 6
TAB_RESTORE_NAVIGATION = 1
#: File versions (``command_storage_backend.cc``): 1 and 3 are plain, the
#: others encrypted.  Chromium itself no longer reads 1 or 2.
SNSS_PLAIN_VERSIONS = (1, 3)
SNSS_ENCRYPTED_VERSIONS = {
    2: "an early encrypted format",
    4: "encrypted (a format no released browser wrote)",
    5: "encrypted with the profile's OSCrypt key",
}
#: Session files are small (a few KiB to a few MiB); a page the kernel's
#: structures place beyond this is not believed.
SESSION_FILE_MAX_BYTES = 64 << 20
SESSION_FILE_RE = re.compile(
    r"(^|[\\/])(Session_\d+|Apps_\d+|Tabs_\d+|Current Session|Current Tabs|Last Session|Last Tabs)$"
)
TAB_RESTORE_FILE_RE = re.compile(r"(^|[\\/])(Tabs_\d+|Current Tabs|Last Tabs)$")
#: Carving stays in user space: on Windows the process layer also maps the
#: kernel's half, and what matched there (HTTP.sys's error pages, the file
#: cache) was listed under every browser process.
USER_SPACE_END = 1 << 47
#: The strings carved from a process: URL-shaped, and a page's <title>.
#: URL characters: printable ASCII minus the quotes and brackets that end a
#: URL in HTML, JSON and code (`" ' < > ( ) [ ] { } \ | ^ `).
_URLCHARS = r"\x21\x23-\x26\x2a-\x3b\x3d\x3f-\x5a\x5f\x61-\x7a\x7e"
URL_MAX_CHARS = 500
URL_RE = re.compile(
    rb"(?:https?://|file:///|chrome://|edge://|chrome-extension://|data:[a-z]+/)[" + _URLCHARS.encode() + rb"]{3,500}"
)
URL_RE_WIDE = re.compile(
    rb"(?:h\x00t\x00t\x00p\x00(?:s\x00)?:\x00/\x00/\x00|f\x00i\x00l\x00e\x00:\x00/\x00/\x00/\x00"
    rb"|c\x00h\x00r\x00o\x00m\x00e\x00:\x00/\x00/\x00|e\x00d\x00g\x00e\x00:\x00/\x00/\x00"
    rb"|c\x00h\x00r\x00o\x00m\x00e\x00-\x00e\x00x\x00t\x00e\x00n\x00s\x00i\x00o\x00n\x00:\x00/\x00/\x00)"
    rb"(?:[" + _URLCHARS.encode() + rb"]\x00){3,500}"
)
#: One more URL character after a match: the match stopped at the length
#: limit, not at the end of the URL.
_URL_GOES_ON = re.compile(rb"[" + _URLCHARS.encode() + rb"]")
_URL_GOES_ON_WIDE = re.compile(rb"[" + _URLCHARS.encode() + rb"]\x00")
TITLE_RE = re.compile(rb"<title>([^<\x00]{1,200})</title>", re.I)
_URL_YARA = (
    'rule urls { strings: '
    '$a = /(https?:\\/\\/|file:\\/\\/\\/|chrome:\\/\\/|edge:\\/\\/|chrome-extension:\\/\\/|data:[a-z]+\\/)[' + _URLCHARS + ']{3,500}/ '
    '$w = /(https?:\\/\\/|file:\\/\\/\\/|chrome:\\/\\/|edge:\\/\\/|chrome-extension:\\/\\/)[' + _URLCHARS + ']{3,500}/ wide '
    '$t = /<title>[^<]{1,200}<\\/title>/ nocase '
    'condition: any of them }'
)
#: Microseconds between 1601-01-01 (the Chrome/WebKit epoch) and 1970-01-01.
_WEBKIT_EPOCH_DELTA = 11644473600 * 1000000


def webkit_time(microseconds: int) -> Optional[datetime.datetime]:
    """A Chrome ``base::Time`` (microseconds since 1601-01-01) as UTC, or None."""
    if not microseconds or microseconds < _WEBKIT_EPOCH_DELTA:
        return None
    try:
        return datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc) + datetime.timedelta(
            microseconds=microseconds - _WEBKIT_EPOCH_DELTA
        )
    except (OverflowError, ValueError):
        return None


def _when(microseconds) -> str:
    when = webkit_time(microseconds or 0)
    return when.strftime("%Y-%m-%d %H:%M:%S UTC") if when else ""


class Pickle:
    """A reader over a Chromium ``base::Pickle`` payload: 4-byte aligned
    ints, length-prefixed strings padded to 4."""

    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def _align(self):
        self.pos = (self.pos + 3) & ~3

    def int32(self) -> int:
        self._align()
        if self.pos + 4 > len(self.data):
            raise ValueError("pickle ends inside an int")
        value = struct.unpack_from("<i", self.data, self.pos)[0]
        self.pos += 4
        return value

    def uint32(self) -> int:
        return self.int32() & 0xFFFFFFFF

    def int64(self) -> int:
        self._align()
        if self.pos + 8 > len(self.data):
            raise ValueError("pickle ends inside an int64")
        value = struct.unpack_from("<q", self.data, self.pos)[0]
        self.pos += 8
        return value

    def boolean(self) -> bool:
        return self.int32() != 0

    def string(self, max_len: int = 1 << 20) -> str:
        n = self.int32()
        if n < 0 or n > max_len or self.pos + n > len(self.data):
            raise ValueError("bad string length")
        text = self.data[self.pos:self.pos + n].decode("utf-8", "replace")
        self.pos += n
        return text

    def skip(self, max_len: int = 1 << 24) -> int:
        """Pass over a length-prefixed blob; returns its length in bytes."""
        n = self.int32()
        if n < 0 or n > max_len or self.pos + n > len(self.data):
            raise ValueError("bad blob length")
        self.pos += n
        return n

    def string16(self, max_len: int = 1 << 20) -> str:
        n = self.int32()
        if n < 0 or n > max_len or self.pos + 2 * n > len(self.data):
            raise ValueError("bad string16 length")
        text = self.data[self.pos:self.pos + 2 * n].decode("utf-16-le", "replace")
        self.pos += 2 * n
        return text


def parse_navigation(payload: bytes) -> Optional[Dict]:
    """The ``SerializedNavigationEntry`` an UpdateTabNavigation command
    carries (``sessions/core/serialized_navigation_entry.cc``
    ``WriteToPickle``), or None.  A truncated entry keeps what was read
    and says ``partial``."""
    if len(payload) < 4:
        return None
    size = struct.unpack_from("<I", payload, 0)[0]
    if size > len(payload) - 4:
        return None
    pickle = Pickle(payload[4:4 + size])
    entry: Dict = {}
    try:
        entry["tab_id"] = pickle.int32()
        entry["index"] = pickle.int32()
        entry["url"] = pickle.string()
        entry["title"] = pickle.string16()
        entry["page_state_bytes"] = pickle.skip()
        entry["transition"] = pickle.uint32()
        entry["type_mask"] = pickle.int32()
        entry["referrer"] = pickle.string()
        pickle.int32()  # the referrer policy's old slot
        entry["original_request_url"] = pickle.string()
        entry["overriding_user_agent"] = pickle.boolean()
        entry["timestamp"] = pickle.int64()
        entry["search_terms"] = pickle.string16()
        entry["http_status"] = pickle.int32()
        entry["referrer_policy"] = pickle.int32()
    except ValueError:
        if "url" not in entry:
            return None
        entry["status"] = "partial"
    return entry


def iter_snss_commands(data: bytes, start: int = 0, names: Dict[int, str] = SNSS_COMMANDS
                       ) -> Iterable[Tuple[int, int, str, bytes]]:
    """``(offset, id, name, payload)`` for the commands from ``start``; stops
    at the first size that does not fit.  :func:`walk_snss` goes on past it."""
    pos = start
    while pos + 3 <= len(data):
        size = struct.unpack_from("<H", data, pos)[0]
        if size < 1 or pos + 2 + size > len(data):
            return
        cid = data[pos + 2]
        yield pos, cid, names.get(cid, f"command {cid}"), data[pos + 3:pos + 2 + size]
        pos += 2 + size


def _next_navigation(data: bytes, pos: int, nav_id: int) -> Optional[int]:
    """The offset of the next command at or after ``pos`` that is a whole,
    decodable navigation, or None.  A navigation's payload starts with the
    pickle's own size, four less than the payload's: with the command's size
    in front and its id between, that is a signature the stream after a gap
    can be picked up again by."""
    marker = bytes([nav_id])
    q = data.find(marker, pos + 2)
    while q != -1:
        p = q - 2
        if p + 7 <= len(data):
            size = struct.unpack_from("<H", data, p)[0]
            if (
                size >= 5
                and p + 2 + size <= len(data)
                and struct.unpack_from("<I", data, p + 3)[0] == size - 5
                and parse_navigation(data[p + 3:p + 2 + size])
            ):
                return p
        q = data.find(marker, q + 1)
    return None


def walk_snss(data: bytes, start: int = 0, nav_id: int = SESSION_NAVIGATION,
              names: Dict[int, str] = SNSS_COMMANDS) -> Tuple[List[Tuple[int, int, str, bytes]], int, int]:
    """``(commands, gaps, unread)``: every command from ``start``.

    Where the walk loses its place -- a page of the file that is not in the
    image reads as zeros, so the next size is 0 -- it looks for the next
    whole navigation and goes on from there, instead of dropping the rest of
    the file.  ``gaps`` counts the places it had to do that, ``unread`` the
    non-zero bytes it could not read as commands."""
    commands: List[Tuple[int, int, str, bytes]] = []
    gaps = unread = 0
    pos = start
    while pos + 3 <= len(data):
        size = struct.unpack_from("<H", data, pos)[0]
        if size >= 1 and pos + 2 + size <= len(data):
            cid = data[pos + 2]
            commands.append((pos, cid, names.get(cid, f"command {cid}"), data[pos + 3:pos + 2 + size]))
            pos += 2 + size
            continue
        if data.count(b"\0", pos) == len(data) - pos:
            break  # the zeros after the last command (counted, not copied: P3-22)
        resume = _next_navigation(data, pos + 1, nav_id)
        if resume is None:
            unread += len(data[pos:].strip(b"\0"))
            break
        gaps += 1
        unread += len(data[pos:resume].strip(b"\0"))
        pos = resume
    return commands, gaps, unread


class SNSSStream(NamedTuple):
    version: Optional[int]
    #: Why the commands were not decoded (an encrypted or unknown version), or "".
    not_decoded: str
    commands: List[Dict]
    gaps: int
    unread: int


def parse_snss(data: bytes, tab_restore: bool = False) -> SNSSStream:
    """The commands of a session stream (``tab_restore`` for a ``Tabs_``
    file).  ``version`` is None without a header; a stream of an encrypted
    or unknown version has no commands and says why in ``not_decoded``."""
    version = None
    start = 0
    if data.startswith(SNSS_MAGIC) and len(data) >= 8:
        version = struct.unpack_from("<i", data, 4)[0]
        start = 8
        if version in SNSS_ENCRYPTED_VERSIONS:
            return SNSSStream(version, SNSS_ENCRYPTED_VERSIONS[version], [], 0, 0)
        if version not in SNSS_PLAIN_VERSIONS:
            return SNSSStream(version, "not a known version", [], 0, 0)
    names = TAB_RESTORE_COMMANDS if tab_restore else SNSS_COMMANDS
    nav_id = TAB_RESTORE_NAVIGATION if tab_restore else SESSION_NAVIGATION
    walked, gaps, unread = walk_snss(data, start, nav_id, names)
    commands = []
    for offset, cid, name, payload in walked:
        command = {"offset": offset, "id": cid, "name": name, "size": len(payload), "payload": payload}
        if cid == nav_id:
            entry = parse_navigation(payload)
            if entry:
                command.update(entry)
        commands.append(command)
    return SNSSStream(version, "", commands, gaps, unread)


def _unpack(payload: bytes, fmt: str) -> Optional[Tuple]:
    """The payload's leading fields, or None when the command is too short."""
    if len(payload) < struct.calcsize(fmt):
        return None
    return struct.unpack_from(fmt, payload, 0)


#: The fixed-size payloads ``session_tabs`` reads (SessionID is an int32;
#: ClosedPayload is ``{int32 id; int64 close_time}``, so 4 bytes of padding).
_SESSION_PAYLOADS = {
    0: "<ii",    # SetTabWindow: window, tab
    2: "<ii",    # SetTabIndexInWindow: tab, index
    5: "<ii",    # TabNavigationPathPrunedFromBack: tab, index (entries from it on go)
    7: "<ii",    # SetSelectedNavigationIndex: tab, index
    8: "<ii",    # SetSelectedTabInIndex: window, index
    11: "<ii",   # TabNavigationPathPrunedFromFront: tab, count
    16: "<i4xq",  # TabClosed: tab, close time
    17: "<i4xq",  # WindowClosed: window, close time
    24: "<iii",  # TabNavigationPathPruned: tab, index, count
}
#: Order of the states in the table, per tab.
_STATE_ORDER = {"open": 0, "window closed": 1, "tab closed": 2, "pruned": 3}


def session_tabs(commands: List[Dict]) -> Tuple[List[Dict], int]:
    """``(rows, malformed)``: every navigation of a session file, played
    forward as Chromium restores it.

    Each row is the navigation plus ``window``, ``tab_index``, ``selected``
    (the entry the tab shows), ``active_tab`` (the tab its window shows),
    ``state`` and ``closed_at``.  Chromium forgets a tab when it reads its
    TabClosed command and drops the entries a prune command removes; here
    they stay, as history, with ``state`` ``tab closed`` or ``pruned``.  A
    tab whose window was closed is ``window closed``.  ``malformed`` counts
    the commands whose payload was too short to read; they are skipped."""
    tabs: Dict[int, Dict] = {}
    gone: List[Dict] = []
    windows: Dict[int, Dict] = {}
    malformed = 0

    def tab(tid):
        if tid not in tabs:
            tabs[tid] = {"window": None, "visual_index": None, "selected_nav": None,
                         "navs": {}, "pruned": [], "closed_at": None}
        return tabs[tid]

    def prune(state, index, count):
        # The selected entry moves as in Chromium's
        # ProcessTabNavigationPathPrunedCommand (session_service_commands.cc):
        # inside the pruned range it becomes index - 1, behind it it moves
        # down by count.  Renumbering the entries alone left 'selected' on
        # the wrong row, or on none (P3-21).
        sel = state["selected_nav"]
        if sel is not None:
            if index <= sel < index + count:
                state["selected_nav"] = index - 1
            elif sel >= index + count:
                state["selected_nav"] = sel - count
        for i in sorted(state["navs"]):
            if index <= i < index + count:
                state["pruned"].append(state["navs"].pop(i))
        for i in sorted(k for k in state["navs"] if k >= index + count):
            state["navs"][i - count] = state["navs"].pop(i)

    for c in commands:
        cid = c["id"]
        if cid == SESSION_NAVIGATION:
            if "url" in c:
                tab(c["tab_id"])["navs"][c["index"]] = c  # the last update of an entry wins
            continue
        fmt = _SESSION_PAYLOADS.get(cid)
        if fmt is None:
            continue
        values = _unpack(c.get("payload", b""), fmt)
        if values is None:
            malformed += 1
            continue
        if cid == 0:
            tab(values[1])["window"] = values[0]
        elif cid == 2:
            tab(values[0])["visual_index"] = values[1]
        elif cid == 7:
            tab(values[0])["selected_nav"] = values[1]
        elif cid == 8:
            windows.setdefault(values[0], {})["selected"] = values[1]
        elif cid == 16:
            if values[0] in tabs:
                state = tabs.pop(values[0])
                state["closed_at"] = values[1]
                gone.append(state)
        elif cid == 17:
            windows.setdefault(values[0], {})["closed_at"] = values[1]
        elif cid == 5:
            state = tab(values[0])
            for i in [k for k in state["navs"] if k >= values[1]]:
                state["pruned"].append(state["navs"].pop(i))
        elif cid == 11:
            if values[1] <= 0:
                malformed += 1
                continue
            prune(tab(values[0]), 0, values[1])
        elif cid == 24:
            if values[1] < 0 or values[2] <= 0:
                malformed += 1
                continue
            prune(tab(values[0]), values[1], values[2])

    rows: List[Dict] = []

    def emit(state, kind):
        window = state["window"]
        win = windows.get(window, {}) if window is not None else {}
        if kind == "open" and win.get("closed_at") is not None:
            kind = "window closed"
        active = (
            kind != "tab closed"
            and win.get("selected") is not None
            and state["visual_index"] is not None
            and win["selected"] == state["visual_index"]
        )
        closed_at = state["closed_at"] if kind == "tab closed" else win.get("closed_at")
        for index, c in sorted(state["navs"].items()):
            rows.append({**c, "index": index, "window": window, "tab_index": state["visual_index"],
                         "selected": state["selected_nav"] is not None and state["selected_nav"] == index,
                         "active_tab": active, "state": kind, "closed_at": closed_at})
        for c in state["pruned"]:
            rows.append({**c, "window": window, "tab_index": state["visual_index"], "selected": False,
                         "active_tab": False, "state": "pruned", "closed_at": None})

    for state in tabs.values():
        emit(state, "open")
    for state in gone:
        emit(state, "tab closed")
    rows.sort(key=lambda r: (r["tab_id"], _STATE_ORDER[r["state"]], r["index"]))
    return rows, malformed


def closed_tab_entries(commands: List[Dict]) -> Tuple[List[Dict], int]:
    """``(rows, malformed)`` of a recently-closed (``Tabs_``) file.

    A tab entry starts with SelectedNavigationInTab (id, selected index and,
    in the newer form, the time it was closed) and its navigations follow as
    command 1, numbered by position, as Chromium numbers them.  A tab that
    was reopened later is named by a RestoredEntry command; its rows stay,
    marked ``restored later``.  The tabs of a closed window follow its Window
    command; the window itself is not decoded (its fields are a pickle whose
    layout changed), so its tabs are listed like single closed tabs."""
    entries: List[Dict] = []
    current: Optional[Dict] = None
    malformed = 0
    for c in commands:
        cid, payload = c["id"], c.get("payload", b"")
        if cid == 4:
            values = _unpack(payload, "<ii")
            if values is None:
                malformed += 1
                current = None
                continue
            closed_at = struct.unpack_from("<q", payload, 8)[0] if len(payload) >= 16 else None
            current = {"id": values[0], "selected": values[1], "closed_at": closed_at,
                       "navs": [], "restored": False, "pinned": False}
            entries.append(current)
        elif cid == TAB_RESTORE_NAVIGATION:
            if "url" not in c:
                continue
            if current is None:
                current = {"id": c["tab_id"], "selected": None, "closed_at": None,
                           "navs": [], "restored": False, "pinned": False}
                entries.append(current)
            current["navs"].append(c)
        elif cid == 2:
            values = _unpack(payload, "<i")
            if values is None:
                malformed += 1
                continue
            for entry in entries:
                if entry["id"] == values[0]:
                    entry["restored"] = True
            current = None
        elif cid == 5:
            if current is not None:
                current["pinned"] = True
        elif cid in (3, 9):
            current = None
    rows = []
    for entry in entries:
        for position, c in enumerate(entry["navs"]):
            rows.append({**c, "tab_id": entry["id"], "index": position, "window": None, "tab_index": None,
                         "selected": entry["selected"] == position, "active_tab": False,
                         "state": "recently closed" + (", restored later" if entry["restored"] else ""),
                         "closed_at": entry["closed_at"], "pinned": entry["pinned"]})
    return rows, malformed


class CachedFile(NamedTuple):
    #: The file's bytes as far as cached pages reach; the rest is zeros.
    data: bytes
    #: How many of those bytes came from cached pages.
    present: int
    #: Pages the kernel's structures placed beyond SESSION_FILE_MAX_BYTES.
    ignored: int


_URL_RULES = None


def _url_rules():
    """The carving rule, compiled once per run."""
    global _URL_RULES
    if _URL_RULES is None:
        _URL_RULES = v8heap.yara.compile(source=_URL_YARA)
    return _URL_RULES


class Carved(NamedTuple):
    #: ``(url, count, first address, cut)`` by falling count, at most --max-urls.
    urls: List[Tuple[str, int, int, bool]]
    #: ``(title, first address)`` by address.
    titles: List[Tuple[str, int]]
    #: Distinct addresses that matched and were not listed because of the cut.
    unlisted: int


class Session(interfaces.plugins.PluginInterface):
    """Recover a Chromium browser's windows, tabs and navigations.

    From the session files (``Session_<timestamp>``, ``Current Session``,
    ``Apps_<timestamp>``) the browser process holds open -- their cached
    pages, so a profile deleted since is no obstacle -- every tab's
    navigation entries with window, tab, index, URL, title and time,
    including tabs closed and entries pruned while the file was written;
    from the recently-closed files (``Tabs_<timestamp>``, ``Current Tabs``)
    the closed tabs; and, from every browser and renderer process, the URL
    strings and page ``<title>`` texts carved from user-space memory.  A file
    of an encrypted version (2, 4, 5; 5 uses the profile's OSCrypt key) is
    reported as such.
    """

    _required_framework_version = (2, 0, 0)
    #: 1.0.1: the handle walk uses windows.handles.Handles 4.0.0 (Volatility 3
    #: 2.27), whose handles() is a classmethod taking the context and the
    #: kernel's module name.  Same rows.
    #: 1.0.2: the process layer carries v8heap's guard against "large pages"
    #: in entries that are not present, so nothing is carved from a range
    #: the process does not have.  Same rows where there is no such entry.
    #: 1.1.0 (code review, 2026-11-12): carving stays in user space (R-022);
    #: --pattern is applied before the cut to --max-urls and the cut is
    #: stated (R-023); Chromium's command numbers, closed tabs and windows,
    #: pruned entries (R-024); Tabs_ files decoded (R-025); short commands
    #: skipped, not fatal (R-026); the walk goes on after a missing page and
    #: says what was not read (R-027); a page beyond 64 MiB is not believed
    #: (R-028); text cells without control characters (R-029); the active
    #: tab needs both indices (R-130); no traceback without yara (R-131);
    #: the dump's real file name (R-132); a browser whose command line is
    #: not readable is examined by its image name (R-133); file versions as
    #: Chromium defines them (R-134).
    #: 1.1.1 (third review): a prune moves the selected entry as Chromium
    #: does (P3-21); a browser whose image name the kernel cut to 15
    #: characters (msedgewebview2.) is examined without a command line;
    #: 'http' + two NULs is no wide URL; no dangling '; ' in Status; the
    #: walk counts zeros instead of copying the file at every gap (P3-22).
    #: 1.1.2 (fourth review): an empty result says why (P4-04).  Same rows.
    #: 1.1.3 (seventh review): standard output is set to UTF-8 before the
    #: table is written, as vol.py does (S7-02).  Same rows.
    #: S7-22 (decoder 33, 2026-11-16): same rows.
    #: S7-23 (decoder 34, 2026-11-16).
    #: seventh check, the remaining findings (decoder 35, 2026-11-16).
    #: S7-17's note withdrawn (decoder 38, 2026-11-19).
    _version = (1, 1, 9)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(name="kernel", description="Windows kernel",
                                           architectures=["Intel32", "Intel64"]),
            requirements.VersionRequirement(name="pslist", component=pslist.PsList, version=(3, 0, 0)),
            requirements.VersionRequirement(name="handles", component=handles.Handles, version=(4, 0, 0)),
            requirements.ListRequirement(name="pid", element_type=int, description="Process IDs to examine", optional=True),
            requirements.StringRequirement(name="pattern", description="Only URLs and titles matching this regex", optional=True),
            requirements.BooleanRequirement(
                name="all_processes",
                description="Examine every process, not only Chromium browser and renderer processes",
                default=False, optional=True,
            ),
            requirements.BooleanRequirement(
                name="no_carve", description="Skip the URL and title carving; session files only",
                default=False, optional=True,
            ),
            requirements.IntRequirement(
                name="max_urls",
                description="Distinct carved URLs listed per process, the most frequent first (0 = unlimited); "
                            "--pattern is applied before this cut",
                default=200, optional=True,
            ),
            requirements.BooleanRequirement(
                name="dump", description="Write each session file's cached bytes to a file",
                default=False, optional=True,
            ),
        ]

    # ---- the session files --------------------------------------------------

    def _file_objects(self, proc):
        """``_FILE_OBJECT``s the process holds: by handle, then by VAD."""
        kernel_name = self.config["kernel"]
        seen = set()
        try:
            type_map = handles.Handles.get_type_map(context=self.context, kernel_module_name=kernel_name)
            cookie = handles.Handles.find_cookie(context=self.context, kernel_module_name=kernel_name)
            for entry in handles.Handles.handles(self.context, kernel_name, proc.ObjectTable):
                try:
                    if entry.get_object_type(type_map, cookie) != "File":
                        continue
                    file_obj = entry.Body.cast("_FILE_OBJECT")
                except exceptions.InvalidAddressException:
                    continue
                if file_obj.vol.offset not in seen:
                    seen.add(file_obj.vol.offset)
                    yield file_obj
        except exceptions.InvalidAddressException as exc:
            vollog.debug(f"Handle table of PID {proc.UniqueProcessId} not readable: {exc}")
        except Exception as exc:
            # Not a paged-out table but a failure of the walk itself.  Under
            # Volatility 3 2.28 the 2.26 call raised a TypeError here; logged
            # at debug level it left only the VAD walk, with nothing to say
            # that the files held by handle had not been looked at.
            vollog.warning(
                f"Handle walk failed for PID {proc.UniqueProcessId} ({type(exc).__name__}: {exc}); "
                f"its files are searched through the VADs only"
            )
        try:
            for vad in proc.get_vad_root().traverse():
                try:
                    if vad.has_member("Subsection"):
                        file_obj = vad.Subsection.ControlArea.FilePointer.dereference().cast("_FILE_OBJECT")
                    elif vad.has_member("ControlArea"):
                        file_obj = vad.ControlArea.FilePointer.dereference()
                    else:
                        continue
                    if file_obj.is_valid() and file_obj.vol.offset not in seen:
                        seen.add(file_obj.vol.offset)
                        yield file_obj
                except exceptions.InvalidAddressException:
                    continue
        except Exception as exc:
            vollog.debug(f"VAD walk failed for PID {proc.UniqueProcessId}: {exc}")

    def _cached_bytes(self, file_obj) -> CachedFile:
        """The file's cached pages, as ``dumpfiles`` reads them: the
        DataSectionObject's (the memory layer) first, then the
        SharedCacheMap's (the primary layer) for the parts the first did not
        have.  What neither has stays zero, and ``present`` says how much
        that is.  A page placed beyond ``SESSION_FILE_MAX_BYTES`` is not
        believed: the offsets come from kernel structures of the image."""
        kernel = self.context.modules[self.config["kernel"]]
        primary = self.context.layers[kernel.layer_name]
        memory = self.context.layers[primary.config["memory_layer"]]
        sources = []
        try:
            control_area = file_obj.SectionObjectPointer.DataSectionObject.dereference().cast("_CONTROL_AREA")
            if control_area.is_valid():
                sources.append((control_area, memory))
        except exceptions.InvalidAddressException:
            pass
        try:
            scm = file_obj.SectionObjectPointer.SharedCacheMap.dereference().cast("_SHARED_CACHE_MAP")
            if scm.is_valid():
                sources.append((scm, primary))
        except exceptions.InvalidAddressException:
            pass
        out = bytearray()
        have = bytearray()
        ignored = 0
        for memory_object, layer in sources:
            try:
                for memoffset, fileoffset, datasize in memory_object.get_available_pages():
                    if fileoffset < 0 or datasize <= 0 or fileoffset + datasize > SESSION_FILE_MAX_BYTES:
                        ignored += 1
                        continue
                    end = fileoffset + datasize
                    already = have[fileoffset:end].count(1)
                    if already == datasize:
                        continue  # the first source had it
                    data = layer.read(memoffset, datasize, pad=True)
                    if end > len(out):
                        out.extend(b"\0" * (end - len(out)))
                        have.extend(b"\0" * (end - len(have)))
                    if not already:
                        out[fileoffset:end] = data
                        have[fileoffset:end] = b"\x01" * datasize
                        continue
                    for i in range(datasize):
                        if not have[fileoffset + i]:
                            out[fileoffset + i] = data[i]
                            have[fileoffset + i] = 1
            except exceptions.InvalidAddressException:
                continue
        if ignored:
            vollog.warning(f"{ignored} cached page(s) of the file at {file_obj.vol.offset:#x} lie beyond "
                           f"{SESSION_FILE_MAX_BYTES >> 20} MiB and were not read")
        if not out.strip(b"\0"):
            return CachedFile(b"", 0, ignored)
        # The cache map's views are 256 KiB: pages of zeros after the last
        # page that holds data are the view, not the file.
        last = len(out.rstrip(b"\0"))
        end = min(len(out), -(-last // 4096) * 4096)
        del out[end:], have[end:]
        return CachedFile(bytes(out), have.count(1), ignored)

    def _session_files(self, proc) -> Iterable[Tuple[str, int, CachedFile]]:
        """``(file name, FILE_OBJECT offset, cached file)`` of the process's session files."""
        for file_obj in self._file_objects(proc):
            try:
                name = file_obj.file_name_with_device()
            except exceptions.InvalidAddressException:
                continue
            if not isinstance(name, str) or not SESSION_FILE_RE.search(name):
                continue
            yield name, file_obj.vol.offset, self._cached_bytes(file_obj)

    # ---- carving ---------------------------------------------------------------

    @staticmethod
    def carve(layer, max_urls: int = 200, keep: Optional[Callable[[str], bool]] = None) -> Carved:
        """URL strings and ``<title>`` texts carved from the process's user
        space, URLs deduplicated and ordered by count.  ``keep`` (the
        --pattern test) is applied before the list is cut to ``max_urls``,
        so a rare match is not lost behind frequent ones."""
        rules = _url_rules()
        urls: Dict[str, List[int]] = {}  # text -> [count, lowest address] (P3-22)
        cut: Dict[str, bool] = {}
        titles: Dict[str, int] = {}
        high = min(USER_SPACE_END, int(layer.maximum_address) + 1)
        for address, _rule, ident, _off in v8heap.scan_process_for_yara(layer, [rules], (0, high)):
            try:
                raw = layer.read(address, 1024 * 2, pad=True)
            except Exception:
                continue
            if ident == "$t":
                m = TITLE_RE.match(raw)
                if m:
                    title = m.group(1).decode("utf-8", "replace").strip()
                    if keep is None or keep(title):
                        titles.setdefault(title, address)
                continue
            wide = ident == "$w"
            m = (URL_RE_WIDE if wide else URL_RE).match(raw)
            if not m:
                continue
            text = m.group(0).decode("utf-16-le" if wide else "latin-1", "replace")
            if keep is not None and not keep(text):
                continue
            seen = urls.get(text)
            if seen is None:
                urls[text] = [1, address]
            else:
                seen[0] += 1
                seen[1] = min(seen[1], address)
            goes_on = (_URL_GOES_ON_WIDE if wide else _URL_GOES_ON).match(raw, m.end())
            cut[text] = cut.get(text, False) or goes_on is not None
        ranked = sorted(((u, n, low, cut[u]) for u, (n, low) in urls.items()), key=lambda r: (-r[1], r[0]))
        unlisted = 0
        if max_urls and len(ranked) > max_urls:
            unlisted = len(ranked) - max_urls
            ranked = ranked[:max_urls]
        return Carved(ranked, sorted(titles.items(), key=lambda t: t[1]), unlisted)

    # ---- the rows -----------------------------------------------------------------

    def _role(self, proc, name: str) -> Tuple[str, bool]:
        """``(role, examine)``.  Without a readable command line a process
        named like a browser is still examined, with a role that says so."""
        try:
            cmdline = v8heap._WINDOWS.cmdline(self.context, self.config["kernel"], proc)
        except Exception:
            cmdline = None
        if cmdline is None:
            exe = name.lower()
            exe = exe[:-4] if exe.endswith(".exe") else exe
            # The kernel keeps 15 characters of the image name:
            # msedgewebview2.exe is 'msedgewebview2.' (P3-22).
            known = v8heap._BROWSER_NAMES + ("msedgewebview2",)
            cut_name = len(name) == 15 and any(
                (b + ".exe").startswith(name.lower()) for b in known
            )
            if exe in known or cut_name:
                vollog.info(f"PID {int(proc.UniqueProcessId)} ({name}): command line not readable; "
                            f"examined as a browser process by its image name")
                return "browser or child (command line not read)", True
            return "", False
        role = v8heap._process_role(cmdline) or ""
        return role, role in ("browser", "renderer")

    def _file_rows(self, pid, name, role, file_name, offset, cached, keep, want_dump):
        """The rows of one session file."""
        NA = renderers.NotAvailableValue
        base = v8heap._one_line(ntpath.basename(file_name))
        address = renderers.format_hints.Hex(offset)

        def row(status, nav=None):
            if nav is None:
                return 0, (pid, name, role, "snss-file", base, NA(), NA(), NA(), NA(), NA(), NA(), address, status)
            return 0, (
                pid, name, role, "snss-file", base,
                nav["window"] if nav["window"] is not None else NA(),
                nav["tab_id"], nav["index"],
                v8heap._one_line(nav["url"]) or NA(),
                v8heap._one_line(nav.get("title") or "") or NA(),
                _when(nav.get("timestamp")) or NA(),
                address, status,
            )

        data = cached.data
        if not data:
            note = f"; {cached.ignored} page(s) beyond {SESSION_FILE_MAX_BYTES >> 20} MiB not read" if cached.ignored else ""
            yield row("no cached pages in the image" + note)
            return
        written = self._write(f"chromium.{pid}.{ntpath.basename(file_name)}.snss", data) if want_dump else ""
        tab_restore = bool(TAB_RESTORE_FILE_RE.search(file_name))
        stream = parse_snss(data, tab_restore)
        label = f"SNSS version {stream.version}" if stream.version is not None else "no SNSS header"
        tail = []
        if cached.present < len(data):
            tail.append(f"{cached.present} of {len(data)} bytes of the file cached")
        if cached.ignored:
            tail.append(f"{cached.ignored} page(s) beyond {SESSION_FILE_MAX_BYTES >> 20} MiB not read")
        if written:
            tail.append(f"written {written}")
        if stream.not_decoded:
            yield row(f"{label}: {stream.not_decoded}, not decoded" + "".join("; " + t for t in tail))
            return
        rows, malformed = closed_tab_entries(stream.commands) if tab_restore else session_tabs(stream.commands)
        if stream.gaps:
            tail.insert(0, f"read on after {stream.gaps} gap(s) in the command stream")
        if stream.unread:
            tail.insert(0, f"{stream.unread} byte(s) not readable as commands")
        if malformed:
            tail.insert(0, f"{malformed} command(s) too short, skipped")
        suffix = "".join("; " + t for t in tail)
        if not rows:
            yield row(f"{label}: {len(stream.commands)} commands, no tab navigation{suffix}")
            return
        for nav in rows:
            if not keep(nav.get("url"), nav.get("title")):
                continue
            flags = []
            if nav["state"] != "open":
                closed = _when(nav.get("closed_at"))
                flags.append(nav["state"] + (f" at {closed}" if closed else ""))
            if nav.get("pinned"):
                flags.append("pinned")
            if nav["selected"]:
                flags.append("selected entry")
            if nav["active_tab"]:
                flags.append("active tab")
            if nav.get("http_status"):
                flags.append(f"HTTP {nav['http_status']}")
            if nav.get("referrer"):
                flags.append(f"referrer {v8heap._one_line(nav['referrer'], 80)}")
            if nav.get("status"):
                flags.append(nav["status"])
            yield row(label + ("; " + ", ".join(flags) if flags else "") + suffix, nav)

    def _generator(self):
        pattern = self.config.get("pattern")
        try:
            rx = re.compile(pattern, re.IGNORECASE) if pattern else None
        except re.error as exc:
            vollog.error(f"--pattern is not a valid regular expression: {exc}")
            return
        everything = bool(self.config.get("all_processes", False))
        carve = not bool(self.config.get("no_carve", False))
        if carve and not v8heap.HAS_YARA:
            vollog.error("yara-python is not installed: the URL and title carving is skipped; "
                         "session files are still read")
            carve = False
        max_urls = max(0, int(self.config.get("max_urls") or 0))
        want_dump = bool(self.config.get("dump", False))
        pids = self.config.get("pid")
        filter_func = pslist.PsList.create_pid_filter(list(pids) if pids else None)
        NA = renderers.NotAvailableValue

        def keep(url, title):
            return rx is None or bool(rx.search(url or "")) or bool(rx.search(title or ""))

        def keep_text(text):
            return rx is None or bool(rx.search(text))

        listed = examined = rows = 0
        skipped = []
        for proc in pslist.PsList.list_processes(
            context=self.context, kernel_module_name=self.config["kernel"], filter_func=filter_func
        ):
            pid = int(proc.UniqueProcessId)
            name = v8heap.utility.array_to_string(proc.ImageFileName)
            listed += 1
            role, examine = self._role(proc, name)
            if not everything and not examine:
                skipped.append(f"{pid} ({name})")
                continue
            examined += 1
            try:
                layer = self.context.layers[proc.add_process_layer()]
            except Exception as exc:
                vollog.debug(f"No process layer for PID {pid}: {exc}")
                continue
            # A range behind a page-directory entry that is not present reads
            # as not in the image, here as in the heap plugins (see the guard).
            v8heap.guard_absent_large_pages(layer)

            if everything or role != "renderer":
                for file_name, offset, cached in self._session_files(proc):
                    try:
                        for row in self._file_rows(pid, name, role, file_name, offset, cached, keep, want_dump):
                            rows += 1
                            yield row
                    except Exception as exc:
                        vollog.warning(f"Session file {file_name} of PID {pid} could not be decoded: {exc}")
                        vollog.debug("", exc_info=True)
                        rows += 1
                        yield 0, (pid, name, role, "snss-file", v8heap._one_line(ntpath.basename(file_name)),
                                  NA(), NA(), NA(), NA(), NA(), NA(), renderers.format_hints.Hex(offset),
                                  f"could not be decoded ({type(exc).__name__})")

            if carve:
                carved = self.carve(layer, max_urls, keep_text if rx is not None else None)
                for n, (url, count, address, cut) in enumerate(carved.urls, 1):
                    status = f"{count} occurrence(s)"
                    if cut:
                        status += f"; cut at {URL_MAX_CHARS} characters"
                    if n == len(carved.urls) and carved.unlisted:
                        status += (f"; the list stops here (--max-urls {max_urls}): "
                                   f"{carved.unlisted} rarer distinct URL(s) not listed")
                    rows += 1
                    yield 0, (pid, name, role, "url", NA(), NA(), NA(), NA(), v8heap._one_line(url) or NA(), NA(), NA(),
                              renderers.format_hints.Hex(address), status)
                for title, address in carved.titles:
                    rows += 1
                    yield 0, (pid, name, role, "title", NA(), NA(), NA(), NA(), NA(), v8heap._one_line(title) or NA(), NA(),
                              renderers.format_hints.Hex(address), "from a <title> element in memory")

        if not rows:
            # A bare header said nothing about why (P4-04).
            if not listed:
                vollog.warning(f"No process{' matching --pid ' + str(list(pids)) if pids else ''} was found.")
            elif not examined:
                shown = ", ".join(skipped[:6]) + (f" and {len(skipped) - 6} more" if len(skipped) > 6 else "")
                vollog.warning(
                    f"None of the {listed} process(es) is a Chromium browser or renderer by its command line "
                    f"or image name ({shown}), so none was examined. --all-processes examines every process."
                )
            else:
                vollog.warning(
                    f"Examined {examined} browser or renderer process(es): no session file was held open"
                    + ("" if carve else " (carving was off: --no-carve)")
                    + (" and nothing matched --pattern" if rx is not None else "")
                    + "."
                )

    def _write(self, filename: str, data: bytes) -> str:
        """Write through the framework's file handler; the name it was
        written under (the handler adds a counter to a name that exists)."""
        try:
            with self.open(filename) as fh:
                fh.write(data)
            return getattr(fh, "preferred_filename", None) or filename
        except Exception as exc:
            vollog.error(f"Could not write {filename}: {exc}")
            return ""

    def run(self):
        v8heap.ensure_utf8_output()  # URLs and titles are Unicode (S7-02)
        return renderers.TreeGrid(
            [
                ("PID", int), ("Process", str), ("Role", str), ("Source", str), ("File", str),
                ("Window", int), ("Tab", int), ("Index", int), ("URL", str), ("Title", str),
                ("When", str), ("Address", renderers.format_hints.Hex), ("Status", str),
            ],
            self._generator(),
        )
