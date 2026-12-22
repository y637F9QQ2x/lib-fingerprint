"""Minimal offline stand-in for the Binary Ninja Python API (tests only).

It mirrors the parts of the API the plugin uses, with the same parameter
names (checked against a real installation by ``test_api_conformance.py``):
PluginCommand (records registrations), Settings (JSON schema validation and
dict storage), log_* functions, enums with the real values,
BackgroundTaskThread (``start`` runs synchronously and then calls
``finish``, like the real thread wrapper), Symbol, tags, metadata, comments,
undoable transactions, the interaction functions (scripted answers,
recorded calls) and a bytearray-backed FakeBinaryView.
"""

from __future__ import annotations

import copy
import enum
import json
import sys
import types
from contextlib import contextmanager
from typing import Any, Callable, Iterator

IS_FAKE_BINARYNINJA = True

# --------------------------------------------------------------------------
# Enums (values copied from binaryninja/enums.py)
# --------------------------------------------------------------------------


class Endianness(enum.IntEnum):
    LittleEndian = 0
    BigEndian = 1


class SymbolType(enum.IntEnum):
    FunctionSymbol = 0
    ImportAddressSymbol = 1
    ImportedFunctionSymbol = 2
    DataSymbol = 3
    ImportedDataSymbol = 4
    ExternalSymbol = 5
    LibraryFunctionSymbol = 6
    SymbolicFunctionSymbol = 7
    LocalLabelSymbol = 8


class HighlightStandardColor(enum.IntEnum):
    NoHighlightColor = 0
    BlueHighlightColor = 1
    GreenHighlightColor = 2
    CyanHighlightColor = 3
    RedHighlightColor = 4
    MagentaHighlightColor = 5
    YellowHighlightColor = 6
    OrangeHighlightColor = 7
    WhiteHighlightColor = 8
    BlackHighlightColor = 9


class MetadataStoreFlag(enum.IntFlag):
    MetadataStoreEphemeral = 0
    MetadataStorePersistent = 1
    MetadataStoreMarksAnalysisChanged = 2


class SettingsScope(enum.IntFlag):
    SettingsInvalidScope = 0
    SettingsAutoScope = 1
    SettingsDefaultScope = 2
    SettingsUserScope = 4
    SettingsProjectScope = 8
    SettingsResourceScope = 16


class SegmentFlag(enum.IntFlag):
    SegmentExecutable = 1
    SegmentWritable = 2
    SegmentReadable = 4
    SegmentContainsData = 8
    SegmentContainsCode = 16
    SegmentDenyWrite = 32
    SegmentDenyExecute = 64


class SectionSemantics(enum.IntEnum):
    DefaultSectionSemantics = 0
    ReadOnlyCodeSectionSemantics = 1
    ReadOnlyDataSectionSemantics = 2
    ReadWriteDataSectionSemantics = 3
    ExternalSectionSemantics = 4


class MessageBoxButtonSet(enum.IntEnum):
    OKButtonSet = 0
    YesNoButtonSet = 1
    YesNoCancelButtonSet = 2


class MessageBoxIcon(enum.IntEnum):
    InformationIcon = 0
    QuestionIcon = 1
    WarningIcon = 2
    ErrorIcon = 3


class MessageBoxButtonResult(enum.IntEnum):
    NoButton = 0
    YesButton = 1
    OKButton = 2
    CancelButton = 3


class LogLevel(enum.IntEnum):
    DebugLog = 0
    InfoLog = 1
    WarningLog = 2
    ErrorLog = 3
    AlertLog = 4


ENUMS = (
    SymbolType,
    HighlightStandardColor,
    MetadataStoreFlag,
    SettingsScope,
    SegmentFlag,
    SectionSemantics,
    MessageBoxButtonSet,
    MessageBoxIcon,
    MessageBoxButtonResult,
    LogLevel,
)
enums = types.ModuleType("binaryninja.enums")
for _enum in ENUMS:
    setattr(enums, _enum.__name__, _enum)
sys.modules["binaryninja.enums"] = enums

# --------------------------------------------------------------------------
# Logging
# --------------------------------------------------------------------------

LOG: list[tuple[str, str]] = []


def _logger(level: str) -> Callable[..., None]:
    def log(text: Any, logger: str = "") -> None:
        LOG.append((level, str(text)))

    log.__name__ = "log_" + level
    return log


log_debug = _logger("debug")
log_info = _logger("info")
log_warn = _logger("warn")
log_error = _logger("error")
log_alert = _logger("alert")

# --------------------------------------------------------------------------
# PluginCommand
# --------------------------------------------------------------------------


class PluginCommand:
    """Records registrations instead of adding menu items."""

    registered: list[dict[str, Any]] = []

    @classmethod
    def _record(cls, kind: str, name: str, description: str, action: Callable[..., Any], is_valid: Any) -> None:
        if not isinstance(name, str) or not isinstance(description, str) or not callable(action):
            raise TypeError("PluginCommand registration needs (str, str, callable)")
        if is_valid is not None and not callable(is_valid):
            raise TypeError("is_valid must be callable")
        cls.registered.append(
            {"kind": kind, "name": name, "description": description, "action": action, "is_valid": is_valid}
        )

    @classmethod
    def register(cls, name: str, description: str, action: Callable[..., Any], is_valid: Any = None) -> None:
        cls._record("default", name, description, action, is_valid)

    @classmethod
    def register_for_address(cls, name: str, description: str, action: Callable[..., Any], is_valid: Any = None) -> None:
        cls._record("address", name, description, action, is_valid)

    @classmethod
    def register_for_range(cls, name: str, description: str, action: Callable[..., Any], is_valid: Any = None) -> None:
        cls._record("range", name, description, action, is_valid)

    @classmethod
    def register_for_function(cls, name: str, description: str, action: Callable[..., Any], is_valid: Any = None) -> None:
        cls._record("function", name, description, action, is_valid)


# --------------------------------------------------------------------------
# Settings
# --------------------------------------------------------------------------

# Mirrors the property schema of binaryninjacore: "title", "type" and
# "description" are required, "default" must match "type".
_SETTING_TYPES = {"boolean": bool, "number": (int, float), "string": str, "array": list, "object": dict}


class Settings:
    """Shared, dict-backed settings store with schema validation.

    ``values`` is the user scope (the user's settings file). A test can put
    a key there before it is registered, as a settings file written by an
    earlier version does. ``aliases`` follows what Binary Ninja 6.0 does with
    the ``aliases`` property (checked against the real core with a private
    Settings instance): a value saved under an alias key is read as the
    value of the registered key, and is moved to that key when the setting
    is registered (Binary Ninja rewrites the settings file); ``contains`` is
    true for an alias; reading an unknown key with ``get_*_with_scope``
    gives a zero value and ``SettingsInvalidScope``.
    """

    groups: dict[str, str] = {}
    schema: dict[str, dict[str, Any]] = {}
    values: dict[str, Any] = {}
    aliases: dict[str, str] = {}

    def __init__(self, instance_id: str = "default") -> None:
        self.instance_id = instance_id

    def register_group(self, group: str, title: str) -> bool:
        if not isinstance(group, str) or not isinstance(title, str) or not group:
            raise TypeError("register_group needs (str, str)")
        Settings.groups[group] = title
        return True

    def register_setting(self, key: str, properties: str) -> bool:
        group, dot, name = key.partition(".")
        if not dot or not name or group not in Settings.groups:
            return False
        props = json.loads(properties)
        kind = props.get("type")
        if kind not in _SETTING_TYPES or not {"title", "type", "description"} <= set(props):
            return False
        default = props.get("default")
        if default is not None and (
            not isinstance(default, _SETTING_TYPES[kind]) or (kind == "number" and isinstance(default, bool))
        ):
            return False
        if "enum" in props and default not in props["enum"]:
            return False
        aliases = props.get("aliases", [])
        if not isinstance(aliases, list) or not all(isinstance(alias, str) and alias for alias in aliases):
            return False
        if key in Settings.schema:
            return False
        Settings.schema[key] = props
        for alias in aliases:
            if alias in Settings.schema:  # a registered setting of its own keeps its value
                continue
            Settings.aliases[alias] = key
            if alias in Settings.values:
                saved = Settings.values.pop(alias)
                Settings.values.setdefault(key, saved)
        return True

    def contains(self, key: str) -> bool:
        return key in Settings.schema or key in Settings.aliases

    def keys(self) -> list[str]:
        return sorted(Settings.schema)

    @staticmethod
    def _resolve(key: str) -> str:
        return key if key in Settings.schema else Settings.aliases.get(key, key)

    def _get(self, key: str, expected: Any) -> Any:
        key = self._resolve(key)
        if key not in Settings.schema:
            raise KeyError(key)
        value = Settings.values.get(key, Settings.schema[key].get("default"))
        if not isinstance(value, expected) or (expected is not bool and isinstance(value, bool)):
            raise TypeError(f"setting {key} has type {type(value).__name__}")
        return value

    def _get_with_scope(self, key: str, expected: Any, empty: Any, scope: Any) -> tuple[Any, SettingsScope]:
        key = self._resolve(key)
        if key not in Settings.schema:
            return empty, SettingsScope.SettingsInvalidScope
        if key in Settings.values and scope in (SettingsScope.SettingsAutoScope, SettingsScope.SettingsUserScope):
            return self._get(key, expected), SettingsScope.SettingsUserScope
        default = Settings.schema[key].get("default")
        return (empty if default is None else default), SettingsScope.SettingsDefaultScope

    def get_bool(self, key: str, resource: Any = None) -> bool:
        return bool(self._get(key, bool))

    def get_double(self, key: str, resource: Any = None) -> float:
        return float(self._get(key, (int, float)))

    def get_integer(self, key: str, resource: Any = None) -> int:
        return int(self._get(key, (int, float)))

    def get_string(self, key: str, resource: Any = None) -> str:
        return str(self._get(key, str))

    def get_string_list(self, key: str, resource: Any = None) -> list[str]:
        return list(self._get(key, list))

    def get_bool_with_scope(
        self, key: str, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope
    ) -> tuple[bool, SettingsScope]:
        value, found = self._get_with_scope(key, bool, False, scope)
        return bool(value), found

    def get_double_with_scope(
        self, key: str, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope
    ) -> tuple[float, SettingsScope]:
        value, found = self._get_with_scope(key, (int, float), 0.0, scope)
        return float(value), found

    def get_string_with_scope(
        self, key: str, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope
    ) -> tuple[str, SettingsScope]:
        value, found = self._get_with_scope(key, str, "", scope)
        return str(value), found

    def get_string_list_with_scope(
        self, key: str, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope
    ) -> tuple[list[str], SettingsScope]:
        value, found = self._get_with_scope(key, list, [], scope)
        return list(value), found

    def _set(self, key: str, value: Any) -> bool:
        key = self._resolve(key)
        if key not in Settings.schema:
            return False
        Settings.values[key] = value
        return True

    def set_bool(self, key: str, value: bool, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, value)

    def set_double(self, key: str, value: float, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, value)

    def set_integer(self, key: str, value: int, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, value)

    def set_string(self, key: str, value: str, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, value)

    def set_string_list(
        self, key: str, value: list[str], resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope
    ) -> bool:
        return self._set(key, list(value))

    def reset(self, key: str, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        Settings.values.pop(self._resolve(key), None)
        return True


# --------------------------------------------------------------------------
# Background tasks
# --------------------------------------------------------------------------


class BackgroundTaskThread:
    """``start()`` runs ``run()`` synchronously, then ``finish()`` (like the real wrapper)."""

    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False) -> None:
        self.progress_history: list[str] = []
        self.progress = initial_progress_text
        self.can_cancel = can_cancel
        self.cancelled = False
        self.finished = False

    def __setattr__(self, name: str, value: Any) -> None:
        if name == "progress" and "progress_history" in self.__dict__:
            self.__dict__["progress_history"].append(value)
        object.__setattr__(self, name, value)

    def run(self) -> None:
        pass

    def start(self) -> None:
        try:
            self.run()
        finally:
            self.finish()

    def join(self, timeout: float | None = None) -> None:
        pass

    def cancel(self) -> None:
        self.cancelled = True

    def finish(self) -> None:
        self.finished = True


# --------------------------------------------------------------------------
# Interaction (scripted answers, recorded calls)
# --------------------------------------------------------------------------

REPORTS: list[tuple[str, str, str]] = []
MESSAGES: list[tuple[str, str]] = []
PROMPTS: list[tuple[str, tuple[Any, ...]]] = []
ANSWERS: dict[str, list[Any]] = {
    "save_filename": [],
    "open_filename": [],
    "int": [],
    "text": [],
    "choice": [],
    "message": [],
}
#: ``(title, text, buttons, icon)`` of every message box.
MESSAGE_DETAILS: list[tuple[str, str, Any, Any]] = []


def _answer(kind: str) -> Any:
    queue = ANSWERS[kind]
    return queue.pop(0) if queue else None


def show_plain_text_report(title: str, contents: str) -> None:
    REPORTS.append((title, contents, ""))


def show_markdown_report(title: str, contents: str, plaintext: str = "") -> None:
    REPORTS.append((title, contents, plaintext))


def show_message_box(
    title: str,
    text: str,
    buttons: MessageBoxButtonSet = MessageBoxButtonSet.OKButtonSet,
    icon: MessageBoxIcon = MessageBoxIcon.InformationIcon,
) -> MessageBoxButtonResult:
    MESSAGES.append((title, text))
    MESSAGE_DETAILS.append((title, text, buttons, icon))
    answer = _answer("message")
    return MessageBoxButtonResult.OKButton if answer is None else answer


def get_save_filename_input(prompt: str, ext: str = "", default_name: str = "") -> str | None:
    PROMPTS.append(("save_filename", (prompt, ext, default_name)))
    return _answer("save_filename")


def get_open_filename_input(prompt: str, ext: str = "") -> str | None:
    PROMPTS.append(("open_filename", (prompt, ext)))
    return _answer("open_filename")


def get_int_input(prompt: str, title: str) -> int | None:
    PROMPTS.append(("int", (prompt, title)))
    return _answer("int")


def get_text_line_input(prompt: str, title: str) -> str | None:
    PROMPTS.append(("text", (prompt, title)))
    return _answer("text")


def get_choice_input(prompt: str, title: str, choices: list[str]) -> int | None:
    PROMPTS.append(("choice", (prompt, title, tuple(choices))))
    return _answer("choice")


interaction = types.ModuleType("binaryninja.interaction")
for _func in (
    show_plain_text_report,
    show_markdown_report,
    show_message_box,
    get_save_filename_input,
    get_open_filename_input,
    get_int_input,
    get_text_line_input,
    get_choice_input,
):
    setattr(interaction, _func.__name__, _func)
sys.modules["binaryninja.interaction"] = interaction

# --------------------------------------------------------------------------
# Symbols, tags, segments, sections, functions
# --------------------------------------------------------------------------


class Symbol:
    def __init__(
        self,
        sym_type: SymbolType | str,
        addr: int,
        short_name: str,
        full_name: str | None = None,
        raw_name: str | None = None,
    ) -> None:
        self.type = SymbolType[sym_type] if isinstance(sym_type, str) else SymbolType(sym_type)
        self.address = addr
        self.short_name = short_name
        self.full_name = full_name if full_name is not None else short_name
        self.raw_name = raw_name if raw_name is not None else self.full_name

    @property
    def name(self) -> str:
        return self.full_name

    def __repr__(self) -> str:
        return f"<{self.type.name}: {self.full_name!r} @ {self.address:#x}>"


class TagType:
    def __init__(self, name: str, icon: str) -> None:
        self.name = name
        self.icon = icon

    def __repr__(self) -> str:
        return f"<tag type {self.name!r} {self.icon!r}>"


class Tag:
    def __init__(self, tag_type: TagType, data: str) -> None:
        self.type = tag_type
        self.data = data

    def __repr__(self) -> str:
        return f"<tag {self.type.name!r}: {self.data!r}>"


class FakeSegment:
    def __init__(
        self,
        start: int,
        length: int,
        data_offset: int = 0,
        data_length: int | None = None,
        flags: int = SegmentFlag.SegmentReadable | SegmentFlag.SegmentContainsData,
    ) -> None:
        self._start = start
        self._length = length
        self._data_offset = data_offset
        self._data_length = length if data_length is None else data_length
        self._flags = int(flags)

    @property
    def start(self) -> int:
        return self._start

    @property
    def end(self) -> int:
        return self._start + self._length

    @property
    def length(self) -> int:
        return self._length

    @property
    def data_offset(self) -> int:
        return self._data_offset

    @property
    def data_length(self) -> int:
        return self._data_length

    @property
    def data_end(self) -> int:
        return self._data_offset + self._data_length

    @property
    def readable(self) -> bool:
        return bool(self._flags & SegmentFlag.SegmentReadable)

    @property
    def writable(self) -> bool:
        return bool(self._flags & SegmentFlag.SegmentWritable)

    @property
    def executable(self) -> bool:
        return bool(self._flags & SegmentFlag.SegmentExecutable)

    def __contains__(self, addr: int) -> bool:
        return self.start <= addr < self.end

    def __repr__(self) -> str:
        return f"<segment {self.start:#x}-{self.end:#x}>"


class FakeSection:
    def __init__(
        self, name: str, start: int, length: int, semantics: SectionSemantics = SectionSemantics.DefaultSectionSemantics
    ) -> None:
        self.name = name
        self.start = start
        self.length = length
        self.semantics = semantics
        self.type = ""

    @property
    def end(self) -> int:
        return self.start + self.length


class FakeFunction:
    def __init__(self, view: FakeBinaryView, start: int, name: str, total_bytes: int = 16) -> None:
        self.view = view
        self.start = start
        self.total_bytes = total_bytes
        self.symbol = Symbol(SymbolType.FunctionSymbol, start, name)
        #: ``instruction address -> [(value, is_pointer)]`` for ``get_constants_referenced_by``.
        self.constants: dict[int, list[tuple[int, bool]]] = {}

    @property
    def instructions(self) -> Iterator[tuple[list[Any], int]]:
        for address in sorted(self.constants) or [self.start]:
            yield [], address

    def get_constants_referenced_by(self, addr: int, arch: Any = None) -> list[Any]:
        return [types.SimpleNamespace(value=value, size=4, pointer=pointer, intermediate=False)
                for value, pointer in self.constants.get(addr, [])]


class ReferenceSource:
    def __init__(self, function: FakeFunction | None, address: int) -> None:
        self.function = function
        self.address = address

    @property
    def name(self) -> str:
        return self.symbol.full_name


_SESSIONS = [0]


class FileMetadata:
    def __init__(self, filename: str, raw: FakeBinaryView | None = None) -> None:
        self.filename = filename
        self._raw = raw
        _SESSIONS[0] += 1
        self.session_id = _SESSIONS[0]

    @property
    def raw(self) -> FakeBinaryView | None:
        return self._raw


_METADATA_TYPES = (str, int, float, bool, bytes, list, dict)


class FakeBinaryView:
    """A flat, bytearray-backed view whose first byte lives at address ``start``.

    ``segments`` (FakeSegment objects) describe mapped address ranges and
    their file offsets; ``raw`` is the view of the raw file, returned by
    ``file.raw`` and ``parent_view``.
    """

    def __init__(
        self,
        data: bytes = b"",
        *,
        start: int = 0x400000,
        filename: str = "/samples/fake.bin",
        segments: list[FakeSegment] | None = None,
        sections: list[FakeSection] | None = None,
        raw: FakeBinaryView | None = None,
        functions: list[tuple[int, str]] | None = None,
        view_type: str = "ELF",
        arch: str | None = "x86_64",
    ) -> None:
        self.data = bytearray(data)
        self.start = start
        self.view_type = view_type
        self.arch = types.SimpleNamespace(name=arch) if arch is not None else None
        self.code_refs: dict[int, list[int]] = {}
        #: ``address -> addresses its code references`` for ``get_code_refs_from``.
        self.refs_from: dict[int, list[int]] = {}
        self.refs_from_calls: list[tuple[int, Any, int | None]] = []
        self.address_size = 8
        self.endianness = Endianness.LittleEndian
        self.reports: list[tuple[str, str, str]] = []
        self.file = FileMetadata(filename, raw)
        self.parent_view = raw
        self._segments = list(segments or [])
        self._sections = {section.name: section for section in sections or []}
        self._functions = [FakeFunction(self, addr, name) for addr, name in functions or []]
        self._symbols: dict[str, list[Symbol]] = {}
        for function in self._functions:
            self.define_user_symbol(function.symbol)
        self.metadata: dict[str, Any] = {}
        self.metadata_persistent: dict[str, bool] = {}
        self.comments: dict[int, str] = {}
        self._tag_types: dict[str, TagType] = {}
        self.tags: list[tuple[int, Tag, bool]] = []
        self.read_calls: list[tuple[int, int]] = []
        self.transactions = 0
        self.reverted = 0

    # ----------------------------------------------------------- memory
    @property
    def end(self) -> int:
        return self.start + len(self.data)

    @property
    def length(self) -> int:
        return len(self.data)

    def __len__(self) -> int:
        return len(self.data)

    def read(self, addr: int, length: int) -> bytes:
        self.read_calls.append((addr, length))
        if length <= 0 or addr < self.start or addr >= self.end:
            return b""
        offset = addr - self.start
        return bytes(self.data[offset : offset + length])

    def write(self, addr: int, data: bytes, except_on_relocation: bool = True) -> int:
        offset = addr - self.start
        if offset < 0 or offset > len(self.data):
            return 0
        self.data[offset : offset + len(data)] = data
        return len(data)

    def is_valid_offset(self, addr: int) -> bool:
        if self._segments:
            return any(addr in segment for segment in self._segments)
        return self.start <= addr < self.end

    def get_address_for_data_offset(self, offset: int) -> int | None:
        for segment in self._segments:
            if segment.data_offset <= offset < segment.data_offset + segment.data_length:
                return segment.start + offset - segment.data_offset
        return None

    # ----------------------------------------------------------- layout
    @property
    def segments(self) -> list[FakeSegment]:
        return list(self._segments)

    @property
    def sections(self) -> dict[str, FakeSection]:
        return dict(self._sections)

    def get_segment_at(self, addr: int) -> FakeSegment | None:
        return next((segment for segment in self._segments if addr in segment), None)

    def get_sections_at(self, addr: int) -> list[FakeSection]:
        return [section for section in self._sections.values() if section.start <= addr < section.end]

    @property
    def functions(self) -> list[FakeFunction]:
        return list(self._functions)

    def get_function_at(self, addr: int) -> FakeFunction | None:
        return next((function for function in self._functions if function.start == addr), None)

    @property
    def symbols(self) -> dict[str, list[Symbol]]:
        return {name: list(items) for name, items in self._symbols.items()}

    def get_symbol_at(self, addr: int) -> Symbol | None:
        for items in self._symbols.values():
            for symbol in items:
                if symbol.address == addr:
                    return symbol
        return None

    def define_user_symbol(self, sym: Symbol) -> None:
        self._symbols.setdefault(sym.full_name, []).append(sym)

    def get_symbols(self, start: int | None = None, length: int | None = None, namespace: Any = None) -> list[Symbol]:
        return [symbol for items in self._symbols.values() for symbol in items]

    def get_code_refs(self, addr: int, length: int | None = None, max_items: int | None = None) -> Iterator[Any]:
        for source in self.code_refs.get(addr, []):
            yield ReferenceSource(self.get_function_at(source) or FakeFunction(self, source, f"sub_{source:x}"), source)

    def get_code_refs_from(
        self, addr: int, func: FakeFunction | None = None, arch: Any = None, length: int | None = None
    ) -> list[int]:
        self.refs_from_calls.append((addr, func, length))
        end = addr + (length or 1)
        return [ref for source, refs in sorted(self.refs_from.items()) if addr <= source < end for ref in refs]

    def show_markdown_report(self, title: str, contents: str, plaintext: str = "") -> None:
        self.reports.append((title, contents, plaintext))
        REPORTS.append((title, contents, plaintext))

    # ----------------------------------------------------------- metadata
    def store_metadata(
        self,
        key: str,
        md: Any,
        flags: Any = MetadataStoreFlag.MetadataStorePersistent | MetadataStoreFlag.MetadataStoreMarksAnalysisChanged,
        isAuto: bool | None = None,
    ) -> None:
        if not isinstance(md, _METADATA_TYPES):
            raise ValueError(f"{type(md).__name__} cannot be stored as metadata")
        if isAuto is not None:
            flags = isAuto
        if isinstance(flags, bool):
            persistent = not flags
        else:
            persistent = bool(int(flags) & MetadataStoreFlag.MetadataStorePersistent)
        self.metadata[key] = copy.deepcopy(md)
        self.metadata_persistent[key] = persistent

    def query_metadata(self, key: str) -> Any:
        if key not in self.metadata:
            raise KeyError(key)
        return copy.deepcopy(self.metadata[key])

    def get_metadata(self, key: str, default: Any = None) -> Any:
        return copy.deepcopy(self.metadata[key]) if key in self.metadata else default

    def remove_metadata(self, key: str) -> None:
        self.metadata.pop(key, None)
        self.metadata_persistent.pop(key, None)

    # ----------------------------------------------------------- comments
    def get_comment_at(self, addr: int) -> str:
        return self.comments.get(addr, "")

    def set_comment_at(self, addr: int, comment: str) -> None:
        if comment:
            self.comments[addr] = comment
        else:
            self.comments.pop(addr, None)

    # ----------------------------------------------------------- tags
    def create_tag_type(self, name: str, icon: str) -> TagType:
        tag_type = TagType(name, icon)
        self._tag_types[name] = tag_type
        return tag_type

    def get_tag_type(self, name: str) -> TagType | None:
        return self._tag_types.get(name)

    @property
    def tag_types(self) -> dict[str, TagType]:
        return dict(self._tag_types)

    def add_tag(self, addr: int, tag_type_name: str, data: str, user: bool = True) -> None:
        tag_type = self.get_tag_type(tag_type_name)
        if tag_type is None:  # the real API silently ignores unknown tag types
            return
        self.tags.append((addr, Tag(tag_type, data), user))

    def get_tags_at(self, addr: int, auto: bool | None = None) -> list[Tag]:
        return [tag for address, tag, _user in self.tags if address == addr]

    def get_tags(self, auto: bool | None = None) -> list[tuple[int, Tag]]:
        # auto=None: every data tag; True: only auto tags; False: only user tags (as the real API).
        return [(address, tag) for address, tag, user in self.tags if auto is None or user is not auto]

    def tags_for_data_by_type(self, tag_type: TagType) -> list[tuple[int, Tag]]:
        return [(address, tag) for address, tag, _user in self.tags if tag.type is tag_type]

    def remove_user_data_tag(self, addr: int, tag: Tag) -> None:
        self.tags = [entry for entry in self.tags if not (entry[0] == addr and entry[1] is tag)]

    # ----------------------------------------------------------- undo
    @contextmanager
    def undoable_transaction(self) -> Iterator[None]:
        saved = (dict(self.comments), list(self.tags), copy.deepcopy(self.metadata), dict(self._tag_types))
        try:
            yield
        except BaseException:
            self.comments, self.tags, self.metadata, self._tag_types = saved
            self.reverted += 1
            raise
        self.transactions += 1


BinaryView = FakeBinaryView

# --------------------------------------------------------------------------
# Test helpers
# --------------------------------------------------------------------------


def reset_fake_state() -> None:
    """Forget registrations, settings, logs, reports and scripted answers."""
    PluginCommand.registered.clear()
    Settings.groups.clear()
    Settings.schema.clear()
    Settings.values.clear()
    Settings.aliases.clear()
    LOG.clear()
    REPORTS.clear()
    MESSAGES.clear()
    MESSAGE_DETAILS.clear()
    PROMPTS.clear()
    for queue in ANSWERS.values():
        queue.clear()
