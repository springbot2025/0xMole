"""Read native Zeek text tables without changing physical line numbering."""

import re


HEX = re.compile(r"\\x([0-9a-fA-F]{2})")
BYTE_RUN = re.compile(r"(?:\\x[0-9a-fA-F]{2})+")
INTEGER = re.compile(r"-?[0-9]{1,20}")
NAME = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,95}")
COLLECTION = re.compile(r"(?:set|vector)\[([a-z_]+)\]")


def native_record(record):
    return "ts" in record and any(k in record for k in (
        "uid", "uids", "fuid", "id", "fingerprint", "id.orig_h", "id.resp_h",
    ))


def unescape(value):
    if "\\x" not in value:
        return value

    def decode(match):
        try:
            return bytes.fromhex(match[0].replace("\\x", "")).decode("utf-8")
        except UnicodeDecodeError:
            return match[0]
    return BYTE_RUN.sub(decode, value)


class ZeekTable:
    def __init__(self, stream):
        self.stream = stream
        self.reset()

    def reset(self):
        self.sep = ""
        self.field_sep = ","
        self.empty = "(empty)"
        self.unset = "-"
        self.path = ""
        self.names = ()
        self.types = ()

    def read(self, line):
        if line.startswith("#"):
            if line.startswith("#separator "):
                self.reset()
                match = HEX.fullmatch(line[len("#separator "):])
                if match:
                    char = chr(int(match[1], 16))
                    if char not in ("\x00", "\r", "\n", "#"):
                        self.sep = char
            elif self.sep:
                key, found, data = line.partition(self.sep)
                if key == "#close":
                    self.reset()
                elif found:
                    if key == "#path":
                        self.path = data
                    elif key == "#set_separator":
                        self.field_sep = unescape(data)
                    elif key == "#empty_field":
                        self.empty = data
                    elif key == "#unset_field":
                        self.unset = data
                    elif key == "#fields":
                        self.types = ()
                        names = data.split(self.sep, 256)
                        self.names = tuple(names) if (len(names) <= 256 and len(set(names)) == len(names)
                                and all(NAME.fullmatch(n) for n in names) and "ts" in names) else ()
                    elif key == "#types":
                        self.types = tuple(data.split(self.sep, 256))
                        if len(self.types) == len(self.names) and self.names and self.types[self.names.index("ts")] != "time":
                            self.types = ()
            return None
        if (not self.sep or self.path != self.stream or not self.names or not self.field_sep
                or len(self.names) != len(self.types)):
            return None
        parts = line.split(self.sep, len(self.names))
        if len(parts) != len(self.names):
            return None
        row = {}
        for name, tag, value in zip(self.names, self.types, parts):
            if value == self.unset:
                continue
            if value == self.empty:
                row[name] = [] if tag.startswith(("set[", "vector[")) else ""
            elif tag.startswith(("set[", "vector[")) and COLLECTION.fullmatch(tag):
                row[name] = [unescape(item) for item in value.split(self.field_sep)]
            elif tag in ("count", "int", "port") and INTEGER.fullmatch(value):
                row[name] = int(value)
            elif tag == "bool" and value in ("T", "F"):
                row[name] = value == "T"
            else:
                row[name] = unescape(value)
        return row
