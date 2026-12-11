"""Mask credentials before projecting original telemetry into a review packet."""

import re


SECRET_ARGUMENT = re.compile(
    r"(?i)(?<!\S)((?:--?|/)(?:pw|pass(?:wd|word)?|ftp(?:pass(?:word)?|pw)|token|api[-_]?key)"
    r"(?:\s+|[=:]))(?:\"[^\"\r\n]*(?:\"|$)|'[^'\r\n]*(?:'|$)|[^\s]+)"
)
URI_PASSWORD = re.compile(r"(?i)(\b(?:https?|ftps?|sftp)://[^/@\s:]+:)[^/@\s]+(@)")
AUTHORIZATION = re.compile(
    r"(?i)\b((?:authorization\s*[:=]\s*(?:basic|bearer)|bearer)\s+)[A-Za-z0-9._~+/=-]+"
)
PROVIDER_TOKEN = re.compile(r"(?i)\bsk-[A-Za-z0-9_-]{12,}")
SECRET_ASSIGNMENT = re.compile(
    r"(?i)\b((?:[A-Z0-9]+_)*(?:PASS(?:WORD|WD)?|SECRET|TOKEN|API_?KEY|ACCESS_?KEY)\s*=\s*)"
    r"(?:\"[^\"\r\n]*(?:\"|$)|'[^'\r\n]*(?:'|$)|[^\s&,;]+)"
)


def redact(value):
    value = SECRET_ARGUMENT.sub(r"\1[redacted]", value)
    value = URI_PASSWORD.sub(r"\1[redacted]\2", value)
    value = AUTHORIZATION.sub(r"\1[redacted]", value)
    value = SECRET_ASSIGNMENT.sub(r"\1[redacted]", value)
    return PROVIDER_TOKEN.sub("[redacted]", value)
