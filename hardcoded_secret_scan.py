"""Add-on static scan for hardcoded values in APK and APK bundle contents.

This module is intentionally independent of the main analyzer so it can sweep
every APK member in APKM/APKS/ZIP containers without changing existing checks.
"""

from __future__ import annotations

import io
import math
import os
import re
import zipfile
from collections import Counter


_FORMAT_PATTERNS = (
    ("AWS access key ID", rb"\bAKIA[0-9A-Z]{16}\b", "high"),
    ("Google API key", rb"\bAIza[0-9A-Za-z_-]{35}\b", "medium"),
    ("GitHub token", rb"\b(?:gh[pousr]_[0-9A-Za-z]{20,}|github_pat_[0-9A-Za-z_]{22,})\b", "high"),
    ("GitLab token", rb"\bglpat-[0-9A-Za-z_-]{20,}\b", "high"),
    ("Slack token", rb"\bxox[baprs]-[0-9A-Za-z-]{10,}\b", "high"),
    ("Stripe key", rb"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{20,}\b", "high"),
    ("SendGrid key", rb"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b", "high"),
    ("Twilio key", rb"\bSK[0-9a-fA-F]{32}\b", "high"),
    ("Mailgun key", rb"\bkey-[0-9a-fA-F]{32}\b", "high"),
    ("Discord bot token", rb"\b[MN][A-Za-z0-9_-]{23,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{20,}\b", "high"),
    ("Telegram bot token", rb"\b[0-9]{6,12}:AA[A-Za-z0-9_-]{30,}\b", "high"),
    ("JWT-like token", rb"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b", "medium"),
)
_FORMAT_REGEXES = [(label, re.compile(pattern), severity) for label, pattern, severity in _FORMAT_PATTERNS]
_PEM_RE = re.compile(
    rb"-----BEGIN (?P<kind>(?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY)-----"
    rb"\s*[A-Za-z0-9+/=\r\n]{64,}\s*-----END (?P=kind)-----"
)
_CONFIG_REGEXES = (
    # Some compiled Android resource tables place a short symbol directly
    # before the numeric client ID, so a word boundary misses valid values.
    ("Google OAuth client ID", re.compile(rb"(?<![0-9])[0-9]{10,}-[A-Za-z0-9_-]{20,}\.apps\.googleusercontent\.com\b", re.I)),
    ("Firebase app ID", re.compile(rb"\b[0-9]{1,3}:[0-9]{6,}:android:[0-9a-f]{8,}\b", re.I)),
    ("Firebase Realtime Database URL", re.compile(rb"https?://[A-Za-z0-9-]+\.(?:firebaseio\.com|firebasedatabase\.app)", re.I)),
)
_ASSIGNMENT_RE = re.compile(
    rb"(?i)(?<![A-Za-z0-9_])(?P<key>api[_-]?key|client[_-]?secret|clientsecret|"
    rb"secret[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|"
    rb"password|passwd|credential|private[_-]?key)(?![A-Za-z0-9_])"
    rb"[\"']?\s*[:=]\s*[\"']?(?P<value>[^\x00-\x20\x7f\"'`,;}]{8,256})"
)
_TEXT_CONFIG_EXTENSIONS = {
    ".cfg", ".conf", ".env", ".ini", ".json", ".properties", ".plist",
    ".toml", ".txt", ".xml", ".yaml", ".yml",
}
_OPAQUE_RE = re.compile(rb"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/=_-]{24,512}(?![A-Za-z0-9+/=_-])")
_DEX_CLASS_PATH_RE = re.compile(
    rb"^[A-Za-z_$]{0,3}L(?:[A-Za-z_$][A-Za-z0-9_$]*/){2,}[A-Za-z_$][A-Za-z0-9_$]*$"
)
_PLACEHOLDERS = (
    "changeme", "change_me", "example", "sample", "placeholder", "your_",
    "your-", "insert_", "replace_", "notasecret", "undefined", "null",
)
_MIN_CONFIDENCE = 4.25
_KNOWN_SECRET_TYPES = {
    "aws access key id", "google api key", "github token",
    "github fine-grained token", "gitlab token", "slack token",
    "stripe secret/restricted key", "stripe key", "sendgrid api key",
    "sendgrid key", "twilio api key", "twilio key", "mailgun api key",
    "mailgun key", "discord bot token", "telegram bot token",
    "jwt", "jwt-like token", "embedded private key (pem)",
}
_SECRET_FIELD_TYPES = {
    "credential-like key/value", "generic hardcoded credential",
    "hardcoded authentication value",
}


def is_hardcoded_secret(record: dict) -> bool:
    """Keep only known credential formats or high-confidence named secrets."""
    kind = str(record.get("type") or "").strip().lower()
    if kind in _KNOWN_SECRET_TYPES:
        return True
    return (
        kind in _SECRET_FIELD_TYPES
        and str(record.get("confidence") or "").lower() in {"high", "confirmed"}
        and len(str(record.get("value") or "")) >= 12
        and bool(str(record.get("key") or "").strip())
    )


def _entropy(value: bytes) -> float:
    if not value:
        return 0.0
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in Counter(value).values())


def _add(found: dict, label: str, severity: str, confidence: str, source: str,
         value: bytes, offset: int, detail: str, key_name: str = "") -> None:
    decoded = value.decode("utf-8", errors="replace").strip("\x00\r\n\t ")
    lowered = decoded.lower()
    if not decoded or lowered in _PLACEHOLDERS or lowered.startswith(_PLACEHOLDERS):
        return
    key = (label, decoded)
    occurrence = {"source": source, "offset": int(offset)}
    if key in found:
        occurrences = found[key]["evidence"].setdefault("occurrences", [])
        if occurrence not in occurrences:
            occurrences.append(occurrence)
        return
    found[key] = {
        "type": label,
        "severity": severity,
        "confidence": confidence,
        "source": source,
        "key": key_name,
        "value": decoded,
        "detail": detail,
        "score": 0,
        "evidence": {"source": source, "offset": int(offset), "value": decoded},
    }


def _scan_bytes(data: bytes, source: str, found: dict, include_opaque: bool = False,
                allow_assignments: bool = False) -> None:
    for label, regex, severity in _FORMAT_REGEXES:
        for match in regex.finditer(data):
            _add(found, label, severity, "high" if severity == "high" else "medium",
                 source, match.group(0), match.start(), "Known credential-shaped value found in APK contents.")

    for match in _PEM_RE.finditer(data):
        _add(found, "Embedded private key (PEM)", "high", "high", source,
             match.group(0), match.start(), "Complete private-key PEM block found in APK contents.")

    for label, regex in _CONFIG_REGEXES:
        for match in regex.finditer(data):
            _add(found, label, "info", "high", source, match.group(0), match.start(),
                 "App configuration identifier or endpoint; presence alone does not prove access to protected data.")

    if allow_assignments:
        for match in _ASSIGNMENT_RE.finditer(data):
            value = match.group("value").rstrip(b".])}")
            if len(value) < 8:
                continue
            key_name = match.group("key").decode("ascii", errors="ignore")
            confidence = "high" if len(value) >= 16 else "medium"
            _add(found, "Credential-like key/value", "high" if confidence == "high" else "medium",
                 confidence, source, value, match.start("value"),
                 "Value assigned to an explicit credential-related field name; validate whether it is live.",
                 key_name=key_name)

    if include_opaque:
        for match in _OPAQUE_RE.finditer(data):
            value = match.group(0).rstrip(b"=")
            if len(value) < 24 or _entropy(value) < _MIN_CONFIDENCE:
                continue
            # DEX class/type symbols can look random but are package paths,
            # not secret material (for example FLorg/vendor/Module/Boundary).
            if _DEX_CLASS_PATH_RE.fullmatch(value):
                continue
            _add(found, "Opaque high-entropy DEX value (review candidate)", "low", "low", source,
                 value, match.start(), "Unclassified high-entropy DEX literal; it may be a credential or ordinary app data.")


def scan_hardcoded_secrets(path: str, display_name: str = "") -> dict:
    """Scan a file and every embedded APK member; return credentials and APK count."""
    found = {}
    apk_count = 0
    root_label = display_name or os.path.basename(path)

    def scan_archive(blob: bytes, archive_label: str, depth: int = 0) -> None:
        nonlocal apk_count
        if depth > 4:
            return
        try:
            archive = zipfile.ZipFile(io.BytesIO(blob), "r")
        except (zipfile.BadZipFile, OSError):
            if depth == 0:
                apk_count += 1
                _scan_bytes(blob, archive_label, found)
            return

        with archive:
            members = [member for member in archive.infolist() if not member.is_dir()]
            nested_apks = [member for member in members if member.filename.lower().endswith(".apk")]
            if nested_apks:
                for member in members:
                    if member in nested_apks:
                        continue
                    try:
                        content = archive.read(member)
                    except (OSError, RuntimeError, zipfile.BadZipFile):
                        continue
                    _scan_bytes(
                        content, f"{archive_label} → {member.filename}", found,
                        allow_assignments=os.path.splitext(member.filename)[1].lower() in _TEXT_CONFIG_EXTENSIONS,
                    )
                for member in nested_apks:
                    child_label = f"{archive_label} → {os.path.basename(member.filename)}"
                    try:
                        child = archive.read(member)
                    except (OSError, RuntimeError, zipfile.BadZipFile):
                        continue
                    scan_archive(child, child_label, depth + 1)
                return

            apk_count += 1
            for member in members:
                try:
                    content = archive.read(member)
                except (OSError, RuntimeError, zipfile.BadZipFile):
                    continue
                source = f"{archive_label} → {member.filename}"
                # Opaque entropy guesses are intentionally excluded from the
                # UI. Scan DEX for known formats and named credential fields only.
                _scan_bytes(
                    content, source, found,
                    allow_assignments=os.path.splitext(member.filename)[1].lower() in _TEXT_CONFIG_EXTENSIONS,
                )
                if member.filename.lower() == "resources.arsc":
                    for encoding in ("utf-16le", "utf-16be"):
                        _scan_bytes(content.decode(encoding, errors="ignore").encode("utf-8"), source, found)

    try:
        with open(path, "rb") as handle:
            scan_archive(handle.read(), root_label)
    except OSError:
        return {"credentials": [], "apk_count": 0}

    credentials = sorted(found.values(), key=lambda item: (item["severity"], item["type"], item["source"]))
    return {"credentials": credentials, "apk_count": apk_count}
