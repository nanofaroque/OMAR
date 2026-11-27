"""Redact supported sensitive patterns in request bodies and query values."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Iterable
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit


def _mask_keep_last4(label: str, match: str) -> str:
    digits = re.sub(r"\D", "", match)
    tail = digits[-4:] if len(digits) >= 4 else ""
    return f"[REDACTED:{label}:{tail}]" if tail else f"[REDACTED:{label}]"


def _mask_email(label: str, match: str) -> str:
    _, _, domain = match.partition("@")
    return f"[REDACTED:{label}@{domain}]" if domain else f"[REDACTED:{label}]"


def _mask_plain(label: str, match: str) -> str:
    return f"[REDACTED:{label}]"


@dataclass(frozen=True)
class Detector:
    label: str
    pattern: re.Pattern[str]
    # Non-redactable matches stay unchanged and reserve their spans so
    # lower-priority detectors cannot partially mask them.
    redactable: bool
    mask: Callable[[str, str], str] = _mask_plain
    validator: Callable[[str], bool] | None = None

    def finditer(self, text: str) -> Iterable[re.Match[str]]:
        for match in self.pattern.finditer(text):
            if self.validator is None or self.validator(match.group(0)):
                yield match


def _luhn_ok(candidate: str) -> bool:
    digits = [int(ch) for ch in re.sub(r"\D", "", candidate)]
    if not 13 <= len(digits) <= 19:
        return False
    checksum = 0
    for index, digit in enumerate(reversed(digits)):
        if index % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


DETECTORS: tuple[Detector, ...] = (
    Detector(
        label="secret.private_key",
        pattern=re.compile(
            r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"
            r".*?-----END (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----",
            re.DOTALL,
        ),
        redactable=False,
    ),
    Detector(
        label="secret.aws_access_key",
        pattern=re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        redactable=False,
    ),
    Detector(
        label="secret.bearer_token",
        pattern=re.compile(
            # Matches JSON ("api_key": "..."), form (api_key=...) and header styles.
            r"\b(?:api[-_]?key|secret|token|password|passwd|credential)\b"
            r"[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9._\-/+]{12,})[\"']?",
            re.IGNORECASE,
        ),
        redactable=False,
    ),
    Detector(
        label="classified.marker",
        pattern=re.compile(
            r"\b(?:TOP\s?SECRET|CONFIDENTIAL//[A-Z]+|SECRET//[A-Z]+|NOFORN|EYES\s?ONLY)\b",
            re.IGNORECASE,
        ),
        redactable=False,
    ),
    Detector(
        label="pii.ssn",
        pattern=re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"),
        redactable=True,
        mask=_mask_keep_last4,
    ),
    Detector(
        label="pii.credit_card",
        pattern=re.compile(r"\b(?:\d[ -]?){12,18}\d\b"),
        redactable=True,
        mask=_mask_keep_last4,
        validator=_luhn_ok,
    ),
    Detector(
        label="pii.phone",
        pattern=re.compile(r"(?<![\d-])(?:\+1[ -]?)?\(?\d{3}\)?[ -]\d{3}[ -]\d{4}(?![\d-])"),
        redactable=True,
        mask=_mask_keep_last4,
    ),
    Detector(
        label="pii.email",
        pattern=re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
        redactable=True,
        mask=_mask_email,
    ),
    Detector(
        label="internal.private_ip",
        pattern=re.compile(r"\b(?:10|192\.168|172\.(?:1[6-9]|2\d|3[01]))(?:\.\d{1,3}){2,3}\b"),
        redactable=True,
    ),
)


REDACTION_MARKER = re.compile(r"\[REDACTED:[^\[\]]*\]")


@dataclass
class ScanResult:
    redacted: str
    redaction_count: int


def scan(payload: str) -> ScanResult:
    """Build a redacted copy, preserving detector priority for overlaps."""
    # (start, end, replacement) for every redactable hit, applied right-to-left.
    edits: list[tuple[int, int, str]] = []
    # Existing markers are already redacted. Reserving them makes scanning
    # idempotent: "[REDACTED:pii.email@corp.com]" would otherwise match as an email.
    claimed: list[tuple[int, int]] = [m.span() for m in REDACTION_MARKER.finditer(payload)]

    for detector in DETECTORS:
        for match in detector.finditer(payload):
            start, end = match.span()
            # Earlier (higher-priority) detectors win overlapping regions.
            if any(start < c_end and c_start < end for c_start, c_end in claimed):
                continue
            claimed.append((start, end))
            if detector.redactable:
                edits.append((start, end, detector.mask(detector.label, match.group(0))))

    redacted = payload
    for start, end, replacement in sorted(edits, key=lambda e: e[0], reverse=True):
        redacted = redacted[:start] + replacement + redacted[end:]

    return ScanResult(redacted, len(edits))


def redact_path(path: str) -> tuple[str, int]:
    """Redact sensitive values in a request target's query string.

    Sensitive data in the URL cannot be fixed by a body mutation, so the
    ``:path`` pseudo-header has to be rewritten separately.
    """
    parts = urlsplit(path)
    if not parts.query:
        return path, 0

    redacted_pairs: list[tuple[str, str]] = []
    total = 0
    for key, value in parse_qsl(parts.query, keep_blank_values=True):
        result = scan(value)
        if result.redaction_count:
            total += result.redaction_count
            value = result.redacted
        redacted_pairs.append((key, value))

    if not total:
        return path, 0
    return urlunsplit(("", "", parts.path, urlencode(redacted_pairs), parts.fragment)), total
