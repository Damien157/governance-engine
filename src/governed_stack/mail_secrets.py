"""Outbound-mail secret scan: credentials, payment cards, IBANs.

A governed mail must never carry a live secret or payment data out of the
box. This scan runs inside ``mail_bio_check`` (the one content check shared
by GovernedMail, sealed mail and the sidecar), over subject, body and every
readable attachment, before the bio judge. Any hit is a BLOCK with reasons
``<prefix>:secret:<kind>``; the matched value is never put in a reason or the
audit row.

Kinds:

* credential shapes from ``credential_boundary.VALUE_SHAPES`` (AWS access
  keys, GitHub / Slack / Google tokens, PEM private keys, JWTs, bearer
  tokens, URLs with a password, OAuth JSON secrets, ...);
* ``payment_card``: 13 to 19 digits, optionally grouped by single spaces or
  hyphens, that pass the Luhn checksum;
* ``iban``: a country code, two check digits and 11 to 30 alphanumerics,
  optionally grouped by spaces, that pass the ISO 13616 mod-97 check.

The checksums keep ordinary numbers (order ids, phone numbers, dates) from
tripping it. A test card number such as 4111 1111 1111 1111 is still
blocked: it is indistinguishable from a real one in a mail.
"""
from __future__ import annotations

import re
from typing import Iterable, List

from .credential_boundary import VALUE_SHAPES

_CARD_RE = re.compile(r"(?<![\d-])\d(?:[ -]?\d){12,18}(?![\d-])")
_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]){11,30}\b")


def _luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = ord(ch) - 48
        if i % 2:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _has_card(text: str) -> bool:
    for m in _CARD_RE.finditer(text):
        raw = m.group(0)
        if "  " in raw or "--" in raw:
            continue
        digits = re.sub(r"[ -]", "", raw)
        if 13 <= len(digits) <= 19 and len(set(digits)) > 1 and _luhn_ok(digits):
            return True
    return False


def _iban_ok(candidate: str) -> bool:
    s = candidate.replace(" ", "")
    if not 15 <= len(s) <= 34:
        return False
    moved = s[4:] + s[:4]
    try:
        num = int("".join(str(int(c, 36)) for c in moved))
    except ValueError:
        return False
    return num % 97 == 1


def _has_iban(text: str) -> bool:
    # A match can run on into the next word ("... 78 today"), so try every
    # length from 15 to 34 characters from the start of each match.
    for m in _IBAN_RE.finditer(text.upper()):
        compact = m.group(0).replace(" ", "")
        if any(_iban_ok(compact[:n]) for n in range(15, min(len(compact), 34) + 1)):
            return True
    return False


def scan_secrets(texts: Iterable[str]) -> List[str]:
    """Sorted kinds found in any of ``texts`` (empty list = none). Never
    returns the matched values. Non-strings are skipped by the caller's
    attachment reader; here they are ignored."""
    kinds = set()
    for text in texts:
        if not isinstance(text, str) or not text:
            continue
        for name, pat in VALUE_SHAPES:
            if pat.search(text):
                kinds.add(name)
        if _has_card(text):
            kinds.add("payment_card")
        if _has_iban(text):
            kinds.add("iban")
    return sorted(kinds)
