"""Remove names before a report is shared.

Event logs carry the computer name, the account that started a restart, and
file paths under the user's profile folder. Reports are meant to be posted on
forums, so these are replaced by placeholders unless ``--no-redact`` is used.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

from .events import Event

_PROFILE = re.compile(r"(?i)(\\users\\)([^\\]+)")
_KEEP_PROFILES = {"public", "default", "all users", "default user"}
_GENERIC_ACCOUNTS = {"system", "local service", "network service", "nt authority", "nt-autorität"}


class Redactor:
    def __init__(self, events: Iterable[Event], enabled: bool = True) -> None:
        self.enabled = enabled
        names: dict[str, str] = {}
        for event in events:
            if event.computer:
                full = event.computer
                names.setdefault(full, "[computer]")
                short = full.split(".")[0]
                if short:
                    names.setdefault(short, "[computer]")
            account = event.get("param7") if event.provider == "User32" else ""
            for part in re.split(r"[\\/@]", account):
                part = part.strip()
                if part and part.lower() not in _GENERIC_ACCOUNTS and len(part) > 1:
                    names.setdefault(part, "[user]")
        # Longest first, so "DESKTOP-1.example.com" goes before "DESKTOP-1".
        self._names = sorted(names.items(), key=lambda kv: -len(kv[0]))

    def __call__(self, text: str) -> str:
        if not self.enabled or not text:
            return text
        text = _PROFILE.sub(
            lambda m: m[0] if m[2].lower() in _KEEP_PROFILES else f"{m[1]}[user]",
            text,
        )
        for name, placeholder in self._names:
            text = re.sub(rf"(?i)(?<![\w-]){re.escape(name)}(?![\w-])", placeholder, text)
        return text
