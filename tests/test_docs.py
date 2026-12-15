from __future__ import annotations

import re
from pathlib import Path

from crashtrail.live import EVENT_IDS

DOCS = Path(__file__).parent.parent / "docs" / "events.md"


def test_every_queried_event_is_documented() -> None:
    table = [line for line in DOCS.read_text(encoding="utf-8").splitlines() if line.startswith("| ")]
    documented = {int(n) for line in table for n in re.findall(r"\b\d+\b", line.split("|")[2])}
    assert set(EVENT_IDS) == documented
