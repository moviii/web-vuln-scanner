"""The report should remain still when readers request reduced motion."""

from pathlib import Path
import re


ROOT = Path(__file__).resolve().parents[1]


def test_reduced_motion_disables_pulse_transitions_and_card_movement():
    template = (ROOT / "reports" / "template.html").read_text(encoding="utf-8")
    match = re.search(
        r"@media\s*\(prefers-reduced-motion:\s*reduce\)\s*\{(?P<rules>.*?)\n    \}",
        template,
        flags=re.DOTALL,
    )

    assert match is not None
    rules = match.group("rules")
    assert ".header-badge .dot" in rules
    assert "animation: none" in rules
    assert ".stat-card, .finding-card, .url-item" in rules
    assert "transition: none" in rules
    assert "transform: none" in rules
    assert "box-shadow: none" in rules
