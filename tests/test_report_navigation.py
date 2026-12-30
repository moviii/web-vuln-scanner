"""Summary-card links should always land on a rendered report section."""

from html.parser import HTMLParser
from pathlib import Path

from reports.report_generator import generate_html_report


ROOT = Path(__file__).resolve().parents[1]


class NavigationTargets(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = []
        self.cards = []

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if "id" in attributes:
            self.ids.append(attributes["id"])
        if tag == "a" and attributes.get("class", "").startswith("stat-card "):
            self.cards.append((attributes.get("href"), attributes.get("aria-label")))


def render_navigation(tmp_path: Path, findings, crawled_urls):
    result = {
        "target": "https://demo.invalid",
        "scan_time": "2026-01-15 10:30:00",
        "duration_seconds": 0.5,
        "crawled_urls": crawled_urls,
        "forms_found": [],
        "findings": findings,
    }
    html_path = generate_html_report(result, str(tmp_path / "report"))
    html = Path(html_path).read_text(encoding="utf-8")
    parser = NavigationTargets()
    parser.feed(html)
    return html, parser


def assert_all_card_links_have_targets(parser):
    assert len(parser.cards) == 5
    assert len(parser.ids) == len(set(parser.ids))
    targets = {f"#{target}" for target in parser.ids}
    for href, label in parser.cards:
        assert href in targets, f"{label} points to missing target {href}"
        assert label, f"missing accessible name for {href}"


def test_mixed_report_cards_link_to_their_matching_sections(tmp_path):
    findings = [
        {"type": "High example", "risk": "High", "reason": "Fictional."},
        {"type": "Medium example", "risk": "Medium", "reason": "Fictional."},
        {"type": "Low example", "risk": "Low", "reason": "Fictional."},
    ]
    _, parser = render_navigation(
        tmp_path,
        findings,
        ["https://demo.invalid/", "https://demo.invalid/contact"],
    )

    assert_all_card_links_have_targets(parser)
    links = {label: href for href, label in parser.cards}
    assert links["View all findings"] == "#findings"
    assert links["View High Risk findings"] == "#high-risk"
    assert links["View Medium Risk findings"] == "#medium-risk"
    assert links["View Low Risk findings"] == "#low-risk"
    assert links["View discovered endpoints"] == "#discovered-endpoints"


def test_empty_report_zero_count_cards_link_to_existing_findings_anchor(tmp_path):
    _, parser = render_navigation(tmp_path, [], [])

    assert_all_card_links_have_targets(parser)
    links = {label: href for href, label in parser.cards}
    assert links["View all findings"] == "#findings"
    assert links["View High Risk findings"] == "#findings"
    assert links["View Medium Risk findings"] == "#findings"
    assert links["View Low Risk findings"] == "#findings"
    assert links["View discovered endpoints"] == "#discovered-endpoints"
    assert "high-risk" not in parser.ids
    assert "medium-risk" not in parser.ids
    assert "low-risk" not in parser.ids


def test_summary_card_links_have_visible_keyboard_focus_style():
    template = (ROOT / "reports" / "template.html").read_text(encoding="utf-8")

    assert "a.stat-card:focus-visible" in template
    assert "outline: 3px solid var(--accent)" in template
    assert "outline-offset: 3px" in template
