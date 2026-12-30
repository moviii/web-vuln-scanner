"""Exercise the saved HTML report template with small offline fixtures."""

from html.parser import HTMLParser
from pathlib import Path
import re

from reports.report_generator import generate_html_report


class VisibleText(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []

    def handle_data(self, data):
        self.parts.append(data)


def render_report(tmp_path: Path, findings, crawled_urls=None, forms_found=None) -> str:
    result = {
        "target": "https://demo.invalid",
        "scan_time": "2026-01-15 10:30:00",
        "duration_seconds": 1.25,
        "crawled_urls": crawled_urls or [],
        "forms_found": forms_found or [],
        "findings": findings,
    }
    return Path(generate_html_report(result, str(tmp_path / "report"))).read_text(
        encoding="utf-8"
    )


def summary_card_count(html: str, card: str) -> int:
    match = re.search(
        rf'<div class="stat-card {card}">.*?<div class="stat-number">(\d+)</div>',
        html,
        flags=re.DOTALL,
    )
    assert match is not None, f"missing {card} summary card"
    return int(match.group(1))


def visible_text(html: str) -> str:
    parser = VisibleText()
    parser.feed(html)
    return " ".join(" ".join(parser.parts).split())


def test_report_counts_and_severity_groups_match_findings(tmp_path):
    findings = [
        {
            "type": "Synthetic high finding",
            "risk": "High",
            "url": "https://demo.invalid/",
            "reason": "Fictional high example.",
            "recommendation": "Review the example.",
        },
        {
            "type": "Synthetic medium finding",
            "risk": "Medium",
            "url": "https://demo.invalid/",
            "reason": "Fictional medium example.",
        },
        {
            "type": "Synthetic low finding",
            "risk": "Low",
            "url": "https://demo.invalid/contact",
            "reason": "Fictional low example.",
        },
    ]
    html = render_report(
        tmp_path,
        findings,
        crawled_urls=["https://demo.invalid/", "https://demo.invalid/contact"],
        forms_found=[{"action": "https://demo.invalid/contact", "method": "POST"}],
    )

    assert summary_card_count(html, "total") == 3
    assert summary_card_count(html, "high") == 1
    assert summary_card_count(html, "medium") == 1
    assert summary_card_count(html, "low") == 1
    assert summary_card_count(html, "urls") == 2
    assert "High Risk Vulnerabilities" in html
    assert "Medium Risk Vulnerabilities" in html
    assert "Low Risk / Informational" in html
    assert 1 + 1 + 1 == 3


def test_empty_report_shows_zero_counts_without_finding_groups(tmp_path):
    html = render_report(tmp_path, [], crawled_urls=[], forms_found=[])

    assert summary_card_count(html, "total") == 0
    assert summary_card_count(html, "high") == 0
    assert summary_card_count(html, "medium") == 0
    assert summary_card_count(html, "low") == 0
    assert summary_card_count(html, "urls") == 0
    assert 'class="finding-card' not in html
    assert "High Risk Vulnerabilities" not in html
    assert "Medium Risk Vulnerabilities" not in html
    assert "Low Risk / Informational" not in html


def test_optional_recommendation_and_special_text_render_readably(tmp_path):
    html = render_report(
        tmp_path,
        [
            {
                "type": "Cookies & <Sessions>",
                "risk": "Medium",
                "url": "https://demo.invalid/",
                "reason": "The example value <expected> & the response differ.",
            }
        ],
        crawled_urls=["https://demo.invalid/"],
    )

    assert "Cookies &amp; &lt;Sessions&gt;" in html
    assert "&lt;expected&gt; &amp;" in html
    assert 'class="finding-rec"' not in html
    text = visible_text(html)
    assert "Cookies & <Sessions>" in text
    assert "The example value <expected> & the response differ." in text
