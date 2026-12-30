from pathlib import Path

from reports.report_generator import generate_html_report


def test_saved_report_preserves_international_text(tmp_path):
    target = "https://example.invalid/පරීක්ෂණ"
    scan_time = "2026-12-29 18:00 தமிழ்"
    reason = "පරීක්ෂණ ප්‍රතිඵල සාර්ථකයි"
    payload = "தமிழ் சோதனை உள்ளடக்கம்"
    recommendation = "Café: vérifier les paramètres de sécurité."

    output = generate_html_report(
        {
            "target": target,
            "scan_time": scan_time,
            "duration_seconds": 1.2,
            "crawled_urls": [],
            "forms_found": [],
            "findings": [
                {
                    "risk": "High",
                    "type": "International text check",
                    "url": target,
                    "reason": reason,
                    "payload": payload,
                    "recommendation": recommendation,
                }
            ],
        },
        str(tmp_path / "international-report"),
    )

    saved_html = Path(output).read_text(encoding="utf-8")
    assert '<meta charset="UTF-8"' in saved_html
    for expected in (target, scan_time, reason, payload, recommendation):
        assert expected in saved_html, f"saved report lost text: {expected}"

