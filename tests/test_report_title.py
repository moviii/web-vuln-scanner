from reports.report_generator import generate_html_report


def test_browser_title_does_not_expose_target_details(tmp_path):
    target = "https://example.invalid/private/path?token=fictional-secret"
    output = generate_html_report(
        {
            "target": target,
            "duration_seconds": 1.2,
            "crawled_urls": [],
            "forms_found": [],
            "findings": [],
        },
        str(tmp_path / "report"),
    )

    html = open(output, encoding="utf-8").read()
    title = html.split("<title>", 1)[1].split("</title>", 1)[0]
    assert title == "Security Scan Report"
    assert target in html
    assert "fictional-secret" not in title
