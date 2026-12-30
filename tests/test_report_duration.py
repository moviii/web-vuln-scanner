from reports.report_generator import format_duration, generate_html_report


def test_short_durations_keep_one_decimal_place():
    assert format_duration(0) == "0.0s"
    assert format_duration(12.34) == "12.3s"


def test_minute_durations_show_minutes_and_seconds():
    assert format_duration(60) == "1m 0s"
    assert format_duration(125.4) == "2m 5s"


def test_rounds_before_splitting_units():
    assert format_duration(59.6) == "1m 0s"
    assert format_duration(3599.6) == "1h 0m"


def test_long_durations_show_hours_and_minutes():
    assert format_duration(3661) == "1h 1m"
    assert format_duration(7320) == "2h 2m"


def test_negative_duration_is_clamped_to_zero():
    assert format_duration(-3) == "0.0s"


def test_html_report_uses_formatted_duration(tmp_path):
    output = generate_html_report(
        {
            "target": "example.invalid",
            "duration_seconds": 125.4,
            "crawled_urls": [],
            "forms_found": [],
            "findings": [],
        },
        str(tmp_path / "report"),
    )
    html = open(output, encoding="utf-8").read()
    assert "2m 5s" in html
    assert "125.4s" not in html
