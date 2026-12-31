# Contributing to Web Vulnerability Scanner

Translations: [繁體中文 (zh-TW)](docs/i18n/CONTRIBUTING.zh-TW.md)

You can help by improving the report dashboard, writing documentation, translating guides or testing how reports display. You can do all of this offline with fictional data.

New to GitHub? [Walk through your first documentation pull request](docs/first-contribution.md) in the web editor.

## Choose a task

- Browse [good first issues](https://github.com/moviii/web-vuln-scanner/labels/good%20first%20issue) for a small, well-defined change or [help wanted](https://github.com/moviii/web-vuln-scanner/labels/help%20wanted) for the full list of tasks seeking contributors.
- Check the discussion and linked pull requests for work in progress. If you want to take a task, leave a comment describing your approach. Ask about unclear requirements before starting a large change.
- For a new idea, describe who it helps, what they struggle with and how you would verify the improvement. Include a synthetic example if useful.

## Prepare a pull request

1. Fork the repository and create a short branch from the latest `main`, such as `docs/report-glossary`. For a small Markdown edit you can use GitHub's web editor.
2. Keep the change focused on one problem. Use the checks below and the acceptance criteria in the issue.
3. Open a pull request against `moviii/web-vuln-scanner:main`. Explain what changed, how you checked it and any limitations. Link the issue with `Closes #123` if the pull request fully resolves it.
4. Respond to review comments and push revisions to the same branch. If a check fails, share the relevant error with private details removed.

## Check your work

For instructions on previewing the HTML report, see the [report dashboard preview guide](docs/report-dashboard-preview.md). The offline HTML template regression tests can be run with `python -m pytest -q tests/test_report_formatting.py`.

| Change        | What to include in the pull request                                                                                                        |
| ------------- | ------------------------------------------------------------------------------------------------------------------------------------------ |
| Documentation | Preview the Markdown, follow the links and check headings and paths.                                                                       |
| Report design | Use fictional data. Include before and after screenshots at a narrow phone width and a desktop width. Check long text and the empty state. |
| Accessibility | Describe keyboard navigation, visible focus, zoom and how information reads without color.                                                 |
| Report tests  | Describe the cases covered, the local test command you ran and the result. Keep tests offline and deterministic.                           |
| Translation   | Link the source version, retain file paths and placeholders and mention any terminology that needs a second reader.                        |

## Protect private information

Use invented examples such as `demo.invalid`. The only allowlisted JSON report fixtures are `examples/reports/empty.json` and `examples/reports/mixed.json`; keep their data fictional and their hosts under `.invalid`. Other generated JSON and HTML reports remain ignored. Do not force-add additional report output.

Keep real reports, target details, credentials, cookies and personal information out of commits, screenshots and public discussions. Review the [report-sharing privacy checklist](docs/sharing-report-examples.md) before attaching an image or excerpt. Only test systems you own or have explicit permission to test. If you find a sensitive security issue, contact the maintainer privately before disclosing details.

## Community and licensing

Give specific, respectful feedback. Explain the user impact of a requested change and help new contributors understand the next step. Submit only work you have the right to share under the project's [MIT license](LICENSE).

## Troubleshooting GitHub Actions

The `Python package` workflow runs three jobs: `build (3.9)`, `build (3.10)` and `build (3.11)`. Open the **Checks** tab on your pull request, choose the job with the red or waiting status, and expand the named step to see its output. The workflow steps are `Set up Python`, `Install dependencies`, `Lint with flake8` and `Test with pytest`.

- **Awaiting approval:** GitHub has held the run before the job starts, often because the repository requires a maintainer to approve a workflow run from a contributor. This is not a test failure. Ask a repository maintainer to review and approve the run; do not disable checks or repeatedly push empty commits.
- **Setup failure:** If `Set up Python` or `Install dependencies` fails, the tests have not run yet. Check the first setup or installation error, the Python version shown in the job, and whether the dependency could be resolved. Reproduce locally with the same Python version and `python -m pip install -r requirements.txt`, then share only the relevant error excerpt.
- **Lint failure:** If `Lint with flake8` fails, open that step and check the reported file, line and rule. Re-run the workflow's strict syntax/name check locally with `python -m flake8 . --count --select=E9,F63,F7,F82 --show-source --statistics`.
- **Test failure:** If `Test with pytest` fails, look for the first failing test name and its assertion or traceback. Re-run locally with `python -m pytest -q`; fix the cause rather than skipping or weakening the test.

A useful, redacted summary is short and names the job and step, for example:

```text
Job: build (3.11)
Step: Test with pytest
Result: FAILED
Test: tests/test_report_layout.py::test_mobile_heading
Summary: AssertionError — expected the heading to wrap at the mobile width.
```

Share the relevant excerpt around the first error, not the entire log. Remove usernames, private paths, tokens, URLs, target details and other identifying information before posting it.
