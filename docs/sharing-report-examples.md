# Sharing report examples safely

Use fictional report data when asking for help with layout, wording or accessibility. A screenshot can expose information that is not obvious in the visible report, so review the final exported file—not only the editor or preview—before sharing it.

## Before you share

- **Report text:** Check the target, findings, request and response excerpts, form values, headers, payloads and recommendations. Remove names, email addresses, customer identifiers, credentials, cookies and authorization values.
- **Browser tabs and chrome:** Check the active tab title, address bar, other visible tabs, bookmarks, profile/avatar area, download shelf and browser notifications.
- **File paths and filenames:** Remove usernames, client or project names, machine names, local directories and timestamps that identify a person or engagement.
- **URL parameters:** Inspect the complete address and every displayed link. Query strings and fragments can contain session IDs, access tokens, search terms or internal record identifiers even when the page body looks harmless.
- **Image metadata:** Check the exported image for author, device, date/time, comments and location fields. If `exiftool` is available, inspect a copy with `exiftool -a -G1 -s report-preview.png`. Do not assume a screenshot is metadata-free.
- **Final export:** Re-open the exact image or text file you intend to attach. Read all visible text, zoom into small areas, inspect links and metadata, and confirm that redaction did not leave readable text underneath. If unsure, recreate the screenshot from synthetic data and export a fresh copy.

## Invented before-and-after example

The following values are fictional and use reserved `.invalid` hostnames.

**Before — not suitable for a public issue:**

```text
Target: https://client-portal.demo.invalid/account/123?session=EXAMPLE_TOKEN
Browser tab: Client Portal — Production
Screenshot file: /home/demo-user/clients/ExampleCo/report.png
```

**After — safe layout-only example:**

```text
Target: https://demo.invalid/account
Browser tab: Saved report preview
Screenshot file: report-preview.png
```

The second example keeps enough context to discuss the layout without publishing a real target, account identifier, session value or personal file path. The same review applies to copied text, JSON excerpts and links inside the report.

## Public layout issue or sensitive disclosure?

- **Public layout issue:** A heading wraps incorrectly, a badge is clipped, text is hard to read, or keyboard navigation is confusing in a report recreated with fictional data. Use the saved-report display issue form and describe the browser, viewport and steps without attaching a real report.
- **Sensitive disclosure:** A real target, customer detail, credential, cookie, token, private finding or other identifying information appears in a report or screenshot. Do not post it in a public issue, pull request, discussion or comment. Do not upload the original report. Contact the maintainer through an existing private contact method if the exposure needs to be reported; this guide does not create a public channel for private reports.

When in doubt, leave the attachment out and provide a minimal fictional reproduction instead.
