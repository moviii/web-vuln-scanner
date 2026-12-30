# Reading a scan report

A report shows several different counts. They describe different things, so the number of crawled URLs does not need to match the number of findings.

## What the labels mean

- **Total Findings** (also shown as **Total Issues** in the summary card) is the number of finding records in the report.
- **High Risk**, **Medium Risk** and **Low Risk** are the counts in each severity group. Their sum should equal **Total Findings**.
- **URLs Crawled** is the number of distinct endpoint URLs recorded by the crawler. It is not a count of checks or findings.
- **Forms Found** is the number of forms the crawler recorded. A form is not automatically a finding.

## Fictional example: two URLs and three findings

Suppose a report for `https://demo.invalid` contains these endpoints:

| Discovered endpoint | Recorded findings |
| --- | --- |
| `https://demo.invalid/` | 1 High: synthetic query check; 1 Medium: missing example header |
| `https://demo.invalid/contact` | 1 Low: informational cookie setting |

The summary is:

| Report label | Count |
| --- | ---: |
| Total Findings / Total Issues | 3 |
| High Risk | 1 |
| Medium Risk | 1 |
| Low Risk | 1 |
| URLs Crawled | 2 |
| Forms Found | 1 |

The severity arithmetic is `1 High + 1 Medium + 1 Low = 3 findings`. The homepage contributes two findings, so one URL can appear in more than one finding record. The crawler still lists that endpoint once. The contact page contributes one more finding. The single form is counted separately and does not add to the finding total by itself.

## What a zero count does—and does not—mean

A zero in **Total Findings** means this report contains no findings recorded by the checks that ran against the endpoints the crawler reached. It is not a guarantee that the target is safe or free of vulnerabilities. A route may not have been discovered, a check may not cover a particular behavior, or a scan may have had limited scope. If **URLs Crawled** is also zero, the report has no recorded endpoint coverage to assess.

Use the counts to understand what this particular report recorded, not as a certification or a substitute for a broader authorized security review.
