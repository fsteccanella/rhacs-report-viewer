# RHACS Report Viewer

A browser-based viewer for Red Hat Advanced Cluster Security (RHACS) vulnerability reports, with local report processing and optional Red Hat CVE context.

## Report viewing

The viewer imports RHACS CSV reports or ZIP archives containing a single CSV report. Importing another report replaces the current report rather than merging it. ZIP decompression requires browser support for `DecompressionStream('deflate-raw')`; CSV import does not require ZIP support.

The interface provides:

- Source counts for findings, vulnerability identifiers, workloads, severity, known exploitation, and fix availability.
- Search across source fields and filters for severity, namespace, fix availability, CISA KEV, ransomware indicators, and minimum EPSS percentage.
- Paginated results and finding details containing every source field. All eight displayed columns support ascending/descending sorting across filtered results before pagination; sorting persists across filter changes, resets to source order on report replacement, and is reflected in CSV export.
- CSV export of filtered source rows with their original columns.

## Source data semantics

Finding counts preserve source rows, including exact duplicates. A finding row is not a unique vulnerability. Unique vulnerability counts use the source identifier, including non-CVE identifiers such as GHSA IDs. Workload identity combines cluster, namespace, and deployment.

Severity and scores are shown as reported; severity is not recalculated from CVSS. EPSS values in the RHACS percentage column are already percentages: `1` means 1%, not 100%. Missing optional values remain missing and are not evidence that a workload is unaffected.

## Red Hat CVE enrichment

The viewer implements optional, per-CVE lookups through the [Red Hat Security Data API](https://docs.redhat.com/en/documentation/red_hat_security_data_api/1.0/security_data_api-security_data_api_overview). A request requires an explicit click on **Fetch Red Hat context** or a refresh action; opening finding details does not initiate a request. Only CVE identifiers are supported, not GHSA or other identifiers.

Red Hat context is displayed separately from source findings and may include:

- Public disclosure date, vendor statement, and mitigation.
- Red Hat severity and CVSS score and vector.
- Source URL and retrieval timestamp.

Results are cached in memory for the current report session. A refresh requests an updated record, and replacing the report clears the cache. Lookups require network access and browser access permitted by the endpoint's CORS policy. Missing fields are not inferred, and request failures leave source findings unchanged.

A public CVE record provides context, not proof of applicability to a particular workload. Missing fields, records not found, and lookup errors do not establish that a workload is unaffected. The viewer does not determine VEX applicability, classify false positives, or make risk-acceptance decisions.

## Privacy and export

Reports are held in browser memory without upload or persistent storage. An explicit Red Hat lookup sends only the selected CVE identifier, not report contents, workload metadata, or credentials. Source reference and advisory links, and Red Hat source links, open externally only when selected. Source content is rendered as text rather than HTML.

CSV export contains filtered source rows and original columns only; Red Hat context is not included. Formula-like cells are neutralized for safer spreadsheet opening. This changes those exported strings but leaves source values in memory unchanged.

## License

[MIT License](LICENSE).
