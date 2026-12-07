# Perimeter Atlas

Perimeter Atlas reconciles authorized external-asset evidence, applicability findings, and supplier dependencies. The dashboard shows why a finding applies, which business services are affected, and what changed between evidence snapshots.

**[Open the Round 2 demo](https://perimeter-atlas-round2.vercel.app/)** · [Try evidence intake](https://perimeter-atlas-round2.vercel.app/#evidence)

The hosted demo starts with synthetic snapshots. Hosted imports are processed by a stateless Vercel function and retained within the visitor’s browser tab. The local edition supports offline evidence processing and folder monitoring.

## Run the prototype

From this folder, use Python 3.10 or newer. The application uses the standard library and runs without credentials or outbound network access.

~~~powershell
python -B atlas.py
~~~

Open [the local dashboard](http://127.0.0.1:8741/). SQLite stores snapshots locally. The optional arguments --port, --db, and --watch let you run an isolated workspace. Use a new database for a fresh demo rehearsal.

~~~powershell
python -B -m unittest -v
~~~

## Round 2 walkthrough

| Time | Show | What the judges should see |
| --- | --- | --- |
| 0–20 seconds | **Overview** → open **Payment gateway update required** | One priority score combines applicability, severity, exposure, business impact, and confidence. Open the evidence panel to show the component, advisory, and normalized version. |
| 20–40 seconds | **Assets** → filter “dev-admin”, then **APIs** → filter “/api/preview” | DNS, certificate, and gateway records surface a public development system absent from the registry. Its undocumented API and unknown authentication are visible in the same workspace. |
| 40–60 seconds | **Findings** → filter “Legacy identity” | The configuration export says the required feature is disabled. That evidence excludes a version match from the remediation queue. |
| 60–80 seconds | **Suppliers** → open **PillarPay**, then change suppliers in the overview graph | Supplier relationships link to business services and the component or finding behind the risk. The graph and evidence drawer are interactive. |
| 80–110 seconds | **Replay next snapshot** → **Changes** | Show the checkout update moving a finding out of the queue, along with a newly observed UAT portal and messaging dependency. |
| 110–120 seconds | **Methodology** | Explain the two local models, scope enforcement, abstention on weak evidence, and synthetic holdout results. |

The demo organization, addresses, advisories, enrichment values, and outcomes are synthetic. Holdout results use synthetic fixtures.

## Evidence format

Use **Evidence intake** to upload approved OpenAPI 3 JSON, CycloneDX JSON, or an existing certificate export. Assign a hostname or exact IP in scope to each OpenAPI or SBOM file. The certificate importer accepts JSON rows with newline-delimited names in name_value and optional issuer_name, not_after, and id. Preview lists records accepted and names excluded before creating a snapshot. Select **Load sample exports** to try the three inputs with synthetic data.

OpenAPI evidence describes the contract. Its route exposure stays unknown until separately observed. Certificate names also carry no reachability claim. Each intake snapshot is partial and retains only the relevant projected fields.

Import a UTF-8 JSON file through **Import evidence** or atomically move it into the local inbox folder. The watcher detects new batches every two seconds. The browser refreshes while visible. Import mode uses a separate timeline from the synthetic demo. Duplicate inputs are idempotent.

| Field | Meaning |
| --- | --- |
| schema | atlas/v1. |
| organization, label, captured | Workspace identity, snapshot label, and ISO 8601 capture time with a time zone. |
| scope.roots, scope.addresses | Authorized domain roots and exact IP addresses. Imported observations outside this scope are excluded. |
| completeness | Use full for comparable coverage. A partial batch never reports an absent record as removed. |
| registry | Named assets with expected owners, business functions, environments, and criticality on a 1–5 scale. |
| observations | Authorized DNS, certificate, infrastructure, technology, profile, API, or dependency records. Each has an in-scope subject, source, kind, data object, and redacted evidence description. |
| advisories | Product identifiers with an inclusive lower and exclusive upper version bound or exact version, optional requires facts, CVSS, EPSS (0–1), KEV membership, score date, and remediation. Use vendor-approved interpretation for packages with non-numeric version schemes. |
| boms | Entries with an assigned asset and a CycloneDX JSON document. The importer adds package and dependency evidence from the component list. |

The fixture files show complete examples. Keep raw tokens, credentials, private certificate keys, customer data, and unnecessary payload content out of the batches. Existing provider or owner systems supply DNS, ports, TLS details, and CVE feed data. The application operates on those imported records.

## Evaluation coverage

| Rubric dimension | Weight | Prototype evidence |
| --- | ---: | --- |
| External asset discovery | 15% | Scope-filtered owner inventory, DNS, certificate, historical DNS, network and cloud evidence. |
| Asset attribution | 10% | Registry ownership, normalized identities, source-family classifier, shadow inventory, and uncertainty. |
| Website and API inventory | 10% | Website and portal assets with REST, SOAP and GraphQL routes, auth, exposure, and documentation. |
| Environment classification | 5% | Explicit owner tags and an abstaining Naive Bayes classifier. |
| Technology and version detection | 10% | Component inventories and CycloneDX data, conflicting-version handling, and version diffs. |
| CVE mapping accuracy | 10% | Explicit ranges, observed product identity, contextual applicability, and missing-evidence handling. |
| Third-party discovery | 10% | Supplier evidence and SBOM packages linked to affected business services. |
| Risk prioritization | 10% | Transparent scoring factors, verdicts, and recommended remediation. |
| AI and ML innovation | 10% | Two trained local classifiers with fixture holdouts plus transparent applicability checks. |
| Continuous monitoring | 5% | Inbox watcher, persistent snapshots, duplicate detection, and evidence-backed comparisons. |
| Dashboard and visualization | 5% | Executive queue, inventories, snapshot refresh, keyboard-accessible graph, and evidence drill-down. |

Real-data deployment would require authorized source integrations, independently measured classifier calibration, authentication, and deployment controls. This prototype is for local evaluation.
