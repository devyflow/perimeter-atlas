# Perimeter Atlas

Perimeter Atlas reconciles authorized external-asset evidence, applicability findings, and supplier dependencies. The dashboard shows why a finding applies, which business services are affected, and what changed between evidence snapshots.

**[Open the Round 2 demo](https://perimeter-atlas-round2.vercel.app/)** · [How it works](https://perimeter-atlas-round2.vercel.app/#guide) · [Try evidence intake](https://perimeter-atlas-round2.vercel.app/#evidence)

![Perimeter Atlas overview showing synthetic inventory, supplier impact, remediation and recent changes](docs/perimeter-atlas.png)

The hosted demo starts with synthetic snapshots. A stateless Vercel function processes each upload. The app keeps the analyzed history in the visitor’s browser tab and uses no server-side snapshot database. The local edition keeps imported history in SQLite and watches the local inbox.

The live check made **3 DNS requests and 1 CT request**, with **0 requests to the target**. Two A records and three wildcard certificate issuances covered the Round 2 hostname. The snapshot identifies Vercel from the hostname. Project ownership remains unverified and service exposure is Unknown. [Live discovery proof](https://perimeter-atlas-round2.vercel.app/#guide) · [Replay the capture](docs/collector.md#replay-the-published-validation)

## Known limitations

- Passive collection covers one exact hostname using public DNS and one page of CT results. Subdomain enumeration and direct service checks are outside its scope.
- The GraphQL and WSDL examples each yield one documented endpoint. GraphQL records the configured endpoint. WSDL records one endpoint per distinct accepted service address. Fields, operations and runtime reachability require other evidence.
- The environment and attribution models have been evaluated only on synthetic data.
- Each published performance timing is a single emulated browser measurement. No field or percentile timings were collected.

## Architecture

~~~mermaid
flowchart LR
    Exports["Approved DNS, TLS, API, SBOM and advisory exports"] --> Intake["Scoped intake or atlas/v1 import"]
    Intake --> Engine["Evidence normalization and quarantine"]
    Fixtures["Synthetic demo snapshots"] --> Engine
    Engine --> Models["Environment model and ownership graph"]
    Engine --> Findings["Applicability, posture and supplier impact"]
    Models --> Findings
    Findings --> Local["Local SQLite and inbox watcher"]
    Findings --> Hosted["Vercel handler and browser-tab history"]
    Local --> UI["Dashboard, Coverage and evidence drawers"]
    Hosted --> UI
~~~

## Run the prototype

From this folder, use Python 3.10 or newer. The dashboard and evidence engine use the standard library and run offline. The optional collector contacts the public DNS and CT providers.

~~~powershell
python -B atlas.py
~~~

Open [the local dashboard](http://127.0.0.1:8741/). SQLite stores imported snapshots locally. The optional arguments --port, --db, and --watch let you run an isolated workspace.

~~~powershell
python -B -m unittest -v
python -B tools/verify_release.py
~~~

## Round 2 walkthrough

Open **How it works** and choose **Start demo** to begin at the morning review. After replaying the follow-up, **Restart demo** returns to that opening view. You can rehearse repeatedly in the same browser.

For the live discovery check, point to the **Live discovery proof** before starting the synthetic demo. Say that Atlas collected public records for the deployed hostname and imported them with exposure still marked Unknown.

| Time | Show | What the judges should see |
| --- | --- | --- |
| 0–20 seconds | **Overview** → open **Payment gateway update required** | Show public KEV priority, the deciding version record, confidence, and its source and time. |
| 20–40 seconds | **Assets** → filter “dev-admin”, then **APIs** → filter “/api/preview” | Show the public development system outside the registry and its undocumented route. |
| 40–60 seconds | **Findings** → filter “Legacy identity” | Show how a reliable configuration record excludes the advisory because the required feature is disabled. |
| 60–80 seconds | **Overview** → choose **PillarPay** → select the business service node | Highlight a supplier → asset → service path. Open **Suppliers** to see separate SaaS and open-source groups. |
| 80–105 seconds | **Replay next snapshot** → **Top changes since last scan** | Show the checkout patch and how changes in exposure, routes, certificates and versions are ranked. |
| 105–120 seconds | **Methodology** → **Coverage** | Show the five synthetic folds, confusion matrix and calibration table. Open Coverage to locate each challenge task. |

The demo organization, addresses, advisories, enrichment values and outcomes are synthetic. The cross-validation tables report agreement on a fixed-seed, noisy synthetic dataset.

## Evidence format

Use **Evidence intake** to upload approved OpenAPI 3 or Swagger 2.0 JSON, GraphQL introspection JSON, WSDL XML, CycloneDX JSON or an existing certificate export. Assign each contract and SBOM to a hostname or exact IP in scope. The certificate importer accepts JSON rows with newline-delimited names in name_value and optional issuer_name, not_after, and id. Preview shows records accepted and names excluded. Select **Load sample exports** to try synthetic input files.

GraphQL introspection and WSDL imports provide endpoint-level documentation evidence. Atlas records the configured GraphQL endpoint and SOAP service addresses. GraphQL fields, SOAP operations, and runtime reachability are outside that inventory.

Contract evidence declares routes and authentication schemes. A separate observation establishes exposure or reachability. Each intake snapshot is partial and retains the fields used for analysis.

Import a UTF-8 JSON file through **Import evidence** or atomically move it into the local inbox folder. The importer accepts a plain atlas/v1 batch or the synthetic collector fixture wrapper. The collector can also validate a retained archive and emit a partial batch. The watcher detects new batches every two seconds. The browser refreshes while visible. Import mode uses a separate timeline from the synthetic demo. Duplicate inputs are idempotent.

| Field | Meaning |
| --- | --- |
| schema | atlas/v1. |
| organization, label, captured | Workspace identity, snapshot label, and ISO 8601 capture time with a time zone. |
| scope.roots, scope.addresses | Authorized domain roots and exact IP addresses. Non-global IPs require boolean scope.allow_private. |
| completeness | Use full for comparable coverage. Batches with quarantined rows are treated as partial and suppress disappearance reports. |
| quarantine | Malformed observations, registry entries, advisories, SBOMs, and individual SBOM components appear in Methodology with their collection, row and reason. Invalid batch headers, scope objects, and top-level list limits reject the batch. |
| registry | Named assets with expected owners, business functions, environments, and criticality on a 1–5 scale. |
| observations | Authorized DNS, certificate, infrastructure, technology, profile, API, or dependency records. Each has an in-scope subject, source, kind, data object, and redacted evidence description. |
| advisories | Product keys, package URLs or CPEs with affected version ranges, optional requires facts, CVSS, EPSS (0–1), KEV membership, score date and remediation. Ranges support inclusive and exclusive bounds or exact versions. The legacy lower/upper/exact fields remain accepted. |
| boms | Entries with an assigned asset and a CycloneDX JSON document. The importer adds package and dependency evidence from the component list. |

See the fixtures for complete examples and the [collector export guide](docs/collector.md) for the offline import contract. Redact credentials, private keys, customer data and unrelated payload content from evidence.

Use structured observation fields for evidence that drives analysis. Examples include the page_title in a profile, qualifier on a component, and admin on an observed endpoint. The prose summary is displayed in the evidence drawer.

## Evaluation coverage

| Rubric dimension | Weight | Prototype evidence |
| --- | ---: | --- |
| External asset discovery | 15% | Scope-filtered owner inventory, DNS, certificate, historical DNS, network and cloud evidence. |
| Asset attribution | 10% | Registry ownership, normalized identities, source-family classifier, shadow inventory, and uncertainty. |
| Website and API inventory | 10% | Website and portal assets, observed routes, and REST, SOAP and GraphQL endpoint documentation with authentication and exposure provenance. |
| Environment classification | 5% | Explicit owner tags and an abstaining Naive Bayes classifier. |
| Technology and version detection | 10% | Component inventories and CycloneDX data, conflicting-version handling, and version diffs. |
| CVE mapping accuracy | 10% | Explicit ranges, observed product identity, contextual applicability, and missing-evidence handling. |
| Third-party discovery | 10% | Supplier evidence and SBOM packages linked to affected business services. |
| Risk prioritization | 10% | Transparent scoring factors, verdicts, and recommended remediation. |
| AI and ML innovation | 10% | Local models learn environment and source-family patterns. Rules govern graph propagation, applicability and risk. Synthetic cross-validation measures agreement on generated data. |
| Continuous monitoring | 5% | Inbox watcher, persistent snapshots, duplicate detection, and evidence-backed comparisons. |
| Dashboard and visualization | 5% | Executive queue, inventories, snapshot refresh, keyboard-accessible graph, and evidence drill-down. |

Real-data deployment would require authorized source integrations, independently measured classifier calibration, authentication, and deployment controls. This prototype is for local evaluation.

See the [release audit](docs/release-audit.md) for verified behavior and the scope of the collector.
