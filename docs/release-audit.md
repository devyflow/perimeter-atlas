# Perimeter Atlas release audit

9 December 2026 · UC4 Round 2 · Baseline 7440612

The original walkthrough and regression fixtures use synthetic evidence. The live passive discovery section records a separate check of the public Round 2 hostname.

## Live passive discovery verification

On 9 December 2026 at **13:48:48 IST** (08:18:48 UTC), the collector queried public record providers for **perimeter-atlas-round2.vercel.app**. An authenticated Vercel inspection confirmed that exact hostname as the production alias of the Perimeter Atlas Round 2 project. The run made **3 DNS requests and 1 CT request**, with **0 requests to the target**.

| Check | Result |
| --- | --- |
| Google Public DNS | 2 A records, 0 AAAA records, 0 CNAME records retained. |
| Cert Spotter CT | 3 public certificate issuances whose wildcard covers the hostname. The check establishes certificate coverage. |
| Atlas import | 5 observations accepted, 0 excluded, 0 quarantined. Two imports of the same file resulted in one partial snapshot. |
| Scope and exposure | One exact hostname, 0 direct requests to the hostname. Service exposure stayed Unknown. |
| Hosting and ownership | Reopening the saved snapshot and reimporting the captured batch both report hosting provider Vercel from the project hostname, owner Unassigned, status Review ownership and exposure Unknown. All three CT records have wildcard coverage. They provide no project ownership link. |
| Capture integrity | SHA-256 470c0bc52706422c8b162411ea0870a60c55c5481540a3882401edbf6835c1cc. |

The public demo publishes the summary receipt. The dated non-synthetic bundle can be imported or replayed offline. The verification database is local, and the Northstar walkthrough uses a separate synthetic dataset. [Capture](evidence/2026-12-09-discovery.json) · [Summary receipt](../web/discovery-proof.json) · [Replay command](collector.md#replay-the-published-validation) · [Round 2 guide](https://perimeter-atlas-round2.vercel.app/#guide)

To repeat the check against the same approved hostname:

~~~powershell
python -B collector.py --hostname perimeter-atlas-round2.vercel.app --organization "Perimeter Atlas" --authorized --out round2-discovery.json
Get-FileHash -Algorithm SHA256 -LiteralPath round2-discovery.json
python -B -m unittest -v test_passive_discovery
~~~

In a fresh local workspace, select **Import evidence**, upload the capture, and open **Infrastructure**. Then check **Methodology** for quarantine and **Assets** for the hostname and its Unknown exposure. DNS and CT results may change with time.

## Environment model check

The seeded five-fold evaluation on 390 synthetic rows returned **281 matched, 81 abstained and 28 wrong labels**, the same totals as the preceding revision. Each fold held out 78 rows. Rerun from the repository root with `python -B -c "from environment import environment_report; print(environment_report()['folds'])"`. For each fold, wrong labels equal rows minus matched minus abstained.

The separate cue regression gives `stg-billing` a rule confidence of 0.75 with an empty or neutral page title, above the 0.33 model threshold. `beta-billing` abstains under both conditions. A conflicting production title sends the staging example through Naive Bayes. The rule confidence is preset, and the evaluation measures synthetic examples only.

## Known limitations

- Passive discovery covers one exact authorized hostname and one CT page. It does not enumerate subdomains.
- The tested GraphQL and WSDL examples yield one documented endpoint each. WSDL can record several distinct in-scope service addresses. Neither importer inventories fields or operations.
- All reported model evaluation uses synthetic examples.
- Each quoted latency is a single emulated timing for its build and browser conditions. Field latency and percentiles were not measured.

## Baseline and release invariants

| Item | Status | Evidence | Commit |
| --- | --- | --- | --- |
| Clean baseline and history | Done | git status --short --branch and git log showed a clean main at the baseline. | 7440612 |
| Standard library and offline tests | Done | AST import inventory and unit tests with sockets blocked in the verifier. | fe14769 |
| Tests on Python 3.10 and newest installed | Done | Baseline CI passed all 36 tests on 3.10 and 3.14. The suite at 2878b9b had 57 tests. | a1e1e83 |
| Tracked secrets and data | Done | Restricted-path and token-pattern checks returned no matches. | 7440612 |
| Throttled live first paint and console | Fixed now | Synthetic metrics and the intake introduction render from HTML. The build embeds its stylesheet and serves the favicon. The final mobile run showed the Overview metrics in 0.79 s and the interactive intake form in 0.74 s. | 2878b9b |
| Fresh local walkthrough | Done | Start demo → payment finding → shadow assets → API risk → PillarPay → replay → patched finding → restart → wrapper import. | 119c1b7 |
| Every entity has valid evidence | Fixed now | verify_snapshot checks all seven inventories and any decisive references. | fe14769 |
| Valid confidence and risk values | Fixed now | verify_snapshot checks confidence bounds, integer risk, factor totals, and zero-risk exclusions with reasons. | fe14769 |
| Scope and unique IDs | Fixed now | verify_snapshot checks subject identity, scope, asset links and uniqueness within each inventory. | fe14769 |
| Descending risk and impact | Fixed now | verify_snapshot checks risks. verify_demo checks impacts. Public KEV breaks score ties after the visible floor. | fe14769 |
| Supplier impact links, narrative, and evidence | Done | verify_snapshot checks vendor and asset references, business service, single-sentence impact, evidence, and score. | fe14769 |
| Synthetic labels on staged demo and collector | Done | test_vercel_stage_contains_only_synthetic_demo_data and verify_collector. | fe14769 |
| Reserved fixture hosts, addresses, and secret patterns | Fixed now | verify_fixture_content checks reserved suffixes and documentation IPs. The retained mock CNAME uses .example. | fe14769 |
| Deterministic analysis and idempotent import | Done | verify_fixtures analyzes each fixture twice and imports each into a fresh SQLite store twice. | fe14769 |
| Malformed row is quarantined with a reason | Done | verify_quarantine inserts a malformed row and checks that remaining assets survive. | fe14769 |
| Collector digest and fixture regeneration | Fixed now | verify_collector compares collector.py bytes with collector_sha256, then compares rebuilt output with the checked-in fixture. | fe14769 |

## UC4 functionality

| Item | Status | Evidence | Commit |
| --- | --- | --- | --- |
| Live public DNS and CT collection | Done | The local collector imports public A, AAAA, CNAME and CT metadata for the exact authorized hostname. See the dated receipt above. | Current passive discovery release |
| Direct TLS, HTTP and API path collection | Partial | The live check uses public metadata. Direct service and route observations can be imported from approved sources. | Current passive discovery release |
| Certificate-only and non-resolving records | Fixed now | test_certificate_only_asset_is_historical_and_exposure_unknown and test_mocked_collector_export_imports_with_provenance. | 6b0093c |
| Ownership score and explainable attribution path | Done | test_ownership_path_cites_registry_and_shared_observations. Assets → asset details → Attribution. | 3c674ef |
| Shadow inventory | Fixed now | Assets → View shadow assets. The live walkthrough checks dev-admin. | 119c1b7 |
| Six environment labels and abstention | Done | test_environment_hostname_cues_and_generic_names. | 6b0093c |
| Lone title, header or issuer cannot classify | Fixed now | test_lone_title_header_or_issuer_never_classifies_an_asset. The same abstention rule is used in the synthetic folds. | 6b0093c |
| REST, SOAP and GraphQL plus auth types | Done | test_swagger_base_path_and_authentication_scheme_types and test_graphql_and_wsdl_are_scoped_documentation_only. WSDL rejects DTD and entity declarations. | 2e53e01 |
| Undocumented and unauthenticated API risks | Fixed now | APIs → View API risk. test_api_posture_independently_checks_documentation_and_authentication. Contract-only routes keep unverified exposure. | 6b0093c, 119c1b7 |
| Component product, version, confidence and evidence | Done | Technologies → version evidence. test_banner_version_core_and_qualifiers. | 6b0093c |
| Product aliases and multiple affected ranges | Done | test_package_urls_and_cpes_resolve_to_the_same_product and test_disjoint_ranges_and_duplicate_advisory_rows. | 240d816 |
| CVSS, EPSS, KEV and score date | Done | Overview → Payment gateway update required → Observed risk. Missing enrichment is displayed as unavailable. | 119c1b7 |
| Normalized facts, reliability floor, and decisive references | Fixed now | test_facts_normalize_and_only_reliable_mismatches_exclude and test_weak_applicability_fact_leaves_missing_context. | 6b0093c |
| Distinct-source noisy-OR | Done | test_only_distinct_source_families_increase_confidence and Methodology → Applicability and prioritization. | 240d816 |
| Vendors and SaaS separated from open-source components | Done | Suppliers displays separate groups. test_supplier_paths_and_component_risk_require_an_explicit_relationship. | bd95812 |
| Script integrity warnings | Fixed now | test_script_integrity_flag_uses_imported_evidence. Suppliers shows an explicit missing-integrity count from supplied script observations. | a1e1e83 |
| Clickable vendor → asset → service paths | Done | Overview → PillarPay → Checkout. Enter opens the drawer and selects the path. | 119c1b7 |
| Highest linked applicable component risk | Done | test_supplier_paths_and_component_risk_require_an_explicit_relationship. | ed20d60 |
| Evidence-based risk factors | Fixed now | test_public_kev_floor_is_itemized_and_findings_remain_score_sorted. The panel includes review, floor and rounding adjustments when applied. | 6b0093c |
| Exposure, certificate, TLS, shadow, API and admin posture | Fixed now | test_posture_findings_use_observations_and_snapshot_date, test_corroborated_unregistered_asset_remains_a_shadow_posture_finding and dedicated API posture tests. | a1e1e83 |
| New, changed and complete-batch disappearances | Done | test_monitor_orders_changes_by_exposure_and_business_impact and test_partial_batches_do_not_infer_disappearances. Overview → Top changes since last scan. | c119509 |
| Inbox idempotence and quarantine | Done | test_idempotent_import_separates_demo_from_actual_evidence and verify_quarantine. | fe14769 |
| Executive and inventory views | Done | Overview, Assets, APIs, Infrastructure, Findings, Suppliers, and View shadow assets. | 119c1b7 |
| Interactive organization and asset graph | Fixed now | Select a supplier to see service impact, or select an asset to trace organization, asset and technology or finding. Asset drawers link the full component and API lists. | 119c1b7 |
| Decisive evidence, confidence, source and time | Done | Payment gateway and graph drawer headings verified in that order. verify_snapshot checks reference integrity. | 119c1b7 |
| Keyboard, 375 px, console and first paint | Fixed now | Keyboard selection and modal dismissal passed. Mobile inventory pages stayed within the 375 px page width. The stage includes a first-paint summary and skeleton. | 119c1b7 |
| Rules versus learned components | Done | Methodology → Learned models and fixed rules. | 8e55086 |
| Synthetic k-fold evaluation | Done | test_environment_metadata_abstention_and_cross_validation. Methodology includes labeled folds, confusion matrices and calibration tables for 390 environment and 220 ownership examples. | 6b0093c |

## Named regression checks

| Item | Status | Evidence | Commit |
| --- | --- | --- | --- |
| Versioned observation wins equal strength | Done | test_prefers_versioned_evidence_at_equal_strength. | 6b0093c |
| Ubuntu qualifier inside and outside a range | Fixed now | test_distro_qualifier_only_reviews_versions_that_could_match. | 6b0093c |
| Patch suffix and prerelease at a fix boundary | Fixed now | test_patch_qualifier_at_exclusive_bound_requires_review and test_prerelease_at_fix_boundary_requires_review. | 6b0093c |
| Clean exclusive-bound version | Done | test_clean_version_at_exclusive_upper_bound_is_excluded. | 6b0093c |
| Disjoint ranges, malformed bounds, and empty ranges | Fixed now | test_disjoint_ranges_and_duplicate_advisory_rows and test_unusable_range_reviews_and_empty_range_is_rejected. | 6b0093c |
| Fact normalization and weak-source verdict | Fixed now | test_facts_normalize_and_only_reliable_mismatches_exclude and test_weak_applicability_fact_leaves_missing_context. | 6b0093c |
| Public KEV floor, factor math, and unaffected cases | Fixed now | test_public_kev_floor_is_itemized_and_findings_remain_score_sorted and test_private_kev_and_public_non_kev_have_no_floor. | 6b0093c |
| Reject invalid public scope addresses | Done | test_non_global_scope_requires_an_explicit_opt_in and test_scope_blocks_unspecified_addresses. | 6b0093c |
| Hostname environment cases and title-only abstention | Fixed now | test_environment_hostname_cues_and_generic_names and test_lone_title_header_or_issuer_never_classifies_an_asset. | 6b0093c |
| Legacy lower, upper, and exact fields | Done | test_legacy_lower_upper_and_exact_fields. | 6b0093c |
| Payment and identity demo verdicts | Done | test_patch_changes_verdict_and_prioritization and test_precondition_prevents_false_positive. The recorded versions remain 3.1.9 and 3.2.1. | 6b0093c |

## Collector safety and release packaging

| Item | Status | Evidence | Commit |
| --- | --- | --- | --- |
| Authorization required | Done | The collector requires --authorized before public-feed requests. test_requires_authorization_and_rejects_non_hostname_inputs. | Current passive discovery release |
| Declared roots and external names | Done | Exact subject and DNS owner filtering. CT retains only issuances covering the hostname. test_exact_name_evidence_imports_without_inferring_reachability. | Current passive discovery release |
| Non-global addresses and direct connections | Done | The collector filters non-global DNS answers and sends requests only to the fixed public data providers. test_transport_disallows_destination_and_redirect_overrides. | Current passive discovery release |
| Ports 80/443, request count, User-Agent, delay and host cap | Partial | The dated check sent four requests to public record providers for one hostname and zero to its service ports. The earlier HTTPS response used mocked transport. | fe14769 |
| No cookie values or response bodies in fixture | Done | The retained fixture contains bounded evidence summaries and passed the content checks. | fe14769 |
| Optional document endpoint requests | Partial | The retained fixture includes a mocked contract observation. The live collector reads DNS and CT. API contracts enter through file import. | fe14769 |
| Partial output and CT failure reporting | Done | Partial captures list unavailable feeds. test_partial_provider_failure_is_reported_and_empty_collection_rejected. | Current passive discovery release |
| Banner reliability and corroboration | Done | test_only_distinct_source_families_increase_confidence. A single nominal HTTP metadata observation leaves the finding in review. | 240d816 |
| Vercel staging and synthetic demo isolation | Done | test_vercel_stage_contains_only_synthetic_demo_data verifies manifest, skeleton, first paint, embedded styles and flags. | 2878b9b |
| Stateless hosted import, size caps, and retention | Done | test_hosted_handler_unwraps_batch_and_normalizes_snapshot_id, scoped intake tests, and README. The handler and browser session own analysis and imported history respectively. | e4e1e03 |
| README walkthrough, architecture, screenshot and coverage | Done | README and Coverage. Six task rows and eleven platform components link to screens and source. | 119c1b7 |
| Collector documentation | Fixed now | Offline usage, permission, retained data and upstream boundary are documented in docs/collector.md. | This audit |
| Upload wrapper directly | Fixed now | test_synthetic_wrapper_and_raw_batch_share_one_snapshot and test_hosted_handler_unwraps_batch_and_normalizes_snapshot_id. | e4e1e03 |
| Release audit with reproducible checks | Fixed now | This file and the commands below. | This audit |

## Reproduce

Run these from the repository root.

~~~powershell
git status --short --branch
git log --oneline -8
python -B -m unittest -v
python -B tools/verify_release.py
python -B tools/regen_collector_fixture.py --check
git ls-files | Select-String -Pattern '(^|/)(data/|\.env)|\.(sqlite3?|db|pem|key)$'
git grep -l -I -E 'AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----|[Aa][Pp][Ii]_[Kk][Ee][Yy][[:space:]]*[:=]'
~~~

For a local repeat, start a fresh database and open the printed URL.

~~~powershell
$atlasAuditTemp = Join-Path $env:TEMP ("atlas-audit-" + [guid]::NewGuid())
python -B atlas.py --port 8755 --db (Join-Path $atlasAuditTemp "audit.sqlite") --watch (Join-Path $atlasAuditTemp "inbox")
~~~

In the browser, open How it works → Start demo. Open Payment gateway update required and verify the first three drawer headings. Open Assets → View shadow assets, and APIs → View API risk. Return to Overview, select PillarPay, focus Checkout and press Enter. Press Escape, replay and filter Findings for Payment gateway update required. Check 3.2.1 and Not applicable, then restart. Upload fixtures/collector-mocked.json directly and check that service.example.test appears in Imported evidence.

For the Vercel packaging check, run the commands below in a shell from the repository root. The stage directory must be new and outside the project.

~~~powershell
$atlasAuditStage = Join-Path $env:TEMP ("atlas-audit-stage-" + [guid]::NewGuid())
python -B build_vercel.py $atlasAuditStage
python -B -m http.server 8754 --bind 127.0.0.1 --directory (Join-Path $atlasAuditStage "public")
~~~

Use a fresh browser context at 375 px with cache disabled, 150 ms emulated latency, 1.6 Mbps download and 0.75 Mbps upload. Measure when the first synthetic metric appears and when the queue becomes interactive separately. Open Overview and Evidence intake. Confirm that the page width is 375 px, the favicon loads and the console has no errors during the ordinary walkthrough. On the hosted Evidence intake page, Load sample exports → Preview batch → Save snapshot should create an Imported evidence snapshot.

## Release evidence and remaining limits

- The corrected unit suite passed 57 tests locally on Python 3.14.3. The standalone verifier passed all checks and the fixture regeneration check matched. Existing model expectations now check corroborated inputs or abstention from a lone title. The collector applicability assertion now cites both the observed version and the advisory range.
- The initial production verification used commit 2878b9b78dafb438f60025758cf8460791de3e39. Both Python matrix jobs passed the unit suite and standalone invariants before deployment. [GitHub Actions](https://github.com/devyflow/perimeter-atlas/actions/runs/48243076272)
- The production run for that build at 375 px with the documented throttle showed initial Overview metrics in 0.79 s, an interactive queue in 1.87 s and the intake form in 0.74 s. The static intake introduction was also visible with JavaScript disabled. An earlier release measured 2.12 s for the Overview, and an intake run before the static introduction took 3.42 s. These are observed timings under emulation.
- The production browser walkthrough passed with no console errors. A fresh tab accepted the wrapped collector fixture directly and displayed Stripe's imported missing-integrity flag. Hosted sample preview and save also passed. [Public demo](https://perimeter-atlas-round2.vercel.app/)
- The live run verified DNS and CT coverage for the Round 2 hostname. The synthetic walkthrough illustrates CVE analysis and remediation workflow.
- The synthetic model evaluation describes fixture performance. Real environment labels and operational calibration require independent evidence.
