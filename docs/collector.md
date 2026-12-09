# Passive discovery and retained archives

Perimeter Atlas can collect public DNS and Certificate Transparency (CT) records for one exact hostname, or validate a retained atlas/v1 export. Use only evidence for hosts and addresses you control or have written permission to assess.

## Public record collection

~~~powershell
python -B collector.py --hostname perimeter-atlas-round2.vercel.app --organization "Perimeter Atlas" --authorized --out round2-discovery.json
~~~

The collector requests A, AAAA and CNAME records from Google Public DNS and one page of public CT issuance metadata from Cert Spotter. It retains DNS answers owned by the exact requested name and certificates that explicitly cover the name or cover it through a one-label wildcard. It discards unrelated names and invalid or non-global DNS addresses. A wildcard indicates certificate coverage and leaves service reachability unverified. The collector sends zero requests to the assessed hostname.

The capture is a partial batch with a discovery receipt. The receipt counts retained records and lists unavailable feeds separately. Open it with **Import evidence** to create a separate snapshot. The dashboard and hosted application analyze uploaded evidence. Collection runs from the local command line. [Google Public DNS API](https://developers.google.com/speed/public-dns/docs/doh/json) · [Cert Spotter CT Search API](https://sslmate.com/help/reference/ct_search_api_v1)

## Replay the published validation

The [dated discovery bundle](evidence/2026-12-09-discovery.json) is the original non-synthetic capture. From the repository root, this exact command prints the receipt, including its `validation` block and the SHA-256 of the committed file.

~~~powershell
python -B tools/verify_release.py --discovery-proof
~~~

The command imports that file twice into a fresh temporary database, reads the import timeline, and counts accepted observations and provider records from the snapshot. It also reads the hosting, ownership and exposure fields from that asset. The normal release verifier compares the entire result with the [published receipt](../web/discovery-proof.json). Replay uses no provider requests.

## Retained archives

1. Check that the file declares atlas/v1, the organization, authorized scope, a capture time with a timezone, and an observations array.
2. Set completeness to partial for a limited collection. Set scope.allow_private to true for explicitly authorized non-global IP addresses.
3. Select **Import evidence** in the local dashboard, or move the complete JSON into the local inbox after writing it elsewhere. The importer accepts a plain batch and a wrapper with a batch field.
4. Open **Imported evidence**. The capture appears on a timeline separate from the synthetic demo. **Methodology** reports excluded and quarantined rows.

Atlas reconciles supplied DNS, certificate, TLS, component, HTTP metadata, API contract and supplier records. Its analysis runs offline. Imported certificate names establish naming evidence and contract paths establish documentation. Service exposure requires a separate observation. Version banners and distro hints can require vendor confirmation.

~~~powershell
python -B collector.py fixtures/collector-mocked.json --authorized --out reviewed-batch.json
python -B tools/regen_collector_fixture.py --check
~~~

The [mocked collector fixture](../fixtures/collector-mocked.json) derives from a retained export produced with synthetic DNS, certificate-transparency, TLS and HTTP responses. The mock CNAME uses a reserved example domain. The archived source digest identifies the earlier mocked run, and the collector digest binds the fixture to the offline formatter in this repository. The tests check fixture regeneration, provenance, scope and offline import on a timeline separate from the demo.

The retained synthetic archive records the known demonstration title and distro qualifier in structured fields. Provide page_title on profile observations and qualifier on component observations when these facts are available. The evidence summary is display text.

Import separate approved records for HTTP behavior, served certificates, software versions and route exposure. The public demo shows a dated summary of the passive check alongside the synthetic walkthrough.
