# Collector export intake

Perimeter Atlas accepts atlas/v1 JSON produced by approved collectors and inventory systems. Use only roots and exact addresses you control or have written permission to assess.

1. Check that the file declares atlas/v1, the organization, authorized scope, a capture time with a timezone, and an observations array.
2. Set completeness to partial for a limited collection. Set scope.allow_private to true for explicitly authorized non-global IP addresses.
3. Select **Import evidence** in the local dashboard, or move the complete JSON into the local inbox after writing it elsewhere.
4. Open **Imported evidence**. The capture appears on a timeline separate from the synthetic demo. **Methodology** reports excluded and quarantined rows.

Atlas reconciles supplied DNS, certificate, TLS, component, HTTP metadata, API contract and supplier records. Its analysis runs offline. Imported certificate names establish naming evidence and contract paths establish documentation. Service exposure requires a separate observation. Version banners and distro hints can require vendor confirmation.

The [mocked collector fixture](../fixtures/collector-mocked.json) contains the atlas/v1 output captured with synthetic DNS, certificate-transparency, TLS and HTTP responses. Its outer metadata records the input source digest and synthetic provenance. The regression test analyzes the enclosed batch and imports it into SQLite on a timeline separate from the demo. For a manual import, save the enclosed batch object as a JSON file.
