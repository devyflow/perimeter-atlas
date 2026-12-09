# Offline collector archives

Perimeter Atlas accepts retained atlas/v1 exports from approved collection and inventory systems. Use only evidence for roots and exact addresses you control or have written permission to assess. The repository's collector.py validates stored evidence and prepares a partial batch on disk. Its inputs are local files.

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

Live host discovery, HTTP collection, TLS inspection and document discovery belong to the approved upstream source of evidence. The public demo demonstrates rendering and analysis of already captured records.
