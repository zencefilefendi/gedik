# Feed fixtures

Small excerpts of the real public feeds, cut by `tools/make-fixtures.py` from a
sync cache and named exactly like the cache files, so `Ctx::fetch` can serve
them to the real parsers in `feeds::pipeline_tests`. They hold only the records
about CVE-2021-44228, CVE-2014-0160 and CVE-2017-5638, plus the catalog entries
those point to.

Sources and terms: NIST NVD and CISA KEV (public domain), FIRST EPSS,
Exploit-DB (OffSec, GPLv2), Rapid7 Metasploit (BSD-3-Clause),
ProjectDiscovery nuclei-templates (MIT), nomi-sec PoC-in-GitHub, Vulhub (MIT),
MITRE CWE, CAPEC and ATT&CK (© The MITRE Corporation, reproduced under their
terms of use), CTID Mappings Explorer (Apache-2.0), OSV.dev / GitHub Advisory
Database (CC-BY 4.0).
