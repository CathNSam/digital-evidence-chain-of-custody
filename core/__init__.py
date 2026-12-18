"""
core — shared infrastructure used across the evidence-logger project.

Submodules
----------
``core.evidence_pki``
    Persistent 3-tier demo CA (Root → Intermediate → Leaf) used by both
    the main logger and the PAdES signing module. Issues leaf certs on
    demand, keeps keys on disk, generates CRLs for offline LTV.

``core.evidence_reliability``
    Reliability-analysis engine — scores an evidence record against a
    catalogue of consistency / corroboration / provenance / trust checks.

Both submodules are imported explicitly by their consumers — e.g.
``from core import evidence_pki`` — so this ``__init__`` deliberately
doesn't re-export anything. Keeping it empty avoids the kind of eager
sibling-imports that trip ``runpy`` when running submodules as
``python -m core.<submodule>``.
"""
