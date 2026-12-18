"""
pdf — PAdES-signed evidence PDF generation pipeline
====================================================

This package owns the entire PDF pipeline: rendering, metadata stamping,
and PAdES signing. Most callers only need ``generate_pades_pdf``, the
high-level orchestrator that wires the three workers together::

    from pdf import generate_pades_pdf
    generate_pades_pdf(record, json_log_path=..., output_path=...)

Worker modules (import directly if you need finer control)
----------------------------------------------------------
``pdf.evidence_report_pdf``
    Pure-ReportLab body rendering (no pyHanko dependency).
``pdf.evidence_pdf_metadata``
    Info dict + XMP metadata (incl. the custom ``evd:`` forensic namespace).
``pdf.evidence_pades_sign``
    Async PAdES B / B-T / B-LTA signing with TSA probing + graceful fallback.

Re-exported constants
---------------------
``DEFAULT_TSA_URL``, ``EVD_XMP_NAMESPACE``, ``PKI_AVAILABLE``

Why lazy
--------
Re-exports are wired via :pep:`562` ``__getattr__`` so importing the package
does NOT eagerly load every submodule. That matters because running a
submodule as ``python -m pdf.<submodule>`` would otherwise hit a
``RuntimeWarning`` from ``runpy`` complaining the module was already in
``sys.modules`` before being executed as ``__main__``.

The trade-off is that tools like ``dir(pdf)`` won't show the re-exported
names until they've been accessed once. That's fine — the names ARE in
the docstring above for discoverability, and ``from pdf import X`` works
the moment you ask for it.
"""

# What this package exposes at the top level.
__all__ = [
    "generate_pades_pdf",
    "DEFAULT_TSA_URL",
    "EVD_XMP_NAMESPACE",
    "PKI_AVAILABLE",
]


# Map each exported attribute to (submodule, source-name). The submodule
# string is resolved with a relative import the first time the attribute
# is requested.
_LAZY = {
    "generate_pades_pdf": ("pades_evidence_pdf",  "generate_pades_pdf"),
    "DEFAULT_TSA_URL":    ("evidence_pades_sign", "DEFAULT_TSA_URL"),
    "PKI_AVAILABLE":      ("evidence_pades_sign", "PKI_AVAILABLE"),
    "EVD_XMP_NAMESPACE":  ("evidence_pdf_metadata", "EVD_XMP_NAMESPACE"),
}


def __getattr__(name: str):
    """PEP 562 lazy attribute access for the re-exported public API."""
    try:
        submod_name, attr_name = _LAZY[name]
    except KeyError:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}") from None

    import importlib
    submod = importlib.import_module(f".{submod_name}", __name__)
    value  = getattr(submod, attr_name)

    # Cache on the package so subsequent lookups skip __getattr__ entirely.
    globals()[name] = value
    return value


def __dir__():
    """Make tab-completion and ``dir(pdf)`` aware of the lazy names."""
    return sorted(set(globals()) | set(_LAZY))
