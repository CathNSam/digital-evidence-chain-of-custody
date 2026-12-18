"""
╔══════════════════════════════════════════════════════════════════════════════╗
║   EVIDENCE PAdES SIGNING  (B / B-T / B-LT / B-LTA with graceful fallback)    ║
║                                                                              ║
║   What this module does:                                                     ║
║     • Takes ANY PDF (bytes or path) and applies a PAdES digital signature    ║
║     • Attempts the highest level achievable at signing time, falls back      ║
║       gracefully: B-LTA → B-T → B                                            ║
║     • Optional: spin up an ephemeral self-signed cert (legacy / offline)     ║
║     • Optional: pull a full 3-tier demo CA chain via evidence_pki            ║
║     • Loads Mozilla/certifi public trust roots so the TSA's commercial-CA    ║
║       chain (DigiCert, Sectigo, …) validates for LT/LTA                      ║
║     • TCP pre-probe of the TSA URL so the caller knows whether LTA is even   ║
║       reachable before committing                                            ║
║                                                                              ║
║   What this module is NOT:                                                   ║
║     • It does NOT render PDFs — see evidence_report_pdf.py                   ║
║     • It does NOT embed PDF metadata — see evidence_pdf_metadata.py          ║
║     • It does NOT embed attachments — that's the orchestrator's job          ║
║       (pades_evidence_pdf.py)                                                ║
║                                                                              ║
║   Usage (library — bytes in, bytes out):                                     ║
║     from evidence_pades_sign import sign_pdf_pades                           ║
║     signed_bytes, info = await sign_pdf_pades(                               ║
║         pdf_bytes,                                                           ║
║         signing_key_pem  = key_pem,                                          ║
║         leaf_cert_pem    = cert_pem,                                         ║
║         intermediate_cert_pem = ica_pem,    # for B-LT / B-LTA               ║
║         root_cert_pem    = root_pem,        # for B-LT / B-LTA               ║
║         tsa_url          = "http://timestamp.digicert.com",                  ║
║         reason="...", location="...", signer_name="...",                     ║
║     )                                                                        ║
║                                                                              ║
║   Usage (CLI — sign any PDF):                                                ║
║     # With demo CA (issues a fresh leaf + supplies chain + CRLs):            ║
║     python evidence_pades_sign.py --pdf in.pdf --signer "Det. Smith"         ║
║                                                                              ║
║     # With your own credentials:                                             ║
║     python evidence_pades_sign.py --pdf in.pdf \\                            ║
║         --key key.pem --cert cert.pem \\                                     ║
║         --intermediate ica.pem --root root.pem \\                            ║
║         --tsa-url http://timestamp.digicert.com                              ║
║                                                                              ║
║     # Force plain PAdES-B (no TSA, no LTV) — offline tests:                  ║
║     python evidence_pades_sign.py --pdf in.pdf --no-tsa --no-demo-ca         ║
║                                                                              ║
║   Dependencies:                                                              ║
║     pip install pyhanko pyhanko-certvalidator cryptography asn1crypto        ║
║     pip install certifi   # for public-TSA validation (unlocks LTA)          ║
╚══════════════════════════════════════════════════════════════════════════════╝
"""

from __future__ import annotations

import asyncio
import io
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

# ── pyHanko ───────────────────────────────────────────────────────────────────
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.sign import fields as pdf_fields
from pyhanko.sign import signers
from pyhanko.sign.signers import PdfSignatureMetadata
from pyhanko.sign.timestamps import HTTPTimeStamper
from pyhanko.keys import load_certs_from_pemder_data
from pyhanko_certvalidator import ValidationContext

# asn1crypto: pyhanko_certvalidator wants CRLs as asn1crypto CertificateList,
# not cryptography's objects. Kept local to avoid polluting the public API.
from asn1crypto import crl as asn1_crl
from asn1crypto import pem as asn1_pem

# ── cryptography (only for the ephemeral self-signed cert helper) ─────────────
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

# ── evidence_pki (student-friendly 3-tier demo CA) — OPTIONAL ────────────────
# Callers who supply their own real chain don't need it.
#
# Path bootstrap: when this module is run as a direct script
# (``python pdf/evidence_pades_sign.py``) Python puts ``pdf/`` on sys.path[0],
# not the project root, so ``from core import …`` would silently fail and the
# script would fall back to ephemeral self-signed without explanation. The
# bootstrap below ensures the project root is on sys.path whether the module
# is run as a script, as ``python -m pdf.evidence_pades_sign``, or imported.
import sys as _sys
from pathlib import Path as _Path
_PROJECT_ROOT = _Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in _sys.path:
    _sys.path.insert(0, str(_PROJECT_ROOT))

try:
    from core import evidence_pki
    PKI_AVAILABLE = True
except ImportError:
    PKI_AVAILABLE = False


# ══════════════════════════════════════════════════════════════════════════════
# § 1  CONSTANTS
# ══════════════════════════════════════════════════════════════════════════════

# Default public TSA used when none is supplied. DigiCert's free, unauthenticated
# RFC 3161 endpoint.
DEFAULT_TSA_URL = "http://timestamp.digicert.com"

# Known-good public RFC 3161 TSAs. Informational only — used in the CLI help.
KNOWN_PUBLIC_TSAS = {
    "http://timestamp.digicert.com",
    "http://timestamp.sectigo.com",
    "http://timestamp.globalsign.com/tsa/r6advanced1",
    "http://rfc3161.ai.moda",
    "https://freetsa.org/tsr",
}

# Default A4 signature-field placement (PDF points). The orchestrator can
# override via the `signature_box` parameter to match its own page geometry.
#   x = 56.7  pt  (≈ 20 mm from the left edge — matches MARGIN_L)
#   y = 65.85 pt  (≈ 25 mm from the bottom, minus 5 pt for visual breathing)
#   x2 = 538.6 pt (right edge minus 20 mm margin)
#   y2 = 110.85 pt
DEFAULT_SIG_BOX_A4: tuple = (56.7, 65.85, 538.58, 110.85)


# ══════════════════════════════════════════════════════════════════════════════
# § 2  SIGNING CREDENTIALS  (full 3-tier chain via evidence_pki — optional)
# ══════════════════════════════════════════════════════════════════════════════

def build_signing_chain(
    signer_cn: str,
    signer_org: str,
    ca_dir: Optional[Path] = None,
    email: Optional[str] = None,
) -> dict:
    """Produce a full chain bundle (leaf + intermediate + root + CRLs).

    Wraps evidence_pki.load_chain_bundle() so this module is the single
    touchpoint for signing code. Returned dict shape matches the schema
    documented in evidence_pki.load_chain_bundle.

    Raises RuntimeError if evidence_pki is not importable — the caller should
    then supply signing_key_pem + leaf_cert_pem explicitly (and optionally a
    chain + CRLs for LTA).
    """
    if not PKI_AVAILABLE:
        raise RuntimeError(
            "evidence_pki module not found — either install it alongside "
            "this file or pass signing_key_pem + leaf_cert_pem explicitly."
        )
    return evidence_pki.load_chain_bundle(
        common_name=signer_cn,
        ca_dir=ca_dir or evidence_pki.DEFAULT_CA_DIR,
        org=signer_org,
        email=email,
    )


def generate_ephemeral_cert(
    common_name: str = "Digital Evidence System",
    org: str = "Forensic Lab",
) -> tuple[bytes, bytes]:
    """LEGACY: Single self-signed cert (no chain, no CA).

    Kept for backward compatibility with callers that don't use the demo
    CA. New code should use build_signing_chain() instead.

    NOTE: Self-signed certificates do not chain to a trusted root. A PDF
    signed with such a cert cannot reach PAdES-LT or LTA — there's nothing
    for the DSS to contain beyond the one cert itself.
    """
    key = rsa.generate_private_key(65537, 2048, default_backend())
    now = datetime.now(timezone.utc)
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME,         common_name),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME,   org),
        x509.NameAttribute(NameOID.COUNTRY_NAME,        "XX"),
    ])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now.replace(year=now.year + 10))
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None), critical=True
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, key_cert_sign=False, crl_sign=False,
                content_commitment=True, key_encipherment=False,
                data_encipherment=False, key_agreement=False,
                encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.EMAIL_PROTECTION]),
            critical=False,
        )
        .sign(key, hashes.SHA256(), default_backend())
    )
    key_pem  = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    return key_pem, cert_pem


# Backwards-compatible private aliases.
_build_signing_chain     = build_signing_chain
_generate_ephemeral_cert = generate_ephemeral_cert


# ══════════════════════════════════════════════════════════════════════════════
# § 3  TRUST ROOTS + VALIDATION CONTEXT
# ══════════════════════════════════════════════════════════════════════════════

def _pem_to_der_crl(crl_pem: bytes) -> bytes:
    """Strip the PEM armour off a CRL so asn1crypto can load the DER."""
    if b"-----BEGIN" not in crl_pem:
        return crl_pem
    _type_name, _headers, der = asn1_pem.unarmor(crl_pem)
    return der


def _load_public_tsa_trust_roots() -> list:
    """Load the Mozilla/certifi trust bundle as extra trust roots.

    Why: when the signing-time TSA is a commercial CA (DigiCert, Sectigo,
    GlobalSign, etc.), pyHanko must validate the TSA responder cert's chain
    before it can embed that chain into the DSS for LT/LTA. That chain
    terminates at a well-known public root (e.g. "DigiCert Assured ID Root
    CA"), which our demo CA obviously doesn't know about.

    Returns a list of asn1crypto.x509.Certificate objects, or an empty list
    if certifi isn't installed (in which case LTA with a public TSA will
    fail and the code falls back to B-T automatically — still correct,
    just not optimal).
    """
    try:
        import certifi
    except ImportError:
        return []
    try:
        with open(certifi.where(), "rb") as fh:
            bundle_pem = fh.read()
        # load_certs_from_pemder_data handles concatenated-PEM bundles
        return list(load_certs_from_pemder_data(bundle_pem))
    except Exception:
        return []


# Cache the trust bundle load — ~160 KB / ~150 certs; parsing it on every
# signing call would be wasteful.
_PUBLIC_TRUST_ROOTS_CACHE: Optional[list] = None


def _public_trust_roots() -> list:
    global _PUBLIC_TRUST_ROOTS_CACHE
    if _PUBLIC_TRUST_ROOTS_CACHE is None:
        _PUBLIC_TRUST_ROOTS_CACHE = _load_public_tsa_trust_roots()
    return _PUBLIC_TRUST_ROOTS_CACHE


def build_validation_context(
    root_cert_pem: bytes,
    intermediate_cert_pem: Optional[bytes] = None,
    extra_crls_pem: Optional[list[bytes]] = None,
    allow_fetching: bool = True,
    include_public_trust_roots: bool = True,
) -> ValidationContext:
    """Build a pyhanko_certvalidator ValidationContext for LTV.

    Parameters
    ----------
    root_cert_pem
        Trust anchor for the signer (our demo root CA, or whichever root
        ultimately signed the leaf).
    intermediate_cert_pem
        Included as an "extra" non-trusted cert so path building can
        complete without fetching.
    extra_crls_pem
        CRLs to pre-embed (DER or PEM). pyHanko includes these in the
        signature's DSS dictionary.
    allow_fetching
        If True, pyHanko will hit OCSP/CRL URLs declared in certs it
        encounters. REQUIRED for PAdES-LT/LTA with a public TSA — pyHanko
        has to fetch the TSA chain's revocation info at signing time and
        embed it into the DSS. The demo CA's certs declare no AIA/CRLDP so
        network fetching is a no-op for them.
    include_public_trust_roots
        If True (default), also adds the Mozilla trust bundle so the TSA's
        chain (e.g. DigiCert Assured ID Root CA) can be validated. This is
        what unlocks PAdES-LTA with a public TSA.

    revocation_mode defaults to "soft-fail" in pyhanko_certvalidator; that's
    the right choice here because demo certs declare no AIA/CRLDP and
    failure to fetch revocation for them should not abort signing.
    """
    root_asn1 = next(iter(load_certs_from_pemder_data(root_cert_pem)))
    other_certs = []
    if intermediate_cert_pem:
        other_certs.append(
            next(iter(load_certs_from_pemder_data(intermediate_cert_pem)))
        )

    crl_objs = []
    for crl_pem in (extra_crls_pem or []):
        der = _pem_to_der_crl(crl_pem)
        crl_objs.append(asn1_crl.CertificateList.load(der))

    extra_roots = _public_trust_roots() if include_public_trust_roots else []

    return ValidationContext(
        trust_roots       = [root_asn1],
        extra_trust_roots = extra_roots,
        other_certs       = other_certs,
        crls              = crl_objs,
        allow_fetching    = allow_fetching,
        revocation_mode   = "soft-fail",
    )


# Backwards-compatible private alias.
_build_validation_context = build_validation_context


# ══════════════════════════════════════════════════════════════════════════════
# § 4  TSA PRE-PROBE
# ══════════════════════════════════════════════════════════════════════════════

def probe_tsa(tsa_url: str, timeout: float = 3.0) -> bool:
    """Cheap reachability check for a TSA URL.

    Opens a TCP connection to the host:port and closes it immediately. This
    is NOT a full RFC 3161 round-trip (which would require a real
    TimeStampReq and response), but it reliably catches the common "offline"
    case without adding a second HTTP hop before every signing.

    Useful for callers (and the orchestrator) that want to advertise the
    target PAdES level accurately BEFORE committing to the signing pass —
    e.g. so a report body can say "Target: B-LTA" if and only if the TSA
    is at least reachable.

    If this probe returns True but the actual signing TSA call later
    fails, sign_pdf_pades() still falls back gracefully and reports the
    achieved level in the returned info dict.
    """
    import socket as _sock
    from urllib.parse import urlparse
    try:
        u = urlparse(tsa_url)
        host = u.hostname
        if not host:
            return False
        port = u.port or (443 if u.scheme == "https" else 80)
        with _sock.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


# Backwards-compatible private alias.
_probe_tsa = probe_tsa


# ══════════════════════════════════════════════════════════════════════════════
# § 5  PAdES SIGNING  (B / B-T / B-LT / B-LTA with automatic fallback)
# ══════════════════════════════════════════════════════════════════════════════

async def sign_pdf_pades(
    pdf_bytes: bytes,
    *,
    signing_key_pem:       bytes,
    leaf_cert_pem:         bytes,
    intermediate_cert_pem: Optional[bytes] = None,
    root_cert_pem:         Optional[bytes] = None,
    extra_crls_pem:        Optional[list[bytes]] = None,
    tsa_url:               Optional[str]   = None,
    reason:                str             = "Forensic Evidence — Chain of Custody",
    location:              str             = "Forensic Lab",
    signer_name:           str             = "Digital Evidence System",
    field_name:            str             = "EvidenceSignature",
    signature_box:         Optional[tuple] = None,
) -> tuple[bytes, dict]:
    """Apply the highest achievable PAdES level to *pdf_bytes*.

    Attempt order, with graceful degradation:

        1. PAdES-B-LTA   (needs: TSA reachable + full chain + root trust)
        2. PAdES-B-T     (needs: TSA reachable)
        3. PAdES-B       (always — plain signature only)

    Parameters
    ----------
    pdf_bytes
        Any PDF — does not have to come from evidence_report_pdf.py. The
        only requirement is that it parses as a valid PDF.
    signing_key_pem, leaf_cert_pem
        PEM bytes of the leaf signing credentials. Required.
    intermediate_cert_pem, root_cert_pem
        Chain pieces (PEM). Required to reach B-LT or B-LTA.
    extra_crls_pem
        Optional list of PEM-encoded CRLs to pre-embed in the DSS. Useful
        for self-signed chains where there's no public OCSP/CRL endpoint
        to fetch from.
    tsa_url
        RFC 3161 TSA endpoint. None → plain PAdES-B (no timestamp, no LTV).
    reason, location, signer_name
        Metadata stamped into the PAdES signature dictionary.
    field_name
        Signature-field name in the PDF AcroForm. Default "EvidenceSignature".
    signature_box
        (x1, y1, x2, y2) tuple in PDF points for the visible signature
        field. Default: DEFAULT_SIG_BOX_A4 (bottom of an A4 page).

    Returns
    -------
    (signed_pdf_bytes, info) where info is a dict:
        {
          "level":          "B-LTA" | "B-T" | "B",
          "tsa_url":        str | None,
          "tsa_used":       bool,
          "ltv_embedded":   bool,
          "chain_length":   int,
          "fallback_from":  Optional[str]   # only present on fallback
          "fallback_error": Optional[str]   # only present on fallback
        }
    """
    if signature_box is None:
        signature_box = DEFAULT_SIG_BOX_A4

    info: dict = {
        "level":        "B",
        "tsa_url":      tsa_url,
        "tsa_used":     False,
        "ltv_embedded": False,
        "chain_length": 1,
    }

    # ── 1. Load the signer with the cert chain ──────────────────────────────
    # pyHanko's SimpleSigner wants filesystem paths. Write everything to a
    # tempdir scoped to the function, cleaned up on exit.
    with tempfile.TemporaryDirectory() as td:
        key_path  = os.path.join(td, "signing_key.pem")
        leaf_path = os.path.join(td, "signing_cert.pem")
        with open(key_path,  "wb") as f: f.write(signing_key_pem)
        with open(leaf_path, "wb") as f: f.write(leaf_cert_pem)

        chain_files: list[str] = []
        if intermediate_cert_pem:
            ip = os.path.join(td, "intermediate.pem")
            with open(ip, "wb") as f: f.write(intermediate_cert_pem)
            chain_files.append(ip)
            info["chain_length"] += 1
        if root_cert_pem:
            rp = os.path.join(td, "root.pem")
            with open(rp, "wb") as f: f.write(root_cert_pem)
            chain_files.append(rp)
            info["chain_length"] += 1

        signer = signers.SimpleSigner.load(
            key_path,
            leaf_path,
            ca_chain_files=tuple(chain_files),
            prefer_pss=True,
        )

        # ── 2. Add the visible signature field (outside the attempt loop so
        #       each retry signs into the same field, not a new one) ─────────
        field_buf = io.BytesIO(pdf_bytes)
        w_field   = IncrementalPdfFileWriter(field_buf)
        pdf_fields.append_signature_field(
            w_field,
            sig_field_spec=pdf_fields.SigFieldSpec(
                sig_field_name=field_name,
                on_page=0,
                box=signature_box,
            ),
        )
        after_field = io.BytesIO()
        w_field.write(after_field)
        pdf_with_field = after_field.getvalue()

        # ── 3. Try levels from highest to lowest ───────────────────────────
        # 3a. LTA (B-LTA): TSA + LTV + document timestamp
        if tsa_url and root_cert_pem:
            try:
                timestamper = HTTPTimeStamper(url=tsa_url, timeout=15)
                vc = build_validation_context(
                    root_cert_pem         = root_cert_pem,
                    intermediate_cert_pem = intermediate_cert_pem,
                    extra_crls_pem        = extra_crls_pem,
                    allow_fetching        = True,
                )
                meta = PdfSignatureMetadata(
                    field_name            = field_name,
                    reason                = reason,
                    location              = location,
                    name                  = signer_name,
                    subfilter             = pdf_fields.SigSeedSubFilter.PADES,
                    md_algorithm          = "sha256",
                    embed_validation_info = True,
                    use_pades_lta         = True,
                    validation_context    = vc,
                )
                w_sign = IncrementalPdfFileWriter(io.BytesIO(pdf_with_field))
                out    = io.BytesIO()
                await signers.async_sign_pdf(
                    w_sign, meta, signer=signer,
                    timestamper=timestamper, output=out,
                )
                info.update(level="B-LTA", tsa_used=True, ltv_embedded=True)
                return out.getvalue(), info
            except Exception as exc:
                info["fallback_from"]  = "B-LTA"
                info["fallback_error"] = f"{type(exc).__name__}: {exc}"
                print(f"[pades] LTA signing failed ({type(exc).__name__}: {exc}); "
                      "falling back to B-T…")

        # 3b. B-T: TSA timestamp only, no DSS
        if tsa_url:
            try:
                timestamper = HTTPTimeStamper(url=tsa_url, timeout=15)
                meta = PdfSignatureMetadata(
                    field_name   = field_name,
                    reason       = reason,
                    location     = location,
                    name         = signer_name,
                    subfilter    = pdf_fields.SigSeedSubFilter.PADES,
                    md_algorithm = "sha256",
                )
                w_sign = IncrementalPdfFileWriter(io.BytesIO(pdf_with_field))
                out    = io.BytesIO()
                await signers.async_sign_pdf(
                    w_sign, meta, signer=signer,
                    timestamper=timestamper, output=out,
                )
                info.update(level="B-T", tsa_used=True, ltv_embedded=False)
                if "fallback_from" not in info:
                    info["fallback_from"]  = "B-T"   # was tried as primary
                    info["fallback_error"] = None
                return out.getvalue(), info
            except Exception as exc:
                prev_err = info.get("fallback_error")
                info["fallback_from"]  = (info.get("fallback_from") or "B-T")
                info["fallback_error"] = (
                    (prev_err + " | " if prev_err else "")
                    + f"B-T: {type(exc).__name__}: {exc}"
                )
                print(f"[pades] B-T signing failed ({type(exc).__name__}: {exc}); "
                      "falling back to plain B…")

        # 3c. B: plain PAdES-B (no TSA, no LTV)
        meta = PdfSignatureMetadata(
            field_name   = field_name,
            reason       = reason,
            location     = location,
            name         = signer_name,
            subfilter    = pdf_fields.SigSeedSubFilter.PADES,
            md_algorithm = "sha256",
        )
        w_sign = IncrementalPdfFileWriter(io.BytesIO(pdf_with_field))
        out    = io.BytesIO()
        await signers.async_sign_pdf(w_sign, meta, signer=signer, output=out)
        info["level"] = "B"
        return out.getvalue(), info


# Backwards-compatible private alias.
_sign_pades_lta = sign_pdf_pades


# ══════════════════════════════════════════════════════════════════════════════
# § 6  SYNC CONVENIENCE WRAPPER
# ══════════════════════════════════════════════════════════════════════════════

def sign_pdf_pades_sync(*args, **kwargs) -> tuple[bytes, dict]:
    """Synchronous wrapper around sign_pdf_pades() for callers that don't
    want to deal with asyncio. Equivalent to asyncio.run(sign_pdf_pades(…))."""
    return asyncio.run(sign_pdf_pades(*args, **kwargs))


# ══════════════════════════════════════════════════════════════════════════════
# § 7  CLI ENTRY POINT  (sign any PDF — does not care where it came from)
# ══════════════════════════════════════════════════════════════════════════════

def _cli() -> None:
    import argparse
    import sys
    import textwrap

    parser = argparse.ArgumentParser(
        description="PAdES-sign any PDF (B / B-T / B-LT / B-LTA, with graceful fallback).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(f"""\
        Examples:
          # Sign with the demo CA (cached under keys/ca/):
          python evidence_pades_sign.py --pdf draft.pdf --signer "Det. Smith"

          # Sign with your own chain:
          python evidence_pades_sign.py --pdf draft.pdf \\
              --key    keys/signing_key.pem \\
              --cert   keys/signing_cert.pem \\
              --intermediate keys/intermediate.pem \\
              --root         keys/root.pem \\
              --tsa-url      http://timestamp.digicert.com \\
              --out    /tmp/signed.pdf

          # Force plain PAdES-B (no TSA, no LTV) — offline tests:
          python evidence_pades_sign.py --pdf draft.pdf --no-tsa --no-demo-ca \\
              --key key.pem --cert cert.pem

        Default TSA URL: {DEFAULT_TSA_URL}
        Known-good public TSAs:
          {chr(10).join('  ' + u for u in sorted(KNOWN_PUBLIC_TSAS))}
        """),
    )
    parser.add_argument("--pdf",      required=True, help="Path to PDF to sign")
    parser.add_argument("--out",      default=None,  help="Output PDF path "
                        "(default: <pdf stem>_signed.pdf)")
    parser.add_argument("--key",      default=None,  help="PEM leaf private key")
    parser.add_argument("--cert",     default=None,  help="PEM leaf certificate")
    parser.add_argument("--intermediate", default=None, help="PEM intermediate CA cert")
    parser.add_argument("--root",     default=None,  help="PEM root CA cert "
                        "(trust anchor — required for PAdES-LTA)")
    parser.add_argument("--signer",   default="Digital Evidence System",
                        help="Signer name (also used as leaf CN if demo CA issues one)")
    parser.add_argument("--location", default="Forensic Lab", help="Signing location")
    parser.add_argument("--reason",   default="Forensic Evidence — Chain of Custody",
                        help="Reason embedded in the PAdES signature dict")
    parser.add_argument("--tsa-url",  default=DEFAULT_TSA_URL,
                        help=f"RFC 3161 TSA endpoint (default: {DEFAULT_TSA_URL})")
    parser.add_argument("--no-tsa",   action="store_true",
                        help="Disable TSA (forces PAdES-B, no timestamp, no LTV)")
    parser.add_argument("--ca-dir",   default=None,
                        help="Demo-CA directory (default: keys/ca/)")
    parser.add_argument("--no-demo-ca", action="store_true",
                        help="Disable demo-CA issuance; requires --key/--cert explicitly")
    args = parser.parse_args()

    pdf_in = Path(args.pdf)
    if not pdf_in.exists():
        sys.exit(f"[ERROR] PDF not found: {pdf_in}")

    # ── Resolve credentials ──────────────────────────────────────────────────
    key_pem  = Path(args.key).read_bytes()  if args.key  else None
    cert_pem = Path(args.cert).read_bytes() if args.cert else None
    ica_pem  = Path(args.intermediate).read_bytes() if args.intermediate else None
    root_pem = Path(args.root).read_bytes()         if args.root         else None
    extra_crls = None

    if key_pem is None or cert_pem is None:
        if not args.no_demo_ca and PKI_AVAILABLE:
            print("[pades] No credentials supplied — using demo CA chain.")
            bundle = build_signing_chain(
                signer_cn  = args.signer,
                signer_org = args.location,
                ca_dir     = Path(args.ca_dir) if args.ca_dir else None,
            )
            key_pem  = bundle["leaf_key_pem"]
            cert_pem = bundle["leaf_cert_pem"]
            ica_pem  = ica_pem  or bundle["intermediate_cert_pem"]
            root_pem = root_pem or bundle["root_cert_pem"]
            extra_crls = [
                bundle["crl_signed_by_root"],
                bundle["crl_signed_by_intermediate"],
            ]
        else:
            print("[pades] No credentials and demo CA disabled — using ephemeral self-signed cert.")
            print("[pades] WARNING: Self-signed (no chain) — cannot reach PAdES-LT/LTA.")
            key_pem, cert_pem = generate_ephemeral_cert(
                common_name=args.signer, org=args.location,
            )

    # ── Probe TSA so we can tell the user what to expect ─────────────────────
    tsa_url = None if args.no_tsa else args.tsa_url
    if tsa_url and not probe_tsa(tsa_url):
        print(f"[pades] TSA {tsa_url} unreachable — will fall back to PAdES-B.")
        tsa_url = None

    # ── Sign ────────────────────────────────────────────────────────────────
    pdf_bytes = pdf_in.read_bytes()
    print(f"[pades] Signing {pdf_in} ({len(pdf_bytes):,} bytes)…")
    signed, sig_info = asyncio.run(sign_pdf_pades(
        pdf_bytes,
        signing_key_pem       = key_pem,
        leaf_cert_pem         = cert_pem,
        intermediate_cert_pem = ica_pem,
        root_cert_pem         = root_pem,
        extra_crls_pem        = extra_crls,
        tsa_url               = tsa_url,
        reason                = args.reason,
        location              = args.location,
        signer_name           = args.signer,
    ))

    out_path = Path(args.out) if args.out else pdf_in.parent / (pdf_in.stem + "_signed.pdf")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(signed)
    print(f"[pades] Wrote: {out_path}")
    print(f"[pades] Achieved PAdES level: {sig_info['level']}  "
          f"(TSA: {'yes' if sig_info['tsa_used'] else 'no'}, "
          f"LTV: {'yes' if sig_info['ltv_embedded'] else 'no'}, "
          f"chain: {sig_info['chain_length']} cert{'s' if sig_info['chain_length'] != 1 else ''})")
    if sig_info.get("fallback_from") and sig_info.get("fallback_error"):
        print(f"[pades] Note: {sig_info['fallback_from']} signing fell back — "
              f"{sig_info['fallback_error']}")


if __name__ == "__main__":
    _cli()
