"""
╔══════════════════════════════════════════════════════════════════════════════╗
║   EVIDENCE PKI  v1.0                                                         ║
║   Student-friendly 3-tier self-signed CA for PAdES-LTA signing               ║
║                                                                              ║
║   Produces a persistent certificate hierarchy:                               ║
║                                                                              ║
║        ┌──────────────────────────────────────┐                              ║
║        │  Evidence Demo Root CA (RSA-4096)    │  self-signed, 10-year        ║
║        │  keyUsage: keyCertSign, cRLSign      │  CA=TRUE, pathlen=1          ║
║        └──────────────────┬───────────────────┘                              ║
║                           │ signs                                            ║
║        ┌──────────────────▼───────────────────┐                              ║
║        │  Evidence Demo Intermediate CA       │  5-year                      ║
║        │  (RSA-3072)                          │  CA=TRUE, pathlen=0          ║
║        │  keyUsage: keyCertSign, cRLSign      │                              ║
║        └──────────────────┬───────────────────┘                              ║
║                           │ signs                                            ║
║        ┌──────────────────▼───────────────────┐                              ║
║        │  Investigator Signing Cert           │  1-year                      ║
║        │  (RSA-2048)                          │  CA=FALSE                    ║
║        │  keyUsage: digitalSignature,         │                              ║
║        │            contentCommitment         │  (== non-repudiation)        ║
║        │  extKeyUsage: emailProtection,       │                              ║
║        │               documentSigning        │                              ║
║        └──────────────────────────────────────┘                              ║
║                                                                              ║
║   Why three tiers?                                                           ║
║     • Mirrors a real-world PKI hierarchy (Root → Sub-CA → End-entity).       ║
║     • The root key never touches day-to-day signing operations — it only     ║
║       signs the intermediate once, then can be kept offline.                 ║
║     • If the intermediate's key is ever compromised, it can be revoked       ║
║       without reissuing the root.                                            ║
║                                                                              ║
║   LTV support:                                                               ║
║     • Every cert has Subject Key Identifier + Authority Key Identifier       ║
║       (required for pyhanko_certvalidator to link the chain).                ║
║     • generate_empty_crl() produces freshly-signed empty CRLs on demand,     ║
║       which signing code embeds in the PDF's DSS dictionary so validators    ║
║       can confirm "no revocation at signing time" without network access.    ║
║                                                                              ║
║   Why this is a DEMO, not a real CA:                                         ║
║     • The CA keys live on disk unencrypted (0o600 but still at rest).        ║
║       Real CAs use HSMs.                                                     ║
║     • No AIA / CRLDP extensions — we don't run an OCSP responder or host     ║
║       CRLs over HTTP. We embed them directly into each signed PDF instead.   ║
║     • No cert transparency logs, no subscriber agreements, no CPS, etc.      ║
║                                                                              ║
║   Idempotency:                                                               ║
║     ensure_demo_ca() is safe to call repeatedly. If the CA already exists    ║
║     on disk, it is loaded and reused. Only the FIRST call does keygen (slow).║
╚══════════════════════════════════════════════════════════════════════════════╝
"""

from __future__ import annotations

import os
import re
import stat
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


# ── Defaults ──────────────────────────────────────────────────────────────────
DEFAULT_CA_DIR    = Path("keys") / "ca"
DEFAULT_COUNTRY   = "XX"
DEFAULT_ROOT_CN   = "Evidence Demo Root CA"
DEFAULT_INTER_CN  = "Evidence Demo Intermediate CA"
DEFAULT_ORG       = "Digital Evidence Chain of Custody Project"

ROOT_KEY_BITS     = 4096
INTER_KEY_BITS    = 3072
LEAF_KEY_BITS     = 2048

ROOT_VALIDITY     = timedelta(days=3650)   # 10 years
INTER_VALIDITY    = timedelta(days=1825)   # 5 years
LEAF_VALIDITY     = timedelta(days=365)    # 1 year
CRL_VALIDITY      = timedelta(days=365)

# Unencrypted storage — documented in the docstring at the top of the file.
# Real CAs put CA keys on an HSM. For a demo, 0o600 at rest is the compromise.
PRIV_KEY_MODE     = 0o600
PUB_FILE_MODE     = 0o644

# Document-signing EKU (RFC 9336).  Some viewers (Acrobat) check for this on
# AATL-enrolled certs; adding it costs nothing and is harmless for others.
_DOCUMENT_SIGNING_OID = x509.ObjectIdentifier("1.3.6.1.5.5.7.3.36")


# ══════════════════════════════════════════════════════════════════════════════
# § 1  ATOMIC WRITE HELPERS
# ══════════════════════════════════════════════════════════════════════════════

def _atomic_write(path: Path, data: bytes, mode: int) -> None:
    """Write *data* to *path* atomically (tempfile + fsync + rename) at *mode*.

    Why atomic: a process killed mid-write must never leave a half-written
    key or cert on disk — that would break every subsequent signing attempt
    in a way that's hard to diagnose.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(path.parent), prefix=".tmp_" + path.name + "_"
    )
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, mode)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except FileNotFoundError:
            pass
        raise


def _safe_name(name: str) -> str:
    """Make *name* safe to use as a filename stem.

    Strips anything that isn't [A-Za-z0-9_-] and truncates to 80 chars.
    """
    cleaned = re.sub(r"[^A-Za-z0-9_\-]+", "_", name).strip("_")
    return (cleaned or "leaf")[:80]


# ══════════════════════════════════════════════════════════════════════════════
# § 2  PEM SERIALISATION
# ══════════════════════════════════════════════════════════════════════════════

def _key_to_pem(key: rsa.RSAPrivateKey) -> bytes:
    """Unencrypted PKCS#8 PEM.  File permissions (0o600) are our protection."""
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def _cert_to_pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def _key_from_pem(pem: bytes) -> rsa.RSAPrivateKey:
    key = serialization.load_pem_private_key(pem, password=None, backend=default_backend())
    if not isinstance(key, rsa.RSAPrivateKey):
        raise TypeError("Expected an RSA private key")
    return key


def _cert_from_pem(pem: bytes) -> x509.Certificate:
    return x509.load_pem_x509_certificate(pem, default_backend())


# ══════════════════════════════════════════════════════════════════════════════
# § 3  CERTIFICATE BUILDERS
# ══════════════════════════════════════════════════════════════════════════════

def _name(common_name: str, org: str, country: str) -> x509.Name:
    return x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME,      country),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, org),
        x509.NameAttribute(NameOID.COMMON_NAME,       common_name),
    ])


def _make_root_cert(
    root_key: rsa.RSAPrivateKey,
    common_name: str,
    org: str,
    country: str,
) -> x509.Certificate:
    now = datetime.now(timezone.utc)
    subject = issuer = _name(common_name, org, country)
    ski = x509.SubjectKeyIdentifier.from_public_key(root_key.public_key())
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(root_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))  # clock-skew tolerance
        .not_valid_after(now + ROOT_VALIDITY)
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(ski, critical=False)
        # Root is self-signed so AKI == SKI (per RFC 5280 §4.2.1.1).
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()),
            critical=False,
        )
        .sign(root_key, hashes.SHA384(), default_backend())
    )


def _make_intermediate_cert(
    inter_key: rsa.RSAPrivateKey,
    root_key: rsa.RSAPrivateKey,
    root_cert: x509.Certificate,
    common_name: str,
    org: str,
    country: str,
) -> x509.Certificate:
    now = datetime.now(timezone.utc)
    subject = _name(common_name, org, country)
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(root_cert.subject)
        .public_key(inter_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + INTER_VALIDITY)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(inter_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()),
            critical=False,
        )
        .sign(root_key, hashes.SHA256(), default_backend())
    )


def _make_leaf_cert(
    leaf_key: rsa.RSAPrivateKey,
    inter_key: rsa.RSAPrivateKey,
    inter_cert: x509.Certificate,
    common_name: str,
    org: str,
    country: str,
    email: Optional[str] = None,
) -> x509.Certificate:
    now = datetime.now(timezone.utc)
    subject = _name(common_name, org, country)

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(inter_cert.subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + LEAF_VALIDITY)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=True,     # == RFC 5280 "non-repudiation"
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([
                ExtendedKeyUsageOID.EMAIL_PROTECTION,   # CAdES / S/MIME compat
                _DOCUMENT_SIGNING_OID,                  # RFC 9336 document signing
            ]),
            critical=False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(inter_key.public_key()),
            critical=False,
        )
    )
    if email:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.RFC822Name(email)]),
            critical=False,
        )
    return builder.sign(inter_key, hashes.SHA256(), default_backend())


# ══════════════════════════════════════════════════════════════════════════════
# § 4  CRL BUILDER  (empty, freshly-signed)
# ══════════════════════════════════════════════════════════════════════════════

def generate_empty_crl(ca_key_pem: bytes, ca_cert_pem: bytes) -> bytes:
    """Build an EMPTY CRL signed by the given CA, PEM-encoded.

    "Empty" means no revoked entries — asserting "as of now, nothing is revoked".
    This is the right thing to embed alongside a fresh signature.

    Returns PEM bytes; signing code typically converts this to DER before
    passing it to pyhanko_certvalidator's ValidationContext.
    """
    ca_key  = _key_from_pem(ca_key_pem)
    ca_cert = _cert_from_pem(ca_cert_pem)
    now     = datetime.now(timezone.utc)

    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca_cert.subject)
        .last_update(now - timedelta(minutes=5))
        .next_update(now + CRL_VALIDITY)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        # Monotonic CRL number — using unix-epoch seconds keeps it unique
        # across invocations without any state on disk.
        .add_extension(x509.CRLNumber(int(now.timestamp())), critical=False)
    )
    crl = builder.sign(ca_key, hashes.SHA256(), default_backend())
    return crl.public_bytes(serialization.Encoding.PEM)


# ══════════════════════════════════════════════════════════════════════════════
# § 5  PUBLIC API — CA BOOTSTRAP
# ══════════════════════════════════════════════════════════════════════════════

class CAPaths:
    """Canonical path layout inside the CA directory."""

    def __init__(self, ca_dir: Path):
        self.dir         = Path(ca_dir)
        self.root_key    = self.dir / "root_key.pem"
        self.root_cert   = self.dir / "root_cert.pem"
        self.inter_key   = self.dir / "intermediate_key.pem"
        self.inter_cert  = self.dir / "intermediate_cert.pem"
        self.leaves_dir  = self.dir / "leaves"

    def leaf_key(self, cn: str)  -> Path: return self.leaves_dir / f"{_safe_name(cn)}_key.pem"
    def leaf_cert(self, cn: str) -> Path: return self.leaves_dir / f"{_safe_name(cn)}_cert.pem"


def ensure_demo_ca(
    ca_dir: Path | str = DEFAULT_CA_DIR,
    root_common_name:   str = DEFAULT_ROOT_CN,
    inter_common_name:  str = DEFAULT_INTER_CN,
    org:                str = DEFAULT_ORG,
    country:            str = DEFAULT_COUNTRY,
    verbose:            bool = True,
) -> CAPaths:
    """Ensure a root + intermediate CA exists in *ca_dir*.

    • If all four files (root_key, root_cert, intermediate_key, intermediate_cert)
      are present, they are loaded and validated, and the function returns
      without generating new keys. This is the fast/common path.
    • If any are missing, a FRESH CA is generated. This means if you delete
      (say) just the intermediate, the whole CA is regenerated — this is
      intentional, since a dangling root without an intermediate is useless
      for our signing workflow.

    Keygen for a 4096-bit root takes a few seconds on modern hardware.
    """
    paths = CAPaths(Path(ca_dir))
    paths.dir.mkdir(parents=True, exist_ok=True)
    paths.leaves_dir.mkdir(parents=True, exist_ok=True)

    need_regen = not all(
        p.exists() for p in (paths.root_key, paths.root_cert,
                             paths.inter_key, paths.inter_cert)
    )

    if not need_regen:
        # Validate what's on disk by loading it. If anything is corrupt, fall
        # through to regeneration — safer than signing with junk.
        try:
            _key_from_pem(paths.root_key.read_bytes())
            _cert_from_pem(paths.root_cert.read_bytes())
            _key_from_pem(paths.inter_key.read_bytes())
            _cert_from_pem(paths.inter_cert.read_bytes())
            if verbose:
                print(f"[pki] Reusing existing CA at {paths.dir}")
            return paths
        except Exception as exc:
            if verbose:
                print(f"[pki] Existing CA looks corrupt ({type(exc).__name__}); regenerating.")
            need_regen = True

    if verbose:
        print(f"[pki] Generating fresh CA at {paths.dir}  "
              f"(root={ROOT_KEY_BITS}b, intermediate={INTER_KEY_BITS}b)…")

    # Root
    root_key  = rsa.generate_private_key(65537, ROOT_KEY_BITS, default_backend())
    root_cert = _make_root_cert(root_key, root_common_name, org, country)

    # Intermediate, signed by root
    inter_key  = rsa.generate_private_key(65537, INTER_KEY_BITS, default_backend())
    inter_cert = _make_intermediate_cert(
        inter_key, root_key, root_cert, inter_common_name, org, country
    )

    # Persist (atomic, correct modes)
    _atomic_write(paths.root_key,   _key_to_pem(root_key),   PRIV_KEY_MODE)
    _atomic_write(paths.root_cert,  _cert_to_pem(root_cert), PUB_FILE_MODE)
    _atomic_write(paths.inter_key,  _key_to_pem(inter_key),  PRIV_KEY_MODE)
    _atomic_write(paths.inter_cert, _cert_to_pem(inter_cert), PUB_FILE_MODE)

    if verbose:
        print(f"[pki] Root CA serial:         {hex(root_cert.serial_number)}")
        print(f"[pki] Intermediate CA serial: {hex(inter_cert.serial_number)}")

    return paths


# ══════════════════════════════════════════════════════════════════════════════
# § 6  PUBLIC API — LEAF ISSUANCE
# ══════════════════════════════════════════════════════════════════════════════

def issue_leaf_cert(
    common_name: str,
    *,
    ca_dir:  Path | str = DEFAULT_CA_DIR,
    org:     str = DEFAULT_ORG,
    country: str = DEFAULT_COUNTRY,
    email:   Optional[str] = None,
    reuse:   bool = True,
    verbose: bool = True,
) -> tuple[bytes, bytes]:
    """Issue (or reuse) a leaf signing certificate for *common_name*.

    Parameters
    ----------
    common_name : subject CN of the leaf.  Also used to derive the filename
                  (sanitised — unsafe characters are replaced).
    reuse       : if True (default) and a leaf with this CN is already cached
                  on disk AND still valid for >=30 days, it is reused.
                  If False (or the cached leaf is expiring), a fresh one is
                  issued with a new keypair.

    Returns (leaf_key_pem, leaf_cert_pem).
    """
    paths = ensure_demo_ca(ca_dir=ca_dir, org=org, country=country, verbose=verbose)
    key_path  = paths.leaf_key(common_name)
    cert_path = paths.leaf_cert(common_name)

    if reuse and key_path.exists() and cert_path.exists():
        try:
            cached_cert = _cert_from_pem(cert_path.read_bytes())
            remaining = cached_cert.not_valid_after_utc - datetime.now(timezone.utc)
            if remaining > timedelta(days=30):
                if verbose:
                    print(f"[pki] Reusing leaf cert for '{common_name}' "
                          f"(expires in {remaining.days} days)")
                return key_path.read_bytes(), cert_path.read_bytes()
            if verbose:
                print(f"[pki] Cached leaf for '{common_name}' expires in "
                      f"{remaining.days} days — reissuing.")
        except Exception:
            # Corrupt cache — fall through to reissue.
            pass

    if verbose:
        print(f"[pki] Issuing fresh leaf cert for '{common_name}' ({LEAF_KEY_BITS}b)…")

    inter_key  = _key_from_pem(paths.inter_key.read_bytes())
    inter_cert = _cert_from_pem(paths.inter_cert.read_bytes())

    leaf_key  = rsa.generate_private_key(65537, LEAF_KEY_BITS, default_backend())
    leaf_cert = _make_leaf_cert(
        leaf_key, inter_key, inter_cert, common_name, org, country, email=email
    )
    leaf_key_pem  = _key_to_pem(leaf_key)
    leaf_cert_pem = _cert_to_pem(leaf_cert)

    _atomic_write(key_path,  leaf_key_pem,  PRIV_KEY_MODE)
    _atomic_write(cert_path, leaf_cert_pem, PUB_FILE_MODE)

    if verbose:
        print(f"[pki] Leaf serial: {hex(leaf_cert.serial_number)}")

    return leaf_key_pem, leaf_cert_pem


# ══════════════════════════════════════════════════════════════════════════════
# § 7  PUBLIC API — LOAD FULL CHAIN (+ fresh CRLs)
# ══════════════════════════════════════════════════════════════════════════════

def load_chain_bundle(
    common_name: str,
    *,
    ca_dir:  Path | str = DEFAULT_CA_DIR,
    org:     str = DEFAULT_ORG,
    country: str = DEFAULT_COUNTRY,
    email:   Optional[str] = None,
    reuse:   bool = True,
    verbose: bool = True,
) -> dict:
    """One-call helper for signing code: returns everything needed for LTA.

    Output dict fields:
        leaf_key_pem        : PEM bytes of the leaf private key
        leaf_cert_pem       : PEM bytes of the leaf cert
        intermediate_cert_pem : PEM bytes of the intermediate CA cert
        root_cert_pem       : PEM bytes of the root CA cert
        intermediate_crl_pem: fresh empty CRL signed by the root (DER-convertible)
        root_crl_pem        : fresh empty CRL signed by the intermediate (leaf-level)

    Wait — read the CRL fields carefully. In X.509 terms:
        • A CRL issued by the ROOT lists revoked INTERMEDIATES.
        • A CRL issued by the INTERMEDIATE lists revoked LEAVES.
    So the field names below follow the "signed by X" convention:
        crl_signed_by_root         — asserts intermediate isn't revoked
        crl_signed_by_intermediate — asserts leaf isn't revoked
    Both are needed for a full LTV story.
    """
    # issue_leaf_cert() will ensure_demo_ca() internally — don't call it twice
    # here or we get duplicated "Reusing existing CA" log lines.
    leaf_key_pem, leaf_cert_pem = issue_leaf_cert(
        common_name, ca_dir=ca_dir, org=org, country=country,
        email=email, reuse=reuse, verbose=verbose,
    )
    paths = CAPaths(Path(ca_dir))

    root_key_pem  = paths.root_key.read_bytes()
    root_cert_pem = paths.root_cert.read_bytes()
    inter_key_pem = paths.inter_key.read_bytes()
    inter_cert_pem = paths.inter_cert.read_bytes()

    crl_signed_by_root         = generate_empty_crl(root_key_pem,  root_cert_pem)
    crl_signed_by_intermediate = generate_empty_crl(inter_key_pem, inter_cert_pem)

    return {
        "leaf_key_pem":           leaf_key_pem,
        "leaf_cert_pem":          leaf_cert_pem,
        "intermediate_cert_pem":  inter_cert_pem,
        "root_cert_pem":          root_cert_pem,
        "crl_signed_by_root":         crl_signed_by_root,
        "crl_signed_by_intermediate": crl_signed_by_intermediate,
    }


# ══════════════════════════════════════════════════════════════════════════════
# § 8  CLI SMOKE TEST
# ══════════════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    import argparse
    import tempfile as _tmp

    ap = argparse.ArgumentParser(description="Demo CA utilities — smoke test")
    ap.add_argument("--dir", default=None, help="CA directory (default: tempdir)")
    ap.add_argument("--cn",  default="Demo Investigator",
                    help="Leaf CN to issue")
    args = ap.parse_args()

    ca_dir = Path(args.dir) if args.dir else Path(_tmp.mkdtemp(prefix="demo_ca_"))
    print(f"[smoke] Using CA dir: {ca_dir}")

    bundle = load_chain_bundle(args.cn, ca_dir=ca_dir)

    print("\n[smoke] Chain bundle keys:")
    for k, v in bundle.items():
        print(f"  {k:<30} {len(v):>6} bytes")

    # Verify each cert parses and the chain links correctly
    leaf  = _cert_from_pem(bundle["leaf_cert_pem"])
    inter = _cert_from_pem(bundle["intermediate_cert_pem"])
    root  = _cert_from_pem(bundle["root_cert_pem"])

    print(f"\n[smoke] Leaf subject : {leaf.subject.rfc4514_string()}")
    print(f"[smoke] Leaf issuer  : {leaf.issuer.rfc4514_string()}")
    print(f"[smoke] Inter subject: {inter.subject.rfc4514_string()}")
    print(f"[smoke] Inter issuer : {inter.issuer.rfc4514_string()}")
    print(f"[smoke] Root subject : {root.subject.rfc4514_string()}")
    print(f"[smoke] Root issuer  : {root.issuer.rfc4514_string()}")

    assert leaf.issuer  == inter.subject, "Leaf is not signed by the intermediate!"
    assert inter.issuer == root.subject,  "Intermediate is not signed by the root!"
    assert root.subject == root.issuer,   "Root is not self-issued!"
    print("\n[smoke] Chain linkage OK ✓")

    # Verify CRL signatures by using cryptography's verification
    from cryptography.x509 import load_pem_x509_crl
    crl_r  = load_pem_x509_crl(bundle["crl_signed_by_root"],         default_backend())
    crl_i  = load_pem_x509_crl(bundle["crl_signed_by_intermediate"], default_backend())
    assert crl_r.is_signature_valid(root.public_key()),   "Root CRL signature invalid!"
    assert crl_i.is_signature_valid(inter.public_key()),  "Inter CRL signature invalid!"
    print("[smoke] CRL signatures verified ✓")

    print("\n[smoke] All checks passed.")