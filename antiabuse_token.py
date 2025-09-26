
"""
Anti-abuse email token utilities using HMAC-SHA-256 over a normalized email address.

Design goals:
- Deterministic and irreversible token suitable for blocklists.
- Strong defense against dictionary attacks via a secret "pepper" (HMAC key).
- Clear separation of concerns and testable, single-responsibility functions.
- No storage of raw email data alongside tokens.
"""

from __future__ import annotations

import base64
import binascii
import hmac
import hashlib
import unicodedata
from dataclasses import dataclass
from typing import Tuple, Optional


# ---- Normalization primitives -------------------------------------------------

def strip_outer_whitespace(raw: str) -> str:
    """Remove leading/trailing ASCII and Unicode whitespace."""
    # Python's str.strip handles Unicode whitespace. No locale dependence.
    return raw.strip()


def normalize_unicode_nfc(raw: str) -> str:
    """Normalize Unicode to NFC to achieve a canonical codepoint sequence."""
    return unicodedata.normalize("NFC", raw)


def split_local_domain(email: str) -> Tuple[str, str]:
    """
    Split email into local and domain parts using the first '@' as delimiter.
    Raise ValueError for malformed input.
    """
    if '@' not in email:
        raise ValueError("Email lacks '@' delimiter")
    local, domain = email.split('@', 1)
    if not local or not domain:
        raise ValueError("Email must have non-empty local and domain parts")
    return local, domain


def to_lower_ascii(s: str) -> str:
    """Lowercase using default Unicode rules (ASCII is a subset)."""
    return s.lower()


def normalize_domain_idna(domain: str) -> str:
    """
    Convert domain to IDNA (punycode) ASCII and lowercase.
    This implements a robust, RFC-compliant transformation compatible with
    internationalized domain names.
    """
    # Lowercase first (harmless), then encode with IDNA.
    domain = domain.lower()
    try:
        idna = domain.encode("idna").decode("ascii")
    except Exception as e:
        raise ValueError(f"Invalid domain for IDNA encoding: {domain!r}") from e
    return idna


def extract_and_normalize_domain(raw_email: str) -> str:
    """
    Extract domain from raw email address and normalize it.
    
    This is a convenience method that applies the full normalization pipeline
    to extract just the domain part:
    1) strip whitespace
    2) NFC normalization  
    3) split into local / domain
    4) domain -> IDNA + lowercase
    
    Args:
        raw_email: Raw email address string
        
    Returns:
        Normalized domain string (IDNA encoded, lowercased)
        
    Raises:
        ValueError: If email is malformed or domain is invalid
        
    Example:
        >>> extract_and_normalize_domain("  User@EXAMPLE.COM  ")
        'example.com'
        >>> extract_and_normalize_domain("test@münchen.de")
        'xn--mnchen-3ya.de'
    """
    s = strip_outer_whitespace(raw_email)
    s = normalize_unicode_nfc(s)
    _, domain = split_local_domain(s)
    return normalize_domain_idna(domain)


@dataclass(frozen=True)
class ProviderRules:
    """
    Provider-specific normalization rules for the *local* part.
    Configure consciously to avoid over-normalizing across domains.
    """
    strip_plus: bool = True          # Drop substring starting with '+'.
    strip_dots: bool = False         # Remove '.' characters.
    enforce_lowercase: bool = True   # Lowercase local part.


def normalize_local_part(local: str, rules: Optional[ProviderRules] = None) -> str:
    """
    Normalize the local part per configured rules.
    Notes:
      - According to RFC 5321/5322, the local part is case-sensitive in theory,
        but in practice most providers treat it as case-insensitive.
      - Rules like 'strip_plus' and 'strip_dots' SHOULD NOT be applied globally;
        only enable for providers where this equivalence is desired.
    """
    rules = rules or ProviderRules()

    # Lowercase if requested.
    if rules.enforce_lowercase:
        local = local.lower()

    # Strip everything after '+' (including '+') commonly used for tags.
    if rules.strip_plus:
        plus_idx = local.find('+')
        if plus_idx != -1:
            local = local[:plus_idx]

    # Optionally remove '.' characters (e.g., Gmail treats them as no-ops).
    if rules.strip_dots:
        local = local.replace('.', '')

    if not local:
        # Guard against producing an empty local part.
        raise ValueError("Local part became empty after normalization rules")

    return local


def reconstruct_normalized_email(local: str, domain: str) -> str:
    """Reconstruct normalized email from normalized local and domain parts."""
    return f"{local}@{domain}"


# ---- Message building and HMAC computation -----------------------------------

DEFAULT_PREFIX = "lalal.ai:antiabuse:v1:"


def build_domain_separated_message(normalized_email: str, prefix: str = DEFAULT_PREFIX) -> bytes:
    """
    Prepend a constant, purpose-specific prefix to the normalized email.
    This provides "domain separation" to avoid cross-protocol/key misuse.
    Returned value is UTF-8 encoded bytes suitable for HMAC input.
    """
    if not normalized_email:
        raise ValueError("normalized_email must be non-empty")
    return (prefix + normalized_email).encode('utf-8')


def hmac_sha256_digest(key: bytes, message: bytes) -> bytes:
    """
    Compute raw HMAC-SHA-256 digest.
    - key: secret pepper as bytes (do NOT store alongside tokens).
    - message: UTF-8 bytes of the domain-separated string.
    """
    if not key:
        raise ValueError("pepper (key) must be non-empty bytes")
    mac = hmac.new(key, message, hashlib.sha256)
    return mac.digest()


def encode_hex(digest: bytes) -> str:
    """Hex-encode digest (64 hex chars for full SHA-256)."""
    return binascii.hexlify(digest).decode('ascii')


def encode_base64url_nopad(digest: bytes) -> str:
    """Base64url encode without padding '=' characters."""
    b64 = base64.urlsafe_b64encode(digest).decode('ascii')
    return b64.rstrip('=')


# ---- Public API ---------------------------------------------------------------

@dataclass(frozen=True)
class TokenResult:
    """Value object for a computed token."""
    normalized_email: str
    message_prefix: str
    digest_bytes: bytes
    digest_hex: str
    digest_b64url: str

GMAIL_EQUIV_DOMAINS = {"gmail.com", "googlemail.com"}

def select_provider_rules(norm_domain: str,
                          explicit: Optional[ProviderRules]) -> ProviderRules:
    """
    Return ProviderRules either from caller (explicit) or inferred by domain.
    We only enable dot-stripping for public Gmail domains, not for custom
    Google Workspace (where dots may be significant).
    """
    if explicit is not None:
        return explicit

    if norm_domain in GMAIL_EQUIV_DOMAINS:
        # Gmail treats dots in the local part as no-ops and supports plus-tags.
        return ProviderRules(strip_plus=True, strip_dots=True, enforce_lowercase=True)

    # Default: do not remove dots globally; still lowercase and strip plus-tags.
    return ProviderRules(strip_plus=True, strip_dots=False, enforce_lowercase=True)


def normalize_email(
    raw_email: str,
    provider_rules: Optional[ProviderRules] = None
) -> str:
    """
    Full normalization pipeline:
      1) strip whitespace
      2) NFC normalization
      3) split into local / domain
      4) domain -> IDNA + lower
      5) local -> apply ProviderRules
      6) reconstruct
    """
    s = strip_outer_whitespace(raw_email)
    s = normalize_unicode_nfc(s)
    local, domain = split_local_domain(s)
    norm_domain = normalize_domain_idna(domain)

    # NEW: pick rules based on domain if caller did not supply them
    rules = select_provider_rules(norm_domain, provider_rules)

    norm_local = normalize_local_part(local, rules=rules)
    return reconstruct_normalized_email(norm_local, norm_domain)


def compute_email_token(
    raw_email: str,
    pepper: bytes,
    provider_rules: Optional[ProviderRules] = None,
    prefix: str = DEFAULT_PREFIX,
) -> TokenResult:
    """
    High-level API to compute an anti-abuse token:
    - Normalize email
    - Build domain-separated message
    - Compute HMAC-SHA-256
    - Return hex + base64url (no padding) encodings
    """
    normalized = normalize_email(raw_email, provider_rules=provider_rules)
    msg = build_domain_separated_message(normalized, prefix=prefix)
    digest = hmac_sha256_digest(pepper, msg)
    return TokenResult(
        normalized_email=normalized,
        message_prefix=prefix,
        digest_bytes=digest,
        digest_hex=encode_hex(digest),
        digest_b64url=encode_base64url_nopad(digest),
    )
