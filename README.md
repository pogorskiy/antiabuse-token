# AntiAbuse Token

Anti-abuse email token utilities using HMAC-SHA-256 over a normalized email address.

## Design Goals

- **Deterministic and irreversible** token suitable for blocklists
- **Strong defense against dictionary attacks** via a secret "pepper" (HMAC key)
- **Clear separation of concerns** and testable, single-responsibility functions
- **No storage of raw email data** alongside tokens

## Features

- Email normalization with provider-specific rules
- International domain name (IDN) support via IDNA encoding
- Gmail-specific normalization (dot removal, plus-tag stripping)
- HMAC-SHA-256 based token generation
- Multiple output formats (hex, base64url)
- Domain extraction and normalization utilities

## Quick Start

```python
from antiabuse_token import compute_email_token, ProviderRules

# Secret key (load from secure storage in production)
pepper = b"your_KMS_loaded_pepper"

# Compute token for an email
raw_email = "User+tag@Gmail.com"
token = compute_email_token(raw_email, pepper)

print(f"Normalized: {token.normalized_email}")  # user@gmail.com
print(f"Token (hex): {token.digest_hex}")
print(f"Token (b64): {token.digest_b64url}")
```

## Email Normalization Rules

### Gmail Domains (`gmail.com`, `googlemail.com`)
- **Dots removed**: `first.last@gmail.com` → `firstlast@gmail.com`
- **Plus tags stripped**: `user+tag@gmail.com` → `user@gmail.com`  
- **Case insensitive**: `USER@Gmail.Com` → `user@gmail.com`

### Other Domains
- **Plus tags stripped**: `user+tag@example.com` → `user@example.com`
- **Dots preserved**: `first.last@example.com` → `first.last@example.com`
- **Case insensitive**: `USER@Example.Com` → `user@example.com`

### All Domains
- **IDNA encoding**: `user@münchen.de` → `user@xn--mnchen-3ya.de`
- **Unicode normalization**: NFC canonical form
- **Whitespace trimmed**

## API Reference

### Core Functions

- `compute_email_token(raw_email, pepper, provider_rules=None)` - Main API
- `normalize_email(raw_email, provider_rules=None)` - Email normalization only
- `extract_and_normalize_domain(raw_email)` - Extract and normalize domain part

### Provider Rules

```python
rules = ProviderRules(
    strip_plus=True,        # Remove +tag portions
    strip_dots=False,       # Remove dots (Gmail only by default)
    enforce_lowercase=True  # Convert to lowercase
)
```

## Security Considerations

- **Pepper/Key Management**: Store the HMAC pepper securely (KMS, secrets manager)
- **Domain Separation**: Built-in prefix prevents cross-protocol key reuse
- **No Reversibility**: Tokens cannot be reversed to original emails
- **Dictionary Attack Resistance**: HMAC provides strong protection

## Testing

```bash
python test_antiabuse_token.py
```

## License

MIT License