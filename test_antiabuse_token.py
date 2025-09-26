
import unittest
from antiabuse_token import (
    strip_outer_whitespace,
    normalize_unicode_nfc,
    split_local_domain,
    to_lower_ascii,
    normalize_domain_idna,
    extract_and_normalize_domain,
    ProviderRules,
    normalize_local_part,
    reconstruct_normalized_email,
    build_domain_separated_message,
    hmac_sha256_digest,
    encode_hex,
    encode_base64url_nopad,
    normalize_email,
    compute_email_token,
    DEFAULT_PREFIX,
)

class TestNormalizationPrimitives(unittest.TestCase):
    def test_strip_outer_whitespace(self):
        self.assertEqual(strip_outer_whitespace("  a@b.com  "), "a@b.com")
        self.assertEqual(strip_outer_whitespace("\u00A0a@b.com\u00A0"), "a@b.com")  # NBSP

    def test_unicode_nfc(self):
        # 'á' composed vs 'a' + combining accent should normalize to same NFC
        s1 = "Gma\u0301il.com"        # 'a' + combining acute
        s2 = "Gmáil.com"             # precomposed
        self.assertEqual(normalize_unicode_nfc(s1), normalize_unicode_nfc(s2))

    def test_split_local_domain(self):
        local, domain = split_local_domain("User@Example.com")
        self.assertEqual(local, "User")
        self.assertEqual(domain, "Example.com")
        with self.assertRaises(ValueError):
            split_local_domain("no-at-symbol")

    def test_normalize_domain_idna(self):
        # Domain with accent should convert to punycode
        self.assertEqual(normalize_domain_idna("Gmáil.com"), "xn--gmil-6na.com")
        # Already ASCII remains unaffected (lowercased)
        self.assertEqual(normalize_domain_idna("EXAMPLE.ORG"), "example.org")

    def test_extract_and_normalize_domain(self):
        # Basic extraction and normalization
        self.assertEqual(extract_and_normalize_domain("user@EXAMPLE.COM"), "example.com")
        
        # With whitespace
        self.assertEqual(extract_and_normalize_domain("  test@Domain.org  "), "domain.org")
        
        # International domain (IDN)
        self.assertEqual(extract_and_normalize_domain("test@münchen.de"), "xn--mnchen-3ya.de")
        
        # Complex case with Unicode normalization
        self.assertEqual(extract_and_normalize_domain("user@Gmáil.com"), "xn--gmil-6na.com")
        
        # Multiple @ symbols - should use first one
        self.assertEqual(extract_and_normalize_domain("user@domain@extra@test.com"), "domain@extra@test.com")
        
        # Error cases
        with self.assertRaises(ValueError):
            extract_and_normalize_domain("no-at-symbol")
        
        with self.assertRaises(ValueError):
            extract_and_normalize_domain("user@")
            
        with self.assertRaises(ValueError):
            extract_and_normalize_domain("@domain.com")

    def test_normalize_local_part_rules(self):
        rules = ProviderRules(strip_plus=True, strip_dots=True, enforce_lowercase=True)
        self.assertEqual(normalize_local_part("Test+promo.Example", rules), "test")
        # If local becomes empty -> error
        with self.assertRaises(ValueError):
            normalize_local_part("+tag", rules)

    def test_reconstruct(self):
        self.assertEqual(reconstruct_normalized_email("a", "b.com"), "a@b.com")


class TestEndToEnd(unittest.TestCase):
    def test_full_normalization_with_rules(self):
        # Input with spaces, plus-tag, dots and international domain
        raw = "  Test+promo.Example@Gmáil.com  "
        rules = ProviderRules(strip_plus=True, strip_dots=False, enforce_lowercase=True)
        # With 'strip_plus' only, result local should be 'test'
        self.assertEqual(normalize_email(raw, rules), "test@xn--gmil-6na.com")

    def test_domain_separated_message(self):
        msg = build_domain_separated_message("user@example.org", DEFAULT_PREFIX)
        self.assertTrue(msg.decode('utf-8').startswith(DEFAULT_PREFIX))

    def test_hmac_known_vector(self):
        # Known test vector from the design doc in the chat
        raw = " Test+promo.Example@Gmáil.com "
        pepper = b"super_secret_pepper_v1"
        rules = ProviderRules(strip_plus=True, strip_dots=False, enforce_lowercase=True)
        token = compute_email_token(raw, pepper, provider_rules=rules)
        self.assertEqual(token.normalized_email, "test@xn--gmil-6na.com")
        # The following digests are deterministic given prefix, normalized email, and pepper.
        self.assertEqual(token.digest_hex, "b18b9c7e025ee072294e027279e19682e6bbe08d5f9632a0fe3f762883f0d168")
        self.assertEqual(token.digest_b64url, "sYucfgJe4HIpTgJyeeGWgua74I1fljKg_j92KIPw0Wg")

    def test_b64url_no_padding(self):
        raw = "user@example.org"
        pepper = b"k1"
        rules = ProviderRules()
        token = compute_email_token(raw, pepper, provider_rules=rules)
        self.assertFalse(token.digest_b64url.endswith("="))
        # Base64url length without padding for 32 bytes is 43
        self.assertEqual(len(token.digest_b64url), 43)

    def test_gmail_strips_dots_and_plus(self):
        raw = "First.Last+tag@GMAIL.com"
        # provider_rules=None => автоопределение по домену
        normalized = normalize_email(raw, provider_rules=None)
        assert normalized == "firstlast@gmail.com"

    def test_gmail_equivalent_emails_produce_same_hash(self):
        """Test that Gmail emails with dots and plus tags produce identical tokens."""
        pepper = b"test_pepper_gmail_equivalence"
        
        # Different variations of the same Gmail address
        email_variants = [
            " testtag+tag@gmail.com",
            " Test.tag+tag@gmail.com",
            "testtag@GMAIL.com",
            "test.tag@Gmail.Com",
            " TEST.TAG+anytag@gmail.com ",
        ]
        
        # All should normalize to the same email and produce identical tokens
        tokens = []
        normalized_emails = []
        
        for email in email_variants:
            token = compute_email_token(email, pepper, provider_rules=None)
            tokens.append(token)
            normalized_emails.append(token.normalized_email)
        
        # All normalized emails should be identical
        expected_normalized = "testtag@gmail.com"
        for normalized in normalized_emails:
            self.assertEqual(normalized, expected_normalized, 
                           f"Gmail normalization failed for: {normalized}")
        
        # All hex digests should be identical
        expected_hex = tokens[0].digest_hex
        for i, token in enumerate(tokens):
            self.assertEqual(token.digest_hex, expected_hex,
                           f"Gmail token hex mismatch for variant {i}: {email_variants[i]}")
        
        # All base64url digests should be identical
        expected_b64url = tokens[0].digest_b64url
        for i, token in enumerate(tokens):
            self.assertEqual(token.digest_b64url, expected_b64url,
                           f"Gmail token b64url mismatch for variant {i}: {email_variants[i]}")

    def test_gmail_vs_other_domains_different_rules(self):
        """Test that Gmail domain gets special dot-stripping rules while others don't."""
        pepper = b"test_pepper_domain_rules"
        
        # Gmail should strip dots
        gmail_token = compute_email_token("test.user@gmail.com", pepper, provider_rules=None)
        self.assertEqual(gmail_token.normalized_email, "testuser@gmail.com")
        
        # Other domains should preserve dots
        other_token = compute_email_token("test.user@example.com", pepper, provider_rules=None)
        self.assertEqual(other_token.normalized_email, "test.user@example.com")
        
        # Tokens should be different
        self.assertNotEqual(gmail_token.digest_hex, other_token.digest_hex)
        self.assertNotEqual(gmail_token.digest_b64url, other_token.digest_b64url)

if __name__ == "__main__":
    unittest.main()
