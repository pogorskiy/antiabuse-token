from antiabuse_token import (
    compute_email_token, 
    ProviderRules, 
    extract_and_normalize_domain, 
    select_provider_rules
)

pepper = b"your_KMS_loaded_pepper"
MESSAGE_PREFIX = "lalal.ai:antiabuse:v1:"

def process_email_and_display_token(raw_email: str, pepper: bytes, initial_rules: ProviderRules = None) -> None:
    normalized_domain = extract_and_normalize_domain(raw_email)
    rules = select_provider_rules(normalized_domain, initial_rules)
    token = compute_email_token(raw_email, pepper, provider_rules=rules, prefix=MESSAGE_PREFIX)
    
    print(f"Normalized email: {token.normalized_email}")
    print(f"Token (hex): {token.digest_hex}")  
    print(f"Token (base64url): {token.digest_b64url}")


raw_email = " Testtag+tag@Gmáil.com "
process_email_and_display_token(raw_email, pepper)

raw_email = " Testtag+tag@gmail.com"
process_email_and_display_token(raw_email, pepper)

raw_email = " Test.tag+tag@gmail.com"
process_email_and_display_token(raw_email, pepper)