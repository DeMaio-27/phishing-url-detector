import ipaddress
import math
from collections import Counter

import tldextract

SUSPICIOUS_WORDS = (
    "login",
    "secure",
    "verify",
    "account",
    "update",
    "bank",
)

# Marchi piu' imitati nel phishing. Solo parole lunghe e specifiche,
# per non far scattare la feature su domini qualsiasi.
BRAND_WORDS = (
    "paypal",
    "apple",
    "microsoft",
    "office365",
    "outlook",
    "netflix",
    "amazon",
    "facebook",
    "instagram",
    "whatsapp",
    "google",
    "coinbase",
    "metamask",
    "binance",
    "dhl",
    "poste",
    "intesa",
)


_TLD_EXTRACTOR = tldextract.TLDExtract(
    include_psl_private_domains=True,
    suffix_list_urls=(),
)


def hostname_length(h):
    return len(h)


def count_dots(h):
    return h.count(".")


def count_hyphens(h):
    return h.count("-")


def count_digits(h):
    return sum(char.isdigit() for char in h)


def is_ip(h):
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


def base_domain(host: str) -> str:
    host = host.strip().lower()

    if is_ip(host):
        return host

    parts = _TLD_EXTRACTOR(host)

    if not parts.suffix or not parts.domain:
        return host

    return f"{parts.domain}.{parts.suffix}"


def digit_ratio(h):
    return count_digits(h) / len(h) if h else 0.0


def longest_label_length(h):
    return max((len(label) for label in h.split(".")), default=0)


def has_brand_word(h):
    # Il marchio conta solo se compare fuori dal suo dominio ufficiale:
    # "paypal-login.web.app" si', "paypal.com" e "www.paypal.com" no.
    own_label = base_domain(h).split(".")[0]
    return int(any(word in h and word != own_label for word in BRAND_WORDS))


def entropy(h):
    if not h:
        return 0.0

    frequencies = Counter(h)
    length = len(h)

    return -sum(
        (count / length) * math.log2(count / length)
        for count in frequencies.values()
    )


def has_suspicious_word(h):
    return int(any(word in h for word in SUSPICIOUS_WORDS))


def extract_features(h) -> dict:
    h = h.strip().lower()

    return {
        "hostname_length": hostname_length(h),
        "dots": count_dots(h),
        "hyphens": count_hyphens(h),
        "digits": count_digits(h),
        "is_ip": int(is_ip(h)),
        "entropy": entropy(h),
        "has_suspicious_word": has_suspicious_word(h),
        "digit_ratio": digit_ratio(h),
        "longest_label_length": longest_label_length(h),
        "has_brand_word": has_brand_word(h),
    }
