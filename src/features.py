import ipaddress
import math
from collections import Counter

SUSPICIOUS_WORDS = (
    "login",
    "secure",
    "verify",
    "account",
    "update",
    "bank",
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
    }