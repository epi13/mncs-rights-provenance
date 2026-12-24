"""Index the exhaustive, row-major Gen 8 projection. No host policy fallback."""
from ._gen8_tables import TABLES


def lookup(key, *args):
    domains, variants, digits = TABLES[key]
    offset = 0
    for domain, value in zip(domains, args, strict=True):
        offset = offset * len(domain) + domain.index(value)
    return variants[int(digits[offset])]
