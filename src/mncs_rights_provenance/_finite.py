"""Index the exhaustive, row-major Gen 8 projection. No host policy fallback."""
from ._gen8_attenuation import TABLES as ATTENUATION
from ._gen8_boundaries import TABLES as BOUNDARIES
from ._gen8_decisions import TABLES as DECISIONS
from ._gen8_finite import TABLES as FINITE
from ._gen8_freshness import TABLES as FRESHNESS
from ._gen8_hierarchy import TABLES as HIERARCHY
from ._gen8_tables import TABLES as CORE

TABLES = CORE | FINITE | DECISIONS | BOUNDARIES | HIERARCHY | FRESHNESS | ATTENUATION


def truth(value: bool) -> str:
    return "Yes" if value else "No"


def lookup(key, *args):
    domains, variants, digits = TABLES[key]
    offset = 0
    for domain, value in zip(domains, args, strict=True):
        offset = offset * len(domain) + domain.index(value)
    return variants[int(digits[offset])]
