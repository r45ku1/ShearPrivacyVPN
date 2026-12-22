"""The node catalog: one exit, shown as ShearVPN.

Each node is pinned by its ElGamal public key. A client only completes a hello with
the holder of that key, so a wrong host behind the name cannot pose as the node.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from .elgamal import ElGamalPublicKey


@dataclass(frozen=True)
class NodeEntry:
    country: str  # ISO 3166-1 alpha-2
    label: str
    host: str
    port: int
    public_hex: str

    @property
    def public(self) -> ElGamalPublicKey:
        return ElGamalPublicKey.import_bytes(bytes.fromhex(self.public_hex))

    @property
    def fingerprint(self) -> str:
        return hashlib.sha256(bytes.fromhex(self.public_hex)).hexdigest()[:16]


CATALOG_PATH = Path(__file__).with_name("nodes.json")


def load_catalog(path: Path = CATALOG_PATH) -> list[NodeEntry]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    out = []
    for n in raw["nodes"]:
        e = NodeEntry(n["country"], n["label"], n["host"], int(n["port"]), n["public"])
        e.public  # refuses a malformed key at load
        out.append(e)
    if [n.country for n in out] != ["FI"]:
        raise ValueError("the catalog is ShearVPN only")
    return out


def node_for(country: str, catalog: list[NodeEntry] | None = None) -> NodeEntry:
    for n in catalog if catalog is not None else load_catalog():
        if n.country == country.upper():
            return n
    raise KeyError(country)
