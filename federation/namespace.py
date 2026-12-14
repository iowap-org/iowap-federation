"""Capability namespacing (T-117 — SPEC S-6 / DEC 2026-12-12).

The form is fixed (concept roadmap step 3): an imported federation
capability is addressed as ``federation:<cluster_id>:<capability>`` —
verbatim, case-sensitively. The name never carries a transport or an
address (routes stay ``<transport>~<recipient>``, display metadata), and
the read rule is absolute:

* **without prefix = locally** — a local ``image.mflux`` always stays
  unprefixed and never absorbs an import of the same name;
* **with prefix = exactly one cluster** — the cluster segment selects the
  recipient, the capability segment is that cluster's verbatim capability.

The namespace is the *importer's* view: on the wire between clusters a
capability always travels under its offering side's verbatim name, so a
forwarded stage's envelope carries the raw capability (see
``FederationDaemon._forward_capability``).
"""

from __future__ import annotations

#: The namespace prefix of every imported federation capability.
FEDERATION_PREFIX = "federation"

#: The full prefix (prefix + separator) an imported name starts with.
FEDERATION_NS_PREFIX = FEDERATION_PREFIX + ":"

#: How many segments a namespaced name has: prefix, cluster, capability.
_SEGMENT_COUNT = 3


def namespaced(cluster_id: str, capability: str) -> str:
    """The namespaced form of an imported capability.

    ``namespaced("nodeb", "image.generate.flux3-hq")`` →
    ``"federation:nodeb:image.generate.flux3-hq"``. Verbatim, case-sensitive;
    a remote ``image.flux3-HQ`` is a different name from ``flux3-hq``.

    Raises ``ValueError`` on an empty segment — a capability is never
    addressable without both halves.
    """
    if not cluster_id:
        raise ValueError("cluster_id must be non-empty")
    if not capability:
        raise ValueError("capability must be non-empty")
    return f"{FEDERATION_NS_PREFIX}{cluster_id}:{capability}"


def is_namespaced(name: object) -> bool:
    """Whether ``name`` is a namespaced (imported) capability name."""
    return split_namespaced(name) is not None


def split_namespaced(name: object) -> tuple[str, str] | None:
    """Split a namespaced name into ``(cluster_id, capability)``.

    Returns ``None`` for every local (unprefixed) name — the read rule's
    "without prefix = locally" branch. Splitting is verbatim
    (``str.split(":", 2)``): a capability that itself carries colons stays
    intact, and the prefix comparison is case-sensitive (an uppercase
    ``Federation:…`` is NOT the namespace).
    """
    if not isinstance(name, str):
        return None
    parts = name.split(":", _SEGMENT_COUNT - 1)
    if len(parts) != _SEGMENT_COUNT:
        return None
    prefix, cluster_id, capability = parts
    if prefix != FEDERATION_PREFIX or not cluster_id or not capability:
        return None
    return cluster_id, capability
