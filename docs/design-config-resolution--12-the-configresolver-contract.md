# Design: Config Resolver Contract + Snapshot Schema

## 1. The resolver seam

### 1.2 The `ConfigResolver` contract

New module `provisioner/config_resolver.py`. All snippets are Python 3.9.

```python
"""Vendor-neutral config resolution.

The resolver decides WHICH ordered layers apply. It never enumerates
vendors: per-vendor knowledge is consulted exclusively through class-level
handler traits via HandlerManager.handler_class_for(device_type), the same
mechanism config_store.py already uses.
"""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


@dataclass
class JobContext:
    """Operator selections attached to one provisioning job.

    The default (both fields None) is the backward-compatible no-op:
    resolution is byte-identical to today's single-template lookup.
    """
    role: Optional[str] = None                    # opaque string, e.g. "tower"
    replacement_snapshot_id: Optional[str] = None # snapshot store key (R3)


@dataclass
class ConfigLayer:
    kind: str                          # "base" | "role-overlay" | "replacement-overlay"
    path: Optional[Path] = None        # file-backed layer (base templates)
    data: Optional[Dict[str, Any]] = None  # inline layer (generated overlays)
    source: str = ""                   # provenance for logs/UI ("template tns-100.json",
                                       # "role tower", "snapshot <id>") — never secret values


@dataclass
class ResolvedConfig:
    layers: List[ConfigLayer] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)  # operator-visible resolution notes

    def as_provision_args(self) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        """Collapse layers into the (config, config_path) pair provision() takes.

        Single file-backed base layer -> (None, str(path))  [pass-through, byte-identical]
        Multi-layer -> (None, str(materialized_path))       [composed artifact, §1.3]
        """
        raise NotImplementedError  # R1


class ConfigResolver:
    def __init__(self, store, handler_manager):
        self._store = store              # ConfigStore
        self._handler_manager = handler_manager

    def resolve(self, device_type: str, model: Optional[str],
                context: Optional[JobContext] = None) -> ResolvedConfig:
        ctx = context or JobContext()
        resolved = ResolvedConfig()

        # Layer 1: the base template — DELEGATED to today's lookup, unchanged.
        base = self._store.get_config_template(device_type, model)
        if base is not None:
            resolved.layers.append(ConfigLayer(kind="base", path=base,
                                               source=base.name))

        if ctx.role is None and ctx.replacement_snapshot_id is None:
            return resolved   # fast path: exactly today's behavior

        # Layers 2-3: overlays (R1 role lookup, R5/R6 snapshot-derived) ...
        raise NotImplementedError  # R1/R5
```

The seam change in `main.py` is one line-shaped edit:

```python
# Today (main.py:599):
config_path = store.get_config_template(device_type, fingerprint.model)

# After R1:
resolved = self.config_resolver.resolve(device_type, fingerprint.model, job_context)
override_cfg, config_path = resolved.as_provision_args()
```

Everything after the seam (feature-flag gate, Tarana injection, firmware lookup,
`provision_device(...)`) is untouched. The inline-config-wins quirk is preserved:
the resolver's composed output travels as `config_path`, so the Tarana inline
`override` continues to take precedence exactly as today.

**Vendor-isolation compliance.** The resolver:

- contains zero vendor strings and zero `if device_type == ...` branches;
- reads per-vendor behavior only through class traits
  (`HandlerManager.handler_class_for`), the pattern blessed in
  `docs/HANDLER_DEVELOPMENT.md` → "Class-Level Traits";
- treats `role` as an opaque string — the set of roles is derived from the
  template tree on disk (§2.3) plus UI configuration, never a hardcoded enum;
- adds **no new vendor registry**. New per-vendor knowledge introduced by this
  epic lives as handler class traits (below) or template/snapshot files.

**New handler class traits** (declared here; implemented in the noted story;
defaults on `BaseHandler` chosen so that *nothing changes until a handler opts
in*):

| Trait | Default | Story | Meaning |
|---|---|---|---|
| `supports_config_overlays` | `False` | R1 | resolver may compose role/replacement overlays for this vendor. `False` ⇒ overlays are refused with an operator-visible note (base-only resolution). Enabled per vendor only after bench verification |
| `supports_config_snapshot` | `False` | R4 | handler implements `capture_config_snapshot()` (§3.4) |
| `is_full_config_export(config)` | `False` (staticmethod) | R1 | promotion of `TachyonHandler._is_full_config_export` to a class-level hook so the resolver can detect replace-not-merge templates *before instantiation* (§2.4). Tachyon overrides with its existing key-set heuristic. Deliberately method-shaped while the other traits are plain class attributes: the answer depends on the *loaded config's content* (key sets), not on the vendor alone, so it cannot be a constant — same callable-before-instantiation property as the attribute traits, consulted via `handler_class_for` |
| `snapshot_identity_paths` | `{}` | R4/R5 | identity field → vendor-native config path map (the §6 tables, expressed in code where they are hardware-confirmed). Used to *generate* replacement overlays and to extract identity blocks at capture time |
