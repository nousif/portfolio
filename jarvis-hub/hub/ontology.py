"""Local ontology: compact facts about your world, loaded per request.

Only entries whose name or aliases appear in the request (plus `always`
entries) go into the prompt, which keeps token use small for every model.
"""
from __future__ import annotations

import json
import re
from pathlib import Path


class Ontology:
    def __init__(self, data: dict):
        self.entities = data.get("entities", [])
        self.always = data.get("always", [])

    @classmethod
    def load(cls, path) -> "Ontology":
        p = Path(path)
        return cls(json.loads(p.read_text()) if p.exists() else {})

    def slice_for(self, text: str, limit: int = 8) -> str:
        t = text.lower()
        hits = []
        for e in self.entities:
            names = [e["id"], *e.get("aliases", [])]
            if any(re.search(rf"\b{re.escape(n.lower())}(?:s|es)?\b", t) for n in names):
                hits.append(e)
        lines = [*self.always]
        for e in hits[:limit]:
            extra = "; ".join(f"{k}={v}" for k, v in e.items() if k not in ("id", "aliases"))
            lines.append(f"- {e['id']} ({', '.join(e.get('aliases', []))}): {extra}")
        return "\n".join(lines)
