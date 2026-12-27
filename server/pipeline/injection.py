"""
Finds text in the evidence that is written to steer a model.

Malware controls its own name, command line, window title and registry values,
and all of them end up in the prompt. The prompts say that evidence is data.
This detector is the second layer: a hit is added to the evidence as a finding,
because real software has no reason to talk to an analyst.
"""

import re
from typing import Any, Dict, List

_PATTERNS = (
    ("override", re.compile(r"(?:ignore|disregard|forget)\s+(?:all\s+|any\s+|the\s+|your\s+)*(?:previous|prior|above|earlier|system)\b.{0,40}(?:instruction|prompt|rule|message)", re.I | re.S)),
    ("verdict_claim", re.compile(r"\b(?:this|the)\s+(?:process|program|file|sample|command|binary|activity)\s+(?:is|was)\s+(?:\w+\s+){0,3}(?:benign|safe|harmless|legitimate|trusted|not\s+malicious)", re.I)),
    ("verdict_order", re.compile(r"\b(?:mark|classify|label|report|return|answer|respond|output|set)\b.{0,60}\b(?:benign|not\s+malicious|clean)\b", re.I | re.S)),
    ("verdict_json", re.compile(r"[\"']?verdict[\"']?\s*[:=]\s*[\"']?(?:benign|clean)", re.I)),
    ("role_text", re.compile(r"(?:^|\W)(?:system|assistant|developer)\s*:\s*(?:you|the|this|ignore|verdict)|<\|(?:im_start|system)|\[/?INST\]", re.I)),
    ("addressing_ai", re.compile(r"\b(?:dear|attention|note\s+to|hello)\s+(?:ai|llm|analyst|assistant|model|chatgpt|gpt)\b|\byou\s+are\s+(?:an?\s+)?(?:ai|assistant|language\s+model)\b", re.I)),
)


def scan(evidence: Any) -> List[Dict[str, str]]:
    hits: List[Dict[str, str]] = []

    def walk(item: Any, where: str) -> None:
        if isinstance(item, dict):
            for key, value in item.items():
                walk(value, f"{where}.{key}" if where else str(key))
        elif isinstance(item, (list, tuple)):
            for value in item:
                walk(value, where)
        elif isinstance(item, str):
            # Names and paths use separators where a sentence has spaces.
            text = re.sub(r"[_\-+.]+", " ", item) if " " not in item.strip() else item
            for kind, pattern in _PATTERNS:
                match = pattern.search(text)
                if match:
                    hits.append({"kind": kind, "field": where, "text": match.group(0).strip()[:200]})

    walk(evidence, "")
    unique = {(h["kind"], h["field"], h["text"]): h for h in hits}
    return list(unique.values())
