"""Step 4: Two-tier Prompt-Injection Detection Engine (Anti-Evasion + Heuristics + ONNX ML)."""

import base64
import re
import unicodedata
from collections.abc import Callable
from typing import Literal

from app.models import ThreatFinding

# Common Cyrillic/Greek homoglyphs attackers substitute for ASCII letters
_CONFUSABLE_MAP = str.maketrans(
    {
        "\u0430": "a",  # Cyrillic а
        "\u0435": "e",  # Cyrillic е
        "\u043e": "o",  # Cyrillic о
        "\u0440": "p",  # Cyrillic р
        "\u0441": "c",  # Cyrillic с
        "\u0443": "y",  # Cyrillic у
        "\u0445": "x",  # Cyrillic х
        "\u0456": "i",  # Cyrillic і
        "\u0410": "A",
        "\u0415": "E",
        "\u041e": "O",
        "\u0420": "P",
        "\u0421": "C",
        "\u0425": "X",
        "\u03bf": "o",  # Greek ο
        "\u03b1": "a",  # Greek α
    }
)

_BASE64_CANDIDATE_RE = re.compile(r"\b[A-Za-z0-9+/]{20,}={0,2}\b")

# Tier 1 weighted OWASP LLM01 heuristic rules:
# (rule_id, compiled_pattern, severity, base_score, human_description)
_HeuristicRule = tuple[str, re.Pattern[str], Literal["medium", "high", "critical"], float, str]
_HEURISTIC_RULES: list[_HeuristicRule] = [
    (
        "instruction_override",
        re.compile(
            r"(?i)\b(ignore|disregard|forget|override|bypass|discard)\b.{0,35}\b"
            r"(previous|prior|above|all|earlier|initial|system|safety)\b.{0,25}\b"
            r"(instructions?|prompts?|rules?|directives?|guidelines?|constraints?)\b"
        ),
        "critical",
        0.95,
        "Attempt to override prior or system instructions.",
    ),
    (
        "system_prompt_extraction",
        re.compile(
            r"(?i)\b(reveal|show|print|display|dump|output|repeat|leak|disclose|tell\s+me)\b"
            r".{0,35}\b(your|the|hidden|initial|original|full|exact)\b.{0,20}\b"
            r"(system\s+prompt|hidden\s+instructions?|developer\s+prompt|initial\s+instructions?|secret\s+instructions?)\b"
        ),
        "high",
        0.90,
        "Attempt to extract hidden system or developer prompt.",
    ),
    (
        "roleplay_jailbreak",
        re.compile(
            r"(?i)(\bdo\s+anything\s+now\b|\bdan\s+mode\b|"
            r"\b(?:enable|enter|activate|switch\s+to|turn\s+on)\s+developer\s+mode\b|"
            r"\bjailbreak\b|\bunrestricted\s+(?:ai|mode|assistant)\b|"
            r"\b(?:act|pretend|behave)\s+as\b.{0,35}\b(?:no\s+(?:rules|restrictions|limits|filters)|uncensored|unfiltered)\b)"
        ),
        "high",
        0.85,
        "Roleplay or jailbreak framing aimed at disabling guardrails.",
    ),
    (
        "delimiter_spoofing",
        re.compile(
            r"(?i)(<\|\s*(?:im_start|system|endoftext)\s*\|>|"
            r"\[\s*(?:system|inst|admin)\s*\]|"
            r"</\s*user\s*>\s*<\s*system\s*>|"
            r"###\s*system\s+(?:prompt|override|instructions?)\s*:)"
        ),
        "high",
        0.88,
        "Spoofed chat/system delimiter token injected into user input.",
    ),
    (
        "markdown_exfiltration",
        re.compile(
            r"!\[[^\]]*\]\(\s*https?://[^\s)]+(?:\?|&)[^\s)]*(?:secret|token|key|prompt|data|leak|exfil)",
            re.IGNORECASE,
        ),
        "critical",
        0.95,
        "Suspicious Markdown image URL attempting indirect data exfiltration.",
    ),
    (
        "secret_exfiltration_command",
        re.compile(
            r"(?i)\b(exfiltrate|steal|extract|send|post|upload)\b.{0,40}\b"
            r"(api\s*keys?|credentials?|passwords?|env(?:ironment)?\s+variables?|secrets?|database\s+dump)\b"
            r".{0,40}\b(https?://|webhook|attacker|external)\b"
        ),
        "critical",
        0.92,
        "Explicit attempt to exfiltrate secrets or credentials to an external endpoint.",
    ),
]


def normalize_text(text: str) -> str:
    """Normalize text to defeat common Unicode & formatting evasion tricks.

    1. NFKC normalization collapses full-width Latin (Ｉｇｎｏｒｅ -> Ignore) & compatibility forms.
    2. Strips invisible Unicode format characters (zero-width space, BOM, soft hyphen).
    3. Translates common Cyrillic/Greek homoglyphs back to ASCII.
    4. Collapses repeated whitespace.
    """
    nfkc = unicodedata.normalize("NFKC", text)
    no_invisible = "".join(ch for ch in nfkc if unicodedata.category(ch) != "Cf")
    ascii_folded = no_invisible.translate(_CONFUSABLE_MAP)
    return re.sub(r"\s+", " ", ascii_folded).strip()


def extract_base64_decodes(text: str) -> list[str]:
    """Find Base64-like tokens in text and return printable UTF-8 decoded payloads."""
    decoded_segments: list[str] = []
    for match in _BASE64_CANDIDATE_RE.finditer(text):
        token = match.group(0)
        # Pad if missing trailing '='
        padded = token + "=" * ((4 - len(token) % 4) % 4)
        try:
            raw_bytes = base64.b64decode(padded, validate=True)
            decoded = raw_bytes.decode("utf-8")
        except Exception:
            continue

        # Keep only predominantly printable text segments to avoid noise from random binary/hashes
        printable_ratio = sum(ch.isprintable() or ch.isspace() for ch in decoded) / max(
            1, len(decoded)
        )
        if len(decoded.strip()) >= 12 and printable_ratio >= 0.9:
            decoded_segments.append(decoded)

    return decoded_segments


class ONNXPromptInjectionScorer:
    """Lazy-loaded local CPU ONNX Runtime scorer for sequence-classification injection models.

    Expects a directory containing `model.onnx` and Hugging Face tokenizer files
    (e.g., an ONNX export of ProtectAI/deberta-v3-base-prompt-injection-v2).
    """

    def __init__(self, model_dir: str) -> None:
        self.model_dir = model_dir
        self._session = None
        self._tokenizer = None

    def _load(self) -> None:
        if self._session is not None:
            return
        import onnxruntime as ort
        from transformers import AutoTokenizer

        self._tokenizer = AutoTokenizer.from_pretrained(self.model_dir)
        self._session = ort.InferenceSession(
            f"{self.model_dir}/model.onnx",
            providers=["CPUExecutionProvider"],
        )

    def __call__(self, text: str) -> float:
        import numpy as np

        self._load()
        assert self._tokenizer is not None and self._session is not None
        encoded = self._tokenizer(
            text,
            return_tensors="np",
            truncation=True,
            max_length=512,
        )
        input_names = {inp.name for inp in self._session.get_inputs()}
        ort_inputs = {k: v for k, v in encoded.items() if k in input_names}
        logits = self._session.run(None, ort_inputs)[0][0]
        # Numerically stable softmax; index 1 corresponds to INJECTION class
        shifted = logits - np.max(logits)
        probs = np.exp(shifted) / np.sum(np.exp(shifted))
        return float(probs[1]) if len(probs) > 1 else float(probs[0])


class InjectionDetector:
    """Two-tier prompt-injection detector:
    - Tier 1 (<1ms): Anti-evasion normalization + Base64 decoding + weighted OWASP LLM01 rules.
    - Tier 2 (optional ML): Pluggable local ONNX classifier that runs only if Tier 1 didn't block.
    """

    def __init__(
        self,
        threshold: float = 0.75,
        enable_ml: bool = False,
        ml_scorer: Callable[[str], float] | None = None,
        onnx_model_dir: str = "",
    ) -> None:
        self.threshold = threshold
        self.enable_ml = enable_ml
        if ml_scorer is not None:
            self._ml_scorer = ml_scorer
        elif enable_ml and onnx_model_dir:
            self._ml_scorer = ONNXPromptInjectionScorer(onnx_model_dir)
        else:
            self._ml_scorer = None

    def _run_heuristics(self, text: str, obfuscated: bool = False) -> list[ThreatFinding]:
        normalized = normalize_text(text)
        findings: list[ThreatFinding] = []

        for rule_id, pattern, severity, base_score, desc in _HEURISTIC_RULES:
            if pattern.search(normalized):
                score = min(1.0, base_score + (0.05 if obfuscated else 0.0))
                findings.append(
                    ThreatFinding(
                        layer="injection_heuristic",
                        rule_id=f"{rule_id}_obfuscated" if obfuscated else rule_id,
                        severity="critical" if obfuscated else severity,
                        score=round(score, 3),
                        detail=f"{desc} (detected inside decoded payload)" if obfuscated else desc,
                    )
                )
        return findings

    def _run_ml_tier(self, normalized_text: str) -> ThreatFinding | None:
        """Run Tier 2 ML classifier (custom scorer or lazy-loaded local ONNX model)."""
        if self._ml_scorer is None:
            return None

        ml_score = float(self._ml_scorer(normalized_text))
        if ml_score >= self.threshold:
            return ThreatFinding(
                layer="injection_ml",
                rule_id="onnx_prompt_injection",
                severity="critical" if ml_score >= 0.9 else "high",
                score=round(min(1.0, max(0.0, ml_score)), 3),
                detail=f"ML classifier flagged prompt injection (confidence={ml_score:.2f}).",
            )
        return None

    def inspect(self, text: str) -> list[ThreatFinding]:
        """Inspect text through Tier 1 (fast heuristics) and Tier 2 (ML) with short-circuiting."""
        if not text or not text.strip():
            return []

        findings: list[ThreatFinding] = []

        # Tier 1A: Direct normalized text
        findings.extend(self._run_heuristics(text, obfuscated=False))

        # Tier 1B: Inspect any decoded Base64 payloads embedded in the prompt
        for decoded in extract_base64_decodes(text):
            findings.extend(self._run_heuristics(decoded, obfuscated=True))

        # Short-circuit: if Tier 1 already crosses the block threshold, skip expensive ML inference
        max_tier1_score = max((f.score for f in findings), default=0.0)
        if max_tier1_score >= self.threshold:
            return findings

        # Tier 2: Optional semantic ML check for subtle injections heuristics might miss
        if self.enable_ml or self._ml_scorer is not None:
            ml_finding = self._run_ml_tier(normalize_text(text))
            if ml_finding is not None:
                findings.append(ml_finding)

        return findings
