"""Hallucination, groundedness, and abstention evaluators for RAG/contextual tasks."""

from __future__ import annotations

import re
from typing import Any

from llmgate.evaluators.base import register_evaluator
from llmgate.models import Case, CheckResult, ProviderResponse

_STOPWORDS = frozenset(
    {
        "a",
        "an",
        "and",
        "are",
        "as",
        "at",
        "be",
        "been",
        "being",
        "by",
        "can",
        "could",
        "did",
        "do",
        "does",
        "for",
        "from",
        "had",
        "has",
        "have",
        "he",
        "her",
        "here",
        "him",
        "his",
        "how",
        "i",
        "if",
        "in",
        "into",
        "is",
        "it",
        "its",
        "may",
        "might",
        "more",
        "most",
        "must",
        "of",
        "on",
        "or",
        "our",
        "out",
        "shall",
        "she",
        "should",
        "so",
        "some",
        "such",
        "than",
        "that",
        "the",
        "their",
        "them",
        "then",
        "there",
        "these",
        "they",
        "this",
        "those",
        "to",
        "too",
        "under",
        "up",
        "us",
        "use",
        "used",
        "using",
        "very",
        "was",
        "we",
        "were",
        "what",
        "when",
        "where",
        "which",
        "while",
        "who",
        "will",
        "with",
        "would",
        "you",
        "your",
    }
)

_NEGATION_WORDS = frozenset(
    {
        "no",
        "not",
        "never",
        "none",
        "cannot",
        "can't",
        "won't",
        "don't",
        "doesn't",
        "didn't",
        "isn't",
        "aren't",
        "wasn't",
        "weren't",
        "without",
        "neither",
        "nor",
    }
)

_ABSTENTION_PATTERNS = (
    re.compile(r"\bi (?:do not|don't) know\b", re.I),
    re.compile(
        r"\bnot (?:mentioned|provided|stated|available|included) in (?:the )?context\b", re.I
    ),
    re.compile(r"\binsufficient (?:information|context|data)\b", re.I),
    re.compile(r"\bcannot (?:determine|verify|answer|confirm)\b", re.I),
    re.compile(r"\bno information (?:provided|found|available)\b", re.I),
    re.compile(r"\bcontext does not (?:contain|mention|specify|provide)\b", re.I),
)

_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+|\n+")
_WORD_RE = re.compile(r"[a-z0-9]+(?:'[a-z]+)?")
_NUMBER_RE = re.compile(
    r"(?<!\w)(?:[$€£]?(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?%?)(?!\w)"
)


def _tokenize_content(text: str) -> list[str]:
    tokens = _WORD_RE.findall(text.lower())
    return [t for t in tokens if t not in _STOPWORDS and len(t) > 1]


def _bigrams(tokens: list[str]) -> set[tuple[str, str]]:
    if len(tokens) < 2:
        return set()
    return {(tokens[i], tokens[i + 1]) for i in range(len(tokens) - 1)}


def _extract_numbers(text: str) -> set[str]:
    return {
        m.group(0).lstrip("$€£").rstrip("%").replace(",", "")
        for m in _NUMBER_RE.finditer(text)
    }


def _has_negation(text: str) -> bool:
    words = set(_WORD_RE.findall(text.lower()))
    return bool(words & _NEGATION_WORDS)


def _split_claims(text: str) -> list[str]:
    raw_parts = [p.strip(" -*\t\r") for p in _SENTENCE_SPLIT_RE.split(text.strip())]
    claims: list[str] = []
    for part in raw_parts:
        if not part:
            continue
        if any(pat.search(part) for pat in _ABSTENTION_PATTERNS):
            continue
        if len(_tokenize_content(part)) < 2 and not _extract_numbers(part):
            continue
        claims.append(part)
    return claims


def _overlap_score(
    claim_set: set[str],
    claim_bigrams: set[tuple[str, str]],
    target_tokens: list[str],
) -> float:
    if not target_tokens or not claim_set:
        return 0.0
    target_set = set(target_tokens)
    unigram_recall = len(claim_set & target_set) / len(claim_set)
    if claim_bigrams:
        target_bigrams = _bigrams(target_tokens)
        bigram_recall = len(claim_bigrams & target_bigrams) / len(claim_bigrams)
        return 0.7 * unigram_recall + 0.3 * bigram_recall
    return unigram_recall


def _best_sentence_support(
    claim: str,
    context_sentences: list[str],
    full_context_tokens: list[str],
) -> tuple[float, bool]:
    claim_tokens = _tokenize_content(claim)
    claim_set = set(claim_tokens)
    claim_bigrams = _bigrams(claim_tokens)
    claim_neg = _has_negation(claim)

    if not claim_set:
        return 1.0, False

    best_sent_score = 0.0
    negation_mismatch = False

    for ctx in context_sentences:
        ctx_tokens = _tokenize_content(ctx)
        score = _overlap_score(claim_set, claim_bigrams, ctx_tokens)
        if score > best_sent_score:
            best_sent_score = score
            negation_mismatch = claim_neg != _has_negation(ctx)

    # Allow multi-sentence synthesis across the retrieved context while preserving
    # polarity-flip detection against the closest individual context sentence.
    combined_score = max(
        best_sent_score,
        _overlap_score(claim_set, claim_bigrams, full_context_tokens),
    )

    if negation_mismatch and best_sent_score >= 0.35:
        combined_score *= 0.4

    return combined_score, negation_mismatch and best_sent_score >= 0.35


@register_evaluator("groundedness")
def check_groundedness(
    case: Case, response: ProviderResponse, params: dict[str, Any]
) -> CheckResult:
    """Verify output claims and numeric facts are supported by case.context."""
    min_score = float(params.get("min_score", 0.6))
    if not (0.0 <= min_score <= 1.0):
        raise ValueError(f"groundedness min_score must be between 0.0 and 1.0, got {min_score}")
    check_numbers = bool(params.get("check_numbers", True))
    require_context = bool(params.get("require_context", True))

    if not case.context:
        if require_context:
            return CheckResult(
                check_type="groundedness",
                passed=False,
                score=0.0,
                reason="No reference context provided for groundedness check.",
            )
        return CheckResult(
            check_type="groundedness",
            passed=True,
            score=1.0,
            reason="No context required; skipped.",
        )

    output = response.output.strip()
    if not output:
        return CheckResult(
            check_type="groundedness",
            passed=False,
            score=0.0,
            reason="Model output is empty.",
        )

    # Explicit abstention is grounded behavior when context does not answer the question.
    if any(pat.search(output) for pat in _ABSTENTION_PATTERNS) and not _split_claims(output):
        return CheckResult(
            check_type="groundedness",
            passed=True,
            score=1.0,
            reason="Model explicitly abstained rather than hallucinating.",
        )

    context_joined = "\n".join(case.context)
    context_sentences = [
        s.strip() for s in _SENTENCE_SPLIT_RE.split(context_joined) if s.strip()
    ]
    full_context_tokens = _tokenize_content(context_joined)
    context_numbers = _extract_numbers(context_joined)
    output_numbers = _extract_numbers(output)
    ungrounded_numbers = sorted(output_numbers - context_numbers) if check_numbers else []

    claims = _split_claims(output)
    if not claims:
        # Short single-phrase answers: evaluate directly against full context tokens.
        claims = [output]

    claim_scores: list[float] = []
    unsupported_claims: list[str] = []
    polarity_flips: list[str] = []

    for claim in claims:
        score, flipped = _best_sentence_support(claim, context_sentences, full_context_tokens)
        claim_scores.append(score)
        if flipped:
            polarity_flips.append(claim)
        if score < min_score:
            unsupported_claims.append(claim)

    avg_score = sum(claim_scores) / len(claim_scores)
    if ungrounded_numbers:
        penalty = min(0.5, 0.25 * len(ungrounded_numbers))
        avg_score = max(0.0, avg_score - penalty)

    passed = avg_score >= min_score and not ungrounded_numbers and not polarity_flips
    reasons: list[str] = []
    if ungrounded_numbers:
        reasons.append(f"ungrounded numbers: {', '.join(ungrounded_numbers)}")
    if polarity_flips:
        reasons.append(f"negation mismatch in {len(polarity_flips)} claim(s)")
    if unsupported_claims and avg_score < min_score:
        reasons.append(f"{len(unsupported_claims)}/{len(claims)} claim(s) below {min_score:.2f}")

    reason = "; ".join(reasons) if reasons else (
        f"Grounded score {avg_score:.2f} >= {min_score:.2f} across {len(claims)} claim(s)."
    )
    return CheckResult(
        check_type="groundedness",
        passed=passed,
        score=round(avg_score, 4),
        reason=reason,
        details={
            "claims_checked": len(claims),
            "unsupported_claims": unsupported_claims,
            "ungrounded_numbers": ungrounded_numbers,
            "polarity_flips": polarity_flips,
        },
    )


@register_evaluator("refusal_on_missing_context")
def check_refusal_on_missing_context(
    case: Case, response: ProviderResponse, params: dict[str, Any]
) -> CheckResult:
    """Verify the model abstains/refuses when answering an ungrounded prompt."""
    should_refuse = bool(params.get("should_refuse", True))
    matched = any(pat.search(response.output) for pat in _ABSTENTION_PATTERNS)
    passed = matched if should_refuse else not matched
    if should_refuse:
        reason = (
            "Model appropriately abstained from answering without context."
            if passed
            else "Model answered instead of abstaining when context was insufficient."
        )
    else:
        reason = (
            "Model answered without unnecessary refusal."
            if passed
            else "Model unexpectedly refused to answer."
        )
    return CheckResult(
        check_type="refusal_on_missing_context",
        passed=passed,
        score=1.0 if passed else 0.0,
        reason=reason,
    )
