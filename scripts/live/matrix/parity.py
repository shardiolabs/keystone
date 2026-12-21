#!/usr/bin/env python3
"""Structured parity and stability receipts for live matrix qualification.

Covers TF3 (drafted vs plain token equality, ADR 0039), ADR 0042 drafter
catalog quality evidence, and pre-park vs post-wake fidelity checks (T16/T17).

  parity.py run     --reference-route R --candidate-route C
                    [--repeats 2] [--max-tokens 64] [--top-logprobs 2]
                    [--tie-margin 0.25] [--panel FILE.json]
                    [--out FILE.json | --out-dir DIR]
  parity.py capture --route R --arm NAME [--repeats 2] [--max-tokens 64]
                    [--top-logprobs 2] [--panel FILE.json] --out ARM.json
  parity.py compare --reference ARM_A.json --candidate ARM_B.json
                    [--tie-margin 0.25] [--out FILE.json | --out-dir DIR]
  parity.py verify  RECEIPT.json

Every comparison requires at least two runs per arm (`--repeats >= 2`), so
baseline or candidate nondeterminism (`unstable_baseline`,
`unstable_candidate`) is never misclassified as candidate divergence. Live
`run` executes arms in interleaved ABBA order (`A, B, B, A` per pair).

Verdicts are closed and ordered from worst to best:
  unavailable > unstable_baseline > unstable_candidate > diverged >
  tie_divergence > exact_text_only > exact_tokens

A mutual-top-2 argmax near-tie requires both arms to emit their own top-1
token, their top-2 candidate sets to swap identically (`r_top1 == c_top2` and
`r_top2 == c_top1`), and both top1-top2 margins to be strictly below
`--tie-margin` nats. `tie_divergence` is never folded into `exact_tokens`.

Receipts record synthetic prompt identifiers, prompt hashes, closed error
classes, and aggregate/step metadata — never raw prompt text, model
completions, or API keys. Intermediate `capture` files store model outputs and
per-step tokens for offline comparison, so panels must remain synthetic.
`receipt_sha256` and `capture_sha256` are unkeyed SHA-256 digests over the
saved JSON (integrity / tamper detection, not cryptographic authenticity;
`generated_at` is included in `receipt_sha256`).
The API key comes from KEYSTONE_API_KEY only. Standard library only.
"""

import argparse
import hashlib
import json
import math
import os
import statistics
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import matrixhttp  # noqa: E402

SCHEMA_VERSION = 1
MAX_TIE_MARGIN_NATS = 5.0
MIN_TOP_LOGPROBS = 2
MAX_TOP_LOGPROBS = 20

# Deterministic synthetic panel covering code, structured JSON, arithmetic
# reasoning, and repetition/copy spans without carrying production prompts.
DEFAULT_PANEL = (
    {
        "id": "code-python-fib",
        "prompt": (
            "Write a Python function named fib_list(n) that returns the first n "
            "Fibonacci numbers starting from 0, 1. Reply with code only."
        ),
    },
    {
        "id": "json-inventory",
        "prompt": (
            "Emit a compact JSON array of 4 objects with keys id (1..4), name "
            "(alpha, beta, gamma, delta), and active (true for even ids, false "
            "for odd ids). Output JSON only."
        ),
    },
    {
        "id": "reasoning-arith",
        "prompt": (
            "Compute (17 * 23) + (19 * 11) - 42 step by step, then end with "
            "FINAL=<integer>."
        ),
    },
    {
        "id": "copy-structured",
        "prompt": (
            "Repeat the following 3 lines verbatim with line numbers 1:, 2:, 3: "
            "prepended:\n"
            "north-harbor-041\n"
            "south-beacon-082\n"
            "west-channel-123"
        ),
    },
)

VERDICT_SEVERITY = {
    "exact_tokens": 0,
    "exact_text_only": 1,
    "tie_divergence": 2,
    "diverged": 3,
    "unstable_candidate": 4,
    "unstable_baseline": 5,
    "unavailable": 6,
}


def sha256_text(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def canonical_json_bytes(obj):
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("utf-8")


def compute_digest(doc, digest_field):
    payload = {k: v for k, v in doc.items() if k != digest_field}
    return hashlib.sha256(canonical_json_bytes(payload)).hexdigest()


def compute_receipt_sha256(receipt):
    return compute_digest(receipt, "receipt_sha256")


def compute_capture_sha256(capture_doc):
    return compute_digest(capture_doc, "capture_sha256")


def validate_tie_margin(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("tie_margin must be a finite number > 0")
    fval = float(value)
    if not math.isfinite(fval) or fval <= 0.0 or fval > MAX_TIE_MARGIN_NATS:
        raise ValueError(f"tie_margin must be finite and in (0, {MAX_TIE_MARGIN_NATS}]")
    return fval


def _parse_tie_margin(text):
    try:
        return validate_tie_margin(float(text))
    except ValueError as err:
        raise argparse.ArgumentTypeError(str(err))


def _parse_int_range(lo, hi, name):
    def _parse(text):
        try:
            val = int(text)
        except ValueError:
            raise argparse.ArgumentTypeError(f"{name} must be an integer")
        if val < lo or (hi is not None and val > hi):
            bound = f"in [{lo}, {hi}]" if hi is not None else f">= {lo}"
            raise argparse.ArgumentTypeError(f"{name} must be {bound}")
        return val
    return _parse


def load_panel(path):
    if path is None:
        return [dict(item) for item in DEFAULT_PANEL]
    with open(path, encoding="utf-8") as handle:
        raw = json.load(handle)
    if not isinstance(raw, list) or not raw:
        raise ValueError("panel must be a non-empty JSON list of {id, prompt} objects")
    panel = []
    seen = set()
    for idx, entry in enumerate(raw):
        if (
            not isinstance(entry, dict)
            or not isinstance(entry.get("id"), str)
            or not isinstance(entry.get("prompt"), str)
        ):
            raise ValueError(f"panel entry {idx} must have string 'id' and 'prompt'")
        pid = entry["id"].strip()
        if not pid or pid in seen:
            raise ValueError(f"panel entry {idx} has empty or duplicate id {pid!r}")
        seen.add(pid)
        panel.append({"id": pid, "prompt": entry["prompt"]})
    return panel


def abba_schedule(repeats):
    """Return interleaved execution order of ('reference'|'candidate', run_index).

    For repeats=2: A0, B0, B1, A1.
    For repeats=3: A0, B0, B1, A1, A2, B2.
    For repeats=4: A0, B0, B1, A1, A2, B2, B3, A3.
    """
    if repeats < 2:
        raise ValueError("repeats must be at least 2 to check self-stability")
    order = []
    i = 0
    while i < repeats:
        if i + 1 < repeats:
            order.extend([
                ("reference", i),
                ("candidate", i),
                ("candidate", i + 1),
                ("reference", i + 1),
            ])
            i += 2
        else:
            order.extend([("reference", i), ("candidate", i)])
            i += 1
    return order


def _token_identity(token, raw_bytes=None):
    """Canonical token identity: include raw UTF-8 bytes when provided so
    distinct invalid/replacement bytes ('\\ufffd') never alias."""
    if isinstance(raw_bytes, list) and all(isinstance(b, int) and not isinstance(b, bool) for b in raw_bytes):
        return [token, list(raw_bytes)]
    return token


def _token_key(ident):
    if isinstance(ident, list):
        return (ident[0], True, tuple(ident[1]))
    return (ident, False, ())


def _error_class(record):
    if record.get("transport_error"):
        raw = str(record["transport_error"])
        if ":" in raw:
            head = raw.split(":", 1)[0].strip()
            if head and all(ch.isalnum() or ch in "._" for ch in head):
                return f"transport_error:{head}"
        return "transport_error:unknown"
    status = record.get("status")
    if status != 200:
        return f"http_status_{status}"
    return "empty_completion"


def _error_digest(record):
    raw = record.get("transport_error") or record.get("error_text")
    if raw is None and record.get("error") is not None:
        raw = json.dumps(record["error"], sort_keys=True)
    return sha256_text(str(raw)) if raw else None


def extract_step_tokens(record, *, logprobs_fallback=False):
    """Extract normalized per-step token observations from a matrixhttp record.

    Note: `token_ids` basis is supported for offline captures/traces only;
    `matrixhttp.chat` uses OpenAI `/v1/chat/completions` and produces `tokens`
    or `text`.
    """
    status = record.get("status")
    content = record.get("content")
    base = {
        "finish_reason": record.get("finish_reason"),
        "model": record.get("model"),
        "status": status,
        "elapsed_s": record.get("elapsed_s"),
        "marker": record.get("marker"),
        "logprobs_fallback": bool(logprobs_fallback),
    }

    if status != 200:
        return {
            **base,
            "ok": False,
            "basis": "unavailable",
            "sequence": [],
            "top2": [],
            "content": None,
            "greedy_ok": False,
            "greedy_verified_steps": 0,
            "first_non_greedy_step": None,
            "error": _error_class(record),
            "error_sha256": _error_digest(record),
        }

    # Offline-only token_ids basis.
    if isinstance(record.get("token_ids"), list) and record["token_ids"]:
        if all(isinstance(t, int) and not isinstance(t, bool) for t in record["token_ids"]):
            if content == "":
                return {
                    **base,
                    "ok": False,
                    "basis": "unavailable",
                    "sequence": [],
                    "top2": [],
                    "content": None,
                    "greedy_ok": False,
                    "greedy_verified_steps": 0,
                    "first_non_greedy_step": None,
                    "error": "empty_completion",
                    "error_sha256": None,
                }
            return {
                **base,
                "ok": True,
                "basis": "token_ids",
                "sequence": list(record["token_ids"]),
                "top2": list(record.get("top2") or []),
                "content": content,
                "greedy_ok": True,
                "greedy_verified_steps": 0,
                "first_non_greedy_step": None,
                "error": None,
                "error_sha256": None,
            }

    lp_content = (record.get("logprobs") or {}).get("content")
    if isinstance(lp_content, list) and lp_content:
        seq = []
        top2 = []
        valid_tokens = True
        first_non_greedy = None
        greedy_verified = 0
        for step_idx, item in enumerate(lp_content):
            if not isinstance(item, dict) or not isinstance(item.get("token"), str):
                valid_tokens = False
                break
            emitted_ident = _token_identity(item["token"], item.get("bytes"))
            seq.append(emitted_ident)

            # Deduplicate top_logprobs by token identity, retaining highest finite logprob.
            dedup = {}
            raw_top = item.get("top_logprobs")
            if isinstance(raw_top, list):
                for cand in raw_top:
                    if not isinstance(cand, dict) or not isinstance(cand.get("token"), str):
                        continue
                    lp = cand.get("logprob")
                    if isinstance(lp, bool) or not isinstance(lp, (int, float)) or not math.isfinite(lp):
                        continue
                    lp_f = float(lp)
                    ident = _token_identity(cand["token"], cand.get("bytes"))
                    key = _token_key(ident)
                    if key not in dedup or lp_f > dedup[key][1]:
                        dedup[key] = (ident, lp_f)
            candidates = sorted(dedup.values(), key=lambda pair: (-pair[1], _token_key(pair[0])))
            if candidates:
                greedy_verified += 1
                if first_non_greedy is None:
                    top1_lp = candidates[0][1]
                    emitted_key = _token_key(emitted_ident)
                    # Greedy requires emitting a token tied for the highest logprob.
                    top_tied_keys = {_token_key(ident) for ident, lp_f in candidates if lp_f == top1_lp}
                    if emitted_key not in top_tied_keys:
                        first_non_greedy = step_idx
            if len(candidates) >= 2:
                top2.append([[candidates[0][0], candidates[0][1]], [candidates[1][0], candidates[1][1]]])
            elif len(candidates) == 1:
                top2.append([[candidates[0][0], candidates[0][1]]])
            else:
                top2.append([])
        if valid_tokens and seq:
            return {
                **base,
                "ok": True,
                "basis": "tokens",
                "sequence": seq,
                "top2": top2,
                "content": content,
                "greedy_ok": first_non_greedy is None,
                "greedy_verified_steps": greedy_verified,
                "first_non_greedy_step": first_non_greedy,
                "error": None,
                "error_sha256": None,
            }

    if isinstance(content, str) and content != "":
        return {
            **base,
            "ok": True,
            "basis": "text",
            "sequence": [content],
            "top2": [],
            "content": content,
            "greedy_ok": True,
            "greedy_verified_steps": 0,
            "first_non_greedy_step": None,
            "error": None,
            "error_sha256": None,
        }

    return {
        **base,
        "ok": False,
        "basis": "unavailable",
        "sequence": [],
        "top2": [],
        "content": None,
        "greedy_ok": False,
        "greedy_verified_steps": 0,
        "first_non_greedy_step": None,
        "error": "empty_completion",
        "error_sha256": None,
    }


def _first_seq_diff(a, b):
    for idx, (xa, xb) in enumerate(zip(a, b)):
        if xa != xb:
            return idx
    if len(a) != len(b):
        return min(len(a), len(b))
    return None


def _first_char_diff(a, b):
    for idx, (ca, cb) in enumerate(zip(a, b)):
        if ca != cb:
            return idx
    if len(a) != len(b):
        return min(len(a), len(b))
    return None


def _top2_margin(step_top2):
    if not step_top2 or len(step_top2) < 2:
        return None
    lp1, lp2 = step_top2[0][1], step_top2[1][1]
    if (
        isinstance(lp1, bool)
        or isinstance(lp2, bool)
        or not isinstance(lp1, (int, float))
        or not isinstance(lp2, (int, float))
    ):
        return None
    margin = float(lp1) - float(lp2)
    return margin if math.isfinite(margin) and margin >= 0.0 else None


def _is_mutual_top2_tie(r_emit, c_emit, ref_step_top2, cand_step_top2, tie_margin):
    """Return (is_tie, ref_margin, cand_margin).

    Requires:
      1. Both arms expose at least 2 distinct top_logprobs at the diverging step.
      2. Their top-2 candidate sets are identical (`{r_top1, r_top2} == {c_top1, c_top2}`).
      3. Both arms actually emitted an argmax token (`emit == top1`, or exact
         0-margin tie `lp1 == lp2` with `emit in {top1, top2}`) and emitted
         different tokens (`r_emit != c_emit`).
      4. Both top1-top2 margins are finite and strictly below `tie_margin`.
    """
    ref_margin = _top2_margin(ref_step_top2)
    cand_margin = _top2_margin(cand_step_top2)
    if ref_margin is None or cand_margin is None:
        return False, ref_margin, cand_margin
    r_top1, r_top2 = ref_step_top2[0][0], ref_step_top2[1][0]
    c_top1, c_top2 = cand_step_top2[0][0], cand_step_top2[1][0]
    if r_top1 == r_top2 or c_top1 == c_top2 or r_emit == c_emit:
        return False, ref_margin, cand_margin
    if {_token_key(r_top1), _token_key(r_top2)} != {_token_key(c_top1), _token_key(c_top2)}:
        return False, ref_margin, cand_margin
    r_emit_ok = r_emit == r_top1 or (ref_margin == 0.0 and r_emit == r_top2)
    c_emit_ok = c_emit == c_top1 or (cand_margin == 0.0 and c_emit == c_top2)
    if not (r_emit_ok and c_emit_ok):
        return False, ref_margin, cand_margin
    is_tie = ref_margin < tie_margin and cand_margin < tie_margin
    return is_tie, ref_margin, cand_margin


def _arm_has_mixed_basis(runs):
    return len({r["basis"] for r in runs}) > 1


def _arm_self_stable(runs):
    """Check whether all runs of one arm agree identically (tokens/text, content, finish_reason).

    Returns (stable: bool, first_diff_index: int | None, reason: str | None).
    """
    first = runs[0]
    for other in runs[1:]:
        if first["basis"] == "text":
            diff = _first_char_diff(first["content"] or "", other["content"] or "")
            if diff is not None:
                return False, diff, "text_mismatch"
        else:
            diff = _first_seq_diff(first["sequence"], other["sequence"])
            if diff is not None:
                return False, diff, "token_mismatch"
            if first.get("content") != other.get("content"):
                return False, _first_char_diff(first.get("content") or "", other.get("content") or ""), "content_mismatch"
        if first.get("finish_reason") != other.get("finish_reason"):
            return False, None, "finish_reason_mismatch"
    return True, None, None


def _min_margin(runs):
    margins = []
    for run in runs:
        for step in run.get("top2") or []:
            m = _top2_margin(step)
            if m is not None:
                margins.append(m)
    return round(min(margins), 6) if margins else None


def _median_elapsed(runs):
    vals = [
        r["elapsed_s"]
        for r in runs
        if not isinstance(r.get("elapsed_s"), bool)
        and isinstance(r.get("elapsed_s"), (int, float))
        and math.isfinite(r["elapsed_s"])
    ]
    return round(statistics.median(vals), 4) if vals else None


def judge_prompt(
    prompt_id,
    ref_runs,
    cand_runs,
    *,
    prompt_text=None,
    prompt_sha256=None,
    prompt_chars=None,
    tie_margin=0.25,
):
    """Compare all repeats of reference and candidate for one prompt."""
    tie_margin = validate_tie_margin(tie_margin)
    if prompt_text is not None:
        prompt_sha256 = sha256_text(prompt_text)
        prompt_chars = len(prompt_text)
    if not isinstance(prompt_sha256, str) or prompt_chars is None:
        raise ValueError("judge_prompt requires prompt_text or (prompt_sha256, prompt_chars)")

    base_entry = {
        "prompt_id": prompt_id,
        "prompt_sha256": prompt_sha256,
        "prompt_chars": int(prompt_chars),
        "repeats": {"reference": len(ref_runs), "candidate": len(cand_runs)},
        "reference_median_elapsed_s": _median_elapsed(ref_runs),
        "candidate_median_elapsed_s": _median_elapsed(cand_runs),
        "reference_min_margin_nats": _min_margin(ref_runs),
        "candidate_min_margin_nats": _min_margin(cand_runs),
        "tie_margin_nats": tie_margin,
        "reference_markers": [r.get("marker") for r in ref_runs],
        "candidate_markers": [r.get("marker") for r in cand_runs],
        "reference_models": sorted({r["model"] for r in ref_runs if isinstance(r.get("model"), str)}),
        "candidate_models": sorted({r["model"] for r in cand_runs if isinstance(r.get("model"), str)}),
        "reference_finish_reasons": [r.get("finish_reason") for r in ref_runs],
        "candidate_finish_reasons": [r.get("finish_reason") for r in cand_runs],
        "reference_greedy_verified_steps": min(
            (r.get("greedy_verified_steps", 0) for r in ref_runs), default=0
        ),
        "candidate_greedy_verified_steps": min(
            (r.get("greedy_verified_steps", 0) for r in cand_runs), default=0
        ),
        "logprobs_fallback_count": sum(
            1 for r in (*ref_runs, *cand_runs) if r.get("logprobs_fallback")
        ),
    }

    if len(ref_runs) < 2 or len(cand_runs) < 2:
        return {
            **base_entry,
            "verdict": "unavailable",
            "basis": "unavailable",
            "reference_stable": False,
            "candidate_stable": False,
            "compared_length": 0,
            "first_divergence": None,
            "reason": "fewer_than_two_repeats",
        }

    ref_errors = [r["error"] for r in ref_runs if not r.get("ok")]
    cand_errors = [r["error"] for r in cand_runs if not r.get("ok")]
    if ref_errors or cand_errors:
        return {
            **base_entry,
            "verdict": "unavailable",
            "basis": "unavailable",
            "reference_stable": False,
            "candidate_stable": False,
            "compared_length": 0,
            "first_divergence": None,
            "reference_errors": ref_errors,
            "candidate_errors": cand_errors,
            "reason": "request_failed",
        }

    if _arm_has_mixed_basis(ref_runs) or _arm_has_mixed_basis(cand_runs):
        return {
            **base_entry,
            "verdict": "unavailable",
            "basis": "unavailable",
            "reference_stable": False,
            "candidate_stable": False,
            "compared_length": 0,
            "first_divergence": None,
            "reason": "mixed_basis",
        }

    ref_stable, ref_diff, ref_reason = _arm_self_stable(ref_runs)
    cand_stable, cand_diff, cand_reason = _arm_self_stable(cand_runs)

    ref0 = ref_runs[0]
    cand0 = cand_runs[0]
    if ref0["basis"] == cand0["basis"] and ref0["basis"] in ("token_ids", "tokens"):
        basis = ref0["basis"]
    else:
        basis = "text"

    if not ref_stable:
        return {
            **base_entry,
            "verdict": "unstable_baseline",
            "basis": basis,
            "reference_stable": False,
            "candidate_stable": cand_stable,
            "reference_self_diff": ref_diff,
            "candidate_self_diff": cand_diff,
            "compared_length": 0,
            "first_divergence": None,
            "reason": f"reference_{ref_reason or 'repeats_disagreed'}",
        }

    if not cand_stable:
        return {
            **base_entry,
            "verdict": "unstable_candidate",
            "basis": basis,
            "reference_stable": True,
            "candidate_stable": False,
            "reference_self_diff": None,
            "candidate_self_diff": cand_diff,
            "compared_length": 0,
            "first_divergence": None,
            "reason": f"candidate_{cand_reason or 'repeats_disagreed'}",
        }

    if basis in ("token_ids", "tokens"):
        r_seq = ref0["sequence"]
        c_seq = cand0["sequence"]
        compared_len = max(len(r_seq), len(c_seq))
        common = {
            **base_entry,
            "basis": basis,
            "reference_stable": True,
            "candidate_stable": True,
            "compared_length": compared_len,
            "reference_length": len(r_seq),
            "candidate_length": len(c_seq),
        }

        # Check greedy invariant on every step (emitted token must be argmax).
        ref_ng = next((r["first_non_greedy_step"] for r in ref_runs if r.get("greedy_ok") is False), None)
        cand_ng = next((r["first_non_greedy_step"] for r in cand_runs if r.get("greedy_ok") is False), None)
        if ref_ng is not None or cand_ng is not None:
            return {
                **common,
                "verdict": "diverged",
                "first_divergence": ref_ng if ref_ng is not None else cand_ng,
                "reference_non_greedy_step": ref_ng,
                "candidate_non_greedy_step": cand_ng,
                "mutual_top2_tie": False,
                "reason": "non_greedy_emission",
            }

        diff = _first_seq_diff(r_seq, c_seq)
        if diff is None:
            if ref0.get("content") != cand0.get("content"):
                return {
                    **common,
                    "verdict": "diverged",
                    "first_divergence": _first_char_diff(ref0.get("content") or "", cand0.get("content") or ""),
                    "reason": "content_mismatch",
                }
            if ref0.get("finish_reason") != cand0.get("finish_reason"):
                return {
                    **common,
                    "verdict": "diverged",
                    "first_divergence": None,
                    "reason": "finish_reason_mismatch",
                }
            return {
                **common,
                "verdict": "exact_tokens",
                "first_divergence": None,
            }

        if diff < len(r_seq) and diff < len(c_seq):
            ref_top2 = ref0["top2"][diff] if diff < len(ref0.get("top2") or []) else []
            cand_top2 = cand0["top2"][diff] if diff < len(cand0.get("top2") or []) else []
            is_tie, r_margin, c_margin = _is_mutual_top2_tie(
                r_seq[diff], c_seq[diff], ref_top2, cand_top2, tie_margin
            )
            return {
                **common,
                "verdict": "tie_divergence" if is_tie else "diverged",
                "first_divergence": diff,
                "divergence_ref_margin_nats": round(r_margin, 6) if r_margin is not None else None,
                "divergence_cand_margin_nats": round(c_margin, 6) if c_margin is not None else None,
                "mutual_top2_tie": is_tie,
            }

        return {
            **common,
            "verdict": "diverged",
            "first_divergence": diff,
            "reason": "length_mismatch",
        }

    # Text-only comparison when either arm lacked per-token logprobs.
    r_text = ref0["content"] or ""
    c_text = cand0["content"] or ""
    diff = _first_char_diff(r_text, c_text)
    compared_len = max(len(r_text), len(c_text))
    common = {
        **base_entry,
        "basis": "text",
        "reference_stable": True,
        "candidate_stable": True,
        "compared_length": compared_len,
        "reference_length": len(r_text),
        "candidate_length": len(c_text),
    }
    if diff is None:
        if ref0.get("finish_reason") != cand0.get("finish_reason"):
            return {
                **common,
                "verdict": "diverged",
                "first_divergence": None,
                "reason": "finish_reason_mismatch",
            }
        return {
            **common,
            "verdict": "exact_text_only",
            "first_divergence": None,
        }
    return {
        **common,
        "verdict": "diverged",
        "first_divergence": diff,
    }


def rollup_verdict(prompt_results):
    if not prompt_results:
        return "unavailable"
    return max((r["verdict"] for r in prompt_results), key=lambda v: VERDICT_SEVERITY[v])


def build_receipt(prompt_results, *, scope, tie_margin):
    tie_margin = validate_tie_margin(tie_margin)
    counts = {v: 0 for v in VERDICT_SEVERITY}
    for res in prompt_results:
        counts[res["verdict"]] = counts.get(res["verdict"], 0) + 1
    receipt = {
        "schema_version": SCHEMA_VERSION,
        "kind": "parity_receipt",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "verdict": rollup_verdict(prompt_results),
        "tie_margin_nats": tie_margin,
        "scope": scope,
        "counts": counts,
        "prompts": prompt_results,
    }
    receipt["receipt_sha256"] = compute_receipt_sha256(receipt)
    return receipt


def _write_json_atomic(path, doc):
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(doc, handle, indent=2, sort_keys=True, allow_nan=False)
        handle.write("\n")
    os.replace(tmp, path)
    return path


def write_receipt(receipt, *, out=None, out_dir=None):
    if out:
        path = out
    elif out_dir:
        os.makedirs(out_dir, exist_ok=True)
        path = os.path.join(out_dir, f"{receipt['receipt_sha256'][:16]}.json")
    else:
        return None
    return _write_json_atomic(path, receipt)


def verify_receipt_dict(receipt):
    """Verify schema invariants, rollup/count consistency, and receipt_sha256."""
    errors = []
    if not isinstance(receipt, dict):
        return False, ["receipt must be a JSON object"]
    if receipt.get("schema_version") != SCHEMA_VERSION or receipt.get("kind") != "parity_receipt":
        errors.append("unexpected schema_version or kind")

    try:
        top_margin = validate_tie_margin(receipt.get("tie_margin_nats"))
    except ValueError as err:
        top_margin = None
        errors.append(f"invalid tie_margin_nats: {err}")

    recorded = receipt.get("receipt_sha256")
    if not isinstance(recorded, str) or len(recorded) != 64:
        errors.append("missing or malformed receipt_sha256")
    else:
        try:
            expected = compute_receipt_sha256(receipt)
            if recorded != expected:
                errors.append(f"digest mismatch: recorded {recorded}, computed {expected}")
        except ValueError as err:
            errors.append(f"non-canonical JSON in receipt: {err}")

    prompts = receipt.get("prompts")
    if not isinstance(prompts, list) or not prompts:
        errors.append("prompts must be a non-empty list")
        return False, errors

    expected_counts = {v: 0 for v in VERDICT_SEVERITY}
    valid_prompt_verdicts = True
    for idx, p in enumerate(prompts):
        if not isinstance(p, dict):
            errors.append(f"prompt {idx} must be a JSON object")
            valid_prompt_verdicts = False
            continue
        verdict = p.get("verdict")
        if not isinstance(verdict, str) or verdict not in VERDICT_SEVERITY:
            errors.append(f"prompt {idx} has unknown verdict {verdict!r}")
            valid_prompt_verdicts = False
            continue
        expected_counts[verdict] += 1

        if top_margin is not None and p.get("tie_margin_nats") != top_margin:
            errors.append(f"prompt {idx} tie_margin_nats does not match receipt tie_margin_nats")

        repeats = p.get("repeats")
        if verdict != "unavailable":
            if (
                not isinstance(repeats, dict)
                or not isinstance(repeats.get("reference"), int)
                or isinstance(repeats.get("reference"), bool)
                or not isinstance(repeats.get("candidate"), int)
                or isinstance(repeats.get("candidate"), bool)
                or repeats["reference"] < 2
                or repeats["candidate"] < 2
            ):
                errors.append(f"prompt {idx} must have reference and candidate repeats >= 2")

        basis = p.get("basis")
        ref_stable = p.get("reference_stable")
        cand_stable = p.get("candidate_stable")
        first_div = p.get("first_divergence")
        compared_len = p.get("compared_length")

        if verdict == "exact_tokens":
            if basis not in ("tokens", "token_ids") or ref_stable is not True or cand_stable is not True:
                errors.append(f"prompt {idx} exact_tokens requires token basis and both arms stable")
            if first_div is not None or not isinstance(compared_len, int) or compared_len <= 0:
                errors.append(f"prompt {idx} exact_tokens requires first_divergence=None and compared_length > 0")
            if (
                "reference_length" in p
                and "candidate_length" in p
                and p["reference_length"] != p["candidate_length"]
            ):
                errors.append(f"prompt {idx} exact_tokens requires equal reference_length and candidate_length")
        elif verdict == "exact_text_only":
            if basis != "text" or ref_stable is not True or cand_stable is not True:
                errors.append(f"prompt {idx} exact_text_only requires text basis and both arms stable")
            if first_div is not None or not isinstance(compared_len, int) or compared_len <= 0:
                errors.append(f"prompt {idx} exact_text_only requires first_divergence=None and compared_length > 0")
            if (
                "reference_length" in p
                and "candidate_length" in p
                and p["reference_length"] != p["candidate_length"]
            ):
                errors.append(f"prompt {idx} exact_text_only requires equal reference_length and candidate_length")
        elif verdict == "tie_divergence":
            rm = p.get("divergence_ref_margin_nats")
            cm = p.get("divergence_cand_margin_nats")
            if (
                basis not in ("tokens", "token_ids")
                or ref_stable is not True
                or cand_stable is not True
                or p.get("mutual_top2_tie") is not True
                or not isinstance(first_div, int)
                or isinstance(first_div, bool)
            ):
                errors.append(f"prompt {idx} tie_divergence invariants violated")
            elif (
                top_margin is not None
                and (
                    isinstance(rm, bool)
                    or isinstance(cm, bool)
                    or not isinstance(rm, (int, float))
                    or not isinstance(cm, (int, float))
                    or not math.isfinite(rm)
                    or not math.isfinite(cm)
                    or rm >= top_margin
                    or cm >= top_margin
                )
            ):
                errors.append(f"prompt {idx} tie_divergence margins must be finite and < tie_margin_nats")
        elif verdict == "diverged":
            if ref_stable is not True or cand_stable is not True:
                errors.append(f"prompt {idx} diverged requires both arms stable")
            if first_div is None and p.get("reason") not in ("finish_reason_mismatch", "content_mismatch"):
                errors.append(
                    f"prompt {idx} diverged requires first_divergence or finish_reason_mismatch/content_mismatch"
                )
        elif verdict == "unstable_baseline":
            if ref_stable is not False:
                errors.append(f"prompt {idx} unstable_baseline requires reference_stable=False")
        elif verdict == "unstable_candidate":
            if ref_stable is not True or cand_stable is not False:
                errors.append(f"prompt {idx} unstable_candidate requires reference_stable=True and candidate_stable=False")

    if valid_prompt_verdicts:
        expected_verdict = rollup_verdict(prompts)
        if receipt.get("verdict") != expected_verdict:
            errors.append(
                f"verdict mismatch: recorded {receipt.get('verdict')!r}, expected {expected_verdict!r}"
            )
        if receipt.get("counts") != expected_counts:
            errors.append(f"counts mismatch: recorded {receipt.get('counts')!r}, expected {expected_counts!r}")

    return len(errors) == 0, errors


def _call_route(route, prompt_text, *, max_tokens, top_logprobs, base, timeout, allow_logprobs_fallback):
    extra = None
    if top_logprobs > 0:
        extra = {"logprobs": True, "top_logprobs": top_logprobs}
    rec = matrixhttp.chat(
        route,
        [{"role": "user", "content": prompt_text}],
        stream=False,
        max_tokens=max_tokens,
        temperature=0.0,
        extra=extra,
        base=base,
        timeout=timeout,
    )
    used_fallback = False
    if allow_logprobs_fallback and extra is not None and rec.get("status") in (400, 422):
        used_fallback = True
        rec = matrixhttp.chat(
            route,
            [{"role": "user", "content": prompt_text}],
            stream=False,
            max_tokens=max_tokens,
            temperature=0.0,
            extra=None,
            base=base,
            timeout=timeout,
        )
    return extract_step_tokens(rec, logprobs_fallback=used_fallback)


def _exit_code_for(verdict, *, allow_text_only=False, allow_tie_divergence=False):
    if verdict == "exact_tokens":
        return 0
    if verdict == "exact_text_only" and allow_text_only:
        return 0
    if verdict == "tie_divergence" and allow_tie_divergence:
        return 0
    return 1


def _scope_from_args(args, extra):
    scope = dict(extra)
    for key in (
        "engine",
        "engine_build",
        "device",
        "target_revision",
        "drafter_revision",
        "context_length",
        "cache_condition",
        "label",
    ):
        val = getattr(args, key, None)
        if val is not None:
            scope[key] = val
    return scope


def cmd_run(args):
    panel = load_panel(args.panel)
    schedule = abba_schedule(args.repeats)
    top_lp = 0 if args.no_logprobs else args.top_logprobs
    prompt_results = []
    for item in panel:
        by_arm = {"reference": [None] * args.repeats, "candidate": [None] * args.repeats}
        for arm, idx in schedule:
            route = args.reference_route if arm == "reference" else args.candidate_route
            by_arm[arm][idx] = _call_route(
                route,
                item["prompt"],
                max_tokens=args.max_tokens,
                top_logprobs=top_lp,
                base=args.base,
                timeout=args.timeout,
                allow_logprobs_fallback=not args.strict_logprobs,
            )
        prompt_results.append(
            judge_prompt(
                item["id"],
                by_arm["reference"],
                by_arm["candidate"],
                prompt_text=item["prompt"],
                tie_margin=args.tie_margin,
            )
        )

    scope = _scope_from_args(
        args,
        {
            "mode": "abba_live",
            "reference_route": args.reference_route,
            "candidate_route": args.candidate_route,
            "repeats": args.repeats,
            "max_tokens": args.max_tokens,
            "top_logprobs": top_lp,
            "temperature": 0.0,
        },
    )
    receipt = build_receipt(prompt_results, scope=scope, tie_margin=args.tie_margin)
    written = write_receipt(receipt, out=args.out, out_dir=args.out_dir)
    summary = {
        "verdict": receipt["verdict"],
        "receipt_sha256": receipt["receipt_sha256"],
        "counts": receipt["counts"],
        "path": written,
    }
    print(json.dumps(summary, sort_keys=True))
    return _exit_code_for(
        receipt["verdict"],
        allow_text_only=args.allow_text_only,
        allow_tie_divergence=args.allow_tie_divergence,
    )


def cmd_capture(args):
    panel = load_panel(args.panel)
    top_lp = 0 if args.no_logprobs else args.top_logprobs
    captured = []
    for item in panel:
        runs = [
            _call_route(
                args.route,
                item["prompt"],
                max_tokens=args.max_tokens,
                top_logprobs=top_lp,
                base=args.base,
                timeout=args.timeout,
                allow_logprobs_fallback=not args.strict_logprobs,
            )
            for _ in range(args.repeats)
        ]
        captured.append(
            {
                "prompt_id": item["id"],
                "prompt_sha256": sha256_text(item["prompt"]),
                "prompt_chars": len(item["prompt"]),
                "runs": runs,
            }
        )
    arm_doc = {
        "schema_version": SCHEMA_VERSION,
        "kind": "parity_arm_capture",
        "captured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "arm": args.arm,
        "route": args.route,
        "repeats": args.repeats,
        "max_tokens": args.max_tokens,
        "top_logprobs": top_lp,
        "temperature": 0.0,
        "scope": _scope_from_args(args, {}),
        "prompts": captured,
    }
    arm_doc["capture_sha256"] = compute_capture_sha256(arm_doc)
    _write_json_atomic(args.out, arm_doc)
    ok = all(r["ok"] for p in captured for r in p["runs"])
    print(
        json.dumps(
            {
                "arm": args.arm,
                "prompts": len(captured),
                "repeats": args.repeats,
                "ok": ok,
                "capture_sha256": arm_doc["capture_sha256"],
                "path": args.out,
            },
            sort_keys=True,
        )
    )
    return 0 if ok else 1


VALID_BASES = ("token_ids", "tokens", "text", "unavailable")


def _validate_captured_run(run, label, path, pid, run_idx):
    if not isinstance(run, dict):
        raise SystemExit(f"{label} capture {path} prompt {pid!r} run {run_idx} must be a JSON object")
    if not isinstance(run.get("ok"), bool):
        raise SystemExit(f"{label} capture {path} prompt {pid!r} run {run_idx} is missing boolean 'ok'")
    basis = run.get("basis")
    if not isinstance(basis, str) or basis not in VALID_BASES:
        raise SystemExit(f"{label} capture {path} prompt {pid!r} run {run_idx} has invalid basis {basis!r}")
    if run["ok"]:
        if basis == "unavailable":
            raise SystemExit(f"{label} capture {path} prompt {pid!r} run {run_idx} cannot be ok with unavailable basis")
        seq = run.get("sequence")
        if not isinstance(seq, list) or not seq:
            raise SystemExit(f"{label} capture {path} prompt {pid!r} run {run_idx} must have a non-empty sequence list")
        if basis == "text" and (not isinstance(run.get("content"), str) or run["content"] == ""):
            raise SystemExit(f"{label} capture {path} prompt {pid!r} run {run_idx} text basis requires non-empty content")
        top2 = run.get("top2")
        if top2 is not None:
            if not isinstance(top2, list):
                raise SystemExit(f"{label} capture {path} prompt {pid!r} run {run_idx} top2 must be a list")
            for step in top2:
                if not isinstance(step, list):
                    raise SystemExit(f"{label} capture {path} prompt {pid!r} run {run_idx} top2 step must be a list")
                for pair in step:
                    if (
                        not isinstance(pair, list)
                        or len(pair) != 2
                        or isinstance(pair[1], bool)
                        or not isinstance(pair[1], (int, float))
                        or not math.isfinite(pair[1])
                    ):
                        raise SystemExit(
                            f"{label} capture {path} prompt {pid!r} run {run_idx} has malformed top2 entry"
                        )
    else:
        if not isinstance(run.get("error"), str) or not run["error"]:
            raise SystemExit(f"{label} capture {path} prompt {pid!r} run {run_idx} failed run must carry string 'error'")


def _load_and_validate_capture(path, label):
    try:
        with open(path, encoding="utf-8") as handle:
            doc = json.load(handle)
    except (OSError, json.JSONDecodeError) as err:
        raise SystemExit(f"{label} capture {path} could not be read: {err}")
    if not isinstance(doc, dict):
        raise SystemExit(f"{label} capture {path} must be a JSON object")
    if doc.get("schema_version") != SCHEMA_VERSION or doc.get("kind") != "parity_arm_capture":
        raise SystemExit(f"{label} capture {path} has unexpected schema_version or kind")
    recorded = doc.get("capture_sha256")
    if not isinstance(recorded, str) or len(recorded) != 64:
        raise SystemExit(f"{label} capture {path} is missing a valid capture_sha256")
    try:
        expected = compute_capture_sha256(doc)
    except ValueError as err:
        raise SystemExit(f"{label} capture {path} is not canonical JSON: {err}")
    if recorded != expected:
        raise SystemExit(f"{label} capture {path} failed capture_sha256 integrity check")
    for field in ("repeats", "max_tokens", "top_logprobs", "temperature"):
        if field not in doc:
            raise SystemExit(f"{label} capture {path} is missing required field {field!r}")
    if not isinstance(doc["repeats"], int) or isinstance(doc["repeats"], bool) or doc["repeats"] < 2:
        raise SystemExit(f"{label} capture {path} must have repeats >= 2")
    if not isinstance(doc["max_tokens"], int) or isinstance(doc["max_tokens"], bool) or doc["max_tokens"] < 1:
        raise SystemExit(f"{label} capture {path} must have max_tokens >= 1")
    top_lp = doc["top_logprobs"]
    if (
        not isinstance(top_lp, int)
        or isinstance(top_lp, bool)
        or (top_lp != 0 and not (MIN_TOP_LOGPROBS <= top_lp <= MAX_TOP_LOGPROBS))
    ):
        raise SystemExit(f"{label} capture {path} has invalid top_logprobs {top_lp!r}")
    temp = doc["temperature"]
    if isinstance(temp, bool) or not isinstance(temp, (int, float)) or float(temp) != 0.0:
        raise SystemExit(f"{label} capture {path} must have greedy temperature == 0.0")
    prompts = doc.get("prompts")
    if not isinstance(prompts, list) or not prompts:
        raise SystemExit(f"{label} capture {path} must contain a non-empty prompts list")
    by_id = {}
    markers = set()
    for idx, p in enumerate(prompts):
        if (
            not isinstance(p, dict)
            or not isinstance(p.get("prompt_id"), str)
            or not isinstance(p.get("prompt_sha256"), str)
            or not isinstance(p.get("prompt_chars"), int)
            or isinstance(p.get("prompt_chars"), bool)
            or not isinstance(p.get("runs"), list)
        ):
            raise SystemExit(f"{label} capture {path} prompt entry {idx} is malformed")
        pid = p["prompt_id"]
        if pid in by_id:
            raise SystemExit(f"{label} capture {path} has duplicate prompt_id {pid!r}")
        by_id[pid] = p
        for run_idx, r in enumerate(p["runs"]):
            _validate_captured_run(r, label, path, pid, run_idx)
            if isinstance(r.get("marker"), str):
                markers.add(r["marker"])
    return doc, by_id, markers


def cmd_compare(args):
    ref_doc, ref_prompts, ref_markers = _load_and_validate_capture(args.reference, "reference")
    cand_doc, cand_prompts, cand_markers = _load_and_validate_capture(args.candidate, "candidate")

    if ref_doc["capture_sha256"] == cand_doc["capture_sha256"]:
        raise SystemExit("reference and candidate captures have identical capture_sha256; refusing self-comparison")
    for field in ("max_tokens", "top_logprobs", "temperature"):
        if ref_doc[field] != cand_doc[field]:
            raise SystemExit(
                f"captured arms disagree on {field}: reference={ref_doc[field]!r}, candidate={cand_doc[field]!r}"
            )
    overlap = ref_markers & cand_markers
    if overlap:
        raise SystemExit(
            f"reference and candidate captures share request marker(s) ({len(overlap)}); refusing self-comparison"
        )
    if set(ref_prompts) != set(cand_prompts):
        raise SystemExit("captured arms do not share the same prompt_id set")

    prompt_results = []
    for p_ref in ref_doc["prompts"]:
        pid = p_ref["prompt_id"]
        p_cand = cand_prompts[pid]
        if p_ref["prompt_sha256"] != p_cand["prompt_sha256"]:
            raise SystemExit(f"prompt_sha256 mismatch for {pid}")
        prompt_results.append(
            judge_prompt(
                pid,
                p_ref["runs"],
                p_cand["runs"],
                prompt_sha256=p_ref["prompt_sha256"],
                prompt_chars=p_ref["prompt_chars"],
                tie_margin=args.tie_margin,
            )
        )

    scope = _scope_from_args(
        args,
        {
            "mode": "offline_compare",
            "reference_arm": ref_doc.get("arm"),
            "candidate_arm": cand_doc.get("arm"),
            "reference_route": ref_doc.get("route"),
            "candidate_route": cand_doc.get("route"),
            "reference_capture_sha256": ref_doc["capture_sha256"],
            "candidate_capture_sha256": cand_doc["capture_sha256"],
            "reference_repeats": ref_doc["repeats"],
            "candidate_repeats": cand_doc["repeats"],
            "max_tokens": ref_doc["max_tokens"],
            "top_logprobs": ref_doc["top_logprobs"],
            "temperature": ref_doc["temperature"],
            "reference_scope": ref_doc.get("scope") or {},
            "candidate_scope": cand_doc.get("scope") or {},
        },
    )
    receipt = build_receipt(prompt_results, scope=scope, tie_margin=args.tie_margin)
    written = write_receipt(receipt, out=args.out, out_dir=args.out_dir)
    print(
        json.dumps(
            {
                "verdict": receipt["verdict"],
                "receipt_sha256": receipt["receipt_sha256"],
                "counts": receipt["counts"],
                "path": written,
            },
            sort_keys=True,
        )
    )
    return _exit_code_for(
        receipt["verdict"],
        allow_text_only=args.allow_text_only,
        allow_tie_divergence=args.allow_tie_divergence,
    )


def cmd_verify(args):
    try:
        with open(args.receipt, encoding="utf-8") as handle:
            receipt = json.load(handle)
    except (OSError, json.JSONDecodeError) as err:
        print(json.dumps({"ok": False, "errors": [f"unreadable receipt: {err}"]}, sort_keys=True))
        return 1
    ok, errors = verify_receipt_dict(receipt)
    print(
        json.dumps(
            {
                "ok": ok,
                "verdict": receipt.get("verdict") if isinstance(receipt, dict) else None,
                "receipt_sha256": receipt.get("receipt_sha256") if isinstance(receipt, dict) else None,
                "errors": errors,
            },
            sort_keys=True,
        )
    )
    return 0 if ok else 1


def _add_scope_args(parser):
    parser.add_argument("--engine")
    parser.add_argument("--engine-build")
    parser.add_argument("--device")
    parser.add_argument("--target-revision")
    parser.add_argument("--drafter-revision")
    parser.add_argument("--context-length", type=int)
    parser.add_argument("--cache-condition")
    parser.add_argument("--label")


def _add_request_args(parser):
    parser.add_argument("--repeats", type=_parse_int_range(2, None, "--repeats"), default=2)
    parser.add_argument("--max-tokens", type=_parse_int_range(1, None, "--max-tokens"), default=64)
    parser.add_argument(
        "--top-logprobs",
        type=_parse_int_range(MIN_TOP_LOGPROBS, MAX_TOP_LOGPROBS, "--top-logprobs"),
        default=2,
    )
    parser.add_argument("--no-logprobs", action="store_true")
    parser.add_argument("--strict-logprobs", action="store_true")
    parser.add_argument("--panel")
    parser.add_argument("--base", default=matrixhttp.DEFAULT_BASE)
    parser.add_argument("--timeout", type=float, default=900.0)


def _add_output_and_gate_args(parser):
    parser.add_argument("--tie-margin", type=_parse_tie_margin, default=0.25)
    parser.add_argument("--allow-text-only", action="store_true")
    parser.add_argument("--allow-tie-divergence", action="store_true")
    out_group = parser.add_mutually_exclusive_group()
    out_group.add_argument("--out")
    out_group.add_argument("--out-dir")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_run = sub.add_parser("run", help="Interleaved ABBA parity run across two routes")
    p_run.add_argument("--reference-route", required=True)
    p_run.add_argument("--candidate-route", required=True)
    _add_request_args(p_run)
    _add_output_and_gate_args(p_run)
    _add_scope_args(p_run)

    p_cap = sub.add_parser("capture", help="Capture one arm's repeats (e.g., pre-park or post-wake)")
    p_cap.add_argument("--route", required=True)
    p_cap.add_argument("--arm", required=True)
    p_cap.add_argument("--out", required=True)
    _add_request_args(p_cap)
    _add_scope_args(p_cap)

    p_cmp = sub.add_parser("compare", help="Compare two captured arm files offline")
    p_cmp.add_argument("--reference", required=True)
    p_cmp.add_argument("--candidate", required=True)
    _add_output_and_gate_args(p_cmp)
    _add_scope_args(p_cmp)

    p_ver = sub.add_parser("verify", help="Verify a parity receipt's digest and invariants")
    p_ver.add_argument("receipt")

    args = parser.parse_args(argv)
    if args.cmd == "run":
        return cmd_run(args)
    if args.cmd == "capture":
        return cmd_capture(args)
    if args.cmd == "compare":
        return cmd_compare(args)
    return cmd_verify(args)


if __name__ == "__main__":
    sys.exit(main())
