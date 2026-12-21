"""Fake-server and unit tests for parity.py (T16, T17, T51, TF3). Standard library only.

    python3 -m unittest discover -s scripts/live/matrix/tests

A local fake router stands in for Keystone's inference listener. These tests
check the parity harness's scheduling, verdict classification, and receipt
integrity only; they are not qualification evidence for any engine or row.
"""

import http.server
import io
import json
import os
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("KEYSTONE_API_KEY", "fake-key-for-parity-tests")
import parity  # noqa: E402


def _lp_step(token, top_pairs, *, raw_bytes=None):
    step = {
        "token": token,
        "logprob": top_pairs[0][1],
        "top_logprobs": [
            {"token": t, "logprob": lp, **({"bytes": b} if b is not None else {})}
            for item in top_pairs
            for t, lp, b in [(item[0], item[1], item[2] if len(item) > 2 else None)]
        ],
    }
    if raw_bytes is not None:
        step["bytes"] = list(raw_bytes)
    return step


def _make_record(
    tokens_and_top2,
    *,
    status=200,
    model="m",
    elapsed_s=0.1,
    marker="m1",
    content=None,
    finish_reason="stop",
):
    if tokens_and_top2 is None:
        return {
            "status": status,
            "content": None,
            "error_text": "sensitive engine error detail",
            "elapsed_s": elapsed_s,
            "marker": marker,
        }
    text = "".join(t for t, *_ in tokens_and_top2) if content is None else content
    lp = [
        _lp_step(item[0], item[1], raw_bytes=item[2] if len(item) > 2 else None)
        for item in tokens_and_top2
    ]
    return {
        "status": status,
        "model": model,
        "content": text,
        "finish_reason": finish_reason,
        "logprobs": {"content": lp},
        "elapsed_s": elapsed_s,
        "marker": marker,
    }


class FakeParityRouter(http.server.BaseHTTPRequestHandler):
    handlers = {}
    call_log = []

    def log_message(self, *args):
        pass

    def do_POST(self):
        length = int(self.headers.get("content-length", 0))
        body = json.loads(self.rfile.read(length))
        route = body["model"]
        prompt = body["messages"][0]["content"]
        self.call_log.append((route, prompt, body.get("logprobs"), body.get("top_logprobs")))
        handler = self.handlers[route]
        status, payload = handler(body)
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("authorization", "Bearer must-be-dropped")
        self.end_headers()
        self.wfile.write(json.dumps(payload).encode())


class ParityUnitTests(unittest.TestCase):
    def test_abba_schedule_requires_at_least_two_repeats(self):
        with self.assertRaises(ValueError):
            parity.abba_schedule(1)
        self.assertEqual(
            parity.abba_schedule(2),
            [("reference", 0), ("candidate", 0), ("candidate", 1), ("reference", 1)],
        )
        self.assertEqual(
            parity.abba_schedule(3),
            [
                ("reference", 0), ("candidate", 0), ("candidate", 1), ("reference", 1),
                ("reference", 2), ("candidate", 2),
            ],
        )

    def test_exact_tokens_verdict(self):
        toks = [("a", [("a", -0.1), ("b", -2.0)]), ("c", [("c", -0.2), ("d", -1.5)])]
        ref = [parity.extract_step_tokens(_make_record(toks, marker=f"r{i}")) for i in range(2)]
        cand = [parity.extract_step_tokens(_make_record(toks, marker=f"c{i}")) for i in range(2)]
        res = parity.judge_prompt("p1", ref, cand, prompt_text="hello", tie_margin=0.25)
        self.assertEqual(res["verdict"], "exact_tokens")
        self.assertEqual(res["basis"], "tokens")
        self.assertIsNone(res["first_divergence"])
        self.assertEqual(res["compared_length"], 2)
        self.assertAlmostEqual(res["reference_min_margin_nats"], 1.3)
        self.assertEqual(res["reference_finish_reasons"], ["stop", "stop"])
        self.assertEqual(res["reference_models"], ["m"])

    def test_mutual_top2_tie_is_distinct_from_exact_tokens(self):
        ref_toks = [
            ("x", [("x", -0.1), ("z", -2.0)]),
            ("a", [("a", -0.60), ("b", -0.72)]),
        ]
        cand_toks = [
            ("x", [("x", -0.1), ("z", -2.0)]),
            ("b", [("b", -0.61), ("a", -0.70)]),
        ]
        ref = [parity.extract_step_tokens(_make_record(ref_toks)) for _ in range(2)]
        cand = [parity.extract_step_tokens(_make_record(cand_toks)) for _ in range(2)]
        res = parity.judge_prompt("p-tie", ref, cand, prompt_text="prompt", tie_margin=0.25)
        self.assertEqual(res["verdict"], "tie_divergence")
        self.assertTrue(res["mutual_top2_tie"])
        self.assertEqual(res["first_divergence"], 1)
        self.assertAlmostEqual(res["divergence_ref_margin_nats"], 0.12)
        self.assertAlmostEqual(res["divergence_cand_margin_nats"], 0.09)

        # Exact 0-margin tie (equal top-2 logprobs on both arms, different tie-break) -> tie_divergence.
        zero_ref = [("a", [("a", -0.5), ("b", -0.5)])]
        zero_cand = [("b", [("a", -0.5), ("b", -0.5)])]
        res_zero = parity.judge_prompt(
            "p-zero",
            [parity.extract_step_tokens(_make_record(zero_ref)) for _ in range(2)],
            [parity.extract_step_tokens(_make_record(zero_cand)) for _ in range(2)],
            prompt_text="prompt",
            tie_margin=0.25,
        )
        self.assertEqual(res_zero["verdict"], "tie_divergence")
        self.assertAlmostEqual(res_zero["divergence_ref_margin_nats"], 0.0)
        self.assertAlmostEqual(res_zero["divergence_cand_margin_nats"], 0.0)

    def test_non_argmax_emission_never_passes_as_tie_divergence(self):
        # B1: both arms rank a > b with small margin 0.10, but candidate emits b!
        ref_toks = [("a", [("a", -0.60), ("b", -0.70)])]
        cand_toks = [("b", [("a", -0.60), ("b", -0.70)])]
        ref = [parity.extract_step_tokens(_make_record(ref_toks)) for _ in range(2)]
        cand = [parity.extract_step_tokens(_make_record(cand_toks)) for _ in range(2)]
        res = parity.judge_prompt("p-ng", ref, cand, prompt_text="prompt", tie_margin=0.25)
        self.assertEqual(res["verdict"], "diverged")
        self.assertEqual(res["reason"], "non_greedy_emission")
        self.assertFalse(res["mutual_top2_tie"])

        # B1: emitted tokens outside top-2 {a, b} also fail as non_greedy_emission.
        ref_out = [("x", [("a", -0.60), ("b", -0.70)])]
        cand_out = [("y", [("b", -0.60), ("a", -0.70)])]
        res2 = parity.judge_prompt(
            "p-out",
            [parity.extract_step_tokens(_make_record(ref_out)) for _ in range(2)],
            [parity.extract_step_tokens(_make_record(cand_out)) for _ in range(2)],
            prompt_text="prompt",
            tie_margin=0.25,
        )
        self.assertEqual(res2["verdict"], "diverged")
        self.assertEqual(res2["reason"], "non_greedy_emission")

    def test_content_or_finish_reason_mismatch_fails_exact_tokens(self):
        # B2: identical tokens, differing content or finish_reason.
        toks = [("hello", [("hello", -0.1), ("world", -2.0)])]
        ref = [parity.extract_step_tokens(_make_record(toks, content="hello", finish_reason="stop")) for _ in range(2)]
        cand_text = [parity.extract_step_tokens(_make_record(toks, content="DIFFERENT", finish_reason="stop")) for _ in range(2)]
        res_text = parity.judge_prompt("p-c", ref, cand_text, prompt_text="p")
        self.assertEqual(res_text["verdict"], "diverged")
        self.assertEqual(res_text["reason"], "content_mismatch")

        cand_fr = [parity.extract_step_tokens(_make_record(toks, content="hello", finish_reason="length")) for _ in range(2)]
        res_fr = parity.judge_prompt("p-fr", ref, cand_fr, prompt_text="p")
        self.assertEqual(res_fr["verdict"], "diverged")
        self.assertEqual(res_fr["reason"], "finish_reason_mismatch")

        # R3: None vs "" content mismatch emits a receipt that passes verify_receipt_dict.
        ref_none = [parity.extract_step_tokens({**_make_record(toks), "content": None}) for _ in range(2)]
        cand_empty = [parity.extract_step_tokens({**_make_record(toks), "content": ""}) for _ in range(2)]
        res_nc = parity.judge_prompt("p-nc", ref_none, cand_empty, prompt_text="p")
        self.assertEqual(res_nc["verdict"], "diverged")
        self.assertEqual(res_nc["reason"], "content_mismatch")
        self.assertIsNone(res_nc["first_divergence"])
        rec_nc = parity.build_receipt([res_nc], scope={"mode": "test"}, tie_margin=0.25)
        ok_nc, errs_nc = parity.verify_receipt_dict(rec_nc)
        self.assertTrue(ok_nc, errs_nc)

        # Within-arm finish_reason drift -> unstable_baseline.
        ref_mixed = [
            parity.extract_step_tokens(_make_record(toks, finish_reason="stop")),
            parity.extract_step_tokens(_make_record(toks, finish_reason="length")),
        ]
        res_u = parity.judge_prompt("p-ufr", ref_mixed, ref, prompt_text="p")
        self.assertEqual(res_u["verdict"], "unstable_baseline")

    def test_empty_completion_is_unavailable(self):
        # B3 + M1: empty text or None content on HTTP 200 -> unavailable / empty_completion.
        empty_str = {"status": 200, "content": "", "logprobs": None, "elapsed_s": 0.1, "marker": "m"}
        empty_none = {"status": 200, "content": None, "logprobs": None, "elapsed_s": 0.1, "marker": "m"}
        for rec in (empty_str, empty_none):
            ext = parity.extract_step_tokens(rec)
            self.assertFalse(ext["ok"])
            self.assertEqual(ext["error"], "empty_completion")
            res = parity.judge_prompt("p-empty", [ext, ext], [ext, ext], prompt_text="p")
            self.assertEqual(res["verdict"], "unavailable")

    def test_replacement_char_with_different_bytes_and_none_token(self):
        # I4: '\ufffd' with differing byte payloads must NOT pass as exact_tokens.
        ref_toks = [("\ufffd", [("\ufffd", -0.1, [0xE2]), ("a", -2.0, [0x61])], [0xE2])]
        cand_toks = [("\ufffd", [("\ufffd", -0.1, [0xF0]), ("a", -2.0, [0x61])], [0xF0])]
        ref = [parity.extract_step_tokens(_make_record(ref_toks)) for _ in range(2)]
        cand = [parity.extract_step_tokens(_make_record(cand_toks)) for _ in range(2)]
        res = parity.judge_prompt("p-bytes", ref, cand, prompt_text="p")
        self.assertEqual(res["verdict"], "diverged")
        self.assertEqual(res["first_divergence"], 0)

        # I4: token: None in logprobs falls back to text if content present, never [None].
        bad_lp = {
            "status": 200,
            "content": "ok",
            "logprobs": {"content": [{"token": None, "logprob": -0.1}]},
            "elapsed_s": 0.1,
            "marker": "m",
        }
        ext = parity.extract_step_tokens(bad_lp)
        self.assertEqual(ext["basis"], "text")

    def test_duplicate_top_logprobs_are_deduplicated(self):
        # M6: duplicate token entry must not yield false 0.0 margin.
        toks = [("a", [("a", -0.1), ("a", -0.1), ("b", -1.5)])]
        ext = parity.extract_step_tokens(_make_record(toks))
        self.assertAlmostEqual(parity._min_margin([ext]), 1.4)

    def test_mixed_basis_within_arm_returns_unavailable(self):
        # I5: mixed tokens + text in reference arm is unavailable(mixed_basis), not unstable_baseline.
        tok_run = parity.extract_step_tokens(_make_record([("a", [("a", -0.1), ("b", -2.0)])]))
        txt_run = parity.extract_step_tokens(
            {"status": 200, "content": "a", "logprobs": None, "elapsed_s": 0.1, "marker": "m2"},
            logprobs_fallback=True,
        )
        res = parity.judge_prompt("p-mix", [tok_run, txt_run], [tok_run, tok_run], prompt_text="p")
        self.assertEqual(res["verdict"], "unavailable")
        self.assertEqual(res["reason"], "mixed_basis")
        self.assertEqual(res["logprobs_fallback_count"], 1)

    def test_confident_or_non_mutual_divergence_is_diverged(self):
        ref_toks = [("a", [("a", -0.2), ("b", -1.0)])]
        cand_toks = [("b", [("b", -0.2), ("a", -1.0)])]
        ref = [parity.extract_step_tokens(_make_record(ref_toks)) for _ in range(2)]
        cand = [parity.extract_step_tokens(_make_record(cand_toks)) for _ in range(2)]
        res = parity.judge_prompt("p-conf", ref, cand, prompt_text="prompt", tie_margin=0.25)
        self.assertEqual(res["verdict"], "diverged")
        self.assertFalse(res["mutual_top2_tie"])

        ref_non = [("a", [("a", -0.60), ("b", -0.65)])]
        cand_non = [("b", [("b", -0.60), ("c", -0.65)])]
        res2 = parity.judge_prompt(
            "p-nonmut",
            [parity.extract_step_tokens(_make_record(ref_non)) for _ in range(2)],
            [parity.extract_step_tokens(_make_record(cand_non)) for _ in range(2)],
            prompt_text="prompt",
            tie_margin=0.25,
        )
        self.assertEqual(res2["verdict"], "diverged")
        self.assertFalse(res2["mutual_top2_tie"])

    def test_unstable_baseline_and_unstable_candidate_are_separated(self):
        t1 = [("a", [("a", -0.1), ("b", -2.0)])]
        t2 = [("b", [("b", -0.1), ("a", -2.0)])]
        r_unstable = [
            parity.extract_step_tokens(_make_record(t1)),
            parity.extract_step_tokens(_make_record(t2)),
        ]
        stable = [parity.extract_step_tokens(_make_record(t1)) for _ in range(2)]
        res_base = parity.judge_prompt("p-ub", r_unstable, stable, prompt_text="prompt")
        self.assertEqual(res_base["verdict"], "unstable_baseline")
        self.assertFalse(res_base["reference_stable"])
        self.assertTrue(res_base["candidate_stable"])

        res_cand = parity.judge_prompt("p-uc", stable, r_unstable, prompt_text="prompt")
        self.assertEqual(res_cand["verdict"], "unstable_candidate")
        self.assertTrue(res_cand["reference_stable"])
        self.assertFalse(res_cand["candidate_stable"])

    def test_text_only_never_upgrades_to_exact_tokens(self):
        plain = {"status": 200, "content": "hello world", "logprobs": None, "elapsed_s": 0.1, "marker": "m"}
        runs = [parity.extract_step_tokens(plain) for _ in range(2)]
        res = parity.judge_prompt("p-txt", runs, runs, prompt_text="prompt")
        self.assertEqual(res["verdict"], "exact_text_only")
        self.assertEqual(res["basis"], "text")

    def test_http_failure_produces_unavailable_without_raw_error_body(self):
        good = [parity.extract_step_tokens(_make_record([("a", [("a", -0.1), ("b", -2.0)])])) for _ in range(2)]
        bad = [parity.extract_step_tokens(_make_record(None, status=503)), good[0]]
        res = parity.judge_prompt("p-err", good, bad, prompt_text="prompt")
        self.assertEqual(res["verdict"], "unavailable")
        self.assertEqual(res["reason"], "request_failed")
        self.assertEqual(res["candidate_errors"], ["http_status_503"])
        self.assertNotIn("sensitive engine error detail", json.dumps(res))

    def test_verify_receipt_enforces_counts_invariants_and_types(self):
        toks = [("a", [("a", -0.1), ("b", -2.0)])]
        runs = [parity.extract_step_tokens(_make_record(toks)) for _ in range(2)]
        p_res = parity.judge_prompt("p1", runs, runs, prompt_text="secret-free-synthetic")
        receipt = parity.build_receipt([p_res], scope={"mode": "test"}, tie_margin=0.25)
        ok, errs = parity.verify_receipt_dict(receipt)
        self.assertTrue(ok, errs)
        self.assertNotIn("secret-free-synthetic", json.dumps(receipt))

        # Tampered counts even after rehash -> caught.
        bad_counts = json.loads(json.dumps(receipt))
        bad_counts["counts"]["exact_tokens"] = 99
        bad_counts["receipt_sha256"] = parity.compute_receipt_sha256(bad_counts)
        ok_c, errs_c = parity.verify_receipt_dict(bad_counts)
        self.assertFalse(ok_c)
        self.assertTrue(any("counts mismatch" in e for e in errs_c))

        # Tampered repeats / reference_stable even after rehash -> caught.
        bad_inv = json.loads(json.dumps(receipt))
        bad_inv["prompts"][0]["repeats"]["reference"] = 1
        bad_inv["prompts"][0]["reference_stable"] = False
        bad_inv["receipt_sha256"] = parity.compute_receipt_sha256(bad_inv)
        ok_i, errs_i = parity.verify_receipt_dict(bad_inv)
        self.assertFalse(ok_i)
        self.assertTrue(any("repeats >= 2" in e for e in errs_i))
        self.assertTrue(any("exact_tokens requires" in e for e in errs_i))

        # Non-dict prompt entry -> clean error list, never AttributeError.
        bad_type = json.loads(json.dumps(receipt))
        bad_type["prompts"] = ["not-a-dict"]
        ok_t, errs_t = parity.verify_receipt_dict(bad_type)
        self.assertFalse(ok_t)
        self.assertTrue(any("must be a JSON object" in e for e in errs_t))

        # R2: unhashable prompt verdict -> clean error list, never TypeError.
        bad_verdict = json.loads(json.dumps(receipt))
        bad_verdict["prompts"][0]["verdict"] = ["exact_tokens"]
        ok_v, errs_v = parity.verify_receipt_dict(bad_verdict)
        self.assertFalse(ok_v)
        self.assertTrue(any("unknown verdict" in e for e in errs_v))

        # Mixed bytes / no-bytes candidates at equal logprob never raise TypeError during sort.
        mixed_rec = _make_record([("a", [("a", -0.5, [0x61]), ("a", -0.5)])])
        ext_mixed = parity.extract_step_tokens(mixed_rec)
        self.assertTrue(ext_mixed["ok"])

        # NaN/Inf tie_margin rejected.
        with self.assertRaises(ValueError):
            parity.validate_tie_margin(float("nan"))
        with self.assertRaises(ValueError):
            parity.validate_tie_margin(float("inf"))
        with self.assertRaises(ValueError):
            parity.validate_tie_margin(0.0)

    def test_length_mismatch_and_token_ids_basis(self):
        short_rec = {"status": 200, "token_ids": [1, 2], "content": "ab", "elapsed_s": 0.1, "marker": "r"}
        long_rec = {"status": 200, "token_ids": [1, 2, 3], "content": "abc", "elapsed_s": 0.1, "marker": "c"}
        ref = [parity.extract_step_tokens(short_rec) for _ in range(2)]
        cand = [parity.extract_step_tokens(long_rec) for _ in range(2)]
        res = parity.judge_prompt("p-len", ref, cand, prompt_text="prompt")
        self.assertEqual(res["verdict"], "diverged")
        self.assertEqual(res["basis"], "token_ids")
        self.assertEqual(res["first_divergence"], 2)
        self.assertEqual(res["reason"], "length_mismatch")

        same = parity.judge_prompt("p-ids", ref, ref, prompt_text="prompt")
        self.assertEqual(same["verdict"], "exact_tokens")
        self.assertEqual(same["basis"], "token_ids")


class ParityFakeRouterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeParityRouter)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        FakeParityRouter.handlers = {}
        FakeParityRouter.call_log = []

    def _ok_payload(self, tokens_and_top2):
        return {
            "model": "served",
            "choices": [
                {
                    "message": {"content": "".join(t for t, _ in tokens_and_top2)},
                    "finish_reason": "stop",
                    "logprobs": {"content": [_lp_step(t, pairs) for t, pairs in tokens_and_top2]},
                }
            ],
        }

    def test_cli_rejects_bad_numeric_args_cleanly(self):
        # M3 + I3: invalid --repeats, --tie-margin, --max-tokens, --top-logprobs exit 2 cleanly.
        for bad_args in (
            ["run", "--reference-route", "a", "--candidate-route", "b", "--repeats", "1"],
            ["run", "--reference-route", "a", "--candidate-route", "b", "--tie-margin", "nan"],
            ["run", "--reference-route", "a", "--candidate-route", "b", "--tie-margin", "inf"],
            ["run", "--reference-route", "a", "--candidate-route", "b", "--max-tokens", "0"],
            ["run", "--reference-route", "a", "--candidate-route", "b", "--top-logprobs", "1"],
        ):
            with redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as ctx:
                    parity.main(bad_args)
                self.assertEqual(ctx.exception.code, 2, bad_args)

    def test_live_abba_run_odd_repeats_and_verify_cli(self):
        toks = [("ok", [("ok", -0.05), ("no", -3.0)])]
        FakeParityRouter.handlers["ref"] = lambda _body: (200, self._ok_payload(toks))
        FakeParityRouter.handlers["cand"] = lambda _body: (200, self._ok_payload(toks))
        with tempfile.TemporaryDirectory() as d:
            panel_path = os.path.join(d, "panel.json")
            with open(panel_path, "w", encoding="utf-8") as handle:
                json.dump([{"id": "p1", "prompt": "do not persist this text"}], handle)
            out = io.StringIO()
            with redirect_stdout(out):
                rc = parity.main([
                    "run",
                    "--reference-route", "ref",
                    "--candidate-route", "cand",
                    "--repeats", "3",
                    "--panel", panel_path,
                    "--base", self.base,
                    "--out-dir", d,
                    "--engine", "tensorfold",
                    "--engine-build", "1.4.7",
                ])
            self.assertEqual(rc, 0)
            summary = json.loads(out.getvalue())
            self.assertEqual(summary["verdict"], "exact_tokens")
            receipt_path = summary["path"]
            self.assertTrue(os.path.basename(receipt_path).startswith(summary["receipt_sha256"][:16]))
            # Verify interleaved ABBA + trailing AB order for repeats=3
            self.assertEqual(
                [c[0] for c in FakeParityRouter.call_log],
                ["ref", "cand", "cand", "ref", "ref", "cand"],
            )
            with open(receipt_path, encoding="utf-8") as handle:
                raw_receipt = handle.read()
            self.assertNotIn("do not persist this text", raw_receipt)
            self.assertNotIn("fake-key-for-parity-tests", raw_receipt)
            self.assertNotIn("must-be-dropped", raw_receipt)
            vout = io.StringIO()
            with redirect_stdout(vout):
                vrc = parity.main(["verify", receipt_path])
            self.assertEqual(vrc, 0)
            self.assertTrue(json.loads(vout.getvalue())["ok"])

    def test_logprobs_400_falls_back_to_exact_text_only_and_gates_strictly(self):
        def no_lp(body):
            if body.get("logprobs"):
                return 400, {"error": {"message": "logprobs unsupported"}}
            return 200, {"model": "served", "choices": [{"message": {"content": "hello"}, "finish_reason": "stop"}]}

        FakeParityRouter.handlers["ref"] = no_lp
        FakeParityRouter.handlers["cand"] = no_lp
        with tempfile.TemporaryDirectory() as d:
            panel_path = os.path.join(d, "panel.json")
            with open(panel_path, "w", encoding="utf-8") as handle:
                json.dump([{"id": "p1", "prompt": "hi"}], handle)
            out = io.StringIO()
            with redirect_stdout(out):
                rc_strict = parity.main([
                    "run", "--reference-route", "ref", "--candidate-route", "cand",
                    "--panel", panel_path, "--base", self.base,
                ])
            self.assertEqual(rc_strict, 1)
            self.assertEqual(json.loads(out.getvalue())["verdict"], "exact_text_only")

            out2 = io.StringIO()
            with redirect_stdout(out2):
                rc_allow = parity.main([
                    "run", "--reference-route", "ref", "--candidate-route", "cand",
                    "--panel", panel_path, "--base", self.base, "--allow-text-only",
                ])
            self.assertEqual(rc_allow, 0)

    def test_capture_and_compare_guards_integrity_settings_and_self_compare(self):
        toks_before = [("hi", [("hi", -0.1), ("lo", -2.5)])]
        toks_after = [("lo", [("lo", -0.1), ("hi", -2.5)])]
        state = {"after": False}

        def serve(_body):
            return 200, self._ok_payload(toks_after if state["after"] else toks_before)

        FakeParityRouter.handlers["route-a"] = serve
        with tempfile.TemporaryDirectory() as d:
            panel_path = os.path.join(d, "panel.json")
            with open(panel_path, "w", encoding="utf-8") as handle:
                json.dump([{"id": "wake-1", "prompt": "synthetic-never-in-capture"}], handle)
            pre = os.path.join(d, "pre.json")
            post = os.path.join(d, "post.json")
            post_diff_max = os.path.join(d, "post_diff_max.json")
            rec = os.path.join(d, "receipt.json")
            with redirect_stdout(io.StringIO()):
                self.assertEqual(parity.main([
                    "capture", "--route", "route-a", "--arm", "pre-park",
                    "--panel", panel_path, "--base", self.base, "--out", pre,
                ]), 0)
            # Capture file must not leak API key, credential header, or raw prompt text.
            with open(pre, encoding="utf-8") as handle:
                raw_pre = handle.read()
            self.assertNotIn("fake-key-for-parity-tests", raw_pre)
            self.assertNotIn("must-be-dropped", raw_pre)
            self.assertNotIn("synthetic-never-in-capture", raw_pre)

            state["after"] = True
            with redirect_stdout(io.StringIO()):
                self.assertEqual(parity.main([
                    "capture", "--route", "route-a", "--arm", "post-wake",
                    "--panel", panel_path, "--base", self.base, "--out", post,
                ]), 0)
                self.assertEqual(parity.main([
                    "capture", "--route", "route-a", "--arm", "post-wake-32",
                    "--max-tokens", "32",
                    "--panel", panel_path, "--base", self.base, "--out", post_diff_max,
                ]), 0)

            # Normal compare succeeds with diverged verdict and records capture digests.
            cmp_out = io.StringIO()
            with redirect_stdout(cmp_out):
                rc = parity.main(["compare", "--reference", pre, "--candidate", post, "--out", rec])
            self.assertEqual(rc, 1)
            self.assertEqual(json.loads(cmp_out.getvalue())["verdict"], "diverged")
            with open(rec, encoding="utf-8") as handle:
                receipt_obj = json.load(handle)
            self.assertEqual(len(receipt_obj["scope"]["reference_capture_sha256"]), 64)
            self.assertEqual(receipt_obj["scope"]["max_tokens"], 64)

            # Self-comparison (overlapping markers) refused cleanly.
            with self.assertRaises(SystemExit) as ctx_self:
                parity.main(["compare", "--reference", pre, "--candidate", pre])
            self.assertIn("self-comparison", str(ctx_self.exception))

            # Mismatched max_tokens refused cleanly.
            with self.assertRaises(SystemExit) as ctx_mm:
                parity.main(["compare", "--reference", pre, "--candidate", post_diff_max])
            self.assertIn("max_tokens", str(ctx_mm.exception))

            # Tampered capture digest refused cleanly.
            tampered_path = os.path.join(d, "tampered.json")
            with open(post, encoding="utf-8") as handle:
                t_doc = json.load(handle)
            t_doc["arm"] = "edited"
            with open(tampered_path, "w", encoding="utf-8") as handle:
                json.dump(t_doc, handle)
            with self.assertRaises(SystemExit) as ctx_tamp:
                parity.main(["compare", "--reference", pre, "--candidate", tampered_path])
            self.assertIn("capture_sha256", str(ctx_tamp.exception))

            # R1: re-hashed capture with malformed runs or forged temperature exits cleanly via SystemExit.
            for label, mutator in (
                ("empty_run_dict", lambda doc: doc["prompts"][0].update({"runs": [{}, {}]})),
                ("non_dict_run", lambda doc: doc["prompts"][0].update({"runs": ["x", "y"]})),
                ("missing_basis", lambda doc: doc["prompts"][0].update({"runs": [{"ok": True}, {"ok": True}]})),
                ("bad_sequence", lambda doc: doc["prompts"][0]["runs"][0].update({"sequence": 5})),
                ("bad_top2", lambda doc: doc["prompts"][0]["runs"][0].update({"top2": [[["a", "not-a-num"]]]})),
                ("forged_temp", lambda doc: doc.update({"temperature": 0.7})),
            ):
                bad_path = os.path.join(d, f"bad_{label}.json")
                with open(post, encoding="utf-8") as handle:
                    b_doc = json.load(handle)
                mutator(b_doc)
                b_doc["capture_sha256"] = parity.compute_capture_sha256(b_doc)
                with open(bad_path, "w", encoding="utf-8") as handle:
                    json.dump(b_doc, handle)
                with self.assertRaises(SystemExit, msg=label):
                    parity.main(["compare", "--reference", pre, "--candidate", bad_path])


if __name__ == "__main__":
    unittest.main()
