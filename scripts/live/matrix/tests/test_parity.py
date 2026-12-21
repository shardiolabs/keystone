"""Fake-server and unit tests for parity.py. Standard library only.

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
from contextlib import redirect_stdout

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("KEYSTONE_API_KEY", "fake-key-for-parity-tests")
import parity  # noqa: E402


def _lp_step(token, top_pairs):
    return {
        "token": token,
        "logprob": top_pairs[0][1],
        "top_logprobs": [{"token": t, "logprob": lp} for t, lp in top_pairs],
    }


def _make_record(tokens_and_top2, *, status=200, model="m", elapsed_s=0.1, marker="m1"):
    if tokens_and_top2 is None:
        return {"status": status, "content": None, "error_text": "boom", "elapsed_s": elapsed_s, "marker": marker}
    text = "".join(t for t, _ in tokens_and_top2)
    lp = [_lp_step(t, pairs) for t, pairs in tokens_and_top2]
    return {
        "status": status,
        "model": model,
        "content": text,
        "finish_reason": "stop",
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
        res = parity.judge_prompt("p1", "hello", ref, cand, tie_margin=0.25)
        self.assertEqual(res["verdict"], "exact_tokens")
        self.assertEqual(res["basis"], "tokens")
        self.assertIsNone(res["first_divergence"])
        self.assertEqual(res["compared_length"], 2)
        self.assertAlmostEqual(res["reference_min_margin_nats"], 1.3)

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
        res = parity.judge_prompt("p-tie", "prompt", ref, cand, tie_margin=0.25)
        self.assertEqual(res["verdict"], "tie_divergence")
        self.assertTrue(res["mutual_top2_tie"])
        self.assertEqual(res["first_divergence"], 1)
        self.assertAlmostEqual(res["divergence_ref_margin_nats"], 0.12)
        self.assertAlmostEqual(res["divergence_cand_margin_nats"], 0.09)

    def test_confident_or_non_mutual_divergence_is_diverged(self):
        # Margin >= 0.25 -> confident divergence, not tie_divergence.
        ref_toks = [("a", [("a", -0.2), ("b", -1.0)])]
        cand_toks = [("b", [("b", -0.2), ("a", -1.0)])]
        ref = [parity.extract_step_tokens(_make_record(ref_toks)) for _ in range(2)]
        cand = [parity.extract_step_tokens(_make_record(cand_toks)) for _ in range(2)]
        res = parity.judge_prompt("p-conf", "prompt", ref, cand, tie_margin=0.25)
        self.assertEqual(res["verdict"], "diverged")
        self.assertFalse(res["mutual_top2_tie"])

        # Small margins, but different top-2 sets ({a, b} vs {b, c}) -> diverged.
        ref_non = [("a", [("a", -0.60), ("b", -0.65)])]
        cand_non = [("b", [("b", -0.60), ("c", -0.65)])]
        res2 = parity.judge_prompt(
            "p-nonmut",
            "prompt",
            [parity.extract_step_tokens(_make_record(ref_non)) for _ in range(2)],
            [parity.extract_step_tokens(_make_record(cand_non)) for _ in range(2)],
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
        res_base = parity.judge_prompt("p-ub", "prompt", r_unstable, stable)
        self.assertEqual(res_base["verdict"], "unstable_baseline")
        self.assertFalse(res_base["reference_stable"])
        self.assertTrue(res_base["candidate_stable"])

        res_cand = parity.judge_prompt("p-uc", "prompt", stable, r_unstable)
        self.assertEqual(res_cand["verdict"], "unstable_candidate")
        self.assertTrue(res_cand["reference_stable"])
        self.assertFalse(res_cand["candidate_stable"])

    def test_text_only_never_upgrades_to_exact_tokens(self):
        plain = {"status": 200, "content": "hello world", "logprobs": None, "elapsed_s": 0.1, "marker": "m"}
        runs = [parity.extract_step_tokens(plain) for _ in range(2)]
        res = parity.judge_prompt("p-txt", "prompt", runs, runs)
        self.assertEqual(res["verdict"], "exact_text_only")
        self.assertEqual(res["basis"], "text")

    def test_http_failure_produces_unavailable(self):
        good = [parity.extract_step_tokens(_make_record([("a", [("a", -0.1), ("b", -2.0)])])) for _ in range(2)]
        bad = [parity.extract_step_tokens(_make_record(None, status=503)), good[0]]
        res = parity.judge_prompt("p-err", "prompt", good, bad)
        self.assertEqual(res["verdict"], "unavailable")
        self.assertEqual(res["reason"], "request_failed")

    def test_receipt_digest_detects_tampering(self):
        toks = [("a", [("a", -0.1), ("b", -2.0)])]
        runs = [parity.extract_step_tokens(_make_record(toks)) for _ in range(2)]
        p_res = parity.judge_prompt("p1", "secret-free-synthetic", runs, runs)
        receipt = parity.build_receipt([p_res], scope={"mode": "test"}, tie_margin=0.25)
        ok, errs = parity.verify_receipt_dict(receipt)
        self.assertTrue(ok, errs)
        self.assertNotIn("secret-free-synthetic", json.dumps(receipt))

        tampered = json.loads(json.dumps(receipt))
        tampered["prompts"][0]["verdict"] = "diverged"
        ok2, errs2 = parity.verify_receipt_dict(tampered)
        self.assertFalse(ok2)
        self.assertTrue(any("digest mismatch" in e for e in errs2))

        # Re-hashing a lied-about rollup verdict is still caught.
        tampered["receipt_sha256"] = parity.compute_receipt_sha256(tampered)
        ok3, errs3 = parity.verify_receipt_dict(tampered)
        self.assertFalse(ok3)
        self.assertTrue(any("verdict mismatch" in e for e in errs3))

    def test_length_mismatch_and_token_ids_basis(self):
        short_rec = {"status": 200, "token_ids": [1, 2], "content": "ab", "elapsed_s": 0.1, "marker": "r"}
        long_rec = {"status": 200, "token_ids": [1, 2, 3], "content": "abc", "elapsed_s": 0.1, "marker": "c"}
        ref = [parity.extract_step_tokens(short_rec) for _ in range(2)]
        cand = [parity.extract_step_tokens(long_rec) for _ in range(2)]
        res = parity.judge_prompt("p-len", "prompt", ref, cand)
        self.assertEqual(res["verdict"], "diverged")
        self.assertEqual(res["basis"], "token_ids")
        self.assertEqual(res["first_divergence"], 2)
        self.assertEqual(res["reason"], "length_mismatch")

        same = parity.judge_prompt("p-ids", "prompt", ref, ref)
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

    def test_live_abba_run_and_verify_cli(self):
        toks = [("ok", [("ok", -0.05), ("no", -3.0)])]
        FakeParityRouter.handlers["ref"] = lambda _body: (200, self._ok_payload(toks))
        FakeParityRouter.handlers["cand"] = lambda _body: (200, self._ok_payload(toks))
        with tempfile.TemporaryDirectory() as d:
            panel_path = os.path.join(d, "panel.json")
            with open(panel_path, "w") as handle:
                json.dump([{"id": "p1", "prompt": "do not persist this text"}], handle)
            out = io.StringIO()
            with redirect_stdout(out):
                rc = parity.main([
                    "run",
                    "--reference-route", "ref",
                    "--candidate-route", "cand",
                    "--repeats", "2",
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
            # Verify interleaved ABBA call order
            self.assertEqual([c[0] for c in FakeParityRouter.call_log], ["ref", "cand", "cand", "ref"])
            # Verify raw prompt and API key never enter the receipt
            with open(receipt_path, encoding="utf-8") as handle:
                raw_receipt = handle.read()
            self.assertNotIn("do not persist this text", raw_receipt)
            self.assertNotIn("fake-key-for-parity-tests", raw_receipt)
            self.assertNotIn("must-be-dropped", raw_receipt)
            # Verify CLI verify subcommand passes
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
            with open(panel_path, "w") as handle:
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

    def test_capture_and_compare_workflow_for_park_wake_parity(self):
        toks_before = [("hi", [("hi", -0.1), ("lo", -2.5)])]
        toks_after = [("lo", [("lo", -0.1), ("hi", -2.5)])]
        state = {"after": False}

        def serve(_body):
            return 200, self._ok_payload(toks_after if state["after"] else toks_before)

        FakeParityRouter.handlers["route-a"] = serve
        with tempfile.TemporaryDirectory() as d:
            panel_path = os.path.join(d, "panel.json")
            with open(panel_path, "w") as handle:
                json.dump([{"id": "wake-1", "prompt": "synthetic"}], handle)
            pre = os.path.join(d, "pre.json")
            post = os.path.join(d, "post.json")
            rec = os.path.join(d, "receipt.json")
            with redirect_stdout(io.StringIO()):
                self.assertEqual(parity.main([
                    "capture", "--route", "route-a", "--arm", "pre-park",
                    "--panel", panel_path, "--base", self.base, "--out", pre,
                ]), 0)
            state["after"] = True
            with redirect_stdout(io.StringIO()):
                self.assertEqual(parity.main([
                    "capture", "--route", "route-a", "--arm", "post-wake",
                    "--panel", panel_path, "--base", self.base, "--out", post,
                ]), 0)
            cmp_out = io.StringIO()
            with redirect_stdout(cmp_out):
                rc = parity.main(["compare", "--reference", pre, "--candidate", post, "--out", rec])
            self.assertEqual(rc, 1)
            self.assertEqual(json.loads(cmp_out.getvalue())["verdict"], "diverged")


if __name__ == "__main__":
    unittest.main()
