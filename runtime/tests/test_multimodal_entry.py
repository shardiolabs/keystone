"""ADR 0062 Slice 2 CPU-only tests for vllm_entry.py and sglang_server_args.py."""

import argparse
import json
import unittest

from runtime import extra_args_policy
from runtime import sglang_entry
from runtime import sglang_server_args as sglang_mapping
from runtime import vllm_entry
from runtime.tests.test_sglang_entry import LaunchFixture, public_settings
from runtime.tests.test_sglang_server_args import AVAILABLE, SyntheticArgs
from runtime.tests.test_vllm_entry import _fake_parser


def _vllm_mm_parser():
    parser = _fake_parser()
    # Add multimodal flags to the serve subparser.
    sub = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    serve = sub.choices["serve"]
    serve.add_argument("--limit-mm-per-prompt", default=None)
    serve.add_argument("--mm-processor-kwargs", default=None)
    serve.add_argument("--enable-mm-embeds", action="store_true", default=False)
    return parser


class _SglangMmArgs(SyntheticArgs):
    __struct_fields__ = (
        *SyntheticArgs.__struct_fields__,
        "language_model_only",
        "enable_multimodal",
        "disable_multimodal",
        "limit_mm_data_per_request",
    )

    @staticmethod
    def add_cli_args(parser):
        SyntheticArgs.add_cli_args(parser)
        parser.add_argument("--language-model-only", action="store_true")
        parser.add_argument("--enable-multimodal", action="store_true")
        parser.add_argument("--disable-multimodal", action="store_true")
        parser.add_argument("--limit-mm-data-per-request", default=None)


# Populate __struct_fields__ from SyntheticArgs' full set plus multimodal fields.
_SglangMmArgs.__struct_fields__ = tuple(
    set(SyntheticArgs.__struct_fields__)
    | {
        "language_model_only",
        "enable_multimodal",
        "disable_multimodal",
        "limit_mm_data_per_request",
    }
)


def _sglang_mm_constructor(**kwargs):
    return _SglangMmArgs(**kwargs)


_sglang_mm_constructor.add_cli_args = _SglangMmArgs.add_cli_args
_sglang_mm_constructor.__struct_fields__ = _SglangMmArgs.__struct_fields__


class VllmMultimodalEntryTests(unittest.TestCase):
    def _base_argv(self, fixed=(), extra=()):
        argv = [
            "serve", "/srv/models/vlm",
            "--host", "127.0.0.1",
            "--port", "8100",
            "--served-model-name", "vlm",
            "--gpu-memory-utilization", "0.5",
            vllm_entry.MARKER,
            *fixed,
        ]
        if extra:
            argv.extend([vllm_entry.EXTRA_MARKER, *extra])
        return argv

    def test_legacy_omitted_multimodal_keeps_raw_limit_and_processor_kwargs(self):
        parser = _vllm_mm_parser()
        argv = self._base_argv(
            extra=["--limit-mm-per-prompt", '{"image":2}', "--mm-processor-kwargs", "{}"],
        )
        ns = vllm_entry.resolve(argv, parser, multimodal_expected=None)
        self.assertEqual(ns.limit_mm_per_prompt, '{"image":2}')
        self.assertEqual(ns.mm_processor_kwargs, "{}")

    def test_opted_in_images_on_verifies_baseline_and_final_parses(self):
        parser = _vllm_mm_parser()
        expected = {
            "images_enabled": True,
            "language_model_only": False,
            "limit_mm_per_prompt": {"image": 2, "video": 0, "audio": 0},
        }
        argv = self._base_argv(
            fixed=["--limit-mm-per-prompt", json.dumps(expected["limit_mm_per_prompt"])],
        )
        ns = vllm_entry.resolve(argv, parser, multimodal_expected=expected)
        self.assertFalse(ns.language_model_only)

        # Baseline tampering (host-fixed alters limit) fails closed.
        tampered_base = self._base_argv(
            fixed=["--limit-mm-per-prompt", '{"image":8,"video":0,"audio":0}'],
        )
        with self.assertRaises(vllm_entry.LaunchError) as ctx:
            vllm_entry.resolve(tampered_base, parser, multimodal_expected=expected)
        self.assertEqual(ctx.exception.code, "effective_args_mismatch")

        # Extra tampering (`--limit-mm-per-prompt`) fails closed.
        tampered_extra = self._base_argv(
            fixed=["--limit-mm-per-prompt", json.dumps(expected["limit_mm_per_prompt"])],
            extra=["--limit-mm-per-prompt", '{"image":4}'],
        )
        with self.assertRaises(vllm_entry.LaunchError) as ctx:
            vllm_entry.resolve(tampered_extra, parser, multimodal_expected=expected)
        self.assertEqual(ctx.exception.code, "effective_args_mismatch")

        # Unapproved `--mm-processor-kwargs` refused when multimodal declared; approved passes.
        unapproved = self._base_argv(
            fixed=["--limit-mm-per-prompt", json.dumps(expected["limit_mm_per_prompt"])],
            extra=["--mm-processor-kwargs", '{"foo":1}'],
        )
        with self.assertRaises(vllm_entry.LaunchError) as ctx:
            vllm_entry.resolve(unapproved, parser, multimodal_expected=expected)
        self.assertEqual(ctx.exception.code, "sensitive_option_refused")

        approvals = extra_args_policy.parse_approvals(
            json.dumps({"options": ["--mm-processor-kwargs"], "paths": [], "trust_remote_code": False})
        )
        vllm_entry.resolve(unapproved, parser, approvals=approvals, multimodal_expected=expected)

    def test_opted_in_images_off_requires_language_model_only_true(self):
        parser = _vllm_mm_parser()
        expected = {"images_enabled": False, "language_model_only": True}
        ok = self._base_argv(fixed=["--language-model-only"])
        ns = vllm_entry.resolve(ok, parser, multimodal_expected=expected)
        self.assertTrue(ns.language_model_only)

        missing = self._base_argv()
        with self.assertRaises(vllm_entry.LaunchError) as ctx:
            vllm_entry.resolve(missing, parser, multimodal_expected=expected)
        self.assertEqual(ctx.exception.code, "effective_args_mismatch")

    def test_vllm_unapproved_mm_embeds_and_host_fixed_processor_kwargs_refused(self):
        parser = _vllm_mm_parser()
        expected = {
            "images_enabled": True,
            "language_model_only": False,
            "limit_mm_per_prompt": {"image": 4, "video": 0, "audio": 0},
        }
        # Unapproved `--enable-mm-embeds` in extras must fail closed.
        argv_embeds = [
            "serve", "/models/vlm", "--host", "127.0.0.1", "--port", "8100",
            "--served-model-name", "vlm",
            vllm_entry.MARKER,
            "--limit-mm-per-prompt", '{"image":4,"video":0,"audio":0}',
            vllm_entry.EXTRA_MARKER,
            "--enable-mm-embeds",
        ]
        with self.assertRaises(vllm_entry.LaunchError) as ctx:
            vllm_entry.resolve(argv_embeds, parser, multimodal_expected=expected)
        self.assertEqual(ctx.exception.code, "sensitive_option_refused")

        # Unapproved host-fixed `--mm-processor-kwargs` in baseline must fail closed.
        argv_fixed = [
            "serve", "/models/vlm", "--host", "127.0.0.1", "--port", "8100",
            "--served-model-name", "vlm",
            vllm_entry.MARKER,
            "--limit-mm-per-prompt", '{"image":4,"video":0,"audio":0}',
            "--mm-processor-kwargs", '{"fps":1}',
        ]
        with self.assertRaises(vllm_entry.LaunchError) as ctx:
            vllm_entry.resolve(argv_fixed, parser, multimodal_expected=expected)
        self.assertEqual(ctx.exception.code, "sensitive_option_refused")

        # With explicit approval, `--enable-mm-embeds` and `--mm-processor-kwargs` pass.
        approved = vllm_entry._policy().Approvals(
            options=frozenset(["mm_processor_kwargs", "enable_mm_embeds"]),
            paths=(),
            trust_remote_code=False,
        )
        ns = vllm_entry.resolve(
            argv_embeds, parser, approvals=approved, multimodal_expected=expected
        )
        self.assertTrue(ns.enable_mm_embeds)
        ns_fixed = vllm_entry.resolve(
            argv_fixed, parser, approvals=approved, multimodal_expected=expected
        )
        self.assertEqual(ns_fixed.mm_processor_kwargs, '{"fps":1}')


class SglangMultimodalEntryTests(LaunchFixture, unittest.TestCase):
    def _placement(self):
        dev = self.public["device"]
        return sglang_mapping.ObservedPlacement(
            binding_id=self.public["binding_id"],
            incarnation=self.public["incarnation"],
            host_id=dev["host_id"],
            hardware_fingerprint=dev["hardware_fingerprint"],
            device_id=dev["device_id"],
            memory_domain=dev["memory_domain"],
            cuda_visible_uuids=("GPU-00000000-0000-0000-0000-000000000000",),
            cuda_index=0,
            physical_gpu_uuid="GPU-00000000-0000-0000-0000-000000000000",
        )

    def _build(self, **overrides):
        self.public["settings"].update(overrides)
        spec = self.build()
        return spec, self._placement()

    def test_sglang_multimodal_on_sets_enable_multimodal_and_limit(self):
        spec, placement = self._build(
            language_model_only=False,
            multimodal={"images": {"enabled": True, "max_per_prompt": 4}},
        )
        checked = sglang_mapping.construct_server_args(
            spec, placement, _sglang_mm_constructor, available_bytes=AVAILABLE
        )
        self.assertTrue(checked._native.enable_multimodal)
        self.assertFalse(checked._native.language_model_only)
        self.assertEqual(
            checked._native.limit_mm_data_per_request,
            {"image": 4, "video": 0, "audio": 0},
        )
        # Mutating the live dict in place must be caught by `revalidate()`.
        checked._native.limit_mm_data_per_request["image"] = 999
        with self.assertRaises(sglang_mapping.ServerArgsError) as ctx:
            checked.revalidate()
        self.assertEqual(ctx.exception.code, "effective_args_mismatch")

    def test_sglang_multimodal_off_forces_language_model_only(self):
        spec, placement = self._build(
            language_model_only=True,
            multimodal={"images": {"enabled": False}},
        )
        checked = sglang_mapping.construct_server_args(
            spec, placement, _sglang_mm_constructor, available_bytes=AVAILABLE
        )
        self.assertTrue(checked._native.language_model_only)
        self.assertFalse(checked._native.enable_multimodal)

    def test_sglang_conditional_extra_ownership(self):
        # Legacy omitting `multimodal` keeps `--enable-multimodal` in extras.
        spec_legacy, placement_legacy = self._build(extra_args=["--enable-multimodal"])
        checked_legacy = sglang_mapping.construct_server_args(
            spec_legacy, placement_legacy, _sglang_mm_constructor, available_bytes=AVAILABLE
        )
        self.assertTrue(checked_legacy._native.enable_multimodal)

        # Opted-in refuses `--enable-multimodal` / `--disable-multimodal` in extras.
        self.setUp()
        spec_opt, placement_opt = self._build(
            language_model_only=False,
            multimodal={"images": {"enabled": True}},
            extra_args=["--disable-multimodal"],
        )
        with self.assertRaises(sglang_mapping.ServerArgsError) as ctx:
            sglang_mapping.construct_server_args(
                spec_opt, placement_opt, _sglang_mm_constructor, available_bytes=AVAILABLE
            )
        self.assertEqual(ctx.exception.code, "effective_args_mismatch")


if __name__ == "__main__":
    unittest.main()
