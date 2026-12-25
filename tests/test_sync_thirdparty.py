#!/usr/bin/env python3
"""Tests for sync_thirdparty exact-dedup planning (no network, no gh)."""

import gzip
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import sync_thirdparty as s


def entry(package, filename, sha, size=100, arch="all", depends="libc",
          version="1.0-r1", description="desc"):
    return {
        "Package": package,
        "Version": version,
        "Depends": depends,
        "Architecture": arch,
        "Filename": filename,
        "Size": str(size),
        "SHA256sum": sha,
        "License": "MIT",
        "Description": description,
        "_stanza": (
            f"Package: {package}\nVersion: {version}\nDepends: {depends}\n"
            f"Architecture: {arch}\nFilename: {filename}\nSize: {size}\n"
            f"SHA256sum: {sha}\nDescription: {description}"
        ),
    }


SHA_A = "a" * 64
SHA_B = "b" * 64
SHA_C = "c" * 64


def two_arch_indexes():
    # foo_all exists as variant A on both arches and variant B only on
    # x86_64 (upstream per-arch rebuild); bar is x86_64-specific.
    return {
        "x86_64": [
            entry("foo", "foo_1.0-r1_all.ipk", SHA_B, size=110),
            entry("bar", "bar_1.0-r1_x86_64.ipk", SHA_C, size=200,
                  arch="x86_64"),
        ],
        "mips_24kc": [
            entry("foo", "foo_1.0-r1_all.ipk", SHA_A, size=100),
        ],
        "riscv64_generic": [
            entry("foo", "foo_1.0-r1_all.ipk", SHA_A, size=100),
        ],
    }


class ParseTest(unittest.TestCase):
    def test_continuation_single_space_does_not_split(self):
        text = (
            "Package: foo\nVersion: 1\nDescription: line one\n \n"
            " line three\nFilename: foo_1_all.ipk\n\n"
            "Package: bar\nVersion: 2\nFilename: bar_2_all.ipk\n"
        )
        entries = s.parse_packages_index(text)
        self.assertEqual([e["Package"] for e in entries], ["foo", "bar"])
        self.assertIn("\n \n", entries[0]["_stanza"])

    def test_malformed_line_raises(self):
        with self.assertRaises(s.SyncError):
            s.parse_packages_index("Package foo\n")


class CollectTest(unittest.TestCase):
    def test_exact_dedup_canonical_and_renamed(self):
        files, by_arch, _ = s.collect_files(two_arch_indexes(), "https://x")
        self.assertEqual(len(files), 3)  # foo A, foo B, bar -- not expanded
        foo = {i.sha256: i for i in files.values() if i.package == "foo"}
        # Variant A serves 2 arches -> canonical keeps the filename.
        self.assertEqual(foo[SHA_A].asset_name, "foo_1.0-r1_all.ipk")
        self.assertEqual(foo[SHA_A].arches, {"mips_24kc", "riscv64_generic"})
        self.assertEqual(
            foo[SHA_B].asset_name,
            f"foo_1.0-r1_all__sha256-{SHA_B[:12]}.ipk")
        bar = [i for i in files.values() if i.package == "bar"][0]
        self.assertEqual(bar.asset_name, "bar_1.0-r1_x86_64.ipk")
        self.assertEqual(sum(len(v) for v in by_arch.values()), 4)

    def test_canonical_tie_break_smallest_sha(self):
        indexes = {
            "x86_64": [entry("foo", "foo_1_all.ipk", SHA_B)],
            "mips_24kc": [entry("foo", "foo_1_all.ipk", SHA_A)],
        }
        files, _, _ = s.collect_files(indexes, "https://x")
        canon = [i for i in files.values()
                 if i.asset_name == "foo_1_all.ipk"]
        self.assertEqual(len(canon), 1)
        self.assertEqual(canon[0].sha256, SHA_A)

    def test_excluded_27_and_closure(self):
        self.assertEqual(len(s.EXCLUDED_PACKAGES), 27)
        for name in ("firewall", "apfree-wifidog", "luci-app-apfree-wifidog",
                     "luci-app-aw-bpf", "luci-app-natter", "natter", "aw-bpf"):
            self.assertIn(name, s.EXCLUDED_PACKAGES)
        indexes = {"x86_64": [
            entry("natter", "natter_1_x86_64.ipk", SHA_A, arch="x86_64"),
            entry("ok", "ok_1_all.ipk", SHA_B),
        ]}
        files, by_arch, stats = s.collect_files(indexes, "https://x")
        self.assertEqual([i.package for i in files.values()], ["ok"])
        self.assertEqual(stats["x86_64"]["excluded"], 1)

    def test_kept_depending_solely_on_excluded_cascades(self):
        # Dependents of excluded/broken packages are dropped too, so the
        # published index never advertises an uninstallable package.
        indexes = {"x86_64": [
            entry("bad", "bad_1_all.ipk", SHA_A, depends="libc, natter"),
            entry("ok", "ok_1_all.ipk", SHA_B),
        ]}
        files, by_arch, _ = s.collect_files(indexes, "https://x")
        self.assertEqual([i.package for i in files.values()], ["ok"])
        self.assertEqual(len(by_arch["x86_64"]), 1)

    def test_broken_variant_exclusion_cascades(self):
        indexes = {"x86_64": [
            entry("gone", "gone_1_all.ipk", SHA_A),
            entry("dep", "dep_1_all.ipk", SHA_B, depends="libc, gone"),
            entry("ok", "ok_1_all.ipk", SHA_C),
        ]}
        files, by_arch, _ = s.collect_files(
            indexes, "https://x", excluded_shas=frozenset({SHA_A}))
        self.assertEqual([i.package for i in files.values()], ["ok"])

    def test_depends_alternative_saves_closure(self):
        indexes = {"x86_64": [
            entry("ok", "ok_1_all.ipk", SHA_A,
                  depends="natter | other-impl"),
        ]}
        files, _, _ = s.collect_files(indexes, "https://x")
        self.assertEqual(len(files), 1)

    def test_foreign_arch_raises(self):
        indexes = {"x86_64": [
            entry("bad", "bad_1_mips_24kc.ipk", SHA_A, arch="mips_24kc"),
        ]}
        with self.assertRaises(s.SyncError):
            s.collect_files(indexes, "https://x")

    def test_unsafe_filename_raises(self):
        indexes = {"x86_64": [entry("bad", "../bad_1_all.ipk", SHA_A)]}
        with self.assertRaises(s.SyncError):
            s.collect_files(indexes, "https://x")


class PlanTest(unittest.TestCase):
    def test_all_parts_sorted_chunked(self):
        indexes = {"x86_64": [
            entry(f"p{i}", f"p{i:04d}_1_all.ipk", f"{i:064x}")
            for i in range(2000)
        ]}
        files, _, _ = s.collect_files(indexes, "https://x")
        releases = s.plan_releases(files, 950)
        self.assertEqual(
            {t: len(v) for t, v in releases.items()},
            {"thirdparty-25.12-all-part1": 950,
             "thirdparty-25.12-all-part2": 950,
             "thirdparty-25.12-all-part3": 100})
        first = releases["thirdparty-25.12-all-part1"][0]
        self.assertEqual(first.asset_name, "p0000_1_all.ipk")

    def test_arch_release_tag(self):
        files, _, _ = s.collect_files(two_arch_indexes(), "https://x")
        releases = s.plan_releases(files, 950)
        self.assertIn("thirdparty-25.12-x86_64", releases)
        self.assertIn("thirdparty-25.12-all-part1", releases)
        self.assertEqual(sum(len(v) for v in releases.values()), 3)

    def test_plan_diff_skip_upload_extra(self):
        files, _, _ = s.collect_files(two_arch_indexes(), "https://x")
        s.plan_releases(files, 950)
        items = [i for i in files.values() if i.bucket == "all"]
        live = {items[0].asset_name: s.LiveAsset(items[0].size, "sha256:" + items[0].sha256, "uploaded"),
                "stale_1_all.ipk": s.LiveAsset(5, "", "starter")}
        upload, skip, extra = s.plan_diff(items, live)
        self.assertEqual([i.asset_name for i in skip],
                         [items[0].asset_name])
        self.assertEqual(len(upload), 1)
        self.assertEqual(extra, ["stale_1_all.ipk"])
        # Wrong size live -> re-upload.
        live[items[0].asset_name] = s.LiveAsset(items[0].size+1, "sha256:" + items[0].sha256, "uploaded")
        upload, skip, _ = s.plan_diff(items, live)
        self.assertEqual(len(upload), 2)

    def test_plan_diff_previous_manifest_sha_mismatch(self):
        files, _, _ = s.collect_files(two_arch_indexes(), "https://x")
        s.plan_releases(files, 950)
        items = [i for i in files.values() if i.bucket == "all"]
        live = {i.asset_name: s.LiveAsset(i.size, "sha256:" + i.sha256, "uploaded") for i in items}
        previous = {i.asset_name: {"sha256": i.sha256,
                                   "release_tag": i.release_tag}
                    for i in items}
        upload, skip, _ = s.plan_diff(items, live, previous)
        self.assertEqual((len(upload), len(skip)), (0, 2))
        previous[items[0].asset_name]["sha256"] = "f" * 64
        upload, skip, _ = s.plan_diff(items, live, previous)
        self.assertEqual(len(upload), 1)

    def test_pre_manifest_extra_does_not_block_publish(self):
        files, _, _ = s.collect_files(two_arch_indexes(), "https://x")
        releases = s.plan_releases(files, 950)
        live = {tag: {i.github_name: s.LiveAsset(i.size, "sha256:" + i.sha256, "uploaded") for i in items}
                for tag, items in releases.items()}
        tag = sorted(releases)[0]
        live[tag]["stale_1_all.ipk"] = s.LiveAsset(5, "", "starter")
        extra = s.pre_manifest_extra(releases, live)
        self.assertEqual(extra, {tag: ["stale_1_all.ipk"]})
        # Missing desired asset still fails closed.
        live[tag].pop(releases[tag][0].github_name)
        with self.assertRaises(s.SyncError):
            s.pre_manifest_extra(releases, live)


class ManifestTest(unittest.TestCase):
    def test_manifest_schema_and_deterministic_gzip(self):
        files, by_arch, _ = s.collect_files(two_arch_indexes(), "https://x")
        s.plan_releases(files, 950)
        manifest = s.build_manifest(files, by_arch, s.DEFAULT_REPO,
                                    "2026-12-24T00:00:00Z", "state")
        self.assertEqual(manifest["schema"], 1)
        self.assertEqual(manifest["asset_count"], 3)
        self.assertEqual(manifest["entry_count"], 4)
        self.assertEqual(len(manifest["excluded_packages"]), 27)
        entry_x = manifest["entries_by_arch"]["x86_64"][0]
        self.assertIn("stanza", entry_x)
        self.assertTrue(entry_x["github_url"].startswith(
            "https://github.com/rustwrt/thirdparty-feed/releases/download/"))
        gz1 = s.manifest_gzip_bytes(manifest)
        gz2 = s.manifest_gzip_bytes(manifest)
        self.assertEqual(gz1, gz2)  # mtime=0, sorted keys
        roundtrip = json.loads(gzip.decompress(gz1))
        self.assertEqual(roundtrip["asset_count"], 3)
        tag, digest = s.manifest_tag(gz1, "20261224")
        self.assertTrue(tag.startswith("thirdparty-25.12-manifest-20261224-"))
        self.assertEqual(len(digest), 64)


if __name__ == "__main__":
    unittest.main()


class GithubNameTest(unittest.TestCase):
    def test_tilde_rewritten_to_dot(self):
        indexes = {"x86_64": [
            entry("foo", "foo_1.0~git1-r1_all.ipk", SHA_A)]}
        files, by_arch, _ = s.collect_files(indexes, "https://x")
        s.plan_releases(files, 950)
        item = next(iter(files.values()))
        self.assertEqual(item.asset_name, "foo_1.0~git1-r1_all.ipk")
        self.assertEqual(item.github_name, "foo_1.0.git1-r1_all.ipk")
        manifest = s.build_manifest(files, by_arch, s.DEFAULT_REPO, "t")
        self.assertEqual(manifest["assets"][0]["asset_name"],
                         "foo_1.0.git1-r1_all.ipk")
        self.assertIn("foo_1.0.git1-r1_all.ipk",
                      manifest["assets"][0]["github_url"])
        # Live listing uses the sanitized name -> skip, not re-upload.
        upload, skip, extra = s.plan_diff(
            [item], {"foo_1.0.git1-r1_all.ipk": s.LiveAsset(item.size, "sha256:" + item.sha256, "uploaded")})
        self.assertEqual((len(upload), len(skip), extra), (0, 1, []))
