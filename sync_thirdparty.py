#!/usr/bin/env python3
"""Mirror the RustWRT thirdparty .ipk feed to GitHub Releases (exact dedup).

Source of truth is the signed index served at
https://rustwrt.pages.dev/releases/25.12/packages/<arch>/thirdparty/Packages.gz
for the 15 architectures that have a thirdparty index.  Every kept index
entry is mirrored exactly once per distinct file variant:

* A variant is identified by (Filename, SHA256sum).  Upstream rebuilds many
  ``_all`` packages per arch, so one Filename can have several variants with
  different bytes; each variant is uploaded once (never expanded per arch).
* Arch-specific variants go to ``thirdparty-25.12-<arch>`` under their
  original Filename.
* ``_all`` variants go to ``thirdparty-25.12-all-part<N>`` (sorted by asset
  name, chunked at --max-assets).  The variant serving the most arches
  (tie-break: smallest sha256) keeps the original Filename; every other
  variant is renamed ``<stem>__sha256-<12hex>.ipk`` so all variants coexist.
  The public feed keeps the original Filename/Size/SHA256sum in Packages and
  maps (arch, Filename) -> (release_tag, asset_name) via the manifest.
* 27 packages are excluded entirely (see EXCLUDED_PACKAGES): 22 depend on
  out-of-tree kernel modules RustWRT does not ship as thirdparty .ipk, plus
  firewall / apfree-wifidog / luci-app-apfree-wifidog / luci-app-aw-bpf /
  luci-app-natter whose dependencies are in that set.  Closure is verified:
  no kept package may depend solely on excluded names.

Downloads are streamed to a small cache, verified against Size+SHA256sum,
uploaded in batches with ``gh release upload --clobber`` and evicted, so the
cache never holds more than a few batches (the full mirror is ~21.9 GB).
Re-running is incremental: an asset already live in the correct release with
the correct size (and, when a previous manifest is available, the same
sha256) is skipped.

After every release verifies against the desired set, an immutable manifest
release ``thirdparty-25.12-manifest-<yyyymmdd>-<hash8>`` is published with
``thirdparty-manifest.json.gz``: the dedup asset list plus, per arch, every
kept entry with its verbatim Packages stanza.  rustwrt-site pins that tag +
the manifest sha256; the manifest is the commit point of a generation and is
only published once all 21 asset releases are complete.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import gzip
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_REPO = "rustwrt/thirdparty-feed"
DEFAULT_BASE_URL = "https://rustwrt.pages.dev/releases/25.12/packages"
# Upstream KWRT/kiddin9 (one source): --upstream reads indexes here so a
# new mirror generation can be built from upstream churn directly. The
# signed public index is built from the pinned manifest, so syncing from
# it alone can never pick up upstream changes (chicken-and-egg).
UPSTREAM_BASE_URL = "https://dl.openwrt.ai/releases/25.12/packages"
UPSTREAM_CATEGORY = "kiddin9"
RELEASE_PREFIX = "thirdparty-25.12"
USER_AGENT = "rustwrt-thirdparty-feed-sync/2.0"
GITHUB_ASSET_LIMIT = 2 * 1024 * 1024 * 1024  # 2 GiB per release asset
MANIFEST_ASSET = "thirdparty-manifest.json.gz"

# The 15 architectures for which the thirdparty index exists (verified
# 2026-12-23 against rustwrt.pages.dev; other arches have no thirdparty).
ARCHES = [
    "aarch64_cortex-a53",
    "aarch64_cortex-a72",
    "aarch64_cortex-a76",
    "aarch64_generic",
    "arm_arm1176jzf-s_vfp",
    "arm_cortex-a15_neon-vfpv4",
    "arm_cortex-a5_vfpv4",
    "arm_cortex-a7_neon-vfpv4",
    "arm_cortex-a9",
    "arm_cortex-a9_vfpv3-d16",
    "i386_pentium4",
    "mips_24kc",
    "mipsel_24kc",
    "riscv64_generic",
    "x86_64",
]

# Packages deliberately NOT mirrored (Khải's decision, 2026-12-23).
# 22 depend on out-of-tree kernel modules / hardware paths that RustWRT does
# not ship as thirdparty .ipk; mirroring the userland half would advertise
# packages that cannot run.  The extra 5 depend (transitively) on that set:
# firewall -> iptables/ip6tables-mod-fullconenat, apfree-wifidog -> aw-bpf,
# luci-app-apfree-wifidog -> apfree-wifidog, luci-app-aw-bpf -> aw-bpf,
# luci-app-natter -> natter.  Keep this list in sync with README.md and with
# rustwrt-site's thirdparty filter.
EXCLUDED_PACKAGES = frozenset(
    {
        # 22 out-of-tree-kmod packages
        "aw-bpf",
        "daed",
        "daed-geoip",
        "daed-geosite",
        "daed-next",
        "ip6tables-mod-fullconenat",
        "iptables-mod-fullconenat",
        "iptables-mod-wgobfs",
        "luci-app-daed",
        "luci-app-daed-next",
        "luci-app-daede",
        "luci-app-fan",
        "luci-app-fullconenat",
        "luci-app-gobinetmodem",
        "luci-app-hypermodem",
        "luci-app-modem",
        "luci-app-oaf",
        "luci-app-pcimodem",
        "luci-app-spdmodem",
        "luci-app-usbmodem",
        "natflow-boot",
        "natter",
        # 5 unsatisfiable once the 22 above are excluded (closure-clean)
        "apfree-wifidog",
        "firewall",
        "luci-app-apfree-wifidog",
        "luci-app-aw-bpf",
        "luci-app-natter",
    }
)


class SyncError(RuntimeError):
    pass


@dataclass
class PackageFile:
    """One unique .ipk variant to mirror, keyed by (filename, sha256)."""

    filename: str
    package: str
    version: str
    architecture: str
    size: int
    sha256: str
    license: str = ""
    arches: set = field(default_factory=set)  # index arches listing this file
    source_urls: dict = field(default_factory=dict)  # arch -> download URL
    download_urls: dict = field(default_factory=dict)  # arch -> direct URL
    asset_name: str = ""  # name on GitHub (== filename unless renamed variant)
    release_tag: str = ""

    @property
    def github_name(self) -> str:
        """Asset name as GitHub stores it: '~' is rewritten to '.' on upload
        (verified 2026-12-24 pilot: 1,733 asset names contain '~', zero
        collisions after rewriting).  Planning/sorting keeps asset_name so
        release composition matches the frozen manifest; everything that
        touches GitHub (upload filename, live listing, manifest asset_name,
        redirect target) uses github_name."""
        return self.asset_name.replace("~", ".")

    @property
    def bucket(self) -> str:
        return "all" if self.architecture == "all" else self.architecture

    @property
    def source_url(self) -> str:
        return self.source_urls[sorted(self.source_urls)[0]]

    def github_url(self, repo: str = DEFAULT_REPO) -> str:
        return (
            f"https://github.com/{repo}/releases/download/"
            f"{self.release_tag}/{urllib.parse.quote(self.github_name)}"
        )

    def manifest_entry(self, repo: str = DEFAULT_REPO) -> dict:
        return {
            "archs": sorted(self.arches),
            "package": self.package,
            "version": self.version,
            "architecture": self.architecture,
            "filename": self.filename,
            "asset_name": self.github_name,
            "size": self.size,
            "sha256": self.sha256,
            "release_tag": self.release_tag,
            "github_url": self.github_url(repo),
            "source_url": self.source_url,
            "license": self.license,
        }


# --------------------------------------------------------------------------
# Index parsing
# --------------------------------------------------------------------------

def parse_packages_index(text: str) -> list:
    """Parse a Debian/opkg Packages index into field dicts with raw stanza.

    Each entry dict gains ``_stanza``: the verbatim stanza text (no trailing
    blank line), so the site can rebuild Packages byte-for-byte.
    """
    entries = []
    # Stanzas are separated by a truly empty line; a line holding one space
    # is a Description continuation and must not split the stanza.
    for block in re.split(r"\n\n+", text.strip("\n")):
        block = block.strip("\n")
        if not block.strip():
            continue
        current: dict = {}
        last_key = None
        for line in block.splitlines():
            if line[:1] in (" ", "\t"):  # continuation of previous field
                if last_key:
                    current[last_key] += "\n" + line.strip()
                continue
            key, sep, value = line.partition(":")
            if not sep:
                raise SyncError(f"malformed index line: {line!r}")
            last_key = key.strip()
            current[last_key] = value.strip()
        current["_stanza"] = block.strip("\n")
        entries.append(current)
    return entries


def index_url(base_url: str, arch: str, category: str = "thirdparty") -> str:
    return f"{base_url.rstrip('/')}/{arch}/{category}/Packages.gz"


def fetch_index(base_url: str, arch: str, opener=None,
                category: str = "thirdparty") -> list:
    url = index_url(base_url, arch, category)
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    open_fn = opener or urllib.request.urlopen
    last_error = None
    for attempt in range(6):
        try:
            with open_fn(request, timeout=60) as response:
                raw = response.read()
            return parse_packages_index(gzip.decompress(raw).decode("utf-8", "replace"))
        except (urllib.error.URLError, TimeoutError, OSError, EOFError) as error:
            last_error = error
            if attempt < 5:
                time.sleep(min(60, 2**attempt * 3))
    raise SyncError(f"cannot fetch index {url}: {last_error}")


def _depends_alternatives(depends: str) -> list:
    """'a (>= 1), b | c' -> [['a'], ['b', 'c']] (names only)."""
    groups = []
    for part in (depends or "").split(","):
        names = []
        for alt in part.split("|"):
            name = re.sub(r"\(.*?\)", "", alt).strip().split(":")[0].strip()
            if name:
                names.append(name)
        if names:
            groups.append(names)
    return groups


def collect_files(indexes: dict, base_url: str, excluded=EXCLUDED_PACKAGES,
                  excluded_shas=frozenset(), category: str = "thirdparty",
                  filter_foreign: bool = False):
    """Merge per-arch indexes into exact-dedup variants + per-arch entries.

    Returns (files, by_arch, stats): files keyed by (filename, sha256);
    by_arch[arch] is the kept entry list (with stanza + variant reference)
    in index order; stats[arch] counts entries/excluded/bytes.
    Raises SyncError on unsafe entries, foreign-arch stanzas, or a kept
    package depending solely on excluded names (closure).
    """
    if filter_foreign:
        # Upstream kiddin9 leaks 1-2 foreign-arch entries per index; the
        # signer drops them the same way before signing. Never mirror a
        # foreign-arch entry into an arch index.
        indexes = {arch: [e for e in entries
                           if e.get("Architecture") in (arch, "all", "noarch")]
                   for arch, entries in indexes.items()}
    files: dict = {}
    by_arch: dict = {}
    stats = {}
    # Broken-variant cascade: entries whose variant is excluded (upstream
    # file 404 on every serving arch) are dropped; a package left with no
    # entry in an arch then also drops dependents in that arch, unless a
    # remaining package Provides the name.  Names absent from the index
    # entirely are external (base feed) and never trigger removal.
    removed = {}  # arch -> set of id(entry)
    for arch in sorted(indexes):
        entries = indexes[arch]
        gone = {id(e) for e in entries
                if e.get('Package', '') in excluded
                or (e.get('SHA256sum') or '').lower() in excluded_shas}
        while True:
            remaining = [e for e in entries if id(e) not in gone]
            present = {e.get('Package', '') for e in entries}
            alive = {e.get('Package', '') for e in remaining}
            for e in remaining:
                for names in _depends_alternatives(e.get('Provides', '')):
                    alive.update(names)
            dead_names = (present - alive) | set(excluded)
            newly = {id(e) for e in remaining
                     if any(names and all(n in dead_names for n in names)
                            for names in _depends_alternatives(
                                e.get('Depends', '')))}
            if not newly:
                break
            gone |= newly
        removed[arch] = gone
    for arch in sorted(indexes):
        entries = indexes[arch]
        arch_stats = {"entries": len(entries), "excluded": 0, "bytes": 0}
        kept = []
        for entry in entries:
            package = entry.get("Package", "")
            if package in excluded or id(entry) in removed[arch]:
                arch_stats["excluded"] += 1
                continue
            filename = entry.get("Filename", "")
            sha256 = (entry.get("SHA256sum") or entry.get("SHA256") or "").lower()
            architecture = entry.get("Architecture", "")
            try:
                size = int(entry.get("Size", ""))
            except ValueError:
                size = -1
            if (
                not package
                or not filename
                or filename != os.path.basename(filename)
                or not filename.endswith(".ipk")
                or len(sha256) != 64
                or size < 0
            ):
                raise SyncError(
                    f"{arch}: index entry for {package!r} lacks a safe "
                    f"Filename/Size/SHA256sum ({filename!r}, {size}, {sha256!r})"
                )
            if architecture not in (arch, "all"):
                raise SyncError(
                    f"{arch}: {package} has foreign Architecture "
                    f"{architecture!r}; refusing to mirror it into this index"
                )
            if size >= GITHUB_ASSET_LIMIT:
                raise SyncError(
                    f"{filename} is {size} bytes, over the GitHub release "
                    "asset limit; it cannot be mirrored as one asset"
                )
            for names in _depends_alternatives(entry.get("Depends", "")):
                if all(name in excluded for name in names):
                    raise SyncError(
                        f"{arch}: kept package {package} depends solely on "
                        f"excluded {names}; exclude it too or fix the list"
                    )
            arch_stats["bytes"] += size
            source_url = (
                filename
                if filename.startswith(("http://", "https://"))
                else f"{base_url.rstrip('/')}/{arch}/{category}/"
                + urllib.parse.quote(filename)
            )
            key = (filename, sha256)
            existing = files.get(key)
            if existing is None:
                existing = PackageFile(
                    filename=filename,
                    package=package,
                    version=entry.get("Version", ""),
                    architecture=architecture,
                    size=size,
                    sha256=sha256,
                    license=entry.get("License", ""),
                )
                files[key] = existing
            elif existing.size != size:
                raise SyncError(
                    f"{filename}: same sha256 but sizes {existing.size} and "
                    f"{size} in different indexes; index is inconsistent"
                )
            existing.arches.add(arch)
            existing.source_urls.setdefault(arch, source_url)
            # Download straight from the file host: one less redirect and
            # no dependence on the pages.dev edge under bulk load.  The
            # manifest keeps the public source_url.
            if base_url.rstrip('/') == DEFAULT_BASE_URL:
                existing.download_urls.setdefault(
                    arch,
                    'https://dl.openwrt.ai/releases/25.12/packages/'
                    f'{arch}/kiddin9/' + urllib.parse.quote(filename))
            else:
                existing.download_urls.setdefault(arch, source_url)
            kept.append(
                {
                    "arch": arch,
                    "package": package,
                    "version": entry.get("Version", ""),
                    "architecture": architecture,
                    "filename": filename,
                    "size": size,
                    "sha256": sha256,
                    "license": entry.get("License", ""),
                    "source_url": source_url,
                    "stanza": entry.get("_stanza", ""),
                    "_variant": existing,
                }
            )
        by_arch[arch] = kept
        stats[arch] = arch_stats
    assign_asset_names(files)
    return files, by_arch, stats


def assign_asset_names(files: dict) -> None:
    """Canonical variant keeps Filename; others get __sha256-<12hex>.

    Canonical = variant serving the most arches, tie-break smallest sha256.
    Asset names must be globally unique.
    """
    by_name: dict = {}
    for item in files.values():
        by_name.setdefault(item.filename, []).append(item)
    seen = {}
    for filename, variants in by_name.items():
        canonical = sorted(variants, key=lambda v: (-len(v.arches), v.sha256))[0]
        for item in variants:
            if item is canonical:
                item.asset_name = filename
            else:
                stem = filename[: -len(".ipk")]
                item.asset_name = f"{stem}__sha256-{item.sha256[:12]}.ipk"
            if item.asset_name in seen:
                raise SyncError(f"asset name collision: {item.asset_name}")
            seen[item.asset_name] = item


# --------------------------------------------------------------------------
# Bucket / release planning
# --------------------------------------------------------------------------

def bucket_files(files: dict) -> dict:
    """Group variants by bucket: 'all' or the owning arch (each once)."""
    buckets: dict = {}
    for item in files.values():
        buckets.setdefault(item.bucket, []).append(item)
    for items in buckets.values():
        items.sort(key=lambda item: item.asset_name)
    return buckets


def part_tag(bucket: str, part: int) -> str:
    if bucket == "all":
        return f"{RELEASE_PREFIX}-all-part{part}"
    base = f"{RELEASE_PREFIX}-{bucket}"
    return base if part == 1 else f"{base}-part{part}"


def assign_parts(bucket: str, items: list, max_assets: int) -> dict:
    """Map asset_name -> release tag: sorted by asset name, chunked.

    Deterministic for a frozen index (manifest v2, 2026-12-23): the 'all'
    bucket yields all-part1..6 of 950/950/950/950/950/469 assets.
    """
    if max_assets < 1:
        raise SyncError("--max-assets must be at least 1")
    ordered = sorted(items, key=lambda item: item.asset_name)
    assignment = {}
    for index, item in enumerate(ordered):
        assignment[item.asset_name] = part_tag(bucket, index // max_assets + 1)
    return assignment


def plan_releases(files: dict, max_assets: int = 950) -> dict:
    """Assign release_tag on every variant; return tag -> [variants]."""
    releases: dict = {}
    for bucket, items in bucket_files(files).items():
        assignment = assign_parts(bucket, items, max_assets)
        for item in items:
            item.release_tag = assignment[item.asset_name]
            releases.setdefault(item.release_tag, []).append(item)
    for items in releases.values():
        items.sort(key=lambda item: item.asset_name)
    return releases


def plan_diff(desired: list, live_assets: dict, previous: dict | None = None):
    """Decide uploads/skips for one release.

    desired: [PackageFile] for this tag.  live_assets: name -> size actually
    on GitHub in this tag.  previous: asset_name -> manifest entry from the
    last published manifest (optional).  Skip only when the asset is live
    with the exact size and, if a previous manifest exists, it records the
    same sha256 for that asset name in this tag.
    """
    upload, skip = [], []
    for item in desired:
        live_size = live_assets.get(item.github_name)
        prev = (previous or {}).get(item.github_name)
        prev_ok = (
            previous is None
            or (
                prev is not None
                and (prev.get("sha256") or "").lower() == item.sha256
                and prev.get("release_tag") == item.release_tag
            )
        )
        if live_size == item.size and prev_ok:
            skip.append(item)
        else:
            upload.append(item)
    extra = sorted(name for name in live_assets if name.endswith(".ipk")
                   and name not in {item.github_name for item in desired})
    return upload, skip, extra


# --------------------------------------------------------------------------
# Manifest
# --------------------------------------------------------------------------

def build_manifest(files: dict, by_arch: dict, repo: str, generated_at: str,
                   broken_variants=(),
                   state_time: str = "") -> dict:
    assets = [item.manifest_entry(repo) for item in
              sorted(files.values(), key=lambda i: (i.release_tag, i.asset_name))]
    entries = {}
    for arch in sorted(by_arch):
        entries[arch] = []
        for entry in by_arch[arch]:
            variant = entry["_variant"]
            entries[arch].append(
                {
                    "package": entry["package"],
                    "version": entry["version"],
                    "architecture": entry["architecture"],
                    "filename": entry["filename"],
                    "size": entry["size"],
                    "sha256": entry["sha256"],
                    "license": entry["license"],
                    "source_url": entry["source_url"],
                    "release_tag": variant.release_tag,
                    "asset_name": variant.github_name,
                    "github_url": variant.github_url(repo),
                    "stanza": entry["stanza"],
                }
            )
    return {
        "schema": 1,
        "series": "25.12",
        "repo": repo,
        "generated_at": generated_at,
        "state_time": state_time,
        "excluded_packages": sorted(EXCLUDED_PACKAGES),
        "broken_variants": sorted(broken_variants),
        "asset_count": len(assets),
        "total_bytes": sum(item.size for item in files.values()),
        "entry_count": sum(len(v) for v in entries.values()),
        "assets": assets,
        "entries_by_arch": entries,
    }


def manifest_gzip_bytes(manifest: dict) -> bytes:
    raw = json.dumps(manifest, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    buffer = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buffer, mtime=0,
                       compresslevel=9) as handle:
        handle.write(raw)
    return buffer.getvalue()


def manifest_tag(manifest_gz: bytes, date: str) -> str:
    digest = hashlib.sha256(manifest_gz).hexdigest()
    return f"{RELEASE_PREFIX}-manifest-{date}-{digest[:8]}", digest


# --------------------------------------------------------------------------
# gh CLI helpers
# --------------------------------------------------------------------------

def run_gh(args: list, *, check: bool = True) -> subprocess.CompletedProcess:
    result = subprocess.run(
        ["gh", *args], capture_output=True, text=True,
        encoding="utf-8", errors="replace",
    )
    if check and result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()[:500]
        raise SyncError(f"gh {' '.join(args[:3])}... failed: {detail}")
    return result


def gh_release_exists(repo: str, tag: str) -> bool:
    return run_gh(["release", "view", tag, "--repo", repo], check=False).returncode == 0


def gh_list_assets(repo: str, tag: str) -> dict:
    """Live assets of one release: name -> size.  {} if no such release.

    Resolves the release id first, then pages the assets endpoint
    (a release holds up to ~950 assets, more than one API page; the
    embedded .assets array of the release object is not paginated).
    """
    result = run_gh(
        ["api", f"repos/{repo}/releases/tags/{tag}", "--jq", ".id"],
        check=False,
    )
    if result.returncode != 0:
        if "404" in (result.stderr or "") or "Not Found" in (result.stderr or ""):
            return {}
        raise SyncError(f"cannot list assets of {tag}: {(result.stderr or '')[:300]}")
    release_id = result.stdout.strip()
    result = run_gh(
        ["api", "--paginate",
         f"repos/{repo}/releases/{release_id}/assets?per_page=100",
         "--jq", ".[] | [.name, (.size|tostring)] | @tsv"],
        check=False,
    )
    if result.returncode != 0:
        raise SyncError(f"cannot list assets of {tag}: {(result.stderr or '')[:300]}")
    assets = {}
    for line in result.stdout.splitlines():
        name, _, size = line.partition("\t")
        if name:
            assets[name] = int(size or 0)
    return assets


def gh_ensure_release(repo: str, tag: str, notes: str) -> None:
    if gh_release_exists(repo, tag):
        return
    result = run_gh(
        ["release", "create", tag, "--repo", repo,
         "--title", f"thirdparty 25.12 - {tag.removeprefix(RELEASE_PREFIX + '-')}",
         "--notes", notes],
        check=False,
    )
    if result.returncode != 0 and not gh_release_exists(repo, tag):
        raise SyncError(
            f"cannot create release {tag}: {(result.stderr or '')[:300]}")


def gh_upload(repo: str, tag: str, paths: list) -> None:
    last_error = None
    for attempt in range(4):
        result = run_gh(
            ["release", "upload", tag, "--repo", repo, "--clobber",
             *[str(path) for path in paths]],
            check=False,
        )
        if result.returncode == 0:
            return
        last_error = (result.stderr or result.stdout or "").strip()[:500]
        if attempt < 3:
            time.sleep(10 * (attempt + 1))
    raise SyncError(f"upload to {tag} failed after retries: {last_error}")


def gh_delete_asset(repo: str, tag: str, name: str) -> None:
    run_gh(["release", "delete-asset", tag, name, "--repo", repo, "--yes"])


# --------------------------------------------------------------------------
# Download + sync one release
# --------------------------------------------------------------------------

def download_verified(item: PackageFile, cache_dir: Path) -> Path:
    """Stream one .ipk to cache/<github_name>, verifying size and SHA256.

    Tries every arch URL that lists this variant (upstream 503s are
    transient and per-arch paths fail independently), with backoff.
    """
    target = cache_dir / item.github_name
    if target.exists() and target.stat().st_size == item.size:
        digest = hashlib.sha256(target.read_bytes()).hexdigest()
        if digest == item.sha256:
            return target
        target.unlink(missing_ok=True)
    urls = [item.download_urls.get(arch, item.source_urls[arch])
            for arch in sorted(item.source_urls)]
    last_error = None
    for attempt in range(4):
        url = urls[attempt % len(urls)]
        digest = hashlib.sha256()
        written = 0
        try:
            request = urllib.request.Request(
                url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(request, timeout=60) as response, \
                    open(target, "wb") as handle:
                while True:
                    chunk = response.read(1024 * 256)
                    if not chunk:
                        break
                    handle.write(chunk)
                    digest.update(chunk)
                    written += len(chunk)
        except urllib.error.HTTPError as error:
            last_error = error
            target.unlink(missing_ok=True)
            if error.code in (404, 520):
                # Upstream rotated the file away; retrying the same URL
                # only wastes minutes.  Try the next arch URL, then give
                # up so a delta run against a fresh index can heal it.
                if attempt >= len(urls) - 1:
                    break
                continue
            if attempt < 3:
                time.sleep(5 * 2**attempt)
            continue
        except (urllib.error.URLError, TimeoutError, OSError) as error:
            last_error = error
            target.unlink(missing_ok=True)
            if attempt < 3:
                time.sleep(5 * 2**attempt)
            continue
        if written == item.size and digest.hexdigest() == item.sha256:
            return target
        last_error = SyncError(
            f"{item.filename}: downloaded {written} bytes sha256 "
            f"{digest.hexdigest()}, index says {item.size} / {item.sha256}")
        target.unlink(missing_ok=True)
        if attempt >= len(urls) - 1:
            break
    raise SyncError(f"download failed for {item.filename}: {last_error}")


def capacity_prune_count(live_count: int, new_count: int,
                         extra_count: int, cap: int = 1000) -> int:
    """Extra assets to delete so live + new uploads fit the release cap."""
    return max(0, min(extra_count, live_count + new_count - cap))


def sync_release(tag: str, items: list, args, cache_dir: Path,
                 previous: dict | None = None) -> dict:
    live = gh_list_assets(args.repo, tag)
    upload, skip, extra = plan_diff(items, live, previous)
    if args.limit:
        upload = upload[: args.limit]
    total = sum(item.size for item in items)
    print(f"[{tag}] desired={len(items)} ({total / 1e9:.3f} GB) "
          f"skip={len(skip)} upload={len(upload)} extra={len(extra)}",
          flush=True)
    if extra:
        print(f"[{tag}] WARNING extra live .ipk not desired: {extra[:10]}",
              flush=True)
    if not items:
        raise SyncError(f"[{tag}] desired set is empty; refusing to sync")
    # GitHub caps a release at 1000 assets. A full all-part release plus
    # previous-generation extras plus new renamed variants exceeds it and
    # uploads fail 422 mid-sync. Prune only as many extra (not-desired)
    # assets as capacity requires, before uploading; the rest stay until
    # an explicit --prune-extra after the site pin moves.
    new_names = [item.github_name for item in upload
                 if item.github_name not in live]
    prune_for_capacity = capacity_prune_count(len(live), len(new_names),
                                              len(extra))
    if prune_for_capacity:
        for name in extra[:prune_for_capacity]:
            gh_delete_asset(args.repo, tag, name)
        print(f"[{tag}] pruned {prune_for_capacity} extra assets for "
              f"1000-asset release capacity", flush=True)
        extra = extra[prune_for_capacity:]
    gh_ensure_release(
        args.repo, tag,
        "Mirror of kiddin9/thirdparty .ipk files listed by the signed "
        "rustwrt.pages.dev index (exact dedup; renamed variants carry "
        "__sha256-<12hex>). See README.md and the manifest release. "
        "Packages keep their upstream licenses.")
    uploaded = 0
    batches = [upload[i:i + args.batch_size]
               for i in range(0, len(upload), args.batch_size)]

    def do_batch(batch):
        paths, failures = [], []
        with concurrent.futures.ThreadPoolExecutor(
                max_workers=args.jobs) as pool:
            futures = {pool.submit(download_verified, item, cache_dir): item
                       for item in batch}
            for future in concurrent.futures.as_completed(futures):
                item = futures[future]
                try:
                    paths.append(future.result())
                except Exception as error:  # noqa: BLE001
                    failures.append((item, error))
        try:
            if paths:
                gh_upload(args.repo, tag, paths)
        finally:
            if not args.keep_cache:
                for path in paths:
                    path.unlink(missing_ok=True)
        return len(paths), failures

    # A failed batch (upstream 503, gh hiccup) must not abort the release:
    # finish the rest, then retry failed batches once.  Anything still
    # failing is reported by the verify step below and a re-run resumes
    # from live state.
    pending = batches
    for pass_no in (1, 2):
        if not pending:
            break
        failed_items = []
        with concurrent.futures.ThreadPoolExecutor(
                max_workers=args.upload_jobs) as pool:
            futures = {pool.submit(do_batch, batch): batch
                       for batch in pending}
            for future in concurrent.futures.as_completed(futures):
                try:
                    done, failures = future.result()
                    uploaded += done
                    print(f"[{tag}] uploaded {uploaded}/{len(upload)}",
                          flush=True)
                    for item, error in failures:
                        print(f"[{tag}] item failed (pass {pass_no}): "
                              f"{item.filename}: {error}", flush=True)
                        if '404' in str(error) or '520' in str(error) or 'downloaded' in str(error):
                            args._broken.append({
                                'package': item.package,
                                'filename': item.filename,
                                'sha256': item.sha256,
                                'archs': sorted(item.arches),
                                'error': str(error)[:200]})
                        else:
                            failed_items.append(item)
                except Exception as error:  # noqa: BLE001 - upload failure
                    failed_items.extend(futures[future])
                    print(f"[{tag}] batch failed (pass {pass_no}): {error}",
                          flush=True)
        pending = [failed_items[i:i + args.batch_size]
                   for i in range(0, len(failed_items), args.batch_size)]
        if pending and pass_no == 1:
            print(f"[{tag}] retrying {len(pending)} failed batches",
                  flush=True)
            time.sleep(30)
    # Verify live state after upload (count + every size).
    live_after = gh_list_assets(args.repo, tag)
    missing = [item.github_name for item in items
               if live_after.get(item.github_name) != item.size]
    if args.limit:
        print(f"[{tag}] limit run: {len(missing)} desired still missing "
              "(expected)", flush=True)
    elif missing:
        raise SyncError(
            f"[{tag}] verify failed: {len(missing)} assets missing/wrong "
            f"size, first: {missing[:10]}")
    else:
        print(f"[{tag}] VERIFIED {len(items)} assets "
              f"{sum(i.size for i in items)} bytes", flush=True)
    if extra and args.prune_extra and not args.limit and not missing:
        # Assets from a previous generation (upstream rotated versions
        # while the mirror was uploading).  Only prune once every desired
        # asset is live, so the release is never left incomplete.
        for name in extra:
            gh_delete_asset(args.repo, tag, name)
        print(f"[{tag}] pruned {len(extra)} extra assets", flush=True)
        extra = []
    return {"tag": tag, "desired": len(items), "skipped": len(skip),
            "uploaded": uploaded, "extra": len(extra),
            "bytes": total, "missing": len(missing)}


def pre_manifest_extra(releases, live_by_tag):
    """Extra live assets per tag; raise only when desired assets missing.

    Extra assets belong to the previous generation and must stay live
    until rustwrt-site pins the new manifest, so they never block
    publishing it.  Pruning happens in a later --prune-extra run.
    """
    extra_by_tag = {}
    for tag in sorted(releases):
        upload, _skip, extra = plan_diff(releases[tag], live_by_tag[tag])
        if upload:
            raise SyncError(
                f"[{tag}] pre-manifest verify failed: "
                f"missing={len(upload)} extra={len(extra)}")
        if extra:
            extra_by_tag[tag] = extra
    return extra_by_tag


def format_gb(byte_count: int) -> str:
    return f"{byte_count / 1e9:.3f} GB"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo", default=DEFAULT_REPO)
    parser.add_argument("--base-url", default=DEFAULT_BASE_URL)
    parser.add_argument("--category", default="thirdparty",
                        help="index category under <arch>/ (kiddin9 upstream)")
    parser.add_argument("--filter-foreign", action="store_true",
                        help="drop foreign-arch entries (upstream leak)")
    parser.add_argument("--upstream", action="store_true",
                        help="sync from upstream KWRT/kiddin9 directly "
                             "(base-url/category/filter-foreign preset)")
    parser.add_argument("--arch", action="append", default=[],
                        help="arch to include (repeatable/comma-separated); "
                             "default: all 15. Partial arch sets change "
                             "canonical variants; use only for dry-run.")
    parser.add_argument("--tag", action="append", default=[],
                        help="only sync these release tags (repeatable)")
    parser.add_argument("--dry-run", action="store_true",
                        help="fetch indexes and print the plan; no gh writes")
    parser.add_argument("--verify-only", action="store_true",
                        help="compare live releases with the plan; no writes")
    parser.add_argument("--limit", type=int, default=0,
                        help="upload at most N files per release (pilot)")
    parser.add_argument("--batch-size", type=int, default=25)
    parser.add_argument("--jobs", type=int, default=2,
                        help="parallel downloads per batch")
    parser.add_argument("--upload-jobs", type=int, default=2,
                        help="parallel gh upload batches")
    parser.add_argument("--max-assets", type=int, default=950,
                        help="max .ipk assets per release")
    parser.add_argument("--cache-dir", default=".sync-cache")
    parser.add_argument("--keep-cache", action="store_true")
    parser.add_argument("--manifest-out",
                        help="also write thirdparty-manifest.json.gz here")
    parser.add_argument("--state-time", default="",
                        help="feed state-time the indexes came from")
    parser.add_argument("--exclude-sha-file",
                        help="JSON list of variant sha256 to exclude "
                             "(upstream-broken files); dependents cascade")
    parser.add_argument("--broken-out",
                        help="write JSON list of 404-broken variants here")
    parser.add_argument("--prune-extra", action="store_true",
                        help="delete live .ipk assets not in the desired "
                             "set (previous generation) after verify")
    parser.add_argument("--no-manifest-publish", action="store_true",
                        help="do not publish the manifest release at the end")
    args = parser.parse_args(argv)
    if args.upstream:
        args.base_url = UPSTREAM_BASE_URL
        args.category = UPSTREAM_CATEGORY
        args.filter_foreign = True
    print(f"source base={args.base_url} category={args.category} "
          f"filter_foreign={args.filter_foreign}")

    arches = []
    for value in args.arch:
        arches.extend(part.strip() for part in value.split(",") if part.strip())
    arches = arches or list(ARCHES)
    unknown = [arch for arch in arches if arch not in ARCHES]
    if unknown:
        parser.error(f"unknown arch(es): {unknown}; known: {ARCHES}")
    if arches != ARCHES and not args.dry_run:
        parser.error("partial --arch changes canonical variants; "
                     "refusing to sync a subset of arches")

    indexes = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
        fetched = dict(zip(arches, pool.map(
            lambda arch: fetch_index(args.base_url, arch, category=args.category), arches)))
    for arch in arches:
        indexes[arch] = fetched[arch]
        print(f"index {arch}: {len(indexes[arch])} entries", flush=True)
    excluded_shas = frozenset()
    if args.exclude_sha_file:
        excluded_shas = frozenset(
            entry['sha256'] if isinstance(entry, dict) else entry
            for entry in json.loads(Path(args.exclude_sha_file).read_text()))
        print(f"excluding {len(excluded_shas)} broken variants")
    args._broken = []
    files, by_arch, stats = collect_files(indexes, args.base_url,
                                          category=args.category,
                                          filter_foreign=args.filter_foreign,
                                          excluded_shas=excluded_shas)
    releases = plan_releases(files, args.max_assets)

    print("\nper-arch (index entries, excluded, kept):")
    for arch in arches:
        entry = stats[arch]
        print(f"  {arch:28s} entries={entry['entries']:5d} "
              f"excluded={entry['excluded']:3d} kept={len(by_arch[arch]):5d}")
    renamed = sum(1 for item in files.values()
                  if item.asset_name != item.filename)
    total_bytes = sum(item.size for item in files.values())
    print(f"\nkept entries: {sum(len(v) for v in by_arch.values())}  "
          f"unique variants/assets: {len(files)}  renamed: {renamed}  "
          f"{format_gb(total_bytes)} ({total_bytes} bytes)")
    print("releases:")
    for tag in sorted(releases):
        items = releases[tag]
        print(f"  {tag:42s} assets={len(items):5d} "
              f"{format_gb(sum(i.size for i in items))}")

    generated_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    manifest = build_manifest(files, by_arch, args.repo, generated_at,
                              broken_variants=sorted(excluded_shas),
                              state_time=args.state_time)
    manifest_gz = manifest_gzip_bytes(manifest)
    date = time.strftime("%Y%m%d", time.gmtime())
    mtag, msha = manifest_tag(manifest_gz, date)
    print(f"\nmanifest: {len(manifest_gz)} bytes gz sha256={msha}")
    print(f"manifest release tag (on publish): {mtag}")
    if args.manifest_out:
        Path(args.manifest_out).write_bytes(manifest_gz)
        print(f"manifest written to {args.manifest_out}")
    if args.dry_run:
        return 0

    tags = sorted(releases)
    if args.tag:
        wanted = set()
        for value in args.tag:
            wanted.update(part.strip() for part in value.split(",") if part.strip())
        unknown_tags = wanted - set(tags)
        if unknown_tags:
            parser.error(f"unknown tag(s): {sorted(unknown_tags)}")
        tags = [tag for tag in tags if tag in wanted]

    cache_dir = Path(args.cache_dir)
    cache_dir.mkdir(parents=True, exist_ok=True)

    if args.verify_only:
        bad = 0
        for tag in tags:
            live = gh_list_assets(args.repo, tag)
            upload, skip, extra = plan_diff(releases[tag], live)
            print(f"[{tag}] live={len(live)} ok={len(skip)} "
                  f"missing={len(upload)} extra={len(extra)}", flush=True)
            bad += len(upload) + len(extra)
        print("VERIFY-ONLY", "OK" if bad == 0 else f"INCOMPLETE bad={bad}")
        return 0 if bad == 0 else 1

    results, failed_tags = [], []
    for tag in tags:
        try:
            results.append(sync_release(tag, releases[tag], args, cache_dir))
        except SyncError as error:
            # One release failing (e.g. upstream 503 rate limit) must not
            # stop the remaining releases; a re-run resumes from live
            # state and the manifest is only published when all verify.
            failed_tags.append(tag)
            print(f"[{tag}] FAILED: {error}", flush=True)
    print("\nsummary:")
    for result in results:
        print(f"  {result['tag']:42s} desired={result['desired']} "
              f"uploaded={result['uploaded']} skipped={result['skipped']} "
              f"extra={result['extra']}")

    if args.broken_out and args._broken:
        Path(args.broken_out).write_text(json.dumps(
            sorted(args._broken, key=lambda b: b['sha256']), indent=1))
        print(f"broken variants: {len(args._broken)} -> {args.broken_out}")
    if failed_tags:
        print(f"\nFAILED releases: {failed_tags}; re-run to resume")
    full = set(tags) == set(releases) and not failed_tags
    if full and not args.limit and not args.no_manifest_publish:
        # Manifest is the commit point: publish only after every release
        # verified above.  Re-verify all tags cheaply before publishing.
        live_by_tag = {tag: gh_list_assets(args.repo, tag)
                       for tag in sorted(releases)}
        extra_by_tag = pre_manifest_extra(releases, live_by_tag)
        extra_total = sum(len(v) for v in extra_by_tag.values())
        if extra_total:
            print(f"pre-manifest verify: missing=0 extra={extra_total} "
                  f"across {len(extra_by_tag)} releases (previous "
                  "generation; prune after site pin moves)", flush=True)
        manifest_path = cache_dir / MANIFEST_ASSET
        manifest_path.write_bytes(manifest_gz)
        gh_ensure_release(
            args.repo, mtag,
            "Immutable thirdparty manifest (schema 1): dedup asset list + "
            "per-arch entries with verbatim Packages stanzas. "
            f"sha256({MANIFEST_ASSET})={msha}. rustwrt-site pins this tag "
            "and hash; do not edit or delete this release.")
        gh_upload(args.repo, mtag, [manifest_path])
        print(f"\nMANIFEST PUBLISHED {mtag} {MANIFEST_ASSET} sha256={msha}")
    elif not full:
        print("\npartial tag set: manifest NOT published")
    return 1 if failed_tags else 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SyncError as error:
        print(f"error: {error}", file=sys.stderr)
        raise SystemExit(1)
