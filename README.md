# rustwrt/thirdparty-feed

GitHub Releases mirror of the RustWRT **thirdparty** `.ipk` feed
(OpenWrt 25.12 series), so the public feed at
`https://rustwrt.pages.dev/releases/25.12/packages/<arch>/thirdparty/`
does not depend on the upstream file host for downloads. The public URL
layout is unchanged (no `/ipk/` vs `/apk/` split): `Packages.gz` /
`Packages.sig` keep the original `Filename`/`Size`/`SHA256sum`, and the
edge answers `.ipk` requests with a 302 to the matching asset here.

## Layout (generation of 2026-12-23, state-time 2026-12-23T13:48:39.394Z)

- 16,882 kept index entries over 15 architectures
  (`aarch64_cortex-a53/a72/a76`, `aarch64_generic`,
  `arm_arm1176jzf-s_vfp`, `arm_cortex-a15_neon-vfpv4`,
  `arm_cortex-a5_vfpv4`, `arm_cortex-a7_neon-vfpv4`, `arm_cortex-a9`,
  `arm_cortex-a9_vfpv3-d16`, `i386_pentium4`, `mips_24kc`,
  `mipsel_24kc`, `riscv64_generic`, `x86_64`).
- Exact dedup by `(Filename, SHA256sum)`: **11,745 assets,
  21,861,716,306 bytes (21.862 GB)** in 21 releases:
  - `thirdparty-25.12-<arch>` — arch-specific packages, original filename
    (358–490 assets each).
  - `thirdparty-25.12-all-part1` … `all-part6` — `_all` packages sorted by
    asset name, 950 per part (last part 469).
- Upstream rebuilds many `_all` packages per arch, so one filename can have
  several byte-variants. The variant serving the most arches (tie-break:
  smallest sha256) keeps the original filename; other variants are named
  `<stem>__sha256-<12hex>.ipk` (4,049 renamed assets). Every variant is
  uploaded exactly once.
- `thirdparty-25.12-manifest-<yyyymmdd>-<hash8>` — immutable manifest
  release with `thirdparty-manifest.json.gz` (schema 1): the dedup asset
  list plus, per arch, every kept entry with its verbatim `Packages`
  stanza, `release_tag` and `asset_name`. rustwrt-site pins this tag and
  the manifest sha256; the manifest is published only after all 21 asset
  releases verify, and is the commit point of a generation. Never edit or
  delete a published manifest release.

## Excluded packages (27)

Not mirrored, and filtered out of the public thirdparty index: 22 packages
depending on out-of-tree kernel modules RustWRT does not ship as thirdparty
`.ipk` (`aw-bpf`, `daed`, `daed-geoip`, `daed-geosite`, `daed-next`,
`ip6tables-mod-fullconenat`, `iptables-mod-fullconenat`,
`iptables-mod-wgobfs`, `luci-app-daed`, `luci-app-daed-next`,
`luci-app-daede`, `luci-app-fan`, `luci-app-fullconenat`,
`luci-app-gobinetmodem`, `luci-app-hypermodem`, `luci-app-modem`,
`luci-app-oaf`, `luci-app-pcimodem`, `luci-app-spdmodem`,
`luci-app-usbmodem`, `natflow-boot`, `natter`), plus 5 that become
unsatisfiable once those are gone (`firewall`, `apfree-wifidog`,
`luci-app-apfree-wifidog`, `luci-app-aw-bpf`, `luci-app-natter`).
The sync verifies closure: no kept package depends solely on excluded
names. Sixteen upstream-404 variants are retained as exact SHA-256 exclusions
in known-broken-variants.json with their CI artifact provenance; new hashes
for the same version are not silently excluded. Optional exclusion inputs are
unioned with this registry.

## Sync

`sync_thirdparty.py` (stdlib only; needs `gh` authenticated with write
access to this repo):

```text
python sync_thirdparty.py --dry-run          # live inventory + plan, no gh writes
python sync_thirdparty.py --tag thirdparty-25.12-all-part2   # one release
python sync_thirdparty.py                    # all releases + manifest
python sync_thirdparty.py --verify-only      # live vs plan, no writes
python -m unittest discover -s tests         # unit tests
# Repair only the exact pinned generation; dry-run first:
python sync_thirdparty.py --repair-manifest-tag <tag> --repair-manifest-sha <sha256> --repair-expected-count <n> --dry-run
```

Downloads stream through a small cache (`.sync-cache/`, evicted per
batch), are verified against the index `Size`+`SHA256sum`, and upload
with `gh release upload` (never clobber). Re-runs are incremental against
the paginated GitHub inventory: assets are reused only when size, SHA-256
digest and uploaded state all match. Existing asset URLs remain immutable.
Conflicting filenames use a content-addressed hash suffix; full shards
roll over into additional parts without pruning. A generation is only
complete when every release and the immutable manifest asset verify,
then rustwrt-site is pointed at the new manifest tag + sha256.

Repair mode validates the pinned immutable manifest hash, preserves every
entry/stanza and healthy asset URL, and remaps only assets with invalid
GitHub digest/size/state. It does not read changing upstream indexes.
The workflow is manual dispatch only; use source=repair with exact tag,
hash and expected remap count. Upload verification precedes publishing,
and site pinning remains a separate reviewed action.

The narrowly scoped supplement mode uses source=supplement and the
reviewed repaired base manifest 5b888b51 plus its full SHA-256 and count 5.
It adds only exact bubblewrap 0.13.1-r1 variants for x86_64 and four
aarch64 arches, verifies upstream index, digest, size, IPK control and
installed file paths, and refuses all changes to pinned existing entries.
This is not an arbitrary package override mode; no APK ownership policy
is changed. Validate the signed public feed and native VM installation
after publication before considering the provider usable.

Pruning is intentionally disabled in the sync command/workflow: the
current pinned public generation must remain downloadable while a new
generation is built. After the new manifest is published, the site pin
must deploy and public URLs/indices must verify. Only then may a separately
reviewed exact old-asset deletion plan run, retaining any assets referenced
by the current public pin and any other explicitly retained generations.
Never use live upstream churn as the deletion allowlist.

Packages keep their upstream licenses; this repo only mirrors the files
listed by the signed RustWRT thirdparty index.

Note: GitHub rewrites `~` to `.` in release asset names (1,733 assets);
the manifest `asset_name`/`github_url` already carry the rewritten name,
while the public `Packages` index keeps the original `Filename`.
