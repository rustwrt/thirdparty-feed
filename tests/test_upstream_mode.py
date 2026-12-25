import unittest
import tempfile
import subprocess
from unittest.mock import patch
import hashlib
from pathlib import Path
import sync_thirdparty as st

def entry(pkg, arch, filename=None):
    filename = filename or f"{pkg}_1-r1_{arch}.ipk"
    return {"Package": pkg, "Version": "1-r1", "Architecture": arch,
            "Filename": filename, "Size": "10", "SHA256sum": "a" * 64,
            "_stanza": f"Package: {pkg}\nVersion: 1-r1\nArchitecture: {arch}\n"
                       f"Filename: {filename}\nSize: 10\nSHA256sum: {'a'*64}"}

class UpstreamMode(unittest.TestCase):
    def test_index_url_category(self):
        self.assertEqual(
            st.index_url(st.UPSTREAM_BASE_URL, "x86_64", st.UPSTREAM_CATEGORY),
            "https://dl.openwrt.ai/releases/25.12/packages/x86_64/kiddin9/Packages.gz")
        self.assertTrue(st.index_url(st.DEFAULT_BASE_URL, "x86_64")
                        .endswith("/x86_64/thirdparty/Packages.gz"))

    def test_filter_foreign_drops_upstream_leak(self):
        indexes = {"x86_64": [entry("demo", "x86_64"),
                              entry("leak", "aarch64_cortex-a53"),
                              entry("uni", "all")]}
        files, by_arch, stats = st.collect_files(
            indexes, st.UPSTREAM_BASE_URL, category="kiddin9",
            filter_foreign=True)
        self.assertEqual([e["package"] for e in by_arch["x86_64"]],
                         ["demo", "uni"])
        for f in files.values():
            self.assertTrue(any("/x86_64/kiddin9/" in u for u in f.source_urls.values()))

    def test_foreign_still_rejected_without_filter(self):
        indexes = {"x86_64": [entry("leak", "aarch64_cortex-a53")]}
        with self.assertRaises(st.SyncError):
            st.collect_files(indexes, st.DEFAULT_BASE_URL)

    def test_live_collision_state_and_capacity_never_overwrites(self):
        indexes = {"x86_64": [entry("demo", "x86_64")]}
        files, by_arch, _ = st.collect_files(indexes, st.UPSTREAM_BASE_URL,
                                             category="kiddin9", filter_foreign=True)
        item = next(iter(files.values()))
        old = st.LiveAsset(10, "sha256:" + "b"*64, "uploaded")
        first = st.part_tag("x86_64", 1)
        live = {first: {item.filename: old}}
        plan = st.incremental_releases(files, live, max_assets=1)
        second = st.part_tag("x86_64", 2)
        self.assertEqual(item.release_tag, second)
        self.assertIn("__sha256-" + "a"*64, item.github_name)
        self.assertEqual(live[first][item.filename], old)
        self.assertEqual(st.plan_diff(plan[second], {})[0], [item])
        manifest = st.build_manifest(files, by_arch, st.DEFAULT_REPO, "test")
        self.assertIn(second + "/" + item.github_name, manifest["assets"][0]["github_url"])

    def test_same_size_wrong_digest_or_starter_not_skipped(self):
        files, _, _ = st.collect_files({"x86_64":[entry("demo","x86_64")]},
                                        st.UPSTREAM_BASE_URL)
        item = next(iter(files.values()))
        for record in (st.LiveAsset(10, "sha256:"+"b"*64, "uploaded"),
                       st.LiveAsset(10, "", "starter"),
                       st.LiveAsset(10, "", "uploaded")):
            self.assertEqual(st.plan_diff([item], {item.github_name:record})[0], [item])
        exact = st.LiveAsset(10, "sha256:"+"a"*64, "uploaded")
        self.assertEqual(st.plan_diff([item], {item.github_name:exact})[1], [item])

    def test_existing_exact_asset_in_later_shard_reused(self):
        files, _, _ = st.collect_files({"x86_64":[entry("demo","x86_64")]}, st.UPSTREAM_BASE_URL)
        item = next(iter(files.values()))
        tag = st.part_tag("x86_64", 9)
        old_name = item.filename[:-4]+"__sha256-"+item.sha256+".ipk"
        plan = st.incremental_releases(files, {tag:{old_name:st.LiveAsset(10,"sha256:"+item.sha256,"uploaded")}})
        self.assertEqual(item.release_tag, tag)
        self.assertEqual(item.github_name, old_name)
        self.assertEqual(list(plan), [tag])

    def test_full_hash_collision_rolls_to_next_shard(self):
        files, _, _ = st.collect_files({"x86_64":[entry("demo","x86_64")]}, st.UPSTREAM_BASE_URL)
        item = next(iter(files.values()))
        first = st.part_tag("x86_64",1)
        full = item.filename[:-4]+"__sha256-"+item.sha256+".ipk"
        live = {first:{item.filename:st.LiveAsset(10,"","starter"),
                      full:st.LiveAsset(10,"","starter")}}
        st.incremental_releases(files, live)
        self.assertEqual(item.release_tag, st.part_tag("x86_64",2))
        self.assertEqual(item.github_name, full)

    def test_known_broken_registry_and_extra_union(self):
        known=st.load_broken_shas(st.KNOWN_BROKEN_FILE)
        self.assertEqual(len(known),16)
        with tempfile.TemporaryDirectory() as d:
            extra=Path(d)/"extra.json"
            extra.write_text('["'+"f"*64+'"]')
            self.assertEqual(st.load_broken_shas(st.KNOWN_BROKEN_FILE,extra),known|{"f"*64})
            extra.write_text('["invalid"]')
            with self.assertRaises(st.SyncError):
                st.load_broken_shas(st.KNOWN_BROKEN_FILE,extra)

    def test_repair_only_keeps_healthy_mapping_and_stanzas(self):
        indexes = {arch: [] for arch in st.ARCHES}
        indexes["x86_64"] = [entry("bad","x86_64"),entry("good","x86_64")]
        files, by_arch, _ = st.collect_files(indexes, st.UPSTREAM_BASE_URL, category="kiddin9")
        st.plan_releases(files)
        old = st.build_manifest(files, by_arch, st.DEFAULT_REPO, "old")
        tag=st.part_tag("x86_64",1)
        good=next(a for a in old["assets"] if a["package"]=="good")
        bad=next(a for a in old["assets"] if a["package"]=="bad")
        inventory={tag:{good["asset_name"]:st.LiveAsset(good["size"],"sha256:"+good["sha256"],"uploaded"),
                        bad["asset_name"]:st.LiveAsset(bad["size"],"","starter")}}
        new, files, releases, mappings=st.repair_manifest_plan(old,inventory,st.DEFAULT_REPO,"new",2)
        self.assertEqual(len(mappings),1)
        self.assertEqual(next(a for a in new["assets"] if a["package"]=="good"),good)
        self.assertEqual(new["entry_count"],old["entry_count"])
        self.assertEqual(new["excluded_packages"],old["excluded_packages"])
        self.assertEqual([a["stanza"] for a in new["entries_by_arch"]["x86_64"]],
                         [a["stanza"] for a in old["entries_by_arch"]["x86_64"]])
        self.assertEqual(next(a for a in new["assets"] if a["package"]=="bad")["release_tag"],st.part_tag("x86_64",2))
        self.assertEqual(len(st.plan_diff(releases[tag],inventory[tag])[0]),0)

    def test_inventory_tsv_digest_and_state(self):
        tag=st.part_tag("x86_64",1)
        result=subprocess.CompletedProcess([],0,"123\n","")
        data=subprocess.CompletedProcess([],0,"file.ipk\t10\tsha256:"+"a"*64+"\tuploaded\n","")
        with patch.object(st,"run_gh",side_effect=[result,data]):
            self.assertEqual(st.gh_list_assets("repo",tag),{"file.ipk":st.LiveAsset(10,"sha256:"+"a"*64,"uploaded")})
        listing=subprocess.CompletedProcess([],0,tag+"\tfalse\n","")
        with patch.object(st,"run_gh",return_value=listing),patch.object(st,"gh_list_assets",return_value={}):
            self.assertEqual(st.gh_inventory("repo"),{tag:{}})
        listing=subprocess.CompletedProcess([],0,tag+"\ttrue\n","")
        with patch.object(st,"run_gh",return_value=listing),self.assertRaises(st.SyncError):
            st.gh_inventory("repo")

    def test_upload_never_clobbers_occupied_url(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"demo.ipk";path.write_bytes(b"abc")
            sha=hashlib.sha256(b"abc").hexdigest()
            exact=st.LiveAsset(3,"sha256:"+sha,"uploaded")
            tag=st.part_tag("x86_64",1)
            with patch.object(st,"gh_list_assets",return_value={path.name:exact}),patch.object(st,"run_gh") as gh:
                st.gh_upload("repo",tag,[path]);gh.assert_not_called()
            with patch.object(st,"gh_list_assets",return_value={path.name:st.LiveAsset(3,"","starter")}),patch.object(st,"run_gh") as gh:
                with self.assertRaises(st.SyncError):st.gh_upload("repo",tag,[path])
                gh.assert_not_called()
            with patch.object(st,"gh_list_assets",return_value={}),patch.object(st,"run_gh",return_value=subprocess.CompletedProcess([],0,"","")) as gh:
                st.gh_upload("repo",tag,[path])
                args=gh.call_args.args[0]
                self.assertEqual(args[:3],["release","upload",tag])
                self.assertNotIn("--clobber",args)

    def test_supplement_adds_only_allowed_variants(self):
        indexes={arch:[] for arch in st.ARCHES}
        for arch in st.BUBBLEWRAP_ALLOW:
            row=entry("dsh-native",arch)
            row["Depends"]="bubblewrap (>=0.13.1-1)"
            row["_stanza"]+="\nDepends: bubblewrap (>=0.13.1-1)"
            indexes[arch]=[row]
        oldfiles, oldarch, _=st.collect_files(indexes,st.UPSTREAM_BASE_URL,category="kiddin9")
        st.plan_releases(oldfiles)
        pinned=st.build_manifest(oldfiles,oldarch,st.DEFAULT_REPO,"old")
        inventory={}
        for a in pinned["assets"]:
            inventory.setdefault(a["release_tag"],{})[a["asset_name"]]=st.LiveAsset(a["size"],"sha256:"+a["sha256"],"uploaded")
        def fresh(base,arch,category):
            sha,size=st.BUBBLEWRAP_ALLOW[arch]
            r=entry("bubblewrap",arch,f"bubblewrap_0.13.1-r1_{arch}.ipk")
            r.update(Version="0.13.1-r1",Size=str(size),SHA256sum=sha,Depends="libc")
            return [r]
        with patch.object(st,"fetch_index",side_effect=fresh),patch.object(st,"fetch_bubblewrap_payload") as validate:
            out, files, releases, additions=st.supplement_bubblewrap_plan(pinned,inventory,st.DEFAULT_REPO,"new")
        self.assertEqual(validate.call_count,5)
        self.assertEqual(len(additions),5)
        self.assertEqual(out["entry_count"],pinned["entry_count"]+5)
        self.assertEqual(out["assets"][:len(pinned["assets"])],pinned["assets"])
        for arch, rows in pinned["entries_by_arch"].items():
            self.assertEqual(out["entries_by_arch"][arch][:len(rows)],rows)
        self.assertEqual(out["excluded_packages"],pinned["excluded_packages"])
        self.assertEqual(out["broken_variants"],pinned["broken_variants"])
        with patch.object(st,"fetch_index",return_value=[]),self.assertRaises(st.SyncError):
            st.supplement_bubblewrap_plan(pinned,inventory,st.DEFAULT_REPO,"new")
        with self.assertRaises(st.SyncError):
            st.supplement_bubblewrap_plan(pinned,{},st.DEFAULT_REPO,"new")
        with self.assertRaises(st.SyncError):
            st.validate_bubblewrap_payload(b"wrong","x86_64")

    def test_supplement_requires_exact_pin_and_count(self):
        with self.assertRaises(SystemExit):
            st.main(["--supplement-bubblewrap","--dry-run"])

    def test_prune_flag_fails_before_network(self):
        with self.assertRaises(SystemExit):
            st.main(["--prune-extra"])

if __name__ == "__main__":
    unittest.main()
