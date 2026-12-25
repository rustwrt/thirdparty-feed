import unittest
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

    def test_capacity_prune_count(self):
        self.assertEqual(st.capacity_prune_count(946, 81, 77), 27)
        self.assertEqual(st.capacity_prune_count(949, 58, 57), 7)
        self.assertEqual(st.capacity_prune_count(900, 50, 10), 0)
        self.assertEqual(st.capacity_prune_count(990, 50, 5), 5)

if __name__ == "__main__":
    unittest.main()
