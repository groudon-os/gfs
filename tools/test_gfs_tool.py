#!/usr/bin/env python3
"""Comprehensive self-test suite for user/gfs/tools/gfs_tool.py."""

from __future__ import annotations

import hashlib
import os
import struct
import subprocess
import sys
import tempfile
import unittest

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import gfs_tool as gfs  # noqa: E402

GFS_TOOL_PATH = os.path.join(SCRIPT_DIR, "gfs_tool.py")


def flip_bit_in_file(path: str, byte_offset: int, bit_mask: int = 0x01) -> None:
    with open(path, "r+b") as handle:
        handle.seek(byte_offset)
        original = handle.read(1)
        assert len(original) == 1
        handle.seek(byte_offset)
        handle.write(bytes([original[0] ^ bit_mask]))


def run_cli(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, GFS_TOOL_PATH, *args],
        capture_output=True,
        check=False,
    )


class TestBlake3Vectors(unittest.TestCase):
    def test_official_standard_vectors(self) -> None:
        # Official BLAKE3-256 test vectors
        self.assertEqual(
            gfs.blake3_hash(b"").hex(),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
        )
        self.assertEqual(
            gfs.blake3_hash(b"abc").hex(),
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85",
        )
        # Official 2048-byte multi-chunk Merkle tree vector (input[i] = i % 251)
        vec_2048 = bytes(i % 251 for i in range(2048))
        self.assertEqual(
            gfs.blake3_hash(vec_2048).hex(),
            "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a",
        )
        # Official 3073-byte vector matching .kyogre-pinned/std/crypto/blake3.asm
        vec_3073 = bytes(i % 251 for i in range(3073))
        self.assertEqual(
            gfs.blake3_hash(vec_3073).hex(),
            "7124b49501012f81cc7f11ca069ec9226cecb8a2c850cfe644e327d22d3e1cd3",
        )

    def test_official_keyed_hash_and_key_hash(self) -> None:
        key = b"whats the Elvish word for friend"
        self.assertEqual(
            gfs.blake3_keyed_hash(key, b"").hex(),
            "92b2b75604ed3c761f9d6f62392c8a9227ad0ea3f09573e783f1498a4ed60d26",
        )
        vec_2048 = bytes(i % 251 for i in range(2048))
        self.assertEqual(
            gfs.blake3_keyed_hash(key, vec_2048).hex(),
            "879cf1fa2ea0e79126cb1063617a05b6ad9d0b696d0d757cf053439f60a99dd1",
        )
        h1 = gfs.compute_key_hash(0x1122334455667788, b"hello.txt")
        h2 = gfs.compute_key_hash(0x8877665544332211, b"hello.txt")
        self.assertNotEqual(h1, h2)
        expected_key = struct.pack("<4Q", 0x1122334455667788, 0x1122334455667788, 0x1122334455667788, 0x1122334455667788)
        expected_u64 = struct.unpack_from("<Q", gfs.blake3_keyed_hash(expected_key, b"hello.txt"), 0)[0]
        self.assertEqual(h1, expected_u64)


class TestOnDiskFormatLayout(unittest.TestCase):
    def test_struct_sizes_and_key_ordering(self) -> None:
        self.assertEqual(gfs.BLOCK_POINTER_STRUCT.size, 80)
        self.assertEqual(gfs.EXTENT_RECORD_STRUCT.size, 104)
        self.assertEqual(gfs.SUPERBLOCK_STRUCT.size, 1024)
        self.assertEqual(gfs.TREE_KEY_STRUCT.size, 24)
        self.assertEqual(gfs.TREE_PAGE_HEADER_STRUCT.size, 64)
        self.assertEqual(gfs.INTERNAL_ENTRY_STRUCT.size, 104)
        self.assertEqual(gfs.LEAF_SLOT_STRUCT.size, 40)
        self.assertEqual(gfs.DIRECTORY_STATISTICS_STRUCT.size, 56)
        self.assertEqual(gfs.OBJECT_RECORD_STRUCT.size, 96)
        self.assertEqual(gfs.DIRECTORY_RECORD_STRUCT.size, 152)
        self.assertEqual(gfs.DIRECTORY_ENTRY_RECORD_STRUCT.size, 24)
        self.assertEqual(gfs.ATTRIBUTE_RECORD_STRUCT.size, 24)
        self.assertEqual(gfs.SUBVOLUME_RECORD_STRUCT.size, 232)
        self.assertEqual(gfs.SHARED_REFERENCE_RECORD_STRUCT.size, 16)
        self.assertEqual(gfs.KEY_ENTRY_RECORD_STRUCT.size, 96)
        self.assertEqual(gfs.INTENT_LOG_HEADER_STRUCT.size, 96)

        # Verify Superblock field offsets match user/gfs/core/format.asm byte-for-byte
        sb = gfs.Superblock(
            magic=gfs.SUPERBLOCK_MAGIC,
            format_version=1,
            flags=gfs.VOLUME_FLAG_CLEAN_UNMOUNT,
            generation=1,
            slot_block_address=1,
            block_bytes=4096,
            metadata_page_bytes=16384,
            total_blocks=1024,
            free_blocks=1000,
            next_subvolume_id=2,
            volume_identifier=bytes(range(16)),
            directory_hash_salt=0x0102030405060708,
            intent_log_start_block=0,
            intent_log_block_count=0,
            intent_log_head_block=0,
            intent_log_committed_sequence=0,
            compatible_features=0,
            incompatible_features=0,
            read_only_compatible_features=0,
            default_checksum_kind=gfs.CHECKSUM_BLAKE3_256,
            default_compression_kind=gfs.COMPRESSION_NONE,
            reserved_header0=0,
            reserved_header1=0,
            backup_block_address=1023,
            subvolume_tree=gfs.BlockPointer(block_address=4),
            free_by_address_tree=gfs.BlockPointer(block_address=8),
            free_by_size_tree=gfs.BlockPointer(block_address=12),
            shared_reference_tree=gfs.ZERO_BLOCK_POINTER,
            key_table_tree=gfs.ZERO_BLOCK_POINTER,
        )
        raw = sb.pack_with_digest()
        self.assertEqual(raw[0:8], b"GROUDFS1")
        self.assertEqual(struct.unpack_from("<I", raw, 8)[0], 1)
        self.assertEqual(struct.unpack_from("<Q", raw, 16)[0], 1)
        self.assertEqual(struct.unpack_from("<Q", raw, 24)[0], 1)
        self.assertEqual(struct.unpack_from("<I", raw, 32)[0], 4096)
        self.assertEqual(struct.unpack_from("<I", raw, 36)[0], 16384)
        self.assertEqual(struct.unpack_from("<Q", raw, 40)[0], 1024)
        self.assertEqual(struct.unpack_from("<Q", raw, 48)[0], 1000)
        self.assertEqual(raw[64:80], bytes(range(16)))
        self.assertEqual(struct.unpack_from("<Q", raw, 80)[0], 0x0102030405060708)
        self.assertEqual(struct.unpack_from("<Q", raw, 152)[0], 1023)
        self.assertEqual(struct.unpack_from("<Q", raw, 160)[0], 4)
        self.assertEqual(struct.unpack_from("<Q", raw, 240)[0], 8)
        self.assertEqual(struct.unpack_from("<Q", raw, 320)[0], 12)
        self.assertEqual(raw[992:1024], gfs.blake3_hash(raw[:992]))

        # Verify TreeKey total order: (primary_key, record_kind, secondary_key, collision_sequence)
        k1 = gfs.TreeKey(primary_key=1, record_kind=gfs.RECORD_OBJECT, secondary_key=999, collision_sequence=0)
        k2 = gfs.TreeKey(primary_key=1, record_kind=gfs.RECORD_EXTENT, secondary_key=0, collision_sequence=0)
        k3 = gfs.TreeKey(primary_key=1, record_kind=gfs.RECORD_EXTENT, secondary_key=4096, collision_sequence=0)
        k4 = gfs.TreeKey(primary_key=1, record_kind=gfs.RECORD_EXTENT, secondary_key=4096, collision_sequence=1)
        k5 = gfs.TreeKey(primary_key=2, record_kind=gfs.RECORD_OBJECT, secondary_key=0, collision_sequence=0)
        ordered = [k1, k2, k3, k4, k5]
        self.assertEqual([k.sort_tuple() for k in ordered], sorted(k.sort_tuple() for k in reversed(ordered)))


class TestGfsGeometriesAndOperations(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="gfs_tool_test_")
        self.tmp_dir = self._tmp.name

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_format_verify_inspect_geometries(self) -> None:
        geometries = [
            (4096, 4096, "4M", "SmallPageVol"),
            (4096, 16384, "8M", "DefaultGeoVol"),
            (16384, 16384, "16M", "LargeBlockVol"),
        ]
        for block_bytes, page_bytes, size_arg, label in geometries:
            img = os.path.join(self.tmp_dir, f"fmt_{block_bytes}_{page_bytes}.img")
            res = run_cli(
                "format",
                img,
                "--size",
                size_arg,
                "--block-bytes",
                str(block_bytes),
                "--page-bytes",
                str(page_bytes),
                "--label",
                label,
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr.decode())

            ver = run_cli("verify", img)
            self.assertEqual(ver.returncode, 0, msg=ver.stderr.decode())
            self.assertIn("VERIFY OK", ver.stdout.decode())

            insp = run_cli("inspect", img)
            self.assertEqual(insp.returncode, 0, msg=insp.stderr.decode())
            insp_text = insp.stdout.decode()
            self.assertIn(label, insp_text)
            self.assertIn(f"Block Size:          {block_bytes} B", insp_text)
            self.assertIn(f"Metadata Page Size:  {page_bytes} B", insp_text)

            report = gfs.verify_volume(img)
            self.assertTrue(report.ok, msg=report.errors)
            self.assertEqual(
                report.reserved_blocks + report.allocated_blocks + report.free_blocks,
                report.total_blocks,
            )
            with gfs.VolumeReader(img) as reader:
                self.assertEqual(reader.get_volume_label(), label)
                root_obj, root_stats = reader.get_object_record(gfs.ROOT_DIRECTORY_ID)
                self.assertEqual(root_obj.attribute_count, 1)
                self.assertIsNotNone(root_stats)
                self.assertEqual(root_stats.direct_child_count, 0)

    def test_1500_files_nested_multilevel_btree_and_unpack(self) -> None:
        src_dir = os.path.join(self.tmp_dir, "src_1500")
        os.makedirs(src_dir)
        expected_hashes: dict[str, bytes] = {}
        # Create 30 directories x 50 files = 1,500 files across nested dirs
        file_index = 0
        for group in range(10):
            for sub in range(3):
                rel_dir = os.path.join(f"group_{group:02d}", f"sub_{sub:02d}")
                abs_dir = os.path.join(src_dir, rel_dir)
                os.makedirs(abs_dir, exist_ok=True)
                for item in range(50):
                    rel_file = os.path.join(rel_dir, f"file_{file_index:04d}.dat")
                    abs_file = os.path.join(src_dir, rel_file)
                    payload = f"entry-{file_index}-".encode("ascii") * ((file_index % 17) + 1)
                    with open(abs_file, "wb") as out:
                        out.write(payload)
                    expected_hashes[rel_file] = hashlib.sha256(payload).digest()
                    file_index += 1
        self.assertEqual(file_index, 1500)

        # Pack with 4096/4096 geometry to force deep height >= 2 B+Tree splits!
        img_4k = os.path.join(self.tmp_dir, "tree_1500_4k.img")
        res = run_cli(
            "pack", img_4k, src_dir, "--block-bytes", "4096", "--page-bytes", "4096", "--label", "DeepTree1500"
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr.decode())

        report_4k = gfs.verify_volume(img_4k)
        self.assertTrue(report_4k.ok, msg=report_4k.errors)
        self.assertGreaterEqual(report_4k.tree_heights["Subvolume[1].ObjectTree"], 2)
        self.assertEqual(
            report_4k.reserved_blocks + report_4k.allocated_blocks + report_4k.free_blocks,
            report_4k.total_blocks,
        )

        # Also test default 4096/16384 geometry with explicit --size (height >= 1) and full unpack round-trip
        img_16k = os.path.join(self.tmp_dir, "tree_1500_16k.img")
        res2 = run_cli("pack", img_16k, src_dir, "--size", "16M", "--label", "Tree1500Default")
        self.assertEqual(res2.returncode, 0, msg=res2.stderr.decode())

        list_root = run_cli("list", img_16k)
        self.assertEqual(list_root.returncode, 0, msg=list_root.stderr.decode())
        self.assertIn("group_00", list_root.stdout.decode())

        report_16k = gfs.verify_volume(img_16k)
        self.assertTrue(report_16k.ok, msg=report_16k.errors)
        self.assertGreaterEqual(report_16k.tree_heights["Subvolume[1].ObjectTree"], 1)

        dest_dir = os.path.join(self.tmp_dir, "unpacked_1500")
        unp = run_cli("unpack", img_4k, dest_dir)
        self.assertEqual(unp.returncode, 0, msg=unp.stderr.decode())

        unpacked_hashes: dict[str, bytes] = {}
        for walk_root, _dirs, files in os.walk(dest_dir):
            for fname in files:
                abs_path = os.path.join(walk_root, fname)
                rel_path = os.path.relpath(abs_path, dest_dir)
                with open(abs_path, "rb") as handle:
                    unpacked_hashes[rel_path] = hashlib.sha256(handle.read()).digest()
        self.assertEqual(unpacked_hashes, expected_hashes)

    def test_5000_byte_external_filename_and_external_attribute(self) -> None:
        img = os.path.join(self.tmp_dir, "long_name.img")
        suffix = "λ_end.txt".encode("utf-8")  # 10 bytes (2-byte UTF-8 'λ' + 8 ASCII bytes)
        long_name = (b"a" * (5000 - len(suffix))) + suffix
        self.assertEqual(len(long_name), 5000)
        file_payload = b"Content inside a file with a 5000-byte external filename!"
        big_attr_val = b"X" * 6000

        builder = gfs.VolumeBuilder(block_bytes=4096, metadata_page_bytes=16384, label="LongNameTest")
        file_id = builder.create_file(gfs.ROOT_DIRECTORY_ID, long_name, file_payload)
        builder.set_attribute(file_id, b"user.huge_metadata", big_attr_val)
        builder.write_image(img)

        report = gfs.verify_volume(img)
        self.assertTrue(report.ok, msg=report.errors)

        with gfs.VolumeReader(img) as reader:
            entries = reader.list_directory(gfs.ROOT_DIRECTORY_ID)
            self.assertEqual(len(entries), 1)
            entry_name, entry_rec = entries[0]
            self.assertEqual(entry_name, long_name)
            self.assertTrue(entry_rec.flags & gfs.ENTRY_FLAG_EXTERNAL_NAME)
            resolved_id = reader.resolve_path("/" + long_name.decode("utf-8"))
            self.assertEqual(resolved_id, file_id)
            self.assertEqual(reader.read_file_bytes(resolved_id), file_payload)
            attrs = reader.list_attributes(resolved_id)
            self.assertEqual(attrs[b"user.huge_metadata"], big_attr_val)

        # Verify CLI cat works on the 5000-byte filename too
        cat_res = run_cli("cat", img, "/" + long_name.decode("utf-8"))
        self.assertEqual(cat_res.returncode, 0, msg=cat_res.stderr.decode())
        self.assertEqual(cat_res.stdout, file_payload)

    def test_200_level_deep_directory_iterative(self) -> None:
        img = os.path.join(self.tmp_dir, "deep_200.img")
        builder = gfs.VolumeBuilder(
            block_bytes=4096,
            metadata_page_bytes=16384,
            label="Deep200",
            now_nanoseconds=1_700_000_000_000_000_000,
        )
        current_dir = gfs.ROOT_DIRECTORY_ID
        segments = []
        for depth in range(200):
            seg = f"d{depth:03d}"
            segments.append(seg)
            current_dir = builder.create_directory(
                current_dir, seg.encode("utf-8"), created_nanoseconds=1_700_000_000_000_000_000 + depth
            )
        leaf_payload = b"deepest-level-200-payload"
        builder.create_file(
            current_dir,
            b"bottom.txt",
            leaf_payload,
            created_nanoseconds=1_700_000_000_000_000_999,
            modified_nanoseconds=1_700_000_000_000_000_999,
        )
        builder.write_image(img)

        # Prove strictly iterative traversal by capping Python's recursion limit below 200
        original_limit = sys.getrecursionlimit()
        try:
            sys.setrecursionlimit(150)
            report = gfs.verify_volume(img)
            self.assertTrue(report.ok, msg=report.errors)

            full_path = "/" + "/".join(segments) + "/bottom.txt"
            with gfs.VolumeReader(img) as reader:
                _, root_stats = reader.get_object_record(gfs.ROOT_DIRECTORY_ID)
                self.assertIsNotNone(root_stats)
                self.assertEqual(root_stats.direct_child_count, 1)
                self.assertEqual(root_stats.descendant_directories, 200)
                self.assertEqual(root_stats.descendant_files, 1)
                self.assertEqual(root_stats.logical_bytes, len(leaf_payload))
                self.assertEqual(root_stats.physical_bytes, len(leaf_payload))
                self.assertEqual(root_stats.latest_modified_nanoseconds, 1_700_000_000_000_000_999)

                leaf_id = reader.resolve_path(full_path)
                self.assertEqual(reader.read_file_bytes(leaf_id), leaf_payload)
        finally:
            sys.setrecursionlimit(original_limit)

    def test_multi_extent_and_inline_files_with_directory_statistics(self) -> None:
        img = os.path.join(self.tmp_dir, "mixed_extents.img")
        builder = gfs.VolumeBuilder(
            block_bytes=4096,
            metadata_page_bytes=16384,
            label="MixedFiles",
            now_nanoseconds=1_700_000_000_000_000_000,
        )
        sub_dir = builder.create_directory(
            gfs.ROOT_DIRECTORY_ID,
            b"payloads",
            created_nanoseconds=1_700_000_000_000_000_001,
            modified_nanoseconds=1_700_000_000_000_000_001,
        )

        # 2.5 MiB multi-extent file (2,621,440 B = 1 MiB + 1 MiB + 0.5 MiB = 3 extents)
        size_2_5m = (2 * 1024 * 1024) + (512 * 1024)
        big_data = bytes((i * 131 + 17) & 0xFF for i in range(size_2_5m))
        tiny_17 = b"seventeen_bytes!!"
        empty_0 = b""
        exact_4096 = bytes((i * 7) & 0xFF for i in range(4096))

        big_id = builder.create_file(
            sub_dir,
            b"video_2_5m.bin",
            big_data,
            created_nanoseconds=1_700_000_000_000_000_100,
            modified_nanoseconds=1_700_000_000_000_000_500,
        )
        id_17 = builder.create_file(
            sub_dir,
            b"tiny_17.txt",
            tiny_17,
            created_nanoseconds=1_700_000_000_000_000_200,
            modified_nanoseconds=1_700_000_000_000_000_200,
        )
        id_0 = builder.create_file(
            sub_dir,
            b"empty_0.txt",
            empty_0,
            created_nanoseconds=1_700_000_000_000_000_300,
            modified_nanoseconds=1_700_000_000_000_000_300,
        )
        id_4096 = builder.create_file(
            gfs.ROOT_DIRECTORY_ID,
            b"inline_4096.bin",
            exact_4096,
            created_nanoseconds=1_700_000_000_000_000_400,
            modified_nanoseconds=1_700_000_000_000_000_400,
        )
        builder.write_image(img)

        report = gfs.verify_volume(img)
        self.assertTrue(report.ok, msg=report.errors)

        with gfs.VolumeReader(img) as reader:
            # Verify inline vs multi-extent flags and exact extent count (3 extents for 2.5 MiB)
            big_obj, _ = reader.get_object_record(big_id)
            self.assertEqual(big_obj.flags & gfs.OBJECT_FLAG_INLINE_DATA, 0)
            self.assertEqual(big_obj.size_bytes, size_2_5m)
            self.assertEqual(big_obj.allocated_bytes, size_2_5m)
            extents = reader.btree_scan_range(
                reader.root_subvolume.root_tree,
                gfs.ROOT_SUBVOLUME_ID,
                (big_id, gfs.RECORD_EXTENT, 0, 0),
                (big_id, gfs.RECORD_EXTENT, 0xFFFF_FFFF_FFFF_FFFF, 0xFFFF_FFFF),
            )
            self.assertEqual(len(extents), 3)

            for fid, expected_bytes in [(id_17, tiny_17), (id_0, empty_0), (id_4096, exact_4096)]:
                obj, _ = reader.get_object_record(fid)
                self.assertTrue(obj.flags & gfs.OBJECT_FLAG_INLINE_DATA)
                self.assertEqual(reader.read_file_bytes(fid), expected_bytes)
            self.assertEqual(reader.read_file_bytes(big_id), big_data)

            # Check exact DirectoryStatistics on sub_dir and root
            _, sub_stats = reader.get_object_record(sub_dir)
            self.assertEqual(sub_stats.direct_child_count, 3)
            self.assertEqual(sub_stats.descendant_files, 3)
            self.assertEqual(sub_stats.descendant_directories, 0)
            self.assertEqual(sub_stats.logical_bytes, size_2_5m + 17 + 0)
            self.assertEqual(sub_stats.physical_bytes, size_2_5m + 17 + 0)
            self.assertEqual(sub_stats.latest_modified_nanoseconds, 1_700_000_000_000_000_500)

            _, root_stats = reader.get_object_record(gfs.ROOT_DIRECTORY_ID)
            self.assertEqual(root_stats.direct_child_count, 2)
            self.assertEqual(root_stats.descendant_files, 4)
            self.assertEqual(root_stats.descendant_directories, 1)
            self.assertEqual(root_stats.logical_bytes, size_2_5m + 17 + 0 + 4096)
            self.assertEqual(root_stats.physical_bytes, size_2_5m + 17 + 0 + 4096)
            self.assertEqual(root_stats.latest_modified_nanoseconds, 1_700_000_000_000_000_500)

        # CLI stat / list / cat checks
        stat_res = run_cli("stat", img, "/payloads")
        self.assertEqual(stat_res.returncode, 0, msg=stat_res.stderr.decode())
        self.assertIn("Descendant Files:     3", stat_res.stdout.decode())

        list_res = run_cli("list", img, "/payloads")
        self.assertEqual(list_res.returncode, 0, msg=list_res.stderr.decode())
        self.assertIn("video_2_5m.bin", list_res.stdout.decode())

        cat_res = run_cli("cat", img, "/payloads/tiny_17.txt")
        self.assertEqual(cat_res.returncode, 0, msg=cat_res.stderr.decode())
        self.assertEqual(cat_res.stdout, tiny_17)

    def test_tamper_detection_and_superblock_fallback(self) -> None:
        base_img = os.path.join(self.tmp_dir, "tamper_base.img")
        payload = bytes((i * 29 + 3) & 0xFF for i in range(65536))  # 64 KiB extent-backed file
        builder = gfs.VolumeBuilder(block_bytes=4096, metadata_page_bytes=16384, label="TamperGuard")
        file_id = builder.create_file(gfs.ROOT_DIRECTORY_ID, b"secret.bin", payload)
        builder.write_image(base_img)

        self.assertTrue(gfs.verify_volume(base_img).ok)

        with gfs.VolumeReader(base_img) as reader:
            sb = reader.superblock
            ext_rows = reader.btree_scan_range(
                reader.root_subvolume.root_tree,
                gfs.ROOT_SUBVOLUME_ID,
                (file_id, gfs.RECORD_EXTENT, 0, 0),
                (file_id, gfs.RECORD_EXTENT, 0xFFFF_FFFF_FFFF_FFFF, 0xFFFF_FFFF),
            )
            self.assertEqual(len(ext_rows), 1)
            extent_block = gfs.ExtentRecord.unpack(ext_rows[0][1]).pointer.block_address
            btree_page_block = reader.root_subvolume.root_tree.block_address
            block_bytes = sb.block_bytes
            backup_block = sb.backup_block_address

        with open(base_img, "rb") as src:
            clean_bytes = src.read()

        # 1. Flip 1 bit in a data extent -> verify fails & read_file_bytes raises VolumeCorruptError
        img_bad_data = os.path.join(self.tmp_dir, "tamper_data.img")
        with open(img_bad_data, "wb") as out:
            out.write(clean_bytes)
        flip_bit_in_file(img_bad_data, extent_block * block_bytes + 123)

        bad_data_report = gfs.verify_volume(img_bad_data)
        self.assertFalse(bad_data_report.ok)
        self.assertTrue(any("BLAKE3-256 digest mismatch" in err for err in bad_data_report.errors))
        with gfs.VolumeReader(img_bad_data) as reader:
            with self.assertRaises(gfs.VolumeCorruptError):
                reader.read_file_bytes(file_id)
        self.assertEqual(run_cli("verify", img_bad_data).returncode, 1)

        # 2. Flip 1 bit in a B+Tree metadata page -> verify fails & lookup raises VolumeCorruptError
        img_bad_tree = os.path.join(self.tmp_dir, "tamper_tree.img")
        with open(img_bad_tree, "wb") as out:
            out.write(clean_bytes)
        flip_bit_in_file(img_bad_tree, btree_page_block * block_bytes + 80)

        bad_tree_report = gfs.verify_volume(img_bad_tree)
        self.assertFalse(bad_tree_report.ok)
        self.assertTrue(any("BLAKE3-256 digest mismatch" in err for err in bad_tree_report.errors))
        with gfs.VolumeReader(img_bad_tree) as reader:
            with self.assertRaises(gfs.VolumeCorruptError):
                reader.resolve_path("/secret.bin")

        # 3. Corrupt Slot 1 superblock -> reader falls back to Backup Superblock cleanly, while verify detects it!
        img_bad_slot1 = os.path.join(self.tmp_dir, "tamper_slot1.img")
        with open(img_bad_slot1, "wb") as out:
            out.write(clean_bytes)
        flip_bit_in_file(img_bad_slot1, 1 * block_bytes + 48)

        with gfs.VolumeReader(img_bad_slot1) as reader:
            self.assertTrue(reader.discovery.used_fallback)
            self.assertIn("backup", reader.discovery.active_source)
            self.assertEqual(reader.read_file_bytes(reader.resolve_path("/secret.bin")), payload)

        cat_fallback = run_cli("cat", img_bad_slot1, "/secret.bin")
        self.assertEqual(cat_fallback.returncode, 0, msg=cat_fallback.stderr.decode())
        self.assertEqual(cat_fallback.stdout, payload)

        insp_fallback = run_cli("inspect", img_bad_slot1)
        self.assertEqual(insp_fallback.returncode, 0, msg=insp_fallback.stderr.decode())
        self.assertIn("Fallback Recovery:   YES", insp_fallback.stdout.decode())

        bad_slot1_report = gfs.verify_volume(img_bad_slot1)
        self.assertFalse(bad_slot1_report.ok)
        self.assertTrue(any("Corrupted primary superblock slot 1" in err for err in bad_slot1_report.errors))
        self.assertEqual(run_cli("verify", img_bad_slot1).returncode, 1)

        # 4. Corrupt BOTH Slot 1 AND Backup Superblock -> volume cannot open at all
        img_bad_both = os.path.join(self.tmp_dir, "tamper_both_sb.img")
        with open(img_bad_both, "wb") as out:
            out.write(clean_bytes)
        flip_bit_in_file(img_bad_both, 1 * block_bytes + 48)
        flip_bit_in_file(img_bad_both, backup_block * block_bytes + 48)
        with self.assertRaises(gfs.VolumeCorruptError):
            gfs.VolumeReader(img_bad_both)
        self.assertFalse(gfs.verify_volume(img_bad_both).ok)


if __name__ == "__main__":
    unittest.main(verbosity=2)
