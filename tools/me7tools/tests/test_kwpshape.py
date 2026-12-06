from pathlib import Path

from me7tools.kwpshape import FIRST_WAKE_IMAGE, catalog_rows, connect, immo_columns

EXAMPLE = Path(__file__).resolve().parents[3] / "example-corpus"

# family, connect, session 0x85, session 0x86, bench hang, provenance
EXAMPLE_SHAPES = {
    "06A906032NL-0003": ("ME7.5", "handoff", "ignores", "ignores", "unknown", "image"),
    "4B0906018DQ-0060": ("ME7.5", "direct", "ignores", "ignores", "unknown", "image"),
    "022906032CT-0003": ("ME7.1", "handoff", "ignores", "ignores", "unknown", "image"),
    "4Z7907551S-0020": ("ME7.1.1", "handoff", "ignores", "ignores", "unknown", "image"),
    "022906032EG-5626": ("ME7.1.1", "direct", "ignores", "ignores", "checksum-before-erase", "both"),
    "07K906032AA-8837": ("ME7.1.1", "internal", "unknown", "unknown", "unknown", "on-chip"),
    "07K906032B-7615": ("ME7.1.1", "direct", "unknown", "unknown", "unknown", "image"),
    "4B0907551D-0002": ("ME71", "handoff", "ignores", "ignores", "unknown", "image"),
    "8D0907558E-D03": ("M3.82", "none", "unknown", "unknown", "unknown", "image"),
    "8D0907558M-D01": ("M5.92", "first-wake", "absent", "absent", "unknown", "bench"),
}


def record(addr: int, keys: str, flag: int = 0) -> bytes:
    rec = bytearray(0x1E)
    rec[0] = addr
    rec[1] = 0x55
    rec[2:4] = bytes.fromhex(keys)
    rec[4] = (~rec[3]) & 0xFF
    rec[5] = flag
    rec[6] = (~addr) & 0xFF
    rec[0x1C] = 0x80
    return bytes(rec)


def test_connect_handoff_and_direct():
    handoff = record(0x11, "ef8f") + record(0x01, "018a", flag=1)
    assert connect(handoff) == "handoff"
    assert connect(record(0x01, "ef8f")) == "direct"
    assert connect(b"\x00" * 64) == "none"


def test_immo_columns_unknown_without_dispatcher():
    assert immo_columns(b"\x00" * 64) == ("unknown", "unknown", "unknown", "unknown")


def test_m592_family_is_not_the_bench_overlay(tmp_path):
    images = tmp_path / "images" / "06A906018"
    images.mkdir(parents=True)
    (images / "06A906018EF-V04.bin").write_bytes(b"\xff" * 64)
    (tmp_path / "corpus.tsv").write_text(
        "name\tsha\tsize\tfamily\n06A906018EF-V04\t\t\tM5.92\n",
        encoding="utf-8",
    )
    rows = catalog_rows(tmp_path)
    assert len(rows) == 1
    assert rows[0][0] == "06A906018EF-V04"
    assert rows[0][1] == "M5.92"
    assert rows[0][2] == "none"
    assert rows[0][-1] == "image"
    assert FIRST_WAKE_IMAGE == "8D0907558M-D01"


def test_example_corpus():
    rows = catalog_rows(EXAMPLE)
    assert [row[0] for row in rows] == sorted(EXAMPLE_SHAPES)
    for row in rows:
        got = (row[1], row[2], row[17], row[18], row[20], row[21])
        assert got == EXAMPLE_SHAPES[row[0]]
