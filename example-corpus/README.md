# Example corpus

A small public stand-in for the private ecu-corpus. Same layout: `corpus.tsv`
and `images/<part>/PART-VERSION.bin`. `<part>` is the first 9 characters of
the part number. Definitions stay in the private corpus, so `def` is `-`.

One external image per family, plus the connect shapes that are not a family.
`07K906032AA-8837-018000.bin` is the on-chip image at CPU `0x18000`. It is not
a `corpus.tsv` row. `me7kwp` reads it beside the external file.

| Image | Family | Why it is here |
| --- | --- | --- |
| `06A906032NL-0003` | ME7.5 | Handoff. Reference image for the needles. |
| `4B0906018DQ-0060` | ME7.5 | Direct. Same bytes as the unversioned DQ reference. |
| `022906032CT-0003` | ME7.1 | Handoff. |
| `4Z7907551S-0020` | ME7.1.1 | Handoff. Reference image for the needles. |
| `022906032EG-5626` | ME7.1.1 | Direct. Checksum silence before erase. |
| `07K906032AA-8837` | ME7.1.1 | Internal. The K-line table is in the on-chip file. |
| `07K906032B-7615` | ME7.1.1 | Direct. The session predicate is not the flash speed byte. |
| `4B0907551D-0002` | ME71 | Handoff. |
| `8D0907558E-D03` | M3.82 | No address table. |
| `8D0907558M-D01` | M5.92 | First-wake bench overlay for this image. The programming handler is not in this file. Family `M5.92` does not select it. |

```bash
me7kwp example-corpus -o kwp-shape-catalog.tsv
```
