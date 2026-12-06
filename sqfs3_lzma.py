"""Reines Python-Modul zum Lesen, chirurgischen Patchen und Prüfen von
AVM SquashFS 3.0-LZMA-Images (s_major=3, s_minor=76/'L') sowie der
TI/EVA-kernel.image-Prüfsumme (POSIX cksum, Magic 0xC453DE23).

Warum chirurgisches Patchen statt komplettem `mksquashfs`?
- Läuft plattformunabhängig (Windows/Linux/macOS) nur mit der Python-Stdlib.
- Alle unveränderten Dateien, komprimierten Daten-/Fragmentblöcke, Symlinks,
  `/dev/*`-Geräteknoten, POSIX-Rechte, UID/GIDs und Zeitstempel bleiben
  100 % bit- und metadaten-identisch erhalten.
"""

from __future__ import annotations

import lzma
import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

# Konstanten für AVM SquashFS 3.0-LZMA (Little-Endian) & TI-Checksum-Trailer
SQFS_MAGIC_LE = 0x73717368  # ASCII "hsqs"
TI_CHKSUM_MAGIC = 0xC453DE23

# Superblock-Layout von SquashFS 3.0 (exakt 119 Bytes, Little-Endian)
SB_FMT = "<IIIIIIIHHHHBBBIQIIIqqqqqqq"
SB_SIZE = struct.calcsize(SB_FMT)
assert SB_SIZE == 119

SB_FIELDS = [
    "s_magic",
    "inodes",
    "bytes_used_2",
    "uid_start_2",
    "guid_start_2",
    "inode_table_start_2",
    "directory_table_start_2",
    "s_major",
    "s_minor",
    "block_size_1",
    "block_log",
    "flags",
    "no_uids",
    "no_guids",
    "mkfs_time",
    "root_inode",
    "block_size",
    "fragments",
    "fragment_table_start_2",
    "bytes_used",
    "uid_start",
    "guid_start",
    "inode_table_start",
    "directory_table_start",
    "fragment_table_start",
    "lookup_table_start",
]

# =============================================================================
# 1. TI / AVM kernel.image Prüfsumme (POSIX cksum CRC-32)
# =============================================================================

# Vorberechnete 256-Einträge-Tabelle für POSIX cksum (Polynom 0x04C11DB7, MSB-first)
_POSIX_CRC_TABLE: List[int] = []
for _i in range(256):
    _c = _i << 24
    for _ in range(8):
        if _c & 0x80000000:
            _c = ((_c << 1) ^ 0x04C11DB7) & 0xFFFFFFFF
        else:
            _c = (_c << 1) & 0xFFFFFFFF
    _POSIX_CRC_TABLE.append(_c)


def ti_cksum(data: bytes) -> int:
    """Berechnet die TI/AVM-Prüfsumme (entspricht dem POSIX-Tool `cksum`).

    Im Unterschied zu zlib.crc32 wird MSB-first gerechnet, am Ende die
    Byte-Länge der Nutzdaten in Little-Endian-Bytes angehängt und das
    Ergebnis bitweise invertiert.
    """
    crc = 0
    tbl = _POSIX_CRC_TABLE
    for b in data:
        crc = ((crc << 8) & 0xFFFFFFFF) ^ tbl[((crc >> 24) ^ b) & 0xFF]
    # POSIX cksum hängt die Länge in minimal vielen Oktetts (LSB zuerst) an
    n = len(data)
    while n:
        crc = ((crc << 8) & 0xFFFFFFFF) ^ tbl[((crc >> 24) ^ (n & 0xFF)) & 0xFF]
        n >>= 8
    return (~crc) & 0xFFFFFFFF


def verify_kernel_image_crc(kernel_image: bytes) -> Tuple[bool, int, int]:
    """Prüft den 8-Byte-Trailer (Magic + CRC32) am Ende einer FRITZ! kernel.image."""
    if len(kernel_image) < 8:
        return False, 0, 0
    magic, stored = struct.unpack_from("<II", kernel_image, len(kernel_image) - 8)
    calc = ti_cksum(kernel_image[:-8])
    return (magic == TI_CHKSUM_MAGIC and stored == calc), stored, calc


def append_kernel_image_crc(payload: bytes) -> bytes:
    """Hängt den gültigen 8-Byte TI-Prüfsummen-Trailer an (Kernel + SquashFS)."""
    crc = ti_cksum(payload)
    return payload + struct.pack("<II", TI_CHKSUM_MAGIC, crc)


def find_squashfs_offset(kernel_image: bytes) -> int:
    """Sucht den Start-Offset des eingebetteten AVM SquashFS 3.76 in kernel.image."""
    idx = 0
    while True:
        idx = kernel_image.find(b"hsqs", idx)
        if idx < 0:
            raise ValueError("SquashFS magic 'hsqs' not found in kernel.image")
        if idx + SB_SIZE <= len(kernel_image):
            major, minor = struct.unpack_from("<HH", kernel_image, idx + 28)
            # AVM kennzeichnet SquashFS 3.0 mit LZMA über minor=76 (ASCII 'L')
            if major == 3 and minor == 76:
                return idx
        idx += 4


# =============================================================================
# 2. Raw-LZMA1 & SquashFS-Metadatenblöcke (je 8192 Bytes unkomprimiert)
# =============================================================================

def lzma_decompress_raw(data: bytes, dict_size: int = 1 << 23) -> bytes:
    """Dekomprimiert rohes LZMA1 (lc=3, lp=0, pb=2) ohne Header (AVM SquashFS)."""
    return lzma.decompress(
        data,
        format=lzma.FORMAT_RAW,
        filters=[{"id": lzma.FILTER_LZMA1, "lc": 3, "lp": 0, "pb": 2, "dict_size": dict_size}],
    )


def lzma_compress_raw(data: bytes, dict_size: int) -> bytes:
    """Komprimiert Daten in rohes LZMA1 (lc=3, lp=0, pb=2) inkl. EOS-Marker."""
    return lzma.compress(
        data,
        format=lzma.FORMAT_RAW,
        filters=[{"id": lzma.FILTER_LZMA1, "lc": 3, "lp": 0, "pb": 2, "dict_size": dict_size}],
    )


def pack_metadata_stream(raw: bytes, dict_size: int = 8192) -> Tuple[bytes, List[Tuple[int, int]]]:
    """Teilt einen Metadaten-Stream in 8192-Byte-Blöcke und komprimiert sie.

    Jeder Block beginnt mit einem 2-Byte-Header:
    - Bit 15 = 1 (0x8000): Block ist unkomprimiert gespeichert (falls LZMA größer wäre)
    - Bits 0..14 (0x7FFF): Gespeicherte Blocklänge in Bytes

    Rückgabe: (gepackte_bytes, Liste aus (relativer_block_offset, unkomprimierte_laenge))
    """
    out = bytearray()
    block_map: List[Tuple[int, int]] = []
    pos = 0
    while pos < len(raw):
        chunk = raw[pos : pos + 8192]
        pos += len(chunk)
        rel_off = len(out)
        comp = lzma_compress_raw(chunk, dict_size=dict_size)
        if len(comp) < len(chunk):
            out.extend(struct.pack("<H", len(comp)))
            out.extend(comp)
        else:
            out.extend(struct.pack("<H", len(chunk) | 0x8000))
            out.extend(chunk)
        block_map.append((rel_off, len(chunk)))
    return bytes(out), block_map


def stream_offset_to_meta_ref(stream_off: int, block_map: List[Tuple[int, int]]) -> Tuple[int, int]:
    """Rechnet einen unkomprimierten Stream-Offset in (block_rel_off, in_block_off) um."""
    blk_idx = stream_off // 8192
    in_blk = stream_off % 8192
    return block_map[blk_idx][0], in_blk


# =============================================================================
# 3. Datenstrukturen für Metadaten-Tabellen, Inodes und Verzeichniseinträge
# =============================================================================

@dataclass
class MetaTable:
    """Repräsentiert eine Folge 8-KB-komprimierter SquashFS-Metadatenblöcke."""

    start: int
    end: int
    blocks: Dict[int, bytes] = field(default_factory=dict)
    next_off: Dict[int, int] = field(default_factory=dict)
    ordered_rels: List[int] = field(default_factory=list)

    @classmethod
    def parse(cls, sqfs: bytes, start: int, end: int) -> "MetaTable":
        """Dekodiert alle Metadatenblöcke zwischen `start` und `end`."""
        tbl = cls(start=start, end=end)
        off = start
        while off < end:
            hdr = struct.unpack_from("<H", sqfs, off)[0]
            uncomp = bool(hdr & 0x8000)
            size = hdr & 0x7FFF
            raw = sqfs[off + 2 : off + 2 + size]
            rel = off - start
            tbl.blocks[rel] = raw if uncomp else lzma_decompress_raw(raw, dict_size=8192)
            tbl.ordered_rels.append(rel)
            off += 2 + size
            tbl.next_off[rel] = off - start
        return tbl

    def read(self, block_rel: int, offset: int, length: int) -> Tuple[bytes, int, int]:
        """Liest `length` Bytes ab (block_rel, offset) auch über Blockgrenzen hinweg."""
        out = bytearray()
        cur_blk = block_rel
        cur_off = offset
        while len(out) < length:
            blk = self.blocks[cur_blk]
            take = min(length - len(out), len(blk) - cur_off)
            out.extend(blk[cur_off : cur_off + take])
            cur_off += take
            if cur_off == len(blk) and len(out) < length:
                cur_blk = self.next_off[cur_blk]
                cur_off = 0
        return bytes(out), cur_blk, cur_off


@dataclass
class Inode:
    """SquashFS-3.0-Inode (unterstützt Typen 1..7: Dir, Reg, Symlink, Dev, FIFO, Socket)."""

    itype: int
    mode: int
    uid: int
    guid: int
    mtime: int
    inode_number: int
    # Typspezifische Felder
    nlink: int = 1
    file_size: int = 0
    dir_offset: int = 0
    dir_start_block: int = 0
    parent_inode: int = 0
    start_block: int = 0
    fragment: int = 0xFFFFFFFF
    frag_off: int = 0
    block_sizes: List[int] = field(default_factory=list)
    symlink_target: bytes = b""
    rdev: int = 0

    def serialize(self) -> bytes:
        """Serialisiert die Inode exakt im SquashFS-3.0-Binärformat."""
        # Gemeinsamer 12-Byte-Basisheader: type(4b) | mode(12b), uid, guid, mtime, ino_num
        tm = (self.itype & 0xF) | ((self.mode & 0xFFF) << 4)
        base = struct.pack("<HBBII", tm, self.uid, self.guid, self.mtime, self.inode_number)
        if self.itype == 1:  # Verzeichnis (DIR)
            fso = (self.file_size & 0x7FFFF) | ((self.dir_offset & 0x1FFF) << 19)
            return base + struct.pack("<IIII", self.nlink, fso, self.dir_start_block, self.parent_inode)
        if self.itype == 2:  # Reguläre Datei (REG)
            hdr = struct.pack("<qIII", self.start_block, self.fragment, self.frag_off, self.file_size)
            bl = struct.pack(f"<{len(self.block_sizes)}I", *self.block_sizes) if self.block_sizes else b""
            return base + hdr + bl
        if self.itype == 3:  # Symbolischer Link (SYMLINK)
            return base + struct.pack("<IH", self.nlink, len(self.symlink_target)) + self.symlink_target
        if self.itype in (4, 5):  # Block- / Zeichengerät (BLKDEV / CHRDEV, z. B. /dev/*)
            return base + struct.pack("<IH", self.nlink, self.rdev)
        if self.itype in (6, 7):  # FIFO / Socket
            return base + struct.pack("<I", self.nlink)
        raise ValueError(f"Unsupported SquashFS 3.0 inode type {self.itype}")


@dataclass
class DirEntry:
    """Einzelner Eintrag innerhalb eines SquashFS-Verzeichnisses."""

    name: bytes
    itype: int
    inode_number: int


# =============================================================================
# 4. SquashFS-3.0-LZMA-Reader & Integritätsprüfer
# =============================================================================

class SquashFS3Reader:
    """Nur-Lese-Parser und Verifikator für AVM SquashFS 3.0-LZMA-Images."""

    def __init__(self, sqfs: bytes):
        self.sqfs = sqfs
        vals = struct.unpack_from(SB_FMT, sqfs, 0)
        self.sb = dict(zip(SB_FIELDS, vals))
        if self.sb["s_magic"] != SQFS_MAGIC_LE:
            raise ValueError(f"Invalid SquashFS magic: 0x{self.sb['s_magic']:08x}")
        if self.sb["s_major"] != 3 or self.sb["s_minor"] != 76:
            raise ValueError(
                f"Expected AVM SquashFS 3.76 (LZMA), got {self.sb['s_major']}.{self.sb['s_minor']}"
            )
        self.block_size = self.sb["block_size"]

        # Fragment-Metadatenblöcke liegen direkt vor `fragment_table_start`
        num_frags = self.sb["fragments"]
        self.frag_entries: List[Tuple[int, int]] = []
        if num_frags > 0:
            n_fblks = (num_frags + 511) // 512  # 512 Fragment-Einträge à 16 B pro 8-KB-Block
            fptrs = struct.unpack_from(f"<{n_fblks}q", sqfs, self.sb["fragment_table_start"])
            self.dir_table_end = fptrs[0]
            for p in fptrs:
                hdr = struct.unpack_from("<H", sqfs, p)[0]
                uncomp = bool(hdr & 0x8000)
                sz = hdr & 0x7FFF
                raw = sqfs[p + 2 : p + 2 + sz]
                blk = raw if uncomp else lzma_decompress_raw(raw, dict_size=8192)
                for i in range(0, len(blk), 16):
                    if len(self.frag_entries) < num_frags:
                        s_blk, f_size, _ = struct.unpack_from("<qII", blk, i)
                        self.frag_entries.append((s_blk, f_size))
        else:
            self.dir_table_end = self.sb["fragment_table_start"]

        self.inode_tbl = MetaTable.parse(
            sqfs, self.sb["inode_table_start"], self.sb["directory_table_start"]
        )
        self.dir_tbl = MetaTable.parse(
            sqfs, self.sb["directory_table_start"], self.dir_table_end
        )
        self._frag_cache: Dict[int, bytes] = {}

    def read_fragment(self, idx: int) -> bytes:
        """Dekomprimiert (mit Cache) den Fragmentblock `idx` für kleine Dateireste."""
        if idx not in self._frag_cache:
            s_blk, f_size = self.frag_entries[idx]
            uncomp = bool(f_size & 0x01000000)
            csize = f_size & 0x00FFFFFF
            raw = self.sqfs[s_blk : s_blk + csize]
            self._frag_cache[idx] = raw if uncomp else lzma_decompress_raw(raw, dict_size=self.block_size)
        return self._frag_cache[idx]

    def parse_inode_at(self, block_rel: int, offset: int) -> Tuple[Inode, int, int]:
        """Parst eine einzelne Inode ab (block_rel, offset) aus der Inode-Tabelle."""
        hdr, b, o = self.inode_tbl.read(block_rel, offset, 12)
        tm, uid, guid, mtime, ino_num = struct.unpack("<HBBII", hdr)
        itype = tm & 0xF
        mode = (tm >> 4) & 0xFFF
        ino = Inode(itype=itype, mode=mode, uid=uid, guid=guid, mtime=mtime, inode_number=ino_num)
        if itype == 1:
            d, b, o = self.inode_tbl.read(b, o, 16)
            nlink, fso, start_blk, parent = struct.unpack("<IIII", d)
            ino.nlink = nlink
            ino.file_size = fso & 0x7FFFF
            ino.dir_offset = (fso >> 19) & 0x1FFF
            ino.dir_start_block = start_blk
            ino.parent_inode = parent
        elif itype == 2:
            d, b, o = self.inode_tbl.read(b, o, 20)
            start_blk, frag, frag_off, fsize = struct.unpack("<qIII", d)
            ino.start_block = start_blk
            ino.fragment = frag
            ino.frag_off = frag_off
            ino.file_size = fsize
            bs = self.block_size
            # Ohne Fragment (0xFFFFFFFF) wird der letzte Teilblock als normaler Datenblock geführt
            nblocks = (fsize + bs - 1) // bs if frag == 0xFFFFFFFF else fsize // bs
            if nblocks > 0:
                bl_b, b, o = self.inode_tbl.read(b, o, nblocks * 4)
                ino.block_sizes = list(struct.unpack(f"<{nblocks}I", bl_b))
        elif itype == 3:
            d, b, o = self.inode_tbl.read(b, o, 6)
            nlink, slen = struct.unpack("<IH", d)
            target, b, o = self.inode_tbl.read(b, o, slen)
            ino.nlink = nlink
            ino.symlink_target = target
        elif itype in (4, 5):
            d, b, o = self.inode_tbl.read(b, o, 6)
            nlink, rdev = struct.unpack("<IH", d)
            ino.nlink = nlink
            ino.rdev = rdev
        elif itype in (6, 7):
            d, b, o = self.inode_tbl.read(b, o, 4)
            (ino.nlink,) = struct.unpack("<I", d)
        else:
            raise ValueError(f"Unsupported inode type {itype} at blk={block_rel} off={offset}")
        return ino, b, o

    def parse_all_inodes_in_order(self) -> List[Inode]:
        """Liest sämtliche Inodes in exakt ihrer gespeicherten Reihenfolge aus."""
        inodes: List[Inode] = []
        b = 0
        o = 0
        for _ in range(self.sb["inodes"]):
            ino, b, o = self.parse_inode_at(b, o)
            inodes.append(ino)
        return inodes

    def read_file_data(self, ino: Inode) -> bytes:
        """Rekonstruiert den unkomprimierten Inhalt einer regulären Datei."""
        assert ino.itype == 2
        out = bytearray()
        pos = ino.start_block
        bs = self.block_size
        for bsize in ino.block_sizes:
            if bsize == 0:
                # Sparse-Block (lauter Nullbytes)
                out.extend(b"\x00" * bs)
            else:
                uncomp = bool(bsize & 0x01000000)
                csize = bsize & 0x00FFFFFF
                raw = self.sqfs[pos : pos + csize]
                pos += csize
                out.extend(raw if uncomp else lzma_decompress_raw(raw, dict_size=bs))
        if ino.fragment != 0xFFFFFFFF:
            rem = ino.file_size % bs
            if rem == 0 and ino.file_size > 0 and len(ino.block_sizes) * bs < ino.file_size:
                rem = bs
            frag = self.read_fragment(ino.fragment)
            out.extend(frag[ino.frag_off : ino.frag_off + rem])
        return bytes(out[: ino.file_size])

    def read_dir_entries(self, dir_ino: Inode) -> List[Tuple[bytes, int, int, int, int]]:
        """Liest alle Einträge eines Verzeichnisses (SquashFS-3.0-Header: 9 Bytes `<BII`).

        Rückgabe: Liste aus (name_bytes, entry_type, inode_number, child_blk_rel, child_off).
        """
        assert dir_ino.itype == 1
        entries: List[Tuple[bytes, int, int, int, int]] = []
        # SquashFS speichert file_size = tatsächliche Verzeichnisdaten + 3 (für '.' und '..')
        rem = dir_ino.file_size - 3
        b = dir_ino.dir_start_block
        o = dir_ino.dir_offset
        while rem > 0:
            dh, b, o = self.dir_tbl.read(b, o, 9)
            count, start_blk, base_ino = struct.unpack("<BII", dh)
            rem -= 9
            for _ in range(count + 1):
                eh, b, o = self.dir_tbl.read(b, o, 5)
                ot, name_sz, ino_diff = struct.unpack("<HBh", eh)
                e_off = ot & 0x1FFF
                e_type = (ot >> 13) & 0x7
                name_b, b, o = self.dir_tbl.read(b, o, name_sz + 1)
                rem -= 5 + name_sz + 1
                entries.append((name_b, e_type, base_ino + ino_diff, start_blk, e_off))
        return entries

    def walk_tree(self) -> Dict[str, Tuple[Inode, Optional[bytes]]]:
        """Traversiert den gesamten Dateisystembaum: Pfad -> (Inode, Dateiinhalt_oder_None)."""
        result: Dict[str, Tuple[Inode, Optional[bytes]]] = {}
        root_blk = (self.sb["root_inode"] >> 16) & 0xFFFFFFFF
        root_off = self.sb["root_inode"] & 0xFFFF

        def _walk(blk: int, off: int, rel_path: str) -> None:
            ino, _, _ = self.parse_inode_at(blk, off)
            if ino.itype == 1:
                result[rel_path] = (ino, None)
                for name_b, _, _, cblk, coff in self.read_dir_entries(ino):
                    name = name_b.decode("latin1")
                    child_rel = f"{rel_path}/{name}" if rel_path else name
                    _walk(cblk, coff, child_rel)
            elif ino.itype == 2:
                result[rel_path] = (ino, self.read_file_data(ino))
            else:
                result[rel_path] = (ino, None)

        _walk(root_blk, root_off, "")
        return result

    def verify_lookup_table(self) -> Tuple[bool, str]:
        """Prüft, ob die Export-/Lookup-Tabelle jede Inode 1..N korrekt auflöst."""
        if not (self.sb["flags"] & 0x80):
            return True, "No export lookup table (flag 0x80 not set)"
        n_inodes = self.sb["inodes"]
        n_ptrs = (n_inodes + 1023) // 1024  # 1024 uint64-Referenzen je 8192-Byte-Block
        ptrs = struct.unpack_from(f"<{n_ptrs}q", self.sqfs, self.sb["lookup_table_start"])
        refs: List[int] = []
        for p in ptrs:
            hdr = struct.unpack_from("<H", self.sqfs, p)[0]
            uncomp = bool(hdr & 0x8000)
            sz = hdr & 0x7FFF
            raw = self.sqfs[p + 2 : p + 2 + sz]
            blk = raw if uncomp else lzma_decompress_raw(raw, dict_size=8192)
            for i in range(0, len(blk), 8):
                if len(refs) < n_inodes:
                    refs.append(struct.unpack_from("<Q", blk, i)[0])
        if len(refs) != n_inodes:
            return False, f"Lookup table has {len(refs)} entries, expected {n_inodes}"
        for expected_ino, ref in enumerate(refs, start=1):
            blk = (ref >> 16) & 0xFFFFFFFF
            off = ref & 0xFFFF
            ino, _, _ = self.parse_inode_at(blk, off)
            if ino.inode_number != expected_ino:
                return False, f"Lookup[{expected_ino}] resolved to inode {ino.inode_number}"
        return True, f"All {n_inodes} lookup table entries verified"


# =============================================================================
# 5. Chirurgischer SquashFS-Patcher
# =============================================================================

def _serialize_directory_entries(
    entries: List[DirEntry], inode_refs: Dict[int, Tuple[int, int]]
) -> bytes:
    """Serialisiert Verzeichniseinträge in SquashFS-3.0-Runs (dir_header + dir_entry).

    Einträge im selben Run müssen im selben Inode-Metadatenblock liegen und
    einen int16-Inode-Abstand (-32768..32767) zum ersten Eintrag des Runs haben.
    """
    out = bytearray()
    i = 0
    n = len(entries)
    while i < n:
        first_blk, _ = inode_refs[entries[i].inode_number]
        base_ino = entries[i].inode_number
        run: List[DirEntry] = []
        while i < n and len(run) < 256:
            e = entries[i]
            eblk, _ = inode_refs[e.inode_number]
            diff = e.inode_number - base_ino
            if eblk != first_blk or diff < -32768 or diff > 32767:
                break
            run.append(e)
            i += 1
        out.extend(struct.pack("<BII", len(run) - 1, first_blk, base_ino))
        for e in run:
            _, eoff = inode_refs[e.inode_number]
            ot = (eoff & 0x1FFF) | ((e.itype & 0x7) << 13)
            diff = e.inode_number - base_ino
            out.extend(struct.pack("<HBh", ot, len(e.name) - 1, diff))
            out.extend(e.name)
    return bytes(out)


def patch_squashfs(orig_sqfs: bytes, replacements: Dict[str, bytes]) -> bytes:
    """Ersetzt gezielt reguläre Dateien in einem AVM SquashFS 3.0-LZMA-Image.

    Strategie:
    1. Der ursprüngliche Daten- und Fragmentbereich wird unverändert übernommen,
       sodass alle Offsets unveränderter Dateien und Fragmente gültig bleiben.
    2. Die neu komprimierten Blöcke der geänderten Dateien werden direkt dahinter
       angehängt und nur deren Inodes aktualisiert.
    3. Inode- und Verzeichnistabelle verweisen gegenseitig auf ihre komprimierten
       Block-Offsets; eine kurze Fixpunkt-Schleife (konvergiert in 2–3 Durchläufen)
       stabilisiert beide Tabellen exakt.
    4. Fragment-, Export-/Lookup- und UID/GID-Tabelle sowie der Superblock werden
       konsistent neu geschrieben.
    """
    reader = SquashFS3Reader(orig_sqfs)
    sb = dict(reader.sb)
    bs = reader.block_size

    # 1. Alle Inodes in Originalreihenfolge einlesen
    inodes = reader.parse_all_inodes_in_order()
    ino_by_num: Dict[int, Inode] = {ino.inode_number: ino for ino in inodes}

    # 2. Verzeichnisbaum traversieren: Pfad -> Inode-Nummer + Verzeichniseinträge sichern
    path_to_ino: Dict[str, int] = {}
    dir_entries_map: Dict[int, List[DirEntry]] = {}
    dir_order: List[int] = []

    root_blk = (sb["root_inode"] >> 16) & 0xFFFFFFFF
    root_off = sb["root_inode"] & 0xFFFF
    root_ino, _, _ = reader.parse_inode_at(root_blk, root_off)
    root_ino_num = root_ino.inode_number

    def _collect(blk: int, off: int, rel_path: str) -> None:
        ino, _, _ = reader.parse_inode_at(blk, off)
        path_to_ino[rel_path] = ino.inode_number
        if ino.itype == 1:
            dir_order.append(ino.inode_number)
            dentries: List[DirEntry] = []
            for name_b, etype, c_ino_num, cblk, coff in reader.read_dir_entries(ino):
                dentries.append(DirEntry(name=name_b, itype=etype, inode_number=c_ino_num))
                name = name_b.decode("latin1")
                child_rel = f"{rel_path}/{name}" if rel_path else name
                _collect(cblk, coff, child_rel)
            dir_entries_map[ino.inode_number] = dentries

    _collect(root_blk, root_off, "")

    # Originalreihenfolge der Verzeichnisse in der directory_table beibehalten
    dir_order_sorted = sorted(
        dir_order,
        key=lambda num: (ino_by_num[num].dir_start_block, ino_by_num[num].dir_offset),
    )

    # 3. Prüfen, dass alle Zielpfade existieren und reguläre Dateien (Typ 2) sind
    norm_repl: Dict[str, bytes] = {}
    for k, v in replacements.items():
        nk = k.lstrip("/").replace("\\", "/")
        if nk not in path_to_ino:
            raise KeyError(f"Replacement target path not found in SquashFS: {nk}")
        target_ino = ino_by_num[path_to_ino[nk]]
        if target_ino.itype != 2:
            raise ValueError(f"Replacement target is not a regular file: {nk} (type={target_ino.itype})")
        norm_repl[nk] = v

    # 4. Ursprünglichen Daten-/Fragmentbereich 1:1 übernehmen, geänderte Dateien anhängen
    data_region = bytearray(orig_sqfs[SB_SIZE : sb["inode_table_start"]])

    for nk, new_bytes in norm_repl.items():
        ino = ino_by_num[path_to_ino[nk]]
        ino.start_block = SB_SIZE + len(data_region)
        ino.fragment = 0xFFFFFFFF  # Kein Fragment -> alle Daten als eigene Blöcke
        ino.frag_off = 0
        ino.file_size = len(new_bytes)
        new_block_sizes: List[int] = []
        pos = 0
        while pos < len(new_bytes):
            chunk = new_bytes[pos : pos + bs]
            pos += len(chunk)
            comp = lzma_compress_raw(chunk, dict_size=bs)
            if len(comp) < len(chunk):
                data_region.extend(comp)
                new_block_sizes.append(len(comp))
            else:
                data_region.extend(chunk)
                new_block_sizes.append(len(chunk) | 0x01000000)  # Unkomprimiert-Flag
        ino.block_sizes = new_block_sizes

    # 5. Fixpunkt-Iteration für Inode- und Verzeichnistabelle
    inode_refs: Dict[int, Tuple[int, int]] = {}
    dir_table_packed = b""
    inode_table_packed = b""

    for _ in range(12):
        # 5a. Inode-Tabelle packen -> ergibt neue (block_rel, in_block_off)-Referenzen
        ino_stream = bytearray()
        ino_stream_offs: Dict[int, int] = {}
        for ino in inodes:
            ino_stream_offs[ino.inode_number] = len(ino_stream)
            ino_stream.extend(ino.serialize())
        inode_table_packed, ino_blk_map = pack_metadata_stream(bytes(ino_stream), dict_size=8192)
        new_inode_refs = {
            ino_num: stream_offset_to_meta_ref(soff, ino_blk_map)
            for ino_num, soff in ino_stream_offs.items()
        }

        # 5b. Verzeichnistabelle mit den neuen Inode-Referenzen packen
        dir_stream = bytearray()
        dir_stream_offs: Dict[int, Tuple[int, int]] = {}
        for d_ino_num in dir_order_sorted:
            soff = len(dir_stream)
            dbytes = _serialize_directory_entries(dir_entries_map[d_ino_num], new_inode_refs)
            dir_stream.extend(dbytes)
            dir_stream_offs[d_ino_num] = (soff, len(dbytes) + 3)
        dir_table_packed, dir_blk_map = pack_metadata_stream(bytes(dir_stream), dict_size=8192)

        # 5c. Verzeichnis-Inodes aktualisieren und prüfen, ob noch Änderungen auftreten
        changed = new_inode_refs != inode_refs
        for d_ino_num, (soff, fsize) in dir_stream_offs.items():
            d_blk, d_off = stream_offset_to_meta_ref(soff, dir_blk_map)
            dino = ino_by_num[d_ino_num]
            if dino.dir_start_block != d_blk or dino.dir_offset != d_off or dino.file_size != fsize:
                dino.dir_start_block = d_blk
                dino.dir_offset = d_off
                dino.file_size = fsize
                changed = True

        inode_refs = new_inode_refs
        if not changed:
            break
    else:
        raise RuntimeError("SquashFS inode/directory table fixed-point did not converge")

    # 6. Neues SquashFS-Image zusammensetzen
    out = bytearray(SB_SIZE)  # Platzhalter für den 119-Byte-Superblock
    out.extend(data_region)

    inode_table_start = len(out)
    out.extend(inode_table_packed)

    directory_table_start = len(out)
    out.extend(dir_table_packed)

    # Fragment-Tabelle (Daten-Offsets der Fragmente blieben unverändert!)
    if reader.frag_entries:
        frag_raw = bytearray()
        for s_blk, f_size in reader.frag_entries:
            frag_raw.extend(struct.pack("<qII", s_blk, f_size, 0))
        frag_meta_base = len(out)
        frag_packed, frag_blk_map = pack_metadata_stream(bytes(frag_raw), dict_size=8192)
        out.extend(frag_packed)
        fragment_table_start = len(out)
        for rel_off, _ in frag_blk_map:
            out.extend(struct.pack("<q", frag_meta_base + rel_off))
    else:
        fragment_table_start = len(out)

    # Export-/Lookup-Tabelle (1..inodes -> (inode_blk_rel << 16) | inode_off)
    if sb["flags"] & 0x80:
        lookup_raw = bytearray()
        for ino_num in range(1, sb["inodes"] + 1):
            blk_rel, in_off = inode_refs[ino_num]
            lookup_raw.extend(struct.pack("<Q", (blk_rel << 16) | in_off))
        lookup_meta_base = len(out)
        lookup_packed, lookup_blk_map = pack_metadata_stream(bytes(lookup_raw), dict_size=8192)
        out.extend(lookup_packed)
        lookup_table_start = len(out)
        for rel_off, _ in lookup_blk_map:
            out.extend(struct.pack("<q", lookup_meta_base + rel_off))
    else:
        lookup_table_start = -1

    # UID-/GID-Tabelle 1:1 übernehmen
    uid_start = len(out)
    uid_bytes = orig_sqfs[sb["uid_start"] : sb["bytes_used"]]
    out.extend(uid_bytes)

    bytes_used = len(out)
    root_blk_new, root_off_new = inode_refs[root_ino_num]

    # Superblock-Felder aktualisieren und an Offset 0 schreiben
    sb["bytes_used"] = bytes_used
    sb["bytes_used_2"] = bytes_used & 0xFFFFFFFF
    sb["root_inode"] = (root_blk_new << 16) | root_off_new
    sb["inode_table_start"] = inode_table_start
    sb["directory_table_start"] = directory_table_start
    sb["fragment_table_start"] = fragment_table_start
    sb["lookup_table_start"] = lookup_table_start
    sb["uid_start"] = uid_start

    struct.pack_into(SB_FMT, out, 0, *(sb[k] for k in SB_FIELDS))
    return bytes(out)
