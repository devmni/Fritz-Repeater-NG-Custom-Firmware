"""Unabhängige Verifikations-Suite für gepatchte FRITZ!WLAN Repeater N/G (68.04.88) Firmware.

Prüfumfang:
1. Äußeres TAR-Archiv: BusyBox-kompatibles USTAR (keine PAX-Header), unveränderte
   Install-Skripte (`./var/install`, `./var/chksum`, ...), entfernte `./var/signature`.
2. `kernel.image`: EVA-Header + Linux-Kernel bit-identisch, Flash-Limit (< 7,8 MB),
   gültiger TI-CRC32-Trailer (POSIX `cksum`).
3. Vollständiges Entpacken des SquashFS 3.0-LZMA & Prüfung aller 1.613 Einträge der
   Export-/Lookup-Tabelle.
4. 100 % Bit- und Metadaten-Identität aller unveränderten Dateien, Symlinks,
   Verzeichnisse und `/dev/*`-Geräteknoten.
5. ELF-Integrität & MIPS32-Instruktionssimulation des gepatchten Kernel-Treibers
   `nlr_audio.ko` über kritische `.bss`-Basisadressen und alle Eingabe-Randwerte.
6. Verifikation aller Feature-Patches: Subversion (`-custom`), UKW-Web-UI + Warnhinweis +
   früher TFFS-Boot-Seed, UKW-Nachtschaltung inkl. Zeitfenster-Unit-Tests, chirurgischer
   WLAN-AP-Schalter + `touchdisplay.config`-XML-Check sowie Energiemonitor (CPU/RAM/Load).
"""

from __future__ import annotations

import argparse
import struct
import tarfile
import xml.etree.ElementTree as ET
from typing import Dict, Set

import sqfs3_lzma as sq

NLR_AUDIO_KO_PATH = "lib/modules/2.6.19.2/kernel/drivers/char/audio/drains/nlr_audio.ko"
MAX_KERNEL_MTD_SIZE = 7_798_784  # kernel_size aus ./var/install


def _sign16(x: int) -> int:
    """Interpretiert einen 16-Bit-Wert als vorzeichenbehaftete Ganzzahl (MIPS-Immediate)."""
    return x - 0x10000 if x & 0x8000 else x


def _simulate_nlr_audio_dynamic(ko: bytes, expected_default: int) -> None:
    """Prüft ELF-Sektionen, Relokationen und simuliert die gepatchte MIPS32-Routine.

    Simuliert den gepatchten Code-Pfad in `nlr_fm_set_freq` (0x0f14..0x0f20 inkl.
    Sprung zur Hilfsfunktion bei 0x1870) über vier kritische `.bss`-Basisadressen
    (inkl. Sign-Extension-Grenzfall 0x7FFC -> 0x8000 bei `R_MIPS_HI16`/`LO16`) und
    sämtliche Randwerte für `/sys/module/nlr_audio/parameters/fm_pwr`.
    """
    assert ko[:4] == b"\x7fELF", "Invalid ELF magic"
    e_shoff, = struct.unpack_from("<I", ko, 32)
    e_shentsize, e_shnum, _ = struct.unpack_from("<HHH", ko, 46)
    assert e_shentsize == 40 and e_shnum == 26

    def shdr(idx: int):
        return struct.unpack_from("<IIIIIIIIII", ko, e_shoff + idx * 40)

    text_sh = shdr(2)       # .text
    rel_text_sh = shdr(3)   # .rel.text
    param_sh = shdr(11)     # __param
    data_sh = shdr(14)      # .data

    text_off, text_sz = text_sh[4], text_sh[5]
    rel_off, rel_sz = rel_text_sh[4], rel_text_sh[5]
    assert text_sz == 0x1890, f"Unexpected .text size: 0x{text_sz:x}"
    assert rel_sz == 0x0CF8 + 16, f"Unexpected .rel.text size: 0x{rel_sz:x}"

    # Modulparameter 2 muss als 0644 unter dem Namen "fm_pwr" freigegeben sein
    perm, = struct.unpack_from("<H", ko, param_sh[4] + 0x28 + 4)
    assert perm == 0o644, f"Expected perm 0644, got 0{perm:03o}"
    pname = ko[data_sh[4] + 0x58 : data_sh[4] + 0x60]
    assert pname == b"fm_pwr\x00\x00", f"Unexpected param name: {pname!r}"

    # Die letzten beiden Relokationen in .rel.text müssen HI16/LO16 auf sym[6] (.bss) sein
    r1_off, r1_info = struct.unpack_from("<II", ko, rel_off + rel_sz - 16)
    r2_off, r2_info = struct.unpack_from("<II", ko, rel_off + rel_sz - 8)
    assert (r1_off, r1_info) == (0x1870, (6 << 8) | 5), f"Bad HI16 reloc: {r1_off:#x} {r1_info:#x}"
    assert (r2_off, r2_info) == (0x1874, (6 << 8) | 6), f"Bad LO16 reloc: {r2_off:#x} {r2_info:#x}"

    # Relokations- und Ausführungs-Simulation über 4 kritische .bss-Adressen
    for bss_base in (0xC0120000, 0xC0127FFC, 0xC012FFF8, 0xC0108000):
        text_img = bytearray(ko[text_off : text_off + text_sz])

        # Exakte Linux-Kernel-Relokation für R_MIPS_HI16 + R_MIPS_LO16 anwenden
        w_hi, = struct.unpack_from("<I", text_img, 0x1870)
        w_lo, = struct.unpack_from("<I", text_img, 0x1874)
        addend = _sign16(w_lo & 0xFFFF)
        v = (bss_base + addend) & 0xFFFFFFFF
        hi_val = ((v + 0x8000) >> 16) & 0xFFFF
        lo_val = v & 0xFFFF
        struct.pack_into("<I", text_img, 0x1870, (w_hi & 0xFFFF0000) | hi_val)
        struct.pack_into("<I", text_img, 0x1874, (w_lo & 0xFFFF0000) | lo_val)

        # Gültige (88..120) und ungültige Werte (Fallback auf expected_default) testen
        for fm_pwr_val, expected_v0 in [
            (0, expected_default),
            (-1 & 0xFFFFFFFF, expected_default),
            (50, expected_default),
            (87, expected_default),
            (88, 88),
            (103, 103),
            (115, 115),
            (120, 120),
            (121, expected_default),
            (9999, expected_default),
        ]:
            regs = [0] * 32
            regs[29] = 0x80100000  # sp
            regs[19] = 0xDEADBEEF  # s3 (callee-saved, darf nicht verändert werden)
            mem_word = {bss_base + 4: fm_pwr_val & 0xFFFFFFFF}
            pc = 0x0F14
            steps = 0
            while pc != 0x0F20:
                assert steps < 32, f"Too many simulation steps at pc=0x{pc:x}"
                steps += 1
                w, = struct.unpack_from("<I", text_img, pc)
                op = (w >> 26) & 0x3F
                rs = (w >> 21) & 0x1F
                rt = (w >> 16) & 0x1F
                fn = w & 0x3F
                simm = _sign16(w & 0xFFFF)

                def exec_alu(word: int) -> None:
                    o = (word >> 26) & 0x3F
                    s = (word >> 21) & 0x1F
                    t = (word >> 16) & 0x1F
                    d = (word >> 11) & 0x1F
                    f = word & 0x3F
                    im = word & 0xFFFF
                    si = _sign16(im)
                    if word == 0:
                        return  # nop
                    if o == 0x09:  # addiu
                        regs[t] = (regs[s] + si) & 0xFFFFFFFF
                    elif o == 0x0B:  # sltiu
                        regs[t] = 1 if (regs[s] & 0xFFFFFFFF) < (si & 0xFFFFFFFF) else 0
                    elif o == 0x0F:  # lui
                        regs[t] = (im << 16) & 0xFFFFFFFF
                    elif o == 0x23:  # lw
                        addr = (regs[s] + si) & 0xFFFFFFFF
                        assert addr in mem_word, f"Unexpected lw from 0x{addr:08x}"
                        regs[t] = mem_word[addr]
                    elif o == 0x00 and f == 0x0A:  # movz
                        if regs[t] == 0:
                            regs[d] = regs[s]
                    else:
                        raise AssertionError(f"Unsupported insn in sim: 0x{word:08x}")
                    regs[0] = 0  # $zero ist konstant 0

                if op == 0x01 and rt == 0x11:  # bal (Branch and Link + Delay Slot)
                    ds_w, = struct.unpack_from("<I", text_img, pc + 4)
                    regs[31] = pc + 8
                    exec_alu(ds_w)
                    pc = pc + 4 + (simm << 2)
                elif op == 0x00 and fn == 0x08:  # jr + Delay Slot
                    target = regs[rs]
                    ds_w, = struct.unpack_from("<I", text_img, pc + 4)
                    exec_alu(ds_w)
                    pc = target
                else:
                    exec_alu(w)
                    pc += 4

            # Nach 0x0f1c müssen v0 (Sendeleistung), a0 (0x31), a1 (sp+0x10), s3 und sp stimmen
            assert regs[2] == expected_v0
            assert regs[4] == 0x31
            assert regs[5] == 0x80100010
            assert regs[19] == 0xDEADBEEF
            assert regs[29] == 0x80100000


def _test_night_window_logic() -> None:
    """Unit-Test für die in rc.S genutzte Nachtschaltungs-Zeitfenster-Berechnung."""
    def parse_hhmm(s: str) -> int:
        h_s, rest = s.split(":", 1)
        m_s = rest.split(":", 1)[0]
        h_s = "".join(c for c in h_s if c.isdigit()).lstrip("0") or "0"
        m_s = "".join(c for c in m_s if c.isdigit()).lstrip("0") or "0"
        return int(h_s) * 60 + int(m_s)

    def in_window(now_s: str, off_s: str, on_s: str) -> bool:
        now_m, off_m, on_m = parse_hhmm(now_s), parse_hhmm(off_s), parse_hhmm(on_s)
        if off_m < on_m:
            return off_m <= now_m < on_m
        if off_m > on_m:
            return now_m >= off_m or now_m < on_m
        return False

    # Mitternachtsübergreifendes Fenster 23:00 -> 07:00 (inkl. 08:09 Oktal-Schutz)
    assert in_window("23:00:00", "23:00", "07:00") is True
    assert in_window("00:00:15", "23:00", "07:00") is True
    assert in_window("06:59:59", "23:00", "07:00") is True
    assert in_window("07:00:00", "23:00", "07:00") is False
    assert in_window("08:09:00", "23:00", "07:00") is False
    assert in_window("22:59:59", "23:00", "07:00") is False
    # Gleicher Tag 01:00 -> 05:30
    assert in_window("00:59:00", "01:00", "05:30") is False
    assert in_window("01:00:00", "01:00", "05:30") is True
    assert in_window("05:29:00", "01:00", "05:30") is True
    assert in_window("05:30:00", "01:00", "05:30") is False
    # Gleiche Zeiten -> nie stummschalten
    assert in_window("12:00:00", "12:00", "12:00") is False


def verify_firmware(
    orig_path: str,
    mod_path: str,
    expected_fm_power: int = 103,
    expected_subversion: str = "-custom",
    static_fm_power: bool = False,
    ukw_night: bool = True,
    wlan_toggle: bool = True,
    sysmon: bool = True,
) -> None:
    """Führt alle strukturellen und inhaltlichen Prüfungen gegen das Original-Image durch."""
    _test_night_window_logic()

    # 1. Äußeres TAR-Archiv (USTAR ohne PAX-Header) prüfen
    orig_tar: Dict[str, bytes] = {}
    with tarfile.open(orig_path, "r") as tf:
        for m in tf.getmembers():
            if m.isfile():
                orig_tar[m.name] = tf.extractfile(m).read()

    mod_tar: Dict[str, bytes] = {}
    with tarfile.open(mod_path, "r") as tf:
        assert not tf.pax_headers, "PAX global headers found (incompatible with BusyBox tar)"
        for m in tf.getmembers():
            assert not m.pax_headers, f"PAX header on member {m.name}"
            if m.isfile():
                mod_tar[m.name] = tf.extractfile(m).read()

    assert "./var/signature" not in mod_tar, "./var/signature should be omitted"
    for name, orig_bytes in orig_tar.items():
        if name in ("./var/signature", "./var/tmp/kernel.image"):
            continue
        assert name in mod_tar, f"Missing tar member {name}"
        assert mod_tar[name] == orig_bytes, f"Tar member {name} unexpectedly changed"
    print("[PASS] Outer USTAR archive integrity & untouched install components")

    # 2. kernel.image: Kernel-Präfix, Flash-Limit und TI-CRC32 prüfen
    orig_kimg = orig_tar["./var/tmp/kernel.image"]
    mod_kimg = mod_tar["./var/tmp/kernel.image"]
    assert len(mod_kimg) < MAX_KERNEL_MTD_SIZE, f"kernel.image too large: {len(mod_kimg)}"

    crc_ok, stored_crc, calc_crc = sq.verify_kernel_image_crc(mod_kimg)
    assert crc_ok, f"TI CRC mismatch: stored=0x{stored_crc:08x} calc=0x{calc_crc:08x}"

    sqfs_off = sq.find_squashfs_offset(orig_kimg)
    assert mod_kimg[:sqfs_off] == orig_kimg[:sqfs_off], "EVA header / Linux kernel bytes modified!"
    print(f"[PASS] kernel.image prefix bit-identical, size={len(mod_kimg):,} B, TI CRC=0x{calc_crc:08X}")

    # 3. SquashFS vollständig entpacken & Export-Lookup-Tabelle prüfen
    r_orig = sq.SquashFS3Reader(orig_kimg[sqfs_off:-8])
    r_mod = sq.SquashFS3Reader(mod_kimg[sqfs_off:-8])

    lu_ok, lu_msg = r_mod.verify_lookup_table()
    assert lu_ok, f"Lookup table verification failed: {lu_msg}"
    print(f"[PASS] SquashFS export lookup table: {lu_msg}")

    t_orig = r_orig.walk_tree()
    t_mod = r_mod.walk_tree()
    assert set(t_orig.keys()) == set(t_mod.keys()), "Filesystem path sets differ!"

    # Erwartete Liste der gepatchten Dateien zusammenstellen
    expected_modified: Set[str] = {NLR_AUDIO_KO_PATH}
    if expected_subversion:
        expected_modified.update({"etc/init.d/rc.conf", "etc/version"})
    if not static_fm_power:
        for oem in ("avm", "1und1"):
            expected_modified.update(
                {
                    f"usr/www/{oem}/html/de/audio/audio.frm",
                    f"usr/www/{oem}/html/de/audio/audio.html",
                    f"usr/www/{oem}/html/de/audio/audio.js",
                }
            )
    if ukw_night:
        for oem in ("avm", "1und1"):
            expected_modified.update(
                {
                    f"usr/www/{oem}/html/de/system/nacht.frm",
                    f"usr/www/{oem}/html/de/system/nacht.html",
                    f"usr/www/{oem}/html/de/system/nacht.js",
                }
            )
    if sysmon:
        expected_modified.add("usr/bin/system_status")
        for oem in ("avm", "1und1"):
            expected_modified.update(
                {
                    f"usr/www/{oem}/html/de/system/energy.html",
                    f"usr/www/{oem}/html/de/system/energy.js",
                }
            )
    if (not static_fm_power) or ukw_night or sysmon:
        expected_modified.add("etc/init.d/rc.S")
    if wlan_toggle:
        expected_modified.update({"etc/init.d/rc.wlan", "etc/init.d/rc.net", "etc/touchdisplay.config"})
        for oem in ("avm", "1und1"):
            expected_modified.update(
                {
                    f"usr/www/{oem}/html/de/wlan/common.frm",
                    f"usr/www/{oem}/html/de/wlan/common.html",
                    f"usr/www/{oem}/html/de/wlan/common.js",
                }
            )

    # Jede nicht gepatchte Datei/Inode muss 100 % bit- und metadaten-identisch sein
    untouched_count = 0
    for p in t_orig:
        i1, d1 = t_orig[p]
        i2, d2 = t_mod[p]
        assert (i1.itype, i1.mode, i1.uid, i1.guid, i1.mtime, i1.inode_number, i1.nlink, i1.symlink_target, i1.rdev) == (
            i2.itype, i2.mode, i2.uid, i2.guid, i2.mtime, i2.inode_number, i2.nlink, i2.symlink_target, i2.rdev
        ), f"Metadata mismatch on {p}"
        if p in expected_modified:
            assert d1 != d2, f"Expected {p} to be modified, but it is unchanged!"
        else:
            assert d1 == d2, f"Unexpected content change on {p}"
            untouched_count += 1
    print(f"[PASS] All {untouched_count} untouched entries (incl. /dev/*, symlinks, modes) 100% bit-identical")

    # 4. Kernel-Treiber nlr_audio.ko prüfen (statisch oder dynamisch inkl. MIPS32-Sim)
    ko_orig = t_orig[NLR_AUDIO_KO_PATH][1]
    ko_mod = t_mod[NLR_AUDIO_KO_PATH][1]
    assert ko_orig is not None and ko_mod is not None
    if static_fm_power:
        diffs = [i for i in range(len(ko_orig)) if ko_orig[i] != ko_mod[i]]
        assert diffs == [0x0F64], f"Expected single byte diff at 0x0f64, got {[hex(x) for x in diffs]}"
        assert ko_mod[0x0F64] == expected_fm_power
        print(f"[PASS] nlr_audio.ko static 1-byte patch verified: 0x0f64 = {expected_fm_power} dBuV")
    else:
        _simulate_nlr_audio_dynamic(ko_mod, expected_fm_power)
        print(
            f"[PASS] nlr_audio.ko dynamic sysfs/ELF patch & MIPS32 simulation verified "
            f"(default={expected_fm_power} dBuV, range=88..120 dBuV, /sys/module/nlr_audio/parameters/fm_pwr)"
        )

    # 5. Reine Unix-Zeilenenden (LF, kein CRLF) in allen geänderten Shell-Skripten sicherstellen
    for sh_path in ("etc/init.d/rc.conf", "etc/version", "etc/init.d/rc.S", "etc/init.d/rc.wlan", "etc/init.d/rc.net", "usr/bin/system_status"):
        if sh_path in expected_modified:
            b = t_mod[sh_path][1]
            assert b is not None and b"\r" not in b, f"CRLF found in {sh_path}!"

    # 6. Subversion-Anzeige prüfen (numerische Version bleibt für Updates erhalten)
    if expected_subversion:
        rcc = t_mod["etc/init.d/rc.conf"][1].decode("latin1")
        ver = t_mod["etc/version"][1].decode("latin1")
        assert f'export CONFIG_SUBVERSION="{expected_subversion}"' in rcc
        assert 'export CONFIG_VERSION="04.88"' in rcc
        assert f'export FIRMWARE_SUBVERSION="{expected_subversion}"' in ver
        assert "export FIRMWARE_VERSION=${CONFIG_VERSION_MAJOR}.04.88" in ver
        print(f"[PASS] Firmware version display verified: 68.04.88{expected_subversion} (numeric /etc/version -v preserved)")

    # 7. UKW-Sendeleistungs-UI, Rechtshinweis & früher TFFS-Boot-Seed
    if not static_fm_power:
        rcs = t_mod["etc/init.d/rc.S"][1].decode("latin1")
        assert "/var/flash/fm_power.cfg" in rcs and "/sys/module/nlr_audio/parameters/fm_pwr" in rcs
        assert f"FM_DEF={expected_fm_power}" in rcs
        assert "_fm_raw=`cat /var/flash/fm_power.cfg" in rcs
        assert rcs.index("_fm_raw=") < rcs.index("/etc/init.d/rc.net"), "Early fm_pwr seed must run before rc.net/ctlmgr!"
        for oem in ("avm", "1und1"):
            afrm = t_mod[f"usr/www/{oem}/html/de/audio/audio.frm"][1].decode("latin1")
            ahtml = t_mod[f"usr/www/{oem}/html/de/audio/audio.html"][1].decode("latin1")
            ajs = t_mod[f"usr/www/{oem}/html/de/audio/audio.js"][1].decode("latin1")
            assert "nlr:settings/fmrds_pty" in afrm
            assert "uiViewFMPower" in ahtml and "rechtliche Konsequenzen" in ahtml
            assert "PostFMPower" in ajs and "g_UkwNight" in ajs
        print("[PASS] UKW Web-UI power selector, legal notice & early/runtime TFFS/sysfs sync verified (avm + 1und1)")

    # 8. UKW-Nachtschaltung prüfen
    if ukw_night:
        rcs = t_mod["etc/init.d/rc.S"][1].decode("latin1")
        assert "parse_hhmm()" in rcs and "night_time_control_off_time" in rcs and "ukw_muted" in rcs
        assert "configd settings/NLR/PlayStatus" in rcs and "configd settings/NLR/PlayControl" in rcs
        assert "ukw_resume_id" in rcs and "ukw_resume_tries" in rcs
        for oem in ("avm", "1und1"):
            nfrm = t_mod[f"usr/www/{oem}/html/de/system/nacht.frm"][1].decode("latin1")
            nhtml = t_mod[f"usr/www/{oem}/html/de/system/nacht.html"][1].decode("latin1")
            njs = t_mod[f"usr/www/{oem}/html/de/system/nacht.js"][1].decode("latin1")
            assert "nlr:settings/fmrds_pty" in nfrm
            assert "uiViewUseNachtUkw" in nhtml
            assert "useWlan || useUkw" in njs and "curPwr | 256" in njs
        print("[PASS] UKW Night Mode UI, bitmask preservation, time-window & Webradio auto-resume verified (avm + 1und1)")

    # 9. Chirurgischer WLAN-AP-Schalter & touchdisplay.config-Persistenz prüfen
    if wlan_toggle:
        rcw = t_mod["etc/init.d/rc.wlan"][1].decode("latin1")
        rcn = t_mod["etc/init.d/rc.net"][1].decode("latin1")
        tdc = t_mod["etc/touchdisplay.config"][1].decode("latin1")
        assert "egrep '(ath|sta)'" in rcw and 'set_led "LED_OFF"' in rcw
        assert "bg_mode\nap_enabled\n" not in rcw, "ap_enabled must be removed from restartvars!"
        assert 'config_var_has_changed "AP_ENABLED"' in rcw and '/sbin/brctl delif lan "${apvap}"' in rcw
        assert "ifconfig sta0" in rcn
        # touchdisplay.config muss gültiges XML sein, darf ap_enabled beim Booten nicht resetten und kein Inconsistenz auslösen
        root_xml = ET.fromstring(tdc)
        fritz_timeout = root_xml.find(".//Init/FritzTimeout/Enter")
        assert fritz_timeout is not None
        boot_set_paths = [el.attrib.get("Path") for el in fritz_timeout.findall("Ctlmgr") if el.attrib.get("Action") == "Set"]
        assert "wlan:settings/ap_enabled" not in boot_set_paths, "touchdisplay Init/FritzTimeout must NOT overwrite ap_enabled!"
        assert "wlan:settings/STA_enabled" in boot_set_paths
        assert 'Display="./Inconsistenz"' not in tdc and 'Display="WLAN/Inconsistenz"' not in tdc, "Inconsistenz trigger must be removed!"
        for oem in ("avm", "1und1"):
            assert "wlan:settings/ap_enabled" in t_mod[f"usr/www/{oem}/html/de/wlan/common.frm"][1].decode("latin1")
            assert "uiView_ApEnabled" in t_mod[f"usr/www/{oem}/html/de/wlan/common.html"][1].decode("latin1")
            assert "uiPost_ApEnabled" in t_mod[f"usr/www/{oem}/html/de/wlan/common.js"][1].decode("latin1")
        print("[PASS] Surgical WLAN AP toggle & touchdisplay.config persistence fix verified (avm + 1und1)")

    # 10. Erweiterter Energiemonitor (CPU, Load Average, RAM — ohne Temperatur)
    if sysmon:
        rcs = t_mod["etc/init.d/rc.S"][1].decode("latin1")
        ss = t_mod["usr/bin/system_status"][1].decode("latin1")
        assert "update_sysmon()" in rcs and "/var/tmp/sysmon.dat" in rcs
        assert "sysmon=1*)" in ss and "/var/tmp/sysmon.dat" in ss
        for oem in ("avm", "1und1"):
            ehtml = t_mod[f"usr/www/{oem}/html/de/system/energy.html"][1].decode("latin1")
            ejs = t_mod[f"usr/www/{oem}/html/de/system/energy.js"][1].decode("latin1")
            assert "cpuloadleft" in ehtml and "ramleft" in ehtml
            assert "systemp" not in ehtml and "Temperatur" not in ehtml
            assert "LoadSysmonStats" in ejs and "../cgi-bin/system_status?sysmon=1" in ejs
            assert "act_temperature" not in ejs and "systemp" not in ejs
            # Sicherstellen, dass kein rohes Non-ASCII im injizierten Latin-1-JS landet
            assert all(ord(c) < 128 for c in ejs[ejs.index("LoadSysmonStats"):]), "Non-ASCII char in injected energy.js!"
        print("[PASS] Extended Energy Monitor (CPU, RAM, Load + system_status CGI; no temp) verified (avm + 1und1)")

    print("\nALL VERIFICATION CHECKS PASSED!")


def main() -> None:
    ap = argparse.ArgumentParser(description="Verifiziert eine gepatchte FRITZ!WLAN Repeater N/G 68.04.88 Firmware")
    ap.add_argument("original", help="Pfad zur originalen AVM-Firmware (.image)")
    ap.add_argument("patched", help="Pfad zur gepatchten Firmware (.image)")
    ap.add_argument("--expected-fm-power", type=int, default=103, help="Erwartete Standard-UKW-Leistung (dBuV, Standard: 103)")
    ap.add_argument("--expected-subversion", default="-custom", help="Erwartetes Versions-Suffix (z. B. =-custom)")
    ap.add_argument("--static-fm-power", action="store_true", help="Prüft minimalen 1-Byte-Static-Patch")
    ap.add_argument("--no-ukw-night", action="store_true", help="UKW-Nachtschaltungs-Check überspringen")
    ap.add_argument("--no-wlan-toggle", action="store_true", help="WLAN-AP-Schalter-Check überspringen")
    ap.add_argument("--no-sysmon", action="store_true", help="Energiemonitor-Check überspringen")
    args = ap.parse_args()

    verify_firmware(
        orig_path=args.original,
        mod_path=args.patched,
        expected_fm_power=args.expected_fm_power,
        expected_subversion=args.expected_subversion,
        static_fm_power=args.static_fm_power,
        ukw_night=not args.no_ukw_night,
        wlan_toggle=not args.no_wlan_toggle,
        sysmon=not args.no_sysmon,
    )


if __name__ == "__main__":
    main()
