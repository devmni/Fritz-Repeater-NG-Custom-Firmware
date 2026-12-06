"""Firmware-Patcher für den AVM FRITZ!WLAN Repeater N/G (Firmware 68.04.88).

Wendet reproduzierbar folgende chirurgische Patches auf das originale
AVM-Firmware-Image (`fritz.wlan_repeater_ng_68.04.88.image`) an — ohne
Cross-Compiler und rein mit der Python-Standardbibliothek:

1. Custom-Versionsanzeige (`68.04.88-custom`) über AVMs offizielle Hooks
   `CONFIG_SUBVERSION` / `FIRMWARE_SUBVERSION`, während `/etc/version -v`
   rein numerisch (`68.04.88`) bleibt (wichtig für künftige Updates/Downgrades).
2. UKW-Sendeleistung (Standard: 103 dBµV = AVM-Original, Si471x `TX_TUNE_POWER`):
   - Dynamischer MIPS32-ELF-Patch in `nlr_audio.ko` mit Sysfs-Parameter
     `/sys/module/nlr_audio/parameters/fm_pwr` (88..120 dBµV).
   - Web-UI-Auswahlfeld unter *Audio -> Audio* inkl. Rechtshinweis.
   - Neustart-Persistenz über Kernel-TFFS-Slot `0xDF` (`/var/flash/fm_power.cfg`)
     mit frühem Pre-`ctlmgr`-Boot-Seed direkt nach `modprobe nlr_audio`.
3. UKW-Nachtschaltung unter *System -> Nachtschaltung*:
   - Optionale zeitgesteuerte Abschaltung des UKW-Senders (Bit 8 in
     `nlr:settings/fmrds_pty` + TFFS `0xDF` + Zeitfenster-Scheduler in `rc.S`).
4. Chirurgischer WLAN-Repeater-AP-Schalter unter *WLAN -> Funknetz*:
   - Schaltet ausschließlich den eigenen Access Point (`ath0` / `hostapd`) ab,
     während die Client-Verbindung zum Router (`sta0` / `wpa_supplicant`)
     für Weboberfläche, Internetradio und UKW unterbrechungsfrei aktiv bleibt.
   - `etc/touchdisplay.config`-Fix sorgt für echte Neustart-Persistenz von
     `ap_enabled = 0`.
5. Erweiterter Energiemonitor unter *System -> Energiemonitor*:
   - Live-Anzeige von CPU-Auslastung (%), Load Average (1/5/15 Min.) und
     RAM-Belegung (Aktiv + Cache/Puffer in MB & %) über `/var/tmp/sysmon.dat`
     und den Nur-Lese-CGI-Pfad `system_status?sysmon=1`.

Verwendung:
    python patch_firmware.py
    python patch_firmware.py --fm-power 115 --subversion=-custom
    python patch_firmware.py --fm-power 115 --static-fm-power
"""

from __future__ import annotations

import argparse
import io
import os
import struct
import tarfile
from typing import Dict

import sqfs3_lzma as sq

DEFAULT_INPUT = "fritz.wlan_repeater_ng_68.04.88.image"
MAX_KERNEL_MTD_SIZE = 7_798_784  # Maximale Flash-Größe (`kernel_size`) laut ./var/install

NLR_AUDIO_KO_PATH = "lib/modules/2.6.19.2/kernel/drivers/char/audio/drains/nlr_audio.ko"


# =============================================================================
# 1. Kernel-Treiber-Patches für den Si471x-UKW-Transmitter (nlr_audio.ko)
# =============================================================================

def _patch_nlr_audio_static(ko: bytes, fm_power: int) -> bytes:
    """Minimaler 1-Byte-Patch in `nlr_fm_set_freq`: `addiu v0, zero, 103` -> `fm_power`.

    Verändert ausschließlich das Immediate-Byte des Si471x-`TX_TUNE_POWER`-Pegels
    an Datei-Offset 0x0f64 (`.text` 0x50 + 0x0f14) ohne Web-UI-Auswahl.
    """
    buf = bytearray(ko)
    patch_off = 0x50 + 0x0F14  # .text Datei-Offset 0x50 + 0x0f14 = 0x0f64
    word, = struct.unpack_from("<I", buf, patch_off)
    cmd_word, = struct.unpack_from("<I", buf, patch_off + 8)
    if word != 0x24020067 or cmd_word != 0x24040031:
        raise RuntimeError(
            f"Unexpected instructions at nlr_audio.ko+0x{patch_off:x}: "
            f"0x{word:08x}, +8: 0x{cmd_word:08x}"
        )
    struct.pack_into("<I", buf, patch_off, 0x24020000 | (fm_power & 0xFF))
    return bytes(buf)


def _patch_nlr_audio_dynamic(ko: bytes, default_fm_power: int) -> bytes:
    """Patcht `nlr_audio.ko` für dynamische Laufzeit-Steuerung über Sysfs (`fm_pwr`).

    Aufbau des chirurgischen MIPS32-ELF-Patches:
    1. Der ursprünglich nur beim Laden genutzte Modulparameter `__param[2]` (`fm_scan`
       in `.bss + 4`, Berechtigung `0000`) wird in `fm_pwr` umbenannt und mit `0644`
       als `/sys/module/nlr_audio/parameters/fm_pwr` im Sysfs freigegeben.
    2. In `nlr_fm_set_freq` (`.text + 0x0f14`, direkt vor Si471x-Kommando `0x31` =
       `TX_TUNE_POWER`) ersetzt ein PC-relatives `bal 0x1870` das feste `103 dBµV`.
    3. Die 7-Instruktionen-Hilfsfunktion am Ende von `.text` (`0x1870`) lädt `fm_pwr`
       über reguläre `R_MIPS_HI16`/`R_MIPS_LO16`-Relokationen auf `.bss + 4`, prüft
       auf den gültigen Bereich `88..120 dBµV` und fällt sonst sicher auf
       `default_fm_power` (Standard: `103 dBµV`) zurück.
    4. Alle bestehenden ELF-Sektions-Offsets bleiben unverändert; nur die erweiterten
       Sektionen `.text`, `.rel.text` und die Section-Header-Tabelle werden angehängt.
    """
    buf = bytearray(ko)

    if buf[:4] != b"\x7fELF" or buf[4] != 1 or buf[5] != 1:
        raise RuntimeError("nlr_audio.ko is not a 32-bit little-endian ELF file")
    e_shoff, = struct.unpack_from("<I", buf, 32)
    e_shentsize, e_shnum, _ = struct.unpack_from("<HHH", buf, 46)
    if e_shentsize != 40 or e_shnum != 26:
        raise RuntimeError(f"Unexpected ELF section table layout: entsize={e_shentsize} shnum={e_shnum}")

    def read_shdr(idx: int):
        return list(struct.unpack_from("<IIIIIIIIII", buf, e_shoff + idx * 40))

    text_sh = read_shdr(2)       # .text
    rel_text_sh = read_shdr(3)   # .rel.text
    param_sh = read_shdr(11)     # __param (kernel_param-Strukturen)
    data_sh = read_shdr(14)      # .data (Parameternamen)
    symtab_sh = read_shdr(24)    # .symtab

    text_off, text_sz = text_sh[4], text_sh[5]
    rel_text_off, rel_text_sz = rel_text_sh[4], rel_text_sh[5]
    param_off = param_sh[4]
    data_off = data_sh[4]
    symtab_off = symtab_sh[4]

    if text_off != 0x50 or text_sz != 0x1870:
        raise RuntimeError(f"Unexpected .text location/size: off=0x{text_off:x} sz=0x{text_sz:x}")

    # Original-Instruktionsfolge an .text+0x0f14 gegen Verwechslung absichern:
    #   0x0f14: addiu v0, zero, 103  (0x24020067)
    #   0x0f18: addiu a1, sp, 0x10   (0x27a50010) -> wird Delay-Slot von bal!
    #   0x0f1c: addiu a0, zero, 0x31 (0x24040031) -> Si471x TX_TUNE_POWER
    #   0x0f20: jalr  s3             (...)
    #   0x0f24: sb    v0, 0x12(sp)   (0xa3a20012) -> Leistungs-Byte im SPI-Puffer
    w_pwr, w_a1, w_cmd, w_jalr, w_sb = struct.unpack_from("<IIIII", buf, text_off + 0x0F14)
    if (w_pwr, w_a1, w_cmd, w_sb) != (0x24020067, 0x27A50010, 0x24040031, 0xA3A20012):
        raise RuntimeError(
            f"Unexpected nlr_fm_set_freq sequence: "
            f"{w_pwr:08x} {w_a1:08x} {w_cmd:08x} {w_jalr:08x} {w_sb:08x}"
        )

    # Symbol 6 in .symtab muss das Sektionssymbol für .bss (shndx=18) sein
    st_name, st_val, _, st_info, _, st_shndx = struct.unpack_from("<IIIBBH", buf, symtab_off + 6 * 16)
    if st_shndx != 18 or st_val != 0 or (st_info & 0xF) != 3:
        raise RuntimeError(f"Unexpected .bss section symbol at sym[6]: shndx={st_shndx} val={st_val}")

    # __param[2] (fm_scan) prüfen
    perm_off = param_off + 0x28 + 4
    orig_perm, = struct.unpack_from("<H", buf, perm_off)
    if orig_perm != 0:
        raise RuntimeError(f"Unexpected __param[2] perm: 0{orig_perm:03o}")
    name_off = data_off + 0x58
    if bytes(buf[name_off : name_off + 8]) != b"fm_scan\x00":
        raise RuntimeError(f"Unexpected param name at .data+0x58: {bytes(buf[name_off:name_off+8])!r}")

    # Schritt 1: __param[2] mit Modus 0644 freigeben und "fm_scan" -> "fm_pwr" umbenennen
    struct.pack_into("<H", buf, perm_off, 0o644)
    buf[name_off : name_off + 8] = b"fm_pwr\x00\x00"

    # Schritt 2: Erweiterte .text-Sektion (0x1870 + 0x20 = 0x1890 Bytes) erstellen
    new_text = bytearray(buf[text_off : text_off + text_sz])
    helper_off = text_sz  # 0x1870
    bal_imm = (helper_off - (0x0F14 + 4)) >> 2
    assert 0 <= bal_imm <= 0x7FFF
    bal_insn = (0x01 << 26) | (0x00 << 21) | (0x11 << 16) | bal_imm  # bal 0x1870
    assert bal_insn == 0x04110256
    struct.pack_into("<I", new_text, 0x0F14, bal_insn)

    # Hilfsfunktion bei .text+0x1870: liest fm_pwr (.bss+4), prüft 88 <= v0 <= 120
    helper_words = [
        0x3C020000,                              # lui   v0, %hi(.bss)       [R_MIPS_HI16 sym=6]
        0x8C420004,                              # lw    v0, 4(v0)           [R_MIPS_LO16 sym=6]
        0x2443FFA8,                              # addiu v1, v0, -88         (v1 = v0 - 88)
        0x2C630021,                              # sltiu v1, v1, 33          (88..120 -> 1, sonst 0)
        0x24010000 | (default_fm_power & 0xFF),  # addiu at, zero, default   (z. B. 115)
        0x03E00008,                              # jr    ra                  (Rücksprung nach 0x0f1c)
        0x0023100A,                              # movz  v0, at, v1          (Delay-Slot: !gültig -> default)
        0x00000000,                              # nop                       (16-Byte-Alignment)
    ]
    for w in helper_words:
        new_text.extend(struct.pack("<I", w))

    # Schritt 3: .rel.text um das HI16/LO16-Relokationspaar für .bss+4 ergänzen
    new_rel_text = bytearray(buf[rel_text_off : rel_text_off + rel_text_sz])
    new_rel_text.extend(struct.pack("<II", helper_off, (6 << 8) | 5))      # R_MIPS_HI16 (Typ 5)
    new_rel_text.extend(struct.pack("<II", helper_off + 4, (6 << 8) | 6))  # R_MIPS_LO16 (Typ 6)

    # Schritt 4: Neue .text, .rel.text und Section-Header-Tabelle sauber ausgerichtet anhängen
    def pad_to(align: int) -> None:
        rem = len(buf) % align
        if rem:
            buf.extend(b"\x00" * (align - rem))

    pad_to(16)
    new_text_off = len(buf)
    buf.extend(new_text)

    pad_to(4)
    new_rel_text_off = len(buf)
    buf.extend(new_rel_text)

    pad_to(4)
    new_shoff = len(buf)
    shdrs = bytearray(buf[e_shoff : e_shoff + e_shnum * 40])

    text_sh[4] = new_text_off
    text_sh[5] = len(new_text)
    struct.pack_into("<IIIIIIIIII", shdrs, 2 * 40, *text_sh)

    rel_text_sh[4] = new_rel_text_off
    rel_text_sh[5] = len(new_rel_text)
    struct.pack_into("<IIIIIIIIII", shdrs, 3 * 40, *rel_text_sh)

    buf.extend(shdrs)
    struct.pack_into("<I", buf, 32, new_shoff)  # e_shoff im ELF-Header aktualisieren
    return bytes(buf)


# =============================================================================
# 2. Hilfsfunktion & Versions-Tagging (68.04.88-custom)
# =============================================================================

def _replace_once(text: str, old: str, new: str, label: str) -> str:
    """Ersetzt einen Anker exakt einmal; bricht bei Abweichungen sofort ab."""
    count = text.count(old)
    if count != 1:
        raise RuntimeError(f"Expected 1 occurrence for {label}, found {count}")
    return text.replace(old, new, 1)


def _patch_rc_conf_subversion(raw: bytes, subversion: str) -> bytes:
    """Setzt CONFIG_SUBVERSION in /etc/init.d/rc.conf (AVMs offizieller Custom-Hook)."""
    txt = raw.decode("latin1")
    txt = _replace_once(
        txt,
        'export CONFIG_SUBVERSION=""',
        f'export CONFIG_SUBVERSION="{subversion}"',
        "rc.conf CONFIG_SUBVERSION",
    )
    return txt.encode("latin1")


def _patch_etc_version_subversion(raw: bytes, subversion: str) -> bytes:
    """Setzt FIRMWARE_SUBVERSION in /etc/version (`/etc/version -v` bleibt rein numerisch)."""
    txt = raw.decode("latin1")
    txt = _replace_once(
        txt,
        "export FIRMWARE_SUBVERSION=\n",
        f'export FIRMWARE_SUBVERSION="{subversion}"\n',
        "etc/version FIRMWARE_SUBVERSION",
    )
    return txt.encode("latin1")


# =============================================================================
# 3. Chirurgischer WLAN-Repeater-AP-Schalter (rc.wlan, rc.net, touchdisplay.config)
# =============================================================================

def _patch_rc_wlan(raw: bytes) -> bytes:
    """Patcht /etc/init.d/rc.wlan für isoliertes Abschalten von ath0/hostapd ohne STA-Abbruch.

    Im Original-Skript stand `ap_enabled` in `restartvars`, sodass ein Umschalten
    `restart_all_vaps()` inkl. `rmmod ath_pci` auslöste und dadurch auch die
    Client-Verbindung (`sta0` / `wpa_supplicant` / `rextd`) abriss.
    """
    txt = raw.decode("latin1")

    # 1. Beim Kaltstart mit STA_ENABLED=yes und AP_ENABLED=0 Radio-Defaults direkt auf sta0 setzen
    old_start_ap_else = (
        'else\n'
        'logger "AP 1 disabled. Wont make ap-vap 1."\n'
        'dyncfg_write "ap0" "interface" ""\n'
        'fi'
    )
    new_start_ap_else = (
        'else\n'
        'logger "AP 1 disabled. Wont make ap-vap 1."\n'
        'dyncfg_write "ap0" "interface" ""\n'
        'if [ "${STA_ENABLED}" = "yes" -a "${stavapnr}" != "" -a "${stavapnr}" != "255" ]; then\n'
        'system iwpriv "${stavapname}${stavapnr}" ps_enable 0\n'
        'hw_config_txpower "${stavapname}${stavapnr}"\n'
        'sysfs "dev/ath/hal/forceBiasAuto" 1\n'
        'fi\n'
        'fi'
    )
    txt = _replace_once(txt, old_start_ap_else, new_start_ap_else, "rc.wlan start_all_vaps STA-only radio init")

    # 2. `ap_enabled` aus `restartvars` entfernen -> kein Voll-Restart / kein rmmod beim Umschalten
    old_restartvars = (
        'bg_mode\n'
        'ap_enabled\n'
        'ap_enabled_scnd\n'
    )
    new_restartvars = (
        'bg_mode\n'
        'ap_enabled_scnd\n'
    )
    txt = _replace_once(txt, old_restartvars, new_restartvars, "rc.wlan remove ap_enabled from restartvars")

    # 3. `hw_set_acl` absichern, falls bei deaktiviertem AP kein `apvap` existiert
    old_acl = (
        'if [ $(config_var_has_changed "MAC_ACCESSLIST") ]; then\n'
        'logger "MAC access control list changed to ${MAC_ACCESSLIST}"\n'
        'hw_set_acl "${apvap}" "${MAC_ACCESSLIST}" "$(config_var_get_old_value "MAC_ACCESSLIST")"\n'
        'fi'
    )
    new_acl = (
        'if [ $(config_var_has_changed "MAC_ACCESSLIST") ] && [ -n "${apvap}" ]; then\n'
        'logger "MAC access control list changed to ${MAC_ACCESSLIST}"\n'
        'hw_set_acl "${apvap}" "${MAC_ACCESSLIST}" "$(config_var_get_old_value "MAC_ACCESSLIST")"\n'
        'fi'
    )
    txt = _replace_once(txt, old_acl, new_acl, "rc.wlan guard hw_set_acl")

    # 4. Chirurgischer AP-Toggle in `reconfig_all_vaps()`: bearbeitet ausschließlich ath0 + hostapd
    old_reconfig_hdr = '## ===== Check variables that support reconfig'
    new_reconfig_hdr = (
        '## ===== Surgical AP-only toggle (keeps STA link and modules untouched)\n'
        'if [ $(config_var_has_changed "AP_ENABLED") ]; then\n'
        'logger "AP_ENABLED changed to ${AP_ENABLED} (AP VAP only, keeping STA alive)"\n'
        'local hpids=$(pidof hostapd)\n'
        'if [ "${hpids}" ]; then\n'
        'kill ${hpids} >/dev/null 2>&1\n'
        'sleep 1\n'
        'kill -KILL ${hpids} >/dev/null 2>&1\n'
        'fi\n'
        'if [ "${AP_ENABLED}" = "1" ]; then\n'
        'local apchip="${CHIP_VERSION_WIFI0}"\n'
        '[ "${CHIP_VERSION_WIFI1}" != "unknown" ] && apchip="${CHIP_VERSION_WIFI1}"\n'
        'if [ -z "${apvap}" ]; then\n'
        'make_apvap "ath" "${apdev}" "${apchip}" "${BG_MODE}" "${CHANNEL}"\n'
        'local new_apnr=$?\n'
        'if [ "${new_apnr}" != "255" ]; then\n'
        'apvap="ath${new_apnr}"\n'
        'dyncfg_write "ap0" "interface" "${apvap}"\n'
        'fi\n'
        'fi\n'
        'if [ -n "${apvap}" ]; then\n'
        'start_apvap "${apvap}" "${apdev}" "${ENCRYPTION}" "${SSID}" "${HIDDEN_SSID}"\n'
        'system /sbin/brctl addif lan "${apvap}"\n'
        'fi\n'
        'else\n'
        'if [ -n "${apvap}" ]; then\n'
        'system /sbin/brctl delif lan "${apvap}"\n'
        'system ifconfig "${apvap}" down\n'
        'system wlanconfig "${apvap}" destroy\n'
        'apvap=""\n'
        'fi\n'
        'dyncfg_write "ap0" "interface" ""\n'
        'fi\n'
        'fi\n'
        '## ===== Check variables that support reconfig'
    )
    txt = _replace_once(txt, old_reconfig_hdr, new_reconfig_hdr, "rc.wlan surgical AP_ENABLED toggle")

    # 5. WLAN-LED beim Deaktivieren des AP sauber ausschalten statt im Blinkzustand zu bleiben
    old_led = (
        'if [ "${AP_ENABLED}" = "1" -o "${AP_ENABLED_SCND}" = "1" ]; then\n'
        'set_led "LED_ON"\n'
        'led_control "wlan_on"\n'
        'fi\n'
        '}\n'
        'start_wlan ()'
    )
    new_led = (
        'if [ "${AP_ENABLED}" = "1" -o "${AP_ENABLED_SCND}" = "1" ]; then\n'
        'set_led "LED_ON"\n'
        'led_control "wlan_on"\n'
        'else\n'
        'set_led "LED_OFF"\n'
        'led_control "wlan_off"\n'
        'fi\n'
        '}\n'
        'start_wlan ()'
    )
    txt = _replace_once(txt, old_led, new_led, "rc.wlan reconfig_wlan LED_OFF")

    # 6. `start_wlan()` erkennt neben `ath*` auch `sta*` als bereits aktives WLAN-Interface
    old_chk = 'if cat /proc/net/dev | grep ath > /dev/null; then'
    new_chk = "if cat /proc/net/dev | egrep '(ath|sta)' > /dev/null; then"
    txt = _replace_once(txt, old_chk, new_chk, "rc.wlan start_wlan sta check")
    return txt.encode("latin1")


def _patch_rc_net(raw: bytes) -> bytes:
    """Ergänzt `wlanstart()` in /etc/init.d/rc.net um die Prüfung auf `sta0`."""
    txt = raw.decode("latin1")
    old_chk = 'if ! ifconfig ath0 2>/dev/null | fgrep UP >/dev/null ; then'
    new_chk = (
        'if ! ifconfig ath0 2>/dev/null | fgrep UP >/dev/null '
        '&& ! ifconfig sta0 2>/dev/null | fgrep UP >/dev/null ; then'
    )
    txt = _replace_once(txt, old_chk, new_chk, "rc.net wlanstart sta0 check")
    return txt.encode("latin1")


def _patch_touchdisplay_config(raw: bytes) -> bytes:
    """Passt /etc/touchdisplay.config an, damit `ap_enabled=0` Neustarts überlebt.

    Ohne diesen Patch:
    - überschrieb `<Init><FritzTimeout>` bei jedem Boot `ap_enabled` hart mit `1`,
    - werteten `WLAN/IsOff`, `WLAN/Scan` und `MainMenu` die Kombination
      `ap_enabled=0` + `STA_enabled=1` als `Inconsistenz` und schalteten `STA_enabled` ab.
    """
    txt = raw.decode("latin1")

    # 1. WLAN-Menüsymbol spiegelt `STA_enabled` (Client-Verbindung) wider
    txt = _replace_once(
        txt,
        '<WLAN Path="wlan:settings/ap_enabled" Mask="1" >',
        '<WLAN Path="wlan:settings/STA_enabled" Mask="1" >',
        "touchdisplay MappingList WLAN",
    )

    # 2. Beim Booten in Init/FritzTimeout `ap_enabled` NICHT auf 1 zurücksetzen
    txt = _replace_once(
        txt,
        '            <Ctlmgr Action="Set" Path="_:timer/StatusInitial" Value="60" />\n'
        '            <Ctlmgr Action="Set" Path="wlan:settings/STA_enabled" Value="1" />\n'
        '            <Ctlmgr Action="Set" Path="wlan:settings/ap_enabled" Value="1" />\n',
        '            <Ctlmgr Action="Set" Path="_:timer/StatusInitial" Value="60" />\n'
        '            <Ctlmgr Action="Set" Path="wlan:settings/STA_enabled" Value="1" />\n',
        "touchdisplay Init/FritzTimeout preserve ap_enabled",
    )

    # 3. WLAN/IsOff & Unterzustände prüfen `STA_enabled` statt `ap_enabled` (kein Inconsistenz-Sprung)
    txt = _replace_once(
        txt,
        '            <Ctlmgr Path="wlan:settings/ap_enabled" Value="1" Display="./Scan" />\n'
        '            <Ctlmgr Path="wlan:settings/STA_enabled" Value="1" Display="./Inconsistenz" />\n',
        '            <Ctlmgr Path="wlan:settings/STA_enabled" Value="1" Display="./Scan" />\n',
        "touchdisplay WLAN/IsOff Enter",
    )
    old_isoff_ev = '<Ctlmgr Path="wlan:settings/ap_enabled" Value="1" Display="MainMenu" />'
    if txt.count(old_isoff_ev) != 4:
        raise RuntimeError(f"Expected 4 occurrences of IsOff ap_enabled event, found {txt.count(old_isoff_ev)}")
    txt = txt.replace(old_isoff_ev, '<Ctlmgr Path="wlan:settings/STA_enabled" Value="1" Display="MainMenu" />')

    # 4. WLAN/Scan & Sleeping/Nothing prüfen `STA_enabled` statt `ap_enabled`
    txt = _replace_once(
        txt,
        '            <Ctlmgr Path="wlan:settings/ap_enabled" Value="0" Display="MainMenu" />\n'
        '            <Ctlmgr Path="wlan:settings/STA_enabled" Value="0" Display="./Inconsistenz" />\n',
        '            <Ctlmgr Path="wlan:settings/STA_enabled" Value="0" Display="MainMenu" />\n',
        "touchdisplay WLAN/Scan Enter",
    )
    old_zero_main = '<Ctlmgr Path="wlan:settings/ap_enabled" Value="0" Display="MainMenu" />'
    if txt.count(old_zero_main) != 2:
        raise RuntimeError(f"Expected 2 occurrences of Scan/Sleeping ap_enabled=0 event, found {txt.count(old_zero_main)}")
    txt = txt.replace(old_zero_main, '<Ctlmgr Path="wlan:settings/STA_enabled" Value="0" Display="MainMenu" />')

    # 5. MainMenu zeigt volles Menü (UKW/Audio/Status), solange `STA_enabled=1` ist
    txt = _replace_once(
        txt,
        '          <Ctlmgr Path="wlan:settings/ap_enabled" Value="0" Display="Menu/WlanOff" />\n'
        '          <Ctlmgr Path="wlan:settings/STA_enabled" Value="0" Display="WLAN/Inconsistenz" />\n',
        '          <Ctlmgr Path="wlan:settings/STA_enabled" Value="0" Display="Menu/WlanOff" />\n',
        "touchdisplay MainMenu Enter",
    )

    # 6. Touch-Schalter WLAN verzweigt nach `STA_enabled` (Einschalten aktiviert weiterhin beide als Hardware-Notfallpfad)
    txt = _replace_once(
        txt,
        '<Ctlmgr Path="wlan:settings/ap_enabled" Value="1" Display="./SwitchOff" />',
        '<Ctlmgr Path="wlan:settings/STA_enabled" Value="1" Display="./SwitchOff" />',
        "touchdisplay MenuItem/WLAN/Switch",
    )

    return txt.encode("latin1")


# =============================================================================
# 4. Hintergrunddienst in /etc/init.d/rc.S & CGI-Endpunkt /usr/bin/system_status
# =============================================================================

def _patch_rc_s_daemon(
    raw: bytes,
    default_fm_power: int,
    dynamic_fm_ui: bool,
    ukw_night: bool,
    sysmon: bool,
) -> bytes:
    """Ergänzt /etc/init.d/rc.S um Pre-`ctlmgr`-Seed und POSIX-`ash`-Hintergrunddienst.

    Wichtig: Auf dem Repeater fehlen `awk`, `expr` und `cut` in BusyBox — sämtliche
    Berechnungen nutzen deshalb reines POSIX-`ash` (`read`, `$((...))`, `tr`, `case`).

    Aufgaben des Dienstes:
    - Früher Boot-Seed direkt nach `modprobe nlr_audio`: legt `/var/flash/fm_power.cfg`
      (TFFS-Slot `0xDF`) an und schreibt die gespeicherte Sendeleistung sofort ins Sysfs,
      noch bevor `ctlmgr` den Si471x-Chip erstmals tunt.
    - Laufzeit-Sync (alle 3 Sek.): erkennt Änderungen an `nlr:settings/fmrds_pty` aus der
      Web-UI (Bits 0..7 = Leistung, Bit 8 = UKW-Nachtschaltung), speichert dauerhaft in
      TFFS `0xDF`, aktualisiert `fm_pwr` und triggert bei aktivem UKW-Sender ein kurzes
      Re-Tuning (`±50 kHz` -> Originalfrequenz).
    - UKW-Nachtschaltung (alle ~15 Sek.): vergleicht `box:status/localtime` mit den
      Nachtschaltungszeiten (inkl. Mitternachtsübergang & Oktal-Schutz für `08`/`09`),
      merkt sich beim Abschalten einen laufenden Internetradio-Stream (`PlayStatus`)
      und startet ihn beim Wiedereinschalten (`PlayControl`, inkl. Retry-Fenster) neu.
    - System-Telemetrie (alle 3 Sek.): berechnet CPU-Delta, Load Average & RAM-Werte
      und schreibt sie atomar nach `/var/tmp/sysmon.dat`.
    """
    txt = raw.decode("latin1")

    # Früher Pre-ctlmgr-Seed direkt nach `modprobe nlr_audio` (Sysfs ist hier bereits gemountet)
    if dynamic_fm_ui or ukw_night:
        early_anchor = "modprobe ${nlr_audio} ${nlr_audio_params}\n"
        early_insert = (
            "modprobe ${nlr_audio} ${nlr_audio_params}\n"
            "mknod /var/flash/fm_power.cfg c $tffs_major $((0xDF)) 2>/dev/null\n"
            '_fm_raw=`cat /var/flash/fm_power.cfg 2>/dev/null | tr -cd \'0-9\'`\n'
            'case "$_fm_raw" in\n'
            "[0-9]*)\n"
            "_fm_p=$((_fm_raw & 255))\n"
            '[ "$_fm_p" -ge 88 ] && [ "$_fm_p" -le 120 ] && [ -w /sys/module/nlr_audio/parameters/fm_pwr ] && echo "$_fm_p" > /sys/module/nlr_audio/parameters/fm_pwr\n'
            ";;\n"
            "esac\n"
        )
        txt = _replace_once(txt, early_anchor, early_insert, "rc.S early fm_pwr boot seed")

    lines = [
        "#########################################################################",
        "## Custom Background Helper: UKW Power/Nachtschaltung & Sysmon",
        "#########################################################################",
    ]
    if dynamic_fm_ui or ukw_night:
        lines.append("mknod /var/flash/fm_power.cfg c $tffs_major $((0xDF)) 2>/dev/null")

    lines.append("(")
    if dynamic_fm_ui or ukw_night:
        lines.extend([
            f"FM_DEF={default_fm_power}",
            "FM_SYS=/sys/module/nlr_audio/parameters/fm_pwr",
            "FM_CFG=/var/flash/fm_power.cfg",
            "fm_retune() {",
            "st=`ctlmgr_ctl r nlr settings/fmstatus 2>/dev/null | tr -cd '0-9'`",
            "fr=`ctlmgr_ctl r nlr settings/fmfreq 2>/dev/null | tr -cd '0-9'`",
            'if [ -n "$st" ] && [ $((st & 1)) -eq 1 ] && [ -n "$fr" ] && [ "$fr" -ge 8750 ] && [ "$fr" -le 10800 ]; then',
            'if [ "$fr" -lt 10800 ]; then tfr=$((fr + 5)); else tfr=$((fr - 5)); fi',
            'ctlmgr_ctl w nlr settings/fmfreq "$tfr" >/dev/null 2>&1',
            'ctlmgr_ctl w nlr settings/fmfreq "$fr" >/dev/null 2>&1',
            "fi",
            "}",
        ])
    if ukw_night:
        lines.extend([
            "parse_hhmm() {",
            '_h="${1%%:*}"; _r="${1#*:}"; _m="${_r%%:*}"',
            "_h=`echo \"$_h\" | tr -cd '0-9'`; _m=`echo \"$_m\" | tr -cd '0-9'`",
            '[ -z "$_h" ] || [ -z "$_m" ] && { echo ""; return; }',
            '_h="${_h#0}"; [ -z "$_h" ] && _h=0',
            '_m="${_m#0}"; [ -z "$_m" ] && _m=0',
            'echo $((_h * 60 + _m))',
            "}",
        ])
    if sysmon:
        lines.extend([
            "ptot=0; pidle=0",
            "update_sysmon() {",
            "read _ u n s id io iq si _ < /proc/stat",
            "ctot=$((u + n + s + id + io + iq + si))",
            "cidle=$((id + io))",
            "cpu_pct=0",
            'if [ "$ptot" -gt 0 ]; then',
            "dt=$((ctot - ptot)); di=$((cidle - pidle))",
            '[ "$dt" -gt 0 ] && cpu_pct=$(((dt - di) * 100 / dt))',
            '[ "$cpu_pct" -lt 0 ] && cpu_pct=0',
            '[ "$cpu_pct" -gt 100 ] && cpu_pct=100',
            "fi",
            "ptot=$ctot; pidle=$cidle",
            "mt=0; mf=0; mb=0; mc=0",
            "while read k v _; do",
            'case "$k" in',
            "MemTotal:) mt=$v ;;",
            "MemFree:) mf=$v ;;",
            "Buffers:) mb=$v ;;",
            "Cached:) mc=$v ;;",
            "esac",
            "done < /proc/meminfo",
            "read l1 l5 l15 _ < /proc/loadavg",
            "cat > /var/tmp/sysmon.dat.tmp <<EOF",
            "cpu_pct=$cpu_pct",
            "load1=$l1",
            "load5=$l5",
            "load15=$l15",
            "mem_total=$mt",
            "mem_free=$mf",
            "mem_buffers=$mb",
            "mem_cached=$mc",
            "EOF",
            "mv /var/tmp/sysmon.dat.tmp /var/tmp/sysmon.dat 2>/dev/null",
            "}",
            "update_sysmon",
        ])

    if dynamic_fm_ui or ukw_night:
        lines.extend([
            "raw=`cat \"$FM_CFG\" 2>/dev/null | tr -cd '0-9'`",
            'case "$raw" in',
            "[0-9]*) ;;",
            '*) raw="" ;;',
            "esac",
            'if [ -z "$raw" ]; then raw=$FM_DEF; fi',
            "pwr=$((raw & 255))",
            "unight=$((raw & 256))",
            'if [ "$pwr" -lt 88 ] || [ "$pwr" -gt 120 ]; then pwr=$FM_DEF; fi',
            "full=$((pwr | unight))",
            "need_retune=0",
            'if [ -w "$FM_SYS" ]; then',
            'cur_sys=`cat "$FM_SYS" 2>/dev/null | tr -cd \'0-9\'`',
            'if [ "$cur_sys" != "$pwr" ]; then',
            'echo "$pwr" > "$FM_SYS"',
            "need_retune=1",
            "fi",
            "fi",
            "i=0",
            "while [ $i -lt 30 ]; do",
            "st=`ctlmgr_ctl r nlr settings/fmstatus 2>/dev/null | tr -cd '0-9'`",
            '[ -n "$st" ] && break',
            "sleep 1",
            "i=$((i + 1))",
            "done",
            'ctlmgr_ctl w nlr settings/fmrds_pty "$full" >/dev/null 2>&1',
            'if [ "$need_retune" -eq 1 ] && [ "$pwr" -ne "$FM_DEF" ]; then fm_retune; fi',
            'last_full="$full"',
            'last_pwr="$pwr"',
            "ukw_muted=0",
            "ukw_resume_id=0",
            "ukw_resume_tries=0",
            "tick=0",
        ])

    lines.extend([
        "while true; do",
        "sleep 3",
        "[ -f /var/tmp/firmware_update_started ] && exit 0",
    ])
    if sysmon:
        lines.append("update_sysmon")

    if dynamic_fm_ui or ukw_night:
        lines.extend([
            "cur=`ctlmgr_ctl r nlr settings/fmrds_pty 2>/dev/null | tr -cd '0-9'`",
            'case "$cur" in',
            "[0-9]*)",
            'if [ "$cur" != "$last_full" ]; then',
            "cpwr=$((cur & 255))",
            "cnight=$((cur & 256))",
            'if [ "$cpwr" -ge 88 ] && [ "$cpwr" -le 120 ]; then',
            'cfull=$((cpwr | cnight))',
            'echo "$cfull" > "$FM_CFG" 2>/dev/null',
            'last_full="$cfull"',
            'unight="$cnight"',
            'if [ "$cpwr" != "$last_pwr" ]; then',
            '[ -w "$FM_SYS" ] && echo "$cpwr" > "$FM_SYS"',
            'last_pwr="$cpwr"',
            "fm_retune",
            "fi",
            "fi",
            "fi",
            ";;",
            "esac",
        ])

    if ukw_night:
        lines.extend([
            "tick=$((tick + 1))",
            'if [ "$tick" -ge 5 ]; then',
            "tick=0",
            "want_mute=0",
            'if [ "$unight" -eq 256 ]; then',
            "nen=`ctlmgr_ctl r box settings/night_time_control_enabled 2>/dev/null | tr -cd '0-9'`",
            'if [ "$nen" = "1" ]; then',
            "lt=`ctlmgr_ctl r box status/localtime 2>/dev/null`",
            "ot=`ctlmgr_ctl r box settings/night_time_control_off_time 2>/dev/null`",
            "nt=`ctlmgr_ctl r box settings/night_time_control_on_time 2>/dev/null`",
            'if [ -n "$lt" ] && [ -n "$ot" ] && [ -n "$nt" ]; then',
            'now_m=`parse_hhmm "${lt%% *}"`',
            'off_m=`parse_hhmm "$ot"`',
            'on_m=`parse_hhmm "$nt"`',
            'if [ -n "$now_m" ] && [ -n "$off_m" ] && [ -n "$on_m" ]; then',
            'if [ "$off_m" -lt "$on_m" ]; then',
            '[ "$now_m" -ge "$off_m" ] && [ "$now_m" -lt "$on_m" ] && want_mute=1',
            'elif [ "$off_m" -gt "$on_m" ]; then',
            'if [ "$now_m" -ge "$off_m" ] || [ "$now_m" -lt "$on_m" ]; then want_mute=1; fi',
            "fi",
            "fi",
            "fi",
            "fi",
            "fi",
            'if [ "$want_mute" -eq 1 ]; then',
            "ukw_resume_tries=0",
            'if [ "$ukw_muted" -eq 0 ]; then',
            "st=`ctlmgr_ctl r nlr settings/fmstatus 2>/dev/null | tr -cd '0-9'`",
            'if [ -n "$st" ] && [ $((st & 1)) -eq 1 ]; then',
            "cps=`ctlmgr_ctl r configd settings/NLR/PlayStatus 2>/dev/null | tr -cd '0-9'`",
            'case "$cps" in',
            '[1-9]*) ukw_resume_id="$cps" ;;',
            "*) ukw_resume_id=0 ;;",
            "esac",
            'ctlmgr_ctl w nlr settings/fmstatus $((st & 2)) >/dev/null 2>&1',
            "ukw_muted=1",
            "fi",
            "fi",
            "else",
            'if [ "$ukw_muted" -eq 1 ]; then',
            "st=`ctlmgr_ctl r nlr settings/fmstatus 2>/dev/null | tr -cd '0-9'`",
            '[ -n "$st" ] && ctlmgr_ctl w nlr settings/fmstatus $((st | 1)) >/dev/null 2>&1',
            "ukw_muted=0",
            'if [ "$ukw_resume_id" -gt 0 ]; then',
            "sleep 2",
            'ctlmgr_ctl w configd settings/NLR/PlayControl "$ukw_resume_id" >/dev/null 2>&1',
            "ukw_resume_tries=6",
            "fi",
            'elif [ "$ukw_resume_tries" -gt 0 ] && [ "$ukw_resume_id" -gt 0 ]; then',
            "cps=`ctlmgr_ctl r configd settings/NLR/PlayStatus 2>/dev/null | tr -cd '0-9'`",
            'case "$cps" in',
            "[1-9]*)",
            "ukw_resume_tries=0",
            "ukw_resume_id=0",
            ";;",
            "*)",
            'ctlmgr_ctl w configd settings/NLR/PlayControl "$ukw_resume_id" >/dev/null 2>&1',
            "ukw_resume_tries=$((ukw_resume_tries - 1))",
            '[ "$ukw_resume_tries" -eq 0 ] && ukw_resume_id=0',
            ";;",
            "esac",
            "fi",
            "fi",
            "fi",
        ])

    lines.extend([
        "done",
        ") </dev/null >/dev/null 2>&1 &",
        "exit 0",
    ])
    block = "\n".join(lines)

    if not txt.rstrip("\n").endswith("exit 0"):
        raise RuntimeError("rc.S does not end with 'exit 0'")
    idx = txt.rfind("exit 0")
    txt = txt[:idx] + block + txt[idx + len("exit 0") :]
    return txt.encode("latin1")


def _patch_system_status_cgi(raw: bytes) -> bytes:
    """Ergänzt /usr/bin/system_status um den Nur-Lese-Telemetrie-Pfad `?sysmon=1`."""
    txt = raw.decode("latin1")
    anchor = "#! /bin/sh\n"
    insert = (
        "#! /bin/sh\n"
        'case "$QUERY_STRING" in\n'
        "sysmon=1*)\n"
        'echo -e "Content-type: text/plain; charset=utf-8\\nCache-Control: no-cache\\n"\n'
        '[ -r /var/tmp/sysmon.dat ] && cat /var/tmp/sysmon.dat\n'
        "exit 0\n"
        ";;\n"
        "esac\n"
    )
    txt = _replace_once(txt, anchor, insert, "system_status sysmon CGI mode")
    return txt.encode("latin1")


# =============================================================================
# 5. Web-UI-Patches (AVM & 1&1 OEM-Verzeichnisse)
# =============================================================================

def _patch_wlan_common_frm(raw: bytes) -> bytes:
    """Bindet `wlan:settings/ap_enabled` an das Formular unter WLAN -> Funknetz."""
    txt = raw.decode("latin1")
    addition = '<input type="hidden" name="wlan:settings/ap_enabled" value="<? query wlan:settings/ap_enabled ?>" id="uiPost_ApEnabled">\n'
    if "wlan:settings/ap_enabled" in txt:
        raise RuntimeError("common.frm already references ap_enabled")
    return (addition + txt).encode("latin1")


def _patch_wlan_common_html(raw: bytes) -> bytes:
    """Fügt die Checkbox zum Deaktivieren der WLAN-Repeater-AP-Funktion ein."""
    txt = raw.decode("latin1")
    anchor = '<p class="mb5fett">{?de.wlan.common.html:15Funknetz?}</p>\n<div class="ml25">'
    insert = (
        '<p class="mb5fett">{?de.wlan.common.html:15Funknetz?}</p>\n'
        '<div class="ml25">\n'
        '<p class="pCheck25 mb10">\n'
        '<input class="inputbox" type="checkbox" id="uiView_ApEnabled">&nbsp;\n'
        '<label for="uiView_ApEnabled"><strong>WLAN-Repeater-Funktion (Access Point) aktiv</strong> '
        '(bei Deaktivierung wird kein eigenes WLAN ausgesendet; die Client-Verbindung zum Router '
        'f&uuml;r UKW &amp; Weboberfl&auml;che bleibt aktiv)</label>\n'
        '</p>'
    )
    txt = _replace_once(txt, anchor, insert, "common.html ApEnabled checkbox")
    return txt.encode("latin1")


def _patch_wlan_common_js(raw: bytes) -> bytes:
    """Lädt und speichert den Zustand der WLAN-AP-Checkbox in common.js."""
    txt = raw.decode("latin1")
    txt = _replace_once(
        txt,
        'jslSetSelection("uiView_PowerLevel", jslGetValue("uiPost_PowerLevel"));',
        'jslSetChecked("uiView_ApEnabled", jslGetValue("uiPost_ApEnabled") == "1");\n'
        'jslSetSelection("uiView_PowerLevel", jslGetValue("uiPost_PowerLevel"));',
        "common.js uiDoOnLoad ApEnabled",
    )
    txt = _replace_once(
        txt,
        'jslCopyValue("uiPost_Channel", "0"); //g_aktive_channel_ctrl);',
        'jslSetValue("uiPost_ApEnabled", jslGetChecked("uiView_ApEnabled") ? "1" : "0");\n'
        'jslCopyValue("uiPost_Channel", "0"); //g_aktive_channel_ctrl);',
        "common.js uiDoSave ApEnabled",
    )
    return txt.encode("latin1")


def _patch_audio_frm(raw: bytes) -> bytes:
    """Fügt das versteckte Feld `nlr:settings/fmrds_pty` zu audio.frm hinzu."""
    txt = raw.decode("latin1")
    if "fmrds_pty" in txt:
        raise RuntimeError("audio.frm already references fmrds_pty")
    sep = "" if txt.endswith("\n") else "\n"
    addition = '<input type="hidden" name="nlr:settings/fmrds_pty" value="<? query nlr:settings/fmrds_pty ?>" id="PostFMPower" disabled>\n'
    return (txt + sep + addition).encode("latin1")


def _patch_audio_html(raw: bytes) -> bytes:
    """Fügt das UKW-Sendeleistungs-Dropdown (88..120 dBµV) und den Rechtshinweis ein."""
    txt = raw.decode("latin1")
    anchor = (
        '<input type="button" style="margin-left:20px;" onclick="FMScan();" '
        'value="{?de.audio.audio.html:7822?}" id="uiFMScan">\n'
        '</td>\n'
        '</tr>'
    )
    insert = (
        anchor
        + '\n<tr>\n'
        + '<td colspan="4" style="padding-top:10px;">\n'
        + '<label for="uiViewFMPower"><strong>UKW-Sendeleistung:</strong></label>&nbsp;\n'
        + '<select id="uiViewFMPower" class="Eingabefeld">\n'
        + '<option value="88">88 dB&mu;V (Minimum)</option>\n'
        + '<option value="92">92 dB&mu;V</option>\n'
        + '<option value="96">96 dB&mu;V</option>\n'
        + '<option value="100">100 dB&mu;V</option>\n'
        + '<option value="103">103 dB&mu;V (AVM Standard 68.04.88)</option>\n'
        + '<option value="106">106 dB&mu;V</option>\n'
        + '<option value="109">109 dB&mu;V</option>\n'
        + '<option value="112">112 dB&mu;V</option>\n'
        + '<option value="115">115 dB&mu;V (Maximum / Empfohlen)</option>\n'
        + '<option value="118">118 dB&mu;V (&Uuml;bersteuert +3 dB)</option>\n'
        + '<option value="120">120 dB&mu;V (Chip-Limit +5 dB)</option>\n'
        + '</select>\n'
        + '<p style="margin-top:6px; color:#b00000; font-size:11px;">'
        + '<strong>Hinweis:</strong> Zu hohe UKW-Sendeleistungen k&ouml;nnen gegen lokale '
        + 'funk- und telekommunikationsrechtliche Vorschriften versto&szlig;en (z.&nbsp;B. '
        + '50&nbsp;nW ERP in der EU) und rechtliche Konsequenzen nach sich ziehen. '
        + 'Betrieb auf eigene Verantwortung.'
        + '</p>\n'
        + '</td>\n'
        + '</tr>'
    )
    txt = _replace_once(txt, anchor, insert, "audio.html FMPower dropdown & legal notice")
    return txt.encode("latin1")


def _patch_audio_js(raw: bytes, default_fm_power: int) -> bytes:
    """Liest/schreibt Bits 0..7 von `fmrds_pty` und erhält Bit 8 (UKW-Nachtschaltung)."""
    txt = raw.decode("latin1")
    txt = _replace_once(
        txt,
        'var g_RDSStation="<? query nlr:settings/fmrds_station ?>";',
        'var g_RDSStation="<? query nlr:settings/fmrds_station ?>";\n'
        'var g_FMPty=parseInt("<? query nlr:settings/fmrds_pty ?>",10);\n'
        'if(isNaN(g_FMPty)) g_FMPty=0;\n'
        'var g_FMPower=g_FMPty & 255;\n'
        'var g_UkwNight=(g_FMPty & 256) ? 256 : 0;',
        "audio.js g_FMPower/g_UkwNight vars",
    )
    txt = _replace_once(
        txt,
        "jslSetValue('uiRDSStationText',g_RDSStation);",
        "jslSetValue('uiRDSStationText',g_RDSStation);\n"
        f"if(g_FMPower<88||g_FMPower>120) g_FMPower={default_fm_power};\n"
        "jslSetSelection('uiViewFMPower',String(g_FMPower));",
        "audio.js uiDoOnLoad FMPower",
    )
    txt = _replace_once(
        txt,
        'jslEnable(\'PostAudioStatus\');\njslSubmitFormEx("audio", "audio");',
        "jslEnable('PostAudioStatus');\n"
        "var fmPwr=parseInt(jslGetValue('uiViewFMPower'),10);\n"
        "if(!isNaN(fmPwr)&&fmPwr>=88&&fmPwr<=120){jslSetValue('PostFMPower',String(fmPwr | g_UkwNight));jslEnable('PostFMPower');}\n"
        'jslSubmitFormEx("audio", "audio");',
        "audio.js uiDoSave FMPower",
    )
    return txt.encode("latin1")


def _patch_nacht_frm(raw: bytes) -> bytes:
    """Fügt `nlr:settings/fmrds_pty` dem Formular System -> Nachtschaltung hinzu."""
    txt = raw.decode("latin1")
    if "fmrds_pty" in txt:
        raise RuntimeError("nacht.frm already references fmrds_pty")
    sep = "" if txt.endswith("\n") else "\n"
    addition = '<input type="hidden" name="nlr:settings/fmrds_pty" value="<? query nlr:settings/fmrds_pty ?>">\n'
    return (txt + sep + addition).encode("latin1")


def _patch_nacht_html(raw: bytes) -> bytes:
    """Fügt die Checkbox 'UKW-Sender abschalten' unter System -> Nachtschaltung ein."""
    txt = raw.decode("latin1")
    anchor = (
        '<label for="uiViewUseWlanForcedOff">\n'
        '{?de.system.nacht.html:55FunkAbschalten?}\n'
        '</label>\n'
        '</p>'
    )
    insert = (
        anchor
        + '\n<p class="mb5">\n'
        + '<input type="checkbox" id="uiViewUseNachtUkw">\n'
        + '<label for="uiViewUseNachtUkw">\n'
        + 'UKW-Sender abschalten\n'
        + '</label>\n'
        + '</p>'
    )
    txt = _replace_once(txt, anchor, insert, "nacht.html UKW night checkbox")
    return txt.encode("latin1")


def _patch_nacht_js(raw: bytes, default_fm_power: int) -> bytes:
    """Steuert Bit 8 von `fmrds_pty` und aktiviert Nachtschaltung bei WLAN ODER UKW."""
    txt = raw.decode("latin1")
    txt = _replace_once(
        txt,
        'jslSetEnabled("uiViewUseWlanForcedOff", jslGetChecked("uiViewUseNachtWlan"));',
        'jslSetEnabled("uiViewUseWlanForcedOff", jslGetChecked("uiViewUseNachtWlan"));\n'
        'var ptyVal = parseInt(g_postForm.getValue("nlr:settings/fmrds_pty"), 10) || 0;\n'
        'jslSetChecked("uiViewUseNachtUkw", (ptyVal & 256) != 0);',
        "nacht.js uiDoOnLoad UKW night",
    )
    txt = _replace_once(
        txt,
        'var useWlan = jslGetChecked("uiViewUseNachtWlan");\nvar useNacht = useWlan;',
        'var useWlan = jslGetChecked("uiViewUseNachtWlan");\n'
        'var useUkw = jslGetChecked("uiViewUseNachtUkw");\n'
        'var useNacht = useWlan || useUkw;',
        "nacht.js uiDoSave useNacht",
    )
    txt = _replace_once(
        txt,
        'jslFormSubmitEx("system", "nacht");',
        'var oldPty = parseInt(g_postForm.getValue("nlr:settings/fmrds_pty"), 10) || 0;\n'
        'var curPwr = oldPty & 255;\n'
        f'if (curPwr < 88 || curPwr > 120) curPwr = {default_fm_power};\n'
        'g_postForm.setValue("nlr:settings/fmrds_pty", String(useUkw ? (curPwr | 256) : curPwr));\n'
        'jslFormSubmitEx("system", "nacht");',
        "nacht.js uiDoSave fmrds_pty",
    )
    return txt.encode("latin1")


def _patch_energy_html(raw: bytes) -> bytes:
    """Ergänzt System -> Energiemonitor um das Panel 'Systemauslastung (CPU & RAM)'."""
    txt = raw.decode("latin1")
    anchor = '<? include ../html/de/home/rbb_refresh.html ?>'
    panel = (
        '<div class="backdialog"><div class="ecklm"><div class="eckrm"><div class="ecklb"><div class="eckrb"><div class="foredialog">\n'
        '<p class="mb5"><b>Systemauslastung (CPU &amp; Arbeitsspeicher)</b></p>\n'
        '<p class="mb5">CPU-Auslastung (Load Average: <span id="sysload">&nbsp;</span>)</p>\n'
        '<table><tr>\n'
        '<td><table class="bar"><tr><td id="cpuloadleft"></td><td id="cpuloadright"></td><td id="cpuloadspace"></td></tr></table></td>\n'
        '<td><span id="cpuloadleft_val">&nbsp;</span></td>\n'
        '</tr></table>\n'
        '<p class="mb5" style="margin-top:8px;">Arbeitsspeicher (RAM): <span id="ramdetail">&nbsp;</span></p>\n'
        '<table><tr>\n'
        '<td><table class="bar"><tr><td id="ramleft"></td><td id="ramright"></td><td id="ramspace"></td></tr></table></td>\n'
        '<td><span id="ramleft_val">&nbsp;</span> / <span id="ramright_val">&nbsp;</span></td>\n'
        '</tr></table>\n'
        '</div></div></div></div></div></div>\n'
        + anchor
    )
    txt = _replace_once(txt, anchor, panel, "energy.html sysmon panel")
    return txt.encode("latin1")


def _patch_energy_js(raw: bytes) -> bytes:
    """Lädt `/cgi-bin/system_status?sysmon=1` per XHR und füllt die AVM-Balkenanzeigen."""
    txt = raw.decode("latin1")
    txt = _replace_once(
        txt,
        "jslSetSpanText('wlantxstate', wlantxstate);\n}",
        "jslSetSpanText('wlantxstate', wlantxstate);\n"
        "LoadSysmonStats();\n"
        "}\n"
        "function LoadSysmonStats() {\n"
        "var xhr = null;\n"
        "if (window.XMLHttpRequest) { xhr = new XMLHttpRequest(); }\n"
        "else if (window.ActiveXObject) { try { xhr = new ActiveXObject('Microsoft.XMLHTTP'); } catch(e) {} }\n"
        "if (!xhr) { return; }\n"
        "xhr.open('GET', '../cgi-bin/system_status?sysmon=1&_=' + (new Date().getTime()), true);\n"
        "xhr.onreadystatechange = function() {\n"
        "if (xhr.readyState != 4 || xhr.status != 200) return;\n"
        "var kv = {};\n"
        "var lines = xhr.responseText.split(/\\r?\\n/);\n"
        "for (var i = 0; i < lines.length; i++) {\n"
        "var idx = lines[i].indexOf('=');\n"
        "if (idx > 0) kv[lines[i].slice(0, idx)] = lines[i].slice(idx + 1);\n"
        "}\n"
        "var cpu = parseInt(kv.cpu_pct, 10) || 0;\n"
        "SetPowerDisplay('cpuload', cpu, -1, 100, '%');\n"
        "jslSetSpanText('sysload', (kv.load1 || '-') + ' / ' + (kv.load5 || '-') + ' / ' + (kv.load15 || '-'));\n"
        "var mt = parseInt(kv.mem_total, 10) || 0;\n"
        "var mf = parseInt(kv.mem_free, 10) || 0;\n"
        "var mb = parseInt(kv.mem_buffers, 10) || 0;\n"
        "var mc = parseInt(kv.mem_cached, 10) || 0;\n"
        "if (mt > 0) {\n"
        "var activeUsed = mt - mf - mb - mc;\n"
        "if (activeUsed < 0) activeUsed = 0;\n"
        "var totalUsed = mt - mf;\n"
        "if (totalUsed < 0) totalUsed = 0;\n"
        "SetPowerDisplay('ram', activeUsed, totalUsed, mt, '%');\n"
        "var toMB = function(kb) { return (kb / 1024).toFixed(1) + ' MB'; };\n"
        "jslSetSpanText('ramdetail', 'Aktiv: ' + toMB(activeUsed) + ' | Cache/Buf: ' + toMB(mb + mc) + ' | Frei: ' + toMB(mf) + ' | Gesamt: ' + toMB(mt));\n"
        "}\n"
        "};\n"
        "xhr.send(null);\n"
        "}",
        "energy.js LoadSysmonStats",
    )
    return txt.encode("latin1")


# =============================================================================
# 6. Haupt-Pipeline: Entpacken -> Patchen -> SquashFS + CRC32 -> USTAR-Image
# =============================================================================

def build_patched_firmware(
    input_path: str,
    output_path: str,
    fm_power: int = 103,
    subversion: str = "-custom",
    dynamic_fm_ui: bool = True,
    ukw_night: bool = True,
    wlan_toggle: bool = True,
    sysmon: bool = True,
) -> None:
    """Erzeugt ein fertig flashbares FRITZ!WLAN Repeater N/G Firmware-Image."""
    if not (88 <= fm_power <= 120):
        raise ValueError(f"fm_power must be between 88 and 120 dBuV, got {fm_power}")

    # Original-TAR vollständig in den Speicher laden (Originaldatei wird nie verändert)
    members = []
    kernel_image = None
    with tarfile.open(input_path, "r") as tf:
        for m in tf.getmembers():
            data = tf.extractfile(m).read() if m.isfile() else None
            if m.name == "./var/tmp/kernel.image":
                kernel_image = data
            members.append((m, data))

    if kernel_image is None:
        raise RuntimeError("./var/tmp/kernel.image not found in firmware archive")

    # Vor dem Patchen TI-Prüfsumme der Original-kernel.image validieren
    ok, stored_crc, calc_crc = sq.verify_kernel_image_crc(kernel_image)
    if not ok:
        raise RuntimeError(f"Original kernel.image CRC invalid: stored=0x{stored_crc:08x} calc=0x{calc_crc:08x}")

    # kernel.image = [EVA-Header + LZMA-Linux-Kernel] + [SquashFS 3.76] + [8B TI-CRC32]
    sqfs_off = sq.find_squashfs_offset(kernel_image)
    kernel_prefix = kernel_image[:sqfs_off]
    orig_sqfs = kernel_image[sqfs_off:-8]

    reader = sq.SquashFS3Reader(orig_sqfs)
    tree = reader.walk_tree()

    def get_file(path: str) -> bytes:
        if path not in tree or tree[path][1] is None:
            raise KeyError(f"Expected file not found in SquashFS: {path}")
        return tree[path][1]

    replacements: Dict[str, bytes] = {}

    # 1. Firmware-Versionsanzeige (z. B. 68.04.88-custom)
    if subversion:
        replacements["etc/init.d/rc.conf"] = _patch_rc_conf_subversion(get_file("etc/init.d/rc.conf"), subversion)
        replacements["etc/version"] = _patch_etc_version_subversion(get_file("etc/version"), subversion)

    # 2. UKW-Sendeleistung (Kernel-Treiber + Audio-Web-UI inkl. Rechtshinweis)
    if dynamic_fm_ui:
        replacements[NLR_AUDIO_KO_PATH] = _patch_nlr_audio_dynamic(get_file(NLR_AUDIO_KO_PATH), fm_power)
        for oem in ("avm", "1und1"):
            replacements[f"usr/www/{oem}/html/de/audio/audio.frm"] = _patch_audio_frm(
                get_file(f"usr/www/{oem}/html/de/audio/audio.frm")
            )
            replacements[f"usr/www/{oem}/html/de/audio/audio.html"] = _patch_audio_html(
                get_file(f"usr/www/{oem}/html/de/audio/audio.html")
            )
            replacements[f"usr/www/{oem}/html/de/audio/audio.js"] = _patch_audio_js(
                get_file(f"usr/www/{oem}/html/de/audio/audio.js"), fm_power
            )
    else:
        replacements[NLR_AUDIO_KO_PATH] = _patch_nlr_audio_static(get_file(NLR_AUDIO_KO_PATH), fm_power)

    # 3. UKW-Nachtschaltung (Web-UI für avm + 1und1)
    if ukw_night:
        for oem in ("avm", "1und1"):
            replacements[f"usr/www/{oem}/html/de/system/nacht.frm"] = _patch_nacht_frm(
                get_file(f"usr/www/{oem}/html/de/system/nacht.frm")
            )
            replacements[f"usr/www/{oem}/html/de/system/nacht.html"] = _patch_nacht_html(
                get_file(f"usr/www/{oem}/html/de/system/nacht.html")
            )
            replacements[f"usr/www/{oem}/html/de/system/nacht.js"] = _patch_nacht_js(
                get_file(f"usr/www/{oem}/html/de/system/nacht.js"), fm_power
            )

    # 4. Erweiterter Energiemonitor (CPU, Load Average, RAM)
    if sysmon:
        replacements["usr/bin/system_status"] = _patch_system_status_cgi(get_file("usr/bin/system_status"))
        for oem in ("avm", "1und1"):
            replacements[f"usr/www/{oem}/html/de/system/energy.html"] = _patch_energy_html(
                get_file(f"usr/www/{oem}/html/de/system/energy.html")
            )
            replacements[f"usr/www/{oem}/html/de/system/energy.js"] = _patch_energy_js(
                get_file(f"usr/www/{oem}/html/de/system/energy.js")
            )

    # 5. Einheitlicher rc.S-Boot-Seed & Hintergrunddienst
    if dynamic_fm_ui or ukw_night or sysmon:
        replacements["etc/init.d/rc.S"] = _patch_rc_s_daemon(
            get_file("etc/init.d/rc.S"),
            default_fm_power=fm_power,
            dynamic_fm_ui=dynamic_fm_ui,
            ukw_night=ukw_night,
            sysmon=sysmon,
        )

    # 6. Chirurgischer WLAN-AP-Schalter inkl. Touchdisplay-Persistenz-Fix
    if wlan_toggle:
        replacements["etc/init.d/rc.wlan"] = _patch_rc_wlan(get_file("etc/init.d/rc.wlan"))
        replacements["etc/init.d/rc.net"] = _patch_rc_net(get_file("etc/init.d/rc.net"))
        replacements["etc/touchdisplay.config"] = _patch_touchdisplay_config(get_file("etc/touchdisplay.config"))
        for oem in ("avm", "1und1"):
            replacements[f"usr/www/{oem}/html/de/wlan/common.frm"] = _patch_wlan_common_frm(
                get_file(f"usr/www/{oem}/html/de/wlan/common.frm")
            )
            replacements[f"usr/www/{oem}/html/de/wlan/common.html"] = _patch_wlan_common_html(
                get_file(f"usr/www/{oem}/html/de/wlan/common.html")
            )
            replacements[f"usr/www/{oem}/html/de/wlan/common.js"] = _patch_wlan_common_js(
                get_file(f"usr/www/{oem}/html/de/wlan/common.js")
            )

    # Chirurgisches SquashFS-Repack + neuen TI-CRC32-Trailer anhängen
    new_sqfs = sq.patch_squashfs(orig_sqfs, replacements)
    new_kernel_image = sq.append_kernel_image_crc(kernel_prefix + new_sqfs)

    if len(new_kernel_image) > MAX_KERNEL_MTD_SIZE:
        raise RuntimeError(
            f"Patched kernel.image ({len(new_kernel_image)} B) exceeds flash limit ({MAX_KERNEL_MTD_SIZE} B)"
        )

    # BusyBox-kompatibles USTAR-Archiv schreiben (./var/signature wird entfernt, damit
    # die Web-UI das unsignierte Image nach Benutzerbestätigung akzeptiert)
    with tarfile.open(output_path, "w", format=tarfile.USTAR_FORMAT) as out_tf:
        for m, data in members:
            if m.name == "./var/signature":
                continue
            info = tarfile.TarInfo(name=m.name)
            info.type = m.type
            info.mode = m.mode
            info.uid = m.uid
            info.gid = m.gid
            info.uname = ""
            info.gname = ""
            info.mtime = m.mtime
            if m.name == "./var/tmp/kernel.image":
                payload = new_kernel_image
                info.size = len(payload)
                out_tf.addfile(info, io.BytesIO(payload))
            elif m.isfile():
                assert data is not None
                info.size = len(data)
                out_tf.addfile(info, io.BytesIO(data))
            else:
                info.size = 0
                out_tf.addfile(info)

    _, _, new_crc = sq.verify_kernel_image_crc(new_kernel_image)
    print(f"Built patched firmware: {output_path}")
    print(f"  Version display  : 68.04.88{subversion}")
    print(f"  FM power default : {fm_power} dBuV ({'dynamic Web-UI + sysfs' if dynamic_fm_ui else 'static 1-byte'})")
    print(f"  UKW night mode   : {'enabled' if ukw_night else 'disabled'}")
    print(f"  WLAN AP toggle   : {'enabled (surgical AP-only)' if wlan_toggle else 'disabled'}")
    print(f"  Energy sysmon    : {'enabled (CPU/RAM/Load)' if sysmon else 'disabled'}")
    print(f"  Modified files   : {len(replacements)}")
    print(f"  kernel.image size: {len(new_kernel_image):,} B (orig {len(kernel_image):,} B, limit {MAX_KERNEL_MTD_SIZE:,} B)")
    print(f"  kernel.image CRC : 0x{new_crc:08X}")


def main() -> None:
    ap = argparse.ArgumentParser(description="Patcht die FRITZ!WLAN Repeater N/G 68.04.88 Firmware")
    ap.add_argument("--input", default=DEFAULT_INPUT, help="Pfad zur originalen AVM-Firmware (.image)")
    ap.add_argument("--output", default=None, help="Zielpfad für das gepatchte Firmware-Image")
    ap.add_argument("--fm-power", type=int, default=103, help="Standard-UKW-Sendeleistung in dBuV (88..120, Standard: 103 = AVM-Original)")
    ap.add_argument("--subversion", default="-custom", help="Versions-Suffix in der Anzeige (bei '-' mit '=' übergeben, z. B. --subversion=-custom)")
    ap.add_argument("--static-fm-power", action="store_true", help="Minimaler 1-Byte-Patch ohne Web-UI-Auswahl für UKW-Leistung")
    ap.add_argument("--no-ukw-night", action="store_true", help="UKW-Nachtschaltung deaktivieren")
    ap.add_argument("--no-wlan-toggle", action="store_true", help="WLAN-Repeater-AP-Schalter deaktivieren")
    ap.add_argument("--no-sysmon", action="store_true", help="Erweiterten Energiemonitor (CPU/RAM/Load) deaktivieren")
    args = ap.parse_args()

    if args.output is None:
        base, ext = os.path.splitext(args.input)
        suffix = f"{args.subversion}_fm{args.fm_power}"
        if args.static_fm_power:
            suffix += "_static"
        args.output = base + suffix + ext

    build_patched_firmware(
        input_path=args.input,
        output_path=args.output,
        fm_power=args.fm_power,
        subversion=args.subversion,
        dynamic_fm_ui=not args.static_fm_power,
        ukw_night=not args.no_ukw_night,
        wlan_toggle=not args.no_wlan_toggle,
        sysmon=not args.no_sysmon,
    )


if __name__ == "__main__":
    main()
