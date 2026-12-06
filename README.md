# FRITZ!WLAN Repeater N/G — Custom Firmware (`68.04.88-custom`)

> **Hinweis zur Entstehung:** Dieses Projekt (Analyse der Firmware, Patches, SquashFS-Tooling und Tests) wurde primär mithilfe der KI **Antigravity** umgesetzt und anschließend auf echter Hardware getestet.

Dieses Repository enthält Python-Skripte, mit denen sich die offizielle AVM-Firmware **`68.04.88`** für den **FRITZ!WLAN Repeater N/G** lokal auf dem eigenen Rechner anpassen lässt — ohne Linux-Buildumgebung, ohne Cross-Compiler und ohne zusätzliche Python-Pakete.

Aus urheberrechtlichen Gründen ist hier **keine fertige AVM-Firmware** enthalten. Das gepatchte Image baust du dir in wenigen Sekunden selbst aus deiner eigenen originalen `fritz.wlan_repeater_ng_68.04.88.image`.

> [!WARNING]
> **Rechtliches & Haftung:**
> - **Gefahr eines Defekts (Brick):** Die Verwendung nicht originaler Firmware-Images kann die Hardware beschädigen und/oder dauerhaft unbrauchbar machen. Für den FRITZ!WLAN Repeater N/G gibt es (mangels LAN-Anschluss) **kein AVM-Recovery-Tool**. Die Verwendung geschieht daher ausschließlich auf eigene Verantwortung und eigenes Risiko. Vor dem Update unbedingt eine Sicherung unter *System → Einstellungen sichern* anlegen.
> - **UKW-Sendeleistung:** Wer die UKW-Sendeleistung erhöht, muss die gesetzlichen Grenzwerte im eigenen Land beachten (in der EU/Deutschland gelten für UKW-Kleinstsender in der Regel maximal **50 nW ERP**). Auch dies erfolgt vollständig auf eigene Verantwortung.

---

## Was ändert der Patch?

### 1. Einstellbare UKW-Sendeleistung (`88..120 dBµV`, Standard: `103 dBµV`)
Mit Firmware `68.04.88` hat AVM die Sendeleistung des eingebauten Si471x-UKW-Transmitters fest auf `103 dBµV` begrenzt. Nach dem Patch gibt es unter **Audio → Audio** ein Auswahlfeld für die Leistung:
- Einstellbar von `88` bis `120 dBµV` — direkt nach dem Flashen bleibt standardmäßig der originale AVM-Wert (`103 dBµV`) aktiv, sodass niemand ungewollt mit erhöhter Leistung sendet. Wer mehr (oder weniger) benötigt, stellt den Wert selbst in der Weboberfläche um (`115 dBµV` entspricht dem offiziellen Maximum des Chips).
- Änderungen werden innerhalb weniger Sekunden übernommen — der Repeater wechselt dazu kurz um 50 kHz und zurück, ein Neustart ist nicht nötig.
- Der gewählte Wert bleibt über Neustarts hinweg gespeichert (in einem freien TFFS-Flash-Slot, der bei einem Werksreset sauber mit gelöscht wird).
- Direkt unter dem Auswahlfeld steht ein Hinweis auf mögliche rechtliche Folgen.

| Einstellung & Hinweis (*Audio → Audio*) | Alle auswählbaren Stufen |
|---|---|
| ![UKW-Sendeleistung](screenshots/scrs_sendeleistung.png) | ![UKW-Sendeleistung Auswahl](screenshots/scrs_sendeleistung_liste.png) |

---

### 2. WLAN-Repeater (Access Point) abschaltbar — Client-Verbindung bleibt aktiv
Als reiner WLAN-Repeater ist der N/G heute oft nicht mehr zeitgemäß (nur 2,4 GHz, langsames WLAN, kein WPA3) und strahlt im Zweifel nur ein unnötiges zusätzliches Funknetz aus. Wenn der Repeater eigentlich nur noch als **UKW-Audio-Sender** oder fürs **Internetradio** genutzt wird, braucht man das eigene Repeater-WLAN nicht — wohl aber die Verbindung zum Router, da das Gerät keinen LAN-Anschluss hat.

Unter **WLAN → Funknetz** gibt es dafür eine neue Checkbox:
- Wird der Haken entfernt, schaltet der Repeater sein eigenes WLAN (`ath0` / `hostapd`) komplett ab.
- Die **Client-Verbindung (`sta0`)** zum Router bleibt dabei dauerhaft bestehen. Weboberfläche, Internetradio und Audio-Übertragung funktionieren normal weiter.
- Die Einstellung bleibt auch nach einem Neustart gespeichert (dafür wird zusätzlich die `touchdisplay.config` angepasst, da das Touch-Display den AP sonst bei jedem Start wieder aktiviert).
- Über das Touch-Display lässt sich WLAN bei Bedarf jederzeit wieder einschalten; ein Werksreset stellt ebenfalls den Ursprungszustand wieder her.

![WLAN-Repeater-AP deaktivieren](screenshots/scrs_ap-deaktivieren.png)

---

### 3. CPU- und RAM-Auslastung im Energiemonitor
Unter **System → Energiemonitor** ergänzt ein neues Feld im gewohnten AVM-Design die aktuelle Systemauslastung:
- **CPU-Auslastung** in Prozent inklusive **Load Average** (1 / 5 / 15 Min.)
- **Arbeitsspeicher (RAM)** mit Balken (aktiv belegt vs. gesamt inkl. Cache/Puffer) und MB-Werten

*(Eine Temperaturanzeige ist bewusst nicht enthalten, da der Repeater N/G keinen Hardware-Temperatursensor besitzt.)*

![Systemauslastung im Energiemonitor](screenshots/scrs_auslastung.png)

---

### 4. UKW-Nachtschaltung (*System → Nachtschaltung*)
In der Nachtschaltung gibt es zusätzlich die Option **„UKW-Sender abschalten“**. Damit lässt sich der UKW-Sender im eingestellten Zeitraum automatisch deaktivieren — zusammen mit der WLAN-Nachtschaltung oder auch unabhängig davon. Ist UKW bereits manuell ausgeschaltet, bleibt er auch nach Ende des Zeitfensters aus. Lief vor Beginn der Nachtschaltung ein Internetradio-Stream, wird genau dieser Sender nach dem Wiedereinschalten automatisch fortgesetzt.

---

### 5. Eigene Versionsanzeige (`68.04.88-custom`)
In der Weboberfläche wird statt `68.04.88` nun **`68.04.88-custom`** angezeigt, sodass sofort erkennbar ist, dass die gepatchte Firmware läuft. Intern bleibt die Versionsnummer rein numerisch (`68.04.88`), damit die originale AVM-Firmware jederzeit wieder eingespielt werden kann.

---

## Anleitung: Firmware selbst bauen & einspielen

Benötigt wird nur **Python 3.8 oder neuer** (reine Standardbibliothek, keine `pip`-Pakete nötig) sowie die originale AVM-Firmware `fritz.wlan_repeater_ng_68.04.88.image`.

### 1. Gepatchtes Image erstellen
1. Repository herunterladen und die originale `fritz.wlan_repeater_ng_68.04.88.image` in denselben Ordner legen.
2. Patcher ausführen:
   ```bash
   python patch_firmware.py
   ```
   Dadurch entsteht die Datei `fritz.wlan_repeater_ng_68.04.88-custom_fm103.image` (die Originaldatei bleibt unverändert; die Start-Leistung bleibt auf dem AVM-Standard `103 dBµV` und lässt sich später jederzeit in der Weboberfläche anpassen).
3. Empfohlen — erzeugtes Image vor dem Flashen einmal komplett prüfen lassen:
   ```bash
   python verify_firmware.py fritz.wlan_repeater_ng_68.04.88.image fritz.wlan_repeater_ng_68.04.88-custom_fm103.image
   ```
   Am Ende sollte `ALL VERIFICATION CHECKS PASSED!` erscheinen.

### 2. Image auf den Repeater einspielen
1. In der Weboberfläche unter **System → Einstellungen sichern** ein Backup erstellen.
2. Unter **System → Firmware-Update** das neu erzeugte `.image` auswählen und hochladen.
3. Warten, bis der Repeater das Update eingespielt und neu gestartet hat.
4. Anschließend stehen die neuen Optionen unter **Audio → Audio**, **WLAN → Funknetz**, **System → Nachtschaltung** und **System → Energiemonitor** zur Verfügung.

---

### Alle Optionen von `patch_firmware.py`

| Option | Standard | Beschreibung |
|---|---|---|
| `--input <pfad>` | `fritz.wlan_repeater_ng_68.04.88.image` | Pfad zur originalen AVM-Firmware |
| `--output <pfad>` | automatisch | Eigener Dateiname für das erzeugte Image |
| `--fm-power <88..120>` | `103` | Standard-UKW-Sendeleistung nach dem Flashen (`103` = AVM-Original) |
| `--subversion=<text>` | `-custom` | Suffix hinter `68.04.88` (bei führendem `-` mit `=` angeben, z. B. `--subversion=-mod`) |
| `--static-fm-power` | aus | Minimaler 1-Byte-Patch im Treiber ohne Auswahlfeld in der Weboberfläche |
| `--no-ukw-night` | aus | UKW-Nachtschaltung weglassen |
| `--no-wlan-toggle` | aus | WLAN-AP-Schalter weglassen |
| `--no-sysmon` | aus | CPU/RAM-Anzeige im Energiemonitor weglassen |

---

## Dateien im Repository

```text
.
├── README.md          # Diese Beschreibung
├── patch_firmware.py  # Hauptskript, das alle Änderungen einbaut
├── sqfs3_lzma.py      # Liest und patcht AVMs SquashFS 3.0-LZMA & TI-Prüfsumme direkt in Python
├── verify_firmware.py # Prüft das erzeugte Image inkl. MIPS32-Simulator
└── screenshots/       # Screenshots aus der Weboberfläche des Repeaters
```

---

## Wie funktioniert das ohne Compiler?

Fast alle Änderungen (Weboberfläche, Startskripte `rc.S`/`rc.wlan`/`rc.net`, `touchdisplay.config`) liegen im SquashFS-Dateisystem der Firmware als normale Textdateien. `sqfs3_lzma.py` ersetzt gezielt nur diese Dateien, lässt den Linux-Kernel sowie alle übrigen 1.583 Dateien (inkl. `/dev/*`-Geräteknoten, Symlinks und Rechten) bitgenau unverändert und berechnet am Ende die AVM/TI-Prüfsumme neu.

Die einzige Binärdatei, die verändert wird, ist das Kernel-Modul `nlr_audio.ko` für den UKW-Chip. Dort stand ursprünglich ein einzelner fester MIPS32-Befehl mit dem Wert `103`. Statt das Modul neu zu kompilieren, hängt der Patcher 7 MIPS-Befehle (28 Bytes) an, die den gewünschten Pegel aus einer umfunktionierten Modul-Variable (`/sys/module/nlr_audio/parameters/fm_pwr`) lesen und auf `88..120 dBµV` begrenzen (Fallback: `103 dBµV`). `verify_firmware.py` simuliert diesen Maschinencode vorab über alle Randwerte.

---

## Zurück zur Original-Firmware / Werksreset

- **Werksreset:** Über das Touch-Display (*Reset*) oder die Weboberfläche (*System → Zurücksetzen*). Dabei werden auch der WLAN-AP wieder aktiviert und die gespeicherte UKW-Leistung zurückgesetzt.
- **Original-Firmware wiederherstellen:** Solange die Weboberfläche erreichbar ist, lässt sich die originale `fritz.wlan_repeater_ng_68.04.88.image` ganz normal über *System → Firmware-Update* wieder einspielen. **Hinweis:** Für den FRITZ!WLAN Repeater N/G gibt es kein AVM-Recovery-Tool (kein LAN-Anschluss) — deshalb das erzeugte Image vor dem Flashen unbedingt mit `verify_firmware.py` prüfen.
