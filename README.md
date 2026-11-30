# Fire TV Quick Settings

A lightweight, clean Control Center overlay for Amazon Fire TV devices that triggers instantly when pressing the **settings (cog) button** on the remote, or **☰ Menu** on an active HDMI input.

---

## Why This Exists

On stock Fire OS, pressing the remote's settings (cog) button opens an overlay menu that largely duplicates what long-pressing the **HOME** button already provides. 

**Fire TV Quick Settings** replaces this redundant behavior with a dedicated, zero-bloat utility panel:
- **Instant Access (<10 ms):** Opens as an in-memory overlay without closing apps, dropping DRM playback, or pausing HDMI inputs.
- **Clean Interception via `quick_settings_lock`:** Sets Amazon's native `Settings.Secure quick_settings_lock` so Amazon's default panel never spawns, flashes, or races.
- **Stock Access Preserved:** Long-holding the **HOME** button continues to open Amazon's stock quick menu untouched.

---

## Panel Features

| Tile / Row | Left / Right | OK / Select |
|:---|:---|:---|
| **Brightness** | Adjust backlight level in 5% increments | Toggle automatic dimming after sunset |
| **Bluetooth** | Cycle through paired audio devices | Connect / disconnect device or open BT settings |
| **AirPlay** | — | Status glance (Ready / In use / Needs restart) & memory release |
| **Picture Off** | — | Screen turns black at minimum backlight; audio continues playing; any key restores |
| **Network** | — | Status glance (Wi-Fi band, signal strength, DNS filter state) |
| **Warmth (Night Mode)** | Adjust tint intensity in 10% steps | Toggle: Always on, After sunset, or Off until next sunset. HDMI and video get it from the TV's picture hardware; apps that opt in warm themselves (see below) |
| **TV Health** (with `expected.conf` or `--watch`) | — | Steps through issues; with the watch on, one press past the last accepts its findings as normal |
| **Sleep Timer** | Set timer in 15-minute steps (up to 4 hours) | Force-standby via Device Administrator when expired |
| **HDMI Signal Info** | — | Bottom footer displays real-time signal format (e.g. `1080p60 · SDR · HDMI` or `4K60`) |

---

## Installation

### Prerequisites
- Android Debug Bridge (`adb`) installed on your computer.
- Fire TV connected over local Wi-Fi or Ethernet with **Developer Options > ADB debugging** enabled.

### Sideload and Configure via ADB

```bash
git clone https://github.com/VladislavEkimtcov/firetv-quick-settings.git
cd firetv-quick-settings
./install.sh --tv <tv-ip>:5555
```

The script builds the APK, installs it, and grants the required elevated permissions over ADB:
- `appops WRITE_SETTINGS`: controls backlight brightness.
- `appops SYSTEM_ALERT_WINDOW`: displays the overlay without interrupting foreground apps.
- `pm grant READ_LOGS`: reads HDMI mode changes and event lifecycle.
- `pm grant WRITE_SECURE_SETTINGS`: toggles `quick_settings_lock` to cleanly intercept the cog button.
- `dpm set-active-admin`: registers device administrator to enable sleep timer standby (`lockNow()`).

### Security watch (opt-in)

For a TV that keeps network ADB open. `./install.sh --tv <tv-ip>:5555 --watch` turns it on, `--no-watch` turns it off and forgets the baseline. Off by default, and its row stays hidden until it's on.

The watch is part of the **TV health** row: one list, one alert. A vendor's tracker counts as spyware too, so Amazon turning its apps back on, updating them, or updating Fire OS is reported the same way as an intruder's install.

When you turn it on, it records the TV's current state as the accepted baseline (kept in the app's private storage, which `adb shell` can't write). After that it compares the TV with the baseline whenever a package is installed, removed or replaced, whenever a watched setting changes, and every 5 minutes (it lives in memory anyway; a scan costs about 0.3–0.65 s of CPU), with a 3-minute grace after boot:
- apps: the app count going up, new apps (with who installed them: `via adb`, `no icon`, `starts at boot`, `draws over apps`, `installs apps`), apps removed, turned on or off, updated, or re-signed with a different key; the Fire OS build;
- the TV health check (`expected.conf`): debloated apps back on, settings reset (watched live), Guard not the accessibility service;
- new accessibility services, notification listeners, keyboards and device admins;
- settings: HTTP proxy, private DNS, always-on VPN, install verifier, wireless debugging, unknown sources, default keyboard.
- ADB: a computer with an unknown key asking for access (adbd logs `prompting user to authorize key`), and a new ADB identity (that connection later authorized, i.e. someone pressed Allow); ADB key checking switched off (`ro.adb.secure`); the ADB port changing. These stay listed until accepted;
- powerful permissions granted to non-system apps (the `pm grant` trick: READ_LOGS, WRITE_SECURE_SETTINGS, DUMP, usage stats, mic, camera, location, contacts, install), powerful app-ops (draw over apps, change system settings, install apps, usage access, screen capture, all files), and battery-limit exemptions (free to run in the background);
- user-installed CA certificates (a man in the middle can read HTTPS), the router's DNS servers, the DNS filter (VPN) going down, new Bluetooth pairings (a fake keyboard can type), and the HOME app;
- findings a computer pushes to `external-findings.txt` in the media folder (then `am broadcast -n io.github.vladislavekimtcov.firetvquick/.WatchSwitch --ez rescan true`): what an app can't see on Android 11 (trusted ADB keys, listening ports, processes started over adb). [Fire TV AirPlay Fixer](https://github.com/VladislavEkimtcov/firetv-airplay-fixer)'s optional ADB audit writes it. Accepting in the panel covers these too: the watch leaves `external-accept.txt`, which the audit takes as "accept" on its next run. Neither app needs the other.

A new finding pops up a card in the panel's style at the top right for 30 seconds: the alert shield, up to three findings as row chips, and the total count. The card can't be focused, so it never takes a key press from what's playing. If the screen is off, it waits for the next screen-on, and anything that cleared in the meantime is dropped from it. To check its look with the screen off, `adb shell am broadcast -n io.github.vladislavekimtcov.firetvquick/.WatchSwitch --ez preview true` draws it with sample findings into `watch-preview.png` in the media folder. Each finding is also appended to `/sdcard/Android/media/io.github.vladislavekimtcov.firetvquick/watch.log`. Accepting makes the current state the new baseline. Health issues can't be accepted: they stay until the TV matches `expected.conf` again. A finding that undoes itself (the app is uninstalled, or the setting is put back) clears on its own.

Limits: anyone who has ADB can turn the watch off or uninstall it. It catches the drive-by kind of attack, such as a worm that scans port 5555 and installs a hidden miner, but not someone who knows the watch is there. Your real protection is ADB key authorization (`ro.adb.secure=1`): never accept an "Allow debugging?" prompt you didn't cause.

### Uninstall

```bash
./install.sh --tv <tv-ip>:5555 --undo
```
Unregisters device administration, restores Amazon's native quick settings lock, and removes the package.

---

## Compatibility

- Works across all Fire TV devices running Fire OS 6, 7, and 8 (including Fire TV Stick 4K Max, Cube, Omni, and 4-Series).
- Compatible with the **stock Fire OS launcher**, **Projectivy Launcher**, **FLauncher**, and **dumbtv**.

---

## Credits & dumbtv Inspiration

Originally developed and prototyped as pull request [#217](https://github.com/humblemuzzu/dumbtv/pull/217) for [dumbtv](https://github.com/humblemuzzu/dumbtv) by [humblemuzzu](https://github.com/humblemuzzu). While `dumbtv` is designed to be a minimal launcher and debloating framework without background daemons, **Fire TV Quick Settings** is maintained as an independent project so all Fire TV users can customize their remote's settings button.

## Warmth in apps

The TV's picture hardware only reaches HDMI and video, not an app's own screen. So the panel also publishes
the current warmth (0 to 1000, after-sunset ramp included) as the secure setting `dumbtv_warmth`
(`Settings.Global`, needs `WRITE_SECURE_SETTINGS`, which `install.sh` grants). An app that wants night warmth
copies `Warm.java` and calls `Warm.follow(rootView)` once; it multiplies its own colors on the GPU, so blacks
stay black, and does nothing at all while the key is 0 or missing. `Undo` writes 0.
