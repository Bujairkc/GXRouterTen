# GX ONT/GX ONT EARTH Repeater Setup Tool

Simple Python GUI And **APK** to put a compatible router (tested on GX ONT "EARTH-2022" firmware E2022-3.1.2A) into repeater / WISP (client-mode) mode using the router's own web administration interface.

## What it does

1. **Login** — auto-reads the captcha from the router's login page and logs in via the router's web admin API (`/boaform/admin/formLogin`).
2. **Site survey** — uses the router's own WLAN site survey page (`GET /admin/wlsurvey.asp`) to list nearby 2.4 GHz networks (SSID, channel, encryption) straight from the router. Pick one from the list, or type the SSID manually.
3. **Upstream password** — enter the password for the network you want to repeat.
4. **Repeater patch** — applies the fix through the router's own command interface (`/boaform/admin/formPing6`):
   - **Injection gate first:** runs a harmless `echo` through the command interface. If the token does not come back, the firmware has fixed the command injection (CVE-2026-45431) and the tool **aborts without changing anything**.
   - Disables 4-address WDS (`a4_enable=0`) on the client/uplink interface so the upstream AP accepts the repeater connection, and re-reads it (hard fail if it did not stick).
   - Configures MBSSIB index 5 as the client uplink with your upstream SSID + password (WPA2 AES-only).
   - Installs a boot hook so the `a4_enable=0` fix survives reboot.
   - Commits settings to flash (`mib commit cs`).
5. Your router's own Wi-Fi name/password (MBSSIB index 0) are left unchanged.

![GX ONT Repeater Setup Tool](<HOME 1.png>)

### Android Mobile App

An Android APK is also available for applying the repeater patch directly from a mobile device.

The mobile application provides an alternative to the Windows/Python GUI for patching compatible GX ONT routers.

## Patched (CVE-fixed) firmware

Known CVE-fixed versions (CERT-In `CIVN-2026-0288`): GX Earth 2022 `E2022-3.1.5A`, `E2022-3.1.8AV`, `E2022-1.2ASL`; GX Earth 1010 `E1010-1.2ASL`.

The tool **does not work** on these versions and will say so: the patch is delivered entirely through the `formPing6` command injection that those firmwares fixed. Login and site survey still work (they use the normal web UI), but **Apply Repeater Patch** stops at the injection gate and reports that the firmware is not patchable. It will not pretend to succeed.


## Requirements

- Python 3 (standard library only — `tkinter`, `socket`, `urllib`, `http.client`, `re`, `threading`)
- Router reachable at its admin IP
- Your PC must use the source IP the router expects for admin login (the router rejects admin logins from the wrong IP). The tool auto-detects it at startup; use **Detect my IP** if your address changes.

## Usage

1. Connect your PC to the router's LAN (Wi-Fi or Ethernet).
2. Run:
   ```
   python repeater_tool.py
   ```
3. Fill in:
   - **Router IP** — e.g. `192.168.0.1`
   - **Username / Password** — router admin credentials
   - **Your PC source IP** — auto-detected; the IP the router expects admin connections from
4. Click **Scan Networks (Router)** to list nearby 2.4 GHz networks from the router itself.
5. Pick an SSID from the list (or type it manually), then enter the **Upstream Password**.
6. Click **Apply Repeater Patch** and confirm.
7. You may lose Wi-Fi briefly. Reconnect if needed.
8. Reboot the router to finalize the persistent fix.
9. Wait 60 sec Then it will Show Connected With Internet

**Sometimes it takes time to connect to internet**
## Files

- `repeater_tool.py` — the GUI program (single file, stdlib only).
- Android APK — mobile application for repeater patching.

## Warning

This changes your router's network settings. You may be disconnected briefly. Have physical access to the router if something goes wrong.

**DO NOT** run Apply on a router that is already working unless you intend to reconfigure it.
