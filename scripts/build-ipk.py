#!/usr/bin/env python3
"""Build standard OpenWrt .ipk packages (netmind + luci-app-netmind) without requiring the OpenWrt SDK."""
import argparse
import io
import tarfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def make_tar_gz(entries):
    """entries: list of (arcname, bytes_data, mode)"""
    buf = io.BytesIO()
    now = int(time.time())
    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.GNU_FORMAT) as tf:
        for arcname, data, mode in entries:
            ti = tarfile.TarInfo(name=arcname)
            ti.size = len(data)
            ti.mode = mode
            ti.uid = 0
            ti.gid = 0
            ti.uname = "root"
            ti.gname = "root"
            ti.mtime = now
            tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def build_ipk(out_path: Path, control_entries, data_entries):
    debian_bin = b"2.0\n"
    control_tgz = make_tar_gz(control_entries)
    data_tgz = make_tar_gz(data_entries)
    outer = make_tar_gz([
        ("./debian-binary", debian_bin, 0o644),
        ("./control.tar.gz", control_tgz, 0o644),
        ("./data.tar.gz", data_tgz, 0o644),
    ])
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(outer)
    print(f"Built {out_path} ({len(outer)} bytes)")


def read_lf(path: Path) -> bytes:
    return path.read_text(encoding="utf-8").replace("\r\n", "\n").encode("utf-8")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--version", required=True)
    p.add_argument("--arch", required=True, help="OpenWrt arch, e.g. aarch64_generic, x86_64, arm_cortex-a7")
    p.add_argument("--binary", type=Path, required=True, help="Compiled netmindd binary")
    p.add_argument("--evidence", type=Path, required=True, help="Compiled netmind-evidence binary")
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--skip-luci", action="store_true")
    p.add_argument("--tarball", action="store_true", help="Also build universal .tar.gz bundle (works on OpenWrt 24.10 opkg & 25.12 apk)")
    args = p.parse_args()

    ver = args.version.lstrip("v")
    ow = ROOT / "deploy" / "openwrt"

    # 1. Core netmind_<ver>_<arch>.ipk
    netmind_control = (
        f"Package: netmind\n"
        f"Version: {ver}\n"
        f"Depends: libc, curl, jq, ca-bundle, openssl-util\n"
        f"Section: net\n"
        f"Architecture: {args.arch}\n"
        f"Maintainer: Jacky-0227 <https://github.com/Jacky-0227/NetMind>\n"
        f"Description: Lightweight privacy-first OpenWrt home network monitor, local multi-feed threat detection, and AI diagnostics daemon.\n"
    ).encode("utf-8")

    netmind_conffiles = b"/etc/config/netmind\n"

    netmind_postinst = (
        "#!/bin/sh\n"
        "[ -n \"${IPKG_INSTROOT}\" ] && exit 0\n"
        "pick_free_id() {\n"
        "  n=655\n"
        "  while grep -qE \"^[^:]+:[^:]*:${n}:\" /etc/passwd /etc/group 2>/dev/null; do n=$((n+1)); done\n"
        "  echo \"$n\"\n"
        "}\n"
        "if ! grep -q '^netmind:' /etc/group 2>/dev/null; then\n"
        "  g=$(pick_free_id)\n"
        "  echo \"netmind:x:${g}:netmind\" >> /etc/group\n"
        "else\n"
        "  g=$(awk -F: '$1==\"netmind\"{print $3; exit}' /etc/group)\n"
        "fi\n"
        "if ! grep -q '^netmind:' /etc/passwd 2>/dev/null; then\n"
        "  u=\"$g\"\n"
        "  grep -qE \"^[^:]+:[^:]*:${u}:\" /etc/passwd 2>/dev/null && u=$(pick_free_id)\n"
        "  echo \"netmind:x:${u}:${g}:NetMind:/var/run/netmind:/bin/false\" >> /etc/passwd\n"
        "fi\n"
        "mkdir -p /etc/netmind/secrets /opt/netmind/data /opt/netmind/data/backups /var/run/netmind /var/run/netmind-observe\n"
        "chmod 700 /etc/netmind/secrets\n"
        "[ -f /etc/netmind/secrets/identity.salt ] || (openssl rand -hex 32 > /etc/netmind/secrets/identity.salt && chmod 600 /etc/netmind/secrets/identity.salt)\n"
        "chown -R netmind:netmind /etc/netmind/secrets /opt/netmind /var/run/netmind 2>/dev/null || true\n"
        "/etc/init.d/netmind-observe enable || true\n"
        "/etc/init.d/netmind enable || true\n"
        "/etc/init.d/netmind-observe restart || true\n"
        "/etc/init.d/netmind restart || true\n"
        "exit 0\n"
    ).encode("utf-8")

    netmind_prerm = (
        "#!/bin/sh\n"
        "[ -n \"${IPKG_INSTROOT}\" ] && exit 0\n"
        "/etc/init.d/netmind stop || true\n"
        "/etc/init.d/netmind-observe stop || true\n"
        "nft delete table inet netmind_guard 2>/dev/null || true\n"
        "nft delete table netdev netmind_v1 2>/dev/null || true\n"
        "exit 0\n"
    ).encode("utf-8")

    netmind_data = [
        ("./usr/bin/netmindd", args.binary.read_bytes(), 0o755),
        ("./usr/share/netmind/netmind-evidence", args.evidence.read_bytes(), 0o755),
        ("./usr/share/netmind/observe.sh", read_lf(ow / "observe.sh"), 0o755),
        ("./usr/share/netmind/pair-mobile.sh", read_lf(ow / "pair-mobile.sh"), 0o755),
        ("./usr/share/netmind/local-evidence.sh", read_lf(ow / "local-evidence.sh"), 0o755),
        ("./usr/share/netmind/netmind.nft", read_lf(ow / "netmind.nft"), 0o644),
        ("./etc/init.d/netmind", read_lf(ow / "etc" / "init.d" / "netmind"), 0o755),
        ("./etc/init.d/netmind-observe", read_lf(ow / "etc" / "init.d" / "netmind-observe"), 0o755),
        ("./etc/config/netmind", read_lf(ow / "etc" / "config" / "netmind"), 0o644),
    ]
    build_ipk(
        args.out / f"netmind_{ver}_{args.arch}.ipk",
        [
            ("./control", netmind_control, 0o644),
            ("./conffiles", netmind_conffiles, 0o644),
            ("./postinst", netmind_postinst, 0o755),
            ("./prerm", netmind_prerm, 0o755),
        ],
        netmind_data,
    )

    luci_root = ow / "luci-app-netmind"
    luci_data = [
        ("./usr/share/rpcd/ucode/luci.netmind", read_lf(luci_root / "usr/share/rpcd/ucode/luci.netmind"), 0o755),
        ("./usr/share/rpcd/acl.d/luci-app-netmind.json", read_lf(luci_root / "usr/share/rpcd/acl.d/luci-app-netmind.json"), 0o644),
        ("./usr/share/luci/menu.d/luci-app-netmind.json", read_lf(luci_root / "usr/share/luci/menu.d/luci-app-netmind.json"), 0o644),
        ("./www/luci-static/resources/view/netmind/dashboard.js", read_lf(luci_root / "www/luci-static/resources/view/netmind/dashboard.js"), 0o644),
    ]

    if args.tarball:
        bundle_root = f"netmind-{ver}-{args.arch}"
        bundle_entries = [
            (f"{bundle_root}/install-openwrt.sh", read_lf(ROOT / "scripts" / "install-openwrt.sh"), 0o755),
            (f"{bundle_root}/uninstall-openwrt.sh", read_lf(ROOT / "scripts" / "uninstall-openwrt.sh"), 0o755),
        ]
        for rel, data, mode in netmind_data + luci_data:
            bundle_entries.append((f"{bundle_root}/rootfs/{rel.lstrip('./')}", data, mode))
        tb_path = args.out / f"netmind-{ver}-{args.arch}.tar.gz"
        tb_path.write_bytes(make_tar_gz(bundle_entries))
        print(f"Built {tb_path} ({tb_path.stat().st_size} bytes)")

    if args.skip_luci:
        return

    # 2. Architecture-independent luci-app-netmind_<ver>_all.ipk
    luci_control = (
        f"Package: luci-app-netmind\n"
        f"Version: {ver}\n"
        f"Depends: netmind, luci-base, rpcd-mod-ucode\n"
        f"Section: luci\n"
        f"Architecture: all\n"
        f"Maintainer: Jacky-0227 <https://github.com/Jacky-0227/NetMind>\n"
        f"Description: LuCI Web Console and least-privilege rpcd bridge for NetMind.\n"
    ).encode("utf-8")

    luci_postinst = (
        "#!/bin/sh\n"
        "[ -n \"${IPKG_INSTROOT}\" ] && exit 0\n"
        "rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache/*\n"
        "/etc/init.d/rpcd reload || true\n"
        "exit 0\n"
    ).encode("utf-8")

    build_ipk(
        args.out / f"luci-app-netmind_{ver}_all.ipk",
        [
            ("./control", luci_control, 0o644),
            ("./postinst", luci_postinst, 0o755),
        ],
        luci_data,
    )


if __name__ == "__main__":
    main()
