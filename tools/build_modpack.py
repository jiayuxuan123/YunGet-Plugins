#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Build a signed standard ZIP `.ygpack` modpack from plugins/ entries (reusing sign_plugin.py Ed25519)."""
from __future__ import annotations

import argparse
import base64
import datetime as _dt
import hashlib
import json
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sign_plugin as sp  # noqa: E402


STARTER_PACK_PLUGINS = [
    "provider.quark",
    "provider.uc",
    "provider.baidu",
    "provider.aliyun",
    "provider.lanzou",
    "provider.pan123",
    "strategy.smart-cloud-tuning",
    "postprocess.auto-organizer",
    "parser.github-mirror-accelerator",
    "userscript.web-media-helper",
    "engine.aria2-bridge",
]

ALL_CLOUD_DRIVES_PLUGINS = [
    "provider.aliyun",
    "provider.baidu",
    "provider.ctfile",
    "provider.feijipan",
    "provider.gdrive",
    "provider.guangya",
    "provider.ilanzou",
    "provider.jianguoyun",
    "provider.lanzou",
    "provider.mega",
    "provider.mobile139",
    "provider.onedrive",
    "provider.pan115",
    "provider.pan123",
    "provider.pikpak",
    "provider.quark",
    "provider.terabox",
    "provider.tianyi",
    "provider.uc",
    "provider.weiyun",
    "provider.wopan",
    "provider.xunlei",
    "strategy.smart-cloud-tuning",
    "postprocess.auto-organizer",
    "parser.github-mirror-accelerator",
    "userscript.web-media-helper",
    "engine.aria2-bridge",
    "engine.ytdlp-bridge",
]


def _resolve_permissions(pid: str, manifest: dict, script_bytes: bytes) -> list[str]:
    manifest_perms = manifest.get("permissions")
    if isinstance(manifest_perms, list) and len(manifest_perms) > 0:
        return [str(p) for p in manifest_perms]
    try:
        script_text = script_bytes.decode("utf-8-sig", errors="replace")
        declared = sp.extract_declared_permissions(script_text)
        if declared:
            return list(declared)
    except Exception:
        pass
    return []


def build_modpack(
    plugins_dir: Path,
    plugin_ids: list[str],
    out_path: Path,
    pack_id: str,
    pack_name: str,
    pack_version: str,
    author: str,
    trust_tier: str,
    key_path: Path | None,
    key_id: str,
) -> None:
    lock_entries = []
    payloads: list[tuple[str, bytes]] = []

    for pid in plugin_ids:
        pdir = plugins_dir / pid
        manifest = sp.read_json(pdir / "turbodl-plugin.json")
        script_name = manifest["entry"]["pluginClass"]
        script_bytes = (pdir / script_name).read_bytes()
        digest = hashlib.sha256(script_bytes).hexdigest()
        entry_file = f"plugins/{pid}.js"
        platforms = manifest.get("platforms")
        if not platforms:
            platforms = ["windows"] if pid.startswith("engine.") else ["windows", "android"]
        perms = _resolve_permissions(pid, manifest, script_bytes)
        lock_entries.append({
            "id": pid,
            "name": manifest.get("name") or pid,
            "version": manifest["version"],
            "entryFile": entry_file,
            "sha256": digest,
            "platforms": list(platforms),
            "capabilities": perms,
        })
        payloads.append((entry_file, script_bytes))

    lock = {
        "lockVersion": 1,
        "packId": pack_id,
        "packVersion": pack_version,
        "entries": lock_entries,
    }
    lock_bytes = (json.dumps(lock, ensure_ascii=False, indent=2) + "\n").encode("utf-8")

    manifest = {
        "schemaVersion": 1,
        "id": pack_id,
        "name": pack_name,
        "version": pack_version,
        "author": author,
        "trustTier": trust_tier,
        "createdAt": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "platforms": ["windows", "android"],
    }
    if key_path and key_path.is_file():
        backend, _ = sp._load_backend("auto")
        seed = sp.decode_private_key(key_path.read_text("utf-8"))
        sig = backend.sign(seed, lock_bytes)
        manifest["keyId"] = key_id
        manifest["signature"] = base64.b64encode(sig).decode("ascii")

    manifest_bytes = (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json", manifest_bytes)
        zf.writestr("lock.json", lock_bytes)
        for rel, data in payloads:
            zf.writestr(rel, data)
    print(f"BUILT {out_path} ({len(lock_entries)} plugins, signed={'signature' in manifest})")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--plugins-dir", default="plugins")
    ap.add_argument("--out", default="packs/starter-power-pack.ygpack")
    ap.add_argument("--id", default="starter-power-pack")
    ap.add_argument("--name", default="云取推荐增强整合包")
    ap.add_argument("--version", default="26.12.28")
    ap.add_argument("--author", default="YunGet")
    ap.add_argument("--trust-tier", default="official")
    ap.add_argument("--key", default="")
    ap.add_argument("--key-id", default="official-2026")
    ap.add_argument(
        "--preset",
        choices=("", "starter", "all-cloud-drives"),
        default="",
        help="预置整合包列表：starter 或 all-cloud-drives（22款网盘+通用跨端工具+桌面引擎桥接）",
    )
    ap.add_argument(
        "--plugins",
        nargs="+",
        default=None,
    )
    args = ap.parse_args()
    if args.plugins is not None:
        plugin_ids = args.plugins
    elif args.preset == "all-cloud-drives" or args.id == "all-cloud-drives":
        plugin_ids = list(ALL_CLOUD_DRIVES_PLUGINS)
    else:
        plugin_ids = list(STARTER_PACK_PLUGINS)
    build_modpack(
        plugins_dir=Path(args.plugins_dir),
        plugin_ids=plugin_ids,
        out_path=Path(args.out),
        pack_id=args.id,
        pack_name=args.name,
        pack_version=args.version,
        author=args.author,
        trust_tier=args.trust_tier,
        key_path=Path(args.key) if args.key else None,
        key_id=args.key_id,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
