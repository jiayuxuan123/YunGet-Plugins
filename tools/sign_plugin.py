#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""YunGet / TurboDL 插件市场签名工具（Ed25519）。

四个子命令
==========
  keygen  生成 Ed25519 密钥对（私钥 0600 落盘，公钥可直接进仓库）
  sign    对插件脚本签名 -> 输出可直接粘进 plugins.json 的 JSON 片段
  verify  用 keys/<keyId>.pub 验签（**这就是 App 侧验签逻辑的参考实现**），退出码 0/1
  index   扫 plugins/*/ 重新生成 plugins.json（含真实 sha256/signature，避免手抄出错）

签名载荷规范（唯一权威定义，改这里就要同步改 README）
=====================================================
**签名对象 = 脚本文件的原始字节（raw bytes），一个字节都不多、一个字节都不少。**

    signature = Ed25519_sign(privateKey, bytes_of(<script>.js))

即：不做行尾归一化、不剥 BOM、不做 Unicode 归一化、不重新编码、不追加换行、
不先算 sha256 再签摘要。`sha256` 字段与 `signature` 字段覆盖的是**同一串字节**，
所以 App 侧两条检查可以互相印证：

    sha256(下载到的字节) == versions[i].sha256        # 内容没被改
    Ed25519_verify(下载到的字节, signature, pubkey)   # 内容由私钥持有者发布

为什么这样定，而不是"对 sha256+元数据 再签"：
  1. App 侧实现最短（Java 一行 `sig.update(bytes)`），跨语言没有规范化不一致的风险；
  2. 只需保证"下载到的字节"与"签名时的字节"一致，这个不变式好验证（见下）；
  3. 元数据（version/id）的可信性用另一条更结实的路径保证 ——
     **脚本必须自己声明 `defineMeta({ id, version })`，App 安装前比对：
     脚本自报的 id/version 必须与索引里的 id/version 完全相等，否则拒绝安装/更新。**
     脚本字节受签名保护 => 脚本自报的 version 也受保护 => 索引无法把旧脚本标成新版本。

**字节稳定性要求（对仓库与发布流程的硬约束）**
  * 脚本文件必须 UTF-8（无 BOM）、换行统一 LF，见 `.gitattributes`（`*.js -text` 禁止 Git 改行尾）；
  * 发布后**不得**改写已发布版本的字节：改了字节就是改了签名，必须升版本号；
  * `tools/sign_plugin.py index` 会拦截"版本号没变但字节变了"的情况（除非显式 --allow-rebuild）。

keyId 与公钥的对应
==================
  * keyId 形如 `<用途>-<年份>`，如 `official-2026`（规则见 keys/README.md）；
  * 公钥文件 = `keys/<keyId>.pub`（PEM，SubjectPublicKeyInfo，标准 SPKI，Java/OpenSSL 都能读）；
  * 私钥文件 = `keys/<keyId>.key`（PEM，PKCS#8，**绝不进仓库**，已被 .gitignore 拦下）；
  * App 侧只需要公钥：`keyId` 选文件，`signature` + 公钥验签。

App 侧校验顺序（安装与更新**共用同一套**，更新时额外多一步 semver 比较）
====================================================================
  1. 取 `versions[0]`（索引内已按 semver 从新到旧排好）；它必须同时有 `sha256` 与 `signature`，缺任一 -> 拒绝；
  2. semver 比较：索引最新版本 **大于** 本地已装版本才更新（相等/更小都不动；禁止静默降级）；
  3. 按 keyId 找到公钥（内置或从 source.publicKeyUrl 拉取并校验）；
  4. 下载 downloadUrl 的**原始字节**；
  5. 校验 sha256(bytes) == versions[0].sha256（大小写不敏感地比十六进制）；
  6. Ed25519_verify(bytes, base64decode(signature), publicKey) == true；
  7. 解析脚本自报的 `defineMeta({ id, version })`：id/version 必须与索引条目逐字相等，否则拒绝；
  8. manifest 校验（结构与字段取值）+ `minHostVersion` <= 本机 App 版本 + 本机 TurboDL API 满足 manifest.turbodl；
  9. 任何一步失败 -> 拒绝安装/更新，且**不覆盖**已装版本（先落盘新文件、成功后再切换，见 App 现有实现）。

依赖说明
========
Ed25519 **不在 Python 标准库里**（`hashlib` 只有摘要算法，没有签名算法；`hashlib.new('ed25519')
在 Python 3.14 上也不存在）。因此本工具：
  * 优先使用 `cryptography`（若已安装，走它的经过审计的实现）；
  * 未安装时回退到本文件内置的 **纯标准库 RFC 8032 实现**（`_Ed25519Pure`，约 80 行，
    与 `cryptography` 逐字节对齐，可用 `selftest` 验证）。
两条路径产出的密钥/签名格式完全一致，都是标准 PKCS#8 私钥 + SPKI 公钥 + 64 字节裸签名。
"""
from __future__ import annotations

import argparse
import base64
import datetime as _datetime
import hashlib
import json
import os
import re
import sys
from pathlib import Path

# --------------------------------------------------------------------------- 常量与约定

TOOL_VERSION = "1.0.0"

#: 索引里签名载荷的标识串（写进 plugins.json 的 verification 块，供 App/审计者识别）
SIGNATURE_PAYLOAD_ID = "raw-script-bytes"
SIGNATURE_ALGORITHM = "ed25519"

#: 官方源默认的仓库位置（可用 --repo/--branch 覆盖）
DEFAULT_REPO = "jiayuxuan123/YunGet-Plugins"
DEFAULT_BRANCH = "main"

#: 索引格式版本：App 靠它判断兼容性。不兼容的改动必须 +1。
INDEX_SCHEMA_VERSION = 2

#: manifest 里允许的取值（与 TurboDL 的 turbodl-plugin.schema.json 保持一致）
MANIFEST_VERSION_ENUM = ("1.0", "2.0")
CATEGORY_ENUM = (
    "turbodl-backend",
    "turbodl-protocol",
    "turbodl-adapter",
    "turbodl-parser",
    "turbodl-hook",
    "turbodl-loader",
    # 宿主级（YunGet App）插件分类：它们不挂引擎的扩展点，挂的是 App 自己的契约。
    # yung-support：提供「支持开发」页条目（P7）。
    "yung-support",
)
ENTRY_LANGUAGE_ENUM = ("kotlin", "js", "wasm")

#: 支持条目（manifest.supportEntries）的合法 kind，与 App 侧 SupportEntry.Kind 对齐。
SUPPORT_ENTRY_KIND_ENUM = ("text", "image", "link", "copyable")

#: 单个插件允许声明的支持条目上限，与 App 侧 SupportEntries.MAX_ENTRIES_PER_PLUGIN 对齐
#:（超出的条目宿主会静默丢弃 —— 在发布前就拦住，比上线后"少了几条"可诊断得多）。
SUPPORT_ENTRY_MAX = 12

#: 引擎（turbo-plugin-js / moejs）认识的权限名；YunGet 默认只授予 http/crypto/log/time
ALL_ENGINE_PERMISSIONS = (
    "http", "crypto", "log", "storage", "time", "env", "timer",
    "secrets", "account", "fs", "webview", "ui", "strategy",
)
HOST_DEFAULT_GRANT = ("http", "crypto", "log", "time")

_ID_RE = re.compile(r"^[a-z0-9]+(\.[a-z0-9][a-z0-9-]*)+$")
_SEMVER_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?$")
_PROTOCOL_RE = re.compile(r"^[a-z][a-z0-9+.-]{0,31}$")
_CAPABILITY_RE = re.compile(r"^[a-z0-9]+(\.[a-z0-9-]+)+\.cap\.[a-z0-9][a-z0-9.-]*(?:@\d+\.\d+\.\d+)?$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


class ToolError(Exception):
    """用户可读的失败（打印 message，不打印 traceback）。"""


# --------------------------------------------------------------------------- Ed25519：PEM/DER

#: PKCS#8（私钥）与 SubjectPublicKeyInfo（公钥）在 Ed25519 下的固定 DER 头。
#: 结构见 RFC 8410：算法是 OID 1.3.101.112，私钥里的 CurvePrivateKey 是 32 字节裸种子。
_PKCS8_PREFIX = bytes.fromhex("302e020100300506032b657004220420")
_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")

_PRIVATE_LABEL = "PRIVATE KEY"
_PUBLIC_LABEL = "PUBLIC KEY"


def _pem_wrap(label: str, der: bytes) -> str:
    body = base64.b64encode(der).decode("ascii")
    lines = [body[i:i + 64] for i in range(0, len(body), 64)]
    return "-----BEGIN {0}-----\n{1}\n-----END {0}-----\n".format(label, "\n".join(lines))


def _pem_unwrap(text: str, expected_label: str) -> bytes:
    match = re.search(
        r"-----BEGIN ([A-Z0-9 ]+)-----\s*(.*?)\s*-----END \1-----",
        text,
        re.DOTALL,
    )
    if not match:
        raise ToolError("不是合法的 PEM（找不到 BEGIN/END 块）")
    label = match.group(1).strip()
    if label != expected_label:
        raise ToolError("PEM 类型不对：期望 {0}，实际 {1}".format(expected_label, label))
    try:
        return base64.b64decode(re.sub(r"\s+", "", match.group(2)), validate=True)
    except Exception as exc:  # noqa: BLE001 - 统一转成用户可读错误
        raise ToolError("PEM 里的 base64 解不开：{0}".format(exc)) from exc


def encode_private_pem(seed: bytes) -> str:
    """32 字节种子 -> PKCS#8 PEM（与 openssl/cryptography 输出一致）。"""
    if len(seed) != 32:
        raise ToolError("Ed25519 私钥种子必须是 32 字节，实际 {0}".format(len(seed)))
    return _pem_wrap(_PRIVATE_LABEL, _PKCS8_PREFIX + seed)


def encode_public_pem(public: bytes) -> str:
    """32 字节公钥 -> SPKI PEM。"""
    if len(public) != 32:
        raise ToolError("Ed25519 公钥必须是 32 字节，实际 {0}".format(len(public)))
    return _pem_wrap(_PUBLIC_LABEL, _SPKI_PREFIX + public)


def decode_private_key(text: str) -> bytes:
    """PKCS#8 PEM -> 32 字节种子；也接受 32 字节裸文件 / 64 位十六进制。

    允许 PEM 块前后有别的内容（从密码管理器里复制出来的往往带说明文字）。
    """
    stripped = text.strip()
    pem_start = stripped.find("-----BEGIN")
    if pem_start >= 0:
        der = _pem_unwrap(stripped[pem_start:], _PRIVATE_LABEL)
        if not der.startswith(_PKCS8_PREFIX) or len(der) != len(_PKCS8_PREFIX) + 32:
            raise ToolError("只支持未加密的 Ed25519 PKCS#8 私钥（RFC 8410）")
        return der[len(_PKCS8_PREFIX):]
    if re.fullmatch(r"[0-9a-fA-F]{64}", stripped):
        return bytes.fromhex(stripped)
    raw = _read_raw_bytes_file(stripped)
    if raw is not None and len(raw) == 32:
        return raw
    raise ToolError("无法识别的私钥格式：期望 PKCS#8 PEM（-----BEGIN PRIVATE KEY-----）或 32 字节裸种子")


def decode_public_key(text: str) -> bytes:
    """SPKI PEM -> 32 字节公钥；也接受 32 字节裸文件 / 64 位十六进制。"""
    stripped = text.strip()
    pem_start = stripped.find("-----BEGIN")
    if pem_start >= 0:
        der = _pem_unwrap(stripped[pem_start:], _PUBLIC_LABEL)
        if not der.startswith(_SPKI_PREFIX) or len(der) != len(_SPKI_PREFIX) + 32:
            raise ToolError("只支持 Ed25519 的 SubjectPublicKeyInfo 公钥")
        return der[len(_SPKI_PREFIX):]
    if re.fullmatch(r"[0-9a-fA-F]{64}", stripped):
        return bytes.fromhex(stripped)
    raw = _read_raw_bytes_file(stripped)
    if raw is not None and len(raw) == 32:
        return raw
    raise ToolError("无法识别的公钥格式：期望 PEM（-----BEGIN PUBLIC KEY-----）或 32 字节裸公钥")


def _read_raw_bytes_file(text: str):
    """文本本身若是存在的文件路径，则按二进制读回（支持裸 32 字节密钥文件）。"""
    candidate = Path(text)
    try:
        if candidate.is_file() and candidate.stat().st_size == 32:
            return candidate.read_bytes()
    except OSError:
        return None
    return None


# --------------------------------------------------------------------------- Ed25519：签名后端

class _Ed25519Pure(object):
    """纯标准库 Ed25519（RFC 8032），逐字节对齐 `cryptography` 的结果。

    这是 DJB/Ref10 参考实现的 Python 版写法，做了两处工程化改动：
      * 全部改成**迭代**（不递归），避免 255 层递归触碰 sys.setrecursionlimit；
      * 公钥解码加了 RFC 8032 §5.1.3 要求的严格检查（y < p、点在曲线上）。
    性能：签名/验签各 ~30ms（255 位模幂在 CPython 里是 C 实现），对"签名几个脚本"完全够用。
    """

    Q = 2 ** 255 - 19
    L = 2 ** 252 + 27742317777372353535851937790883648493

    def __init__(self):
        q = self.Q
        self.d = (-121665 * pow(121666, q - 2, q)) % q
        self.i = pow(2, (q - 1) // 4, q)
        by = (4 * pow(5, q - 2, q)) % q
        self.by = by
        self.bx = self._xrecover(by)
        self.b = (self.bx, by)

    # -- 曲线运算 ---------------------------------------------------------

    def _xrecover(self, y):
        q = self.Q
        xx = (y * y - 1) * pow(self.d * y * y + 1, q - 2, q)
        x = pow(xx, (q + 3) // 8, q)
        if (x * x - xx) % q != 0:
            x = (x * self.i) % q
        if x % 2 != 0:
            x = q - x
        return x

    def _on_curve(self, point):
        q = self.Q
        x, y = point
        return (-x * x + y * y - 1 - self.d * x * x * y * y) % q == 0

    def _add(self, p, q_):
        q = self.Q
        x1, y1 = p
        x2, y2 = q_
        t = self.d * x1 * x2 * y1 * y2
        x3 = (x1 * y2 + x2 * y1) * pow(1 + t, q - 2, q)
        y3 = (y1 * y2 + x1 * x2) * pow(1 - t, q - 2, q)
        return (x3 % q, y3 % q)

    def _scalarmult(self, point, scalar):
        """double-and-add（MSB 起），迭代实现；scalar=0 返回单位元 (0,1)。"""
        q = self.Q
        result = (0, 1)
        if scalar == 0:
            return result
        for bit in bin(scalar)[2:]:
            result = self._add(result, result)
            if bit == "1":
                result = self._add(result, point)
        return result

    # -- 编解码 -----------------------------------------------------------

    @staticmethod
    def _encodepoint(point):
        x, y = point
        bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
        return bytes(
            sum(bits[i * 8 + j] << j for j in range(8)) for i in range(32)
        )

    def _decodepoint(self, data):
        if len(data) != 32:
            raise ValueError("点必须是 32 字节")
        y = int.from_bytes(data, "little")
        sign = (y >> 255) & 1
        y &= (1 << 255) - 1
        if y >= self.Q:
            raise ValueError("y 不是规范编码（y >= p）")
        x = self._xrecover(y)
        if (x & 1) != sign:
            x = self.Q - x
        point = (x, y)
        if not self._on_curve(point):
            raise ValueError("点不在曲线上")
        return point

    # -- 对外接口 ---------------------------------------------------------

    def public_from_seed(self, seed: bytes) -> bytes:
        a = self._clamped_scalar(seed)
        return self._encodepoint(self._scalarmult(self.b, a))

    def _clamped_scalar(self, seed: bytes) -> int:
        h = hashlib.sha512(seed).digest()
        scalar = int.from_bytes(h[:32], "little")
        scalar &= (1 << 254) - 8          # 清掉低 3 位与最高位
        scalar |= 1 << 254                # 置位 bit 254
        return scalar

    def sign(self, seed: bytes, message: bytes) -> bytes:
        h = hashlib.sha512(seed).digest()
        a = self._clamped_scalar(seed)
        public = self._encodepoint(self._scalarmult(self.b, a))
        r = int.from_bytes(hashlib.sha512(h[32:] + message).digest(), "little") % self.L
        big_r = self._scalarmult(self.b, r)
        k = int.from_bytes(
            hashlib.sha512(self._encodepoint(big_r) + public + message).digest(),
            "little",
        ) % self.L
        s = (r + k * a) % self.L
        return self._encodepoint(big_r) + s.to_bytes(32, "little")

    def verify(self, public: bytes, message: bytes, signature: bytes) -> bool:
        if len(public) != 32 or len(signature) != 64:
            return False
        s = int.from_bytes(signature[32:], "little")
        if s >= self.L:
            return False
        try:
            point_a = self._decodepoint(public)
            point_r = self._decodepoint(signature[:32])
        except ValueError:
            return False
        k = int.from_bytes(
            hashlib.sha512(signature[:32] + public + message).digest(), "little"
        ) % self.L
        return self._scalarmult(self.b, s) == self._add(point_r, self._scalarmult(point_a, k))


class _Ed25519Cryptography(object):
    """`cryptography` 后端（存在就用它；两条路径产出的字节完全一致）。"""

    def __init__(self, ed25519_module, serialization_module):
        self._ed25519 = ed25519_module
        self._serialization = serialization_module

    def keygen(self):
        private = self._ed25519.Ed25519PrivateKey.generate()
        seed = private.private_bytes(
            encoding=self._serialization.Encoding.Raw,
            format=self._serialization.PrivateFormat.Raw,
            encryption_algorithm=self._serialization.NoEncryption(),
        )
        public = private.public_key().public_bytes(
            encoding=self._serialization.Encoding.Raw,
            format=self._serialization.PublicFormat.Raw,
        )
        return seed, public

    def public_from_seed(self, seed: bytes) -> bytes:
        return self._ed25519.Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(
            encoding=self._serialization.Encoding.Raw,
            format=self._serialization.PublicFormat.Raw,
        )

    def sign(self, seed: bytes, message: bytes) -> bytes:
        return self._ed25519.Ed25519PrivateKey.from_private_bytes(seed).sign(message)

    def verify(self, public: bytes, message: bytes, signature: bytes) -> bool:
        from cryptography.exceptions import InvalidSignature

        try:
            self._ed25519.Ed25519PublicKey.from_public_bytes(public).verify(signature, message)
            return True
        except InvalidSignature:
            return False


def _load_backend(prefer: str = "auto"):
    """返回 (backend, name)。prefer: auto | stdlib | cryptography。"""
    if prefer == "stdlib":
        return _Ed25519Pure(), "stdlib"
    try:
        from cryptography.hazmat.primitives.asymmetric import ed25519 as _ed
        from cryptography.hazmat.primitives import serialization as _ser
    except Exception:  # noqa: BLE001 - 缺依赖就走标准库
        if prefer == "cryptography":
            raise ToolError("指定了 --backend cryptography，但没有安装 cryptography")
        return _Ed25519Pure(), "stdlib"
    return _Ed25519Cryptography(_ed, _ser), "cryptography"


# --------------------------------------------------------------------------- semver

def parse_semver(text: str):
    match = _SEMVER_RE.match((text or "").strip())
    if not match:
        raise ToolError("版本号不是合法 semver：{0!r}（期望 MAJOR.MINOR.PATCH[.REV][-prerelease][+build]）".format(text))
    rev = int(match.group(4)) if match.group(4) is not None else 0
    return int(match.group(1)), int(match.group(2)), int(match.group(3)), rev, match.group(5)


def semver_sort_key(version: str):
    """可比较的排序键：数字段升序，且 ……-rc1 < 正式版（semver §11.4）；缺省第 4 段视为 0。"""
    major, minor, patch, rev, pre = parse_semver(version)
    if pre is None:
        pre_key = (1,)  # 正式版 > 任何预发布
    else:
        ids = []
        for part in pre.split("."):
            if part.isdigit():
                ids.append((0, int(part), ""))
            else:
                ids.append((1, 0, part))
        pre_key = (0, tuple(ids))
    return (major, minor, patch, rev, pre_key)


def compare_semver(a: str, b: str) -> int:
    ka, kb = semver_sort_key(a), semver_sort_key(b)
    return (ka > kb) - (ka < kb)


# --------------------------------------------------------------------------- 公共工具

def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_bytes(path: Path) -> bytes:
    try:
        return path.read_bytes()
    except OSError as exc:
        raise ToolError("读不了文件 {0}：{1}".format(path, exc)) from exc


def read_json(path: Path):
    text = read_bytes(path).decode("utf-8-sig")
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise ToolError("{0} 不是合法 JSON：{1}".format(path, exc)) from exc


def dump_json_atomic(path: Path, payload) -> None:
    """UTF-8 无 BOM、LF、缩进 2、键序按构造顺序 —— 保证重复生成的 diff 稳定。"""
    text = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_bytes(text.encode("utf-8"))
    os.replace(tmp, path)


def utc_now_iso() -> str:
    return _datetime.datetime.now(_datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def extract_declared_id(script: str):
    """读脚本自报的 id（与 App 的 PluginIds.extractDeclaredId 同口径）。"""
    body = _object_literal_body(script, "defineMeta")
    field = _string_field(body, "id")
    if field:
        return field
    match = re.search(r"""plugin\s*\.\s*id\s*=\s*(['"])([^'"]+)\1""", script)
    return match.group(2).strip() if match else None


def extract_declared_version(script: str):
    return _string_field(_object_literal_body(script, "defineMeta"), "version")


def extract_declared_name(script: str):
    return _string_field(_object_literal_body(script, "defineMeta"), "name")


def extract_declared_permissions(script: str):
    """读 `plugin.requires({ permissions: [...] })`；与 App 的正则口径保持一致。

    App 的 `PluginIds.objectLiteralBody` 只取第一个 `{...}`（不做完整 JS 解析），
    所以 `requires` 的对象字面量必须是**扁平**的（不能嵌套对象字面量），否则 App 读不到。
    """
    body = _object_literal_body(script, "requires")
    if not body:
        return []
    array_match = re.search(r"""(?<![\w$])permissions\s*:\s*\[([^\]]*)\]""", body)
    if array_match:
        return [
            item.strip()
            for item in re.findall(r"""['"]([^'"]*)['"]""", array_match.group(1))
            if item.strip()
        ]
    single = _string_field(body, "permissions")
    if single:
        return [token for token in re.split(r"[,\s]+", single.strip()) if token]
    return []


def _object_literal_body(script: str, call_name: str):
    match = re.search(r"""(?<![\w$]){0}\s*\(\s*\{{""".format(re.escape(call_name)), script)
    if not match:
        return None
    start = match.end()
    end = script.find("}", start)
    if end <= start:
        return None
    return script[start:end]


def _string_field(body, field: str):
    if not body:
        return None
    match = re.search(r"""(?<![\w$]){0}\s*:\s*(['"])([^'"]*)\1""".format(re.escape(field)), body)
    if not match:
        return None
    value = match.group(2).strip()
    return value or None


# --------------------------------------------------------------------------- manifest 校验

def validate_manifest(manifest, where: str):
    """按 turbodl-plugin.schema.json 校验（required / enum / pattern / additionalProperties）。

    返回问题列表（空 = 通过）。App 侧也要做同一套校验：manifest 是**未签名**的索引数据，
    只用来做结构合法性判断与展示，不能作为信任依据。
    """
    problems = []

    def bad(msg):
        problems.append("{0}: {1}".format(where, msg))

    if not isinstance(manifest, dict):
        bad("manifest 必须是 JSON 对象")
        return problems

    allowed = {
        "manifestVersion", "id", "name", "description", "version", "author", "homepage",
        "license", "category", "capabilities", "protocols", "turbodl", "entry", "artifact",
        "extensionPoints", "services", "supportEntries", "entryClass", "platforms", "permissions",
    }
    for key in manifest:
        if key not in allowed:
            bad("未知字段 {0!r}（schema 是 additionalProperties: false）".format(key))

    for required in ("manifestVersion", "id", "name", "version", "category", "turbodl", "entry"):
        if required not in manifest:
            bad("缺必填字段 {0!r}".format(required))

    if manifest.get("manifestVersion") not in MANIFEST_VERSION_ENUM:
        bad("manifestVersion 必须是 {0} 之一".format(list(MANIFEST_VERSION_ENUM)))

    plugin_id = manifest.get("id")
    if not isinstance(plugin_id, str) or not _ID_RE.match(plugin_id or ""):
        bad("id 不符合 ^[a-z0-9]+(\\.[a-z0-9][a-z0-9-]*)+$：{0!r}".format(plugin_id))
    elif len(plugin_id) < 3 or len(plugin_id) > 64:
        bad("id 长度必须在 3..64（宿主 App 的落盘规则）：{0!r}".format(plugin_id))

    if not isinstance(manifest.get("name"), str) or not manifest.get("name"):
        bad("name 必须是非空字符串")

    try:
        parse_semver(manifest.get("version"))
    except ToolError as exc:
        bad(str(exc))

    if manifest.get("category") not in CATEGORY_ENUM:
        bad("category 必须是 {0} 之一".format(list(CATEGORY_ENUM)))

    capabilities = manifest.get("capabilities")
    if capabilities is not None:
        if not isinstance(capabilities, list):
            bad("capabilities 必须是数组")
        else:
            if len(set(map(repr, capabilities))) != len(capabilities):
                bad("capabilities 不能有重复项")
            for item in capabilities:
                if not isinstance(item, str) or not _CAPABILITY_RE.match(item):
                    bad("capability 必须是命名空间形式 <ns>.cap.<name>：{0!r}".format(item))

    permissions = manifest.get("permissions")
    if permissions is not None:
        if not isinstance(permissions, list):
            bad("permissions 必须是数组")
        else:
            for item in permissions:
                if not isinstance(item, str) or item not in ALL_ENGINE_PERMISSIONS:
                    bad("permissions 必须是受支持的权限名 {0} 之一：{1!r}".format(list(ALL_ENGINE_PERMISSIONS), item))

    protocols = manifest.get("protocols")
    if protocols is not None:
        if not isinstance(protocols, list):
            bad("protocols 必须是数组")
        else:
            for item in protocols:
                if not isinstance(item, str) or not _PROTOCOL_RE.match(item):
                    bad("protocol 必须匹配 ^[a-z][a-z0-9+.-]{{0,31}}$：{0!r}".format(item))

    turbodl = manifest.get("turbodl")
    if not isinstance(turbodl, dict):
        bad("turbodl 必须是对象")
    else:
        for key in turbodl:
            if key not in ("apiMajor", "requiredApiVersion"):
                bad("turbodl 里未知字段 {0!r}".format(key))
        if not isinstance(turbodl.get("apiMajor"), int) or isinstance(turbodl.get("apiMajor"), bool) or turbodl.get("apiMajor", 0) < 1:
            bad("turbodl.apiMajor 必须是 >=1 的整数")
        if not re.match(r"^\d+\.\d+\.\d+$", str(turbodl.get("requiredApiVersion", ""))):
            bad("turbodl.requiredApiVersion 必须是 X.Y.Z")

    entry = manifest.get("entry")
    if not isinstance(entry, dict):
        bad("entry 必须是对象")
    else:
        for key in entry:
            if key not in ("language", "pluginClass"):
                bad("entry 里未知字段 {0!r}".format(key))
        if entry.get("language") not in ENTRY_LANGUAGE_ENUM:
            bad("entry.language 必须是 {0} 之一".format(list(ENTRY_LANGUAGE_ENUM)))
        if not isinstance(entry.get("pluginClass"), str) or not entry.get("pluginClass"):
            bad("entry.pluginClass 必须是非空字符串")

    # 入口类（L2 契约）：kotlin 插件必须在清单里声明入口类的全限定名，
    # 宿主装载时把-name交给 DexClassLoader（NativePluginSource 的"只有一跳"原则：
    # 不允许运行时扫 jar 找类，所以这个名字必须发布时就定死）。
    entry_class = manifest.get("entryClass")
    if entry_class is not None:
        if not isinstance(entry_class, str) or not entry_class.strip():
            bad("entryClass 必须是非空字符串（入口类的全限定名）")
    if isinstance(entry, dict) and entry.get("language") == "kotlin":
        if not entry_class:
            bad("entry.language=kotlin（L2）时必须声明 entryClass")

    artifact = manifest.get("artifact")
    if artifact is not None:
        if not isinstance(artifact, dict):
            bad("artifact 必须是对象")
        else:
            for key in artifact:
                if key not in ("type", "coordinates", "url"):
                    bad("artifact 里未知字段 {0!r}".format(key))
            if artifact.get("type") not in ("maven", "jar"):
                bad("artifact.type 必须是 maven 或 jar")
            if artifact.get("type") == "maven" and not artifact.get("coordinates"):
                bad("artifact.type=maven 时必须给 coordinates")
            if artifact.get("type") == "jar" and not artifact.get("url"):
                bad("artifact.type=jar 时必须给 url")

    for list_field in ("extensionPoints", "services"):
        value = manifest.get(list_field)
        if value is not None and not isinstance(value, list):
            bad("{0} 必须是数组".format(list_field))

    # 支持条目（P7）：宿主「支持开发」页的声明式内容。manifest 未被签名覆盖，
    # 这里只做结构校验；scheme 级别的安全判断（图片 URL 必须 http/https、图片路径
    # 必须在应用私有目录内）由宿主 SupportEntries.sanitize 在渲染前执行。
    entries = manifest.get("supportEntries")
    if entries is not None:
        if not isinstance(entries, list):
            bad("supportEntries 必须是数组")
        else:
            if len(entries) > SUPPORT_ENTRY_MAX:
                bad("supportEntries 超过上限 {0} 条（宿主会丢弃多出的部分）".format(SUPPORT_ENTRY_MAX))
            for idx, item in enumerate(entries):
                if not isinstance(item, dict):
                    bad("supportEntries[{0}] 必须是对象".format(idx))
                    continue
                for key in item:
                    if key not in ("title", "kind", "payload", "note"):
                        bad("supportEntries[{0}] 里未知字段 {1!r}".format(idx, key))
                title = item.get("title")
                if not isinstance(title, str) or not title.strip():
                    bad("supportEntries[{0}].title 必须是非空字符串".format(idx))
                kind = item.get("kind", "text")
                if kind not in SUPPORT_ENTRY_KIND_ENUM:
                    bad("supportEntries[{0}].kind 必须是 {1} 之一".format(idx, list(SUPPORT_ENTRY_KIND_ENUM)))
                payload = item.get("payload")
                if not isinstance(payload, str) or not payload.strip():
                    bad("supportEntries[{0}].payload 必须是非空字符串".format(idx))
                note = item.get("note")
                if note is not None and not isinstance(note, str):
                    bad("supportEntries[{0}].note 必须是字符串".format(idx))

    return problems


# --------------------------------------------------------------------------- 子命令：keygen

def cmd_keygen(args) -> int:
    key_id = args.key_id.strip()
    if not re.match(r"^[a-z0-9][a-z0-9._-]*$", key_id):
        raise ToolError("keyId 只允许小写字母/数字/._- ：{0!r}".format(key_id))

    out_dir = Path(args.out_dir)
    private_path = out_dir / (key_id + ".key")
    public_path = out_dir / (key_id + ".pub")

    if not args.force:
        for path in (private_path, public_path):
            if path.exists():
                raise ToolError("{0} 已存在（要覆盖请加 --force）".format(path))

    backend, backend_name = _load_backend(args.backend)
    if hasattr(backend, "keygen"):
        seed, public = backend.keygen()
    else:
        seed = os.urandom(32)
        public = backend.public_from_seed(seed)

    out_dir.mkdir(parents=True, exist_ok=True)
    # os.open(..., 0o600)：文件从诞生起就只有属主可读写（不像 write 之后再 chmod 有窗口期）
    # 私钥文件写成**标准** PKCS#8 PEM：头部不加任何说明文字，openssl / cryptography / ssh 都能直接读。
    fd = os.open(str(private_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(encode_private_pem(seed))
    try:
        os.chmod(str(private_path), 0o600)
    except OSError:
        pass  # Windows 上 chmod 基本无效，只能靠目录权限（下面会提示）
    public_path.write_text(encode_public_pem(public), encoding="utf-8", newline="\n")

    print("已生成 Ed25519 密钥对（后端：{0}）".format(backend_name))
    print("  私钥  {0}  （权限 600，**绝不进仓库**）".format(private_path))
    print("  公钥  {0}  （可提交，keyId={1}）".format(public_path, key_id))
    print("  指纹  SHA-256(公钥) = {0}".format(sha256_hex(public)))
    print()
    print("下一步：")
    print("  1) 备份私钥（离线/密码管理器），丢失后**无法**再签同一个 keyId 的更新；")
    print("  2) 确认 `git status` 里没有私钥：{0}".format(private_path))
    print("  3) 签名示例：python tools/sign_plugin.py sign <脚本> --key {0} --key-id {1}".format(private_path, key_id))
    return 0


# --------------------------------------------------------------------------- 子命令：sign

def sign_script(script_path: Path, key_path: Path, key_id: str, backend):
    data = read_bytes(script_path)
    seed = decode_private_key(read_bytes(key_path).decode("utf-8-sig"))
    signature = backend.sign(seed, data)
    return {
        "sha256": sha256_hex(data),
        "sizeBytes": len(data),
        "signature": base64.b64encode(signature).decode("ascii"),
        "keyId": key_id,
    }


def cmd_sign(args) -> int:
    backend, backend_name = _load_backend(args.backend)
    script_path = Path(args.script)
    if not script_path.is_file():
        raise ToolError("脚本不存在：{0}".format(script_path))
    key_path = Path(args.key)
    if not key_path.is_file():
        raise ToolError("私钥不存在：{0}".format(key_path))

    result = sign_script(script_path, key_path, args.key_id, backend)
    if args.compact:
        print(json.dumps(result, ensure_ascii=False, separators=(",", ":")))
    else:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    if not args.quiet:
        sys.stderr.write(
            "[sign] 载荷 = {0} 的**原始字节**（{1} 字节），后端 = {2}\n".format(
                script_path, result["sizeBytes"], backend_name
            )
        )
    return 0


# --------------------------------------------------------------------------- 子命令：verify

def load_public_key(key_id: str, keys_dir: Path, explicit_path: Path = None):
    if explicit_path is not None:
        path = Path(explicit_path)
    else:
        if not re.match(r"^[a-z0-9][a-z0-9._-]*$", key_id or ""):
            raise ToolError("keyId 非法：{0!r}".format(key_id))
        path = keys_dir / (key_id + ".pub")
    if not path.is_file():
        raise ToolError("找不到公钥文件：{0}".format(path))
    return path, decode_public_key(path.read_text(encoding="utf-8-sig"))


def _verify_index(args, backend, backend_name: str) -> int:
    index_path = Path(args.index)
    if not index_path.is_file():
        raise ToolError("索引文件不存在：{0}".format(index_path))
    index_doc = read_json(index_path)
    plugins = index_doc.get("plugins") or []
    if not isinstance(plugins, list) or not plugins:
        raise ToolError("索引中没有 plugins 条目：{0}".format(index_path))

    plugins_dir = Path(args.plugins_dir) if args.plugins_dir else (index_path.resolve().parent / "plugins")
    keys_dir = Path(args.keys_dir)
    key_cache = {}

    ok_count = 0
    fail_count = 0
    for entry in plugins:
        pid = entry.get("id") or "<unknown>"
        versions = entry.get("versions") or []
        if not versions:
            print("FAIL {0}: 缺少 versions".format(pid))
            fail_count += 1
            continue
        latest = versions[0]
        ver = latest.get("version") or "?"
        sig_b64 = (latest.get("signature") or "").strip()
        sha_expected = (latest.get("sha256") or "").strip().lower()
        key_id = (latest.get("keyId") or args.key_id or "").strip()
        if not sig_b64 or not sha_expected or not key_id:
            print("FAIL {0}@{1}: 缺少 signature/sha256/keyId".format(pid, ver))
            fail_count += 1
            continue
        try:
            signature = base64.b64decode(sig_b64, validate=True)
        except Exception as exc:  # noqa: BLE001
            print("FAIL {0}@{1}: signature 不是合法 base64 ({2})".format(pid, ver, exc))
            fail_count += 1
            continue
        if len(signature) != 64:
            print("FAIL {0}@{1}: signature 长度非 64 字节 ({2})".format(pid, ver, len(signature)))
            fail_count += 1
            continue

        # 定位本地脚本/载荷文件
        script_path = None
        dl_url = latest.get("downloadUrl") or ""
        if "/plugins/" in dl_url:
            rel = dl_url.split("/plugins/", 1)[1].split("?", 1)[0]
            from urllib.parse import unquote
            candidate = plugins_dir / unquote(rel)
            if candidate.is_file():
                script_path = candidate
        if script_path is None:
            manifest_path = plugins_dir / pid / "turbodl-plugin.json"
            if manifest_path.is_file():
                m = read_json(manifest_path)
                e = m.get("entry") or {}
                if e.get("pluginClass"):
                    candidate = plugins_dir / pid / e["pluginClass"]
                    if candidate.is_file():
                        script_path = candidate
        if script_path is None:
            print("FAIL {0}@{1}: 找不到本地载荷文件".format(pid, ver))
            fail_count += 1
            continue

        if key_id not in key_cache:
            key_cache[key_id] = load_public_key(key_id, keys_dir, args.public_key)
        _, public = key_cache[key_id]

        data = read_bytes(script_path)
        sha_actual = sha256_hex(data)
        if sha_actual != sha_expected:
            print("FAIL {0}@{1}: sha256 不匹配 (expected={2}, actual={3})".format(
                pid, ver, sha_expected[:12], sha_actual[:12]
            ))
            fail_count += 1
            continue
        if not backend.verify(public, data, signature):
            print("FAIL {0}@{1}: Ed25519 验签失败 (keyId={2})".format(pid, ver, key_id))
            fail_count += 1
            continue
        print("OK   {0}@{1} ({2}, {3} bytes, keyId={4})".format(pid, ver, script_path.name, len(data), key_id))
        ok_count += 1

    print("summary  : {0} OK, {1} FAIL (backend={2})".format(ok_count, fail_count, backend_name))
    return 0 if fail_count == 0 else 1


def cmd_verify(args) -> int:
    backend, backend_name = _load_backend(args.backend)
    if args.index:
        return _verify_index(args, backend, backend_name)

    if not args.script or not args.signature or not args.key_id:
        raise ToolError("单文件验签需要同时提供 script、--signature 和 --key-id；批量验签请使用 --index plugins.json")

    script_path = Path(args.script)
    if not script_path.is_file():
        raise ToolError("脚本不存在：{0}".format(script_path))

    try:
        signature = base64.b64decode(args.signature.strip(), validate=True)
    except Exception as exc:  # noqa: BLE001
        raise ToolError("signature 不是合法 base64：{0}".format(exc)) from exc
    if len(signature) != 64:
        raise ToolError("Ed25519 签名必须是 64 字节，实际 {0} 字节".format(len(signature)))

    key_path, public = load_public_key(args.key_id, Path(args.keys_dir), args.public_key)
    data = read_bytes(script_path)

    ok = backend.verify(public, data, signature)
    print("script   : {0}（{1} 字节）".format(script_path, len(data)))
    print("sha256   : {0}".format(sha256_hex(data)))
    print("keyId    : {0}  <- {1}".format(args.key_id, key_path))
    print("payload  : {0}".format(SIGNATURE_PAYLOAD_ID))
    print("backend  : {0}".format(backend_name))
    print("result   : {0}".format("OK 验签通过" if ok else "FAIL 验签失败"))
    return 0 if ok else 1


# --------------------------------------------------------------------------- 子命令：index

MARKET_ONLY_KEYS = {
    "summary", "description", "tags", "minHostVersion", "changelog", "releasedAt", "permissions", "platforms",
}


def _raw_url(raw_base: str, repo_path: str) -> str:
    from urllib.parse import quote

    return raw_base + "/" + "/".join(quote(part) for part in repo_path.split("/"))


def _plugin_dir_for_script(plugin_dir: Path, manifest: dict):
    """按 entry.language 定位插件载荷：js=脚本文件，kotlin=插件目录内的 jar 文件。"""
    entry = manifest.get("entry") or {}
    language = entry.get("language")
    plugin_class = entry.get("pluginClass") or ""
    if language not in ENTRY_LANGUAGE_ENUM:
        return None, language
    # 允许写成 "main.js" 或 "./main.js"；不接受跳出插件目录的路径
    relative = plugin_class.lstrip("./")
    if relative.startswith("/") or ".." in Path(relative).parts:
        raise ToolError("entry.pluginClass 不允许是绝对路径或包含 .. ：{0!r}".format(plugin_class))
    expected_suffix = ".js" if language == "js" else (".wasm" if language == "wasm" else ".jar")
    if not relative.endswith(expected_suffix):
        raise ToolError(
            "{0} 插件的 entry.pluginClass 必须是插件目录内的{1}文件名（如 {2}），实际 {3!r}".format(
                language,
                "脚本" if language == "js" else ("WASM 模块" if language == "wasm" else "jar 包"),
                "parser.example-cloud.js" if language == "js" else ("plugin.wasm" if language == "wasm" else "<id>.jar"),
                plugin_class,
            )
        )
    return plugin_dir / relative, language


def _build_version_entry(plugin_dir: Path, manifest: dict, market: dict, backend, seed: bytes,
                         key_id: str, raw_base: str, repo_path: str, now_iso: str,
                         previous: dict, allow_rebuild: bool, warnings: list):
    script_path, language = _plugin_dir_for_script(plugin_dir, manifest)
    if script_path is None:
        raise ToolError(
            "entry.language 必须是 {0} 之一：{1}".format(list(ENTRY_LANGUAGE_ENUM), plugin_dir.name)
        )
    if not script_path.is_file():
        raise ToolError("插件载荷文件不存在：{0}".format(script_path))

    data = read_bytes(script_path)
    digest = sha256_hex(data)
    size = len(data)
    version = manifest["version"]

    declared_id = None
    declared_version = None
    script_permissions = []
    if language == "js":
        # JS 专有校验：脚本自报身份（defineMeta）。签名字节对 kotlin jar 同样覆盖，
        # 但 jar 没有 defineMeta —— 身份一致性由 manifest.entryClass 与 App 侧
        # 装载时的入口类校验兜底（见 MarketClient 的 native 分支）。
        script_text = data.decode("utf-8-sig")
        declared_id = extract_declared_id(script_text)
        declared_version = extract_declared_version(script_text)
        declared_name = extract_declared_name(script_text)

        if declared_id != manifest["id"]:
            raise ToolError(
                "{0}：脚本自报 id（{1!r}）与 manifest.id（{2!r}）不一致；"
                "App 安装时会因为这条比对拒绝该插件".format(plugin_dir.name, declared_id, manifest["id"])
            )
        if declared_version != version:
            raise ToolError(
                "{0}：脚本自报 version（{1!r}）与 manifest.version（{2!r}）不一致；"
                "脚本自报版本是「版本号受签名保护」的唯一依据，必须逐字相等".format(
                    plugin_dir.name, declared_version, version
                )
            )
        script_permissions = extract_declared_permissions(script_text)
    elif language == "wasm":
        if len(data) < 8 or data[:4] != b"\x00asm":
            raise ToolError(
                "{0}：WASM 载荷魔数无效（期望 \\x00asm）".format(plugin_dir.name)
            )
        wasm_manifest_path = plugin_dir / "manifest.json"
        if wasm_manifest_path.is_file():
            wm = read_json(wasm_manifest_path)
            if wm.get("id") and wm.get("id") != manifest["id"]:
                raise ToolError(
                    "{0}：manifest.json id（{1!r}）与 turbodl-plugin.json id（{2!r}）不一致".format(
                        plugin_dir.name, wm.get("id"), manifest["id"]
                    )
                )
            if wm.get("version") and wm.get("version") != version:
                raise ToolError(
                    "{0}：manifest.json version（{1!r}）与 turbodl-plugin.json version（{2!r}）不一致".format(
                        plugin_dir.name, wm.get("version"), version
                    )
                )
        script_permissions = list(manifest.get("permissions") or [])

    if previous and previous.get("sha256") and previous["sha256"] != digest and not allow_rebuild:
        raise ToolError(
            "{0} {1}：版本号没变，但脚本字节变了（sha256 {2} -> {3}）。\n"
            "  已发布版本的字节不可改写（否则等于换掉了签名覆盖的内容）。\n"
            "  正确做法：改 manifest.version 与脚本里的 defineMeta({{version}})，升版本号。\n"
            "  如果确认是发布前的返工，加 --allow-rebuild 明确表示知情。".format(
                plugin_dir.name, version, previous["sha256"][:12], digest[:12]
            )
        )

    market_permissions = market.get("permissions") or []
    if script_permissions and market_permissions and list(script_permissions) != list(market_permissions):
        warnings.append(
            "{0}：market.json.permissions={1} 与脚本 plugin.requires={2} 不一致，采用脚本的".format(
                plugin_dir.name, market_permissions, script_permissions
            )
        )
    permissions = script_permissions or list(market_permissions)

    unknown = [p for p in permissions if p not in ALL_ENGINE_PERMISSIONS]
    if unknown:
        warnings.append("{0}：脚本声明了引擎不认识的权限 {1}".format(plugin_dir.name, unknown))
    not_granted = [p for p in permissions if p not in HOST_DEFAULT_GRANT]
    if not_granted:
        warnings.append(
            "{0}：声明了 {1}，但 YunGet 默认只授予 {2}；宿主会在加载时拒绝这些能力".format(
                plugin_dir.name, not_granted, list(HOST_DEFAULT_GRANT)
            )
        )

    released_at = market.get("releasedAt")
    changelog = market.get("changelog", "")
    if previous and previous.get("sha256") == digest and previous.get("version") == version:
        # 同一版本、同一字节：保留原有的时间/日志，避免重复生成导致索引抖动
        released_at = previous.get("releasedAt", released_at)
        changelog = previous.get("changelog", changelog)
    if not released_at:
        released_at = now_iso
    _validate_timestamp(released_at, "releasedAt")

    min_host = market.get("minHostVersion")
    if not min_host:
        raise ToolError(
            "{0}：market.json 缺 minHostVersion（宿主最低版本，App 低于它就不给装）".format(plugin_dir.name)
        )
    parse_semver(min_host)

    signature = base64.b64encode(backend.sign(seed, data)).decode("ascii")
    return {
        "version": version,
        "releasedAt": released_at,
        "downloadUrl": _raw_url(raw_base, repo_path + "/" + script_path.name),
        "sha256": digest,
        "sizeBytes": size,
        "minHostVersion": min_host,
        "entryLanguage": language,
        "permissions": permissions,
        "signature": signature,
        "keyId": key_id,
        "changelog": changelog,
        # 额外字段（App 可忽略）：该版本的 manifest 快照，供详情页/兼容性判断，避免二次请求
        "manifest": manifest,
    }


def _validate_timestamp(text: str, label: str):
    if not re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$", str(text or "")):
        raise ToolError("{0} 必须是 UTC ISO-8601 形如 2026-10-09T00:00:00Z，实际 {1!r}".format(label, text))


def _build_index(args, backend, seed: bytes):
    plugins_dir = Path(args.plugins_dir)
    if not plugins_dir.is_dir():
        raise ToolError("插件目录不存在：{0}".format(plugins_dir))

    out_path = Path(args.out)
    previous_index = read_json(out_path) if out_path.is_file() else {}
    previous_by_id = {}
    for entry in previous_index.get("plugins") or []:
        if isinstance(entry, dict) and entry.get("id"):
            previous_by_id[entry["id"]] = entry

    raw_base = args.raw_base or "https://raw.githubusercontent.com/{0}/{1}".format(args.repo, args.branch)
    tree_base = "https://github.com/{0}/tree/{1}".format(args.repo, args.branch)
    blob_base = "https://github.com/{0}/blob/{1}".format(args.repo, args.branch)

    warnings = []
    plugins = []
    seen_ids = set()
    for plugin_dir in sorted(p for p in plugins_dir.iterdir() if p.is_dir()):
        manifest_path = plugin_dir / "turbodl-plugin.json"
        if not manifest_path.is_file():
            warnings.append("{0}/ 没有 turbodl-plugin.json，跳过".format(plugin_dir.name))
            continue
        manifest = read_json(manifest_path)
        problems = validate_manifest(manifest, str(plugin_dir.name))
        if problems:
            raise ToolError("manifest 校验失败：\n  - " + "\n  - ".join(problems))

        plugin_id = manifest["id"]
        if plugin_id in seen_ids:
            raise ToolError("重复的插件 id：{0}".format(plugin_id))
        seen_ids.add(plugin_id)
        if plugin_dir.name != plugin_id:
            raise ToolError(
                "目录名必须等于 manifest.id（App/工具靠它定位）：目录 {0!r} vs id {1!r}".format(
                    plugin_dir.name, plugin_id
                )
            )

        market_path = plugin_dir / "market.json"
        market = read_json(market_path) if market_path.is_file() else {}
        if market:
            unknown_market = set(market) - MARKET_ONLY_KEYS
            if unknown_market:
                raise ToolError(
                    "{0}/market.json 里有未知字段 {1}（只放 manifest 没有的市场字段：{2}）".format(
                        plugin_dir.name, sorted(unknown_market), sorted(MARKET_ONLY_KEYS)
                    )
                )

        previous_entry = previous_by_id.get(plugin_id) or {}
        previous_versions = {
            item.get("version"): item
            for item in (previous_entry.get("versions") or [])
            if isinstance(item, dict) and item.get("version")
        }
        repo_path = "plugins/" + plugin_id
        current = _build_version_entry(
            plugin_dir, manifest, market, backend, seed, args.key_id,
            raw_base, repo_path, args.generated_at, previous_versions.get(manifest["version"]),
            args.allow_rebuild, warnings,
        )

        versions = [current]
        for item in previous_entry.get("versions") or []:
            if isinstance(item, dict) and item.get("version") not in (None, current["version"]):
                versions.append(item)
        versions.sort(key=lambda item: semver_sort_key(item["version"]), reverse=True)

        plugins.append({
            "id": plugin_id,
            # 能力级别（P20）：直接由清单的 entry.language 推导，不另开一个要作者填的字段 ——
            # 那个字段只会与 entry 打架，而两个字段说法不一致时没人知道该信哪个。
            # "js" → L1（沙箱内、可热加载）；"kotlin" → L2（宿主进程内、需重启才生效）。
            "level": "js" if (manifest.get("entry") or {}).get("language", "js") == "js" else "native",
            "name": manifest["name"],
            "summary": market.get("summary") or manifest.get("description") or manifest["name"],
            "description": market.get("description") or manifest.get("description") or "",
            "author": manifest.get("author") or "",
            "license": manifest.get("license") or "",
            "category": manifest["category"],
            "protocols": list(manifest.get("protocols") or []),
            "capabilities": list(manifest.get("capabilities") or []),
            "platforms": list(manifest.get("platforms") or market.get("platforms") or ["windows", "android"]),
            "abiMajor": int((manifest.get("turbodl") or {}).get("apiMajor", 1)),
            "tags": list(market.get("tags") or []),
            "homepage": manifest.get("homepage") or tree_base + "/" + repo_path,
            "sourceUrl": tree_base + "/" + repo_path,
            "manifestUrl": _raw_url(raw_base, repo_path + "/turbodl-plugin.json"),
            "versions": versions,
            "_dir": plugin_dir,
        })

    for plugin in plugins:
        plugin.pop("_dir", None)

    removed = sorted(set(previous_by_id) - seen_ids)
    if removed:
        warnings.append("以下插件已在目录里消失，本次从索引移除（对应版本历史一并移除）：{0}".format(removed))

    plugins.sort(key=lambda item: item["id"])
    _check_index_entries(plugins, args.key_id)

    index = {
        "schemaVersion": INDEX_SCHEMA_VERSION,
        "generatedAt": args.generated_at,
        "source": {
            "id": args.source_id,
            "name": args.source_name,
            "trustLevel": args.trust_level,
            "homepage": "https://github.com/{0}".format(args.repo),
            "publicKeyUrl": _raw_url(raw_base, "keys/{0}.pub".format(args.key_id)),
            "keyIds": [args.key_id],
        },
        "verification": {
            "algorithm": SIGNATURE_ALGORITHM,
            "payload": SIGNATURE_PAYLOAD_ID,
            "keyIdField": "keyId",
            "signatureField": "signature",
            "publicKeyUrl": _raw_url(raw_base, "keys/{0}.pub".format(args.key_id)),
            "doc": "对下载到的脚本**原始字节**验签；sha256 与 signature 覆盖同一串字节；"
                   "另需比对脚本自报 defineMeta({id,version}) 与索引条目相等",
        },
        "plugins": plugins,
    }
    return index, previous_index, out_path, warnings, blob_base


def _check_index_entries(plugins: list, key_id: str):
    """索引自检：最新的那个版本必须带 sha256 + signature，否则 App 必须拒绝更新。"""
    for plugin in plugins:
        versions = plugin["versions"]
        if not versions:
            raise ToolError("{0}：versions 为空".format(plugin["id"]))
        for item in versions:
            for field in ("version", "releasedAt", "downloadUrl", "sha256", "sizeBytes",
                          "minHostVersion", "signature", "keyId", "permissions", "entryLanguage"):
                if field not in item:
                    raise ToolError("{0} {1}：缺字段 {2}".format(plugin["id"], item.get("version"), field))
            if not _HEX64_RE.match(item["sha256"]):
                raise ToolError("{0} {1}：sha256 必须是 64 位小写十六进制".format(plugin["id"], item["version"]))
            try:
                base64.b64decode(item["signature"], validate=True)
            except Exception as exc:  # noqa: BLE001
                raise ToolError("{0} {1}：signature 不是合法 base64".format(plugin["id"], item["version"])) from exc
            if item["keyId"] != key_id:
                raise ToolError(
                    "{0} {1}：keyId={2} 不是本次签名用的 {3}（轮换密钥后必须重新签所有版本）".format(
                        plugin["id"], item["version"], item["keyId"], key_id
                    )
                )


def cmd_index(args) -> int:
    backend, backend_name = _load_backend(args.backend)
    key_path = Path(args.key)
    if not key_path.is_file():
        raise ToolError("私钥不存在：{0}".format(key_path))
    seed = decode_private_key(read_bytes(key_path).decode("utf-8-sig"))
    if args.generated_at is None:
        args.generated_at = utc_now_iso()
    _validate_timestamp(args.generated_at, "generatedAt")

    index, previous_index, out_path, warnings, blob_base = _build_index(args, backend, seed)

    for warning in warnings:
        sys.stderr.write("[warn] {0}\n".format(warning))

    if args.check:
        if not previous_index:
            sys.stderr.write("[check] 索引文件不存在：{0}\n".format(out_path))
            return 1
        before = dict(previous_index)
        after = dict(index)
        before.pop("generatedAt", None)
        after.pop("generatedAt", None)
        if json.dumps(before, sort_keys=True, ensure_ascii=False) != json.dumps(after, sort_keys=True, ensure_ascii=False):
            sys.stderr.write(
                "[check] plugins.json 与 plugins/ 下的内容不一致（跑一次 `index` 重新生成）\n"
            )
            return 1
        print("[check] OK：plugins.json 与 plugins/ 一致（{0} 个插件）".format(len(index["plugins"])))
        return 0

    dump_json_atomic(out_path, index)
    total_versions = sum(len(p["versions"]) for p in index["plugins"])
    print("已生成 {0}（后端 {1}）".format(out_path, backend_name))
    for plugin in index["plugins"]:
        newest = plugin["versions"][0]
        print("  {0:<28} {1:<10} {2} 个版本  sha256={3}…".format(
            plugin["id"], newest["version"], len(plugin["versions"]), newest["sha256"][:12]
        ))
    print("  共 {0} 个插件 / {1} 个版本；签名 keyId={2}".format(
        len(index["plugins"]), total_versions, args.key_id
    ))
    print("  下一步：python tools/sign_plugin.py verify <脚本> --signature <上面某个 signature> --key-id {0}".format(args.key_id))
    return 0


# --------------------------------------------------------------------------- 子命令：selftest

#: RFC 8032 §7.1 官方测试向量（TEST 1 / TEST 2 / TEST 3）
_RFC8032_VECTORS = (
    (
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
)


def cmd_selftest(args) -> int:
    failures = []

    print("== RFC 8032 测试向量（纯标准库实现）==")
    pure = _Ed25519Pure()
    for index, (seed_hex, public_hex, message_hex, signature_hex) in enumerate(_RFC8032_VECTORS, start=1):
        seed = bytes.fromhex(seed_hex)
        message = bytes.fromhex(message_hex)
        expected_public = bytes.fromhex(public_hex)
        expected_signature = bytes.fromhex(signature_hex)
        public = pure.public_from_seed(seed)
        signature = pure.sign(seed, message)
        ok = (public == expected_public and signature == expected_signature
              and pure.verify(expected_public, message, expected_signature))
        print("  TEST {0}: {1}".format(index, "OK" if ok else "FAIL"))
        if not ok:
            failures.append("RFC 8032 TEST {0}".format(index))

    print("== PEM 编解码往返 ==")
    seed = os.urandom(32)
    public = pure.public_from_seed(seed)
    round_trip = (decode_private_key(encode_private_pem(seed)) == seed
                  and decode_public_key(encode_public_pem(public)) == public)
    print("  PKCS#8 / SPKI: {0}".format("OK" if round_trip else "FAIL"))
    if not round_trip:
        failures.append("PEM 往返")

    print("== 与 cryptography 交叉验证（若可用）==")
    try:
        crypto_backend, name = _load_backend("cryptography")
    except ToolError:
        print("  跳过：未安装 cryptography")
    else:
        print("  后端: {0}".format(name))
        for index in range(4):
            seed = os.urandom(32)
            message = os.urandom(1 + index * 37)
            pure_public = pure.public_from_seed(seed)
            crypto_public = crypto_backend.public_from_seed(seed)
            pure_signature = pure.sign(seed, message)
            crypto_signature = crypto_backend.sign(seed, message)
            checks = [
                ("公钥一致", pure_public == crypto_public),
                ("签名一致", pure_signature == crypto_signature),
                ("cryptography 验标准库签名", crypto_backend.verify(pure_public, message, pure_signature)),
                ("标准库验 cryptography 签名", pure.verify(crypto_public, message, crypto_signature)),
                ("篡改后必须失败", not pure.verify(pure_public, message + b"x", pure_signature)),
            ]
            for label, ok in checks:
                if not ok:
                    failures.append("交叉验证 #{0} {1}".format(index + 1, label))
            print("  样本 {0}: {1}".format(index + 1, "OK" if all(ok for _, ok in checks) else "FAIL"))

    print("== semver 比较 ==")
    cases = [
        ("1.0.0", "1.0.1", -1),
        ("1.2.0", "1.10.0", -1),
        ("2.0.0", "1.9.9", 1),
        ("1.0.0", "1.0.0", 0),
        ("1.0.0-rc.1", "1.0.0", -1),
        ("1.0.0-alpha", "1.0.0-beta", -1),
        ("1.0.0+build.9", "1.0.0", 0),
        ("1.0.0-rc.2", "1.0.0-rc.10", -1),
        ("2.8.22", "26.12.28", -1),
        ("27.01.15", "27.01.15.1", -1),
        ("27.01.15-beta.1", "27.01.15", -1),
        ("27.01.15", "27.1.15", 0),
        ("27.01.15.0", "27.01.15", 0),
        ("27.01.15.1", "27.01.15.2", -1),
        ("27.01.15.1-beta.1", "27.01.15.1", -1),
        ("27.01.15-beta.1+build.2", "27.01.15-beta.1", 0),
    ]
    bad_cases = []
    for left, right, expected in cases:
        actual = compare_semver(left, right)
        if actual != expected:
            bad_cases.append((left, right, expected, actual))
    print("  {0} 组比较：{1}".format(len(cases), "OK" if not bad_cases else "FAIL {0}".format(bad_cases)))
    if bad_cases:
        failures.append("semver 比较")

    print()
    if failures:
        print("SELFTEST FAILED: {0}".format(failures))
        return 1
    print("SELFTEST OK")
    return 0


# --------------------------------------------------------------------------- CLI

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sign_plugin.py",
        description="YunGet 插件市场 Ed25519 签名工具（签名对象 = 脚本原始字节）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__.split("依赖说明")[0],
    )
    sub = parser.add_subparsers(dest="command", required=True)

    def add_backend(p):
        p.add_argument("--backend", choices=("auto", "stdlib", "cryptography"), default="auto",
                       help="Ed25519 实现：auto=有 cryptography 就用（默认）")

    keygen = sub.add_parser("keygen", help="生成 Ed25519 密钥对")
    keygen.add_argument("--key-id", required=True, help="密钥 id，如 official-2026")
    keygen.add_argument("--out-dir", default="keys", help="输出目录（默认 keys/）")
    keygen.add_argument("--force", action="store_true", help="覆盖已存在的密钥文件")
    add_backend(keygen)
    keygen.set_defaults(func=cmd_keygen)

    sign = sub.add_parser("sign", help="签名脚本，输出可粘进 plugins.json 的 JSON")
    sign.add_argument("script", help="脚本路径，如 plugins/parser.example-cloud/parser.example-cloud.js")
    sign.add_argument("--key", required=True, help="私钥路径（PKCS#8 PEM），如 keys/official-2026.key")
    sign.add_argument("--key-id", required=True, help="写入结果的 keyId，如 official-2026")
    sign.add_argument("--compact", action="store_true", help="单行 JSON（方便脚本处理）")
    sign.add_argument("--quiet", action="store_true", help="不打印到 stderr 的说明")
    add_backend(sign)
    sign.set_defaults(func=cmd_sign)

    verify = sub.add_parser("verify", help="验签（App 侧逻辑的参考实现），支持 --index 批量验签，退出码 0/1")
    verify.add_argument("script", nargs="?", help="脚本路径（与 --index 互斥）")
    verify.add_argument("--index", help="批量验签 plugins.json 中全部插件最新版")
    verify.add_argument("--plugins-dir", help="配合 --index 使用，指定本地 plugins 目录（默认与索引同级的 plugins/）")
    verify.add_argument("--signature", help="base64 签名（plugins.json 里的 signature）")
    verify.add_argument("--key-id", help="密钥 id，用于定位 keys/<keyId>.pub")
    verify.add_argument("--keys-dir", default="keys", help="公钥目录（默认 keys/）")
    verify.add_argument("--public-key", help="直接指定公钥文件（覆盖 --key-id 的定位规则）")
    add_backend(verify)
    verify.set_defaults(func=cmd_verify)

    index = sub.add_parser("index", help="扫 plugins/*/ 重新生成 plugins.json")
    index.add_argument("--plugins-dir", default="plugins", help="插件目录（默认 plugins/）")
    index.add_argument("--out", default="plugins.json", help="输出索引（默认 plugins.json）")
    index.add_argument("--key", required=True, help="私钥路径")
    index.add_argument("--key-id", required=True, help="keyId，如 official-2026")
    index.add_argument("--repo", default=DEFAULT_REPO, help="GitHub 仓库 owner/name")
    index.add_argument("--branch", default=DEFAULT_BRANCH, help="分支名（默认 main）")
    index.add_argument("--raw-base", help="覆盖 raw 下载地址前缀（默认按 --repo/--branch 推导）")
    index.add_argument("--source-id", default="official", help="source.id")
    index.add_argument("--source-name", default="云取官方插件源", help="source.name")
    index.add_argument("--trust-level", default="official",
                       choices=("official", "verified", "community", "untrusted"), help="source.trustLevel")
    index.add_argument("--generated-at", help="固定 generatedAt（便于复现），默认当前 UTC 时间")
    index.add_argument("--allow-rebuild", action="store_true",
                       help="允许改写「同版本但字节已变」的已发布条目（默认拒绝）")
    index.add_argument("--check", action="store_true", help="只检查索引是否与 plugins/ 同步（CI 用），不写文件")
    add_backend(index)
    index.set_defaults(func=cmd_index)

    selftest = sub.add_parser("selftest", help="自检：RFC 8032 向量 / PEM 往返 / 与 cryptography 交叉验证 / semver")
    selftest.set_defaults(func=cmd_selftest)

    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except ToolError as exc:
        sys.stderr.write("错误：{0}\n".format(exc))
        return 2
    except KeyboardInterrupt:
        sys.stderr.write("已中断\n")
        return 130


if __name__ == "__main__":
    sys.exit(main())
