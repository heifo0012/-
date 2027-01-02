#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
无线电子护照 NFC 读卡器 - 电脑端极简局域网接收服务 (receiver_server.py)

特点：
1. 仅使用 Python 3 标准库，无需 pip install 任何第三方包，Windows / macOS / Linux 通用。
2. 启动后自动探测并打印本机局域网 IP 与接收地址。
3. 提供 GET /api/ping 健康检查接口与 POST /api/passport 接收接口。
4. 每份护照记录自动创建独立子文件夹，保存 data.json 与证件照（photo.jpg / photo.jp2）。
5. 自动追加写入汇总表 passports.csv（UTF-8 with BOM 编码，Excel 双击打开不乱码）。
6. 支持可选局域网令牌（TOKEN）校验，降低同局域网误访问风险。

安全提醒：
- 本服务仅用于受控的私有局域网调试与个人整理。
- 护照 MRZ 与 DG2 芯片照片属于高度敏感个人身份数据，切勿将端口映射到公网或在不信任的公共 Wi-Fi 上运行。
"""

from __future__ import annotations

import argparse
import base64
import csv
import datetime as dt
import hashlib
import hmac
import ipaddress
import json
import os
import re
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

# ==============================================================================
# 默认配置（也可通过命令行参数 --host / --port / --out / --token 覆盖）
# ==============================================================================
DEFAULT_HOST = "0.0.0.0"
DEFAULT_PORT = 8788
DEFAULT_OUTPUT_DIR = "./output"
DEFAULT_TOKEN = ""  # 留空表示不启用令牌校验；建议在共享局域网中设置为自定义字符串
MAX_REQUEST_BYTES = 16 * 1024 * 1024  # 单次请求最大 16 MB，防止异常大包占用内存

# CSV 表头（顺序固定，便于后续追加与 Excel 浏览）
CSV_HEADERS = [
    "received_at",
    "record_folder",
    "passport_number",
    "surname",
    "given_names",
    "full_name",
    "nationality",
    "date_of_birth",
    "sex",
    "expiration_date",
    "issuing_state",
    "document_code",
    "bac_authenticated",
    "dg1_read",
    "dg2_read",
    "sod_read",
    "sod_size_bytes",
    "photo_file",
    "photo_format",
    "photo_size_bytes",
    "photo_sha256",
    "client_ip",
    "note",
]


def get_lan_ips() -> List[str]:
    """探测本机可用的局域网 IPv4 地址（不依赖外网实际发包，仅利用 UDP 路由表选择）。"""
    ips: List[str] = []

    # 方法 1：通过 UDP connect 获取默认出口网卡 IP
    for probe in (("8.8.8.8", 80), ("192.168.1.1", 80), ("10.0.0.1", 80)):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(probe)
                ip = s.getsockname()[0]
                if ip and not ip.startswith("127.") and ip not in ips:
                    ips.append(ip)
        except OSError:
            continue

    # 方法 2：补充枚举主机名解析结果中的私有网段 IPv4
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None, family=socket.AF_INET):
            ip = info[4][0]
            if ip and not ip.startswith("127.") and ip not in ips:
                try:
                    addr = ipaddress.ip_address(ip)
                    if addr.is_private:
                        ips.append(ip)
                except ValueError:
                    pass
    except OSError:
        pass

    return ips or ["127.0.0.1"]


def sanitize_filename_part(value: str, fallback: str = "UNKNOWN") -> str:
    """将护照号、姓名等字段清洗为安全的文件夹名片段。"""
    cleaned = re.sub(r"[^A-Za-z0-9_-]+", "_", (value or "").strip()).strip("_")
    return cleaned[:32] if cleaned else fallback


def normalize_mrz_date(raw: str) -> str:
    """保留原始 YYMMDD 字符串；若含空格则去除首尾空白。"""
    return (raw or "").strip()


def detect_image_extension(data: bytes, hint_mime: str = "") -> Tuple[str, str]:
    """根据图片魔数（Magic Bytes）与 MIME 提示识别照片格式。"""
    if len(data) >= 3 and data[:3] == b"\xff\xd8\xff":
        return ".jpg", "JPEG"
    if len(data) >= 8 and data[:8] == b"\x89PNG\r\n\x1a\n":
        return ".png", "PNG"
    # JPEG 2000 JP2 文件容器魔数: 00 00 00 0C 6A 50 20 20 0D 0A 87 0A
    if len(data) >= 12 and data[:8] == b"\x00\x00\x00\x0cjP  ":
        return ".jp2", "JPEG2000(JP2)"
    # JPEG 2000 codestream (J2K) 魔数: FF 4F FF 51
    if len(data) >= 4 and data[:4] == b"\xff\x4f\xff\x51":
        return ".jp2", "JPEG2000(J2K)"

    mime_lower = (hint_mime or "").lower()
    if "jp2" in mime_lower or "jpeg2000" in mime_lower or "jpx" in mime_lower:
        return ".jp2", "JPEG2000"
    if "png" in mime_lower:
        return ".png", "PNG"
    if "jpeg" in mime_lower or "jpg" in mime_lower:
        return ".jpg", "JPEG"
    return ".jpg", "JPEG_OR_UNKNOWN"


def decode_photo_base64(raw_b64: str) -> Optional[bytes]:
    """解码安卓端传来的 Base64 芯片照片（自动兼容 data URI 前缀与换行符）。"""
    if not raw_b64 or not isinstance(raw_b64, str):
        return None
    text = raw_b64.strip()
    if "," in text and text.lower().startswith("data:"):
        text = text.split(",", 1)[1].strip()
    text = "".join(text.split())
    if not text:
        return None
    try:
        return base64.b64decode(text, validate=True)
    except Exception:
        # 宽松回退（兼容 URL-safe 或缺少 padding 的情况）
        padded = text + "=" * (-len(text) % 4)
        return base64.b64decode(padded.replace("-", "+").replace("_", "/"))


def extract_passport_fields(payload: Dict[str, Any]) -> Dict[str, Any]:
    """兼容扁平字段与嵌套 mrz / chip_status 结构的 JSON 载荷。"""
    mrz = payload.get("mrz") if isinstance(payload.get("mrz"), dict) else {}
    chip = payload.get("chip_status") if isinstance(payload.get("chip_status"), dict) else {}

    def pick(key: str, nested: Dict[str, Any], default: Any = "") -> Any:
        val = payload.get(key)
        if val is not None and val != "":
            return val
        return nested.get(key, default)

    surname = str(pick("surname", mrz, "")).strip()
    given_names = str(pick("given_names", mrz, "")).strip()
    full_name = str(pick("full_name", mrz, "")).strip()
    if not full_name:
        full_name = " ".join(part for part in (surname, given_names) if part).strip()

    return {
        "passport_number": str(pick("passport_number", mrz, "")).strip(),
        "surname": surname,
        "given_names": given_names,
        "full_name": full_name,
        "nationality": str(pick("nationality", mrz, "")).strip(),
        "date_of_birth": normalize_mrz_date(str(pick("date_of_birth", mrz, ""))),
        "sex": str(pick("sex", mrz, "")).strip(),
        "expiration_date": normalize_mrz_date(str(pick("expiration_date", mrz, ""))),
        "issuing_state": str(pick("issuing_state", mrz, "")).strip(),
        "document_code": str(pick("document_code", mrz, "P")).strip(),
        "mrz_raw": str(pick("mrz_raw", mrz, "")).strip(),
        "bac_authenticated": bool(pick("bac_authenticated", chip, False)),
        "dg1_read": bool(pick("dg1_read", chip, False)),
        "dg2_read": bool(pick("dg2_read", chip, False)),
        "sod_read": bool(pick("sod_read", chip, False)),
        "sod_size_bytes": int(pick("sod_size_bytes", chip, 0) or 0),
        "photo_mime_type": str(payload.get("photo_mime_type", "")).strip(),
        "photo_base64": payload.get("photo_base64", ""),
        "note": str(payload.get("note", "")).strip(),
    }


class PassportStorage:
    """线程安全的本地落盘存储管理器（独立子文件夹 + CSV 汇总追加）。"""

    def __init__(self, output_dir: Path) -> None:
        self.output_dir = output_dir.expanduser().resolve()
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.csv_path = self.output_dir / "passports.csv"
        self._lock = threading.Lock()
        self._ensure_csv_header()

    def _ensure_csv_header(self) -> None:
        if not self.csv_path.exists() or self.csv_path.stat().st_size == 0:
            # utf-8-sig 会在文件开头写入 UTF-8 BOM，确保 Windows/Mac Excel 双击打开不乱码
            with self.csv_path.open("w", encoding="utf-8-sig", newline="") as f:
                writer = csv.DictWriter(f, fieldnames=CSV_HEADERS)
                writer.writeheader()

    def save_record(self, payload: Dict[str, Any], client_ip: str) -> Dict[str, Any]:
        fields = extract_passport_fields(payload)
        now = dt.datetime.now()
        timestamp_str = now.strftime("%Y%m%d_%H%M%S_%f")[:19]
        received_iso = now.isoformat(timespec="seconds")

        doc_part = sanitize_filename_part(fields["passport_number"], "NO_DOC")
        folder_name = f"{timestamp_str}_{doc_part}"

        photo_bytes: Optional[bytes] = None
        photo_file = ""
        photo_format = ""
        photo_sha256 = ""
        raw_b64 = fields.pop("photo_base64", "")
        if raw_b64:
            photo_bytes = decode_photo_base64(str(raw_b64))
            if photo_bytes:
                ext, fmt = detect_image_extension(photo_bytes, fields.get("photo_mime_type", ""))
                photo_file = f"photo{ext}"
                photo_format = fmt
                photo_sha256 = hashlib.sha256(photo_bytes).hexdigest()

        with self._lock:
            record_dir = self.output_dir / folder_name
            suffix = 1
            while record_dir.exists():
                folder_name = f"{timestamp_str}_{doc_part}_{suffix}"
                record_dir = self.output_dir / folder_name
                suffix += 1
            record_dir.mkdir(parents=True, exist_ok=False)

            if photo_bytes and photo_file:
                (record_dir / photo_file).write_bytes(photo_bytes)

            # 组装落盘 JSON（不再重复写入冗长的 base64 字符串）
            json_data = {
                "received_at": received_iso,
                "record_folder": folder_name,
                "client_ip": client_ip,
                **fields,
                "photo_file": photo_file,
                "photo_format": photo_format,
                "photo_size_bytes": len(photo_bytes) if photo_bytes else 0,
                "photo_sha256": photo_sha256,
            }
            json_path = record_dir / "data.json"
            json_path.write_text(
                json.dumps(json_data, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )

            # 追加写入 passports.csv
            self._ensure_csv_header()
            csv_row = {
                "received_at": received_iso,
                "record_folder": folder_name,
                "passport_number": fields["passport_number"],
                "surname": fields["surname"],
                "given_names": fields["given_names"],
                "full_name": fields["full_name"],
                "nationality": fields["nationality"],
                "date_of_birth": fields["date_of_birth"],
                "sex": fields["sex"],
                "expiration_date": fields["expiration_date"],
                "issuing_state": fields["issuing_state"],
                "document_code": fields["document_code"],
                "bac_authenticated": "TRUE" if fields["bac_authenticated"] else "FALSE",
                "dg1_read": "TRUE" if fields["dg1_read"] else "FALSE",
                "dg2_read": "TRUE" if fields["dg2_read"] else "FALSE",
                "sod_read": "TRUE" if fields["sod_read"] else "FALSE",
                "sod_size_bytes": fields["sod_size_bytes"],
                "photo_file": photo_file,
                "photo_format": photo_format,
                "photo_size_bytes": len(photo_bytes) if photo_bytes else 0,
                "photo_sha256": photo_sha256,
                "client_ip": client_ip,
                "note": fields["note"],
            }
            with self.csv_path.open("a", encoding="utf-8-sig", newline="") as f:
                writer = csv.DictWriter(f, fieldnames=CSV_HEADERS)
                writer.writerow(csv_row)

        return {
            "ok": True,
            "message": "护照记录已保存",
            "received_at": received_iso,
            "record_folder": folder_name,
            "saved_dir": str(record_dir),
            "json_file": str(json_path),
            "photo_file": photo_file or None,
            "photo_format": photo_format or None,
            "photo_size_bytes": len(photo_bytes) if photo_bytes else 0,
            "csv_file": str(self.csv_path),
        }


def make_handler(storage: PassportStorage, token: str, on_record=None, on_log=None):
    """构造绑定存储对象与可选令牌的 HTTP 请求处理器类。

    on_record(result, payload): 每次成功保存记录后回调（供桌面界面刷新列表）。
    on_log(line): 每次输出访问日志时回调（供桌面界面显示日志）。
    """

    class PassportRequestHandler(BaseHTTPRequestHandler):
        server_version = "PassportLANReceiver/1.0"

        def log_message(self, format: str, *args: Any) -> None:
            ts = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            line = f"[{ts}] {self.client_address[0]} - {format % args}"
            print(line, flush=True)
            if on_log:
                try:
                    on_log(line)
                except Exception:
                    pass

        def _send_json(self, status_code: int, data: Dict[str, Any]) -> None:
            body = json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _extract_token(self, payload: Optional[Dict[str, Any]] = None) -> str:
            header_token = (self.headers.get("X-Auth-Token") or "").strip()
            if header_token:
                return header_token
            auth = (self.headers.get("Authorization") or "").strip()
            if auth.lower().startswith("bearer "):
                return auth[7:].strip()
            if payload and isinstance(payload.get("token"), str):
                return payload["token"].strip()
            return ""

        def _check_token(self, payload: Optional[Dict[str, Any]] = None) -> bool:
            if not token:
                return True
            provided = self._extract_token(payload)
            return hmac.compare_digest(provided, token)

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            if parsed.path in ("/api/ping", "/ping"):
                if not self._check_token():
                    self._send_json(401, {"ok": False, "error": "令牌校验失败（Token 不匹配）"})
                    return
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "service": "passport-nfc-lan-receiver",
                        "message": "pong",
                        "token_required": bool(token),
                        "server_time": dt.datetime.now().isoformat(timespec="seconds"),
                        "output_dir": str(storage.output_dir),
                    },
                )
                return

            if parsed.path == "/":
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "service": "passport-nfc-lan-receiver",
                        "endpoints": {
                            "ping": "GET /api/ping",
                            "upload": "POST /api/passport",
                        },
                        "token_required": bool(token),
                    },
                )
                return

            self._send_json(404, {"ok": False, "error": f"未知接口路径: {parsed.path}"})

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            if parsed.path != "/api/passport":
                self._send_json(404, {"ok": False, "error": f"未知接口路径: {parsed.path}"})
                return

            content_length_raw = self.headers.get("Content-Length")
            if not content_length_raw:
                self._send_json(411, {"ok": False, "error": "缺少 Content-Length 请求头"})
                return
            try:
                content_length = int(content_length_raw)
            except ValueError:
                self._send_json(400, {"ok": False, "error": "Content-Length 不是有效整数"})
                return

            if content_length <= 0 or content_length > MAX_REQUEST_BYTES:
                self._send_json(
                    413,
                    {"ok": False, "error": f"请求体大小超出限制（最大 {MAX_REQUEST_BYTES // (1024 * 1024)} MB）"},
                )
                return

            raw_body = self.rfile.read(content_length)
            try:
                payload = json.loads(raw_body.decode("utf-8"))
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": f"JSON 解析失败: {exc}"})
                return

            if not isinstance(payload, dict):
                self._send_json(400, {"ok": False, "error": "JSON 根节点必须是对象（dict）"})
                return

            if not self._check_token(payload):
                self._send_json(401, {"ok": False, "error": "令牌校验失败（Token 不匹配）"})
                return

            try:
                result = storage.save_record(payload, self.client_address[0])
            except Exception as exc:
                self._send_json(500, {"ok": False, "error": f"保存记录失败: {exc}"})
                return

            print(
                f"  -> 已保存: {result['record_folder']} "
                f"| 护照号={payload.get('passport_number', '')} "
                f"| 照片={result['photo_file'] or '无'} ({result['photo_size_bytes']} bytes)",
                flush=True,
            )
            if on_record:
                try:
                    on_record(result, payload)
                except Exception:
                    pass
            self._send_json(200, result)

    return PassportRequestHandler


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="闲置安卓手机无线电子护照 NFC 读卡器 - 电脑端局域网接收服务（零第三方依赖）"
    )
    parser.add_argument("--host", default=DEFAULT_HOST, help=f"监听地址（默认 {DEFAULT_HOST}）")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"监听端口（默认 {DEFAULT_PORT}）")
    parser.add_argument("--out", default=DEFAULT_OUTPUT_DIR, help=f"输出目录（默认 {DEFAULT_OUTPUT_DIR}）")
    parser.add_argument(
        "--token",
        default=os.environ.get("PASSPORT_TOKEN", DEFAULT_TOKEN),
        help="可选局域网校验令牌（留空则不校验；也可通过环境变量 PASSPORT_TOKEN 设置）",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    storage = PassportStorage(Path(args.out))
    lan_ips = get_lan_ips()
    token = (args.token or "").strip()

    server = ThreadingHTTPServer((args.host, args.port), make_handler(storage, token))

    print("=" * 68)
    print("  电子护照 NFC 局域网接收服务已启动（仅 Python 3 标准库）")
    print("=" * 68)
    print(f"监听地址   : {args.host}:{args.port}")
    print(f"输出目录   : {storage.output_dir}")
    print(f"汇总 CSV   : {storage.csv_path}（UTF-8 BOM，Excel 双击打开不乱码）")
    print(f"令牌校验   : {'已启用' if token else '未启用（仅建议受控内网使用）'}")
    print("-" * 68)
    print("请在安卓手机 App「电脑端接收地址」中填入以下任意可达地址：")
    for ip in lan_ips:
        print(f"  -> http://{ip}:{args.port}")
    print(f"健康检查   : http://{lan_ips[0]}:{args.port}/api/ping")
    print(f"上传接口   : POST http://{lan_ips[0]}:{args.port}/api/passport")
    print("-" * 68)
    print("【安全提醒】护照资料属高度敏感个人信息，切勿将此端口暴露到公网！")
    print("按 Ctrl + C 停止服务。")
    print("=" * 68, flush=True)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n收到退出信号，正在关闭服务...", flush=True)
    finally:
        server.server_close()
        print("服务已停止。", flush=True)


if __name__ == "__main__":
    main()
