#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""护照 NFC · 电脑端接收器桌面界面（仅 Python 标准库 tkinter）。

与 receiver_server.py 放在同一目录，可直接双击运行或用 PyInstaller 打包成 exe。
"""

from __future__ import annotations

import csv
import json
import os
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any, Dict, List, Optional

# 兼容从源码目录运行与 PyInstaller 打包后的导入
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import receiver_server as rs  # noqa: E402


APP_TITLE = "护照 NFC · 电脑端接收器"
CONFIG_PATH = (
    Path(os.environ.get("APPDATA", str(Path.home()))) / "PassportNFCReceiver" / "config.json"
    if os.name == "nt"
    else Path.home() / ".passport_nfc_receiver.json"
)


def load_config() -> Dict[str, Any]:
    defaults = {
        "out": str(Path.home() / ("Documents" if os.name == "nt" else "") / "passports_output"),
        "port": rs.DEFAULT_PORT,
        "token": "",
    }
    try:
        if CONFIG_PATH.exists():
            data = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            for key in defaults:
                if key in data:
                    defaults[key] = data[key]
    except Exception:
        pass
    return defaults


def save_config(cfg: Dict[str, Any]) -> None:
    try:
        CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
        CONFIG_PATH.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
    except Exception:
        pass


class App:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title(APP_TITLE)
        self.root.geometry("1020x700")
        self.root.minsize(820, 560)
        self.cfg = load_config()
        self.server: Optional[rs.ThreadingHTTPServer] = None
        self.server_thread: Optional[threading.Thread] = None
        self.records: List[Dict[str, str]] = []

        self._build_ui()
        self._load_history()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    # ---------- UI ----------
    def _build_ui(self) -> None:
        style = ttk.Style(self.root)
        try:
            style.theme_use("vista" if os.name == "nt" else "clam")
        except Exception:
            pass

        top = ttk.Frame(self.root, padding=(12, 10))
        top.pack(fill="x")

        ttk.Label(top, text=APP_TITLE, font=("Microsoft YaHei UI", 14, "bold")).grid(
            row=0, column=0, sticky="w", pady=(0, 8)
        )

        ttk.Label(top, text="保存目录").grid(row=1, column=0, sticky="w", padx=(0, 6))
        self.var_out = tk.StringVar(value=self.cfg["out"])
        ttk.Entry(top, textvariable=self.var_out, width=46).grid(row=1, column=1, sticky="ew", padx=(0, 6))
        ttk.Button(top, text="浏览…", command=self._choose_dir, width=8).grid(row=1, column=2, padx=(0, 12))

        ttk.Label(top, text="端口").grid(row=1, column=3, sticky="w", padx=(0, 6))
        self.var_port = tk.StringVar(value=str(self.cfg["port"]))
        ttk.Entry(top, textvariable=self.var_port, width=8).grid(row=1, column=4, padx=(0, 12))

        ttk.Label(top, text="令牌(可选)").grid(row=1, column=5, sticky="w", padx=(0, 6))
        self.var_token = tk.StringVar(value=self.cfg["token"])
        ttk.Entry(top, textvariable=self.var_token, width=18, show="*").grid(row=1, column=6, padx=(0, 12))

        self.btn_start = ttk.Button(top, text="启动服务", command=self._toggle_server, width=12)
        self.btn_start.grid(row=1, column=7)
        top.columnconfigure(1, weight=1)

        # 地址栏
        addr = ttk.Frame(self.root, padding=(12, 0))
        addr.pack(fill="x")
        ttk.Label(addr, text="手机 App 填这个地址：", font=("Microsoft YaHei UI", 9)).pack(side="left")
        self.var_addr = tk.StringVar(value="未启动（点右上角「启动服务」）")
        ttk.Label(addr, textvariable=self.var_addr, foreground="#0b57d0", font=("Consolas", 10, "bold")).pack(
            side="left", padx=(6, 0)
        )
        ttk.Button(addr, text="复制地址", command=self._copy_addr, width=10).pack(side="right")

        # 主区域
        main = ttk.PanedWindow(self.root, orient="horizontal")
        main.pack(fill="both", expand=True, padx=12, pady=8)

        left = ttk.Frame(main)
        ttk.Label(left, text="已接收记录（双击查看详情）", font=("Microsoft YaHei UI", 9, "bold")).pack(
            anchor="w", pady=(0, 4)
        )
        cols = ("time", "passport", "name", "photo")
        self.tree = ttk.Treeview(left, columns=cols, show="headings", selectmode="browse")
        for col, title, width in (
            ("time", "接收时间", 150),
            ("passport", "护照号", 120),
            ("name", "姓名", 150),
            ("photo", "照片", 90),
        ):
            self.tree.heading(col, text=title)
            self.tree.column(col, width=width, anchor="w")
        self.tree.pack(fill="both", expand=True, side="left")
        sb = ttk.Scrollbar(left, orient="vertical", command=self.tree.yview)
        sb.pack(side="right", fill="y")
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.bind("<Double-1>", lambda _e: self._show_selected())
        main.add(left, weight=3)

        right = ttk.Frame(main, padding=(10, 0))
        ttk.Label(right, text="记录详情", font=("Microsoft YaHei UI", 9, "bold")).pack(anchor="w", pady=(0, 4))
        self.photo_label = tk.Label(
            right, text="（暂无照片）", anchor="center", relief="groove", bg="#ffffff", height=8
        )
        self.photo_label.pack(fill="x", pady=(0, 6))
        self.btn_open_photo = ttk.Button(right, text="打开照片", command=self._open_photo, state="disabled")
        self.btn_open_photo.pack(fill="x", pady=(0, 6))
        self.detail = tk.Text(right, height=14, wrap="word", state="disabled", font=("Microsoft YaHei UI", 9))
        self.detail.pack(fill="both", expand=True)
        main.add(right, weight=2)

        # 日志
        logf = ttk.Frame(self.root, padding=(12, 0, 12, 8))
        logf.pack(fill="x")
        ttk.Label(logf, text="运行日志", font=("Microsoft YaHei UI", 9, "bold")).pack(anchor="w")
        self.log = tk.Text(logf, height=6, state="disabled", font=("Consolas", 9), bg="#f7f8fa")
        self.log.pack(fill="x")

        ttk.Label(
            self.root,
            text="安全提醒：本服务仅用于受控局域网，切勿把端口暴露到公网；护照资料属敏感个人信息。",
            foreground="#b3261e",
            padding=(12, 0, 12, 8),
        ).pack(anchor="w")

    # ---------- 服务控制 ----------
    def _append_log(self, line: str) -> None:
        def work() -> None:
            self.log.configure(state="normal")
            self.log.insert("end", line + "\n")
            self.log.see("end")
            self.log.configure(state="disabled")

        self.root.after(0, work)

    def _choose_dir(self) -> None:
        d = filedialog.askdirectory(title="选择护照资料保存目录", initialdir=self.var_out.get() or None)
        if d:
            self.var_out.set(d)

    def _toggle_server(self) -> None:
        if self.server is not None:
            self._stop_server()
        else:
            self._start_server()

    def _start_server(self) -> None:
        try:
            port = int(self.var_port.get().strip())
            if not (1 <= port <= 65535):
                raise ValueError
        except ValueError:
            messagebox.showerror("端口无效", "请输入 1–65535 之间的端口号")
            return
        out = self.var_out.get().strip()
        if not out:
            messagebox.showerror("目录为空", "请选择保存目录")
            return
        token = self.var_token.get().strip()
        try:
            storage = rs.PassportStorage(Path(out))
            handler = rs.make_handler(
                storage,
                token,
                on_record=lambda result, payload: self._on_record(result, payload),
                on_log=lambda line: self._append_log(line),
            )
            server = rs.ThreadingHTTPServer(("0.0.0.0", port), handler)
        except Exception as exc:
            messagebox.showerror("启动失败", f"无法监听端口 {port}：\n{exc}")
            return

        self.server = server
        self.cfg = {"out": out, "port": port, "token": token}
        save_config(self.cfg)
        ips = rs.get_lan_ips()
        self.var_addr.set("  /  ".join(f"http://{ip}:{port}" for ip in ips))
        self.btn_start.configure(text="停止服务")
        self._append_log(f"[服务] 已启动，端口 {port}，目录 {storage.output_dir}，令牌{'已启用' if token else '未启用'}")
        for ip in ips:
            self._append_log(f"[地址] http://{ip}:{port}")

        self.server_thread = threading.Thread(target=server.serve_forever, daemon=True)
        self.server_thread.start()
        self._load_history()

    def _stop_server(self) -> None:
        server = self.server
        self.server = None
        if server:
            try:
                server.shutdown()
                server.server_close()
            except Exception:
                pass
        self.btn_start.configure(text="启动服务")
        self.var_addr.set("已停止（点「启动服务」重新开启）")
        self._append_log("[服务] 已停止")

    def _copy_addr(self) -> None:
        text = self.var_addr.get()
        if text.startswith("http://"):
            self.root.clipboard_clear()
            self.root.clipboard_append(text.split("  /  ")[0])
            self._append_log("[界面] 已复制第一个局域网地址")
        else:
            messagebox.showinfo("提示", "请先启动服务")

    # ---------- 记录 ----------
    def _load_history(self) -> None:
        out = Path(self.var_out.get().strip())
        csv_path = out / "passports.csv"
        rows: List[Dict[str, str]] = []
        if csv_path.exists():
            try:
                with csv_path.open("r", encoding="utf-8-sig", newline="") as f:
                    rows = list(csv.DictReader(f))
            except Exception:
                rows = []
        self.records = rows

        def work() -> None:
            self.tree.delete(*self.tree.get_children())
            for row in reversed(rows):
                self.tree.insert(
                    "",
                    "end",
                    values=(
                        row.get("received_at", ""),
                        row.get("passport_number", ""),
                        row.get("full_name", ""),
                        row.get("photo_format", "") or "—",
                    ),
                )

        self.root.after(0, work)

    def _on_record(self, result: Dict[str, Any], payload: Dict[str, Any]) -> None:
        self._append_log(
            f"[收到] {result['record_folder']} | 护照号={payload.get('passport_number', '')} "
            f"| 照片={result.get('photo_file') or '无'}"
        )
        self._load_history()

    def _show_selected(self) -> None:
        sel = self.tree.selection()
        if not sel:
            return
        idx = self.tree.index(sel[0])
        # tree 是倒序显示
        row = self.records[len(self.records) - 1 - idx]
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        for key, label in (
            ("received_at", "接收时间"),
            ("passport_number", "护照号"),
            ("full_name", "姓名"),
            ("surname", "姓"),
            ("given_names", "名"),
            ("nationality", "国籍"),
            ("date_of_birth", "出生日期"),
            ("sex", "性别"),
            ("expiration_date", "有效期"),
            ("issuing_state", "签发国"),
            ("bac_authenticated", "BAC 认证"),
            ("dg1_read", "DG1 读取"),
            ("dg2_read", "DG2 读取"),
            ("sod_read", "SOD 读取"),
            ("photo_format", "照片格式"),
            ("photo_file", "照片文件"),
            ("record_folder", "归档目录"),
            ("client_ip", "来源 IP"),
        ):
            val = row.get(key, "")
            if val:
                self.detail.insert("end", f"{label}：{val}\n")
        self.detail.configure(state="disabled")

        photo_name = row.get("photo_file", "")
        photo_path = Path(self.var_out.get().strip()) / row.get("record_folder", "") / photo_name if photo_name else None
        self.current_photo = photo_path
        self.photo_label.image = None
        if photo_path and photo_path.exists():
            shown = False
            try:
                from PIL import Image, ImageTk  # 可选：若已安装 Pillow 则直接预览 JPG/PNG

                if photo_path.suffix.lower() in (".jpg", ".jpeg", ".png"):
                    img = Image.open(photo_path)
                    img.thumbnail((300, 180))
                    tkimg = ImageTk.PhotoImage(img)
                    self.photo_label.configure(image=tkimg, text="")
                    self.photo_label.image = tkimg
                    shown = True
            except Exception:
                pass
            if not shown:
                self.photo_label.configure(text=f"照片已保存：{photo_name}\n（点击「打开照片」查看）")
            self.btn_open_photo.configure(state="normal")
        else:
            self.photo_label.configure(text="（无照片）")
            self.btn_open_photo.configure(state="disabled")

    def _open_photo(self) -> None:
        path: Optional[Path] = getattr(self, "current_photo", None)
        if not path or not path.exists():
            return
        try:
            if os.name == "nt":
                os.startfile(str(path))  # type: ignore[attr-defined]
            elif sys.platform == "darwin":
                os.system(f'open "{path}"')
            else:
                os.system(f'xdg-open "{path}"')
        except Exception as exc:
            messagebox.showerror("打开失败", str(exc))

    def _on_close(self) -> None:
        self._stop_server()
        self.root.destroy()


def main() -> None:
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
