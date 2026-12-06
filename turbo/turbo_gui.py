import os
import sys
import json
import shutil
import threading
import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext
from pathlib import Path

TURBO_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TURBO_DIR))
import turbo_manager as tm


class ArkTurboApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("ARK: Survival Evolved - TurboSlim Optimizer & Modular Launcher")
        self.geometry("920x680")
        self.configure(bg="#12161f")
        self._build_style()
        self._build_ui()
        self.refresh_status()

    def _build_style(self):
        s = ttk.Style(self)
        s.theme_use("clam")
        s.configure("TFrame", background="#12161f")
        s.configure("Card.TFrame", background="#1b2230", relief="flat")
        s.configure("TLabel", background="#12161f", foreground="#e6edf3", font=("Segoe UI", 10))
        s.configure("Card.TLabel", background="#1b2230", foreground="#e6edf3", font=("Segoe UI", 10))
        s.configure("Title.TLabel", background="#12161f", foreground="#58a6ff", font=("Segoe UI", 16, "bold"))
        s.configure("Sub.TLabel", background="#1b2230", foreground="#8b949e", font=("Segoe UI", 9))
        s.configure("TButton", font=("Segoe UI", 10, "bold"), padding=8)
        s.configure("Accent.TButton", background="#238636", foreground="#ffffff")
        s.configure("Treeview", background="#161b22", foreground="#e6edf3", fieldbackground="#161b22", rowheight=24)
        s.configure("Treeview.Heading", background="#21262d", foreground="#c9d1d9", font=("Segoe UI", 9, "bold"))

    def _build_ui(self):
        top = ttk.Frame(self, padding=12)
        top.pack(fill="x")
        ttk.Label(top, text="ARK TurboSlim — Compresor Zstd + VFS + Gestor Modular", style="Title.TLabel").pack(anchor="w")

        # Stats cards
        cards = ttk.Frame(self, padding=(12, 0))
        cards.pack(fill="x")
        self.lbl_disks = ttk.Label(cards, text="Calculando espacio...", style="Card.TLabel", padding=10)
        self.lbl_disks.pack(fill="x", pady=(0, 8))

        # Options bar
        opt = ttk.Frame(self, style="Card.TFrame", padding=10)
        opt.pack(fill="x", padx=12, pady=4)
        ttk.Label(opt, text="Destino Packs Activos:", style="Card.TLabel").grid(row=0, column=0, sticky="w", padx=4)
        self.pak_dir_var = tk.StringVar(value=os.environ.get("ARK_PAK_DIR", r"C:\ARK_TurboPaks"))
        ttk.Combobox(opt, textvariable=self.pak_dir_var, values=[r"C:\ARK_TurboPaks", r"D:\ARK_TurboPaks"], width=24).grid(row=0, column=1, padx=6)

        ttk.Label(opt, text="Nivel Zstd:", style="Card.TLabel").grid(row=0, column=2, padx=(12, 4))
        self.zstd_var = tk.IntVar(value=6)
        ttk.Spinbox(opt, from_=1, to=15, textvariable=self.zstd_var, width=4).grid(row=0, column=3, padx=4)

        self.backup_var = tk.BooleanVar(value=True)
        tk.Checkbutton(
            opt, text="Guardar backup temporal en D:\\ARK_Vault", variable=self.backup_var,
            bg="#1b2230", fg="#e6edf3", selectcolor="#12161f", activebackground="#1b2230", activeforeground="#e6edf3"
        ).grid(row=0, column=4, padx=14)

        # Action buttons
        btns = ttk.Frame(self, padding=12)
        btns.pack(fill="x")
        ttk.Button(btns, text="1. Optimizar (Modo TheIsland)", command=self.on_optimize).pack(side="left", padx=4)
        ttk.Button(btns, text="2. Lanzar ARK Turbo (-NoBattlEye)", command=self.on_launch).pack(side="left", padx=4)
        ttk.Button(btns, text="Activar / Desactivar Modulo", command=self.on_toggle_selected).pack(side="left", padx=4)
        ttk.Button(btns, text="Purgar Backup Vault", command=self.on_purge_vault).pack(side="left", padx=4)
        ttk.Button(btns, text="Restaurar Vanilla", command=self.on_restore).pack(side="right", padx=4)

        # Modules Treeview
        mid = ttk.Frame(self, padding=(12, 0))
        mid.pack(fill="both", expand=True)
        cols = ("state", "name", "type", "raw_mb", "pak_mb")
        self.tree = ttk.Treeview(mid, columns=cols, show="headings", height=11)
        self.tree.heading("state", text="Estado")
        self.tree.heading("name", text="Modulo")
        self.tree.heading("type", text="Tipo")
        self.tree.heading("raw_mb", text="Original (MB)")
        self.tree.heading("pak_mb", text="Zstd Pak (MB)")
        self.tree.column("state", width=70, anchor="center")
        self.tree.column("name", width=260)
        self.tree.column("type", width=130)
        self.tree.column("raw_mb", width=110, anchor="e")
        self.tree.column("pak_mb", width=110, anchor="e")
        self.tree.pack(fill="both", expand=True, pady=(4, 8))

        # Log console
        self.log_box = scrolledtext.ScrolledText(self, height=10, bg="#0d1117", fg="#8b949e", font=("Consolas", 9))
        self.log_box.pack(fill="both", expand=False, padx=12, pady=(0, 12))

    def log(self, msg: str):
        self.after(0, lambda: (self.log_box.insert("end", msg + "\n"), self.log_box.see("end")))

    def refresh_status(self):
        def worker():
            c_free = shutil.disk_usage("C:\\").free / 1024**3
            d_free = shutil.disk_usage("D:\\").free / 1024**3
            ark_gb = tm.get_dir_size(tm.ARK_ROOT) / 1024**3
            vault_gb = tm.get_dir_size(tm.VAULT_ROOT) / 1024**3
            pak_gb = 0.0
            mods = {}
            if tm.MANIFEST_JSON.exists():
                m = json.loads(tm.MANIFEST_JSON.read_text(encoding="utf-8"))
                pak_gb = tm.get_dir_size(Path(m["pak_dir"])) / 1024**3
                mods = m.get("modules", {})
            txt = (f"ARK Dir: {ark_gb:.2f} GB  |  Paks Activos: {pak_gb:.2f} GB  |  "
                   f"Vault: {vault_gb:.2f} GB  |  Libre C: (SSD): {c_free:.1f} GB  |  Libre D: (HDD): {d_free:.1f} GB")

            def update_ui():
                self.lbl_disks.configure(text=txt)
                for item in self.tree.get_children():
                    self.tree.delete(item)
                for k, v in sorted(mods.items()):
                    self.tree.insert("", "end", iid=k, values=(
                        "ACTIVO" if v.get("active") else "OFF",
                        k,
                        v.get("type", ""),
                        f"{v.get('raw_bytes', 0)/1048576:,.1f}",
                        f"{v.get('pak_bytes', 0)/1048576:,.1f}",
                    ))
            self.after(0, update_ui)
        threading.Thread(target=worker, daemon=True).start()

    def on_optimize(self):
        pak_dir = Path(self.pak_dir_var.get().strip())
        lvl = self.zstd_var.get()
        keep_bak = self.backup_var.get()
        if not messagebox.askyesno("Confirmar Optimizacion", f"Se comprimiran y empaquetaran los assets activos en:\n{pak_dir}\n\nContinuar?"):
            return
        self.log(f"[GUI] Iniciando optimizacion -> {pak_dir} (zstd={lvl}, backup={keep_bak})...")

        def run():
            try:
                tm.cmd_optimize(pak_dir, zstd_level=lvl, keep_raw_backup=keep_bak, progress_cb=self.log)
            except Exception as ex:
                self.log(f"[ERROR] {ex}")
            finally:
                self.refresh_status()
        threading.Thread(target=run, daemon=True).start()

    def on_launch(self):
        self.log("[GUI] Lanzando ARK con ark_turbo.dll (-NoBattlEye -nomansky -useallavailablecores -lowmemory)...")
        def run():
            try:
                tm.cmd_launch([], wait_exit=False)
            except Exception as ex:
                self.log(f"[ERROR] {ex}")
        threading.Thread(target=run, daemon=True).start()

    def on_toggle_selected(self):
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("Modulo", "Selecciona un modulo de la tabla primero.")
            return
        mod = sel[0]
        vals = self.tree.item(mod, "values")
        is_active = (vals[0] == "ACTIVO")
        tm.cmd_toggle_module(mod, not is_active)
        self.log(f"[GUI] Modulo {mod} -> {'OFF' if is_active else 'ACTIVO'}")
        self.refresh_status()

    def on_purge_vault(self):
        if messagebox.askyesno("Purgar Vault", "Eliminar raw_backup y basura temporal de D:\\ARK_Vault? (Mantiene los modulos .arkpak para reactivar mapas despues)."):
            tm.cmd_purge_vault(keep_modules=True)
            self.log("[GUI] Backup temporal purgado.")
            self.refresh_status()

    def on_restore(self):
        if messagebox.askyesno("Restaurar Vanilla", "Restaurar todos los archivos originales desde D:\\ARK_Vault?"):
            threading.Thread(target=lambda: (tm.cmd_restore(), self.log("[GUI] Restaurado."), self.refresh_status()), daemon=True).start()


if __name__ == "__main__":
    app = ArkTurboApp()
    app.mainloop()
