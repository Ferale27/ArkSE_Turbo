import sys
import json
import shutil
import threading
import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext, filedialog
from pathlib import Path

TURBO_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TURBO_DIR))
import turbo_manager as tm
from paths import get_unique_drives, is_subpath


class ArkTurboApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("ARK: Survival Evolved - TurboSlim Optimizer & Modular Launcher")
        self.geometry("960x700")
        self.configure(bg="#12161f")
        self._busy = False
        self._action_buttons: list[ttk.Button] = []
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
        ttk.Label(opt, text="Carpeta Packs Activos:", style="Card.TLabel").grid(row=0, column=0, sticky="w", padx=4)
        default_pak = str(tm.DEFAULT_PAK_DIR)
        same_drive_pak = str(tm.ARK_ROOT / "_TurboPaks")
        choices = [default_pak]
        if same_drive_pak.lower() != default_pak.lower():
            choices.append(same_drive_pak)
        self.pak_dir_var = tk.StringVar(value=default_pak)
        ttk.Combobox(opt, textvariable=self.pak_dir_var, values=choices, width=36).grid(row=0, column=1, padx=4)
        ttk.Button(opt, text="...", width=3, command=self.on_browse_pak_dir).grid(row=0, column=2, padx=(0, 8))

        ttk.Label(opt, text="Nivel Zstd:", style="Card.TLabel").grid(row=0, column=3, padx=(8, 4))
        self.zstd_var = tk.IntVar(value=6)
        ttk.Spinbox(opt, from_=1, to=15, textvariable=self.zstd_var, width=4).grid(row=0, column=4, padx=4)

        self.backup_var = tk.BooleanVar(value=True)
        tk.Checkbutton(
            opt,
            text=f"Backup temporal ({tm.VAULT_ROOT.name})",
            variable=self.backup_var,
            bg="#1b2230", fg="#e6edf3", selectcolor="#12161f",
            activebackground="#1b2230", activeforeground="#e6edf3",
        ).grid(row=0, column=5, padx=10)

        ttk.Label(opt, text="Perfil Grafico:", style="Card.TLabel").grid(row=1, column=0, sticky="w", padx=4, pady=(6, 0))
        self.profile_var = tk.StringVar(value="balanced")
        ttk.Combobox(opt, textvariable=self.profile_var, values=list(tm.GFX_PROFILES), state="readonly", width=16).grid(row=1, column=1, sticky="w", padx=4, pady=(6, 0))
        b_tune = ttk.Button(opt, text="Aplicar Perfil FPS/Graficos", command=self.on_apply_profile)
        b_tune.grid(row=1, column=2, columnspan=3, sticky="w", padx=4, pady=(6, 0))

        # Action buttons
        btns = ttk.Frame(self, padding=12)
        btns.pack(fill="x")
        b_opt = ttk.Button(btns, text="1. Optimizar (Modo TheIsland)", command=self.on_optimize)
        b_opt.pack(side="left", padx=4)
        b_launch = ttk.Button(btns, text="2. Lanzar ARK Turbo (-NoBattlEye)", command=self.on_launch)
        b_launch.pack(side="left", padx=4)
        b_toggle = ttk.Button(btns, text="Activar / Desactivar Modulo", command=self.on_toggle_selected)
        b_toggle.pack(side="left", padx=4)
        b_verify = ttk.Button(btns, text="Verificar Paks", command=self.on_verify_paks)
        b_verify.pack(side="left", padx=4)
        b_purge = ttk.Button(btns, text="Purgar Backup Vault", command=self.on_purge_vault)
        b_purge.pack(side="left", padx=4)
        b_restore = ttk.Button(btns, text="Restaurar Vanilla", command=self.on_restore)
        b_restore.pack(side="right", padx=4)
        self._action_buttons = [b_opt, b_launch, b_toggle, b_verify, b_purge, b_restore, b_tune]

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

    def _set_busy(self, busy: bool):
        self._busy = busy
        state = "disabled" if busy else "normal"
        self.after(0, lambda: [b.configure(state=state) for b in self._action_buttons])

    def _run_bg(self, fn):
        if self._busy:
            messagebox.showinfo("Ocupado", "Ya hay una operacion en curso. Espera a que termine.")
            return
        self._set_busy(True)

        def worker():
            try:
                fn()
            except Exception as ex:
                self.log(f"[ERROR] {ex}")
            finally:
                self._set_busy(False)
                self.refresh_status()

        threading.Thread(target=worker, daemon=True).start()

    def on_browse_pak_dir(self):
        chosen = filedialog.askdirectory(title="Seleccionar carpeta para paquetes .arkpak activos")
        if chosen:
            self.pak_dir_var.set(chosen)

    def refresh_status(self):
        def worker():
            pak_dir = Path(self.pak_dir_var.get().strip() or str(tm.DEFAULT_PAK_DIR))
            mods = {}
            if tm.MANIFEST_JSON.exists():
                try:
                    m = json.loads(tm.MANIFEST_JSON.read_text(encoding="utf-8"))
                    pak_dir = Path(m.get("pak_dir", str(pak_dir)))
                    mods = m.get("modules", {})
                except Exception:
                    pass

            ark_excl = pak_dir if is_subpath(pak_dir, tm.ARK_ROOT) else None
            ark_gb = tm.get_dir_size(tm.ARK_ROOT, exclude=ark_excl) / 1024**3
            pak_gb = tm.get_dir_size(pak_dir) / 1024**3
            vault_gb = tm.get_dir_size(tm.VAULT_ROOT) / 1024**3

            drive_parts = []
            for drv in get_unique_drives(tm.ARK_ROOT, pak_dir, tm.VAULT_ROOT):
                try:
                    free_gb = shutil.disk_usage(drv).free / 1024**3
                    drive_parts.append(f"Libre {drv[:2]} {free_gb:.1f} GB")
                except OSError:
                    pass
            drives_txt = "  |  ".join(drive_parts) if drive_parts else "Disco N/A"

            txt = (
                f"ARK Base: {ark_gb:.2f} GB  |  Paks Activos: {pak_gb:.2f} GB  |  "
                f"Total Activo: {ark_gb + pak_gb:.2f} GB  |  Vault: {vault_gb:.2f} GB  |  {drives_txt}"
            )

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
        if not messagebox.askyesno(
            "Confirmar Optimizacion",
            f"ARK detectado en:\n{tm.ARK_ROOT}\n\n"
            f"Se comprimiran y empaquetaran los assets activos en:\n{pak_dir}\n\nContinuar?",
        ):
            return
        self.log(f"[GUI] Iniciando optimizacion -> {pak_dir} (zstd={lvl}, backup={keep_bak})...")
        self._run_bg(lambda: tm.cmd_optimize(pak_dir, zstd_level=lvl, keep_raw_backup=keep_bak, progress_cb=self.log))

    def on_launch(self):
        flags_str = " ".join(tm._default_launch_flags())
        self.log(f"[GUI] Lanzando ARK con ark_turbo.dll ({flags_str})...")

        def run():
            try:
                tm.cmd_launch([], wait_exit=False)
            except Exception as ex:
                self.log(f"[ERROR] {ex}")

        threading.Thread(target=run, daemon=True).start()

    def on_apply_profile(self):
        prof = self.profile_var.get()
        self.log(f"[GUI] Aplicando perfil grafico/FPS '{prof}' (Engine.ini + Scalability.ini)...")
        self._run_bg(lambda: (tm.apply_turbo_ini(profile=prof), self.log(f"[GUI] Perfil '{prof}' aplicado correctamente.")))

    def on_verify_paks(self):
        full = messagebox.askyesno(
            "Verificar Paquetes .arkpak",
            "Ejecutar verificacion COMPLETA bloque por bloque?\n\n"
            "Si = comprueba cada bloque Zstd (recomendado antes de purgar el Vault).\n"
            "No = verificacion rapida por muestreo.",
        )
        self.log(f"[GUI] Iniciando verificacion {'completa' if full else 'rapida'} de .arkpak activos...")
        self._run_bg(lambda: tm.cmd_verify(full=full, progress_cb=self.log))

    def on_toggle_selected(self):
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("Modulo", "Selecciona un modulo de la tabla primero.")
            return
        mod = sel[0]
        vals = self.tree.item(mod, "values")
        is_active = (vals[0] == "ACTIVO")
        self.log(f"[GUI] {'Desactivando' if is_active else 'Activando'} modulo {mod}...")
        self._run_bg(lambda: tm.cmd_toggle_module(mod, not is_active, progress_cb=self.log))

    def on_purge_vault(self):
        if messagebox.askyesno(
            "Purgar Vault",
            f"Eliminar raw_backup y basura temporal de:\n{tm.VAULT_ROOT}\n\n"
            "(Mantiene los modulos guardados para reactivar mapas despues).",
        ):
            self.log(f"[GUI] Purgando backup temporal en {tm.VAULT_ROOT}...")
            self._run_bg(lambda: tm.cmd_purge_vault(keep_modules=True, progress_cb=self.log))

    def on_restore(self):
        raw_exists = (tm.VAULT_ROOT / "raw_backup").exists()
        if raw_exists:
            if messagebox.askyesno(
                "Restaurar Vanilla",
                f"Restaurar los archivos originales desde:\n{tm.VAULT_ROOT}\nhacia:\n{tm.ARK_ROOT}?",
            ):
                self.log("[GUI] Iniciando restauracion a Vanilla...")
                self._run_bg(lambda: tm.cmd_restore(progress_cb=self.log))
        else:
            if messagebox.askyesno(
                "Reconstruir desde .arkpak",
                f"No existe raw_backup en {tm.VAULT_ROOT} (fue purgado).\n\n"
                f"Desempaquetar los .arkpak activos de vuelta a archivos sueltos en:\n{tm.ARK_ROOT}?",
            ):
                self.log("[GUI] Reconstruyendo archivos sueltos desde .arkpak activos...")
                self._run_bg(lambda: tm.cmd_restore(from_paks=True, progress_cb=self.log))


if __name__ == "__main__":
    app = ArkTurboApp()
    app.mainloop()
