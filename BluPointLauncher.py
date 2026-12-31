import ctypes
import json
import os
import runpy
import subprocess
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import messagebox, ttk

APP = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
ROOT = APP / "ps5-blu-point-1.3.0"
PS_IP = "10.77.0.1"


def run_embedded_exploit():
    """Re-enter the bundled exploit inside this frozen executable."""
    args = sys.argv[2:]
    sys.path.insert(0, str(ROOT))
    os.chdir(ROOT)
    sys.argv = [str(ROOT / "exploit.py")] + args
    runpy.run_path(str(ROOT / "exploit.py"), run_name="__main__")


# Worker mode: the GUI starts a second copy of this EXE to capture console output.
if len(sys.argv) > 1 and sys.argv[1] == "--run-exploit":
    run_embedded_exploit()
    raise SystemExit(0)


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def ps(cmd):
    return subprocess.run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", cmd],
        capture_output=True, text=True,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )


def adapters():
    cmd = "Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object Name,ifIndex,InterfaceDescription | ConvertTo-Json -Compress"
    r = ps(cmd)
    if r.returncode:
        return []
    try:
        value = json.loads(r.stdout or "[]")
        return value if isinstance(value, list) else [value]
    except Exception:
        return []


class App:
    def __init__(self, win):
        self.win = win
        win.title("PS5 Blu-Point 1.3.0 — Windows")
        win.geometry("760x570")
        win.minsize(680, 500)
        self.items = adapters()

        ttk.Label(win, text="PS5 Blu-Point 1.3.0", font=("Segoe UI", 18, "bold")).pack(anchor="w", padx=18, pady=(16, 2))
        ttk.Label(win, text="Lanzador gráfico para Windows 10/11").pack(anchor="w", padx=18, pady=(0, 10))

        frm = ttk.Frame(win, padding=14)
        frm.pack(fill="x", padx=12)
        ttk.Label(frm, text="Tarjeta Ethernet conectada a la PS5:").grid(row=0, column=0, sticky="w")
        self.adapter = ttk.Combobox(frm, state="readonly", width=72)
        self.adapter.grid(row=1, column=0, sticky="ew", pady=5)
        frm.columnconfigure(0, weight=1)
        self.set_adapters()

        ttk.Label(frm, text="Firmware exacto de la PS5 (ejemplo: 13.20):").grid(row=2, column=0, sticky="w", pady=(10, 0))
        self.fw = ttk.Entry(frm)
        self.fw.insert(0, "13.20")
        self.fw.grid(row=3, column=0, sticky="ew", pady=5)

        ttk.Label(frm, text="PC: 10.77.0.1/24     PS5: 10.77.0.2/24").grid(row=4, column=0, sticky="w", pady=(8, 0))
        self.configure = tk.BooleanVar(value=True)
        ttk.Checkbutton(frm, text="Añadir temporalmente 10.77.0.1 a la tarjeta seleccionada", variable=self.configure).grid(row=5, column=0, sticky="w", pady=6)

        buttons = ttk.Frame(win, padding=(14, 0))
        buttons.pack(fill="x")
        self.runbtn = ttk.Button(buttons, text="INICIAR", command=self.start)
        self.runbtn.pack(side="left")
        ttk.Button(buttons, text="Actualizar tarjetas", command=self.refresh).pack(side="left", padx=8)
        ttk.Button(buttons, text="Instrucciones", command=self.instructions).pack(side="left")

        self.log = tk.Text(win, height=15, wrap="word", state="disabled", font=("Consolas", 9))
        self.log.pack(fill="both", expand=True, padx=14, pady=12)
        self.write("Aplicación iniciada. Ejecuta como administrador.")
        self.write("Conecta PC y PS5 por Ethernet en la misma red local (sin router entre ambos).")
        self.write("En PS5 configura IP manual: 10.77.0.2 | máscara 255.255.255.0 | puerta de enlace 10.77.0.1.")
        self.write("REQUISITO: Npcap debe estar instalado en Windows. El ejecutable ya incluye Python y Scapy.")

    def set_adapters(self):
        vals = [f'{a.get("Name")}  |  índice {a.get("ifIndex")}  |  {a.get("InterfaceDescription", "")}' for a in self.items]
        self.adapter["values"] = vals
        if vals:
            self.adapter.current(0)

    def write(self, s):
        self.log.configure(state="normal")
        self.log.insert("end", str(s) + "\n")
        self.log.see("end")
        self.log.configure(state="disabled")

    def refresh(self):
        self.items = adapters()
        self.set_adapters()
        self.write(f"Tarjetas activas encontradas: {len(self.items)}")

    def instructions(self):
        messagebox.showinfo(
            "Preparación de la PS5",
            "1. Instala Npcap desde https://npcap.com/ (una sola vez).\n"
            "2. Conecta PC y PS5 directamente por Ethernet o al mismo switch.\n"
            "3. En PS5 configura IP manual: 10.77.0.2, máscara 255.255.255.0 y puerta de enlace 10.77.0.1.\n"
            "4. Inicia el programa y después selecciona Probar conexión a Internet en la PS5.\n\n"
            "El exploit puede provocar inestabilidad en la red o bloqueos; úsalo bajo tu responsabilidad."
        )

    def start(self):
        if not is_admin():
            messagebox.showerror("Permisos", "Cierra el programa y ábrelo como administrador.")
            return
        i = self.adapter.current()
        if i < 0:
            messagebox.showerror("Tarjeta", "No hay una tarjeta de red activa seleccionada.")
            return
        fw = self.fw.get().strip()
        try:
            nums = tuple(int(x) for x in fw.split("."))
        except Exception:
            messagebox.showerror("Firmware", "Formato no válido. Ejemplo: 13.20")
            return
        if nums < (2, 0) or nums > (13, 60):
            messagebox.showerror("Firmware", "Este lanzador ejecuta la cadena completa documentada de 2.00 a 13.60. 14.00 no tiene jailbreak completo y 14.42+ está parcheado.")
            return
        a = self.items[i]
        idx = int(a["ifIndex"])
        name = str(a["Name"])
        warning = (
            "Se iniciará la cadena completa Blu-Point con payload relapse en:\n\n"
            f"{name} (índice {idx})\nFirmware: {fw}\n\n"
            "El README del proyecto advierte que la estabilidad del sistema no está garantizada. "
            "La red de PS5 puede quedar en un estado anómalo y puede ser necesario apagarla completamente.\n\n"
            "Continúas solo si entiendes el riesgo. ¿Iniciar?"
        )
        if not messagebox.askyesno("Confirmar ejecución", warning, icon="warning"):
            return
        self.runbtn.configure(state="disabled")
        threading.Thread(target=self.worker, args=(idx, fw), daemon=True).start()

    def worker(self, idx, fw):
        try:
            if self.configure.get():
                check = ps(f'Get-NetIPAddress -InterfaceIndex {idx} -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object IPAddress -eq "{PS_IP}"')
                if not check.stdout.strip():
                    r = ps(f'New-NetIPAddress -InterfaceIndex {idx} -IPAddress {PS_IP} -PrefixLength 24 -ErrorAction Stop')
                    if r.returncode:
                        raise RuntimeError(r.stderr.strip() or r.stdout.strip())
                    self.write("IP 10.77.0.1/24 configurada.")
                else:
                    self.write("La IP 10.77.0.1 ya estaba configurada.")
            self.write("Iniciando Blu-Point. Cuando aparezca la indicación, pulsa Probar conexión a Internet en la PS5.")
            cmd = [sys.executable, "--run-exploit", "--ifindex", str(idx), "--firmware", fw, "--payload", "relapse"]
            env = os.environ.copy()
            env["PYTHONUNBUFFERED"] = "1"
            p = subprocess.Popen(cmd, cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                 text=True, encoding="utf-8", errors="replace", env=env,
                                 creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            for line in p.stdout:
                self.win.after(0, self.write, line.rstrip())
            rc = p.wait()
            self.win.after(0, self.write, f"Proceso finalizado con código {rc}.")
        except Exception as e:
            self.win.after(0, self.write, "ERROR: " + str(e))
        finally:
            self.win.after(0, lambda: self.runbtn.configure(state="normal"))
            self.win.after(0, self.write, "La IP 10.77.0.1 se deja configurada para no interrumpir la sesión. Puedes quitarla manualmente al terminar.")


def main():
    if not is_admin():
        exe = sys.executable
        params = "" if getattr(sys, "frozen", False) else f'"{Path(__file__).resolve()}"'
        try:
            ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, None, 1)
        except Exception as e:
            messagebox.showerror("Permisos", str(e))
        return
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
