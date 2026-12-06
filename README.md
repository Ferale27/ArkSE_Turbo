# ARK TurboSlim

Optimizador modular, sistema de archivos virtual (VFS) comprimido con **Zstd** y suite de ingeniería inversa/perfilado para **ARK: Survival Evolved** (versión objetivo probada: Steam `v361.8`, `-NoBattlEye`).

Su objetivo es **reducir drásticamente el espacio en disco** (de `170.51 GB` a `35.84 GB` activos para jugar *The Island*) y **acelerar el arranque y la carga de mapas** leyendo los paquetes desde SSD en bloques Zstd en lugar de cientos de miles de lecturas aleatorias en HDD, además de corregir cuellos de botella internos de Unreal Engine 4.

---

## Resultados medidos (PC de referencia: i7-4790 / 16 GB RAM / GTX 960 / SSD C: + HDD D:)

| Métrica | Antes (Vanilla en HDD) | Con ARK TurboSlim (SSD + Zstd) |
| :--- | :--- | :--- |
| **Tamaño activo para The Island** | `170.51 GB` (`150,895` archivos) | **`35.84 GB`** (`0.47 GB` base + `35.37 GB` `.arkpak`) |
| **Carga Menú Principal (`LoadMap`)** | varios segundos / freezes I/O | **`0.88 s`** (`3.28 s` arranque total) |
| **Carga de The Island (`LoadMap`)** | `> 244 s` incompleta en HDD | **`9.69 s`** (`13.47 GB` descomprimidos desde `3.83 GB` SSD) |
| **Búsqueda de archivos ausentes** | `165,707` llamadas `GetFileAttributes` (`70.3 s`) | **`0 s`** (índice hash en RAM, `VFS_STRICT=1`) |
| **Registro `GObjLoaded` (`473k` objetos)** | Escaneo lineal $O(N^2)$ (congelaba >3 min) | **Tabla hash $O(1)$** (milisegundos) |

---

## Qué hace internamente (resumen fácil)

1. **Audita dependencias reales (`turbo/ue4_deps.py`)**: recorre el grafo `/Game/...` de *The Island* y de los contenedores SeekFree (`BASE_ExtraResourcesContainer_*`, `PrimalGameData_BP`, `MeshBundle`) para conservar únicamente los assets compartidos necesarios de otros DLCs y mapas oficiales (`Mods/*`, `Aquatica.umap`) y separar el resto de DLCs y mapas a módulos inactivos.
2. **Recorta basura innecesaria**: aparta a `D:\ARK_Vault` los shaders DX10 (`*.sm4`), vídeos pregrabados (`Movies/`), binarios de servidor/PDBs de desarrollo (`ShooterGameServer.*`), idiomas distintos de `es`/`en` y `PGARK`.
3. **Empaqueta en `.arkpak` Zstd (`turbo/arkpak.py`)**: agrupa los archivos pequeños en bloques sólidos de `256 KB` comprimidos con Zstd y reordena los calientes según la traza del profiler.
4. **Inyecta `ark_turbo.dll` al arrancar (`turbo/ark_turbo.c`)**:
   - Intercepta Win32 I/O (`CreateFileW/A`, `ReadFile`, `GetFileAttributesW/ExW`, `FindFirstFileW/ExW`, etc.) para servir todo desde los `.arkpak` en memoria/caché LRU (`128 MB` por defecto) sin desempaquetar en disco.
   - Resuelve símbolos desde `ShooterGame.pdb` para acelerar `GObjLoaded.AddUnique` de $O(N^2)$ a $O(1)$ y medir `UEngine::LoadMap`.
5. **Arquitectura modular**: puedes activar/desactivar otros mapas oficiales (`mod_Ragnarok`, `mod_TheCenter`, `mod_Valguero`, `mod_CrystalIsles`, `mod_LostIsland`, `mod_FjordurOfficial`), mods de Workshop o bloques extra de DLC en cualquier momento.

> **Nota importante sobre BattlEye:** El VFS y los hooks inyectan `ark_turbo.dll` en `ShooterGame.exe`, por lo que el juego **siempre se lanza con `-NoBattlEye`** (válido para un jugador, partidas host locales y servidores dedicados sin BattlEye).

---

## Uso diario en el PC ya optimizado

- **Jugar directamente**: haz doble clic en `Lanzar_ARK_Turbo.bat`.
- **Abrir gestor gráfico (módulos, optimizar, purgar backup, restaurar)**: haz doble clic en `ARK_TurboSlim.bat`.
- **Comandos útiles por terminal** (desde la carpeta del repo):
  ```powershell
  # Ver estado de espacio y módulos activos
  .\.venv\Scripts\python.exe turbo\turbo_manager.py status

  # Activar otro mapa guardado en D:\ARK_Vault\modules_raw (ej. Ragnarok)
  .\.venv\Scripts\python.exe turbo\turbo_manager.py enable mod_Ragnarok

  # Desactivarlo de nuevo para recuperar espacio en SSD
  .\.venv\Scripts\python.exe turbo\turbo_manager.py disable mod_Ragnarok

  # Liberar ~170 GB de backup temporal en D:\ARK_Vault (mantiene modules_raw para activar mapas luego)
  .\.venv\Scripts\python.exe turbo\turbo_manager.py purge-vault

  # Restaurar ARK 100% a su estado original Vanilla (mientras exista D:\ARK_Vault)
  .\.venv\Scripts\python.exe turbo\turbo_manager.py restore
  ```

---

## Cómo seguir trabajando desde otro PC (vía GitHub)

Lo que se sube a GitHub es **todo el código fuente, scripts, herramientas y las fuentes C de Zstd 1.5.7** (~3 MB). No se suben `.venv`, `.dll`, `.pdb`, logs ni los `.arkpak` de varios GB.

### Requisitos previos en el otro PC
1. **Windows 10/11 x64** y **Git** instalado.
2. **Python 3.14 o superior** (imprescindible porque usa `compression.zstd` de la librería estándar).
3. **ARK: Survival Evolved** instalado por Steam (con `ShooterGame.exe` y, si está presente, `ShooterGame.pdb` en `ShooterGame\Binaries\Win64`).

### Pasos de instalación en el PC nuevo
```powershell
# 1. Clonar tu repositorio de GitHub
git clone https://github.com/Ferale27/ArkSE_Turbo.git
cd ArkSE_Turbo

# 2. Crear .venv, instalar dependencias (requirements.txt) y compilar ark_turbo.dll / ark_prof.dll
powershell -ExecutionPolicy Bypass -File .\setup.ps1
```

Si en el otro PC ARK no está en `D:\SteamLibrary\steamapps\common\ARK` o quieres usar otras carpetas para el Vault/Paks, define estas **variables de entorno** antes de ejecutar los scripts:
```powershell
$env:ARK_ROOT = "C:\Program Files (x86)\Steam\steamapps\common\ARK"
$env:ARK_VAULT = "D:\ARK_Vault"
$env:ARK_PAK_DIR = "C:\ARK_TurboPaks"
```

Si también quieres aplicar la optimización completa desde cero en el otro PC:
```powershell
# 3. Calcular el grafo de dependencias de The Island (genera turbo\theisland_closure.json)
.\.venv\Scripts\python.exe turbo\ue4_deps.py

# 4. Empaquetar y activar Modo TheIsland (o usa .\ARK_TurboSlim.bat)
.\.venv\Scripts\python.exe turbo\turbo_manager.py optimize --pak-dir C:\ARK_TurboPaks --zstd-level 4

# 5. Lanzar
.\.venv\Scripts\python.exe turbo\turbo_manager.py launch
```

### Flujo Git recomendado al cambiar de PC
```powershell
# Al empezar a trabajar en un PC:
git pull

# Tras editar código en C o Python, recompila y prueba:
powershell -ExecutionPolicy Bypass -File .\build.ps1
.\.venv\Scripts\python.exe turbo\test_vfs.py

# Al terminar, sube los cambios:
git status
git add .
git commit -m "Descripcion clara del cambio"
git push
```

---

## Mapa de archivos del proyecto

| Ruta | Qué es |
| :--- | :--- |
| `ARK_TurboSlim.bat` | Abre la interfaz gráfica (`turbo/turbo_gui.py`). |
| `Lanzar_ARK_Turbo.bat` | Lanza ARK directamente con `ark_turbo.dll` (`--no-wait`). |
| `setup.ps1` / `build.ps1` | Crea `.venv`, instala paquetes Python y compila las DLLs nativas con `ziglang`. |
| `requirements.txt` | Dependencias Python (`pefile`, `psutil`, `capstone`, `ziglang`). |
| `turbo/ark_turbo.c` | Código fuente C del VFS Zstd, caché LRU, `VFS_STRICT` y hooks x64 (`GObjLoaded`, `LoadMap`). |
| `turbo/arkpak.py` | Empaquetador y verificador del formato contenedor `.arkpak` v1 con Zstd. |
| `turbo/ue4_deps.py` | Escáner de dependencias BFS sobre `/Game/...` para calcular qué DLCs/mods necesita The Island. |
| `turbo/turbo_manager.py` | Orquestador CLI: `optimize`, `launch`, `enable`, `disable`, `purge-vault`, `restore`, `status` y resolución PDB. |
| `turbo/turbo_gui.py` | Interfaz gráfica Tkinter oscura para gestionar todo con botones. |
| `turbo/ini_tuner.py` | Ajusta `Engine.ini` y `GameUserSettings.ini` (con copia previa en `ARK_VAULT/backup_configs`). |
| `turbo/test_vfs.py` | Test automatizado byte-a-byte de `arkpak.py` + `ark_turbo.dll`. |
| `turbo/benchmark_launch.py` | Script de benchmark de arranque con muestreo de CPU/RAM/I/O. |
| `turbo/third_party/zstd-1.5.7/` | Código fuente oficial de Zstd 1.5.7 (enlazado estáticamente en `ark_turbo.dll`). |
| `profiler/` | Profiler original (`ark_prof.c`, `ark_profiler.py`, `analyze_run.py`, `inspect_window.py`) usado para medir los cuellos de botella iniciales. |
| `disk_audit.py` / `pdb_inspector.py` | Auditoría inicial de disco/compresibilidad y buscador de símbolos/flags en `ShooterGame.exe`/`ShooterGame.pdb`. |
| `tools/` | Scripts de inspección de cabeceras `.uasset`, crashstacks y minidumps. |
| `docs/ARQUITECTURA.md` | Documentación técnica detallada del formato `.arkpak`, hooks y decisiones de ingeniería inversa. |

---

## Preguntas frecuentes y solución de problemas

- **¿Qué pasa si Steam actualiza ARK?**
  Si `ShooterGame.exe` cambia de versión, los offsets (`HOOK=...` en `turbo/ark_turbo.cfg`) cambian. Si tienes el nuevo `ShooterGame.pdb`, basta con regenerar los RVAs ejecutando `resolve_ue4_hook_rvas()` (o `optimize`) y reescribir `ark_turbo.cfg`. Además, si Steam verifica integridad de archivos y restaura archivos sueltos, conviene volver a pasar `optimize`.
- **¿Cómo cambio el tamaño de caché RAM del VFS?**
  Edita `CACHE_MB=128` en `turbo/ark_turbo.cfg` (por ejemplo `256` o `512`).
- **¿Dónde veo si la DLL cargó bien o qué está haciendo?**
  En `turbo/ark_turbo.log` se registran todos los `.arkpak` montados, el estado del parche `GObjLoaded`, los tiempos de `UEngine::LoadMap` y estadísticas de lectura/caché.
- **¿Cómo verifico el VFS tras tocar `ark_turbo.c` o `arkpak.py`?**
  Ejecuta `powershell -ExecutionPolicy Bypass -File .\build.ps1` y luego `.\.venv\Scripts\python.exe turbo\test_vfs.py`.
