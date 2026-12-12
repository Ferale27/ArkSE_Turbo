# ARK TurboSlim

Optimizador modular, sistema de archivos virtual (VFS) comprimido con **Zstd** y suite de ingeniería inversa/perfilado para **ARK: Survival Evolved** (versión objetivo probada: Steam `v361.8`, `-NoBattlEye`).

Su objetivo es **reducir drásticamente el espacio en disco** (de `~170 GB` a **`~26.7 GB`** activos para jugar *The Island*, permitiendo mantener ARK en **un solo disco**) y **acelerar el arranque y la carga de mapas** leyendo paquetes secuenciales Hot-First comprimidos con Zstd en lugar de cientos de miles de archivos sueltos, además de corregir cuellos de botella internos de Unreal Engine 4 y añadir una barra de progreso real en la pantalla de carga nativa.

---

## Resultados medidos (PC de referencia: i7-4790 / 16 GB RAM / GTX 960)

| Métrica | Antes (Vanilla suelto en HDD) | Con ARK TurboSlim (`.arkpak` Zstd Hot-First) |
| :--- | :--- | :--- |
| **Tamaño activo para The Island** | `170.51 GB` (`150,895` archivos) | **`26.69 GB`** (`0.55 GB` base + `26.14 GB` en `.arkpak` Zstd-9/12) |
| **Carga Menú Principal (`LoadMap`)** | varios segundos / freezes I/O | **`0.76–1.20 s`** (`~3–5 s` arranque total) |
| **Carga de The Island (`LoadMap`)** | `> 244 s` incompleta | **`8.09–8.40 s`** (`~70 s` hasta entrar a jugar, `0.92 s` vuelta al menú) |
| **Precarga global (`PrimalGameData`)** | bloqueos de minutos | **`55.39 s`** (`VFS_ReadFile` reducido **`-65%`** hasta **`7.23 s`**, **`92.5%`** cache hit) |
| **Búsqueda de archivos ausentes** | `165,707` llamadas `GetFileAttributes` (`70.3 s`) | **`0 s`** (índice hash en RAM, `VFS_STRICT=1`) |
| **Registro `GObjLoaded` (`473k` objetos)** | Escaneo lineal $O(N^2)$ (congelaba >3 min) | **Tabla hash $O(1)$** (milisegundos) |
| **Pantalla de carga nativa** | Barra `200 px` en bucle sin progreso real | **Barra `760 px` con %, archivos, GB y ETA reales** |

---

## Diseño en un solo disco (y soporte opcional multidisco)

Por defecto, **ARK TurboSlim funciona completamente dentro de un único disco** (no requiere tener dos unidades):

- **Detección automática de ARK**: localiza la instalación de Steam leyendo el registro / `libraryfolders.vdf` (o mediante `$env:ARK_ROOT`).
- **Paquetes activos (`.arkpak`)**: se guardan por defecto en `<ARK>\_TurboPaks` (en el mismo disco que el juego).
- **Vault temporal (`ARK_Vault`)**: se crea por defecto junto a la carpeta del juego (`<carpeta_padre_de_ARK>\ARK_Vault`), en el mismo volumen NTFS para que mover archivos sea instantáneo y sin duplicar espacio antes de purgar el backup.
- **Uso opcional en 2 discos (HDD + SSD)**: si tienes ARK instalado en un disco secundario pero quieres colocar los `.arkpak` activos en un SSD rápido, puedes indicar otra carpeta con `--pak-dir` (CLI), `$env:ARK_PAK_DIR` o desde la GUI.

---

## Qué hace internamente (resumen)

1. **Audita dependencias reales (`turbo/ue4_deps.py`)**: recorre el grafo `/Game/...` de *The Island* y de los contenedores SeekFree (`BASE_ExtraResourcesContainer_*`, `PrimalGameData_BP`, `MeshBundle`) para conservar únicamente los assets compartidos necesarios de otros DLCs y mapas oficiales (`Mods/*` -> `core_shared_extra.arkpak`, más `Aquatica.umap`) y separar el resto a módulos inactivos.
2. **Recorta basura innecesaria**: aparta al Vault los shaders DX10 (`*.sm4`), vídeos pregrabados (`Movies/`), binarios de servidor/PDBs de desarrollo (`ShooterGameServer.*`), idiomas distintos de `es`/`en` y `PGARK`.
3. **Empaqueta y reempaqueta en `.arkpak` Zstd (`turbo/arkpak.py`)**: agrupa los archivos pequeños en bloques sólidos de `256 KB` comprimidos con Zstd (`repack-hot` reordena *Hot-First* según el acceso real grabado en `turbo/vfs_accessed.txt` con Zstd-9/12 y separa opcionalmente los DLC fríos nunca abiertos al módulo reactivable `dlc_cold_assets`).
4. **Inyecta `ark_turbo.dll` al arrancar (`turbo/ark_turbo.c`)**:
   - Intercepta Win32 I/O (`CreateFileW/A`, `ReadFile`, `GetFileAttributesW/ExW`, `FindFirstFileW/ExW`, etc.) para servir todo desde los `.arkpak` mediante caché CLOCK $O(1)$ dimensionada según RAM (`256 MB` en `<22 GB` RAM para evitar paginación, `384 MB` en `>=22 GB`, `512 MB` en `>=30 GB`), `ZSTD_DCtx` por hilo, `ReadFile(FILE_ATTRIBUTE_NORMAL)` con *read-ahead* nativo de Windows en 4 carriles paralelos y prefetcher predictivo de 2 workers guiado por `turbo/vfs_accessed.txt`.
   - Valida la firma PE (`EXE_SIG`) de `ShooterGame.exe` antes de activar los hooks resueltos desde `ShooterGame.pdb`: aceleración $O(1)$ de `GObjLoaded`, telemetría de `UEngine::LoadMap`, micro-profiler CPU opcional (`--profile-cpu`) y **pantalla de carga nativa mejorada** (barra ampliada a `760 px` con progreso real `0–100%`, archivos, GB y ETA autocalibrados).
5. **Perfiles gráficos/FPS verificados (`turbo/ini_tuner.py`)**: aplica `Scalability.ini` + `Engine.ini` (`balanced` | `quality` | `performance`) usando exclusivamente CVars verificados en `ShooterGame.exe` (TAA nítido, AF×16, `ViewDistanceScale` optimizado y sin CVars placebo ni inestables en UE 4.5).
6. **Arquitectura modular**: puedes activar/desactivar otros mapas oficiales (`mod_Ragnarok`, `mod_TheCenter`, `mod_Valguero`, `mod_CrystalIsles`, `mod_LostIsland`, `mod_FjordurOfficial`), `dlc_cold_assets` o mods de Workshop en cualquier momento.

> **Nota importante sobre BattlEye:** El VFS y los hooks inyectan `ark_turbo.dll` en `ShooterGame.exe`, por lo que el juego **siempre se lanza con `-NoBattlEye`** (válido para un jugador, partidas host locales y servidores dedicados sin BattlEye).

---

## Instalación y puesta en marcha

### Requisitos previos
1. **Windows 10/11 x64** y **Git**.
2. **Python 3.14 o superior** (usa `compression.zstd` de la librería estándar).
3. **ARK: Survival Evolved** instalado por Steam (con `ShooterGame.exe` y, si está presente, `ShooterGame.pdb` en `ShooterGame\Binaries\Win64`).

### Instalación desde cero (1 solo disco o multidisco)
```powershell
# 1. Clonar el repositorio
git clone https://github.com/Ferale27/ArkSE_Turbo.git
cd ArkSE_Turbo

# 2. Crear .venv, instalar dependencias (requirements.txt) y compilar ark_turbo.dll / ark_prof.dll
powershell -ExecutionPolicy Bypass -File .\setup.ps1

# 3. Calcular el grafo de dependencias de The Island (genera turbo\theisland_closure.json)
.\.venv\Scripts\python.exe turbo\ue4_deps.py

# 4. Empaquetar y activar Modo TheIsland en el mismo disco (o abre .\ARK_TurboSlim.bat)
.\.venv\Scripts\python.exe turbo\turbo_manager.py optimize --zstd-level 4

# 5. Lanzar el juego
.\.venv\Scripts\python.exe turbo\turbo_manager.py launch
```

### Personalización opcional de rutas (variables de entorno)
Solo hace falta definirlas si quieres forzar una ruta distinta a la autodetección (por ejemplo, si usas dos discos):
```powershell
$env:ARK_ROOT    = "C:\Program Files (x86)\Steam\steamapps\common\ARK"
$env:ARK_PAK_DIR = "C:\Program Files (x86)\Steam\steamapps\common\ARK\_TurboPaks"
$env:ARK_VAULT   = "C:\Program Files (x86)\Steam\steamapps\common\ARK_Vault"
```

---

## Uso diario

- **Jugar directamente**: haz doble clic en `Lanzar_ARK_Turbo.bat`.
- **Abrir gestor gráfico (módulos, optimizar, purgar backup, restaurar)**: haz doble clic en `ARK_TurboSlim.bat`.
- **Comandos útiles por terminal** (desde la carpeta del repo):
  ```powershell
  # Ver estado de espacio y módulos activos
  .\.venv\Scripts\python.exe turbo\turbo_manager.py status

  # Activar otro mapa guardado en el Vault (ej. Ragnarok)
  .\.venv\Scripts\python.exe turbo\turbo_manager.py enable mod_Ragnarok

  # Desactivarlo de nuevo para recuperar espacio
  .\.venv\Scripts\python.exe turbo\turbo_manager.py disable mod_Ragnarok

  # Aplicar perfil grafico/FPS verificado (Scalability.ini + Engine.ini)
  .\.venv\Scripts\python.exe turbo\turbo_manager.py tune --profile balanced

  # Reordenar los .arkpak activos en orden Hot-First real (tras jugar una partida) + Zstd-9/12
  # (--split-cold-dlc separa los assets DLC nunca abiertos a un modulo opcional dlc_cold_assets)
  .\.venv\Scripts\python.exe turbo\turbo_manager.py repack-hot --zstd-level 9 --seekfree-level 12 --split-cold-dlc

  # Verificar integridad completa bloque por bloque de los .arkpak activos (antes de purgar el Vault)
  .\.venv\Scripts\python.exe turbo\turbo_manager.py verify --full

  # Liberar el backup temporal del Vault tras comprobar que el juego funciona bien
  # (mantiene los módulos inactivos para reactivar mapas después)
  .\.venv\Scripts\python.exe turbo\turbo_manager.py purge-vault

  # Restaurar ARK a su estado original Vanilla (o reconstruir desde los .arkpak con --from-paks si ya purgaste el Vault)
  .\.venv\Scripts\python.exe turbo\turbo_manager.py restore
  .\.venv\Scripts\python.exe turbo\turbo_manager.py restore --from-paks

  # Desempaquetar manualmente todos los .arkpak activos a archivos sueltos
  .\.venv\Scripts\python.exe turbo\turbo_manager.py unpack --out D:\ARK_Extraido
  ```

### Flujo Git recomendado al desarrollar desde otro PC
Lo que se sube a GitHub es **todo el código fuente, scripts, herramientas y las fuentes C de Zstd 1.5.7** (~3 MB). No se suben `.venv`, `.dll`, `.pdb`, logs, manifiestos locales ni los `.arkpak`.

```powershell
git pull
powershell -ExecutionPolicy Bypass -File .\build.ps1
.\.venv\Scripts\python.exe turbo\test_vfs.py
```

---

## Mapa de archivos del proyecto

| Ruta | Qué es |
| :--- | :--- |
| `ARK_TurboSlim.bat` | Abre la interfaz gráfica (`turbo/turbo_gui.py`). |
| `Lanzar_ARK_Turbo.bat` | Lanza ARK directamente con `ark_turbo.dll` (`--no-wait`). |
| `setup.ps1` / `build.ps1` | Crea `.venv`, instala paquetes Python y compila las DLLs nativas con `ziglang`. |
| `requirements.txt` | Dependencias Python (`pefile`, `psutil`, `capstone`, `ziglang`). |
| `turbo/paths.py` | Autodetección de Steam/ARK y rutas por defecto en un solo disco (con overrides por env/manifiesto). |
| `turbo/win32_utils.py` | Utilidades compartidas Win32/PE/PDB (`dbghelp`, inyección segura de DLL y detección automática de RAM/VRAM). |
| `turbo/ark_turbo.c` | Código fuente C del VFS Zstd, caché CLOCK $O(1)$, `ZSTD_DCtx` TLS, `VFS_STRICT`, validación PE `EXE_SIG` y hooks x64 (`GObjLoaded`, `LoadMap`). |
| `turbo/arkpak.py` | Empaquetador, verificador (`sample`/`full`) y extractor (`unpack`) del formato `.arkpak` v1 con Zstd (stdlib 3.14+ o fallback `zstandard`). |
| `turbo/ue4_deps.py` | Escáner de dependencias UE4 (`NameTable` + `ImportMap` real) multimapa (`--map`, `--mode full|imports`). |
| `turbo/turbo_manager.py` | Orquestador CLI: `optimize`, `launch`, `enable`, `disable`, `verify`, `unpack`, `purge-vault`, `restore`, `status`. |
| `turbo/turbo_gui.py` | Interfaz gráfica Tkinter oscura para gestionar todo con botones. |
| `turbo/ini_tuner.py` | Ajusta `Engine.ini` y `GameUserSettings.ini` (con copia previa en `<ARK_Vault>/backup_configs`). |
| `turbo/test_vfs.py` | Test automatizado byte a byte de `arkpak.py` + `ark_turbo.dll`. |
| `turbo/benchmark_launch.py` | Script de benchmark de arranque con muestreo de CPU/RAM/I/O. |
| `turbo/third_party/zstd-1.5.7/` | Código fuente oficial de Zstd 1.5.7 (enlazado estáticamente en `ark_turbo.dll`). |
| `profiler/` | Profiler original (`ark_prof.c`, `ark_profiler.py`, `analyze_run.py`, `inspect_window.py`) usado para medir los cuellos de botella iniciales. |
| `disk_audit.py` / `pdb_inspector.py` | Auditoría inicial de disco/compresibilidad y buscador de símbolos/flags en `ShooterGame.exe`/`ShooterGame.pdb`. |
| `tools/` | Scripts de inspección de cabeceras `.uasset`, crashstacks y minidumps. |
| `docs/ARQUITECTURA.md` | Documentación técnica detallada del formato `.arkpak`, hooks y decisiones de ingeniería inversa. |

---

## Preguntas frecuentes y solución de problemas

- **¿Qué pasa si Steam actualiza ARK?**
  `ark_turbo.dll` comprueba la firma PE (`EXE_SIG`) de `ShooterGame.exe` antes de parchear código: si el ejecutable cambió, los hooks UE4 se desactivan de forma segura manteniendo el VFS activo, y `turbo_manager.py launch` intentará re-resolver automáticamente los RVAs si existe el nuevo `ShooterGame.pdb`. Si Steam restaura archivos sueltos al verificar integridad, vuelve a ejecutar `optimize`.
- **¿Cómo cambio el tamaño de caché RAM del VFS?**
  Pasa `--cache-mb 512` en `optimize` o edita `CACHE_MB=512` en `turbo/ark_turbo.cfg` (y `"cache_mb"` en `turbo/turbo_manifest.json` para que se conserve al activar/desactivar módulos).
- **¿Dónde veo si la DLL cargó bien o qué está haciendo?**
  En `turbo/ark_turbo.log` se registran todos los `.arkpak` montados, el estado de `EXE_SIG` y `GObjLoaded`, los tiempos de `UEngine::LoadMap` y las estadísticas de lectura/caché.
- **¿Cómo verifico el VFS tras tocar `ark_turbo.c` o `arkpak.py`?**
  Ejecuta `powershell -ExecutionPolicy Bypass -File .\build.ps1` y luego `.\.venv\Scripts\python.exe turbo\test_vfs.py`.
