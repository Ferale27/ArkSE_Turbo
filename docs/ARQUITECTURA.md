# Arquitectura Técnica de ARK TurboSlim

Este documento explica en detalle cómo está construido el proyecto por dentro para que puedas modificar cualquier componente desde otro PC sin depender del historial previo.

---

## 1. Layout de rutas y soporte de un solo disco (`turbo/paths.py`)

Por defecto todo vive en el **mismo disco** donde está instalado ARK, evitando dependencias de configuraciones con dos unidades:
- `ARK_ROOT`: se resuelve desde `$env:ARK_ROOT`, `turbo_manifest.json` o autodetectando bibliotecas de Steam (`libraryfolders.vdf` / registro de Windows).
- `PAK_DIR` (paquetes `.arkpak` activos): por defecto `<ARK_ROOT>\_TurboPaks` (o el valor de `ARK_PAK_DIR` / `--pak-dir` / manifiesto si se desea separar a otro disco).
- `VAULT_ROOT`: por defecto `<ARK_ROOT.parent>\ARK_Vault` (mismo volumen NTFS para mover archivos en $O(1)$ sin duplicar espacio temporal).

---

## 2. Formato contenedor `.arkpak` (v1)

Definido en [turbo/arkpak.py](file:///c:/Users/Ferale/Documents/antigravity/ARK/turbo/arkpak.py) y leído en C en [turbo/ark_turbo.c](file:///c:/Users/Ferale/Documents/antigravity/ARK/turbo/ark_turbo.c):

- **Cabecera (`ArkPakHeader`, 72 bytes, `<4sIIIQQQQQQQ`)**:
  - `magic = "ARKP"`, `version = 1`, `block_size = 262144` (256 KB), `flags = 0`.
  - `num_files`, `num_blocks`, `files_offset`, `blocks_offset`, `strings_offset`, `strings_comp_size`, `strings_raw_size`.
- **Bloques de datos**:
  - Archivos `< block_size` se empaquetan de forma sólida contigua dentro del mismo bloque (evita fragmentación y aprovecha compresión cruzada entre `.uasset` pequeños).
  - Archivos `>= block_size` empiezan en el offset `0` de bloques propios alineados.
  - Cada bloque se comprime con **Zstd** (`flags=1` si comprimido ahorra bytes, `flags=0` raw si no).
- **Ordenamiento *Hot-First* real (`load_profiler_priority` y `repack_arkpak`)**:
  - `ark_turbo.dll` registra sin overhead el orden cronológico de apertura y bytes leídos de cada archivo virtual en `turbo/vfs_accessed.txt` (incluyendo cabecera de calibración `# preload_files=... preload_mb=... map_mb=...` y protección contra sobrescritura por sesiones cortas de menú).
  - `repack-hot` reempaqueta de pak a pak colocando primero los archivos calientes en orden secuencial real con Zstd-9 (y Zstd-12 en `core_seekfree`), y permite separar los assets de DLC nunca abiertos (`--split-cold-dlc`) al módulo opcional `dlc_cold_assets.arkpak`.
- **Tabla de archivos (`ArkPakFileRec`, 32 bytes)**:
  - `path_hash` (FNV-1a 64 bits sobre la ruta minúscula con `/`), `raw_size`, `path_off` (dentro del string pool comprimido), `first_block`, `off_in_block`.

---

## 3. VFS nativo y hooks en `turbo/ark_turbo.c`

Compilado en `turbo/ark_turbo.dll` enlazando estáticamente las fuentes C + ensamblador BMI2 (`huf_decompress_amd64.S` con despacho dinámico `DYNAMIC_BMI2`) de **Zstd 1.5.7** mediante `ziglang cc` en `x86_64-windows-gnu`. Se inyecta en `ShooterGame.exe` suspendido mediante `CreateProcessW(CREATE_SUSPENDED)` + `LoadLibraryW` remoto desde [turbo/turbo_manager.py](file:///c:/Users/Ferale/Documents/antigravity/ARK/turbo/turbo_manager.py).

### 3.1 Interceptación Win32 IAT
Parchea la IAT de `KERNEL32.dll` en `ShooterGame.exe`:
- `CreateFileW` / `CreateFileA`, `ReadFile`, `CloseHandle`, `SetFilePointer` / `SetFilePointerEx`, `GetFileSize` / `GetFileSizeEx`, `GetFileInformationByHandle`, `GetFileType`.
- `GetFileAttributesW` / `GetFileAttributesExW`.
- `FindFirstFileW` / `FindFirstFileExW`, `FindNextFileW`, `FindClose` (mezcla entradas reales en disco con las entradas virtuales ordenadas deduplicando colisiones de nombre).
- `ExitProcess` (vuelca `[STATS]` finales a `ark_turbo.log`).

### 3.2 Prioridad de capas y seguridad
- **Override multi-pak (last-pak-wins)**: al montar varios `.arkpak` declarados en `ark_turbo.cfg`, si dos contenedores definen la misma ruta relativa, el último `.arkpak` montado sobreescribe al anterior tanto en la tabla hash como en el índice ordenado.
- **Validación de firma PE (`EXE_SIG`)**: `turbo_manager.py` escribe `EXE_SIG=<TimeDateStamp>|<SizeOfImage>` de `ShooterGame.exe`. Antes de instalar cualquier trampoline UE4, `ark_turbo.c` verifica el header PE en memoria; si no coincide (ej. tras actualización de Steam), desactiva los hooks UE4 y deja el VFS operativo. Tras instalar trampolines, el pool se sella a `PAGE_EXECUTE_READ`.
- **Máscaras de handles de 64 bits**: `VHANDLE_MASK = ~0xFFFFFULL` y `VFIND_MASK = ~0xFFFFULL` comprueban los 64 bits completos para evitar colisiones con punteros de heap reales en x64.

### 3.3 Decisiones críticas descubiertas durante depuración
1. **Pool dinámico de `VHandle` con freelist $O(1)$ y `SRWLOCK` (`VHANDLE_CHUNK=4096`, `VHANDLE_CHUNKS=256`)**:
   - Un límite estático de `4096` handles provocaba que UE4 recibiera `INVALID_HANDLE_VALUE` al abrir miles de `ULinkerLoad` concurrentes durante la precarga asíncrona (`vh_peak` observado al cargar The Island = **`32,141`**), disparando `LinkerLoad.cpp:2927`. Con chunks dinámicos, freelist intrusiva $O(1)$ y `SRWLOCK` por handle soporta hasta `1,048,575` handles sin búsqueda lineal ni `InitializeCriticalSection`/`DeleteCriticalSection`.
2. **Hot-path de caché $O(1)$ CLOCK (`256/384/512 MB` según RAM) + `ZSTD_DCtx` por hilo + `ReadFile` paralelo con *read-ahead* + prefetcher predictivo de 2 cursores**:
   - Cada `.arkpak` abre 4 handles independientes (`PAK_IO_HANDLES=4`) con **`FILE_ATTRIBUTE_NORMAL`** (sin `FILE_FLAG_RANDOM_ACCESS` y sin `MapViewOfFile`, ya que los benchmarks sobre `core_primalearth.arkpak` demostraron que `ReadFile` con *read-ahead* del Cache Manager de Windows es **2.35x–2.93x más rápido** en SSD frío multihilo que los *page faults* de 4 KB de `MapViewOfFile`).
   - El tamaño automático de caché (`default_cache_mb_for_hw`) usa **`256 MB`** en equipos `<22 GB` RAM (`384 MB` `>=22 GB`, `512 MB` `>=30 GB`): en sistemas de 16 GB RAM, `512 MB` de buffers adicionales + paginación de Windows degradaba `VFS_DiskIO` (`17 s` -> `68.8 s`), mientras que `256 MB` (`1024` slots) mantiene la presión de RAM libre y alcanza `92.5%` de acierto.
   - Cada hilo obtiene un `io_lane` exclusivo en su TLS (`ThreadDecompState`), reutiliza su propio `ZSTD_DCtx` y realiza *pointer-swap* sin `memcpy` de 256 KB al insertar en caché.
   - Un prefetcher en segundo plano (`PREFETCH_WORKERS=2`, `THREAD_PRIORITY_BELOW_NORMAL`, cola circular de `512` bloques) carga `turbo/vfs_accessed.txt` y mantiene **2 cursores independientes** para la carga en dos pasadas de UE4: `g_pred_open_cursor` (Pass-1 `CreateFileW`, lookahead `32`, `1–2` bloques de cabecera) y `g_pred_read_cursor` (Pass-2 `Preload ReadFile`, lookahead `24`, `1–8` bloques proporcionales a `bytes_read`), más lookahead intra-archivo (`<=6` bloques) y fallback secuencial por pak.
   - La caché de bloques usa tabla hash de direccionamiento abierto con borrado por desplazamiento hacia atrás (cero tombstones) y política CLOCK $O(1)$ sin data races.
3. **`VFS_STRICT=1` con snapshot físico inicial**:
   - En `DllMain` escanea los archivos físicos que quedan bajo `ShooterGame/Content`, `ShooterGame/SeekFreeContent` y `Engine/Content` (y registra nuevas escrituras en runtime bajo lock compartido/exclusivo). Cualquier consulta dentro de esos árboles que no exista ni en el VFS ni en el snapshot devuelve `ERROR_FILE_NOT_FOUND` en RAM.
4. **Aceleración $O(1)$ de `GObjLoaded.AddUnique`**:
   - UE4 llama a `TArray<UObject*>::AddUniqueImpl` sobre el array global `GObjLoaded` dentro de `ULinkerLoad::CreateExport`. Con `~400,000–473,000` objetos vivos al cargar paquetes SeekFree gigantes, el `TArray::Find` lineal convertía la carga en $O(N^2)$ bloqueando el hilo principal minutos enteros.
   - `hook_AddUnique` mantiene una tabla hash abierta sincronizada por generación (`g_gobj_ht`) solo cuando `arr == g_gobj_loaded`, y delega las inserciones reales en `TArray::Add` preservando el orden y semántica exacta del array.
5. **Pantalla de carga nativa con progreso real (`SShooterLoadingScreen` / `SShooterGameLoadingScreen`)**:
   - En Vanilla, `BaseGetProgress()` consulta `GetAsyncLoadPercentage(GetLastLoadRequest())` (solo el paquete individual actual), haciendo que la barra de `200 px` se reinicie miles de veces durante `PrimalGameData`.
   - `ark_turbo.c` hookea `BaseGetProgress` y `GetLoadAsset` (construyendo `FText` nativo mediante `TArray<wchar_t>::AddUninitialized` + `FText::FromString` sobre el allocator de UE4) y amplía el `WidthOverride` hardcoded de `200 px` → **`760 px`** (`LS_BarWidth1`/`LS_BarWidth2` localizados automáticamente vía Capstone, verificando `== 200` antes de parchear). Se autocalibra desde la cabecera de `turbo/vfs_accessed.txt` mostrando progreso monotónico (`1–85%` precarga `PrimalGameData`, `85–99%` `LoadMap`), archivos, GB y ETA en directo.
6. **Micro-profiler CPU opt-in (`launch --profile-cpu`)**:
   - Resuelve 14 funciones clave de UE4 (`LoadPackage`, `FAsyncPackage::Tick`, `CreateExport`, `Preload`, `PostLoad`, `InitActors`, `InitGame`, `CollectGarbage`, `InitBody`, `InitRHI`, etc.) en un `ark_turbo_prof.cfg` temporal y mide tiempos inclusivos al milisegundo por ventana (`BEFORE_LOADMAP` / `DURING_LOADMAP`) junto a `VFS_ReadFile`, `VFS_DiskIO` y `VFS_Zstd`.
7. **Por qué NO se hookean `PlayMovie` ni `WaitMovie`**:
   - Al mover `ShooterGame/Content/Movies/*` al Vault, UE4 ya omite la reproducción de vídeos de forma nativa dentro de `FDefaultGameMoviePlayer::PlayMovie`.
   - Hookear `WaitForMovieToFinish` omitía `UGameEngine::SwitchGameWindowToUseGameViewport()`, dejando la ventana negra; y hookear `PlayMovie` devolviendo `false` dejaba sin inicializar los flags de finalización (`+0x70`, `+0x78`, `+0x100`), bloqueando indefinidamente tras crear superviviente.

---

## 4. Utilidades compartidas (`turbo/win32_utils.py`) y perfiles de hardware

[turbo/win32_utils.py](file:///c:/Users/Ferale/Documents/antigravity/ARK/turbo/win32_utils.py) centraliza para `turbo_manager.py` y `profiler/ark_profiler.py`:
- **Resolución PDB (`resolve_ue4_turbo_hooks`, `resolve_symbols_from_pdb`)** usando `dbghelp.dll` y `capstone`: resuelve `UEngine::LoadMap`, `GObjLoaded`, `TArray::Add` (vía `ULinkerLoad::Preload`) y `TArray::AddUniqueImpl` (vía `ULinkerLoad::CreateExport`), validando que las instrucciones robadas `>= 14` bytes no contengan saltos ni operandos relativos a `RIP`.
- **Inyección segura (`launch_and_inject_dll`)**: lanza en `CREATE_SUSPENDED`, inyecta la DLL, comprueba `WaitForSingleObject`, libera la memoria remota con `VirtualFreeEx` y termina el proceso suspendido ante cualquier error.
- **Detección automática de hardware (`detect_hardware_profile`)**: lee RAM total (`psutil`) y VRAM dedicada de 64 bits (soporta GPUs `> 4 GB` vía registro de Windows) para calibrar automáticamente `PoolSize` en `ini_tuner.py` y decidir si activar `-lowmemory` / `-nomansky` al lanzar.

---

## 5. Grafo de dependencias UE4 (`turbo/ue4_deps.py`)

- Parsea la cabecera binaria real de paquetes UE4 (`FPackageFileSummary` incluyendo `CustomVersionContainer`, `NameTable` e `ImportMap`) con dos modos:
  - `--mode full` (por defecto, seguro): `NameTable` completa + escaneo en streaming de `SeekFreeContent` para capturar referencias blandas dinámicas.
  - `--mode imports`: únicamente dependencias duras del `ImportMap` (mucho más rápido y delgado para pruebas).
- Soporta múltiples mapas (`--map TheIsland|Ragnarok|TheCenter|Valguero|CrystalIsles|LostIsland|FjordurOfficial|...`) y guarda rutas relativas a `ARK_ROOT` en `turbo/<mapa>_closure.json`.
- **Puntos clave**:
  - Se incluyen `Mods/*` oficiales (`Ragnarok`, `TheCenter`, `CrystalIsles`, `Valguero`, `LostIsland`, `FjordurOfficial`) porque `BASE_ExtraResourcesContainer_*` importa assets compartidos desde ahí (como `Buff_Frozen.uasset`). `turbo_manager.py` conserva automáticamente esos assets compartidos en `core_shared_extra.arkpak` mientras archiva el resto de cada mapa oficial en `modules_raw/mod_*`.
  - `ShooterGame/SeekFreeContent/Maps/Abyss/Aquatica.umap` debe conservarse activo porque materiales/texturas compartidas cargan bulk data (`FUntypedBulkData::LoadDataIntoMemory`) desde ese paquete al iniciar *The Island*.
