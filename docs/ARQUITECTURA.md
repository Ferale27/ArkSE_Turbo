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
- **Ordenamiento por traza (`load_profiler_priority`)**:
  - Si hay traza en `profiler/runs/*/ark_trace.jsonl`, los archivos accedidos al arrancar van primero en orden secuencial.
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
2. **Hot-path de caché $O(1)$ CLOCK + `ZSTD_DCtx` por hilo (TLS) + I/O paralelo**:
   - Cada `.arkpak` abre hasta 4 handles de lectura independientes (`PAK_IO_HANDLES=4`) para permitir lecturas concurrentes del SSD.
   - Cada hilo trabajador reutiliza su propio `ZSTD_DCtx` y buffers scratch vía TLS (liberados en `DLL_THREAD_DETACH`), y al insertar en caché realiza un intercambio de puntero sin `memcpy` de 256 KB.
   - La caché de bloques usa tabla hash de direccionamiento abierto con borrado por desplazamiento hacia atrás (cero tombstones) y política CLOCK $O(1)$ sin data races.
2. **`VFS_STRICT=1` con snapshot físico inicial**:
   - En `DllMain` escanea los archivos físicos que quedan bajo `ShooterGame/Content`, `ShooterGame/SeekFreeContent` y `Engine/Content` (y registra nuevas escrituras en runtime bajo lock compartido/exclusivo). Cualquier consulta dentro de esos árboles que no exista ni en el VFS ni en el snapshot devuelve `ERROR_FILE_NOT_FOUND` en RAM.
3. **Aceleración $O(1)$ de `GObjLoaded.AddUnique`**:
   - UE4 llama a `TArray<UObject*>::AddUniqueImpl` sobre el array global `GObjLoaded` dentro de `ULinkerLoad::CreateExport`. Con `~400,000–473,000` objetos vivos al cargar paquetes SeekFree gigantes, el `TArray::Find` lineal convertía la carga en $O(N^2)$ bloqueando el hilo principal minutos enteros.
   - `hook_AddUnique` mantiene una tabla hash abierta sincronizada por generación (`g_gobj_ht`) solo cuando `arr == g_gobj_loaded`, y delega las inserciones reales en `TArray::Add` preservando el orden y semántica exacta del array.
4. **Por qué NO se hookean `PlayMovie` ni `WaitMovie`**:
   - Al mover `ShooterGame/Content/Movies/*` al Vault, UE4 ya omite la reproducción de vídeos de forma nativa dentro de `FDefaultGameMoviePlayer::PlayMovie`.
   - Hookear `WaitForMovieToFinish` omitía `UGameEngine::SwitchGameWindowToUseGameViewport()`, dejando la ventana negra; y hookear `PlayMovie` devolviendo `false` dejaba sin inicializar los flags de finalización (`+0x70`, `+0x78`, `+0x100`), bloqueando indefinidamente tras crear superviviente.

---

## 4. Resolución automática de RVAs desde `ShooterGame.pdb`

En [turbo/turbo_manager.py](file:///c:/Users/Ferale/Documents/antigravity/ARK/turbo/turbo_manager.py), `resolve_ue4_hook_rvas()` usa `dbghelp.dll` y `capstone`:
- Resuelve directamente `UEngine::LoadMap` y `GObjLoaded`.
- Localiza el `lea rcx, [rip + disp32]` hacia `GObjLoaded` dentro de `ULinkerLoad::Preload` para encontrar `TArray::Add`, y dentro de `ULinkerLoad::CreateExport` para encontrar `TArray::AddUniqueImpl` (verificando que las instrucciones robadas `>= 14` bytes no contengan saltos ni operandos relativos a `RIP`).
- El resultado y la firma PE (`exe_sig`) se guardan en `turbo/turbo_manifest.json` y se vuelcan en `turbo/ark_turbo.cfg`.

---

## 5. Grafo de dependencias UE4 (`turbo/ue4_deps.py`)

- Siembra con `PrimalEarth/`, `Maps/TheIslandSubMaps/`, `Maps/TheIsland_SharedAssets/`, carpetas core de `Content/` y la última traza del profiler si existe.
- Camina por oleadas BFS extrayendo referencias `/Game/...` y guarda rutas relativas a `ARK_ROOT` en `turbo/theisland_closure.json` para portabilidad entre equipos.
- **Puntos clave**:
  - Archivos en `SeekFreeContent` (como `BASE_ExtraResourcesContainer_2..5.uasset` o `PrimalGameData_BP.uasset`) tienen cabeceras grandes y referencias en cuerpo; se escanean en streaming por bloques de `8 MB`.
  - Se incluyen `Mods/*` oficiales (`Ragnarok`, `TheCenter`, `CrystalIsles`, `Valguero`, `LostIsland`, `FjordurOfficial`) porque `BASE_ExtraResourcesContainer_*` importa assets compartidos desde ahí (como `Buff_Frozen.uasset`). `turbo_manager.py` conserva automáticamente esos assets compartidos en `core_shared_extra.arkpak` mientras archiva el resto de cada mapa oficial en `modules_raw/mod_*`.
  - `ShooterGame/SeekFreeContent/Maps/Abyss/Aquatica.umap` debe conservarse activo porque materiales/texturas compartidas cargan bulk data (`FUntypedBulkData::LoadDataIntoMemory`) desde ese paquete al iniciar *The Island*.
