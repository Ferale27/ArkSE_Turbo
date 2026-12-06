# Arquitectura Técnica de ARK TurboSlim

Este documento explica en detalle cómo está construido el proyecto por dentro para que puedas modificar cualquier componente desde otro PC sin depender del historial previo.

---

## 1. Formato contenedor `.arkpak` (v1)

Definido en [turbo/arkpak.py](file:///c:/Users/Ferale/Documents/antigravity/ARK/turbo/arkpak.py) y leído en C en [turbo/ark_turbo.c](file:///c:/Users/Ferale/Documents/antigravity/ARK/turbo/ark_turbo.c):

- **Cabecera (`ArkPakHeader`, 72 bytes, `<4sIIIQQQQQQQ`)**:
  - `magic = "ARKP"`, `version = 1`, `block_size = 262144` (256 KB), `flags = 0`
  - `num_files`, `num_blocks`, `files_offset`, `blocks_offset`, `strings_offset`, `strings_comp_size`, `strings_raw_size`.
- **Bloques de datos**:
  - Archivos `< 256 KB` se empaquetan de forma sólida contigua dentro del mismo bloque de `256 KB` (evita fragmentación y aprovecha compresión cruzada entre `.uasset` pequeños).
  - Archivos `>= 256 KB` empiezan en el offset `0` de bloques propios alineados.
  - Cada bloque se comprime con **Zstd** (`flags=1` si comprimido ahorra bytes, `flags=0` raw si no).
- **Ordenamiento por traza (`load_profiler_priority`)**:
  - Si hay traza en `profiler/runs/*/ark_trace.jsonl`, los archivos accedidos al arrancar van primero en orden secuencial.
- **Tabla de archivos (`ArkPakFileRec`, 32 bytes)**:
  - `path_hash` (FNV-1a 64 bits sobre la ruta minúscula con `/`), `raw_size`, `path_off` (dentro del string pool comprimido), `first_block`, `off_in_block`.

---

## 2. VFS nativo y hooks en `turbo/ark_turbo.c`

Compilado en [turbo/ark_turbo.dll](file:///c:/Users/Ferale/Documents/antigravity/ARK/turbo/ark_turbo.dll) enlazando estáticamente las fuentes C de **Zstd 1.5.7** (`-DZSTD_DISABLE_ASM` para portabilidad limpia con `ziglang cc` en `x86_64-windows-gnu`). Se inyecta en `ShooterGame.exe` suspendido mediante `CreateProcessW(CREATE_SUSPENDED)` + `LoadLibraryW` remoto desde [turbo/turbo_manager.py](file:///c:/Users/Ferale/Documents/antigravity/ARK/turbo/turbo_manager.py).

### 2.1 Interceptación Win32 IAT
Parchea la IAT de `KERNEL32.dll` en `ShooterGame.exe`:
- `CreateFileW` / `CreateFileA`, `ReadFile`, `CloseHandle`, `SetFilePointer` / `SetFilePointerEx`, `GetFileSize` / `GetFileSizeEx`, `GetFileInformationByHandle`, `GetFileType`.
- `GetFileAttributesW` / `GetFileAttributesExW`.
- `FindFirstFileW` / `FindFirstFileExW`, `FindNextFileW`, `FindClose` (mezcla entradas virtuales ordenadas del árbol montado con archivos reales en disco deduplicando colisiones).
- `ExitProcess` (vuelca `[STATS]` finales a `ark_turbo.log`).

### 2.2 Decisiones críticas descubiertas durante depuración
1. **Pool dinámico de `VHandle` en chunks (`VHANDLE_CHUNK=4096`, `VHANDLE_CHUNKS=256`)**:
   - Un límite estático de `4096` handles provocaba que UE4 recibiera `INVALID_HANDLE_VALUE` al abrir miles de `ULinkerLoad` concurrentes durante la precarga asíncrona (`vh_peak` observado al cargar The Island = **`32,141`**), haciendo que `LoadPackage` devolviera `NULL` y disparara `LinkerLoad.cpp:2927`. Con chunks dinámicos soporta hasta `1,048,575` handles (`0x7A000000` mask `0xFFF00000`).
2. **`VFS_STRICT=1` con snapshot físico inicial**:
   - En `DllMain` escanea los pocos archivos físicos que quedan bajo `ShooterGame/Content`, `ShooterGame/SeekFreeContent` y `Engine/Content`. Cualquier `GetFileAttributes` o `CreateFile` dentro de esos árboles que no exista ni en el VFS ni en el snapshot devuelve `ERROR_FILE_NOT_FOUND` en nanosegundos en RAM.
3. **Aceleración $O(1)$ de `GObjLoaded.AddUnique`**:
   - UE4 llama a `TArray<UObject*>::AddUniqueImpl` (`0x16e6d0` en `v361.8`) sobre el array global `GObjLoaded` (`0x4ba6480`) dentro de `ULinkerLoad::CreateExport`. Con `~400,000–473,000` objetos vivos al cargar paquetes SeekFree gigantes, el `TArray::Find` lineal convertía la carga en $O(N^2)$ bloqueando el hilo principal minutos enteros.
   - `hook_AddUnique` mantiene una tabla hash abierta sincronizada por generación (`g_gobj_ht`) solo cuando `arr == g_gobj_loaded`, y delega las inserciones reales en `TArray::Add` (`0x1376f0`) preservando el orden y semántica exacta del array.
4. **Por qué NO se hookean `PlayMovie` ni `WaitMovie`**:
   - Al mover `ShooterGame/Content/Movies/*` al Vault, UE4 ya omite la reproducción de vídeos de forma nativa dentro de `FDefaultGameMoviePlayer::PlayMovie`.
   - Hookear `WaitForMovieToFinish` omitía `UGameEngine::SwitchGameWindowToUseGameViewport()`, dejando la ventana negra; y hookear `PlayMovie` devolviendo `false` dejaba sin inicializar los flags de finalización (`+0x70`, `+0x78`, `+0x100`), provocando que `WaitForMovieToFinish` quedase atrapado indefinidamente tras crear superviviente.

---

## 3. Resolución automática de RVAs desde `ShooterGame.pdb`

En [turbo/turbo_manager.py](file:///c:/Users/Ferale/Documents/antigravity/ARK/turbo/turbo_manager.py), `resolve_ue4_hook_rvas()` usa `dbghelp.dll` y `capstone`:
- Resuelve directamente `UEngine::LoadMap` y `GObjLoaded`.
- Localiza el `lea rcx, [rip + disp32]` hacia `GObjLoaded` dentro de `ULinkerLoad::Preload` para encontrar `TArray::Add`, y dentro de `ULinkerLoad::CreateExport` para encontrar `TArray::AddUniqueImpl` (verificando que las instrucciones robadas >= 14 bytes no contengan saltos ni operandos relativos a `RIP`).
- El resultado se guarda en `turbo/turbo_manifest.json` y se vuelca en `turbo/ark_turbo.cfg`.

---

## 4. Grafo de dependencias UE4 (`turbo/ue4_deps.py`)

- Siembra con `PrimalEarth/`, `Maps/TheIslandSubMaps/`, `Maps/TheIsland_SharedAssets/`, carpetas core de `Content/` y trazas del profiler.
- Camina por oleadas BFS extrayendo referencias `/Game/...`.
- **Puntos clave corregidos**:
  - Archivos en `SeekFreeContent` (como `BASE_ExtraResourcesContainer_2..5.uasset` de 300 MB–3.3 GB o `PrimalGameData_BP.uasset`) tienen cabeceras `> 24 MB` y referencias en cuerpo; se escanean en streaming por bloques de `8 MB`.
  - Se incluyen `Mods/*` oficiales (`Ragnarok`, `TheCenter`, `CrystalIsles`, `Valguero`, `LostIsland`, `FjordurOfficial`) porque `BASE_ExtraResourcesContainer_*` importa assets compartidos desde ahí (como `Buff_Frozen.uasset`).
  - `ShooterGame/SeekFreeContent/Maps/Abyss/Aquatica.umap` debe conservarse activo porque materiales/texturas compartidas cargan bulk data (`FUntypedBulkData::LoadDataIntoMemory`) desde ese paquete al iniciar *The Island*.
