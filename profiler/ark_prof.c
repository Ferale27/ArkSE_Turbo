#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

// ============================================================================
// ARK: Survival Evolved - Native Reverse-Engineering Runtime Profiler DLL
// Hooks Win32 IAT (File I/O, Directory Scans, DLL Loads) + UE4 PDB Functions
// ============================================================================

static LARGE_INTEGER g_qpc_freq;
static LARGE_INTEGER g_qpc_start;
static SRWLOCK g_log_lock = SRWLOCK_INIT;
static SRWLOCK g_handle_lock = SRWLOCK_INIT;
static SRWLOCK g_stats_lock = SRWLOCK_INIT;

static HANDLE g_events_file = INVALID_HANDLE_VALUE;
static HANDLE g_uelog_file = INVALID_HANDLE_VALUE;
static wchar_t g_out_dir[MAX_PATH] = {0};
static volatile LONG g_shutting_down = 0;

static inline double now_ms(void) {
    LARGE_INTEGER cur;
    QueryPerformanceCounter(&cur);
    return (double)(cur.QuadPart - g_qpc_start.QuadPart) * 1000.0 / (double)g_qpc_freq.QuadPart;
}

static inline uint64_t qpc_now(void) {
    LARGE_INTEGER cur;
    QueryPerformanceCounter(&cur);
    return (uint64_t)cur.QuadPart;
}

static inline double qpc_delta_ms(uint64_t t0, uint64_t t1) {
    return (double)(t1 - t0) * 1000.0 / (double)g_qpc_freq.QuadPart;
}

static void json_escape_utf8_from_w(const wchar_t* ws, char* out, size_t out_cap) {
    if (!ws || (uintptr_t)ws < 0x10000) {
        if (out_cap > 0) out[0] = 0;
        return;
    }
    char tmp[1024];
    int n = WideCharToMultiByte(CP_UTF8, 0, ws, -1, tmp, sizeof(tmp) - 1, NULL, NULL);
    if (n <= 0) {
        out[0] = 0;
        return;
    }
    size_t j = 0;
    for (int i = 0; tmp[i] && j + 6 < out_cap; i++) {
        unsigned char c = (unsigned char)tmp[i];
        if (c == '"' || c == '\\') {
            out[j++] = '\\';
            out[j++] = (char)c;
        } else if (c == '\n') {
            out[j++] = '\\'; out[j++] = 'n';
        } else if (c == '\r') {
            out[j++] = '\\'; out[j++] = 'r';
        } else if (c == '\t') {
            out[j++] = '\\'; out[j++] = 't';
        } else if (c < 0x20) {
            // skip control
        } else {
            out[j++] = (char)c;
        }
    }
    out[j] = 0;
}

static void write_event_line(const char* line, size_t len) {
    if (g_events_file == INVALID_HANDLE_VALUE) return;
    AcquireSRWLockExclusive(&g_log_lock);
    DWORD written = 0;
    WriteFile(g_events_file, line, (DWORD)len, &written, NULL);
    ReleaseSRWLockExclusive(&g_log_lock);
}

static void log_event_kv(const char* type, double ts_ms, double dur_ms, const wchar_t* wname, uint64_t a, uint64_t b) {
    char esc[1200];
    json_escape_utf8_from_w(wname, esc, sizeof(esc));
    char buf[1600];
    DWORD tid = GetCurrentThreadId();
    int n = _snprintf_s(buf, sizeof(buf), _TRUNCATE,
        "{\"t\":%.3f,\"d\":%.3f,\"tid\":%lu,\"ev\":\"%s\",\"n\":\"%s\",\"a\":%llu,\"b\":%llu}\n",
        ts_ms, dur_ms, (unsigned long)tid, type, esc, (unsigned long long)a, (unsigned long long)b);
    if (n > 0) write_event_line(buf, (size_t)n);
}

static void log_ue_line(double ts_ms, int verbosity, const wchar_t* msg) {
    if (g_uelog_file == INVALID_HANDLE_VALUE || !msg || (uintptr_t)msg < 0x10000) return;
    char utf8[2048];
    int n = WideCharToMultiByte(CP_UTF8, 0, msg, -1, utf8, sizeof(utf8) - 1, NULL, NULL);
    if (n <= 1) return;
    char buf[2200];
    int m = _snprintf_s(buf, sizeof(buf), _TRUNCATE, "[%.3fs][v=%d] %s\n", ts_ms / 1000.0, verbosity, utf8);
    if (m > 0) {
        AcquireSRWLockExclusive(&g_log_lock);
        DWORD written = 0;
        WriteFile(g_uelog_file, buf, (DWORD)m, &written, NULL);
        ReleaseSRWLockExclusive(&g_log_lock);
    }
}

// ============================================================================
// Aggregate Statistics (flushed periodically to summary.json)
// ============================================================================
typedef struct {
    volatile LONG64 createfile_calls;
    volatile LONG64 createfile_fail;
    volatile LONG64 createfile_us;
    volatile LONG64 readfile_calls;
    volatile LONG64 readfile_bytes;
    volatile LONG64 readfile_us;
    volatile LONG64 getattr_calls;
    volatile LONG64 getattr_fail;
    volatile LONG64 getattr_us;
    volatile LONG64 findfile_calls;
    volatile LONG64 findfile_us;
    volatile LONG64 loadlib_calls;
    volatile LONG64 loadlib_us;

    volatile LONG64 ue_openread_calls;
    volatile LONG64 ue_openread_fail;
    volatile LONG64 ue_openread_us;
    volatile LONG64 ue_loadpkg_calls;
    volatile LONG64 ue_loadpkg_us;
    volatile LONG64 ue_loadpkg_async_calls;
    volatile LONG64 ue_async_tick_calls;
    volatile LONG64 ue_async_tick_us;
    volatile LONG64 ue_uncompress_calls;
    volatile LONG64 ue_uncompress_src;
    volatile LONG64 ue_uncompress_dst;
    volatile LONG64 ue_uncompress_us;
    volatile LONG64 ue_bulkdata_calls;
    volatile LONG64 ue_bulkdata_us;
    volatile LONG64 ue_tryloadmips_calls;
    volatile LONG64 ue_tryloadmips_us;
    volatile LONG64 ue_log_lines;
} ProfStats;

static ProfStats g_stats = {0};

static inline LONG64 qpc_to_us(uint64_t dt) {
    return (LONG64)(dt * 1000000ULL / (uint64_t)g_qpc_freq.QuadPart);
}

// Track open file handles for ReadFile attribution
#define MAX_TRACKED_HANDLES 4096
typedef struct {
    HANDLE h;
    uint64_t open_qpc;
    uint64_t read_bytes;
    uint64_t read_calls;
    uint64_t read_qpc;
    wchar_t path[260];
} HandleTrack;

static HandleTrack g_handles[MAX_TRACKED_HANDLES];

static void track_handle_open(HANDLE h, const wchar_t* path, uint64_t open_qpc) {
    if (h == INVALID_HANDLE_VALUE || !h) return;
    AcquireSRWLockExclusive(&g_handle_lock);
    size_t idx = ((uintptr_t)h >> 2) % MAX_TRACKED_HANDLES;
    for (size_t i = 0; i < 64; i++) {
        size_t p = (idx + i) % MAX_TRACKED_HANDLES;
        if (g_handles[p].h == NULL || g_handles[p].h == h) {
            g_handles[p].h = h;
            g_handles[p].open_qpc = open_qpc;
            g_handles[p].read_bytes = 0;
            g_handles[p].read_calls = 0;
            g_handles[p].read_qpc = 0;
            wcsncpy_s(g_handles[p].path, 260, path ? path : L"", _TRUNCATE);
            break;
        }
    }
    ReleaseSRWLockExclusive(&g_handle_lock);
}

static bool track_handle_read(HANDLE h, DWORD bytes, uint64_t dt_qpc, wchar_t* out_path, size_t out_cap) {
    if (!h) return false;
    bool found = false;
    AcquireSRWLockShared(&g_handle_lock);
    size_t idx = ((uintptr_t)h >> 2) % MAX_TRACKED_HANDLES;
    for (size_t i = 0; i < 64; i++) {
        size_t p = (idx + i) % MAX_TRACKED_HANDLES;
        if (g_handles[p].h == h) {
            InterlockedAdd64((volatile LONG64*)&g_handles[p].read_bytes, (LONG64)bytes);
            InterlockedIncrement64((volatile LONG64*)&g_handles[p].read_calls);
            InterlockedAdd64((volatile LONG64*)&g_handles[p].read_qpc, (LONG64)dt_qpc);
            if (out_path && out_cap > 0) wcsncpy_s(out_path, out_cap, g_handles[p].path, _TRUNCATE);
            found = true;
            break;
        }
    }
    ReleaseSRWLockShared(&g_handle_lock);
    return found;
}

static void track_handle_close(HANDLE h) {
    if (!h || h == INVALID_HANDLE_VALUE) return;
    HandleTrack copy = {0};
    bool found = false;
    AcquireSRWLockExclusive(&g_handle_lock);
    size_t idx = ((uintptr_t)h >> 2) % MAX_TRACKED_HANDLES;
    for (size_t i = 0; i < 64; i++) {
        size_t p = (idx + i) % MAX_TRACKED_HANDLES;
        if (g_handles[p].h == h) {
            copy = g_handles[p];
            g_handles[p].h = NULL;
            found = true;
            break;
        }
    }
    ReleaseSRWLockExclusive(&g_handle_lock);

    if (found && (copy.read_bytes >= 16384 || qpc_delta_ms(0, copy.read_qpc) >= 0.5)) {
        log_event_kv("FileReadSummary", now_ms(), qpc_delta_ms(0, copy.read_qpc),
                     copy.path, copy.read_bytes, copy.read_calls);
    }
}

static void flush_open_handles(void) {
    AcquireSRWLockExclusive(&g_handle_lock);
    for (size_t i = 0; i < MAX_TRACKED_HANDLES; i++) {
        if (g_handles[i].h != NULL && g_handles[i].read_bytes > 0) {
            log_event_kv("OpenHandleRead", now_ms(), qpc_delta_ms(0, g_handles[i].read_qpc),
                         g_handles[i].path, g_handles[i].read_bytes, g_handles[i].read_calls);
        }
    }
    ReleaseSRWLockExclusive(&g_handle_lock);
}

static void write_summary_json(void) {
    if (!g_out_dir[0]) return;
    wchar_t path[MAX_PATH];
    _snwprintf_s(path, MAX_PATH, _TRUNCATE, L"%s\\ark_prof_summary.json", g_out_dir);
    HANDLE hf = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return;

    char buf[4096];
    int n = _snprintf_s(buf, sizeof(buf), _TRUNCATE,
        "{\n"
        "  \"elapsed_ms\": %.3f,\n"
        "  \"win32\": {\n"
        "    \"createfile_calls\": %lld,\n"
        "    \"createfile_fail\": %lld,\n"
        "    \"createfile_ms\": %.3f,\n"
        "    \"readfile_calls\": %lld,\n"
        "    \"readfile_bytes\": %lld,\n"
        "    \"readfile_ms\": %.3f,\n"
        "    \"getattr_calls\": %lld,\n"
        "    \"getattr_fail\": %lld,\n"
        "    \"getattr_ms\": %.3f,\n"
        "    \"findfile_calls\": %lld,\n"
        "    \"findfile_ms\": %.3f,\n"
        "    \"loadlib_calls\": %lld,\n"
        "    \"loadlib_ms\": %.3f\n"
        "  },\n"
        "  \"ue4\": {\n"
        "    \"openread_calls\": %lld,\n"
        "    \"openread_fail\": %lld,\n"
        "    \"openread_ms\": %.3f,\n"
        "    \"loadpkg_calls\": %lld,\n"
        "    \"loadpkg_ms\": %.3f,\n"
        "    \"loadpkg_async_calls\": %lld,\n"
        "    \"async_tick_calls\": %lld,\n"
        "    \"async_tick_ms\": %.3f,\n"
        "    \"uncompress_calls\": %lld,\n"
        "    \"uncompress_src_bytes\": %lld,\n"
        "    \"uncompress_dst_bytes\": %lld,\n"
        "    \"uncompress_ms\": %.3f,\n"
        "    \"bulkdata_calls\": %lld,\n"
        "    \"bulkdata_ms\": %.3f,\n"
        "    \"tryloadmips_calls\": %lld,\n"
        "    \"tryloadmips_ms\": %.3f,\n"
        "    \"log_lines\": %lld\n"
        "  }\n"
        "}\n",
        now_ms(),
        g_stats.createfile_calls, g_stats.createfile_fail, g_stats.createfile_us / 1000.0,
        g_stats.readfile_calls, g_stats.readfile_bytes, g_stats.readfile_us / 1000.0,
        g_stats.getattr_calls, g_stats.getattr_fail, g_stats.getattr_us / 1000.0,
        g_stats.findfile_calls, g_stats.findfile_us / 1000.0,
        g_stats.loadlib_calls, g_stats.loadlib_us / 1000.0,
        g_stats.ue_openread_calls, g_stats.ue_openread_fail, g_stats.ue_openread_us / 1000.0,
        g_stats.ue_loadpkg_calls, g_stats.ue_loadpkg_us / 1000.0,
        g_stats.ue_loadpkg_async_calls,
        g_stats.ue_async_tick_calls, g_stats.ue_async_tick_us / 1000.0,
        g_stats.ue_uncompress_calls, g_stats.ue_uncompress_src, g_stats.ue_uncompress_dst, g_stats.ue_uncompress_us / 1000.0,
        g_stats.ue_bulkdata_calls, g_stats.ue_bulkdata_us / 1000.0,
        g_stats.ue_tryloadmips_calls, g_stats.ue_tryloadmips_us / 1000.0,
        g_stats.ue_log_lines
    );
    if (n > 0) {
        DWORD w = 0;
        WriteFile(hf, buf, (DWORD)n, &w, NULL);
    }
    CloseHandle(hf);
}

// ============================================================================
// Win32 IAT Hooks on ShooterGame.exe
// ============================================================================
typedef HANDLE (WINAPI *PFN_CreateFileW)(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
typedef BOOL   (WINAPI *PFN_ReadFile)(HANDLE, LPVOID, DWORD, LPDWORD, LPOVERLAPPED);
typedef BOOL   (WINAPI *PFN_CloseHandle)(HANDLE);
typedef BOOL   (WINAPI *PFN_GetFileAttributesExW)(LPCWSTR, GET_FILEEX_INFO_LEVELS, LPVOID);
typedef DWORD  (WINAPI *PFN_GetFileAttributesW)(LPCWSTR);
typedef HANDLE (WINAPI *PFN_FindFirstFileExW)(LPCWSTR, FINDEX_INFO_LEVELS, LPVOID, FINDEX_SEARCH_OPS, LPVOID, DWORD);
typedef HANDLE (WINAPI *PFN_FindFirstFileW)(LPCWSTR, LPWIN32_FIND_DATAW);
typedef HMODULE(WINAPI *PFN_LoadLibraryExW)(LPCWSTR, HANDLE, DWORD);
typedef HMODULE(WINAPI *PFN_LoadLibraryW)(LPCWSTR);
typedef VOID   (WINAPI *PFN_ExitProcess)(UINT);

static PFN_CreateFileW         orig_CreateFileW = NULL;
static PFN_ReadFile            orig_ReadFile = NULL;
static PFN_CloseHandle         orig_CloseHandle = NULL;
static PFN_GetFileAttributesExW orig_GetFileAttributesExW = NULL;
static PFN_GetFileAttributesW  orig_GetFileAttributesW = NULL;
static PFN_FindFirstFileExW    orig_FindFirstFileExW = NULL;
static PFN_FindFirstFileW      orig_FindFirstFileW = NULL;
static PFN_LoadLibraryExW      orig_LoadLibraryExW = NULL;
static PFN_LoadLibraryW        orig_LoadLibraryW = NULL;
static PFN_ExitProcess         orig_ExitProcess = NULL;

static HANDLE WINAPI hook_CreateFileW(LPCWSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode,
                                      LPSECURITY_ATTRIBUTES lpSec, DWORD dwCreationDisposition,
                                      DWORD dwFlagsAndAttributes, HANDLE hTemplateFile) {
    uint64_t t0 = qpc_now();
    HANDLE h = orig_CreateFileW(lpFileName, dwDesiredAccess, dwShareMode, lpSec, dwCreationDisposition, dwFlagsAndAttributes, hTemplateFile);
    uint64_t t1 = qpc_now();
    uint64_t dt = t1 - t0;
    double ms = qpc_delta_ms(t0, t1);
    InterlockedIncrement64(&g_stats.createfile_calls);
    InterlockedAdd64(&g_stats.createfile_us, qpc_to_us(dt));
    if (h == INVALID_HANDLE_VALUE) {
        InterlockedIncrement64(&g_stats.createfile_fail);
        if (ms >= 0.5) log_event_kv("CreateFileFail", now_ms(), ms, lpFileName, dwDesiredAccess, GetLastError());
    } else {
        track_handle_open(h, lpFileName, t1);
        if (ms >= 1.0) log_event_kv("CreateFileSlow", now_ms(), ms, lpFileName, dwDesiredAccess, 0);
    }
    return h;
}

static BOOL WINAPI hook_ReadFile(HANDLE hFile, LPVOID lpBuffer, DWORD nNumberOfBytesToRead,
                                 LPDWORD lpNumberOfBytesRead, LPOVERLAPPED lpOverlapped) {
    DWORD local_read = 0;
    LPDWORD p_read = lpNumberOfBytesRead ? lpNumberOfBytesRead : &local_read;
    uint64_t t0 = qpc_now();
    BOOL ok = orig_ReadFile(hFile, lpBuffer, nNumberOfBytesToRead, p_read, lpOverlapped);
    uint64_t t1 = qpc_now();
    uint64_t dt = t1 - t0;
    InterlockedIncrement64(&g_stats.readfile_calls);
    InterlockedAdd64(&g_stats.readfile_us, qpc_to_us(dt));
    if (ok && *p_read > 0) {
        InterlockedAdd64(&g_stats.readfile_bytes, (LONG64)(*p_read));
        wchar_t path_buf[260] = {0};
        bool tracked = track_handle_read(hFile, *p_read, dt, path_buf, 260);
        double ms = qpc_delta_ms(0, dt);
        if (ms >= 5.0) {
            if (!tracked || path_buf[0] == 0) {
                DWORD gn = GetFinalPathNameByHandleW(hFile, path_buf, 259, FILE_NAME_NORMALIZED);
                if (gn == 0 || gn >= 259) wcsncpy_s(path_buf, 260, L"(untracked)", _TRUNCATE);
            }
            log_event_kv("ReadSlow", now_ms(), ms, path_buf, *p_read, (uint64_t)(uintptr_t)hFile);
        }
    }
    return ok;
}

static BOOL WINAPI hook_CloseHandle(HANDLE hObject) {
    track_handle_close(hObject);
    return orig_CloseHandle(hObject);
}

static BOOL WINAPI hook_GetFileAttributesExW(LPCWSTR lpFileName, GET_FILEEX_INFO_LEVELS fInfoLevelId, LPVOID lpFileInformation) {
    uint64_t t0 = qpc_now();
    BOOL ok = orig_GetFileAttributesExW(lpFileName, fInfoLevelId, lpFileInformation);
    uint64_t dt = qpc_now() - t0;
    InterlockedIncrement64(&g_stats.getattr_calls);
    InterlockedAdd64(&g_stats.getattr_us, qpc_to_us(dt));
    if (!ok) InterlockedIncrement64(&g_stats.getattr_fail);
    double ms = qpc_delta_ms(0, dt);
    if (ms >= 1.5) log_event_kv("GetAttrSlow", now_ms(), ms, lpFileName, ok ? 1 : 0, 0);
    return ok;
}

static DWORD WINAPI hook_GetFileAttributesW(LPCWSTR lpFileName) {
    uint64_t t0 = qpc_now();
    DWORD r = orig_GetFileAttributesW(lpFileName);
    uint64_t dt = qpc_now() - t0;
    InterlockedIncrement64(&g_stats.getattr_calls);
    InterlockedAdd64(&g_stats.getattr_us, qpc_to_us(dt));
    if (r == INVALID_FILE_ATTRIBUTES) InterlockedIncrement64(&g_stats.getattr_fail);
    double ms = qpc_delta_ms(0, dt);
    if (ms >= 1.5) log_event_kv("GetAttrSlow", now_ms(), ms, lpFileName, r != INVALID_FILE_ATTRIBUTES ? 1 : 0, 0);
    return r;
}

static HANDLE WINAPI hook_FindFirstFileExW(LPCWSTR lpFileName, FINDEX_INFO_LEVELS fInfoLevelId, LPVOID lpFindFileData,
                                           FINDEX_SEARCH_OPS fSearchOp, LPVOID lpSearchFilter, DWORD dwAdditionalFlags) {
    uint64_t t0 = qpc_now();
    HANDLE h = orig_FindFirstFileExW(lpFileName, fInfoLevelId, lpFindFileData, fSearchOp, lpSearchFilter, dwAdditionalFlags);
    uint64_t dt = qpc_now() - t0;
    InterlockedIncrement64(&g_stats.findfile_calls);
    InterlockedAdd64(&g_stats.findfile_us, qpc_to_us(dt));
    double ms = qpc_delta_ms(0, dt);
    if (ms >= 1.5) log_event_kv("FindFirstSlow", now_ms(), ms, lpFileName, h != INVALID_HANDLE_VALUE ? 1 : 0, 0);
    return h;
}

static HANDLE WINAPI hook_FindFirstFileW(LPCWSTR lpFileName, LPWIN32_FIND_DATAW lpFindFileData) {
    uint64_t t0 = qpc_now();
    HANDLE h = orig_FindFirstFileW(lpFileName, lpFindFileData);
    uint64_t dt = qpc_now() - t0;
    InterlockedIncrement64(&g_stats.findfile_calls);
    InterlockedAdd64(&g_stats.findfile_us, qpc_to_us(dt));
    double ms = qpc_delta_ms(0, dt);
    if (ms >= 1.5) log_event_kv("FindFirstSlow", now_ms(), ms, lpFileName, h != INVALID_HANDLE_VALUE ? 1 : 0, 0);
    return h;
}

static HMODULE WINAPI hook_LoadLibraryExW(LPCWSTR lpLibFileName, HANDLE hFile, DWORD dwFlags) {
    uint64_t t0 = qpc_now();
    HMODULE m = orig_LoadLibraryExW(lpLibFileName, hFile, dwFlags);
    uint64_t dt = qpc_now() - t0;
    InterlockedIncrement64(&g_stats.loadlib_calls);
    InterlockedAdd64(&g_stats.loadlib_us, qpc_to_us(dt));
    double ms = qpc_delta_ms(0, dt);
    if (ms >= 1.0 || m != NULL) {
        log_event_kv("LoadLibraryExW", now_ms(), ms, lpLibFileName, m ? 1 : 0, dwFlags);
    }
    return m;
}

static HMODULE WINAPI hook_LoadLibraryW(LPCWSTR lpLibFileName) {
    uint64_t t0 = qpc_now();
    HMODULE m = orig_LoadLibraryW(lpLibFileName);
    uint64_t dt = qpc_now() - t0;
    InterlockedIncrement64(&g_stats.loadlib_calls);
    InterlockedAdd64(&g_stats.loadlib_us, qpc_to_us(dt));
    double ms = qpc_delta_ms(0, dt);
    log_event_kv("LoadLibraryW", now_ms(), ms, lpLibFileName, m ? 1 : 0, 0);
    return m;
}

static VOID WINAPI hook_ExitProcess(UINT uExitCode) {
    InterlockedExchange(&g_shutting_down, 1);
    flush_open_handles();
    log_event_kv("ExitProcess", now_ms(), 0.0, L"ExitProcess", uExitCode, 0);
    write_summary_json();
    if (g_events_file != INVALID_HANDLE_VALUE) FlushFileBuffers(g_events_file);
    if (g_uelog_file != INVALID_HANDLE_VALUE) FlushFileBuffers(g_uelog_file);
    orig_ExitProcess(uExitCode);
}

static void patch_iat_module(HMODULE mod) {
    uint8_t* base = (uint8_t*)mod;
    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return;
    PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return;

    IMAGE_DATA_DIRECTORY imp_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!imp_dir.VirtualAddress) return;
    PIMAGE_IMPORT_DESCRIPTOR imp = (PIMAGE_IMPORT_DESCRIPTOR)(base + imp_dir.VirtualAddress);

    for (; imp->Name; imp++) {
        const char* dll_name = (const char*)(base + imp->Name);
        if (_stricmp(dll_name, "KERNEL32.dll") != 0 &&
            _stricmp(dll_name, "api-ms-win-core-file-l1-1-0.dll") != 0 &&
            _stricmp(dll_name, "api-ms-win-core-libraryloader-l1-1-0.dll") != 0) {
            continue;
        }
        PIMAGE_THUNK_DATA oft = (PIMAGE_THUNK_DATA)(base + (imp->OriginalFirstThunk ? imp->OriginalFirstThunk : imp->FirstThunk));
        PIMAGE_THUNK_DATA ft  = (PIMAGE_THUNK_DATA)(base + imp->FirstThunk);
        for (; oft->u1.AddressOfData; oft++, ft++) {
            if (IMAGE_SNAP_BY_ORDINAL(oft->u1.Ordinal)) continue;
            PIMAGE_IMPORT_BY_NAME ibn = (PIMAGE_IMPORT_BY_NAME)(base + oft->u1.AddressOfData);
            const char* fn = (const char*)ibn->Name;
            void* replacement = NULL;
            void** save_orig = NULL;

            if (strcmp(fn, "CreateFileW") == 0) { replacement = (void*)hook_CreateFileW; save_orig = (void**)&orig_CreateFileW; }
            else if (strcmp(fn, "ReadFile") == 0) { replacement = (void*)hook_ReadFile; save_orig = (void**)&orig_ReadFile; }
            else if (strcmp(fn, "CloseHandle") == 0) { replacement = (void*)hook_CloseHandle; save_orig = (void**)&orig_CloseHandle; }
            else if (strcmp(fn, "GetFileAttributesExW") == 0) { replacement = (void*)hook_GetFileAttributesExW; save_orig = (void**)&orig_GetFileAttributesExW; }
            else if (strcmp(fn, "GetFileAttributesW") == 0) { replacement = (void*)hook_GetFileAttributesW; save_orig = (void**)&orig_GetFileAttributesW; }
            else if (strcmp(fn, "FindFirstFileExW") == 0) { replacement = (void*)hook_FindFirstFileExW; save_orig = (void**)&orig_FindFirstFileExW; }
            else if (strcmp(fn, "FindFirstFileW") == 0) { replacement = (void*)hook_FindFirstFileW; save_orig = (void**)&orig_FindFirstFileW; }
            else if (strcmp(fn, "LoadLibraryExW") == 0) { replacement = (void*)hook_LoadLibraryExW; save_orig = (void**)&orig_LoadLibraryExW; }
            else if (strcmp(fn, "LoadLibraryW") == 0) { replacement = (void*)hook_LoadLibraryW; save_orig = (void**)&orig_LoadLibraryW; }
            else if (strcmp(fn, "ExitProcess") == 0) { replacement = (void*)hook_ExitProcess; save_orig = (void**)&orig_ExitProcess; }

            if (replacement && save_orig) {
                DWORD old_prot = 0;
                if (VirtualProtect(&ft->u1.Function, sizeof(ULONG_PTR), PAGE_READWRITE, &old_prot)) {
                    if (!*save_orig) *save_orig = (void*)(uintptr_t)ft->u1.Function;
                    ft->u1.Function = (ULONG_PTR)replacement;
                    VirtualProtect(&ft->u1.Function, sizeof(ULONG_PTR), old_prot, &old_prot);
                }
            }
        }
    }
}

// ============================================================================
// UE4 PDB-Resolved Trampoline Hooks
// ============================================================================
static uint8_t* g_tramp_pool = NULL;
static size_t g_tramp_used = 0;

static void* install_trampoline(void* target, void* detour, size_t stolen_len) {
    if (!target || !detour || stolen_len < 14 || stolen_len > 32) return NULL;
    if (!g_tramp_pool) {
        g_tramp_pool = (uint8_t*)VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (!g_tramp_pool) return NULL;
    }
    uint8_t* tramp = g_tramp_pool + g_tramp_used;
    g_tramp_used += (stolen_len + 16 + 15) & ~15ULL;

    memcpy(tramp, target, stolen_len);
    // Append FF 25 00 00 00 00 <target + stolen_len>
    uint8_t* jback = tramp + stolen_len;
    jback[0] = 0xFF; jback[1] = 0x25;
    *(uint32_t*)(jback + 2) = 0;
    *(uint64_t*)(jback + 6) = (uint64_t)((uint8_t*)target + stolen_len);

    // Patch target with FF 25 00 00 00 00 <detour>
    DWORD old_prot = 0;
    if (!VirtualProtect(target, stolen_len, PAGE_EXECUTE_READWRITE, &old_prot)) return NULL;
    uint8_t* p = (uint8_t*)target;
    p[0] = 0xFF; p[1] = 0x25;
    *(uint32_t*)(p + 2) = 0;
    *(uint64_t*)(p + 6) = (uint64_t)detour;
    for (size_t i = 14; i < stolen_len; i++) p[i] = 0x90;
    VirtualProtect(target, stolen_len, old_prot, &old_prot);
    FlushInstructionCache(GetCurrentProcess(), target, stolen_len);
    return (void*)tramp;
}

// UE4 Hook Signatures
typedef int32_t (*PFN_PreInit)(void* self, const wchar_t* CmdLine);
typedef int32_t (*PFN_LoopInit)(void* self);
typedef void    (*PFN_GameEngineInit)(void* self, void* InEngineLoop);
typedef uint8_t (*PFN_LoadMap)(void* self, void* WorldContext, void* URL, void* Pending, void* Error);
typedef void*   (*PFN_LoadPackage)(void* InOuter, const wchar_t* InLongPackageName, uint32_t LoadFlags);
typedef void*   (*PFN_OpenRead)(void* self, const wchar_t* Filename);
typedef bool    (*PFN_UncompressMemory)(uint32_t Flags, void* UncompressedBuffer, int32_t UncompressedSize, const void* CompressedBuffer, int32_t CompressedSize, bool bIsSourcePadded);
typedef void    (*PFN_BulkDataLoad)(void* self, void** Dest);
typedef bool    (*PFN_TryLoadMips)(void* self, int32_t FirstMipToLoad, void** OutMipData);
typedef bool    (*PFN_PlayMovie)(void* self);
typedef void    (*PFN_WaitMovie)(void* self);
typedef uint8_t (*PFN_AsyncTick)(void* self, bool bUseTimeLimit, bool bUseFullTimeLimit, float* OutTimeLimit);
typedef void    (*PFN_RedirectorSerialize)(void* self, const wchar_t* Data, int32_t Verbosity, const void* Category);

static PFN_PreInit             orig_PreInit = NULL;
static PFN_LoopInit            orig_LoopInit = NULL;
static PFN_GameEngineInit      orig_GameEngineInit = NULL;
static PFN_LoadMap             orig_LoadMap = NULL;
static PFN_LoadPackage         orig_LoadPackage = NULL;
static PFN_OpenRead            orig_OpenRead = NULL;
static PFN_UncompressMemory    orig_UncompressMemory = NULL;
static PFN_BulkDataLoad        orig_BulkDataLoad = NULL;
static PFN_TryLoadMips         orig_TryLoadMips = NULL;
static PFN_PlayMovie           orig_PlayMovie = NULL;
static PFN_WaitMovie           orig_WaitMovie = NULL;
static PFN_AsyncTick           orig_AsyncTick = NULL;
static PFN_RedirectorSerialize orig_RedirectorSerialize = NULL;

static int32_t hook_PreInit(void* self, const wchar_t* CmdLine) {
    uint64_t t0 = qpc_now();
    log_event_kv("PreInitStart", now_ms(), 0.0, CmdLine, 0, 0);
    int32_t r = orig_PreInit(self, CmdLine);
    double ms = qpc_delta_ms(t0, qpc_now());
    log_event_kv("PreInitEnd", now_ms(), ms, L"FEngineLoop::PreInit", (uint64_t)r, 0);
    write_summary_json();
    return r;
}

static int32_t hook_LoopInit(void* self) {
    uint64_t t0 = qpc_now();
    log_event_kv("LoopInitStart", now_ms(), 0.0, L"FEngineLoop::Init", 0, 0);
    int32_t r = orig_LoopInit(self);
    double ms = qpc_delta_ms(t0, qpc_now());
    log_event_kv("LoopInitEnd", now_ms(), ms, L"FEngineLoop::Init", (uint64_t)r, 0);
    write_summary_json();
    return r;
}

static void hook_GameEngineInit(void* self, void* InEngineLoop) {
    uint64_t t0 = qpc_now();
    log_event_kv("GameEngineInitStart", now_ms(), 0.0, L"UGameEngine::Init", 0, 0);
    orig_GameEngineInit(self, InEngineLoop);
    double ms = qpc_delta_ms(t0, qpc_now());
    log_event_kv("GameEngineInitEnd", now_ms(), ms, L"UGameEngine::Init", 0, 0);
    write_summary_json();
}

static uint8_t hook_LoadMap(void* self, void* WorldContext, void* URL, void* Pending, void* Error) {
    uint64_t t0 = qpc_now();
    // FURL starts with Protocol (FString), Host (FString), Port (int32), Valid (int32), Map (FString) -> we log event cleanly without assuming FURL offset
    log_event_kv("LoadMapStart", now_ms(), 0.0, L"UEngine::LoadMap", 0, 0);
    uint8_t r = orig_LoadMap(self, WorldContext, URL, Pending, Error);
    double ms = qpc_delta_ms(t0, qpc_now());
    log_event_kv("LoadMapEnd", now_ms(), ms, L"UEngine::LoadMap", r, 0);
    write_summary_json();
    return r;
}

static void* hook_LoadPackage(void* InOuter, const wchar_t* InLongPackageName, uint32_t LoadFlags) {
    uint64_t t0 = qpc_now();
    void* pkg = orig_LoadPackage(InOuter, InLongPackageName, LoadFlags);
    uint64_t dt = qpc_now() - t0;
    InterlockedIncrement64(&g_stats.ue_loadpkg_calls);
    InterlockedAdd64(&g_stats.ue_loadpkg_us, qpc_to_us(dt));
    double ms = qpc_delta_ms(0, dt);
    if (ms >= 3.0) {
        log_event_kv("LoadPackage", now_ms(), ms, InLongPackageName, pkg ? 1 : 0, LoadFlags);
    }
    return pkg;
}

static void* hook_OpenRead(void* self, const wchar_t* Filename) {
    uint64_t t0 = qpc_now();
    void* fh = orig_OpenRead(self, Filename);
    uint64_t dt = qpc_now() - t0;
    LONG64 calls = InterlockedIncrement64(&g_stats.ue_openread_calls);
    InterlockedAdd64(&g_stats.ue_openread_us, qpc_to_us(dt));
    if (!fh) {
        LONG64 fails = InterlockedIncrement64(&g_stats.ue_openread_fail);
        if (fails <= 150) {
            log_event_kv("UE_OpenReadFail", now_ms(), qpc_delta_ms(0, dt), Filename, (uint64_t)calls, (uint64_t)fails);
        }
    }
    double ms = qpc_delta_ms(0, dt);
    if (ms >= 1.0) {
        log_event_kv("UE_OpenRead", now_ms(), ms, Filename, fh ? 1 : 0, 0);
    }
    return fh;
}

static bool hook_UncompressMemory(uint32_t Flags, void* UncompBuf, int32_t UncompSize, const void* CompBuf, int32_t CompSize, bool bIsSourcePadded) {
    uint64_t t0 = qpc_now();
    bool ok = orig_UncompressMemory(Flags, UncompBuf, UncompSize, CompBuf, CompSize, bIsSourcePadded);
    uint64_t dt = qpc_now() - t0;
    InterlockedIncrement64(&g_stats.ue_uncompress_calls);
    InterlockedAdd64(&g_stats.ue_uncompress_us, qpc_to_us(dt));
    if (CompSize > 0) InterlockedAdd64(&g_stats.ue_uncompress_src, (LONG64)CompSize);
    if (UncompSize > 0) InterlockedAdd64(&g_stats.ue_uncompress_dst, (LONG64)UncompSize);
    return ok;
}

static void hook_BulkDataLoad(void* self, void** Dest) {
    uint64_t t0 = qpc_now();
    orig_BulkDataLoad(self, Dest);
    uint64_t dt = qpc_now() - t0;
    InterlockedIncrement64(&g_stats.ue_bulkdata_calls);
    InterlockedAdd64(&g_stats.ue_bulkdata_us, qpc_to_us(dt));
    double ms = qpc_delta_ms(0, dt);
    if (ms >= 5.0) {
        log_event_kv("BulkDataLoad", now_ms(), ms, L"FUntypedBulkData", 0, 0);
    }
}

static bool hook_TryLoadMips(void* self, int32_t FirstMipToLoad, void** OutMipData) {
    uint64_t t0 = qpc_now();
    bool ok = orig_TryLoadMips(self, FirstMipToLoad, OutMipData);
    uint64_t dt = qpc_now() - t0;
    InterlockedIncrement64(&g_stats.ue_tryloadmips_calls);
    InterlockedAdd64(&g_stats.ue_tryloadmips_us, qpc_to_us(dt));
    return ok;
}

static bool hook_PlayMovie(void* self) {
    uint64_t t0 = qpc_now();
    bool ok = orig_PlayMovie(self);
    log_event_kv("PlayMovie", now_ms(), qpc_delta_ms(t0, qpc_now()), L"FDefaultGameMoviePlayer::PlayMovie", ok ? 1 : 0, 0);
    return ok;
}

static void hook_WaitMovie(void* self) {
    uint64_t t0 = qpc_now();
    orig_WaitMovie(self);
    double ms = qpc_delta_ms(t0, qpc_now());
    if (ms >= 1.0) {
        log_event_kv("WaitForMovie", now_ms(), ms, L"WaitForMovieToFinish", 0, 0);
    }
}

static uint8_t hook_AsyncTick(void* self, bool bUseTimeLimit, bool bUseFullTimeLimit, float* OutTimeLimit) {
    uint64_t t0 = qpc_now();
    uint8_t r = orig_AsyncTick(self, bUseTimeLimit, bUseFullTimeLimit, OutTimeLimit);
    uint64_t dt = qpc_now() - t0;
    InterlockedIncrement64(&g_stats.ue_async_tick_calls);
    InterlockedAdd64(&g_stats.ue_async_tick_us, qpc_to_us(dt));
    return r;
}

static void hook_RedirectorSerialize(void* self, const wchar_t* Data, int32_t Verbosity, const void* Category) {
    InterlockedIncrement64(&g_stats.ue_log_lines);
    log_ue_line(now_ms(), Verbosity, Data);
    orig_RedirectorSerialize(self, Data, Verbosity, Category);
}

// Background summary flusher thread
static DWORD WINAPI flusher_thread(LPVOID param) {
    (void)param;
    while (!g_shutting_down) {
        Sleep(2000);
        if (g_shutting_down) break;
        write_summary_json();
        if (g_events_file != INVALID_HANDLE_VALUE) FlushFileBuffers(g_events_file);
        if (g_uelog_file != INVALID_HANDLE_VALUE) FlushFileBuffers(g_uelog_file);
    }
    return 0;
}

static void parse_and_install_ue_hooks(const wchar_t* cfg_path) {
    HANDLE hf = CreateFileW(cfg_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return;
    char buf[8192] = {0};
    DWORD nread = 0;
    ReadFile(hf, buf, sizeof(buf) - 1, &nread, NULL);
    CloseHandle(hf);

    uint8_t* exe_base = (uint8_t*)GetModuleHandleW(NULL);
    char* ctx = NULL;
    char* line = strtok_s(buf, "\r\n", &ctx);
    while (line) {
        if (strncmp(line, "OUT_DIR=", 8) == 0) {
            MultiByteToWideChar(CP_UTF8, 0, line + 8, -1, g_out_dir, MAX_PATH);
        } else if (strncmp(line, "HOOK=", 5) == 0) {
            // HOOK=Name|0xRVA|stolen
            char* p1 = strchr(line + 5, '|');
            char* p2 = p1 ? strchr(p1 + 1, '|') : NULL;
            if (p1 && p2) {
                *p1 = 0; *p2 = 0;
                const char* name = line + 5;
                uint64_t rva = _strtoui64(p1 + 1, NULL, 16);
                size_t stolen = (size_t)atoi(p2 + 1);
                void* target = (void*)(exe_base + rva);

                if (strcmp(name, "PreInit") == 0) orig_PreInit = (PFN_PreInit)install_trampoline(target, hook_PreInit, stolen);
                else if (strcmp(name, "LoopInit") == 0) orig_LoopInit = (PFN_LoopInit)install_trampoline(target, hook_LoopInit, stolen);
                else if (strcmp(name, "GameEngineInit") == 0) orig_GameEngineInit = (PFN_GameEngineInit)install_trampoline(target, hook_GameEngineInit, stolen);
                else if (strcmp(name, "LoadMap") == 0) orig_LoadMap = (PFN_LoadMap)install_trampoline(target, hook_LoadMap, stolen);
                else if (strcmp(name, "LoadPackage") == 0) orig_LoadPackage = (PFN_LoadPackage)install_trampoline(target, hook_LoadPackage, stolen);
                else if (strcmp(name, "OpenRead") == 0) orig_OpenRead = (PFN_OpenRead)install_trampoline(target, hook_OpenRead, stolen);
                else if (strcmp(name, "UncompressMemory") == 0) orig_UncompressMemory = (PFN_UncompressMemory)install_trampoline(target, hook_UncompressMemory, stolen);
                else if (strcmp(name, "BulkDataLoad") == 0) orig_BulkDataLoad = (PFN_BulkDataLoad)install_trampoline(target, hook_BulkDataLoad, stolen);
                else if (strcmp(name, "TryLoadMips") == 0) orig_TryLoadMips = (PFN_TryLoadMips)install_trampoline(target, hook_TryLoadMips, stolen);
                else if (strcmp(name, "PlayMovie") == 0) orig_PlayMovie = (PFN_PlayMovie)install_trampoline(target, hook_PlayMovie, stolen);
                else if (strcmp(name, "WaitMovie") == 0) orig_WaitMovie = (PFN_WaitMovie)install_trampoline(target, hook_WaitMovie, stolen);
                else if (strcmp(name, "AsyncTick") == 0) orig_AsyncTick = (PFN_AsyncTick)install_trampoline(target, hook_AsyncTick, stolen);
                else if (strcmp(name, "RedirectorSerialize") == 0) orig_RedirectorSerialize = (PFN_RedirectorSerialize)install_trampoline(target, hook_RedirectorSerialize, stolen);
            }
        }
        line = strtok_s(NULL, "\r\n", &ctx);
    }
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    (void)lpvReserved;
    if (fdwReason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hinstDLL);
        QueryPerformanceFrequency(&g_qpc_freq);
        QueryPerformanceCounter(&g_qpc_start);

        wchar_t cfg_path[MAX_PATH] = {0};
        if (GetEnvironmentVariableW(L"ARK_PROF_CFG", cfg_path, MAX_PATH) > 0) {
            parse_and_install_ue_hooks(cfg_path);
        }
        if (g_out_dir[0]) {
            wchar_t ev_path[MAX_PATH], ue_path[MAX_PATH];
            _snwprintf_s(ev_path, MAX_PATH, _TRUNCATE, L"%s\\ark_trace.jsonl", g_out_dir);
            _snwprintf_s(ue_path, MAX_PATH, _TRUNCATE, L"%s\\ark_ue_log.txt", g_out_dir);
            g_events_file = CreateFileW(ev_path, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            g_uelog_file  = CreateFileW(ue_path, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        }
        patch_iat_module(GetModuleHandleW(NULL));
        log_event_kv("ProfilerAttached", 0.0, 0.0, L"ark_prof.dll", 0, 0);
        CreateThread(NULL, 0, flusher_thread, NULL, 0, NULL);
    } else if (fdwReason == DLL_PROCESS_DETACH) {
        InterlockedExchange(&g_shutting_down, 1);
        write_summary_json();
        if (g_events_file != INVALID_HANDLE_VALUE) { CloseHandle(g_events_file); g_events_file = INVALID_HANDLE_VALUE; }
        if (g_uelog_file != INVALID_HANDLE_VALUE) { CloseHandle(g_uelog_file); g_uelog_file = INVALID_HANDLE_VALUE; }
    }
    return TRUE;
}
