#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include "third_party/zstd-1.5.7/lib/zstd.h"

// ============================================================================
// ARK TurboSlim Native VFS + Zstd Block Cache + Fast Stat Index + Movie Skip
// ============================================================================

#define MAX_PAKS        32
#define PAK_IO_HANDLES  4        // concurrent read handles per mounted .arkpak
#define VHANDLE_CHUNK   4096
#define VHANDLE_CHUNKS  256      // up to 1,048,575 concurrent VFS handles
#define MAX_FINDERS     4096
#define DEFAULT_CACHE_SLOTS 512  // 512 * 256 KB = 128 MB decompressed cache
#define BLOCK_SIZE_STD  262144U
#define VHANDLE_TAG     0x7A000000ULL
#define VHANDLE_MASK    (~0xFFFFFULL)
#define VFIND_TAG       0x7B000000ULL
#define VFIND_MASK      (~0xFFFFULL)

#pragma pack(push, 1)
typedef struct {
    char     magic[4];
    uint32_t version;
    uint32_t block_size;
    uint32_t flags;
    uint64_t num_files;
    uint64_t num_blocks;
    uint64_t files_offset;
    uint64_t blocks_offset;
    uint64_t strings_offset;
    uint64_t strings_comp_size;
    uint64_t strings_raw_size;
} ArkPakHeader;

typedef struct {
    uint64_t comp_offset;
    uint32_t comp_size;
    uint32_t raw_size;
    uint32_t flags;
    uint32_t reserved;
} ArkPakBlock;

typedef struct {
    uint64_t path_hash;
    uint64_t raw_size;
    uint32_t path_off;
    uint32_t first_block;
    uint32_t off_in_block;
    uint32_t reserved;
} ArkPakFileRec;
#pragma pack(pop)

typedef struct {
    HANDLE           io_handles[PAK_IO_HANDLES];
    SRWLOCK          io_locks[PAK_IO_HANDLES];
    uint32_t         num_io_handles;
    volatile LONG    pf_last_blk;
    volatile LONG    pf_seq_run;
    uint32_t         block_size;
    uint64_t         num_files;
    uint64_t         num_blocks;
    ArkPakBlock*     blocks;
    char*            strings;
    wchar_t          pak_path[MAX_PATH];
} MountedPak;

typedef struct {
    uint64_t hash;
    uint64_t raw_size;
    uint32_t pak_id;
    uint32_t first_block;
    uint32_t off_in_block;
    const char* rel_path; // points into MountedPak.strings
} VfsFile;

typedef struct {
    uint32_t* ht;       // stores file_idx + 1 (0 = empty)
    size_t    ht_mask;
    VfsFile*  files;
    size_t    count;
    size_t    cap;
} VfsFileTable;

typedef struct {
    uint64_t* hashes;   // open addressing non-zero FNV1a hashes
    char**    names;
    size_t    mask;
    size_t    count;
} StringHashSet;

typedef struct {
    volatile LONG active;
    uint32_t      file_idx;
    uint32_t      next_free;
    uint64_t      pos;
    SRWLOCK       lock;
} VHandle;

typedef struct {
    bool     active;
    HANDLE   real_find;
    bool     real_done;
    // Lowercase UTF-8 names already emitted by real_find for full deduplication
    char**   real_seen;
    size_t   real_seen_cnt;
    size_t   real_seen_cap;
    // Virtual match list
    wchar_t** v_names;
    char**    v_names_u8;
    bool*     v_is_dir;
    uint64_t* v_sizes;
    size_t    v_count;
    size_t    v_cursor;
} VFindHandle;

// O(1) Hash-Indexed CLOCK Block Cache + Per-Thread Zstd Decompression State
typedef struct {
    uint64_t      key;       // (pak_id << 32) | block_idx, UINT64_MAX = empty
    uint32_t      raw_size;
    volatile LONG ref_bit;   // CLOCK second-chance bit (0 or 1)
    uint8_t*      data;
} CacheSlot;

typedef struct {
    ZSTD_DCtx* dctx;
    uint8_t*   comp_buf;
    size_t     comp_cap;
    uint8_t*   raw_buf;
    size_t     raw_cap;
    uint32_t   io_lane;
} ThreadDecompState;

// Globals
static MountedPak    g_paks[MAX_PAKS];
static uint32_t      g_num_paks = 0;
static VfsFileTable  g_vfs = {0};
static uint32_t*     g_sorted_file_idx = NULL; // deduplicated & sorted lexicographically by rel_path
static size_t        g_sorted_file_count = 0;
static StringHashSet g_dirs = {0};
static StringHashSet g_phys_files = {0};
static SRWLOCK       g_phys_lock = SRWLOCK_INIT;

static VHandle*      g_vhandle_chunks[VHANDLE_CHUNKS] = {0};
static volatile LONG g_vhandle_num_chunks = 0;
static uint32_t      g_vhandle_free_head = UINT32_MAX;
static uint32_t      g_vhandle_next_fresh = 0;
static uint32_t      g_vhandle_active_cnt = 0;
static uint32_t      g_vhandle_peak = 0;
static SRWLOCK       g_vhandle_lock = SRWLOCK_INIT;
static VFindHandle   g_vfinds[MAX_FINDERS];
static SRWLOCK       g_vfind_lock = SRWLOCK_INIT;

static CacheSlot*    g_cache = NULL;
static uint32_t*     g_cache_ht = NULL;      // open-addressing hash table: stores slot_idx + 1 (0 = empty)
static size_t        g_cache_ht_mask = 0;
static size_t        g_cache_clock_hand = 0;
static size_t        g_cache_mb = 256;
static size_t        g_cache_slots = DEFAULT_CACHE_SLOTS;
static uint32_t      g_cache_block_size = BLOCK_SIZE_STD;
static SRWLOCK       g_cache_lock = SRWLOCK_INIT;
static DWORD         g_tls_decomp = TLS_OUT_OF_INDEXES;
static volatile LONG g_io_lane_counter = 0;

static wchar_t       g_ark_root_w[MAX_PATH] = {0};
static char          g_ark_root_norm[MAX_PATH] = {0};
static size_t        g_ark_root_norm_len = 0;
static wchar_t       g_cwd_w[MAX_PATH] = {0};
static wchar_t       g_log_path[MAX_PATH] = {0};
static wchar_t       g_access_log_path[MAX_PATH] = {0};
static bool          g_vfs_strict = true;
static bool          g_debug_log = false;
static bool          g_prefetch_enabled = true;
static bool          g_hook_sig_mismatch = false;
static uint32_t      g_cfg_exe_ts = 0;
static uint32_t      g_cfg_exe_soi = 0;
static uint32_t      g_cur_exe_ts = 0;
static uint32_t      g_cur_exe_soi = 0;

// VFS Real Access Tracker (1-based chronological first-open seq + bytes read per VfsFile)
static volatile LONG*   g_file_open_seq = NULL;
static volatile LONG64* g_file_bytes_read = NULL;
static volatile LONG    g_open_seq_counter = 0;
static LONG             g_last_dumped_seq = 0;
static SRWLOCK          g_access_dump_lock = SRWLOCK_INIT;

// Background Multi-Thread Prefetcher (Two-Cursor Guided by vfs_accessed.txt + Intra-File / Pak-Level Fallback)
#define PREFETCH_Q_CAP         512
#define PREFETCH_WORKERS       2
#define PRED_OPEN_LOOKAHEAD    32
#define PRED_READ_LOOKAHEAD    24
#define PRED_MAX_BURST_BLKS    96

typedef struct {
    uint32_t pak_id;
    uint32_t blk_idx;
} PrefetchItem;

typedef struct {
    uint32_t file_idx;
    uint16_t hdr_blocks;   // Pass-1 CreateFileW: header block(s) only (1-2)
    uint16_t body_blocks;  // Pass-2 Preload ReadFile: body blocks proportional to bytes_read (1-8)
} PredSeqEntry;

static PrefetchItem  g_prefetch_q[PREFETCH_Q_CAP];
static uint32_t      g_prefetch_head = 0;
static uint32_t      g_prefetch_tail = 0;
static SRWLOCK       g_prefetch_lock = SRWLOCK_INIT;
static HANDLE        g_prefetch_sem = NULL;
static volatile LONG g_prefetch_started = 0;
static volatile LONG g_prefetch_stop = 0;

static PredSeqEntry* g_pred_seq = NULL;
static uint32_t      g_pred_seq_count = 0;
static int32_t*      g_file_to_pred = NULL;
static uint32_t      g_pred_open_cursor = 0;
static uint32_t      g_pred_read_cursor = 0;

// Stats
static LARGE_INTEGER g_qpc_freq, g_qpc_start;
static volatile LONG64 g_stat_attr_vfs_hit = 0;
static volatile LONG64 g_stat_attr_fast_miss = 0;
static volatile LONG64 g_stat_vopen = 0;
static volatile LONG64 g_stat_vread_bytes = 0;
static volatile LONG64 g_stat_cache_hit = 0;
static volatile LONG64 g_stat_cache_miss = 0;
static volatile LONG64 g_stat_prefetch_done = 0;
static volatile LONG64 g_stat_zstd_bytes_in = 0;
static volatile LONG64 g_stat_zstd_bytes_out = 0;
static volatile LONG64 g_stat_gobj_ops = 0;
static volatile LONG64 g_stat_gobj_max = 0;

// Opt-in millisecond CPU/IO micro-profiler (enabled only via PROF_CPU=1 in ark_turbo.cfg)
enum ProfSlot {
    PROF_LOADPKG = 0,
    PROF_ASYNC_TICK,
    PROF_ENDLOAD,
    PROF_CREATEEXPORT,
    PROF_PRELOAD,
    PROF_POSTLOAD,
    PROF_LOADFROMFILE,
    PROF_FLUSHSTREAM,
    PROF_ADDTOWORLD,
    PROF_INITACTORS,
    PROF_INITGAME,
    PROF_GC,
    PROF_INITBODY,
    PROF_INITRHI,
    PROF_VFS_READ,
    PROF_VFS_DISK,
    PROF_VFS_ZSTD,
    PROF_COUNT
};
static const char* g_prof_names[PROF_COUNT] = {
    "LoadPackage", "AsyncTick", "EndLoad", "CreateExport", "Preload",
    "PostLoad", "LoadFromFile", "FlushStream", "AddToWorld", "InitActors",
    "InitGame", "GC", "PhysX_InitBody", "Shader_InitRHI",
    "VFS_ReadFile", "VFS_DiskIO", "VFS_Zstd"
};
static bool            g_prof_cpu = false;
static bool            g_sample_cpu = false;
static wchar_t         g_sample_path[MAX_PATH] = {0};
static HINSTANCE       g_dll_hinst = NULL;

#define MAX_CPU_SAMPLES 131072
typedef struct {
    char     magic[8];
    uint32_t exe_ts;
    uint32_t exe_soi;
    uint32_t dll_soi;
    uint32_t count;
    uint64_t reserved;
} CpuSampleHdr;

typedef struct {
    uint32_t ms_since_start;
    uint16_t loadmap_seq;
    uint16_t flags;       // bit0=in_loadmap, bit1=vfs_recent, bit2=rip_in_dll, bit3=rip_external
    uint32_t rip_rva;
    uint32_t callers[5];  // up to 5 ShooterGame.exe .text RVAs scanned from top 1KB of stack
} CpuSampleRec;

static CpuSampleRec*   g_samples = NULL;
static volatile LONG   g_sample_count = 0;
static volatile LONG   g_sample_stop = 0;
static volatile LONG   g_sample_dumped = 0;
static HANDLE          g_sample_target_thread = NULL;
static HANDLE          g_sample_thread = NULL;
static uintptr_t       g_exe_base_addr = 0;
static uintptr_t       g_exe_end_addr = 0;
static uintptr_t       g_exe_text_start = 0;
static uintptr_t       g_exe_text_end = 0;
static uintptr_t       g_dll_base_addr = 0;
static uintptr_t       g_dll_end_addr = 0;
static uint32_t        g_dll_soi = 0;
static volatile LONG64 g_prof_calls[PROF_COUNT] = {0};
static volatile LONG64 g_prof_ticks[PROF_COUNT] = {0};
static LONG64          g_prof_prev_calls[PROF_COUNT] = {0};
static LONG64          g_prof_prev_ticks[PROF_COUNT] = {0};
static DWORD           g_tls_prof = TLS_OUT_OF_INDEXES;

static inline uint64_t qpc_now(void) {
    LARGE_INTEGER li;
    QueryPerformanceCounter(&li);
    return (uint64_t)li.QuadPart;
}

static uint16_t* get_tls_prof_depth(void) {
    if (g_tls_prof == TLS_OUT_OF_INDEXES) return NULL;
    uint16_t* d = (uint16_t*)TlsGetValue(g_tls_prof);
    if (!d) {
        d = (uint16_t*)calloc(PROF_COUNT, sizeof(uint16_t));
        if (d) TlsSetValue(g_tls_prof, d);
    }
    return d;
}

static void free_tls_prof_depth(void) {
    if (g_tls_prof == TLS_OUT_OF_INDEXES) return;
    uint16_t* d = (uint16_t*)TlsGetValue(g_tls_prof);
    if (d) { free(d); TlsSetValue(g_tls_prof, NULL); }
}

static void write_log(const char* fmt, ...);

static void log_prof_window(const char* tag) {
    if (!g_prof_cpu) return;
    double freq_ms = (double)g_qpc_freq.QuadPart / 1000.0;
    write_log("[PROF_WINDOW %s]\n", tag);
    for (int i = 0; i < PROF_COUNT; i++) {
        LONG64 c = InterlockedCompareExchange64(&g_prof_calls[i], 0, 0);
        LONG64 t = InterlockedCompareExchange64(&g_prof_ticks[i], 0, 0);
        LONG64 dc = c - g_prof_prev_calls[i];
        LONG64 dt = t - g_prof_prev_ticks[i];
        g_prof_prev_calls[i] = c;
        g_prof_prev_ticks[i] = t;
        if (dc > 0 || dt > 0) {
            write_log("  %-16s : %8.1f ms (%lld calls)\n", g_prof_names[i], (double)dt / freq_ms, dc);
        }
    }
}

static void write_log(const char* fmt, ...) {
    if (!g_log_path[0]) return;
    HANDLE hf = CreateFileW(g_log_path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return;
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = _vsnprintf_s(buf, sizeof(buf), _TRUNCATE, fmt, ap);
    va_end(ap);
    if (n > 0) {
        DWORD w = 0;
        WriteFile(hf, buf, (DWORD)n, &w, NULL);
    }
    CloseHandle(hf);
}

static uint64_t fnv1a_64(const char* s) {
    uint64_t h = 0xCBF29CE484222325ULL;
    while (*s) {
        h ^= (uint8_t)(*s++);
        h *= 0x100000001B3ULL;
    }
    return h ? h : 1;
}

static void strset_init(StringHashSet* set, size_t pow2_cap) {
    set->hashes = (uint64_t*)calloc(pow2_cap, sizeof(uint64_t));
    set->names  = (char**)calloc(pow2_cap, sizeof(char*));
    set->mask   = pow2_cap - 1;
    set->count  = 0;
}

static void strset_add(StringHashSet* set, const char* s) {
    if (!set->hashes) return;
    if ((set->count + 1) * 2 >= set->mask + 1) {
        size_t new_cap = (set->mask + 1) * 2;
        uint64_t* nh = (uint64_t*)calloc(new_cap, sizeof(uint64_t));
        char** nn = (char**)calloc(new_cap, sizeof(char*));
        if (!nh || !nn) { free(nh); free(nn); return; }
        size_t nmask = new_cap - 1;
        for (size_t i = 0; i <= set->mask; i++) {
            if (set->hashes[i]) {
                size_t p = (size_t)set->hashes[i] & nmask;
                while (nh[p]) p = (p + 1) & nmask;
                nh[p] = set->hashes[i];
                nn[p] = set->names[i];
            }
        }
        free(set->hashes);
        free(set->names);
        set->hashes = nh;
        set->names = nn;
        set->mask = nmask;
    }
    uint64_t h = fnv1a_64(s);
    size_t idx = (size_t)h & set->mask;
    while (set->hashes[idx]) {
        if (set->hashes[idx] == h && strcmp(set->names[idx], s) == 0) return;
        idx = (idx + 1) & set->mask;
    }
    set->hashes[idx] = h;
    set->names[idx] = _strdup(s);
    set->count++;
}

static bool strset_has(const StringHashSet* set, const char* s, uint64_t h) {
    if (!set->hashes) return false;
    size_t idx = (size_t)h & set->mask;
    while (set->hashes[idx]) {
        if (set->hashes[idx] == h && strcmp(set->names[idx], s) == 0) return true;
        idx = (idx + 1) & set->mask;
    }
    return false;
}

// Normalize a Win32 path (relative or absolute, with \, /, .., \\?\) into lowercase
// ARK-relative forward-slash UTF-8 path (e.g. "shootergame/content/...")
static bool normalize_to_ark_rel(const wchar_t* in, char* out_rel, size_t out_cap) {
    if (!in || (uintptr_t)in < 0x10000 || !in[0]) return false;

    const wchar_t* p = in;
    if (p[0] == L'\\' && p[1] == L'\\' && p[2] == L'?' && p[3] == L'\\') p += 4;

    wchar_t full[512];
    size_t flen = 0;

    bool is_abs = ((p[0] >= L'A' && p[0] <= L'Z') || (p[0] >= L'a' && p[0] <= L'z')) && p[1] == L':';
    if (!is_abs && !(p[0] == L'\\' && p[1] == L'\\')) {
        // Prepend CWD
        size_t clen = wcslen(g_cwd_w);
        if (clen + 2 + wcslen(p) >= 510) return false;
        memcpy(full, g_cwd_w, clen * sizeof(wchar_t));
        flen = clen;
        if (flen > 0 && full[flen - 1] != L'\\' && full[flen - 1] != L'/') full[flen++] = L'/';
        wcscpy_s(full + flen, 512 - flen, p);
        flen = wcslen(full);
    } else {
        if (wcslen(p) >= 510) return false;
        wcscpy_s(full, 512, p);
        flen = wcslen(full);
    }

    // Convert to UTF-8 and resolve '.' / '..' segments
    char utf8[768];
    int n = WideCharToMultiByte(CP_UTF8, 0, full, (int)flen, utf8, sizeof(utf8) - 1, NULL, NULL);
    if (n <= 0) return false;
    utf8[n] = 0;

    // Lowercase ASCII and unify '/'
    for (int i = 0; i < n; i++) {
        if (utf8[i] == '\\') utf8[i] = '/';
        else if (utf8[i] >= 'A' && utf8[i] <= 'Z') utf8[i] += 32;
    }

    // Collapse segments in place
    char clean[768];
    const char* segs[64];
    int seg_lens[64];
    int nsegs = 0;
    int i = 0;
    // Preserve drive prefix "d:"
    int cpos = 0;
    if (n >= 2 && utf8[1] == ':') {
        clean[cpos++] = utf8[0];
        clean[cpos++] = ':';
        i = 2;
    }
    while (i < n) {
        while (i < n && utf8[i] == '/') i++;
        if (i >= n) break;
        int start = i;
        while (i < n && utf8[i] != '/') i++;
        int slen = i - start;
        if (slen == 1 && utf8[start] == '.') {
            continue;
        } else if (slen == 2 && utf8[start] == '.' && utf8[start + 1] == '.') {
            if (nsegs > 0) nsegs--;
        } else if (nsegs < 64) {
            segs[nsegs] = utf8 + start;
            seg_lens[nsegs] = slen;
            nsegs++;
        }
    }
    for (int s = 0; s < nsegs; s++) {
        if (cpos + 1 + seg_lens[s] + 1 >= (int)sizeof(clean)) return false;
        clean[cpos++] = '/';
        memcpy(clean + cpos, segs[s], (size_t)seg_lens[s]);
        cpos += seg_lens[s];
    }
    clean[cpos] = 0;

    if (g_ark_root_norm_len == 0) return false;
    if (_strnicmp(clean, g_ark_root_norm, g_ark_root_norm_len) != 0) return false;
    char boundary = clean[g_ark_root_norm_len];
    if (boundary != '/' && boundary != '\0') return false;

    const char* rel = clean + g_ark_root_norm_len;
    while (*rel == '/') rel++;
    if (!*rel) return false;
    strncpy_s(out_rel, out_cap, rel, _TRUNCATE);
    return true;
}

static bool is_intercepted_vfs_tree(const char* rel) {
    return (strncmp(rel, "shootergame/content/", 20) == 0 ||
            strncmp(rel, "shootergame/seekfreecontent/", 28) == 0 ||
            strncmp(rel, "engine/content/", 15) == 0);
}

static int32_t vfs_find_file(const char* rel, uint64_t hash) {
    if (!g_vfs.ht) return -1;
    size_t idx = (size_t)hash & g_vfs.ht_mask;
    while (g_vfs.ht[idx]) {
        uint32_t fidx = g_vfs.ht[idx] - 1;
        if (g_vfs.files[fidx].hash == hash && strcmp(g_vfs.files[fidx].rel_path, rel) == 0) {
            return (int32_t)fidx;
        }
        idx = (idx + 1) & g_vfs.ht_mask;
    }
    return -1;
}

static int cmp_file_idx_by_path(const void* a, const void* b) {
    uint32_t ia = *(const uint32_t*)a;
    uint32_t ib = *(const uint32_t*)b;
    return strcmp(g_vfs.files[ia].rel_path, g_vfs.files[ib].rel_path);
}

static bool phys_has_file(const char* rel, uint64_t h) {
    AcquireSRWLockShared(&g_phys_lock);
    bool has = strset_has(&g_phys_files, rel, h);
    ReleaseSRWLockShared(&g_phys_lock);
    return has;
}

static void phys_add_file(const char* rel) {
    AcquireSRWLockExclusive(&g_phys_lock);
    strset_add(&g_phys_files, rel);
    ReleaseSRWLockExclusive(&g_phys_lock);
}

static bool read_exact_at(HANDLE hf, uint64_t offset, void* dst, uint64_t len) {
    LARGE_INTEGER li;
    li.QuadPart = (LONGLONG)offset;
    if (!SetFilePointerEx(hf, li, NULL, FILE_BEGIN)) return false;
    uint8_t* p = (uint8_t*)dst;
    uint64_t rem = len;
    while (rem > 0) {
        DWORD chunk = rem > 0x40000000ULL ? 0x40000000U : (DWORD)rem;
        DWORD nr = 0;
        if (!ReadFile(hf, p, chunk, &nr, NULL) || nr == 0) return false;
        p += nr;
        rem -= nr;
    }
    return true;
}

static void mount_all_paks_and_build_index(void) {
    if (g_num_paks == 0) return;

    g_cache_block_size = BLOCK_SIZE_STD;

    for (uint32_t p = 0; p < g_num_paks; p++) {
        MountedPak* mp = &g_paks[p];
        mp->num_io_handles = 0;
        mp->pf_last_blk = -1;
        mp->pf_seq_run = 0;
        for (uint32_t h = 0; h < PAK_IO_HANDLES; h++) {
            mp->io_handles[h] = INVALID_HANDLE_VALUE;
            InitializeSRWLock(&mp->io_locks[h]);
        }
        // Use FILE_ATTRIBUTE_NORMAL (not RANDOM_ACCESS) so Windows kernel sequential read-ahead accelerates Hot-First blocks!
        HANDLE h0 = CreateFileW(mp->pak_path, GENERIC_READ, FILE_SHARE_READ, NULL,
                                OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h0 == INVALID_HANDLE_VALUE) {
            write_log("[ERR] Failed to open pak %S (err=%lu)\n", mp->pak_path, GetLastError());
            continue;
        }
        ArkPakHeader hdr = {0};
        DWORD nr = 0;
        if (!ReadFile(h0, &hdr, sizeof(hdr), &nr, NULL) || nr != sizeof(hdr) ||
            memcmp(hdr.magic, "ARKP", 4) != 0 || hdr.version != 1 || hdr.block_size == 0) {
            write_log("[ERR] Invalid pak header %S\n", mp->pak_path);
            CloseHandle(h0);
            continue;
        }
        mp->block_size = hdr.block_size;
        mp->num_files  = hdr.num_files;
        mp->num_blocks = hdr.num_blocks;
        if (hdr.block_size > g_cache_block_size) g_cache_block_size = hdr.block_size;

        size_t frecs_bytes = (size_t)hdr.num_files * sizeof(ArkPakFileRec);
        size_t blocks_bytes = (size_t)hdr.num_blocks * sizeof(ArkPakBlock);
        ArkPakFileRec* frecs = frecs_bytes ? (ArkPakFileRec*)malloc(frecs_bytes) : NULL;
        mp->blocks = blocks_bytes ? (ArkPakBlock*)malloc(blocks_bytes) : NULL;
        uint8_t* str_comp = hdr.strings_comp_size ? (uint8_t*)malloc((size_t)hdr.strings_comp_size) : NULL;
        mp->strings = (char*)malloc((size_t)hdr.strings_raw_size + 1);

        if ((frecs_bytes && !frecs) || (blocks_bytes && !mp->blocks) ||
            (hdr.strings_comp_size && !str_comp) || !mp->strings) {
            write_log("[ERR] Out of memory mounting pak %S\n", mp->pak_path);
            free(frecs); free(mp->blocks); free(str_comp); free(mp->strings);
            mp->blocks = NULL; mp->strings = NULL;
            CloseHandle(h0);
            continue;
        }

        bool io_ok = true;
        if (frecs_bytes && !read_exact_at(h0, hdr.files_offset, frecs, frecs_bytes)) io_ok = false;
        if (io_ok && blocks_bytes && !read_exact_at(h0, hdr.blocks_offset, mp->blocks, blocks_bytes)) io_ok = false;
        if (io_ok && hdr.strings_comp_size && !read_exact_at(h0, hdr.strings_offset, str_comp, hdr.strings_comp_size)) io_ok = false;
        if (!io_ok) {
            write_log("[ERR] Truncated/unreadable index in pak %S\n", mp->pak_path);
            free(frecs); free(mp->blocks); free(str_comp); free(mp->strings);
            mp->blocks = NULL; mp->strings = NULL;
            CloseHandle(h0);
            continue;
        }

        if (hdr.strings_raw_size > 0) {
            size_t dres = ZSTD_decompress(mp->strings, (size_t)hdr.strings_raw_size, str_comp, (size_t)hdr.strings_comp_size);
            free(str_comp);
            if (ZSTD_isError(dres) || dres != (size_t)hdr.strings_raw_size) {
                write_log("[ERR] ZSTD strings decompress failed in %S\n", mp->pak_path);
                free(frecs); free(mp->blocks); free(mp->strings);
                mp->blocks = NULL; mp->strings = NULL;
                CloseHandle(h0);
                continue;
            }
        } else {
            free(str_comp);
        }
        mp->strings[hdr.strings_raw_size] = 0;

        // Grow g_vfs.files
        size_t need = g_vfs.count + (size_t)hdr.num_files;
        if (need > g_vfs.cap) {
            size_t new_cap = g_vfs.cap ? g_vfs.cap : 65536;
            while (new_cap < need) new_cap *= 2;
            VfsFile* nf = (VfsFile*)realloc(g_vfs.files, new_cap * sizeof(VfsFile));
            if (!nf) {
                write_log("[ERR] Out of memory growing VFS table for %S\n", mp->pak_path);
                free(frecs); free(mp->blocks); free(mp->strings);
                mp->blocks = NULL; mp->strings = NULL;
                CloseHandle(h0);
                continue;
            }
            g_vfs.files = nf;
            g_vfs.cap = new_cap;
        }

        // Open PAK_IO_HANDLES parallel handles with FILE_ATTRIBUTE_NORMAL (enables Windows kernel read-ahead;
        // 2.3x-2.9x faster on multi-threaded cold SSD than MapViewOfFile page faults or FILE_FLAG_RANDOM_ACCESS!)
        mp->io_handles[0] = h0;
        mp->num_io_handles = 1;
        for (uint32_t h = 1; h < PAK_IO_HANDLES; h++) {
            HANDLE hx = CreateFileW(mp->pak_path, GENERIC_READ, FILE_SHARE_READ, NULL,
                                    OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hx != INVALID_HANDLE_VALUE) {
                mp->io_handles[mp->num_io_handles++] = hx;
            }
        }

        for (uint64_t i = 0; i < hdr.num_files; i++) {
            if (frecs[i].path_off >= hdr.strings_raw_size) continue;
            const char* rpath = mp->strings + frecs[i].path_off;
            VfsFile* vf = &g_vfs.files[g_vfs.count++];
            vf->hash = fnv1a_64(rpath);
            vf->raw_size = frecs[i].raw_size;
            vf->pak_id = p;
            vf->first_block = frecs[i].first_block;
            vf->off_in_block = frecs[i].off_in_block;
            vf->rel_path = rpath;
        }
        write_log("[PAK] Mounted %S: %llu files, %llu blocks (blk=%u, io_lanes=%u, readahead=ON)\n",
                  mp->pak_path, hdr.num_files, hdr.num_blocks, hdr.block_size, mp->num_io_handles);
        free(frecs);
    }

    // Build hash table (last-mounted pak wins on path collision) + directory set + deduplicated sorted index
    if (g_vfs.count > 0) {
        size_t ht_cap = 1024;
        while (ht_cap < g_vfs.count * 2) ht_cap *= 2;
        g_vfs.ht = (uint32_t*)calloc(ht_cap, sizeof(uint32_t));
        g_vfs.ht_mask = ht_cap - 1;

        strset_init(&g_dirs, 262144);
        size_t overrides = 0;

        for (size_t i = 0; i < g_vfs.count; i++) {
            size_t slot = (size_t)g_vfs.files[i].hash & g_vfs.ht_mask;
            while (g_vfs.ht[slot]) {
                uint32_t prev = g_vfs.ht[slot] - 1;
                if (g_vfs.files[prev].hash == g_vfs.files[i].hash &&
                    strcmp(g_vfs.files[prev].rel_path, g_vfs.files[i].rel_path) == 0) {
                    overrides++;
                    break; // overwrite with later-mounted pak
                }
                slot = (slot + 1) & g_vfs.ht_mask;
            }
            g_vfs.ht[slot] = (uint32_t)(i + 1);

            // Register all ancestor directories
            char dir_buf[512];
            strncpy_s(dir_buf, sizeof(dir_buf), g_vfs.files[i].rel_path, _TRUNCATE);
            for (char* q = dir_buf; *q; q++) {
                if (*q == '/') {
                    *q = 0;
                    strset_add(&g_dirs, dir_buf);
                    *q = '/';
                }
            }
        }

        g_sorted_file_idx = (uint32_t*)malloc(g_vfs.count * sizeof(uint32_t));
        g_sorted_file_count = 0;
        if (g_sorted_file_idx) {
            for (size_t s = 0; s <= g_vfs.ht_mask; s++) {
                if (g_vfs.ht[s]) {
                    g_sorted_file_idx[g_sorted_file_count++] = g_vfs.ht[s] - 1;
                }
            }
            qsort(g_sorted_file_idx, g_sorted_file_count, sizeof(uint32_t), cmp_file_idx_by_path);
        }
        if (overrides > 0) {
            write_log("[VFS] Layer overrides applied (last-pak-wins): %zu files\n", overrides);
        }
        g_file_open_seq = (volatile LONG*)calloc(g_vfs.count, sizeof(LONG));
        g_file_bytes_read = (volatile LONG64*)calloc(g_vfs.count, sizeof(LONG64));
    }

    // Allocate O(1) hash-indexed CLOCK cache sized for the largest block_size across mounted paks
    g_cache_slots = (g_cache_mb * 1024ULL * 1024ULL) / (size_t)g_cache_block_size;
    if (g_cache_slots < 16) g_cache_slots = 16;
    g_cache = (CacheSlot*)calloc(g_cache_slots, sizeof(CacheSlot));
    for (size_t i = 0; i < g_cache_slots; i++) {
        g_cache[i].key = UINT64_MAX;
        g_cache[i].data = (uint8_t*)malloc(g_cache_block_size);
    }
    size_t cht_cap = 64;
    while (cht_cap < g_cache_slots * 4) cht_cap *= 2;
    g_cache_ht = (uint32_t*)calloc(cht_cap, sizeof(uint32_t));
    g_cache_ht_mask = cht_cap - 1;
    g_cache_clock_hand = 0;

    write_log("[VFS] Total mounted files: %zu (unique=%zu) | Dirs: %zu | Cache: %zu MB (%zu slots x %u KB, O(1) CLOCK)\n",
              g_vfs.count, g_sorted_file_count, g_dirs.count,
              (g_cache_slots * (size_t)g_cache_block_size) / (1024 * 1024),
              g_cache_slots, g_cache_block_size / 1024);
}

// Fast startup scan of remaining physical files under Content/ and SeekFreeContent/
// so VFS_STRICT still sees any loose override files while rejecting missing paths in 50ns!
static void scan_physical_dir_recursive(const wchar_t* dir_w, const char* rel_prefix) {
    wchar_t pat[MAX_PATH];
    _snwprintf_s(pat, MAX_PATH, _TRUNCATE, L"%s\\*", dir_w);
    WIN32_FIND_DATAW fd;
    HANDLE hf = FindFirstFileExW(pat, FindExInfoBasic, &fd, FindExSearchNameMatch, NULL, FIND_FIRST_EX_LARGE_FETCH);
    if (hf == INVALID_HANDLE_VALUE) return;
    do {
        if (fd.cFileName[0] == L'.' && (fd.cFileName[1] == 0 || (fd.cFileName[1] == L'.' && fd.cFileName[2] == 0)))
            continue;
        char name_u8[260];
        int n = WideCharToMultiByte(CP_UTF8, 0, fd.cFileName, -1, name_u8, sizeof(name_u8), NULL, NULL);
        if (n <= 1) continue;
        for (int i = 0; name_u8[i]; i++) {
            if (name_u8[i] >= 'A' && name_u8[i] <= 'Z') name_u8[i] += 32;
        }
        char sub_rel[512];
        _snprintf_s(sub_rel, sizeof(sub_rel), _TRUNCATE, "%s/%s", rel_prefix, name_u8);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            strset_add(&g_dirs, sub_rel);
            wchar_t sub_w[MAX_PATH];
            _snwprintf_s(sub_w, MAX_PATH, _TRUNCATE, L"%s\\%s", dir_w, fd.cFileName);
            scan_physical_dir_recursive(sub_w, sub_rel);
        } else {
            strset_add(&g_phys_files, sub_rel);
        }
    } while (FindNextFileW(hf, &fd));
    FindClose(hf);
}

static void init_physical_snapshot(void) {
    strset_init(&g_phys_files, 131072);
    const char* sub_rels[3] = {
        "shootergame/content",
        "shootergame/seekfreecontent",
        "engine/content"
    };
    const wchar_t* sub_ws[3] = {
        L"ShooterGame\\Content",
        L"ShooterGame\\SeekFreeContent",
        L"Engine\\Content"
    };
    for (int i = 0; i < 3; i++) {
        wchar_t full[MAX_PATH];
        _snwprintf_s(full, MAX_PATH, _TRUNCATE, L"%s\\%s", g_ark_root_w, sub_ws[i]);
        if (GetFileAttributesW(full) != INVALID_FILE_ATTRIBUTES) {
            strset_add(&g_dirs, sub_rels[i]);
            scan_physical_dir_recursive(full, sub_rels[i]);
        }
    }
    write_log("[VFS] Physical remaining files snapshot: %zu\n", g_phys_files.count);
}

static inline uint64_t cache_hash64(uint64_t x) {
    x ^= x >> 33;
    x *= 0xff51afd7ed558ccdULL;
    x ^= x >> 33;
    x *= 0xc4ceb9fe1a85ec53ULL;
    x ^= x >> 33;
    return x;
}

static inline int32_t cache_ht_find_slot(uint64_t key) {
    if (!g_cache_ht) return -1;
    size_t mask = g_cache_ht_mask;
    size_t i = (size_t)cache_hash64(key) & mask;
    while (g_cache_ht[i]) {
        uint32_t s = g_cache_ht[i] - 1;
        if (g_cache[s].key == key) return (int32_t)s;
        i = (i + 1) & mask;
    }
    return -1;
}

static void cache_ht_insert(uint64_t key, uint32_t slot_idx) {
    size_t mask = g_cache_ht_mask;
    size_t i = (size_t)cache_hash64(key) & mask;
    while (g_cache_ht[i]) i = (i + 1) & mask;
    g_cache_ht[i] = slot_idx + 1;
}

static void cache_ht_remove(uint64_t key) {
    size_t mask = g_cache_ht_mask;
    size_t i = (size_t)cache_hash64(key) & mask;
    while (g_cache_ht[i]) {
        uint32_t s = g_cache_ht[i] - 1;
        if (g_cache[s].key == key) break;
        i = (i + 1) & mask;
    }
    if (!g_cache_ht[i]) return;
    size_t j = i;
    for (;;) {
        j = (j + 1) & mask;
        if (!g_cache_ht[j]) break;
        uint32_t sj = g_cache_ht[j] - 1;
        size_t k = (size_t)cache_hash64(g_cache[sj].key) & mask;
        size_t dist_i = (i - k) & mask;
        size_t dist_j = (j - k) & mask;
        if (dist_i < dist_j) {
            g_cache_ht[i] = g_cache_ht[j];
            i = j;
        }
    }
    g_cache_ht[i] = 0;
}

static ThreadDecompState* get_thread_decomp_state(size_t need_comp, size_t need_raw) {
    if (g_tls_decomp == TLS_OUT_OF_INDEXES) return NULL;
    ThreadDecompState* st = (ThreadDecompState*)TlsGetValue(g_tls_decomp);
    if (!st) {
        st = (ThreadDecompState*)calloc(1, sizeof(ThreadDecompState));
        if (!st) return NULL;
        st->dctx = ZSTD_createDCtx();
        if (!st->dctx) { free(st); return NULL; }
        st->io_lane = (uint32_t)(InterlockedIncrement(&g_io_lane_counter) - 1);
        TlsSetValue(g_tls_decomp, st);
    }
    size_t target_raw = need_raw > (size_t)g_cache_block_size ? need_raw : (size_t)g_cache_block_size;
    if (st->raw_cap < target_raw) {
        uint8_t* nr = (uint8_t*)malloc(target_raw);
        if (!nr) return NULL;
        free(st->raw_buf);
        st->raw_buf = nr;
        st->raw_cap = target_raw;
    }
    if (need_comp > st->comp_cap) {
        size_t target_comp = need_comp < 65536 ? 65536 : need_comp;
        uint8_t* nc = (uint8_t*)malloc(target_comp);
        if (!nc) return NULL;
        free(st->comp_buf);
        st->comp_buf = nc;
        st->comp_cap = target_comp;
    }
    return st;
}

static void free_thread_decomp_state(void) {
    if (g_tls_decomp == TLS_OUT_OF_INDEXES) return;
    ThreadDecompState* st = (ThreadDecompState*)TlsGetValue(g_tls_decomp);
    if (st) {
        if (st->dctx) ZSTD_freeDCtx(st->dctx);
        free(st->comp_buf);
        free(st->raw_buf);
        free(st);
        TlsSetValue(g_tls_decomp, NULL);
    }
}

// Shared block read (parallel ReadFile with Windows kernel read-ahead) + TLS Zstd decompress + zero-copy pointer-swap into O(1) CLOCK cache.
// When dst == NULL, prefetches the block into cache without copying to a caller buffer.
static bool decompress_and_cache_block(uint32_t pak_id, uint32_t block_idx, uint32_t in_off, void* dst, uint32_t to_copy) {
    MountedPak* mp = &g_paks[pak_id];
    if (mp->num_io_handles == 0 || block_idx >= mp->num_blocks) return false;
    ArkPakBlock blk = mp->blocks[block_idx];
    if (dst && (in_off + to_copy > blk.raw_size)) return false;

    ThreadDecompState* st = get_thread_decomp_state(blk.flags == 1 ? blk.comp_size : 0, blk.raw_size);
    if (!st) return false;

    uint32_t lane = st->io_lane % mp->num_io_handles;
    HANDLE hf = mp->io_handles[lane];

    if (blk.flags == 1) {
        uint64_t t_io = g_prof_cpu ? qpc_now() : 0;
        AcquireSRWLockExclusive(&mp->io_locks[lane]);
        bool ok = read_exact_at(hf, blk.comp_offset, st->comp_buf, blk.comp_size);
        ReleaseSRWLockExclusive(&mp->io_locks[lane]);
        if (g_prof_cpu) {
            InterlockedIncrement64(&g_prof_calls[PROF_VFS_DISK]);
            InterlockedAdd64(&g_prof_ticks[PROF_VFS_DISK], (LONG64)(qpc_now() - t_io));
        }
        if (!ok) return false;

        uint64_t t_z = g_prof_cpu ? qpc_now() : 0;
        size_t zres = ZSTD_decompressDCtx(st->dctx, st->raw_buf, blk.raw_size, st->comp_buf, blk.comp_size);
        if (g_prof_cpu) {
            InterlockedIncrement64(&g_prof_calls[PROF_VFS_ZSTD]);
            InterlockedAdd64(&g_prof_ticks[PROF_VFS_ZSTD], (LONG64)(qpc_now() - t_z));
        }
        if (ZSTD_isError(zres) || zres != blk.raw_size) return false;
        InterlockedAdd64(&g_stat_zstd_bytes_in, (LONG64)blk.comp_size);
        InterlockedAdd64(&g_stat_zstd_bytes_out, (LONG64)blk.raw_size);
    } else {
        uint64_t t_io = g_prof_cpu ? qpc_now() : 0;
        AcquireSRWLockExclusive(&mp->io_locks[lane]);
        bool ok = read_exact_at(hf, blk.comp_offset, st->raw_buf, blk.raw_size);
        ReleaseSRWLockExclusive(&mp->io_locks[lane]);
        if (g_prof_cpu) {
            InterlockedIncrement64(&g_prof_calls[PROF_VFS_DISK]);
            InterlockedAdd64(&g_prof_ticks[PROF_VFS_DISK], (LONG64)(qpc_now() - t_io));
        }
        if (!ok) return false;
    }

    if (dst && to_copy > 0) {
        memcpy(dst, st->raw_buf + in_off, to_copy);
    }

    uint64_t key = ((uint64_t)pak_id << 32) | (uint64_t)block_idx;
    if (blk.raw_size <= g_cache_block_size && g_cache_ht) {
        AcquireSRWLockExclusive(&g_cache_lock);
        int32_t existing = cache_ht_find_slot(key);
        if (existing >= 0) {
            g_cache[existing].ref_bit = 1;
        } else {
            size_t victim = g_cache_clock_hand;
            for (;;) {
                if (g_cache[victim].key == UINT64_MAX) break;
                if (g_cache[victim].ref_bit == 0) break;
                g_cache[victim].ref_bit = 0;
                victim = (victim + 1) % g_cache_slots;
            }
            g_cache_clock_hand = (victim + 1) % g_cache_slots;

            if (g_cache[victim].key != UINT64_MAX) {
                cache_ht_remove(g_cache[victim].key);
            }
            if (st->raw_cap == (size_t)g_cache_block_size && g_cache[victim].data) {
                uint8_t* tmp = g_cache[victim].data;
                g_cache[victim].data = st->raw_buf;
                st->raw_buf = tmp;
            } else if (g_cache[victim].data) {
                memcpy(g_cache[victim].data, st->raw_buf, blk.raw_size);
            }
            g_cache[victim].key = key;
            g_cache[victim].raw_size = blk.raw_size;
            g_cache[victim].ref_bit = 1;
            cache_ht_insert(key, (uint32_t)victim);
        }
        ReleaseSRWLockExclusive(&g_cache_lock);
    }
    return true;
}

static DWORD WINAPI prefetch_worker(LPVOID arg) {
    (void)arg;
    while (!InterlockedCompareExchange(&g_prefetch_stop, 0, 0)) {
        if (g_prefetch_sem) {
            DWORD wr = WaitForSingleObject(g_prefetch_sem, 250);
            if (wr != WAIT_OBJECT_0) continue;
        } else {
            Sleep(50);
            continue;
        }
        if (InterlockedCompareExchange(&g_prefetch_stop, 0, 0)) break;

        PrefetchItem item;
        bool has_item = false;
        AcquireSRWLockExclusive(&g_prefetch_lock);
        if (g_prefetch_head != g_prefetch_tail) {
            item = g_prefetch_q[g_prefetch_head];
            g_prefetch_head = (g_prefetch_head + 1) % PREFETCH_Q_CAP;
            has_item = true;
        }
        ReleaseSRWLockExclusive(&g_prefetch_lock);
        if (!has_item) continue;

        uint64_t key = ((uint64_t)item.pak_id << 32) | (uint64_t)item.blk_idx;
        AcquireSRWLockShared(&g_cache_lock);
        bool already = (cache_ht_find_slot(key) >= 0);
        ReleaseSRWLockShared(&g_cache_lock);
        if (already) continue;

        if (decompress_and_cache_block(item.pak_id, item.blk_idx, 0, NULL, 0)) {
            InterlockedIncrement64(&g_stat_prefetch_done);
        }
    }
    return 0;
}

static void ensure_prefetch_workers_started(void) {
    if (InterlockedCompareExchange(&g_prefetch_started, 1, 0) == 0) {
        g_prefetch_sem = CreateSemaphoreW(NULL, 0, PREFETCH_Q_CAP, NULL);
        if (g_prefetch_sem) {
            for (int w = 0; w < PREFETCH_WORKERS; w++) {
                HANDLE th = CreateThread(NULL, 0, prefetch_worker, NULL, 0, NULL);
                if (th) {
                    SetThreadPriority(th, THREAD_PRIORITY_BELOW_NORMAL);
                    CloseHandle(th);
                }
            }
        }
    }
}

static void prefetch_enqueue_items(const PrefetchItem* items, uint32_t count) {
    if (!g_prefetch_enabled || count == 0 || InterlockedCompareExchange(&g_prefetch_stop, 0, 0)) return;
    ensure_prefetch_workers_started();
    if (!g_prefetch_sem) return;

    // Filter out blocks already resident in g_cache in one shared pass (never nesting locks)
    PrefetchItem miss[PRED_MAX_BURST_BLKS];
    uint32_t nmiss = 0;
    if (count > PRED_MAX_BURST_BLKS) count = PRED_MAX_BURST_BLKS;
    AcquireSRWLockShared(&g_cache_lock);
    for (uint32_t i = 0; i < count; i++) {
        uint32_t pid = items[i].pak_id;
        uint32_t blk = items[i].blk_idx;
        if (pid >= g_num_paks || blk >= g_paks[pid].num_blocks) continue;
        uint64_t key = ((uint64_t)pid << 32) | (uint64_t)blk;
        if (cache_ht_find_slot(key) < 0) {
            miss[nmiss++] = items[i];
        }
    }
    ReleaseSRWLockShared(&g_cache_lock);
    if (nmiss == 0) return;

    LONG pushed = 0;
    AcquireSRWLockExclusive(&g_prefetch_lock);
    for (uint32_t i = 0; i < nmiss; i++) {
        uint32_t pid = miss[i].pak_id;
        uint32_t blk = miss[i].blk_idx;
        bool dup = false;
        for (uint32_t qi = g_prefetch_head; qi != g_prefetch_tail; qi = (qi + 1) % PREFETCH_Q_CAP) {
            if (g_prefetch_q[qi].pak_id == pid && g_prefetch_q[qi].blk_idx == blk) { dup = true; break; }
        }
        if (dup) continue;
        uint32_t next_tail = (g_prefetch_tail + 1) % PREFETCH_Q_CAP;
        if (next_tail == g_prefetch_head) break;
        g_prefetch_q[g_prefetch_tail].pak_id = pid;
        g_prefetch_q[g_prefetch_tail].blk_idx = blk;
        g_prefetch_tail = next_tail;
        pushed++;
    }
    ReleaseSRWLockExclusive(&g_prefetch_lock);
    if (pushed > 0) ReleaseSemaphore(g_prefetch_sem, pushed, NULL);
}

static void prefetch_enqueue_range(uint32_t pak_id, uint32_t start_blk, uint32_t count) {
    if (!g_prefetch_enabled || count == 0 || pak_id >= g_num_paks) return;
    MountedPak* mp = &g_paks[pak_id];
    if (start_blk >= mp->num_blocks) return;
    PrefetchItem tmp[16];
    uint32_t n = 0;
    for (uint32_t k = 0; k < count && n < 16; k++) {
        uint32_t b = start_blk + k;
        if (b >= mp->num_blocks) break;
        tmp[n].pak_id = pak_id;
        tmp[n].blk_idx = b;
        n++;
    }
    if (n > 0) prefetch_enqueue_items(tmp, n);
}

static void load_guided_prefetch_sequence(void) {
    if (!g_prefetch_enabled || !g_access_log_path[0] || g_vfs.count == 0) return;
    HANDLE hf = CreateFileW(g_access_log_path, GENERIC_READ, FILE_SHARE_READ, NULL,
                            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return;

    int32_t* f2p = (int32_t*)malloc(g_vfs.count * sizeof(int32_t));
    PredSeqEntry* seq = (PredSeqEntry*)malloc(g_vfs.count * sizeof(PredSeqEntry));
    char* io_buf = (char*)malloc(65536);
    if (!f2p || !seq || !io_buf) {
        free(f2p); free(seq); free(io_buf);
        CloseHandle(hf);
        return;
    }
    for (size_t i = 0; i < g_vfs.count; i++) f2p[i] = -1;

    uint32_t cnt = 0;
    uint64_t total_pred_blks = 0;
    char line[1024];
    size_t lpos = 0;
    DWORD nr = 0;

    while (ReadFile(hf, io_buf, 65536, &nr, NULL) && nr > 0) {
        for (DWORD i = 0; i < nr; i++) {
            char c = io_buf[i];
            if (c == '\r') continue;
            if (c == '\n') {
                line[lpos] = 0;
                if (lpos > 0 && line[0] != '#') {
                    // Format: seq\tbytes_read\traw_size\trel_path
                    char* t1 = strchr(line, '\t');
                    char* t2 = t1 ? strchr(t1 + 1, '\t') : NULL;
                    char* t3 = t2 ? strchr(t2 + 1, '\t') : NULL;
                    if (t1 && t2 && t3 && t3[1]) {
                        uint64_t bytes_read = _strtoui64(t1 + 1, NULL, 10);
                        const char* rel = t3 + 1;
                        int32_t fidx = vfs_find_file(rel, fnv1a_64(rel));
                        if (fidx >= 0 && (size_t)fidx < g_vfs.count && f2p[fidx] < 0 && cnt < g_vfs.count) {
                            VfsFile* vf = &g_vfs.files[fidx];
                            MountedPak* mp = &g_paks[vf->pak_id];
                            uint32_t bsz = mp->block_size ? mp->block_size : BLOCK_SIZE_STD;
                            uint32_t nblk = (uint32_t)((vf->off_in_block + vf->raw_size + bsz - 1ULL) / bsz);
                            if (nblk == 0) nblk = 1;
                            uint32_t hdr_b = 1;
                            if (vf->raw_size < bsz && nblk > 1) hdr_b = 2;
                            uint32_t body_b = 1;
                            if (vf->raw_size < bsz) {
                                body_b = nblk;
                            } else if (bytes_read * 4ULL >= vf->raw_size * 3ULL) {
                                body_b = (nblk < 8U) ? nblk : 8U;
                            } else {
                                uint32_t rb = (uint32_t)((vf->off_in_block + bytes_read + bsz - 1ULL) / bsz);
                                body_b = (rb < 1U) ? 1U : ((rb > 2U) ? 2U : rb);
                                if (body_b > nblk) body_b = nblk;
                            }
                            f2p[fidx] = (int32_t)cnt;
                            seq[cnt].file_idx = (uint32_t)fidx;
                            seq[cnt].hdr_blocks = (uint16_t)hdr_b;
                            seq[cnt].body_blocks = (uint16_t)body_b;
                            cnt++;
                            total_pred_blks += body_b;
                        }
                    }
                }
                lpos = 0;
            } else if (lpos + 1 < sizeof(line)) {
                line[lpos++] = c;
            }
        }
    }
    free(io_buf);
    CloseHandle(hf);

    if (cnt >= 16) {
        g_file_to_pred = f2p;
        g_pred_seq = seq;
        g_pred_seq_count = cnt;
        g_pred_open_cursor = 0;
        g_pred_read_cursor = 0;
        write_log("[PREFETCH] Guided 2-cursor sequence loaded: %u files (%llu body blocks)\n",
                  cnt, (unsigned long long)total_pred_blks);
    } else {
        free(f2p);
        free(seq);
    }
}

static void prefetch_guided_advance(uint32_t file_idx, bool is_body_read) {
    if (!g_prefetch_enabled || g_pred_seq_count == 0 || !g_file_to_pred || file_idx >= g_vfs.count) return;
    int32_t pos = g_file_to_pred[file_idx];
    if (pos < 0) return;

    uint32_t upos = (uint32_t)pos;
    uint32_t ahead = is_body_read ? PRED_READ_LOOKAHEAD : PRED_OPEN_LOOKAHEAD;
    uint32_t target = upos + ahead;
    if (target > g_pred_seq_count) target = g_pred_seq_count;

    PrefetchItem cand[PRED_MAX_BURST_BLKS];
    uint32_t ncand = 0;
    uint32_t last_pid = UINT32_MAX, last_blk = UINT32_MAX;

    AcquireSRWLockExclusive(&g_prefetch_lock);
    uint32_t* pcur = is_body_read ? &g_pred_read_cursor : &g_pred_open_cursor;
    uint32_t start = *pcur;
    if (start == 0 || upos > start + 192U || upos + 192U < start) {
        start = upos;
    } else if (target <= start) {
        ReleaseSRWLockExclusive(&g_prefetch_lock);
        return;
    }
    uint32_t cur = start;
    while (cur < target && ncand < PRED_MAX_BURST_BLKS) {
        PredSeqEntry e = g_pred_seq[cur];
        VfsFile* vf = &g_vfs.files[e.file_idx];
        uint32_t pid = vf->pak_id;
        uint32_t nb = is_body_read ? (uint32_t)e.body_blocks : (uint32_t)e.hdr_blocks;
        for (uint32_t k = 0; k < nb && ncand < PRED_MAX_BURST_BLKS; k++) {
            uint32_t b = vf->first_block + k;
            if (pid == last_pid && b == last_blk) continue;
            cand[ncand].pak_id = pid;
            cand[ncand].blk_idx = b;
            ncand++;
            last_pid = pid;
            last_blk = b;
        }
        cur++;
    }
    *pcur = cur;
    ReleaseSRWLockExclusive(&g_prefetch_lock);

    if (ncand > 0) prefetch_enqueue_items(cand, ncand);
}

static void prefetch_note_pak_block(uint32_t pak_id, uint32_t block_idx) {
    if (!g_prefetch_enabled || g_pred_seq_count > 0) return;
    MountedPak* mp = &g_paks[pak_id];
    LONG prev = InterlockedExchange(&mp->pf_last_blk, (LONG)block_idx);
    if (prev == (LONG)block_idx) return;
    if (prev >= 0 && (uint32_t)prev + 1 == block_idx) {
        LONG run = InterlockedIncrement(&mp->pf_seq_run);
        if (run >= 2) {
            uint32_t ahead = (run >= 6) ? 4 : 2;
            prefetch_enqueue_range(pak_id, block_idx + 1, ahead);
        }
    } else {
        InterlockedExchange(&mp->pf_seq_run, 0);
    }
}

// Fetch a decompressed block slice via O(1) hash CLOCK cache + zero-copy mmap + TLS ZSTD_DCtx + pointer-swap
static bool read_block_slice(uint32_t pak_id, uint32_t block_idx, uint32_t in_off, void* dst, uint32_t to_copy) {
    MountedPak* mp = &g_paks[pak_id];
    if (mp->num_io_handles == 0 || block_idx >= mp->num_blocks) return false;
    uint64_t key = ((uint64_t)pak_id << 32) | (uint64_t)block_idx;

    // Track sequential block access at the pak level (works across Hot-First small files too!)
    prefetch_note_pak_block(pak_id, block_idx);

    // 1. O(1) shared lookup in hash-indexed cache
    AcquireSRWLockShared(&g_cache_lock);
    int32_t hit = cache_ht_find_slot(key);
    if (hit >= 0) {
        CacheSlot* cs = &g_cache[hit];
        if (in_off + to_copy > cs->raw_size) {
            ReleaseSRWLockShared(&g_cache_lock);
            return false;
        }
        memcpy(dst, cs->data + in_off, to_copy);
        if (!cs->ref_bit) InterlockedExchange(&cs->ref_bit, 1);
        ReleaseSRWLockShared(&g_cache_lock);
        InterlockedIncrement64(&g_stat_cache_hit);
        return true;
    }
    ReleaseSRWLockShared(&g_cache_lock);
    InterlockedIncrement64(&g_stat_cache_miss);

    return decompress_and_cache_block(pak_id, block_idx, in_off, dst, to_copy);
}

// ============================================================================
// Virtual Handle (O(1) Freelist + SRWLOCK) & Finder Helpers
// ============================================================================
static inline bool is_vhandle(HANDLE h) {
    if (!h || h == INVALID_HANDLE_VALUE) return false;
    uintptr_t v = (uintptr_t)h;
    if ((v & VHANDLE_MASK) != VHANDLE_TAG) return false;
    uint32_t id = (uint32_t)(v & 0xFFFFFULL);
    if (id == 0) return false;
    uint32_t ci = (id - 1) / VHANDLE_CHUNK;
    uint32_t nchunks = (uint32_t)InterlockedCompareExchange(&g_vhandle_num_chunks, 0, 0);
    return ci < nchunks && g_vhandle_chunks[ci] != NULL;
}

static inline VHandle* get_vhandle(HANDLE h) {
    if (!is_vhandle(h)) return NULL;
    uint32_t idx = (uint32_t)(((uintptr_t)h & 0xFFFFFULL) - 1);
    VHandle* vh = &g_vhandle_chunks[idx / VHANDLE_CHUNK][idx % VHANDLE_CHUNK];
    return InterlockedCompareExchange(&vh->active, 0, 0) ? vh : NULL;
}

static HANDLE alloc_vhandle(uint32_t file_idx) {
    AcquireSRWLockExclusive(&g_vhandle_lock);
    uint32_t idx = UINT32_MAX;
    if (g_vhandle_free_head != UINT32_MAX) {
        idx = g_vhandle_free_head;
        VHandle* vh = &g_vhandle_chunks[idx / VHANDLE_CHUNK][idx % VHANDLE_CHUNK];
        g_vhandle_free_head = vh->next_free;
    } else if (g_vhandle_next_fresh < VHANDLE_CHUNKS * VHANDLE_CHUNK) {
        uint32_t ci = g_vhandle_next_fresh / VHANDLE_CHUNK;
        if (ci >= (uint32_t)g_vhandle_num_chunks) {
            VHandle* blk = (VHandle*)calloc(VHANDLE_CHUNK, sizeof(VHandle));
            if (!blk) {
                ReleaseSRWLockExclusive(&g_vhandle_lock);
                return INVALID_HANDLE_VALUE;
            }
            g_vhandle_chunks[ci] = blk;
            InterlockedIncrement(&g_vhandle_num_chunks);
        }
        idx = g_vhandle_next_fresh++;
    } else {
        ReleaseSRWLockExclusive(&g_vhandle_lock);
        return INVALID_HANDLE_VALUE;
    }

    VHandle* vh = &g_vhandle_chunks[idx / VHANDLE_CHUNK][idx % VHANDLE_CHUNK];
    vh->file_idx = file_idx;
    vh->pos = 0;
    vh->next_free = UINT32_MAX;
    InitializeSRWLock(&vh->lock);
    InterlockedExchange(&vh->active, 1);
    g_vhandle_active_cnt++;
    if (g_vhandle_active_cnt > g_vhandle_peak) g_vhandle_peak = g_vhandle_active_cnt;
    ReleaseSRWLockExclusive(&g_vhandle_lock);

    if (g_file_open_seq && file_idx < g_vfs.count && g_file_open_seq[file_idx] == 0) {
        LONG seq = InterlockedIncrement(&g_open_seq_counter);
        InterlockedCompareExchange(&g_file_open_seq[file_idx], seq, 0);
    }
    prefetch_guided_advance(file_idx, false);
    return (HANDLE)(uintptr_t)(VHANDLE_TAG | (idx + 1));
}

static void free_vhandle(HANDLE h) {
    uint32_t idx = (uint32_t)(((uintptr_t)h & 0xFFFFFULL) - 1);
    uint32_t ci = idx / VHANDLE_CHUNK;
    uint32_t cj = idx % VHANDLE_CHUNK;
    AcquireSRWLockExclusive(&g_vhandle_lock);
    if (ci < (uint32_t)g_vhandle_num_chunks && g_vhandle_chunks[ci]) {
        VHandle* vh = &g_vhandle_chunks[ci][cj];
        if (InterlockedCompareExchange(&vh->active, 0, 1) == 1) {
            // Drain any in-flight ReadFile/SetFilePointer on this handle before returning to freelist
            AcquireSRWLockExclusive(&vh->lock);
            ReleaseSRWLockExclusive(&vh->lock);
            vh->next_free = g_vhandle_free_head;
            g_vhandle_free_head = idx;
            if (g_vhandle_active_cnt > 0) g_vhandle_active_cnt--;
        }
    }
    ReleaseSRWLockExclusive(&g_vhandle_lock);
}

// ============================================================================
// Win32 IAT Hooked Functions
// ============================================================================
typedef HANDLE (WINAPI *PFN_CreateFileW)(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
typedef HANDLE (WINAPI *PFN_CreateFileA)(LPCSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
typedef BOOL   (WINAPI *PFN_ReadFile)(HANDLE, LPVOID, DWORD, LPDWORD, LPOVERLAPPED);
typedef BOOL   (WINAPI *PFN_CloseHandle)(HANDLE);
typedef DWORD  (WINAPI *PFN_SetFilePointer)(HANDLE, LONG, PLONG, DWORD);
typedef BOOL   (WINAPI *PFN_SetFilePointerEx)(HANDLE, LARGE_INTEGER, PLARGE_INTEGER, DWORD);
typedef DWORD  (WINAPI *PFN_GetFileSize)(HANDLE, LPDWORD);
typedef BOOL   (WINAPI *PFN_GetFileSizeEx)(HANDLE, PLARGE_INTEGER);
typedef BOOL   (WINAPI *PFN_GetFileInformationByHandle)(HANDLE, LPBY_HANDLE_FILE_INFORMATION);
typedef DWORD  (WINAPI *PFN_GetFileType)(HANDLE);
typedef BOOL   (WINAPI *PFN_GetFileAttributesExW)(LPCWSTR, GET_FILEEX_INFO_LEVELS, LPVOID);
typedef DWORD  (WINAPI *PFN_GetFileAttributesW)(LPCWSTR);
typedef HANDLE (WINAPI *PFN_FindFirstFileW)(LPCWSTR, LPWIN32_FIND_DATAW);
typedef HANDLE (WINAPI *PFN_FindFirstFileExW)(LPCWSTR, FINDEX_INFO_LEVELS, LPVOID, FINDEX_SEARCH_OPS, LPVOID, DWORD);
typedef BOOL   (WINAPI *PFN_FindNextFileW)(HANDLE, LPWIN32_FIND_DATAW);
typedef BOOL   (WINAPI *PFN_FindClose)(HANDLE);
typedef VOID   (WINAPI *PFN_ExitProcess)(UINT);

static PFN_CreateFileW                 orig_CreateFileW = NULL;
static PFN_CreateFileA                 orig_CreateFileA = NULL;
static PFN_ReadFile                    orig_ReadFile = NULL;
static PFN_CloseHandle                 orig_CloseHandle = NULL;
static PFN_SetFilePointer              orig_SetFilePointer = NULL;
static PFN_SetFilePointerEx            orig_SetFilePointerEx = NULL;
static PFN_GetFileSize                 orig_GetFileSize = NULL;
static PFN_GetFileSizeEx               orig_GetFileSizeEx = NULL;
static PFN_GetFileInformationByHandle  orig_GetFileInformationByHandle = NULL;
static PFN_GetFileType                 orig_GetFileType = NULL;
static PFN_GetFileAttributesExW        orig_GetFileAttributesExW = NULL;
static PFN_GetFileAttributesW          orig_GetFileAttributesW = NULL;
static PFN_FindFirstFileW              orig_FindFirstFileW = NULL;
static PFN_FindFirstFileExW            orig_FindFirstFileExW = NULL;
static PFN_FindNextFileW               orig_FindNextFileW = NULL;
static PFN_FindClose                   orig_FindClose = NULL;
static PFN_ExitProcess                 orig_ExitProcess = NULL;

static HANDLE WINAPI hook_CreateFileW(LPCWSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode,
                                      LPSECURITY_ATTRIBUTES lpSec, DWORD dwCreationDisposition,
                                      DWORD dwFlagsAndAttributes, HANDLE hTemplateFile) {
    char rel[512];
    bool is_rel = normalize_to_ark_rel(lpFileName, rel, sizeof(rel));
    bool is_write = (dwDesiredAccess & (GENERIC_WRITE | FILE_WRITE_DATA | FILE_APPEND_DATA | DELETE)) != 0;
    if (is_rel && !is_write &&
        (dwCreationDisposition == OPEN_EXISTING || dwCreationDisposition == OPEN_ALWAYS)) {
        uint64_t h = fnv1a_64(rel);
        int32_t fidx = vfs_find_file(rel, h);
        if (fidx >= 0) {
            InterlockedIncrement64(&g_stat_vopen);
            SetLastError(ERROR_SUCCESS);
            return alloc_vhandle((uint32_t)fidx);
        }
        if (g_vfs_strict && is_intercepted_vfs_tree(rel) && !phys_has_file(rel, h)) {
            InterlockedIncrement64(&g_stat_attr_fast_miss);
            SetLastError(ERROR_FILE_NOT_FOUND);
            return INVALID_HANDLE_VALUE;
        }
    }
    HANDLE h = orig_CreateFileW(lpFileName, dwDesiredAccess, dwShareMode, lpSec, dwCreationDisposition, dwFlagsAndAttributes, hTemplateFile);
    if (h != INVALID_HANDLE_VALUE && is_rel && is_write && is_intercepted_vfs_tree(rel)) {
        phys_add_file(rel);
    }
    return h;
}

static HANDLE WINAPI hook_CreateFileA(LPCSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode,
                                      LPSECURITY_ATTRIBUTES lpSec, DWORD dwCreationDisposition,
                                      DWORD dwFlagsAndAttributes, HANDLE hTemplateFile) {
    char rel[512];
    bool is_rel = false;
    bool is_write = (dwDesiredAccess & (GENERIC_WRITE | FILE_WRITE_DATA | FILE_APPEND_DATA | DELETE)) != 0;
    if (lpFileName && (uintptr_t)lpFileName >= 0x10000) {
        wchar_t wbuf[512];
        if (MultiByteToWideChar(CP_ACP, 0, lpFileName, -1, wbuf, 512) > 0) {
            is_rel = normalize_to_ark_rel(wbuf, rel, sizeof(rel));
            if (is_rel && !is_write &&
                (dwCreationDisposition == OPEN_EXISTING || dwCreationDisposition == OPEN_ALWAYS)) {
                uint64_t h = fnv1a_64(rel);
                int32_t fidx = vfs_find_file(rel, h);
                if (fidx >= 0) {
                    InterlockedIncrement64(&g_stat_vopen);
                    SetLastError(ERROR_SUCCESS);
                    return alloc_vhandle((uint32_t)fidx);
                }
                if (g_vfs_strict && is_intercepted_vfs_tree(rel) && !phys_has_file(rel, h)) {
                    InterlockedIncrement64(&g_stat_attr_fast_miss);
                    SetLastError(ERROR_FILE_NOT_FOUND);
                    return INVALID_HANDLE_VALUE;
                }
            }
        }
    }
    HANDLE h = orig_CreateFileA(lpFileName, dwDesiredAccess, dwShareMode, lpSec, dwCreationDisposition, dwFlagsAndAttributes, hTemplateFile);
    if (h != INVALID_HANDLE_VALUE && is_rel && is_write && is_intercepted_vfs_tree(rel)) {
        phys_add_file(rel);
    }
    return h;
}

static BOOL WINAPI hook_ReadFile(HANDLE hFile, LPVOID lpBuffer, DWORD nNumberOfBytesToRead,
                                 LPDWORD lpNumberOfBytesRead, LPOVERLAPPED lpOverlapped) {
    VHandle* vh = get_vhandle(hFile);
    if (!vh) return orig_ReadFile(hFile, lpBuffer, nNumberOfBytesToRead, lpNumberOfBytesRead, lpOverlapped);
    uint64_t t_r0 = g_prof_cpu ? qpc_now() : 0;

    if (lpOverlapped) AcquireSRWLockShared(&vh->lock);
    else              AcquireSRWLockExclusive(&vh->lock);

    if (!InterlockedCompareExchange(&vh->active, 0, 0)) {
        if (lpOverlapped) ReleaseSRWLockShared(&vh->lock);
        else              ReleaseSRWLockExclusive(&vh->lock);
        SetLastError(ERROR_INVALID_HANDLE);
        return FALSE;
    }

    uint32_t file_idx = vh->file_idx;
    VfsFile* vf = &g_vfs.files[file_idx];
    MountedPak* mp = &g_paks[vf->pak_id];
    uint64_t offset = lpOverlapped
        ? (((uint64_t)lpOverlapped->OffsetHigh << 32) | (uint64_t)lpOverlapped->Offset)
        : vh->pos;

    DWORD total_read = 0;
    if (offset < vf->raw_size && nNumberOfBytesToRead > 0) {
        uint64_t avail = vf->raw_size - offset;
        uint32_t want = (uint32_t)(avail < nNumberOfBytesToRead ? avail : nNumberOfBytesToRead);
        uint8_t* dst = (uint8_t*)lpBuffer;

        uint32_t file_last_blk = vf->first_block + (uint32_t)((vf->off_in_block + vf->raw_size - 1ULL) / mp->block_size);
        uint32_t last_blk_read = vf->first_block;
        while (total_read < want) {
            uint64_t abs_off = (uint64_t)vf->off_in_block + offset + total_read;
            uint32_t blk_idx = vf->first_block + (uint32_t)(abs_off / mp->block_size);
            uint32_t in_blk  = (uint32_t)(abs_off % mp->block_size);
            uint32_t blk_rem = mp->blocks[blk_idx].raw_size - in_blk;
            uint32_t chunk   = (want - total_read) < blk_rem ? (want - total_read) : blk_rem;

            if (!read_block_slice(vf->pak_id, blk_idx, in_blk, dst + total_read, chunk)) {
                if (lpOverlapped) ReleaseSRWLockShared(&vh->lock);
                else              ReleaseSRWLockExclusive(&vh->lock);
                SetLastError(ERROR_READ_FAULT);
                return FALSE;
            }
            last_blk_read = blk_idx;
            total_read += chunk;
        }
        if (g_pred_seq_count > 0) {
            if (offset > 0 || want >= 16384) {
                prefetch_guided_advance(file_idx, true);
            }
            if (last_blk_read > vf->first_block && last_blk_read < file_last_blk) {
                uint32_t rem_blks = file_last_blk - last_blk_read;
                prefetch_enqueue_range(vf->pak_id, last_blk_read + 1, rem_blks < 6U ? rem_blks : 6U);
            }
        }
        if (!lpOverlapped) vh->pos += total_read;
    }
    if (lpOverlapped) ReleaseSRWLockShared(&vh->lock);
    else              ReleaseSRWLockExclusive(&vh->lock);

    if (lpNumberOfBytesRead) *lpNumberOfBytesRead = total_read;
    if (lpOverlapped) {
        lpOverlapped->Internal = 0;
        lpOverlapped->InternalHigh = total_read;
        if (lpOverlapped->hEvent) SetEvent(lpOverlapped->hEvent);
    }
    if (g_file_bytes_read && total_read > 0 && file_idx < g_vfs.count) {
        InterlockedAdd64(&g_file_bytes_read[file_idx], (LONG64)total_read);
    }
    if (g_prof_cpu) {
        InterlockedIncrement64(&g_prof_calls[PROF_VFS_READ]);
        InterlockedAdd64(&g_prof_ticks[PROF_VFS_READ], (LONG64)(qpc_now() - t_r0));
    }
    InterlockedAdd64(&g_stat_vread_bytes, (LONG64)total_read);
    SetLastError(ERROR_SUCCESS);
    return TRUE;
}

static BOOL WINAPI hook_CloseHandle(HANDLE hObject) {
    if (is_vhandle(hObject)) {
        free_vhandle(hObject);
        return TRUE;
    }
    return orig_CloseHandle(hObject);
}

static DWORD WINAPI hook_SetFilePointer(HANDLE hFile, LONG lDistanceToMove, PLONG lpDistanceToMoveHigh, DWORD dwMoveMethod) {
    VHandle* vh = get_vhandle(hFile);
    if (!vh) return orig_SetFilePointer(hFile, lDistanceToMove, lpDistanceToMoveHigh, dwMoveMethod);

    AcquireSRWLockExclusive(&vh->lock);
    if (!InterlockedCompareExchange(&vh->active, 0, 0)) {
        ReleaseSRWLockExclusive(&vh->lock);
        SetLastError(ERROR_INVALID_HANDLE);
        return INVALID_SET_FILE_POINTER;
    }
    VfsFile* vf = &g_vfs.files[vh->file_idx];
    int64_t dist = lpDistanceToMoveHigh
        ? (((int64_t)*lpDistanceToMoveHigh << 32) | (uint32_t)lDistanceToMove)
        : (int64_t)lDistanceToMove;
    int64_t base = (dwMoveMethod == FILE_BEGIN) ? 0
                 : (dwMoveMethod == FILE_CURRENT) ? (int64_t)vh->pos
                 : (int64_t)vf->raw_size;
    int64_t np = base + dist;
    if (np < 0) np = 0;
    vh->pos = (uint64_t)np;
    if (lpDistanceToMoveHigh) *lpDistanceToMoveHigh = (LONG)(vh->pos >> 32);
    DWORD low = (DWORD)(vh->pos & 0xFFFFFFFFULL);
    ReleaseSRWLockExclusive(&vh->lock);
    SetLastError(ERROR_SUCCESS);
    return low;
}

static BOOL WINAPI hook_SetFilePointerEx(HANDLE hFile, LARGE_INTEGER liDistanceToMove, PLARGE_INTEGER lpNewFilePointer, DWORD dwMoveMethod) {
    VHandle* vh = get_vhandle(hFile);
    if (!vh) return orig_SetFilePointerEx ? orig_SetFilePointerEx(hFile, liDistanceToMove, lpNewFilePointer, dwMoveMethod) : FALSE;

    AcquireSRWLockExclusive(&vh->lock);
    if (!InterlockedCompareExchange(&vh->active, 0, 0)) {
        ReleaseSRWLockExclusive(&vh->lock);
        SetLastError(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    VfsFile* vf = &g_vfs.files[vh->file_idx];
    int64_t base = (dwMoveMethod == FILE_BEGIN) ? 0
                 : (dwMoveMethod == FILE_CURRENT) ? (int64_t)vh->pos
                 : (int64_t)vf->raw_size;
    int64_t np = base + liDistanceToMove.QuadPart;
    if (np < 0) np = 0;
    vh->pos = (uint64_t)np;
    if (lpNewFilePointer) lpNewFilePointer->QuadPart = (LONGLONG)vh->pos;
    ReleaseSRWLockExclusive(&vh->lock);
    SetLastError(ERROR_SUCCESS);
    return TRUE;
}

static DWORD WINAPI hook_GetFileSize(HANDLE hFile, LPDWORD lpFileSizeHigh) {
    VHandle* vh = get_vhandle(hFile);
    if (!vh) return orig_GetFileSize ? orig_GetFileSize(hFile, lpFileSizeHigh) : INVALID_FILE_SIZE;
    uint64_t sz = g_vfs.files[vh->file_idx].raw_size;
    if (lpFileSizeHigh) *lpFileSizeHigh = (DWORD)(sz >> 32);
    SetLastError(ERROR_SUCCESS);
    return (DWORD)(sz & 0xFFFFFFFFULL);
}

static BOOL WINAPI hook_GetFileSizeEx(HANDLE hFile, PLARGE_INTEGER lpFileSize) {
    VHandle* vh = get_vhandle(hFile);
    if (!vh) return orig_GetFileSizeEx ? orig_GetFileSizeEx(hFile, lpFileSize) : FALSE;
    if (lpFileSize) lpFileSize->QuadPart = (LONGLONG)g_vfs.files[vh->file_idx].raw_size;
    SetLastError(ERROR_SUCCESS);
    return TRUE;
}

static BOOL WINAPI hook_GetFileInformationByHandle(HANDLE hFile, LPBY_HANDLE_FILE_INFORMATION lpInfo) {
    VHandle* vh = get_vhandle(hFile);
    if (!vh) return orig_GetFileInformationByHandle ? orig_GetFileInformationByHandle(hFile, lpInfo) : FALSE;
    ZeroMemory(lpInfo, sizeof(*lpInfo));
    lpInfo->dwFileAttributes = FILE_ATTRIBUTE_NORMAL;
    uint64_t sz = g_vfs.files[vh->file_idx].raw_size;
    lpInfo->nFileSizeHigh = (DWORD)(sz >> 32);
    lpInfo->nFileSizeLow  = (DWORD)(sz & 0xFFFFFFFFULL);
    lpInfo->nNumberOfLinks = 1;
    lpInfo->nFileIndexLow = vh->file_idx + 1;
    return TRUE;
}

static DWORD WINAPI hook_GetFileType(HANDLE hFile) {
    if (is_vhandle(hFile)) return FILE_TYPE_DISK;
    return orig_GetFileType(hFile);
}

static DWORD WINAPI hook_GetFileAttributesW(LPCWSTR lpFileName) {
    char rel[512];
    if (normalize_to_ark_rel(lpFileName, rel, sizeof(rel))) {
        uint64_t h = fnv1a_64(rel);
        if (vfs_find_file(rel, h) >= 0) {
            InterlockedIncrement64(&g_stat_attr_vfs_hit);
            return FILE_ATTRIBUTE_NORMAL;
        }
        if (strset_has(&g_dirs, rel, h)) {
            InterlockedIncrement64(&g_stat_attr_vfs_hit);
            return FILE_ATTRIBUTE_DIRECTORY;
        }
        if (g_vfs_strict && is_intercepted_vfs_tree(rel) && !phys_has_file(rel, h)) {
            InterlockedIncrement64(&g_stat_attr_fast_miss);
            SetLastError(ERROR_FILE_NOT_FOUND);
            return INVALID_FILE_ATTRIBUTES;
        }
    }
    return orig_GetFileAttributesW(lpFileName);
}

static BOOL WINAPI hook_GetFileAttributesExW(LPCWSTR lpFileName, GET_FILEEX_INFO_LEVELS fInfoLevelId, LPVOID lpFileInformation) {
    char rel[512];
    if (fInfoLevelId == GetFileExInfoStandard && lpFileInformation && normalize_to_ark_rel(lpFileName, rel, sizeof(rel))) {
        uint64_t h = fnv1a_64(rel);
        int32_t fidx = vfs_find_file(rel, h);
        if (fidx >= 0) {
            InterlockedIncrement64(&g_stat_attr_vfs_hit);
            WIN32_FILE_ATTRIBUTE_DATA* d = (WIN32_FILE_ATTRIBUTE_DATA*)lpFileInformation;
            ZeroMemory(d, sizeof(*d));
            d->dwFileAttributes = FILE_ATTRIBUTE_NORMAL;
            uint64_t sz = g_vfs.files[fidx].raw_size;
            d->nFileSizeHigh = (DWORD)(sz >> 32);
            d->nFileSizeLow  = (DWORD)(sz & 0xFFFFFFFFULL);
            d->ftLastWriteTime.dwLowDateTime = 0x10000000;
            d->ftLastWriteTime.dwHighDateTime = 0x01DB0000;
            return TRUE;
        }
        if (strset_has(&g_dirs, rel, h)) {
            InterlockedIncrement64(&g_stat_attr_vfs_hit);
            WIN32_FILE_ATTRIBUTE_DATA* d = (WIN32_FILE_ATTRIBUTE_DATA*)lpFileInformation;
            ZeroMemory(d, sizeof(*d));
            d->dwFileAttributes = FILE_ATTRIBUTE_DIRECTORY;
            return TRUE;
        }
        if (g_vfs_strict && is_intercepted_vfs_tree(rel) && !phys_has_file(rel, h)) {
            InterlockedIncrement64(&g_stat_attr_fast_miss);
            SetLastError(ERROR_FILE_NOT_FOUND);
            return FALSE;
        }
    }
    return orig_GetFileAttributesExW(lpFileName, fInfoLevelId, lpFileInformation);
}

// Simple glob match supporting '*', '*.*', and '*.ext'
static bool simple_wildcard_match(const wchar_t* pat, const wchar_t* name) {
    if (wcscmp(pat, L"*") == 0 || wcscmp(pat, L"*.*") == 0) return true;
    const wchar_t* p = pat;
    const wchar_t* s = name;
    const wchar_t* star = NULL;
    const wchar_t* ss = NULL;
    while (*s) {
        wchar_t pc = (*p >= L'A' && *p <= L'Z') ? (*p + 32) : *p;
        wchar_t sc = (*s >= L'A' && *s <= L'Z') ? (*s + 32) : *s;
        if (pc == L'?' || pc == sc) { p++; s++; }
        else if (pc == L'*') { star = p++; ss = s; }
        else if (star) { p = star + 1; s = ++ss; }
        else return false;
    }
    while (*p == L'*') p++;
    return *p == 0;
}

static size_t lower_bound_sorted(const char* prefix) {
    size_t lo = 0, hi = g_sorted_file_count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (strcmp(g_vfs.files[g_sorted_file_idx[mid]].rel_path, prefix) < 0) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

static void fill_find_data(WIN32_FIND_DATAW* fd, const wchar_t* name, bool is_dir, uint64_t sz) {
    ZeroMemory(fd, sizeof(*fd));
    fd->dwFileAttributes = is_dir ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_NORMAL;
    fd->nFileSizeHigh = (DWORD)(sz >> 32);
    fd->nFileSizeLow  = (DWORD)(sz & 0xFFFFFFFFULL);
    fd->ftLastWriteTime.dwLowDateTime = 0x10000000;
    fd->ftLastWriteTime.dwHighDateTime = 0x01DB0000;
    wcsncpy_s(fd->cFileName, MAX_PATH, name, _TRUNCATE);
}

static void vfind_record_real_name(VFindHandle* vf, const wchar_t* wname) {
    if (!wname || !wname[0]) return;
    char rn[260];
    if (WideCharToMultiByte(CP_UTF8, 0, wname, -1, rn, sizeof(rn), NULL, NULL) <= 0) return;
    for (int i = 0; rn[i]; i++) {
        if (rn[i] >= 'A' && rn[i] <= 'Z') rn[i] += 32;
    }
    if (vf->real_seen_cnt == vf->real_seen_cap) {
        size_t ncap = vf->real_seen_cap ? vf->real_seen_cap * 2 : 16;
        char** nr = (char**)realloc(vf->real_seen, ncap * sizeof(char*));
        if (!nr) return;
        vf->real_seen = nr;
        vf->real_seen_cap = ncap;
    }
    char* dup = _strdup(rn);
    if (dup) vf->real_seen[vf->real_seen_cnt++] = dup;
}

static bool vfind_was_seen_real(const VFindHandle* vf, const char* name_u8) {
    for (size_t i = 0; i < vf->real_seen_cnt; i++) {
        if (strcmp(vf->real_seen[i], name_u8) == 0) return true;
    }
    return false;
}

static void vfind_free_arrays(VFindHandle* vf) {
    for (size_t i = 0; i < vf->real_seen_cnt; i++) free(vf->real_seen[i]);
    free(vf->real_seen);
    for (size_t i = 0; i < vf->v_count; i++) {
        free(vf->v_names[i]);
        free(vf->v_names_u8[i]);
    }
    free(vf->v_names);
    free(vf->v_names_u8);
    free(vf->v_is_dir);
    free(vf->v_sizes);
    vf->real_seen = NULL; vf->real_seen_cnt = 0; vf->real_seen_cap = 0;
    vf->v_names = NULL; vf->v_names_u8 = NULL; vf->v_is_dir = NULL; vf->v_sizes = NULL;
    vf->v_count = 0; vf->v_cursor = 0;
}

static HANDLE virtual_find_first(LPCWSTR lpFileName, bool is_ex, FINDEX_INFO_LEVELS lvl, LPVOID lpFindData,
                                 FINDEX_SEARCH_OPS op, LPVOID lpFilter, DWORD flags) {
    HANDLE real_h = is_ex
        ? orig_FindFirstFileExW(lpFileName, lvl, lpFindData, op, lpFilter, flags)
        : orig_FindFirstFileW(lpFileName, (LPWIN32_FIND_DATAW)lpFindData);

    // Split lpFileName into dir + pattern
    const wchar_t* slash = NULL;
    for (const wchar_t* p = lpFileName; *p; p++) {
        if (*p == L'\\' || *p == L'/') slash = p;
    }
    if (!slash) return real_h;

    wchar_t dir_w[512];
    size_t dlen = (size_t)(slash - lpFileName);
    if (dlen >= 510) return real_h;
    memcpy(dir_w, lpFileName, dlen * sizeof(wchar_t));
    dir_w[dlen] = 0;

    char dir_rel[512];
    if (!normalize_to_ark_rel(dir_w, dir_rel, sizeof(dir_rel)) || !is_intercepted_vfs_tree(dir_rel)) {
        return real_h;
    }
    const wchar_t* pat_w = slash + 1;

    // Collect immediate virtual files/subdirs under dir_rel
    char prefix[520];
    _snprintf_s(prefix, sizeof(prefix), _TRUNCATE, "%s/", dir_rel);
    size_t plen = strlen(prefix);
    size_t start = lower_bound_sorted(prefix);

    if (start >= g_sorted_file_count || strncmp(g_vfs.files[g_sorted_file_idx[start]].rel_path, prefix, plen) != 0) {
        if (g_debug_log && (wcsstr(lpFileName, L"Map") || wcsstr(lpFileName, L"map") || wcsstr(lpFileName, L"Island"))) {
            write_log("[DBG_FIND_EMPTY] %S (prefix=%s)\n", lpFileName, prefix);
        }
        return real_h;
    }

    // Allocate a VFindHandle
    AcquireSRWLockExclusive(&g_vfind_lock);
    int slot = -1;
    for (int i = 0; i < MAX_FINDERS; i++) {
        if (!g_vfinds[i].active) { slot = i; g_vfinds[i].active = true; break; }
    }
    ReleaseSRWLockExclusive(&g_vfind_lock);
    if (slot < 0) return real_h;

    VFindHandle* vf = &g_vfinds[slot];
    ZeroMemory(vf, sizeof(*vf));
    vf->active = true;
    vf->real_find = real_h;
    vf->real_done = (real_h == INVALID_HANDLE_VALUE);

    size_t cap = 64;
    vf->v_names    = (wchar_t**)malloc(cap * sizeof(wchar_t*));
    vf->v_names_u8 = (char**)malloc(cap * sizeof(char*));
    vf->v_is_dir   = (bool*)malloc(cap * sizeof(bool));
    vf->v_sizes    = (uint64_t*)malloc(cap * sizeof(uint64_t));
    if (!vf->v_names || !vf->v_names_u8 || !vf->v_is_dir || !vf->v_sizes) {
        vfind_free_arrays(vf);
        AcquireSRWLockExclusive(&g_vfind_lock);
        vf->active = false;
        ReleaseSRWLockExclusive(&g_vfind_lock);
        return real_h;
    }

    if (real_h != INVALID_HANDLE_VALUE) {
        WIN32_FIND_DATAW* rd = (WIN32_FIND_DATAW*)lpFindData;
        vfind_record_real_name(vf, rd->cFileName);
    }

    char last_child[260] = {0};
    for (size_t i = start; i < g_sorted_file_count; i++) {
        const char* rp = g_vfs.files[g_sorted_file_idx[i]].rel_path;
        if (strncmp(rp, prefix, plen) != 0) break;
        const char* rest = rp + plen;
        const char* sub_slash = strchr(rest, '/');
        char child[260];
        bool is_dir = (sub_slash != NULL);
        if (is_dir) {
            size_t cl = (size_t)(sub_slash - rest);
            if (cl >= sizeof(child)) cl = sizeof(child) - 1;
            memcpy(child, rest, cl);
            child[cl] = 0;
        } else {
            strncpy_s(child, sizeof(child), rest, _TRUNCATE);
        }
        if (strcmp(child, last_child) == 0) continue; // sorted -> duplicates adjacent
        strncpy_s(last_child, sizeof(last_child), child, _TRUNCATE);

        wchar_t child_w[260];
        MultiByteToWideChar(CP_UTF8, 0, child, -1, child_w, 260);
        if (!simple_wildcard_match(pat_w, child_w)) continue;

        if (vf->v_count == cap) {
            cap *= 2;
            vf->v_names    = (wchar_t**)realloc(vf->v_names, cap * sizeof(wchar_t*));
            vf->v_names_u8 = (char**)realloc(vf->v_names_u8, cap * sizeof(char*));
            vf->v_is_dir   = (bool*)realloc(vf->v_is_dir, cap * sizeof(bool));
            vf->v_sizes    = (uint64_t*)realloc(vf->v_sizes, cap * sizeof(uint64_t));
        }
        vf->v_names[vf->v_count]    = _wcsdup(child_w);
        vf->v_names_u8[vf->v_count] = _strdup(child);
        vf->v_is_dir[vf->v_count]   = is_dir;
        vf->v_sizes[vf->v_count]    = is_dir ? 0 : g_vfs.files[g_sorted_file_idx[i]].raw_size;
        vf->v_count++;
    }

    if (vf->v_count == 0) {
        vfind_free_arrays(vf);
        AcquireSRWLockExclusive(&g_vfind_lock);
        vf->active = false;
        ReleaseSRWLockExclusive(&g_vfind_lock);
        return real_h;
    }

    if (g_debug_log) {
        write_log("[DBG_FIND] %S (v_count=%zu, real_ok=%d)\n", lpFileName, vf->v_count, real_h != INVALID_HANDLE_VALUE ? 1 : 0);
    }
    if (!vf->real_done) {
        // Real result is already in lpFindData! Advance real_find lazily on Next.
        return (HANDLE)(uintptr_t)(VFIND_TAG | (slot + 1));
    } else {
        fill_find_data((WIN32_FIND_DATAW*)lpFindData, vf->v_names[0], vf->v_is_dir[0], vf->v_sizes[0]);
        vf->v_cursor = 1;
        SetLastError(ERROR_SUCCESS);
        return (HANDLE)(uintptr_t)(VFIND_TAG | (slot + 1));
    }
}

static HANDLE WINAPI hook_FindFirstFileW(LPCWSTR lpFileName, LPWIN32_FIND_DATAW lpFindData) {
    return virtual_find_first(lpFileName, false, 0, lpFindData, 0, NULL, 0);
}

static HANDLE WINAPI hook_FindFirstFileExW(LPCWSTR lpFileName, FINDEX_INFO_LEVELS fInfoLevelId, LPVOID lpFindFileData,
                                           FINDEX_SEARCH_OPS fSearchOp, LPVOID lpSearchFilter, DWORD dwAdditionalFlags) {
    if (fInfoLevelId == FindExInfoStandard || fInfoLevelId == FindExInfoBasic) {
        return virtual_find_first(lpFileName, true, fInfoLevelId, lpFindFileData, fSearchOp, lpSearchFilter, dwAdditionalFlags);
    }
    return orig_FindFirstFileExW(lpFileName, fInfoLevelId, lpFindFileData, fSearchOp, lpSearchFilter, dwAdditionalFlags);
}

static BOOL WINAPI hook_FindNextFileW(HANDLE hFindFile, LPWIN32_FIND_DATAW lpFindFileData) {
    uintptr_t v = (uintptr_t)hFindFile;
    if ((v & VFIND_MASK) != VFIND_TAG) return orig_FindNextFileW(hFindFile, lpFindFileData);
    uint32_t slot = (uint32_t)((v & 0xFFFFULL) - 1);
    if (slot >= MAX_FINDERS || !g_vfinds[slot].active) return FALSE;
    VFindHandle* vf = &g_vfinds[slot];

    if (!vf->real_done) {
        if (orig_FindNextFileW(vf->real_find, lpFindFileData)) {
            vfind_record_real_name(vf, lpFindFileData->cFileName);
            return TRUE;
        }
        vf->real_done = true;
    }
    while (vf->v_cursor < vf->v_count) {
        size_t c = vf->v_cursor++;
        if (vf->real_seen_cnt > 0 && vfind_was_seen_real(vf, vf->v_names_u8[c])) {
            continue;
        }
        fill_find_data(lpFindFileData, vf->v_names[c], vf->v_is_dir[c], vf->v_sizes[c]);
        return TRUE;
    }
    SetLastError(ERROR_NO_MORE_FILES);
    return FALSE;
}

static BOOL WINAPI hook_FindClose(HANDLE hFindFile) {
    uintptr_t v = (uintptr_t)hFindFile;
    if ((v & VFIND_MASK) != VFIND_TAG) return orig_FindClose(hFindFile);
    uint32_t slot = (uint32_t)((v & 0xFFFFULL) - 1);
    if (slot < MAX_FINDERS && g_vfinds[slot].active) {
        VFindHandle* vf = &g_vfinds[slot];
        if (vf->real_find != INVALID_HANDLE_VALUE) orig_FindClose(vf->real_find);
        vfind_free_arrays(vf);
        AcquireSRWLockExclusive(&g_vfind_lock);
        vf->active = false;
        ReleaseSRWLockExclusive(&g_vfind_lock);
    }
    return TRUE;
}

typedef struct {
    uint32_t idx;
    LONG     seq;
} AccessSortRec;

static int cmp_access_rec(const void* a, const void* b) {
    LONG sa = ((const AccessSortRec*)a)->seq;
    LONG sb = ((const AccessSortRec*)b)->seq;
    return (sa > sb) - (sa < sb);
}

static LONG          g_ls_prev_access_lines = 0;
static LONG          g_ls_measured_preload_files = 0;
static double        g_ls_measured_preload_mb = 0.0;
static double        g_ls_measured_map_mb = 0.0;

static void dump_access_log(bool force, bool try_lock_only) {
    if (!g_access_log_path[0] || !g_file_open_seq || g_vfs.count == 0) return;
    LONG cur_seq = InterlockedCompareExchange(&g_open_seq_counter, 0, 0);
    if (cur_seq == 0 || (!force && cur_seq == g_last_dumped_seq)) return;
    // Never overwrite a full game session's vfs_accessed.txt with a short MainMenu-only session
    if (g_ls_prev_access_lines >= 5000 && cur_seq < g_ls_prev_access_lines / 2) return;

    if (try_lock_only) {
        if (!TryAcquireSRWLockExclusive(&g_access_dump_lock)) return;
    } else {
        AcquireSRWLockExclusive(&g_access_dump_lock);
    }
    AccessSortRec* recs = (AccessSortRec*)malloc(g_vfs.count * sizeof(AccessSortRec));
    char* wbuf = (char*)malloc(65536);
    if (!recs || !wbuf) {
        free(recs); free(wbuf);
        ReleaseSRWLockExclusive(&g_access_dump_lock);
        return;
    }
    size_t n = 0;
    for (size_t i = 0; i < g_vfs.count; i++) {
        LONG s = g_file_open_seq[i];
        if (s > 0) {
            recs[n].idx = (uint32_t)i;
            recs[n].seq = s;
            n++;
        }
    }
    qsort(recs, n, sizeof(AccessSortRec), cmp_access_rec);

    HANDLE hf = CreateFileW(g_access_log_path, GENERIC_WRITE, FILE_SHARE_READ, NULL,
                            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        size_t pos = 0;
        DWORD nw = 0;
        if (g_ls_measured_preload_files >= 1000 && g_ls_measured_preload_mb >= 500.0) {
            int hl = _snprintf_s(wbuf, 65536, _TRUNCATE,
                                 "# preload_files=%ld preload_mb=%.0f map_mb=%.0f\n# seq\tbytes_read\traw_size\trel_path\n",
                                 g_ls_measured_preload_files, g_ls_measured_preload_mb,
                                 g_ls_measured_map_mb > 100.0 ? g_ls_measured_map_mb : 1450.0);
            if (hl > 0) pos = (size_t)hl;
        } else {
            const char* hdr = "# seq\tbytes_read\traw_size\trel_path\n";
            size_t hlen = strlen(hdr);
            memcpy(wbuf, hdr, hlen);
            pos = hlen;
        }
        for (size_t i = 0; i < n; i++) {
            uint32_t fi = recs[i].idx;
            LONG64 br = g_file_bytes_read ? g_file_bytes_read[fi] : 0;
            int ln = _snprintf_s(wbuf + pos, 65536 - pos, _TRUNCATE, "%ld\t%lld\t%llu\t%s\n",
                                 recs[i].seq, br, (unsigned long long)g_vfs.files[fi].raw_size, g_vfs.files[fi].rel_path);
            if (ln > 0) pos += (size_t)ln;
            if (pos > 60000) {
                WriteFile(hf, wbuf, (DWORD)pos, &nw, NULL);
                pos = 0;
            }
        }
        if (pos > 0) WriteFile(hf, wbuf, (DWORD)pos, &nw, NULL);
        CloseHandle(hf);
        g_last_dumped_seq = cur_seq;
    }
    free(recs);
    free(wbuf);
    ReleaseSRWLockExclusive(&g_access_dump_lock);
}

static void log_stats(const char* tag) {
    LARGE_INTEGER cur;
    QueryPerformanceCounter(&cur);
    double sec = (double)(cur.QuadPart - g_qpc_start.QuadPart) / (double)g_qpc_freq.QuadPart;
    write_log("[STATS %s @ %.2fs] attr_vfs_hit=%lld attr_fast_miss=%lld vopen=%lld unique_open=%ld vh_peak=%u gobj_ops=%lld gobj_peak=%lld vread_MB=%.1f cache_hit=%lld cache_miss=%lld prefetch=%lld zstd_in_MB=%.1f zstd_out_MB=%.1f\n",
              tag, sec, g_stat_attr_vfs_hit, g_stat_attr_fast_miss, g_stat_vopen,
              InterlockedCompareExchange(&g_open_seq_counter, 0, 0), g_vhandle_peak,
              g_stat_gobj_ops, g_stat_gobj_max,
              g_stat_vread_bytes / 1048576.0, g_stat_cache_hit, g_stat_cache_miss, g_stat_prefetch_done,
              g_stat_zstd_bytes_in / 1048576.0, g_stat_zstd_bytes_out / 1048576.0);
}

static void stop_and_dump_cpu_samples(void);

static VOID WINAPI hook_ExitProcess(UINT uExitCode) {
    InterlockedExchange(&g_prefetch_stop, 1);
    if (g_prefetch_sem) ReleaseSemaphore(g_prefetch_sem, PREFETCH_WORKERS, NULL);
    stop_and_dump_cpu_samples();
    dump_access_log(true, false);
    log_stats("EXIT");
    orig_ExitProcess(uExitCode);
}

// ============================================================================
// UE4 GObjLoaded O(1) Acceleration & LoadMap Timing Hooks
// ============================================================================
static uint8_t* g_tramp_pool = NULL;
static size_t g_tramp_used = 0;

static void* install_trampoline(void* target, void* detour, size_t stolen_len) {
    if (!target || !detour || stolen_len < 14 || stolen_len > 32) return NULL;
    if (!g_tramp_pool) {
        g_tramp_pool = (uint8_t*)VirtualAlloc(NULL, 16384, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (!g_tramp_pool) return NULL;
    }
    uint8_t* tramp = g_tramp_pool + g_tramp_used;
    g_tramp_used += (stolen_len + 16 + 15) & ~15ULL;
    memcpy(tramp, target, stolen_len);
    uint8_t* jb = tramp + stolen_len;
    jb[0] = 0xFF; jb[1] = 0x25;
    *(uint32_t*)(jb + 2) = 0;
    *(uint64_t*)(jb + 6) = (uint64_t)((uint8_t*)target + stolen_len);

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

static void seal_trampoline_pool(void) {
    if (g_tramp_pool) {
        DWORD old_prot = 0;
        VirtualProtect(g_tramp_pool, 16384, PAGE_EXECUTE_READ, &old_prot);
        FlushInstructionCache(GetCurrentProcess(), g_tramp_pool, 16384);
    }
}

static bool get_pe_signature(HMODULE mod, uint32_t* out_ts, uint32_t* out_soi) {
    if (!mod) return false;
    uint8_t* base = (uint8_t*)mod;
    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
    *out_ts = nt->FileHeader.TimeDateStamp;
    *out_soi = nt->OptionalHeader.SizeOfImage;
    return true;
}

typedef uint8_t (*PFN_LoadMap)(void*, void*, void*, void*, void*);
typedef struct {
    uintptr_t* Data;
    int32_t    Num;
    int32_t    Max;
} UE4TArray;
typedef int32_t (*PFN_TArrayAddUnique)(UE4TArray*, const uintptr_t*);
typedef int32_t (*PFN_TArrayAdd)(UE4TArray*, const uintptr_t*);

static PFN_LoadMap         orig_LoadMap = NULL;
static UE4TArray*          g_gobj_loaded = NULL;
static PFN_TArrayAdd       pfn_TArrayAdd = NULL;
static PFN_TArrayAddUnique orig_AddUnique = NULL;

// O(1) shadow hash table replacing UE4's O(N^2) GObjLoaded.AddUnique linear scan
typedef struct {
    uintptr_t key;
    int32_t   idx;
    uint32_t  gen;
} GObjSlot;

static GObjSlot*        g_gobj_ht = NULL;
static size_t           g_gobj_cap = 0;
static size_t           g_gobj_count = 0;
static uint32_t         g_gobj_gen = 1;
static int32_t          g_gobj_synced = 0;
static uintptr_t        g_gobj_first = 0;
static CRITICAL_SECTION g_gobj_cs;

static inline uint64_t hash_uobj_ptr(uintptr_t ptr) {
    uint64_t x = (uint64_t)(ptr >> 4) * 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
    x = x ^ (x >> 27);
    return x;
}

static bool gobj_ht_grow(size_t new_cap) {
    GObjSlot* nh = (GObjSlot*)calloc(new_cap, sizeof(GObjSlot));
    if (!nh) return false;
    size_t nmask = new_cap - 1;
    uint32_t gen = g_gobj_gen;
    if (g_gobj_ht) {
        for (size_t i = 0; i < g_gobj_cap; i++) {
            if (g_gobj_ht[i].gen == gen) {
                size_t p = (size_t)hash_uobj_ptr(g_gobj_ht[i].key) & nmask;
                while (nh[p].gen == gen) p = (p + 1) & nmask;
                nh[p] = g_gobj_ht[i];
            }
        }
        free(g_gobj_ht);
    }
    g_gobj_ht = nh;
    g_gobj_cap = new_cap;
    return true;
}

static void gobj_ht_reset(void) {
    g_gobj_gen++;
    if (g_gobj_gen == 0 && g_gobj_ht) {
        memset(g_gobj_ht, 0, g_gobj_cap * sizeof(GObjSlot));
        g_gobj_gen = 1;
    }
    g_gobj_count = 0;
    g_gobj_synced = 0;
    g_gobj_first = 0;
}

static int32_t gobj_ht_find(uintptr_t ptr) {
    size_t mask = g_gobj_cap - 1;
    size_t p = (size_t)hash_uobj_ptr(ptr) & mask;
    uint32_t gen = g_gobj_gen;
    while (g_gobj_ht[p].gen == gen) {
        if (g_gobj_ht[p].key == ptr) return g_gobj_ht[p].idx;
        p = (p + 1) & mask;
    }
    return -1;
}

static void gobj_ht_insert_if_new(uintptr_t ptr, int32_t idx) {
    if ((g_gobj_count + 1) * 2 >= g_gobj_cap) {
        size_t next_cap = g_gobj_cap ? (g_gobj_cap * 2) : 262144;
        if (!gobj_ht_grow(next_cap)) return;
    }
    size_t mask = g_gobj_cap - 1;
    size_t p = (size_t)hash_uobj_ptr(ptr) & mask;
    uint32_t gen = g_gobj_gen;
    while (g_gobj_ht[p].gen == gen) {
        if (g_gobj_ht[p].key == ptr) return;
        p = (p + 1) & mask;
    }
    g_gobj_ht[p].key = ptr;
    g_gobj_ht[p].idx = idx;
    g_gobj_ht[p].gen = gen;
    g_gobj_count++;
}

static void gobj_sync_unlocked(UE4TArray* arr) {
    if (!g_gobj_ht) gobj_ht_grow(262144);
    if (!arr->Data || arr->Num <= 0) {
        gobj_ht_reset();
        return;
    }
    if (arr->Num < g_gobj_synced || (g_gobj_synced > 0 && arr->Data[0] != g_gobj_first)) {
        gobj_ht_reset();
    }
    while (g_gobj_synced < arr->Num) {
        uintptr_t p = arr->Data[g_gobj_synced];
        if (p) gobj_ht_insert_if_new(p, g_gobj_synced);
        g_gobj_synced++;
    }
    g_gobj_first = arr->Data[0];
}

static int32_t hook_AddUnique(UE4TArray* arr, const uintptr_t* item_ptr) {
    if (arr != g_gobj_loaded || !pfn_TArrayAdd || !item_ptr) {
        return orig_AddUnique(arr, item_ptr);
    }
    uintptr_t ptr = *item_ptr;
    if (!ptr) {
        return orig_AddUnique(arr, item_ptr);
    }
    EnterCriticalSection(&g_gobj_cs);
    gobj_sync_unlocked(arr);
    int32_t found = gobj_ht_find(ptr);
    if (found >= 0) {
        if (found < arr->Num && arr->Data[found] == ptr) {
            InterlockedIncrement64(&g_stat_gobj_ops);
            LeaveCriticalSection(&g_gobj_cs);
            return found;
        }
        // In-place array mutation detected: rebuild cleanly
        gobj_ht_reset();
        gobj_sync_unlocked(arr);
        found = gobj_ht_find(ptr);
        if (found >= 0) {
            InterlockedIncrement64(&g_stat_gobj_ops);
            LeaveCriticalSection(&g_gobj_cs);
            return found;
        }
    }
    int32_t new_idx = pfn_TArrayAdd(arr, &ptr);
    if (new_idx >= 0 && arr->Data && new_idx < arr->Num) {
        gobj_ht_insert_if_new(ptr, new_idx);
        g_gobj_synced = arr->Num;
        g_gobj_first = arr->Data[0];
        if ((LONG64)arr->Num > g_stat_gobj_max) g_stat_gobj_max = (LONG64)arr->Num;
    }
    InterlockedIncrement64(&g_stat_gobj_ops);
    LeaveCriticalSection(&g_gobj_cs);
    return new_idx;
}

// Opt-in UE4 CPU micro-profiler detours (only installed when PROF_CPU=1 + PROF_HOOK=... present)
typedef void*   (*PFN_ProfLoadPkg)(void*, const wchar_t*, uint32_t);
typedef uint8_t (*PFN_ProfAsyncTick)(void*, bool, bool, float*);
typedef void    (*PFN_ProfEndLoad)(void);
typedef void*   (*PFN_ProfCreateExport)(void*, int32_t);
typedef void    (*PFN_ProfPreload)(void*, void*);
typedef void    (*PFN_ProfPostLoad)(void*);
typedef uint8_t (*PFN_ProfLoadFromFile)(void*, void*);
typedef void    (*PFN_ProfFlushStream)(void*, int32_t);
typedef void    (*PFN_ProfAddToWorld)(void*, void*, void*);
typedef void    (*PFN_ProfInitActors)(void*, void*, bool);
typedef void    (*PFN_ProfInitGame)(void*, void*, void*, void*);
typedef void    (*PFN_ProfGC)(uint32_t, bool);
typedef void    (*PFN_ProfInitBody)(void*, void*, void*, void*, void*, void*);
typedef void    (*PFN_ProfInitRHI)(void*);

static PFN_ProfLoadPkg      orig_ProfLoadPkg = NULL;
static PFN_ProfAsyncTick    orig_ProfAsyncTick = NULL;
static PFN_ProfEndLoad      orig_ProfEndLoad = NULL;
static PFN_ProfCreateExport orig_ProfCreateExport = NULL;
static PFN_ProfPreload      orig_ProfPreload = NULL;
static PFN_ProfPostLoad     orig_ProfPostLoad = NULL;
static PFN_ProfLoadFromFile orig_ProfLoadFromFile = NULL;
static PFN_ProfFlushStream  orig_ProfFlushStream = NULL;
static PFN_ProfAddToWorld   orig_ProfAddToWorld = NULL;
static PFN_ProfInitActors   orig_ProfInitActors = NULL;
static PFN_ProfInitGame     orig_ProfInitGame = NULL;
static PFN_ProfGC           orig_ProfGC = NULL;
static PFN_ProfInitBody     orig_ProfInitBody = NULL;
static PFN_ProfInitRHI      orig_ProfInitRHI = NULL;

#define PROF_ENTER(slot, depth_var, t0_var) \
    uint16_t* _pd = get_tls_prof_depth(); \
    uint16_t depth_var = _pd ? _pd[slot]++ : 0; \
    uint64_t t0_var = (depth_var == 0) ? qpc_now() : 0;

#define PROF_EXIT(slot, depth_var, t0_var) \
    if (_pd) _pd[slot]--; \
    InterlockedIncrement64(&g_prof_calls[slot]); \
    if (depth_var == 0) InterlockedAdd64(&g_prof_ticks[slot], (LONG64)(qpc_now() - t0_var));

static void* hook_ProfLoadPkg(void* a, const wchar_t* name, uint32_t flg) {
    PROF_ENTER(PROF_LOADPKG, d, t0);
    void* r = orig_ProfLoadPkg(a, name, flg);
    uint64_t dt = (d == 0) ? (qpc_now() - t0) : 0;
    if (_pd) _pd[PROF_LOADPKG]--;
    InterlockedIncrement64(&g_prof_calls[PROF_LOADPKG]);
    if (d == 0) {
        InterlockedAdd64(&g_prof_ticks[PROF_LOADPKG], (LONG64)dt);
        double ms = (double)dt * 1000.0 / (double)g_qpc_freq.QuadPart;
        if (ms >= 80.0 && name && (uintptr_t)name >= 0x10000) {
            write_log("[PROF_SLOW_PKG] %7.1f ms | %S\n", ms, name);
        }
    }
    return r;
}

static uint8_t hook_ProfAsyncTick(void* s, bool b1, bool b2, float* f) {
    PROF_ENTER(PROF_ASYNC_TICK, d, t0);
    uint8_t r = orig_ProfAsyncTick(s, b1, b2, f);
    PROF_EXIT(PROF_ASYNC_TICK, d, t0);
    return r;
}

static void hook_ProfEndLoad(void) {
    PROF_ENTER(PROF_ENDLOAD, d, t0);
    orig_ProfEndLoad();
    PROF_EXIT(PROF_ENDLOAD, d, t0);
}

static void* hook_ProfCreateExport(void* s, int32_t idx) {
    PROF_ENTER(PROF_CREATEEXPORT, d, t0);
    void* r = orig_ProfCreateExport(s, idx);
    PROF_EXIT(PROF_CREATEEXPORT, d, t0);
    return r;
}

static void hook_ProfPreload(void* s, void* obj) {
    PROF_ENTER(PROF_PRELOAD, d, t0);
    orig_ProfPreload(s, obj);
    PROF_EXIT(PROF_PRELOAD, d, t0);
}

static void hook_ProfPostLoad(void* s) {
    PROF_ENTER(PROF_POSTLOAD, d, t0);
    orig_ProfPostLoad(s);
    PROF_EXIT(PROF_POSTLOAD, d, t0);
}

static uint8_t hook_ProfLoadFromFile(void* s, void* fn) {
    PROF_ENTER(PROF_LOADFROMFILE, d, t0);
    uint8_t r = orig_ProfLoadFromFile(s, fn);
    PROF_EXIT(PROF_LOADFROMFILE, d, t0);
    return r;
}

static void hook_ProfFlushStream(void* s, int32_t t) {
    PROF_ENTER(PROF_FLUSHSTREAM, d, t0);
    orig_ProfFlushStream(s, t);
    PROF_EXIT(PROF_FLUSHSTREAM, d, t0);
}

static void hook_ProfAddToWorld(void* s, void* lvl, void* xform) {
    PROF_ENTER(PROF_ADDTOWORLD, d, t0);
    orig_ProfAddToWorld(s, lvl, xform);
    PROF_EXIT(PROF_ADDTOWORLD, d, t0);
}

static void hook_ProfInitActors(void* s, void* url, bool rst) {
    PROF_ENTER(PROF_INITACTORS, d, t0);
    orig_ProfInitActors(s, url, rst);
    PROF_EXIT(PROF_INITACTORS, d, t0);
}

static void hook_ProfInitGame(void* s, void* m, void* opt, void* err) {
    PROF_ENTER(PROF_INITGAME, d, t0);
    orig_ProfInitGame(s, m, opt, err);
    PROF_EXIT(PROF_INITGAME, d, t0);
}

static void hook_ProfGC(uint32_t flg, bool full) {
    PROF_ENTER(PROF_GC, d, t0);
    orig_ProfGC(flg, full);
    PROF_EXIT(PROF_GC, d, t0);
}

static void hook_ProfInitBody(void* s, void* a, void* b, void* c, void* e, void* f) {
    PROF_ENTER(PROF_INITBODY, d, t0);
    orig_ProfInitBody(s, a, b, c, e, f);
    PROF_EXIT(PROF_INITBODY, d, t0);
}

static void hook_ProfInitRHI(void* s) {
    PROF_ENTER(PROF_INITRHI, d, t0);
    orig_ProfInitRHI(s);
    PROF_EXIT(PROF_INITRHI, d, t0);
}

// Native ARK Loading Screen real progress bar & PrimalGameData ETA hooks
typedef struct {
    wchar_t* Data;
    int32_t  Num;
    int32_t  Max;
} UEFString;

typedef float   (*PFN_LS_BaseProgress)(void* self);
typedef void*   (*PFN_LS_LoadAsset)(void* self, void* out_FText);
typedef int32_t (*PFN_WCharAddUninit)(UEFString* arr, int32_t count);
typedef void*   (*PFN_FTextFromString)(void* out_FText, UEFString* moved_str);

static PFN_LS_BaseProgress orig_LS_BaseProgress = NULL;
static PFN_LS_BaseProgress orig_LS_GameProgress = NULL;
static PFN_LS_LoadAsset    orig_LS_LoadAsset = NULL;
static PFN_LS_LoadAsset    orig_LS_GameLoadAsset = NULL;
static PFN_WCharAddUninit  pfn_WCharAddUninit = NULL;
static PFN_FTextFromString pfn_FTextFromString = NULL;

static SRWLOCK       g_ls_lock = SRWLOCK_INIT;
static volatile LONG g_ls_loadmap_count = 0;
static volatile LONG g_ls_in_loadmap = 0;
static LONG          g_ls_menu_files = 918;
static LONG64        g_ls_menu_bytes = 240LL * 1048576LL;
static LONG          g_ls_exp_preload_files = 32062;
static double        g_ls_exp_preload_mb = 10139.0;
static double        g_ls_exp_map_mb = 1447.0;
static uint64_t      g_ls_ui_start_qpc = 0;
static double        g_ls_ui_start_p = 0.0;
static uint64_t      g_ls_map_start_qpc = 0;
static LONG64        g_ls_map_start_bytes = 0;
static float         g_ls_last_pct = 0.0f;
static bool          g_ls_hooks_active = false;
static int           g_ls_bar_patched = 0;

static void calibrate_loading_screen_from_access_log(void) {
    if (!g_access_log_path[0]) return;
    HANDLE hf = CreateFileW(g_access_log_path, GENERIC_READ, FILE_SHARE_READ, NULL,
                            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return;
    char* buf = (char*)malloc(65536);
    if (!buf) { CloseHandle(hf); return; }

    LONG lines = 0;
    uint64_t total_bytes = 0;
    int col = 0;
    bool comment = false;
    bool line_start = true;
    bool first_chunk = true;
    bool got_exact_hdr = false;
    uint64_t col1_val = 0;
    DWORD nr = 0;
    while (ReadFile(hf, buf, 65535, &nr, NULL) && nr > 0) {
        buf[nr] = 0;
        if (first_chunk) {
            first_chunk = false;
            const char* hp = buf;
            if (nr >= 3 && (uint8_t)hp[0] == 0xEF && (uint8_t)hp[1] == 0xBB && (uint8_t)hp[2] == 0xBF) hp += 3;
            long pf = 0;
            double pmb = 0.0, mmb = 0.0;
            if (sscanf(hp, "# preload_files=%ld preload_mb=%lf map_mb=%lf", &pf, &pmb, &mmb) == 3 &&
                pf >= 1000 && pmb >= 500.0) {
                g_ls_exp_preload_files = (LONG)pf;
                g_ls_exp_preload_mb = pmb;
                if (mmb >= 100.0) g_ls_exp_map_mb = mmb;
                got_exact_hdr = true;
            }
        }
        for (DWORD i = 0; i < nr; i++) {
            char c = buf[i];
            if (line_start) {
                line_start = false;
                comment = (c == '#' || c == '\r' || c == '\n');
                col = 0;
                col1_val = 0;
            }
            if (c == '\n') {
                if (!comment && col >= 2) {
                    lines++;
                    total_bytes += col1_val;
                }
                line_start = true;
            } else if (!comment) {
                if (c == '\t') {
                    col++;
                } else if (col == 1 && c >= '0' && c <= '9') {
                    col1_val = col1_val * 10ULL + (uint64_t)(c - '0');
                }
            }
        }
    }
    free(buf);
    CloseHandle(hf);

    g_ls_prev_access_lines = lines;
    double total_mb = (double)total_bytes / 1048576.0;
    if (!got_exact_hdr && lines >= 5000 && total_mb >= 1000.0) {
        LONG est_files = lines - 1079;
        if (est_files < 2000) est_files = 2000;
        g_ls_exp_preload_files = est_files;
        double est_pre = (total_mb - 240.0) * 0.875;
        if (est_pre < 500.0) est_pre = 500.0;
        g_ls_exp_preload_mb = est_pre;
        double est_map = (total_mb - 240.0) * 0.125;
        if (est_map < 250.0) est_map = 250.0;
        g_ls_exp_map_mb = est_map;
    }
}

static bool compute_loading_status(float* out_pct, wchar_t* out_text, size_t text_cap) {
    LONG lm_cnt = InterlockedCompareExchange(&g_ls_loadmap_count, 0, 0);
    LONG in_lm  = InterlockedCompareExchange(&g_ls_in_loadmap, 0, 0);
    // Keep ARK's default behavior during initial MainMenu boot (<1s)
    if (lm_cnt == 0 || (lm_cnt == 1 && in_lm != 0)) return false;

    LONG   uopen = InterlockedCompareExchange(&g_open_seq_counter, 0, 0);
    LONG64 vread = InterlockedCompareExchange64(&g_stat_vread_bytes, 0, 0);

    AcquireSRWLockExclusive(&g_ls_lock);
    float pct = g_ls_last_pct;
    bool active = false;

    if (in_lm != 0 && lm_cnt >= 2) {
        // Phase 2: World LoadMap (85% -> 99%)
        active = true;
        double map_mb = (double)(vread - g_ls_map_start_bytes) / 1048576.0;
        if (map_mb < 0.0) map_mb = 0.0;
        double map_sec = g_ls_map_start_qpc ?
            (double)(qpc_now() - g_ls_map_start_qpc) / (double)g_qpc_freq.QuadPart : 0.0;
        double p_io = map_mb / g_ls_exp_map_mb;
        if (p_io > 1.0) p_io = 1.0;
        double p_init = map_sec / 8.0;
        if (p_init > 1.0) p_init = 1.0;
        float cur = 0.85f + (float)(0.07 * p_io + 0.07 * p_init);
        if (cur > 0.99f) cur = 0.99f;
        if (cur > pct) pct = cur;
        g_ls_last_pct = pct;

        if (out_text && text_cap > 0) {
            int ipct = (int)(pct * 100.0f + 0.5f);
            if (p_io < 0.85) {
                swprintf(out_text, text_cap,
                         L"Cargando mapa  %d%%  |  +%.2f GB  |  Paquetes del mundo",
                         ipct, map_mb / 1024.0);
            } else {
                swprintf(out_text, text_cap,
                         L"Cargando mapa  %d%%  |  Inicializando mundo y actores...",
                         ipct);
            }
        }
    } else if (lm_cnt >= 1 && in_lm == 0) {
        // Phase 1: PrimalGameData global preload (1% -> 85%)
        LONG files_done = uopen - g_ls_menu_files;
        double mb_done = (double)(vread - g_ls_menu_bytes) / 1048576.0;
        if (files_done < 0) files_done = 0;
        if (mb_done < 0.0) mb_done = 0.0;

        if (files_done >= 20 || mb_done >= 10.0) {
            active = true;
            double p_files = (double)files_done / (double)g_ls_exp_preload_files;
            double p_mb    = mb_done / g_ls_exp_preload_mb;
            double p_raw   = 0.5 * p_files + 0.5 * p_mb;
            double p = p_raw;
            if (p > 0.96) {
                double over = p - 0.96;
                p = 0.96 + 0.03 * (over / (over + 0.25));
            }
            if (p < 0.0) p = 0.0;
            if (p > 0.99) p = 0.99;

            uint64_t now = qpc_now();
            if (g_ls_ui_start_qpc == 0) {
                g_ls_ui_start_qpc = now;
                g_ls_ui_start_p = p;
            }
            double ui_sec = (double)(now - g_ls_ui_start_qpc) / (double)g_qpc_freq.QuadPart;

            float cur = 0.01f + (float)(p * 0.84);
            if (cur > 0.85f) cur = 0.85f;
            if (cur > pct) pct = cur;
            g_ls_last_pct = pct;

            if (out_text && text_cap > 0) {
                int ipct = (int)(pct * 100.0f + 0.5f);
                LONG shown_total = (files_done > g_ls_exp_preload_files) ? files_done : g_ls_exp_preload_files;
                double shown_gb = (mb_done > g_ls_exp_preload_mb) ? mb_done : g_ls_exp_preload_mb;
                double dp = p - g_ls_ui_start_p;
                if (ui_sec >= 2.0 && dp >= 0.025) {
                    double rate = dp / ui_sec;
                    double rem_s = (1.0 - p) / rate + 8.0;
                    if (rem_s < 1.0) rem_s = 1.0;
                    if (rem_s > 600.0) rem_s = 600.0;
                    swprintf(out_text, text_cap,
                             L"PrimalGameData  %d%%  |  %ld/%ld  |  %.1f/%.1f GB  |  ~%ds",
                             ipct, files_done, shown_total,
                             mb_done / 1024.0, shown_gb / 1024.0, (int)(rem_s + 0.5));
                } else {
                    swprintf(out_text, text_cap,
                             L"PrimalGameData  %d%%  |  %ld/%ld  |  %.1f/%.1f GB",
                             ipct, files_done, shown_total,
                             mb_done / 1024.0, shown_gb / 1024.0);
                }
            }
        }
    }

    ReleaseSRWLockExclusive(&g_ls_lock);
    if (!active) return false;
    if (out_pct) *out_pct = pct;
    return true;
}

static float hook_LS_BaseProgress(void* self) {
    float orig_val = orig_LS_BaseProgress ? orig_LS_BaseProgress(self) : 0.0f;
    float pct = 0.0f;
    if (compute_loading_status(&pct, NULL, 0)) return pct;
    return orig_val;
}

static float hook_LS_GameProgress(void* self) {
    float orig_val = orig_LS_GameProgress ? orig_LS_GameProgress(self) : 0.0f;
    float pct = 0.0f;
    if (compute_loading_status(&pct, NULL, 0)) return pct;
    return orig_val;
}

static void* build_ue_ftext(void* out_FText, const wchar_t* wbuf) {
    UEFString tmp = { NULL, 0, 0 };
    int32_t len_null = (int32_t)(wcslen(wbuf) + 1);
    pfn_WCharAddUninit(&tmp, len_null);
    if (tmp.Data) {
        memcpy(tmp.Data, wbuf, (size_t)len_null * sizeof(wchar_t));
        return pfn_FTextFromString(out_FText, &tmp);
    }
    return NULL;
}

static void* hook_LS_LoadAsset(void* self, void* out_FText) {
    if (pfn_WCharAddUninit && pfn_FTextFromString) {
        wchar_t wbuf[256];
        if (compute_loading_status(NULL, wbuf, 256)) {
            void* res = build_ue_ftext(out_FText, wbuf);
            if (res) return res;
        }
    }
    return orig_LS_LoadAsset(self, out_FText);
}

static void* hook_LS_GameLoadAsset(void* self, void* out_FText) {
    if (pfn_WCharAddUninit && pfn_FTextFromString) {
        wchar_t wbuf[256];
        if (compute_loading_status(NULL, wbuf, 256)) {
            void* res = build_ue_ftext(out_FText, wbuf);
            if (res) return res;
        }
    }
    return orig_LS_GameLoadAsset(self, out_FText);
}

static void init_sampler_module_bounds(void) {
    HMODULE exe = GetModuleHandleW(NULL);
    if (exe) {
        uint8_t* b = (uint8_t*)exe;
        PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)b;
        if (dos->e_magic == IMAGE_DOS_SIGNATURE) {
            PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)(b + dos->e_lfanew);
            if (nt->Signature == IMAGE_NT_SIGNATURE) {
                g_exe_base_addr = (uintptr_t)b;
                g_exe_end_addr = g_exe_base_addr + nt->OptionalHeader.SizeOfImage;
                PIMAGE_SECTION_HEADER sec = IMAGE_FIRST_SECTION(nt);
                for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++) {
                    if (memcmp(sec[i].Name, ".text", 5) == 0) {
                        g_exe_text_start = g_exe_base_addr + sec[i].VirtualAddress;
                        uint32_t vsz = sec[i].Misc.VirtualSize ? sec[i].Misc.VirtualSize : sec[i].SizeOfRawData;
                        g_exe_text_end = g_exe_text_start + vsz;
                        break;
                    }
                }
                if (!g_exe_text_start) {
                    g_exe_text_start = g_exe_base_addr;
                    g_exe_text_end = g_exe_end_addr;
                }
            }
        }
    }
    if (g_dll_hinst) {
        uint8_t* d = (uint8_t*)g_dll_hinst;
        PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)d;
        if (dos->e_magic == IMAGE_DOS_SIGNATURE) {
            PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)(d + dos->e_lfanew);
            if (nt->Signature == IMAGE_NT_SIGNATURE) {
                g_dll_base_addr = (uintptr_t)d;
                g_dll_soi = nt->OptionalHeader.SizeOfImage;
                g_dll_end_addr = g_dll_base_addr + g_dll_soi;
            }
        }
    }
}

static DWORD WINAPI cpu_sampler_thread(LPVOID param) {
    (void)param;
    uint64_t stk[128];
    __attribute__((aligned(16))) CONTEXT ctx;
    HANDLE self_proc = GetCurrentProcess();
    LONG64 last_vread = 0;
    LONG last_vopen = 0;
    uint32_t last_vfs_ms = 0;

    while (!InterlockedCompareExchange(&g_sample_stop, 0, 0)) {
        Sleep(1);
        LONG idx = InterlockedCompareExchange(&g_sample_count, 0, 0);
        if (idx >= MAX_CPU_SAMPLES) break;

        DWORD prev_susp = SuspendThread(g_sample_target_thread);
        if (prev_susp == (DWORD)-1) continue;
        memset(&ctx, 0, sizeof(ctx));
        ctx.ContextFlags = CONTEXT_CONTROL;
        BOOL ok = GetThreadContext(g_sample_target_thread, &ctx);
        SIZE_T nread = 0;
        if (ok && ctx.Rsp) {
            ReadProcessMemory(self_proc, (LPCVOID)ctx.Rsp, stk, sizeof(stk), &nread);
        }
        ResumeThread(g_sample_target_thread);
        if (!ok) continue;

        LARGE_INTEGER now;
        QueryPerformanceCounter(&now);
        uint32_t ms = (uint32_t)((double)(now.QuadPart - g_qpc_start.QuadPart) * 1000.0 / (double)g_qpc_freq.QuadPart);

        LONG cur_vopen = InterlockedCompareExchange(&g_open_seq_counter, 0, 0);
        LONG64 cur_vread = InterlockedCompareExchange64(&g_stat_vread_bytes, 0, 0);
        if (cur_vopen != last_vopen || cur_vread != last_vread) {
            last_vopen = cur_vopen;
            last_vread = cur_vread;
            last_vfs_ms = ms;
        }

        uint16_t flags = 0;
        if (InterlockedCompareExchange(&g_ls_in_loadmap, 0, 0)) flags |= 0x0001U;
        if (ms - last_vfs_ms <= 2500U) flags |= 0x0002U;

        uint32_t rip_rva = 0xFFFFFFFFU;
        uintptr_t rip = (uintptr_t)ctx.Rip;
        if (rip >= g_exe_base_addr && rip < g_exe_end_addr) {
            rip_rva = (uint32_t)(rip - g_exe_base_addr);
        } else if (rip >= g_dll_base_addr && rip < g_dll_end_addr) {
            rip_rva = (uint32_t)(rip - g_dll_base_addr);
            flags |= 0x0004U;
        } else {
            flags |= 0x0008U;
        }

        CpuSampleRec* rec = &g_samples[idx];
        rec->ms_since_start = ms;
        rec->loadmap_seq = (uint16_t)InterlockedCompareExchange(&g_ls_loadmap_count, 0, 0);
        rec->flags = flags;
        rec->rip_rva = rip_rva;
        rec->callers[0] = rec->callers[1] = rec->callers[2] = rec->callers[3] = rec->callers[4] = 0;

        uint32_t nc = 0;
        size_t nq = nread / sizeof(uint64_t);
        for (size_t i = 0; i < nq && nc < 5; i++) {
            uintptr_t a = (uintptr_t)stk[i];
            if (a >= g_exe_text_start && a < g_exe_text_end) {
                uint32_t rva = (uint32_t)(a - g_exe_base_addr);
                if (rva == rip_rva) continue;
                bool dup = false;
                for (uint32_t j = 0; j < nc; j++) {
                    if (rec->callers[j] == rva) { dup = true; break; }
                }
                if (!dup) rec->callers[nc++] = rva;
            }
        }
        InterlockedIncrement(&g_sample_count);
    }
    return 0;
}

static void start_cpu_sampler_on_game_thread(void) {
    if (!g_sample_cpu || g_sample_thread) return;
    if (!g_samples) {
        g_samples = (CpuSampleRec*)VirtualAlloc(NULL, MAX_CPU_SAMPLES * sizeof(CpuSampleRec),
                                                MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!g_samples) return;
    }
    if (!DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(),
                         &g_sample_target_thread, THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT, FALSE, 0)) {
        return;
    }
    InterlockedExchange(&g_sample_stop, 0);
    g_sample_thread = CreateThread(NULL, 65536, cpu_sampler_thread, NULL, 0, NULL);
    if (g_sample_thread) {
        SetThreadPriority(g_sample_thread, THREAD_PRIORITY_HIGHEST);
        write_log("[SAMPLER] 1 kHz GameThread CPU sampler started (tid=%lu, text=0x%llx..0x%llx)\n",
                  (unsigned long)GetCurrentThreadId(),
                  (unsigned long long)(g_exe_text_start - g_exe_base_addr),
                  (unsigned long long)(g_exe_text_end - g_exe_base_addr));
    }
}

static void stop_and_dump_cpu_samples(void) {
    if (!g_sample_cpu || !g_samples) return;
    if (InterlockedCompareExchange(&g_sample_dumped, 1, 0) != 0) return;
    InterlockedExchange(&g_sample_stop, 1);
    if (g_sample_thread) {
        WaitForSingleObject(g_sample_thread, 250);
        CloseHandle(g_sample_thread);
        g_sample_thread = NULL;
    }
    if (g_sample_target_thread) {
        CloseHandle(g_sample_target_thread);
        g_sample_target_thread = NULL;
    }
    uint32_t cnt = (uint32_t)InterlockedCompareExchange(&g_sample_count, 0, 0);
    if (cnt == 0 || !g_sample_path[0]) return;
    HANDLE hf = CreateFileW(g_sample_path, GENERIC_WRITE, FILE_SHARE_READ, NULL,
                            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return;
    CpuSampleHdr hdr;
    memcpy(hdr.magic, "ARKSMP01", 8);
    hdr.exe_ts = g_cur_exe_ts;
    hdr.exe_soi = g_cur_exe_soi;
    hdr.dll_soi = g_dll_soi;
    hdr.count = cnt;
    hdr.reserved = 0;
    DWORD bw = 0;
    WriteFile(hf, &hdr, sizeof(hdr), &bw, NULL);
    WriteFile(hf, g_samples, cnt * (DWORD)sizeof(CpuSampleRec), &bw, NULL);
    CloseHandle(hf);
    write_log("[SAMPLER] Dumped %u CPU samples -> %S\n", cnt, g_sample_path);
}

static void log_fname_stats(void);

static uint8_t hook_LoadMap(void* self, void* wc, void* url, void* pend, void* err) {
    if (g_sample_cpu && !g_sample_thread && !g_sample_dumped) {
        start_cpu_sampler_on_game_thread();
    }
    LARGE_INTEGER t0, t1;
    QueryPerformanceCounter(&t0);
    LONG lm_num = InterlockedIncrement(&g_ls_loadmap_count);
    LONG cur_uopen = InterlockedCompareExchange(&g_open_seq_counter, 0, 0);
    LONG64 cur_vread = InterlockedCompareExchange64(&g_stat_vread_bytes, 0, 0);
    AcquireSRWLockExclusive(&g_ls_lock);
    if (lm_num == 2 && cur_uopen > g_ls_menu_files + 1000) {
        g_ls_measured_preload_files = cur_uopen - g_ls_menu_files;
        g_ls_measured_preload_mb = (double)(cur_vread - g_ls_menu_bytes) / 1048576.0;
    }
    g_ls_map_start_qpc = (uint64_t)t0.QuadPart;
    g_ls_map_start_bytes = cur_vread;
    ReleaseSRWLockExclusive(&g_ls_lock);
    InterlockedExchange(&g_ls_in_loadmap, 1);

    write_log("[UE4] UEngine::LoadMap START\n");
    log_stats("LoadMap_START");
    log_prof_window("BEFORE_LOADMAP");
    uint8_t r = orig_LoadMap(self, wc, url, pend, err);
    QueryPerformanceCounter(&t1);

    InterlockedExchange(&g_ls_in_loadmap, 0);
    LONG64 end_vread = InterlockedCompareExchange64(&g_stat_vread_bytes, 0, 0);
    AcquireSRWLockExclusive(&g_ls_lock);
    if (lm_num == 1) {
        g_ls_menu_files = InterlockedCompareExchange(&g_open_seq_counter, 0, 0);
        g_ls_menu_bytes = end_vread;
        g_ls_ui_start_qpc = 0;
        g_ls_last_pct = 0.0f;
    } else {
        if (lm_num == 2 && end_vread > g_ls_map_start_bytes) {
            g_ls_measured_map_mb = (double)(end_vread - g_ls_map_start_bytes) / 1048576.0;
        }
        g_ls_ui_start_qpc = 0;
        g_ls_last_pct = 0.0f;
    }
    ReleaseSRWLockExclusive(&g_ls_lock);

    double ms = (double)(t1.QuadPart - t0.QuadPart) * 1000.0 / (double)g_qpc_freq.QuadPart;
    write_log("[UE4] UEngine::LoadMap END (%.2f s, ok=%u)\n", ms / 1000.0, (unsigned)r);
    log_fname_stats();
    log_stats("LoadMap_END");
    log_prof_window("DURING_LOADMAP");
    dump_access_log(false, false);
    if (g_sample_cpu && lm_num >= 2) {
        stop_and_dump_cpu_samples();
    }
    return r;
}

// ============================================================================
// Phase A CPU Fast-Paths: MSVCR120 Lock-Free ASCII IAT, Stristr_W, FName O(1)
// ============================================================================
typedef int (__cdecl *PFN_toupper)(int);
typedef int (__cdecl *PFN_tolower)(int);
typedef wint_t (__cdecl *PFN_towupper)(wint_t);
typedef wint_t (__cdecl *PFN_towlower)(wint_t);
typedef int (__cdecl *PFN_stricmp)(const char*, const char*);
typedef int (__cdecl *PFN_strnicmp)(const char*, const char*, size_t);
typedef int (__cdecl *PFN_wcsnicmp)(const wchar_t*, const wchar_t*, size_t);
typedef wchar_t* (__cdecl *PFN_wcsncpy)(wchar_t*, const wchar_t*, size_t);

static PFN_toupper  orig_crt_toupper  = NULL;
static PFN_tolower  orig_crt_tolower  = NULL;
static PFN_towupper orig_crt_towupper = NULL;
static PFN_towlower orig_crt_towlower = NULL;
static PFN_stricmp  orig_crt_stricmp  = NULL;
static PFN_strnicmp orig_crt_strnicmp = NULL;
static PFN_wcsnicmp orig_crt_wcsnicmp = NULL;
static PFN_wcsncpy  orig_crt_wcsncpy  = NULL;
static int          g_msvcr_patched   = 0;

static int __cdecl hook_crt_toupper(int c) {
    if ((unsigned)c < 128U) return (c >= 'a' && c <= 'z') ? (c - 32) : c;
    return orig_crt_toupper(c);
}

static int __cdecl hook_crt_tolower(int c) {
    if ((unsigned)c < 128U) return (c >= 'A' && c <= 'Z') ? (c + 32) : c;
    return orig_crt_tolower(c);
}

static wint_t __cdecl hook_crt_towupper(wint_t c) {
    if (c < 128U) return (c >= L'a' && c <= L'z') ? (wint_t)(c - 32) : c;
    return orig_crt_towupper(c);
}

static wint_t __cdecl hook_crt_towlower(wint_t c) {
    if (c < 128U) return (c >= L'A' && c <= L'Z') ? (wint_t)(c + 32) : c;
    return orig_crt_towlower(c);
}

static int __cdecl hook_crt_stricmp(const char* a, const char* b) {
    for (;;) {
        unsigned char ca = (unsigned char)*a;
        unsigned char cb = (unsigned char)*b;
        if ((ca | cb) >= 0x80U) return orig_crt_stricmp(a, b);
        if (ca >= 'A' && ca <= 'Z') ca += 32;
        if (cb >= 'A' && cb <= 'Z') cb += 32;
        if (ca != cb) return (int)ca - (int)cb;
        if (ca == 0) return 0;
        a++; b++;
    }
}

static int __cdecl hook_crt_strnicmp(const char* a, const char* b, size_t n) {
    while (n > 0) {
        unsigned char ca = (unsigned char)*a;
        unsigned char cb = (unsigned char)*b;
        if ((ca | cb) >= 0x80U) return orig_crt_strnicmp(a, b, n);
        if (ca >= 'A' && ca <= 'Z') ca += 32;
        if (cb >= 'A' && cb <= 'Z') cb += 32;
        if (ca != cb) return (int)ca - (int)cb;
        if (ca == 0) return 0;
        a++; b++; n--;
    }
    return 0;
}

static int __cdecl hook_crt_wcsnicmp(const wchar_t* a, const wchar_t* b, size_t n) {
    while (n > 0) {
        uint16_t ca = (uint16_t)*a;
        uint16_t cb = (uint16_t)*b;
        if ((ca | cb) >= 0x80U) return orig_crt_wcsnicmp(a, b, n);
        if (ca >= 'A' && ca <= 'Z') ca += 32;
        if (cb >= 'A' && cb <= 'Z') cb += 32;
        if (ca != cb) return (int)ca - (int)cb;
        if (ca == 0) return 0;
        a++; b++; n--;
    }
    return 0;
}

static wchar_t* __cdecl hook_crt_wcsncpy(wchar_t* dst, const wchar_t* src, size_t count) {
    wchar_t* d = dst;
    while (count > 0) {
        wchar_t ch = *src;
        if (!ch) {
            memset(d, 0, count * sizeof(wchar_t));
            break;
        }
        *d++ = ch;
        src++;
        count--;
    }
    return dst;
}

// Direct hook for TCString<wchar_t>::Stristr (eliminates per-char MSVCR120!towupper + _wcsnicmp)
typedef const wchar_t* (*PFN_StristrW)(const wchar_t* str, const wchar_t* find);
static PFN_StristrW orig_StristrW = NULL;

static const wchar_t* hook_StristrW(const wchar_t* str, const wchar_t* find) {
    if (!str) return NULL;
    if (!find || !*find) return orig_StristrW(str, find);
    uint16_t find_lo[256];
    size_t flen = 0;
    for (; ; flen++) {
        uint16_t fc = (uint16_t)find[flen];
        if (fc == 0) break;
        if (fc >= 0x80U || flen >= 256) return orig_StristrW(str, find);
        if (fc >= 'A' && fc <= 'Z') fc += 32;
        find_lo[flen] = fc;
    }
    uint16_t f0_lo = find_lo[0];
    uint16_t f0_hi = (f0_lo >= 'a' && f0_lo <= 'z') ? (uint16_t)(f0_lo - 32) : f0_lo;
    const wchar_t* p = str;
    for (;;) {
        uint16_t c = (uint16_t)*p;
        if (c == 0) return NULL;
        if (c >= 0x80U) return orig_StristrW(p, find);
        if (c == f0_lo || c == f0_hi) {
            size_t k = 1;
            for (; k < flen; k++) {
                uint16_t sc = (uint16_t)p[k];
                if (sc >= 0x80U) return orig_StristrW(p, find);
                if (sc >= 'A' && sc <= 'Z') sc += 32;
                if (sc != find_lo[k]) break;
            }
            if (k == flen) return p;
        }
        p++;
    }
}

// Lock-free O(1) read hash table accelerating FName::InitInternal_FindOrAddNameEntry<char>
// (UE 4.5 FName::NameHash has only 4,096 buckets for >500k FNames)
typedef struct UE4FNameEntry {
    int32_t Index;                  // +0x00: bit 0 = bIsWide, (Index >> 1) = NameIndex
    uint32_t _pad;                  // +0x04
    struct UE4FNameEntry* HashNext; // +0x08
    char AnsiName[1];               // +0x10: NUL-terminated ANSI name
} UE4FNameEntry;

#define FNAME_HT_CAP      (1U << 20)
#define FNAME_HT_MASK     (FNAME_HT_CAP - 1U)
#define FNAME_HT_MAX_FILL 750000U

typedef struct {
    uint64_t       hash;
    UE4FNameEntry* entry;
} FNameFastSlot;

typedef uint8_t (*PFN_FNameInitAnsi)(const char* in_name, int32_t find_type, uint64_t r8_unused, int32_t* out_index);
typedef void*   (*PFN_FNameGetNames)(void);

static PFN_FNameInitAnsi orig_FNameInitAnsi = NULL;
static PFN_FNameGetNames pfn_FNameGetNames  = NULL;
static FNameFastSlot*    g_fname_ht         = NULL;
static SRWLOCK           g_fname_lock       = SRWLOCK_INIT;
static uint32_t          g_fname_ht_count   = 0;
static uint64_t          g_stat_fname_hit   = 0;
static uint64_t          g_stat_fname_miss  = 0;

static inline uint64_t hash_ascii_ci(const char* s, bool* has_non_ascii) {
    uint64_t h = 14695981039346656037ULL;
    while (*s) {
        unsigned char c = (unsigned char)*s++;
        if (c >= 0x80U) { *has_non_ascii = true; return 0; }
        if (c >= 'A' && c <= 'Z') c += 32;
        h ^= (uint64_t)c;
        h *= 1099511628211ULL;
    }
    return h ? h : 1ULL;
}

static inline bool ascii_ieq(const char* a, const char* b) {
    for (;;) {
        unsigned char ca = (unsigned char)*a++;
        unsigned char cb = (unsigned char)*b++;
        if (ca != cb) {
            if (ca >= 'A' && ca <= 'Z') ca += 32;
            if (cb >= 'A' && cb <= 'Z') cb += 32;
            if (ca != cb) return false;
        }
        if (ca == 0) return true;
    }
}

static uint8_t hook_FNameInitAnsi(const char* in_name, int32_t find_type, uint64_t r8_unused, int32_t* out_index) {
    if (!in_name || !out_index || *out_index >= 0 || find_type == 2 || !g_fname_ht || !pfn_FNameGetNames) {
        return orig_FNameInitAnsi(in_name, find_type, r8_unused, out_index);
    }
    bool non_ascii = false;
    uint64_t h = hash_ascii_ci(in_name, &non_ascii);
    if (non_ascii) {
        return orig_FNameInitAnsi(in_name, find_type, r8_unused, out_index);
    }

    // Wait-free O(1) probe (x86-64 TSO: writer stores hash before InterlockedExchangePointer on entry)
    uint32_t slot = (uint32_t)h & FNAME_HT_MASK;
    for (;;) {
        UE4FNameEntry* ent = *(UE4FNameEntry* volatile*)&g_fname_ht[slot].entry;
        if (!ent) break;
        __asm__ volatile("" ::: "memory");
        if (g_fname_ht[slot].hash == h && ascii_ieq(ent->AnsiName, in_name)) {
            *out_index = ent->Index >> 1;
            g_stat_fname_hit++;
            return 1;
        }
        slot = (slot + 1U) & FNAME_HT_MASK;
    }

    uint8_t ok = orig_FNameInitAnsi(in_name, find_type, r8_unused, out_index);
    g_stat_fname_miss++;
    if (ok && *out_index >= 0 && g_fname_ht_count < FNAME_HT_MAX_FILL) {
        void* names = pfn_FNameGetNames();
        if (names) {
            int32_t n_idx = *out_index;
            int32_t num_elems = *(int32_t*)((uint8_t*)names + 0x800);
            if (n_idx < num_elems) {
                uint32_t chunk = (uint32_t)n_idx >> 14;
                uint32_t within = (uint32_t)n_idx & 0x3FFFU;
                UE4FNameEntry** chunk_arr = ((UE4FNameEntry***)names)[chunk];
                UE4FNameEntry* ent = chunk_arr ? chunk_arr[within] : NULL;
                if (ent && (ent->Index & 1) == 0 && (ent->Index >> 1) == n_idx) {
                    AcquireSRWLockExclusive(&g_fname_lock);
                    if (g_fname_ht_count < FNAME_HT_MAX_FILL) {
                        uint32_t wslot = (uint32_t)h & FNAME_HT_MASK;
                        for (;;) {
                            UE4FNameEntry* cur = g_fname_ht[wslot].entry;
                            if (!cur) {
                                g_fname_ht[wslot].hash = h;
                                InterlockedExchangePointer((PVOID volatile*)&g_fname_ht[wslot].entry, ent);
                                g_fname_ht_count++;
                                break;
                            }
                            if (cur == ent || (g_fname_ht[wslot].hash == h && ascii_ieq(cur->AnsiName, ent->AnsiName))) {
                                break;
                            }
                            wslot = (wslot + 1U) & FNAME_HT_MASK;
                        }
                    }
                    ReleaseSRWLockExclusive(&g_fname_lock);
                }
            }
        }
    }
    return ok;
}

static void log_fname_stats(void) {
    if (orig_FNameInitAnsi) {
        write_log("[FNAME_O1] hits=%llu misses=%llu unique=%u/%u\n",
                  (unsigned long long)g_stat_fname_hit, (unsigned long long)g_stat_fname_miss,
                  (unsigned)g_fname_ht_count, (unsigned)FNAME_HT_CAP);
    }
}

static void patch_iat(HMODULE mod) {
    uint8_t* base = (uint8_t*)mod;
    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return;
    PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return;
    IMAGE_DATA_DIRECTORY dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!dir.VirtualAddress) return;
    PIMAGE_IMPORT_DESCRIPTOR imp = (PIMAGE_IMPORT_DESCRIPTOR)(base + dir.VirtualAddress);

    for (; imp->Name; imp++) {
        const char* dll = (const char*)(base + imp->Name);
        bool is_k32 = (_stricmp(dll, "KERNEL32.dll") == 0);
        bool is_crt = (_stricmp(dll, "MSVCR120.dll") == 0);
        if (!is_k32 && !is_crt) continue;
        PIMAGE_THUNK_DATA oft = (PIMAGE_THUNK_DATA)(base + (imp->OriginalFirstThunk ? imp->OriginalFirstThunk : imp->FirstThunk));
        PIMAGE_THUNK_DATA ft  = (PIMAGE_THUNK_DATA)(base + imp->FirstThunk);
        for (; oft->u1.AddressOfData; oft++, ft++) {
            if (IMAGE_SNAP_BY_ORDINAL(oft->u1.Ordinal)) continue;
            const char* fn = (const char*)((PIMAGE_IMPORT_BY_NAME)(base + oft->u1.AddressOfData))->Name;
            void* rep = NULL;
            void** orig = NULL;

            if (is_k32) {
                if      (strcmp(fn, "CreateFileW") == 0)                { rep = (void*)hook_CreateFileW;                orig = (void**)&orig_CreateFileW; }
                else if (strcmp(fn, "CreateFileA") == 0)                { rep = (void*)hook_CreateFileA;                orig = (void**)&orig_CreateFileA; }
                else if (strcmp(fn, "ReadFile") == 0)                   { rep = (void*)hook_ReadFile;                   orig = (void**)&orig_ReadFile; }
                else if (strcmp(fn, "CloseHandle") == 0)                { rep = (void*)hook_CloseHandle;                orig = (void**)&orig_CloseHandle; }
                else if (strcmp(fn, "SetFilePointer") == 0)             { rep = (void*)hook_SetFilePointer;             orig = (void**)&orig_SetFilePointer; }
                else if (strcmp(fn, "SetFilePointerEx") == 0)           { rep = (void*)hook_SetFilePointerEx;           orig = (void**)&orig_SetFilePointerEx; }
                else if (strcmp(fn, "GetFileSize") == 0)                { rep = (void*)hook_GetFileSize;                orig = (void**)&orig_GetFileSize; }
                else if (strcmp(fn, "GetFileSizeEx") == 0)              { rep = (void*)hook_GetFileSizeEx;              orig = (void**)&orig_GetFileSizeEx; }
                else if (strcmp(fn, "GetFileInformationByHandle") == 0) { rep = (void*)hook_GetFileInformationByHandle; orig = (void**)&orig_GetFileInformationByHandle; }
                else if (strcmp(fn, "GetFileType") == 0)                { rep = (void*)hook_GetFileType;                orig = (void**)&orig_GetFileType; }
                else if (strcmp(fn, "GetFileAttributesExW") == 0)       { rep = (void*)hook_GetFileAttributesExW;       orig = (void**)&orig_GetFileAttributesExW; }
                else if (strcmp(fn, "GetFileAttributesW") == 0)         { rep = (void*)hook_GetFileAttributesW;         orig = (void**)&orig_GetFileAttributesW; }
                else if (strcmp(fn, "FindFirstFileW") == 0)             { rep = (void*)hook_FindFirstFileW;             orig = (void**)&orig_FindFirstFileW; }
                else if (strcmp(fn, "FindFirstFileExW") == 0)           { rep = (void*)hook_FindFirstFileExW;           orig = (void**)&orig_FindFirstFileExW; }
                else if (strcmp(fn, "FindNextFileW") == 0)              { rep = (void*)hook_FindNextFileW;              orig = (void**)&orig_FindNextFileW; }
                else if (strcmp(fn, "FindClose") == 0)                  { rep = (void*)hook_FindClose;                  orig = (void**)&orig_FindClose; }
                else if (strcmp(fn, "ExitProcess") == 0)                { rep = (void*)hook_ExitProcess;                orig = (void**)&orig_ExitProcess; }
            } else if (is_crt) {
                if      (strcmp(fn, "toupper") == 0)   { rep = (void*)hook_crt_toupper;  orig = (void**)&orig_crt_toupper; }
                else if (strcmp(fn, "tolower") == 0)   { rep = (void*)hook_crt_tolower;  orig = (void**)&orig_crt_tolower; }
                else if (strcmp(fn, "towupper") == 0)  { rep = (void*)hook_crt_towupper; orig = (void**)&orig_crt_towupper; }
                else if (strcmp(fn, "towlower") == 0)  { rep = (void*)hook_crt_towlower; orig = (void**)&orig_crt_towlower; }
                else if (strcmp(fn, "_stricmp") == 0)  { rep = (void*)hook_crt_stricmp;  orig = (void**)&orig_crt_stricmp; }
                else if (strcmp(fn, "_strnicmp") == 0) { rep = (void*)hook_crt_strnicmp; orig = (void**)&orig_crt_strnicmp; }
                else if (strcmp(fn, "_wcsnicmp") == 0) { rep = (void*)hook_crt_wcsnicmp; orig = (void**)&orig_crt_wcsnicmp; }
                else if (strcmp(fn, "wcsncpy") == 0)   { rep = (void*)hook_crt_wcsncpy;  orig = (void**)&orig_crt_wcsncpy; }
            }

            if (rep && orig) {
                DWORD op = 0;
                if (VirtualProtect(&ft->u1.Function, sizeof(ULONG_PTR), PAGE_READWRITE, &op)) {
                    if (!*orig) *orig = (void*)(uintptr_t)ft->u1.Function;
                    ft->u1.Function = (ULONG_PTR)rep;
                    VirtualProtect(&ft->u1.Function, sizeof(ULONG_PTR), op, &op);
                    if (is_crt) g_msvcr_patched++;
                }
            }
        }
    }
}

static void load_config(const wchar_t* cfg_path) {
    HANDLE hf = CreateFileW(cfg_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return;
    char buf[16384] = {0};
    DWORD nr = 0;
    ReadFile(hf, buf, sizeof(buf) - 1, &nr, NULL);
    CloseHandle(hf);

    HMODULE exe_mod = GetModuleHandleW(NULL);
    uint8_t* exe_base = (uint8_t*)exe_mod;
    bool has_cur_sig = get_pe_signature(exe_mod, &g_cur_exe_ts, &g_cur_exe_soi);
    bool has_cfg_sig = false;

    void*  pending_loadmap_tgt = NULL;
    size_t pending_loadmap_stolen = 0;
    UE4TArray* pending_gobj_loaded = NULL;
    PFN_TArrayAdd pending_tarray_add = NULL;
    void*  pending_addu_tgt = NULL;
    size_t pending_addu_stolen = 0;
    void*  pending_ls_bp_tgt = NULL; size_t pending_ls_bp_st = 0;
    void*  pending_ls_gp_tgt = NULL; size_t pending_ls_gp_st = 0;
    void*  pending_ls_la_tgt = NULL; size_t pending_ls_la_st = 0;
    void*  pending_ls_gla_tgt = NULL; size_t pending_ls_gla_st = 0;
    PFN_FTextFromString pending_ftext_from_str = NULL;
    PFN_WCharAddUninit  pending_wchar_add = NULL;
    void*  pending_bar_w1 = NULL;
    void*  pending_bar_w2 = NULL;
    void*  pending_stristr_tgt = NULL; size_t pending_stristr_st = 0;
    void*  pending_fname_ansi_tgt = NULL; size_t pending_fname_ansi_st = 0;
    PFN_FNameGetNames pending_fname_getnames = NULL;

    typedef struct { char name[32]; void* tgt; size_t stolen; } PendingProf;
    PendingProf pending_profs[16];
    int pending_prof_cnt = 0;

    char* ctx = NULL;
    char* line = strtok_s(buf, "\r\n", &ctx);
    while (line) {
        if (strncmp(line, "ARK_ROOT=", 9) == 0) {
            MultiByteToWideChar(CP_UTF8, 0, line + 9, -1, g_ark_root_w, MAX_PATH);
            strncpy_s(g_ark_root_norm, MAX_PATH, line + 9, _TRUNCATE);
            for (size_t i = 0; g_ark_root_norm[i]; i++) {
                if (g_ark_root_norm[i] == '\\') g_ark_root_norm[i] = '/';
                else if (g_ark_root_norm[i] >= 'A' && g_ark_root_norm[i] <= 'Z') g_ark_root_norm[i] += 32;
            }
            g_ark_root_norm_len = strlen(g_ark_root_norm);
            while (g_ark_root_norm_len > 0 && g_ark_root_norm[g_ark_root_norm_len - 1] == '/') {
                g_ark_root_norm[--g_ark_root_norm_len] = 0;
            }
        } else if (strncmp(line, "LOG_PATH=", 9) == 0) {
            MultiByteToWideChar(CP_UTF8, 0, line + 9, -1, g_log_path, MAX_PATH);
        } else if (strncmp(line, "ACCESS_LOG=", 11) == 0) {
            MultiByteToWideChar(CP_UTF8, 0, line + 11, -1, g_access_log_path, MAX_PATH);
        } else if (strncmp(line, "PAK=", 4) == 0 && g_num_paks < MAX_PAKS) {
            MultiByteToWideChar(CP_UTF8, 0, line + 4, -1, g_paks[g_num_paks].pak_path, MAX_PATH);
            g_num_paks++;
        } else if (strncmp(line, "VFS_STRICT=", 11) == 0) {
            g_vfs_strict = (atoi(line + 11) != 0);
        } else if (strncmp(line, "PREFETCH=", 9) == 0) {
            g_prefetch_enabled = (atoi(line + 9) != 0);
        } else if (strncmp(line, "PROF_CPU=", 9) == 0) {
            g_prof_cpu = (atoi(line + 9) != 0);
        } else if (strncmp(line, "SAMPLE_CPU=", 11) == 0) {
            g_sample_cpu = (atoi(line + 11) != 0);
        } else if (strncmp(line, "SAMPLE_PATH=", 12) == 0) {
            MultiByteToWideChar(CP_UTF8, 0, line + 12, -1, g_sample_path, MAX_PATH);
        } else if (strncmp(line, "DEBUG_LOG=", 10) == 0) {
            g_debug_log = (atoi(line + 10) != 0);
        } else if (strncmp(line, "CACHE_MB=", 9) == 0) {
            int mb = atoi(line + 9);
            if (mb >= 16 && mb <= 2048) g_cache_mb = (size_t)mb;
        } else if (strncmp(line, "EXE_SIG=", 8) == 0) {
            char* sep = strchr(line + 8, '|');
            if (sep) {
                *sep = 0;
                g_cfg_exe_ts  = (uint32_t)_strtoui64(line + 8, NULL, 16);
                g_cfg_exe_soi = (uint32_t)_strtoui64(sep + 1, NULL, 16);
                has_cfg_sig = true;
            }
        } else if (strncmp(line, "HOOK=", 5) == 0) {
            char* p1 = strchr(line + 5, '|');
            char* p2 = p1 ? strchr(p1 + 1, '|') : NULL;
            if (p1 && p2) {
                *p1 = 0; *p2 = 0;
                const char* name = line + 5;
                uint64_t rva = _strtoui64(p1 + 1, NULL, 16);
                size_t stolen = (size_t)atoi(p2 + 1);
                void* target = (void*)(exe_base + rva);
                if (strcmp(name, "LoadMap") == 0)         { pending_loadmap_tgt = target; pending_loadmap_stolen = stolen; }
                else if (strcmp(name, "GObjLoaded") == 0) { pending_gobj_loaded = (UE4TArray*)target; }
                else if (strcmp(name, "TArrayAdd") == 0)  { pending_tarray_add = (PFN_TArrayAdd)target; }
                else if (strcmp(name, "AddUnique") == 0)  { pending_addu_tgt = target; pending_addu_stolen = stolen; }
                else if (strcmp(name, "LS_BaseProgress") == 0)  { pending_ls_bp_tgt = target; pending_ls_bp_st = stolen; }
                else if (strcmp(name, "LS_GameProgress") == 0)  { pending_ls_gp_tgt = target; pending_ls_gp_st = stolen; }
                else if (strcmp(name, "LS_LoadAsset") == 0)     { pending_ls_la_tgt = target; pending_ls_la_st = stolen; }
                else if (strcmp(name, "LS_GameLoadAsset") == 0) { pending_ls_gla_tgt = target; pending_ls_gla_st = stolen; }
                else if (strcmp(name, "FText_FromString") == 0) { pending_ftext_from_str = (PFN_FTextFromString)target; }
                else if (strcmp(name, "TArray_WCharAdd") == 0)  { pending_wchar_add = (PFN_WCharAddUninit)target; }
                else if (strcmp(name, "LS_BarWidth1") == 0)     { pending_bar_w1 = target; }
                else if (strcmp(name, "LS_BarWidth2") == 0)     { pending_bar_w2 = target; }
                else if (strcmp(name, "Stristr_W") == 0)        { pending_stristr_tgt = target; pending_stristr_st = stolen; }
                else if (strcmp(name, "FName_InitAnsi") == 0)   { pending_fname_ansi_tgt = target; pending_fname_ansi_st = stolen; }
                else if (strcmp(name, "FName_GetNames") == 0)   { pending_fname_getnames = (PFN_FNameGetNames)target; }
            }
        } else if (strncmp(line, "PROF_HOOK=", 10) == 0 && pending_prof_cnt < 16) {
            char* p1 = strchr(line + 10, '|');
            char* p2 = p1 ? strchr(p1 + 1, '|') : NULL;
            if (p1 && p2) {
                *p1 = 0; *p2 = 0;
                strncpy_s(pending_profs[pending_prof_cnt].name, 32, line + 10, _TRUNCATE);
                pending_profs[pending_prof_cnt].tgt = (void*)(exe_base + _strtoui64(p1 + 1, NULL, 16));
                pending_profs[pending_prof_cnt].stolen = (size_t)atoi(p2 + 1);
                pending_prof_cnt++;
            }
        }
        line = strtok_s(NULL, "\r\n", &ctx);
    }

    if (has_cfg_sig && has_cur_sig &&
        (g_cfg_exe_ts != g_cur_exe_ts || g_cfg_exe_soi != g_cur_exe_soi)) {
        g_hook_sig_mismatch = true;
        return;
    }

    if (pending_loadmap_tgt) {
        orig_LoadMap = (PFN_LoadMap)install_trampoline(pending_loadmap_tgt, hook_LoadMap, pending_loadmap_stolen);
    }
    if (pending_addu_tgt && pending_gobj_loaded && pending_tarray_add) {
        g_gobj_loaded = pending_gobj_loaded;
        pfn_TArrayAdd = pending_tarray_add;
        orig_AddUnique = (PFN_TArrayAddUnique)install_trampoline(pending_addu_tgt, hook_AddUnique, pending_addu_stolen);
    }
    if (pending_ls_bp_tgt || pending_ls_gp_tgt) {
        calibrate_loading_screen_from_access_log();
        pfn_FTextFromString = pending_ftext_from_str;
        pfn_WCharAddUninit  = pending_wchar_add;
        if (pending_ls_bp_tgt && pending_ls_bp_st >= 14)
            orig_LS_BaseProgress = (PFN_LS_BaseProgress)install_trampoline(pending_ls_bp_tgt, hook_LS_BaseProgress, pending_ls_bp_st);
        if (pending_ls_gp_tgt && pending_ls_gp_st >= 14)
            orig_LS_GameProgress = (PFN_LS_BaseProgress)install_trampoline(pending_ls_gp_tgt, hook_LS_GameProgress, pending_ls_gp_st);
        if (pending_ls_la_tgt && pending_ls_la_st >= 14 && pfn_FTextFromString && pfn_WCharAddUninit)
            orig_LS_LoadAsset = (PFN_LS_LoadAsset)install_trampoline(pending_ls_la_tgt, hook_LS_LoadAsset, pending_ls_la_st);
        if (pending_ls_gla_tgt && pending_ls_gla_st >= 14 && pfn_FTextFromString && pfn_WCharAddUninit)
            orig_LS_GameLoadAsset = (PFN_LS_LoadAsset)install_trampoline(pending_ls_gla_tgt, hook_LS_GameLoadAsset, pending_ls_gla_st);
        g_ls_hooks_active = (orig_LS_BaseProgress != NULL || orig_LS_GameProgress != NULL);
        void* bar_tgts[2] = { pending_bar_w1, pending_bar_w2 };
        for (int bi = 0; bi < 2; bi++) {
            if (bar_tgts[bi] && *(uint32_t*)bar_tgts[bi] == 200U) {
                DWORD op = 0;
                if (VirtualProtect(bar_tgts[bi], sizeof(uint32_t), PAGE_EXECUTE_READWRITE, &op)) {
                    *(uint32_t*)bar_tgts[bi] = 760U;
                    FlushInstructionCache(GetCurrentProcess(), bar_tgts[bi], sizeof(uint32_t));
                    VirtualProtect(bar_tgts[bi], sizeof(uint32_t), op, &op);
                    g_ls_bar_patched++;
                }
            }
        }
    }
    if (pending_stristr_tgt && pending_stristr_st >= 14) {
        orig_StristrW = (PFN_StristrW)install_trampoline(pending_stristr_tgt, hook_StristrW, pending_stristr_st);
    }
    if (pending_fname_ansi_tgt && pending_fname_ansi_st >= 14 && pending_fname_getnames) {
        g_fname_ht = (FNameFastSlot*)VirtualAlloc(NULL, FNAME_HT_CAP * sizeof(FNameFastSlot),
                                                  MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (g_fname_ht) {
            pfn_FNameGetNames = pending_fname_getnames;
            orig_FNameInitAnsi = (PFN_FNameInitAnsi)install_trampoline(pending_fname_ansi_tgt, hook_FNameInitAnsi, pending_fname_ansi_st);
        }
    }
    if (g_prof_cpu) {
        for (int i = 0; i < pending_prof_cnt; i++) {
            const char* n = pending_profs[i].name;
            void* t = pending_profs[i].tgt;
            size_t st = pending_profs[i].stolen;
            if      (strcmp(n, "LoadPackage") == 0)   orig_ProfLoadPkg      = (PFN_ProfLoadPkg)install_trampoline(t, hook_ProfLoadPkg, st);
            else if (strcmp(n, "AsyncTick") == 0)     orig_ProfAsyncTick    = (PFN_ProfAsyncTick)install_trampoline(t, hook_ProfAsyncTick, st);
            else if (strcmp(n, "EndLoad") == 0)       orig_ProfEndLoad      = (PFN_ProfEndLoad)install_trampoline(t, hook_ProfEndLoad, st);
            else if (strcmp(n, "CreateExport") == 0)  orig_ProfCreateExport = (PFN_ProfCreateExport)install_trampoline(t, hook_ProfCreateExport, st);
            else if (strcmp(n, "Preload") == 0)       orig_ProfPreload      = (PFN_ProfPreload)install_trampoline(t, hook_ProfPreload, st);
            else if (strcmp(n, "PostLoad") == 0)      orig_ProfPostLoad     = (PFN_ProfPostLoad)install_trampoline(t, hook_ProfPostLoad, st);
            else if (strcmp(n, "LoadFromFile") == 0)  orig_ProfLoadFromFile = (PFN_ProfLoadFromFile)install_trampoline(t, hook_ProfLoadFromFile, st);
            else if (strcmp(n, "FlushStream") == 0)   orig_ProfFlushStream  = (PFN_ProfFlushStream)install_trampoline(t, hook_ProfFlushStream, st);
            else if (strcmp(n, "AddToWorld") == 0)    orig_ProfAddToWorld   = (PFN_ProfAddToWorld)install_trampoline(t, hook_ProfAddToWorld, st);
            else if (strcmp(n, "InitActors") == 0)    orig_ProfInitActors   = (PFN_ProfInitActors)install_trampoline(t, hook_ProfInitActors, st);
            else if (strcmp(n, "InitGame") == 0)      orig_ProfInitGame     = (PFN_ProfInitGame)install_trampoline(t, hook_ProfInitGame, st);
            else if (strcmp(n, "GC") == 0)            orig_ProfGC           = (PFN_ProfGC)install_trampoline(t, hook_ProfGC, st);
            else if (strcmp(n, "InitBody") == 0)      orig_ProfInitBody     = (PFN_ProfInitBody)install_trampoline(t, hook_ProfInitBody, st);
            else if (strcmp(n, "InitRHI") == 0)       orig_ProfInitRHI      = (PFN_ProfInitRHI)install_trampoline(t, hook_ProfInitRHI, st);
        }
    }
    seal_trampoline_pool();
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    if (fdwReason == DLL_PROCESS_ATTACH) {
        g_dll_hinst = hinstDLL;
        g_tls_decomp = TlsAlloc();
        g_tls_prof = TlsAlloc();
        InitializeCriticalSection(&g_gobj_cs);
        QueryPerformanceFrequency(&g_qpc_freq);
        QueryPerformanceCounter(&g_qpc_start);
        GetCurrentDirectoryW(MAX_PATH, g_cwd_w);
        init_sampler_module_bounds();

        wchar_t cfg[MAX_PATH] = {0};
        if (GetEnvironmentVariableW(L"ARK_TURBO_CFG", cfg, MAX_PATH) == 0) {
            wcscpy_s(cfg, MAX_PATH, L"ark_turbo.cfg");
        }
        load_config(cfg);
        if (g_log_path[0]) DeleteFileW(g_log_path);
        write_log("=== ARK TurboSlim VFS Initialized ===\n");
        if (g_hook_sig_mismatch) {
            write_log("[WARN] EXE_SIG mismatch (cfg=0x%08x|0x%08x vs exe=0x%08x|0x%08x): UE4 hooks disabled, VFS remains active!\n",
                      g_cfg_exe_ts, g_cfg_exe_soi, g_cur_exe_ts, g_cur_exe_soi);
        } else if (orig_AddUnique) {
            write_log("[HOOK] GObjLoaded O(1) hash acceleration enabled (AddUnique=%p)\n", orig_AddUnique);
        }
        if (g_ls_hooks_active) {
            write_log("[HOOK] LoadingScreen real progress bar & ETA enabled (target=%ld files / %.1f GB, bar_width=760px x%d)\n",
                      g_ls_exp_preload_files, g_ls_exp_preload_mb / 1024.0, g_ls_bar_patched);
        }
        mount_all_paks_and_build_index();
        load_guided_prefetch_sequence();
        if (g_vfs_strict && g_ark_root_w[0]) init_physical_snapshot();
        patch_iat(GetModuleHandleW(NULL));
        if (g_msvcr_patched > 0 || orig_StristrW || orig_FNameInitAnsi) {
            write_log("[HOOK] CPU Fast-Paths: MSVCR120_IAT=%d Stristr_W=%s FName_O1=%s (slots=%u)\n",
                      g_msvcr_patched,
                      orig_StristrW ? "ON" : "OFF",
                      orig_FNameInitAnsi ? "ON" : "OFF",
                      orig_FNameInitAnsi ? (unsigned)FNAME_HT_CAP : 0U);
        }
    } else if (fdwReason == DLL_THREAD_DETACH) {
        free_thread_decomp_state();
        free_tls_prof_depth();
    } else if (fdwReason == DLL_PROCESS_DETACH) {
        InterlockedExchange(&g_prefetch_stop, 1);
        if (g_prefetch_sem) ReleaseSemaphore(g_prefetch_sem, PREFETCH_WORKERS, NULL);
        dump_access_log(false, true);
        log_stats("DETACH");
        if (lpvReserved == NULL) {
            free_thread_decomp_state();
            free_tls_prof_depth();
            if (g_tls_decomp != TLS_OUT_OF_INDEXES) {
                TlsFree(g_tls_decomp);
                g_tls_decomp = TLS_OUT_OF_INDEXES;
            }
            if (g_tls_prof != TLS_OUT_OF_INDEXES) {
                TlsFree(g_tls_prof);
                g_tls_prof = TLS_OUT_OF_INDEXES;
            }
        }
    }
    return TRUE;
}
