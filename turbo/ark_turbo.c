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
#define VHANDLE_CHUNK   4096
#define VHANDLE_CHUNKS  256      // up to 1,048,575 concurrent VFS handles
#define MAX_FINDERS     4096
#define DEFAULT_CACHE_SLOTS 512  // 512 * 256 KB = 128 MB decompressed cache
#define BLOCK_SIZE_STD  262144U
#define VHANDLE_TAG     0x7A000000ULL
#define VHANDLE_MASK    0xFFF00000ULL
#define VFIND_TAG       0x7B000000ULL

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
    HANDLE           hFile;
    CRITICAL_SECTION io_cs;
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
    bool     active;
    uint32_t file_idx;
    uint64_t pos;
    CRITICAL_SECTION cs;
} VHandle;

typedef struct {
    bool     active;
    HANDLE   real_find;
    bool     real_done;
    WIN32_FIND_DATAW real_data;
    // Virtual match list
    wchar_t  dir_rel_w[260];
    wchar_t  pattern_w[128];
    uint32_t* v_indices; // sorted indices or directory names? We store UTF-16 names
    wchar_t** v_names;
    bool*     v_is_dir;
    uint64_t* v_sizes;
    size_t    v_count;
    size_t    v_cursor;
} VFindHandle;

// LRU Block Cache
typedef struct {
    uint64_t key;       // (pak_id << 32) | block_idx, UINT64_MAX = empty
    uint32_t raw_size;
    uint64_t lru_tick;
    uint8_t* data;
} CacheSlot;

// Globals
static MountedPak    g_paks[MAX_PAKS];
static uint32_t      g_num_paks = 0;
static VfsFileTable  g_vfs = {0};
static uint32_t*     g_sorted_file_idx = NULL; // sorted lexicographically by rel_path
static StringHashSet g_dirs = {0};
static StringHashSet g_phys_files = {0};

static VHandle*      g_vhandle_chunks[VHANDLE_CHUNKS] = {0};
static uint32_t      g_vhandle_num_chunks = 0;
static uint32_t      g_vhandle_peak = 0;
static SRWLOCK       g_vhandle_lock = SRWLOCK_INIT;
static VFindHandle   g_vfinds[MAX_FINDERS];
static SRWLOCK       g_vfind_lock = SRWLOCK_INIT;

static CacheSlot*    g_cache = NULL;
static size_t        g_cache_slots = DEFAULT_CACHE_SLOTS;
static SRWLOCK       g_cache_lock = SRWLOCK_INIT;
static volatile LONG64 g_lru_clock = 1;

static wchar_t       g_ark_root_w[MAX_PATH] = {0};
static char          g_ark_root_norm[MAX_PATH] = {0};
static size_t        g_ark_root_norm_len = 0;
static wchar_t       g_cwd_w[MAX_PATH] = {0};
static wchar_t       g_log_path[MAX_PATH] = {0};
static bool          g_vfs_strict = true;
static bool          g_skip_movies = true;
static bool          g_debug_log = false;

// Stats
static LARGE_INTEGER g_qpc_freq, g_qpc_start;
static volatile LONG64 g_stat_attr_vfs_hit = 0;
static volatile LONG64 g_stat_attr_fast_miss = 0;
static volatile LONG64 g_stat_vopen = 0;
static volatile LONG64 g_stat_vread_bytes = 0;
static volatile LONG64 g_stat_cache_hit = 0;
static volatile LONG64 g_stat_cache_miss = 0;
static volatile LONG64 g_stat_zstd_bytes_in = 0;
static volatile LONG64 g_stat_zstd_bytes_out = 0;
static volatile LONG64 g_stat_gobj_ops = 0;
static volatile LONG64 g_stat_gobj_max = 0;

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

static void mount_all_paks_and_build_index(void) {
    if (g_num_paks == 0) return;

    for (uint32_t p = 0; p < g_num_paks; p++) {
        MountedPak* mp = &g_paks[p];
        InitializeCriticalSection(&mp->io_cs);
        mp->hFile = CreateFileW(mp->pak_path, GENERIC_READ, FILE_SHARE_READ, NULL,
                                OPEN_EXISTING, FILE_FLAG_RANDOM_ACCESS, NULL);
        if (mp->hFile == INVALID_HANDLE_VALUE) {
            write_log("[ERR] Failed to open pak %S (err=%lu)\n", mp->pak_path, GetLastError());
            continue;
        }
        ArkPakHeader hdr = {0};
        DWORD nr = 0;
        if (!ReadFile(mp->hFile, &hdr, sizeof(hdr), &nr, NULL) || nr != sizeof(hdr) ||
            memcmp(hdr.magic, "ARKP", 4) != 0 || hdr.version != 1) {
            write_log("[ERR] Invalid pak header %S\n", mp->pak_path);
            CloseHandle(mp->hFile);
            mp->hFile = INVALID_HANDLE_VALUE;
            continue;
        }
        mp->block_size = hdr.block_size;
        mp->num_files  = hdr.num_files;
        mp->num_blocks = hdr.num_blocks;

        ArkPakFileRec* frecs = (ArkPakFileRec*)malloc((size_t)hdr.num_files * sizeof(ArkPakFileRec));
        mp->blocks = (ArkPakBlock*)malloc((size_t)hdr.num_blocks * sizeof(ArkPakBlock));
        uint8_t* str_comp = (uint8_t*)malloc((size_t)hdr.strings_comp_size);
        mp->strings = (char*)malloc((size_t)hdr.strings_raw_size + 1);

        LARGE_INTEGER li;
        li.QuadPart = (LONGLONG)hdr.files_offset;
        SetFilePointerEx(mp->hFile, li, NULL, FILE_BEGIN);
        ReadFile(mp->hFile, frecs, (DWORD)(hdr.num_files * sizeof(ArkPakFileRec)), &nr, NULL);

        li.QuadPart = (LONGLONG)hdr.blocks_offset;
        SetFilePointerEx(mp->hFile, li, NULL, FILE_BEGIN);
        ReadFile(mp->hFile, mp->blocks, (DWORD)(hdr.num_blocks * sizeof(ArkPakBlock)), &nr, NULL);

        li.QuadPart = (LONGLONG)hdr.strings_offset;
        SetFilePointerEx(mp->hFile, li, NULL, FILE_BEGIN);
        ReadFile(mp->hFile, str_comp, (DWORD)hdr.strings_comp_size, &nr, NULL);

        size_t dres = ZSTD_decompress(mp->strings, (size_t)hdr.strings_raw_size, str_comp, (size_t)hdr.strings_comp_size);
        free(str_comp);
        if (ZSTD_isError(dres)) {
            write_log("[ERR] ZSTD strings decompress failed in %S\n", mp->pak_path);
            free(frecs);
            continue;
        }
        mp->strings[hdr.strings_raw_size] = 0;

        // Grow g_vfs.files
        size_t need = g_vfs.count + (size_t)hdr.num_files;
        if (need > g_vfs.cap) {
            size_t new_cap = g_vfs.cap ? g_vfs.cap : 65536;
            while (new_cap < need) new_cap *= 2;
            g_vfs.files = (VfsFile*)realloc(g_vfs.files, new_cap * sizeof(VfsFile));
            g_vfs.cap = new_cap;
        }
        for (uint64_t i = 0; i < hdr.num_files; i++) {
            const char* rpath = mp->strings + frecs[i].path_off;
            VfsFile* vf = &g_vfs.files[g_vfs.count++];
            vf->hash = fnv1a_64(rpath);
            vf->raw_size = frecs[i].raw_size;
            vf->pak_id = p;
            vf->first_block = frecs[i].first_block;
            vf->off_in_block = frecs[i].off_in_block;
            vf->rel_path = rpath;
        }
        write_log("[PAK] Mounted %S: %llu files, %llu blocks\n", mp->pak_path, hdr.num_files, hdr.num_blocks);
        free(frecs);
    }

    // Build hash table + directory set + sorted index
    if (g_vfs.count > 0) {
        size_t ht_cap = 1024;
        while (ht_cap < g_vfs.count * 2) ht_cap *= 2;
        g_vfs.ht = (uint32_t*)calloc(ht_cap, sizeof(uint32_t));
        g_vfs.ht_mask = ht_cap - 1;

        strset_init(&g_dirs, 262144);
        g_sorted_file_idx = (uint32_t*)malloc(g_vfs.count * sizeof(uint32_t));

        for (size_t i = 0; i < g_vfs.count; i++) {
            g_sorted_file_idx[i] = (uint32_t)i;
            size_t slot = (size_t)g_vfs.files[i].hash & g_vfs.ht_mask;
            while (g_vfs.ht[slot]) slot = (slot + 1) & g_vfs.ht_mask;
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
        qsort(g_sorted_file_idx, g_vfs.count, sizeof(uint32_t), cmp_file_idx_by_path);
    }

    // Allocate LRU cache
    g_cache = (CacheSlot*)calloc(g_cache_slots, sizeof(CacheSlot));
    for (size_t i = 0; i < g_cache_slots; i++) {
        g_cache[i].key = UINT64_MAX;
        g_cache[i].data = (uint8_t*)malloc(BLOCK_SIZE_STD);
    }
    write_log("[VFS] Total mounted files: %zu | Dirs: %zu | Cache: %zu MB\n",
              g_vfs.count, g_dirs.count, (g_cache_slots * BLOCK_SIZE_STD) / (1024 * 1024));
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

// Fetch a decompressed block into caller buffer or copy a slice directly from cache
static bool read_block_slice(uint32_t pak_id, uint32_t block_idx, uint32_t in_off, void* dst, uint32_t to_copy) {
    MountedPak* mp = &g_paks[pak_id];
    if (mp->hFile == INVALID_HANDLE_VALUE || block_idx >= mp->num_blocks) return false;
    uint64_t key = ((uint64_t)pak_id << 32) | (uint64_t)block_idx;

    // 1. Fast shared lookup in cache
    AcquireSRWLockShared(&g_cache_lock);
    for (size_t i = 0; i < g_cache_slots; i++) {
        if (g_cache[i].key == key) {
            if (in_off + to_copy > g_cache[i].raw_size) {
                ReleaseSRWLockShared(&g_cache_lock);
                return false;
            }
            memcpy(dst, g_cache[i].data + in_off, to_copy);
            g_cache[i].lru_tick = (uint64_t)InterlockedIncrement64(&g_lru_clock);
            ReleaseSRWLockShared(&g_cache_lock);
            InterlockedIncrement64(&g_stat_cache_hit);
            return true;
        }
    }
    ReleaseSRWLockShared(&g_cache_lock);
    InterlockedIncrement64(&g_stat_cache_miss);

    // 2. Cache miss: read compressed block from disk and decompress OUTSIDE cache lock!
    ArkPakBlock blk = mp->blocks[block_idx];
    uint8_t* raw_buf = (uint8_t*)malloc(blk.raw_size);
    if (!raw_buf) return false;

    if (blk.flags == 1) {
        uint8_t* comp_buf = (uint8_t*)malloc(blk.comp_size);
        if (!comp_buf) { free(raw_buf); return false; }

        EnterCriticalSection(&mp->io_cs);
        LARGE_INTEGER li;
        li.QuadPart = (LONGLONG)blk.comp_offset;
        SetFilePointerEx(mp->hFile, li, NULL, FILE_BEGIN);
        DWORD nr = 0;
        BOOL ok = ReadFile(mp->hFile, comp_buf, blk.comp_size, &nr, NULL);
        LeaveCriticalSection(&mp->io_cs);

        if (!ok || nr != blk.comp_size) {
            free(comp_buf); free(raw_buf);
            return false;
        }
        size_t zres = ZSTD_decompress(raw_buf, blk.raw_size, comp_buf, blk.comp_size);
        free(comp_buf);
        if (ZSTD_isError(zres) || zres != blk.raw_size) {
            free(raw_buf);
            return false;
        }
        InterlockedAdd64(&g_stat_zstd_bytes_in, (LONG64)blk.comp_size);
        InterlockedAdd64(&g_stat_zstd_bytes_out, (LONG64)blk.raw_size);
    } else {
        EnterCriticalSection(&mp->io_cs);
        LARGE_INTEGER li;
        li.QuadPart = (LONGLONG)blk.comp_offset;
        SetFilePointerEx(mp->hFile, li, NULL, FILE_BEGIN);
        DWORD nr = 0;
        BOOL ok = ReadFile(mp->hFile, raw_buf, blk.raw_size, &nr, NULL);
        LeaveCriticalSection(&mp->io_cs);
        if (!ok || nr != blk.raw_size) {
            free(raw_buf);
            return false;
        }
    }

    if (in_off + to_copy > blk.raw_size) {
        free(raw_buf);
        return false;
    }
    memcpy(dst, raw_buf + in_off, to_copy);

    // 3. Insert into cache (swap pointer with LRU victim)
    AcquireSRWLockExclusive(&g_cache_lock);
    size_t victim = 0;
    uint64_t best_tick = UINT64_MAX;
    bool already = false;
    for (size_t i = 0; i < g_cache_slots; i++) {
        if (g_cache[i].key == key) {
            already = true;
            g_cache[i].lru_tick = (uint64_t)InterlockedIncrement64(&g_lru_clock);
            break;
        }
        if (g_cache[i].key == UINT64_MAX) {
            victim = i;
            break;
        }
        if (g_cache[i].lru_tick < best_tick) {
            best_tick = g_cache[i].lru_tick;
            victim = i;
        }
    }
    if (!already && blk.raw_size <= BLOCK_SIZE_STD) {
        memcpy(g_cache[victim].data, raw_buf, blk.raw_size);
        g_cache[victim].key = key;
        g_cache[victim].raw_size = blk.raw_size;
        g_cache[victim].lru_tick = (uint64_t)InterlockedIncrement64(&g_lru_clock);
    }
    ReleaseSRWLockExclusive(&g_cache_lock);
    free(raw_buf);
    return true;
}

// ============================================================================
// Virtual Handle & Finder Helpers
// ============================================================================
static inline bool is_vhandle(HANDLE h) {
    if (!h || h == INVALID_HANDLE_VALUE) return false;
    uintptr_t v = (uintptr_t)h;
    if ((v & VHANDLE_MASK) != VHANDLE_TAG) return false;
    uint32_t id = (uint32_t)(v & 0xFFFFFULL);
    if (id == 0) return false;
    uint32_t idx = id - 1;
    uint32_t ci = idx / VHANDLE_CHUNK;
    return ci < VHANDLE_CHUNKS && g_vhandle_chunks[ci] != NULL;
}

static inline VHandle* get_vhandle(HANDLE h) {
    if (!is_vhandle(h)) return NULL;
    uint32_t idx = (uint32_t)(((uintptr_t)h & 0xFFFFFULL) - 1);
    VHandle* vh = &g_vhandle_chunks[idx / VHANDLE_CHUNK][idx % VHANDLE_CHUNK];
    return vh->active ? vh : NULL;
}

static HANDLE alloc_vhandle(uint32_t file_idx) {
    AcquireSRWLockExclusive(&g_vhandle_lock);
    for (uint32_t c = 0; c < g_vhandle_num_chunks; c++) {
        VHandle* blk = g_vhandle_chunks[c];
        for (uint32_t j = 0; j < VHANDLE_CHUNK; j++) {
            if (!blk[j].active) {
                uint32_t idx = c * VHANDLE_CHUNK + j;
                blk[j].active = true;
                blk[j].file_idx = file_idx;
                blk[j].pos = 0;
                InitializeCriticalSection(&blk[j].cs);
                if (idx + 1 > g_vhandle_peak) g_vhandle_peak = idx + 1;
                ReleaseSRWLockExclusive(&g_vhandle_lock);
                return (HANDLE)(uintptr_t)(VHANDLE_TAG | (idx + 1));
            }
        }
    }
    if (g_vhandle_num_chunks < VHANDLE_CHUNKS) {
        uint32_t c = g_vhandle_num_chunks;
        VHandle* blk = (VHandle*)calloc(VHANDLE_CHUNK, sizeof(VHandle));
        if (blk) {
            g_vhandle_chunks[c] = blk;
            g_vhandle_num_chunks++;
            uint32_t idx = c * VHANDLE_CHUNK;
            blk[0].active = true;
            blk[0].file_idx = file_idx;
            blk[0].pos = 0;
            InitializeCriticalSection(&blk[0].cs);
            if (idx + 1 > g_vhandle_peak) g_vhandle_peak = idx + 1;
            ReleaseSRWLockExclusive(&g_vhandle_lock);
            return (HANDLE)(uintptr_t)(VHANDLE_TAG | (idx + 1));
        }
    }
    ReleaseSRWLockExclusive(&g_vhandle_lock);
    return INVALID_HANDLE_VALUE;
}

static void free_vhandle(HANDLE h) {
    uint32_t idx = (uint32_t)(((uintptr_t)h & 0xFFFFFULL) - 1);
    uint32_t ci = idx / VHANDLE_CHUNK;
    uint32_t cj = idx % VHANDLE_CHUNK;
    AcquireSRWLockExclusive(&g_vhandle_lock);
    if (ci < g_vhandle_num_chunks && g_vhandle_chunks[ci] && g_vhandle_chunks[ci][cj].active) {
        DeleteCriticalSection(&g_vhandle_chunks[ci][cj].cs);
        g_vhandle_chunks[ci][cj].active = false;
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
    if ((dwDesiredAccess & (GENERIC_WRITE | FILE_APPEND_DATA | DELETE)) == 0 &&
        (dwCreationDisposition == OPEN_EXISTING || dwCreationDisposition == OPEN_ALWAYS)) {
        char rel[512];
        if (normalize_to_ark_rel(lpFileName, rel, sizeof(rel))) {
            uint64_t h = fnv1a_64(rel);
            int32_t fidx = vfs_find_file(rel, h);
            if (fidx >= 0) {
                InterlockedIncrement64(&g_stat_vopen);
                SetLastError(ERROR_SUCCESS);
                return alloc_vhandle((uint32_t)fidx);
            }
            if (g_vfs_strict && is_intercepted_vfs_tree(rel) && !strset_has(&g_phys_files, rel, h)) {
                InterlockedIncrement64(&g_stat_attr_fast_miss);
                SetLastError(ERROR_FILE_NOT_FOUND);
                return INVALID_HANDLE_VALUE;
            }
        }
    }
    return orig_CreateFileW(lpFileName, dwDesiredAccess, dwShareMode, lpSec, dwCreationDisposition, dwFlagsAndAttributes, hTemplateFile);
}

static HANDLE WINAPI hook_CreateFileA(LPCSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode,
                                      LPSECURITY_ATTRIBUTES lpSec, DWORD dwCreationDisposition,
                                      DWORD dwFlagsAndAttributes, HANDLE hTemplateFile) {
    if (lpFileName && (uintptr_t)lpFileName >= 0x10000) {
        wchar_t wbuf[512];
        if (MultiByteToWideChar(CP_ACP, 0, lpFileName, -1, wbuf, 512) > 0) {
            if ((dwDesiredAccess & (GENERIC_WRITE | FILE_APPEND_DATA | DELETE)) == 0 &&
                (dwCreationDisposition == OPEN_EXISTING || dwCreationDisposition == OPEN_ALWAYS)) {
                char rel[512];
                if (normalize_to_ark_rel(wbuf, rel, sizeof(rel))) {
                    uint64_t h = fnv1a_64(rel);
                    int32_t fidx = vfs_find_file(rel, h);
                    if (fidx >= 0) {
                        InterlockedIncrement64(&g_stat_vopen);
                        SetLastError(ERROR_SUCCESS);
                        return alloc_vhandle((uint32_t)fidx);
                    }
                    if (g_vfs_strict && is_intercepted_vfs_tree(rel) && !strset_has(&g_phys_files, rel, h)) {
                        InterlockedIncrement64(&g_stat_attr_fast_miss);
                        SetLastError(ERROR_FILE_NOT_FOUND);
                        return INVALID_HANDLE_VALUE;
                    }
                }
            }
        }
    }
    return orig_CreateFileA(lpFileName, dwDesiredAccess, dwShareMode, lpSec, dwCreationDisposition, dwFlagsAndAttributes, hTemplateFile);
}

static BOOL WINAPI hook_ReadFile(HANDLE hFile, LPVOID lpBuffer, DWORD nNumberOfBytesToRead,
                                 LPDWORD lpNumberOfBytesRead, LPOVERLAPPED lpOverlapped) {
    VHandle* vh = get_vhandle(hFile);
    if (!vh) return orig_ReadFile(hFile, lpBuffer, nNumberOfBytesToRead, lpNumberOfBytesRead, lpOverlapped);

    VfsFile* vf = &g_vfs.files[vh->file_idx];
    MountedPak* mp = &g_paks[vf->pak_id];

    EnterCriticalSection(&vh->cs);
    uint64_t offset = lpOverlapped
        ? (((uint64_t)lpOverlapped->OffsetHigh << 32) | (uint64_t)lpOverlapped->Offset)
        : vh->pos;

    DWORD total_read = 0;
    if (offset < vf->raw_size && nNumberOfBytesToRead > 0) {
        uint64_t avail = vf->raw_size - offset;
        uint32_t want = (uint32_t)(avail < nNumberOfBytesToRead ? avail : nNumberOfBytesToRead);
        uint8_t* dst = (uint8_t*)lpBuffer;

        while (total_read < want) {
            uint64_t abs_off = (uint64_t)vf->off_in_block + offset + total_read;
            uint32_t blk_idx = vf->first_block + (uint32_t)(abs_off / mp->block_size);
            uint32_t in_blk  = (uint32_t)(abs_off % mp->block_size);
            uint32_t blk_rem = mp->blocks[blk_idx].raw_size - in_blk;
            uint32_t chunk   = (want - total_read) < blk_rem ? (want - total_read) : blk_rem;

            if (!read_block_slice(vf->pak_id, blk_idx, in_blk, dst + total_read, chunk)) {
                LeaveCriticalSection(&vh->cs);
                SetLastError(ERROR_READ_FAULT);
                return FALSE;
            }
            total_read += chunk;
        }
        if (!lpOverlapped) vh->pos += total_read;
    }
    LeaveCriticalSection(&vh->cs);

    if (lpNumberOfBytesRead) *lpNumberOfBytesRead = total_read;
    if (lpOverlapped) {
        lpOverlapped->Internal = 0;
        lpOverlapped->InternalHigh = total_read;
        if (lpOverlapped->hEvent) SetEvent(lpOverlapped->hEvent);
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

    VfsFile* vf = &g_vfs.files[vh->file_idx];
    EnterCriticalSection(&vh->cs);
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
    LeaveCriticalSection(&vh->cs);
    SetLastError(ERROR_SUCCESS);
    return low;
}

static BOOL WINAPI hook_SetFilePointerEx(HANDLE hFile, LARGE_INTEGER liDistanceToMove, PLARGE_INTEGER lpNewFilePointer, DWORD dwMoveMethod) {
    VHandle* vh = get_vhandle(hFile);
    if (!vh) return orig_SetFilePointerEx ? orig_SetFilePointerEx(hFile, liDistanceToMove, lpNewFilePointer, dwMoveMethod) : FALSE;

    VfsFile* vf = &g_vfs.files[vh->file_idx];
    EnterCriticalSection(&vh->cs);
    int64_t base = (dwMoveMethod == FILE_BEGIN) ? 0
                 : (dwMoveMethod == FILE_CURRENT) ? (int64_t)vh->pos
                 : (int64_t)vf->raw_size;
    int64_t np = base + liDistanceToMove.QuadPart;
    if (np < 0) np = 0;
    vh->pos = (uint64_t)np;
    if (lpNewFilePointer) lpNewFilePointer->QuadPart = (LONGLONG)vh->pos;
    LeaveCriticalSection(&vh->cs);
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
        if (g_vfs_strict && is_intercepted_vfs_tree(rel) && !strset_has(&g_phys_files, rel, h)) {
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
        if (g_vfs_strict && is_intercepted_vfs_tree(rel) && !strset_has(&g_phys_files, rel, h)) {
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
    size_t lo = 0, hi = g_vfs.count;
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

    if (start >= g_vfs.count || strncmp(g_vfs.files[g_sorted_file_idx[start]].rel_path, prefix, plen) != 0) {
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
    if (!vf->real_done) memcpy(&vf->real_data, lpFindData, sizeof(WIN32_FIND_DATAW));

    size_t cap = 64;
    vf->v_names = (wchar_t**)malloc(cap * sizeof(wchar_t*));
    vf->v_is_dir = (bool*)malloc(cap * sizeof(bool));
    vf->v_sizes  = (uint64_t*)malloc(cap * sizeof(uint64_t));

    // Collect real disk entries first so we can skip virtual duplicates cleanly!
    char real_seen[256][260];
    int real_seen_cnt = 0;
    if (real_h != INVALID_HANDLE_VALUE) {
        WIN32_FIND_DATAW* rd = (WIN32_FIND_DATAW*)lpFindData;
        char rn[260];
        if (WideCharToMultiByte(CP_UTF8, 0, rd->cFileName, -1, rn, 260, NULL, NULL) > 0) {
            for (int i = 0; rn[i]; i++) if (rn[i] >= 'A' && rn[i] <= 'Z') rn[i] += 32;
            if (real_seen_cnt < 256) strncpy_s(real_seen[real_seen_cnt++], 260, rn, _TRUNCATE);
        }
    }

    char last_child[260] = {0};
    for (size_t i = start; i < g_vfs.count; i++) {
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
        if (strcmp(child, last_child) == 0) continue; // sorted -> duplicates adjacent!
        strncpy_s(last_child, sizeof(last_child), child, _TRUNCATE);
        bool dup_real = false;
        for (int r = 0; r < real_seen_cnt; r++) {
            if (strcmp(real_seen[r], child) == 0) { dup_real = true; break; }
        }
        if (dup_real) continue;

        wchar_t child_w[260];
        MultiByteToWideChar(CP_UTF8, 0, child, -1, child_w, 260);
        if (!simple_wildcard_match(pat_w, child_w)) continue;

        if (vf->v_count == cap) {
            cap *= 2;
            vf->v_names  = (wchar_t**)realloc(vf->v_names, cap * sizeof(wchar_t*));
            vf->v_is_dir = (bool*)realloc(vf->v_is_dir, cap * sizeof(bool));
            vf->v_sizes  = (uint64_t*)realloc(vf->v_sizes, cap * sizeof(uint64_t));
        }
        vf->v_names[vf->v_count]  = _wcsdup(child_w);
        vf->v_is_dir[vf->v_count] = is_dir;
        vf->v_sizes[vf->v_count]  = is_dir ? 0 : g_vfs.files[g_sorted_file_idx[i]].raw_size;
        vf->v_count++;
    }

    if (vf->v_count == 0) {
        free(vf->v_names); free(vf->v_is_dir); free(vf->v_sizes);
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
    if ((v & 0xFFFF0000ULL) != VFIND_TAG) return orig_FindNextFileW(hFindFile, lpFindFileData);
    uint32_t slot = (uint32_t)((v & 0xFFFFULL) - 1);
    if (slot >= MAX_FINDERS || !g_vfinds[slot].active) return FALSE;
    VFindHandle* vf = &g_vfinds[slot];

    if (!vf->real_done) {
        if (orig_FindNextFileW(vf->real_find, lpFindFileData)) return TRUE;
        vf->real_done = true;
    }
    if (vf->v_cursor < vf->v_count) {
        size_t c = vf->v_cursor++;
        fill_find_data(lpFindFileData, vf->v_names[c], vf->v_is_dir[c], vf->v_sizes[c]);
        return TRUE;
    }
    SetLastError(ERROR_NO_MORE_FILES);
    return FALSE;
}

static BOOL WINAPI hook_FindClose(HANDLE hFindFile) {
    uintptr_t v = (uintptr_t)hFindFile;
    if ((v & 0xFFFF0000ULL) != VFIND_TAG) return orig_FindClose(hFindFile);
    uint32_t slot = (uint32_t)((v & 0xFFFFULL) - 1);
    if (slot < MAX_FINDERS && g_vfinds[slot].active) {
        VFindHandle* vf = &g_vfinds[slot];
        if (vf->real_find != INVALID_HANDLE_VALUE) orig_FindClose(vf->real_find);
        for (size_t i = 0; i < vf->v_count; i++) free(vf->v_names[i]);
        free(vf->v_names); free(vf->v_is_dir); free(vf->v_sizes);
        AcquireSRWLockExclusive(&g_vfind_lock);
        vf->active = false;
        ReleaseSRWLockExclusive(&g_vfind_lock);
    }
    return TRUE;
}

static void log_final_stats(void) {
    LARGE_INTEGER cur;
    QueryPerformanceCounter(&cur);
    double sec = (double)(cur.QuadPart - g_qpc_start.QuadPart) / (double)g_qpc_freq.QuadPart;
    write_log("[STATS @ %.2fs] attr_vfs_hit=%lld attr_fast_miss=%lld vopen=%lld vh_peak=%u gobj_ops=%lld gobj_peak=%lld vread_MB=%.1f cache_hit=%lld cache_miss=%lld zstd_in_MB=%.1f zstd_out_MB=%.1f\n",
              sec, g_stat_attr_vfs_hit, g_stat_attr_fast_miss, g_stat_vopen, g_vhandle_peak,
              g_stat_gobj_ops, g_stat_gobj_max,
              g_stat_vread_bytes / 1048576.0, g_stat_cache_hit, g_stat_cache_miss,
              g_stat_zstd_bytes_in / 1048576.0, g_stat_zstd_bytes_out / 1048576.0);
}

static VOID WINAPI hook_ExitProcess(UINT uExitCode) {
    log_final_stats();
    orig_ExitProcess(uExitCode);
}

// ============================================================================
// UE4 Movie Skip & LoadMap Timing Hooks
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

typedef bool (*PFN_PlayMovie)(void*);
typedef void (*PFN_WaitMovie)(void*);
typedef uint8_t (*PFN_LoadMap)(void*, void*, void*, void*, void*);
typedef struct {
    uintptr_t* Data;
    int32_t    Num;
    int32_t    Max;
} UE4TArray;
typedef int32_t (*PFN_TArrayAddUnique)(UE4TArray*, const uintptr_t*);
typedef int32_t (*PFN_TArrayAdd)(UE4TArray*, const uintptr_t*);

static PFN_PlayMovie       orig_PlayMovie = NULL;
static PFN_WaitMovie       orig_WaitMovie = NULL;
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

static bool hook_PlayMovie(void* self) {
    if (g_skip_movies) return false;
    return orig_PlayMovie(self);
}

static void hook_WaitMovie(void* self) {
    orig_WaitMovie(self);
}

static uint8_t hook_LoadMap(void* self, void* wc, void* url, void* pend, void* err) {
    LARGE_INTEGER t0, t1;
    QueryPerformanceCounter(&t0);
    write_log("[UE4] UEngine::LoadMap START\n");
    uint8_t r = orig_LoadMap(self, wc, url, pend, err);
    QueryPerformanceCounter(&t1);
    double ms = (double)(t1.QuadPart - t0.QuadPart) * 1000.0 / (double)g_qpc_freq.QuadPart;
    write_log("[UE4] UEngine::LoadMap END (%.2f s, ok=%u)\n", ms / 1000.0, (unsigned)r);
    log_final_stats();
    return r;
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
        if (_stricmp(dll, "KERNEL32.dll") != 0) continue;
        PIMAGE_THUNK_DATA oft = (PIMAGE_THUNK_DATA)(base + (imp->OriginalFirstThunk ? imp->OriginalFirstThunk : imp->FirstThunk));
        PIMAGE_THUNK_DATA ft  = (PIMAGE_THUNK_DATA)(base + imp->FirstThunk);
        for (; oft->u1.AddressOfData; oft++, ft++) {
            if (IMAGE_SNAP_BY_ORDINAL(oft->u1.Ordinal)) continue;
            const char* fn = (const char*)((PIMAGE_IMPORT_BY_NAME)(base + oft->u1.AddressOfData))->Name;
            void* rep = NULL;
            void** orig = NULL;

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

            if (rep && orig) {
                DWORD op = 0;
                if (VirtualProtect(&ft->u1.Function, sizeof(ULONG_PTR), PAGE_READWRITE, &op)) {
                    if (!*orig) *orig = (void*)(uintptr_t)ft->u1.Function;
                    ft->u1.Function = (ULONG_PTR)rep;
                    VirtualProtect(&ft->u1.Function, sizeof(ULONG_PTR), op, &op);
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

    uint8_t* exe_base = (uint8_t*)GetModuleHandleW(NULL);
    void* pending_addu_tgt = NULL;
    size_t pending_addu_stolen = 0;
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
        } else if (strncmp(line, "PAK=", 4) == 0 && g_num_paks < MAX_PAKS) {
            MultiByteToWideChar(CP_UTF8, 0, line + 4, -1, g_paks[g_num_paks].pak_path, MAX_PATH);
            g_num_paks++;
        } else if (strncmp(line, "VFS_STRICT=", 11) == 0) {
            g_vfs_strict = (atoi(line + 11) != 0);
        } else if (strncmp(line, "SKIP_MOVIES=", 12) == 0) {
            g_skip_movies = (atoi(line + 12) != 0);
        } else if (strncmp(line, "DEBUG_LOG=", 10) == 0) {
            g_debug_log = (atoi(line + 10) != 0);
        } else if (strncmp(line, "CACHE_MB=", 9) == 0) {
            int mb = atoi(line + 9);
            if (mb >= 16 && mb <= 1024) g_cache_slots = (size_t)mb * 4; // 4 blocks per MB
        } else if (strncmp(line, "HOOK=", 5) == 0) {
            char* p1 = strchr(line + 5, '|');
            char* p2 = p1 ? strchr(p1 + 1, '|') : NULL;
            if (p1 && p2) {
                *p1 = 0; *p2 = 0;
                const char* name = line + 5;
                uint64_t rva = _strtoui64(p1 + 1, NULL, 16);
                size_t stolen = (size_t)atoi(p2 + 1);
                void* target = (void*)(exe_base + rva);
                if (strcmp(name, "PlayMovie") == 0) orig_PlayMovie = (PFN_PlayMovie)install_trampoline(target, hook_PlayMovie, stolen);
                else if (strcmp(name, "WaitMovie") == 0) orig_WaitMovie = (PFN_WaitMovie)install_trampoline(target, hook_WaitMovie, stolen);
                else if (strcmp(name, "LoadMap") == 0)   orig_LoadMap   = (PFN_LoadMap)install_trampoline(target, hook_LoadMap, stolen);
                else if (strcmp(name, "GObjLoaded") == 0) g_gobj_loaded = (UE4TArray*)target;
                else if (strcmp(name, "TArrayAdd") == 0)  pfn_TArrayAdd = (PFN_TArrayAdd)target;
                else if (strcmp(name, "AddUnique") == 0)  { pending_addu_tgt = target; pending_addu_stolen = stolen; }
            }
        }
        line = strtok_s(NULL, "\r\n", &ctx);
    }
    if (pending_addu_tgt && g_gobj_loaded && pfn_TArrayAdd) {
        orig_AddUnique = (PFN_TArrayAddUnique)install_trampoline(pending_addu_tgt, hook_AddUnique, pending_addu_stolen);
    }
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    (void)lpvReserved;
    if (fdwReason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hinstDLL);
        InitializeCriticalSection(&g_gobj_cs);
        QueryPerformanceFrequency(&g_qpc_freq);
        QueryPerformanceCounter(&g_qpc_start);
        GetCurrentDirectoryW(MAX_PATH, g_cwd_w);

        wchar_t cfg[MAX_PATH] = {0};
        if (GetEnvironmentVariableW(L"ARK_TURBO_CFG", cfg, MAX_PATH) == 0) {
            wcscpy_s(cfg, MAX_PATH, L"ark_turbo.cfg");
        }
        load_config(cfg);
        if (g_log_path[0]) DeleteFileW(g_log_path);
        write_log("=== ARK TurboSlim VFS Initialized ===\n");
        if (orig_AddUnique) {
            write_log("[HOOK] GObjLoaded O(1) hash acceleration enabled (AddUnique=%p)\n", orig_AddUnique);
        }
        mount_all_paks_and_build_index();
        if (g_vfs_strict && g_ark_root_w[0]) init_physical_snapshot();
        patch_iat(GetModuleHandleW(NULL));
    } else if (fdwReason == DLL_PROCESS_DETACH) {
        log_final_stats();
    }
    return TRUE;
}
