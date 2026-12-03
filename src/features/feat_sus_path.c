/* SPDX-License-Identifier: GPL-2.0 */
#include "../susfs_core.h"

#define SUSFS_AT_FDCWD (-100)
#define SUSFS_PATH_STACK_MAX 384

struct susfs_path_entry {
    char     path[SUSFS_MAX_PATH_LEN];
    uint16_t len;
    uint16_t parent_len;
    uint16_t base_off;
    uint16_t base_len;
};

struct susfs_path_table {
    uint32_t count;
    struct susfs_path_entry entries[SUSFS_MAX_PATH_RULES];
};

typedef int (*susfs_dir_actor_fn)(void *ctx, const char *name, int namlen,
                                  long long offset, uint64_t ino, unsigned int d_type);

struct susfs_path_dir_ctx {
    susfs_dir_actor_fn actor;
    long long          pos;
    void              *orig_ctx;
    char               parent_norm[SUSFS_MAX_PATH_LEN];
    uint16_t           parent_len;
};

static struct susfs_path_table *g_path_tbl = NULL;
static susfs_mutex_t g_path_mtx;

static uint64_t g_filename_lookup_addr = 0;
static uint64_t g_do_filp_open_addr = 0;
static uint64_t g_iterate_dir_addr = 0;

/* Returns number of UTF-8 bytes to skip if p[0..rem-1] starts with an ignorable/ZWC sequence */
static size_t ignorable_utf8_len(const uint8_t *p, size_t rem)
{
    if (rem >= 2 && p[0] == 0xC2 && p[1] == 0xAD)
        return 2; /* U+00AD SOFT HYPHEN */
    if (rem >= 2 && p[0] == 0xCD && p[1] == 0x8F)
        return 2; /* U+034F COMBINING GRAPHEME JOINER */
    if (rem >= 2 && p[0] == 0xD8 && p[1] == 0x9C)
        return 2; /* U+061C ARABIC LETTER MARK */
    if (rem >= 3 && p[0] == 0xE1 && p[1] == 0xA0 && p[2] == 0x8E)
        return 3; /* U+180E MONGOLIAN VOWEL SEPARATOR */
    if (rem >= 3 && p[0] == 0xE2 && p[1] == 0x80 &&
        ((p[2] >= 0x8B && p[2] <= 0x8F) || (p[2] >= 0xAA && p[2] <= 0xAE)))
        return 3; /* U+200B..200F, U+202A..202E */
    if (rem >= 3 && p[0] == 0xE2 && p[1] == 0x81 && p[2] >= 0xA0 && p[2] <= 0xAF)
        return 3; /* U+2060..206F */
    if (rem >= 3 && p[0] == 0xEF && p[1] == 0xBB && p[2] == 0xBF)
        return 3; /* U+FEFF BOM / ZWNBSP */
    return 0;
}

static size_t strip_ignorable_n(const char *src, size_t src_len, char *dst, size_t cap)
{
    const uint8_t *p = (const uint8_t *)src;
    size_t i = 0, w = 0;
    if (!src || !dst || cap == 0)
        return 0;
    while (i < src_len && w + 1 < cap) {
        size_t skip = ignorable_utf8_len(p + i, src_len - i);
        if (skip) {
            i += skip;
            continue;
        }
        dst[w++] = (char)p[i++];
    }
    dst[w] = '\0';
    return w;
}

struct alias_rule {
    const char *prefix;
    size_t      len;
};

static const struct alias_rule g_storage_aliases[] = {
    { "/sdcard",                        7 },
    { "/storage/self/primary",          21 },
    { "/data/media/0",                  13 },
    { "/mnt/user/0/emulated/0",         22 },
    { "/mnt/pass_through/0/emulated/0", 30 },
    { "/mnt/installer/0/emulated/0",    27 },
    { "/mnt/androidwritable/0/emulated/0", 33 },
};

static const char g_canon_storage[] = "/storage/emulated/0";
#define CANON_STORAGE_LEN 19U

/*
 * Normalize an absolute path:
 * 1) Strip ZWC/ignorable UTF-8 sequences
 * 2) Collapse '//', '/./', and resolve '/..'
 * 3) Rewrite Android shared-storage mount aliases to /storage/emulated/0
 */
static size_t susfs_normalize_path(const char *in, char *out, size_t out_cap)
{
    char stripped[SUSFS_PATH_STACK_MAX];
    char clean[SUSFS_PATH_STACK_MAX];
    size_t slen, i = 0, clen = 0;

    if (!in || !out || out_cap < 2)
        return 0;

    slen = strip_ignorable_n(in, susfs_strnlen(in, SUSFS_PATH_STACK_MAX - 1), stripped, sizeof(stripped));
    if (slen == 0 || stripped[0] != '/') {
        out[0] = '\0';
        return 0;
    }

    clean[clen++] = '/';
    while (i < slen) {
        while (i < slen && stripped[i] == '/')
            i++;
        if (i >= slen)
            break;

        size_t seg_start = i;
        while (i < slen && stripped[i] != '/')
            i++;
        size_t seg_len = i - seg_start;

        if (seg_len == 1 && stripped[seg_start] == '.')
            continue;
        if (seg_len == 2 && stripped[seg_start] == '.' && stripped[seg_start + 1] == '.') {
            if (clen > 1) {
                clen--;
                while (clen > 1 && clean[clen - 1] != '/')
                    clen--;
                if (clen > 1 && clean[clen - 1] == '/')
                    clen--;
            }
            continue;
        }

        if (clen > 1) {
            if (clen + 1 >= sizeof(clean))
                break;
            clean[clen++] = '/';
        }
        if (clen + seg_len >= sizeof(clean))
            seg_len = sizeof(clean) - clen - 1;
        if (seg_len > 0) {
            susfs_memcpy(clean + clen, stripped + seg_start, seg_len);
            clen += seg_len;
        }
    }
    clean[clen] = '\0';

    /* Apply shared-storage canonicalization */
    for (size_t a = 0; a < sizeof(g_storage_aliases) / sizeof(g_storage_aliases[0]); a++) {
        const char *pfx = g_storage_aliases[a].prefix;
        size_t plen = g_storage_aliases[a].len;
        if (clen >= plen && susfs_memcmp(clean, pfx, plen) == 0 &&
            (clean[plen] == '\0' || clean[plen] == '/')) {
            size_t rest_len = clen - plen;
            size_t total = CANON_STORAGE_LEN + rest_len;
            if (total >= out_cap)
                total = out_cap - 1;
            susfs_memcpy(out, g_canon_storage, CANON_STORAGE_LEN);
            size_t copy_rest = total - CANON_STORAGE_LEN;
            if (copy_rest > 0)
                susfs_memcpy(out + CANON_STORAGE_LEN, clean + plen, copy_rest);
            out[total] = '\0';
            return total;
        }
    }

    size_t final_len = clen >= out_cap ? out_cap - 1 : clen;
    susfs_memcpy(out, clean, final_len);
    out[final_len] = '\0';
    return final_len;
}

static bool has_dotdot_segment(const char *s)
{
    size_t i = 0;
    while (s[i]) {
        if (s[i] == '/' && s[i + 1] == '.' && s[i + 2] == '.' &&
            (s[i + 3] == '/' || s[i + 3] == '\0'))
            return true;
        i++;
    }
    return false;
}

static bool is_norm_path_hidden_rcu(const char *norm, size_t nlen)
{
    struct susfs_path_table *tbl = READ_ONCE(g_path_tbl);
    if (!tbl || tbl->count == 0 || nlen == 0)
        return false;

    for (uint32_t i = 0; i < tbl->count; i++) {
        const struct susfs_path_entry *e = &tbl->entries[i];
        if (nlen == e->len && susfs_memcmp(norm, e->path, e->len) == 0)
            return true;
        if (nlen > e->len && norm[e->len] == '/' && susfs_memcmp(norm, e->path, e->len) == 0)
            return true;
    }
    return false;
}

static bool dir_has_hidden_children_rcu(const char *parent_norm, size_t plen)
{
    struct susfs_path_table *tbl = READ_ONCE(g_path_tbl);
    if (!tbl || tbl->count == 0 || plen == 0)
        return false;

    for (uint32_t i = 0; i < tbl->count; i++) {
        const struct susfs_path_entry *e = &tbl->entries[i];
        if (e->parent_len == plen && susfs_memcmp(parent_norm, e->path, plen) == 0)
            return true;
    }
    return false;
}

static bool is_dir_entry_hidden_rcu(const char *parent_norm, size_t plen, const char *base, size_t blen)
{
    struct susfs_path_table *tbl = READ_ONCE(g_path_tbl);
    if (!tbl || tbl->count == 0 || blen == 0)
        return false;

    for (uint32_t i = 0; i < tbl->count; i++) {
        const struct susfs_path_entry *e = &tbl->entries[i];
        if (e->parent_len == plen && e->base_len == blen &&
            susfs_memcmp(parent_norm, e->path, plen) == 0 &&
            susfs_memcmp(base, e->path + e->base_off, blen) == 0)
            return true;
    }
    return false;
}

/*
 * Resolve absolute or dfd-relative pathname outside RCU lock, then check hidden rules under RCU.
 */
static bool resolve_dfd_and_check_hidden(int dfd, const char *raw)
{
    char norm[SUSFS_PATH_STACK_MAX];
    char dirbuf[SUSFS_PATH_STACK_MAX];
    char joined[SUSFS_PATH_STACK_MAX];
    size_t nlen = 0;
    bool hidden;

    if (!raw || !raw[0])
        return false;

    if (raw[0] == '/') {
        nlen = susfs_normalize_path(raw, norm, sizeof(norm));
    } else {
        const char *base_dir = NULL;
        if (dfd == SUSFS_AT_FDCWD) {
            void *task = susfs_current_task();
            void *fs = task ? *OFF_PTR(task, SUSFS_OFF_TASK_FS, void *) : NULL;
            if (!fs)
                return false;
            susfs_path_t pwd;
            susfs_memset(&pwd, 0, sizeof(pwd));
            _raw_spin_lock((char *)fs + SUSFS_OFF_FS_LOCK);
            susfs_memcpy(&pwd, (const char *)fs + SUSFS_OFF_FS_PWD, sizeof(pwd));
            path_get(&pwd);
            _raw_spin_unlock((char *)fs + SUSFS_OFF_FS_LOCK);
            base_dir = d_path(&pwd, dirbuf, sizeof(dirbuf));
            if (SUSFS_IS_ERR_PTR(base_dir))
                base_dir = NULL;
            path_put(&pwd);
        } else if (dfd >= 0) {
            void *f = fget_raw((unsigned int)dfd);
            if (!f)
                return false;
            base_dir = d_path((const char *)f + SUSFS_OFF_FILE_F_PATH, dirbuf, sizeof(dirbuf));
            if (SUSFS_IS_ERR_PTR(base_dir))
                base_dir = NULL;
            fput(f);
        } else {
            return false;
        }

        if (!base_dir || base_dir[0] != '/')
            return false;

        size_t dlen = susfs_strnlen(base_dir, SUSFS_PATH_STACK_MAX - 2);
        size_t rlen = susfs_strnlen(raw, SUSFS_PATH_STACK_MAX - 2);
        if (dlen + 1 + rlen >= sizeof(joined))
            return false;
        susfs_memcpy(joined, base_dir, dlen);
        joined[dlen] = '/';
        susfs_memcpy(joined + dlen + 1, raw, rlen);
        joined[dlen + 1 + rlen] = '\0';
        nlen = susfs_normalize_path(joined, norm, sizeof(norm));
    }

    if (nlen == 0)
        return false;

    __rcu_read_lock();
    hidden = is_norm_path_hidden_rcu(norm, nlen);
    __rcu_read_unlock();
    return hidden;
}

/*
 * Hooked on filename_lookup(int dfd, struct filename *name, unsigned flags, struct path *path, struct path *root)
 * Verified on RMX3370 4.19.157: filename_lookup frees `name` itself via inline putname before return;
 * callers (e.g. user_path_at_empty) do NOT free `name` afterwards.
 */
static void before_filename_lookup(hook_fargs5_t *fargs, void *udata)
{
    void *fn = (void *)fargs->arg1;
    const char *raw;
    (void)udata;

    if (!susfs_feature_enabled(SUSFS_FEAT_PATH) || !READ_ONCE(g_path_tbl) || !susfs_is_target_proc())
        return;
    if (!fn || SUSFS_IS_ERR_PTR(fn) || !filename_uptr_val(fn))
        return;

    raw = filename_name_ptr(fn);
    if (!raw || !raw[0])
        return;

    if (resolve_dfd_and_check_hidden((int)fargs->arg0, raw)) {
        putname(fn);
        fargs->ret = (uint64_t)(long)(-ENOENT);
        fargs->skip_origin = 1;
    }
}

/*
 * Hooked on do_filp_open(int dfd, struct filename *pathname, const struct open_flags *op)
 * Verified on RMX3370 4.19.157: do_sys_open holds ownership of `pathname` and frees it after do_filp_open returns.
 * Do NOT call putname(fn) here.
 */
static void before_do_filp_open(hook_fargs3_t *fargs, void *udata)
{
    void *fn = (void *)fargs->arg1;
    const char *raw;
    (void)udata;

    if (!susfs_feature_enabled(SUSFS_FEAT_PATH) || !READ_ONCE(g_path_tbl) || !susfs_is_target_proc())
        return;
    if (!fn || SUSFS_IS_ERR_PTR(fn) || !filename_uptr_val(fn))
        return;

    raw = filename_name_ptr(fn);
    if (!raw || !raw[0])
        return;

    if (resolve_dfd_and_check_hidden((int)fargs->arg0, raw)) {
        fargs->ret = (uint64_t)(long)(-ENOENT);
        fargs->skip_origin = 1;
    }
}

static int susfs_path_dir_actor(void *ctx, const char *name, int namlen,
                                long long offset, uint64_t ino, unsigned int d_type)
{
    struct susfs_path_dir_ctx *w = (struct susfs_path_dir_ctx *)ctx;
    susfs_dir_actor_fn orig_actor = *OFF_PTR(w->orig_ctx, SUSFS_OFF_DIR_CTX_ACTOR, susfs_dir_actor_fn);
    char clean_name[SUSFS_MAX_PATH_LEN];
    size_t clen;
    bool skip = false;

    if (name && namlen > 0 && !(namlen == 1 && name[0] == '.') &&
        !(namlen == 2 && name[0] == '.' && name[1] == '.')) {
        clen = strip_ignorable_n(name, (size_t)namlen, clean_name, sizeof(clean_name));
        if (clen > 0) {
            __rcu_read_lock();
            skip = is_dir_entry_hidden_rcu(w->parent_norm, w->parent_len, clean_name, clen);
            __rcu_read_unlock();
            if (skip)
                return 0;
        }
    }
    return orig_actor(w->orig_ctx, name, namlen, offset, ino, d_type);
}

static void before_iterate_dir(hook_fargs2_t *fargs, void *udata)
{
    const void *file = (const void *)fargs->arg0;
    void *orig_ctx = (void *)fargs->arg1;
    char dirbuf[SUSFS_PATH_STACK_MAX];
    char parent_norm[SUSFS_MAX_PATH_LEN];
    const char *dp;
    size_t plen;
    bool has_children;
    struct susfs_path_dir_ctx *w;
    (void)udata;

    fargs->local.data0 = 0;
    fargs->local.data1 = 0;
    if (!file || !orig_ctx)
        return;
    if (!susfs_feature_enabled(SUSFS_FEAT_PATH) || !READ_ONCE(g_path_tbl) || !susfs_is_target_proc())
        return;

    dp = d_path((const char *)file + SUSFS_OFF_FILE_F_PATH, dirbuf, sizeof(dirbuf));
    if (!dp || SUSFS_IS_ERR_PTR(dp))
        return;

    plen = susfs_normalize_path(dp, parent_norm, sizeof(parent_norm));
    if (plen == 0)
        return;

    __rcu_read_lock();
    has_children = dir_has_hidden_children_rcu(parent_norm, plen);
    __rcu_read_unlock();
    if (!has_children)
        return;

    w = (struct susfs_path_dir_ctx *)susfs_kzalloc(sizeof(*w));
    if (!w)
        return;

    w->actor = susfs_path_dir_actor;
    w->pos = *OFF_PTR(orig_ctx, SUSFS_OFF_DIR_CTX_POS, long long);
    w->orig_ctx = orig_ctx;
    susfs_memcpy(w->parent_norm, parent_norm, plen + 1);
    w->parent_len = (uint16_t)plen;

    fargs->local.data0 = (uint64_t)orig_ctx;
    fargs->local.data1 = (uint64_t)w;
    fargs->arg1 = (uint64_t)w;
}

static void after_iterate_dir(hook_fargs2_t *fargs, void *udata)
{
    void *orig_ctx = (void *)(uintptr_t)fargs->local.data0;
    struct susfs_path_dir_ctx *w = (struct susfs_path_dir_ctx *)(uintptr_t)fargs->local.data1;
    (void)udata;

    if (!w)
        return;
    if (orig_ctx)
        *OFF_PTR(orig_ctx, SUSFS_OFF_DIR_CTX_POS, long long) = w->pos;
    kfree(w);
}

static void fill_path_entry(struct susfs_path_entry *e, const char *norm, size_t nlen)
{
    size_t last_slash = 0;
    susfs_memset(e, 0, sizeof(*e));
    susfs_memcpy(e->path, norm, nlen + 1);
    e->len = (uint16_t)nlen;
    for (size_t i = 0; i < nlen; i++) {
        if (norm[i] == '/')
            last_slash = i;
    }
    e->parent_len = (last_slash == 0) ? 1 : (uint16_t)last_slash;
    e->base_off = (uint16_t)(last_slash + 1);
    e->base_len = (uint16_t)(nlen - last_slash - 1);
}

int susfs_feat_path_init(uint32_t *hooked_mask)
{
    hook_err_t h1 = HOOK_BAD_ADDRESS, h2 = HOOK_BAD_ADDRESS, h3 = HOOK_BAD_ADDRESS;
    susfs_mutex_init(&g_path_mtx, "susfs_path");

    g_filename_lookup_addr = kallsyms_lookup_name("filename_lookup");
    g_do_filp_open_addr = kallsyms_lookup_name("do_filp_open");
    g_iterate_dir_addr = kallsyms_lookup_name("iterate_dir");

    if (g_filename_lookup_addr)
        h1 = hook_wrap5((void *)(uintptr_t)g_filename_lookup_addr, before_filename_lookup, NULL, NULL);
    if (g_do_filp_open_addr)
        h2 = hook_wrap3((void *)(uintptr_t)g_do_filp_open_addr, before_do_filp_open, NULL, NULL);
    if (g_iterate_dir_addr)
        h3 = hook_wrap2((void *)(uintptr_t)g_iterate_dir_addr, before_iterate_dir, after_iterate_dir, NULL);

    if (h1 == HOOK_NO_ERR && h2 == HOOK_NO_ERR && h3 == HOOK_NO_ERR) {
        *hooked_mask |= SUSFS_FEAT_PATH;
        return 0;
    }
    if (h1 == HOOK_NO_ERR && g_filename_lookup_addr)
        hook_unwrap_remove((void *)(uintptr_t)g_filename_lookup_addr, before_filename_lookup, NULL, 1);
    if (h2 == HOOK_NO_ERR && g_do_filp_open_addr)
        hook_unwrap_remove((void *)(uintptr_t)g_do_filp_open_addr, before_do_filp_open, NULL, 1);
    if (h3 == HOOK_NO_ERR && g_iterate_dir_addr)
        hook_unwrap_remove((void *)(uintptr_t)g_iterate_dir_addr, before_iterate_dir, after_iterate_dir, 1);
    return -ENOENT;
}

void susfs_feat_path_exit(uint32_t hooked_mask)
{
    struct susfs_path_table *old;
    if (hooked_mask & SUSFS_FEAT_PATH) {
        if (g_filename_lookup_addr)
            hook_unwrap_remove((void *)(uintptr_t)g_filename_lookup_addr, before_filename_lookup, NULL, 1);
        if (g_do_filp_open_addr)
            hook_unwrap_remove((void *)(uintptr_t)g_do_filp_open_addr, before_do_filp_open, NULL, 1);
        if (g_iterate_dir_addr)
            hook_unwrap_remove((void *)(uintptr_t)g_iterate_dir_addr, before_iterate_dir, after_iterate_dir, 1);
    }
    old = g_path_tbl;
    WRITE_ONCE(g_path_tbl, NULL);
    if (old) {
        synchronize_rcu();
        kfree(old);
    }
}

int susfs_feat_path_cmd(uint32_t cmd, void __user *uptr, uint32_t ulen)
{
    if (cmd == SUSFS_CMD_CLEAR_SUS_PATHS) {
        struct susfs_path_table *old;
        mutex_lock(&g_path_mtx);
        old = g_path_tbl;
        WRITE_ONCE(g_path_tbl, NULL);
        if (old) {
            synchronize_rcu();
            kfree(old);
        }
        mutex_unlock(&g_path_mtx);
        return 0;
    }

    if (cmd == SUSFS_CMD_GET_SUS_PATHS) {
        struct susfs_path_list_resp *resp;
        struct susfs_path_table *tbl;
        int rc;

        if (!uptr || ulen < sizeof(*resp))
            return -EINVAL;
        resp = (struct susfs_path_list_resp *)susfs_kzalloc(sizeof(*resp));
        if (!resp)
            return -ENOMEM;

        __rcu_read_lock();
        tbl = READ_ONCE(g_path_tbl);
        if (tbl) {
            uint32_t n = tbl->count > SUSFS_MAX_PATH_RULES ? SUSFS_MAX_PATH_RULES : tbl->count;
            resp->count = n;
            for (uint32_t i = 0; i < n; i++)
                susfs_strlcpy(resp->paths[i], tbl->entries[i].path, SUSFS_MAX_PATH_LEN);
        }
        __rcu_read_unlock();

        rc = susfs_copy_to_user(uptr, resp, sizeof(*resp));
        kfree(resp);
        return rc;
    }

    if (!uptr || ulen != sizeof(struct susfs_path_rule_req))
        return -EINVAL;

    struct susfs_path_rule_req req;
    char norm[SUSFS_MAX_PATH_LEN];
    size_t nlen;

    if (susfs_copy_from_user(&req, uptr, sizeof(req)))
        return -EFAULT;
    req.pathname[SUSFS_MAX_PATH_LEN - 1] = '\0';

    if (req.pathname[0] != '/' || has_dotdot_segment(req.pathname))
        return -EINVAL;
    nlen = susfs_normalize_path(req.pathname, norm, sizeof(norm));
    if (nlen <= 1) /* reject empty or "/" */
        return -EINVAL;

    mutex_lock(&g_path_mtx);
    struct susfs_path_table *old = g_path_tbl;

    if (cmd == SUSFS_CMD_ADD_SUS_PATH) {
        if (old) {
            for (uint32_t i = 0; i < old->count; i++) {
                if (old->entries[i].len == nlen && susfs_memcmp(old->entries[i].path, norm, nlen) == 0) {
                    mutex_unlock(&g_path_mtx);
                    return 0; /* already present */
                }
            }
        }
        uint32_t cur_n = old ? old->count : 0;
        if (cur_n >= SUSFS_MAX_PATH_RULES) {
            mutex_unlock(&g_path_mtx);
            return -ENOSPC;
        }
        struct susfs_path_table *next = (struct susfs_path_table *)susfs_kzalloc(sizeof(*next));
        if (!next) {
            mutex_unlock(&g_path_mtx);
            return -ENOMEM;
        }
        if (old)
            susfs_memcpy(next, old, sizeof(*next));
        fill_path_entry(&next->entries[cur_n], norm, nlen);
        next->count = cur_n + 1;
        WRITE_ONCE(g_path_tbl, next);
        if (old) {
            synchronize_rcu();
            kfree(old);
        }
        mutex_unlock(&g_path_mtx);
        return 0;
    }

    if (cmd == SUSFS_CMD_DEL_SUS_PATH) {
        if (!old || old->count == 0) {
            mutex_unlock(&g_path_mtx);
            return -ENOENT;
        }
        int found = -1;
        for (uint32_t i = 0; i < old->count; i++) {
            if (old->entries[i].len == nlen && susfs_memcmp(old->entries[i].path, norm, nlen) == 0) {
                found = (int)i;
                break;
            }
        }
        if (found < 0) {
            mutex_unlock(&g_path_mtx);
            return -ENOENT;
        }
        struct susfs_path_table *next = NULL;
        if (old->count > 1) {
            next = (struct susfs_path_table *)susfs_kzalloc(sizeof(*next));
            if (!next) {
                mutex_unlock(&g_path_mtx);
                return -ENOMEM;
            }
            for (uint32_t i = 0; i < old->count; i++) {
                if ((int)i == found)
                    continue;
                next->entries[next->count++] = old->entries[i];
            }
        }
        WRITE_ONCE(g_path_tbl, next);
        synchronize_rcu();
        kfree(old);
        mutex_unlock(&g_path_mtx);
        return 0;
    }

    mutex_unlock(&g_path_mtx);
    return -EINVAL;
}

void susfs_feat_path_status(struct susfs_status_resp *resp)
{
    struct susfs_path_table *tbl;
    __rcu_read_lock();
    tbl = READ_ONCE(g_path_tbl);
    resp->path_rule_count = tbl ? tbl->count : 0;
    __rcu_read_unlock();
}
