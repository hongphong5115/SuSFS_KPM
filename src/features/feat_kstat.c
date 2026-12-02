/* SPDX-License-Identifier: GPL-2.0 */
#include "../susfs_core.h"

struct susfs_kstat_entry {
    uint32_t target_dev;
    uint64_t target_ino;
    struct susfs_kstat_req info;
    uint8_t  spoofed_kstatfs[SUSFS_OFF_KSTATFS_SIZEOF];
    bool     has_kstatfs;
};

struct susfs_kstat_table {
    uint32_t count;
    struct susfs_kstat_entry entries[SUSFS_MAX_KSTAT_RULES];
};

static struct susfs_kstat_table *g_kstat_tbl = NULL;
static susfs_mutex_t g_kstat_mtx;

static uint64_t g_generic_fillattr_addr = 0;
static uint64_t g_vfs_getattr_nosec_addr = 0;
static uint64_t g_kstat_vfs_statfs_addr = 0;
static uint64_t g_kstat_show_map_vma_addr = 0;
static uint64_t g_kstat_fd_seq_show_addr = 0;

static const struct susfs_kstat_entry *lookup_kstat_rcu(uint32_t dev, uint64_t ino)
{
    struct susfs_kstat_table *tbl = READ_ONCE(g_kstat_tbl);
    if (!tbl || tbl->count == 0)
        return NULL;
    for (uint32_t i = 0; i < tbl->count; i++) {
        if (tbl->entries[i].target_ino == ino && tbl->entries[i].target_dev == dev)
            return &tbl->entries[i];
    }
    return NULL;
}

static void apply_kstat_fields(const struct susfs_kstat_entry *e, void *kstat_ptr)
{
    uint32_t m = e->info.spoof_mask;
    if (m & SUSFS_KSTAT_SPOOF_INO)
        *OFF_PTR(kstat_ptr, SUSFS_OFF_KSTAT_INO, uint64_t) = e->info.spoofed_ino;
    if (m & SUSFS_KSTAT_SPOOF_DEV)
        *OFF_PTR(kstat_ptr, SUSFS_OFF_KSTAT_DEV, uint32_t) = (uint32_t)e->info.spoofed_dev;
    if (m & SUSFS_KSTAT_SPOOF_NLINK)
        *OFF_PTR(kstat_ptr, SUSFS_OFF_KSTAT_NLINK, uint32_t) = e->info.spoofed_nlink;
    if (m & SUSFS_KSTAT_SPOOF_SIZE)
        *OFF_PTR(kstat_ptr, SUSFS_OFF_KSTAT_SIZE, int64_t) = e->info.spoofed_size;
    if (m & SUSFS_KSTAT_SPOOF_ATIME) {
        *OFF_PTR(kstat_ptr, SUSFS_OFF_KSTAT_ATIME, int64_t) = e->info.spoofed_atime_sec;
        *OFF_PTR(kstat_ptr, SUSFS_OFF_KSTAT_ATIME + 8, int64_t) = e->info.spoofed_atime_nsec;
    }
    if (m & SUSFS_KSTAT_SPOOF_MTIME) {
        *OFF_PTR(kstat_ptr, SUSFS_OFF_KSTAT_MTIME, int64_t) = e->info.spoofed_mtime_sec;
        *OFF_PTR(kstat_ptr, SUSFS_OFF_KSTAT_MTIME + 8, int64_t) = e->info.spoofed_mtime_nsec;
    }
    if (m & SUSFS_KSTAT_SPOOF_CTIME) {
        *OFF_PTR(kstat_ptr, SUSFS_OFF_KSTAT_CTIME, int64_t) = e->info.spoofed_ctime_sec;
        *OFF_PTR(kstat_ptr, SUSFS_OFF_KSTAT_CTIME + 8, int64_t) = e->info.spoofed_ctime_nsec;
    }
    if (m & SUSFS_KSTAT_SPOOF_BLOCKS)
        *OFF_PTR(kstat_ptr, SUSFS_OFF_KSTAT_BLOCKS, uint64_t) = e->info.spoofed_blocks;
    if (m & SUSFS_KSTAT_SPOOF_BLKSIZE)
        *OFF_PTR(kstat_ptr, SUSFS_OFF_KSTAT_BLKSIZE, uint32_t) = e->info.spoofed_blksize;
}

static void spoof_inode_kstat(const void *inode, void *kstat_ptr)
{
    uint32_t dev;
    uint64_t ino;
    const struct susfs_kstat_entry *e;

    if (!inode || !kstat_ptr)
        return;

    const void *sb = inode_sb_ptr(inode);
    if (!sb)
        return;

    dev = sb_dev_val(sb);
    ino = inode_ino_val(inode);

    __rcu_read_lock();
    e = lookup_kstat_rcu(dev, ino);
    if (e)
        apply_kstat_fields(e, kstat_ptr);
    __rcu_read_unlock();
}

static void after_generic_fillattr(hook_fargs2_t *fargs, void *udata)
{
    (void)udata;
    if (!susfs_feature_enabled(SUSFS_FEAT_KSTAT) || !READ_ONCE(g_kstat_tbl) || !susfs_is_target_proc())
        return;
    spoof_inode_kstat((const void *)fargs->arg0, (void *)fargs->arg1);
}

static void after_vfs_getattr_nosec(hook_fargs4_t *fargs, void *udata)
{
    const void *path = (const void *)fargs->arg0;
    void *stat = (void *)fargs->arg1;
    (void)udata;

    if ((long)fargs->ret != 0 || !path || !stat)
        return;
    if (!susfs_feature_enabled(SUSFS_FEAT_KSTAT) || !READ_ONCE(g_kstat_tbl) || !susfs_is_target_proc())
        return;

    const void *dentry = *OFF_PTR(path, SUSFS_OFF_PATH_DENTRY, const void *);
    if (dentry)
        spoof_inode_kstat(dentry_inode_ptr(dentry), stat);
}

static void after_kstat_vfs_statfs(hook_fargs2_t *fargs, void *udata)
{
    const void *path = (const void *)fargs->arg0;
    void *kstatfs_buf = (void *)fargs->arg1;
    const void *dentry, *inode, *sb;
    const struct susfs_kstat_entry *e;
    (void)udata;

    if ((long)fargs->ret != 0 || !path || !kstatfs_buf)
        return;
    if (!susfs_feature_enabled(SUSFS_FEAT_KSTAT) || !READ_ONCE(g_kstat_tbl) || !susfs_is_target_proc())
        return;

    dentry = *OFF_PTR(path, SUSFS_OFF_PATH_DENTRY, const void *);
    inode = dentry ? dentry_inode_ptr(dentry) : NULL;
    sb = inode ? inode_sb_ptr(inode) : NULL;
    if (!sb)
        return;

    __rcu_read_lock();
    e = lookup_kstat_rcu(sb_dev_val(sb), inode_ino_val(inode));
    if (e && e->has_kstatfs && (e->info.spoof_mask & SUSFS_KSTAT_SPOOF_STATFS))
        susfs_memcpy(kstatfs_buf, e->spoofed_kstatfs, SUSFS_OFF_KSTATFS_SIZEOF);
    __rcu_read_unlock();
}

/* Format major:minor decimal + ino decimal inside seq_file line from show_map_vma */
static size_t fmt_u64_dec(uint64_t v, char *out)
{
    char tmp[24];
    size_t n = 0, p = 0;
    do {
        tmp[n++] = (char)('0' + (v % 10ULL));
        v /= 10ULL;
    } while (v);
    while (n > 0)
        out[p++] = tmp[--n];
    out[p] = '\0';
    return p;
}

static size_t fmt_hex_min2(uint32_t v, char *out)
{
    static const char hex[] = "0123456789abcdef";
    char tmp[16];
    size_t n = 0, p = 0;
    do {
        tmp[n++] = hex[v & 0xfU];
        v >>= 4;
    } while (v);
    while (n < 2)
        tmp[n++] = '0';
    while (n > 0)
        out[p++] = tmp[--n];
    out[p] = '\0';
    return p;
}

static void before_kstat_show_map_vma(hook_fargs2_t *fargs, void *udata)
{
    void *m = (void *)fargs->arg0;
    (void)udata;
    /* Use data2/data3 to avoid colliding with feat_maps (data0/data1) */
    fargs->local.data2 = (uint64_t)seq_count_val(m);
    fargs->local.data3 = 0;
    if (susfs_feature_enabled(SUSFS_FEAT_KSTAT) && READ_ONCE(g_kstat_tbl) && susfs_is_target_proc())
        fargs->local.data3 = 1;
}

static void after_kstat_show_map_vma(hook_fargs2_t *fargs, void *udata)
{
    void *m = (void *)fargs->arg0;
    const void *vma = (const void *)fargs->arg1;
    size_t prev = (size_t)fargs->local.data2;
    size_t cur, sz;
    const void *file, *inode, *sb;
    char *buf;
    (void)udata;

    if (!fargs->local.data3)
        return;

    cur = seq_count_val(m);
    sz = seq_size_val(m);
    buf = seq_buf_ptr(m);
    /* Guard: if SUS_MAP already rolled back m->count == prev, skip cleanly */
    if (!buf || cur <= prev || cur > sz)
        return;

    file = vma ? vma_file_ptr(vma) : NULL;
    inode = file ? file_inode_ptr(file) : NULL;
    sb = inode ? inode_sb_ptr(inode) : NULL;
    if (!sb)
        return;

    uint32_t dev = sb_dev_val(sb);
    uint64_t ino = inode_ino_val(inode);

    uint32_t spoof_mask = 0;
    uint32_t spoofed_dev_u32 = 0;
    uint64_t spoofed_ino_u64 = 0;
    bool hit = false;
    __rcu_read_lock();
    const struct susfs_kstat_entry *e = lookup_kstat_rcu(dev, ino);
    if (e && (e->info.spoof_mask & (SUSFS_KSTAT_SPOOF_DEV | SUSFS_KSTAT_SPOOF_INO))) {
        spoof_mask = e->info.spoof_mask;
        spoofed_dev_u32 = (uint32_t)e->info.spoofed_dev;
        spoofed_ino_u64 = e->info.spoofed_ino;
        hit = true;
    }
    __rcu_read_unlock();
    if (!hit)
        return;

    /* show_map_vma format: "<start>-<end> <perms> <pgoff> <mm:nn> <ino><spaces|\n><path>\n" */
    char *line = buf + prev;
    size_t llen = cur - prev;
    int spaces = 0;
    size_t tok3 = 0, tok5 = 0;
    for (size_t i = 0; i < llen; i++) {
        if (line[i] == ' ') {
            spaces++;
            if (spaces == 3)
                tok3 = i + 1;
            else if (spaces == 5) {
                tok5 = i;
                break;
            }
        } else if (spaces == 4 && line[i] == '\n') {
            tok5 = i;
            break;
        }
    }
    if (tok3 == 0 || tok5 <= tok3)
        return;

    uint32_t s_dev = (spoof_mask & SUSFS_KSTAT_SPOOF_DEV) ? spoofed_dev_u32 : dev;
    uint64_t s_ino = (spoof_mask & SUSFS_KSTAT_SPOOF_INO) ? spoofed_ino_u64 : ino;
    uint32_t maj = s_dev >> 20;
    uint32_t min = s_dev & 0xfffffU;

    char rep[64];
    size_t rp = 0;
    rp += fmt_hex_min2(maj, rep + rp);
    rep[rp++] = ':';
    rp += fmt_hex_min2(min, rep + rp);
    rep[rp++] = ' ';
    rp += fmt_u64_dec(s_ino, rep + rp);

    size_t old_span = tok5 - tok3;
    if (cur - old_span + rp <= sz) {
        size_t tail = llen - tok5;
        /* Shift tail cleanly in both directions */
        if (rp > old_span) {
            for (size_t i = tail; i > 0; i--)
                line[tok3 + rp + i - 1] = line[tok5 + i - 1];
        } else if (rp < old_span) {
            for (size_t i = 0; i < tail; i++)
                line[tok3 + rp + i] = line[tok5 + i];
        }
        susfs_memcpy(line + tok3, rep, rp);
        seq_set_count(m, cur - old_span + rp);
    }
}

static uint64_t parse_hex_u64(const char *s, size_t max_len, size_t *consumed)
{
    uint64_t v = 0;
    size_t i = 0;
    while (i < max_len) {
        char c = s[i];
        if (c >= '0' && c <= '9')
            v = (v << 4) | (uint64_t)(c - '0');
        else if (c >= 'a' && c <= 'f')
            v = (v << 4) | (uint64_t)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F')
            v = (v << 4) | (uint64_t)(c - 'A' + 10);
        else
            break;
        i++;
    }
    if (consumed)
        *consumed = i;
    return v;
}

static size_t fmt_u64_hex(uint64_t v, char *out)
{
    static const char hex[] = "0123456789abcdef";
    char tmp[20];
    size_t n = 0, p = 0;
    do {
        tmp[n++] = hex[v & 0xfULL];
        v >>= 4;
    } while (v);
    while (n > 0)
        out[p++] = tmp[--n];
    out[p] = '\0';
    return p;
}

static void before_kstat_fd_seq_show(hook_fargs2_t *fargs, void *udata)
{
    void *m = (void *)fargs->arg0;
    (void)udata;
    /* Use data2/data3 to avoid colliding with feat_mounts (data0/data1) */
    fargs->local.data2 = (uint64_t)seq_count_val(m);
    fargs->local.data3 = 0;
    if (susfs_feature_enabled(SUSFS_FEAT_KSTAT) && READ_ONCE(g_kstat_tbl) && susfs_is_target_proc())
        fargs->local.data3 = 1;
}

/* Rewrite inotify wd line "inotify wd:X ino:<hex> sdev:<hex>" if inode matches SUS_KSTAT */
static void after_kstat_fd_seq_show(hook_fargs2_t *fargs, void *udata)
{
    void *m = (void *)fargs->arg0;
    size_t prev = (size_t)fargs->local.data2;
    size_t cur, sz;
    char *buf, *p, *end;
    (void)udata;

    if (!fargs->local.data3 || (long)fargs->ret != 0)
        return;

    cur = seq_count_val(m);
    sz = seq_size_val(m);
    buf = seq_buf_ptr(m);
    if (!buf || cur <= prev || cur > sz)
        return;

    p = buf + prev;
    end = buf + cur;
    while (p < end) {
        char *hit = (char *)susfs_memmem(p, (size_t)(end - p), " ino:", 5);
        if (!hit)
            break;
        char *ino_s = hit + 5;
        size_t ino_len = 0, dev_len = 0;
        uint64_t ino = parse_hex_u64(ino_s, (size_t)(end - ino_s), &ino_len);
        char *sdev_tag = (char *)susfs_memmem(ino_s + ino_len, (size_t)(end - (ino_s + ino_len)), " sdev:", 6);
        if (!sdev_tag || sdev_tag != ino_s + ino_len) {
            p = ino_s + ino_len;
            continue;
        }
        char *dev_s = sdev_tag + 6;
        uint32_t dev = (uint32_t)parse_hex_u64(dev_s, (size_t)(end - dev_s), &dev_len);

        uint32_t spoof_mask = 0;
        uint64_t s_ino = 0;
        uint32_t s_dev = 0;
        bool found = false;
        __rcu_read_lock();
        const struct susfs_kstat_entry *e = lookup_kstat_rcu(dev, ino);
        if (e && (e->info.spoof_mask & (SUSFS_KSTAT_SPOOF_INO | SUSFS_KSTAT_SPOOF_DEV))) {
            spoof_mask = e->info.spoof_mask;
            s_ino = e->info.spoofed_ino;
            s_dev = (uint32_t)e->info.spoofed_dev;
            found = true;
        }
        __rcu_read_unlock();

        if (found) {
            char rep[48];
            size_t rp = 0;
            uint64_t n_ino = (spoof_mask & SUSFS_KSTAT_SPOOF_INO) ? s_ino : ino;
            uint32_t n_dev = (spoof_mask & SUSFS_KSTAT_SPOOF_DEV) ? s_dev : dev;
            susfs_memcpy(rep + rp, " ino:", 5);
            rp += 5;
            rp += fmt_u64_hex(n_ino, rep + rp);
            susfs_memcpy(rep + rp, " sdev:", 6);
            rp += 6;
            rp += fmt_u64_hex(n_dev, rep + rp);

            size_t old_span = (size_t)((dev_s + dev_len) - hit);
            if (cur - old_span + rp <= sz) {
                char *tail_src = dev_s + dev_len;
                size_t tail = (size_t)(end - tail_src);
                if (rp > old_span) {
                    for (size_t i = tail; i > 0; i--)
                        hit[rp + i - 1] = tail_src[i - 1];
                } else if (rp < old_span) {
                    for (size_t i = 0; i < tail; i++)
                        hit[rp + i] = tail_src[i];
                }
                susfs_memcpy(hit, rep, rp);
                cur = cur - old_span + rp;
                seq_set_count(m, cur);
                end = buf + cur;
                p = hit + rp;
                continue;
            }
        }
        p = dev_s + dev_len;
    }
}

static void capture_live_inode_into_entry(const char *pathname, struct susfs_kstat_entry *e,
                                          bool update_target_only, const struct susfs_kstat_req *ov)
{
    susfs_path_t kpath;
    void *dentry, *mnt, *inode, *sb;
    int rc = kern_path(pathname, 0, &kpath);
    if (rc)
        return;

    dentry = *OFF_PTR(&kpath, SUSFS_OFF_PATH_DENTRY, void *);
    mnt = *OFF_PTR(&kpath, SUSFS_OFF_PATH_MNT, void *);
    inode = dentry ? dentry_inode_ptr(dentry) : NULL;
    sb = inode ? inode_sb_ptr(inode) : NULL;

    if (sb) {
        e->target_dev = sb_dev_val(sb);
        e->target_ino = inode_ino_val(inode);

        if (!update_target_only) {
            uint32_t m = ov->spoof_mask;
            e->info.spoof_mask = m ? m : (SUSFS_KSTAT_SPOOF_INO | SUSFS_KSTAT_SPOOF_DEV |
                                          SUSFS_KSTAT_SPOOF_NLINK | SUSFS_KSTAT_SPOOF_SIZE |
                                          SUSFS_KSTAT_SPOOF_ATIME | SUSFS_KSTAT_SPOOF_MTIME |
                                          SUSFS_KSTAT_SPOOF_CTIME | SUSFS_KSTAT_SPOOF_BLOCKS |
                                          SUSFS_KSTAT_SPOOF_BLKSIZE | SUSFS_KSTAT_SPOOF_MNT_ID |
                                          SUSFS_KSTAT_SPOOF_STATFS);
            e->info.spoofed_ino = (m & SUSFS_KSTAT_SPOOF_INO) ? ov->spoofed_ino : e->target_ino;
            e->info.spoofed_dev = (m & SUSFS_KSTAT_SPOOF_DEV) ? ov->spoofed_dev : e->target_dev;
            e->info.spoofed_nlink = (m & SUSFS_KSTAT_SPOOF_NLINK) ? ov->spoofed_nlink :
                                    *OFF_PTR(inode, SUSFS_OFF_INODE_I_NLINK, uint32_t);
            e->info.spoofed_size = (m & SUSFS_KSTAT_SPOOF_SIZE) ? ov->spoofed_size :
                                   *OFF_PTR(inode, SUSFS_OFF_INODE_I_SIZE, int64_t);
            e->info.spoofed_atime_sec = (m & SUSFS_KSTAT_SPOOF_ATIME) ? ov->spoofed_atime_sec :
                                        *OFF_PTR(inode, SUSFS_OFF_INODE_I_ATIME, int64_t);
            e->info.spoofed_atime_nsec = (m & SUSFS_KSTAT_SPOOF_ATIME) ? ov->spoofed_atime_nsec :
                                         *OFF_PTR(inode, SUSFS_OFF_INODE_I_ATIME + 8, int64_t);
            e->info.spoofed_mtime_sec = (m & SUSFS_KSTAT_SPOOF_MTIME) ? ov->spoofed_mtime_sec :
                                        *OFF_PTR(inode, SUSFS_OFF_INODE_I_MTIME, int64_t);
            e->info.spoofed_mtime_nsec = (m & SUSFS_KSTAT_SPOOF_MTIME) ? ov->spoofed_mtime_nsec :
                                         *OFF_PTR(inode, SUSFS_OFF_INODE_I_MTIME + 8, int64_t);
            e->info.spoofed_ctime_sec = (m & SUSFS_KSTAT_SPOOF_CTIME) ? ov->spoofed_ctime_sec :
                                        *OFF_PTR(inode, SUSFS_OFF_INODE_I_CTIME, int64_t);
            e->info.spoofed_ctime_nsec = (m & SUSFS_KSTAT_SPOOF_CTIME) ? ov->spoofed_ctime_nsec :
                                         *OFF_PTR(inode, SUSFS_OFF_INODE_I_CTIME + 8, int64_t);
            e->info.spoofed_blocks = (m & SUSFS_KSTAT_SPOOF_BLOCKS) ? ov->spoofed_blocks :
                                     *OFF_PTR(inode, SUSFS_OFF_INODE_I_BLOCKS, uint64_t);
            if (m & SUSFS_KSTAT_SPOOF_BLKSIZE) {
                e->info.spoofed_blksize = ov->spoofed_blksize;
            } else {
                uint8_t bits = *OFF_PTR(inode, SUSFS_OFF_INODE_I_BLKBITS, uint8_t);
                e->info.spoofed_blksize = (bits < 31) ? (1U << bits) : 4096U;
            }
            e->info.spoofed_mnt_id = (m & SUSFS_KSTAT_SPOOF_MNT_ID) ? ov->spoofed_mnt_id :
                                     (mnt ? mnt_id_val(mnt) : 0);

            if (vfs_statfs(&kpath, e->spoofed_kstatfs) == 0) {
                e->has_kstatfs = true;
                if (m & SUSFS_KSTAT_SPOOF_STATFS) {
                    if (ov->spoofed_f_type)
                        *OFF_PTR(e->spoofed_kstatfs, SUSFS_OFF_KSTATFS_FTYPE, long) = (long)ov->spoofed_f_type;
                    if (ov->spoofed_f_flags)
                        *OFF_PTR(e->spoofed_kstatfs, SUSFS_OFF_KSTATFS_F_FLAGS, long) = (long)ov->spoofed_f_flags;
                }
            }
        }
    }
    path_put(&kpath);
}

int susfs_feat_kstat_init(uint32_t *hooked_mask, uint64_t fd_seq_show_addr)
{
    hook_err_t herr;
    susfs_mutex_init(&g_kstat_mtx, "susfs_kstat");
    g_kstat_fd_seq_show_addr = fd_seq_show_addr;

    g_generic_fillattr_addr = kallsyms_lookup_name("generic_fillattr");
    g_vfs_getattr_nosec_addr = kallsyms_lookup_name("vfs_getattr_nosec");
    g_kstat_vfs_statfs_addr = kallsyms_lookup_name("vfs_statfs");
    g_kstat_show_map_vma_addr = kallsyms_lookup_name("show_map_vma");

    if (g_generic_fillattr_addr) {
        herr = hook_wrap2((void *)(uintptr_t)g_generic_fillattr_addr, NULL, after_generic_fillattr, NULL);
        if (herr == HOOK_NO_ERR)
            *hooked_mask |= SUSFS_FEAT_KSTAT;
    }
    if (g_vfs_getattr_nosec_addr) {
        herr = hook_wrap4((void *)(uintptr_t)g_vfs_getattr_nosec_addr, NULL, after_vfs_getattr_nosec, NULL);
        if (herr == HOOK_NO_ERR)
            *hooked_mask |= SUSFS_FEAT_KSTAT;
    }
    if (g_kstat_vfs_statfs_addr)
        (void)hook_wrap2((void *)(uintptr_t)g_kstat_vfs_statfs_addr, NULL, after_kstat_vfs_statfs, NULL);
    if (g_kstat_show_map_vma_addr)
        (void)hook_wrap2((void *)(uintptr_t)g_kstat_show_map_vma_addr,
                         before_kstat_show_map_vma, after_kstat_show_map_vma, NULL);
    if (g_kstat_fd_seq_show_addr)
        (void)hook_wrap2((void *)(uintptr_t)g_kstat_fd_seq_show_addr,
                         before_kstat_fd_seq_show, after_kstat_fd_seq_show, NULL);
    return 0;
}

void susfs_feat_kstat_exit(uint32_t hooked_mask)
{
    if (hooked_mask & SUSFS_FEAT_KSTAT) {
        if (g_generic_fillattr_addr)
            hook_unwrap((void *)(uintptr_t)g_generic_fillattr_addr, NULL, after_generic_fillattr);
        if (g_vfs_getattr_nosec_addr)
            hook_unwrap((void *)(uintptr_t)g_vfs_getattr_nosec_addr, NULL, after_vfs_getattr_nosec);
        if (g_kstat_vfs_statfs_addr)
            hook_unwrap((void *)(uintptr_t)g_kstat_vfs_statfs_addr, NULL, after_kstat_vfs_statfs);
        if (g_kstat_show_map_vma_addr)
            hook_unwrap((void *)(uintptr_t)g_kstat_show_map_vma_addr,
                        before_kstat_show_map_vma, after_kstat_show_map_vma);
        if (g_kstat_fd_seq_show_addr)
            hook_unwrap((void *)(uintptr_t)g_kstat_fd_seq_show_addr,
                        before_kstat_fd_seq_show, after_kstat_fd_seq_show);
    }
    if (g_kstat_tbl) {
        kfree(g_kstat_tbl);
        g_kstat_tbl = NULL;
    }
}

int susfs_feat_kstat_cmd(uint32_t cmd, const void __user *uptr, uint32_t ulen)
{
    struct susfs_kstat_table *nt, *old;

    if (cmd == SUSFS_CMD_CLEAR_KSTATS) {
        nt = (struct susfs_kstat_table *)susfs_kzalloc(sizeof(*nt));
        if (!nt)
            return -ENOMEM;
        mutex_lock(&g_kstat_mtx);
        old = g_kstat_tbl;
        WRITE_ONCE(g_kstat_tbl, nt);
        mutex_unlock(&g_kstat_mtx);
        if (old) {
            synchronize_rcu();
            kfree(old);
        }
        return 0;
    }

    if (ulen != sizeof(struct susfs_kstat_req) || !uptr)
        return -EINVAL;

    struct susfs_kstat_req *req = (struct susfs_kstat_req *)susfs_kzalloc(sizeof(*req));
    if (!req)
        return -ENOMEM;
    if (susfs_copy_from_user(req, uptr, sizeof(*req))) {
        kfree(req);
        return -EFAULT;
    }
    req->target_pathname[SUSFS_MAX_PATH_LEN - 1] = '\0';
    if (req->target_pathname[0] == '\0') {
        kfree(req);
        return -EINVAL;
    }

    nt = (struct susfs_kstat_table *)susfs_kzalloc(sizeof(*nt));
    if (!nt) {
        kfree(req);
        return -ENOMEM;
    }

    mutex_lock(&g_kstat_mtx);
    old = g_kstat_tbl;
    if (old)
        susfs_memcpy(nt, old, sizeof(*nt));

    if (cmd == SUSFS_CMD_ADD_KSTAT) {
        struct susfs_kstat_entry ne;
        susfs_memset(&ne, 0, sizeof(ne));
        susfs_strlcpy(ne.info.target_pathname, req->target_pathname, sizeof(ne.info.target_pathname));
        capture_live_inode_into_entry(req->target_pathname, &ne, false, req);
        if (ne.target_ino == 0) {
            mutex_unlock(&g_kstat_mtx);
            kfree(nt);
            kfree(req);
            return -ENOENT;
        }
        uint32_t slot = nt->count;
        for (uint32_t i = 0; i < nt->count; i++) {
            if (susfs_strcmp(nt->entries[i].info.target_pathname, req->target_pathname) == 0) {
                slot = i;
                break;
            }
        }
        if (slot >= SUSFS_MAX_KSTAT_RULES) {
            mutex_unlock(&g_kstat_mtx);
            kfree(nt);
            kfree(req);
            return -ENOSPC;
        }
        nt->entries[slot] = ne;
        if (slot == nt->count)
            nt->count++;
    } else if (cmd == SUSFS_CMD_UPDATE_KSTAT) {
        int found_idx = -1;
        for (uint32_t i = 0; i < nt->count; i++) {
            if (susfs_strcmp(nt->entries[i].info.target_pathname, req->target_pathname) == 0) {
                found_idx = (int)i;
                break;
            }
        }
        if (found_idx < 0) {
            mutex_unlock(&g_kstat_mtx);
            kfree(nt);
            kfree(req);
            return -ENOENT;
        }
        uint64_t old_ino = nt->entries[found_idx].target_ino;
        capture_live_inode_into_entry(req->target_pathname, &nt->entries[found_idx], true, req);
        if (nt->entries[found_idx].target_ino == 0) {
            nt->entries[found_idx].target_ino = old_ino;
            mutex_unlock(&g_kstat_mtx);
            kfree(nt);
            kfree(req);
            return -ENOENT;
        }
    } else if (cmd == SUSFS_CMD_DEL_KSTAT) {
        uint32_t w = 0;
        for (uint32_t i = 0; i < nt->count; i++) {
            if (susfs_strcmp(nt->entries[i].info.target_pathname, req->target_pathname) != 0)
                nt->entries[w++] = nt->entries[i];
        }
        nt->count = w;
    } else {
        mutex_unlock(&g_kstat_mtx);
        kfree(nt);
        kfree(req);
        return -EINVAL;
    }

    WRITE_ONCE(g_kstat_tbl, nt);
    mutex_unlock(&g_kstat_mtx);
    kfree(req);
    if (old) {
        synchronize_rcu();
        kfree(old);
    }
    return 0;
}

void susfs_feat_kstat_status(struct susfs_status_resp *resp)
{
    struct susfs_kstat_table *tbl;
    __rcu_read_lock();
    tbl = READ_ONCE(g_kstat_tbl);
    resp->kstat_rule_count = tbl ? tbl->count : 0;
    __rcu_read_unlock();
}
