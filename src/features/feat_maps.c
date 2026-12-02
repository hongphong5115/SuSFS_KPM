/* SPDX-License-Identifier: GPL-2.0 */
#include "../susfs_core.h"

struct susfs_map_entry {
    bool     has_inode;
    uint32_t target_dev;
    uint64_t target_ino;
    char     pattern[SUSFS_MAX_PATH_LEN];
};

struct susfs_map_table {
    uint32_t count;
    struct susfs_map_entry entries[SUSFS_MAX_MAP_RULES];
};

static struct susfs_map_table *g_map_tbl = NULL;
static susfs_mutex_t g_map_mtx;

static uint64_t g_map_show_map_vma_addr = 0;
static uint64_t g_show_smap_addr = 0;
static uint64_t g_pagemap_read_addr = 0;
static uint64_t g_access_remote_vm_addr = 0;
static uint64_t g_proc_map_files_readdir_addr = 0;

static bool is_file_sus_map_rcu(const void *file)
{
    struct susfs_map_table *tbl = READ_ONCE(g_map_tbl);
    const void *inode, *sb, *dentry;
    uint32_t dev;
    uint64_t ino;
    const char *dname = NULL;
    u32 dname_len = 0;
    char pathbuf[256];
    const char *fullpath = NULL;

    if (!tbl || tbl->count == 0 || !file)
        return false;

    inode = file_inode_ptr(file);
    sb = inode ? inode_sb_ptr(inode) : NULL;
    if (!sb)
        return false;

    dev = sb_dev_val(sb);
    ino = inode_ino_val(inode);
    dentry = file_path_dentry(file);
    if (dentry)
        dname = dentry_name_ptr(dentry, &dname_len);

    for (uint32_t i = 0; i < tbl->count; i++) {
        const struct susfs_map_entry *e = &tbl->entries[i];
        if (e->has_inode) {
            if (e->target_ino == ino && e->target_dev == dev)
                return true;
        } else if (e->pattern[0]) {
            if (susfs_strstr(e->pattern, "/") == NULL) {
                if (dname && dname_len > 0 && dname_len < sizeof(pathbuf)) {
                    susfs_memcpy(pathbuf, dname, dname_len);
                    pathbuf[dname_len] = '\0';
                    if (susfs_strstr(pathbuf, e->pattern))
                        return true;
                }
            } else {
                if (!fullpath) {
                    char *dp = d_path((const char *)file + SUSFS_OFF_FILE_F_PATH, pathbuf, sizeof(pathbuf));
                    if (dp && (uintptr_t)dp < (uintptr_t)(pathbuf + sizeof(pathbuf)) &&
                        (uintptr_t)dp >= (uintptr_t)pathbuf)
                        fullpath = dp;
                }
                if (fullpath && susfs_strstr(fullpath, e->pattern))
                    return true;
            }
        }
    }
    return false;
}

static bool is_file_sus_map(const void *file)
{
    bool hit;
    __rcu_read_lock();
    hit = is_file_sus_map_rcu(file);
    __rcu_read_unlock();
    return hit;
}

static bool is_mm_range_sus_map(void *mm, unsigned long addr)
{
    bool hit = false;
    void *vma;
    if (!mm)
        return false;
    down_read((char *)mm + SUSFS_OFF_MM_MMAP_SEM);
    vma = find_vma(mm, addr);
    if (vma) {
        unsigned long vm_start = *OFF_PTR(vma, SUSFS_OFF_VMA_VM_START, unsigned long);
        unsigned long vm_end = *OFF_PTR(vma, SUSFS_OFF_VMA_VM_END, unsigned long);
        if (addr >= vm_start && addr < vm_end) {
            const void *vf = vma_file_ptr(vma);
            if (vf && is_file_sus_map(vf))
                hit = true;
        }
    }
    up_read((char *)mm + SUSFS_OFF_MM_MMAP_SEM);
    return hit;
}

/* show_map_vma(struct seq_file *m, struct vm_area_struct *vma) */
static void before_map_show_vma(hook_fargs2_t *fargs, void *udata)
{
    void *m = (void *)fargs->arg0;
    const void *vma = (const void *)fargs->arg1;
    (void)udata;

    fargs->local.data0 = (uint64_t)seq_count_val(m);
    fargs->local.data1 = 0;

    if (!susfs_feature_enabled(SUSFS_FEAT_MAP) || !READ_ONCE(g_map_tbl) || !susfs_is_target_proc())
        return;

    const void *vf = vma ? vma_file_ptr(vma) : NULL;
    if (vf && is_file_sus_map(vf))
        fargs->local.data1 = 1;
}

static void after_map_show_vma(hook_fargs2_t *fargs, void *udata)
{
    void *m = (void *)fargs->arg0;
    (void)udata;
    if (fargs->local.data1)
        seq_set_count(m, (size_t)fargs->local.data0);
}

/* show_smap(struct seq_file *m, void *v) */
static void before_show_smap(hook_fargs2_t *fargs, void *udata)
{
    const void *vma = (const void *)fargs->arg1;
    const void *vf;
    (void)udata;

    if (!susfs_feature_enabled(SUSFS_FEAT_MAP) || !READ_ONCE(g_map_tbl) || !susfs_is_target_proc())
        return;
    vf = vma ? vma_file_ptr(vma) : NULL;
    if (vf && is_file_sus_map(vf)) {
        fargs->ret = 0;
        fargs->skip_origin = 1;
    }
}

/* __access_remote_vm(mm, addr, buf, len, gup_flags) */
static void before_access_remote_vm(hook_fargs5_t *fargs, void *udata)
{
    void *mm = (void *)fargs->arg0;
    unsigned long addr = (unsigned long)fargs->arg1;
    (void)udata;

    if (!susfs_feature_enabled(SUSFS_FEAT_MAP) || !READ_ONCE(g_map_tbl) || !susfs_is_target_proc())
        return;
    if (is_mm_range_sus_map(mm, addr)) {
        fargs->ret = 0;
        fargs->skip_origin = 1;
    }
}

/* pagemap_read(file, buf, count, ppos) */
static void before_pagemap_read(hook_fargs4_t *fargs, void *udata)
{
    const void *file = (const void *)fargs->arg0;
    void __user *ubuf = (void __user *)fargs->arg1;
    size_t count = (size_t)fargs->arg2;
    long long *ppos = (long long *)fargs->arg3;
    void *mm;
    unsigned long vaddr;
    (void)udata;

    if (!file || !ppos || count < 8)
        return;
    if (!susfs_feature_enabled(SUSFS_FEAT_MAP) || !READ_ONCE(g_map_tbl) || !susfs_is_target_proc())
        return;

    mm = *OFF_PTR(file, SUSFS_OFF_FILE_PRIVATE_DATA, void *);
    vaddr = ((unsigned long)(*ppos >> 3)) << 12;
    if (mm && is_mm_range_sus_map(mm, vaddr)) {
        static const uint64_t zero_entry = 0ULL;
        if (ubuf && susfs_user_ptr_ok(ubuf, 8)) {
            int cp = compat_copy_to_user(ubuf, &zero_entry, 8);
            if (cp == 8) {
                *ppos += 8;
                fargs->ret = 8;
                fargs->skip_origin = 1;
                return;
            }
        }
        fargs->ret = (uint64_t)(-EFAULT);
        fargs->skip_origin = 1;
    }
}

/* proc_map_files_readdir(struct file *file, struct dir_context *ctx) */
typedef int (*dir_actor_fn)(void *ctx, const char *name, int namlen, long long offset, uint64_t ino, unsigned int d_type);

struct susfs_map_files_ctx {
    dir_actor_fn actor;
    long long    pos;
    void        *orig_ctx;
    void        *mm;
};

static int parse_range_start_hex(const char *s, int len, unsigned long *out_start)
{
    unsigned long v = 0;
    int i = 0;
    if (len <= 0)
        return -EINVAL;
    while (i < len && s[i] != '-') {
        char c = s[i];
        if (c >= '0' && c <= '9')
            v = (v << 4) | (unsigned long)(c - '0');
        else if (c >= 'a' && c <= 'f')
            v = (v << 4) | (unsigned long)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F')
            v = (v << 4) | (unsigned long)(c - 'A' + 10);
        else
            return -EINVAL;
        i++;
    }
    if (i == 0 || i >= len || s[i] != '-')
        return -EINVAL;
    *out_start = v;
    return 0;
}

static int susfs_map_files_actor(void *ctx, const char *name, int namlen, long long offset, uint64_t ino, unsigned int d_type)
{
    struct susfs_map_files_ctx *w = (struct susfs_map_files_ctx *)ctx;
    dir_actor_fn orig_actor = *OFF_PTR(w->orig_ctx, SUSFS_OFF_DIR_CTX_ACTOR, dir_actor_fn);

    /* Always keep "." and ".."; filter symlink entries ("<hex_start>-<hex_end>") belonging to SUS_MAP VMAs */
    if (d_type == 10 && w->mm && name) {
        unsigned long start_va = 0;
        if (parse_range_start_hex(name, namlen, &start_va) == 0 && is_mm_range_sus_map(w->mm, start_va))
            return 0;
    }
    return orig_actor(w->orig_ctx, name, namlen, offset, ino, d_type);
}

static void before_proc_map_files_readdir(hook_fargs2_t *fargs, void *udata)
{
    const void *file = (const void *)fargs->arg0;
    void *orig_ctx = (void *)fargs->arg1;
    struct susfs_map_files_ctx *w;
    const void *inode;
    void *pid_ptr, *task, *mm;
    (void)udata;

    fargs->local.data0 = 0;
    fargs->local.data1 = 0;
    if (!file || !orig_ctx)
        return;
    if (!susfs_feature_enabled(SUSFS_FEAT_MAP) || !READ_ONCE(g_map_tbl) || !susfs_is_target_proc())
        return;

    inode = file_inode_ptr(file);
    pid_ptr = inode ? *OFF_PTR(inode, SUSFS_OFF_PROC_INODE_PID_REL_INODE, void *) : NULL;
    task = pid_ptr ? get_pid_task(pid_ptr, 0) : NULL;
    mm = task ? get_task_mm(task) : NULL;
    if (task)
        susfs_put_task_struct(task);
    if (!mm)
        return;

    w = (struct susfs_map_files_ctx *)susfs_kzalloc(sizeof(*w));
    if (!w) {
        mmput(mm);
        return;
    }

    w->actor = susfs_map_files_actor;
    w->pos = *OFF_PTR(orig_ctx, SUSFS_OFF_DIR_CTX_POS, long long);
    w->orig_ctx = orig_ctx;
    w->mm = mm;

    fargs->local.data0 = (uint64_t)orig_ctx;
    fargs->local.data1 = (uint64_t)w;
    fargs->arg1 = (uint64_t)w;
}

static void after_proc_map_files_readdir(hook_fargs2_t *fargs, void *udata)
{
    void *orig_ctx = (void *)(uintptr_t)fargs->local.data0;
    struct susfs_map_files_ctx *w = (struct susfs_map_files_ctx *)(uintptr_t)fargs->local.data1;
    (void)udata;

    if (!w)
        return;
    if (orig_ctx)
        *OFF_PTR(orig_ctx, SUSFS_OFF_DIR_CTX_POS, long long) = w->pos;
    if (w->mm)
        mmput(w->mm);
    kfree(w);
}

int susfs_feat_maps_init(uint32_t *hooked_mask)
{
    hook_err_t herr;
    susfs_mutex_init(&g_map_mtx, "susfs_map");

    g_map_show_map_vma_addr = kallsyms_lookup_name("show_map_vma");
    g_show_smap_addr = kallsyms_lookup_name("show_smap");
    g_pagemap_read_addr = kallsyms_lookup_name("pagemap_read");
    g_access_remote_vm_addr = kallsyms_lookup_name("__access_remote_vm");
    g_proc_map_files_readdir_addr = kallsyms_lookup_name("proc_map_files_readdir");

    if (g_map_show_map_vma_addr) {
        herr = hook_wrap2((void *)(uintptr_t)g_map_show_map_vma_addr,
                          before_map_show_vma, after_map_show_vma, NULL);
        if (herr == HOOK_NO_ERR)
            *hooked_mask |= SUSFS_FEAT_MAP;
    }
    if (g_show_smap_addr)
        (void)hook_wrap2((void *)(uintptr_t)g_show_smap_addr, before_show_smap, NULL, NULL);
    if (g_pagemap_read_addr)
        (void)hook_wrap4((void *)(uintptr_t)g_pagemap_read_addr, before_pagemap_read, NULL, NULL);
    if (g_access_remote_vm_addr)
        (void)hook_wrap5((void *)(uintptr_t)g_access_remote_vm_addr, before_access_remote_vm, NULL, NULL);
    if (g_proc_map_files_readdir_addr)
        (void)hook_wrap2((void *)(uintptr_t)g_proc_map_files_readdir_addr,
                         before_proc_map_files_readdir, after_proc_map_files_readdir, NULL);
    return 0;
}

void susfs_feat_maps_exit(uint32_t hooked_mask)
{
    if (hooked_mask & SUSFS_FEAT_MAP) {
        if (g_map_show_map_vma_addr)
            hook_unwrap((void *)(uintptr_t)g_map_show_map_vma_addr,
                        before_map_show_vma, after_map_show_vma);
        if (g_show_smap_addr)
            hook_unwrap((void *)(uintptr_t)g_show_smap_addr, before_show_smap, NULL);
        if (g_pagemap_read_addr)
            hook_unwrap((void *)(uintptr_t)g_pagemap_read_addr, before_pagemap_read, NULL);
        if (g_access_remote_vm_addr)
            hook_unwrap((void *)(uintptr_t)g_access_remote_vm_addr, before_access_remote_vm, NULL);
        if (g_proc_map_files_readdir_addr)
            hook_unwrap((void *)(uintptr_t)g_proc_map_files_readdir_addr,
                        before_proc_map_files_readdir, after_proc_map_files_readdir);
    }
    if (g_map_tbl) {
        kfree(g_map_tbl);
        g_map_tbl = NULL;
    }
}

int susfs_feat_maps_cmd(uint32_t cmd, const void __user *uptr, uint32_t ulen)
{
    struct susfs_map_table *nt, *old;

    if (cmd == SUSFS_CMD_CLEAR_SUS_MAPS) {
        nt = (struct susfs_map_table *)susfs_kzalloc(sizeof(*nt));
        if (!nt)
            return -ENOMEM;
        mutex_lock(&g_map_mtx);
        old = g_map_tbl;
        WRITE_ONCE(g_map_tbl, nt);
        mutex_unlock(&g_map_mtx);
        if (old) {
            synchronize_rcu();
            kfree(old);
        }
        return 0;
    }

    if (ulen != sizeof(struct susfs_map_rule_req) || !uptr)
        return -EINVAL;

    struct susfs_map_rule_req req;
    if (susfs_copy_from_user(&req, uptr, sizeof(req)))
        return -EFAULT;
    req.pattern[SUSFS_MAX_PATH_LEN - 1] = '\0';
    if (req.pattern[0] == '\0')
        return -EINVAL;

    nt = (struct susfs_map_table *)susfs_kzalloc(sizeof(*nt));
    if (!nt)
        return -ENOMEM;

    mutex_lock(&g_map_mtx);
    old = g_map_tbl;
    if (old)
        susfs_memcpy(nt, old, sizeof(*nt));

    if (cmd == SUSFS_CMD_ADD_SUS_MAP) {
        struct susfs_map_entry ne;
        susfs_memset(&ne, 0, sizeof(ne));
        susfs_strlcpy(ne.pattern, req.pattern, sizeof(ne.pattern));
        if (req.match_by_path_inode) {
            susfs_path_t kp;
            if (kern_path(req.pattern, 0, &kp) == 0) {
                void *de = *OFF_PTR(&kp, SUSFS_OFF_PATH_DENTRY, void *);
                void *in = de ? dentry_inode_ptr(de) : NULL;
                void *sb = in ? inode_sb_ptr(in) : NULL;
                if (sb) {
                    ne.has_inode = true;
                    ne.target_dev = sb_dev_val(sb);
                    ne.target_ino = inode_ino_val(in);
                }
                path_put(&kp);
            }
            if (!ne.has_inode) {
                mutex_unlock(&g_map_mtx);
                kfree(nt);
                return -ENOENT;
            }
        }

        bool dup = false;
        for (uint32_t i = 0; i < nt->count; i++) {
            if (susfs_strcmp(nt->entries[i].pattern, ne.pattern) == 0 &&
                nt->entries[i].has_inode == ne.has_inode) {
                dup = true;
                nt->entries[i] = ne;
                break;
            }
        }
        if (!dup) {
            if (nt->count >= SUSFS_MAX_MAP_RULES) {
                mutex_unlock(&g_map_mtx);
                kfree(nt);
                return -ENOSPC;
            }
            nt->entries[nt->count++] = ne;
        }
    } else if (cmd == SUSFS_CMD_DEL_SUS_MAP) {
        uint32_t w = 0;
        for (uint32_t i = 0; i < nt->count; i++) {
            if (susfs_strcmp(nt->entries[i].pattern, req.pattern) != 0)
                nt->entries[w++] = nt->entries[i];
        }
        nt->count = w;
    } else {
        mutex_unlock(&g_map_mtx);
        kfree(nt);
        return -EINVAL;
    }

    WRITE_ONCE(g_map_tbl, nt);
    mutex_unlock(&g_map_mtx);
    if (old) {
        synchronize_rcu();
        kfree(old);
    }
    return 0;
}

void susfs_feat_maps_status(struct susfs_status_resp *resp)
{
    struct susfs_map_table *tbl;
    __rcu_read_lock();
    tbl = READ_ONCE(g_map_tbl);
    resp->map_rule_count = tbl ? tbl->count : 0;
    __rcu_read_unlock();
}
