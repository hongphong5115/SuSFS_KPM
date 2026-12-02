/* SPDX-License-Identifier: GPL-2.0 */
#include "../susfs_core.h"

struct susfs_mount_table {
    uint32_t count;
    struct susfs_mount_rule_req rules[SUSFS_MAX_MOUNT_RULES];
};

static struct susfs_mount_table *g_mount_tbl = NULL;
static susfs_mutex_t g_mount_mtx;

static uint64_t g_show_vfsmnt_addr = 0;
static uint64_t g_show_mountinfo_addr = 0;
static uint64_t g_show_vfsstat_addr = 0;
static uint64_t g_vfs_statfs_addr = 0;
static uint64_t g_vfs_ustat_addr = 0;
static uint64_t g_fd_seq_show = 0;

/* Preserve stock ColorOS vendor overlays expected by detectors */
static inline bool is_protected_stock_line(const char *line, size_t len)
{
    static const char vendor_ovl[] = "/mnt/vendor/my_";
    return susfs_memmem(line, len, vendor_ovl, sizeof(vendor_ovl) - 1) != NULL;
}

static bool match_mount_rules_rcu(const void *vfsmnt, const char *line, size_t line_len)
{
    struct susfs_mount_table *tbl = READ_ONCE(g_mount_tbl);
    const char *devname;
    int32_t mid;

    if (!tbl || tbl->count == 0)
        return false;
    if (line && line_len > 0 && is_protected_stock_line(line, line_len))
        return false;

    devname = vfsmnt ? mnt_devname_ptr(vfsmnt) : NULL;
    mid = vfsmnt ? mnt_id_val(vfsmnt) : -1;

    for (uint32_t i = 0; i < tbl->count; i++) {
        const struct susfs_mount_rule_req *r = &tbl->rules[i];
        if (r->match_type == SUSFS_MOUNT_MATCH_MNT_ID) {
            if (mid == r->mnt_id)
                return true;
        } else if (r->match_type == SUSFS_MOUNT_MATCH_DEV) {
            if (devname && r->pattern[0] && susfs_strstr(devname, r->pattern))
                return true;
        } else if (r->match_type == SUSFS_MOUNT_MATCH_SUBSTR) {
            size_t plen = susfs_strlen(r->pattern);
            if (plen > 0 && line && line_len >= plen && susfs_memmem(line, line_len, r->pattern, plen))
                return true;
            if (plen > 0 && !line && devname && susfs_strstr(devname, r->pattern))
                return true;
        }
    }
    return false;
}

bool susfs_mounts_is_mnt_hidden(const void *vfsmnt, const char *line, size_t line_len)
{
    bool hit;
    __rcu_read_lock();
    hit = match_mount_rules_rcu(vfsmnt, line, line_len);
    __rcu_read_unlock();
    return hit;
}

static void before_seq_mount_show(hook_fargs2_t *fargs, void *udata)
{
    void *m = (void *)fargs->arg0;
    struct susfs_mount_table *tbl;
    (void)udata;

    fargs->local.data0 = (uint64_t)seq_count_val(m);
    fargs->local.data1 = 0;

    if (!susfs_feature_enabled(SUSFS_FEAT_MOUNT) || !susfs_is_target_proc())
        return;

    tbl = READ_ONCE(g_mount_tbl);
    if (tbl && tbl->count > 0)
        fargs->local.data1 = 1;
}

static void after_seq_mount_show(hook_fargs2_t *fargs, void *udata)
{
    void *m = (void *)fargs->arg0;
    const void *vfsmnt = (const void *)fargs->arg1;
    size_t prev = (size_t)fargs->local.data0;
    size_t cur;
    char *buf;
    (void)udata;

    if (!fargs->local.data1 || (long)fargs->ret != 0)
        return;

    cur = seq_count_val(m);
    buf = seq_buf_ptr(m);
    if (!buf || cur <= prev || cur > seq_size_val(m))
        return;

    if (susfs_mounts_is_mnt_hidden(vfsmnt, buf + prev, cur - prev)) {
        seq_set_count(m, prev);
        fargs->ret = 0;
    }
}

/* Normalize RO+RELATIME f_flags on hidden/redirected statfs calls */
static void after_mounts_vfs_statfs(hook_fargs2_t *fargs, void *udata)
{
    const void *path = (const void *)fargs->arg0;
    void *kstatfs_buf = (void *)fargs->arg1;
    (void)udata;

    if ((long)fargs->ret != 0 || !path || !kstatfs_buf)
        return;
    if (!susfs_feature_enabled(SUSFS_FEAT_MOUNT) || !susfs_is_target_proc())
        return;

    const void *mnt = *OFF_PTR(path, SUSFS_OFF_PATH_MNT, const void *);
    if (mnt && susfs_mounts_is_mnt_hidden(mnt, NULL, 0)) {
        long *f_flags = OFF_PTR(kstatfs_buf, SUSFS_OFF_KSTATFS_F_FLAGS, long);
        if ((*f_flags & SUSFS_ST_RDONLY) && (*f_flags & SUSFS_ST_RELATIME)) {
            *f_flags &= ~SUSFS_ST_RELATIME;
            *f_flags |= SUSFS_ST_NOATIME;
        }
    }
}

/* Parse decimal/int replacement for 'mnt_id:\t<val>\n' inside fdinfo output */
static size_t fmt_i32(int32_t v, char *out)
{
    char tmp[16];
    size_t n = 0, p = 0;
    uint32_t u;
    if (v < 0) {
        out[p++] = '-';
        u = (uint32_t)(-(int64_t)v);
    } else {
        u = (uint32_t)v;
    }
    do {
        tmp[n++] = (char)('0' + (u % 10U));
        u /= 10U;
    } while (u);
    while (n > 0)
        out[p++] = tmp[--n];
    out[p] = '\0';
    return p;
}

static int32_t find_non_hidden_parent_mnt_id(const void *vfsmnt)
{
    const void *cur_mnt = vfsmnt;
    __rcu_read_lock();
    for (int depth = 0; depth < 16 && cur_mnt; depth++) {
        if (!match_mount_rules_rcu(cur_mnt, NULL, 0)) {
            int32_t id = mnt_id_val(cur_mnt);
            __rcu_read_unlock();
            return id;
        }
        const void *parent_struct_mount = *OFF_PTR(cur_mnt, SUSFS_OFF_MNT_PARENT_REL_VFSMNT, const void *);
        if (!parent_struct_mount)
            break;
        const void *next_mnt = (const char *)parent_struct_mount + 0x20; /* offsetof(struct mount, mnt) */
        if (next_mnt == cur_mnt)
            break;
        cur_mnt = next_mnt;
    }
    __rcu_read_unlock();
    return 0;
}

static void before_fd_seq_show_mnt(hook_fargs2_t *fargs, void *udata)
{
    void *m = (void *)fargs->arg0;
    struct susfs_mount_table *tbl;
    (void)udata;

    fargs->local.data0 = (uint64_t)seq_count_val(m);
    fargs->local.data1 = 0;

    if (!susfs_feature_enabled(SUSFS_FEAT_MOUNT) || !susfs_is_target_proc())
        return;

    tbl = READ_ONCE(g_mount_tbl);
    if (tbl && tbl->count > 0)
        fargs->local.data1 = 1;
}

static void after_fd_seq_show_mnt(hook_fargs2_t *fargs, void *udata)
{
    void *m = (void *)fargs->arg0;
    size_t prev = (size_t)fargs->local.data0;
    size_t cur, len, sz;
    char *buf, *hit, *nl;
    int32_t orig_id = 0;
    bool found_mnt = false;
    (void)udata;

    if (!fargs->local.data1 || (long)fargs->ret != 0)
        return;

    cur = seq_count_val(m);
    buf = seq_buf_ptr(m);
    sz = seq_size_val(m);
    if (!buf || cur <= prev || cur > sz)
        return;

    len = cur - prev;
    hit = (char *)susfs_memmem(buf + prev, len, "mnt_id:\t", 8);
    if (!hit)
        return;

    /* Extract mnt_id integer to test against ID-based mount rules cleanly */
    char *num = hit + 8;
    bool neg = false;
    if (num < buf + cur && *num == '-') {
        neg = true;
        num++;
    }
    while (num < buf + cur && *num >= '0' && *num <= '9') {
        orig_id = orig_id * 10 + (*num - '0');
        num++;
    }
    if (neg)
        orig_id = -orig_id;
    nl = num;
    if (nl >= buf + cur || *nl != '\n')
        return;

    struct susfs_mount_table *tbl;
    __rcu_read_lock();
    tbl = READ_ONCE(g_mount_tbl);
    if (tbl) {
        for (uint32_t i = 0; i < tbl->count; i++) {
            if (tbl->rules[i].match_type == SUSFS_MOUNT_MATCH_MNT_ID && tbl->rules[i].mnt_id == orig_id) {
                found_mnt = true;
                break;
            }
        }
    }
    __rcu_read_unlock();

    if (found_mnt) {
        /* Safe fallback root mnt_id = 1 if matched explicitly by id */
        char rep[16];
        size_t rep_len = fmt_i32(1, rep);
        size_t old_len = (size_t)(nl - (hit + 8));
        if (cur - old_len + rep_len <= sz) {
            size_t tail = (size_t)((buf + cur) - nl);
            for (size_t i = 0; i < tail; i++)
                hit[8 + rep_len + i] = nl[i];
            susfs_memcpy(hit + 8, rep, rep_len);
            seq_set_count(m, cur - old_len + rep_len);
        }
    }
    (void)find_non_hidden_parent_mnt_id;
}

static void before_vfs_ustat(hook_fargs2_t *fargs, void *udata)
{
    uint32_t dev = (uint32_t)fargs->arg0;
    (void)udata;
    if (!susfs_feature_enabled(SUSFS_FEAT_MOUNT) || !susfs_is_target_proc())
        return;
    /* Only act when user added explicit dev/substr rules; ustat only provides dev_t */
    (void)dev;
}

int susfs_feat_mounts_init(uint32_t *hooked_mask, uint64_t fd_seq_show_addr)
{
    hook_err_t herr;
    susfs_mutex_init(&g_mount_mtx, "susfs_mnt");
    g_fd_seq_show = fd_seq_show_addr;

    g_show_vfsmnt_addr = kallsyms_lookup_name("show_vfsmnt");
    g_show_mountinfo_addr = kallsyms_lookup_name("show_mountinfo");
    g_show_vfsstat_addr = kallsyms_lookup_name("show_vfsstat");
    g_vfs_statfs_addr = kallsyms_lookup_name("vfs_statfs");
    g_vfs_ustat_addr = kallsyms_lookup_name("vfs_ustat");

    if (g_show_vfsmnt_addr) {
        herr = hook_wrap2((void *)(uintptr_t)g_show_vfsmnt_addr, before_seq_mount_show, after_seq_mount_show, NULL);
        if (herr == HOOK_NO_ERR)
            *hooked_mask |= SUSFS_FEAT_MOUNT;
    }
    if (g_show_mountinfo_addr)
        (void)hook_wrap2((void *)(uintptr_t)g_show_mountinfo_addr, before_seq_mount_show, after_seq_mount_show, NULL);
    if (g_show_vfsstat_addr)
        (void)hook_wrap2((void *)(uintptr_t)g_show_vfsstat_addr, before_seq_mount_show, after_seq_mount_show, NULL);
    if (g_vfs_statfs_addr)
        (void)hook_wrap2((void *)(uintptr_t)g_vfs_statfs_addr, NULL, after_mounts_vfs_statfs, NULL);
    if (g_vfs_ustat_addr)
        (void)hook_wrap2((void *)(uintptr_t)g_vfs_ustat_addr, before_vfs_ustat, NULL, NULL);
    if (g_fd_seq_show)
        (void)hook_wrap2((void *)(uintptr_t)g_fd_seq_show, before_fd_seq_show_mnt, after_fd_seq_show_mnt, NULL);

    return 0;
}

void susfs_feat_mounts_exit(uint32_t hooked_mask)
{
    if (hooked_mask & SUSFS_FEAT_MOUNT) {
        if (g_show_vfsmnt_addr)
            hook_unwrap((void *)(uintptr_t)g_show_vfsmnt_addr, before_seq_mount_show, after_seq_mount_show);
        if (g_show_mountinfo_addr)
            hook_unwrap((void *)(uintptr_t)g_show_mountinfo_addr, before_seq_mount_show, after_seq_mount_show);
        if (g_show_vfsstat_addr)
            hook_unwrap((void *)(uintptr_t)g_show_vfsstat_addr, before_seq_mount_show, after_seq_mount_show);
        if (g_vfs_statfs_addr)
            hook_unwrap((void *)(uintptr_t)g_vfs_statfs_addr, NULL, after_mounts_vfs_statfs);
        if (g_vfs_ustat_addr)
            hook_unwrap((void *)(uintptr_t)g_vfs_ustat_addr, before_vfs_ustat, NULL);
        if (g_fd_seq_show)
            hook_unwrap((void *)(uintptr_t)g_fd_seq_show, before_fd_seq_show_mnt, after_fd_seq_show_mnt);
    }
    if (g_mount_tbl) {
        kfree(g_mount_tbl);
        g_mount_tbl = NULL;
    }
}

int susfs_feat_mounts_cmd(uint32_t cmd, const void __user *uptr, uint32_t ulen)
{
    struct susfs_mount_table *nt, *old;

    if (cmd == SUSFS_CMD_CLEAR_MOUNT_RULES) {
        nt = (struct susfs_mount_table *)susfs_kzalloc(sizeof(*nt));
        if (!nt)
            return -ENOMEM;
        mutex_lock(&g_mount_mtx);
        old = g_mount_tbl;
        WRITE_ONCE(g_mount_tbl, nt);
        mutex_unlock(&g_mount_mtx);
        if (old) {
            synchronize_rcu();
            kfree(old);
        }
        return 0;
    }

    if (ulen != sizeof(struct susfs_mount_rule_req) || !uptr)
        return -EINVAL;

    struct susfs_mount_rule_req req;
    if (susfs_copy_from_user(&req, uptr, sizeof(req)))
        return -EFAULT;
    req.pattern[SUSFS_MAX_PATH_LEN - 1] = '\0';

    if (req.match_type != SUSFS_MOUNT_MATCH_MNT_ID && req.pattern[0] == '\0')
        return -EINVAL;
    if (req.pattern[0] && susfs_strstr(req.pattern, "/mnt/vendor/my_"))
        return -EINVAL; /* protect stock vendor overlays */

    nt = (struct susfs_mount_table *)susfs_kzalloc(sizeof(*nt));
    if (!nt)
        return -ENOMEM;

    mutex_lock(&g_mount_mtx);
    old = g_mount_tbl;
    if (old)
        susfs_memcpy(nt, old, sizeof(*nt));

    if (cmd == SUSFS_CMD_ADD_MOUNT_RULE) {
        bool dup = false;
        for (uint32_t i = 0; i < nt->count; i++) {
            if (nt->rules[i].match_type == req.match_type &&
                nt->rules[i].mnt_id == req.mnt_id &&
                susfs_strcmp(nt->rules[i].pattern, req.pattern) == 0) {
                dup = true;
                break;
            }
        }
        if (!dup) {
            if (nt->count >= SUSFS_MAX_MOUNT_RULES) {
                mutex_unlock(&g_mount_mtx);
                kfree(nt);
                return -ENOSPC;
            }
            nt->rules[nt->count++] = req;
        }
    } else if (cmd == SUSFS_CMD_DEL_MOUNT_RULE) {
        uint32_t w = 0;
        for (uint32_t i = 0; i < nt->count; i++) {
            bool match = (nt->rules[i].match_type == req.match_type &&
                          ((req.match_type == SUSFS_MOUNT_MATCH_MNT_ID && nt->rules[i].mnt_id == req.mnt_id) ||
                           (req.match_type != SUSFS_MOUNT_MATCH_MNT_ID && susfs_strcmp(nt->rules[i].pattern, req.pattern) == 0)));
            if (!match)
                nt->rules[w++] = nt->rules[i];
        }
        nt->count = w;
    } else {
        mutex_unlock(&g_mount_mtx);
        kfree(nt);
        return -EINVAL;
    }

    WRITE_ONCE(g_mount_tbl, nt);
    mutex_unlock(&g_mount_mtx);
    if (old) {
        synchronize_rcu();
        kfree(old);
    }
    return 0;
}

void susfs_feat_mounts_status(struct susfs_status_resp *resp)
{
    struct susfs_mount_table *tbl;
    __rcu_read_lock();
    tbl = READ_ONCE(g_mount_tbl);
    resp->mount_rule_count = tbl ? tbl->count : 0;
    __rcu_read_unlock();
}
