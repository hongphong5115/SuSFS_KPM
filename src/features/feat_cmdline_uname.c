/* SPDX-License-Identifier: GPL-2.0 */
#include "../susfs_core.h"

/* ---- SPOOF_CMDLINE (cmdline_proc_show) ---- */
static uint64_t g_cmdline_proc_show_addr = 0;

struct susfs_cmdline_blob {
    char data[SUSFS_CMDLINE_MAX];
};

static struct susfs_cmdline_blob *g_cmdline_blob = NULL;
static susfs_mutex_t g_cmdline_mtx;

/* Replace 'orange' with 'green' for androidboot.verifiedbootstate= in cmdline copy */
static void build_green_cmdline(const char *src, char *dst, size_t dst_sz)
{
    static const char key[] = "androidboot.verifiedbootstate=orange";
    static const char rep[] = "androidboot.verifiedbootstate=green";
    size_t slen = susfs_strnlen(src, dst_sz - 1);
    const char *hit;

    susfs_memcpy(dst, src, slen);
    dst[slen] = '\0';

    /* Strip trailing newline if saved_command_line lacks/has one */
    while (slen > 0 && (dst[slen - 1] == '\n' || dst[slen - 1] == '\r'))
        dst[--slen] = '\0';

    hit = susfs_strstr(dst, key);
    if (hit) {
        size_t off = (size_t)(hit - dst);
        size_t klen = sizeof(key) - 1;
        size_t rlen = sizeof(rep) - 1; /* klen - 1 */
        size_t tail_len = slen - (off + klen);
        susfs_memcpy(dst + off, rep, rlen);
        for (size_t i = 0; i <= tail_len; i++)
            dst[off + rlen + i] = dst[off + klen + i];
    }
}

static int apply_cmdline_string(const char *new_str, bool from_kernel_reset)
{
    struct susfs_cmdline_blob *nb = (struct susfs_cmdline_blob *)susfs_kzalloc(sizeof(*nb));
    struct susfs_cmdline_blob *old;

    if (!nb)
        return -ENOMEM;

    if (from_kernel_reset) {
        unsigned long p_saved = kallsyms_lookup_name("saved_command_line");
        const char *live = p_saved ? *(const char **)p_saved : NULL;
        if (!live) {
            kfree(nb);
            return -ENOENT;
        }
        build_green_cmdline(live, nb->data, sizeof(nb->data));
    } else {
        size_t len = susfs_strnlen(new_str, sizeof(nb->data) - 1);
        susfs_memcpy(nb->data, new_str, len);
        while (len > 0 && (nb->data[len - 1] == '\n' || nb->data[len - 1] == '\r'))
            len--;
        nb->data[len] = '\0';
    }

    mutex_lock(&g_cmdline_mtx);
    old = g_cmdline_blob;
    WRITE_ONCE(g_cmdline_blob, nb);
    mutex_unlock(&g_cmdline_mtx);

    if (old) {
        synchronize_rcu();
        kfree(old);
    }
    return 0;
}

static void before_cmdline_proc_show(hook_fargs2_t *fargs, void *udata)
{
    struct susfs_cmdline_blob *blob;
    void *m = (void *)fargs->arg0;
    (void)udata;

    if (!susfs_feature_enabled(SUSFS_FEAT_CMDLINE) || !susfs_is_target_proc())
        return;

    __rcu_read_lock();
    blob = READ_ONCE(g_cmdline_blob);
    if (blob && blob->data[0] != '\0') {
        seq_puts(m, blob->data);
        seq_putc(m, '\n');
        fargs->ret = 0;
        fargs->skip_origin = 1;
    }
    __rcu_read_unlock();
}

/* ---- SPOOF_UNAME (__NR_uname / compat_uname) ---- */
struct susfs_uname_cfg {
    bool active;
    char release[SUSFS_UTS_MAX];
    char version[SUSFS_UTS_MAX];
};

static struct susfs_uname_cfg *g_uname_cfg = NULL;
static susfs_mutex_t g_uname_mtx;

static void after_newuname(hook_fargs4_t *fargs, void *udata)
{
    struct susfs_uname_cfg *cfg;
    void __user *u_uts;
    bool active = false;
    char rel[SUSFS_UTS_MAX];
    char ver[SUSFS_UTS_MAX];
    (void)udata;

    if ((long)fargs->ret != 0 || !susfs_feature_enabled(SUSFS_FEAT_UNAME) || !susfs_is_target_proc())
        return;

    u_uts = (void __user *)(uintptr_t)syscall_argn(fargs, 0);
    if (!u_uts)
        return;

    __rcu_read_lock();
    cfg = READ_ONCE(g_uname_cfg);
    if (cfg && cfg->active) {
        active = true;
        susfs_memcpy(rel, cfg->release, SUSFS_UTS_MAX);
        susfs_memcpy(ver, cfg->version, SUSFS_UTS_MAX);
    }
    __rcu_read_unlock();

    if (active) {
        if (rel[0])
            (void)compat_copy_to_user((char __user *)u_uts + SUSFS_OFF_UTS_RELEASE,
                                      rel, SUSFS_UTS_MAX);
        if (ver[0])
            (void)compat_copy_to_user((char __user *)u_uts + SUSFS_OFF_UTS_VERSION,
                                      ver, SUSFS_UTS_MAX);
    }
}

int susfs_feat_cmdline_uname_init(uint32_t *hooked_mask)
{
    int rc;
    hook_err_t herr;

    susfs_mutex_init(&g_cmdline_mtx, "susfs_cmdline");
    susfs_mutex_init(&g_uname_mtx, "susfs_uname");

    rc = apply_cmdline_string(NULL, true);
    if (rc)
        printk(SUSFS_TAG "preset green cmdline build warn=%d\n", rc);

    g_cmdline_proc_show_addr = kallsyms_lookup_name("cmdline_proc_show");
    if (g_cmdline_proc_show_addr) {
        herr = hook_wrap2((void *)(uintptr_t)g_cmdline_proc_show_addr, before_cmdline_proc_show, NULL, NULL);
        if (herr == HOOK_NO_ERR)
            *hooked_mask |= SUSFS_FEAT_CMDLINE;
        else
            printk(SUSFS_TAG "hook cmdline_proc_show err=%d\n", herr);
    }

    herr = hook_syscalln(SUSFS_NR_UNAME, 1, NULL, after_newuname, NULL);
    if (herr == HOOK_NO_ERR) {
        if (has_config_compat)
            (void)hook_compat_syscalln(SUSFS_COMPAT_NR_UNAME, 1, NULL, after_newuname, NULL);
        *hooked_mask |= SUSFS_FEAT_UNAME;
    } else {
        printk(SUSFS_TAG "hook sys_newuname err=%d\n", herr);
    }
    return 0;
}

void susfs_feat_cmdline_uname_exit(uint32_t hooked_mask)
{
    if (hooked_mask & SUSFS_FEAT_CMDLINE) {
        if (g_cmdline_proc_show_addr)
            hook_unwrap((void *)(uintptr_t)g_cmdline_proc_show_addr, before_cmdline_proc_show, NULL);
    }
    if (hooked_mask & SUSFS_FEAT_UNAME) {
        unhook_syscalln(SUSFS_NR_UNAME, NULL, after_newuname);
        if (has_config_compat)
            unhook_compat_syscalln(SUSFS_COMPAT_NR_UNAME, NULL, after_newuname);
    }
    if (g_cmdline_blob) {
        kfree(g_cmdline_blob);
        g_cmdline_blob = NULL;
    }
    if (g_uname_cfg) {
        kfree(g_uname_cfg);
        g_uname_cfg = NULL;
    }
}

int susfs_feat_cmdline_uname_cmd(uint32_t cmd, const void __user *uptr, uint32_t ulen)
{
    if (cmd == SUSFS_CMD_SET_CMDLINE) {
        struct susfs_cmdline_req *req;
        int rc;
        if (ulen != sizeof(*req) || !uptr)
            return -EINVAL;
        req = (struct susfs_cmdline_req *)susfs_kzalloc(sizeof(*req));
        if (!req)
            return -ENOMEM;
        if (susfs_copy_from_user(req, uptr, sizeof(*req))) {
            kfree(req);
            return -EFAULT;
        }
        req->cmdline[SUSFS_CMDLINE_MAX - 1] = '\0';
        rc = apply_cmdline_string(req->cmdline, req->reset_green != 0);
        kfree(req);
        return rc;
    }

    if (cmd == SUSFS_CMD_SET_UNAME) {
        struct susfs_uname_req req;
        struct susfs_uname_cfg *nc, *old;
        if (ulen != sizeof(req) || !uptr)
            return -EINVAL;
        if (susfs_copy_from_user(&req, uptr, sizeof(req)))
            return -EFAULT;
        req.release[SUSFS_UTS_MAX - 1] = '\0';
        req.version[SUSFS_UTS_MAX - 1] = '\0';
        nc = (struct susfs_uname_cfg *)susfs_kzalloc(sizeof(*nc));
        if (!nc)
            return -ENOMEM;
        if (!req.clear) {
            nc->active = true;
            susfs_strlcpy(nc->release, req.release, sizeof(nc->release));
            susfs_strlcpy(nc->version, req.version, sizeof(nc->version));
        }
        mutex_lock(&g_uname_mtx);
        old = g_uname_cfg;
        WRITE_ONCE(g_uname_cfg, nc);
        mutex_unlock(&g_uname_mtx);
        if (old) {
            synchronize_rcu();
            kfree(old);
        }
        return 0;
    }
    return -EINVAL;
}

void susfs_feat_cmdline_uname_status(struct susfs_status_resp *resp)
{
    struct susfs_cmdline_blob *blob;
    struct susfs_uname_cfg *ucfg;

    __rcu_read_lock();
    blob = READ_ONCE(g_cmdline_blob);
    if (blob && blob->data[0]) {
        resp->cmdline_spoofed = 1;
        susfs_strlcpy(resp->cmdline_preview, blob->data, sizeof(resp->cmdline_preview));
    }
    ucfg = READ_ONCE(g_uname_cfg);
    if (ucfg && ucfg->active) {
        resp->uname_spoofed = 1;
        susfs_strlcpy(resp->uname_release, ucfg->release, sizeof(resp->uname_release));
        susfs_strlcpy(resp->uname_version, ucfg->version, sizeof(resp->uname_version));
    }
    __rcu_read_unlock();
}
