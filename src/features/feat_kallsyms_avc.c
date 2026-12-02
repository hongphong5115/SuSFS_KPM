/* SPDX-License-Identifier: GPL-2.0 */
#include "../susfs_core.h"

/* ---- HIDE_KSU_SUSFS_SYMBOLS (/proc/kallsyms s_show) ---- */
struct susfs_sym_table {
    uint32_t count;
    char     prefixes[SUSFS_MAX_SYM_RULES][SUSFS_SYM_PREFIX_MAX];
};

static struct susfs_sym_table *g_sym_tbl = NULL;
static susfs_mutex_t g_sym_mtx;
static uint64_t g_s_show_addr_local = 0;

static const char *const g_default_sym_prefixes[] = {
    "ksu_",
    "__ksu_",
    "susfs_",
    "ksud",
    "kp_",
    "kpm_",
    "nomount_",
    "nm_",
    "selinux_hook",
    "hook_wrap",
    "try_umount",
};

static int reset_default_sym_prefixes(void)
{
    struct susfs_sym_table *nt = (struct susfs_sym_table *)susfs_kzalloc(sizeof(*nt));
    struct susfs_sym_table *old;
    if (!nt)
        return -ENOMEM;

    uint32_t def_n = (uint32_t)(sizeof(g_default_sym_prefixes) / sizeof(g_default_sym_prefixes[0]));
    for (uint32_t i = 0; i < def_n && i < SUSFS_MAX_SYM_RULES; i++)
        susfs_strlcpy(nt->prefixes[nt->count++], g_default_sym_prefixes[i], SUSFS_SYM_PREFIX_MAX);

    mutex_lock(&g_sym_mtx);
    old = g_sym_tbl;
    WRITE_ONCE(g_sym_tbl, nt);
    mutex_unlock(&g_sym_mtx);
    if (old) {
        synchronize_rcu();
        kfree(old);
    }
    return 0;
}

static bool sym_matches_hidden_rcu(const char *sym_name, size_t sym_len)
{
    struct susfs_sym_table *tbl = READ_ONCE(g_sym_tbl);
    if (!tbl || sym_len == 0)
        return false;

    for (uint32_t i = 0; i < tbl->count; i++) {
        size_t plen = susfs_strlen(tbl->prefixes[i]);
        if (plen > 0 && sym_len >= plen && susfs_memcmp(sym_name, tbl->prefixes[i], plen) == 0)
            return true;
    }
    return false;
}

static void before_kallsyms_s_show(hook_fargs2_t *fargs, void *udata)
{
    void *m = (void *)fargs->arg0;
    (void)udata;
    fargs->local.data0 = (uint64_t)seq_count_val(m);
    fargs->local.data1 = susfs_feature_enabled(SUSFS_FEAT_HIDE_SYMBOLS) ? 1ULL : 0ULL;
}

static void after_kallsyms_s_show(hook_fargs2_t *fargs, void *udata)
{
    void *m = (void *)fargs->arg0;
    size_t prev = (size_t)fargs->local.data0;
    size_t cur;
    char *buf, *line;
    size_t llen;
    (void)udata;

    if (!fargs->local.data1 || (long)fargs->ret != 0)
        return;

    cur = seq_count_val(m);
    buf = seq_buf_ptr(m);
    if (!buf || cur <= prev || cur > seq_size_val(m))
        return;

    line = buf + prev;
    llen = cur - prev;

    /* Format: "<addr> <type> <name>[\t[mod]]\n" */
    int spaces = 0;
    size_t name_off = 0, name_end = llen;
    for (size_t i = 0; i < llen; i++) {
        if (line[i] == ' ') {
            spaces++;
            if (spaces == 2) {
                name_off = i + 1;
                break;
            }
        }
    }
    if (name_off == 0 || name_off >= llen)
        return;
    for (size_t i = name_off; i < llen; i++) {
        if (line[i] == '\n' || line[i] == '\t' || line[i] == ' ') {
            name_end = i;
            break;
        }
    }

    __rcu_read_lock();
    if (sym_matches_hidden_rcu(line + name_off, name_end - name_off)) {
        seq_set_count(m, prev);
        fargs->ret = 0;
    }
    __rcu_read_unlock();
}

/* ---- AVC_LOG_SPOOFING (avc_audit_post_callback) ---- */
struct susfs_avc_cfg {
    uint32_t target_sid;
    char     target_ctx[SUSFS_AVC_CTX_MAX];
    uint32_t count;
    uint32_t sensitive_sids[SUSFS_MAX_AVC_DOMAINS];
    char     sensitive_ctxs[SUSFS_MAX_AVC_DOMAINS][SUSFS_AVC_CTX_MAX];
};

static struct susfs_avc_cfg *g_avc_cfg = NULL;
static susfs_mutex_t g_avc_mtx;
static uint64_t g_avc_post_cb_addr = 0;
static void *g_selinux_state_ptr = NULL;

static const char *const g_default_sensitive_ctxs[] = {
    "u:r:kp:s0",
    "u:r:magisk:s0",
    "u:r:su:s0",
    "u:r:ksu:s0",
};

static void resolve_avc_sids(struct susfs_avc_cfg *cfg)
{
    u32 sid = 0;
    if (!g_selinux_state_ptr)
        return;
    if (cfg->target_ctx[0] &&
        security_context_str_to_sid(g_selinux_state_ptr, cfg->target_ctx, &sid, SUSFS_GFP_KERNEL) == 0)
        cfg->target_sid = sid;

    for (uint32_t i = 0; i < cfg->count; i++) {
        u32 dsid = 0;
        if (cfg->sensitive_ctxs[i][0] &&
            security_context_str_to_sid(g_selinux_state_ptr, cfg->sensitive_ctxs[i], &dsid, SUSFS_GFP_KERNEL) == 0)
            cfg->sensitive_sids[i] = dsid;
        else
            cfg->sensitive_sids[i] = 0;
    }
}

static int reset_default_avc_cfg(void)
{
    struct susfs_avc_cfg *nc = (struct susfs_avc_cfg *)susfs_kzalloc(sizeof(*nc));
    struct susfs_avc_cfg *old;
    if (!nc)
        return -ENOMEM;

    susfs_strlcpy(nc->target_ctx, "u:r:priv_app:s0:c512,c768", sizeof(nc->target_ctx));
    uint32_t dn = (uint32_t)(sizeof(g_default_sensitive_ctxs) / sizeof(g_default_sensitive_ctxs[0]));
    for (uint32_t i = 0; i < dn && i < SUSFS_MAX_AVC_DOMAINS; i++)
        susfs_strlcpy(nc->sensitive_ctxs[nc->count++], g_default_sensitive_ctxs[i], SUSFS_AVC_CTX_MAX);

    resolve_avc_sids(nc);

    mutex_lock(&g_avc_mtx);
    old = g_avc_cfg;
    WRITE_ONCE(g_avc_cfg, nc);
    mutex_unlock(&g_avc_mtx);
    if (old) {
        synchronize_rcu();
        kfree(old);
    }
    return 0;
}

static void before_avc_audit_post(hook_fargs2_t *fargs, void *udata)
{
    const void *cad = (const void *)fargs->arg1;
    void *sad;
    struct susfs_avc_cfg *cfg;
    (void)udata;

    fargs->local.data0 = 0;
    if (!cad || !susfs_feature_enabled(SUSFS_FEAT_AVC_SPOOF))
        return;

    sad = cad_sad_ptr(cad);
    if (!sad)
        return;

    uint32_t *p_tsid = OFF_PTR(sad, SUSFS_OFF_SAD_TSID, uint32_t);
    uint32_t cur_tsid = *p_tsid;

    __rcu_read_lock();
    cfg = READ_ONCE(g_avc_cfg);
    if (cfg && cfg->target_sid) {
        for (uint32_t i = 0; i < cfg->count; i++) {
            if (cfg->sensitive_sids[i] && cfg->sensitive_sids[i] == cur_tsid) {
                fargs->local.data0 = ((uint64_t)cur_tsid << 1) | 1ULL;
                *p_tsid = cfg->target_sid;
                break;
            }
        }
    }
    __rcu_read_unlock();
}

static void after_avc_audit_post(hook_fargs2_t *fargs, void *udata)
{
    const void *cad = (const void *)fargs->arg1;
    void *sad;
    (void)udata;

    if (!(fargs->local.data0 & 1ULL) || !cad)
        return;

    sad = cad_sad_ptr(cad);
    if (sad)
        *OFF_PTR(sad, SUSFS_OFF_SAD_TSID, uint32_t) = (uint32_t)(fargs->local.data0 >> 1);
}

int susfs_feat_kallsyms_avc_init(uint32_t *hooked_mask, uint64_t s_show_addr)
{
    hook_err_t herr;

    susfs_mutex_init(&g_sym_mtx, "susfs_sym");
    susfs_mutex_init(&g_avc_mtx, "susfs_avc");

    g_s_show_addr_local = s_show_addr;
    g_avc_post_cb_addr = kallsyms_lookup_name("avc_audit_post_callback");
    g_selinux_state_ptr = (void *)(uintptr_t)kallsyms_lookup_name("selinux_state");

    (void)reset_default_sym_prefixes();
    (void)reset_default_avc_cfg();

    if (g_s_show_addr_local) {
        herr = hook_wrap2((void *)(uintptr_t)g_s_show_addr_local,
                          before_kallsyms_s_show, after_kallsyms_s_show, NULL);
        if (herr == HOOK_NO_ERR)
            *hooked_mask |= SUSFS_FEAT_HIDE_SYMBOLS;
        else
            printk(SUSFS_TAG "hook kallsyms s_show err=%d\n", herr);
    }

    if (g_avc_post_cb_addr) {
        herr = hook_wrap2((void *)(uintptr_t)g_avc_post_cb_addr,
                          before_avc_audit_post, after_avc_audit_post, NULL);
        if (herr == HOOK_NO_ERR)
            *hooked_mask |= SUSFS_FEAT_AVC_SPOOF;
        else
            printk(SUSFS_TAG "hook avc_audit_post_callback err=%d\n", herr);
    }
    return 0;
}

void susfs_feat_kallsyms_avc_exit(uint32_t hooked_mask)
{
    if ((hooked_mask & SUSFS_FEAT_HIDE_SYMBOLS) && g_s_show_addr_local)
        hook_unwrap((void *)(uintptr_t)g_s_show_addr_local, before_kallsyms_s_show, after_kallsyms_s_show);
    if ((hooked_mask & SUSFS_FEAT_AVC_SPOOF) && g_avc_post_cb_addr)
        hook_unwrap((void *)(uintptr_t)g_avc_post_cb_addr, before_avc_audit_post, after_avc_audit_post);

    if (g_sym_tbl) {
        kfree(g_sym_tbl);
        g_sym_tbl = NULL;
    }
    if (g_avc_cfg) {
        kfree(g_avc_cfg);
        g_avc_cfg = NULL;
    }
}

int susfs_feat_kallsyms_avc_cmd(uint32_t cmd, const void __user *uptr, uint32_t ulen)
{
    if (cmd == SUSFS_CMD_CLEAR_HIDE_SYMS) {
        struct susfs_sym_table *nt = (struct susfs_sym_table *)susfs_kzalloc(sizeof(*nt));
        struct susfs_sym_table *old;
        if (!nt)
            return -ENOMEM;
        mutex_lock(&g_sym_mtx);
        old = g_sym_tbl;
        WRITE_ONCE(g_sym_tbl, nt);
        mutex_unlock(&g_sym_mtx);
        if (old) {
            synchronize_rcu();
            kfree(old);
        }
        return 0;
    }

    if (cmd == SUSFS_CMD_ADD_HIDE_SYM) {
        struct susfs_hide_sym_req req;
        struct susfs_sym_table *nt, *old;
        if (ulen != sizeof(req) || !uptr)
            return -EINVAL;
        if (susfs_copy_from_user(&req, uptr, sizeof(req)))
            return -EFAULT;
        if (req.reset_defaults)
            return reset_default_sym_prefixes();
        req.prefix[SUSFS_SYM_PREFIX_MAX - 1] = '\0';
        if (!req.prefix[0])
            return -EINVAL;

        nt = (struct susfs_sym_table *)susfs_kzalloc(sizeof(*nt));
        if (!nt)
            return -ENOMEM;
        mutex_lock(&g_sym_mtx);
        old = g_sym_tbl;
        if (old)
            susfs_memcpy(nt, old, sizeof(*nt));
        bool dup = false;
        for (uint32_t i = 0; i < nt->count; i++) {
            if (susfs_strcmp(nt->prefixes[i], req.prefix) == 0) {
                dup = true;
                break;
            }
        }
        if (!dup) {
            if (nt->count >= SUSFS_MAX_SYM_RULES) {
                mutex_unlock(&g_sym_mtx);
                kfree(nt);
                return -ENOSPC;
            }
            susfs_strlcpy(nt->prefixes[nt->count++], req.prefix, SUSFS_SYM_PREFIX_MAX);
        }
        WRITE_ONCE(g_sym_tbl, nt);
        mutex_unlock(&g_sym_mtx);
        if (old) {
            synchronize_rcu();
            kfree(old);
        }
        return 0;
    }

    if (cmd == SUSFS_CMD_SET_AVC_SPOOF) {
        struct susfs_avc_spoof_req req;
        struct susfs_avc_cfg *nc, *old;
        if (ulen != sizeof(req) || !uptr)
            return -EINVAL;
        if (susfs_copy_from_user(&req, uptr, sizeof(req)))
            return -EFAULT;
        if (req.reset_defaults)
            return reset_default_avc_cfg();
        req.target_ctx[SUSFS_AVC_CTX_MAX - 1] = '\0';
        req.sensitive_ctx[SUSFS_AVC_CTX_MAX - 1] = '\0';

        nc = (struct susfs_avc_cfg *)susfs_kzalloc(sizeof(*nc));
        if (!nc)
            return -ENOMEM;
        mutex_lock(&g_avc_mtx);
        old = g_avc_cfg;
        if (old)
            susfs_memcpy(nc, old, sizeof(*nc));
        if (req.target_ctx[0])
            susfs_strlcpy(nc->target_ctx, req.target_ctx, SUSFS_AVC_CTX_MAX);
        if (req.add_domain && req.sensitive_ctx[0]) {
            bool dup = false;
            for (uint32_t i = 0; i < nc->count; i++) {
                if (susfs_strcmp(nc->sensitive_ctxs[i], req.sensitive_ctx) == 0) {
                    dup = true;
                    break;
                }
            }
            if (!dup) {
                if (nc->count >= SUSFS_MAX_AVC_DOMAINS) {
                    mutex_unlock(&g_avc_mtx);
                    kfree(nc);
                    return -ENOSPC;
                }
                susfs_strlcpy(nc->sensitive_ctxs[nc->count++], req.sensitive_ctx, SUSFS_AVC_CTX_MAX);
            }
        }
        resolve_avc_sids(nc);
        WRITE_ONCE(g_avc_cfg, nc);
        mutex_unlock(&g_avc_mtx);
        if (old) {
            synchronize_rcu();
            kfree(old);
        }
        return 0;
    }
    return -EINVAL;
}

void susfs_feat_kallsyms_avc_status(struct susfs_status_resp *resp)
{
    struct susfs_sym_table *st;
    struct susfs_avc_cfg *ac;

    __rcu_read_lock();
    st = READ_ONCE(g_sym_tbl);
    resp->hide_sym_count = st ? st->count : 0;
    ac = READ_ONCE(g_avc_cfg);
    if (ac) {
        resp->avc_domain_count = ac->count;
        susfs_strlcpy(resp->avc_target_ctx, ac->target_ctx, sizeof(resp->avc_target_ctx));
    }
    __rcu_read_unlock();
}
