/* SPDX-License-Identifier: GPL-2.0 */
#include "susfs_core.h"

extern int __susfs_resolve_all_symbols(void);

KPM_NAME("SuSFS");
KPM_VERSION("1.2");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("Antigravity, hongphong5115");
KPM_DESCRIPTION("SuSFS rebuild for KPM.");

static uint32_t g_feature_mask = SUSFS_FEAT_DEFAULT_MASK;
static uint32_t g_hooked_mask = 0;
static uint32_t g_uid_mode = SUSFS_UID_MODE_NON_SU_APP;

static uint64_t g_s_show_addr = 0;
static uint64_t g_fd_seq_show_addr = 0;
static bool g_key_type_registered = false;

static uint8_t g_key_type_buf[SUSFS_OFF_KEY_TYPE_SIZEOF] __attribute__((aligned(8)));
static const char g_key_type_name[] = SUSFS_KPM_KEY_TYPE_NAME;

bool susfs_feature_enabled(uint32_t bit)
{
    return (READ_ONCE(g_feature_mask) & bit) != 0;
}

bool susfs_is_target_proc(void)
{
    uid_t raw = current_uid();
    uid_t appid = raw % 100000U;
    if (appid < SUSFS_UID_FILTER_MIN)
        return false;
    if (READ_ONCE(g_uid_mode) == SUSFS_UID_MODE_EXCLUDE_ONLY) {
        if (appid >= 90000U && appid <= 99999U)
            return true;
        return get_ap_mod_exclude(raw) != 0;
    }
    return is_su_allow_uid(raw) == 0;
}

struct sym_after_ctx {
    const char *anchor;
    const char *target;
    uint64_t anchor_addr;
    uint64_t best_addr;
    uint64_t max_delta;
};

static int sym_after_cb(void *data, const char *name, struct module *mod, unsigned long addr)
{
    struct sym_after_ctx *ctx = (struct sym_after_ctx *)data;
    (void)mod;
    if (!name || !addr)
        return 0;
    if (!ctx->anchor_addr) {
        if (susfs_strcmp(name, ctx->anchor) == 0)
            ctx->anchor_addr = (uint64_t)addr;
        return 0;
    }
    uint64_t delta = (uint64_t)addr - ctx->anchor_addr;
    if (delta > ctx->max_delta)
        return 1; /* passed search window */
    if (susfs_strcmp(name, ctx->target) == 0) {
        ctx->best_addr = (uint64_t)addr;
        return 1;
    }
    return 0;
}

uint64_t susfs_find_symbol_after(const char *anchor_sym, const char *target_sym, uint64_t max_delta)
{
    struct sym_after_ctx ctx;
    susfs_memset(&ctx, 0, sizeof(ctx));
    ctx.anchor = anchor_sym;
    ctx.target = target_sym;
    ctx.max_delta = max_delta;
    if (kallsyms_on_each_symbol)
        kallsyms_on_each_symbol(sym_after_cb, &ctx);
    return ctx.best_addr;
}

static int dispatch_ioctl(struct susfs_kpm_ioctl *req)
{
    if (req->magic != SUSFS_KPM_MAGIC || req->abi_ver != SUSFS_KPM_ABI_VER)
        return -EINVAL;

    switch (req->cmd) {
    case SUSFS_CMD_GET_STATUS: {
        struct susfs_status_resp resp;
        if (req->data_len < sizeof(resp) || !req->data_ptr)
            return -EINVAL;
        susfs_memset(&resp, 0, sizeof(resp));
        resp.abi_ver = SUSFS_KPM_ABI_VER;
        resp.kver = kver;
        resp.kpver = kpver;
        resp.feature_mask = READ_ONCE(g_feature_mask);
        resp.hooked_mask = READ_ONCE(g_hooked_mask);
        resp.uid_mode = READ_ONCE(g_uid_mode);
        resp.s_show_addr = g_s_show_addr;
        resp.fd_seq_show_addr = g_fd_seq_show_addr;
        susfs_feat_mounts_status(&resp);
        susfs_feat_kstat_status(&resp);
        susfs_feat_maps_status(&resp);
        susfs_feat_cmdline_uname_status(&resp);
        susfs_feat_kallsyms_avc_status(&resp);
        susfs_feat_priority_uid_status(&resp);
        susfs_feat_path_status(&resp);
        return susfs_copy_to_user((void __user *)(uintptr_t)req->data_ptr, &resp, sizeof(resp));
    }
    case SUSFS_CMD_SET_FEATURE_MASK: {
        struct susfs_feature_mask_req f;
        uint32_t cur;
        if (req->data_len != sizeof(f) || !req->data_ptr)
            return -EINVAL;
        if (susfs_copy_from_user(&f, (const void __user *)(uintptr_t)req->data_ptr, sizeof(f)))
            return -EFAULT;
        cur = READ_ONCE(g_feature_mask);
        if (f.op == 0)
            cur = f.mask & SUSFS_FEAT_ALL_MASK;
        else if (f.op == 1)
            cur |= (f.mask & SUSFS_FEAT_ALL_MASK);
        else if (f.op == 2)
            cur &= ~(f.mask & SUSFS_FEAT_ALL_MASK);
        else
            return -EINVAL;
        WRITE_ONCE(g_feature_mask, cur);
        return 0;
    }
    case SUSFS_CMD_SET_UID_MODE: {
        uint32_t mode = 0;
        if (req->data_len != sizeof(mode) || !req->data_ptr)
            return -EINVAL;
        if (susfs_copy_from_user(&mode, (const void __user *)(uintptr_t)req->data_ptr, sizeof(mode)))
            return -EFAULT;
        if (mode > SUSFS_UID_MODE_EXCLUDE_ONLY)
            return -EINVAL;
        WRITE_ONCE(g_uid_mode, mode);
        return 0;
    }
    case SUSFS_CMD_SET_CMDLINE:
    case SUSFS_CMD_SET_UNAME:
        return susfs_feat_cmdline_uname_cmd(req->cmd, (const void __user *)(uintptr_t)req->data_ptr, req->data_len);
    case SUSFS_CMD_ADD_MOUNT_RULE:
    case SUSFS_CMD_DEL_MOUNT_RULE:
    case SUSFS_CMD_CLEAR_MOUNT_RULES:
        return susfs_feat_mounts_cmd(req->cmd, (const void __user *)(uintptr_t)req->data_ptr, req->data_len);
    case SUSFS_CMD_ADD_KSTAT:
    case SUSFS_CMD_UPDATE_KSTAT:
    case SUSFS_CMD_DEL_KSTAT:
    case SUSFS_CMD_CLEAR_KSTATS:
        return susfs_feat_kstat_cmd(req->cmd, (const void __user *)(uintptr_t)req->data_ptr, req->data_len);
    case SUSFS_CMD_ADD_SUS_MAP:
    case SUSFS_CMD_DEL_SUS_MAP:
    case SUSFS_CMD_CLEAR_SUS_MAPS:
        return susfs_feat_maps_cmd(req->cmd, (const void __user *)(uintptr_t)req->data_ptr, req->data_len);
    case SUSFS_CMD_SET_PRIORITY_UIDS:
    case SUSFS_CMD_GET_PRIORITY_UIDS:
        return susfs_feat_priority_uid_cmd(req->cmd, (void __user *)(uintptr_t)req->data_ptr, req->data_len);
    case SUSFS_CMD_ADD_HIDE_SYM:
    case SUSFS_CMD_CLEAR_HIDE_SYMS:
    case SUSFS_CMD_SET_AVC_SPOOF:
        return susfs_feat_kallsyms_avc_cmd(req->cmd, (const void __user *)(uintptr_t)req->data_ptr, req->data_len);
    case SUSFS_CMD_ADD_SUS_PATH:
    case SUSFS_CMD_DEL_SUS_PATH:
    case SUSFS_CMD_CLEAR_SUS_PATHS:
    case SUSFS_CMD_GET_SUS_PATHS:
        return susfs_feat_path_cmd(req->cmd, (void __user *)(uintptr_t)req->data_ptr, req->data_len);
    default:
        return -EINVAL;
    }
}

static int susfs_key_preparse(void *prep)
{
    uint64_t user_addr = 0;
    const void *data_ptr;
    size_t datalen;
    struct susfs_kpm_ioctl req;

    if (current_uid() != 0)
        return -EPERM;

    data_ptr = *OFF_PTR(prep, SUSFS_OFF_KEY_PREP_DATA, const void *);
    datalen = *OFF_PTR(prep, SUSFS_OFF_KEY_PREP_DATALEN, size_t);
    if (!data_ptr || datalen != 8)
        return -EINVAL;

    user_addr = *(const uint64_t *)data_ptr;
    if (!user_addr)
        return -EINVAL;

    if (susfs_copy_from_user(&req, (const void __user *)(uintptr_t)user_addr, sizeof(req)))
        return -EFAULT;

    req.err = dispatch_ioctl(&req);
    (void)susfs_copy_to_user((void __user *)(uintptr_t)user_addr + offsetof(struct susfs_kpm_ioctl, err),
                             &req.err, sizeof(req.err));
    /* Cancel key creation so nothing remains in /proc/keys */
    return -ECANCELED;
}

static int susfs_dummy_instantiate(void *key, void *prep)
{
    (void)key;
    (void)prep;
    return -EINVAL;
}

static void susfs_dummy_free_preparse(void *prep)
{
    (void)prep;
}

static void setup_key_type(void)
{
    susfs_memset(g_key_type_buf, 0, sizeof(g_key_type_buf));
    *OFF_PTR(g_key_type_buf, SUSFS_OFF_KEY_TYPE_NAME, const char *) = g_key_type_name;
    *OFF_PTR(g_key_type_buf, SUSFS_OFF_KEY_TYPE_PREPARSE, void *) = (void *)susfs_key_preparse;
    *OFF_PTR(g_key_type_buf, SUSFS_OFF_KEY_TYPE_FREE_PREPARSE, void *) = (void *)susfs_dummy_free_preparse;
    *OFF_PTR(g_key_type_buf, SUSFS_OFF_KEY_TYPE_INSTANTIATE, void *) = (void *)susfs_dummy_instantiate;
}

static int parse_feat_bit(const char *name, uint32_t *out_bit)
{
    if (!susfs_strcmp(name, "mount")) *out_bit = SUSFS_FEAT_MOUNT;
    else if (!susfs_strcmp(name, "kstat")) *out_bit = SUSFS_FEAT_KSTAT;
    else if (!susfs_strcmp(name, "map")) *out_bit = SUSFS_FEAT_MAP;
    else if (!susfs_strcmp(name, "cmdline")) *out_bit = SUSFS_FEAT_CMDLINE;
    else if (!susfs_strcmp(name, "uname")) *out_bit = SUSFS_FEAT_UNAME;
    else if (!susfs_strcmp(name, "symbols")) *out_bit = SUSFS_FEAT_HIDE_SYMBOLS;
    else if (!susfs_strcmp(name, "avc")) *out_bit = SUSFS_FEAT_AVC_SPOOF;
    else if (!susfs_strcmp(name, "priority")) *out_bit = SUSFS_FEAT_PRIORITY_UID;
    else if (!susfs_strcmp(name, "path")) *out_bit = SUSFS_FEAT_PATH;
    else if (!susfs_strcmp(name, "all")) *out_bit = SUSFS_FEAT_ALL_MASK;
    else return -EINVAL;
    return 0;
}

static size_t append_str(char *dst, size_t pos, size_t cap, const char *s)
{
    size_t i = 0;
    while (s[i] && pos + 1 < cap)
        dst[pos++] = s[i++];
    dst[pos] = '\0';
    return pos;
}

static size_t append_hex32(char *dst, size_t pos, size_t cap, uint32_t v)
{
    static const char hex[] = "0123456789abcdef";
    pos = append_str(dst, pos, cap, "0x");
    for (int sh = 28; sh >= 0 && pos + 1 < cap; sh -= 4)
        dst[pos++] = hex[(v >> sh) & 0xfU];
    dst[pos] = '\0';
    return pos;
}

static long susfs_kpm_ctl0(const char *ctl_args, char *__user out_msg, int outlen)
{
    char msg[512];
    size_t pos = 0;

    if (ctl_args && *ctl_args) {
        if (!susfs_strcmp(ctl_args, "uidmode exclude")) {
            WRITE_ONCE(g_uid_mode, SUSFS_UID_MODE_EXCLUDE_ONLY);
        } else if (!susfs_strcmp(ctl_args, "uidmode non_su")) {
            WRITE_ONCE(g_uid_mode, SUSFS_UID_MODE_NON_SU_APP);
        } else if (!susfs_strncmp(ctl_args, "enable ", 7)) {
            uint32_t bit = 0;
            if (parse_feat_bit(ctl_args + 7, &bit))
                return -EINVAL;
            WRITE_ONCE(g_feature_mask, READ_ONCE(g_feature_mask) | bit);
        } else if (!susfs_strncmp(ctl_args, "disable ", 8)) {
            uint32_t bit = 0;
            if (parse_feat_bit(ctl_args + 8, &bit))
                return -EINVAL;
            WRITE_ONCE(g_feature_mask, READ_ONCE(g_feature_mask) & ~bit);
        } else if (susfs_strcmp(ctl_args, "status")) {
            pos = append_str(msg, pos, sizeof(msg),
                             "usage: status | enable <feat> | disable <feat> | uidmode <non_su|exclude>\n");
            goto out_reply;
        }
    }

    pos = append_str(msg, pos, sizeof(msg), "susfs_kpm v1.2 feat=");
    pos = append_hex32(msg, pos, sizeof(msg), READ_ONCE(g_feature_mask));
    pos = append_str(msg, pos, sizeof(msg), " hooked=");
    pos = append_hex32(msg, pos, sizeof(msg), READ_ONCE(g_hooked_mask));
    pos = append_str(msg, pos, sizeof(msg),
                     READ_ONCE(g_uid_mode) == SUSFS_UID_MODE_EXCLUDE_ONLY ? " uidmode=exclude\n" : " uidmode=non_su\n");

out_reply:
    if (out_msg && outlen > 0) {
        int copy_n = (int)(pos + 1);
        if (copy_n > outlen)
            copy_n = outlen;
        compat_copy_to_user(out_msg, msg, copy_n);
    }
    return 0;
}

static long susfs_kpm_init(const char *args, const char *event, void *reserved)
{
    int rc;
    (void)args;
    (void)reserved;

    if (!kallsyms_lookup_name)
        return -EINVAL;

    rc = __susfs_resolve_all_symbols();
    if (rc) {
        printk(SUSFS_TAG "failed to resolve kernel trampolines: %d\n", rc);
        return rc;
    }

    /* Locate duplicated static symbols reliably via adjacent anchors */
    g_s_show_addr = susfs_find_symbol_after("s_next", "s_show", 0x200UL);
    g_fd_seq_show_addr = susfs_find_symbol_after("seq_fdinfo_open", "seq_show", 0x200UL);
    printk(SUSFS_TAG "init event=%s s_show=%llx fd_seq_show=%llx\n",
           event ? event : "(null)",
           (unsigned long long)g_s_show_addr,
           (unsigned long long)g_fd_seq_show_addr);

    rc = susfs_feat_cmdline_uname_init(&g_hooked_mask);
    if (rc)
        printk(SUSFS_TAG "cmdline/uname init warn=%d\n", rc);

    rc = susfs_feat_mounts_init(&g_hooked_mask, g_fd_seq_show_addr);
    if (rc)
        printk(SUSFS_TAG "mounts init warn=%d\n", rc);

    rc = susfs_feat_kstat_init(&g_hooked_mask, g_fd_seq_show_addr);
    if (rc)
        printk(SUSFS_TAG "kstat init warn=%d\n", rc);

    rc = susfs_feat_maps_init(&g_hooked_mask);
    if (rc)
        printk(SUSFS_TAG "maps init warn=%d\n", rc);

    rc = susfs_feat_kallsyms_avc_init(&g_hooked_mask, g_s_show_addr);
    if (rc)
        printk(SUSFS_TAG "kallsyms/avc init warn=%d\n", rc);

    rc = susfs_feat_priority_uid_init(&g_hooked_mask);
    if (rc)
        printk(SUSFS_TAG "priority_uid init warn=%d\n", rc);

    rc = susfs_feat_path_init(&g_hooked_mask);
    if (rc)
        printk(SUSFS_TAG "sus_path init warn=%d\n", rc);

    setup_key_type();
    rc = register_key_type(g_key_type_buf);
    if (rc) {
        printk(SUSFS_TAG "register_key_type failed: %d\n", rc);
        goto err_unhook;
    }
    g_key_type_registered = true;

    printk(SUSFS_TAG "loaded ok hooked_mask=0x%x feat_mask=0x%x\n", g_hooked_mask, g_feature_mask);
    return 0;

err_unhook:
    susfs_feat_path_exit(g_hooked_mask);
    susfs_feat_priority_uid_exit(g_hooked_mask);
    susfs_feat_kallsyms_avc_exit(g_hooked_mask);
    susfs_feat_maps_exit(g_hooked_mask);
    susfs_feat_kstat_exit(g_hooked_mask);
    susfs_feat_mounts_exit(g_hooked_mask);
    susfs_feat_cmdline_uname_exit(g_hooked_mask);
    synchronize_rcu();
    return rc;
}

static long susfs_kpm_exit(void *reserved)
{
    uint32_t hooked = READ_ONCE(g_hooked_mask);
    (void)reserved;

    if (g_key_type_registered) {
        unregister_key_type(g_key_type_buf);
        g_key_type_registered = false;
    }

    susfs_feat_path_exit(hooked);
    susfs_feat_priority_uid_exit(hooked);
    susfs_feat_kallsyms_avc_exit(hooked);
    susfs_feat_maps_exit(hooked);
    susfs_feat_kstat_exit(hooked);
    susfs_feat_mounts_exit(hooked);
    susfs_feat_cmdline_uname_exit(hooked);

    WRITE_ONCE(g_hooked_mask, 0);
    synchronize_rcu();
    printk(SUSFS_TAG "unloaded cleanly\n");
    return 0;
}

KPM_INIT(susfs_kpm_init);
KPM_CTL0(susfs_kpm_ctl0);
KPM_EXIT(susfs_kpm_exit);
