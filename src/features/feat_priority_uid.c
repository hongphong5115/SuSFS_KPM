/* SPDX-License-Identifier: GPL-2.0 */
#include "../susfs_core.h"

struct susfs_prio_uid_table {
    uint32_t uid_count;
    uint64_t bitmap[SUSFS_UID_BITMAP_WORDS];
    uint32_t extra_count;
    uint32_t extra_uids[SUSFS_MAX_PRIORITY_EXTRA_UIDS];
};

static struct susfs_prio_uid_table *g_prio_tbl = NULL;
static susfs_mutex_t g_prio_mtx;

static bool is_uid_filtered_rcu(uint32_t target_uid)
{
    struct susfs_prio_uid_table *tbl = READ_ONCE(g_prio_tbl);
    uint32_t app_id = target_uid % 100000U;

    if (!tbl || tbl->uid_count == 0)
        return false;

    if (app_id >= SUSFS_UID_FILTER_MIN && app_id <= SUSFS_UID_FILTER_MAX) {
        uint32_t bit = app_id - SUSFS_UID_FILTER_MIN;
        if (tbl->bitmap[bit >> 6] & (1ULL << (bit & 63U)))
            return true;
    }

    for (uint32_t i = 0; i < tbl->extra_count; i++) {
        if (tbl->extra_uids[i] == target_uid || tbl->extra_uids[i] == app_id)
            return true;
    }
    return false;
}

static void handle_prio_syscall(hook_fargs4_t *fargs, int user_which_match)
{
    int which = (int)syscall_argn(fargs, 0);
    uint32_t who = (uint32_t)syscall_argn(fargs, 1);

    if (which != user_which_match)
        return;
    if (!susfs_feature_enabled(SUSFS_FEAT_PRIORITY_UID) || !susfs_is_target_proc())
        return;
    if (who == 0)
        return;

    __rcu_read_lock();
    bool hide = is_uid_filtered_rcu(who);
    __rcu_read_unlock();

    if (hide && who != (current_uid() % 100000U) && who != current_uid()) {
        fargs->ret = (uint64_t)(-ESRCH);
        fargs->skip_origin = 1;
    }
}

static void before_prio_sys(hook_fargs4_t *fargs, void *udata)
{
    (void)udata;
    handle_prio_syscall(fargs, SUSFS_PRIO_USER);
}

static void before_ioprio_sys(hook_fargs4_t *fargs, void *udata)
{
    (void)udata;
    handle_prio_syscall(fargs, SUSFS_IOPRIO_WHO_USER);
}

int susfs_feat_priority_uid_init(uint32_t *hooked_mask)
{
    hook_err_t e1, e2, e3, e4;
    susfs_mutex_init(&g_prio_mtx, "susfs_prio");

    e1 = hook_syscalln(SUSFS_NR_GETPRIO, 2, before_prio_sys, NULL, NULL);
    e2 = hook_syscalln(SUSFS_NR_SETPRIO, 3, before_prio_sys, NULL, NULL);
    e3 = hook_syscalln(SUSFS_NR_IOPRIO_GET, 2, before_ioprio_sys, NULL, NULL);
    e4 = hook_syscalln(SUSFS_NR_IOPRIO_SET, 3, before_ioprio_sys, NULL, NULL);

    if (e1 == HOOK_NO_ERR && e2 == HOOK_NO_ERR && e3 == HOOK_NO_ERR && e4 == HOOK_NO_ERR) {
        if (has_config_compat) {
            (void)hook_compat_syscalln(SUSFS_COMPAT_NR_GETPRIO, 2, before_prio_sys, NULL, NULL);
            (void)hook_compat_syscalln(SUSFS_COMPAT_NR_SETPRIO, 3, before_prio_sys, NULL, NULL);
            (void)hook_compat_syscalln(SUSFS_COMPAT_NR_IOPRIO_GET, 2, before_ioprio_sys, NULL, NULL);
            (void)hook_compat_syscalln(SUSFS_COMPAT_NR_IOPRIO_SET, 3, before_ioprio_sys, NULL, NULL);
        }
        *hooked_mask |= SUSFS_FEAT_PRIORITY_UID;
    } else {
        printk(SUSFS_TAG "priority syscall hooks err=(%d,%d,%d,%d)\n", e1, e2, e3, e4);
    }
    return 0;
}

void susfs_feat_priority_uid_exit(uint32_t hooked_mask)
{
    if (hooked_mask & SUSFS_FEAT_PRIORITY_UID) {
        unhook_syscalln(SUSFS_NR_GETPRIO, before_prio_sys, NULL);
        unhook_syscalln(SUSFS_NR_SETPRIO, before_prio_sys, NULL);
        unhook_syscalln(SUSFS_NR_IOPRIO_GET, before_ioprio_sys, NULL);
        unhook_syscalln(SUSFS_NR_IOPRIO_SET, before_ioprio_sys, NULL);
        if (has_config_compat) {
            unhook_compat_syscalln(SUSFS_COMPAT_NR_GETPRIO, before_prio_sys, NULL);
            unhook_compat_syscalln(SUSFS_COMPAT_NR_SETPRIO, before_prio_sys, NULL);
            unhook_compat_syscalln(SUSFS_COMPAT_NR_IOPRIO_GET, before_ioprio_sys, NULL);
            unhook_compat_syscalln(SUSFS_COMPAT_NR_IOPRIO_SET, before_ioprio_sys, NULL);
        }
    }
    if (g_prio_tbl) {
        kfree(g_prio_tbl);
        g_prio_tbl = NULL;
    }
}

int susfs_feat_priority_uid_cmd(uint32_t cmd, void __user *uptr, uint32_t ulen)
{
    if (cmd == SUSFS_CMD_GET_PRIORITY_UIDS) {
        struct susfs_priority_uids_list_resp *resp;
        struct susfs_prio_uid_table *tbl;
        int rc;

        if (ulen < sizeof(*resp) || !uptr)
            return -EINVAL;
        resp = (struct susfs_priority_uids_list_resp *)susfs_kzalloc(sizeof(*resp));
        if (!resp)
            return -ENOMEM;

        __rcu_read_lock();
        tbl = READ_ONCE(g_prio_tbl);
        if (tbl && tbl->uid_count > 0) {
            for (uint32_t w = 0; w < SUSFS_UID_BITMAP_WORDS && resp->count < 256U; w++) {
                uint64_t word = tbl->bitmap[w];
                if (!word)
                    continue;
                for (uint32_t b = 0; b < 64U && resp->count < 256U; b++) {
                    if (word & (1ULL << b))
                        resp->uids[resp->count++] = SUSFS_UID_FILTER_MIN + (w << 6) + b;
                }
            }
            for (uint32_t k = 0; k < tbl->extra_count && resp->count < 256U; k++)
                resp->uids[resp->count++] = tbl->extra_uids[k];
        }
        __rcu_read_unlock();

        rc = susfs_copy_to_user(uptr, resp, sizeof(*resp));
        kfree(resp);
        return rc;
    }

    struct susfs_priority_uids_req *req;
    struct susfs_prio_uid_table *nt, *old;

    if (cmd != SUSFS_CMD_SET_PRIORITY_UIDS || ulen != sizeof(*req) || !uptr)
        return -EINVAL;

    req = (struct susfs_priority_uids_req *)susfs_kzalloc(sizeof(*req));
    if (!req)
        return -ENOMEM;
    if (susfs_copy_from_user(req, uptr, sizeof(*req))) {
        kfree(req);
        return -EFAULT;
    }

    nt = (struct susfs_prio_uid_table *)susfs_kzalloc(sizeof(*nt));
    if (!nt) {
        kfree(req);
        return -ENOMEM;
    }

    mutex_lock(&g_prio_mtx);
    old = g_prio_tbl;
    if (old && !req->clear_first)
        susfs_memcpy(nt, old, sizeof(*nt));

    uint32_t n = req->count > 256U ? 256U : req->count;
    for (uint32_t i = 0; i < n; i++) {
        uint32_t uid = req->uids[i];
        uint32_t app_id = uid % 100000U;
        if (app_id >= SUSFS_UID_FILTER_MIN && app_id <= SUSFS_UID_FILTER_MAX) {
            uint32_t bit = app_id - SUSFS_UID_FILTER_MIN;
            uint64_t mask = 1ULL << (bit & 63U);
            if (!(nt->bitmap[bit >> 6] & mask)) {
                nt->bitmap[bit >> 6] |= mask;
                nt->uid_count++;
            }
        } else if (uid >= 10000U) {
            bool dup = false;
            for (uint32_t k = 0; k < nt->extra_count; k++) {
                if (nt->extra_uids[k] == uid) {
                    dup = true;
                    break;
                }
            }
            if (!dup && nt->extra_count < SUSFS_MAX_PRIORITY_EXTRA_UIDS) {
                nt->extra_uids[nt->extra_count++] = uid;
                nt->uid_count++;
            }
        }
    }

    WRITE_ONCE(g_prio_tbl, nt);
    mutex_unlock(&g_prio_mtx);
    kfree(req);
    if (old) {
        synchronize_rcu();
        kfree(old);
    }
    return 0;
}

void susfs_feat_priority_uid_status(struct susfs_status_resp *resp)
{
    struct susfs_prio_uid_table *tbl;
    __rcu_read_lock();
    tbl = READ_ONCE(g_prio_tbl);
    resp->priority_uid_count = tbl ? tbl->uid_count : 0;
    __rcu_read_unlock();
}
