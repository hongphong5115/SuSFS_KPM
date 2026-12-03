/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _SUSFS_KPM_UAPI_H_
#define _SUSFS_KPM_UAPI_H_

#ifndef __KERNEL__
#include <stdint.h>
#endif

#define SUSFS_KPM_MAGIC 0x53555346U /* "SUSF" */
#define SUSFS_KPM_ABI_VER 1U
#define SUSFS_KPM_KEY_TYPE_NAME "susfs"

#define SUSFS_MAX_PATH_LEN 256
#define SUSFS_CMDLINE_MAX 4096
#define SUSFS_UTS_MAX 65
#define SUSFS_SYM_PREFIX_MAX 64
#define SUSFS_AVC_CTX_MAX 96

#define SUSFS_MAX_MOUNT_RULES 64
#define SUSFS_MAX_KSTAT_RULES 128
#define SUSFS_MAX_MAP_RULES 64
#define SUSFS_MAX_SYM_RULES 32
#define SUSFS_MAX_AVC_DOMAINS 16
#define SUSFS_MAX_PRIORITY_EXTRA_UIDS 64
#define SUSFS_MAX_PATH_RULES 64

#define SUSFS_UID_FILTER_MIN 10000U
#define SUSFS_UID_FILTER_MAX 19999U
#define SUSFS_UID_FILTER_SPAN (SUSFS_UID_FILTER_MAX - SUSFS_UID_FILTER_MIN + 1U)
#define SUSFS_UID_BITMAP_WORDS ((SUSFS_UID_FILTER_SPAN + 63U) / 64U)

enum susfs_feature_bit {
    SUSFS_FEAT_MOUNT        = (1U << 0),
    SUSFS_FEAT_KSTAT        = (1U << 1),
    SUSFS_FEAT_MAP          = (1U << 2),
    SUSFS_FEAT_CMDLINE      = (1U << 3),
    SUSFS_FEAT_UNAME        = (1U << 4),
    SUSFS_FEAT_HIDE_SYMBOLS = (1U << 5),
    SUSFS_FEAT_AVC_SPOOF    = (1U << 6),
    SUSFS_FEAT_PRIORITY_UID = (1U << 7),
    SUSFS_FEAT_PATH         = (1U << 8),
    SUSFS_FEAT_ALL_MASK     = 0x1FFU,
};

/* RMX3370 safe preset: HIDE_SYMBOLS + AVC_SPOOF + CMDLINE + PATH active, UNAME off */
#define SUSFS_FEAT_DEFAULT_MASK \
    (SUSFS_FEAT_MOUNT | SUSFS_FEAT_KSTAT | SUSFS_FEAT_MAP | \
     SUSFS_FEAT_CMDLINE | SUSFS_FEAT_HIDE_SYMBOLS | \
     SUSFS_FEAT_AVC_SPOOF | SUSFS_FEAT_PRIORITY_UID | SUSFS_FEAT_PATH)

enum susfs_uid_mode {
    SUSFS_UID_MODE_NON_SU_APP   = 0, /* (uid % 100000) >= 10000 && !is_su_allow_uid(uid) */
    SUSFS_UID_MODE_EXCLUDE_ONLY = 1, /* get_ap_mod_exclude(uid) || isolatedProcess (90000..99999) */
};

enum susfs_cmd {
    SUSFS_CMD_GET_STATUS = 1,
    SUSFS_CMD_SET_FEATURE_MASK,
    SUSFS_CMD_SET_UID_MODE,
    SUSFS_CMD_SET_CMDLINE,
    SUSFS_CMD_SET_UNAME,
    SUSFS_CMD_ADD_MOUNT_RULE,
    SUSFS_CMD_DEL_MOUNT_RULE,
    SUSFS_CMD_CLEAR_MOUNT_RULES,
    SUSFS_CMD_ADD_KSTAT,
    SUSFS_CMD_UPDATE_KSTAT,
    SUSFS_CMD_DEL_KSTAT,
    SUSFS_CMD_CLEAR_KSTATS,
    SUSFS_CMD_ADD_SUS_MAP,
    SUSFS_CMD_DEL_SUS_MAP,
    SUSFS_CMD_CLEAR_SUS_MAPS,
    SUSFS_CMD_SET_PRIORITY_UIDS,
    SUSFS_CMD_ADD_HIDE_SYM,
    SUSFS_CMD_CLEAR_HIDE_SYMS,
    SUSFS_CMD_SET_AVC_SPOOF,
    SUSFS_CMD_GET_PRIORITY_UIDS,
    SUSFS_CMD_ADD_SUS_PATH,
    SUSFS_CMD_DEL_SUS_PATH,
    SUSFS_CMD_CLEAR_SUS_PATHS,
    SUSFS_CMD_GET_SUS_PATHS,
};

/* Kstat spoof flags matching upstream SuSFS */
#define SUSFS_KSTAT_SPOOF_INO     (1U << 0)
#define SUSFS_KSTAT_SPOOF_DEV     (1U << 1)
#define SUSFS_KSTAT_SPOOF_NLINK   (1U << 2)
#define SUSFS_KSTAT_SPOOF_SIZE    (1U << 3)
#define SUSFS_KSTAT_SPOOF_ATIME   (1U << 4)
#define SUSFS_KSTAT_SPOOF_MTIME   (1U << 5)
#define SUSFS_KSTAT_SPOOF_CTIME   (1U << 6)
#define SUSFS_KSTAT_SPOOF_BLOCKS  (1U << 7)
#define SUSFS_KSTAT_SPOOF_BLKSIZE (1U << 8)
#define SUSFS_KSTAT_SPOOF_MNT_ID  (1U << 9)
#define SUSFS_KSTAT_SPOOF_STATFS  (1U << 10)

enum susfs_mount_match_type {
    SUSFS_MOUNT_MATCH_SUBSTR = 0,  /* Substring anywhere in formatted seq line */
    SUSFS_MOUNT_MATCH_DEV    = 1,  /* Exact or prefix match on r->mnt_devname */
    SUSFS_MOUNT_MATCH_MNT_ID = 2,  /* Exact match on mount->mnt_id */
};

struct susfs_kpm_ioctl {
    uint32_t magic;
    uint32_t abi_ver;
    uint32_t cmd;
    int32_t  err;
    uint32_t data_len;
    uint32_t flags;
    uint64_t data_ptr;
};

struct susfs_status_resp {
    uint32_t abi_ver;
    uint32_t kver;
    uint32_t kpver;
    uint32_t feature_mask;
    uint32_t hooked_mask;
    uint32_t uid_mode;
    uint32_t mount_rule_count;
    uint32_t kstat_rule_count;
    uint32_t map_rule_count;
    uint32_t priority_uid_count;
    uint32_t hide_sym_count;
    uint32_t avc_domain_count;
    uint32_t cmdline_spoofed;
    uint32_t uname_spoofed;
    uint64_t s_show_addr;
    uint64_t fd_seq_show_addr;
    char     uname_release[SUSFS_UTS_MAX];
    char     uname_version[SUSFS_UTS_MAX];
    char     avc_target_ctx[SUSFS_AVC_CTX_MAX];
    char     cmdline_preview[256];
    uint32_t path_rule_count;
};

struct susfs_feature_mask_req {
    uint32_t op; /* 0 = set exact mask, 1 = enable bits, 2 = disable bits */
    uint32_t mask;
};

struct susfs_cmdline_req {
    uint32_t reset_green; /* 1 = rebuild from live kernel saved_command_line (orange -> green) */
    uint32_t len;
    char     cmdline[SUSFS_CMDLINE_MAX];
};

struct susfs_uname_req {
    uint32_t clear; /* 1 = reset / stop spoofing */
    char     release[SUSFS_UTS_MAX];
    char     version[SUSFS_UTS_MAX];
};

struct susfs_mount_rule_req {
    uint32_t match_type;
    int32_t  mnt_id;
    char     pattern[SUSFS_MAX_PATH_LEN];
};

struct susfs_kstat_req {
    char     target_pathname[SUSFS_MAX_PATH_LEN];
    uint32_t spoof_mask; /* 0 on ADD captures live baseline; non-zero overrides specific fields */
    uint32_t is_statically;
    uint64_t spoofed_ino;
    uint64_t spoofed_dev;
    uint32_t spoofed_nlink;
    int32_t  spoofed_mnt_id;
    int64_t  spoofed_size;
    int64_t  spoofed_atime_sec;
    int64_t  spoofed_atime_nsec;
    int64_t  spoofed_mtime_sec;
    int64_t  spoofed_mtime_nsec;
    int64_t  spoofed_ctime_sec;
    int64_t  spoofed_ctime_nsec;
    uint64_t spoofed_blocks;
    uint32_t spoofed_blksize;
    uint32_t reserved;
    int64_t  spoofed_f_type;
    int64_t  spoofed_f_flags;
};

struct susfs_map_rule_req {
    uint32_t match_by_path_inode; /* 1 = resolve pathname -> (dev, ino), 0 = substr in d_path/name */
    char     pattern[SUSFS_MAX_PATH_LEN];
};

struct susfs_priority_uids_req {
    uint32_t clear_first;
    uint32_t count;
    uint32_t uids[256];
};

struct susfs_priority_uids_list_resp {
    uint32_t count;
    uint32_t uids[256];
};

struct susfs_hide_sym_req {
    uint32_t reset_defaults;
    char     prefix[SUSFS_SYM_PREFIX_MAX];
};

struct susfs_avc_spoof_req {
    uint32_t reset_defaults;
    uint32_t add_domain; /* 1 = add sensitive_ctx, 0 = only update target_ctx/reset */
    char     target_ctx[SUSFS_AVC_CTX_MAX];
    char     sensitive_ctx[SUSFS_AVC_CTX_MAX];
};

struct susfs_path_rule_req {
    char pathname[SUSFS_MAX_PATH_LEN];
};

struct susfs_path_list_resp {
    uint32_t count;
    char     paths[SUSFS_MAX_PATH_RULES][SUSFS_MAX_PATH_LEN];
};

#endif /* _SUSFS_KPM_UAPI_H_ */
