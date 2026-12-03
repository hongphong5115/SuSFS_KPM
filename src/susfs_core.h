/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _SUSFS_CORE_H_
#define _SUSFS_CORE_H_

#include <compiler.h>
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <ktypes.h>
#include <common.h>
#include <hook.h>
#include <kpmodule.h>
#include <syscall.h>
#include <kallsyms.h>
#include <sucompat.h>
#include <kputils.h>
#include <kconfig.h>
#include <log.h>
#include <asm-generic/rwonce.h>
#include <uapi/asm-generic/errno.h>

#include "susfs_offsets_gen.h"
#include "susfs_kpm_uapi.h"

/* Verified RMX3370 Linux 4.19.157-perf+ constants */
#define SUSFS_GFP_KERNEL 0x6000c0U
#define SUSFS_GFP_ATOMIC 0x480020U
#define SUSFS_GFP_ZERO   0x8000U

#define SUSFS_PRIO_USER       2
#define SUSFS_IOPRIO_WHO_USER 3

#define SUSFS_ST_RDONLY   0x0001L
#define SUSFS_ST_NOATIME  0x0400L
#define SUSFS_ST_RELATIME 0x1000L

#define SUSFS_NR_IOPRIO_SET 30
#define SUSFS_NR_IOPRIO_GET 31
#define SUSFS_NR_SETPRIO    140
#define SUSFS_NR_GETPRIO    141
#define SUSFS_NR_UNAME      160

#define SUSFS_COMPAT_NR_GETPRIO    96
#define SUSFS_COMPAT_NR_SETPRIO    97
#define SUSFS_COMPAT_NR_UNAME      122
#define SUSFS_COMPAT_NR_IOPRIO_SET 314
#define SUSFS_COMPAT_NR_IOPRIO_GET 315

#define SUSFS_TAG "[susfs_kpm] "

/* Kernel functions resolved dynamically via build_susfs_kpm.py trampolines */
extern void *__kmalloc(size_t size, unsigned int flags);
extern void kfree(const void *objp);
extern void kvfree(const void *addr);
extern int kern_path(const char *name, unsigned int flags, void *path);
extern void path_put(const void *path);
extern void seq_puts(void *m, const char *s);
extern void seq_putc(void *m, char c);
extern char *d_path(const void *path, char *buf, int buflen);
extern void *find_vma(void *mm, unsigned long addr);
extern void *get_pid_task(void *pid, int type);
extern void *get_task_mm(void *task);
extern void mmput(void *mm);
extern void __put_task_struct(void *task);
extern void down_read(void *sem);
extern void up_read(void *sem);
extern void synchronize_rcu(void);
extern void __rcu_read_lock(void);
extern void __rcu_read_unlock(void);
extern void mutex_lock(void *lock);
extern void mutex_unlock(void *lock);
extern void __mutex_init(void *lock, const char *name, void *key);
extern int register_key_type(void *ktype);
extern int unregister_key_type(void *ktype);
extern int security_context_str_to_sid(void *state, const char *scontext, u32 *out_sid, unsigned int gfp);
extern int vfs_statfs(const void *path, void *buf);
extern unsigned long __arch_copy_from_user(void *to, const void __user *from, unsigned long n);
extern unsigned long __arch_copy_to_user(void __user *to, const void *from, unsigned long n);
extern void putname(void *name);
extern void *fget_raw(unsigned int fd);
extern void fput(void *file);
extern void path_get(const void *path);
extern void _raw_spin_lock(void *lock);
extern void _raw_spin_unlock(void *lock);

/* Inline byte / string helpers (independent of kernel exported symbols / compiler builtins) */
static inline void *susfs_memcpy(void *dst, const void *src, size_t n)
{
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; i++)
        d[i] = s[i];
    return dst;
}

static inline void *susfs_memset(void *dst, int c, size_t n)
{
    uint8_t *d = (uint8_t *)dst;
    for (size_t i = 0; i < n; i++)
        d[i] = (uint8_t)c;
    return dst;
}

static inline int susfs_memcmp(const void *a, const void *b, size_t n)
{
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    for (size_t i = 0; i < n; i++) {
        if (pa[i] != pb[i])
            return (int)pa[i] - (int)pb[i];
    }
    return 0;
}

static inline size_t susfs_strlen(const char *s)
{
    size_t n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static inline size_t susfs_strnlen(const char *s, size_t max_len)
{
    size_t n = 0;
    if (!s)
        return 0;
    while (n < max_len && s[n])
        n++;
    return n;
}

static inline int susfs_strcmp(const char *a, const char *b)
{
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return (int)(uint8_t)*a - (int)(uint8_t)*b;
}

static inline int susfs_strncmp(const char *a, const char *b, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        if (a[i] != b[i])
            return (int)(uint8_t)a[i] - (int)(uint8_t)b[i];
        if (a[i] == '\0')
            return 0;
    }
    return 0;
}

static inline size_t susfs_strlcpy(char *dst, const char *src, size_t size)
{
    size_t slen = susfs_strlen(src);
    if (size > 0) {
        size_t copy = slen >= size ? size - 1 : slen;
        susfs_memcpy(dst, src, copy);
        dst[copy] = '\0';
    }
    return slen;
}

static inline const void *susfs_memmem(const void *haystack, size_t hlen, const void *needle, size_t nlen)
{
    const uint8_t *h = (const uint8_t *)haystack;
    const uint8_t *nd = (const uint8_t *)needle;
    if (!haystack || !needle || nlen == 0 || hlen < nlen)
        return NULL;
    for (size_t i = 0; i <= hlen - nlen; i++) {
        if (h[i] == nd[0] && susfs_memcmp(h + i, nd, nlen) == 0)
            return h + i;
    }
    return NULL;
}

static inline const char *susfs_strstr(const char *haystack, const char *needle)
{
    size_t hlen = susfs_strlen(haystack);
    size_t nlen = susfs_strlen(needle);
    return (const char *)susfs_memmem(haystack, hlen, needle, nlen);
}

static inline void *susfs_kzalloc(size_t sz)
{
    return __kmalloc(sz, SUSFS_GFP_KERNEL | SUSFS_GFP_ZERO);
}

static inline void *susfs_kzalloc_atomic(size_t sz)
{
    return __kmalloc(sz, SUSFS_GFP_ATOMIC | SUSFS_GFP_ZERO);
}

static inline bool susfs_user_ptr_ok(const void __user *ptr, size_t len)
{
    uint64_t a = (uint64_t)ptr;
    uint64_t untagged;
    if (!a || len > (16UL * 1024UL * 1024UL))
        return false;
    /* Strip ARM64 top-byte tag bits [63:56]; verify canonical user VA below 48-bit limit */
    untagged = a & 0x00ffffffffffffffULL;
    if ((untagged >> 48) != 0)
        return false;
    return (untagged + len >= untagged) && (((untagged + len) >> 48) == 0);
}

static inline int susfs_copy_from_user(void *dst, const void __user *src, size_t len)
{
    if (!susfs_user_ptr_ok(src, len))
        return -EFAULT;
    return __arch_copy_from_user(dst, src, len) == 0 ? 0 : -EFAULT;
}

static inline int susfs_copy_to_user(void __user *dst, const void *src, size_t len)
{
    if (!susfs_user_ptr_ok(dst, len))
        return -EFAULT;
    return __arch_copy_to_user(dst, src, len) == 0 ? 0 : -EFAULT;
}

/* Offset-verified struct accessors */
#define OFF_PTR(base, off, type) ((type *)((char *)(base) + (off)))

static inline char *seq_buf_ptr(const void *m)
{
    return *OFF_PTR(m, SUSFS_OFF_SEQ_BUF, char *);
}

static inline size_t seq_size_val(const void *m)
{
    return *OFF_PTR(m, SUSFS_OFF_SEQ_SIZE, size_t);
}

static inline size_t seq_count_val(const void *m)
{
    return *OFF_PTR(m, SUSFS_OFF_SEQ_COUNT, size_t);
}

static inline void seq_set_count(void *m, size_t cnt)
{
    *OFF_PTR(m, SUSFS_OFF_SEQ_COUNT, size_t) = cnt;
}

static inline void *seq_private_ptr(const void *m)
{
    return *OFF_PTR(m, SUSFS_OFF_SEQ_PRIVATE, void *);
}

static inline void *file_inode_ptr(const void *file)
{
    return *OFF_PTR(file, SUSFS_OFF_FILE_F_INODE, void *);
}

static inline void *file_path_mnt(const void *file)
{
    return *OFF_PTR(file, SUSFS_OFF_FILE_F_PATH + SUSFS_OFF_PATH_MNT, void *);
}

static inline void *file_path_dentry(const void *file)
{
    return *OFF_PTR(file, SUSFS_OFF_FILE_F_PATH + SUSFS_OFF_PATH_DENTRY, void *);
}

static inline void *dentry_inode_ptr(const void *dentry)
{
    return *OFF_PTR(dentry, SUSFS_OFF_DENTRY_D_INODE, void *);
}

static inline const char *dentry_name_ptr(const void *dentry, u32 *out_len)
{
    const void *q = (const char *)dentry + SUSFS_OFF_DENTRY_D_NAME;
    if (out_len)
        *out_len = *OFF_PTR(q, SUSFS_OFF_QSTR_LEN, u32);
    return *OFF_PTR(q, SUSFS_OFF_QSTR_NAME, const char *);
}

static inline void *inode_sb_ptr(const void *inode)
{
    return *OFF_PTR(inode, SUSFS_OFF_INODE_I_SB, void *);
}

static inline uint64_t inode_ino_val(const void *inode)
{
    return *OFF_PTR(inode, SUSFS_OFF_INODE_I_INO, uint64_t);
}

static inline uint32_t sb_dev_val(const void *sb)
{
    return *OFF_PTR(sb, SUSFS_OFF_SB_S_DEV, uint32_t);
}

static inline void *vma_file_ptr(const void *vma)
{
    return *OFF_PTR(vma, SUSFS_OFF_VMA_VM_FILE, void *);
}

static inline void *vma_mm_ptr(const void *vma)
{
    return *OFF_PTR(vma, SUSFS_OFF_VMA_VM_MM, void *);
}

static inline void *mnt_sb_ptr(const void *vfsmnt)
{
    return *OFF_PTR(vfsmnt, SUSFS_OFF_VFSMNT_SB, void *);
}

static inline void *mnt_root_dentry_ptr(const void *vfsmnt)
{
    return *OFF_PTR(vfsmnt, SUSFS_OFF_VFSMNT_ROOT, void *);
}

static inline int32_t mnt_id_val(const void *vfsmnt)
{
    return *OFF_PTR(vfsmnt, SUSFS_OFF_MNT_ID_REL_VFSMNT, int32_t);
}

static inline const char *mnt_devname_ptr(const void *vfsmnt)
{
    return *OFF_PTR(vfsmnt, SUSFS_OFF_MNT_DEVNAME_REL_VFSMNT, const char *);
}

static inline void *cad_sad_ptr(const void *cad)
{
    return *OFF_PTR(cad, SUSFS_OFF_CAD_SELINUX_AUDIT_DATA, void *);
}

static inline void *susfs_current_task(void)
{
    void *t;
    __asm__ volatile("mrs %0, sp_el0" : "=r"(t));
    return t;
}

static inline const char *filename_name_ptr(const void *fn)
{
    return *OFF_PTR(fn, SUSFS_OFF_FILENAME_NAME, const char *);
}

static inline const void *filename_uptr_val(const void *fn)
{
    return *OFF_PTR(fn, SUSFS_OFF_FILENAME_UPTR, const void *);
}

#define SUSFS_IS_ERR_PTR(p) ((unsigned long)(p) > (unsigned long)-4096UL)

/* Kernel struct raw buffers aligned for opaque calls */
typedef struct {
    uint8_t bytes[40];
} __attribute__((aligned(8))) susfs_mutex_t;

typedef struct {
    uint8_t bytes[16];
} __attribute__((aligned(8))) susfs_path_t;

static inline void susfs_mutex_init(susfs_mutex_t *m, const char *name)
{
    static uint64_t dummy_key[8];
    __mutex_init(m, name, dummy_key);
}

static inline void susfs_put_task_struct(void *task)
{
    volatile int *p_usage = OFF_PTR(task, SUSFS_OFF_TASK_USAGE, volatile int);
    if (__atomic_sub_fetch(p_usage, 1, __ATOMIC_RELEASE) == 0) {
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        __put_task_struct(task);
    }
}

/* Core state helpers exported to feature modules */
bool susfs_feature_enabled(uint32_t bit);
bool susfs_is_target_proc(void);
uint64_t susfs_find_symbol_after(const char *anchor_sym, const char *target_sym, uint64_t max_delta);

/* Feature module lifecycles */
int susfs_feat_cmdline_uname_init(uint32_t *hooked_mask);
void susfs_feat_cmdline_uname_exit(uint32_t hooked_mask);
int susfs_feat_cmdline_uname_cmd(uint32_t cmd, const void __user *uptr, uint32_t ulen);
void susfs_feat_cmdline_uname_status(struct susfs_status_resp *resp);

int susfs_feat_mounts_init(uint32_t *hooked_mask, uint64_t fd_seq_show_addr);
void susfs_feat_mounts_exit(uint32_t hooked_mask);
int susfs_feat_mounts_cmd(uint32_t cmd, const void __user *uptr, uint32_t ulen);
void susfs_feat_mounts_status(struct susfs_status_resp *resp);
bool susfs_mounts_is_mnt_hidden(const void *vfsmnt, const char *line, size_t line_len);

int susfs_feat_kstat_init(uint32_t *hooked_mask, uint64_t fd_seq_show_addr);
void susfs_feat_kstat_exit(uint32_t hooked_mask);
int susfs_feat_kstat_cmd(uint32_t cmd, const void __user *uptr, uint32_t ulen);
void susfs_feat_kstat_status(struct susfs_status_resp *resp);

int susfs_feat_maps_init(uint32_t *hooked_mask);
void susfs_feat_maps_exit(uint32_t hooked_mask);
int susfs_feat_maps_cmd(uint32_t cmd, const void __user *uptr, uint32_t ulen);
void susfs_feat_maps_status(struct susfs_status_resp *resp);

int susfs_feat_kallsyms_avc_init(uint32_t *hooked_mask, uint64_t s_show_addr);
void susfs_feat_kallsyms_avc_exit(uint32_t hooked_mask);
int susfs_feat_kallsyms_avc_cmd(uint32_t cmd, const void __user *uptr, uint32_t ulen);
void susfs_feat_kallsyms_avc_status(struct susfs_status_resp *resp);

int susfs_feat_priority_uid_init(uint32_t *hooked_mask);
void susfs_feat_priority_uid_exit(uint32_t hooked_mask);
int susfs_feat_priority_uid_cmd(uint32_t cmd, void __user *uptr, uint32_t ulen);
void susfs_feat_priority_uid_status(struct susfs_status_resp *resp);

int susfs_feat_path_init(uint32_t *hooked_mask);
void susfs_feat_path_exit(uint32_t hooked_mask);
int susfs_feat_path_cmd(uint32_t cmd, void __user *uptr, uint32_t ulen);
void susfs_feat_path_status(struct susfs_status_resp *resp);

#endif /* _SUSFS_CORE_H_ */
