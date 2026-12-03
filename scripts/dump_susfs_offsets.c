#include <linux/init.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/seq_file.h>
#include <linux/mount.h>
#include <linux/stat.h>
#include <linux/statfs.h>
#include <linux/utsname.h>
#include <linux/mm.h>
#include <linux/mm_types.h>
#include <linux/sched.h>
#include <linux/key-type.h>
#include <linux/lsm_audit.h>
#include <linux/cred.h>
#include <linux/fs_struct.h>

#define EMIT(name, val) \
    const unsigned long __off_##name __attribute__((used, section(".offsets"))) = (val)

/* struct seq_file */
EMIT(seq_buf, offsetof(struct seq_file, buf));
EMIT(seq_size, offsetof(struct seq_file, size));
EMIT(seq_from, offsetof(struct seq_file, from));
EMIT(seq_count, offsetof(struct seq_file, count));
EMIT(seq_file, offsetof(struct seq_file, file));
EMIT(seq_private, offsetof(struct seq_file, private));

/* struct file / path / dentry / inode / super_block */
EMIT(path_mnt, offsetof(struct path, mnt));
EMIT(path_dentry, offsetof(struct path, dentry));
EMIT(dentry_d_name, offsetof(struct dentry, d_name));
EMIT(dentry_d_inode, offsetof(struct dentry, d_inode));
EMIT(qstr_len, offsetof(struct qstr, len));
EMIT(qstr_name, offsetof(struct qstr, name));
EMIT(file_f_path, offsetof(struct file, f_path));
EMIT(file_f_inode, offsetof(struct file, f_inode));
EMIT(file_private_data, offsetof(struct file, private_data));
EMIT(inode_i_sb, offsetof(struct inode, i_sb));
EMIT(inode_i_ino, offsetof(struct inode, i_ino));
EMIT(inode_i_mode, offsetof(struct inode, i_mode));
EMIT(inode_i_nlink, offsetof(struct inode, i_nlink));
EMIT(inode_i_rdev, offsetof(struct inode, i_rdev));
EMIT(inode_i_size, offsetof(struct inode, i_size));
EMIT(inode_i_atime, offsetof(struct inode, i_atime));
EMIT(inode_i_mtime, offsetof(struct inode, i_mtime));
EMIT(inode_i_ctime, offsetof(struct inode, i_ctime));
EMIT(inode_i_blkbits, offsetof(struct inode, i_blkbits));
EMIT(inode_i_blocks, offsetof(struct inode, i_blocks));
EMIT(sb_s_dev, offsetof(struct super_block, s_dev));
EMIT(sb_s_magic, offsetof(struct super_block, s_magic));

/* struct vfsmount */
EMIT(vfsmnt_root, offsetof(struct vfsmount, mnt_root));
EMIT(vfsmnt_sb, offsetof(struct vfsmount, mnt_sb));
EMIT(vfsmnt_flags, offsetof(struct vfsmount, mnt_flags));
EMIT(vfsmnt_sizeof, sizeof(struct vfsmount));

/* struct kstat & struct kstatfs */
EMIT(kstat_result_mask, offsetof(struct kstat, result_mask));
EMIT(kstat_mode, offsetof(struct kstat, mode));
EMIT(kstat_nlink, offsetof(struct kstat, nlink));
EMIT(kstat_blksize, offsetof(struct kstat, blksize));
EMIT(kstat_ino, offsetof(struct kstat, ino));
EMIT(kstat_dev, offsetof(struct kstat, dev));
EMIT(kstat_rdev, offsetof(struct kstat, rdev));
EMIT(kstat_uid, offsetof(struct kstat, uid));
EMIT(kstat_gid, offsetof(struct kstat, gid));
EMIT(kstat_size, offsetof(struct kstat, size));
EMIT(kstat_atime, offsetof(struct kstat, atime));
EMIT(kstat_mtime, offsetof(struct kstat, mtime));
EMIT(kstat_ctime, offsetof(struct kstat, ctime));
EMIT(kstat_blocks, offsetof(struct kstat, blocks));
EMIT(kstat_sizeof, sizeof(struct kstat));

EMIT(kstatfs_sizeof, sizeof(struct kstatfs));
EMIT(kstatfs_f_flags, offsetof(struct kstatfs, f_flags));

/* struct vm_area_struct & struct mm_struct */
EMIT(vma_vm_start, offsetof(struct vm_area_struct, vm_start));
EMIT(vma_vm_end, offsetof(struct vm_area_struct, vm_end));
EMIT(vma_vm_mm, offsetof(struct vm_area_struct, vm_mm));
EMIT(vma_vm_file, offsetof(struct vm_area_struct, vm_file));
EMIT(vma_vm_pgoff, offsetof(struct vm_area_struct, vm_pgoff));
EMIT(mm_mmap, offsetof(struct mm_struct, mmap));
EMIT(mm_mmap_sem, offsetof(struct mm_struct, mmap_sem));

/* struct dir_context */
EMIT(dir_ctx_actor, offsetof(struct dir_context, actor));
EMIT(dir_ctx_pos, offsetof(struct dir_context, pos));

/* struct new_utsname */
EMIT(uts_release, offsetof(struct new_utsname, release));
EMIT(uts_version, offsetof(struct new_utsname, version));
EMIT(uts_sizeof, sizeof(struct new_utsname));

/* struct common_audit_data */
EMIT(cad_selinux_audit_data, offsetof(struct common_audit_data, selinux_audit_data));

/* struct key_type & key_preparsed_payload */
EMIT(key_type_name, offsetof(struct key_type, name));
EMIT(key_type_preparse, offsetof(struct key_type, preparse));
EMIT(key_type_free_preparse, offsetof(struct key_type, free_preparse));
EMIT(key_type_instantiate, offsetof(struct key_type, instantiate));
EMIT(key_type_sizeof, sizeof(struct key_type));
EMIT(key_prep_desc, offsetof(struct key_preparsed_payload, description));
EMIT(key_prep_data, offsetof(struct key_preparsed_payload, data));
EMIT(key_prep_datalen, offsetof(struct key_preparsed_payload, datalen));
EMIT(key_prep_sizeof, sizeof(struct key_preparsed_payload));
EMIT(kstatfs_ftype, offsetof(struct kstatfs, f_type));
EMIT(kstatfs_ffrsize, offsetof(struct kstatfs, f_frsize));
EMIT(kstatfs_fbsize, offsetof(struct kstatfs, f_bsize));
EMIT(task_usage, offsetof(struct task_struct, usage));
EMIT(task_fs, offsetof(struct task_struct, fs));
EMIT(fs_lock, offsetof(struct fs_struct, lock));
EMIT(fs_pwd, offsetof(struct fs_struct, pwd));
EMIT(filename_name, offsetof(struct filename, name));
EMIT(filename_uptr, offsetof(struct filename, uptr));
