import argparse
import glob
import os
import re
import struct
import subprocess
import sys
import zipfile

ZIG = r"C:\Users\phong\scoop\apps\zig\current\zig.exe"

KHEADERS_CFLAGS = [
    "-target", "aarch64-freestanding-none",
    "-nostdinc",
    "-D__KERNEL__",
    "-DVENDOR_EDIT",
    "-DOPLUS_CUSTOM_OP_DEF",
    "-DOPLUS_FEATURE_POWER_EFFICIENCY",
    "-DOPLUS_FEATURE_SCHED_ASSIST",
    "-include", "kheaders/include/linux/kconfig.h",
    "-Ibuild/generated/arch/arm64/include/generated",
    "-Ibuild/generated/arch/arm64/include/generated/uapi",
    "-Ibuild/generated/include",
    "-Ibuild/generated/include/generated/uapi",
    "-Ikheaders/arch/arm64/include",
    "-Ikheaders/arch/arm64/include/uapi",
    "-Ikheaders/include",
    "-Ikheaders/include/uapi",
    "-Ikheaders/include/generated/uapi",
    "-std=gnu11", "-O2", "-g0",
]

KPM_CFLAGS = [
    "-target", "aarch64-freestanding-none",
    "-nostdinc",
    "-Isusfs_kpm/kp_include/include",
    "-Isusfs_kpm/kp_include/patch_include",
    "-Isusfs_kpm/kp_include/linux_include",
    "-Isusfs_kpm/kp_include/linux_arm64_include",
    "-Isusfs_kpm/kp_include/linux_tools_arm64_include",
    "-Isusfs_kpm/src",
    "-Ibuild/susfs",
    "-std=gnu11", "-O2", "-g0", "-fno-addrsig",
    "-fno-pic", "-fno-PIC", "-fno-pie",
    "-fno-builtin", "-fno-stack-protector", "-fno-common",
    "-fno-strict-aliasing", "-fno-delete-null-pointer-checks",
    "-mgeneral-regs-only", "-mno-implicit-float", "-mno-outline-atomics",
    "-Xclang", "-target-feature", "-Xclang", "-neon",
    "-Xclang", "-target-feature", "-Xclang", "-fp-armv8",
    "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
    "-Wall", "-Wextra", "-Wno-unused-parameter",
]

CLI_CFLAGS = [
    "-target", "aarch64-linux-musl",
    "-static",
    "-O2", "-g0",
    "-Isusfs_kpm/src",
    "-Wall", "-Wextra", "-Wno-unused-parameter",
]

# Exact KernelPatch 0.13.9 (d09) symbols allowed in SHN_UNDEF
KP_EXPORTED = {
    "kallsyms_lookup_name",
    "kallsyms_on_each_symbol",
    "kallsyms_lookup_name_by_suffix",
    "compat_copy_to_user",
    "compat_strncpy_from_user",
    "hook_wrap",
    "hook_unwrap_remove",
    "fp_wrap_syscalln",
    "fp_unwrap_syscalln",
    "hook_syscalln",
    "unhook_syscalln",
    "hook_compat_syscalln",
    "unhook_compat_syscalln",
    "has_syscall_wrapper",
    "has_config_compat",
    "current_uid",
    "is_su_allow_uid",
    "get_ap_mod_exclude",
    "printk",
    "kver",
    "kpver",
    "__susfs_resolve_all_symbols",
}

KP_SUPPORTED_RELOCS = {
    0: "R_AARCH64_NONE",
    257: "R_AARCH64_ABS64",
    258: "R_AARCH64_ABS32",
    259: "R_AARCH64_ABS16",
    260: "R_AARCH64_PREL64",
    261: "R_AARCH64_PREL32",
    262: "R_AARCH64_PREL16",
    263: "R_AARCH64_MOVW_UABS_G0",
    264: "R_AARCH64_MOVW_UABS_G0_NC",
    265: "R_AARCH64_MOVW_UABS_G1",
    266: "R_AARCH64_MOVW_UABS_G1_NC",
    267: "R_AARCH64_MOVW_UABS_G2",
    268: "R_AARCH64_MOVW_UABS_G2_NC",
    269: "R_AARCH64_MOVW_UABS_G3",
    270: "R_AARCH64_MOVW_SABS_G0",
    271: "R_AARCH64_MOVW_SABS_G1",
    272: "R_AARCH64_MOVW_SABS_G2",
    273: "R_AARCH64_LD_PREL_LO19",
    274: "R_AARCH64_ADR_PREL_LO21",
    275: "R_AARCH64_ADR_PREL_PG_HI21",
    276: "R_AARCH64_ADR_PREL_PG_HI21_NC",
    277: "R_AARCH64_ADD_ABS_LO12_NC",
    278: "R_AARCH64_LDST8_ABS_LO12_NC",
    279: "R_AARCH64_TSTBR14",
    280: "R_AARCH64_CONDBR19",
    282: "R_AARCH64_JUMP26",
    283: "R_AARCH64_CALL26",
    284: "R_AARCH64_LDST16_ABS_LO12_NC",
    285: "R_AARCH64_LDST32_ABS_LO12_NC",
    286: "R_AARCH64_LDST64_ABS_LO12_NC",
    287: "R_AARCH64_MOVW_PREL_G0",
    288: "R_AARCH64_MOVW_PREL_G0_NC",
    289: "R_AARCH64_MOVW_PREL_G1",
    290: "R_AARCH64_MOVW_PREL_G1_NC",
    291: "R_AARCH64_MOVW_PREL_G2",
    292: "R_AARCH64_MOVW_PREL_G2_NC",
    293: "R_AARCH64_MOVW_PREL_G3",
}


def run(cmd):
    print("+", " ".join(cmd[:8]), ("..." if len(cmd) > 8 else ""))
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.stdout:
        print(r.stdout.rstrip())
    if r.stderr:
        print(r.stderr.rstrip(), file=sys.stderr)
    if r.returncode != 0:
        sys.exit(r.returncode)


def extract_offsets():
    os.makedirs("build/susfs", exist_ok=True)
    obj = "build/susfs/dump_susfs_offsets.o"
    run([ZIG, "cc", *KHEADERS_CFLAGS, "-c", "scripts/dump_susfs_offsets.c", "-o", obj])
    data = open(obj, "rb").read()
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    shdrs = [struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    shstr = data[shdrs[e_shstrndx][4]:shdrs[e_shstrndx][4] + shdrs[e_shstrndx][5]]

    def sname(sh):
        return shstr[sh[0]:shstr.index(b"\x00", sh[0])].decode("utf-8", errors="replace")

    off_idx = [i for i, sh in enumerate(shdrs) if sname(sh) == ".offsets"][0]
    off_data = data[shdrs[off_idx][4]:shdrs[off_idx][4] + shdrs[off_idx][5]]
    sym_sh = [sh for sh in shdrs if sh[1] == 2][0]
    strtab = data[shdrs[sym_sh[6]][4]:shdrs[sym_sh[6]][4] + shdrs[sym_sh[6]][5]]

    offsets = {}
    for i in range(0, sym_sh[5], sym_sh[9]):
        st_name, _info, _other, st_shndx, st_val, _sz = struct.unpack_from("<IBBHQQ", data, sym_sh[4] + i)
        if st_shndx == off_idx and st_name:
            nm = strtab[st_name:strtab.index(b"\x00", st_name)].decode("utf-8")
            if nm.startswith("__off_"):
                offsets[nm[6:]] = struct.unpack_from("<Q", off_data, st_val)[0]

    # Assert binary disassembly-verified RMX3370 4.19.157-perf+ offsets
    expected = {
        "seq_buf": 0x0,
        "seq_size": 0x8,
        "seq_count": 0x18,
        "seq_private": 0x80,
        "file_f_path": 0x10,
        "file_f_inode": 0x20,
        "inode_i_sb": 0x28,
        "inode_i_ino": 0x40,
        "sb_s_dev": 0x10,
        "vma_vm_file": 0xa0,
        "vma_vm_mm": 0x40,
        "mm_mmap_sem": 0x68,
        "cad_selinux_audit_data": 0x18,
        "task_usage": 0x68,
        "task_fs": 0x818,
        "fs_lock": 0x4,
        "fs_pwd": 0x28,
        "filename_name": 0x0,
        "filename_uptr": 0x8,
    }
    for k, v in expected.items():
        assert offsets.get(k) == v, f"Offset mismatch for {k}: got {offsets.get(k)}, expected 0x{v:x}"

    # Emit generated offset header (plus disassembly-verified fs/mount.h & proc offsets)
    lines = [
        "/* Auto-generated by scripts/build_susfs_kpm.py from kheaders + device/kernel */",
        "#ifndef _SUSFS_OFFSETS_GEN_H_",
        "#define _SUSFS_OFFSETS_GEN_H_",
        "",
    ]
    for k, v in sorted(offsets.items()):
        lines.append(f"#define SUSFS_OFF_{k.upper()} {v}UL")
    lines.extend([
        "",
        "/* Verified directly via RMX3370 device/kernel disassembly (fs/mount.h & fs/proc/internal.h) */",
        "#define SUSFS_OFF_MNT_PARENT_REL_VFSMNT (-16L)",
        "#define SUSFS_OFF_MNT_DEVNAME_REL_VFSMNT 0x88UL",
        "#define SUSFS_OFF_MNT_ID_REL_VFSMNT 0x124UL",
        "#define SUSFS_OFF_MNT_GROUP_ID_REL_VFSMNT 0x128UL",
        "#define SUSFS_OFF_PROC_INODE_PID_REL_INODE (-0x48L)",
        "#define SUSFS_OFF_SAD_SSID 0x0UL",
        "#define SUSFS_OFF_SAD_TSID 0x4UL",
        "#define SUSFS_OFF_SAD_STATE 0x20UL",
        "#endif",
        "",
    ])
    hdr_path = "build/susfs/susfs_offsets_gen.h"
    with open(hdr_path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines))
    print(f"[OK] Verified {len(offsets)} offsets against kheaders & device/kernel -> {hdr_path}")


def get_undef_symbols(obj_paths):
    undefs = set()
    for path in obj_paths:
        data = open(path, "rb").read()
        e_shoff = struct.unpack_from("<Q", data, 40)[0]
        e_shentsize, e_shnum, _e_shstrndx = struct.unpack_from("<HHH", data, 58)
        shdrs = [struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize) for i in range(e_shnum)]
        for sh in shdrs:
            if sh[1] == 2:  # SHT_SYMTAB
                strtab = data[shdrs[sh[6]][4]:shdrs[sh[6]][4] + shdrs[sh[6]][5]]
                off, sz, ent = sh[4], sh[5], sh[9]
                for i in range(0, sz, ent):
                    st_name, _info, _other, st_shndx, _val, _sz = struct.unpack_from("<IBBHQQ", data, off + i)
                    if st_shndx == 0 and st_name != 0:
                        nm = strtab[st_name:strtab.index(b"\x00", st_name)].decode("utf-8")
                        if nm not in KP_EXPORTED:
                            undefs.add(nm)
    # Remove symbols defined by another .o in obj_paths
    defined = set()
    for path in obj_paths:
        data = open(path, "rb").read()
        e_shoff = struct.unpack_from("<Q", data, 40)[0]
        e_shentsize, e_shnum, _ = struct.unpack_from("<HHH", data, 58)
        shdrs = [struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize) for i in range(e_shnum)]
        for sh in shdrs:
            if sh[1] == 2:
                strtab = data[shdrs[sh[6]][4]:shdrs[sh[6]][4] + shdrs[sh[6]][5]]
                off, sz, ent = sh[4], sh[5], sh[9]
                for i in range(0, sz, ent):
                    st_name, st_info, _other, st_shndx, _val, _sz = struct.unpack_from("<IBBHQQ", data, off + i)
                    if st_shndx != 0 and st_name != 0 and (st_info >> 4) != 0:
                        defined.add(strtab[st_name:strtab.index(b"\x00", st_name)].decode("utf-8"))
    return sorted(undefs - defined)


def load_kallsyms(path):
    ksyms = {}
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            m = re.match(r"^0x([0-9a-fA-F]+)\s+([a-zA-Z])\s+(\S+)", line.strip())
            if m:
                off = int(m.group(1), 16)
                typ = m.group(2)
                name = m.group(3)
                if name not in ksyms or typ in ("T", "W", "t"):
                    ksyms[name] = (off, typ)
    return ksyms


def generate_trampolines(undefs, out_asm, out_c):
    ksyms = load_kallsyms("device/kallsyms.txt")
    missing = [s for s in undefs if s not in ksyms]
    non_func = [(s, ksyms[s][1]) for s in undefs if s in ksyms and ksyms[s][1] not in ("T", "t", "W", "w")]
    if missing:
        print(f"ERROR: Missing symbols in device/kallsyms.txt: {missing}", file=sys.stderr)
        sys.exit(1)
    if non_func:
        print(f"ERROR: Non-function symbols referenced directly: {non_func}", file=sys.stderr)
        sys.exit(1)

    asm_lines = ["/* Auto-generated AArch64 KPM kallsyms trampolines */", ".section .text", ".align 2", ""]
    for idx, sym in enumerate(undefs):
        slot = f"__susfs_sym_slot_{idx}"
        asm_lines.extend([
            f".globl {sym}",
            f".hidden {sym}",
            f".type {sym}, %function",
            f"{sym}:",
            f"    adrp x16, {slot}",
            f"    ldr  x16, [x16, :lo12:{slot}]",
            f"    br   x16",
            f".size {sym}, . - {sym}",
            "",
        ])
    with open(out_asm, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(asm_lines))

    c_lines = [
        "/* Auto-generated KPM kallsyms resolver table */",
        "extern unsigned long (*kallsyms_lookup_name)(const char *name);",
        "",
    ]
    for idx, _ in enumerate(undefs):
        c_lines.append(f'unsigned long __susfs_sym_slot_{idx} __attribute__((visibility("hidden"))) = 0;')
    c_lines.extend([
        "",
        "struct __susfs_sym_entry { const char *name; unsigned long *slot; };",
        "static const struct __susfs_sym_entry __susfs_sym_entries[] = {",
    ])
    for idx, sym in enumerate(undefs):
        c_lines.append(f'    {{ "{sym}", &__susfs_sym_slot_{idx} }},')
    c_lines.extend([
        "};",
        "",
        "int __susfs_resolve_all_symbols(void)",
        "{",
        "    unsigned int i;",
        "    unsigned int n = (unsigned int)(sizeof(__susfs_sym_entries) / sizeof(__susfs_sym_entries[0]));",
        "    for (i = 0; i < n; i++) {",
        "        unsigned long addr = kallsyms_lookup_name(__susfs_sym_entries[i].name);",
        "        if (!addr)",
        "            return -2;",
        "        *__susfs_sym_entries[i].slot = addr;",
        "    }",
        "    return 0;",
        "}",
        "",
    ])
    with open(out_c, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(c_lines))
    print(f"[OK] Generated {len(undefs)} kernel trampolines")


def audit_kpm(path):
    print(f"\n=== AUDITING {path} ===")
    data = open(path, "rb").read()
    print(f"Size: {len(data)} bytes")
    assert data[:4] == b"\x7fELF", "Not ELF"
    assert data[4] == 2 and data[5] == 1, "Must be ELF64 LE"
    e_type, e_machine = struct.unpack_from("<HH", data, 16)
    assert e_type == 1, f"Must be ET_REL (1), got {e_type}"
    assert e_machine == 183, f"Must be EM_AARCH64 (183), got {e_machine}"

    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    shdrs = [struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    shstr = data[shdrs[e_shstrndx][4]:shdrs[e_shstrndx][4] + shdrs[e_shstrndx][5]]

    def sname(sh):
        return shstr[sh[0]:shstr.index(b"\x00", sh[0])].decode("utf-8", errors="replace")

    sections = {}
    symtab_sh = None
    for idx, sh in enumerate(shdrs):
        nm = sname(sh)
        sections[nm] = (idx, sh)
        if sh[1] == 2:
            symtab_sh = sh

    for req in (".kpm.info", ".kpm.init", ".kpm.exit", ".kpm.ctl0"):
        assert req in sections, f"Missing {req}"
        _, sh = sections[req]
        assert sh[2] & 0x2, f"{req} missing SHF_ALLOC"
        print(f"  [OK] Section {req:12s}: size={sh[5]} flags=0x{sh[2]:x}")

    _, info_sh = sections[".kpm.info"]
    info_raw = data[info_sh[4]:info_sh[4] + info_sh[5]]
    for entry in [s.decode("utf-8", errors="replace") for s in info_raw.split(b"\x00") if s]:
        print(f"    {entry}")

    strtab = data[shdrs[symtab_sh[6]][4]:shdrs[symtab_sh[6]][4] + shdrs[symtab_sh[6]][5]]
    undefs, commons, syms = [], [], []
    for i in range(0, symtab_sh[5], symtab_sh[9]):
        st_name, st_info, st_other, st_shndx, st_val, st_size = struct.unpack_from("<IBBHQQ", data, symtab_sh[4] + i)
        nm = strtab[st_name:strtab.index(b"\x00", st_name)].decode("utf-8", errors="replace") if st_name else ""
        syms.append((nm, st_info, st_shndx, st_val, st_size))
        if st_shndx == 0 and st_name != 0:
            undefs.append(nm)
        elif st_shndx == 0xFFF2:
            commons.append(nm)

    print(f"  SHN_UNDEF ({len(undefs)}): {undefs}")
    print(f"  SHN_COMMON ({len(commons)}): {commons}")
    bad_undef = set(undefs) - KP_EXPORTED
    assert not bad_undef, f"Unexpected UNDEF symbols: {bad_undef}"
    assert not commons, f"Unexpected COMMON symbols: {commons}"

    reloc_counts = {}
    bad_relocs = []
    for sh in shdrs:
        if sh[1] == 4:
            target_sh = shdrs[sh[7]]
            if not (target_sh[2] & 0x2):
                continue
            for r_off in range(0, sh[5], sh[9]):
                r_offset, r_info, _r_addend = struct.unpack_from("<QQq", data, sh[4] + r_off)
                r_type = r_info & 0xFFFFFFFF
                r_sym = r_info >> 32
                reloc_counts[r_type] = reloc_counts.get(r_type, 0) + 1
                if r_type not in KP_SUPPORTED_RELOCS:
                    bad_relocs.append((sname(target_sh), r_offset, r_type, syms[r_sym][0]))
    assert not bad_relocs, f"Unsupported relocations: {bad_relocs[:10]}"
    for nm_sec, (_idx, sh) in sections.items():
        if nm_sec.startswith(".rodata.cst"):
            raise AssertionError(f"Disallowed constant-pool merge section (unsafe KPM relocs): {nm_sec}")
        if nm_sec == ".text":
            code = data[sh[4]:sh[4] + sh[5]]
            for off in range(0, len(code), 4):
                ins = struct.unpack_from("<I", code, off)[0]
                if ((ins & 0x3e000000) == 0x3c000000 or
                        (ins & 0x3c000000) == 0x2c000000 or
                        (ins & 0x1e000000) == 0x1e000000 or
                        (ins & 0x9f000000) == 0x0e000000):
                    raise AssertionError(f"Disallowed FP/SIMD instruction 0x{ins:08x} at .text+0x{off:x}")

    print(f"  Relocations verified ({sum(reloc_counts.values())} total across {len(reloc_counts)} types)")
    print("[PASS] ALL KernelPatch KPM checks passed 100%!")


def build_kpm():
    os.makedirs("build/susfs", exist_ok=True)
    os.makedirs("out", exist_ok=True)
    srcs = sorted(glob.glob("susfs_kpm/src/*.c") + glob.glob("susfs_kpm/src/features/*.c"))
    if not srcs:
        print("No KPM sources yet under susfs_kpm/src/", file=sys.stderr)
        sys.exit(1)
    objs = []
    for s in srcs:
        out_o = os.path.join("build/susfs", os.path.basename(s)[:-2] + ".o")
        run([ZIG, "cc", *KPM_CFLAGS, "-c", s, "-o", out_o])
        objs.append(out_o)

    undefs = get_undef_symbols(objs)
    tramp_s = "build/susfs/susfs_trampolines.S"
    symtab_c = "build/susfs/susfs_symtab.c"
    generate_trampolines(undefs, tramp_s, symtab_c)

    tramp_o = "build/susfs/susfs_trampolines.o"
    symtab_o = "build/susfs/susfs_symtab.o"
    run([ZIG, "cc", "-target", "aarch64-freestanding-none", "-g0", "-fno-addrsig", "-c", tramp_s, "-o", tramp_o])
    run([ZIG, "cc", "-target", "aarch64-freestanding-none", "-O2", "-g0", "-fno-addrsig",
         "-fno-pic", "-fno-PIC", "-fno-pie", "-fno-stack-protector", "-fno-common",
         "-mgeneral-regs-only", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
         "-c", symtab_c, "-o", symtab_o])

    run([ZIG, "ld.lld", "-r", "--strip-debug", "-o", "out/SuSFS.kpm", *objs, tramp_o, symtab_o])
    audit_kpm("out/SuSFS.kpm")


def build_cli():
    os.makedirs("out", exist_ok=True)
    cli_src = "susfs_kpm/userspace/susfsctl.c"
    if not os.path.exists(cli_src):
        print("No CLI source yet", file=sys.stderr)
        sys.exit(1)
    run([ZIG, "cc", *CLI_CFLAGS, cli_src, "-o", "out/susfsctl"])
    print(f"[OK] Built out/susfsctl ({os.path.getsize('out/susfsctl')} bytes)")


def build_module_zip():
    mod_dir = "realme_core/module"
    if not os.path.isdir(mod_dir):
        print("No APatch AIO module directory yet", file=sys.stderr)
        sys.exit(1)
    zip_path = "out/realme_core.zip"

    def write_zip_bytes(zf, arcname, data, executable=False):
        zi = zipfile.ZipInfo(arcname)
        zi.compress_type = zipfile.ZIP_DEFLATED
        zi.create_system = 3
        mode = 0o755 if executable else 0o644
        zi.external_attr = (0o100000 | mode) << 16
        zf.writestr(zi, data)

    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for root, _dirs, files in os.walk(mod_dir):
            for fn in sorted(files):
                full = os.path.join(root, fn)
                rel = os.path.relpath(full, mod_dir).replace("\\", "/")
                raw = open(full, "rb").read()
                if rel.endswith((".sh", ".prop", ".conf", ".xml")):
                    raw = raw.replace(b"\r\n", b"\n")
                is_exec = rel.startswith("bin/") or rel.endswith(".sh")
                write_zip_bytes(zf, rel, raw, executable=is_exec)
        if os.path.exists("out/susfsctl"):
            write_zip_bytes(zf, "bin/susfsctl", open("out/susfsctl", "rb").read(), executable=True)
        if os.path.exists("out/SuSFS.kpm"):
            write_zip_bytes(zf, "kpm/SuSFS.kpm", open("out/SuSFS.kpm", "rb").read(), executable=False)
    print(f"[OK] Built {zip_path} ({os.path.getsize(zip_path)} bytes)")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--check-offsets", action="store_true")
    p.add_argument("--kpm-only", action="store_true")
    p.add_argument("--cli-only", action="store_true")
    p.add_argument("--zip-only", action="store_true")
    args = p.parse_args()

    extract_offsets()
    if args.check_offsets:
        return
    if args.cli_only:
        build_cli()
        return
    if args.zip_only:
        build_module_zip()
        return
    build_kpm()
    if not args.kpm_only:
        if os.path.exists("susfs_kpm/userspace/susfsctl.c"):
            build_cli()
        if os.path.isdir("realme_core/module"):
            build_module_zip()


if __name__ == "__main__":
    main()
