import struct
import sys
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

path = sys.argv[1] if len(sys.argv) > 1 else 'out/nomount.kpm'
data = open(path, 'rb').read()
e_shoff = struct.unpack_from('<Q', data, 40)[0]
e_shentsize, e_shnum, e_shstrndx = struct.unpack_from('<HHH', data, 58)
shdrs = [struct.unpack_from('<IIQQQQIIQQ', data, e_shoff + i * e_shentsize) for i in range(e_shnum)]
shstr = data[shdrs[e_shstrndx][4]:shdrs[e_shstrndx][4] + shdrs[e_shstrndx][5]]

def sname(sh):
    return shstr[sh[0]:shstr.index(b'\x00', sh[0])].decode('utf-8', errors='replace')

print(f'=== FILE: {path} ({len(data)} bytes) ===')
print('=== SECTIONS ===')
for i, sh in enumerate(shdrs):
    print(f'  [{i:2d}] {sname(sh):28s} type={sh[1]:2d} flags=0x{sh[2]:x} size={sh[5]:7d} align={sh[8]}')

symtab_sh = [sh for sh in shdrs if sh[1] == 2][0]
strtab = data[shdrs[symtab_sh[6]][4]:shdrs[symtab_sh[6]][4] + shdrs[symtab_sh[6]][5]]
syms = []
for i in range(0, symtab_sh[5], symtab_sh[9]):
    st_name, st_info, st_other, st_shndx, st_val, st_size = struct.unpack_from('<IBBHQQ', data, symtab_sh[4] + i)
    nm = strtab[st_name:strtab.index(b'\x00', st_name)].decode('utf-8', errors='replace') if st_name else ''
    syms.append((nm, st_info, st_shndx, st_val, st_size))

print('\n=== KPM ENTRY & UNDEF RELOCS ===')
for i, sh in enumerate(shdrs):
    if sh[1] == 4:
        tname = sname(shdrs[sh[7]])
        for r_off in range(0, sh[5], sh[9]):
            ro, ri, ra = struct.unpack_from('<QQq', data, sh[4] + r_off)
            rt, rs = ri & 0xffffffff, ri >> 32
            sym = syms[rs]
            if tname.startswith('.kpm.') or sym[2] == 0:
                sec_nm = sname(shdrs[sym[2]]) if sym[2] < len(shdrs) else str(sym[2])
                print(f'  {tname}+0x{ro:x}: type={rt} -> sym="{sym[0]}" (sec={sec_nm}, val=0x{sym[3]:x}) + addend=0x{ra:x}')

print('\n=== DISASM VERIFICATION ===')
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
for target in ('nomount_kpm_init', '__kmalloc', 'nm_file_open', 'nm_hijacked_iterate_dir', 'nm_hijack_sb'):
    for nm, st_info, st_shndx, st_val, st_size in syms:
        if nm == target and st_shndx != 0:
            sec = shdrs[st_shndx]
            code = data[sec[4] + st_val:sec[4] + st_val + min(st_size, 112)]
            print(f'--- {nm} (size={st_size}) ---')
            for insn in md.disasm(code, st_val):
                print(f'  0x{insn.address:04x}: {insn.mnemonic:8s} {insn.op_str}')
            break
