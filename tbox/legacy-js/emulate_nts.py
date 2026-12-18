#!/usr/bin/env python
"""Run T-Box libnts_crypt.so ARM32 functions under Unicorn.

Used to recover the T-Box rootkey -> AES key derivation without a real T-Box.
Requires: unicorn (set UNICORN_PY_PATH to its parent site-packages if not already importable).

Usage:
  python emulate_nts.py get_realkey
  python emulate_nts.py decrypt <rootkey_hex_64>
  python emulate_nts.py encrypt <plainhex> [keyhex]
"""
import os, struct, sys, ctypes

HERE = os.path.dirname(os.path.abspath(__file__))
if os.environ.get("UNICORN_PY_PATH"):
    sys.path.insert(0, os.environ["UNICORN_PY_PATH"])
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_PROT_ALL, UC_HOOK_CODE
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_CPSR,
    UC_ARM_REG_C1_C0_2, UC_ARM_REG_FPEXC,
    UC_CPU_ARM_CORTEX_A15,
)

ELF_PATH = os.environ.get("NTS_CRYPT_SO", os.path.join(HERE, "libnts_crypt.so"))
BASE = 0x10000000
STACK = 0x70000000
STACK_SIZE = 0x100000
STUB = 0x20000000
SCRATCH = 0x30000000
SENTINEL = 0x40000000


def u32(b, off):
    return struct.unpack_from("<I", b, off)[0]


def s32(b, off):
    return struct.unpack_from("<i", b, off)[0]


class Emu:
    def __init__(self, path=ELF_PATH):
        self.path = path
        self.data = open(path, "rb").read()
        self.uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        try:
            self.uc.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A15)
        except Exception as ex:
            print("cpu model:", ex)
        self.stubs = {}
        self._load()
        self._map_aux()
        self._relocate()
        # enable CP10/CP11 (NEON/VFP) and FPEXC.EN
        try:
            self.uc.reg_write(UC_ARM_REG_C1_C0_2, 0x00F00000)
            self.uc.reg_write(UC_ARM_REG_FPEXC, 0x40000000)
        except Exception as ex:
            print("fpu setup:", ex)
        self.uc.hook_add(UC_HOOK_CODE, self._hook_stub, begin=STUB, end=STUB + 0x1000)

    def _load(self):
        b = self.data
        self.e_phoff = u32(b, 0x1C)
        self.e_phentsize = struct.unpack_from("<H", b, 0x2A)[0]
        self.e_phnum = struct.unpack_from("<H", b, 0x2C)[0]
        self.e_shoff = u32(b, 0x20)
        self.e_shentsize = struct.unpack_from("<H", b, 0x2E)[0]
        self.e_shnum = struct.unpack_from("<H", b, 0x30)[0]
        self.e_shstrndx = struct.unpack_from("<H", b, 0x32)[0]
        self.sections = {}
        shstr = b""
        for i in range(self.e_shnum):
            off = self.e_shoff + i * self.e_shentsize
            sh = struct.unpack_from("<IIIIIIIIII", b, off)
            self.sections[i] = {
                "name_off": sh[0], "type": sh[1], "flags": sh[2], "addr": sh[3],
                "offset": sh[4], "size": sh[5], "link": sh[6], "info": sh[7],
                "align": sh[8], "entsize": sh[9],
            }
        shstr = b[
            self.sections[self.e_shstrndx]["offset"]:
            self.sections[self.e_shstrndx]["offset"] + self.sections[self.e_shstrndx]["size"]
        ]
        for i, sh in self.sections.items():
            end = shstr.find(b"\x00", sh["name_off"])
            sh["name"] = shstr[sh["name_off"]:end].decode("ascii", "replace")
        # map PT_LOAD segments
        for i in range(self.e_phnum):
            off = self.e_phoff + i * self.e_phentsize
            p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = struct.unpack_from("<IIIIIIII", b, off)
            if p_type != 1:  # PT_LOAD
                continue
            start = BASE + p_vaddr
            page_start = start & ~0xFFF
            page_end = (start + p_memsz + 0xFFF) & ~0xFFF
            try:
                self.uc.mem_map(page_start, page_end - page_start, UC_PROT_ALL)
            except Exception:
                pass
            self.uc.mem_write(start, b[p_offset:p_offset + p_filesz])
            if p_memsz > p_filesz:
                self.uc.mem_write(start + p_filesz, b"\x00" * (p_memsz - p_filesz))

    def _dynsym(self):
        sec = self.sections[self.sections_by_name[".dynsym"]]
        strsec = self.sections[sec["link"]]
        strtab = self.data[strsec["offset"]:strsec["offset"] + strsec["size"]]
        syms = []
        for i in range(sec["size"] // 16):
            off = sec["offset"] + i * 16
            st_name, st_value, st_size, st_info, st_other, st_shndx = struct.unpack_from("<IIIBBH", self.data, off)
            end = strtab.find(b"\x00", st_name)
            name = strtab[st_name:end].decode("ascii", "replace") if st_name else ""
            syms.append({"name": name, "value": st_value, "size": st_size})
        return syms

    def _relocate(self):
        self.sections_by_name = {sh["name"]: i for i, sh in self.sections.items()}
        syms = self._dynsym()
        b = self.data
        for relname in (".rel.dyn", ".rel.plt"):
            if relname not in self.sections_by_name:
                continue
            sec = self.sections[self.sections_by_name[relname]]
            for i in range(sec["size"] // 8):
                off = sec["offset"] + i * 8
                r_offset, r_info = struct.unpack_from("<II", b, off)
                r_type = r_info & 0xFF
                symidx = r_info >> 8
                target = BASE + r_offset
                if r_type == 23:  # R_ARM_RELATIVE
                    addend = u32(self.uc.mem_read(target, 4), 0)
                    self.uc.mem_write(target, struct.pack("<I", (BASE + addend) & 0xFFFFFFFF))
                elif r_type in (21, 22):  # GLOB_DAT / JUMP_SLOT
                    sym = syms[symidx]
                    if sym["value"]:
                        val = BASE + sym["value"]
                    else:
                        name = sym["name"]
                        stub = self._stub_addr(name)
                        val = stub
                    self.uc.mem_write(target, struct.pack("<I", val & 0xFFFFFFFF))
                else:
                    print("unhandled reloc", r_type, hex(r_offset), syms[symidx]["name"] if symidx < len(syms) else "?")

    def _map_aux(self):
        self.uc.mem_map(STACK, STACK_SIZE, UC_PROT_ALL)
        self.uc.mem_map(STUB, 0x1000, UC_PROT_ALL)
        self.uc.mem_map(SCRATCH, 0x10000, UC_PROT_ALL)
        self.uc.mem_write(STUB, b"\x00" * 0x1000)
        self.uc.mem_map(SENTINEL, 0x1000, UC_PROT_ALL)
        self.uc.mem_write(SENTINEL, b"\xfe\xff\xff\xea")  # b .

    def _stub_addr(self, name):
        if name not in self.stubs:
            idx = len(self.stubs)
            addr = STUB + 0x100 + idx * 0x10
            self.stubs[name] = addr
            # bx lr
            self.uc.mem_write(addr, b"\x1e\xff\x2f\xe1")
        return self.stubs[name]

    def _cstr(self, addr, maxlen=4096):
        out = bytearray()
        for i in range(maxlen):
            c = self.uc.mem_read(addr + i, 1)[0]
            if c == 0:
                break
            out.append(c)
        return bytes(out)

    def _hook_stub(self, uc, address, size, user_data):
        name = next((k for k, v in self.stubs.items() if v == address), None)
        r0 = uc.reg_read(UC_ARM_REG_R0)
        r1 = uc.reg_read(UC_ARM_REG_R1)
        r2 = uc.reg_read(UC_ARM_REG_R2)
        lr = uc.reg_read(UC_ARM_REG_LR)
        if name == "strlen":
            uc.reg_write(UC_ARM_REG_R0, len(self._cstr(r0)))
        elif name == "memset":
            uc.mem_write(r0, bytes([r1 & 0xFF]) * r2)
            uc.reg_write(UC_ARM_REG_R0, r0)
        elif name == "memcpy":
            uc.mem_write(r0, bytes(uc.mem_read(r1, r2)))
            uc.reg_write(UC_ARM_REG_R0, r0)
        elif name == "strcpy":
            s = self._cstr(r1) + b"\x00"
            uc.mem_write(r0, s)
            uc.reg_write(UC_ARM_REG_R0, r0)
        else:
            # no-op / log
            if name not in ("__gmon_start__", "__cxa_finalize", "__cxa_finalize", "_ITM_registerTMCloneTable", "_ITM_deregisterTMCloneTable", "_Jv_RegisterClasses"):
                print(f"stub {name}: r0={r0:#x} r1={r1:#x} r2={r2:#x}")
            uc.reg_write(UC_ARM_REG_R0, 0)
        uc.reg_write(UC_ARM_REG_PC, lr)

    def call(self, addr, args=(), timeout=5_000_000):
        uc = self.uc
        sp = STACK + STACK_SIZE - 0x100
        # 8-byte align
        sp &= ~7
        uc.reg_write(UC_ARM_REG_SP, sp)
        for i, a in enumerate(args):
            uc.reg_write([UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3][i], a)
        uc.reg_write(UC_ARM_REG_LR, SENTINEL)
        try:
            uc.emu_start((BASE + addr) | 0, SENTINEL, timeout=timeout)
        except Exception as e:
            print("emu exception:", e)
        return uc.reg_read(UC_ARM_REG_R0)


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "get_realkey"
    e = Emu()
    if cmd == "get_realkey":
        out = SCRATCH + 0x100
        e.uc.mem_write(out, b"\x00" * 32)
        r = e.call(0x1488, [out])
        print("ret", r, "out", e.uc.mem_read(out, 32).hex())
    elif cmd == "decrypt":
        root = bytes.fromhex(sys.argv[2])
        inp = SCRATCH + 0x100
        out = SCRATCH + 0x200
        e.uc.mem_write(inp, root)
        e.uc.mem_write(out, b"\x00" * 64)
        r = e.call(0x2FBC, [inp, len(root), out])
        print("ret", r, "aeskey", e.uc.mem_read(out, 32).hex())
    elif cmd == "encrypt":
        data = bytes.fromhex(sys.argv[2])
        inp = SCRATCH + 0x100
        out = SCRATCH + 0x200
        e.uc.mem_write(inp, data)
        e.uc.mem_write(out, b"\x00" * 128)
        if len(sys.argv) > 3:
            key = bytes.fromhex(sys.argv[3])
            kp = SCRATCH + 0x300
            e.uc.mem_write(kp, key)
            r = e.call(0x2C84, [1, inp, len(data), kp, 0x10, out])
        else:
            r = e.call(0x2DF4, [inp, len(data), out])
        print("ret", r, "out", e.uc.mem_read(out, 64).hex())
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
