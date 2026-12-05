"""实验 2A 公共工具：路径、偏移、gadget 查找。"""
from pathlib import Path

from pwn import ELF, context, p32, p64  # noqa: F401

ROOT = Path(__file__).resolve().parent.parent
BIN = ROOT / "bin"
MEDIUM = ROOT / "medium" / "ret2csu"

OFFSET_32 = 112   # 100 字节 buf + 4 saved ebp + 8 对齐/填充（课程 PDF: ebp-s = 0x6c）
OFFSET_64 = 120   # 104 字节 buf + 8 saved rbp + 8 对齐


def load(name):
    """返回一个 pwntools ELF 对象与其绝对路径。"""
    path = BIN / name
    if not path.exists():
        raise FileNotFoundError(f"找不到题目 {path}，请先运行 setup_ubuntu.sh")
    return ELF(str(path)), str(path)


def find_gadget(elf, opcode_hex, max_hits=20):
    """在可执行段里搜索原始字节序列，返回虚拟地址列表。

    有些题目（如 ret2syscall）的 section header 被破坏，
    因此这里直接扫描 PT_LOAD 可执行段，而不是依赖 .text。
    """
    import struct

    d = Path(elf.path).read_bytes()
    needle = bytes.fromhex(opcode_hex)
    hits = []
    for seg in elf.segments:
        if seg.header.p_type != "PT_LOAD" or not (seg.header.p_flags & 1):
            continue
        start = seg.header.p_offset
        blob = d[start:start + seg.header.p_filesz]
        pos = 0
        while True:
            i = blob.find(needle, pos)
            if i < 0:
                break
            hits.append(seg.header.p_vaddr + i)
            pos = i + 1
            if len(hits) >= max_hits:
                return hits
    return hits


def checksec_hint(elf):
    """输出简化的保护检查，供报告引用。

    对节区表损坏/缺失的 ELF（如 ret2syscall 的 rop），逐项容错，
    避免某个属性读取失败导致整个利用脚本崩溃。
    """
    def safe(label, fn, fallback="?"):
        try:
            return f"{label}: {fn()}"
        except Exception:
            return f"{label}: {fallback}"

    out = []
    out.append(safe("Arch", lambda: "i386" if elf.bits == 32 else "amd64"))
    out.append(safe("RELRO", lambda: "Full" if elf.relro == "full" else "Partial"))
    out.append(safe("Stack Canary", lambda: "Yes" if elf.canary else "No"))
    out.append(safe("NX", lambda: "Enabled" if elf.nx else "Disabled"))
    out.append(safe("PIE", lambda: "Yes" if elf.pie else "No"))
    return "\n".join(out)
