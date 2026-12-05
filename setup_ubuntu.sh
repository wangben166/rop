#!/usr/bin/env bash
# 实验 2A 一键环境配置（在 Ubuntu/Debian 的终端中执行，不要用 root 直接跑）
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
echo "[*] 工程目录: $ROOT"

echo "[+] 更新软件源并安装 32/64 位编译调试工具链"
sudo apt update
sudo apt install -y \
  build-essential gcc g++ gdb binutils \
  gcc-multilib g++-multilib libc6-dev-i386 \
  python3 python3-pip python3-dev \
  git curl wget socat file checksec

echo "[+] 给题目二进制加执行权限"
find "$ROOT/bin" -maxdepth 1 -type f -exec chmod +x {} + 2>/dev/null || true
find "$ROOT/medium" -type f -name 'level5' -exec chmod +x {} + 2>/dev/null || true

echo "[+] 编译 64 位 ret2shellcode（mprotect 版，可在现代 Ubuntu 运行）"
gcc -no-pie -fno-stack-protector -O0 -Wno-implicit-function-declaration \
  -o "$ROOT/bin/ret2shellcode_new" "$ROOT/src/ret2shellcode_new.c" \
  || { echo "[!] ret2shellcode_new 编译失败"; exit 1; }

echo "[+] 可选：从源码重新编译 32 位题目（用于对比偏移）"
for c in ret2text ret2shellcode_old ret2syscall ret2libc1 ret2libc2 ret2libc3; do
  if [ -f "$ROOT/src/$c.c" ]; then
    gcc -m32 -no-pie -fno-stack-protector -O0 -o "$ROOT/bin/${c}_src" "$ROOT/src/$c.c" \
      && echo "    compiled $c"
  fi
done

echo "[+] 安装 Python 利用库（pwntools 必需；checksec.py/ropper 可选，失败不影响实验）"
PIP_FLAGS="--user"
if python3 -m pip install --help 2>/dev/null | grep -q -- '--break-system-packages'; then
  PIP_FLAGS="--user --break-system-packages"
fi
python3 -m pip install --upgrade $PIP_FLAGS pwntools \
  || { echo "[!] pwntools 安装失败，请检查网络"; exit 1; }
python3 -m pip install $PIP_FLAGS checksec.py ropper || echo "    (可选库未装上，忽略)"

echo "[+] 验证"
"$ROOT/verify.sh" || true

echo
echo "[+] 完成。运行全部利用脚本："
echo "    cd '$ROOT' && bash run_all.sh"
echo
echo "提示：老版 32 位 ret2shellcode 需要旧内核；本工程默认使用 64 位 mprotect 版本。"
