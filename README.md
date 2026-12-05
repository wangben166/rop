本文件夹包含已成功运行的 6 道题（ret2text、ret2shellcode、ret2syscall、ret2libc1、ret2libc2、level5）。
在 WSL Ubuntu 中按下面步骤可完整复现。
一、进入目录
打开 Ubuntu（PowerShell 里输 wsl），执行：
cd "/mnt/c/Users/LENOVO/Desktop/王贲_202628013329009_ex2A_src"
二、一次性环境准备（首次执行即可）
# 1. 安装依赖（需 sudo 密码，中途无字符显示属正常，输完回车）
bash setup_ubuntu.sh

# 2. 重新编译 ret2shellcode 题目（关键！64 位 mprotect 版，必须在 Linux 里现编译，不能直接用 Windows 复制来的）
gcc -no-pie -fno-stack-protector -O0 -Wno-implicit-function-declaration \
    -o bin/ret2shellcode_new src/ret2shellcode_new.c

# 3. 加执行权限
chmod +x bin/* medium/ret2csu/level5
说明：setup_ubuntu.sh 会装 pwntools 等依赖。若它因 pip 网络问题中断，不影响做题——
只要 python3 -c "import pwn" 不报错即可。第 2 步的 gcc 编译必须成功，否则第 2 题会报找不到文件。
自检（可选）：
python3 -c "import pwn; print('pwntools OK')"
ls -l bin/ret2shellcode_new
三、逐题运行
每题流程都一样：运行脚本 → 拿到 shell 后输 id / whoami → 截图 → 输 exit 收尾。
（看到 Got EOF while reading in interactive 是你主动 exit 后的正常收尾，不是报错。）
# 第 1 题 ret2text
cd exp
python3 exp_ret2text.py

# 第 2 题 ret2shellcode（64 位 mprotect 版）
python3 exp_ret2shellcode.py

# 第 3 题 ret2syscall（rop 二进制）
python3 exp_ret2syscall.py

# 第 4 题 ret2libc1
python3 exp_ret2libc1.py

# 第 5 题 ret2libc2
python3 exp_ret2libc2.py

# 第 6 题 level5（ret2csu，中级必做）
cd ../medium/ret2csu
python3 exp_level5.py
四、成功标志
每题脚本运行后光标会停住进入交互模式，此时输入：
id
whoami
看到 uid=1000(lenovo) ... 和 lenovo 即为成功，这就是要截图/录屏的证据。
然后输 exit 回到命令行，再跑下一题。
五、目录结构说明

├── exp/                    # 6 道利用脚本 + 公共工具 common.py
│   ├── common.py
│   ├── exp_ret2text.py
│   ├── exp_ret2shellcode.py
│   ├── exp_ret2syscall.py
│   ├── exp_ret2libc1.py
│   └── exp_ret2libc2.py
├── bin/                    # 题目二进制（ret2shellcode_new 需按上面第 2 步重编译）
├── medium/ret2csu/         # 第 7 题 level5
│   ├── exp_level5.py
│   └── level5
├── src/                    # 7 个 C 源码（提交要求）
│   ├── ret2text.c
│   ├── ret2shellcode_new.c
│   ├── ret2syscall.c
│   ├── ret2libc1.c
│   ├── ret2libc2.c
│   └── level5.c
├── setup_ubuntu.sh         # 环境安装脚本
└── 复现步骤.md             # 本文件
