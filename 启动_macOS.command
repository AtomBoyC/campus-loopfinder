#!/bin/bash
# 双击启动 LoopFinder 校园网环路定位仪 (macOS 源码启动器)
cd "$(dirname "$0")"

PY="python3"
if [ -x ".venv/bin/python3" ]; then
  PY=".venv/bin/python3"
elif [ -x "/Library/Developer/CommandLineTools/usr/bin/python3" ]; then
  PY="/Library/Developer/CommandLineTools/usr/bin/python3"
fi

echo "============================================================"
echo "  LoopFinder 校园网环路定位仪 (macOS 源码启动器)"
echo "============================================================"

if ! "$PY" -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)" >/dev/null 2>&1; then
  echo "[提示] 当前 Mac 尚未安装 Python 3.9+（或苹果命令行开发者工具）。"
  echo "  推荐：直接前往 GitHub Releases 下载免装 Python 的 LoopFinder-macOS-*.dmg 拖入应用程序即可！"
  echo "  或者在弹窗中点击「安装」命令行开发者工具后再重新双击本脚本。"
  xcode-select --install >/dev/null 2>&1 || true
  read -r -p "按回车键关闭窗口..." _
  exit 1
fi

# 检查当前用户是否有 /dev/bpf0 读写权限
if [ -r /dev/bpf0 ] && [ -w /dev/bpf0 ]; then
  echo "[OK] 已检测到 /dev/bpf 抓包权限，直接启动..."
  "$PY" app.py
else
  echo "[提示] 直接启动后可在界面顶部点击「🔐 一键开启本机抓包权限」，也可在此提权启动："
  read -r -p "是否在此使用 sudo 提权启动？[y/N]: " ans
  if [[ "$ans" =~ ^[Yy]$ ]]; then
    sudo "$PY" app.py
  else
    "$PY" app.py
  fi
fi
