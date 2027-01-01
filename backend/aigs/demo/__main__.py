"""python -m aigs.demo            启动演示环境和控制台
python -m aigs.demo --scenarios  跑一遍验收场景后退出"""
import argparse
import asyncio
import shutil
import sys
import time
from pathlib import Path

from .scenarios import ALL
from .seed import seed
from .stack import Stack

PORTS = {"control": 8080, "ai": 8081, "mcp": 8082, "detection": 8083, "idp": 8090, "llm": 8091, "vault": 8092, "im": 8093}


def main() -> int:
    p = argparse.ArgumentParser(prog="python -m aigs.demo")
    p.add_argument("--scenarios", action="store_true", help="跑验收场景后退出")
    p.add_argument("--traffic", action="store_true", help="启动后先跑一遍场景，让控制台里有数据")
    p.add_argument("--data", default="./data/demo")
    a = p.parse_args()
    data = Path(a.data)
    if data.exists() and any(data.iterdir()):
        if not (data / "control.db").exists():
            p.error(f"{data} 不是演示数据目录，不会清空它")
        shutil.rmtree(data)
    console = Path(__file__).resolve().parents[3] / "console" / "dist"
    st = Stack(a.data, None if a.scenarios else PORTS, str(console) if console.exists() else "")
    keys = seed(st)
    failed = 0
    if a.scenarios or a.traffic:
        for name, fn in ALL.items():
            checks = asyncio.run(fn(st, keys))
            print(f"\n{name}")
            for label, ok, seen in checks.items:
                failed += not ok
                print(f"  {'通过' if ok else '失败'}  {label}" + (f"  |  {seen}" if seen and not ok else ""))
    if a.scenarios:
        st.stop()
        print(f"\n{'全部通过' if not failed else f'{failed} 项未通过'}")
        return 1 if failed else 0
    print(f"\n控制台：{st.url('control')}" + ("" if console.exists() else "（还没有构建，先在 console/ 执行 npm ci && npm run build）"))
    print(f"AI 网关：{st.url('ai')}/v1    MCP 网关：{st.url('mcp')}/mcp/<服务编号>")
    print(f"演示用 IM 和邮箱：{st.url('im')}")
    print("演示应用 key（重启后失效）：" + "  ".join(f"{k}={v}" for k, v in keys.items()))
    print("按 Ctrl+C 停止")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        st.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
