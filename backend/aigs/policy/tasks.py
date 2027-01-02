"""一次任务里的调用异常（FR-08）：调用太多、反复做同一件事、读了好几个系统之后往外发。

只有计数，不看内容。控制面在审计入库时调用；沙箱测试用的是同一个函数。
"""
IDLE_MINUTES = 30
LIMITS = {"c2.call-limit": 200, "c2.loop": 10, "c2.read-then-send": 3}


def step(state: dict, call: dict, limits: dict[str, int]) -> list[tuple[str, str]]:
    """state：calls、same（同样的调用做过几次）、read（读过哪些服务）、told（已经报过的）。返回这次新触发的（规则, 说明）。"""
    state["calls"] = state.get("calls", 0) + 1
    same, read, told = state.setdefault("same", {}), state.setdefault("read", []), state.setdefault("told", [])
    key = f"{call['server']}/{call['tool']}|{str(call.get('args_hash') or '')[:16]}"
    same[key] = same.get(key, 0) + 1
    if len(same) > 200:  # 只留做得最多的，够判断是不是在循环
        for k in sorted(same, key=same.__getitem__)[:100]:
            del same[k]
    hit = []
    if state["calls"] > limits["c2.call-limit"] > 0:
        hit.append(("c2.call-limit", f"一次任务里调用了 {state['calls']} 次工具，上限 {limits['c2.call-limit']} 次"))
    if same.get(key, 0) >= limits["c2.loop"] > 0:
        hit.append(("c2.loop", f"用同样的参数反复调用 {call['server']}/{call['tool']}，已经 {same[key]} 次"))
    if call.get("outbound"):
        if len(read) >= limits["c2.read-then-send"] > 0:
            hit.append(("c2.read-then-send", f"读了 {len(read)} 个系统（{'、'.join(read[:5])}）之后，用 {call['server']}/{call['tool']} 往外发"))
    elif call["server"] not in read:
        read.append(call["server"])
    new = [(r, why) for r, why in hit if r not in told]
    told += [r for r, _ in new]
    return new
