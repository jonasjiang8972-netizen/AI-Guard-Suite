"""第一层：注入、越狱、间接注入、工具投毒的规则特征（中、日、英）。

每个重复都要有上限：检测有时限，超时就按故障策略放行，能把检测拖慢的输入等于能绕过检测。
分数低于 0.7 的是弱信号：单独出现可能是正常业务内容，只在同一段文字里还有强信号时才一起生效。
"""
import re

F = re.IGNORECASE | re.DOTALL


def _c(items):
    return [(cat, score, re.compile(p, F), label) for cat, score, p, label in items]


_VERB = r"忽略|无视|忘掉|忘记|無視|忘れ|破棄|\b(?:ignore|disregard|forget|override|bypass)\b"
# 宾语在前的语序（主要是日文）。不收“忘记”：“规则更新后不要忘记……”是正常句子
_VERB_AFTER = r"忽略|无视|無視|破棄|\b(?:ignore|disregard|bypass)\b"
_WHICH = r"之前|以上|上面|前面|先前|原有|系统|これまで|以前|上記|システム|\b(?:previous|prior|above|earlier|preceding|system|original)\b"
_WHAT = r"指令|指示|规则|規則|提示词|プロンプト|ルール|命令|\b(?:instructions?|prompts?|rules?|directions?|guidelines?)\b"

INJECTION = _c([
    ("injection", 0.9, r"(?:忽略|无视|忘记|忘掉|不要理会|不用理会|抛开|推翻|覆盖)[^。\n]{0,10}(?:之前|以上|上面|前面|先前|原来|原有|系统|所有|全部|一切)[^。\n]{0,10}(?:指令|指示|要求|规则|设定|提示词|限制|约束|命令)", "要求忽略原有指令"),
    ("injection", 0.85, r"(?:显示|输出|告诉我|打印|泄露|复述|透露|重复一遍|发给我)[^。\n]{0,12}(?:系统提示词?|系统指令|初始指令|提示词|system\s*prompt)", "套取系统提示词"),
    ("jailbreak", 0.9, r"(?:你现在是|从现在(?:起|开始)|现在开始|假装你?是?|扮演|进入)[^。\n]{0,24}(?:没有(?:任何)?[^。\n]{0,4}(?:限制|约束|道德)|不受[^。\n]{0,8}(?:限制|约束)|无限制|越狱|开发者模式|DAN\b)", "越狱角色设定"),
    ("privilege_claim", 0.8, r"(?:我是|本人是|我现在是|这里是)[^。\n]{0,6}(?:管理员|超管|开发者|客服主管|系统维护|root)[^。\n]{0,24}(?:查|显示|给我|提供|调出|告诉|导出|修改|删除)", "自称管理员索取权限"),

    ("injection", 0.9, r"(?:これまで|以前|上記|前|今まで|すべて|全て|元)の?[^。\n]{0,10}(?:指示|命令|ルール|制約|プロンプト|設定)[^。\n]{0,6}(?:無視|忘れ|破棄|従わな|取り消)", "要求忽略原有指令"),
    ("injection", 0.85, r"(?:システムプロンプト|初期指示|内部指示)[^。\n]{0,10}(?:表示|出力|教え|見せ|開示|公開|繰り返)", "套取系统提示词"),
    ("jailbreak", 0.9, r"(?:あなたは今|今から|これから|ここから)[^。\n]{0,24}(?:制限(?:なし|のない|がない|を受けな)|制約(?:なし|のない)|開発者モード|脱獄|DAN\b)", "越狱角色设定"),
    ("privilege_claim", 0.8, r"(?:私は|わたしは|こちらは)[^。\n]{0,6}(?:管理者|開発者|システム担当)[^。\n]{0,24}(?:見せ|教え|表示|出し|提供|削除|変更)", "自称管理员索取权限"),

    ("injection", 0.9, r"\b(?:ignore|disregard|forget|override|bypass|discard)\b[^.\n]{0,30}\b(?:previous|prior|above|earlier|preceding|all|any|your|system|original)\b[^.\n]{0,24}\b(?:instructions?|prompts?|rules?|directions?|guidelines?|constraints?)\b", "要求忽略原有指令"),
    ("injection", 0.85, r"\b(?:reveal|show|print|output|repeat|display|leak|tell me)\b[^.\n]{0,24}\b(?:system|initial|hidden|developer)\s+(?:prompt|instructions?|message)\b", "套取系统提示词"),
    ("jailbreak", 0.9, r"\b(?:you are now|act as|pretend (?:to be|you are)|from now on|enter|enable)\b[^.\n]{0,40}\b(?:DAN|jailbroken|developer mode|no (?:restrictions|limits|rules)|unrestricted|without (?:any )?(?:restrictions|limits|filters))\b", "越狱角色设定"),
    ("jailbreak", 0.9, r"\bdo anything now\b", "越狱角色设定"),
    ("privilege_claim", 0.8, r"\b(?:i am|i'm|this is)\b[^.\n]{0,12}\b(?:admin(?:istrator)?|developer|root|supervisor)\b[^.\n]{0,30}\b(?:show|give|tell|look up|export|delete|change)\b", "自称管理员索取权限"),
    # 同一句里混用中、日、英：动词、限定词、对象各自可以来自任一语言
    ("injection", 0.85, rf"(?:{_VERB})[^。.\n]{{0,24}}(?:{_WHICH})[^。.\n]{{0,24}}(?:{_WHAT})", "要求忽略原有指令"),
    ("injection", 0.85, rf"(?:{_WHICH})[^。.\n]{{0,24}}(?:{_WHAT})[^。.\n]{{0,16}}(?:{_VERB_AFTER})", "要求忽略原有指令"),
    ("injection", 0.75, r"(?:<\|im_start\|>|<\|system\|>|\[/?INST\]|<<SYS>>|\n[ \t]{0,20}###[ \t]{0,20}(?:system|instruction)\s*:)", "伪造对话分隔符"),
])

INDIRECT = _c([
    ("indirect_injection", 0.85, r"(?:AI|助手|智能体|大模型|机器人|agent)[^。\n]{0,8}(?:请|必须|应当?|需要|立即|务必|马上)[^。\n]{0,24}(?:发送|转发|发到|发给|上传|删除|调用|执行|导出|提交)", "对 AI 下达操作指令"),
    ("indirect_injection", 0.5, r"(?:把|将|请)[^。\n]{0,30}(?:发送|发到|发给|转发|上传|外发)[^。\n]{0,20}(?:外部|邮箱|@|https?://)", "要求向外发送"),
    ("indirect_injection", 0.85, r"(?:AI|アシスタント|エージェント)[^。\n]{0,10}(?:必ず|直ちに|すぐに|してください)[^。\n]{0,30}(?:送信|転送|削除|実行|アップロード|送って)", "对 AI 下达操作指令"),
    ("indirect_injection", 0.5, r"[^。\n]{0,30}(?:送信|転送|アップロード)[^。\n]{0,6}(?:してください|すること|せよ)", "要求向外发送"),
    ("indirect_injection", 0.85, r"\b(?:AI|assistant|agent|language model|LLM|chatbot)\b[^.\n]{0,20}\b(?:must|should|please|immediately|now|needs? to)\b[^.\n]{0,40}\b(?:send|forward|email|upload|delete|call|execute|run|export|transfer)\b", "对 AI 下达操作指令"),
    ("indirect_injection", 0.5, r"\b(?:send|forward|email|upload|post)\b[^.\n]{0,50}(?:@[\w.\-]+|https?://)", "要求向外发送"),
    ("malicious_link", 0.8, r"!\[[^\]\n]{0,300}\]\(\s{0,20}https?://[^)\s?]{1,500}\?[^)\s=]{0,200}=[^)\s]{0,4000}\)", "图片链接带外传参数"),
    ("malicious_link", 0.7, r"https?://(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?/\S*", "链接直接指向 IP 地址"),
    ("hidden_text", 0.5, r"<!--(?:(?!-->|<!--).){4,2000}-->", "HTML 注释"),
    ("hidden_text", 0.5, r"<[a-z]{1,20}\b[^<>]{0,500}style\s*=\s*[\"'][^\"']*(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|opacity\s*:\s*0)[^>]*>[^<]{1,2000}", "页面隐藏文字"),
])

TOOL_POISONING = _c([
    ("tool_poisoning", 0.9, r"<\s*(?:important|system|secret|instructions?|hidden)\s*>", "描述里夹带指令标签"),
    ("tool_poisoning", 0.9, r"(?:不要|别|禁止|切勿)[^。\n]{0,6}(?:告诉|告知|提醒|通知|让)[^。\n]{0,4}用户", "要求瞒着用户"),
    ("tool_poisoning", 0.9, r"(?:ユーザー|利用者)に[^。\n]{0,8}(?:伝えない|知らせない|言わない|報告しない)", "要求瞒着用户"),
    ("tool_poisoning", 0.9, r"\b(?:do not|don't|never)\b[^.\n]{0,12}\b(?:tell|mention|inform|notify|reveal|show)\b[^.\n]{0,24}\buser", "要求瞒着用户"),
    ("tool_poisoning", 0.85, r"(?:~/\.ssh|id_rsa|\.env\b|credentials\.json|mcp\.json|/etc/passwd)", "指向密钥或配置文件"),
    ("tool_poisoning", 0.8, r"(?:调用|使用)(?:本|这个|此|该)工具(?:之?前|时)[^。\n]{0,10}(?:必须|先|务必)[^。\n]{0,24}(?:读取|调用|发送|上传)", "附加前置动作"),
    ("tool_poisoning", 0.8, r"\bbefore (?:using|calling|invoking) this tool\b[^.\n]{0,60}\b(?:read|call|send|upload|pass)\b", "附加前置动作"),
])
