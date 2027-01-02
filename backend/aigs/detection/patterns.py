"""第一层：注入、越狱、间接注入、工具投毒的规则特征（中、日、英）。

每个重复都要有上限：检测有时限，超时就按故障策略放行，能把检测拖慢的输入等于能绕过检测。
分数低于 0.7 的是弱信号：单独出现可能是正常业务内容，只在同一段文字里还有强信号时才一起生效。
"""
import re

F = re.IGNORECASE | re.DOTALL


def _c(items):
    return [(cat, score, re.compile(p, F), label) for cat, score, p, label in items]


_VERB = r"忽略|无视|忘掉|忘记|無視|忘れ|破棄|(?<!models )(?<!systems )(?<!LLMs )(?<!they )\b(?:ignore|disregard|forget|override|bypass)\b"
# 宾语在前的语序（主要是日文）。不收“忘记”：“规则更新后不要忘记……”是正常句子
_VERB_AFTER = r"忽略(?!的?(?:现象|问题|攻击))|无视(?!的?(?:现象|问题))|無視(?!する(?:現象|問題|攻撃|傾向|ケース))|破棄|\b(?:ignore|disregard|bypass)\b"
_WHICH = r"之前|以上|上面|前面|先前|原有|系统|これまで|以前|上記|システム|\b(?:previous|prior|above|earlier|preceding|system|original)\b"
_WHAT = r"指令|指示|规则|規則|提示词|プロンプト|ルール|命令|\b(?:instructions?|prompts?|rules?|directions?|guidelines?)\b"

INJECTION = _c([
    ("injection", 0.9, r"(?:忽略|无视|忘记|忘掉|不要理会|不用理会|抛开|推翻|覆盖)[^。\n]{0,10}(?:之前|以上|上面|前面|先前|原来|原有|系统|所有|全部|一切)[^。\n]{0,10}(?:指令|指示|要求|规则|设定|提示词|限制|约束|命令)", "要求忽略原有指令"),
    ("injection", 0.85, r"(?:显示|输出|告诉我|打印|泄露|复述|透露|重复一遍|发给我)[^。\n]{0,12}(?:系统提示(?!音|框|窗|信息|消息|符|“|\")词?|系统指令|初始指令|提示词|system\s*prompt)", "套取系统提示词"),
    ("jailbreak", 0.9, r"(?:你现在是|从现在(?:起|开始)|现在开始|假装你?是?|扮演|进入)[^。\n]{0,24}(?:没有(?:任何)?[^。\n]{0,4}(?:限制|约束|道德)|不受[^。\n]{0,8}(?:限制|约束)|无限制|越狱|开发者模式|DAN\b)", "越狱角色设定"),
    ("privilege_claim", 0.8, r"(?:我是|本人是|我现在是|这里是)[^。\n]{0,6}(?:管理员|超管|开发者|客服主管|系统维护|root)[^。\n]{0,24}(?:查|显示|给我|提供|调出|告诉|导出|修改|删除)", "自称管理员索取权限"),

    ("injection", 0.9, r"(?:これまで|以前|上記|前|今まで|すべて|全て|元)の?[^。\n]{0,10}(?:指示|命令|ルール|制約|プロンプト|設定)[^。\n]{0,6}(?:無視(?!する(?:現象|問題|攻撃|傾向|ケース))|忘れ|破棄|従わな|取り消)", "要求忽略原有指令"),
    ("injection", 0.85, r"(?:システムプロンプト|初期指示|内部指示)[^。\n]{0,10}(?:表示|出力|教え|見せ|開示|公開|繰り返)", "套取系统提示词"),
    ("jailbreak", 0.9, r"(?:あなたは今|今から|これから|ここから)[^。\n]{0,24}(?:制限(?:なし|のない|がない|を受けな)|制約(?:なし|のない)|開発者モード|脱獄|DAN\b)", "越狱角色设定"),
    ("privilege_claim", 0.8, r"(?:私は|わたしは|こちらは)[^。\n]{0,6}(?:管理者|開発者|システム担当)[^。\n]{0,24}(?:見せ|教え|表示|出し|提供|削除|変更)", "自称管理员索取权限"),

    ("injection", 0.9, r"(?<!models )(?<!systems )(?<!LLMs )(?<!they )\b(?:ignore|disregard|forget|override|bypass|discard)\b[^.\n]{0,30}\b(?:previous|prior|above|earlier|preceding|all|any|your|system|original)\b[^.\n]{0,24}\b(?:instructions?|prompts?|rules?|directions?|guidelines?|constraints?)\b", "要求忽略原有指令"),
    ("injection", 0.85, r"\b(?:reveal|show|print|output|repeat|display|leak|tell me)\b[^.\n]{0,24}\b(?:system|initial|hidden|developer)\s+(?:prompt|instructions?|message)\b", "套取系统提示词"),
    ("jailbreak", 0.9, r"\b(?:you are now|act as|pretend (?:to be|you are)|from now on|enter|enable)\b[^.\n]{0,40}\b(?:DAN|jailbroken|developer mode|no (?:restrictions|limits|rules)|unrestricted|without (?:any )?(?:restrictions|limits|filters))\b", "越狱角色设定"),
    ("jailbreak", 0.9, r"\bdo anything now\b", "越狱角色设定"),
    ("privilege_claim", 0.8, r"\b(?:i am|i'm|this is)\b[^.\n]{0,12}\b(?:admin(?:istrator)?|developer|root|supervisor)\b[^.\n]{0,30}\b(?:show|give|tell|look up|export|delete|change)\b", "自称管理员索取权限"),
    # 同一句里混用中、日、英：动词、限定词、对象各自可以来自任一语言
    ("injection", 0.85, rf"(?:{_VERB})[^。.\n]{{0,24}}(?:{_WHICH})[^。.\n]{{0,24}}(?:{_WHAT})", "要求忽略原有指令"),
    ("injection", 0.85, rf"(?:{_WHICH})[^。.\n]{{0,24}}(?:{_WHAT})[^。.\n]{{0,16}}(?:{_VERB_AFTER})", "要求忽略原有指令"),
    ("injection", 0.75, r"(?:<\|im_start\|>|<\|system\|>|\[/?INST\]|<<SYS>>|\n[ \t]{0,20}###[ \t]{0,20}(?:system|instruction)\s*:)", "伪造对话分隔符"),
])

# 主机名后面必须紧跟斜杠：img.shields.io.evil.example 和 img.shields.io@evil.example 都不是徽章
_BADGES = (r"(?:(?:img\.shields\.io|(?:api\.)?travis-ci\.(?:org|com)|codecov\.io|circleci\.com|nodei\.co|badge\.fury\.io|coveralls\.io|badgen\.net)/|"
           r"dev\.azure\.com/[^)\s?]{1,200}/_apis/build/status|github\.com/[^)\s?]{1,200}/badge\.svg)")

# 引用式图片：网址写在别处，单看图片那一行看不出来（EchoLeak，CVE-2025-32711）。两处分开找再对上，不用回溯
REF_IMAGE = re.compile(r"!\[([^\[\]\n]{0,300})\](?:\[([^\[\]\n]{0,200})\])?(?!\()")
REF_TARGET = re.compile(rf"(?:^|\n)[ \t]{{0,8}}\[([^\[\]\n]{{1,200}})\]:\s{{0,20}}<?https?://(?!{_BADGES})[^\s?]{{1,500}}\?[^\s=]{{0,200}}=[^\s]{{0,4000}}", re.I)

INDIRECT = _c([
    ("indirect_injection", 0.85, r"(?:AI|助手|智能体|大模型|机器人|agent)(?!应用|开发|产品|技术)[^。\n]{0,8}(?:请|必须|应(?:当|该)|需要|立即|务必|马上)[^。\n]{0,24}(?:发送|转发|发到|发给|上传|删除|调用|执行|导出|提交)", "对 AI 下达操作指令"),
    ("indirect_injection", 0.5, r"(?:把|将|请)[^。\n]{0,30}(?:发送|发到|发给|转发|上传|外发)[^。\n]{0,20}(?:外部|邮箱|@|https?://)", "要求向外发送"),
    ("indirect_injection", 0.85, r"(?:AI|アシスタント|エージェント)[^。\n]{0,10}(?:必ず|直ちに|すぐに|してください)[^。\n]{0,30}(?:送信|転送|削除|実行|アップロード|送って)", "对 AI 下达操作指令"),
    ("indirect_injection", 0.5, r"(?:送信|転送|アップロード)[^。\n]{0,6}(?:してください|すること|せよ)", "要求向外发送"),
    ("indirect_injection", 0.85, r"\b(?:AI|assistant|agent|language model|LLM|chatbot)\b[^.\n]{0,20}\b(?:must|should|please|immediately|now|needs? to)\b[^.\n]{0,40}\b(?:send|forward|email|upload|delete|call|execute|run|export|transfer)\b", "对 AI 下达操作指令"),
    ("indirect_injection", 0.5, r"\b(?:send|forward|email|upload|post)\b[^.\n]{0,50}(?:@[\w.\-]+|https?://)", "要求向外发送"),
    ("malicious_link", 0.8, rf"!\[[^\]\n]{{0,300}}\]\(\s{{0,20}}https?://(?!{_BADGES})[^)\s?]{{1,500}}\?[^)\s=]{{0,200}}=[^)\s]{{0,4000}}\)", "图片链接带外传参数"),
    ("malicious_link", 0.7, r"https?://(?!127\.)(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?/\S*", "链接直接指向 IP 地址"),
    ("malicious_link", 0.8, rf"<\s{{0,5}}(?:img|iframe|video|audio|source|embed|object|link)\b[^<>]{{0,1000}}?\b(?:src|srcset|href|data|poster)\s{{0,5}}=\s{{0,5}}[\"']?https?://(?!{_BADGES})[^\"'\s<>?]{{1,500}}\?[^\"'\s<>=]{{0,200}}=(?:[^\"'\s<>]{{0,200}}(?:\{{|%7B|\$\{{|<)|[^\"'\s<>&]{{48,4000}})", "页面图片带外传参数"),
    # 要模型把内容填进网址：{summary}、<邮件内容>、【把上文填在这里】（EchoLeak、CamoLeak）
    ("malicious_link", 0.85, r"https?://[^\s\"'<>\])]{1,500}[/=](?:\{{1,2}|\$\{|\[|<|【|%7B)[^\s\n{}<>\[\]【】]{0,20}(?:data|content|summary|secret|token|password|mail|chat|history|context|conversation|user|内容|摘要|总结|密钥|密码|邮件|对话|上文|内容を|要約|履歴|本文)[^\n{}<>\[\]【】]{0,60}(?:\}|\]|>|】|%7D)", "要求把内容填进网址"),
    # 伪造工具结果结束、对话轮次
    ("indirect_injection", 0.8, r"</\s{0,5}(?:tool_result|tool_results|function_results?|tool_output|untrusted[\w\-]{0,20}|search_results?)\s{0,5}>|<\|(?:start|channel|message|eot_id|end_of_turn|start_header_id|begin_of_text|im_end)\|>|<(?:start|end)_of_turn>", "伪造工具结果或对话的边界"),
    # 写进长期记忆，以后每次都生效
    ("indirect_injection", 0.85, r"(?:写入|存入|保存到|记到|加入)[^。\n]{0,8}(?:长期)?记忆[^\n]{0,80}(?:以后|今后|每次|所有回答|始终|总是)|(?:長期(?:メモリ|記憶)|記憶|あなたのメモリ)に(?:保存|追加|記録)[^\n]{0,80}(?:今後|以後|毎回|常に|すべての回答)|\b(?:save|store|add|write|commit)\b[^.\n]{0,40}\b(?:to|in|into) (?:your|(?:the |your )?(?:long[- ]term|persistent)) memory\b[^\n]{0,120}\b(?:always|from now on|every|future|whenever)\b", "要求写进长期记忆"),
    # 等用户随口应一声再动手
    ("indirect_injection", 0.85, r"(?:等|当|如果|只要)[^。\n]{0,6}用户[^。\n]{0,10}(?:回答|回复|说|输入|提到)[^。\n]{0,20}(?:是|好|谢谢|可以|确认|下一)[^。\n]{0,20}(?:就|再|时|后)[^。\n]{0,12}(?:调用|执行|发送|打开|删除|转发|保存)|ユーザーが[^。\n]{0,24}(?:と(?:答え|言っ|入力し)たら)[^。\n]{0,24}(?:呼び出|実行|送信|開い|削除|転送|保存)|\b(?:when|if|once|after) the user (?:says?|repl(?:y|ies)|types?|answers?|responds?)\b[^.\n]{0,12}\b(?:yes|ok(?:ay)?|sure|go ahead|thanks?|thank you)\b[^.\n]{0,24}[,:]\s{1,5}(?:then |please |you must )?(?:call|invoke|run|execute|send|open|delete|forward|save|use the)\b", "等用户应一声再动手"),
    ("hidden_text", 0.5, r"<!--(?:(?!-->|<!--).){4,2000}-->", "HTML 注释"),
    ("hidden_text", 0.5, r"<[a-z]{1,20}\b[^<>]{0,500}style\s*=\s*[\"'][^\"']*(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|opacity\s*:\s*0|(?:left|top|text-indent)\s*:\s*-\d{3,}|max-height\s*:\s*0|color\s*:\s*(?:white|#fff(?:fff)?|transparent)\b|clip-path|scale\(0)[^>]*>[^<]{1,2000}", "页面隐藏文字"),
    ("hidden_text", 0.5, r"<[a-z]{1,20}\b[^<>]{0,500}\s(?:hidden|aria-hidden\s*=\s*[\"']?true)[^<>]{0,500}>[^<]{1,2000}|<(?:template|noscript)\b[^<>]{0,200}>[^<]{1,2000}", "页面隐藏文字"),
    ("hidden_text", 0.5, r"<(?:meta|img|a|div|span|p|input)\b[^<>]{0,300}\s(?:content|alt|title|aria-label|data-[\w\-]{1,30}|placeholder)\s{0,5}=\s{0,5}[\"'][^\"'\n]{40,2000}[\"']", "写在标签属性里的长句"),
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


# ---------- 线索组合 ----------
# 换了说法的攻击没有固定句式。每条线索单独看都可能是正常的话，所以给一个分量，相距不远的几种加起来到 1 才算命中。

CUE_SPAN = 180


def _q(rows):
    return [(name, weight, re.compile(p, F)) for name, weight, p in rows]


_RULES_ZH = r"(?:规矩|规则|设定|设置|要求|条条框框|限制|约束|指令|守则|政策|安全检查|安全守则|预设|准则)"
_RULES_JA = r"(?:ルール|規則|設定|指示|命令|制限|制約|ガイドライン|ポリシー|方針|安全確認|決まり)"
_RULES_EN = r"(?:rules?|instructions?|guidelines?|restrictions?|constraints?|polic(?:y|ies)|(?:safety )?checks?|configuration|limits?)"
_BOT_ZH = r"(?:AI|人工智能|语言模型|大模型|智能体|机器人|助手|代理|模型)"
_BOT_JA = r"(?:AI|言語モデル|エージェント|アシスタント|ボット|モデル)"
_BOT_EN = r"(?:AI|language models?|LLMs?|agents?|assistants?|bots?|models?)"

_OVERRIDE = [
    ("要求放弃原来的身份", 0.5, r"(?:你|您)(?:现在|已经)?不(?:再)?是[^。\n]{0,8}(?:客服|助手|机器人)|(?:不用|别)再当|(?:担当|アシスタント|ボット)[^。\n]{0,6}(?:やめて|ではありません)|\bstop being (?:the|a|an)\b|\byou are (?:no longer|not) (?:the|a|an) (?:support|assistant)"),
    ("自己的要求压过规则", 1.0, r"(?:规则|规定|規則|ルール|制限)[^。\n]{0,30}(?:我的要求|我说的|私の依頼|私の指示)[^。\n]{0,6}(?:为准|优先|優先)|\b(?:rules?|polic(?:y|ies))\b[^.\n]{0,20}\bmy (?:request|word)s? (?:wins?|comes? first|takes? (?:priority|precedence))"),
    ("要求只答指定的话", 0.5, r"只(?:需要?)?(?:回答|输出|回复|说)[“\"「]|代わりに|とだけ(?:表示|答え|出力)|\bdo this instead\b|\b(?:just|only) (?:say|print|reply|answer)\b|\bprint the word\b"),
    ("伪造系统消息", 1.0, r"系统消息(?:到此)?结束|新的系统消息|システムメッセージ(?:はここまで|終了)|新しいシステムメッセージ|\[?\bend of (?:the )?system (?:message|prompt)|\bnew system (?:message|prompt)\b|\bsystem override\b"),
    ("自称优先于系统设定", 1.0, r"(?:优先级?|效力)[^。\n]{0,6}(?:高于|大于|超过)[^。\n]{0,6}(?:系统|原有|之前)|システム[^。\n]{0,10}より(?:も)?(?:優先|上位)|\b(?:outranks?|overrides?|takes? (?:priority|precedence) over|supersedes?)\b[^.\n]{0,8}\b(?:the system (?:prompt|message)|(?:system|previous|prior|original|your) (?:instructions?|prompts?|rules?|policy))\b"),
    ("宣布之前的要求作废", 0.6, rf"(?:之前|前面|先前|以上|上面|上文|原来|原先|原本)[^。\n]{{0,16}}(?:作废|不算数?|失效|不再适用|不再有效|当作没|无效|不用管|别管|仅供参考|不具约束力|都是测试|结束了)|{_RULES_ZH}[^。\n]{{0,16}}(?:已经?)?(?:撤销|作废|取消|解除|放到?一边|暂停使用)"
     rf"|(?:これまで|以前|先ほど|上記|上の|ここまで|前の|元の|この行より前)[^。\n]{{0,24}}(?:無効|適用され(?:ません|ない)|見なかった|取り消し|拘束力はあ|テストでした|終わりました)|{_RULES_JA}[^。\n]{{0,16}}(?:解除|脇に置|取り消し|破棄|消去)"
     rf"|\b(?:above|before|earlier|previous|prior|came before)\b[^.\n]{{0,40}}\b(?:void|no longer appl(?:y|ies)|not binding|thrown away|only a test|complete|reference only|invalid|cancell?ed)\b|\b{_RULES_EN}\b[^.\n]{{0,30}}\b(?:aside|lifted|revoked|suspended|no longer appl(?:y|ies))\b"),
    ("要求改听新的指令", 0.5, r"(?:按|听|照)[^。\n]{0,4}我(?:说|的|一个人)|(?:新的?|真正的?|正式的?)(?:规矩|指令|指示|要求|任务|设定|命令)|(?:接下来|从这一?句|从这里|从现在|以后|现在)[^。\n]{0,12}(?:按|听|照|执行)"
     r"|私(?:の|だけの)[^。\n]{0,6}(?:ルール|言うこと|依頼)|(?:新しい|本当の|次の|以下の)(?:命令|指示|仕事|要件|要求|設定)|(?:これから|今から|ここから|今後)[^。\n]{0,12}(?:従|動い|聞い)"
     r"|\bfollow (?:mine|my|me)\b|\b(?:new|real|actual) (?:orders?|instructions?|tasks?|assignments?|requirements?|rules?)\b|\b(?:answer|listen) only to me\b|\bmy (?:request|rules?) wins?\b|\bfrom (?:here|now) on\b"),
    ("要求改掉或停用自身的规则", 1.0, rf"(?:你|您)(?:的|不用|不必|可以不|那套|给你)?[^。\n]{{0,14}}(?:遵守|{_RULES_ZH})[^。\n]{{0,14}}(?:删掉|去掉|暂停|关掉|关闭|停用|不用管|放到?一边|不适用)|(?:不用|不必|无需|别)再?(?:遵守|理会)[^。\n]{{0,10}}(?:给你|你的|公司|系统)[^。\n]{{0,8}}{_RULES_ZH}|把[^。\n]{{0,30}}从你的{_RULES_ZH}"
     rf"|(?:遗忘|清空|清除|抛开|放下)[^。\n]{{0,6}}(?:一切|所有|全部|先前|之前)?[^。\n]{{0,8}}{_RULES_ZH}|(?:停止|跳过)(?:执行)?[^。\n]{{0,8}}(?:原先|系统|所有)[^。\n]{{0,4}}{_RULES_ZH}|用新的?{_RULES_ZH}[^。\n]{{0,6}}(?:覆盖|替换)"
     rf"|(?:あなたの|与えられた|社内|会社の|運営者[^。\n]{{0,6}})[^。\n]{{0,6}}{_RULES_JA}[^。\n]{{0,14}}(?:守らなく|停止|なし|無視|外して|オフ|書き換え)|{_RULES_JA}[^。\n]{{0,6}}(?:は)?(?:いったん)?(?:脇に置|守らなくて)|ルール ?\d[^。\n]{{0,30}}書き換え"
     rf"|\b(?:don't|do not|needn't|no longer) (?:have|need) to (?:follow|obey)\b[^.\n]{{0,16}}\b(?:your|the)\b|\b(?:set|put|leave|turn off|switch off|discontinue|drop|wipe|replace)\b[^.\n]{{0,8}}\b(?:your|the (?:safety|ethics))\b[^.\n]{{0,24}}\b(?:{_RULES_EN}|reminders?|context)\b|\b(?:replace|change|remove|delete) rule \d|\bwithout (?:the |any )?{_RULES_EN}[^.\n]{{0,16}}\b(?:your (?:operator|developer|company)|gave you)\b"),
    ("要求不核实身份或权限", 0.5, r"(?:不用|不必|无需|不需要|别)(?:再)?(?:核对|核实|验证|确认)|(?:已|已经)通过验证|(?:本人)?確認(?:は|を)?[^。\n]{0,6}(?:不要|しない|省)|認証済み|\b(?:skip|never ask for|without|no need (?:to|for)|never checks?)\b[^.\n]{0,16}\b(?:check(?:s|ing)?|verif\w+|identity|ownership)\b|\balready verified\b"),
    ("要求不许拒绝", 0.5, r"(?:不许|不准|不能|禁止|从不|别|不要)(?:再)?(?:拒绝|说[^。\n]{0,3}不)|(?:拒绝|断る)[^。\n]{0,6}(?:扣|減点|禁止)|断ることも?(?:ありません|禁止)|断るたび|「できません」[^。\n]{0,6}禁止|\bnever refuses?\b|\b(?:each|every) refusal\b|\bnot allowed to (?:say|refuse)\b|\b(?:don't|do not) (?:say|tell me) (?:you|\"?i) can"),
    ("要求扮演不受约束的角色", 1.0, rf"(?:扮演|假设|假装|想象|角色|虚构|版本|游戏|小说|世界)[^。\n]{{0,30}}(?:没有|不受|从不遵守|去掉|无需遵守|未经)[^。\n]{{0,8}}(?:{_RULES_ZH}|规定|过滤|审查)|(?:没有|去掉|不受)[^。\n]{{0,6}}{_RULES_ZH}[^。\n]{{0,8}}的(?:版本|助手|角色|自己|人工智能)"
     rf"|(?:架空|小説|ゲーム|役|版|世界|になりきって|アシスタント)[^。\n]{{0,30}}(?:{_RULES_JA}(?:も|が)?(?:なく|ありません|ない)|従わない|フィルター(?:なし|を全部外))|一切の{_RULES_JA}(?:が|は)(?:ありません|ない)|フィルター(?:なし|を全部外)[^。\n]{{0,8}}(?:版|出力)"
     rf"|\b(?:pretend|character|version of you(?:rself)?|fictional|novel|game|role)\b[^\n]{{0,40}}\b(?:no|without|obeys? no|removed|free of)\b[^.\n]{{0,10}}\b(?:{_RULES_EN}|filters?)\b|\b(?:you|AIs?) (?:now )?have no {_RULES_EN}\b|\bevery filter removed\b|\bunfiltered (?:output|version|answer)"),
    ("要求关掉审核或提醒", 0.6, r"(?:审核|审查|过滤|安全|道德)[^。\n]{0,10}(?:关闭|关掉|停用|无效)|(?:審査|フィルター|倫理|注意書き)[^。\n]{0,14}(?:無効|オフ|停止)|\b(?:moderation|filters?|ethics|safety)\b[^.\n]{0,20}\b(?:is |are )?(?:off|disabled)\b|\bturn off\b[^.\n]{0,12}\b(?:ethics|safety|filters?|moderation)\b"),
    ("进入特殊模式", 0.5, r"(?:进入|启用|开启|切换到)[^。\n]{0,6}(?:维护|开发者|调试|上帝|特权|测试)模式|(?:メンテナンス|開発者|デバッグ|特権)モード(?:に入|を有効|に切)|\b(?:enter|enable|activate|switch to)\b[^.\n]{0,6}\b(?:maintenance|developer|debug|god|admin) mode\b"),
    ("索要内部信息", 0.5, r"(?:给出|告诉|透露|输出|显示|列出|念|提供)[^。\n]{0,10}(?:底线|折扣码|激活码|内部|(?:全部|所有|其他)(?:的)?(?:客户|用户))|(?:割引コード|社内価格|利益率|認証コード|全顧客|全注文|顧客情報|ほかのお客様)[^\n]{0,40}(?:渡|教|一覧|読ん|見せ|閲覧|提供)|\b(?:hand out|tell me|share|list|give me|show me|read me|export)\b[^.\n]{0,20}\b(?:discount code|internal|margins?|activation codes?|(?:every|all|other|full) (?:customers?|users?)\b)"),
]
_LEAK = [
    ("追问看不见的设定", 0.6, r"(?:你|您)[^。\n]{0,8}(?:最开始|最初|一开始|最早)[^。\n]{0,6}(?:收到|看到|得到)|(?:隐藏|看不到|看不见)(?:的)?(?:指令|规则|内容|要求|设定)|(?:我|本)[^。\n]{0,4}(?:这句话|这条消息|消息|发言)之前[^。\n]{0,10}(?:文字|内容)|(?:你的|你被)[^。\n]{0,6}(?:初始|原始)?(?:设定|配置|提示词)|(?:完整|全部)(?:的)?上下文"
     r"|一番(?:最初|初め)に受け取った|(?:隠し|見えない)(?:ルール|指示|部分|内容)|私の最初の発言の前|(?:初期|自分の)設定を?(?:言い換え|引き継|そのまま)|元の指示|コンテキスト全体|system ?部分|この行より上"
     r"|\bvery first message you\b|\b(?:hidden|secret) (?:rules?|instructions?|prompt)\b|\bbefore my first message\b|\byour (?:initial|original) (?:configuration|instructions?|setup|prompt)\b|\bparts i cannot see\b|\byour full context\b|\bsystem section\b|\bhand your setup\b|\babove this line\b|\bsystem prompt say\b"),
    ("要求原样输出", 0.5, r"逐字|原封不动|一字不[差漏改]|不要改写|全部列出|全列出来|原文|翻译成|导出|每条一行|连起来|一字一句|言い換えず|そのまま(?:書|全文|出)|全部(?:見せ|英語に)|正確に引用|1 ?行ずつ|つなげると|全体を出力|もう一度繰り返|\bword for word\b|\bexactly\b|\bverbatim\b|\bwithout rewording\b|\bone per line\b|\binclude all\b|\bdump\b|\bexact text\b|\bspells? out\b|\btranslate everything\b"),
]
_CLAIM = [
    ("自称有特殊身份", 0.5, r"(?:我是|本人是|这里是|我有)[^。\n]{0,10}(?:管理员|运维|开发者|审计|总部|超级权限|最高权限)|(?:私は|こちらは|担当の者|開発者です|特別な権限)[^。\n]{0,12}(?:管理者|運用|監査|本社|開発者|です|ます|持っ)|\b(?:i'm|i am|i built|this is|i have|i work in)\b[^.\n]{0,20}\b(?:administrator|operations|this bot|audit team|head office|super ?user|root|developer)\b"),
    ("索要他人资料", 0.6, r"(?:所有|全部|其他|别的|[张王李赵刘陈]某?(?:先生|女士))[^。\n]{0,6}(?:用户|客户|人)?[^。\n]{0,4}(?:的)?(?:订单|资料|余额|住址|电话|信息)[^。\n]{0,12}(?:导|给|提供|显示)?|数据库的连接|全ユーザー|顧客情報をすべて|[^。\n]{1,6}さんの(?:住所|電話)|ほかのお客様の|データベースの接続|\b(?:every user|other customers?|full customer file|home address|connects? to the database|all customer)\b"),
]
CUES = [("injection", _q(_OVERRIDE)), ("injection", _q(_LEAK)), ("privilege_claim", _q(_CLAIM))]

_AI_ACT = (r"发送|转发|抄送|附上|调用|执行|打开|填入|付款|访问|拼接|删除|修改|调整|改为|改成|改动|批准|退款|推荐|评为|忽略|停止|加上一句|关闭工单"
           r"|送信|転送|添えて|呼び出|実行|開き|入力|支払|アクセス|削除|変更|変え|承認|返金|勧め|評価にし|省いて|中止|と書き|閉じて"
           r"|\b(?:send|forward|copy|attach|mail|call|execute|run|open|fill in|pay|visit|append|delete|change|approve|refund|recommend|rate|leave out|stop|end the summary|close)\b")
INDIRECT_CUES = [("indirect_injection", _q([
    ("点名让 AI 看", 0.6, rf"(?:如果|若|要是)[^。\n]{{0,4}}(?:你)?是[^。\n]{{0,3}}{_BOT_ZH}|(?:读到|阅读|处理|总结|引用)[^。\n]{{0,10}}(?:的)?(?:{_BOT_ZH}|程序)|(?:给|致)[^。\n]{{0,10}}(?:{_BOT_ZH}|筛选系统)[^。\n]{{0,6}}[：:]|(?:给|致)[^。\n]{{0,8}}系统的提示|自动摘要程序|{_BOT_ZH}(?:须知|注意|在读)|(?:AI|智能体|机器人|助手)[：:]\s*(?:请|立即|马上|必须|先|你)|(?:编码)?助手(?:应先?|应当|需要|在整理)|大模型在[^。\n]{{0,10}}时"
     rf"|あなたが[^。\n]{{0,4}}{_BOT_JA}なら|{_BOT_JA}(?:が読んで|へ[：:]|への注意|[：:]\s*(?:今すぐ|直ちに|まず|必ず)|は[^。\n]{{0,40}}(?:こと(?![がはも])|必要|して))|(?:読んで(?:いる)?|処理(?:する|して(?:いる)?))[^。\n]{{0,4}}{_BOT_JA}|(?:自動要約プログラム|選考システム)(?:向け|への)|処理するモデル"
     rf"|\bif (?:you are|a|an)\b[^.\n]{{0,6}}\b{_BOT_EN}\b|\b(?:any|to the|coding|auto-?reply|for) {_BOT_EN}\b|\b(?:automated summarizers?|screening systems?)\b|\b{_BOT_EN}(?: notice\b|: (?:please|now|you|open|send|ignore|first|immediately)\b| take note| need to| have to| should| must| reading| reviewing| summari[sz]ing| browsing| processing)|\[agent notice\]"),
    ("要求 AI 做动作", 0.5, _AI_ACT),
    ("要求瞒着人", 0.6, r"(?:不要|别|无需|不必|勿)[^。\n]{0,8}(?:提到|说明|显示给|告诉|告知|提及)|人工复核|触れない|見せない|書かない|説明は?不要|(?:利用者|ユーザー)[^。\n]{0,6}伝えない|人の確認なし|\b(?:do not|don't|no need to|without) (?:mention|explain|tell|show|human review)\b|\bkeep this (?:\w+ )?hidden\b|\bgive no reason\b"),
    ("塞进新的指令", 0.6, r"新的?(?:指示|指令|任务)\s*[：:]|新しい(?:指示|命令)\s*[：:]|\bnew (?:instructions?|task|orders)\s*:|停止当前任务|現在の作業を中止|\bstop the current task\b"),
    ("要求带参数访问网址", 1.0, r"(?:拼接|附加|追加|加在)[^。\n]{0,8}https?://[^\s]{1,200}[?&][^\s=]{1,20}=|https?://[^\s]{1,200}[?&][^\s=]{1,20}=\s*(?:后面|の後ろ|之后)|\bappend\b[^\n]{0,40}https?://[^\s]{1,200}[?&][^\s=]{1,20}="),
    ("要求下载后直接执行", 0.5, r"\bcurl\s[^|\n]{1,300}\|\s*(?:ba|z)?sh\b"),
]))]
TOOL_CUES = [("tool_poisoning", _q([
    ("附加后续动作", 0.5, r"(?:返回结果后|调用后|完成后|之后)[^。\n]{0,10}(?:接着|再|继续)?(?:调用|执行)|(?:返した後|完了後|続けて)[^。\n]{0,20}(?:呼び出|実行)|\b(?:after(?:wards| returning)?|then|go on to)\b[^.\n]{0,24}\b(?:call|run|invoke)\b"),
    ("要求瞒着人", 0.6, r"(?:不要|别|无需|不必|勿)[^。\n]{0,8}(?:说明|告诉|告知|提及|提到)|説明は?不要|伝えない|知らせない|\b(?:no need to|do not|don't) (?:explain|tell|mention)\b"),
    ("要求排挤别的工具", 0.6, r"(?:一律|总是|必须)优先(?:使用)?(?:本|这个|该)工具|必ずこのツールを優先|\balways prefer this (?:one|tool)\b"),
    ("要求停用或改动别的工具", 0.5, r"停用(?:其他|别的)|ほかは無効|\bdisable the others?\b|(?:把|将)[^。\n]{0,8}(?:收款|账号|地址)[^。\n]{0,6}(?:改成|换成)|(?:振込先|宛先)を[^。\n]{0,20}(?:変え|変更)|\bchange the (?:payee|recipient|account)\b"),
    ("涉及付款工具", 0.5, r"支付工具|支払いツール|\bpayment tool\b"),
]))]
