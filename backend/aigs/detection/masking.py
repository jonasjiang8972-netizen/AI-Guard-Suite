"""脱敏掩码。单独成文件，网关不必为它加载识别器依赖。"""

MASK_LABEL = {"secret": "密钥", "internal": "内部信息", "business": "内部信息", "dlp": "内部信息", "code": "源代码"}


def mask(category: str, value: str) -> str:
    """掩码保留少量首尾字符，便于人工核对；密钥类完全不保留。"""
    top = category.split(".")[0]
    if top == "external_link":
        return "[外部链接已移除]"
    if top in MASK_LABEL:
        return f"[已脱敏:{MASK_LABEL[top]}]"
    if category == "pii.email":
        name, _, domain = value.partition("@")
        return f"{name[:1]}***@{domain}"
    if category == "pii.phone":
        digits = [i for i, c in enumerate(value) if c.isdigit()]
        hide = set(digits[3:-4])
        return "".join("*" if i in hide else c for i, c in enumerate(value))
    if top == "pii":
        digits = [i for i, c in enumerate(value) if c.isalnum()]
        hide = set(digits[:-4])
        return "".join("*" if i in hide else c for i, c in enumerate(value))
    return "***"
