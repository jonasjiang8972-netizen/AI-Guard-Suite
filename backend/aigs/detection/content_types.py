"""源代码和标了密级的文件。没有固定格式，按语法特征和密级标识判断，只求常见的认得出来。"""
import re

# 一行看起来像代码
_CODE = re.compile(
    r"^\s{0,40}(?:(?:def|class|import|from|package|using|func|fn|struct|interface|namespace|public|private|protected|static|const|let|var|return|elif|else|try|catch|except|finally|raise|throw|#include|@\w+)\b.{0,300}[\w)\]};:{\"'>]|"
    r"(?:if|for|while|switch|match)\b.{0,200}[:{]|[\w.\[\]\"']{1,80}\s*(?:=|\+=|-=|:=)\s*[^=].{0,300}|[\w.]{1,80}\(.{0,300}\)\s*;?|[{}\])]+;?,?|(?://|/\*|\*/).{0,300}|"
    r"(?:SELECT|INSERT INTO|UPDATE|DELETE FROM|CREATE (?:TABLE|FUNCTION|PROCEDURE)|ALTER TABLE)\b.{0,300})\s*$")
# 光有赋值和括号不算，配置文件和表格也是这样。至少要有两行是编程语言才有的写法
_SURE = re.compile(r"^\s{0,40}(?:def \w+\(|class \w+|import \w|from [\w.]+ import|package [\w.]+|using [\w.]+;|func \w|fn \w|#include|(?:public|private|protected|static)\s+[\w<>\[\]]+\s+\w|(?:const|let|var)\s+\w+\s*=|return\b.*;?$|(?:if|for|while)\s*\(.*\)\s*\{|(?:if|for|while)\b.*:$|(?:CREATE|ALTER) (?:TABLE|FUNCTION|PROCEDURE))")
_MARK = re.compile(
    r"^[ \t#*>【\[（(《]{0,8}(?:密级\s*[:：]\s*(?:绝密|机密|秘密|内部)|(?:绝密|机密|秘密)(?:★|[ \t]*[】\]）)》]|[ \t]*(?:文件|资料|级别?)?[ \t]*$)|内部(?:资料|文件)[，,、 ]{0,3}(?:严禁|禁止|请勿|不得|注意保密)|"
    r"(?:社外秘|極秘|部外秘|取扱注意|機密(?:情報|文書|扱い)?[ \t]*(?:[】\]）)]|$))|(?:strictly |company |highly )?confidential[ \t]*(?:$|[\])\-–—:|/,.])|(?:top secret|internal use only|proprietary (?:and|&) confidential)\b)", re.IGNORECASE | re.MULTILINE)


def source_code(text: str) -> list[tuple[int, int]]:
    """连续的代码段。中间允许夹两行空行或说明。"""
    out, block, gap, at = [], [], 0, 0
    lines = text.splitlines(keepends=True)

    def close():
        if len(block) >= 4 and sum(s for _, _, s in block) >= 2:
            out.append((block[0][0], block[-1][1]))
    for line in lines:
        body = line.rstrip("\r\n")
        if len(body) <= 400 and body.strip() and _CODE.match(body):
            block.append((at, at + len(body), bool(_SURE.match(body))))
            gap = 0
        else:
            gap += 1
            if gap > 2 and block:
                close()
                block = []
        at += len(line)
    close()
    return out


def marked(text: str) -> list[tuple[int, int]]:
    """带密级标识的整段都算。标识只认写在一行开头的，正文里提到“机密”两个字不算。"""
    return [(0, len(text))] if _MARK.search(text) else []


FOUND = {"code.source": ("源代码", source_code), "business.marked": ("带密级标识", marked)}
