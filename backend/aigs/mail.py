"""发邮件：只通知，不接收，不能审批（FR-51）。"""
import asyncio
import re
import smtplib
import ssl
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

from .settings import Settings

ADDRESS = r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~\-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9.\-]{0,250}[A-Za-z0-9])?$"


class MailError(Exception):
    """发送失败。信息会显示在控制台，不能带密码。"""


class Mailer:
    def __init__(self, settings: Settings, credentials):
        self.s, self.credentials = settings, credentials
        if settings.smtp_host:
            if settings.smtp_security not in ("starttls", "ssl", "none"):
                raise RuntimeError("AIGS_SMTP_SECURITY 只能是 starttls、ssl 或 none")
            if not re.match(ADDRESS, settings.smtp_from):
                raise RuntimeError("配置了 AIGS_SMTP_HOST，还要用 AIGS_SMTP_FROM 填发件地址")
            if settings.smtp_user and settings.smtp_security == "none":
                raise RuntimeError("SMTP 要登录时必须加密，请把 AIGS_SMTP_SECURITY 设为 starttls 或 ssl")

    async def send(self, to: list[str], subject: str, text: str):
        if not self.s.smtp_host:
            raise MailError("还没有配置邮件服务器")
        m = EmailMessage()
        m["From"], m["Subject"] = self.s.smtp_from, " ".join(subject.split())[:200]
        m["Date"], m["Message-ID"] = formatdate(localtime=True), make_msgid(domain=self.s.smtp_from.partition("@")[2])
        m["Auto-Submitted"] = "auto-generated"
        m.set_content(text)
        try:
            password = await self.credentials.get(self.s.smtp_password_ref) if self.s.smtp_user else ""
        except ValueError as e:
            raise MailError(str(e)) from e
        await asyncio.to_thread(self._send, to, m, password)

    def _send(self, to: list[str], m: EmailMessage, password: str):
        s, tls = self.s, ssl.create_default_context()
        try:
            # 多人时用信封收件人，不在邮件头里互相暴露地址
            with smtplib.SMTP_SSL(s.smtp_host, s.smtp_port, timeout=10, context=tls) if s.smtp_security == "ssl" else smtplib.SMTP(s.smtp_host, s.smtp_port, timeout=10) as h:
                if s.smtp_security == "starttls":
                    h.starttls(context=tls)
                if s.smtp_user:
                    h.login(s.smtp_user, password)
                if len(to) == 1:
                    m["To"] = to[0]
                else:
                    m["To"] = "undisclosed-recipients:;"
                if refused := h.send_message(m, to_addrs=to):
                    raise MailError(f"有 {len(refused)} 个收件人被邮件服务器拒收")
        except smtplib.SMTPAuthenticationError as e:
            raise MailError("邮件服务器登录失败，请检查账号和密码") from e
        except smtplib.SMTPRecipientsRefused as e:
            raise MailError("收件人被邮件服务器拒收") from e
        except (smtplib.SMTPException, OSError) as e:
            raise MailError(f"邮件发送失败（{type(e).__name__}）") from e
