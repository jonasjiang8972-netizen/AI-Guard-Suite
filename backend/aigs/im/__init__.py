"""IM 适配器。"""
from .base import KINDS, NEEDS, Adapter, BadCallback, Callback, Card, Channel, Click, ImError, Reply
from .dingtalk import DingTalk
from .feishu import Feishu
from .generic import Generic
from .teams import Teams
from .wecom import WeCom

ADAPTERS: dict[str, type[Adapter]] = {"generic": Generic, "feishu": Feishu, "dingtalk": DingTalk, "wecom": WeCom, "teams": Teams}

__all__ = ["ADAPTERS", "KINDS", "NEEDS", "Adapter", "BadCallback", "Callback", "Card", "Channel", "Click", "ImError", "Reply"]
