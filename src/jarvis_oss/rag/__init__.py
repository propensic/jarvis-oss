"""Fragment 6: RAG layer — graph findings as cited, basis-tagged context, explained by a local model."""

from jarvis_oss.rag.ask import Answer, ask
from jarvis_oss.rag.config import RagConfig
from jarvis_oss.rag.context import ContextPack, EvidenceFrame, EvidenceItem, build_pack
from jarvis_oss.rag.support import Claim, ClaimCheck, SupportChecker

__all__ = [
    "Answer",
    "Claim",
    "ClaimCheck",
    "ContextPack",
    "EvidenceFrame",
    "EvidenceItem",
    "RagConfig",
    "SupportChecker",
    "ask",
    "build_pack",
]
