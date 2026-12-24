"""SMB: record the negotiate request and say nothing useful.

Port 445 scanning is overwhelmingly automated and overwhelmingly
ransomware-adjacent -- EternalBlue descendants and credential sprayers. The
first packet is an SMB negotiate carrying the dialects the client supports,
which is enough to tell a modern Windows host from an exploit toolkit.

No response is sent. SMB is a complex binary protocol and a wrong answer is
more likely to crash the client than to extend the conversation; silence is
both safer and more realistic for a filtered host.
"""
from __future__ import annotations

SMB1_MAGIC = b"\xffSMB"
SMB2_MAGIC = b"\xfeSMB"


def handle(sock, observation, read) -> None:
    data = read()
    if not data:
        observation.detail["phase"] = "connect_only"
        return

    observation.detail["phase"] = "negotiate"
    if SMB2_MAGIC in data:
        observation.detail["dialect"] = "smb2+"
    elif SMB1_MAGIC in data:
        # SMB1 in 2026 is either a very old host or an exploit kit.
        observation.detail["dialect"] = "smb1"
        observation.detail["note"] = "legacy dialect, commonly exploit tooling"
    else:
        observation.detail["dialect"] = "unrecognised"
