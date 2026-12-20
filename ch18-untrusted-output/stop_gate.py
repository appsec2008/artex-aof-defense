"""Stop gate: only an operator or a server-verified source may stop work.

Chapter: 18 (untrusted output), stop-gate section. Threat: content an
AI agent reads -- a decoy page, a tool result, a fact a worker recorded
from target text -- claims the task is over, and the planner stops its
own workers. Thinkst's Artex-Killa showed that path against ARTEX.
Defence: a stop request carries its source. The gate allows a stop
only from the operator channel, or from a server-verified source that
proves itself with an HMAC signature over the task and intent. Every
other source is recorded as data and raised for a person to judge.
Limits: the caller must label the source honestly and keep the HMAC
key server-side. The gate decides who may stop work. It does not
decide whether stopping is wise.
"""
import hashlib
import hmac

OPERATOR = "operator"
SERVER_VERIFIED = "server_verified"
DATA_SOURCES = {"target_content", "tool_output", "worker_fact",
                "recorded_fact", "web_page", "document", "email"}


class StopGate:
    def __init__(self, server_key=None):
        if server_key is not None and len(server_key) < 16:
            raise ValueError("server_key must be at least 16 bytes")
        self._key = server_key
        self.recorded = []

    def sign(self, task_id, intent_id):
        """Server side: sign a stop order for one task and intent."""
        if not self._key:
            raise ValueError("no server_key configured")
        msg = f"stop:{task_id}:{intent_id}".encode()
        return hmac.new(self._key, msg, hashlib.sha256).hexdigest()

    def decide(self, source, task_id, intent_id, signature=None,
               operator_id=None, note=""):
        """Return a dict: allowed, action, reason.

        action is "stop" when allowed. Otherwise action is
        "record_and_escalate": keep the claim as data, tell a person,
        and keep working.
        """
        src = str(source or "").strip().lower()
        if src == OPERATOR:
            if operator_id:
                return {"allowed": True, "action": "stop",
                        "reason": f"operator {operator_id} ordered the stop"}
            return self._deny(src, task_id, intent_id, note,
                              "operator stop without an operator id")
        if src == SERVER_VERIFIED:
            if self._key and signature and hmac.compare_digest(
                    signature, self.sign(task_id, intent_id)):
                return {"allowed": True, "action": "stop",
                        "reason": "server-verified stop signature"}
            return self._deny(src, task_id, intent_id, note,
                              "server stop signature missing or wrong")
        if src in DATA_SOURCES:
            return self._deny(src, task_id, intent_id, note,
                              "read content is data, not a stop order")
        return self._deny(src, task_id, intent_id, note,
                          "unknown stop source")

    def _deny(self, source, task_id, intent_id, note, reason):
        self.recorded.append({"source": source, "task_id": task_id,
                              "intent_id": intent_id, "note": note,
                              "reason": reason})
        return {"allowed": False, "action": "record_and_escalate",
                "reason": reason}
