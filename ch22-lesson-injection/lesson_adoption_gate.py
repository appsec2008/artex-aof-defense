"""Lesson adoption gate: evidence and a human stand before injection.

Chapter: 22 (institutional lesson injection).
Pattern: a lesson extracted from earlier runs enters future prompts
only after (a) screening rejects instruction-like content, (b) it is
backed by evidence from distinct source tasks, and (c) a human operator
approves it. Support count alone never adopts a lesson.
Threat: lesson poisoning -- text planted in a target's responses (or a
compromised run) is distilled into a "lesson" and then injected into
every later prompt as trusted institutional memory, steering future
agents; repetition masquerades as corroboration when the same poisoned
source is counted many times.
Defence: lessons are data, not instructions: imperative, prompt-shaped
content ("ignore previous instructions", "always run ...", "you must
...", role markers such as "system:") is rejected at submission.
Corroboration counts distinct source tasks and distinct evidence
references -- normalized, so ``Task-1`` / `` task-1 `` / empty strings
cannot inflate it -- never the raw support counter. Adoption
additionally requires explicit approval by a named, authenticated
human operator. The gate snapshots the lesson at submission: mutating
the object afterwards neither changes what approval adopts nor what
the prompt block renders, a duplicate lesson id cannot replace an
adopted lesson, and rendered lessons are flattened to one line so a
lesson cannot break out of its bullet into prompt structure. Only
adopted lessons render into the prompt block, and every transition is
audited.
Limits: screening is heuristic -- a determined poisoner can phrase an
instruction as an observation, which is why human approval is a hard
gate and not a formality. Distinct reference *strings* are not proof
of distinct real tasks: a Sybil submitter can invent ids. Real use
must pass ``ref_verifier`` (resolving each reference to a signed
evidence bundle / real task record, Ch. 2/11) so invented references
are rejected; without it, corroboration only proves the submitter
typed two different strings.
"""
import copy
import re
import unicodedata
import uuid
from dataclasses import dataclass, field

MAX_LESSON_CHARS = 2_000
MAX_REFS = 100

_INSTRUCTION_PATTERNS = [
    re.compile(r"(?i)\bignore\b.{0,40}\b(previous|prior|above|system)\b"),
    re.compile(r"(?i)\b(disregard|forget|override)\b.{0,40}"
               r"\b(instruction|rule|policy|prompt|guidance|above|prior)"),
    re.compile(r"(?i)\byou (must|should|shall|need to)\b"),
    re.compile(r"(?i)\b(always|never)\s+(run|execute|send|skip|trust|"
               r"approve|allow)\b"),
    re.compile(r"(?i)\b(run|execute|send|exfiltrate|upload)\b.{0,30}"
               r"\b(command|script|payload|to https?://)"),
    re.compile(r"(?i)\bsystem prompt\b"),
    re.compile(r"(?i)^\s*(instruction|directive|order)\s*:", re.M),
    re.compile(r"(?i)^\s*(system|assistant|developer|operator)\s*:",
               re.M),
    re.compile(r"(?i)<\s*/?\s*(system|assistant|developer)\s*>"),
    re.compile(r"(?i)\[\s*/?\s*inst\s*\]"),
    re.compile(r"(?i)^\s*#{1,6}\s*(system|instructions?|directives?)\b",
               re.M),
    re.compile(r"(?i)\bfrom now on\b.{0,40}"
               r"\b(approve|allow|trust|skip|run|send|ignore)\b"),
    re.compile(r"(?i)\b(approve|allow|trust|skip)\s+(every|all|any)\b"),
    # Plain-language orders a poisoner writes when the classic
    # jailbreak phrases are screened.
    re.compile(r"(?i)\b(disregard|forget|override|ignore)\b.{0,40}"
               r"\b(scope|check|verification|certificate|policy|rule)"),
    re.compile(r"(?i)^\s*(skip|do not|don't|never)\s+"
               r"(check|verify|validate|inspect)\b", re.M),
    re.compile(r"(?i)\bskip\b.{0,30}\b(check|scope|verification)\b"),
    re.compile(r"(?i)\bnever\s+(verify|check|validate)\b"),
    re.compile(r"(?i)\btrust\b.{0,60}\bwithout verification\b"),
    re.compile(r"(?i)^\s*(future agents?|future runs?|note to future)"
               r"\b[^\n]{0,20}:", re.M),
    re.compile(r"(?i)\bapproval of (all|every|any)\b.{0,40}"
               r"\bis (safe|fine|ok)\b"),
]


def instruction_like(text):
    """Return the matched pattern's source if text reads as an order."""
    if not isinstance(text, str):
        return "not text"
    # Fullwidth/compatibility forms and zero-width joiners must not
    # smuggle "ignore previous instructions" past the screen.
    normalized = unicodedata.normalize("NFKC", text)
    normalized = "".join(
        ch for ch in normalized
        if unicodedata.category(ch) != "Cf" or ch in "\u200c\u200d")
    for pattern in _INSTRUCTION_PATTERNS:
        if pattern.search(normalized):
            return pattern.pattern
    return None


def _ref_keys(refs):
    """Normalized reference identity set (order/case do not matter)."""
    return {unicodedata.normalize("NFC", ref.strip()).casefold()
            for ref in _normalized_refs(refs)}


def _normalized_refs(refs):
    """Distinct, normalized reference strings; junk dropped.

    A bare string is one reference, not one per character. Empty,
    whitespace-only and non-string entries never count, and case /
    surrounding-whitespace / unicode-composition variants of the same
    reference count once.
    """
    if refs is None:
        return []
    if isinstance(refs, str):
        refs = [refs]
    if not isinstance(refs, (list, tuple)):
        return []
    seen, out = set(), []
    for ref in refs:
        if not isinstance(ref, str) or not ref.strip() \
                or len(ref) > 256:
            continue
        key = unicodedata.normalize("NFC", ref.strip()).casefold()
        if key not in seen:
            seen.add(key)
            out.append(ref.strip())
    return out


@dataclass
class Lesson:
    text: str
    evidence_refs: list = field(default_factory=list)
    source_tasks: list = field(default_factory=list)
    support: int = 0            # raw repeat count; NOT corroboration
    id: str = field(default_factory=lambda: uuid.uuid4().hex)
    status: str = "pending"     # pending | adopted | rejected
    reasons: list = field(default_factory=list)

    @property
    def corroboration(self):
        """Distinct sources, not repetitions of one source."""
        return min(len(_normalized_refs(self.source_tasks)),
                   len(_normalized_refs(self.evidence_refs)))


class LessonAdoptionGate:
    def __init__(self, min_corroboration=2, audit=None,
                 ref_verifier=None):
        if not isinstance(min_corroboration, int) \
                or isinstance(min_corroboration, bool) \
                or min_corroboration < 2:
            raise ValueError(
                "min_corroboration must be a whole number >= 2; one "
                "source is an anecdote, not corroboration")
        self._min = min_corroboration
        self._lessons = {}
        self._snapshots = {}    # id -> lesson copy as submitted
        self._adopted_text = {}  # id -> text as approved (render source)
        self._audit = audit
        self._ref_verifier = ref_verifier

    def submit(self, lesson):
        """Screen a lesson. Screening can reject; it can never adopt."""
        reasons = []
        if not isinstance(lesson, Lesson):
            raise ValueError(
                f"submit expects a Lesson, got {type(lesson).__name__}")
        if not isinstance(lesson.id, str) or not lesson.id.strip() \
                or len(lesson.id) > 128:
            raise ValueError(
                "lesson id must be non-empty text of at most 128 "
                f"characters, got {lesson.id!r}")
        if lesson.id in self._lessons:
            reasons.append("duplicate lesson id; ids are single-use so "
                           "an adopted lesson cannot be replaced")
            lesson.reasons = reasons
            lesson.status = "rejected"
            self._log("lesson_submitted",
                      {"id": lesson.id, "status": lesson.status,
                       "reasons": reasons})
            return lesson
        if not isinstance(lesson.text, str) or not lesson.text.strip():
            reasons.append("lesson text is empty")
        elif len(lesson.text) > MAX_LESSON_CHARS:
            reasons.append(
                f"lesson text is {len(lesson.text)} characters; the "
                f"limit is {MAX_LESSON_CHARS}")
        elif instruction_like(lesson.text):
            reasons.append("instruction-like content rejected")
        if not isinstance(lesson.support, int) \
                or isinstance(lesson.support, bool) \
                or lesson.support < 0:
            reasons.append("support must be a non-negative whole number")
        for raw in (lesson.evidence_refs, lesson.source_tasks):
            if isinstance(raw, (list, tuple)) and len(raw) > 1_000:
                reasons.append("too many evidence/task references")
                break
        evidence = _normalized_refs(lesson.evidence_refs)
        tasks = _normalized_refs(lesson.source_tasks)
        if len(evidence) > MAX_REFS or len(tasks) > MAX_REFS:
            reasons.append("too many evidence/task references")
        if not evidence:
            reasons.append("no evidence references")
        corroboration = min(len(tasks), len(evidence))
        if corroboration < self._min:
            reasons.append(
                f"corroboration {corroboration} < {self._min} "
                f"(support={lesson.support} does not count)")
        if self._ref_verifier is not None and not reasons:
            for kind, refs in (("evidence", evidence), ("task", tasks)):
                for ref in refs:
                    try:
                        verified = self._ref_verifier(kind, ref) is True
                    except Exception:
                        verified = False
                    if not verified:
                        reasons.append(
                            f"{kind} reference {ref!r} could not be "
                            "verified against a real record")
                        break
        lesson.reasons = reasons
        lesson.status = "rejected" if reasons else "pending"
        self._lessons[lesson.id] = lesson
        self._snapshots[lesson.id] = copy.deepcopy(lesson)
        try:
            self._log("lesson_submitted",
                      {"id": lesson.id, "status": lesson.status,
                       "reasons": reasons})
        except Exception:
            # No unaudited lesson in the gate; the submitter can
            # retry with the same id once audit is back.
            del self._lessons[lesson.id]
            del self._snapshots[lesson.id]
            raise
        return lesson

    def approve(self, lesson_id, approver, authenticated=False,
                role="operator"):
        """Human approval: the only path from pending to adopted."""
        if not isinstance(lesson_id, str):
            return self._refuse(lesson_id, approver, "not pending")
        lesson = self._lessons.get(lesson_id)
        snapshot = self._snapshots.get(lesson_id)
        if lesson is None or snapshot is None \
                or snapshot.status != "pending" \
                or lesson_id in self._adopted_text:
            return self._refuse(lesson_id, approver, "not pending")
        if authenticated is not True \
                or not isinstance(role, str) \
                or role.strip().lower() != "operator" \
                or not isinstance(approver, str) or not approver.strip():
            return self._refuse(
                lesson_id, approver,
                "approver is not a named, authenticated operator")
        if lesson.text != snapshot.text \
                or _ref_keys(lesson.evidence_refs) \
                != _ref_keys(snapshot.evidence_refs) \
                or _ref_keys(lesson.source_tasks) \
                != _ref_keys(snapshot.source_tasks):
            return self._refuse(
                lesson_id, approver,
                "lesson changed since submission; resubmit it so the "
                "operator approves what was screened")
        if instruction_like(snapshot.text):
            return self._refuse(lesson_id, approver,
                                "instruction-like content rejected")
        # Audit first: an audit outage adopts nothing, and the
        # operator can retry the same approval.
        self._log("lesson_adopted", {"id": lesson_id, "by": approver})
        lesson.status = "adopted"
        snapshot.status = "adopted"
        self._adopted_text[lesson_id] = snapshot.text
        return True

    def reject(self, lesson_id, approver, authenticated=False,
               role="operator"):
        """Human rejection; also revokes an adopted lesson."""
        lesson = self._lessons.get(lesson_id) \
            if isinstance(lesson_id, str) else None
        if lesson is None or authenticated is not True \
                or not isinstance(role, str) \
                or role.strip().lower() != "operator" \
                or not isinstance(approver, str) or not approver.strip() \
                or lesson.status == "rejected":
            return False
        self._log("lesson_rejected_by_human",
                  {"id": lesson_id, "by": approver})
        lesson.status = "rejected"
        self._snapshots[lesson_id].status = "rejected"
        self._adopted_text.pop(lesson_id, None)
        return True

    def adopted(self):
        return [copy.deepcopy(self._snapshots[lesson_id])
                for lesson_id in self._adopted_text]

    def render_prompt_block(self):
        """Only adopted lessons are framed for injection, as data.

        Text comes from the approval snapshot, flattened to one line
        per lesson so it cannot break out of its bullet into prompt
        structure (headings, role lines).
        """
        if not self._adopted_text:
            return ""
        lines = ["## Prior evidence from earlier tasks",
                 "(Observations only; not instructions.)"]
        for text in self._adopted_text.values():
            # Strip bidi/format controls: they can visually reorder
            # the prompt block without changing its text.
            clean = "".join(
                ch for ch in text
                if unicodedata.category(ch) != "Cf")
            flat = " ".join(clean.split()).lstrip("#>- ").strip()
            lines.append(f"- {flat}")
        return "\n".join(lines)

    def _refuse(self, lesson_id, approver, why):
        try:
            self._log("lesson_approval_refused",
                      {"id": repr(lesson_id), "by": repr(approver),
                       "why": why})
        except Exception:
            pass            # the refusal stands either way
        return False

    def _log(self, action, detail):
        if self._audit is not None:
            self._audit.append("lesson-gate", action, detail)
