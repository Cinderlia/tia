"""The identity tag: rolled locally, spliced in at send time, dropped at once.

A payload is designed by the model from the sink context; the tag is only how a
later read tells this attempt's row apart from the rows already there. The two
roles never mix: the model never sees a tag, and a tag never outlives the single
write plus the read that looks for it.
"""

from __future__ import annotations

import random
import string

# The placeholder the model writes where the identity marker belongs.  It is
# deliberately long and boring so a payload template reads like real markup.
TAG_SLOT = "tia-tag-slot"
#: ``roll_tag`` always returns one prefix letter plus four drawn chars.
TAG_CHARS = 5

_ALPHABET = string.ascii_lowercase + string.digits


def roll_tag(rng: random.Random | None = None) -> str:
    """A fresh 5 character tag: one leading letter, then letters and digits."""
    source = rng or random.SystemRandom()
    return "z" + "".join(source.choice(_ALPHABET) for _ in range(4))


def attach_tag(text: str, tag: str) -> str:
    """Replace every slot in a payload, value or path with this attempt's tag."""
    if not text or TAG_SLOT not in text:
        return text
    return text.replace(TAG_SLOT, tag)


def detach_tag(text: str, tag: str) -> str:
    """Put the placeholder back, for logs and reports that outlive the attempt."""
    if not text or not tag:
        return text
    return text.replace(tag, TAG_SLOT)
