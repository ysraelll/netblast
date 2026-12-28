"""Cisco IOS object groups: named lists of addresses or services used in ACLs.

Matching has three answers: YES, NO and MAYBE. MAYBE means a group is missing
or holds something that was not understood, so the caller must not guess.
"""

from __future__ import annotations

from dataclasses import dataclass, field

NO, MAYBE, YES = 0, 1, 2


@dataclass(frozen=True)
class GroupRef:
    """The name of an object group, used in place of an address or a service."""
    name: str


@dataclass(frozen=True)
class Member:
    """One line of a group. "value" is None when the line was not understood.

    Network groups hold a (lowest, highest, mask) tuple: an address matches when
    it is in the range and "address & mask" equals "lowest & mask".
    Service groups hold (protocols, source ports, destination ports).
    Either kind can hold a GroupRef to a nested group.
    """
    text: str
    value: GroupRef | tuple | None


@dataclass
class ObjectGroup:
    name: str
    kind: str  # "network" or "service"
    members: list[Member] = field(default_factory=list)


Groups = dict[str, ObjectGroup]


def match(groups: Groups, name: str, kind: str, test, seen: frozenset[str] = frozenset()) -> tuple[int, str]:
    """Return the best answer over all members, and the text of the member that gave it."""
    group = groups.get(name)
    if group is None or group.kind != kind or not group.members or name in seen:
        return MAYBE, "missing, empty or circular group"
    best, why = NO, ""
    for member in group.members:
        if member.value is None:
            answer, text = MAYBE, member.text
        elif isinstance(member.value, GroupRef):
            answer, text = match(groups, member.value.name, kind, test, seen | {name})
            text = f"{member.value.name}: {text}"
        else:
            answer, text = (YES if test(member.value) else NO), member.text
        if answer > best:
            best, why = answer, text
        if best == YES:
            break
    return best, why


def references(groups: Groups) -> set[str]:
    return {m.value.name for g in groups.values() for m in g.members if isinstance(m.value, GroupRef)}
