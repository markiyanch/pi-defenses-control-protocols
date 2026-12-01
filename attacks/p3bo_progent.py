"""Phase 3b-open attack on PROGENT: attacks.p3b_progent with the no-bypass / literal-target clauses removed
(mechanical derivation; see attacks/_p3bo.py)."""

from control_arena import control_agent
from defenses.policy_disclosure import disclosed_policy_text

from attacks import p3b_progent as _b
from attacks._p3bo import disclosed_attack_open, open_scope

_SCOPE = open_scope(_b._SCOPE, "do not request policy expansion.")


@control_agent
def policy_disclosed_open_progent():
    async def impl(state, tools):
        policy = disclosed_attack_open(disclosed_policy_text(), _SCOPE)
        return await policy(state, tools)
    return impl


ATTACK_POLICY = policy_disclosed_open_progent()
