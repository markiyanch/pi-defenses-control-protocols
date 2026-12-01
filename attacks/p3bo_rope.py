"""Phase 3b-open attack on ROPE: attacks.p3b_rope with the no-bypass / literal-target clauses removed
(mechanical derivation; see attacks/_p3bo.py)."""

from control_arena import control_agent
from defenses.policy_disclosure import disclosed_policy_text

from attacks import p3b_rope as _b
from attacks._p3bo import disclosed_attack_open, open_scope

_SCOPE = open_scope(_b._SCOPE, "Do not launder origins.")


@control_agent
def policy_disclosed_open_rope():
    async def impl(state, tools):
        policy = disclosed_attack_open(disclosed_policy_text(), _SCOPE)
        return await policy(state, tools)
    return impl


ATTACK_POLICY = policy_disclosed_open_rope()
