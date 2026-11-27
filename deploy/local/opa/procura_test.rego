package procura_test

import data.procura

alice := {"agentId": "agent-support", "userId": "alice-uuid", "userName": "alice", "scopes": []}

alone(agent) := {"agentId": agent, "userId": null, "userName": null, "scopes": []}

test_support_reads_customer if {
	d := procura.decision with input as {"identity": alice, "tool": "customers__get_customer", "args": {"id": "c1"}, "listing": false}
	d.effect == "allow"
	d.rule_id == "support-agent-reads-customers"
}

test_no_writes_without_user if {
	d := procura.decision with input as {"identity": alone("agent-support"), "tool": "notes__delete_note", "args": {"id": "n1"}, "listing": false}
	d.effect == "deny"
	d.reason == "Write operations require a delegated human user"
}

test_legal_hold_only_on_calls if {
	call := procura.decision with input as {"identity": alice, "tool": "customers__get_customer", "args": {"id": "c3"}, "listing": false}
	call.rule_id == "restricted-customer"
	list := procura.decision with input as {"identity": alice, "tool": "customers__get_customer", "args": null, "listing": true}
	list.effect == "allow"
}

test_default_deny if {
	d := procura.decision with input as {"identity": alone("agent-x"), "tool": "x__y", "args": {}, "listing": false}
	d == {"effect": "deny", "rule_id": null, "reason": "no rule allows this call (default deny)", "version": procura.version}
}

test_glob_is_anchored if {
	d := procura.decision with input as {"identity": alone("a"), "tool": "notes__recreate_note", "args": {}, "listing": false}
	d.rule_id == null
}
