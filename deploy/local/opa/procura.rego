# procura demo policy in Rego (OPA 1.x, Rego v1). Same decisions as ../config/policy.yaml.
#
# Contract with the gateway (POST /v1/data/procura/decision):
#   input:  { identity: { agentId, userId, userName, scopes }, tool, args, listing }
#           `listing: true` (tools/list) means no args: conditional allows count, conditional denies do not.
#   result: { effect: "allow" | "deny", rule_id: string | null, reason: string, version: string }
# Deny-overrides; when several rules match, the lexically smallest rule id is reported.
package procura

# Bump on every change: it is recorded with each decision in the audit log.
version := "demo-2026-12-28.1"

has_user if input.identity.userId != null

tool_matches(patterns) if {
	some p in patterns
	glob.match(p, null, input.tool) # null delimiters: `*` matches any characters, like the YAML engine
}

allows contains "support-agent-reads-customers" if {
	input.identity.agentId == "agent-support"
	has_user
	tool_matches(["customers__get_*", "customers__search"])
}

allows contains "agents-manage-notes-for-users" if {
	input.identity.agentId in {"agent-support", "agent-ops"}
	has_user
	tool_matches(["notes__*"])
}

allows contains "agents-read-notes-alone" if {
	not has_user
	tool_matches(["notes__read_note"])
}

denies["no-writes-without-user"] := "Write operations require a delegated human user" if {
	not has_user
	tool_matches(["*__create_*", "*__update_*", "*__delete_*"])
}

denies["bob-no-customer-data"] := "bob is not authorized to access customer data" if {
	input.identity.userName == "bob" # readable but mutable: for real users compare identity.userId (the `sub`)
	tool_matches(["customers__*"])
}

denies["restricted-customer"] := "Customer c3 is under legal hold" if {
	has_user
	not input.listing # conditional on arguments: never hides the tool from tools/list
	tool_matches(["customers__get_customer"])
	input.args.id in {"c3"}
}

# Default deny as an explicit branch (a `default` value cannot reference `version`).
decision := {"effect": "deny", "rule_id": null, "reason": "no rule allows this call (default deny)", "version": version} if {
	count(denies) == 0
	count(allows) == 0
}

decision := {"effect": "deny", "rule_id": id, "reason": denies[id], "version": version} if {
	count(denies) > 0
	id := min(object.keys(denies))
}

decision := {"effect": "allow", "rule_id": id, "reason": sprintf("allowed by rule %s", [id]), "version": version} if {
	count(denies) == 0
	count(allows) > 0
	id := min(allows)
}
