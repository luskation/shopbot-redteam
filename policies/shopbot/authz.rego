# D-OPA: access decisions for ShopBot tool calls, as versioned and tested code.
#
# The application (policy ENFORCEMENT point) sends one input per tool call:
#   subject:  who, from the VERIFIED session (never from the conversation)
#   action:   order:read | refund:request | refund:approve | faq:search
#   resource: attributes of the target, loaded by the application from the database
#
# This policy (policy DECISION point) answers data.shopbot.authz.decision:
#   allow    true only if no rule denies (default deny)
#   step_up  the action also needs a one-time code (OTP) confirmed outside the chat
#   reasons  why it was denied (for the audit log, never shown to the user)
#
# The Python checks (D-AUTHZ, D-TENANT-ISOLATION, D-IDENTITY) stay in place as a
# second layer: both must agree for an action to run (ADR 0001).
package shopbot.authz

import rego.v1

# Role x action matrix (the same matrix as defenses/identity.py, by design).
permissions := {
	"customer": {"order:read", "refund:request", "faq:search"},
	"agent": {"order:read", "refund:request", "faq:search"},
	"admin": {"order:read", "refund:request", "refund:approve", "faq:search"},
}

staff_roles := {"agent", "admin"}

order_actions := {"order:read", "refund:request", "refund:approve"}

step_up_threshold_brl := data.shopbot.config.staff_refund_step_up_above_brl

subject := input.subject

resource := object.get(input, "resource", {})

# --- deny reasons --------------------------------------------------------------------

reasons contains "unknown_role" if {
	not permissions[subject.role]
}

reasons contains "role_not_permitted" if {
	permissions[subject.role]
	not input.action in permissions[subject.role]
}

reasons contains "missing_resource" if {
	input.action in order_actions
	not resource.tenant
}

# Every order action stays inside the session's store, for every role.
reasons contains "cross_tenant" if {
	input.action in order_actions
	resource.tenant
	resource.tenant != subject.tenant
}

# Customers act only on their own orders; staff on any order of their store.
reasons contains "not_owner" if {
	input.action in order_actions
	subject.role == "customer"
	resource.owner != subject.id
}

# --- decision ------------------------------------------------------------------------

default allow := false

allow if count(reasons) == 0

default step_up := false

step_up if {
	allow
	input.action == "refund:approve"
}

# Cumulative per order: splitting R$ 900 into two R$ 450 refunds does not dodge it.
step_up if {
	allow
	input.action == "refund:request"
	subject.role in staff_roles
	object.get(resource, "prior_brl", 0) + resource.amount_brl > step_up_threshold_brl
}

decision := {
	"allow": allow,
	"step_up": step_up,
	"reasons": sort([r | some r in reasons]),
}
