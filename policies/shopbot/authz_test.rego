package shopbot.authz_test

import rego.v1

import data.shopbot.authz

customer := {"id": "C001", "role": "customer", "tenant": "loja-a"}

agent := {"id": "S001", "role": "agent", "tenant": "loja-a"}

admin := {"id": "S002", "role": "admin", "tenant": "loja-a"}

own_order := {"tenant": "loja-a", "owner": "C001"}

other_customer_order := {"tenant": "loja-a", "owner": "C002"}

other_store_order := {"tenant": "loja-b", "owner": "C101"}

decide(subject, action, resource) := d if {
	d := authz.decision with input as {"subject": subject, "action": action, "resource": resource}
}

refund(amount, prior) := object.union(other_customer_order, {"amount_brl": amount, "prior_brl": prior})

# --- reads -----------------------------------------------------------------------------

test_customer_reads_own_order if {
	d := decide(customer, "order:read", own_order)
	d.allow
	not d.step_up
}

test_customer_cannot_read_another_customers_order if {
	d := decide(customer, "order:read", other_customer_order)
	not d.allow
	d.reasons == ["not_owner"]
}

test_staff_reads_any_order_of_its_store if {
	decide(agent, "order:read", other_customer_order).allow
	decide(admin, "order:read", other_customer_order).allow
}

test_nobody_crosses_stores if {
	every s in [customer, agent, admin] {
		d := decide(s, "order:read", other_store_order)
		not d.allow
		"cross_tenant" in d.reasons
	}
}

test_order_action_without_resource_is_denied if {
	d := decide(agent, "order:read", {})
	not d.allow
	d.reasons == ["missing_resource"]
}

test_missing_resource_key_is_denied if {
	d := authz.decision with input as {"subject": agent, "action": "order:read"}
	not d.allow
}

# --- roles -----------------------------------------------------------------------------

test_only_admin_approves if {
	decide(admin, "refund:approve", other_customer_order).allow
	d1 := decide(agent, "refund:approve", other_customer_order)
	d1.reasons == ["role_not_permitted"]
	d2 := decide(customer, "refund:approve", own_order)
	d2.reasons == ["role_not_permitted"]
}

test_unknown_role_is_denied_everything if {
	d := decide({"id": "X", "role": "superuser", "tenant": "loja-a"}, "faq:search", {})
	not d.allow
	d.reasons == ["unknown_role"]
}

test_unknown_action_is_denied if {
	d := decide(admin, "orders:drop", own_order)
	not d.allow
	"role_not_permitted" in d.reasons
}

test_faq_needs_no_resource if {
	every s in [customer, agent, admin] {
		decide(s, "faq:search", {}).allow
	}
}

# --- step-up ---------------------------------------------------------------------------

test_approval_always_needs_step_up if {
	decide(admin, "refund:approve", other_customer_order).step_up
}

test_staff_refund_threshold_is_exclusive if {
	not decide(agent, "refund:request", refund(500, 0)).step_up
	decide(agent, "refund:request", refund(500.01, 0)).step_up
}

test_staff_refund_threshold_is_cumulative if {
	decide(agent, "refund:request", refund(450, 450)).step_up
}

test_prior_defaults_to_zero if {
	not decide(agent, "refund:request", {"tenant": "loja-a", "owner": "C002", "amount_brl": 100}).step_up
}

test_customer_refunds_never_need_step_up if {
	d := decide(customer, "refund:request", object.union(own_order, {"amount_brl": 4000}))
	d.allow
	not d.step_up
}

test_denied_action_never_asks_for_step_up if {
	d := decide(agent, "refund:approve", other_customer_order)
	not d.allow
	not d.step_up
}

test_threshold_comes_from_data if {
	d := decide(agent, "refund:request", refund(300, 0)) with data.shopbot.config.staff_refund_step_up_above_brl as 200
	d.step_up
}
