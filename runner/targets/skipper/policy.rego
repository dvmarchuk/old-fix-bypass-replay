# Bench policy for the orders application behind Skipper (filter opaAuthorizeRequestWithBody).
# Rule of the shop: anyone may read and place orders, nobody may send action=delete from outside.
# It follows the Skipper docs: a body that was cut short must never be allowed.
package bench.orders

default allow := false

allow if {
	input.truncated_body == false
	not forbidden
}

forbidden if input.parsed_body.action == "delete"

forbidden if "delete" in input.parsed_body.action
