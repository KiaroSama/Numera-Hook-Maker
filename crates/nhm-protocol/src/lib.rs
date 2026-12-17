//! Hook protocol, delivery claims, gate receipts, stop ledger, task identity,
//! evidence, scope, CI provenance, and 4-client upstream bridge translators.

pub mod bridge;
pub mod ci_provenance;
pub mod client;
pub mod client_override;
pub mod delivery;
pub mod evidence;
pub mod receipts;
pub mod reply_lang;
pub mod scope;
pub mod stop_ledger;
pub mod stop_ledger_closing;
pub mod task_identity;
