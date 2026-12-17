//! Scoped thread-local hook client override for in-process upstream bridge execution.

use std::cell::Cell;

use crate::client::ClientId;

thread_local! {
    static CLIENT_OVERRIDE: Cell<Option<ClientId>> = const { Cell::new(None) };
}

/// Restores the previous thread-local hook client override on drop.
pub struct ScopedHookClientOverride {
    previous: Option<ClientId>,
}

impl Drop for ScopedHookClientOverride {
    fn drop(&mut self) {
        CLIENT_OVERRIDE.with(|slot| slot.set(self.previous));
    }
}

/// Temporarily overrides `get_hook_client_id()` on the current thread until dropped.
pub fn push_hook_client_override(client: Option<ClientId>) -> ScopedHookClientOverride {
    let previous = CLIENT_OVERRIDE.with(|slot| slot.replace(client));
    ScopedHookClientOverride { previous }
}

/// Returns the active thread-local hook client override, if one is installed.
pub fn current_hook_client_override() -> Option<ClientId> {
    CLIENT_OVERRIDE.with(Cell::get)
}
