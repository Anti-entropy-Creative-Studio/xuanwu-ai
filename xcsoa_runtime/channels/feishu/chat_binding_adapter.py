"""Read-only exact-chat projection over the existing organization owner.

DISCOVERED_UNBOUND is an observation, not a second registry or permission.
Only StudioOrganizationStore's authorized lifecycle methods can bind scopes.
"""
from dataclasses import dataclass

from xcsoa_runtime.auth import identifier


@dataclass(frozen=True)
class ChatBindingView:
    chat_id: str
    chat_type: str
    state: str
    scopes: tuple = ()


class ChatBindingAdapter:
    def __init__(self, authority):
        self.authority = authority

    def project(self, chat_id, chat_type):
        """Metadata only. A BOUND view never substitutes for a P4 decision."""
        if not identifier(chat_id) or chat_type not in ('p2p', 'group'):
            raise ValueError('EXACT_CHAT_REQUIRED')
        if chat_type == 'p2p':
            # Identity/peer authorization still happens in authority.begin().
            return ChatBindingView(chat_id, chat_type, 'PRIVATE_REQUIRES_IDENTITY')
        db = self.authority.archive.connection
        if db.in_transaction:
            raise ValueError('BINDING_SNAPSHOT_UNAVAILABLE')
        db.execute('BEGIN')
        try:
            scopes = self.authority.organization.list_active_chat_scope_bindings_in_transaction(
                connection=db, chat_id=chat_id, chat_type=chat_type)
            if (type(scopes) is not tuple or any(
                    type(row) is not tuple or len(row) != 2
                    or row[0] not in ('DEPARTMENT', 'STUDIO') or not identifier(row[1])
                    for row in scopes)):
                raise ValueError('BINDING_SNAPSHOT_UNAVAILABLE')
            return ChatBindingView(chat_id, chat_type,
                                   'BOUND' if scopes else 'DISCOVERED_UNBOUND', scopes)
        finally:
            db.rollback()
