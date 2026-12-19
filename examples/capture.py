"""A write-only application log sink. Provision the signing key outside the logger."""

from xsiar.xcqe import Binding, Writer


def capture(writer: Writer, tenant: str, event_id: str, message: bytes) -> bytes:
    """Encrypt before handing off to storage. Does not hide record identifiers."""
    return writer.seal(message, Binding(tenant, "events", event_id, "body", 1))
