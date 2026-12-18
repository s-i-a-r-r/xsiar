"""A real deployment separates the reader host from the writer."""

from xsiar import capture, generate_secret, hybrid

seed = hybrid.generate_seed()
auth = generate_secret()
public = hybrid.public(seed)
binding = capture.Binding(1, "2026-12", "leaf-7", 42, 10, "unique-row-7")
record = capture.seal_field(b"sample", public, binding, "request_body", auth_key=auth)
reader = capture.Reader([seed], auth_key=auth)
print(reader.open_field(record, binding, "request_body"))
