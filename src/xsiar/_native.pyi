class Recipient:
    def __init__(self, raw: bytes) -> None: ...
    def public(self) -> bytes: ...

class Signer:
    def __init__(self, raw: bytes) -> None: ...
    def public(self) -> bytes: ...

def inspect(packet: bytes) -> int: ...
def verify(packet: bytes, trusted: list[bytes], context: bytes, unsigned: bool) -> int: ...
def seal(
    msg: bytes,
    recipients: list[bytes],
    signer: Signer | None,
    mode: tuple[int, bool, bool, bool],
    context: bytes,
    password: str | None,
) -> bytes: ...
def open(
    packet: bytes,
    keys: list[Recipient],
    trusted: list[bytes],
    context: bytes,
    mode: tuple[bool, bool],
    password: str | None,
) -> bytes: ...
def bundle(raw: bytes) -> None: ...

class Chunks:
    @staticmethod
    def begin(
        recipients: list[bytes],
        signer: Signer,
        mode: tuple[int, bool],
        context: bytes,
        password: str | None,
        length: int,
    ) -> tuple[bytes, Chunks]: ...
    @staticmethod
    def verified(
        start: bytes,
        keys: list[Recipient],
        trusted: list[bytes],
        context: bytes,
        password: str | None,
        proof: tuple[bytes, bytes],
    ) -> Chunks: ...
    def step(self, data: bytes) -> bytes: ...

def contribute(
    packet: bytes, k: Recipient, dest: bytes, trust: list[bytes], context: bytes
) -> bytes: ...
def combine(
    packet: bytes,
    blobs: list[bytes],
    k: Recipient,
    trust: list[bytes],
    context: bytes,
    password: str | None,
) -> bytes: ...
