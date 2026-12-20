"""Generate concrete all-holder models. No real key material is used."""

import argparse
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent


def render(count: int, exposure: str, last: int, signature: str) -> str:
    """Instantiate one fixed public roster and exposure pattern."""
    parts: dict[str, list[str]] = {}

    def add(name: str, value: str) -> None:
        """Append in roster order. Parsing and byte sorting are outside this model."""
        parts.setdefault(name, []).append(value)

    for i in range(count):
        add(
            "KEYS",
            f"""new m{i}:bitstring; new x{i}:bitstring;
 let a{i} = mpub(m{i}) in let b{i} = xpub(x{i}) in
 out(net,(a{i},b{i}));""",
        )
        if exposure == "mixed":
            leak = "m" if i % 2 else "x"
        elif exposure in ("m", "x"):
            leak = exposure
        else:
            leak = exposure[-1] if i == last else "mx"
        for half in leak:
            add("EXPOSE", f"out(net,{half}{i});")
        add(
            "SEND",
            f"""new coins{i}:bitstring; new eph{i}:bitstring;
   let f{i} = hash((s,a{i},b{i})) in
   let mc{i} = kem(a{i},coins{i}) in let xc{i} = xpub(eph{i}) in
   let z{i} = hybrid(msecret(a{i},coins{i}),agree(eph{i},b{i}),hash(prefix),
                    (mc{i},xc{i},a{i},b{i})) in""",
        )
        add("IDS", f"f{i}")
        add("ENTRIES", f"(f{i},mc{i},xc{i})")
        add("SECRETS", f"z{i}")
        add("READ", f"(id{i}:bitstring,u{i}:bitstring,v{i}:bitstring)")
        add("READIDS", f"id{i}")
        add(
            "RECEIVE",
            f"""if id{i} = hash((suite,a{i},b{i})) then
   let w{i} = hybrid(decap(u{i},m{i}),receiveX(x{i},v{i}),hash(p),
                    (u{i},v{i},a{i},b{i})) in""",
        )
        add("RECOVERED", f"w{i}")
    add("EXPOSE", f"out(net,{signature});")
    src = (HERE / "packet.pv.in").read_text()
    for token, items in parts.items():
        sep = "\n   " if token in ("KEYS", "SEND", "RECEIVE", "EXPOSE") else ","
        src = src.replace(f"@{token}@", sep.join(items))
    return src


def schedule(count: int, hidden: int) -> str:
    """Check one hidden contribution without modelling how it was generated."""
    terms = [f"z{i}" for i in range(count)]
    inputs = [f"new {z}:bitstring;" for z in terms]
    inputs += [f"out(net,{z});" for i, z in enumerate(terms) if i != hidden]
    return (
        (HERE / "schedule.pv.in")
        .read_text()
        .replace("@INPUTS@", "\n ".join(inputs))
        .replace("@SECRETS@", ",".join(terms))
    )


# Pin the actual query texts as well as verdicts for ProVerif 2.05.
PACKET = (
    "RESULT not (event(derived(k_1)) && attacker(k_1)) is true.",
    "RESULT not attacker(message[]) is true.",
    "RESULT event(verified(s_1,ids_1,h_1,t_1,l,c_1)) ==> event(sent(s_1,ids_1,h_1,t_1,l,c_1)) is true.",
    "RESULT not event(opened(chacha[])) is false.",
    "RESULT not event(opened(aes[])) is false.",
)
SCHEDULE = (
    "RESULT not (event(derived(k)) && attacker(k)) is true.",
    "RESULT not event(derived(k)) is false.",
)
BINDING = (
    "RESULT event(bound(h,t,k)) && event(bound(g,t,j)) ==> k = j && h = g is true.",
    "RESULT not event(bound(h,t,k)) is false.",
)


def validate(output: str, expected: tuple[str, ...]) -> None:
    """Require every proof and witness. Exit status alone is insufficient."""
    lines = tuple(line for line in output.splitlines() if line.startswith("RESULT "))
    if lines != expected or "Warning:" in output:
        raise ValueError("Unexpected proof results: " + ("\n".join(lines) or output[-800:]))


def main() -> None:
    """Check signed packets and the schedule for fixed rosters, never live data."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--full", action="store_true")
    args = parser.parse_args()

    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "model.pv"

        def prove(model: str, rules: tuple[str, ...]) -> None:
            """Verify one local instance with a bounded runtime."""
            path.write_text(model)
            result = subprocess.run(
                ["proverif", str(path)], capture_output=True, text=True, timeout=120
            )
            if result.returncode:
                raise RuntimeError(result.stderr[-800:] + result.stdout[-800:])
            validate(result.stdout, rules)

        prove((HERE / "commitment.pv").read_text(), BINDING)
        print("Commitment and reachability passed.", flush=True)
        cases = 0
        for count in (2, 3):
            patterns = [(kind, 0) for kind in ("x", "m", "mixed")]
            patterns += [(f"except-{half}", i) for i in range(count) for half in ("x", "m")]
            for index, (exposure, position) in enumerate(patterns):
                signatures = ("ml", "ed") if args.full else (("ml", "ed")[index % 2],)
                for signature in signatures:
                    print(
                        f"Packet N={count} exposure={exposure} position={position} signer={signature}",
                        flush=True,
                    )
                    prove(render(count, exposure, position, signature), PACKET)
                    cases += 1
        schedules = 0
        for count in range(2, 33) if args.full else (2, 3, 8, 32):
            for hidden in range(count) if args.full else (0, count - 1):
                prove(schedule(count, hidden), SCHEDULE)
                schedules += 1
        print(f"Passed {cases} packet models, {schedules} schedules and 1 commitment model.")


if __name__ == "__main__":
    main()
