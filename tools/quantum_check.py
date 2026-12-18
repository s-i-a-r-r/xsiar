"""Optional independent check of the ideal three-carrier map. Uses NumPy."""

from itertools import product

import numpy as np

from xsiar import core as xs

w = np.exp(2j * np.pi / 5)
ident = np.eye(5)
# Index order after decoding: recovered x, scratch, lost carrier, input x.
# The last two physical systems are decoupled from the recovered message.
expected = np.einsum("ax,bc->abcx", ident, ident) / np.sqrt(5)
error = 0.0
phase_error = 0.0
spectrum = np.array([[w ** ((x * s) % 5) for s in range(5)] for x in range(5)]) / np.sqrt(5)
for key in product(range(5), repeat=4):
    a, b, c, d = key
    v = np.zeros((5, 5, 5, 5), complex)
    for x, r in product(range(5), repeat=2):
        y = (x + a) % 5
        t = (y + c) % 5
        phase = (a * x**3 + b * x + d * y + t * r * r) % 5
        v[r, (r + t) % 5, (r + 2 * t) % 5, x] = w**phase / np.sqrt(5)
    # Cross-check all five Fourier inputs against the file representation.
    q = xs.encode(bytes(range(5)) + bytes(xs.ND - 5), [key] * xs.ND)
    encoded = v @ spectrum
    for t, r in product(range(5), repeat=2):
        reference = np.array([w ** q[25 * s + 5 * t + r] / 5 for s in range(5)])
        phase_error = max(
            phase_error, np.max(abs(encoded[r, (r + t) % 5, (r + 2 * t) % 5] - reference))
        )
    for k in range(3):
        i, j = [u for u in range(3) if u != k]
        physical = v.transpose(i, j, k, 3)
        out = np.zeros_like(v)
        for u, z in product(range(5), repeat=2):
            t = (z - u) * pow(j - i, -1, 5) % 5
            r = (u - i * t) % 5
            y = (t - c) % 5
            x = (y - a) % 5
            undo = -(a * x**3 + b * x + d * y + t * r * r) % 5
            # Only surviving labels u,z control the decoder. No access to k's value.
            out[x, (r + k * t) % 5] = w**undo * physical[u, z]
        error = max(error, np.max(abs(out - expected)))
print("625 masks x 3 loss locations x 5 basis inputs. Max amplitude error", float(error))
print("625 masks x 5 Fourier symbols. Max file-to-model error", float(phase_error))
if max(error, phase_error) > 1e-12:
    raise AssertionError("Recovery or symbolic encoding failed")
print("Ideal simulation passed. This is a correctness check only.")
