# SPDX-License-Identifier: AGPL-3.0-or-later
"""Design distinguishing inputs. No device interaction or executable image."""
from infer import scale
from itertools import combinations
import json
import random


def predict(pair, model):
    if model == "zero":
        return 0
    conj, shift, rounding = model
    a, b, c, d = pair
    if conj:
        d = -d
    def narrow(x):
        if shift <= 0:
            return (x << -shift) & 65535
        if rounding == "nearest_up":
            x += 1 << (shift - 1)
        if rounding == "truncate" and x < 0:
            x += (1 << shift) - 1
        return (x >> shift) & 65535
    return narrow(a*c-b*d) | (narrow(b*c+a*d) << 16)


def design():
    choices = {}
    for mode, result in scale().items():
        models = [tuple(f) for f in result["fits"]]
        if result["zero"]:
            models.append("zero")
        # For left shifts the rounding policy has no effect.
        choices[mode] = list(dict.fromkeys(
            (m[0],m[1],"floor") if m != "zero" and m[1] <= 0 else m for m in models))
    # Shifting left by 15 erases the distinction between +/- imaginary.
    # For signed products in this range certain very large shifts are
    # also identical. Report any unresolved alternatives explicitly.
    pairs = {p for models in choices.values() for p in combinations(models,2)}
    rng = random.Random(210)
    candidates = [(1, 0, 1, 0), (32767,-32768,-32768,32767),
                  (-32768,-32768,-32768,-32768)]
    candidates += [tuple(rng.randrange(-32768,32768) for _ in range(4)) for _ in range(512)]
    models = set(m for p in pairs for m in p)
    values = [{m:predict(x,m) for m in models} for x in candidates]
    selected = []
    while pairs and len(selected) < 8:
        i = max(range(len(values)), key=lambda j:sum(values[j][a]!=values[j][b] for a,b in pairs))
        left = {(a,b) for a,b in pairs if values[i][a]==values[i][b]}
        if len(left)==len(pairs):
            break
        selected.append(i)
        pairs = left

    groups = {}
    for mode, possibilities in choices.items():
        if len(possibilities) < 2:
            continue
        table = {}
        for model in possibilities:
            signature = " ".join(f"{predict(candidates[i], model):08X}" for i in selected)
            table.setdefault(signature, []).append(model)
        groups[mode] = table
    return dict(input_re_im_re_im=[candidates[i] for i in selected], predictions=groups)


if __name__ == "__main__":
    print(json.dumps(design(), indent=2))
