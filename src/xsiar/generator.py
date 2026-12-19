"""Local, independent draws from a fixed word list or selected character sets."""

import secrets
import string
from collections.abc import Sequence
from types import MappingProxyType

from .errors import require

WORDS = tuple(
    """
acorn amber anchor apple apron arch arrow atlas autumn avocado
badger bagel bamboo banana barn basil bay beach bean bear
beetle berry birch bird biscuit blade blanket bloom blue boat
book boot bottle bowl branch bread breeze brick bridge brush
bucket butter cabin cable cactus cake camel candle canoe canvas
cape car card carrot castle cat cedar chair chalk cherry
chest cloud clover coast cocoa coffee comet coral corn cotton
crane creek crown cube cup curtain dawn deer delta desk
diamond dolphin door dove dragon drum dune eagle earth east
echo elm ember engine fabric falcon fern field fig fire
fish flame flint flower fog forest fox frame frost fruit
garden gate gear glass globe goat gold grain grape grass
green harbor hat hawk hill honey horse house ice ink
island ivory jacket jar jewel kite kiwi lake lamp leaf
lemon light lily lime lion lotus mango maple marble meadow
melon mint moon moss mouse mountain nest night north oak
ocean olive orange orchid owl panda paper park peach pearl
pencil pepper pine pink plant plum pond poppy potato quartz
rabbit rain raven red reef rice river road robin rock
rose ruby sail salt sand scarf sea seed shadow shell
silver sky snow south spark spring star stone storm sun
table tea tiger toast tomato tower trail tree tulip turtle
valley velvet violet wave west whale wheat white wind wolf
wood wool yellow zebra almond art bell bench braid brass
brook canyon clay cliff clock coraline crow daisy duck fernwood
flute galaxy glacier grove guitar hazel helmet jacketed kettle lantern
leopard lilac linen lizard magnet mirror music needle onion otter
pebble pelican piano planet pocket purple ribbon rocket saddle salmon
sapphire sheep silk sparrow spoon square summit sunset thunder window
""".split()
)
GROUPS = MappingProxyType(
    {
        "lower": string.ascii_lowercase,
        "upper": string.ascii_uppercase,
        "digits": string.digits,
        "symbols": "!#$%&*+-=?@^_",
    }
)
SEPARATORS = MappingProxyType({"hyphen": "-", "space": " ", "dot": ".", "underscore": "_"})


def generate(
    length: int = 48,
    *,
    words: int | None = None,
    separator: str = "hyphen",
    groups: Sequence[str] = tuple(GROUPS),
) -> str:
    """Draw a fresh local phrase. Does not protect a copied or reused value."""
    if words is not None:
        require(8 <= words <= 64 and separator in SEPARATORS)
        return SEPARATORS[separator].join(secrets.choice(WORDS) for _ in range(words))
    require(
        15 <= length <= 1024
        and bool(groups)
        and set(groups) <= GROUPS.keys()
        and set(groups) != {"digits"}
    )
    selected = [v for k, v in GROUPS.items() if k in groups]
    alphabet = "".join(selected)
    while True:
        result = "".join(secrets.choice(alphabet) for _ in range(length))
        if all(any(c in group for c in result) for group in selected):
            return result
