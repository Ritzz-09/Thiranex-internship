"""Cryptographically secure strong password & passphrase generator.

Uses Python's `secrets` module (backed by the OS CSPRNG) rather than
`random`, which is predictable and unsuitable for security-sensitive tokens.
"""

from __future__ import annotations

import secrets
import string
from dataclasses import dataclass

from analyzer import AnalysisResult, analyze_password

LOWERCASE = string.ascii_lowercase
UPPERCASE = string.ascii_uppercase
DIGITS = string.digits
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.<>?"

# Curated EFF-style memorable word list for passphrase generation
WORDLIST: tuple[str, ...] = (
    "amber", "anchor", "apple", "arctic", "arrow", "atlas", "aurora", "autumn",
    "bamboo", "beacon", "berry", "breeze", "bridge", "bronze", "canyon", "carbon",
    "castle", "cedar", "cipher", "citadel", "cloud", "clover", "cobalt", "comet",
    "compass", "copper", "coral", "cosmos", "crater", "crimson", "crystal", "cyber",
    "delta", "desert", "diamond", "dolphin", "dragon", "drift", "eagle", "echo",
    "eclipse", "emerald", "ember", "falcon", "feather", "fjord", "flame", "flint",
    "forest", "fossil", "frost", "galaxy", "garden", "garnet", "geyser", "glacier",
    "granite", "griffin", "harbor", "harvest", "haven", "hazel", "helium", "horizon",
    "indigo", "island", "ivory", "jasper", "jigsaw", "jungle", "kestrel", "kinetic",
    "lagoon", "lantern", "laurel", "legend", "lemon", "lichen", "lighthouse", "lotus",
    "lunar", "magnet", "maple", "marble", "meadow", "mercury", "meteor", "mirage",
    "monarch", "monolith", "mosaic", "mountain", "nebula", "nectar", "nickel", "nimbus",
    "nomad", "nordic", "nova", "oasis", "obsidian", "ocean", "octave", "olive",
    "onyx", "opal", "oracle", "orbit", "orchid", "osprey", "otter", "oxygen",
    "panther", "paradox", "pebble", "pelican", "pendulum", "pepper", "phantom", "phoenix",
    "pioneer", "planet", "platinum", "plume", "polar", "prism", "pulsar", "pyramid",
    "python", "quantum", "quartz", "quasar", "quiver", "radium", "rapids", "raven",
    "redwood", "reef", "relic", "ripple", "river", "rocket", "ruby", "saffron",
    "sapphire", "saturn", "scarlet", "sculptor", "sequoia", "shadow", "shield", "sierra",
    "silver", "solstice", "sonar", "spark", "spectrum", "sphinx", "spiral", "spruce",
    "starlight", "stealth", "stellar", "stone", "storm", "summit", "sundial", "sunrise",
    "talisman", "tangerine", "tempest", "terra", "thistle", "thunder", "tiger", "timber",
    "titanium", "topaz", "tornado", "torrent", "trident", "tundra", "tunnel", "turbulent",
    "umbrella", "unicorn", "uranium", "valley", "vanguard", "vector", "velvet", "venture",
    "vertex", "vibrant", "viking", "violet", "vortex", "voyager", "walnut", "warden",
    "waterfall", "whisper", "wildfire", "willow", "winter", "wolf", "zenith", "zephyr",
)


@dataclass
class PasswordSuggestion:
    label: str
    password: str
    description: str
    analysis: AnalysisResult


def _secure_shuffle(chars: list[str]) -> str:
    """Fisher-Yates shuffle using secrets.randbelow."""
    arr = list(chars)
    for i in range(len(arr) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        arr[i], arr[j] = arr[j], arr[i]
    return "".join(arr)


def generate_random_password(length: int = 16) -> str:
    """Generate a high-entropy random password containing all 4 character classes."""
    length = max(12, length)
    required = [
        secrets.choice(LOWERCASE),
        secrets.choice(UPPERCASE),
        secrets.choice(DIGITS),
        secrets.choice(SYMBOLS),
    ]
    full_pool = LOWERCASE + UPPERCASE + DIGITS + SYMBOLS
    rest = [secrets.choice(full_pool) for _ in range(length - len(required))]
    return _secure_shuffle(required + rest)


def generate_passphrase(num_words: int = 4) -> str:
    """Generate a memorable high-entropy Diceware-style passphrase."""
    num_words = max(4, num_words)
    words = [secrets.choice(WORDLIST) for _ in range(num_words)]
    # Capitalize one random word so all 4 character classes are satisfied naturally
    cap_idx = secrets.randbelow(len(words))
    words[cap_idx] = words[cap_idx].capitalize()
    separator = secrets.choice(["-", ".", "_", "!"])
    suffix_num = f"{secrets.randbelow(90) + 10}"
    suffix_sym = secrets.choice("!@#$%&*?")
    return f"{separator.join(words)}{separator}{suffix_num}{suffix_sym}"


def suggest_alternatives(base_password: str = "", count: int = 3) -> list[PasswordSuggestion]:
    """Return strong, varied password alternatives using CSPRNG."""
    candidates = [
        (
            "Strong Random (16 chars)",
            generate_random_password(16),
            "Balanced high-entropy password across all character classes.",
        ),
        (
            "Memorable Passphrase",
            generate_passphrase(4),
            "Four random dictionary words with mixed case, digits, and symbols — easy to remember, hard to crack.",
        ),
        (
            "Ultra-Strong (20 chars)",
            generate_random_password(20),
            "Maximum-strength 20-character key ideal for critical accounts or password managers.",
        ),
    ]

    suggestions: list[PasswordSuggestion] = []
    for label, pwd, desc in candidates[:count]:
        # Guarantee suggestion is never identical to the user's input
        while pwd == base_password:
            pwd = generate_random_password(16)
        suggestions.append(
            PasswordSuggestion(
                label=label,
                password=pwd,
                description=desc,
                analysis=analyze_password(pwd),
            )
        )
    return suggestions
