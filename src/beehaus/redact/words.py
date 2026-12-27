"""Secret names, harmless words, placeholders, budgets, and command flag tables."""

from __future__ import annotations

import sys
from typing import NamedTuple

WORK_LIMIT_FACTOR = 24
WS_CHARS = " \t"
TOO_COMPLEX_MARKER = "[removed: TOO_COMPLEX]"


class LineBudget:
    """Per-line bounded character-work counter linked to a document WorkBudget."""

    __slots__ = ("limit", "touches", "parent")

    def __init__(self, line_len: int, parent: WorkBudget) -> None:
        """Initialize a fresh per-line work budget proportional to line length."""
        self.limit = max(64, line_len * parent.factor)
        self.touches = 0
        self.parent = parent

    def touch(self, count: int) -> bool:
        """Record touched characters on this line and return True while within limit."""
        if count > 0:
            self.touches += count
            self.parent.touches += count
        return self.touches <= self.limit

    def remaining(self) -> int:
        """Return remaining character budget before this line becomes too complex."""
        left = self.limit - self.touches
        return left if left > 0 else 0

    def is_exhausted(self) -> bool:
        """Return True once this line has exceeded its work limit."""
        return self.touches > self.limit


class WorkBudget:
    """Document-level work accumulator shared by isolated per-line budgets."""

    __slots__ = ("factor", "touches")

    def __init__(self, factor: int | None = None) -> None:
        """Initialize document work accounting with the configured factor."""
        self.factor = WORK_LIMIT_FACTOR if factor is None else factor
        self.touches = 0


def fail_line_if_over(
    lines: list[str],
    failed: list[bool],
    idx: int,
    eol: str,
    budget: LineBudget,
    count: int = 0,
) -> bool:
    """Touch count chars on budget; if over limit, redact line as TOO_COMPLEX."""
    if count > 0:
        budget.touch(count)
    if budget.is_exhausted():
        lines[idx] = TOO_COMPLEX_MARKER + eol
        failed[idx] = True
        return True
    return False


class CommandFlag(NamedTuple):
    """Describe one CLI command and its password flag shape."""

    command: str
    flag: str
    glued: bool
    user_colon_pass: bool = False
    one_shot: bool = False
    line_continue: bool = True


COMMAND_FLAGS: tuple[CommandFlag, ...] = (
    CommandFlag("mysql", "-p", glued=True),
    CommandFlag("mysqldump", "-p", glued=True),
    CommandFlag("mariadb", "-p", glued=True),
    CommandFlag("sshpass", "-p", glued=False, one_shot=True, line_continue=False),
    CommandFlag(
        "curl",
        "-u",
        glued=False,
        user_colon_pass=True,
        line_continue=True,
    ),
    CommandFlag("docker login", "-p", glued=False),
    CommandFlag("podman login", "-p", glued=False),
    CommandFlag("redis-cli", "-a", glued=False),
    CommandFlag("mongosh", "-p", glued=False),
    CommandFlag("ldapsearch", "-w", glued=False),
    CommandFlag("az login", "-p", glued=False),
)


_GLUED_PW: tuple[str, ...] = (
    "password",
    "passwd",
    "passphrase",
    "secret",
    "passwort",
    "kennwort",
    "contraseña",
    "contrasena",
    "senha",
)
_GLUED_KEY_PREFIXES: tuple[str, ...] = (
    "api",
    "access",
    "account",
    "private",
    "auth",
    "encryption",
    "signing",
    "secret",
)

SECRET_NAMES: dict[str, frozenset[str] | tuple[str, ...]] = {
    "password_words": (frozenset(_GLUED_PW) - {"passphrase"})
    | frozenset(
        (
            "pwd pw secrets palavrapasse clave motdepasse mdp "
            "geheimwort paroladordine chiave"
        ).split()
    ),
    "phrase_words": frozenset({"passphrase", "mnemonic"}),
    "phrase_pairs": frozenset(
        {"seed phrase", "recovery phrase", "mnemonic phrase"}
    ),
    "multi_pw": frozenset(
        {
            "palavra passe",
            "mot de passe",
            "parola d'ordine",
            "parola d ordine",
            "parola chiave",
        }
    ),
    "single_words": frozenset(
        (
            "pass token credential credentials "
            "sharedaccesskey sharedaccesssignature"
        ).split()
    ),
    "key_prefixes": frozenset(_GLUED_KEY_PREFIXES)
    | frozenset("client tls master app deploy openai".split()),
    "aws_names": frozenset(
        {"aws_secret_access_key", "aws_secret_key", "secret_access_key"}
    ),
    "glued_pw": _GLUED_PW,
    "glued_extra": ("credential",) + tuple(f"{p}key" for p in _GLUED_KEY_PREFIXES),
    "non_pass": frozenset(
        (
            "bypass compass surpass trespass encompass overpass underpass "
            "lowpass highpass bandpass allpass multipass singlepass "
            "onepass twopass"
        ).split()
    ),
    "counting": (
        "tokeniz",
        "maxtoken",
        "mintoken",
        "tokencount",
        "tokenlimit",
        "tokenbudget",
        "tokensize",
        "tokenlen",
        "tokenusage",
        "tokenrate",
        "tokencost",
        "numtoken",
        "totaltoken",
        "prompttoken",
        "completiontoken",
        "inputtoken",
        "outputtoken",
        "contexttoken",
        "secretsmanager",
        "secretmanager",
        "secretstore",
    ),
    "non_mods": frozenset(
        (
            "max min count counts limit limits budget size length len num "
            "number total used usage remaining avg average window chunk "
            "overlap rate cost price ttl expiry expires timeout lifetime "
            "duration interval retries attempts policy regex pattern header "
            "label placeholder type format encoding algorithm alg file path "
            "dir url uri endpoint version"
        ).split()
    ),
    "non_last": frozenset(
        (
            "id ids arn ref env var name field param enabled disabled "
            "required optional mode status state"
        ).split()
    ),
}

PLACEHOLDER_LITERALS: frozenset[str] = frozenset(
    {"changeme", "change_me", "change-me", "placeholder", "example", "redacted"}
)

# Type names with a digit inside, so that they do not look like a random value.
_TYPED_ARRAY_WORDS: frozenset[str] = frozenset(
    "int8array uint8array uint8clampedarray int16array uint16array int32array uint32array "
    "float32array float64array bigint64array biguint64array".split()
)

NON_SECRET_WORDS: frozenset[str] = PLACEHOLDER_LITERALS | _TYPED_ARRAY_WORDS | frozenset(
    (
        "hash input await new yield return async typeof instanceof delete throw raise "
        "import from export function lambda class const let var "
        "this self super static public private protected readonly required "
        "optional nullable none null true false string enabled disabled "
        "undefined nil empty unset str bytes byte int integer float double "
        "number bool boolean char object array list dict map set tuple "
        "any void never unknown expected secretstr secretstring secretbytes "
        "securestring passwordfield charfield textfield stringfield "
        "authentication authorization credentials hidden masked hashed "
        "salted encrypted plaintext cleartext prompt interactive auto "
        "manual inherit default text oauth oauth2 oidc saml ldap kerberos "
        "scram md5 bcrypt argon2 argon2id pbkdf2 scrypt sha256 sha512 hmac "
        "rs256 hs256 es256 ed25519 rsa ecdsa pkcs8 pem der jwk jwks jwt "
        "bearer basic digest cookie header query body form json yaml toml "
        "xml env file vault kms keychain keyring secret password passphrase "
        "token value missing invalid expired revoked rotated changed "
        "updated stored saved verified validated present absent incorrect "
        "different identical available mandatory sensitive correct volatile "
        "immutable invisible complex strong unique random secure simple "
        "lengthy strict automatic scheme same-origin include omit"
    ).split()
)

PLACEHOLDER_SECRET_WORDS: frozenset[str] = frozenset(
    (
        "key token secret password passwd pass pwd pw passphrase "
        "credential credentials bearer jwt"
    ).split()
)

PLACEHOLDER_ALLOWED_WORDS: frozenset[str] = PLACEHOLDER_SECRET_WORDS | frozenset(
    (
        "api access private client auth encryption signing webhook basic "
        "here value goes new real actual own personal app service project "
        "account user db database github gitlab openai anthropic stripe "
        "slack aws google npm pypi telegram huggingface session refresh "
        "bot master"
    ).split()
)

PROSE_SUFFIXES: tuple[str, ...] = (
    "ed",
    "ing",
    "ly",
    "tion",
    "sion",
    "ment",
    "ness",
    "ible",
    "able",
    "ious",
    "eous",
    "tive",
    "sive",
    "ical",
    "ally",
    "less",
)

UI_MESSAGE_STARTERS: frozenset[str] = frozenset(
    {"must", "should", "please", "enter", "invalid", "cannot"}
)

UI_MESSAGE_WORDS: frozenset[str] = UI_MESSAGE_STARTERS | frozenset(
    (
        "contain contains include includes require requires required "
        "incorrect missing provide characters letters digits numbers "
        "symbols minimum maximum least between empty error warning failed "
        "and or the is are to be not your this that for with of"
    ).split()
)

TABLE_HEADER_WORDS: frozenset[str] = frozenset(
    (
        "value values type types description default defaults required "
        "optional example examples notes note format status meaning source "
        "env environment variable setting field key name parameter param "
        "column"
    ).split()
)

_PROSE_STOP_WORDS: frozenset[str] = frozenset(
    "a an are at for in is on the to using was were with".split()
)

NETRC_SKIP_WORDS: frozenset[str] = _PROSE_STOP_WORDS | frozenset(
    "without via and or your my our their by from into as".split()
)

AUTH_PROSE_SCHEMES: frozenset[str] = _PROSE_STOP_WORDS | frozenset(
    (
        "not see of use no yes must should can may will if when only "
        "required optional disabled enabled failed error missing invalid "
        "denied granted none null true false check please ensure set add "
        "pass"
    ).split()
)

KNOWN_AUTH_SCHEMES: frozenset[str] = frozenset(
    (
        "token apikey api-key api_key key bot digest oauth oauth2 "
        "aws4-hmac-sha256 hawk hmac signature negotiate ntlm hoba "
        "mutual scram-sha-1 scram-sha-256 vapid dpop gnap ssws "
        "sharedkey sharedkeylite flyv1 accesstoken apitoken pat "
        "client-id session"
    ).split()
)

_INIT_COMMAND_FLAGS = COMMAND_FLAGS
_INIT_SECRET_NAMES = SECRET_NAMES


def active_command_flags() -> tuple[CommandFlag, ...]:
    """Return the active COMMAND_FLAGS tuple, honoring monkeypatches on either module."""
    pkg = sys.modules.get("beehaus.redact")
    if pkg is not None:
        pkg_val = getattr(pkg, "COMMAND_FLAGS", _INIT_COMMAND_FLAGS)
        if pkg_val is not _INIT_COMMAND_FLAGS:
            return pkg_val
    return COMMAND_FLAGS


def active_secret_names() -> dict[str, frozenset[str] | tuple[str, ...]]:
    """Return the active SECRET_NAMES dict, honoring monkeypatches on either module."""
    pkg = sys.modules.get("beehaus.redact")
    if pkg is not None:
        pkg_val = getattr(pkg, "SECRET_NAMES", _INIT_SECRET_NAMES)
        if pkg_val is not _INIT_SECRET_NAMES:
            return pkg_val
    return SECRET_NAMES


def secret_names_signature(
    names: dict[str, frozenset[str] | tuple[str, ...]],
) -> tuple[tuple[str, int, int], ...]:
    """Build a cheap identity-and-length signature for detecting SECRET_NAMES changes."""
    return tuple((key, id(val), len(val)) for key, val in sorted(names.items()))
