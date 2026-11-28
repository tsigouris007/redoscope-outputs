"""
regex_ast.py
============
A small, dependency-free, engine-independent regex parser.

This is *not* meant to be a full PCRE implementation. It supports the
subset of regex syntax that matters for ReDoS analysis (per the taxonomy
in PUFFERDOS, Sec. 2.1 / Sec. 4.2.1): literals, character classes,
concatenation, alternation, and quantifiers (greedy/lazy/possessive,
including bounded {m,n} forms). Backreferences are detected and rejected
(they fall outside regular languages and outside this tool's model, same
caveat the SoK paper raises about extended-regex features, Sec 2.1.2).

The output AST is independent of any single language's `re` module --
it only assumes PCRE-like syntax, which is what essentially every
mainstream backtracking engine uses (Sec 2.1.2 / 4.1 of the SoK paper).
"""
from __future__ import annotations
from dataclasses import dataclass, field
from typing import List, Optional, FrozenSet, Union

# --------------------------------------------------------------------------
# AST node types
# --------------------------------------------------------------------------

class Node:
    """Base class for all AST nodes."""
    pass


@dataclass
class Lit(Node):
    char: str
    ignorecase: bool = False   # stamped from an enclosing (?i) / (?i:...) scope


@dataclass
class AnyChar(Node):
    """`.` -- matches any character except newline (PCRE default)."""
    dotall: bool = False       # stamped from an enclosing (?s) / (?s:...) scope


@dataclass
class CharClass(Node):
    """A character class, e.g. [a-z], \\d, \\s, [^xyz]."""
    chars: FrozenSet[str] = field(default_factory=frozenset)   # explicit included chars
    ranges: tuple = ()                                          # tuple of (lo, hi) ord pairs
    negated: bool = False
    ignorecase: bool = False   # stamped from an enclosing (?i) / (?i:...) scope


@dataclass
class Anchor(Node):
    kind: str  # '^', '$', '\\b', '\\B'


@dataclass
class Lookaround(Node):
    """Zero-width assertion: (?=...), (?!...), (?<=...), (?<!...).
    Treated as opaque/zero-width for matching-cost analysis -- this is a
    known simplification (see SoK Sec 2.1.2 on E-regex extensions, and
    PUFFERDOS Sec 5.5 'External Validity' which notes lookarounds can
    alter adjacent LE alphabets via zero-width assertions)."""
    positive: bool
    behind: bool
    body: Node


@dataclass
class Backreference(Node):
    name_or_index: str


@dataclass
class Concat(Node):
    parts: List[Node] = field(default_factory=list)


@dataclass
class Alternation(Node):
    branches: List[Node] = field(default_factory=list)


@dataclass
class Group(Node):
    child: Node
    capturing: bool = True
    name: Optional[str] = None
    index: Optional[int] = None   # 1-based capture index (for backreferences)


@dataclass
class AtomicGroup(Node):
    """Atomic group `(?>...)`: once it matches, internal alternatives are
    not revisited during later backtracking."""
    child: Node


@dataclass
class Quantifier(Node):
    child: Node
    min: int = 0
    max: Optional[int] = None   # None == unbounded
    lazy: bool = False
    possessive: bool = False


class RegexSyntaxError(ValueError):
    pass


class UnsupportedFeature(ValueError):
    """Raised for backreferences etc. that fall outside this tool's model."""
    pass


# --------------------------------------------------------------------------
# Parser (recursive descent)
# --------------------------------------------------------------------------

_CLASS_ESCAPES = {
    'd': (frozenset('0123456789'), (), False),
    'D': (frozenset('0123456789'), (), True),
    'w': (frozenset('_'), ((ord('a'), ord('z')), (ord('A'), ord('Z')), (ord('0'), ord('9'))), False),
    'W': (frozenset('_'), ((ord('a'), ord('z')), (ord('A'), ord('Z')), (ord('0'), ord('9'))), True),
    's': (frozenset(' \t\n\r\f\v'), (), False),
    'S': (frozenset(' \t\n\r\f\v'), (), True),
}

_SIMPLE_ESCAPES = {
    'n': '\n', 't': '\t', 'r': '\r', 'f': '\f', 'v': '\v', '0': '\0',
}


class Parser:
    def __init__(self, pattern: str, allow_backref: bool = False):
        self.s = pattern
        self.i = 0
        self.n = len(pattern)
        self.group_counter = 0
        self.allow_backref = allow_backref
        # Currently-active inline flag scope (set by (?i)/(?s) globally or by
        # (?i:...)/(?s:...) within a subtree); stamped onto leaf nodes.
        self.flag_i = False
        self.flag_s = False

    # -- node factories (stamp the active inline-flag scope) ---------------
    def _mk_lit(self, ch: str) -> "Lit":
        return Lit(ch, ignorecase=self.flag_i)

    def _mk_any(self) -> "AnyChar":
        return AnyChar(dotall=self.flag_s)

    def _mk_class(self, chars, ranges, negated) -> "CharClass":
        return CharClass(chars=chars, ranges=ranges, negated=negated,
                         ignorecase=self.flag_i)

    # -- low level helpers -------------------------------------------------
    def _peek(self) -> Optional[str]:
        return self.s[self.i] if self.i < self.n else None

    def _eat(self, ch: Optional[str] = None) -> str:
        if self.i >= self.n:
            raise RegexSyntaxError(f"Unexpected end of pattern at {self.i}")
        c = self.s[self.i]
        if ch is not None and c != ch:
            raise RegexSyntaxError(f"Expected '{ch}' at {self.i}, got '{c}'")
        self.i += 1
        return c

    # -- grammar -------------------------------------------------------
    def parse(self) -> Node:
        node = self._alternation()
        if self.i != self.n:
            raise RegexSyntaxError(f"Unconsumed input at {self.i}: {self.s[self.i:]!r}")
        return node

    def _alternation(self) -> Node:
        branches = [self._concat()]
        while self._peek() == '|':
            self._eat('|')
            branches.append(self._concat())
        if len(branches) == 1:
            return branches[0]
        return Alternation(branches)

    def _concat(self) -> Node:
        parts: List[Node] = []
        while self.i < self.n and self._peek() not in ('|', ')'):
            parts.append(self._quantified_atom())
        if len(parts) == 1:
            return parts[0]
        return Concat(parts)

    def _quantified_atom(self) -> Node:
        atom = self._atom()
        return self._maybe_quantify(atom)

    def _maybe_quantify(self, atom: Node) -> Node:
        c = self._peek()
        if c == '*':
            self._eat()
            q = Quantifier(atom, 0, None)
        elif c == '+':
            self._eat()
            q = Quantifier(atom, 1, None)
        elif c == '?':
            self._eat()
            q = Quantifier(atom, 0, 1)
        elif c == '{':
            save = self.i
            try:
                q = self._curly_quantifier(atom)
            except RegexSyntaxError:
                # Not a real quantifier (e.g. literal '{' as text) -> rewind
                self.i = save
                return atom
        else:
            return atom
        # lazy / possessive modifier
        if self._peek() == '?':
            self._eat()
            q.lazy = True
        elif self._peek() == '+':
            self._eat()
            q.possessive = True
        return q

    def _curly_quantifier(self, atom: Node) -> Quantifier:
        self._eat('{')
        digits1 = ''
        while self._peek() is not None and self._peek().isdigit():
            digits1 += self._eat()
        if self._peek() == ',':
            self._eat(',')
            digits2 = ''
            while self._peek() is not None and self._peek().isdigit():
                digits2 += self._eat()
            self._eat('}')
            lo = int(digits1) if digits1 else 0
            hi = int(digits2) if digits2 else None
            return Quantifier(atom, lo, hi)
        else:
            self._eat('}')
            if not digits1:
                raise RegexSyntaxError("empty {} quantifier")
            n = int(digits1)
            return Quantifier(atom, n, n)

    def _atom(self) -> Node:
        c = self._peek()
        if c == '(':
            return self._group()
        if c == '[':
            return self._char_class()
        if c == '.':
            self._eat()
            return self._mk_any()
        if c == '^':
            self._eat()
            return Anchor('^')
        if c == '$':
            self._eat()
            return Anchor('$')
        if c == '\\':
            return self._escape()
        # plain literal
        self._eat()
        return self._mk_lit(c)

    def _apply_inline_flags(self, flag_chars: str):
        """Apply `(?aiLmsux-imsx)` flag letters to the current scope, returning
        the previous (flag_i, flag_s) so a scoped group can restore them."""
        prev = (self.flag_i, self.flag_s)
        add, _, sub = flag_chars.partition('-')
        if 'i' in add:
            self.flag_i = True
        if 's' in add:
            self.flag_s = True
        if 'i' in sub:
            self.flag_i = False
        if 's' in sub:
            self.flag_s = False
        return prev

    def _group(self) -> Node:
        self._eat('(')
        name = None
        capturing = True
        if self._peek() == '?':
            self._eat('?')
            c = self._peek()
            if c == ':':
                self._eat(':')
                capturing = False
            elif c == '>':
                self._eat('>')
                body = self._alternation()
                self._eat(')')
                return AtomicGroup(body)
            elif c in ('=', '!'):
                self._eat()
                body = self._alternation()
                self._eat(')')
                return Lookaround(positive=(c == '='), behind=False, body=body)
            elif c == '<' and self.s[self.i:self.i + 2] in ('<=', '<!'):
                self._eat('<')
                sign = self._eat()  # '=' or '!'
                body = self._alternation()
                self._eat(')')
                return Lookaround(positive=(sign == '='), behind=True, body=body)
            elif c == '#':
                # Inline comment (?#...) -- valid in both verbose and normal
                # mode; matches nothing. Consume to the closing paren.
                self._eat('#')
                while self._peek() is not None and self._peek() != ')':
                    self._eat()
                self._eat(')')
                return Concat([])
            elif c in ('P', '<'):
                if c == 'P':
                    self._eat('P')
                    if self._peek() == '=':
                        # (?P=name): Python-style named backreference. Model it
                        # exactly like \k<name> (a Backreference node) so the
                        # certifier can reason about it instead of bailing.
                        self._eat('=')
                        nm = ''
                        while self._peek() is not None and self._peek() != ')':
                            nm += self._eat()
                        self._eat(')')
                        if self.allow_backref:
                            return Backreference(nm)
                        raise UnsupportedFeature("Named backreferences are not supported")
                self._eat('<')
                nm = ''
                while self._peek() != '>':
                    nm += self._eat()
                self._eat('>')
                name = nm
                capturing = True
            else:
                # Inline flags: (?aiLmsux) applies globally to the rest of the
                # pattern; (?aiLmsux-imsx:...) applies only within the group.
                flag_chars = ''
                while self._peek() is not None and self._peek() not in (':', ')'):
                    flag_chars += self._eat()
                if self._peek() == ':':
                    self._eat(':')
                    prev = self._apply_inline_flags(flag_chars)
                    body = self._alternation()
                    self._eat(')')
                    self.flag_i, self.flag_s = prev      # restore: scoped only
                    return Group(body, capturing=False)
                else:
                    self._eat(')')
                    self._apply_inline_flags(flag_chars)  # global: keep it set
                    return Concat([])
        idx = None
        if capturing:
            self.group_counter += 1
            idx = self.group_counter   # numbered by opening-paren order
        body = self._alternation()
        self._eat(')')
        return Group(body, capturing=capturing, name=name, index=idx)

    def _char_class(self) -> Node:
        self._eat('[')
        negated = False
        if self._peek() == '^':
            self._eat('^')
            negated = True
        chars = set()
        ranges = []
        first = True
        while True:
            c = self._peek()
            if c is None:
                raise RegexSyntaxError("Unterminated character class")
            if c == ']' and not first:
                self._eat(']')
                break
            first = False
            if c == ']':
                self._eat()
                chars.add(']')
                continue
            if c == '\\':
                self._eat('\\')
                e = self._eat()
                if e in _CLASS_ESCAPES:
                    inc_chars, inc_ranges, neg = _CLASS_ESCAPES[e]
                    if neg:
                        # crude: materialise negated class-escape as a
                        # universal-minus marker by adding a sentinel range
                        ranges.append(('NEG', inc_chars, inc_ranges))
                    else:
                        chars |= inc_chars
                        ranges.extend(inc_ranges)
                    continue
                lo = _SIMPLE_ESCAPES.get(e, e)
            else:
                self._eat()
                lo = c
            if self._peek() == '-' and self.i + 1 < self.n and self.s[self.i + 1] != ']':
                self._eat('-')
                hc = self._peek()
                if hc == '\\':
                    self._eat('\\')
                    he = self._eat()
                    hi = _SIMPLE_ESCAPES.get(he, he)
                else:
                    self._eat()
                    hi = hc
                ranges.append((ord(lo), ord(hi)))
            else:
                chars.add(lo)
        return self._mk_class(frozenset(chars), tuple(ranges), negated)

    def _escape(self) -> Node:
        self._eat('\\')
        e = self._eat()
        if e in _CLASS_ESCAPES:
            inc_chars, inc_ranges, neg = _CLASS_ESCAPES[e]
            return self._mk_class(inc_chars, inc_ranges, neg)
        if e == 'b':
            return Anchor('\\b')
        if e == 'B':
            return Anchor('\\B')
        if e.isdigit():
            if self.allow_backref:
                return Backreference(e)
            raise UnsupportedFeature(
                f"Backreference \\{e} is not supported by this tool's model "
                f"(falls outside regular languages -- see SoK Sec 2.1.2)")
        if e == 'k':  # named backreference \k<name>
            if self.allow_backref and self._peek() in ('<', '{', "'"):
                close = {'<': '>', '{': '}', "'": "'"}[self._eat()]
                nm = ''
                while self._peek() is not None and self._peek() != close:
                    nm += self._eat()
                self._eat(close)
                return Backreference(nm)
            raise UnsupportedFeature("Named backreferences are not supported")
        return self._mk_lit(_SIMPLE_ESCAPES.get(e, e))


def strip_verbose(pattern: str) -> str:
    """Remove the insignificant whitespace and ``#`` comments that
    ``re.VERBOSE`` / ``(?x)`` ignore, yielding an equivalent compact pattern
    the parser can handle correctly.

    Without this, a verbose-mode regex like ``\\s*  # leading ws\\n  <...>``
    is parsed with its layout whitespace and comment text treated as literal
    characters -- a real source of false positives (see scanner.py). We mirror
    CPython's rule: whitespace is ignored, and ``#`` starts a comment to
    end-of-line, EXCEPT inside a character class or when escaped."""
    out = []
    i, n = 0, len(pattern)
    in_class = False
    while i < n:
        ch = pattern[i]
        if ch == '\\' and i + 1 < n:           # keep escapes verbatim
            out.append(ch)
            out.append(pattern[i + 1])
            i += 2
            continue
        if in_class:
            out.append(ch)
            if ch == ']':
                in_class = False
            i += 1
            continue
        if ch == '[':
            in_class = True
            out.append(ch)
            i += 1
            continue
        if ch in ' \t\n\r\f\v':                # ignored layout whitespace
            i += 1
            continue
        if ch == '#':                          # comment to end of line
            while i < n and pattern[i] != '\n':
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def parse(pattern: str, allow_backref: bool = False) -> Node:
    return Parser(pattern, allow_backref=allow_backref).parse()


# --------------------------------------------------------------------------
# Alphabet computation  (PUFFERDOS Definition 1: Sigma(LE))
# --------------------------------------------------------------------------
# We model an alphabet symbolically rather than materialising full Unicode:
#   - FINITE alphabets carry an explicit set of characters they match.
#   - UNIVERSAL alphabets ("matches almost anything") carry the set of
#     characters they explicitly EXCLUDE (e.g. '.', \D, \W, \S, negated
#     classes). This keeps overlap-checking cheap and exact for the
#     common cases that show up in real vulnerable regexes.

PRINTABLE_SAMPLE = [chr(c) for c in range(0x21, 0x7f)]  # ASCII printable, excl space


@dataclass
class Alphabet:
    universal: bool
    chars: FrozenSet[str]   # included set (finite) or excluded set (universal)

    @staticmethod
    def empty() -> "Alphabet":
        return Alphabet(False, frozenset())

    @staticmethod
    def finite(chars) -> "Alphabet":
        return Alphabet(False, frozenset(chars))

    @staticmethod
    def universal_minus(excluded) -> "Alphabet":
        return Alphabet(True, frozenset(excluded))

    def is_empty(self) -> bool:
        return (not self.universal) and len(self.chars) == 0

    def overlaps(self, other: "Alphabet") -> bool:
        if self.is_empty() or other.is_empty():
            return False
        if not self.universal and not other.universal:
            return bool(self.chars & other.chars)
        if self.universal and other.universal:
            return True  # two near-universal sets virtually always overlap
        finite, univ = (self, other) if not self.universal else (other, self)
        return bool(finite.chars - univ.chars)

    def intersection_repr(self, other: "Alphabet") -> Optional[str]:
        """Return one concrete character in the intersection, if any."""
        if not self.overlaps(other):
            return None
        if not self.universal and not other.universal:
            return sorted(self.chars & other.chars)[0]
        finite, univ = (self, other) if not self.universal else (other, self)
        cand = sorted(finite.chars - univ.chars)
        if cand:
            return cand[0]
        return None

    def shortest_member(self) -> str:
        """A single representative character this alphabet matches."""
        if not self.universal:
            if self.chars:
                return sorted(self.chars)[0]
            return 'a'
        for c in PRINTABLE_SAMPLE:
            if c not in self.chars:
                return c
        return '\x01'

    def excludes(self, ch: str) -> bool:
        if self.universal:
            return ch in self.chars
        return ch not in self.chars

    def __repr__(self):
        if self.universal:
            return f"Alphabet(ALL - {sorted(self.chars)[:8]}...)"
        return f"Alphabet({sorted(self.chars)[:8]}{'...' if len(self.chars) > 8 else ''})"


def char_class_alphabet(node: CharClass) -> Alphabet:
    included = set(node.chars)
    excluded_acc = set()
    has_neg_escape = False
    for r in node.ranges:
        if isinstance(r, tuple) and len(r) == 2 and isinstance(r[0], int):
            lo, hi = r
            # cap materialisation size for sanity
            included |= {chr(c) for c in range(lo, min(hi, lo + 2000) + 1)}
        elif isinstance(r, tuple) and r and r[0] == 'NEG':
            # a negated class-escape (\D, \W, \S) nested inside a class
            has_neg_escape = True
            _, inc_chars, inc_ranges = r
            excluded_acc |= set(inc_chars)
            for lo, hi in inc_ranges:
                excluded_acc |= {chr(c) for c in range(lo, min(hi, lo + 2000) + 1)}
    if has_neg_escape and not included:
        alpha = Alphabet.universal_minus(excluded_acc)
    else:
        alpha = Alphabet.finite(included)
    if node.negated:
        if alpha.universal:
            # NOT(ALL - excluded) = excluded (finite) -- rare in practice
            alpha = Alphabet.finite(alpha.chars)
        else:
            alpha = Alphabet.universal_minus(alpha.chars)
    return alpha


def node_alphabet(node: Node) -> Alphabet:
    """The set of characters `node` can consume at the position it matches
    (an over-approximation for compound nodes -- safe / conservative for
    detection purposes, matching the trade-off heuristic-based detectors
    make per SoK Sec 3.1.1)."""
    if isinstance(node, Lit):
        return Alphabet.finite({node.char})
    if isinstance(node, AnyChar):
        return Alphabet.universal_minus({'\n'})
    if isinstance(node, CharClass):
        return char_class_alphabet(node)
    if isinstance(node, (Anchor, Lookaround)):
        return Alphabet.empty()  # zero-width
    if isinstance(node, Backreference):
        return Alphabet.empty()
    if isinstance(node, (Group, AtomicGroup)):
        return node_alphabet(node.child)
    if isinstance(node, Quantifier):
        if node.max == 0:
            return Alphabet.empty()
        return node_alphabet(node.child)
    if isinstance(node, Concat):
        a = Alphabet.empty()
        for p in node.parts:
            a = union_alphabet(a, node_alphabet(p))
        return a
    if isinstance(node, Alternation):
        a = Alphabet.empty()
        for b in node.branches:
            a = union_alphabet(a, node_alphabet(b))
        return a
    return Alphabet.empty()


def node_min_string(node: Node, cap: int = 6) -> str:
    """A short concrete string that `node` can match -- used to build
    candidate repetition units for EOL branches (e.g. for branch "ab" this
    returns "ab"; for a char class it returns one representative char).
    This is a best-effort literal witness, not a full semantic evaluator."""
    if isinstance(node, Lit):
        return node.char
    if isinstance(node, AnyChar):
        return 'x'
    if isinstance(node, CharClass):
        return char_class_alphabet(node).shortest_member()
    if isinstance(node, (Anchor, Lookaround, Backreference)):
        return ''
    if isinstance(node, (Group, AtomicGroup)):
        return node_min_string(node.child, cap)
    if isinstance(node, Quantifier):
        if node.max == 0:
            return ''
        reps = node.min if node.min > 0 else (1 if node.max is None or node.max > 0 else 0)
        reps = min(reps, cap) or (1 if node.min == 0 else 0)
        return node_min_string(node.child, cap) * reps
    if isinstance(node, Concat):
        return ''.join(node_min_string(p, cap) for p in node.parts)[:cap]
    if isinstance(node, Alternation):
        # shortest branch is the most generally useful witness
        cands = [node_min_string(b, cap) for b in node.branches]
        return min(cands, key=len) if cands else ''
    return ''


def union_alphabet(a: Alphabet, b: Alphabet) -> Alphabet:
    if a.is_empty():
        return b
    if b.is_empty():
        return a
    if not a.universal and not b.universal:
        return Alphabet.finite(a.chars | b.chars)
    if a.universal and b.universal:
        return Alphabet.universal_minus(a.chars & b.chars)
    finite, univ = (a, b) if not a.universal else (b, a)
    return Alphabet.universal_minus(univ.chars - finite.chars)
