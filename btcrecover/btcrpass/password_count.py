# password_count.py -- calculates how many passwords a search will try
#
# This file is part of btcrecover.
#
# btcrecover is free software: you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; either version
# 2 of the License, or (at your option) any later version.
#
# btcrecover is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see http://www.gnu.org/licenses/

"""Calculates how many passwords a search will try, without generating them.

:func:`calculate` works on the same state that ``_engine.password_generator()``
uses (after ``parse_arguments()``), and must be kept in step with it. It has
three parts:

* Tokenlists are counted exactly with combinatorics: the lines are merged one
  after the other into a table of "how many tokens have been chosen, of which
  kinds" -> "in how many ways". This covers optional and required lines, anchors,
  tokens that are repeated in the file, blocks of seed words, and wildcards.
* Typos are counted for one password at a time, from its length and characters,
  also without generating them. If the base passwords differ, this is averaged
  over a random sample of them. Length limits and regular expressions, which
  depend on the password too, are handled the same way.
* Passwordlists are counted by their lines.

What isn't taken into account is that different guesses can produce the same
password (e.g. tokens "a" and "aa"). Such duplicates are only tried once if the
full duplicate check is on, so then the result is slightly too high.

Anything which can't be calculated well raises :exc:`CountingRequired`, and the
passwords have to be counted by generating them.
"""

import collections
import functools
import itertools
import math
import os
import random
import typing

from .. import text_files
from . import _engine


class CountingRequired(Exception):
    """The passwords can't be calculated; the message is the reason why. (There
    is no message if there are just so few of them that counting is quick.)"""


class PasswordsCount(typing.NamedTuple):
    total: int      # the passwords which will be tried, including those skipped by --skip
    is_exact: bool  # False if it's an approximation
    work: int       # about how many guesses would be generated in order to count them


    def format(self, number):
        """Return a part of the total as a string, which stays readable no matter how large it is"""
        about = "" if self.is_exact else "about "
        if number < 10 ** 15:
            return "{}{:,}".format(about, number)
        exponent = math.floor(math.log10(number))
        return "{}{:.2f}e+{}".format(about, number // 10 ** (exponent - 2) / 100, exponent)


MIN_PASSWORDS = 1000000            # counting fewer than this is quick, and it's always exact

# Limits which keep the calculation itself fast
MAX_MERGE_STEPS = 2000000          # steps to calculate a tokenlist
MAX_TABLE_SIZE  = 50000            # different kinds of token combinations
MIN_SAMPLES     = 500
PILOT_SAMPLES   = 25               # for a first estimate of whether there are enough passwords
MAX_SAMPLES     = 5000
GOOD_ERROR      = 0.01             # stop sampling once the standard error is below this
MAX_ERROR       = 0.10             # the largest acceptable standard error
MAX_FILE_IN_RAM = 32 * 1024 * 1024  # larger passwordlists are sampled instead of being loaded


################################### Wildcards ###################################

def _wildcard_lengths(match):
    maxlen = int(match.group("max") or 1)
    return int(match.group("min") or maxlen), maxlen


def _sum_of_powers(base, first, last):
    """Return base**first + ... + base**last"""
    if base == 1:
        return last - first + 1
    return (base ** (last + 1) - base ** first) // (base - 1)


def _same_value_wildcard_items(name):
    # %e and %f have the same value everywhere they're used in a password
    items = _engine.wildcard_sets[name]
    if any("%" in item for item in items):
        raise CountingRequired("the custom list for %" + name + " contains wildcards")
    return items


def _check_backreference(match):
    if match.group("bfile"):
        raise CountingRequired("a wildcard uses a map file")


class _TextWildcards(typing.NamedTuple):
    expansions: int      # ignores the effects listed below
    same_value: tuple    # which of %e and %f are present
    is_contracting: bool  # contracts neighboring text, which might not be in this token
    is_exact: bool


@functools.lru_cache(maxsize = 4096)
def _scan_wildcards(text):
    """Count the expansions of a token without knowing what's next to it."""
    same_value = ()
    for name in "ef":
        pieces = _engine.split_at_same_value_wildcard(text, "%" + name)
        if len(pieces) > 1:
            same_value += (name,)
            text        = "".join(pieces)
    expansions     = 1
    is_contracting = False
    is_exact       = True
    while "%" in text:
        match  = _engine.get_wildcard_re().search(text)
        text   = text[match.end():]
        minlen, maxlen = _wildcard_lengths(match)
        if match.group("bref"):
            _check_backreference(match)
            expansions *= maxlen - minlen + 1
            is_exact    = is_exact and minlen == maxlen  # there are fewer if the text before it is too short
        elif match.group("type") in ("<", ">", "-"):
            is_contracting = True
        else:
            expansions *= _sum_of_powers(len(_engine.get_expanding_wildcard_set(match)), minlen, maxlen)
    return _TextWildcards(expansions, same_value, is_contracting, is_exact)


def _contractions(match, prefix, postfix):
    """Yield the possible (chars removed on the left, on the right); see expand_wildcards_generator()"""
    minlen, maxlen = _wildcard_lengths(match)
    kind      = match.group("type")
    max_left  = len(prefix) if kind in "<-" else 0
    max_right = 0
    if kind in ">-":
        max_right = postfix.find("%")
        if max_right == -1:
            max_right = len(postfix)
    for total in range(minlen, min(maxlen, max_left + max_right) + 1):
        for right in range(max(0, total - max_left), min(total, max_right) + 1):
            yield total - right, right


def count_expansions(text):
    """Return the number of passwords expand_wildcards_generator() creates from a complete password."""
    # At its start, there's nothing which a backreference could copy
    while (match := _engine.get_wildcard_re().match(text)) and match.group("bref"):
        text = text[match.end():]
    return _count_expansions(text)


def _count_expansions(text):
    scanned = _scan_wildcards(text)
    if not scanned.is_contracting:
        total = scanned.expansions
        for name in scanned.same_value:
            total *= len(_same_value_wildcard_items(name))
        return total

    for name in scanned.same_value:
        pieces = _engine.split_at_same_value_wildcard(text, "%" + name)
        return sum(_count_expansions(item.join(pieces)) for item in _same_value_wildcard_items(name))
    match   = _engine.get_wildcard_re().search(text)
    postfix = text[match.end():]
    if not match.group("bref") and match.group("type") in ("<", ">", "-"):
        return sum(_count_expansions(postfix[right:])
                   for left, right in _contractions(match, text[:match.start()], postfix))
    return _scan_wildcards(match.group()).expansions * _count_expansions(postfix)


def _random_expansion(text, rng):
    """Return one of the passwords expand_wildcards_generator() creates; all are equally likely."""
    for name in "ef":
        pieces = _engine.split_at_same_value_wildcard(text, "%" + name)
        if len(pieces) > 1:
            text = rng.choice(_same_value_wildcard_items(name)).join(pieces)
    done = ""
    while "%" in text:
        match  = _engine.get_wildcard_re().search(text)
        prefix = text[:match.start()]
        text   = text[match.end():]
        done  += prefix
        minlen, maxlen = _wildcard_lengths(match)
        if match.group("bref"):
            _check_backreference(match)
            position = int(match.group("bpos") or 1)
            length   = rng.randint(minlen, maxlen)
            for _ in range(length if len(done) >= position else 0):
                done += done[-position]
        elif match.group("type") in ("<", ">", "-"):
            choices = list(_contractions(match, prefix, text))
            weights = [_count_expansions(text[right:]) for left, right in choices]
            if not any(weights):
                return None
            left, right = choices[_weighted_index(weights, rng)]
            done = done[:len(done) - left]
            text = text[right:]
        else:
            wildcard_set = _engine.get_expanding_wildcard_set(match)
            lengths = range(minlen, maxlen + 1)
            length  = lengths[_weighted_index([len(wildcard_set) ** n for n in lengths], rng)]
            done   += "".join(rng.choice(wildcard_set) for _ in range(length))
    return done + text


def _weighted_index(weights, rng):
    # Like random.choices(), but also works with integers which are too large for a float
    remaining = rng.randrange(sum(weights))
    for i, weight in enumerate(weights):
        remaining -= weight
        if remaining < 0:
            return i


################################### Typos and filters ###################################

def _count_swaps(is_swappable, count):
    """Return the ways to choose this many swaps such that no character is swapped twice."""
    # ways[n] is the count for n swaps in the characters up to the current one
    before, ways = [1] + [0] * count, [1] + [0] * count
    for swappable in is_swappable:
        before, ways = ways, [ways[n] + (before[n - 1] if swappable and n else 0) for n in range(count + 1)]
    return ways[count]


def _count_insert_places(places, inserts, max_adjacent):
    """Return the ways to distribute inserts over places, with at most max_adjacent at each of them."""
    if not inserts:
        return 1
    return sum((-1) ** full * math.comb(places, full) *
               math.comb(places + inserts - full * (max_adjacent + 1) - 1, places - 1)
               for full in range(min(places, inserts // (max_adjacent + 1)) + 1))


@functools.lru_cache(maxsize = 4096)
def _count_replacements(positions, max_typos, max_per_kind):
    """Count the results of simple_typos_generator() by their number of typos.

    positions    -- for each character, a tuple of (kind of typo, change in length, change in the
                    number of unknown words, how many replacements there are)
    max_per_kind -- the --max-typos-* values
    Returns a list of dicts: result[typos][change in length, change in unknown words] == count
    """
    unlimited = tuple(maximum >= max_typos for maximum in max_per_kind)
    # the keys are: typos, typos of each limited kind, change in length, change in unknown words
    table = {(0, (0,) * len(max_per_kind), 0, 0): 1}
    for replacements in positions:
        new_table = collections.Counter(table)
        for (typos, used, length, unknown), ways in table.items():
            if typos == max_typos:
                continue
            for kind, length_change, unknown_change, count in replacements:
                new_used = used
                if not unlimited[kind]:
                    if used[kind] == max_per_kind[kind]:
                        continue
                    new_used = used[:kind] + (used[kind] + 1,) + used[kind + 1:]
                new_table[typos + 1, new_used, length + length_change, unknown + unknown_change] += ways * count
        table = new_table
    result = [collections.Counter() for _ in range(max_typos + 1)]
    for (typos, _, length, unknown), ways in table.items():
        result[typos][length, unknown] += ways
    return result


class _Variations:
    """Counts the passwords created from one base password by typos, repeats and seed
    transforms (see password_generator()), as well as those of them which pass the filters."""

    def __init__(self):
        args = _engine.args
        self.seeds         = args.seedgenerator
        self.has_typos     = False
        self.pre_repeats   = self.post_repeats = range(1, 2)
        self.word_swaps    = args.seed_transform_wordswaps or 0
        self.checker       = _engine.custom_final_checker
        self.regexes       = _engine.regex_only or _engine.regex_never
        self.length_limits = bool(args.length_min or 0 < args.length_max < 999999)
        self.full_dupcheck = args.no_dupchecks < 1 and not self.seeds
        # A seed syntax check only depends on the number of words, and on whether all of them are known
        self.is_syntax_checker = getattr(self.checker, "__name__", None) == "verify_mnemonic_syntax"

        if args.seed_transform_trezor_common_mistakes:
            raise CountingRequired("--transform-trezor-common-mistakes depends on the words of each seed")
        if self.full_dupcheck and args.truncate_length < 999999:
            raise CountingRequired("--truncate-length creates many duplicates")

        if not self.seeds:
            if args.password_repeats_pretypos:
                self.pre_repeats  = range(1, args.max_password_repeats + 1)
            if args.password_repeats_posttypos:
                self.post_repeats = range(1, args.max_password_repeats + 1)
            self.has_typos = bool(args.typos_capslock or args.typos_swap or
                                  _engine.enabled_simple_typos or args.typos_insert)
        if self.has_typos:
            self.max_typos  = args.typos
            # The minimum is enforced by whichever generator runs last, but the repeats generator ignores it
            self.min_typos  = 0 if args.password_repeats_posttypos else args.min_typos
            self.simple     = _engine.enabled_simple_typos or ()
            self.max_simple = (args.typos,) * len(self.simple)
            if self.simple and _engine.max_simple_typos:
                self.max_simple = tuple(min(args.typos, maximum) for maximum in _engine.max_simple_typos)
            self.replacements_cache = {}
            self.inserted_lengths   = [collections.Counter({0: 1})]  # one item for each number of inserts
            if args.typos_insert:
                self.one_insert_lengths = collections.Counter(map(len, _engine.typos_insert_expanded))

        if (self.has_typos or self.word_swaps) and (self.regexes or self.checker and not self.is_syntax_checker):
            raise CountingRequired("the passwords are filtered after typos have been applied")

        # If False, then all base passwords have the same number of variations
        self.depends_on_password = bool(
            self.has_typos or self.word_swaps or self.regexes or self.length_limits or self.checker)

    def count(self, password):
        """Return (generated, passed the filters) for a password, or for a tuple or list of seed words."""
        generated = passed = 0
        for pre_repeat in self.pre_repeats:
            base    = password * pre_repeat
            unknown = 0 if isinstance(base, str) else base.count(None)
            results = self._count_typos(base, unknown) if self.has_typos else {(len(base), unknown): 1}
            for (length, unknown), ways in results.items():
                for post_repeat in self.post_repeats:
                    count = ways * self._word_swaps(length * post_repeat)
                    generated += count
                    if self._passes(length * post_repeat, unknown * post_repeat,
                                    base * post_repeat if not self.has_typos else None):
                        passed += count
        return generated, passed

    def _passes(self, length, unknown, password):
        # The password itself is only known if it has no typos
        args = _engine.args
        if self.length_limits and (length < args.length_min or args.length_max and length > args.length_max):
            return False
        if self.regexes:
            if _engine.regex_only  and not _engine.regex_only.search(password):
                return False
            if _engine.regex_never and     _engine.regex_never.search(password):
                return False
        if self.checker:
            if self.is_syntax_checker:
                return self._check_syntax(length, unknown)
            return bool(self.checker(password))
        return True

    @functools.cached_property
    def _check_syntax(self):
        return functools.cache(
            lambda length, unknown: bool(self.checker(("word",) * (length - unknown) + (None,) * unknown)))

    def _word_swaps(self, length):
        """Return the number of seeds created by swap_tokens_generator() from one."""
        if not self.word_swaps:
            return 1
        if not self.full_dupcheck:
            seeds = 1
            for _ in range(self.word_swaps):
                seeds = 1 + math.comb(length, 2) * seeds
            return seeds
        # Repeated swaps create many duplicates; these are the unique ones. (An ordering which can be
        # reached with n swaps, but not with fewer, is one which has length - n cycles.)
        orderings = [1] + [0] * self.word_swaps  # by the number of swaps required
        for words in range(1, length):
            orderings = [count + (words * orderings[swaps - 1] if swaps else 0)
                         for swaps, count in enumerate(orderings)]
        return sum(orderings)

    def _replacements_at(self, password, i):
        # Typo functions are given the whole password, but only look at the character and those next to it
        key = (i == 0, password[max(i - 1, 0) : i + 2])
        replacements = self.replacements_cache.get(key)
        if replacements is None:
            unknown_change = -1 if password[i] is None else 0
            replacements   = tuple(
                (kind, length - 1, unknown_change, count)
                for kind, typo_function in enumerate(self.simple)
                for length, count in sorted(collections.Counter(map(len, typo_function(password, i))).items()))
            self.replacements_cache[key] = replacements
        return replacements

    def _inserted_lengths(self, inserts):
        while len(self.inserted_lengths) <= inserts:
            lengths = collections.Counter()
            for (length1, count1), (length2, count2) in itertools.product(
                    self.inserted_lengths[-1].items(), self.one_insert_lengths.items()):
                lengths[length1 + length2] += count1 * count2
            self.inserted_lengths.append(lengths)
        return self.inserted_lengths[inserts]

    def _count_typos(self, password, unknown):
        """Return a dict of the created passwords: result[length, unknown words] == count"""
        args    = _engine.args
        results = collections.Counter()
        bases   = [(0, password)]
        if args.typos_capslock and self.max_typos >= 1 and password.swapcase() != password:
            bases.append((1, password.swapcase()))

        for capslock, base in bases:
            length    = len(base)
            max_swaps = 0
            if args.typos_swap:
                max_swaps = min(args.max_typos_swap, self.max_typos - capslock, length // 2)
                swappable = tuple(base[i] != base[i + 1] or args.no_dupchecks >= 4 for i in range(length - 1))
            simple = [{(0, 0): 1}]
            if self.simple:
                # The order of the characters doesn't matter; sorting them is only for the cache
                simple = _count_replacements(
                    tuple(sorted(self._replacements_at(base, i) for i in range(length))),
                    self.max_typos - capslock, self.max_simple)

            for swaps in range(max_swaps + 1):
                swap_ways = _count_swaps(swappable, swaps) if swaps else 1
                for replaced in range(min(len(simple) - 1, self.max_typos - capslock - swaps) + 1):
                    typos = capslock + swaps + replaced
                    for (length_change, unknown_change), simple_ways in simple[replaced].items():
                        self._count_inserts(
                            results, typos, swap_ways * simple_ways, length + length_change, unknown + unknown_change)
        return results

    def _count_inserts(self, results, typos, ways, length, unknown):
        args = _engine.args
        max_inserts = 0
        if args.typos_insert:
            max_inserts = min(args.max_typos_insert, self.max_typos - typos)
        for inserts in range(max(0, self.min_typos - typos), max_inserts + 1):
            places = _count_insert_places(length + 1, inserts, args.max_adjacent_inserts)
            if ways and places:
                for inserted_length, count in self._inserted_lengths(inserts).items():
                    results[length + inserted_length, unknown] += ways * places * count


def _average(draw, base_count, work = 0):
    """Return the averages of (generated, passed the filters) as floats.

    draw()     -- returns a random sample: (weight, generated, passed)
    base_count -- the number of base passwords which the samples are from
    work       -- other work required to count the passwords (see PasswordsCount)
    """
    n = sum_w = sum_g = sum_p = sum_ww = sum_wwp = sum_wwpp = 0
    error = 0.0
    while n < MAX_SAMPLES:
        weight, generated, passed = draw()
        n        += 1
        sum_w    += weight
        sum_g    += weight * generated
        sum_p    += weight * passed
        sum_ww   += weight * weight
        sum_wwp  += weight * weight * passed
        sum_wwpp += weight * weight * passed * passed
        if n == PILOT_SAMPLES and max(base_count * sum_g, work * sum_w) * 4 < MIN_PASSWORDS * sum_w:
            raise CountingRequired()
        if n % MIN_SAMPLES == 0 and sum_p:
            mean  = sum_p / sum_w
            error = math.sqrt(max(sum_wwpp - 2 * mean * sum_wwp + mean * mean * sum_ww, 0)) / sum_w / mean
            if error <= GOOD_ERROR:
                break
    if not sum_p or error > MAX_ERROR:
        raise CountingRequired("the passwords differ too much from each other for an estimate")
    return sum_g / sum_w, sum_p / sum_w


################################### Tokenlists ###################################

class _Token(typing.NamedTuple):
    """The properties of a token which matter for counting."""
    token: typing.Any        # as it is in _engine.token_lists; identical ones are duplicates
    text: str                # without its anchor
    expansions: int          # the number of wildcard expansions
    same_value: tuple        # which of %e and %f it contains
    words: int               # the number of seed words, or 0 for passwords
    anchor: typing.Any       # None, "$", a position, ("rel", position), or ("mid", first, last)


class _Kind(typing.NamedTuple):
    """The key of a table: which kinds of tokens have been chosen. (The values are the
    number of ways to choose and to order them, before their anchors are considered.)"""
    fixed: int = 0           # the number of tokens with a positional anchor
    positions: int = 0       # a bitmask of the positions these are at (as long as they still matter)
    free: int = 0            # the number of tokens which can be anywhere
    relative: int = 0        # the number of tokens with a relative anchor
    rel_counts: tuple = ()   # pairs of (relative position, count) (as long as they still matter)
    mid_counts: tuple = ()   # pairs of ((first, last), count) for middle anchors
    words: int = 0
    same_value: tuple = ()

    @property
    def tokens(self):
        return self.fixed + self.free + self.relative + sum(count for _, count in self.mid_counts)


def _merge_counts(counts1, counts2):
    # Tokens in the same group can be in any order. Returns the new counts, and the ways to interleave them.
    if not counts1 or not counts2:
        return counts1 or counts2, 1
    merged = dict(counts1)
    ways   = 1
    for group, count in counts2:
        merged[group] = merged.get(group, 0) + count
        ways *= math.comb(merged[group], count)
    return tuple(sorted(merged.items())), ways


class _TokenlistCounter:

    def __init__(self):
        args = _engine.args
        self.seeds       = args.seedgenerator
        self.keep_order  = args.keep_tokens_order
        self.max_words   = args.mnemonic_length if self.seeds and args.mnemonic_length is not None else None
        self.steps_left  = MAX_MERGE_STEPS
        # Without the respective duplicate checks, identical tokens are treated as if they were different
        self.dedupe      = args.no_dupchecks < 3 and _engine.has_any_duplicate_tokens and not self.keep_order
        self.dedupe_combinations = self.dedupe and args.no_dupchecks < 2
        self.has_mid_anchors     = False
        self.is_contracting      = False
        self.is_exact            = True

        self.lines = []  # tuples of (is the line optional, list of its _Tokens)
        for token_list in _engine.token_lists:
            tokens = [token for token in token_list if token is not None]
            if self.dedupe_combinations:
                tokens = _engine.duplicates_removed(tokens)
            self.lines.append((None in token_list, [self._make_token(token) for token in tokens]))
        self.required  = sum(not optional for optional, _ in self.lines)
        self.min_count = max(args.min_tokens, 0)
        self.max_count = min(args.max_tokens, len(self.lines))

    def _make_token(self, token):
        anchor = None
        text   = token
        if type(token) is _engine.AnchoredToken:
            text = token.text
            if token.type == _engine.AnchoredToken.POSITIONAL:
                anchor = "$" if token.pos == b"$" else token.pos
            elif self.keep_order:
                raise CountingRequired("--keep-tokens-order is used with relative or middle anchors")
            elif token.type == _engine.AnchoredToken.RELATIVE:
                anchor = ("rel", token.pos)
            else:
                anchor = ("mid", token.begin, token.end)
                self.has_mid_anchors = True

        words = 0
        if self.seeds:
            words = text.count(",") + 1
            if "%" in text and "," in text:
                text = " ".join(text.split(","))
                if isinstance(_engine.count_valid_wildcards(text, True), str):
                    raise CountingRequired("a wildcard contains a comma")
        wildcards = _TextWildcards(1, (), False, True)
        if _engine.has_any_wildcards and "%" in text:
            wildcards = _scan_wildcards(text)
            self.is_contracting = self.is_contracting or wildcards.is_contracting
            self.is_exact       = self.is_exact and wildcards.is_exact
        return _Token(token, text, wildcards.expansions, wildcards.same_value, words, anchor)

    # ---- Tables ----

    def _add_step(self):
        self.steps_left -= 1
        if self.steps_left < 0:
            raise CountingRequired("the tokenlist is too complex")

    def _table_of_token(self, token, length):
        """Return the _Kind of a single token, or None if it's anchored past the end"""
        anchor = token.anchor
        if length == 0:
            return None
        kind   = dict(words = token.words, same_value = token.same_value)
        if anchor is None:
            return _Kind(free = 1, **kind)
        if anchor == "$" or isinstance(anchor, int):
            position = length - 1 if anchor == "$" else anchor
            return _Kind(fixed = 1, positions = 1 << position, **kind) if position < length else None
        if anchor[0] == "rel":
            return _Kind(rel_counts = ((anchor[1], 1),), relative = 1, **kind)
        return _Kind(mid_counts = ((anchor[1:], 1),), **kind)

    def _merge(self, table1, table2, max_tokens, min_tokens = 0):
        """Combine every choice in one table with every one in the other"""
        merged = collections.defaultdict(int)
        for (kind1, ways1), (kind2, ways2) in itertools.product(table1.items(), table2.items()):
            self._add_step()
            if kind1.positions & kind2.positions:
                continue  # two tokens anchored to the same place
            words = kind1.words + kind2.words
            if self.max_words is not None and words > self.max_words:
                continue
            if not min_tokens <= kind1.tokens + kind2.tokens <= max_tokens:
                continue
            free = kind1.free + kind2.free
            rel_counts, rel_ways = _merge_counts(kind1.rel_counts, kind2.rel_counts)
            mid_counts, mid_ways = _merge_counts(kind1.mid_counts, kind2.mid_counts)
            ways = ways1 * ways2 * rel_ways * mid_ways
            if not self.keep_order:
                ways *= math.comb(free, kind1.free)
            same_value = kind1.same_value
            if kind2.same_value != same_value:
                same_value = tuple(sorted({*same_value, *kind2.same_value}))
            merged[_Kind(kind1.fixed + kind2.fixed, kind1.positions | kind2.positions, free,
                         kind1.relative + kind2.relative, rel_counts, mid_counts, words, same_value)] += ways
        if len(merged) > MAX_TABLE_SIZE:
            raise CountingRequired("the tokenlist is too complex")
        return merged

    def _table_of_line(self, line, length):
        optional, tokens = line
        table = collections.defaultdict(int)
        if optional:
            table[_Kind()] = 1
        for token in tokens:
            kind = self._table_of_token(token, length)
            if kind:
                table[kind] += token.expansions
        return table

    def _table_of_lines_with_duplicates(self, lines, length, max_tokens):
        """Like _table_of_line(), but for a group of lines which have tokens in common."""
        classes = self._classes_of_tokens(lines, lambda token: self._table_of_token(token, length))
        choices = self._choices_of_classes(lines, classes, max_tokens)
        table   = collections.defaultdict(int)
        tables_of_classes = [
            [self._table_of_class(kind, [token.expansions for token in tokens], count, max_tokens)
             for count in range(max(counts[i] for counts in choices) + 1)]
            for i, ((kind, _), tokens) in enumerate(classes.items())] if choices else []
        for counts, ways in choices.items():
            merged = {_Kind(): 1 if self.dedupe_combinations else ways}
            for class_tables, count in zip(tables_of_classes, counts):
                if count:
                    merged = self._merge(merged, class_tables[count], max_tokens)
            for kind, kind_ways in merged.items():
                table[kind] += kind_ways
        return table

    def _classes_of_tokens(self, lines, get_kind):
        """Group the tokens which are on the same lines and are of the same kind. These are interchangeable,
        so it's enough to keep track of how many tokens are chosen from each such class of tokens.
        Returns a dict of lists of tokens; its keys are (kind, pairs of (line, how often it's on that line))"""
        lines_of_token = collections.defaultdict(collections.Counter)
        for line_num, (_, tokens) in enumerate(lines):
            for token in tokens:
                lines_of_token[token][line_num] += 1
        classes = collections.defaultdict(list)
        for token, line_counts in lines_of_token.items():
            kind = get_kind(token)
            if kind:
                classes[kind, tuple(sorted(line_counts.items()))].append(token)
        return classes

    def _choices_of_classes(self, lines, classes, max_tokens):
        """Return the possible choices as a dict: result[count of tokens from each class] == number of ways"""
        choices = {(0,) * len(classes): 1}
        for line_num, (optional, _) in enumerate(lines):
            new_choices = collections.defaultdict(int, choices if optional else {})
            for i, (kind, line_counts) in enumerate(classes):
                repeats = dict(line_counts).get(line_num)
                if not repeats:
                    continue
                for counts, ways in choices.items():
                    self._add_step()
                    if not (kind.fixed and counts[i]) and sum(counts) < max_tokens:
                        new_choices[counts[:i] + (counts[i] + 1,) + counts[i + 1:]] += ways * repeats
            choices = new_choices
            if len(choices) > MAX_TABLE_SIZE:
                raise CountingRequired("too many tokens are repeated on different lines")
        return choices

    def _table_of_class(self, kind, expansions, count, max_tokens):
        """Return the ways to choose and to order count tokens from a class; tokens can be repeated."""
        table = {_Kind(): 1}
        for _ in range(count):
            table = {merged_kind: 1 for merged_kind in self._merge(table, {kind: 1}, max_tokens)}
        if self.dedupe_combinations:
            ways = sum(expansions) ** count
        else:
            # The same tokens can be taken from different lines, which isn't detected as a duplicate
            ways_by_count = [1] + [0] * count
            for token_expansions in expansions:
                ways_by_count = [
                    sum(ways_by_count[total - repeats] * math.comb(total, repeats) ** 2 * token_expansions ** repeats
                        for repeats in range(total + 1))
                    for total in range(count + 1)]
            ways = ways_by_count[count]
        return dict.fromkeys(table, ways)

    def _group_lines(self):
        """Group the lines which have identical tokens (if these are checked for duplicates)"""
        if not self.dedupe:
            return [[line] for line in self.lines]
        groups = []  # pairs of (tokens, lines)
        for line in self.lines:
            tokens = {token.token for token in line[1]}
            merged = [group for group in groups if group[0] & tokens]
            groups = [group for group in groups if not group[0] & tokens]
            groups.append((tokens.union(*(group[0] for group in merged)),
                           [*itertools.chain.from_iterable(group[1] for group in merged), line]))
        return [lines for _, lines in groups]

    def _has_duplicates(self, lines):
        return self.dedupe and (len(lines) > 1 or len(set(lines[0][1])) < len(lines[0][1]))

    def _count_by_tokens(self, length = None):
        """Return the ways by the number of tokens (or just for this length, which is required with anchors)"""
        min_tokens, max_tokens = (self.min_count, self.max_count) if length is None else (length, length)
        tables = []
        for lines in self._group_lines():
            if self._has_duplicates(lines):
                table = self._table_of_lines_with_duplicates(lines, length, max_tokens)
            else:
                table = self._table_of_line(lines[0], length)
            tables.append((table, len(lines)))

        # Lines which are anchored to the same places should be next to each other to keep the table small
        def first_anchor(item):
            return min((kind.positions or math.inf, kind.rel_counts or ((math.inf, 0),)) for kind in item[0]) \
                if item[0] else (0, ())
        if _engine.has_any_anchors:
            tables.sort(key = first_anchor)

        lines_left = len(self.lines)
        total = {_Kind(): 1}
        for i, (table, lines_count) in enumerate(tables):
            lines_left -= lines_count
            total = self._merge(total, table, max_tokens, min_tokens - lines_left)
            if _engine.has_any_anchors:
                total = self._forget_anchors(total, [table for table, _ in tables[i + 1:]])

        by_tokens = collections.Counter()
        for kind, ways in total.items():
            if not min_tokens <= kind.tokens <= max_tokens or self.max_words not in (None, kind.words):
                continue
            if not self.keep_order:
                # Those with a relative anchor are already in the correct order, but can be between any others
                ways *= math.comb(kind.free + kind.relative, kind.relative)
            if kind.mid_counts:
                ways *= _count_mid_places(kind.mid_counts, kind.positions, length)
            for name in kind.same_value:
                ways *= len(_same_value_wildcard_items(name))
            by_tokens[kind.tokens] += ways
        return by_tokens

    def _forget_anchors(self, table, remaining_tables):
        """Combine the entries which only differ in anchors that don't conflict with the remaining lines"""
        positions = 0
        relative  = set()
        for remaining in remaining_tables:
            for kind in remaining:
                positions |= kind.positions
                relative.update(position for position, _ in kind.rel_counts)
        if self.has_mid_anchors:
            positions = -1  # these need to know all the places that are left
        result = collections.defaultdict(int)
        for kind, ways in table.items():
            result[kind._replace(
                positions  = kind.positions & positions,
                rel_counts = tuple(item for item in kind.rel_counts if item[0] in relative))] += ways
        return result

    # ---- Results ----

    def count(self):
        """Return a dict of the number of base passwords, by the number of their tokens"""
        if not _engine.has_any_anchors:
            return self._count_by_tokens()
        by_tokens = collections.Counter()
        for length in range(max(self.min_count, self.required), self.max_count + 1):
            by_tokens.update(self._count_by_tokens(length))
        return by_tokens

    def count_combinations(self):
        """Return how many token combinations the generator has to look at (some of which can be invalid)"""
        args = _engine.args
        if not (args.min_tokens > 5 or args.max_tokens < len(self.lines)):
            return math.prod(len(tokens) + optional for optional, tokens in self.lines)
        ways = self._ways_from_line(lambda token: 1)[0]
        return sum(ways[self.min_count : self.max_count + 1])

    def _ways_from_line(self, weight):
        """Return a list of lists: result[i][n] == the ways to choose n tokens from line i and those after it"""
        ways = [[1]]
        for optional, tokens in reversed(self.lines):
            line_weight = sum(map(weight, tokens))
            after       = ways[-1]
            ways.append([(after[n] if optional and n < len(after) else 0) + (after[n - 1] * line_weight if n else 0)
                         for n in range(min(len(after), self.max_count) + 1)])
        return ways[::-1]

    def sampler(self, by_tokens, rng):
        """Return a function which returns random base passwords, as (weight, password, its nominal expansions)"""
        lengths = [n for n, ways in by_tokens.items() if ways]
        weights = [by_tokens[n] for n in lengths]
        ways    = self._ways_from_line(lambda token: token.expansions)

        def choose_tokens(count):
            chosen = []
            for i, (optional, tokens) in enumerate(self.lines):
                after   = ways[i + 1]
                choices = [token.expansions * after[count - 1] if count else 0 for token in tokens]
                choices.append(after[count] if optional and count < len(after) else 0)
                choice  = _weighted_index(choices, rng)
                if choice < len(tokens):
                    chosen.append(tokens[choice])
                    count -= 1
            return chosen

        # If a combination can be chosen in several ways, but is only tried once, it's too likely
        # here by the number of ways to choose the classes of its tokens from the lines, and to
        # order the tokens of each class
        duplicates = []  # tuples of (class number of each token, number of classes, choices)
        if self.dedupe_combinations:
            for lines in filter(self._has_duplicates, self._group_lines()):
                classes = self._classes_of_tokens(lines, lambda token: _Kind())
                duplicates.append((
                    {token: i for i, tokens in enumerate(classes.values()) for token in tokens},
                    len(classes), self._choices_of_classes(lines, classes, self.max_count)))

        def ways_to_choose(tokens):
            total = 1
            for class_numbers, classes_count, choices in duplicates:
                counts = [0] * classes_count
                for token in tokens:
                    if token in class_numbers:
                        counts[class_numbers[token]] += 1
                total *= choices[tuple(counts)] * math.prod(map(math.factorial, counts))
            if self.dedupe and not self.dedupe_combinations:
                total = math.prod(map(math.factorial, collections.Counter(tokens).values()))
            return total

        # Combinations are chosen as if all their orderings were valid, and weighted accordingly
        single = _TokenlistCounter.__new__(_TokenlistCounter)
        single.__dict__.update(self.__dict__, dedupe = False, steps_left = math.inf)

        def orderings(tokens):
            single.lines = [(False, [token._replace(expansions = 1)]) for token in tokens]
            return single._count_by_tokens(len(tokens))[len(tokens)] / math.factorial(len(tokens))

        # The average weight by the number of tokens, which is known because the sum of all weights is
        average_weights = {n: by_tokens[n] / (math.factorial(n) * ways[0][n]) for n in lengths}

        def draw():
            for _ in range(200):
                count  = lengths[_weighted_index(weights, rng)]
                tokens = choose_tokens(count)
                weight = orderings(tokens) if _engine.has_any_anchors or self.keep_order or any(
                    token.same_value for token in tokens) else 1.0
                if weight:
                    if self.dedupe:
                        weight /= ways_to_choose(tokens)
                    return (weight / average_weights[count], _random_order(tokens, rng, self.keep_order),
                            math.prod(token.expansions for token in tokens))
            raise CountingRequired("few combinations of the anchored tokens are valid")
        return draw


def _count_mid_places(mid_counts, taken, length):
    """Return the ways to choose places for the middle-anchored tokens, which each have a range of them."""
    ranges = [group for group, _ in mid_counts]

    @functools.cache
    def count(position, remaining):
        if not any(remaining):
            return 1
        if position > length - 2:  # they are never the last token (nor the first one)
            return 0
        ways = count(position + 1, remaining)
        if not taken >> position & 1:
            for i, (first, last) in enumerate(ranges):
                if remaining[i] and first <= position <= last:
                    ways += count(position + 1, remaining[:i] + (remaining[i] - 1,) + remaining[i + 1:])
        return ways
    return count(1, tuple(count for _, count in mid_counts))


def _random_order(tokens, rng, keep_order):
    """Join tokens in a random order, except for those with a positional anchor"""
    fixed = {}
    other = []
    for token in tokens:
        if token.anchor == "$" or isinstance(token.anchor, int):
            fixed[len(tokens) - 1 if token.anchor == "$" else token.anchor] = token.text
        else:
            other.append(token.text)
    if keep_order:
        other.reverse()
    else:
        rng.shuffle(other)
    return "".join(fixed[i] if i in fixed else other.pop() for i in range(len(tokens)))


def _count_tokenlist(variations):
    counter   = _TokenlistCounter()
    by_tokens = counter.count()
    bases     = sum(by_tokens.values())
    work      = counter.count_combinations()

    if counter.seeds:
        if (counter.is_contracting or variations.regexes or
                variations.checker and not variations.is_syntax_checker or
                _engine.has_any_wildcards and (variations.word_swaps or variations.length_limits)):
            raise CountingRequired("the seeds are filtered or modified depending on their words")
        if variations.depends_on_password and counter.max_words is None:
            raise CountingRequired("the length of the seeds isn't known")
        # Only the number of words matters, and it's the same for all of them
        generated, passed = variations.count(("word",) * (counter.max_words or 0))
        return bases * passed, max(bases * generated, work), counter.is_exact

    if not bases:
        return 0, work, counter.is_exact
    if not (variations.depends_on_password or counter.is_contracting):
        factor = variations.count("")[0]
        return bases * factor, max(bases * factor, work), counter.is_exact

    rng  = random.Random(0)  # always get the same estimate for the same search
    draw = counter.sampler(by_tokens, rng)

    def draw_variations():
        weight, password, nominal_expansions = draw()
        if counter.is_contracting:
            # The actual expansions depend on which tokens are next to each other
            nominal = nominal_expansions * math.prod(
                len(_same_value_wildcard_items(name)) for name in _scan_wildcards(password).same_value)
            weight_of_expansions = count_expansions(password) / nominal
        else:
            weight_of_expansions = 1
        if _engine.has_any_wildcards:
            password = _random_expansion(password, rng)
        generated, passed = variations.count(password) if password is not None else (0, 0)
        return weight, weight_of_expansions * generated, weight_of_expansions * passed

    generated, passed = _average(draw_variations, bases, work)
    return _scale(bases, passed), max(_scale(bases, generated), work), False


def _scale(count, factor):
    # (count can be too large for a float)
    return count * round(factor * 2 ** 40) >> 40


################################### Passwordlists ###################################

def _passwordlist_filenames():
    args = _engine.args
    filenames = [args.passwordlist]
    if getattr(_engine.loaded_wallet, "load_multi_file_seedlist", False):
        filenames.extend(filter(os.path.isfile, (
            "{}_{:04d}.txt".format(args.passwordlist[:-9], i) for i in range(1, 9999))))
    return filenames


def _count_passwordlist(variations):
    args = _engine.args
    file = _engine.passwordlist_file
    rng  = random.Random(0)

    if _engine.passwordlist_allcached:
        lines = [line for line in _engine.initial_passwordlist if line is not None]
        lines_count = len(lines)
    elif _engine.initial_passwordlist:
        raise CountingRequired("the passwordlist is read from stdin")
    elif not os.path.isfile(args.passwordlist):  # not a real file (used by tests)
        position = file.tell()
        lines    = [line.strip("\r\n") for line in file]
        file.seek(position)
        lines_count = len(lines)
    else:
        filenames = _passwordlist_filenames()
        if any(filename.endswith(".gz") for filename in filenames):
            raise CountingRequired("the passwordlist is compressed")
        if any(text_files.get_encoding(filename) != "utf_8_sig" for filename in filenames):
            raise CountingRequired("the passwordlist isn't encoded in UTF-8")
        sizes = [os.path.getsize(filename) for filename in filenames]
        if sum(sizes) <= MAX_FILE_IN_RAM:
            lines = []
            for filename in filenames:
                with open(filename, encoding = "utf_8_sig", errors = "replace") as list_file:
                    lines.extend(line.strip("\r\n") for line in list_file)
            if _engine.passwordlist_embedded_arguments:
                del lines[0]
            lines_count = len(lines)
        else:
            lines = None
            lines_count = sum(map(_count_lines, filenames)) - _engine.passwordlist_embedded_arguments

    has_wildcards = args.has_wildcards and _engine.has_any_wildcards
    if not (has_wildcards or variations.depends_on_password):
        total = lines_count * variations.count("")[0]
        return total, total, False

    def variations_of_line(line, samples = 1):
        expansions = 1
        if has_wildcards and "%" in line:
            if isinstance(_engine.count_valid_wildcards(line, True), str):
                return 1, 0, 0
            if args.seedgenerator:
                raise CountingRequired("the seedlist contains wildcards")
            expansions = count_expansions(line)
            if not expansions or not variations.depends_on_password:
                return 1, expansions, expansions
            samples  = min(samples, expansions)
            counts   = [variations.count(_random_expansion(line, rng)) for _ in range(samples)]
            generated, passed = map(sum, zip(*counts))
            return 1, expansions * generated / samples, expansions * passed / samples
        if args.seedgenerator:
            line = line.replace("'", "").replace(",", "").strip("()[]").split(" ")
        return 1, *variations.count(line)

    if lines is not None and len(lines) <= MAX_SAMPLES:
        # There are few enough lines to look at all of them (and at several expansions of each)
        samples   = 1 + MAX_SAMPLES // max(len(lines), 1)
        counts    = [variations_of_line(line, samples) for line in lines]
        generated = sum(generated for _, generated, _ in counts)
        passed    = sum(passed    for _, _, passed    in counts)
        return round(passed), round(generated), False

    if lines is not None:
        generated, passed = _average(lambda: variations_of_line(rng.choice(lines)), lines_count)
    else:
        with _RandomLines(filenames, sizes, rng) as random_line:
            generated, passed = _average(lambda: variations_of_line(random_line()), lines_count)
    return round(lines_count * passed), round(lines_count * generated), False


def _count_lines(filename):
    lines = 0
    chunk = last_chunk = b""
    with open(filename, "rb") as list_file:
        while chunk := list_file.read(1024 * 1024):
            lines += chunk.count(b"\n")
            last_chunk = chunk
    return lines + (last_chunk != b"" and not last_chunk.endswith(b"\n"))


class _RandomLines:
    """Reads random lines from files which are too large to be loaded."""

    def __init__(self, filenames, sizes, rng):
        self.rng   = rng
        self.sizes = sizes
        self.files = [open(filename, "rb") for filename in filenames]

    def __enter__(self):
        return self.read

    def __exit__(self, *_):
        for file in self.files:
            file.close()

    def read(self):
        for _ in range(1000):
            i = _weighted_index(self.sizes, self.rng)
            self.files[i].seek(self.rng.randrange(self.sizes[i]))
            self.files[i].readline()  # most likely in the middle of a line, so use the next one
            line = self.files[i].readline()
            if line:
                return line.decode("utf_8", "replace").strip("\r\n")
        raise CountingRequired("the passwordlist has too few lines")


################################### All together ###################################

def calculate():
    """Return the PasswordsCount for the search set up by parse_arguments(), or raise CountingRequired"""
    _scan_wildcards.cache_clear()  # custom wildcards might have changed
    args       = _engine.args
    variations = _Variations()
    generator  = _engine.base_password_generator

    if generator is _engine.tokenlist_base_password_generator:
        total, work, is_exact = _count_tokenlist(variations)
    elif generator is _engine.passwordlist_base_password_generator:
        total, work, is_exact = _count_passwordlist(variations)
    elif isinstance(generator, (list, tuple)) and not _engine.has_any_wildcards:
        # These are the seed guesses that seedrecover applies typos to
        counts   = [variations.count(base) for base in generator]
        work     = sum(generated for generated, _ in counts)
        total    = sum(passed    for _, passed    in counts)
        is_exact = True
    else:
        raise CountingRequired("the passwords aren't from a tokenlist or a passwordlist")

    if work < MIN_PASSWORDS:
        raise CountingRequired()

    if variations.full_dupcheck:
        is_exact = False  # there might be duplicates

    if args.exclude_passwordlist:
        is_exact = False
        if len(_engine.password_dups._seen_once) > total // 100:
            raise CountingRequired("many passwords could be in the --exclude-passwordlist file")

    if args.worker:
        total = sum((total + _engine.workers_total - 1 - worker) // _engine.workers_total
                    for worker in set(_engine.worker_id))

    if getattr(_engine.loaded_wallet, "_checksum_in_generator", False):
        # Only the seeds with a valid checksum are counted
        total    = round(total * _engine.loaded_wallet._checksum_ratio)
        is_exact = False

    return PasswordsCount(total, is_exact, work)
