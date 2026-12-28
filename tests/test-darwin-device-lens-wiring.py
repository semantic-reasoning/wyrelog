#!/usr/bin/env python3
"""Pin the #1303 Darwin device lens to the places that mint and compare
identities in recorded space.

After a remount the journal's identities carry the recorded device R while
every live st_dev reads N.  An anchored graph directory carries a lens that
maps one to the other (wyl_fact_graph_directory_darwin_anchor).  Journal
values are translated to live space once, at entry, through
wyl_fact_graph_darwin_lens_to_live_exact; identities the journal will bind, or
that the transition model compares with journal values, are minted through
wyl_fact_graph_darwin_lens_to_recorded.  A raw st_dev mint or compare
anywhere else on Apple silently mixes the two spaces, and nothing at
runtime tells a mixed compare from a foreign file.  This guard reads the
source instead.

Every rule reads the Apple view of a file: a preprocessor-region pass keeps
the lines compiled with __APPLE__ defined and G_OS_WIN32, _WIN32 and
__linux__ undefined, keeps both arms of any other conditional, and blanks
comments and literals (c_code_only from test-darwin-restore-bind-wiring.py,
loaded by path).

Rule 1, on the Apple view of the locator, transition-posix, namespace,
restore-stage and restore-rollback sources:

- E_LENS_UNSPLIT_MINT: identity_from_stat( is gone; transition-posix mints
  through identity_from_stat_entry (entries, with the test bypass) or
  identity_from_stat_container (directory and lock), both lensed.
- E_LENS_RAW_MINT: a ``.domain =`` or ``->domain =`` whose value reads
  st_dev or a device field is allowed only in the functions MINT_SITES
  names, each with the condition it states.  A value read from the
  retired loose lens_to_live is skipped as a translation, not a mint; rule
  6 bans that name.
- E_LENS_RAW_COMPARE: an ``==`` or ``!=`` between an identity's domain and
  anything but 0 is allowed only in the functions COMPARE_SITES names, each
  of which compares a live copy that a named translator made.  The restore
  inventory (restore_inventory_capture, with restore_inventory_authority),
  the stage reader and the post-publish inventory must translate through
  lens_to_live_exact (the loose lens_to_live is retired, rule 6), and refuse
  with POLICY
  whenever an exact call does not return OK: under an active lens that form
  refuses any domain but the recorded one.  Two forms stay allowed
  everywhere (#1303 R-N2): a journal identity passed whole to
  wyl_fact_artifact_inventory_identity_equal, where both sides are in one
  space, and a ``== 0`` or ``!= 0`` validity check.

The translations are complete only with the C2 one-domain invariant: a
journal value already in live space N passed the retired loose lens_to_live
unchanged and compared equal, so nothing here could tell it from a translated
one; the exact form now refuses it on entry.
E_LENS_ONE_DOMAIN checks that bind_staged_identity and admit_orphan_stage
still refuse, on Apple, an identity off the graph's recorded domain
(darwin_identity_off_recorded_domain), which is what excludes it.

Rule 2 (review NB2), on every production C source: the lens comes only from
classify through the anchor.

- E_LENS_HAND_BUILT: an assignment to darwin_lens, a field of it, or
  darwin_anchored_device is allowed only in the anchor and directory_clone;
  a lens field is written only by classify; no compound literal, non-zero
  initializer or memcpy builds one.

Rule 3, the wiring the rules above rely on:

- E_LENS_CAPTURE_WIRING: capture_internal's Apple arm captures through
  wyl_fact_artifact_inventory_posix_capture_with_old_pair_lens with the
  provider directory's lens, and never through the unlensed capture.
- E_LENS_MISS_EFFECT: the two execute helpers mint the entry through
  identity_from_stat_entry and report a miss through
  execute_identity_miss_effect, whose Apple arm is UNKNOWN for an active
  lens (#1303 R-N4: never NOT_APPLIED, which a caller would journal).
- E_LENS_STALE_PAIR: restore_inventory_authority's Apple arm refuses a pair
  whose lens or anchored device differs from the directory's, so a pair
  opened before the anchor cannot mint its main live.

Rule 4, the entry translations of journal values, on every wyrelog/fact
source:

- E_LENS_TRANSLATION: an ``expected_device`` is assigned from the fstat the
  Darwin pair open names or, in the restore witness, from the output of a
  checked lens_to_live_exact (WITNESS_LIVE); the replacement main proof
  translates through a checked exact call too; a ``->domain`` or
  ``.domain`` passed as a call argument goes to lens_to_live_exact (as its
  value or its output), is the output of lens_to_recorded, or is one of
  DOMAIN_ARGUMENTS.  The retired loose lens_to_live is no translator here
  either.  darwin_replacement_main_
  prove, the only caller of its two passes, compares the live copy it makes
  of the journal's stage, and import_darwin_live_main returns the journal's
  main translated through a checked exact call, a present main only
  (IMPORT_LIVE).  Both import compares (IMPORT_COMPARES) read that main
  through their expected_main parameter, which the two import runs fill by
  import_darwin_live_main before they pass it on.
- E_LENS_STAGE_REBASE: the one exception to translation.  Only request_for
  replaces an identity's domain in the rollback source, the stage's by the
  main's, under darwin_stage_rebased; and only darwin_anchor_directory sets
  that flag, under a journal decided ROLLBACK whose two identities are both
  present and whose stage was never preflighted.

Rule 5, the anchor in every function of the offline-restore sources that
opens a graph directory (#1303 remount):

- E_LENS_ANCHOR_MISSING: such a function is in ANCHOR_SITES or ANCHOR_CALLERS
  and calls its anchor exactly once, or is in ANCHOR_EXEMPT with a reason;
  so an effect callback that opened a directory of its own fails here.
- E_LENS_ANCHOR_FORM: the anchor is exactly the statement the table gives:
  guarded by rc, its result kept, on that directory, with that operation and
  that evidence.  In the tenant runs it directly follows the open, so it
  runs for every graph of the loop.
- E_LENS_ANCHOR_ORDER: open, decode or load of the evidence, anchor, first
  use.  The evidence is read before the anchor; between the open and the
  anchor nothing is passed the directory; and the first pair, reader,
  witness, provider, capture, inventory, shape, compare, translation or
  store effect (ANCHOR_USE) comes after it.

Rule 6, the loose translation retired (#1303 L6):

- E_LENS_LOOSE_PUBLIC: no production source or header but DARWIN names
  wyl_fact_graph_darwin_lens_to_live, and DARWIN, if it defines it at all,
  defines it static.  It reads every platform branch, comments and literals
  blanked, not the Apple view alone.  Every consumer translates through
  lens_to_live_exact, so a reintroduced public loose call fails here even
  where no rule above reads its function.

``--self-test`` checks the tree this file sits in, then reruns the check on
mutants of it: each banned form must fail with its code, and each allowed
form must pass.
"""

from __future__ import annotations

import functools
import importlib.util
import re
import sys
from pathlib import Path


def _load_bind_wiring():
    path = Path(__file__).with_name("test-darwin-restore-bind-wiring.py")
    spec = importlib.util.spec_from_file_location("darwin_bind_wiring", path)
    module = importlib.util.module_from_spec(spec)
    # dataclasses looks the module up in sys.modules while it decorates a
    # class; without this entry Python before 3.15 raises AttributeError.
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


BIND = _load_bind_wiring()
ContractError = BIND.ContractError
c_code_only = BIND.c_code_only
# Rule 6 reads every source; the self-test reruns it on each mutant, which
# changes one file, so the views of the others are cached by text.  Each
# pass touches every unchanged file, so least-recently-used eviction drops
# old mutants first.
code_view = functools.lru_cache(maxsize=1024)(c_code_only)

LOCATOR = "wyrelog/fact/graph-locator-private.c"
DARWIN = "wyrelog/fact/graph-locator-darwin-private.c"
TRANSITION = "wyrelog/fact/graph-artifact-transition-posix-private.c"
NAMESPACE = "wyrelog/fact/graph-artifact-namespace-private.c"
STAGE = "wyrelog/fact/offline-restore-stage-private.c"
JOURNAL = "wyrelog/fact/offline-restore-journal-private.c"
ROLLBACK = "wyrelog/fact/offline-restore-rollback-private.c"
AUTHORITY = "wyrelog/fact/offline-restore-commit-authority-private.c"
COORDINATOR = "wyrelog/fact/offline-restore-coordinator-private.c"
JOURNAL_STAGE = "wyrelog/fact/offline-restore-journal-stage-private.c"
VALIDATION = "wyrelog/fact/offline-restore-validation-session-private.c"
CODEC = "wyrelog/fact/graph-artifact-durability-journal-codec-private.c"
INVENTORY = "wyrelog/fact/graph-artifact-inventory-private.c"
RULE1_SOURCES = (LOCATOR, TRANSITION, NAMESPACE, STAGE, ROLLBACK)

DEFINED = {"__APPLE__"}
UNDEFINED = {"G_OS_WIN32", "_WIN32", "__linux__"}

LENS_TO_LIVE = "wyl_fact_graph_darwin_lens_to_live"
LENS_TO_LIVE_EXACT = "wyl_fact_graph_darwin_lens_to_live_exact"
LENS_TO_RECORDED = "wyl_fact_graph_darwin_lens_to_recorded"
DARWIN_H = "wyrelog/fact/graph-locator-darwin-private.h"


# ------------------------------------------------------------------ views


def _condition(line: str) -> bool | None:
    """True or False for a conditional this pass decides, else None."""
    match = re.match(r"\s*#\s*(ifdef|ifndef)\s+(\w+)\s*$", line)
    if match:
        kind, name = match.groups()
        if name not in DEFINED | UNDEFINED:
            return None
        value = name in DEFINED
        return value if kind == "ifdef" else not value
    match = re.match(r"\s*#\s*(?:el)?if\s+(.*)$", line)
    if match is None:
        return None
    expression = match.group(1).strip()
    unknown = False

    def defined(found: re.Match) -> str:
        nonlocal unknown
        name = found.group(1) or found.group(2)
        if name in DEFINED:
            return " 1 "
        if name in UNDEFINED:
            return " 0 "
        unknown = True
        return " 0 "

    expression = re.sub(r"defined\s*\(\s*(\w+)\s*\)|defined\s+(\w+)",
                        defined, expression)
    if unknown or re.search(r"[A-Za-z_]", expression):
        return None
    if re.fullmatch(r"[01\s()!&|]*", expression) is None:
        return None
    expression = (expression.replace("&&", " and ").replace("||", " or ")
                  .replace("!", " not "))
    return bool(eval(expression, {"__builtins__": {}}))  # noqa: S307


@functools.lru_cache(maxsize=None)
def apple_view(source: str) -> str:
    """The Apple view of SOURCE, line for line, with comments and literals
    blanked and every directive line emptied.  Cached: the self-test checks
    each mutant against the same unchanged sources."""
    lines = source.split("\n")
    out: list[str] = []
    # Each frame: [keep, taken]; keep is True, False or None (both arms).
    stack: list[list] = []
    for line in lines:
        if re.match(r"\s*#\s*if", line):
            value = _condition(line)
            stack.append([value, value is True])
            out.append("")
            continue
        if re.match(r"\s*#\s*elif", line):
            frame = stack[-1]
            if frame[0] is not None or frame[1]:
                value = False if frame[1] else _condition(line)
                frame[0] = value
                frame[1] = frame[1] or value is True
            out.append("")
            continue
        if re.match(r"\s*#\s*else\b", line):
            frame = stack[-1]
            if frame[0] is not None:
                frame[0] = not frame[1]
                frame[1] = True
            out.append("")
            continue
        if re.match(r"\s*#\s*endif", line):
            stack.pop()
            out.append("")
            continue
        if re.match(r"\s*#", line):
            out.append("")
            continue
        live = all(frame[0] is not False for frame in stack)
        out.append(line if live else "")
    if stack:
        raise ContractError("E_LENS_VIEW: unterminated conditional")
    return c_code_only("\n".join(out))


@functools.lru_cache(maxsize=None)
def functions(view: str) -> dict[str, str]:
    """Each function body of VIEW by name; a body opens with a ``{`` in
    column 0, as every definition in these sources does."""
    found: dict[str, str] = {}
    for match in re.finditer(r"^\{", view, re.M):
        start = match.start()
        head = view[max(0, start - 800):start]
        cut = max(head.rfind("}\n"), head.rfind(";\n"))
        names = re.findall(r"([A-Za-z_]\w*)\s*\n?\s*\(", head[cut + 1:])
        depth = 0
        end = start
        for end in range(start, len(view)):
            if view[end] == "{":
                depth += 1
            elif view[end] == "}":
                depth -= 1
                if depth == 0:
                    break
        if names:
            found.setdefault(names[0], view[start:end + 1])
    return found


def body(bodies: dict[str, str], path: str, name: str) -> str:
    if name not in bodies:
        raise ContractError(f"E_LENS_NO_FUNCTION: {path}: {name} is not"
                            " defined in the Apple view")
    return bodies[name]


def calls(text: str, name: str) -> bool:
    return re.search(r"\b" + re.escape(name) + r"\s*\(", text) is not None


def flat(text: str) -> str:
    return re.sub(r"\s+", "", text)


# ------------------------------------------------------------------ rule 1

MINT = re.compile(r"(?:\.|->)\s*domain\s*=(?!=)")
DEVICE_VALUE = re.compile(r"\bst_dev\b|\b\w*device\b")


def _value(text: str, start: int) -> str:
    """The right-hand side starting at START, to the first ``;``, or ``,``
    or ``}`` outside parentheses."""
    depth = 0
    for index in range(start, len(text)):
        char = text[index]
        if char == "(":
            depth += 1
        elif char == ")":
            if depth == 0:
                return text[start:index]
            depth -= 1
        elif char == ";" or (depth == 0 and char in ",}"):
            return text[start:index]
    return text[start:]


def _exact_checked(text: str) -> bool:
    """TEXT translates through lens_to_live_exact only, and every exact call
    is checked against WYRELOG_E_OK."""
    if calls(text, LENS_TO_LIVE) or not calls(text, LENS_TO_LIVE_EXACT):
        return False
    squeezed = flat(text)
    checked = len(re.findall(re.escape(LENS_TO_LIVE_EXACT)
                             + r"\([^()]*\)!=WYRELOG_E_OK", squeezed))
    return checked == squeezed.count(LENS_TO_LIVE_EXACT + "(")


def _translator(bodies, path, name):
    return _exact_checked(body(bodies, path, name))


def _mint_container(views, bodies):
    text = body(bodies[TRANSITION], TRANSITION, "identity_from_stat_container")
    return calls(text, LENS_TO_RECORDED)


def _mint_entry(views, bodies):
    text = flat(body(bodies[TRANSITION], TRANSITION,
                     "identity_from_stat_entry"))
    return ("if(g_atomic_int_get(&transition_posix_entry_lens_bypass)){"
            in text and "returnidentity_from_stat_container(" in text)


def _mint_pair(views, bodies):
    return calls(body(bodies[LOCATOR], LOCATOR,
                      "wyl_fact_graph_provisioned_pair_main_identity"),
                 LENS_TO_RECORDED)


def _mint_stage(views, bodies):
    text = flat(body(bodies[STAGE], STAGE,
                     "wyl_fact_offline_restore_stage_finalize"))
    lens = text.find(LENS_TO_RECORDED + "(&stage->directory->darwin_lens,"
                     "stage->native_stage.device,&recorded_device)")
    mint = text.find("stage_identity(&stage->native_stage,out_identity);"
                     "out_identity->domain=recorded_device;")
    return lens >= 0 and mint > lens


def _mint_observation(views, bodies):
    text = body(bodies[LOCATOR], LOCATOR, "restore_inventory_capture")
    values = [_value(text, match.end()) for match in MINT.finditer(text)]
    return all(LENS_TO_LIVE in value
               or flat(value) in {"directory->graph_device",
                                  "resolver->device"}
               for value in values)


# (path, function): (condition, reason).
MINT_SITES = {
    (TRANSITION, "identity_from_stat_container"): (
        _mint_container,
        "the directory and lock, mapped through the lens",
    ),
    (TRANSITION, "identity_from_stat_entry"): (
        _mint_entry,
        "the raw mint is the test bypass; otherwise the container mint",
    ),
    (LOCATOR, "wyl_fact_graph_provisioned_pair_main_identity"): (
        _mint_pair,
        "the pair's live device, then mapped to recorded",
    ),
    (STAGE, "stage_identity"): (
        _mint_stage,
        "overwritten by finalize with the recorded device",
    ),
    (STAGE, "wyl_fact_offline_restore_stage_finalize"): (
        _mint_stage,
        "the recorded device lens_to_recorded returned",
    ),
    (LOCATOR, "restore_inventory_capture"): (
        _mint_observation,
        "the locator's own observation of its directory and root, compared"
        " only with other locator observations",
    ),
}


def _compare_reader(views, bodies):
    return _translator(
        bodies[LOCATOR], LOCATOR,
        "wyl_fact_graph_directory_restore_stage_reader_open_exact")


INVENTORY_EXACT_CALLS = (
    "if (present && " + LENS_TO_LIVE_EXACT + " (&directory->darwin_lens,"
    " expected_main->domain, &darwin_live_main.domain) != WYRELOG_E_OK)"
    " return WYRELOG_E_POLICY;",
    "if (" + LENS_TO_LIVE_EXACT + " (&directory->darwin_lens,"
    " expected_stage->domain, &darwin_live_stage.domain) != WYRELOG_E_OK)"
    " return WYRELOG_E_POLICY;",
)


def _compare_inventory(views, bodies):
    """The capture translates through the exact form only, and every exact
    call refuses with POLICY when it does not return OK."""
    text = body(bodies[LOCATOR], LOCATOR, "restore_inventory_capture")
    if calls(text, LENS_TO_LIVE) or not calls(text, LENS_TO_LIVE_EXACT):
        return False
    squeezed = flat(text)
    # Exactly two calls, deliberately: the main, translated only when
    # present (an absent main stays all-zero for the INVALID check), and
    # the stage.  Each is pinned whole, source and destination included.
    if squeezed.count(LENS_TO_LIVE_EXACT + "(") != 2:
        return False
    return all(flat(pin) in squeezed for pin in INVENTORY_EXACT_CALLS)


def _compare_post_publish(views, bodies):
    return _translator(bodies[LOCATOR], LOCATOR,
                       "darwin_post_publish_inventory")


def _compare_old_pair(views, bodies):
    text = flat(body(bodies[NAMESPACE], NAMESPACE, "inventory_posix_capture"))
    return "||(lens!=NULL&&lens->active))))returnWYRELOG_E_INVALID;" in text


# (path, function): (condition, reason).
COMPARE_SITES = {
    (LOCATOR, "restore_reader_stat_matches"): (
        _compare_reader,
        "the reader open translated the journal identity to live",
    ),
    (LOCATOR, "restore_inventory_authority"): (
        _compare_inventory,
        "restore_inventory_capture translated the main to live",
    ),
    (LOCATOR, "restore_inventory_capture"): (
        _compare_inventory,
        "the capture translated its inputs to live",
    ),
    (LOCATOR, "darwin_post_publish_inventory"): (
        _compare_post_publish,
        "the inventory translated its inputs to live",
    ),
    (NAMESPACE, "inventory_posix_capture"): (
        _compare_old_pair,
        "the old-pair witness, refused together with an active lens",
    ),
}

DOMAIN_READ = re.compile(r"(?:\.|->)\s*domain\b(?!\s*=(?!=))")


def _compared_with(text: str, match: re.Match) -> str | None:
    """The other operand when the domain read at MATCH is one side of an
    ``==`` or ``!=``, else None."""
    operand = re.search(r"[\w>.-]*$", text[:match.start()])
    prefix = text[:operand.start()].rstrip()
    if prefix.endswith("&") and not prefix.endswith("&&"):
        return None
    after = re.match(r"\s*([!=]=)\s*([^|&;?:{}]*)", text[match.end():])
    if after:
        return after.group(2)
    before = re.search(r"([^|&;?:{}(,]*?)\s*([!=]=)\s*\(*\s*[\w>.\s-]*$",
                       text[max(0, match.start() - 200):match.start()])
    if before:
        return before.group(1)
    return None


def check_rule1(views: dict[str, str], bodies: dict[str, dict[str, str]]):
    for path in RULE1_SOURCES:
        view = views[path]
        if re.search(r"\bidentity_from_stat\s*\(", view):
            raise ContractError(f"E_LENS_UNSPLIT_MINT: {path}: mint through"
                                " identity_from_stat_entry or _container")
        for name, text in bodies[path].items():
            for match in MINT.finditer(text):
                value = _value(text, match.end())
                if value.strip().startswith(LENS_TO_LIVE):
                    continue
                if not DEVICE_VALUE.search(value):
                    continue
                site = MINT_SITES.get((path, name))
                if site is None or not site[0](views, bodies):
                    raise ContractError(
                        f"E_LENS_RAW_MINT: {path}: {name} mints a domain"
                        f" from {flat(value)} outside the lens")
            for match in DOMAIN_READ.finditer(text):
                other = _compared_with(text, match)
                if other is None or re.fullmatch(r"\(*\s*0\s*\)*(?:\s.*)?",
                                                 other.strip(), re.S):
                    continue
                site = COMPARE_SITES.get((path, name))
                if site is None or not site[0](views, bodies):
                    raise ContractError(
                        f"E_LENS_RAW_COMPARE: {path}: {name} compares a"
                        f" domain with {flat(other)} outside a translated"
                        " copy")
    journal = functions(views[JOURNAL])
    for name in ("wyl_fact_offline_restore_journal_bind_staged_identity",
                 "wyl_fact_offline_restore_journal_admit_orphan_stage"):
        if not calls(body(journal, JOURNAL, name),
                     "darwin_identity_off_recorded_domain"):
            raise ContractError(f"E_LENS_ONE_DOMAIN: {JOURNAL}: {name} no"
                                " longer refuses an identity off the"
                                " recorded domain")


# ------------------------------------------------------------------ rule 2

LENS_WRITE = re.compile(
    r"\bdarwin_(?:lens(?:\s*\.\s*\w+)?|anchored_device)\s*=(?!=)")
LENS_FIELD_WRITE = re.compile(
    r"\b\w*lens\s*(?:->|\.)\s*(?:active|recorded|live)\s*=(?!=)")
LENS_LITERAL = re.compile(r"\(\s*WylFactGraphDarwinDeviceLens\s*\)\s*\{")
LENS_INITIALIZER = re.compile(
    r"\bWylFactGraphDarwinDeviceLens\s+\w+\s*=\s*\{(?!\s*0\s*\})")
LENS_MEMCPY = re.compile(r"\bmemcpy\s*\(\s*&?[\w>.\s-]*darwin_lens\b")

LENS_WRITERS = {
    (LOCATOR, "wyl_fact_graph_directory_darwin_anchor"): {
        "directory->darwin_lens=lens",
        "directory->darwin_anchored_device=recorded_device",
    },
    (LOCATOR, "directory_clone"): {
        "destination->darwin_lens=source->darwin_lens",
        "destination->darwin_anchored_device=source->darwin_anchored_device",
    },
}
LENS_FIELD_WRITERS = {(DARWIN, "wyl_fact_graph_darwin_lens_classify")}


@functools.lru_cache(maxsize=None)
def _check_rule2_file(path: str, view: str) -> None:
    for pattern in (LENS_LITERAL, LENS_INITIALIZER, LENS_MEMCPY):
        if pattern.search(view):
            raise ContractError(f"E_LENS_HAND_BUILT: {path}: a lens is"
                                " built outside classify")
    for name, text in functions(view).items():
        for match in LENS_WRITE.finditer(text):
            line_start = text.rfind("\n", 0, match.start()) + 1
            statement = flat(text[line_start:text.find(";",
                                                      match.end())])
            allowed = LENS_WRITERS.get((path, name), set())
            if statement not in allowed:
                raise ContractError(f"E_LENS_HAND_BUILT: {path}: {name}"
                                    f" writes {statement}")
        if (LENS_FIELD_WRITE.search(text)
                and (path, name) not in LENS_FIELD_WRITERS):
            raise ContractError(f"E_LENS_HAND_BUILT: {path}: {name}"
                                " writes a lens field")


def check_rule2(views: dict[str, str], bodies: dict[str, dict[str, str]]):
    for path, view in views.items():
        if path == JOURNAL and path not in bodies:
            continue
        _check_rule2_file(path, view)


# ------------------------------------------------------------------ rule 3


def check_rule3(views: dict[str, str], bodies: dict[str, dict[str, str]]):
    capture = flat(body(bodies[TRANSITION], TRANSITION, "capture_internal"))
    if ("wyl_fact_artifact_inventory_posix_capture_with_old_pair_lens(" not in
            capture or "old_pair,&provider->directory->darwin_lens,"
            not in capture
            or "wyl_fact_artifact_inventory_posix_capture_with_old_pair("
            in capture):
        raise ContractError("E_LENS_CAPTURE_WIRING: capture_internal's Apple"
                            " arm must capture through the directory's lens")
    for name in ("execute_open_expected", "execute_name_still_expected"):
        text = body(bodies[TRANSITION], TRANSITION, name)
        if (not calls(text, "identity_from_stat_entry")
                or not calls(text, "execute_identity_miss_effect")):
            raise ContractError(f"E_LENS_MISS_EFFECT: {name} must mint"
                                " through identity_from_stat_entry and report"
                                " a miss through execute_identity_miss_effect")
    miss = flat(body(bodies[TRANSITION], TRANSITION,
                     "execute_identity_miss_effect"))
    if ("if(provider->directory->darwin_lens.active&&(guint64)st->st_ino=="
            "expected->object)returnWYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_"
            "UNKNOWN;" not in miss):
        raise ContractError("E_LENS_MISS_EFFECT: a same-inode miss under an"
                            " active lens must be UNKNOWN")
    authority = flat(body(bodies[LOCATOR], LOCATOR,
                          "restore_inventory_authority"))
    for field in ("darwin_anchored_device", "darwin_lens.active",
                  "darwin_lens.recorded", "darwin_lens.live"):
        if f"pair->directory.{field}!=directory->{field}" not in authority:
            raise ContractError("E_LENS_STALE_PAIR: restore_inventory_"
                                f"authority must refuse a pair whose {field}"
                                " differs from the directory's")


# ------------------------------------------------------------------ rule 4

EXPECTED_DEVICE = re.compile(r"\bexpected_device\s*=(?!=)")
PAIR_OPEN = ("wyl_fact_graph_directory_open_darwin_provisioned_pair_exact_"
             "with_evidence")
IDENTITY_EQUAL = "wyl_fact_artifact_inventory_identity_equal"
# (path, function, callee): the domain arguments that are neither a
# translation nor its output: serialization, and the live copy
# darwin_replacement_main_prove made.
DOMAIN_ARGUMENTS = {
    (CODEC, "append_identity", "append_u64"),
    (CODEC, "read_identity", "read_u64"),
    (INVENTORY, "append_identity", "g_string_append_printf"),
    (JOURNAL, "append_identity", "g_string_append_printf"),
    (LOCATOR, "darwin_replacement_main_pass", "darwin_final_name_revalidate"),
}
NOT_CALLS = {"if", "while", "for", "switch", "return", "sizeof"}
REPLACEMENT_LIVE = (
    "WylFactArtifactInventoryIdentitylive_main=*staged_main;"
    "if(" + LENS_TO_LIVE_EXACT + "(&directory->darwin_lens,"
    "staged_main->domain,&live_main.domain)!=WYRELOG_E_OK)"
    "returnWYRELOG_E_POLICY;staged_main=&live_main;")
WITNESS_OPEN = "wyl_fact_graph_provisioned_restore_witness_open_with_evidence"
WITNESS_LIVE = (
    "if(rc==WYRELOG_E_OK&&" + LENS_TO_LIVE_EXACT + "(&directory->darwin_lens,"
    "expected_old_main->domain,&old_live_device)!=WYRELOG_E_OK)"
    "rc=WYRELOG_E_POLICY;")
IMPORT_LIVE = (
    "if(rc==WYRELOG_E_OK){*out_main=graph->expected_main_identity;"
    "if(!identity_is_zero(out_main)&&" + LENS_TO_LIVE_EXACT
    + "(&directory.darwin_lens,graph->expected_main_identity.domain,"
    "&out_main->domain)!=WYRELOG_E_OK){"
    "*out_main=(WylFactArtifactInventoryIdentity){0};"
    "rc=WYRELOG_E_POLICY;}}")
# The present-gated exact translation as the formatter lays it out, for the
# self-test mutants.
IMPORT_EXACT = (
    "    if (!identity_is_zero (out_main)\n"
    "        && " + LENS_TO_LIVE_EXACT + " (&directory.darwin_lens,\n"
    "        graph->expected_main_identity.domain, &out_main->domain)\n"
    "        != WYRELOG_E_OK) {\n"
    "      *out_main = (WylFactArtifactInventoryIdentity) { 0 };\n"
    "      rc = WYRELOG_E_POLICY;\n"
    "    }\n")
IMPORT_COMPARES = ("import_check_destination",
                   "tenant_import_check_destination")
IMPORT_COMPARE = "!" + IDENTITY_EQUAL + "(&authority.main_identity,"\
    "expected_main)"
IMPORT_LOAD = ("rc=import_darwin_live_main(policy,fact_root,lease,tenant_id,"
               "graph,&expected_main);")
IMPORT_RUNS = ("wyl_fact_offline_restore_graph_import_run",
               "wyl_fact_offline_restore_tenant_import_run")
REBASE_WRITE = (
    "if(rollback->darwin_stage_rebased)request.staged_main_identity.domain="
    "graph->expected_main_identity.domain;")
REBASE_CONDITION = (
    "if(rc==WYRELOG_E_POLICY&&rollback->journal.decision"
    "==WYL_FACT_OFFLINE_RESTORE_DECISION_ROLLBACK"
    "&&graph->expected_main_identity.domain!=0"
    "&&graph->staged_main_identity.domain!=0&&!graph->copied){"
    "recorded=graph->expected_main_identity.domain;"
    "rollback->darwin_stage_rebased=TRUE;rc=WYRELOG_E_OK;}")


def _callee(text: str, at: int) -> str | None:
    """The call whose argument list encloses AT, or None."""
    depth = 0
    for index in range(at - 1, -1, -1):
        char = text[index]
        if char == ")":
            depth += 1
        elif char == "(":
            if depth:
                depth -= 1
                continue
            name = re.search(r"(\w+)\s*$", text[:index])
            if name is None:
                continue
            return None if name.group(1) in NOT_CALLS else name.group(1)
        elif char in ";{}":
            return None
    return None


@functools.lru_cache(maxsize=None)
def _check_rule4_file(path: str, view: str) -> None:
    code = "E_LENS_TRANSLATION"
    for name, text in functions(view).items():
        for match in EXPECTED_DEVICE.finditer(text):
            value = flat(_value(text, match.end()))
            if (path, name) == (LOCATOR, WITNESS_OPEN):
                # The witness admits its old main through the exact form.
                if (value != "old_live_device"
                        or WITNESS_LIVE not in flat(text)):
                    raise ContractError(f"{code}: {path}: {name} must set"
                                        " expected_device from a checked"
                                        " lens_to_live_exact")
                continue
            if (path, name, value) != (LOCATOR, PAIR_OPEN, "held.st_dev"):
                raise ContractError(f"{code}: {path}: {name} sets"
                                    f" expected_device to {value}")
        for match in DOMAIN_READ.finditer(text):
            callee = _callee(text, match.start())
            if callee in (None, LENS_TO_LIVE_EXACT):
                continue
            operand = re.search(r"&\s*[\w>.-]*$", text[:match.start()])
            if callee == LENS_TO_RECORDED and operand:
                continue
            if (path, name, callee) not in DOMAIN_ARGUMENTS:
                raise ContractError(f"{code}: {path}: {name} passes a"
                                    f" domain to {callee}")
    for name, text in functions(view).items():
        if (calls(text, "darwin_replacement_main_pass")
                and name != "darwin_replacement_main_prove"):
            raise ContractError(f"{code}: {path}: {name} calls darwin_"
                                "replacement_main_pass itself")


def check_rule4(views: dict[str, str], bodies: dict[str, dict[str, str]]):
    code = "E_LENS_TRANSLATION"
    for path, view in views.items():
        if path.startswith("wyrelog/fact/"):
            _check_rule4_file(path, view)
    prove = flat(body(bodies[LOCATOR], LOCATOR,
                      "darwin_replacement_main_prove"))
    live = prove.find(REPLACEMENT_LIVE)
    if live < 0 or live > prove.find("darwin_replacement_main_pass("):
        raise ContractError(f"{code}: darwin_replacement_main_prove must"
                            " compare the live copy of the journal's stage")
    coordinator = bodies[COORDINATOR]
    if IMPORT_LIVE not in flat(body(coordinator, COORDINATOR,
                                    "import_darwin_live_main")):
        raise ContractError(f"{code}: import_darwin_live_main must return the"
                            " journal's main through a checked"
                            " lens_to_live_exact")
    for name in IMPORT_COMPARES:
        text = flat(body(coordinator, COORDINATOR, name))
        if (text.count(IMPORT_COMPARE) != 1
                or text.count(IDENTITY_EQUAL + "(&authority.") != 1
                or "graph->expected_main_identity" in text):
            raise ContractError(f"{code}: {name} must compare the live main"
                                " with its expected_main")
    for name in IMPORT_RUNS:
        text = flat(body(coordinator, COORDINATOR, name))
        load = text.find("if(rc==WYRELOG_E_OK)" + IMPORT_LOAD)
        if (load < 0 or text.index("&expected_main") < load
                or text.count("&expected_main,") < 2
                or "&graph->expected_main_identity" in text):
            raise ContractError(f"{code}: {name} must translate expected_main"
                                " before it checks a destination")

    code = "E_LENS_STAGE_REBASE"
    for name, text in bodies[ROLLBACK].items():
        writes = len(MINT.findall(text))
        if name == "request_for":
            if writes != 1 or REBASE_WRITE not in flat(text):
                raise ContractError(f"{code}: request_for may replace only"
                                    " the stage's domain, by the main's,"
                                    " under darwin_stage_rebased")
        elif writes:
            raise ContractError(f"{code}: {name} replaces a domain")
    for path in views:
        if "darwin_stage_rebased" not in views[path]:
            continue
        for name, text in bodies[path].items():
            flags = len(re.findall(r"\bdarwin_stage_rebased\s*=(?!=)", text))
            if (path, name) == (ROLLBACK, "darwin_anchor_directory"):
                if flags != 1 or REBASE_CONDITION not in flat(text):
                    raise ContractError(f"{code}: darwin_anchor_directory may"
                                        " rebase the stage only under a"
                                        " decided ROLLBACK, both identities"
                                        " and no preflighted copy")
            elif flags:
                raise ContractError(f"{code}: {path}: {name} sets"
                                    " darwin_stage_rebased")


# ------------------------------------------------------------------ rule 5

OPEN_LOCATOR = "wyl_fact_graph_resolver_open_directory"
OPEN_POLICY = "wyl_policy_store_open_fact_graph_directory"
ANCHOR_GRAPH = "wyl_fact_offline_restore_darwin_anchor_graph"
ANCHOR_ACTIVE = "wyl_fact_offline_restore_darwin_anchor_active_graph"
ANCHOR_ROLLBACK = "darwin_anchor_directory"
ANCHOR_CALL = re.compile(
    r"\b(?:wyl_fact_graph_directory_darwin_anchor|" + ANCHOR_GRAPH + "|"
    + ANCHOR_ACTIVE + "|" + ANCHOR_ROLLBACK + r")\s*\(")
OPEN_CALL = re.compile(r"\b(?:" + OPEN_LOCATOR + "|" + OPEN_POLICY
                       + r")\s*\(")
ANCHOR_USE = re.compile(
    r"\b(?:wyl_fact_artifact_transition(?:_posix)?_(?:open|probe_capability)"
    r"|\w*stage_reader_open\w*|\w*witness_open\w*"
    r"|\w*open_darwin_provisioned_pair\w*|\w*capture_provisioned\w*"
    r"|wyl_fact_graph_directory_(?:capture|compare)_darwin_replacement\w*"
    r"|darwin_replacement\w*|wyl_fact_graph_restore_darwin_\w+"
    r"|wyl_fact_graph_directory_restore_inventory|" + LENS_TO_LIVE
    + r"(?:_exact)?|darwin_post_publish_shape|tenant_finalize_shapes"
    r"|tenant_darwin_(?:companion|select)_evidence|tenant_v8_absorb_wal"
    r"|wyl_fact_offline_restore_stage_new|collect_inventory|recover_unbound"
    r"|open_provider|darwin_prove_undecided|verify_completed_stage_absent"
    r"|\w+_with_effect|\w+_finalize_(?:step|begin))\s*\(")
DIRECTORY_PASSED = re.compile(r"&(?:\w+->|\w+\.)?directory\b(?!\.)")
DECODE = "wyl_fact_graph_darwin_evidence_decode"
GUARD = "if(rc==WYRELOG_E_OK)rc="


def _tenant(loader, operation="item->darwin_provisioning_uuid",
            evidence="&item->darwin_evidence"):
    return (OPEN_POLICY, loader, GUARD + ANCHOR_GRAPH + "(&item->directory,"
            f"graph,{operation},{evidence});", True)


def _posted(loader):
    return (OPEN_LOCATOR, loader, GUARD + "darwin_post_publish_refusal("
            + ANCHOR_GRAPH + "(&directory,graph,provenance.uuid,"
            "&provenance.evidence));", False)


STEP = (OPEN_LOCATOR, "graph_provenance_load", GUARD + ANCHOR_GRAPH
        + "(&directory,g_ptr_array_index(journal.graphs,0),provenance.uuid,"
        "&provenance.evidence);", False)
ACTIVE = "tenant_darwin_provenance_load_all"
SELECTED = "tenant_darwin_selected_provenance_load_all"
TENANT = "wyl_fact_offline_restore_tenant_"
GRAPH_STEP = "wyl_fact_offline_restore_graph_commit_"

# (path, function): (opener, evidence, anchor, adjacent).  The opener is None
# where a caller opened the directory, the evidence None where the anchor
# reads it; adjacent: the anchor directly follows the open.
ANCHOR_SITES = {
    (AUTHORITY, "tenant_bind_provisioned_old_run"): _tenant(ACTIVE),
    (AUTHORITY, "tenant_commit_step_run"): _tenant(ACTIVE),
    (AUTHORITY, TENANT + "commit_v5_prove_complete"): _tenant(ACTIVE),
    (AUTHORITY, TENANT + "reserve_replacements_run"): _tenant(ACTIVE),
    (AUTHORITY, TENANT + "companion_sync_run"): _tenant(ACTIVE),
    (AUTHORITY, TENANT + "select_replacements_run"): _tenant(ACTIVE),
    (AUTHORITY, TENANT + "commit_v7_prove_selected"): _tenant(SELECTED),
    (AUTHORITY, TENANT + "finalize_graph_run"): _tenant(SELECTED),
    (AUTHORITY, TENANT + "promote_run"): _tenant(SELECTED),
    (AUTHORITY, TENANT + "commit_v8_prove_terminal"): _tenant(
        "tenant_darwin_active_provenance_load_all",
        "graph->replacement_provisioning_uuid",
        "&item->darwin_replacement_evidence"),
    (AUTHORITY, "wyl_fact_offline_restore_graph_bind_provisioned_old_run"): (
        OPEN_LOCATOR, DECODE, GUARD + ANCHOR_GRAPH + "(&directory,graph,"
        "darwin_provisioning_uuid,&darwin_evidence);", False),
    (AUTHORITY, GRAPH_STEP + "sync_staged_run"): STEP,
    (AUTHORITY, GRAPH_STEP + "retain_run"): STEP,
    (AUTHORITY, GRAPH_STEP + "sync_retained_run"): STEP,
    (AUTHORITY, GRAPH_STEP + "publish_run"): STEP,
    (AUTHORITY, "darwin_companion_recover"): _posted("graph_provenance_load"),
    (AUTHORITY, "darwin_select_replacement"): _posted(
        "graph_provenance_load"),
    (AUTHORITY, "darwin_finalize_selected"): _posted(
        "graph_selected_provenance_load"),
    (AUTHORITY, "darwin_finalized_prove_terminal"): _posted(
        "graph_selected_provenance_load"),
    (AUTHORITY, "darwin_selected_namespace_prove"): _posted(
        "graph_selected_provenance_load"),
    (AUTHORITY, "darwin_promote_selected"): _posted(
        "graph_selected_provenance_load"),
    (ROLLBACK, "open_active_pair"): (
        None, DECODE, GUARD + ANCHOR_ROLLBACK + "(rollback,selected->op_uuid,"
        "&evidence);", False),
    (JOURNAL_STAGE, ANCHOR_ACTIVE): (
        None, DECODE, GUARD + ANCHOR_GRAPH + "(directory,graph,"
        "record->op_uuid,&evidence);", False),
    (JOURNAL_STAGE, "offline_restore_journal_stage_new"): (
        OPEN_LOCATOR, None, GUARD + ANCHOR_ACTIVE + "(policy,"
        "session->journal.tenant_id,graph,&session->directory);", False),
    (VALIDATION, "open_pair"): (
        None, DECODE, GUARD + ANCHOR_GRAPH + "(&graph->directory,expected,"
        "graph->provisioning_uuid,&evidence);", False),
    (COORDINATOR, "import_darwin_live_main"): (
        OPEN_LOCATOR, None, GUARD + ANCHOR_ACTIVE + "(policy,tenant_id,graph,"
        "&directory);", False),
    (COORDINATOR, "tenant_import_verify_bound"): (
        OPEN_LOCATOR, DECODE, GUARD + ANCHOR_GRAPH + "(&directory,graph,"
        "record->op_uuid,&evidence);", False),
}
# The two functions every site above reaches the locator's anchor through.
ANCHOR_LEAVES = {
    (STAGE, ANCHOR_GRAPH): GUARD + "wyl_fact_graph_directory_darwin_anchor("
    "directory,provisioning_uuid,evidence,recorded);",
    (ROLLBACK, ANCHOR_ROLLBACK): "if(rc==WYRELOG_E_OK&&recorded!=0)rc="
    "wyl_fact_graph_directory_darwin_anchor(&rollback->directory,"
    "provisioning_uuid,evidence,recorded);",
}
# (path, function): the site it opens the directory for.
ANCHOR_CALLERS = {
    (ROLLBACK, "rollback_one_run"): "open_active_pair(&rollback);",
    (ROLLBACK, "wyl_fact_offline_restore_rollback_release_run"):
        "open_active_pair(current);",
    (VALIDATION, "session_new"): "open_pair(session,graph,expected);",
}
ANCHOR_EXEMPT = {
    ("wyrelog/fact/offline-restore-begin-private.c", "observe"):
        "begin records the device; no journal exists yet",
    ("wyrelog/fact/offline-restore-dry-run-private.c", "observe_graph"):
        "a dry run reads no journal",
}


def _statement_end(text: str, at: int) -> int:
    return text.index(";", at) + 1


def _check_site(path: str, name: str, text: str, site: tuple) -> None:
    opener, evidence, statement, adjacent = site
    anchors = list(ANCHOR_CALL.finditer(text))
    opens = list(OPEN_CALL.finditer(text))
    where = f"{path}: {name}"
    if len(anchors) != 1 or len(opens) != (0 if opener is None else 1):
        raise ContractError(f"E_LENS_ANCHOR_MISSING: {where} must open and"
                            " anchor its directory exactly once")
    whole = flat(text)
    if whole.count(statement) != 1:
        raise ContractError(f"E_LENS_ANCHOR_FORM: {where} must anchor by"
                            f" {statement}")
    anchor = anchors[0].start()
    if evidence is not None:
        read = re.search(r"\b" + evidence + r"\s*\(", text)
        if read is None or read.start() > anchor:
            raise ContractError(f"E_LENS_ANCHOR_ORDER: {where} must call"
                                f" {evidence} before its anchor")
    if opener is not None:
        after = _statement_end(text, opens[0].start())
        if not calls(text[opens[0].start():], opener) or after > anchor:
            raise ContractError(f"E_LENS_ANCHOR_ORDER: {where} must anchor"
                                " after it opens the directory")
        between = flat(text[after:_statement_end(text, anchor)])
        if (between != statement if adjacent
                else DIRECTORY_PASSED.search(flat(text[after:anchor]))):
            raise ContractError(f"E_LENS_ANCHOR_ORDER: {where} must anchor"
                                " before anything uses the directory")
    use = ANCHOR_USE.search(text)
    if use is not None and use.start() < anchor:
        raise ContractError(f"E_LENS_ANCHOR_ORDER: {where} calls"
                            f" {flat(use.group(0))} before its anchor")


def check_rule5(views: dict[str, str], bodies: dict[str, dict[str, str]]):
    for (path, name), site in ANCHOR_SITES.items():
        _check_site(path, name, body(bodies[path], path, name), site)
    for (path, name), statement in ANCHOR_LEAVES.items():
        text = body(bodies[path], path, name)
        if (len(ANCHOR_CALL.findall(text)) != 1
                or statement not in flat(text)):
            raise ContractError(f"E_LENS_ANCHOR_FORM: {path}: {name} must"
                                f" anchor by {statement}")
    for (path, name), call in ANCHOR_CALLERS.items():
        text = body(bodies[path], path, name)
        helper = call[:call.index("(")]
        opens = list(OPEN_CALL.finditer(text))
        found = list(re.finditer(r"\b" + helper + r"\s*\(", text))
        if (len(opens) != 1 or len(found) != 1
                or GUARD + call not in flat(text)):
            raise ContractError(f"E_LENS_ANCHOR_MISSING: {path}: {name} must"
                                f" open one directory and {call} once")
        after = _statement_end(text, opens[0].start())
        use = ANCHOR_USE.search(text)
        if (after > found[0].start() or DIRECTORY_PASSED.search(
                flat(text[after:found[0].start()]))
                or (use is not None and use.start() < found[0].start())):
            raise ContractError(f"E_LENS_ANCHOR_ORDER: {path}: {name} must"
                                f" call {helper} after the open and before"
                                " anything uses the directory")
    known = set(ANCHOR_SITES) | set(ANCHOR_CALLERS) | set(ANCHOR_EXEMPT)
    for path in views:
        if not path.startswith("wyrelog/fact/offline-restore-"):
            continue
        for name, text in bodies[path].items():
            if OPEN_CALL.search(text) and (path, name) not in known:
                raise ContractError(f"E_LENS_ANCHOR_MISSING: {path}: {name}"
                                    " opens a graph directory no table"
                                    " names")


# ------------------------------------------------------------------ rule 6

LOOSE_NAME = re.compile(r"\b" + LENS_TO_LIVE + r"\b")
LOOSE_DEFINITION = re.compile(r"(\bstatic\s+)?\bguint64\s+" + LENS_TO_LIVE
                              + r"\s*\(")


def check_rule6(sources: dict[str, str]) -> None:
    code = "E_LENS_LOOSE_PUBLIC"
    for path, text in sources.items():
        # Every branch: a loose name under a non-Apple condition counts too.
        view = code_view(text)
        if path != DARWIN:
            if LOOSE_NAME.search(view):
                raise ContractError(f"{code}: {path} names {LENS_TO_LIVE};"
                                    " translate through lens_to_live_exact")
            continue
        for match in LOOSE_DEFINITION.finditer(view):
            if match.group(1) is None:
                raise ContractError(f"{code}: {path} defines {LENS_TO_LIVE}"
                                    " public")


# ------------------------------------------------------------------ driver


def production_sources(root: Path) -> dict[str, str]:
    sources = {}
    for path in sorted([*(root / "wyrelog").rglob("*.c"),
                        *(root / "wyrelog").rglob("*.h")]):
        sources[path.relative_to(root).as_posix()] = path.read_text(
            encoding="utf-8")
    for path in RULE1_SOURCES + (DARWIN, DARWIN_H, JOURNAL, AUTHORITY,
                                 COORDINATOR, JOURNAL_STAGE, VALIDATION):
        if path not in sources:
            raise ContractError(f"E_LENS_NO_SOURCE: {path} is missing")
    return sources


def check_sources(sources: dict[str, str]) -> None:
    # Rules 1 to 5 read function bodies, so C sources only; rule 6 reads
    # headers too.
    views = {path: apple_view(text) for path, text in sources.items()
             if path.endswith(".c")}
    bodies = {path: functions(view) for path, view in views.items()}
    check_rule1(views, bodies)
    check_rule2(views, bodies)
    check_rule3(views, bodies)
    check_rule4(views, bodies)
    check_rule5(views, bodies)
    check_rule6(sources)


def _insert_after(anchor: str, addition: str):
    def transform(text: str) -> str:
        return text.replace(anchor, anchor + addition, 1)
    return transform


def _replace(old: str, new: str):
    def transform(text: str) -> str:
        return text.replace(old, new, 1)
    return transform


def _within(name: str, transform):
    """TRANSFORM on the body of NAME alone."""
    def apply(text: str) -> str:
        head = re.search(r"^" + name + r"\b(?:/\*.*?\*/|[^;{/])*\n\{",
                         text, re.M | re.S)
        if head is None:
            return text
        end = text.index("\n}\n", head.end())
        start = head.end() - 1
        return text[:start] + transform(text[start:end]) + text[end:]
    return apply


def _rename_call(old: str, new: str):
    def transform(text: str) -> str:
        return re.sub(r"\b" + old + r"(?=\s*\()", new, text)
    return transform


def _anchor_after(first_use: str):
    """The anchor's call renamed away and made again after FIRST_USE."""
    def transform(text: str) -> str:
        moved = re.search(r"    if \(rc == WYRELOG_E_OK\)\n      rc = "
                          + ANCHOR_GRAPH + r"[^;]*;\n", text)
        if moved is None:
            return text
        rest = text[:moved.start()] + text[moved.end():]
        use = re.search(r"\b" + first_use + r"\s*\([^;]*;\n", rest)
        return rest[:use.end()] + moved.group(0) + rest[use.end():]
    return transform


def _use_before_anchor(text: str) -> str:
    """A stage reader opened just before the anchor's guard."""
    anchor = ANCHOR_CALL.search(text)
    guard = text.rfind("if (rc == WYRELOG_E_OK)", 0, anchor.start())
    return (text[:guard] + "wyl_fact_graph_directory_restore_stage_reader_"
            "open_exact ();\n  " + text[guard:])


def _decode_after_anchor(evidence: str):
    """The evidence read renamed away and made again after the anchor."""
    def transform(text: str) -> str:
        text = _rename_call(evidence, "evidence_skipped")(text)
        end = text.index(";", ANCHOR_CALL.search(text).start()) + 1
        return text[:end] + f"\n  {evidence} ();" + text[end:]
    return transform


NAME_STILL = ("  WylFactArtifactInventoryIdentity identity = { 0 };\n"
              "  if (!identity_from_stat_entry (provider, &st, &identity)\n")
NAMED_ENTRY = "  out_entry->present = TRUE;\n"
PRE_STAGE = "    out_inventory->main_present = captured.main_present;\n"

LOOSE_BODY = (" (const WylFactGraphDarwinDeviceLens *lens,\n"
              "    guint64 recorded_device)\n{\n"
              "  return lens != NULL && lens->active\n"
              "         && recorded_device == lens->recorded ? lens->live\n"
              "         : recorded_device;\n}\n\n")
LENS_TO_RECORDED_DEFINITION = "wyrelog_error_t\n" + LENS_TO_RECORDED + " (\n"

# Forms that must still pass: (label, path, transform).
ALLOWED = [
    ("a static loose helper inside the lens", DARWIN,
     _replace(LENS_TO_RECORDED_DEFINITION, "static guint64\n" + LENS_TO_LIVE
              + LOOSE_BODY + LENS_TO_RECORDED_DEFINITION)),
    ("a validity check", TRANSITION,
     _insert_after(NAME_STILL, "  if (expected->identity.domain == 0)\n"
                   "    return FALSE;\n")),
    ("a whole-identity compare", TRANSITION,
     _insert_after(NAME_STILL, "  if (!wyl_fact_artifact_inventory_identity_"
                   "equal (&identity, &expected->identity))\n"
                   "    return FALSE;\n")),
    ("a raw mint off Apple", NAMESPACE,
     _insert_after(NAMED_ENTRY, "#ifdef __linux__\n  out_entry->identity."
                   "domain = (guint64) statbuf.st_dev;\n#endif\n")),
    ("a raw mint in a comment", NAMESPACE,
     _insert_after(NAMED_ENTRY, "  /* out_entry->identity.domain ="
                   " (guint64) statbuf.st_dev; */\n")),
]

# Forms that must fail: (label, path, transform, code).
BANNED = [
    ("the unsplit mint", TRANSITION,
     _insert_after(NAME_STILL, "  identity = identity_from_stat (&st);\n"),
     "E_LENS_UNSPLIT_MINT"),
    ("a raw entry mint in execute", TRANSITION,
     _insert_after(NAME_STILL, "  identity.domain = (guint64) st.st_dev;\n"),
     "E_LENS_RAW_MINT"),
    ("a raw entry mint in the scanner", NAMESPACE,
     _insert_after(NAMED_ENTRY, "  out_entry->identity.domain ="
                   " (guint64) statbuf.st_dev;\n"),
     "E_LENS_RAW_MINT"),
    ("a raw mint in the Windows else arm", NAMESPACE,
     _insert_after(NAMED_ENTRY, "#ifdef G_OS_WIN32\n#else\n  out_entry->"
                   "identity.domain = (guint64) statbuf.st_dev;\n#endif\n"),
     "E_LENS_RAW_MINT"),
    ("the stage left live", STAGE,
     _replace("    out_identity->domain = recorded_device;\n", ""),
     "E_LENS_RAW_MINT"),
    ("a raw st_dev compare", TRANSITION,
     _insert_after(NAME_STILL, "  if ((guint64) st.st_dev !="
                   " expected->identity.domain)\n    return FALSE;\n"),
     "E_LENS_RAW_COMPARE"),
    ("a raw device-field compare", TRANSITION,
     _insert_after(NAME_STILL, "  if (provider->graph_device =="
                   " expected->identity.domain)\n    return FALSE;\n"),
     "E_LENS_RAW_COMPARE"),
    ("the old pair kept under a lens", NAMESPACE,
     _replace("\n      || (lens != NULL && lens->active))))", "))))"),
     "E_LENS_RAW_COMPARE"),
    ("the reader left untranslated", LOCATOR,
     _replace("  if (wyl_fact_graph_darwin_lens_to_live_exact"
              " (&directory->darwin_lens,\n"
              "      expected_identity->domain, &darwin_live.domain)"
              " != WYRELOG_E_OK)\n    return WYRELOG_E_POLICY;\n", ""),
     "E_LENS_RAW_COMPARE"),
    ("the reader translated loosely", LOCATOR,
     _replace("  if (wyl_fact_graph_darwin_lens_to_live_exact"
              " (&directory->darwin_lens,\n"
              "      expected_identity->domain, &darwin_live.domain)"
              " != WYRELOG_E_OK)\n    return WYRELOG_E_POLICY;\n",
              "  darwin_live.domain = wyl_fact_graph_darwin_lens_to_live\n"
              "        (&directory->darwin_lens, darwin_live.domain);\n"),
     "E_LENS_RAW_COMPARE"),
    ("the reader translation result ignored", LOCATOR,
     _replace("  if (wyl_fact_graph_darwin_lens_to_live_exact"
              " (&directory->darwin_lens,\n"
              "      expected_identity->domain, &darwin_live.domain)"
              " != WYRELOG_E_OK)\n    return WYRELOG_E_POLICY;\n",
              "  (void) wyl_fact_graph_darwin_lens_to_live_exact"
              " (&directory->darwin_lens,\n"
              "      expected_identity->domain, &darwin_live.domain);\n"),
     "E_LENS_RAW_COMPARE"),
    ("the post-publish old main translated loosely", LOCATOR,
     _replace("  if (wyl_fact_graph_darwin_lens_to_live_exact"
              " (&directory->darwin_lens,\n"
              "      old_identity->domain, &live_old.domain)"
              " != WYRELOG_E_OK\n      || ",
              "  live_old.domain = wyl_fact_graph_darwin_lens_to_live\n"
              "        (&directory->darwin_lens, live_old.domain);\n"
              "  if ("),
     "E_LENS_RAW_COMPARE"),
    ("the post-publish new main result ignored", LOCATOR,
     _replace("      || wyl_fact_graph_darwin_lens_to_live_exact"
              " (&directory->darwin_lens,\n"
              "      new_identity->domain, &live_new.domain)"
              " != WYRELOG_E_OK)\n",
              "      || (wyl_fact_graph_darwin_lens_to_live_exact"
              " (&directory->darwin_lens,\n"
              "      new_identity->domain, &live_new.domain), FALSE))\n"),
     "E_LENS_RAW_COMPARE"),
    ("the witness translated loosely", LOCATOR,
     _replace("  witness->expected_device = old_live_device;",
              "  witness->expected_device = wyl_fact_graph_darwin_lens_to_live"
              "\n        (&directory->darwin_lens,"
              " expected_old_main->domain);"),
     "E_LENS_TRANSLATION"),
    ("the witness translation result ignored", LOCATOR,
     _replace("      expected_old_main->domain, &old_live_device)"
              " != WYRELOG_E_OK)\n    rc = WYRELOG_E_POLICY;",
              "      expected_old_main->domain, &old_live_device)"
              " != WYRELOG_E_OK)\n    (void) 0;"),
     "E_LENS_TRANSLATION"),
    ("the inventory translated loosely", LOCATOR,
     _replace("    if (wyl_fact_graph_darwin_lens_to_live_exact"
              " (&directory->darwin_lens,\n"
              "        expected_stage->domain, &darwin_live_stage.domain)"
              " != WYRELOG_E_OK)\n      return WYRELOG_E_POLICY;\n",
              "    darwin_live_stage.domain ="
              " wyl_fact_graph_darwin_lens_to_live"
              "\n          (&directory->darwin_lens,"
              " darwin_live_stage.domain);\n"),
     "E_LENS_RAW_COMPARE"),
    ("the inventory left untranslated", LOCATOR,
     lambda text: _replace(
         "  if (present\n"
         "      && wyl_fact_graph_darwin_lens_to_live_exact"
         " (&directory->darwin_lens,\n"
         "      expected_main->domain, &darwin_live_main.domain)"
         " != WYRELOG_E_OK)\n    return WYRELOG_E_POLICY;\n", "")(
         _replace("    if (wyl_fact_graph_darwin_lens_to_live_exact"
                  " (&directory->darwin_lens,\n"
                  "        expected_stage->domain,"
                  " &darwin_live_stage.domain)"
                  " != WYRELOG_E_OK)\n      return WYRELOG_E_POLICY;\n",
                  "")(text)),
     "E_LENS_RAW_COMPARE"),
    ("the main translated only when absent", LOCATOR,
     _replace("  if (present\n      && wyl_fact_graph_darwin_lens_to",
              "  if (!present\n      && wyl_fact_graph_darwin_lens_to"),
     "E_LENS_RAW_COMPARE"),
    ("the main translated from the stage", LOCATOR,
     _replace("      expected_main->domain, &darwin_live_main.domain)",
              "      expected_stage->domain, &darwin_live_main.domain)"),
     "E_LENS_RAW_COMPARE"),
    ("the inventory translation result ignored", LOCATOR,
     _replace("    if (wyl_fact_graph_darwin_lens_to_live_exact"
              " (&directory->darwin_lens,\n"
              "        expected_stage->domain, &darwin_live_stage.domain)"
              " != WYRELOG_E_OK)\n      return WYRELOG_E_POLICY;\n",
              "    (void) wyl_fact_graph_darwin_lens_to_live_exact"
              " (&directory->darwin_lens,\n"
              "        expected_stage->domain,"
              " &darwin_live_stage.domain);\n"),
     "E_LENS_RAW_COMPARE"),
    ("C2's invariant dropped", JOURNAL,
     _replace("      || darwin_identity_off_recorded_domain (graph, identity)",
              "      || FALSE"),
     "E_LENS_ONE_DOMAIN"),
    ("a lens field set by hand", LOCATOR,
     _insert_after(PRE_STAGE, "  directory->darwin_lens.active = TRUE;\n"),
     "E_LENS_HAND_BUILT"),
    ("a lens compound literal", LOCATOR,
     _insert_after(PRE_STAGE, "  (void) (WylFactGraphDarwinDeviceLens)"
                   " { TRUE, 1, 2 };\n"),
     "E_LENS_HAND_BUILT"),
    ("a lens initializer", TRANSITION,
     _insert_after(NAME_STILL, "  WylFactGraphDarwinDeviceLens lens ="
                   " { TRUE, 1, 2 };\n  (void) lens;\n"),
     "E_LENS_HAND_BUILT"),
    ("the anchor storing another lens", LOCATOR,
     _replace("  directory->darwin_lens = lens;\n",
              "  directory->darwin_lens = directory->darwin_lens;\n"),
     "E_LENS_HAND_BUILT"),
    ("capture without the lens", TRANSITION,
     _replace("          &provider->directory->darwin_lens,"
              " inventory_provider_revalidate,",
              "          NULL, inventory_provider_revalidate,"),
     "E_LENS_CAPTURE_WIRING"),
    ("a miss reported NOT_APPLIED", TRANSITION,
     _replace("      && (guint64) st->st_ino == expected->object)\n"
              "    return WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_UNKNOWN;",
              "      && (guint64) st->st_ino == expected->object)\n"
              "    return WYL_FACT_ARTIFACT_MAIN_TRANSITION_EFFECT_"
              "NOT_APPLIED;"),
     "E_LENS_MISS_EFFECT"),
    ("a stale pair accepted", LOCATOR,
     _replace("      || pair->directory.darwin_lens.live !="
              " directory->darwin_lens.live)\n",
              "      || FALSE)\n"),
     "E_LENS_STALE_PAIR"),
    ("the witness device left recorded", LOCATOR,
     _within("wyl_fact_graph_provisioned_restore_witness_open_with_evidence",
             lambda text: re.sub(
                 r"witness->expected_device = [^;]*;",
                 "witness->expected_device = expected_old_main->domain;",
                 text)),
     "E_LENS_TRANSLATION"),
    ("the replacement main left recorded", LOCATOR,
     _replace("  if (wyl_fact_graph_darwin_lens_to_live_exact"
              " (&directory->darwin_lens,\n"
              "      staged_main->domain, &live_main.domain)"
              " != WYRELOG_E_OK)\n    return WYRELOG_E_POLICY;\n", ""),
     "E_LENS_TRANSLATION"),
    ("the replacement main translated loosely", LOCATOR,
     _replace("  if (wyl_fact_graph_darwin_lens_to_live_exact"
              " (&directory->darwin_lens,\n"
              "      staged_main->domain, &live_main.domain)"
              " != WYRELOG_E_OK)\n    return WYRELOG_E_POLICY;\n",
              "  live_main.domain = wyl_fact_graph_darwin_lens_to_live\n"
              "        (&directory->darwin_lens, live_main.domain);\n"),
     "E_LENS_TRANSLATION"),
    ("the replacement's live copy unused", LOCATOR,
     _replace("  staged_main = &live_main;\n", ""), "E_LENS_TRANSLATION"),
    ("a journal domain passed untranslated", LOCATOR,
     _within("darwin_replacement_main_prove", _replace(
         "  WylFactGraphDarwinOperationEvidence decoded = { 0 };\n",
         "  (void) darwin_final_name_revalidate (directory, 0,"
         " staged_main->domain,\n      0);\n")),
     "E_LENS_TRANSLATION"),
    ("the imported main left recorded", COORDINATOR,
     _replace(IMPORT_EXACT, ""), "E_LENS_TRANSLATION"),
    ("the imported main translated loosely", COORDINATOR,
     _replace(IMPORT_EXACT,
              "    out_main->domain = wyl_fact_graph_darwin_lens_to_live\n"
              "          (&directory.darwin_lens, out_main->domain);\n"),
     "E_LENS_TRANSLATION"),
    ("the imported main translation result ignored", COORDINATOR,
     _replace(IMPORT_EXACT,
              "    if (!identity_is_zero (out_main))\n"
              "      (void) wyl_fact_graph_darwin_lens_to_live_exact\n"
              "            (&directory.darwin_lens,\n"
              "          graph->expected_main_identity.domain,"
              " &out_main->domain);\n"),
     "E_LENS_TRANSLATION"),
    ("the imported main kept on a refusal", COORDINATOR,
     _replace("      *out_main = (WylFactArtifactInventoryIdentity) { 0 };\n",
              ""),
     "E_LENS_TRANSLATION"),
    ("the imported main translated without the present gate", COORDINATOR,
     _replace("    if (!identity_is_zero (out_main)\n        && ", "    if ("),
     "E_LENS_TRANSLATION"),
    ("the stage rebased while undecided", ROLLBACK,
     _replace("  if (rc == WYRELOG_E_POLICY && rollback->journal.decision\n"
              "      == WYL_FACT_OFFLINE_RESTORE_DECISION_ROLLBACK\n",
              "  if (rc == WYRELOG_E_POLICY\n"),
     "E_LENS_STAGE_REBASE"),
    ("a preflighted stage rebased", ROLLBACK,
     _replace(" && !graph->copied) {", ") {"), "E_LENS_STAGE_REBASE"),
    ("the stage's domain replaced without the flag", ROLLBACK,
     _replace("  if (rollback->darwin_stage_rebased)\n", ""),
     "E_LENS_STAGE_REBASE"),
    ("the stage's domain replaced outside request_for", ROLLBACK,
     _within("open_active_pair", _insert_after(
         "  if (graph->expected_main_absent)\n    return WYRELOG_E_OK;\n",
         "  rollback->orphan_identity.domain =\n"
         "      graph->expected_main_identity.domain;\n")),
     "E_LENS_STAGE_REBASE"),
    ("the flag set outside the anchor", ROLLBACK,
     _within("open_active_pair", _insert_after(
         "  if (graph->expected_main_absent)\n    return WYRELOG_E_OK;\n",
         "  rollback->darwin_stage_rebased = TRUE;\n")),
     "E_LENS_STAGE_REBASE"),
    ("the tenant step anchored after its provider", AUTHORITY,
     _within("tenant_commit_step_run",
             _anchor_after("wyl_fact_artifact_transition_posix_open")),
     "E_LENS_ANCHOR_ORDER"),
    ("the tenant v8 proof anchored after the WAL", AUTHORITY,
     _within(TENANT + "commit_v8_prove_terminal",
             _anchor_after("tenant_v8_absorb_wal")),
     "E_LENS_ANCHOR_ORDER"),
    ("the tenant v8 proof anchored by the old operation", AUTHORITY,
     _within(TENANT + "commit_v8_prove_terminal", _replace(
         "              graph, graph->replacement_provisioning_uuid,\n",
         "              graph, graph->old_provisioning_uuid,\n")),
     "E_LENS_ANCHOR_FORM"),
    ("an anchor's result dropped", AUTHORITY,
     _within("tenant_commit_step_run", _replace(
         "      rc = " + ANCHOR_GRAPH + " (", "      (void) " + ANCHOR_GRAPH
         + " (")),
     "E_LENS_ANCHOR_FORM"),
    ("an effect callback opening its own directory", AUTHORITY,
     _within("tenant_bind_prove_graph", _replace(
         "{\n", "{\n  (void) " + OPEN_POLICY + " ();\n")),
     "E_LENS_ANCHOR_MISSING"),
    ("the rollback's pair helper called twice", ROLLBACK,
     _within("rollback_one_run", _replace(
         "open_active_pair (&rollback);",
         "open_active_pair (&rollback);\n"
         "  (void) open_active_pair (&rollback);")),
     "E_LENS_ANCHOR_MISSING"),
    ("the shared anchor ignoring the recorded domain", STAGE,
     _within(ANCHOR_GRAPH, _replace("evidence, recorded);",
                                    "evidence, 0);")),
     "E_LENS_ANCHOR_FORM"),
    ("the loose translation defined public again", DARWIN,
     _replace(LENS_TO_RECORDED_DEFINITION, "guint64\n" + LENS_TO_LIVE
              + LOOSE_BODY + LENS_TO_RECORDED_DEFINITION),
     "E_LENS_LOOSE_PUBLIC"),
    ("the loose translation declared again", DARWIN_H,
     _replace("wyrelog_error_t " + LENS_TO_RECORDED,
              "guint64 " + LENS_TO_LIVE
              + "\n  (const WylFactGraphDarwinDeviceLens * lens,"
              " guint64 recorded_device);\nwyrelog_error_t "
              + LENS_TO_RECORDED),
     "E_LENS_LOOSE_PUBLIC"),
    ("the loose translation declared off Apple", DARWIN_H,
     _replace("wyrelog_error_t " + LENS_TO_RECORDED,
              "#ifndef __APPLE__\nguint64 " + LENS_TO_LIVE
              + "\n  (const WylFactGraphDarwinDeviceLens * lens,"
              " guint64 recorded_device);\n#endif\nwyrelog_error_t "
              + LENS_TO_RECORDED),
     "E_LENS_LOOSE_PUBLIC"),
    ("a loose call in a non-Apple branch", LOCATOR,
     _within("wyl_fact_graph_locator_init", _replace(
         "  if (locator == NULL)\n",
         "#ifndef __APPLE__\n  (void) " + LENS_TO_LIVE + " (NULL, 0);\n"
         "#endif\n  if (locator == NULL)\n")),
     "E_LENS_LOOSE_PUBLIC"),
    ("a loose call outside every pinned site", LOCATOR,
     _within("wyl_fact_graph_locator_init", _replace(
         "  if (locator == NULL)\n",
         "  (void) " + LENS_TO_LIVE + " (NULL, 0);\n"
         "  if (locator == NULL)\n")),
     "E_LENS_LOOSE_PUBLIC"),
] + [
    (f"{name} comparing the journal's main", COORDINATOR,
     _within(name, _replace("expected_main))",
                            "&graph->expected_main_identity))")),
     "E_LENS_TRANSLATION")
    for name in IMPORT_COMPARES
] + [
    (f"{name} checking before it translates", COORDINATOR,
     _within(name, _rename_call("import_darwin_live_main", "keep_recorded")),
     "E_LENS_TRANSLATION")
    for name in IMPORT_RUNS
] + [
    mutant
    for (path, name), site in ANCHOR_SITES.items()
    for mutant in (
        (f"{name} not anchored", path,
         _within(name, lambda text: ANCHOR_CALL.sub("keep_unanchored (",
                                                    text)),
         "E_LENS_ANCHOR_MISSING"),
        (f"{name} anchored twice", path,
         _within(name, lambda text: ANCHOR_CALL.sub(
             lambda match: match.group(0) + ") || " + match.group(0), text)),
         "E_LENS_ANCHOR_MISSING"),
        (f"{name} reading a stage before its anchor", path,
         _within(name, _use_before_anchor), "E_LENS_ANCHOR_ORDER"),
    ) + (() if site[1] is None else (
        (f"{name} anchored before its evidence", path,
         _within(name, _decode_after_anchor(site[1])),
         "E_LENS_ANCHOR_ORDER"),
    ))
]


def self_test(root: Path) -> None:
    sources = production_sources(root)
    check_sources(sources)
    for label, path, transform in ALLOWED:
        mutated = transform(sources[path])
        if mutated == sources[path]:
            raise ContractError(f"self-test form did not apply: {label}")
        try:
            check_sources({**sources, path: mutated})
        except ContractError as error:
            raise ContractError(f"self-test allowed form refused: {label}:"
                                f" {error}") from error
    for label, path, transform, code in BANNED:
        mutated = transform(sources[path])
        if mutated == sources[path]:
            raise ContractError(f"self-test mutant did not apply: {label}")
        try:
            check_sources({**sources, path: mutated})
        except ContractError as error:
            if not str(error).startswith(code + ":"):
                raise ContractError(f"self-test mutant failed for another"
                                    f" reason: {label}: {error}") from error
            continue
        raise ContractError(f"self-test mutant survived: {label}")


def main(argv: list[str]) -> int:
    if len(argv) == 2 and argv[1] == "--self-test":
        try:
            self_test(Path(__file__).resolve().parent.parent)
        except ContractError as error:
            print(f"darwin-device-lens-wiring self-test: {error}",
                  file=sys.stderr)
            return 1
        print("darwin-device-lens-wiring self-test: OK")
        return 0
    if len(argv) != 2:
        print(f"usage: {argv[0]} [--self-test] SOURCE_ROOT", file=sys.stderr)
        return 2
    try:
        check_sources(production_sources(Path(argv[1])))
    except ContractError as error:
        print(f"darwin-device-lens-wiring: {error}", file=sys.stderr)
        return 1
    print("darwin-device-lens-wiring: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
