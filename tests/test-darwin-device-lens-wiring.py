#!/usr/bin/env python3
"""Pin the #1303 Darwin device lens to the places that mint and compare
identities in recorded space.

After a remount the journal's identities carry the recorded device R while
every live st_dev reads N.  An anchored graph directory carries a lens that
maps one to the other (wyl_fact_graph_directory_darwin_anchor).  Journal
values are translated to live space once, at entry, through
wyl_fact_graph_darwin_lens_to_live; identities the journal will bind, or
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

Rule 1, on the Apple view of the locator, transition-posix, namespace and
restore-stage sources:

- E_LENS_UNSPLIT_MINT: identity_from_stat( is gone; transition-posix mints
  through identity_from_stat_entry (entries, with the test bypass) or
  identity_from_stat_container (directory and lock), both lensed.
- E_LENS_RAW_MINT: a ``.domain =`` or ``->domain =`` whose value reads
  st_dev or a device field is allowed only in the functions MINT_SITES
  names, each with the condition it states; a lens_to_live value is a
  translation, not a mint.
- E_LENS_RAW_COMPARE: an ``==`` or ``!=`` between an identity's domain and
  anything but 0 is allowed only in the functions COMPARE_SITES names, each
  of which compares a live copy that a named translator made.  Two forms
  stay allowed everywhere (#1303 R-N2): a journal identity passed whole to
  wyl_fact_artifact_inventory_identity_equal, where both sides are in one
  space, and a ``== 0`` or ``!= 0`` validity check.

The translations are complete only with the C2 one-domain invariant: a
journal value already in live space N would pass lens_to_live unchanged
and compare equal, so nothing here could tell it from a translated one.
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

LOCATOR = "wyrelog/fact/graph-locator-private.c"
DARWIN = "wyrelog/fact/graph-locator-darwin-private.c"
TRANSITION = "wyrelog/fact/graph-artifact-transition-posix-private.c"
NAMESPACE = "wyrelog/fact/graph-artifact-namespace-private.c"
STAGE = "wyrelog/fact/offline-restore-stage-private.c"
JOURNAL = "wyrelog/fact/offline-restore-journal-private.c"
RULE1_SOURCES = (LOCATOR, TRANSITION, NAMESPACE, STAGE)

DEFINED = {"__APPLE__"}
UNDEFINED = {"G_OS_WIN32", "_WIN32", "__linux__"}

LENS_TO_LIVE = "wyl_fact_graph_darwin_lens_to_live"
LENS_TO_RECORDED = "wyl_fact_graph_darwin_lens_to_recorded"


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


def _translator(bodies, path, name):
    return calls(body(bodies, path, name), LENS_TO_LIVE)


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


def _compare_inventory(views, bodies):
    return _translator(bodies[LOCATOR], LOCATOR, "restore_inventory_capture")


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


def check_rule2(views: dict[str, str], bodies: dict[str, dict[str, str]]):
    for path, view in views.items():
        if path == JOURNAL and path not in bodies:
            continue
        for pattern in (LENS_LITERAL, LENS_INITIALIZER, LENS_MEMCPY):
            if pattern.search(view):
                raise ContractError(f"E_LENS_HAND_BUILT: {path}: a lens is"
                                    " built outside classify")
        for name, text in bodies[path].items():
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


# ------------------------------------------------------------------ driver


def production_sources(root: Path) -> dict[str, str]:
    sources = {}
    for path in sorted((root / "wyrelog").rglob("*.c")):
        sources[path.relative_to(root).as_posix()] = path.read_text(
            encoding="utf-8")
    for path in RULE1_SOURCES + (DARWIN, JOURNAL):
        if path not in sources:
            raise ContractError(f"E_LENS_NO_SOURCE: {path} is missing")
    return sources


def check_sources(sources: dict[str, str]) -> None:
    views = {path: apple_view(text) for path, text in sources.items()}
    bodies = {path: functions(view) for path, view in views.items()}
    check_rule1(views, bodies)
    check_rule2(views, bodies)
    check_rule3(views, bodies)


def _insert_after(anchor: str, addition: str):
    def transform(text: str) -> str:
        return text.replace(anchor, anchor + addition, 1)
    return transform


def _replace(old: str, new: str):
    def transform(text: str) -> str:
        return text.replace(old, new, 1)
    return transform


NAME_STILL = ("  WylFactArtifactInventoryIdentity identity = { 0 };\n"
              "  if (!identity_from_stat_entry (provider, &st, &identity)\n")
NAMED_ENTRY = "  out_entry->present = TRUE;\n"
PRE_STAGE = "    out_inventory->main_present = captured.main_present;\n"

# Forms that must still pass: (label, path, transform).
ALLOWED = [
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
     _replace("  darwin_live.domain = wyl_fact_graph_darwin_lens_to_live\n"
              "        (&directory->darwin_lens, darwin_live.domain);\n", ""),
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
