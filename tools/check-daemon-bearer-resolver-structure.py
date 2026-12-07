#!/usr/bin/env python3
"""Keep bearer parsing singular and pin each reviewed service READ owner."""

import re
import sys
from pathlib import Path


def masked(text: str) -> str:
    pattern = re.compile(r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'', re.S)
    return pattern.sub(lambda match: " " * len(match.group(0)), text)


# Everything the prefix subpattern can match is drawn from this set, so the
# text a prefix could occupy in front of a name ends at the nearest character
# outside it.
PREFIX_CHAR = re.compile(r"[\w\s*]")


def function_span(source: str, name: str, static_only: bool = False) -> tuple[int, int]:
    # Anchored on the name, which is a literal, rather than searching the whole
    # file with a pattern that opens on a variable-length class.  The latter
    # gave re nothing to scan for, so it retried the lazy prefix at every
    # offset of a 623KB http.c: 0.45s per lookup, 38 lookups, and a cost that
    # grew with the file until this guard and its self-test both ran past
    # meson's 30s default on the Windows job (#1080).  The prefix and the
    # signature are still the same two subpatterns, now applied to a bounded
    # window.  tests/test-daemon-bearer-resolver-span-equivalence.py holds the
    # two formulations to the same answers.
    prefix = re.compile(
        (r"static\s+wyrelog_error_t\s+" if static_only
         else r"(?:static\s+)?\w[\w\s\*]*?\s+") + r"\Z", re.S)
    signature = re.compile(re.escape(name) + r"\s*\([^;]*?\)\s*\{", re.S)
    spans: list[tuple[int, int]] = []
    consumed = 0
    for hit in re.finditer(re.escape(name), source):
        # finditer never restarts inside a match it already made, and the
        # signature's [^;]*? can run through a later definition of the same
        # name when the parameter text carries an unclosed paren and no
        # semicolon.  Visiting every occurrence would count that definition
        # separately and report a second one the old pattern never saw.
        if hit.start() < consumed:
            continue
        head_end = hit.start()
        head_start = head_end
        # Bounded by the run in front of the name rather than by the file: 0
        # to 1771 characters over the 134 occurrences a run of this guard
        # scans in http.c, where the longest such run anywhere is 1801.
        #
        # This loop is not the term to watch.  prefix.search below retries its
        # lazy [\w\s*]*? at every word character of the window, so the cost is
        # quadratic in how *word-dense* the window is: a 20000-character
        # word-dense run costs 5.27s there against 0.007s here.  What keeps it
        # cheap on C is that punctuation severs these runs -- the widest
        # window in http.c holds 14 word characters -- and that masked()
        # leaves comments as spaces, so a 400KB one stays linear at 0.15s.
        # Capping this loop would leave that term untouched.
        while head_start > 0 and PREFIX_CHAR.match(source[head_start - 1]):
            head_start -= 1
        head = prefix.search(source, head_start, head_end)
        if head is None:
            continue
        tail = signature.match(source, head_end)
        if tail is None:
            continue
        spans.append((head.start(), tail.end()))
        consumed = tail.end()
    if len(spans) != 1:
        raise ValueError(f"expected exactly one definition of {name}, found {len(spans)}")
    start, end = spans[0]
    # The signature can swallow a brace inside the parameter text, so the body
    # opens at the first brace in the match rather than at its last byte.
    brace = source.find("{", start, end)
    depth = 0
    for pos in range(brace, len(source)):
        if source[pos] == "{":
            depth += 1
        elif source[pos] == "}":
            depth -= 1
            if depth == 0:
                return start, pos + 1
    raise ValueError(f"unterminated definition of {name}")


def block_end(source: str, brace: int) -> int:
    depth = 0
    for pos in range(brace, len(source)):
        if source[pos] == "{":
            depth += 1
        elif source[pos] == "}":
            depth -= 1
            if depth == 0:
                return pos + 1
    raise ValueError("unterminated block")


def check(path: Path) -> list[str]:
    raw = path.read_text(encoding="utf-8")
    source = masked(raw)
    errors: list[str] = []
    try:
        start, end = function_span(source, "resolve_bearer_session", True)
    except ValueError as exc:
        return [str(exc)]

    definitions = re.findall(
        r"(?:static\s+)?wyrelog_error_t\s+([A-Za-z_]\w*bearer\w*)\s*\([^;]*?\)\s*\{",
        source,
        re.S,
    )
    allowed = {"resolve_bearer_session", "wyl_daemon_http_resolve_bearer_for_test"}
    extras = sorted(set(definitions) - allowed)
    if extras:
        errors.append("service-only/copied bearer resolver definition: " + ", ".join(extras))
    if re.search(r"\bresolve_service_bearer\w*\b", source):
        errors.append("service bearer resolver alias/helper is forbidden")
    if re.search(r"#\s*define\s+\w+\s+resolve_bearer_session\b", source) or re.search(
        r"\w+\s*=\s*&?\s*resolve_bearer_session\b(?!\s*\()", source
    ):
        errors.append("resolve_bearer_session alias is forbidden")

    resolver_authority_symbols = (
        "wyl_service_auth_authority_acquire_read",
        "wyl_service_auth_read_lease_get_policy_store",
        "wyl_service_auth_registry_lookup",
        "wyl_service_auth_read_lease_release_terminal",
    )
    management_counts = {
        "service_principal_management_authorize_session": {
            "wyl_service_auth_authority_acquire_read": 1,
            "wyl_service_auth_read_lease_get_policy_store": 1,
            "management_target_is_active": 1,
            "wyl_service_auth_read_lease_release_terminal": 8,
        },
        "service_management_read_release": {
            "wyl_service_auth_read_lease_release_terminal": 1,
        },
        "service_credential_operation_status_execute": {
            "wyl_service_auth_read_lease_get_policy_store": 1,
        },
    }
    if re.search(r"^wyl_daemon_auth_context_release_service_lease\s*\(", source, re.M):
        management_counts["wyl_daemon_auth_context_release_service_lease"] = {
            "wyl_service_auth_read_lease_release_terminal": 1,
        }
    management_edges = {
        "service_principal_management_authorize_session": {
            "service_principal_management_authorize": 1,
            "service_credential_issue_handler": 1,
            "service_credential_rotate_handler": 1,
            "service_credential_revoke_handler": 1,
            "service_principal_create_handler": 1,
            "service_principal_disable_handler": 1,
            "service_credential_operation_reconcile_execute": 1,
            "service_credential_operation_recover_execute": 1,
        },
        "service_principal_management_authorize": {
            "service_credential_list_handler": 1,
            "service_credential_get_handler": 1,
            "service_principal_list_handler": 1,
            "service_credential_operation_status_execute": 1,
        },
        "service_management_read_release": {
            "service_credential_list_handler": 4,
            "service_credential_get_handler": 2,
            "service_principal_list_handler": 1,
            "service_credential_operation_status_execute": 3,
        },
    }
    management_spans: dict[str, tuple[int, int]] = {}
    for name in management_counts:
        try:
            management_spans[name] = function_span(source, name)
        except ValueError as exc:
            errors.append(str(exc))
    for name, expected in management_counts.items():
        if name not in management_spans:
            continue
        owner_start, owner_end = management_spans[name]
        owner_body = source[owner_start:owner_end]
        for symbol, count in expected.items():
            occurrences = len(re.findall(r"\b" + symbol + r"\b", owner_body))
            calls = len(re.findall(r"\b" + symbol + r"\s*\(", owner_body))
            if calls != count or occurrences != calls:
                errors.append(
                    f"{name} must own exactly {count} direct {symbol} call(s); "
                    f"found {calls} calls/{occurrences} references"
                )
        if (
            "wyl_handle_get_policy_store" in owner_body
            or "wyl_service_auth_read_lease_free" in owner_body
            or re.search(
                r"\bwyl_service_auth_read_lease_release\s*\(", owner_body
            )
        ):
            errors.append(
                f"{name} must use only its pinned READ store and terminal release"
            )
    authorize_span = management_spans.get(
        "service_principal_management_authorize_session"
    )
    auth_context_release_span = management_spans.get(
        "wyl_daemon_auth_context_release_service_lease"
    )
    if auth_context_release_span is not None:
        release_start, release_end = auth_context_release_span
        release_body = source[release_start:release_end]
        if re.search(
            r"\(\s*void\s*\)\s*wyl_service_auth_read_lease_release_terminal",
            release_body,
        ):
            errors.append(
                "auth-context finalizer must observe the terminal READ release result"
            )
        if not re.search(
            r"if\s*\(\s*auth->service_lease\s*!=\s*NULL\s*\)\s*"
            r"auth_context_unconsumed_lease_fail_stop\s*\(",
            release_body,
            re.S,
        ):
            errors.append(
                "auth-context finalizer must fail-stop when release errors leave "
                "the lease pointer live"
            )
    if auth_context_release_span is not None:
        try:
            clear_start, clear_end = function_span(
                source, "wyl_daemon_auth_context_clear"
            )
            clear_body = source[clear_start:clear_end]
            if len(re.findall(
                r"\bwyl_daemon_auth_context_release_service_lease\s*\(",
                clear_body,
            )) != 1 or re.search(
                r"\bwyl_service_auth_read_lease_release_terminal\s*\(",
                clear_body,
            ):
                errors.append(
                    "auth-context destructor must be fallback-only through the "
                    "checked finalizer, with no direct terminal release"
                )
        except ValueError as exc:
            errors.append(str(exc))
        try:
            finish_start, finish_end = function_span(source, "decide_reply_finish")
            finish_body = source[finish_start:finish_end]
            finalize = finish_body.find(
                "wyl_daemon_auth_context_release_service_lease"
            )
            attaches = [
                match.start()
                for match in re.finditer(
                    r"\b(?:set_json_error|soup_server_message_set_status|"
                    r"soup_server_message_set_response)\s*\(",
                    finish_body,
                )
            ]
            if finalize < 0 or not attaches or min(attaches) < finalize:
                errors.append(
                    "decide_reply_finish must finalize the auth-context lease before "
                    "attaching any response"
                )
            decide_start, decide_end = function_span(source, "decide_handler")
            decide_body = source[decide_start:decide_end]
            # 16: #1250 adds refusal of an unresolved session credential.
            # 4f25ae2b added the admin cross-subject inspection
            # arms and later work added more, each answering through the
            # checked finish path.  The count is a tripwire that makes a new
            # arm visible, not the invariant -- the invariant is the
            # set_json_error ban below, which still holds, and which is what
            # actually proves no arm bypasses the finalizer.
            if len(re.findall(r"\bdecide_reply_finish\s*\(", decide_body)) != 16:
                errors.append(
                    "every post-resolution /decide result must use decide_reply_finish"
                )
            post_auth = decide_body.find("const gchar *tenant_error")
            if post_auth < 0 or re.search(
                r"\bset_json_error\s*\(", decide_body[post_auth:]
            ):
                errors.append(
                    "post-resolution /decide responses must not bypass the checked "
                    "finish path"
                )
        except ValueError as exc:
            errors.append(str(exc))
    if authorize_span is not None:
        owner_start, owner_end = authorize_span
        acquire = source.find(
            "wyl_service_auth_authority_acquire_read", owner_start, owner_end
        )
        get_store = source.find(
            "wyl_service_auth_read_lease_get_policy_store", owner_start, owner_end
        )
        target_check = source.find(
            "management_target_is_active", owner_start, owner_end
        )
        release = source.find(
            "wyl_service_auth_read_lease_release_terminal", owner_start, owner_end
        )
        ordered = (acquire, get_store, target_check, release)
        if any(position < 0 for position in ordered) or list(ordered) != sorted(ordered):
            errors.append(
                "management authorization must acquire/get/check its pinned "
                "READ store before any terminal release"
            )
    # #759: the reviewed READ owners that acquire a service READ lease must
    # migrate every error path to the checked terminal release and never
    # discard its result, free an active lease, or read the pinned store after
    # finishing. acquire_read is already restricted (above) to exactly these
    # owners, so scoping the cleanup rules to them covers every acquire owner.
    acquire_owner_bodies: list[tuple[str, str]] = []
    if authorize_span is not None:
        acquire_owner_bodies.append(
            (
                "service_principal_management_authorize_session",
                source[authorize_span[0]:authorize_span[1]],
            )
        )
    acquire_owner_bodies.append(("resolve_bearer_session", source[start:end]))
    if auth_context_release_span is not None:
        acquire_owner_bodies.append(
            (
                "wyl_daemon_auth_context_release_service_lease",
                source[
                    auth_context_release_span[0]:auth_context_release_span[1]
                ],
            )
        )
    for owner_name, owner_body in acquire_owner_bodies:
        if re.search(
            r"\(\s*void\s*\)\s*wyl_service_auth_read_lease_release_terminal",
            owner_body,
        ):
            errors.append(
                f"{owner_name} must not discard the terminal READ release result"
            )
        if re.search(r"\bwyl_service_auth_read_lease_free\s*\(", owner_body):
            errors.append(
                f"{owner_name} must not free an acquired READ lease directly"
            )
        terminal_calls = list(
            re.finditer(
                r"\bwyl_service_auth_read_lease_release_terminal\s*\(", owner_body
            )
        )
        if not terminal_calls and "out_read_lease" not in owner_body:
            errors.append(
                f"{owner_name} acquires a READ lease without a terminal release "
                "or out_read_lease hand-off"
            )
        if terminal_calls:
            last_release = terminal_calls[-1].start()
            if re.search(
                r"\bwyl_service_auth_read_lease_get_policy_store\s*\(",
                owner_body[last_release:],
            ):
                errors.append(
                    f"{owner_name} must not read its pinned store after the "
                    "terminal release"
                )
    for callee, expected_owners in management_edges.items():
        pattern = r"\b" + re.escape(callee) + r"\s*\("
        calls = len(re.findall(pattern, source))
        occurrences = len(re.findall(r"\b" + re.escape(callee) + r"\b", source))
        expected_calls = 1 + sum(expected_owners.values())
        if calls != expected_calls or occurrences != calls:
            errors.append(
                f"{callee} call-site closure mismatch: expected {expected_calls} "
                f"definition/calls, found {calls} calls/{occurrences} references"
            )
        for owner, count in expected_owners.items():
            try:
                owner_start, owner_end = function_span(source, owner)
            except ValueError as exc:
                errors.append(str(exc))
                continue
            actual = len(re.findall(pattern, source[owner_start:owner_end]))
            if actual != count:
                errors.append(
                    f"{owner} must call {callee} exactly {count} time(s); "
                    f"found {actual}"
                )
    status_span = management_spans.get(
        "service_credential_operation_status_execute"
    )
    if status_span is not None:
        owner_start, owner_end = status_span
        authorize = source.find(
            "service_principal_management_authorize", owner_start, owner_end
        )
        get_store = source.find(
            "wyl_service_auth_read_lease_get_policy_store", owner_start, owner_end
        )
        release = source.find(
            "service_management_read_release", owner_start, owner_end
        )
        ordered = (authorize, get_store, release)
        if any(position < 0 for position in ordered) or list(ordered) != sorted(ordered):
            errors.append(
                "operation status must authorize, consume the transferred READ "
                "store, then release it"
            )
    registry_test_span: tuple[int, int] | None = None
    try:
        registry_test_span = function_span(
            source, "wyl_daemon_http_lookup_service_registry_for_test"
        )
    except ValueError as exc:
        if "found 0" not in str(exc):
            errors.append(str(exc))
    if registry_test_span is not None:
        test_start, test_end = registry_test_span
        test_body = source[test_start:test_end]
        registry_occurrences = len(
            re.findall(r"\bwyl_service_auth_registry_lookup\b", test_body)
        )
        registry_calls = len(
            re.findall(r"\bwyl_service_auth_registry_lookup\s*\(", test_body)
        )
        if registry_calls != 1 or registry_occurrences != registry_calls:
            errors.append(
                "registry test seam must own exactly one direct registry lookup"
            )
    for symbol in resolver_authority_symbols:
        positions = [match.start() for match in re.finditer(r"\b" + symbol + r"\b", source)]
        resolver_positions = [pos for pos in positions if start <= pos < end]
        resolver_calls = [
            start + match.start()
            for match in re.finditer(
                r"\b" + symbol + r"\s*\(", source[start:end]
            )
        ]
        permitted_test_positions: list[int] = []
        if symbol == "wyl_service_auth_registry_lookup" and registry_test_span is not None:
            test_start, test_end = registry_test_span
            permitted_test_positions = [
                pos for pos in positions if test_start <= pos < test_end
            ]
        permitted_management_positions = [
            pos
            for pos in positions
            if any(
                owner_start <= pos < owner_end
                and symbol in management_counts[name]
                for name, (owner_start, owner_end) in management_spans.items()
            )
        ]
        if (
            len(resolver_positions) != 1
            or len(resolver_calls) != 1
            or len(permitted_test_positions) > 1
            or len(positions)
            != len(resolver_positions)
            + len(permitted_test_positions)
            + len(permitted_management_positions)
        ):
            errors.append(
                f"{symbol} must occur once in resolve_bearer_session and only in "
                "reviewed management READ owners"
            )
    body = source[start:end]
    if not re.search(r"registry_state\s*!=\s*WYL_SERVICE_AUTH_ACTIVE", body):
        errors.append("ACTIVE registry-state rejection is missing from resolve_bearer_session")
    service_match = re.search(
        r"if\s*\(\s*g_strcmp0\s*\(\s*claims\.auth_method\s*,[^)]*\)\s*==\s*0\s*\)\s*\{",
        body,
        re.S,
    )
    if service_match is None:
        errors.append("positive syntactic service credential branch is missing")
        service_start, service_end = start, start
    else:
        service_start = start + service_match.start()
        brace = start + body.find("{", service_match.start(), service_match.end())
        service_end = block_end(source, brace)
        service_body = source[service_start:service_end]
        if "wyl_handle_get_policy_store" in service_body:
            errors.append("service branch must use only the READ lease pinned store")

    ordered = (
        service_start,
        source.find("wyl_service_auth_authority_acquire_read", service_start, service_end),
        source.find("wyl_policy_store_tenant_exists", service_start, service_end),
        source.find("wyl_daemon_http_context_service_access_token_is_exact", service_start, service_end),
        source.find("wyl_daemon_http_ref_session", service_start, service_end),
        source.find("wyl_service_auth_registry_lookup", service_start, service_end),
        source.find("WYL_DAEMON_SERVICE_RESOLVER_PUBLISHED", service_start, service_end),
        source.find("wyl_service_auth_read_lease_release_terminal", service_start, service_end),
    )
    if any(position < 0 for position in ordered[1:]) or list(ordered) != sorted(ordered):
        errors.append("service authority checks/publication/release ordering is invalid")
    terminal_positions = [
        match.start()
        for match in re.finditer(
            r"\bwyl_service_auth_read_lease_release_terminal\s*\(",
            source[service_start:service_end],
        )
    ]
    if len(terminal_positions) != 1:
        errors.append("terminal release must occur exactly once inside the service branch")
    if re.search(r"\bwyl_service_auth_read_lease_release\s*\(", source[service_start:service_end]):
        errors.append("resolver must use the exactly-once terminal release boundary")
    if "wyl_service_auth_read_lease_free" in source[service_start:service_end]:
        errors.append("resolver must not separately free a terminally consumed lease")
    human = source.find("claims.principal_state_at_issue", service_end, end)
    if human < service_end:
        errors.append("human bearer tail must follow the terminal service branch")
    elif "acquire_read" in source[service_end:end] or "WylServiceAuthReadLease" in source[service_end:end]:
        errors.append("human bearer tail must not acquire service READ authority")

    call_families = (
        (r"\bwyl_jwt_verify\w*\s*\(", "JWT verifier"),
        (r"\bwyl_jwt_parse_access_claims\w*\s*\(", "access-claims parser"),
    )
    for pattern, label in call_families:
        positions = [match.start() for match in re.finditer(pattern, source)]
        if len(positions) != 1 or not (start <= positions[0] < end):
            errors.append(f"{label} production call must occur exactly once inside resolve_bearer_session")

    try:
        wrapper_start, wrapper_end = function_span(
            source, "wyl_daemon_http_resolve_bearer_for_test"
        )
        wrapper = source[wrapper_start:wrapper_end]
        if len(re.findall(r"\bresolve_bearer_session\s*\(", wrapper)) != 1:
            errors.append("test wrapper must forward exactly once to resolve_bearer_session")
        if any(symbol in wrapper for symbol in resolver_authority_symbols):
            errors.append("test wrapper must not reproduce service resolution")
    except ValueError as exc:
        errors.append(str(exc))

    if auth_context_release_span is not None:
        release_start, release_end = auth_context_release_span
        release_body = source[release_start:release_end]
        fail_stop_start, fail_stop_end = -1, -1
        try:
            fail_stop_start, fail_stop_end = function_span(
                source, "auth_context_unconsumed_lease_fail_stop"
            )
        except ValueError as exc:
            errors.append(str(exc))
        if fail_stop_start >= 0:
            fatal_body = source[fail_stop_start:fail_stop_end]
            if "g_error" not in fatal_body:
                errors.append(
                    "unconsumed auth-context lease fail-stop must terminate the process"
                )
            if "auth_context_unconsumed_lease_fail_stop" not in release_body:
                errors.append(
                    "auth-context finalizer must call the unconsumed-lease fail-stop"
                )
        clear_span = None
        try:
            clear_span = function_span(source, "wyl_daemon_auth_context_clear")
        except ValueError:
            pass
        finish_span = None
        try:
            finish_span = function_span(source, "decide_reply_finish")
        except ValueError:
            pass
        if clear_span is not None and finish_span is not None:
            clear_start, clear_end = clear_span
            finish_start, finish_end = finish_span
            call_positions = [
                match.start()
                for match in re.finditer(
                    r"\bwyl_daemon_auth_context_release_service_lease\s*\(",
                    source,
                )
                if not (release_start <= match.start() < release_end)
            ]
            expected_positions = [
                pos for pos in call_positions
                if (clear_start <= pos < clear_end)
                or (finish_start <= pos < finish_end)
            ]
            if len(call_positions) != 2 or len(expected_positions) != 2:
                errors.append(
                    "auth-context lease finalizer may only be called by the "
                    "fallback destructor and /decide finish path"
                )

    # The service READ lease the resolver keeps for the decision authority.
    #
    # An earlier revision guarded this on "retain_service_decision_authority"
    # and pinned a TRUE/FALSE retain argument at six resolve_bearer_session
    # call sites. Neither exists: the symbol appears nowhere in the source, so
    # the block never ran, and resolve_bearer_session takes no endpoint or
    # retain parameter at all -- it cannot decide per handler, and retains for
    # every service bearer. A check keyed on an interface that was never built
    # is worse than no check, because it reads as coverage.
    #
    # What the implementation actually guarantees, and what this pins instead:
    # the field is written in exactly one place, its address reaches exactly
    # one consumer, and it is terminally released in exactly one place. Those
    # three facts are what keep a retained lease from escaping the request.
    # Gated on the retain parameter actually being present, because the
    # self-test drives this checker with synthetic sources that define none of
    # these owners.  Its absence in a real http.c is caught by the closure
    # count below rather than here.
    if re.search(r"gboolean\s+retain_service_lease", source):
      # Retention is a decision the caller makes, so pin who makes it.

      # An earlier revision of this gate pinned the same map against an
      # interface that did not exist, so it never ran; the interface exists now
      # and the map is the contract. Only the decision path may keep the lease:
      # two of the other owners acquire a READ lease of their own on the same
      # thread, which the coordination authority refuses while one is held.
      retain_owners = {
          "wyl_daemon_http_resolve_bearer_for_test": "FALSE",
          "authorize_guarded_session_action_extended": "FALSE",
          "service_management_front_door": "FALSE",
          "mfa_enroll_authorize": "FALSE",
          "logout_handler": "FALSE",
          # #1031: /facts/status resolves an optional bearer to scope its
          # per-graph rows to the caller's tenant.  It reads status and takes
          # no lease of its own, so it has nothing to hand a retained lease
          # to; FALSE releases it terminally inside the resolver.
          "facts_status_handler": "FALSE",
          # Remote admission validates the human session before dispatch.
          "remote_human_headers": "FALSE",
          "decide_handler": "TRUE",
      }
      retain_pattern = re.compile(
          r"\bresolve_bearer_session\s*\([^;]*?\b(TRUE|FALSE)\s*\)", re.S)
      total = len(retain_pattern.findall(source))
      if total != len(retain_owners):
          errors.append(
              "bearer resolver retain-mode call-site closure mismatch: "
              f"expected {len(retain_owners)}, found {total}")
      for owner, expected_mode in retain_owners.items():
          try:
              owner_start, owner_end = function_span(source, owner)
          except ValueError as exc:
              errors.append(str(exc))
              continue
          owner_source = source[owner_start:owner_end]
          if owner == "remote_human_headers" and not re.search(
                  r"\bresolve_bearer_session\s*\([^;]*?"
                  r"\bWYL_DAEMON_BEARER_ADMIT_REMOTE_HUMAN\s*,\s*FALSE\s*\)",
                  owner_source, re.S):
              errors.append("remote ingress must resolve only MFA-assured human bearers")
          modes = retain_pattern.findall(owner_source)
          if modes != [expected_mode]:
              errors.append(
                  f"{owner} must call resolve_bearer_session exactly once "
                  f"with retain mode {expected_mode}; found {modes}")

    # #1032: a sealed tenant is not a credential failure.  The resolvers
    # report it through the auth tenant-error out-param, and a reader that
    # renders it as a literal 401 tells the client to re-authenticate -- the
    # prescribed refresh-and-retry succeeds at the refresh and fails
    # identically at the retry, so a correct client never terminates.  Readers
    # must route through set_auth_failure_error instead.
    #
    # What this pins is narrower than that rule: a literal 401 textually
    # adjacent to the identifier auth_tenant_error inside one set_json_error
    # call.  Renaming the variable, or hoisting the ternary into a local
    # first, evades it.  That is the same spelling-bound shape as every other
    # rule in this file, and it catches the concrete hazard it was written
    # for -- a new reader added on a branch whose diff is disjoint from the
    # commit that made the old spelling wrong, so the two merge clean and the
    # defect returns unreviewed.  Do not read it as a proof.
    raw_401 = re.compile(
        r"set_json_error\s*\([^;]*?\b401\b[^;]*?auth_tenant_error", re.S)
    for match in raw_401.finditer(source):
        # masked() substitutes equal-length spaces, so offsets are shared
        # with raw -- but it destroys newlines inside block comments, so the
        # count must be taken on raw or the reported line is plausibly wrong.
        line = raw.count(chr(10), 0, match.start()) + 1
        errors.append(
            "set_json_error with a literal 401 on auth_tenant_error at "
            f"line {line}; route it through set_auth_failure_error so a "
            "sealed tenant answers 409 (#1032)")

    lease_field = "service_lease"
    if re.search(r"\bWylServiceAuthReadLease\s*\*\s*" + lease_field + r"\s*;",
                 source):
        test_fatal_span = None
        try:
            test_fatal_span = function_span(
                source, "wyl_daemon_http_test_fatal_unconsumed_auth_lease_for_test"
            )
        except ValueError:
            pass
        assignments = [
            match.start()
            for match in re.finditer(
                r"\b" + lease_field + r"\s*(?<![=!])=(?!=)", source
            )
            if test_fatal_span is None
            or not (test_fatal_span[0] <= match.start() < test_fatal_span[1])
        ]
        if len(assignments) != 1:
            errors.append(
                f"{lease_field} must be assigned exactly once; found "
                f"{len(assignments)}"
            )
        elif not (start <= assignments[0] < end):
            errors.append(
                f"{lease_field} may only be assigned inside "
                "resolve_bearer_session"
            )
        consumers = list(
            re.finditer(r"&\s*\w+(?:\.|->)" + lease_field + r"\b", source)
        )
        release_owner = "wyl_daemon_auth_context_release_service_lease"
        try:
            release_start, release_end = function_span(source, release_owner)
        except ValueError as exc:
            errors.append(str(exc))
            release_start = release_end = -1
        for match in consumers:
            if release_start <= match.start() < release_end:
                continue
            preceding = source[max(0, match.start() - 400):match.start()]
            if "decide_authenticated_request" not in preceding:
                errors.append(
                    f"the address of {lease_field} may only reach "
                    "decide_authenticated_request or the auth context "
                    "destructor"
                )
    return errors


def main() -> int:
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} HTTP_C", file=sys.stderr)
        return 2
    errors = check(Path(sys.argv[1]))
    for error in errors:
        print(error, file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
