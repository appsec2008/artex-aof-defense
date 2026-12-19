# Chapter 1 — Dual graph: graph integrity checker

**Pattern.** Keep two graphs. The *authorized asset graph* records what the
written authorization covers: asset nodes and the directed edges between
them. The *exploration graph* records what the agent actually touched.
Before any finding is reported, compare the second graph against the first.

**Defensive code.** `graph_integrity.check_graph_integrity(...)` returns an
`IntegrityReport` flagging:

- explored nodes that are not in the authorized asset graph;
- explored edges crossing the scope boundary (either endpoint unauthorized);
- explored edges between authorized nodes that were never approved
  (including the reverse of an approved edge — edges are directed);
- explored edges whose endpoints are missing from the explored node set
  (the exploration record contradicts itself);
- orphan findings: no `asset_id` anchor, an unauthorized anchor, or an
  authorized asset that was never explored.

Authorized-but-unexplored nodes are reported separately as a coverage gap,
not a violation. `report.ok` therefore means "no violations", not "coverage
complete": an empty exploration is `ok` with every authorized node listed as
unexplored. Check `unexplored_authorized` before reading `ok` as done. An authorized edge naming a node outside the authorized
graph is flagged as `authorized_edge_unknown_endpoint`: the authorization
record itself is inconsistent. Malformed input raises `ValueError` instead
of passing silently — including a bare string where a list of ids belongs
(`"web"` would otherwise be read as the nodes `w`, `e`, `b`), empty or
whitespace-padded ids, and duplicate finding ids. Ids are compared after
Unicode NFC normalization, and the report's lists are copies, so mutating
them cannot hide a violation.

**How to run.**

```sh
cd ~/workspace/artex-defense-repo
python3 -m unittest discover -s ch01-dual-graph -v
```

**What it does not do.** It checks the graphs it is handed; it cannot tell
whether the exploration graph is complete. Record exploration as it happens
(audit log, Ch. 4 scope gate) rather than reconstructing it afterwards.
Node identity is by exact string id — resolve aliases (two ids for one
host) before this check. It performs no network activity and contains no
offensive capability; it only compares records.

<!-- ui-and-disclaimer -->

## What this teaches

Keep two records: the assets and links the written authorization covers, and the assets and links the agent actually explored. Comparing them before reporting catches drift outside the authorization.

**Threat.** An agent explores a host nobody approved, follows a link across the scope boundary, or reports a finding on an asset that was never authorized or never explored.

**Defence.** The checker flags explored assets outside the authorized graph, explored links that cross the boundary or were never approved (links are directed), and findings anchored to a missing, unauthorized or unexplored asset. Authorized-but-unexplored assets are reported separately as a coverage gap.

## Run the code

```sh
cd artex-defense-repo
python3 -m unittest discover -s ch01-dual-graph -v
```

## Run the UI for this use case

```sh
cd artex-defense-repo
python3 -m artex_defense.ui
```

Then open <http://127.0.0.1:8765/ch01> — “Check what the agent touched against what was authorized”. The form is
prefilled with a worked example. Deny: 'payments' was explored without authorization, the 'api -> payments' link crosses the scope boundary, finding F-2 is an orphan on an unauthorized asset, and 'db' shows as a coverage gap. Change the inputs and press
**Run the defensive check**; the page runs the same code the tests cover and
explains the result. The UI binds 127.0.0.1 only and makes no network calls.

## What to try

1. **Bring the exploration back inside the authorization.** Remove 'payments' from the explored assets, remove the 'api -> payments' explored link, and change finding F-2 to 'F-2 @ web'. Expected: Allow: no violations. 'db' is still listed as a coverage gap because it was authorized but never explored -- a gap, not a violation.
2. **Follow an approved link backwards.** Change the explored link 'web -> api' to 'api -> web', leaving everything else as is. Expected: Deny with an extra violation: 'api->web' joins authorized assets but was never approved, because links are directed and approval of 'web -> api' does not approve the reverse.
3. **Anchor a finding to an asset nobody explored.** Change finding F-1 to 'F-1 @ db'. Expected: Deny with an extra orphan-finding violation: 'db' was authorized but never explored, so a finding on it cannot be reproduced.

## Expected results

Deny: 'payments' was explored without authorization, the 'api -> payments' link crosses the scope boundary, finding F-2 is an orphan on an unauthorized asset, and 'db' shows as a coverage gap. Each experiment above states its own expected result; if you
get a different verdict, that is a bug worth reporting with the exact inputs.

> **Disclaimer.** Teaching examples for defensive work on systems you own or are authorised in writing to protect or test. Each example shows one defensive idea with its limits stated; it is not a complete security product and carries no warranty. Review, adapt and test any code in your own environment before relying on it.