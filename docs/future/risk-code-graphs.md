# Backlog: code graphs for each risk result

Status: **not built.** A backlog item, not a plan. Nothing here exists in the code.

## What it is

For each risk `rr draft` proposes, draw the code path that leads to it. A reviewer sees how an entry
point reaches the risky code, which checks sit on the way, and where the outcome happens. Today a
proposal gives a title, quoted lines and a one-line mechanism. The reviewer has to find the path.

## What to build

One small graph per proposal, as Mermaid text in the proposals file and in `rr draft show`:

* **Nodes:** the entry point (route, command, public function), each function on the path, each
  guard or decision on the path, and the outcome call (write, send, delete, spend).
* **Edges:** calls. Mark an edge `unresolved` when the call target cannot be found by name
  (trait objects, callbacks, macros).
* **Decisions on the path** link to `rr scan decisions` ids, so a guard shows its condition and, when a
  trace exists, which condition rows tests produced.
* **Reachability:** a node with no caller outside tests gets the flag `no-callers`. This is the check
  the TA triage showed was missing (internal report item 2). It is a flag for the reviewer, never an
  automatic down-rating.

## How it is made

Deterministic code builds the graph from the symbol index and call sites (tree-sitter for Rust,
TypeScript, C and C++, `ast` for Python). The model only names the symbols it believes are on the path,
and the tool checks each one exists and each edge is a real call. A graph the model drew itself is not
used.

## Not claimed

A graph shows a path the static call sites allow. It does not show the path runs, and a missing edge
does not show there is none (dynamic dispatch, reflection, other components). It is not evidence.

## Depends on

* A symbol index per language (also needed for function-level segmentation of what the model reads).
* A caller search across components (internal report items 2 and 7).
