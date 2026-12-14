# drafts-demo

`register-proposals.yaml` is the output of ONE real `rr draft run --provider claude-cli --allow 'src/**' --component seatwise` on the invented Seatwise code, rated by one person (the author of this example). It shows what the tool proposes and says nothing about accuracy. Nothing here is evidence, and no gate reads it.

`responses/default.json` is the model's response from that run (taken from the request log), so the run can be replayed offline with no model call:

```
rr draft run --provider file --responses drafts-demo/responses --allow 'src/**' --component seatwise --out .riskrated/drafts-replay
```

It is named `default.json` because a lone `default.json` is used whatever the request hash is, and the hash of this request includes the absolute path of the project, so a hash-named file would not match on another machine. The replay still runs every check against the current source (paths, functions, verbatim quotes), so it fails if `src/` changes.

The run was recorded before `rr draft` asked for a register domain. The `domain` and `domain_reason` of each draft in `responses/default.json` were added BY HAND afterwards (FIN and AVL, from the example register) so the replay still parses; no model wrote them. `register-proposals.yaml` is the original output and has no domain keys; a replay writes a new file that does. `rr draft show` marks the original STALE against the current prompts.
