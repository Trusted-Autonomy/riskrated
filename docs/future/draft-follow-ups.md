# Drafting follow-ups (not built)

Plain version: `rr draft apply` writes provisional rows, and a person promotes each by editing it. These are the gaps left.

* **A promote command.** Today promotion is a two-line edit: set `score`, remove `status: provisional`. A command could do it and record who and when. Not needed to use the feature.
* **Flow-style registers.** A register written as `[{...}]` (JSON style) cannot take the text append. `apply` exits 2 and leaves the file untouched. Rewriting such a file would lose its formatting, so it was left out.
* **Local models for drafting.** The drafting providers are `anthropic-api`, `claude-cli` and `file`. A TypedAsk server is used only by `rr review` and the optional domain check.
* **Pull-request comments.** `rr scan --check`, `--impact` and `rr check routes --base-ref` run in CI. A reviewer that comments on the pull request is not built.
* **Automotive.** No ISO 26262 pack or profile. See [../standards-and-choices.md](../standards-and-choices.md).
* **Untested:** a live full-repo `rr draft run --all` after slicing, real model output through `apply`, and a symlinked register file.
