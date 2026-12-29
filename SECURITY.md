# Security

RiskRated is an alpha. It reads source code and writes reports; with a model configured, `rr draft`
and `rr review` can send code to it (default deny; see [docs/how-it-drafts.md](docs/how-it-drafts.md)).

**Report a vulnerability privately**: use "Report a vulnerability" on the repository's Security tab
(GitHub private vulnerability reporting), or email security@amplifiedby.ai. Do not open a public issue
for it. Include the version
(`rr --version`), what you ran, and what you saw. A fix and a note in the release are the goal; there is
no response-time promise yet.

Things that count: a way for a pull request to weaken its own gate (`rr ci pr`), code or data sent to a
model that the deny list or scrubber should have stopped, a gate that passes with nothing checked, a path
that writes outside the project. Findings about what RiskRated does not claim to cover (see
[docs/what-is-riskrated.md](docs/what-is-riskrated.md)) are welcome as ordinary issues.
