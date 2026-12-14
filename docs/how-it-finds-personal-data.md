# How it finds personal data (`rr privacy candidates`)

`rr privacy candidates` prints a list of places in your code whose **names** suggest personal data: a field called `email_address`, a column called `date_of_birth`, a log call that prints `user.phone`. A person (an engineer with the data protection lead) then marks each one as personal data or not in the data map. The list is a starting point for that decision.

It is a listing, not a gate. It exits 0 after any successful scan, however many candidates it lists, and 2 when its input is wrong (a missing directory, a bad glob, a bad name table, a bad config).

Three things it never does:

* It never says your code has no personal data. With zero candidates it says that zero were listed under its name rules, which is a statement about a short list of names and nothing else.
* It never looks at data values. It reads names. A literal string in the source is shown as `<value>` in the output when it is 6 or more characters long.
* It never makes a compliance, certification or legal statement. A candidate is "this name looks like it could hold personal data", nothing more.

Technical detail below.

## Run it

```
rr privacy candidates [--root DIR] [--config riskrated.toml]
                      [--include GLOB]... [--exclude GLOB]... [--names FILE]...
                      [--by-system] [--format text|json|md] [--output FILE]
```

| Option | Meaning |
|---|---|
| `--root DIR` | Directory to scan. Default: the current directory (with `--by-system`: the config's directory). |
| `--include GLOB` | Scan only files whose root-relative path matches. Repeatable. Default: the whole tree. |
| `--exclude GLOB` | Skip files whose root-relative path matches. Repeatable. |
| `--names FILE` | Add your own names to the shipped table (see "Extending the name table"). Repeatable. |
| `--by-system` | Group candidates by the data-map system whose `paths` match each file. Needs `riskrated.toml` with a `[data]` table and the data map it names. Files that match no system are listed under `unmapped`; files the data map's `exclude_paths` skips are listed separately. A file matching two systems is listed under both and counted once in the total. |
| `--format` | `text` (default), `json` or `md`. |
| `--output FILE` | Write the report to a file. Standard output then shows a one-line summary and the limits. |

Globs use the same syntax as the rest of riskrated: `**` crosses directories, `*` and `?` stay inside one path segment.

The text report is grouped by category, then by file:

```
rr privacy candidates: .
  3 candidates listed under the name rules (12 files scanned, 0 skipped); a person classifies each.

contact (2)
  src/crm/models.py
       14  email_address  [field]  email_address: str
       41  email  [log-call]  logger.info(<value>, user.email)

date-of-birth (1)
  db/migrations/0003_add_dob.sql
        2  date_of_birth  [column]  ALTER TABLE person ADD COLUMN date_of_birth date;

Limits:
  - Candidates only: ...
```

Each candidate has a path, a line, the name that matched, a kind, a neutral category and a context line.

| Kind | Meaning |
|---|---|
| `field` | A variable, attribute, parameter, class or struct field, property, or `name:` pair in a declaration. |
| `column` | A SQL column (`CREATE TABLE`, `ADD COLUMN`) or a first-argument name in SQLAlchemy `Column("name", ...)`. |
| `key` | A dictionary or JSON key, a subscript with a string key, or a keyword argument name. |
| `log-call` | A candidate name used inside the arguments of a logging or printing call. |

Categories are neutral labels for what kind of data a name usually holds: `identity`, `contact`, `government-id`, `financial`, `health`, `biometric`, `location`, `online-id`, `date-of-birth`, `other`. They do not say which law cares about the data.

## How a name is matched

A name is cut into lowercase words at underscores, hyphens, dots, spaces, digits and camel-case humps. `emailAddress`, `email_address`, `EmailAddress` and `user.email` all contain the word `email`. A table name matches when its words appear next to each other, in order. A trailing `s` or `es` on an identifier word is ignored, so `emails` and `addresses` match `email` and `address`.

| Identifier | Result | Why |
|---|---|---|
| `email_address`, `emailAddress`, `user_email`, `EMAILS`, `Email2` | matches `email` (contact) | the word `email` is present |
| `emailer`, `mailbox`, `e_mail`, `emailing` | no match | different whole words |
| `ip_address` | online-id, not contact | the name with more words wins (`ip_address` over `address`) |
| `first_name`, `firstName` | matches `first_name` (identity) | two words, adjacent, in order |
| `name_first`, `first_user_name` | no match | words not adjacent or not in order |
| `firstname`, `zipcode` | matches | listed in the table as glued words |
| `name` alone, `id`, `status` | no match | too common to be useful as a name rule |

There is no meaning analysis. `address_of_function` and `zip_file` match, because the words `address` and `zip` are there.

## What it reads

| File type | Method |
|---|---|
| `.py`, `.pyi` | Python syntax tree (`ast`): assignments, annotated and dataclass or pydantic fields, function parameters, dictionary keys, subscripts with string keys, keyword arguments, `Column("name")` calls, logging calls |
| `.sql` (including migrations) | `CREATE TABLE` column definitions and `ALTER TABLE ... ADD [COLUMN]`, read from the text with comments and string literals blanked |
| `.ts .tsx .js .jsx .mjs .cjs .mts .cts` | conservative line patterns: `const/let/var`, `name:` pairs and typed parameters, `x.name = ...`, untyped parameter lists, quoted keys, `console.log` and logger calls (including `${...}` inside template strings) |
| `.rs` | `let`, struct fields, parameters, `const`/`static`, `x.name = ...`, quoted keys, `println!` and the `tracing`/`log` macros (including inline `{name}` captures) |
| `.c .cc .cpp .cxx .h .hh .hpp .hxx` | `Type name;`-shaped declarations (headers are read as C++), member assignments, `printf`-family, `std::cout`, `spdlog` and logger calls |
| `.go` | `var`, `:=`, struct fields, parameters, `name:` pairs, quoted keys, `log.*`, `fmt.Print*` and logger calls |
| `.java`, `.cs` | `Type name`-shaped declarations including properties, member assignments, quoted keys, logger, `System.out` and `Console` calls |
| `.json` | quoted keys |

Nothing is executed or imported, and the scan makes no network calls.

Everything below is skipped, and never entered: `.git`, `node_modules`, `.venv`, `venv`, `target`, `dist`, `build`, `vendor`, `vendored`, `third_party`, `site-packages`, `bower_components`, `.next`, caches such as `__pycache__`, and `*.min.js`. Other file types (YAML, TOML, Markdown, shell, Ruby, Kotlin and so on) are not read at all.

Files of a read type that cannot be scanned are counted in `files_skipped` and the report says so: binary files (a NUL byte), files over 1 MiB, files that are not UTF-8, symbolic links, and Python that does not parse (those are named in the limits). Files you exclude with `--exclude` are not counted as skipped.

The `context` shown for a candidate is the source line with comments dropped and every string literal of 6 or more characters replaced by `<value>`. A literal that is itself the matched name (a dictionary key such as `"date_of_birth"`) stays readable, because the name is already in the report. Comments are dropped because a comment can hold a pasted address as easily as a string can. The line is cut to 160 characters after that redaction, never before.

## Limits

These are printed with every report. They are the reason a person classifies the list.

* **Candidates, not findings.** A name matched a rule. Whether the data is personal, and whether it is held, is for a person to decide.
* **Names, not values.** A field called `notes` that holds customer addresses is not listed. Personal data in a JSON blob, a free-text column, an environment variable, a computed name (`getattr(obj, prefix + "_email")`) or a name built at run time is not seen.
* **A short name table.** Names are in `src/riskrated/privacy/candidates.yaml`. A name not on the list, in a language the list does not cover, or abbreviated (`lat`, `tel`, `e_mail`) is not listed.
* **Line patterns are not parsers.** For every language except Python the scan matches the usual shape of a declaration. A declaration written in an unusual shape is missed. Code that merely has the shape of a declaration can be listed. The lexer does not understand Rust raw strings (`r#"..."#`), C++ raw strings, C# verbatim strings or JavaScript regular-expression literals.
* **Declarations, not uses.** A name that is only read (`return email;`) is not a candidate; the place it was declared is. Shorthand struct initialisation (`User { email, phone }`) and destructuring are not read.
* **Logging detection is by call shape.** A call is a logging call if it looks like one (`logger.info`, `console.log`, `println!`, `printf`, `print`). A custom logging wrapper with another name is not recognised. Only names in the arguments are checked, not text inside a format string (`"email: %s"` is a string, not a name), except `${...}`, `{name}` and `$"{name}"` interpolation in the languages that have it.
* **Tests and fixtures are scanned like any other code.** They often contain fake personal data. Use `--exclude` for them if you do not want them listed.

## False positives and false negatives

A **false positive** is a candidate that is not personal data. On the repository's own fixtures:

```
python/customer.py  14  address_of_function  [field]  address_of_function: str
```

`address` is a word in the name, so it is listed; the person classifying it sees from the context that it is a function-like name and marks it not personal data. Others to expect: `zip_file`, `phone_screen_width`, `street_view_client`, a column named `patient_count`.

A **false negative** is personal data the scan does not list. On the same fixtures:

* a Rust field `lat: f64`: `lat` is not a name rule (`latitude` is);
* an address written inside a free-text string: the scan reads names, not values, so it is neither listed nor redacted by anything other than the literal rule above.

Counts on the fixtures (a hand-labelled set of 11 scanned files in 10 languages and formats, plus one Python file that does not parse): 63 candidates listed, 1 labelled false positive, 2 labelled items not listed. These counts describe those fixtures. They are not an accuracy figure for real code. [UNVERIFIED] on any real codebase.

## Extending the name table

The shipped table is `src/riskrated/privacy/candidates.yaml`:

```yaml
schema: rr-privacy-candidates
schema_version: 1
categories:
  contact:
    - email
    - phone
  online-id:
    - ip_address
```

Rules:

* Names are lowercase `snake_case`: letters only, words joined by single underscores. Digits are dropped from identifiers before matching, so a name with a digit could never match; the loader rejects it.
* Categories must be one of the ten listed above. Use `other` for anything else.
* A name may appear once, under one category. A name listed twice, or in two categories (including across the shipped table and yours), is an error, never a silent override.
* The file is read strictly: unknown keys, duplicate keys and wrong types are errors (exit 2).
* Glued words need their own entry (`firstname`), because matching is by word.

To add names for one project, write a file of the same shape and pass it with `--names`:

```yaml
schema: rr-privacy-candidates
schema_version: 1
categories:
  other:
    - loyalty_number
  identity:
    - nickname
```

```
rr privacy candidates --names privacy-names.yaml
```

Your names are added to the shipped ones. From Python, `load_name_table([Path("privacy-names.yaml")])` returns the merged table and `find_candidates(root, name_table=table)` uses it. A regime or project can ship such a file with its other data; no code change is needed.

The file is included in the wheel the same way the standards packs are (it sits inside the `riskrated` package directory, which the build packages whole).

## For code that calls it

```python
from pathlib import Path
from riskrated.privacy.finder import find_candidates

report = find_candidates(Path("."), include=["src/**"], exclude=["**/tests/**"])
for c in report.candidates:        # sorted by (path, line, name, kind)
    print(c.path, c.line, c.name, c.kind, c.category, c.context)
print(report.files_scanned, report.files_skipped)
print(*report.limits, sep="\n")    # always present; show them with any result
```

`Candidate` is `(path, line, name, kind, category, context)`: `path` is posix and relative to the root, `line` is 1-based, `kind` is one of `field`, `column`, `key`, `log-call`. `CandidateReport` is `(candidates, files_scanned, files_skipped, limits)`. `find_candidates` raises `FinderError` (a `RiskratedError`, exit 2) for a root that is not a directory, a malformed glob or a bad name table. The result is deterministic: running it twice over the same tree gives equal reports.

A candidate that appears in a logging call suppresses the plain `field` or `key` entry for the same name on the same line, so each place is listed once with the more important kind.

Source: `src/riskrated/privacy/finder.py` (API and Python), `finder_rules.py` (line patterns and SQL), `finder_lex.py` (comments and literals), `finder_names.py` (name table), `finder_cli.py` (the command). Tests and labelled fixtures: `tests/privacy/test_finder.py`, `tests/privacy/test_finder_cli.py`, `tests/privacy/fixtures/finder/`.
