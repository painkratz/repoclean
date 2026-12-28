# repoclean

[![PyPI](https://img.shields.io/pypi/v/repoclean-cli)](https://pypi.org/project/repoclean-cli/)
[![CI](https://github.com/painkratz/repoclean/actions/workflows/repoclean.yml/badge.svg)](https://github.com/painkratz/repoclean/actions/workflows/repoclean.yml)
[![License](https://img.shields.io/github/license/painkratz/repoclean)](LICENSE)

Catches API keys, `.env` files and junk before they reach your git history.

```bash
pip install repoclean-cli
repoclean secrets
```

```
Potential secrets found: 1

┏━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━┳━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Severity ┃ Type                 ┃ File      ┃ Line ┃ Preview                 ┃
┡━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━╇━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ HIGH     │ GitHub Classic Token │ config.py │    1 │ ghp_******************… │
└──────────┴──────────────────────┴───────────┴──────┴─────────────────────────┘
```

![repoclean demo](assets/demo.gif)

## Block leaks on every commit

```bash
repoclean install-hook --mode strict
```

| Mode | Blocks the commit on |
| :-- | :-- |
| `strict` | secrets, sensitive files, junk, large files |
| `warn` | secrets only, prints warnings for the rest |

Remove it with `repoclean uninstall-hook`.

## Use it in CI

```yaml
- run: pip install repoclean-cli
- run: repoclean ci
```

`repoclean ci` exits 1 on secrets, sensitive files or large files. Change that with `--fail-on`, or add `--json` for machine-readable output.

## Commands

| Command | What it does |
| :-- | :-- |
| `repoclean scan` | Health score out of 100, with junk, sensitive and large files |
| `repoclean secrets` | Finds keys and tokens. `--fail` exits 1, `--min-severity high` cuts noise |
| `repoclean gate` | One PASS or FAIL across every check |
| `repoclean fix --dry-run` | Shows the junk it would remove. `--yes` removes it |
| `repoclean tracked-junk` | Finds junk already committed. `--fix` untracks it and keeps the file |
| `repoclean init` | Creates a `.gitignore` |
| `repoclean config init` | Creates a `.repoclean.toml` for ignores, limits and allowlists |

Add `--staged-only` to check just what you're about to commit.

## What it detects

- **Known formats:** GitHub, GitLab, AWS, Google, OpenAI, Slack, Stripe, Telegram, Twilio, SendGrid, Heroku, Discord and private keys
- **Unknown formats:** high-entropy strings, but only where they're assigned to something, to keep false positives down

Tokens are masked in the output, so a CI log never repeats the leak.

## Limits

- Scans files as they are now, not old commits. If a key was ever pushed, rotate it.
- Reads common source and config file types, not every file.
- Skips files over 256 KB by default. Raise it with `--max-kb`.

## Development

```bash
pip install -e . pytest
pytest
```

MIT licensed. Built by [painkratz](https://github.com/painkratz).
