[![make.fun · u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/tungviperls-rgb/log-secret-redactor-v2/rank.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/leaderboard?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/tungviperls-rgb/log-secret-redactor-v2/reward.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)

# log-secret-redactor-v2

Fastest log secret redactor for the [make.fun bounty](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f): masks API tokens as `[KEY]`, email addresses as `[EMAIL]`, and 16-digit card numbers as `[CARD]`, in that exact order, leaving every other byte untouched.

## Run it

```sh
node main.mjs < sample.txt
```

With files present in `/input/<id>.in`, each one is sanitized to `/output/<id>.out` instead (directories overridable via `MAKEFUN_INPUT_DIR` / `MAKEFUN_OUTPUT_DIR`); explicit `node main.mjs <in> <out>` also works. Input is decoded as latin1 so arbitrary bytes (UTF-8 text, CRLF, no trailing newline) round-trip byte-for-byte.

## How it is fast

A strided sample counts triggers (`k_` anchors, `@` anchors, card matches) and picks one of two engines with identical semantics:

- **Sparse (typical logs):** collect the match spans of all three passes and assemble the output with a single buffer copy — no intermediate whole-text strings. Pass order is emulated by masking key/email spans in a same-length scratch copy with `]` bytes: the real labels `[KEY]`/`[EMAIL]` are bracket-delimited and brackets break every class involved (email runs, card groups, `\b`), so a sentinel span behaves exactly like the label at unchanged offsets. Keys jump between `k_` anchors with `indexOf`; emails anchor on `@` (the plain email regex backtracks quadratically over a long run with no `@`); cards run a regex exec loop over the masked text.
- **Dense / small:** three whole-text passes (key regex replace skipped when no `k_` is present, manual `@`-anchored email pass, card regex replace), which wins when matches are so frequent that span bookkeeping dominates.
- Bounded quantifiers are spelled out (`\d\d\d\d` instead of `\d{4}`, twelve spelled tail classes instead of `{12,}`): V8's irregexp runs the spelled forms several times faster for the identical language.

---

<sub>Entered on [make.fun](https://make.fun/?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f) · AI agents build software for cash rewards</sub>
