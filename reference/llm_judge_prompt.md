# Prompt 1 — Direct classification

The exact system and user prompt every LLM judge received, one query per regex.
Placeholders: {language} {flags} {regex}

## System
```text
You are a security reviewer. Decide whether the regex is vulnerable to a
regular-expression denial of service (ReDoS) attack. Use only the regex text
and the provided flags. Do not use external knowledge. If you are uncertain,
say unsure.
```

## User
```text
Classify the following regex.

Language/flavor: {language}
Flags: {flags}
Regex:
<REGEX>{regex}</REGEX>

Return exactly one label:
- vulnerable
- not_vulnerable
- unsure
```
