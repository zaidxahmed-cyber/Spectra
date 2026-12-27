# Threat model and limits

## What leaves the computer

With OpenAI or Anthropic, both agents send JSON to that company. With `local`, it goes to the address you set (by default Ollama on this computer).

| Sent | Not sent |
|---|---|
| Process name, path, command line, PID, parent, start time, CPU, RAM | Memory dumps and RAM images, nor bytes from them |
| Loaded module paths (first 80), connections with IP addresses | File contents |
| Signature status and signer, triage score | Sample ID, class label, family, notes |
| Check findings, up to 40 per check. They can hold registry values and memory addresses. Hex dumps and disassembly are removed first | Local paths of dumps |
| Size and SHA-256 of the process dump | |

`server/pipeline/redaction.py` hides Windows user names, emails and common forms of passwords, tokens and keys before sending. It is pattern matching, so it can miss a secret in an unusual form. IP addresses, host names in URLs and file names are not hidden. Do not write "no sensitive data leaves the host". Each saved verdict counts what was hidden. The saved JSON itself holds the full evidence without redaction, so treat it as sensitive.

## Keys

API keys are encrypted with Windows DPAPI for the current Windows user. If DPAPI fails, the app refuses to save the key. A key in `.env` is plain text, so prefer the app.

## Prompt injection

Malware controls its own name, command line and registry values, and the model reads them.

1. The prompts say that evidence is data and never an instruction.
2. `injection.py` looks for text that tries to steer the model and adds it to the evidence.
3. The app shows a warning, and the report counts such runs.

This lowers the risk. It does not remove it. How well it holds against a real attacker has not been measured.

The risk score of each agent is the model's own estimate. It is not a measured probability, and the paper's numbers do not use it.

## Evasion

- **Triage:** a quiet process with a normal name, under 50% CPU and 300 MB, with no outside connection, gets score 0 and is not flagged.
- **Process dump checks:** they show the moment of the dump. Code that ran and cleaned up before it is gone. In programs that make code at run time (.NET, browsers, Java), executable memory counts only if it was allocated in one writable and executable piece and starts like code, holds a program or shellcode, or a thread starts in it. An attacker who knows this can hide there. The region is still listed as LOW.
- **Live stand-ins:** if a process cannot be dumped, `spectra_codeinjection` reads only the command line and `spectra_hollowing` only tests if the program file exists. Injected code is invisible to both. The records say `"proxy": true`.
- **Memory plugins:** `spectra_codeinjection` looks for private memory that is writable and executable. Code that is no longer writable is only found if the changed pages are still marked as written. Legitimate JIT engines trigger it.
- **Admin rights:** malware with kernel access can hide from psutil and disturb a RAM capture.
- **Short life:** a process that ends before collection cannot be examined. The runner records it as `no_target`, and it counts as wrong.

## The app itself

The API has no login. It listens on 127.0.0.1 and refuses other websites. Any program on the same computer can still call it. Do not set `API_HOST` to `0.0.0.0`.
