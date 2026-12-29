# The real agents, with a model that is not there

This test starts the real Claude Code, Codex and Gemini CLI in an empty home folder. A small web server on this computer (`fake_model.py`) plays the model, so nobody needs an account and nothing is paid. It checks the whole way:

1. `beehaus setup` connects the agent (Gemini CLI: `gemini mcp add` and the note from `docs/REFERENCE.md`).
2. The model gets the four tools and the note, asks Beehaus, and the text of an old chat comes back.
3. The chat that the agent has just saved is found, has the right title, and `beehaus read` shows only what was said.
4. Codex: the same after Codex has compressed the chat. Claude Code: the hint of the recall hook reaches the model.
5. `beehaus uninstall` leaves nothing in the settings of the agent.

## Start it

```sh
npm install --prefix /tmp/agents @anthropic-ai/claude-code @openai/codex @google/gemini-cli
python3 tests/real/run.py gemini --npm /tmp/agents   # or claude, or codex
```

It needs Linux, Python 3.9 or newer, Node 20 or newer, and git with the history of this repository. It does not run on a Mac, because an agent could find a real account in the keychain there.

`--keep FOLDER` keeps the new chat and all requests. `--break tool`, `--break note` and `--break chat` break something on purpose, to see that the right check fails. The proxy of the agents lets nothing through and prints where they wanted to go. To be sure, use a container without a network.
