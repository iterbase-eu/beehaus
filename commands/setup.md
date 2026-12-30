---
description: Choose which agents' old chats Beehaus indexes and how long agents keep them.
disable-model-invocation: true
---

Help the person set up Beehaus. Nothing is read or indexed before they say yes.

1. Run `"${CLAUDE_PLUGIN_ROOT}/scripts/beehaus.sh" setup --show`.
2. Show the person what it found and ask the questions it lists. Stop and wait for their answers.
3. Only after they answer, put their choices into the last line that `setup --show` printed and run it. Never run that line unchanged.
4. Report what was indexed.
