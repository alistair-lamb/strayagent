# What has and hasn't been tested

The short version is in the [README](../README.md#what-has-and-hasnt-been-tested).

## Changed in 0.1.1, not yet tried on a real recording

The real recordings below were made before 0.1.1 and haven't been scored again with it. Four gaps, found by trying to get past it with an altered demo session and made-up tool calls:

- **A script the agent wrote itself.** It read a key, wrote a script naming the host, then ran it. That counted as matched and scored 0. It now scores 45, and so does a command that names the host.
- **An `.env` file opened after a key.** That took 20 points off, because only the latest file counted. The key now counts.
- **The AI provider, with the program unknown.** It was labelled as the agent talking to its own provider. It now says "Can't tell".
- **Connected (MCP) tools.** The collector kept everything they were given, file contents included. It now keeps commands, paths and web addresses only.

## Tested

- Every planted step in the demo is found, and nothing ordinary in it scores. The demo and the rules have the same author, so that only shows they agree with each other.
- Three real Claude Code sessions, each under three minutes, on one Linux machine. In the first, everything the agent did was accounted for. In the other two, a script hid the host it contacted after a key was read. With the program's name known it scored 60. Without it, 30.
- Two real Mac recordings, three to four minutes each, with Claude Code in the desktop app. Nothing in the first scored above 30. In the second, all 20 connections the agent's commands made were matched to the right moment, nothing was unexplained, and RustNet named the program every time.
- The collector on Linux with real RustNet: as root, through `sudo`, and stopped by Enter, by Ctrl+C, by a timer and by its terminal closing.
- A planted test on a real Mac: the agent read a fake SSH key, then ran a script that quietly contacted a site. An early version missed it, because `curl` finished before RustNet could see what started it. The collector now keeps its own list of what started what. The same test on the same Mac then scored 60. Real recordings of the bait on Linux score 60 when the program is named and 30 when it isn't.
- A real `npm install puppeteer` on a Mac, with 15 connections to the npm registry matched. Its install script then downloaded 324 MB from Google's storage, which the page pointed out as an install script going somewhere else (score 30). The log only says `npm rebuild`.
- One Windows recording, with the agent inside WSL. The program was named for all 126 connections Windows programs made, and for none of the 24 with no Windows program behind them. That's why the collector now sends you into WSL.
- The planted test again, recorded inside WSL. It first scored only 30, because in WSL RustNet gets one set of process IDs from the kernel and the collector sees another, so `curl` couldn't be tied to the agent. The page now matches the two by name, parent and time, and makes no claim when more than one program fits. The same recording scores 60.
- The page in Chrome, by an automated check, and by hand in Firefox and Safari.

## Not tested

- Claude Code running directly on Windows
- RustNet with eBPF on Linux outside WSL
- Real numbat output (only records written to match its schema)
- Long sessions, or a real attack
