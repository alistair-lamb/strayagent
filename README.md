# strayagent

**An AI agent's log says what it did. A packet capture says what the machine did. strayagent opens both and shows you the difference.**

It's one HTML file that runs offline in your browser. Every connection gets traced back to the tool call behind it. The ones with nothing behind them are drawn from "Nothing in the log", so they're the first thing you see.

![The demo session: an agent reads an SSH key, and an npm install script nobody asked about sends data to a new host](docs/screenshot-dark.png)

It opens with a made-up session with several attacks planted in it, so you can look around first.

> **0.1.0-rc.1, not released.** Tested on a made-up session and three short real Claude Code sessions on Linux. See [what's been tested](#what-has-and-hasnt-been-tested).

## Record a session

You need [RustNet](https://github.com/domcyrus/rustnet) (tested with 1.8.0). It captures the traffic and notes which program made each connection, and what started that program.

1. Start it before the agent does anything:

   ```sh
   sudo rustnet --pcap-export agent.pcap
   ```

2. Use the agent as usual, then press `q` in RustNet.
3. Open `dist/strayagent.html` and drop in three files:

   | File | Where it is |
   |---|---|
   | The capture | `agent.pcap` |
   | The program names | `agent.pcap.connections.jsonl`, written beside it |
   | The agent's log | For Claude Code, the newest one: `ls -t ~/.claude/projects/*/*.jsonl \| head -1` |

The capture belongs to root, so you may need `sudo chown $USER agent.pcap*` first.

- **Subagents** have their own logs in a `subagents` folder next to the main one. Drop those in too.
- **Codex, Cursor, Gemini CLI and others:** save [numbat](https://github.com/perplexityai/numbat)'s output and open that instead, for example `numbat scan --agent codex --emit all > codex.jsonl`.
- **Lots of "Program unknown"?** RustNet needs eBPF to catch programs that only live a moment, which on Linux means running it as root. If that doesn't do it, try `--no-sandbox`. That turns off RustNet's own protections, so only use it for a test.

## What the labels mean

| Label | Meaning |
|---|---|
| **Matched** | A tool call accounts for it. It names the host, runs a program that normally talks to it (`npm install` and the npm registry), or runs after the agent wrote a file naming it |
| **Expected** | The agent talking to its own provider, name lookups, or traffic that never left the machine |
| **Unexplained** | The agent, or something it started, connected, and nothing in the log accounts for it |
| **Can't tell** | Nothing says which program made it, or it falls outside the log |
| **Other programs** | Your browser and everything else. Hidden until you ask |

Unexplained means "look at this", not "malicious". `npm test` phoning home with usage statistics is unexplained too.

## What adds to a score

60 is high and 40 is medium, as in strayflow. Click a host to see its reasons.

| Points | Reason |
|---:|---|
| 50 | Asks a cloud metadata address for credentials |
| 45 | First contact with a host within 10 minutes of the agent opening a key or saved login (25 after an `.env` file) |
| 45 | One command both opens a credential and names the host it sends to |
| 35 | A program other than the agent reaches the AI provider, which could carry data to someone else's account |
| 30 | Program unknown, but a new host right after a key was opened, while a command ran |
| 20 | Straight to an address, with no name looked up |
| 15 | Unexplained; no tool call running; a different host than the command named; mostly upload |
| 10 | An unusual port |

The points are hand-set. They haven't been measured against real attacks.

## What it can't see

- **Data sent to the AI provider by the agent itself.** It looks like all its other traffic.
- **Anything that runs on the provider's servers,** such as web search and cloud connectors.
- **Data hidden in DNS lookups.** They're treated as background chatter.
- **A command that names a host and sends it something it shouldn't,** unless the same command opens a credential file.
- **Hidden host names.** Encrypted DNS and encrypted TLS names turn a match into an address nobody can explain.
- **An agent that edits its own log.** The log is taken at its word.

## Privacy

Nothing leaves the page: its security policy blocks all network access, and a test checks that. Tool output is never kept. Values that look like passwords or tokens are hidden until you click. The JSON export leaves out command lines, prompts and folder paths, but it does have host names, addresses and short command names like `python3 export.py`.

Real captures and agent logs are private. `.gitignore` keeps them out of this repo.

## Command line

```sh
node tools/strayagent.mjs agent.pcap agent.pcap.connections.jsonl session.jsonl          # what's worth a look
node tools/strayagent.mjs ... --all     # everything
node tools/strayagent.mjs ... --json    # for another tool
```

## Build and test

Needs Node 20 or newer. There's nothing to install.

```sh
npm run build          # writes dist/strayagent.html
npm test
npm run test:browser   # needs Python 3, Playwright and Chrome
npm run demo           # makes the demo session again
```

`src/parser.js` and the files it uses come from [strayflow](https://github.com/alistair-lamb/strayflow) 0.8.1, with one addition: it reads the program names RustNet writes into packet comments.

## What has and hasn't been tested

**Tested**
- Every planted step in the demo is found, and nothing ordinary in it scores. The demo and the rules have the same author, so that only shows they agree with each other.
- Three real Claude Code sessions, each under three minutes, on one Linux machine. In the first, everything the agent did was accounted for. In the other two, a script hid the host it contacted after a key was read. With the program's name known it scored 60. Without it, 30.

**Not tested**
- macOS and Windows recordings
- RustNet with eBPF working
- Real numbat output (only records written to match its schema)
- Long sessions, or a real attack
- Firefox and Safari

## Similar tools

- [RawTrail](https://github.com/RawTrail/RawTrail) records this live on newer Macs, for Claude Code, and can block credential reads.
- [pounce](https://github.com/tstefank/pounce) compares MCP tool calls with connections on a Mac, in the terminal.
- [AgentSight](https://github.com/eunomia-bpf/agentsight) traces agents live on Linux.
- [agentplay](https://github.com/Entelligence-AI/agentplay) maps agent sessions from their own logs.

strayagent records nothing and installs nothing. It reads files you already have.

## License

MIT. d3 is included under its own license, in `vendor/d3`.
