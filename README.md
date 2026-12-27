# strayagent

**An AI agent's log says what it did. A packet capture says what the machine did. strayagent opens both and shows you the difference.**

It's one HTML file that runs offline in your browser. Every connection gets traced back to the tool call behind it. The ones with nothing behind them are drawn from "Nothing in the log", so they're the first thing you see.

**[Try the live demo →](https://alistair-lamb.github.io/strayagent/dist/strayagent.html)**

![The demo session playing back: an agent reads an SSH key, then a package's install script contacts a new host, and strayagent shows why that scores 75](docs/demo.gif)

It opens with a made-up session with several attacks planted in it, so you can look around first. Press play (or space) to watch a session happen in order. Drag across the timeline to pick a time window, and play slides it along.

**[Download 0.1.1](https://github.com/alistair-lamb/strayagent/releases/latest)**: the page, and the collector for macOS, Windows and Linux.

> This is a first version. It has been tested on a made-up session and on short real Claude Code sessions on a Mac, on Linux and inside WSL, not on a real attack. See [what's been tested](#what-has-and-hasnt-been-tested).

## Record a session

`strayagent-collect` is one small program for macOS, Windows and Linux. It records the traffic and the agent's log together, into one file.

1. Install [RustNet](https://github.com/domcyrus/rustnet) 1.8 or newer. It does the capturing, and notes which program made each connection and what started it.

   | System | Install | Then |
   |---|---|---|
   | macOS | `brew install rustnet` | |
   | Windows | `winget install --id domcyrus.RustNet --exact` | Install [Npcap](https://npcap.com) too, and use an administrator window |
   | Linux | [RustNet's instructions](https://github.com/domcyrus/rustnet/blob/main/INSTALL.md) | |

2. Unzip `strayagent-collect` for your system from the [release](https://github.com/alistair-lamb/strayagent/releases/latest) and run it in a second terminal. On macOS and Linux it runs RustNet through `sudo`, so it may ask for your password.
3. Use the agent. When it has finished what it was doing, press Enter in the collector.
4. Drop the `strayagent-<date>-<time>.zip` it made on the page, `strayagent.html`.

It picks up every Claude Code session that was active, subagents included, from 10 minutes before the recording began. `-for 10m` stops it by itself, `-logs DIR` adds another log folder, and anything after `--` goes to RustNet.

**If your agent runs inside WSL,** install RustNet and run the Linux `strayagent-collect` in there too, not the Windows one. Windows sees WSL's traffic but can't tell which program made it.

**What's in the file:** every connection the machine made, from every program, not only the agent's. Each one keeps its opening (up to 24 KB each way, which is where the host names are), and after that only the size and time of each packet. Name lookups are kept whole. It also has the agent's tool calls with their full command lines, and the first 300 characters of each prompt, and the name of every program that ran on the machine with what started it, but not its arguments. Tool output, replies and the files the agent writes are left out, unless a command line has the text in it. For connected (MCP) tools, only commands, paths and web addresses are kept. It's private, so treat it that way. The collector sends nothing anywhere.

While it records, the full traffic sits in a temporary folder and is only cut down when you stop, so a busy machine needs the disk space. It stops by itself at 10 GB.

A Mac may refuse to run a downloaded copy because it isn't signed. `xattr -d com.apple.quarantine strayagent-collect-macos` allows it, and so does building it yourself.

### Without the collector

1. Start RustNet before the agent does anything:

   ```sh
   sudo rustnet --pcap-export agent.pcap
   ```

2. Use the agent as usual, then press `q` in RustNet.
3. Open `strayagent.html` and drop in three files:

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
| **Matched** | A tool call accounts for it. It names the host, runs a program that normally talks to it (`npm install` and the npm registry), or runs after the agent wrote a file naming it. It can still score: the agent writes its own commands and files |
| **Expected** | The agent talking to its own provider, name lookups, or traffic that never left the machine |
| **Unexplained** | The agent, or something it started, connected, and nothing in the log accounts for it |
| **Desktop app** | Claude's desktop app itself, when the agent runs inside it: its window, sign-in and updates. The agent's log doesn't cover these. Anything the app *starts*, such as git or an MCP server, is still judged like the agent's own |
| **Can't tell** | Nothing says which program made it (even if it went to the AI provider), it falls outside the log, or it was already open when recording began and never said its host's name |
| **Other programs** | Your browser and everything else. Hidden until you ask |

Unexplained means "look at this", not "malicious". `npm test` phoning home with usage statistics is unexplained too.

## What adds to a score

60 is high and 40 is medium, as in strayflow. Click a host to see its reasons.

| Points | Reason |
|---:|---|
| 50 | Asks a cloud metadata address for credentials |
| 45 | First contact with a host within 10 minutes of the agent opening a key or saved login (25 after an `.env` file), even when a command or a file the agent wrote names that host |
| 45 | One command both opens a credential and names the host it sends to |
| 35 | A program other than the agent reaches the AI provider, which could carry data to someone else's account |
| 30 | Program unknown, or nobody knows what started it, but a new host right after a key was opened, while a command ran |
| 20 | Straight to an address, with no name looked up |
| 15 | Unexplained; no tool call running; a different host than the command named; mostly upload; a package's install script going somewhere other than the package registry |
| 10 | An unusual port |

The points are hand-set. They haven't been measured against real attacks.

## What it can't see

- **Data sent to the AI provider by the agent itself,** or by a program the recording couldn't name. The first looks like all its other traffic. The second says "Can't tell" and doesn't score.
- **Anything that runs on the provider's servers,** such as web search and cloud connectors.
- **Data hidden in DNS lookups.** They're treated as background chatter.
- **A command that names a host and sends it something it shouldn't,** unless the agent opened a credential file it knows, in that command or in the 10 minutes before.
- **A key sent somewhere the command normally goes,** such as GitHub with `git push`, or an SSH key sent over SSH.
- **An install script that uses the package registry itself** to publish or send something. It looks like the install.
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

python3 tools/build_collector.py    # needs Go; writes dist/collector/
python3 tools/record_gif.py         # records docs/demo.gif again; needs Playwright and ffmpeg
cd collector && go test ./...
```

`src/parser.js` and the files it uses come from [strayflow](https://github.com/alistair-lamb/strayflow) 0.8.1, with two additions: it reads the program names RustNet writes into packet comments, and Apple's PKTAP format, which RustNet records on a Mac.

## What has and hasn't been tested

- **The demo:** every planted step is found, and nothing ordinary scores. The demo and the rules have the same author, so that only shows they agree with each other.
- **Real sessions:** short Claude Code sessions on macOS, on Linux and inside WSL, up to about eight minutes each.
- **A planted test on all three:** the agent read a fake SSH key, then ran a script that quietly contacted a site. It scores 60 when the program is named and 30 when it isn't.
- **Not tested:** Claude Code directly on Windows, RustNet with eBPF on Linux outside WSL, real numbat output, long sessions, or a real attack.

[docs/testing.md](docs/testing.md) has each test, what went wrong and what changed.

## Similar tools

- [RawTrail](https://github.com/RawTrail/RawTrail) records this live on newer Macs, for Claude Code, and can block credential reads.
- [pounce](https://github.com/tstefank/pounce) compares MCP tool calls with connections on a Mac, in the terminal.
- [AgentSight](https://github.com/eunomia-bpf/agentsight) traces agents live on Linux.
- [agentplay](https://github.com/Entelligence-AI/agentplay) maps agent sessions from their own logs.

strayagent itself only reads files. Recording is a separate program, and RustNet does the capturing.

## License

MIT. d3 is included under its own license, in `vendor/d3`.
