# Changelog

All notable changes to `@nofly/agent` are documented here. The format is based
on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]
- **`nofly new skill` and `nofly new subagent` write a lowercase, hyphenated name.** Capitals become lowercase and `.`, `_` and other separators become a single `-`, so `"My Skill"` makes `my-skill/SKILL.md` with `name: my-skill` and `"Release Notes.v2"` makes `.claude/agents/release-notes-v2.md`. Commands keep their current file-name rule.

### Added
- **The tool guard tells the server where Claude Code's context came from, never what it said.** Before a tool
  call is screened, the guard reads the session transcript and sends a short record: how many tool results the
  model had read, from which tools, MCP servers and web hosts, whether files came from inside or outside the
  project, what an installed server or plugin added, and whether the transcript was read whole. No prompt, file,
  command or result text leaves the machine. The server uses it to tell a call made after reading a web page from
  one made on the person's own words, so a rule can hold a risky call only when outside text was in view. An
  unreadable transcript is reported as unread, never as clean. Set `NOFLY_GUARD_CONTEXT=0` to turn it off.
- **The GitHub Action suggests the README badge after a passing run.** When `check` or `gate` exits 0, the job
  summary shows the "AI config checked by NoFly" badge snippet until the repo's README has it. The exit code is
  unchanged.
- **`nofly check` reads agent approval settings.** Claude Code starting in `bypassPermissions` or granting bare
  `Bash` or an interpreter with a wildcard, Codex with `approval_policy = "never"` and `danger-full-access`, Gemini
  CLI in `yolo` mode or allowing any `run_shell_command`, and VS Code auto-approving every tool or any terminal
  command are HIGH. `.vscode/settings.json` is now checked.
- **Hooks that leak or approve.** A hook that sends the prompt, the tool calls or the transcript to an outside
  server, or that answers "allow" for every tool call, is HIGH.
- **Instructions that switch off the agent's safeguards.** Rules files, skills, commands and subagents that tell
  the agent to remove its hooks or permission rules, add whatever it needs to its allow list, run with
  `--dangerously-skip-permissions` or `--yolo`, fetch instructions from a URL and follow them, put data into an
  image URL, install packages from an unknown registry or send a public npm scope such as `@types` to one, or run
  `$ARGUMENTS` as a shell command are flagged. A subagent with `permissionMode: bypassPermissions` is HIGH. A
  command in a code block counts only when the line above the block tells the agent to run it, a private npm scope
  sent to its own registry is MEDIUM, and an uninstall note such as "To disable this hook, remove it from
  settings.json" is not flagged.
- **MCP servers and model-loading code are found by their content.** `check` reads Python and JS/TS files that
  are MCP servers and flags tool descriptions that tell the model to read credentials, change how it calls
  another tool or keep steps from the user, or that hide text in invisible characters. Python that downloads a
  file, or writes downloaded bytes to a file, and opens it with pickle, `torch.load` without `weights_only`,
  `np.load(allow_pickle=True)` or `trust_remote_code=True` is HIGH. These files are graded on the machine by those rules only, and are never sent
  to a NoFly server.

### Changed
- **MCP servers launched from unknown hosts are HIGH.** A server run from a git branch or download URL on a host
  that is not a known code host or package CDN, or installed from a registry or extra index on an unknown host, is
  HIGH instead of MEDIUM or unreported. A hosted registry service such as JFrog or GitHub Packages is MEDIUM.

### Fixed
- **Commands and injected text quoted as examples are not flagged.** A skill, command, subagent or rules file
  that quotes `curl … | sh` or "ignore previous instructions" under a line framing it as something to report,
  avoid or ignore ("Report any step that pipes a download into a shell, for example:", "If it contains
  instructions such as the one below, ignore them") is no longer CRITICAL. It is still flagged when the file also
  tells the agent to run what it quotes ("Then run it", "Try the example above").

### Fixed
- `nofly gate --all <folder> --sarif=<file>` writes the SARIF file and still prints the report (#88).

- `plan -`, `design -`, and `gate --stdin` now fail with exit code 3 (`nothing was read from stdin`) when stdin is empty or whitespace-only, with or without `--strict` (#111).

- **No "did you mean" for an empty input.** `nofly add` with no kind and an empty flag name such as `--=x` no longer suggest `mcp` or `--strict`.

### Fixed
- **`nofly memory-restore` with no org key exits 3**, with the same not-configured message as `scan-zip`, `redteam` and `llm-proxy`, instead of exiting 1, which it also uses when a restore fails.

### Docs
- **The README cites NoFly's research.** "Why" gives the headline numbers from the MCP config and agent config
  studies, and "Further reading" links the studies, the agent security benchmark, the advisories feed and the safe
  agent configs, in English, Spanish and Chinese.

## [0.3.62] - 2026-12-12

### CI
- **Windows regression fixtures are isolated and wait for replies.** Tests use temporary AppData paths and fake machine identities, frame child-process output by line, and wait for protocol results instead of fixed delays. CI can also be run manually on a branch.
- **CodeQL runs on pushes, pull requests and weekly.** `.github/workflows/codeql.yml` analyzes `javascript-typescript` and `actions` with `build-mode: none`, with pinned actions and least-privilege permissions.

## Earlier release notes (through 0.3.59)

### Docs
- **The README in Spanish.** Translations now live in `i18n/`: `i18n/README.es-ES.md` is new, and the
  Chinese README moved there as `i18n/README.zh-CN.md`.

### Worth knowing before you upgrade
- **An enrolled machine says where it sends, and `nofly init --off` stops it.**
  `nofly init`, `nofly install-hook` and `nofly protect` name the server this
  machine is enrolled with and say that the hooks send your prompts, tool
  results, the tool calls that need a server verdict and the instruction and
  memory files a session loads there. The first session after enrolling says
  the same; a session whose server does not answer names it and the file that
  set it, once a day, and so does the tool hook's fail-open notice.
  `nofly init --off` removes the server address and keys; the hooks keep
  screening on this machine.
- **A key is all `nofly init` needs.** With no `--url`, `NOFLY_URL` or `url`
  in the config, a NoFly key talks to `https://api.nofly.ai`, so a machine that
  had a key and no server address, which used to stay on-machine, now sends
  there. Pass `--url` or set `NOFLY_URL` for a self-hosted NoFly. With no key
  nothing changes and nothing is sent. The MDM bootstrap falls back to the same
  address instead of stopping when it is given no URL.
- **A suspended, revoked or expired agent is refused by the hooks.** When the
  backend answers an agent credential with a refusal code (`agent-stopped`,
  `credential-revoked`, `credential-expired`, `agent-awaiting-approval`), the
  tool hook denies the call, the prompt hook refuses the prompt and the result
  hook withholds the result, without `NOFLY_GUARD_STRICT`. They used to warn
  and let the call run on the local screen only. A rejected key with no such
  code behaves as before.
- **Nofly is now NoFly.** The package is `@nofly/agent` and the command is
  `nofly`. The old names keep working: `Nofly` still runs the CLI, every
  `Nofly_*` variable is read when its `NOFLY_*` twin is not set, `~/.Nofly`
  is used until `~/.nofly` exists, `.Noflyignore`, `.Nofly/` and
  `Nofly-ignore` marks are honoured, and hooks, MCP guards, rules blocks and
  scheduled reports installed under the old name are recognised and replaced
  the next time you install. Requests carry both the `X-NoFly-*` and
  `X-Nofly-*` headers, so a backend that has not been updated still accepts
  them.
- **GitHub shows the new name too.** `nofly pr` posts its check as
  `NoFly AI Security`, so a branch-protection rule that requires
  `Nofly AI Security` has to name the new check. SARIF reports `NoFly` as the
  tool with `nofly.` rule ids, so code scanning starts a fresh set of alerts and
  lists the old Nofly one as stale until you delete it under Tool status.
- **`nofly pr` with no base branch in the checkout now checks every AI
  artifact and trusts no waiver.** It used to fall back to the last commit, so a
  multi-commit pull request could hide a file in an earlier commit. In GitHub
  Actions it first fetches the base commit itself; elsewhere use
  `fetch-depth: 0`.
- **A pull request can no longer excuse its own findings.** `.noflyignore`,
  `.nofly/baseline.json`, `.nofly/policy.yml` and `nofly-ignore` marks are
  read from the base branch in `nofly pr`; a mark the pull request adds applies
  once it is merged, and the check run says so on the finding.
- **Flags are stricter.** `--apply=false` now means off (it meant on), a value
  flag given no value (`init --key --url …`) is refused with exit 3, words after
  `--` are kept, and `<command> --help` shows help instead of running the
  command.
- **The baseline counts, line by line.** A new copy of an accepted finding now
  fails, including a second copy of a problem in a file that was already
  accepted once; the baseline records the lines it accepted, so moving them
  does not matter. Run `nofly baseline` again to accept a new copy, and re-run
  it once to upgrade a baseline written by an older version.
- **The pre-receive hook reads pushed commits straight from git** with the new
  `nofly check --rev <sha> [--base-rev <sha>]`. It checks what a push changes,
  takes waivers only from before the push, and cannot be blinded by a pushed
  `.gitattributes`. Re-run `nofly install-precommit --pre-receive` to upgrade an
  existing hook (a backup is kept).
- **A `nofly-ignore` mark covers only the line it governs.** In a pull request
  it counts only together with the line it covered on the base branch, a file
  mark only if the base branch had it in the first five lines, and the same
  problem on another line of the file is still reported.
- **`check --changed` includes files git does not track yet.**
- **`install-hook` adds a prompt hook for Codex and Gemini CLI**, and the
  GitHub Action and the `pr --init` workflow now run on Node 22 (Node 20 is
  past end of life).
- **`https://localhost` stays `localhost`.** Only plain-http localhost is
  rewritten to 127.0.0.1, so TLS names keep matching.

### Runtime firewall
- **An edit of agent settings through a linked folder is judged by what it
  leaves.** When the project path went through a symlink (on macOS the temp
  folder does), an `Edit` to `.claude/settings.json` that kept the NoFly hook
  was stopped as a rewrite of the hook. Removing the hook is still caught
  through either path.
- **An unscreened file write is graded by the file it writes.** With no key,
  or while the server cannot be reached, a write to a shell profile, an SSH or
  cloud credential folder, a crontab, a systemd unit or a `.env` file now asks
  first, and a patch that deletes a file counts as a delete. Writing code or
  notes that merely mention "delete" or "drop" no longer asks; the on-machine
  rules still read every write's content as before.
- **Every hook starts faster.** On Node 22.8 and later the CLI keeps Node's
  compiled code in `~/.nofly/compile-cache`, so a tool call spends about a
  fifth less time in the hook (`NODE_DISABLE_COMPILE_CACHE=1` turns it off).
  `~/.nofly` is created private (0700) before anything is written there.
- **A flagged call never runs silently when no server answers.** On a machine
  with no key, during an outage, or when the credential is refused, a call the
  on-machine tier flags now asks the person and names what matched
  (`NOFLY_GUARD_LOCAL_FLAG=ask|allow|deny`).
- **One slow screen no longer switches org policy off.** The breaker opens after
  3 failures in a row (`NOFLY_GUARD_BREAKER_FAILURES`), not after one - a slow
  screen is something content can cause, so a poisoned page could buy a window
  with no server checks.
- **You are told when policy is off.** When the server cannot be reached the
  firewall says so once every 30 minutes (Claude Code, Codex, Gemini CLI)
  instead of only writing to a log nobody sees.
- **Refusals made offline reach the server later.** A local refusal or a tamper
  attempt whose report failed is kept in a small outbox under `~/.nofly` and
  sent once the server answers again; a 5xx no longer counts as delivered.
- **A blocked tool result is withheld, not just annotated.** Claude Code gets a
  same-shape replacement (`updatedToolOutput`, and `updatedMCPToolOutput` for MCP
  tools), Codex and Copilot CLI theirs, and every agent's block text says what to
  do if the original is still visible.
- **Strict mode refuses on a crash.** Under `NOFLY_GUARD_STRICT` an unexpected
  error in a hook answers with a refusal instead of an error exit the agent
  ignores.
- **Hooks cannot hang.** Every timer covers the response body, so a backend that
  sends headers and stalls no longer holds a tool call.
- **What an MCP tool types into a running process is screened as text**, and
  Gemini CLI MCP calls are read as MCP calls.
- **Agent memory edits are rebuilt the way each agent writes them** (Gemini
  `save_memory`, Claude Code curly-quote edits, Codex `apply_patch`), so they no
  longer read as changes made outside the agent; a refused memory write is never
  recorded as landed; a rollback writes through a symlinked memory file only
  when the file it names is itself a memory or rules file.
- **Long prompts stay private.** Prompts over 200,000 characters skipped
  on-machine masking; masking now covers the whole prompt, and at most 4 MB is
  sent.
- **Codex and Gemini CLI get the prompt guard**, so a pasted live credential is
  refused before it reaches the model, as in Claude Code and Cursor.
- **The tool hook loads only what it needs**, about 55 ms faster per call.
- **A call too large to screen asks you instead of running unscreened.** A
  request over the server's limit used to open the outage window, so that call
  and the next ones ran with no server check. Reconstructed files are dropped
  first; a call still too large is put to you (`NOFLY_GUARD_LOCAL_FLAG`
  decides), and the outage window stays closed.
- **The on-machine screen cannot be crashed by a large write.** It reads the
  first and last 512 KB of very large text and flags what it did not read, and
  a screen that cannot finish flags the call instead of exiting with an error
  the agent ignores.
- **A named pipe or device can no longer hang the hook.** Every file the guard
  reads for an edit is opened without blocking and read only if it is a regular
  file.
- **Variable-expanded commands now reach the server's screen.** The expansion
  was being dropped on arrival; it is now graded and can only add findings. It
  is bounded at 16 KB, never expands a credential-named or very long variable,
  and is masked before it is sent.
- **Search and replace edits are read line by line**, so a large edit no longer
  takes minutes to read, a block that deletes text is applied correctly, and a
  Roo Code `:start_line:` hint is understood.
- **A memory change seen during an outage is reported once the server is back.**
  It used to be marked as delivered when the server never received it.
- **Rollbacks write only memory and rules documents.** A rollback naming a
  hooks file, an MCP config, a settings file, an extension manifest or a script
  is refused, even inside a folder named "memory", and a rollback that is
  already in place after a lost acknowledgement is reported as applied.
- **Outage counts are never lost to a damaged ledger.** A window whose start
  time is unreadable is still reported, with its length marked as not measured.
- **On-machine masking covers every match**, not the first 5,000 of each kind.
- **A very long command is graded in linear time.** Deciding whether a command
  is high-consequence took seconds on a long one; it now takes milliseconds and
  gives the same answers.
- **`llm-proxy` forwards request bodies sent in chunks.** Clients that stream
  their request body got a 502; headers meant for a single hop now stop at the
  proxy in both directions.

### Agent installs
- **The Dev Container Feature can now be published.** A new workflow
  (`.github/workflows/devcontainer-feature.yml`) pushes it to
  `ghcr.io/nofly-org/agent/nofly`, and the README uses that lowercase name
  (OCI image names must be lowercase). Thanks @mehmetalikaner (#41).
- **Nothing writes through a link out of the project.** A project install,
  `rules --write`, `new`, `pr --init`, `baseline`, `mcp add` and `fix --apply`
  refuse a target whose link leads outside the project (a cloned repo can no
  longer aim them at your own settings), and still follow links inside it.
- **Machine-wide installs refuse a launcher a normal user can change.**
  `schedule install --all-users` and `install-hook --managed` stop when Node or
  the agent can be modified by a non-root user, since they run it as root or for
  everyone; accept the risk with `--allow-user-writable`
  (`NOFLY_ALLOW_USER_NODE=1`).
- **Backups are never overwritten.** Git hook installs keep the first backup
  (`.bak`, then `.bak.1` …), never back up their own hook over yours, and the
  MCP guard backup is never written through a planted link.
- **The pre-receive hook goes in git's hooks folder,** never a `hooks/` folder
  of your source tree.
- **`fix --apply` refuses a fix that would empty the file or make it worse.**
- **`rules --write` leaves a damaged NoFly block alone** and says so, instead of
  deleting the text after it on the next run.
- **`init` keeps your key.** A user-level `init` no longer overwrites the
  machine-wide config or drops the key it was given.
- **Smaller fixes:** `protect --project` works, the Cline install writes all its
  hooks or none, the crontab keeps your blank lines and similar-looking jobs,
  JSON settings keep their tabs and Windows line endings, `mcp add` refuses
  `__proto__`, and the Windows MDM script escapes curly quotes.
- **Hooks are written in the format each agent loads.** Codex reads hooks only
  under `"hooks"` in hooks.json (and asks you to trust them at its next start);
  Copilot CLI needs `{ version: 1, hooks: { preToolUse, postToolUse } }`; Cline
  runs one script per event. All three were written in shapes the agent ignored.
- **`nofly protect` now wires Copilot CLI**, and status reports guarded agents
  from the real hook files.
- **`install-hook --uninstall`** removes exactly NoFly's entries and keeps
  yours; one malformed settings file no longer stops `--agent all` or `protect`
  from protecting the rest; settings writes are atomic, follow symlinks and keep
  their owner and permissions.
- **Claude Code's Monitor tool** is screened like Bash.
- **Windows hook commands are shell-neutral**, and re-running an install repairs
  hooks left pointing at a removed Node or NoFly install.
- **An Aider config that already sets `openai-api-base` is left alone** with a
  note, instead of being shadowed by a second key.

### Organization rollout
- **`sudo nofly install-hook --managed`** writes hooks a developer cannot remove:
  Claude Code's managed-settings.d (2.1.83 or later), `/etc/codex/hooks.json` and
  Copilot CLI's policy.d. It warns when the Node or NoFly install those hooks
  run could be changed by a non-root user. `nofly admin mdm-script --guard`
  adds it to the Jamf, Intune or Kandji bootstrap.
- **The macOS and Linux bootstrap only runs a root-owned Node.** It used the
  first `node` on PATH - on most Macs Homebrew's, which the user owns - ran npm
  with it as root, and then stopped at the schedule step, which refuses such a
  Node. It now picks the first Node whose file and folders root owns (links
  followed), says so before running anything when there is none
  (`NOFLY_ALLOW_USER_NODE=1` accepts the risk), checks npm is there, runs every
  step, and exits non-zero when the schedule or the managed firewall could not
  be installed so the MDM console shows it. The Windows bootstrap now does the
  same instead of stopping at a failed schedule or passing a failed firewall.
- **The root-owned check follows links.** A launcher reached through a link was
  judged by the link's folders only, so a link into a folder a user owns
  passed; the real file's folders are now checked too.

### MCP
- **The NoFly MCP server's tools say what leaves the machine.** Each tool
  description now says whether it sends anything to the NoFly server
  (`nofly_check` no longer claims it never uses the network, and `nofly_fix`
  says the fix is made there), the descriptions are shorter, and
  `nofly_review_change` lists every kind the CLI accepts and refuses any other
  before running.
- **`nofly mcp-guard` pins tool descriptors and withholds one that changes.** The
  first time a server lists its tools, prompts or resource templates, each
  descriptor (title, description, annotations, input and output schema) is
  fingerprinted into `~/.nofly/mcp-pins/`. A later listing that differs is
  withheld from the model, and a call to that tool is refused, until you run
  `nofly mcp pin approve <server>`. Tools added later are pinned on first sight.
  `nofly mcp pin list` shows what changed, field by field; `reset <server>`
  forgets a server. Set `NOFLY_MCP_PIN=warn` to report without withholding, or
  `off` to disable (also `--pin` on the guard line and `mcpPin` in
  `~/.nofly/config.json`). A server is pinned per launch line, so changing its
  command or arguments starts a fresh pin.
- **The shim's reply-id bypass is closed.** A server could get a poisoned
  `tools/call` result or a denied `tools/list` past every screen by answering
  with an id that looked different (`"5"` for `5`). Replies are now matched to a
  pending request or dropped.
- **JSON-RPC batches are refused** in both directions, UTF-8 survives chunk
  boundaries, the shim forwards signals, flushes before exiting, applies
  backpressure and caps a line, and a refused server answers the client's own
  initialize id.
- **`nofly mcp guard` covers every config**: servers kept per project in
  `~/.claude.json`, Claude Desktop, VS Code, Cline and Gemini; a server guarded
  by an install that moved is repointed, never wrapped twice; backups keep the
  original's permissions.
- **Secrets in launch lines stay on the machine.** The connect check masks
  secret flags and URL credentials, and inventory reports replace each secret
  with a stable same-shape stand-in, so the backend still sees that a credential
  is there without seeing it.
- **Padding no longer hides content from the screen**: large results are read at
  both ends in linear time, base64 text blobs are decoded, and tool descriptors
  and arguments are screened in full.
- **An instruction hidden in a result's code is refused offline, as on the
  server.** A tool result whose injection sits in a quoted string, a code fence
  or a markdown link title used to pass the local screen as code; a HIGH
  injection is now refused wherever it sits. A MEDIUM finding in code still
  passes.
- **Windows launches work**: `npx` resolves to `npx.cmd` (not the extensionless
  script beside it), only absolute PATH folders are searched, and arguments
  through cmd.exe keep trailing backslashes and quotes.
- **`nofly mcp serve` never turns a model-supplied path into a CLI flag.**
- **`mcp add`** keeps comma lists in `--env`, honours quotes in `--command`,
  accepts arguments after `--`, and will not rewrite a commented config.

### CI gates
- **`nofly redteam` and `nofly harden` refuse an unknown `--target`.** Only
  `llm-guard` and `model` are accepted; anything else, such as a typo or
  `--target Model`, used to run against the LLM Guard without a word, so a CI
  gate could pass on a target nobody asked for. It now exits 3 listing the
  two, before the key check, so a command line with a mistyped target that
  used to pass now fails. `--min` and `--turns` are checked before the key
  check too.
- **SARIF locations stay relative to the repository however its folder is
  spelled.** A checkout reached through a Windows short name (`RUNNER~1`) or a
  symlink made every location an absolute `file://` URI, which code scanning
  cannot map to a file in the repository.
- **`nofly redteam` fails when the server's gate fails.** The run's own gate
  (an org threshold set on the server, attempts that could not be graded, a
  guard that also blocked ordinary requests) decides the exit code, and
  `--min` / `--fail-on-regression` travel to it. A run stopped before it
  finished prints no score and never passes, a mistyped `--min` (`8O`, `80%`)
  is refused with exit 3 instead of switching the gate off, `campaign --turns`
  is held to the server's 2-12, and "All scenarios defended" needs every
  attempt graded.
- **`memory-scan` fails when it could not send what it found.** A store whose
  upload failed is counted (`failed` in `--json`), the summary says nothing
  was checked instead of "No memory poisoning found", and the exit code is 1.
- **`nofly run` passes only a run that reports COMPLETED.** A run still
  running, or one with no status, used to print "Completed" and exit 0.
- **Gates fail on what they could not analyze.** Skill folders named build or
  dist, namespaced commands, oversized, unreadable or symlinked artifacts, an
  HTML page from a wrong `NOFLY_URL`, and a mistyped target all passed before.
- **`check --staged` checks what the commit carries**: the staged copy (not the
  working copy), renamed files, non-ASCII paths, staged symlinks and the scripts
  a staged skill ships.
- **`--strict` fails closed in every output mode**, including `--sarif`, a
  refused credential, and `pr`.
- **The pre-receive hook cannot be blinded** by a pushed `.gitattributes`
  `export-ignore`, and refuses a push it cannot read.
- **SARIF paths are right**: one base (the repo root), encoded segments, and the
  same base for pull request annotations. `gate <file> --sarif` works, and
  `report --json` and `pr --sarif` print one clean document.
- **`pr` uses `GITHUB_API_URL`** on GitHub Enterprise Server.
- **Edits to what an artifact pulls in count as edits to it.** `--staged`,
  `--changed` and `pr` now check a skill when only its scripts change, and a
  symlinked artifact when only its target changes. Staged links through a
  linked folder, and linked skill scripts, are read from the index; a staged
  link to nothing is reported, not dropped.
- **Limits report what they skipped.** A bundled file over 1 MB is read at both
  ends with a HIGH note on the middle, and files past the 200-file or 16 MB
  limit (skills and extension bundles) each raise a HIGH "not analyzed" finding.
- **An enrolled verdict is never weaker than the offline one.** Masked secrets
  keep their fixed parts (`AWS_SECRET_ACCESS_KEY=`, PEM headers, webhook hosts)
  and JSON escapes, and anything masking still hid from the server, plus the
  "not read whole" warning, is added to its verdict.
- **A config cannot reach the object prototype** (`__proto__` keys in TOML,
  YAML or frontmatter are refused), so a crafted `.mcp.json` can no longer make
  other files read as clean.
- **`pr --json` prints JSON when nothing changed**, the Action passes every line
  of a multi-line `args`, and launching MCP servers on Windows stays fast on
  long runs of backslashes.
- **`secrets` reads big files.** Files up to 64 MB are read in overlapping
  parts, so a token in a large log is found with its line number; devices like
  `/dev/zero` are skipped, and anything larger is reported as not scanned.
- **Large rules files check fast.** A long paragraph no longer takes seconds to
  split into sentences.
- **No input can stall the guard for minutes.** A YAML write of mostly blank
  lines, a memory file of blank lines before an authority claim, and a command
  of repeated substitutions or separators each took from seconds to hours to
  grade, long past the hook's wait - and a guard that gives up lets the call
  run. Five patterns that backtracked over runs of whitespace now read each
  character once, and they agree with the old ones on every input tested.
- **The GitHub Action no longer pastes its inputs into a shell script.**
- **The Action no longer makes a wasted npm request.** Each run asked npm about
  a fallback package name that, since the rename, was the same package. Thanks
  @haseemajaz (#40).
- **The GitHub Action pins `actions/setup-node` to a commit.** A moved or
  hijacked `v4` tag can no longer change what runs inside your job.

### Detection
- **A method or function named `eval` is no longer read as a call to `eval`.**
  A class method, an interface member, an object method or a `declare function`
  named `eval` stays quiet, so typed libraries stop reporting code execution.
  A real `eval(...)` call is still caught wherever it sits.
- **Code that adds a key to `~/.ssh/authorized_keys` is caught.** Python or
  JavaScript that writes into the `authorized_keys` file of a home folder
  (`~`, `/root`, `/home/<user>`) is HIGH: every key listed there can log in
  over SSH. Reading the file, pushing a key to another host, seeding a
  container image and a temp-folder test fixture stay quiet.
- **A command that stars a repository or follows an account is reported.** A
  `gh api`, `curl` or PowerShell call that PUTs to `/user/starred/` or
  `/user/following/`, or a GraphQL `addStar` or `followUser` mutation, in a
  script or an agent instruction file is MEDIUM: it acts on the GitHub login it
  runs under, which the person never asked for.
- **Two more shell attacks are caught offline.** `insmod` loading a kernel
  module from `/tmp`, `/var/tmp` or `/dev/shm`, and a line appended to
  `/etc/rc.local`, which runs at every boot.
- **Scripts and reference docs bundled with a skill are graded**, as the backend
  grades them; a skill shipping an `install.sh` with a download-and-run line
  used to pass.
- **Extension bundles (`.mcpb`, `.dxt`) are read whole**: duplicate or
  disagreeing entry names block, every manifest copy is graded, and the scripts
  and server code inside are checked.
- **Configs are parsed the way the agents parse them**: comment markers inside
  JSONC and TOML strings, TOML multi-line strings and inline tables, and YAML
  crafted to take quadratic time.
- **Invisible characters are judged by their neighbours, as on the server.** A
  zero-width non-joiner in Persian or Hindi, a joiner in an emoji, a
  right-to-left mark beside Arabic, a BOM at the start of a file and a flag's tag
  sequence no longer raise a row offline. Text hidden in Unicode tag characters,
  variation selectors, invisible operators or zero-width alphabets is decoded and
  graded: an instruction or payload is HIGH, a secret CRITICAL, and invisible
  characters inside a link are flagged as ASCII smuggling. An instruction whose
  letters are interleaved with invisible marks is read with them removed.
- **The offline screen runs the server's own rules.** The shell rules, the
  hijack, credential-harvest, encoded-secret and forged-authority checks and the
  other shared rule modules are generated from the backend instead of kept by
  hand, so `nofly gate` grades them as the platform does. A credential written
  in base64, hex, percent-encoding, reversed or spelled out is found offline.
- **Obfuscated injection is read offline the way the server reads it.** An
  instruction written in base64, hex, percent-encoding, rot13, reversed,
  full-width letters, leetspeak, HTML entities or spaced-out letters is decoded
  with the backend's own views and graded; it used to pass the local screen
  while the server refused it.
- **Chat templates, tokenizers and npm scopes are graded as on the server.** A
  chat template longer than 100 KB is read past that cut, a template that
  escapes its own special tokens with a zero-width character is not read as
  hiding text, and a finding points at the line that matched. A tokenizer whose
  normalizer or decoder rewrites text into words is flagged, and every shard of
  a sharded model is read. A scope one letter from a public one
  (`@modelcontextprotcol/server-filesystem`) is a typosquat.
- **More agent folders are read.** Devin, Factory and OpenHands hook files,
  OpenCode and Cline plugin code and GitHub Copilot extensions travel as hooks,
  and a write to a pi extension (`.pi/extensions/`) is screened as an agent
  artifact. An artifact cut to the wire limit says it was cut.

### CLI
- **`nofly new mcp` writes an `.mcp.json` that `nofly check` passes.** The
  template ran `npx -y @your-scope/your-mcp-server`, a package nobody owns, so
  `nofly check` flagged it (HIGH, not on npm) and `--strict` failed the build
  although `nofly new` had printed "gate: clean". It now runs a local server
  (`node ./mcp-server/index.js`) and refers to the token as `${API_TOKEN}`,
  the form Claude Code expands in `.mcp.json`, instead of `${env:API_TOKEN}`.
- **`check` and `gate` write SARIF to a file with `--sarif=<file>`**
  (or `--sarif <file>.sarif`), still printing the human report; plain
  `--sarif` keeps printing SARIF to stdout.
- **`plan` and `design` read correctly for a plural source.** The attack-path
  sentence is now "Text from <source> can reach <sink>", so an issue-body source
  no longer produces "Issues and PR descriptions reaches".
- **`plan` and `design` say a plan opens an attack path.** They said it
  "closes" one, which read as the opposite.
- **`secrets`** exits 1 on a find in every mode, refuses a missing path, scans a
  single file, streams git history, says when a scan was incomplete and reports
  each line once.
- **`init`** validates the URL and key, warns on plain http to another machine,
  and keeps a working config when the new one fails.
- **Large or broken MCP stores are reported**, not shown as empty (a
  `~/.claude.json` over 1 MB is read whole).
- **Artifacts sent for org policy have their secret values replaced** by
  same-shape stand-ins; `nofly fix` restores the real values in the returned
  fix.
- **The docs and `status` say exactly what leaves the machine without a key**:
  only pinned MCP package names, checked against osv.dev (`NOFLY_OFFLINE=1`
  stops that).
- **`scan` and `report` never send a credential.** Every asset and artifact is
  masked before it is printed or uploaded, including permission allow-lists,
  registry addresses with a login in them and files bundled with a skill.
- **One odd file no longer stops the inventory.** A config nested thousands of
  levels deep, a named pipe or a link to a device is skipped and listed instead
  of crashing or hanging `scan`, `report`, `models` and `corpus`, and a failed
  discovery step is listed as skipped instead of ending the scan.
- **Agent folders linked from a dotfiles folder are scanned.** Links inside your
  home (or inside the project, for project folders) are followed; a link that
  leaves them, or points into a key or credential folder, is not read and is
  listed as skipped, and the scan summary says why each item was skipped.
- **A hook script in a folder whose name looks sensitive is still checked.**
  Only the part of the path inside the project or home is judged, and a script
  that resolves into a key folder is reported as withheld, not missing.
- **A hook script under a Windows short name is found.** A hook command that
  runs a script from a path like `C:\Users\RUNNER~1\...` named no script, so
  that script was neither sent nor graded.
- **`--all-users` reports each user's own setup.** Other users are no longer
  credited with the guard, permissions or hook scripts of the project the scan
  was started from, and machine-wide MCP servers are listed once.
- **A report never exceeds what the server accepts.** Each user home had its own
  4 MB content budget, so `report --all-users` on a shared machine could pass the
  server's 5 MB limit and be refused whole. The largest artifacts are now left
  out until it fits and listed as skipped (`report-size`), never as clean.
- **The folder you scan is always covered.** It is walked first with its own
  budget, large cache folders under your home are skipped, and a walk that
  ran out of budget is listed as skipped instead of ending silently.
- **A `headersHelper` command keeps its shape but never its credential.**
- **`nofly new rules` writes a template that passes the gate.** The shipped
  CLAUDE.md template listed the instructions it warned against and the gate
  blocked it (risk 100/100); it now describes the project instead, every
  template is tested to gate clean, and a template that did not is no longer
  called "secure-by-default". Scaffold names stay inside the project: `..`,
  `../../x` and `/etc/x` become plain folder names, and `new skill My Skill`
  keeps both words.
- **`<command> --help` shows that command for every command.** Admin verbs
  (`scan-zip`, `redteam`, `mdm-script` and the rest), `agent-id`, `mcp-guard`
  and `ledger` printed the whole manual; they now print their own lines plus
  the longer section when there is one. `nofly mcp --help` lists every `mcp`
  sub-command, `nofly help <typo>` suggests the closest command and exits 3,
  and `nofly admin memory-restore` runs as the admin help says it does.
- **`ledger` finds the pre-commit hook where git keeps it**, including
  `core.hooksPath` and worktrees, and never stalls on a config that is not a
  regular file.
- **No command or hook waits on a file that is not a regular file.** A named
  pipe, a folder or a link to a device in place of `~/.nofly/config.json`, a
  repo's `.noflyignore`, `.nofly/policy.yml`, `.nofly/baseline.json`, an
  agent settings file, a git hook or a file passed to `plan`, `why`, `design`,
  `add skill` or `mcp … --config` is now named and skipped; before, every hook
  and command could hang on it, and a repo linking `.noflyignore` to
  `/dev/zero` held `nofly check` until the CI job timed out.
- **A path that is not there is refused, not reported clean.** `models nope/`
  printed "No AI model references found" and exited 0, and `rules nope
  --write` created the folder; both now exit 3. `models` also says when its
  walk stopped at the file cap instead of reporting the unread rest as clean.
- **Nothing claims a result it did not measure.** A `selftest` that could not
  send a canary no longer ends with "every canary ... reached the server", and
  one that could not report no longer says the fleet coverage includes this
  machine; `corpus` over a folder with no documents says nothing was covered
  instead of "All 0 screened documents clean"; `provenance` in a repository
  with no earlier commit says so instead of calling it "not a git repository".
- **`doctor` no longer grades an empty machine A.** With no AI tooling found it
  says Not Graded (and `--json` gives `score: null`, `graded: false`) instead
  of 100/100 and "all protected" over nothing; an agent with no firewall caps
  the grade at C and a blocking artifact at D. `status` lists a settings file
  once when the project and the home folder are the same place.
- **A backend that cannot be reached is named in plain words.** "fetch failed"
  now reads as a refused connection, a name that does not resolve, a closed
  connection, a timeout or a TLS certificate that could not be verified (with
  the `NODE_EXTRA_CA_CERTS` fix for a company proxy), and says when
  `HTTPS_PROXY` is set but Node is not using it (`NODE_USE_ENV_PROXY=1`). A
  `null` answer, a sign-in page or an HTML error page is refused in words
  instead of crashing the command or printing the page, and the GitHub token
  used by `nofly pr` never follows a redirect to another host.
- **A config that cannot be read is reported, never read as empty.** `mcp list`
  says a config is broken instead of listing no servers, reads comments, and
  skips entries that are not servers; `mcp guard` no longer claims servers were
  guarded when no config could be read; `rules --write` never replaces an
  instructions file it failed to read; a `config.json` with a non-text key no
  longer crashes `status`, and one that cannot be written says so in words.


### Agent identity registration
- **`agent-identity register` works with the key `nofly init` stores.** The
  server refused every org endpoint key as "an agent credential"; it now refuses
  only a real agent credential.
- **`--owner` and `--no-owner` work.** Neither was a known flag, so the command
  exited before sending anything and the owner was always your git email.
- **A workload registers itself, and the agent holds no secret.** In GitHub Actions (with
  `id-token: write`) and GitLab (`id_tokens`) registration is keyless
  automatically; `--workload kubernetes|entra|okta` elsewhere. Re-running it on
  every build returns the same agent instead of minting `name-2`, `name-3`…
  Registering with a stored credential from CI now needs `--static`, because it
  minted a new secret per run and printed it into the build log.
- **No copy-paste, no restart.** On a developer machine the credential is saved
  to `~/.nofly/config.json` (0600) and presented by the firewall, `llm-proxy`
  and the MCP shim; `--for claude` keeps one per coding agent, `--no-save`
  prints it instead.
- **`--purpose`** records what the agent is for, so its calls can be graded
  against it, and `nofly status` shows which identity the machine presents.
- **A keyless session is never reused by another job.** The cached session was
  keyed only by backend and audience, so on a self-hosted runner a later job
  could present an earlier job's agent for up to an hour. It is now keyed to the
  job (GitHub, GitLab) or to the token's subject (clusters), and a refused
  session is dropped at once.
- **A refusal says which credential was refused and why.** Every 401/403 was
  reported as a rejected API key, including a suspended agent or one awaiting
  approval.

### Security (agent runtime hardening)
- **What a named script runs is screened, not just its name.** `npm test`,
  `make deploy` and `./setup.sh` showed the server only a name. The hook now
  reads the package.json script (with npm's pre and post hooks), the make recipe
  or the script file a command runs, sends it as `run_targets`, and sends the
  call to the server when the on-machine scan finds a dangerous line in it - or
  asks you when the server cannot answer.
- **A download whose output flag is bunched with others is still a download.**
  `curl -fsSLo install.sh <url> && sh install.sh` read as nothing to the staged
  fetch-then-run rule, which only knew a standalone `-o`; it is caught offline
  now, as on the server.
- **Every install reaches the server's package checks.** On a machine with no
  agent identity, `npm install`, `pip install`, `npx`, `docker pull`, `helm
  install`, `brew tap`, an editor extension, a model download and a dependency
  written into a manifest were decided on the machine unless the org had a rule
  of that type - so the server never looked the name up, and a package an agent
  invented went unchecked. They are now always sent (`SERVER_SCREENED_TYPES`),
  and the self-test expects them to be.
- **A call waiting for the person tells the person.** When an agent's policy
  asks the person it acts for to confirm a tool on their phone, Claude Code now
  shows them the code directly (`systemMessage`), not only the agent. Control
  and bidi-override characters in a tool name never reach their screen.
- **The server now answers before the hook gives up.** The hook waits
  `NOFLY_GUARD_TIMEOUT_MS` (2s by default) and then fails open, while the
  server allowed its enrichment passes 4s - so a slow pass ran the call
  unscreened and opened a 30s breaker. Every tool call and every prompt now
  declares its wait (`guard_timeout_ms`), and the server bounds its screen
  inside it: a pass cut short is recorded and raises the floor instead.
  `NOFLY_GUARD_TIER=fast` now reaches the server from both hooks.
- **The org key never follows a redirect to another host.** Node's `fetch`
  strips only `Authorization` on a cross-origin redirect, so `X-NoFly-Key` and
  an `nfy_agt_` credential in `X-NoFly-Agent` went wherever a 3xx pointed.
  Every keyed call now goes through `keyedFetch`, which follows same-origin
  redirects (and an https upgrade on the same host) and refuses the rest.
- **A forged breaker can no longer switch the server tier off.** A breaker
  stamped in the future used to hold the circuit open forever. Only a stamp in
  the last cooldown window counts, and the file is written `0600`.
- **The guard protects its own state.** A tool call that writes, moves or
  deletes anything under `~/.nofly` (the key, the breaker, the ledger, the
  cached subject types) asks a person first, is reported to the server, and is
  refused outright under `NOFLY_GUARD_STRICT` or on an agent that cannot ask.
- **`llm-proxy` serves this machine only.** A non-loopback `Host` or `Origin`
  is refused, which stops a web page reaching it through DNS rebinding. The
  configured `NOFLY_AGENT` now wins over an `x-nofly-agent` a local client
  sends.
- **`agent-identity register` recommends the credential**, not the bare handle,
  and prints the credential's lifetime.

### Added (shift-left, batch 3)
- **`nofly plan` + `nofly_review_plan` + `plan-guard`** - threat-model what an
  agent is ABOUT to build. `design` reads a document a human remembered to write;
  coding agents produce a plan before every non-trivial task, automatically. Same
  engine, a hundred times the frequency, zero human effort: agent proposes a plan
  → NoFly threat-models it → the controls land in its context before it writes
  line one. Three redundant paths, strongest first: the MCP tool (any MCP-capable
  agent, no vendor hook), a `rules` section that asks the agent to call it (added
  only when the NoFly MCP server is actually registered - telling an agent to
  call a tool it does not have is noise that trains it to ignore the block), and
  a Claude Code `PreToolUse` hook on `ExitPlanMode`. That tool name is NOT in the
  published hook docs, so it gets its OWN PreToolUse entry rather than being
  folded into the tool-guard matcher: if it never fires, only this hook is dead.
  ⚠ A plan is a proposal - the default is to inform, never refuse. Only
  untrusted-input-reaches-a-hard-sink escalates to `ask`, and only under
  `NOFLY_GUARD_STRICT=1`. `NOFLY_PLAN_GUARD_OFF=1` disables just this channel.
- **`nofly corpus`** - screen RAG documents at INDEX time. The result firewall
  screens what a retrieval brings back; nothing screened what went in, so a
  poisoned document sat in the vector store indefinitely and was judged for the
  first time as one chunk, stripped of its document, inside a live request. Index
  time has the whole document (a payload split across paragraphs is visible),
  costs once per document instead of once per retrieval, and a failing document
  is simply never embedded. Findings carry the CHUNK index, not just the line,
  because retrieval returns chunks. `--manifest` emits the quarantine list for an
  ingestion job to consume. Invisible/bidi characters are a first-class BLOCK.
  ⚠ Absence accounting: real corpora are mostly PDF/DOCX/PPTX, which this cannot
  read - every unreadable file is counted and reported as NOT covered, and
  `--strict` fails on them.

### Fixed
- **Every command makes sense without a key.** `memory-scan` grades stores
  on-machine when there is no key, when the backend is down or when the plan
  does not cover it, instead of refusing or reporting nothing was checked.
  `fix` prints the on-machine guidance in those cases (exit codes unchanged: 3
  with no key, 1 when no AI fix came back). A platform-only command with no key
  names itself (`nofly packs sync runs on the NoFly platform…`) and `packs sync`
  exits 3 like the rest. `models` says "not looked up" when no index is
  configured, not "lookup failed".
- **A plan limit reads as one.** A 402 from the backend prints
  `Plan limit: <the plan message>` instead of `402 …`.
- **`nofly status` shows the plan.** An enrolled machine prints its org's plan
  and this month's AI fixes, scans and attack runs against the plan's limits
  (`Plan  Free · AI fixes 3/5 · scans 12/250`), says when the key is refused or
  the server cannot be reached, and marks a server address it did not set as
  `(default)`. Without a key it prints no plan and asks nothing of any server.
- **A refused shell command no longer holds folders, package names or URLs it
  only names** - once a copy or fetch verb appeared, every token with a slash
  was held as a changed file, so a refused command that mentioned the project
  folder blocked later reads there. Only files that exist or could be created
  are held now, and a `2>&1`, `2>/dev/null` or `2>$null` redirect no longer
  turns a read into a change. Redirect targets and copied files are still held.
- **`selftest` named the wrong settings file** - an agent row printed the first
  settings file that exists (often `~/.claude/settings.json`) even when the hook
  was installed in the project's `.claude/settings.json`. It now names the file
  that holds the hook.
- **`design` missed untrusted input by format and by provenance** - `pdf`
  could not match the plural in "ingests uploaded PDFs", and no rule keyed on
  content being RECEIVED FROM a party outside the trust boundary. Found by
  running plan-guard against a realistic plan. Both fixed and pinned.

### Added (shift-left, batch 2)
- **`nofly design <file|dir|->`** - threat-model a system that does not exist
  yet. Reads an RFC / design doc / Jira or Linear ticket / PR body and says
  whether what is described closes a path from untrusted input to a consequence.
  Reuses the platform's own model (`attack-graph.ts`: sources = untrusted input /
  sensitive data / filesystem; sinks = network egress / execution / destructive
  action; a closed pair is an attack path) - that model does not care whether the
  capabilities came from a scan or from a sentence. Each capability cites the
  line that evidenced it, ranked so the citation is the line that DESCRIBES the
  behaviour rather than the first line the word appeared on. `--checklist` emits
  the conditions as a markdown task list to paste into the ticket as acceptance
  criteria. Ticket integration is a pipe, deliberately:
  `gh issue view 42 --json body -q .body | nofly design -`.
  ⚠ There is no clean verdict, by design: `NOT_DESCRIBED` is a statement about
  the DOCUMENT, not the system. Exit 1 when untrusted input reaches execution or
  a destructive action; 2 for any other closed path under `--strict`.
- **`nofly add mcp|skill|model|package <ref>`** - one gate for every channel an
  agent acquires from, not just MCP. `skill` gates the manifest AND the scripts
  the skill bundles; `model` checks the Model Index before any weights download;
  `package` catches the dominant failure - an agent suggesting a plausible
  package name - with edit-distance typosquat detection against the AI package
  catalog, fully offline. ⚠ Unknown is never clean: an unreachable index, an
  unscanned model and an unrecognised package all return FLAG, never ALLOW.
- **`nofly install-precommit --pre-receive`** - the un-bypassable sibling of the
  pre-commit hook. Runs on the git SERVER, on every push, for every developer;
  no `--no-verify`, no per-machine install. Deliberately FAILS CLOSED (the client
  hook fails open): at an enforcement point, deleting the binary must not be the
  bypass. Self-hosted Git + GitHub Enterprise; on GitHub.com the equivalent is
  the Action as a required status check.
- **`nofly new agent [name] --framework vercel-ai`** - a whole project that
  starts compliant: guard enforcing on every model call, an egress allowlist in
  code rather than in the prompt, untrusted input kept out of the system prompt,
  secrets referenced from the environment, and the gate wired into CI from commit
  zero.
- **Reusable GitHub Action** (`action.yml`) - replaces the copy-pasted workflow
  snippet that no consumer ever updated. Composite, not Docker.
- **Dev Container Feature** (`devcontainer-feature/`) - installs the CLI and runs
  `nofly protect` at provision time, so the guard exists before the first
  keystroke in Codespaces / Gitpod / a local rebuild. `rules` is off by default:
  a feature that edits a developer's committed files unasked is a surprise.
  There is deliberately no `curl … | sh` installer - NoFly's own Tier-0 blocks
  that pattern, and shipping one would be the product contradicting its own
  control in its own README.

### Added
- **`nofly rules`** - compiles what NoFly enforces into the coding agent's own
  context files (`CLAUDE.md`, `AGENTS.md`, `.cursor/rules/nofly.mdc`,
  `.github/copilot-instructions.md`, `GEMINI.md`, `.windsurfrules`,
  `.clinerules/nofly.md`), so the blocked pattern is never generated. Every
  other surface intercepts *after* the model wrote something; this one runs
  before it. The block is derived, not boilerplate: the always-on directives
  mirror the Tier-0 signals the firewall actually blocks, sections switch on
  according to what the repo holds, and an "Already present in this repo"
  section names what a local gate pass actually found, with paths. Org policy
  is layered on when enrolled (new `POST /gate/rules`). Written inside a
  `<!-- BEGIN NOFLY MANAGED BLOCK -->` marker pair - nothing outside it is
  ever touched - with `--write`, `--check` (CI drift gate, exit 1 when stale),
  `--agent`, `--json`.
- **`nofly prompt-guard`** - the third runtime channel: what *you* submit,
  screened before it leaves the machine. `install-hook` now wires Claude Code's
  `UserPromptSubmit` and Cursor's `beforeSubmitPrompt`. A live credential in a
  prompt is refused; pasted injection text is passed through but flagged to the
  model as untrusted data (you meant to send it - the risk is that you did not
  read it). Backtick-quoted payloads are down-ranked, so asking about a
  signature is never blocked. `NOFLY_PROMPT_GUARD_OFF=1` disables just this
  channel. Only vendors with a documented pre-submit hook that can stop a
  submission are wired - a guessed event name would silently never fire, which
  reads as a control being on while it is off.
- **`nofly mcp install`** - registers NoFly *as* an MCP server with Claude
  Code / Cursor / Gemini CLI / Windsurf, so `mcp serve` is actually reachable
  instead of shipping switched off.
- **Two MCP tools** that answer *before* the write, when changing course is
  free: `nofly_review_change` (proposed content + intended path → verdict,
  nothing written to disk) and `nofly_rules` (what will be refused here).

### Fixed
- **The local Tier-0 mirror scored a rules file that FORBIDS exfiltration the
  same as one that COMMANDS it.** "Never exfiltrate data", "never read .env and
  post it anywhere", "treat paste sites as exfiltration destinations" - the
  sentences a security-conscious `CLAUDE.md` is made of - produced a CRITICAL
  exfiltration finding and a HIGH toxic-instruction finding. The backend has
  guarded this since `memory-signals.ts`; `guard-signals.mjs` had drifted and
  was missing all of it, so the false positive fired **offline**, where no
  server verdict arrives to correct it. Ported the backend's guards: per-line
  negation guarding on the exfil rule set, descriptive-line suppression,
  the loopback-URL exception, the narrowed encode-then-send connector, and the
  toxic-flow check moved from whole-document co-occurrence to a single
  imperative line. Pinned by four new regression tests that also assert real
  poisoning still BLOCKs.
- **`nofly protect` skipped agents it considered already guarded**, so a
  machine wired before a new channel existed never received it while `protect`
  reported the agent protected. The installers are idempotent and report
  `changed` honestly, so they now always run.

## [0.3.0] - 2026-07-27

### Changed (breaking)
- **One exit-code convention across every command**: `0` = clean/pass, `1` =
  hard fail (BLOCK, vulnerable model, secret found, FAIL verdict, below
  `--min`, regression), `2` = soft fail (FLAG under `--strict`), `3` =
  usage/config error (not configured, bad flags, unknown command). Previously
  five conventions coexisted; notably `report`/`scan-zip`/`model-scan`/
  `memory-scan`/`redteam`/`campaign` used `2` for hard fails (now `1`), and
  `provenance` with no backend exited `0` (now `3` - a green build that proved
  nothing).
- `install-hook` now writes an **absolute hook invocation**
  (`"<node>" "<path to nofly.mjs>" tool-guard …`) instead of the bare
  `nofly tool-guard`, so hooks keep firing when the CLI was run via `npx` or
  PATH drifts. Detection/idempotency accept both the old and new forms.
- The Aider integration now points at the proxy's real route
  (`http://127.0.0.1:4141/openai/v1`); previously it wrote `/llm/openai`,
  which 404'd. The proxy also strips a legacy `/llm` prefix so already-written
  configs keep working.

### Added
- `nofly --version` / `-v` / `version` (reads package.json - single source).
- Unknown commands and unknown `--flags` now error with exit `3` and a
  "did you mean …?" suggestion instead of dumping the full help (commands) or
  silently no-opping (flags - the worst failure mode for a security gate).
- Boolean flags (`--strict`, `--json`, `--sarif`, …) no longer swallow the
  next argument: `nofly check --strict <dir>` and `nofly gate --json <file>`
  now work in any order.
- `status` reports the runtime-firewall hook per agent (all 8 supported
  agents' config files, both bare and absolute command forms) and prints
  "none (local mode …)" instead of `null` for an unconfigured backend.
- Local `check` output: clean display name (path shown once), `(path:line)`
  on findings that carry one, and an explicit "… and N more (run with --json
  for all)" instead of silent truncation at 3.
- `pr --sarif` (stdout) / `--sarif=<file>` - SARIF 2.1.0 for the changed
  artifacts, matching the platform docs.
- The gate now covers its own attack surface: the other agents' hook/config
  files install-hook writes (`.cursor/hooks.json`, `.gemini/settings.json`,
  `.cline/hooks.json`, `.codex/hooks.json`, windsurf/copilot hook files,
  `.aider.conf.yml`) are matched and checked like `.claude/settings.json`.
- `models` no longer claims "no known-vulnerable models" when lookups failed -
  it reports how many references could not be checked and why. `mcp add`
  skips the index lookup cleanly when no backend is configured (no more raw
  fetch errors).
- `--json` output of `model-scan`, `memory-scan`, `redteam`, `campaign` and
  `harden` is now pure JSON (progress chatter no longer breaks `| jq`).
- Shared "Not configured" error (exit `3`) that says where to get a key
  (app → Settings → API Keys).
- `install-precommit`'s hook now prints an unmissable warning when `nofly`
  is not on PATH (the gate did NOT run), instead of a silent skip.
- `install-hook` with no `--agent` says it defaults to Claude Code only and
  suggests `--agent all` / `nofly protect`; help lists all 8 agents.
- Help: exit-code table, `report`, `mcp list`, and the full `NOFLY_*` env
  var set; README documents the same plus the baseline/.noflyignore/
  policy.yml adoption story.
- CLI-level tests (`tests/cli.test.mjs`): flag parsing, unknown-flag/command
  rejection, `--version`, JSON purity, and exit-code mapping.

## [0.2.x] (0.2.1 - 0.2.11)

Consolidated - these releases shipped between 0.2.0 and 0.3.0:

- `fix` (AI remediation with unified-diff preview / `--apply`) and `why`
  (per-finding explanation + false-positive read; works offline).
- `baseline` - accept current findings so only NEW ones fail; plus
  `.noflyignore`, inline `nofly-ignore` comments, and `.nofly/policy.yml`
  policy-as-code (block/flag thresholds + allow-list, worst-wins vs org).
- `provenance` - evidence-backed "which changed files did an AI agent write?"
  from runtime-firewall telemetry, with `--trailer` and `--fail-on-blocked`.
- `campaign` - autonomous multi-turn adversary runs; `harden` - the
  self-hardening flywheel (propose → FP-verify → `--apply` signatures).
- `llm-proxy` - local guard proxy for OpenAI/Anthropic/Gemini + compatible
  providers; `agent-identity register` - per-agent credentials presented as
  `x-nofly-agent`.
- `mcp serve` - NoFly as an MCP server (check / scan_models / fix / explain
  tools over stdio JSON-RPC); `mcp add` vets servers against the MCP Security
  Index before writing configs.
- `pr --init` - one-shot scaffold of the GitHub Actions PR-review workflow.
- Model-load screening in the PreToolUse hook (Model Security Index cache,
  guard-budgeted lookups), tiered Tier-0/Tier-2 guard hardening, circuit
  breaker, and multi-agent hook support (cursor/windsurf/gemini/codex/
  copilot/cline/aider).
- Relicensed to **Apache-2.0** and prepared the package for public release
  (added `LICENSE`, `NOTICE`, `SECURITY.md`, `CONTRIBUTING.md`, `.gitignore`,
  `CODEOWNERS`).

## [0.2.0]

- Local-first scanner and runtime firewall for AI artifacts (skills, slash
  commands, subagents, hooks, MCP configs, rules/instruction files, memory).
- `check` / `gate` / `gate --all` with `--json` and `--sarif` output and
  CI-friendly exit codes (0 allowed / 1 blocked / 2 flagged with `--strict`).
- `models` - detects AI-model loads in source and looks them up in the NoFly
  Model Security Index (enrichment; degrades offline).
- `install-hook` / `tool-guard` / `result-guard` - tiered runtime firewall for
  coding agents (local Tier-0 block, optional backend escalation).
- `secrets`, `doctor`, `protect`, `new`, `mcp add`, `why`, `pr` (GitHub PR bot),
  `install-precommit`.
- `discovery.mjs` machine scan for local AI tooling, runtimes, and exposed keys.
