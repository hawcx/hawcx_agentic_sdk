# Changelog

All notable changes to the Hawcx Agentic SDK are documented here. The
format is loosely based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versions track each language surface independently (Rust crate
versions in `Cargo.toml`, Node version in `node/package.json`, Python
version in `python/pyproject.toml`).

## [0.1.20 canonical-body] - unreleased (Python 0.1.20, Node 0.1.7, hawcx-crewai)

**Wire-behaviour change** for `hawcx_crewai.HawcxTool`.

- **FIX: `HawcxTool` sends the canonical JSON of its arguments as the request
  body.** On the `ext_authz` route, and wherever per-call PoP is required, the
  Assembler accepts a non-empty body only if it is exactly the RFC 8785 (JCS)
  form of `tool_arguments` (CS §39.7). `HawcxTool` sent the arguments in call
  order with `\u` escapes, so a call with unsorted keys or non-ASCII text was
  refused. A call with no arguments still sends no body. An argument JSON cannot
  carry (NaN, infinity, a lone surrogate) now raises `ValueError` before the
  call. `hawcx-crewai` now needs `hawcx-haap>=0.1.20`.
- **ADDED: `hawcx_haap.canonical_json(tool_arguments) -> bytes`** and Node
  **`canonicalJson(toolArguments): Buffer`**, with no new dependency.
- **FIX: the published examples pass `tool_arguments` and its canonical body.**
  The Python and Node quickstarts, docstrings and `minimal` examples, and the
  `chat_demo_agent` probe, passed a `body` alone, which the same check refuses.
  The Node MCP example passed a JSON-RPC body on `mcp_meta`; it now passes
  `toolArguments` only. The quickstarts also pass the required
  `acting_for_user` / `actingForUser`, without which the call is refused locally.
- **Not changed:** `Caller` on the `http_header` carriage and `A2ACaller` still
  send the whole JSON-RPC document as the body, which is not the canonical form
  of `tool_arguments`, so the same check refuses it. MCP calls on the default
  `mcp_meta` carriage send no body and are not affected.

## [0.1.20 audit-1218] - unreleased (Python 0.1.20, Node 0.1.7, agent-pod chart 0.3.0)

- **SECURITY (SBX-01): agent-pod chart renders a default-deny `NetworkPolicy`**
  (no ingress; egress = kube-dns plus one `ipBlock` rule per
  `networkPolicy.egress` `{cidr, port}` entry). The render FAILS on an empty
  list, `/0`, a non-CIDR or a port outside 1..65535, so `networkPolicy.egress`
  is now a required value. Pod-granular only (ADR-0137 D-137-16 item 6); a
  no-op on a CNI that does not enforce NetworkPolicy. No root/NET_ADMIN
  initContainer is added.
- **SECURITY (SDK-01, Node):** the peer-uid helper runs `python3 -I` (no CWD
  `socket.py` hijack); `validateAgentId` (one gate, used by `defaultEndpointFor`
  and `defaultAuthControlSocketFor`) rejects any `agentId` outside
  `^[a-zA-Z0-9._-]{1,64}$` or containing `..`.
- **SECURITY (SDK-01, Python):** `validate_trust_zone_origin` rejects
  `localhost`/`*.localhost` and numeric IPv4 forms (`2130706433`, `0177.0.0.1`,
  `0x7f.1`, `127.1`); `pipe_win.connect` opens with `SECURITY_SQOS_PRESENT |
  SECURITY_IDENTIFICATION`.

## [0.1.20] - unreleased (Python surface only)

- **FIX: a supervisor-spawned agent can connect to its Assembler again.** The
  peer-uid check added in 0.1.18 (HAAP-AUD-15) required the kernel-reported
  peer to be exactly `HAAP_SDK_EXPECTED_PEER_UID`, the credential principal.
  But `SO_PEERCRED` (Linux) and `LOCAL_PEERCRED` (macOS) report the process
  that called `listen(2)`, and the supervisor binds and listens on
  `agent-assembler-N.sock` as root before handing the descriptor to the
  Assembler (`bind_seat_listener`). So every connect was refused "IPC peer ...
  has uid 0, expected 60003" (2026-12-08 demo). The check now also accepts
  uid 0. Root is already trusted for the socket's parent directory, and only a
  root process can listen as uid 0, so any other non-root peer is still refused.

## [0.1.19] - unreleased (Python surface only)

**Wire-behaviour change.** ADR-0106 D-106-9 item 1, which reconciles ADR-0106
with ADR-0103 D-103-7.

- **FIX: an MCP call's sealed `tool` is the MCP wire name, not the caller's
  `tool_id`.** `Caller.invoke_kwargs` sent `"tool": tool.tool_id` beside
  `"mcp_tool_name": tool.name`. The Assembler seals `tool` into the token and
  sends `mcp_tool_name` as `params.name`, and the RSV forwards a `tools/call`
  only if the two are equal (D-103-7, `enforce` by default since authorizer
  #363, 2026-11-21). So every call whose `tool_id` differed from its `name`
  was refused `0x002B mismatch:tool`: the 2026-12-01 demo refused every
  `hx-agent` call this way. It now sends `"tool": tool.name`;
  `mcp_tool_name` is unchanged and equal to it.
- **FIX: an MCP write is no longer refused before the mint for its body.**
  `Caller.invoke_kwargs` sent the whole JSON-RPC `tools/call` document as
  `body` (`plaintext_request_body`) on every carriage. With side-effect PoP
  enforced (`HAAP_ASSEMBLER_SIDE_EFFECT_POP=enforce`, owner decision D4), the
  Assembler requires a present body to be exactly the JCS of `tool_arguments`
  (CS §39.7), which an envelope never is, so every MCP write was refused
  "plaintext_request_body does not match canonical tool_arguments" (2026-12-08
  demo, Slack send). On an MCP carriage (`mcp_meta`, `mcp_meta_v7_2_5`, the
  default) `body` is now omitted: the Assembler builds `params` from
  `mcp_tool_name` and `tool_arguments`, and the RSV gateway never reads an
  encrypted body there. The `http_header` carriage still sends the document.
- **Unchanged on purpose:** `McpTool(tool_id=…, name=…)` keeps its constructor.
  `tool_id` is now documented as what it is: the caller's own label (typically
  the console tool id), never sealed into the token of an MCP call.
  `Decision.tool` still reports `tool_id`.
- **Follows automatically:** the `hawcx init` config (`TOOLS: dict[str,
  McpTool]`) goes through `Caller`, so its calls now seal the tenant-filled
  `name`; the generated comment says so.
- **Not changed, and not MCP calls:** `A2ACaller` (HTTP-header transport,
  `a2a.<callee>.<action>` tool), `hawcx_crewai.HawcxTool`, the
  `hawcx wrap`-generated tool classes (`tool=self.TOOL_ID`, no body) and the
  `minimal`/`chat_demo_agent` examples send no MCP `tools/call` document, so
  D-103-7 does not apply to them. They still pass their own `tool` id.
- **Docs:** `ToolCallRequest.mcp_tool_name` (Python) and `mcpToolName` (Node,
  comment only, no Node version change) no longer describe `tool` as "the
  dotted TBAC id"; `examples/langchain_integration.py` explains the two
  vocabularies as they now are.
- **Tests:** `test_mcp_caller.py` pins `McpTool(tool_id="o365.groups.read",
  name="list-groups")` → `tool == mcp_tool_name == params.name ==
  "list-groups"` and `Decision.tool == "o365.groups.read"`;
  `test_prop_mcp_caller.py` (hypothesis) asserts
  `tool == mcp_tool_name == params.name` for arbitrary pairs, also through
  `ToolCallRequest.to_wire()`.

> **Rollout constraint — do not ship an agent built on this release to an
> organization until that organization is ready for it** (ADR-0106 D-106-9
> item 5, the fixed order CAS → console → agents). Every device in the
> organization must first run a CAS (Manager release) with `ciba_methods`
> support, and the console must have emitted `ciba_methods` and republished
> the bundle of every class with `require_ciba`. Older devices silently ignore
> `ciba_methods` and match a `ciba_tools` entry only against a console id or
> its decomposition, so a wire-named call there can **skip an approval hold
> with no error** (D-106-9 Context table: e.g. `o365.groups.members_write`,
> `slack.messages.send`, most `salesforce.records.*`). Before that, agents
> still sending console ids are refused by the RSV — visibly, not silently.

Also carries the Python changes merged after the `python-v0.1.18` tag and not
yet released: #143 (V-17 principal binding / wire-int hardening) and #145
(HAAP §51 A2A caller, `call_id` extension context, Agent Card builder).

## [0.1.18] - 2026-11-20 (Python surface) / [0.1.6] - 2026-11-20 (Node surface)

Security hardening and SDK parity closeout (`HAAP-AUD-15` / Wave-0):

- **FIX (Node SDK `0.1.6`):** Enforce kernel-attested peer-UID verification on
  connected Unix domain sockets (`SO_PEERCRED` on Linux, `LOCAL_PEERCRED` on
  macOS via the connected socket fd) and local Named Pipe server verification
  on Windows (rejecting remote UNC pipes and verifying server PID + owner SID
  against `HAAP_SDK_EXPECTED_PEER_SID` or the current user / LocalSystem /
  LocalService) before exchanging any handshake bytes. Previously `expectedUid`
  in `node/src/ipc.ts` was parsed and ignored because `verifyPeerAfterConnect`
  did not exist.
- **FIX (Node SDK `0.1.6`):** Undeprecate `TokenTransport.McpMeta` (`"mcp_meta"`),
  alias deprecated `TokenTransport.McpMetaV725` to `"mcp_meta"` so calls are
  accepted by shipped Rust `haap-assembler` builds (which reject
  `"mcp_meta_v7_2_5"`), add `mcpToolName` -> `mcp_tool_name` wire forwarding,
  and implement `HawcxAgent.enroll()` + `AuthenticatorClient` +
  `EnrollmentRejected` (matching Python `auth_ipc.py` with peer-credential
  enforcement on the Authenticator control socket).
- **FIX (Python SDK `0.1.18`):** Add Darwin `LOCAL_PEERCRED`
  (`SOL_LOCAL = 0`, `LOCAL_PEERCRED = 0x001`, `struct xucred`) kernel
  peer-UID verification in `hawcx_haap.ipc._verify_peer_after_connect`
  alongside Linux `SO_PEERCRED` and Windows `pipe_win` DACL checks, and apply
  post-connect peer verification to `AuthenticatorClient.connect` as well.
- **CLEANUP:** Remove stale `scripts/mint-helper` (pinned at `haap-core 0.8`)
  and add `merge_group:` trigger to `.github/workflows/ci.yml`.

## [0.1.17] - 2026-10-22 (Python surface only)

Also carries 0.1.15 and 0.1.16 below: neither was tagged, so neither was
published, and PyPI goes from 0.1.14 straight to 0.1.17.

- **ADD: the agent's TLS works behind a TLS-inspecting proxy (Zscaler,
  Netskope) with no customer step.** The broker relays opaque bytes, so the
  agent verifies its provider's certificate itself — and a corporate proxy
  re-signs that chain with a root MDM put in the OS trust store, which certifi
  does not hold and a Seatbelt-confined agent cannot consult (`truststore`
  fails there with `OSStatus -26276`). haap-supervisor 0.14.0 exports the OS
  store at spawn (posture-gated: `standard` only, off with
  `HAWCX_TRUST_OS_ROOTS=0`) and names the file in
  `HAAP_AGENT_OS_TRUST_ROOTS`. New in `hawcx_haap.egress`:
  `os_trust_roots_path()`, `add_os_trust_roots(ctx)`, `tls_context(cafile=None)`.
  `client()` / `async_client()` with the default `verify=True`, the stdlib
  client, and `requests_session()` load the staged roots IN ADDITION to their
  usual CA set; an explicit `verify=` (False, a path, an `SSLContext`) is never
  rewritten. Nothing changes when nothing is staged.
- **Tests:** `tests/test_egress_os_trust.py` — a loopback server presenting
  `api.anthropic.com` re-signed by a test "inspecting proxy" root, reached
  through the fake broker: every flavor succeeds with the staged roots and
  fails verification without them; the context is additive.

## [0.1.16] - never published; shipped in 0.1.17 (Python surface only)

- **FIX (Windows): the egress transport asks the broker to vend into THIS
  process, not the one the supervisor spawned.** Under a PyInstaller onefile
  build (e.g. `hx_ukg_poc`'s `ukg-agent.exe`), the process that inherits the
  placed control handle is the bootloader PARENT, while this SDK actually
  runs in the bootloader's Python CHILD -- so the old request
  (`REQ_CONNECT`, `0x01`) got a handle vended into the wrong process, and
  every confined Windows onefile agent's outbound call (its model call
  included) failed.
  The shim now sends `REQ_CONNECT_FOR` (`0x02`), naming this process's own
  PID (`os.getpid()`, 4 bytes big-endian, right after the opcode). The
  broker vends into the claimed PID only if it is the spawned process or a
  process carrying exactly the spawned process's AppContainer Package SID;
  otherwise it answers `REQUESTER_REFUSED` (`0x04`) and nothing is dialed or
  vended (hx_agent_client_auth_service#821,
  `egress_broker::resolve_vend_target`). That status raises the new,
  distinctly named `EgressBrokerRequesterRefused` -- never confused with a
  policy denial about the destination. There is no fallback to the retired
  `REQ_CONNECT`: an older broker that does not understand `0x02` closes the
  control channel instead of answering a distinguishable refusal, which is
  indistinguishable from any other transport failure, so retrying with
  `0x01` would not be safe. The Unix path, and every non-Windows behavior of
  `client()` / `async_client()`, are unchanged.

## [0.1.15] - never published; shipped in 0.1.17 (Python surface only)

- **FEATURE (Windows): the egress transport reaches the supervisor's placed
  broker channel.** On Windows `egress.client()` raised `EgressConfigError`
  ("egress broker requires AF_UNIX sockets (Unix only)"), so a confined agent
  had no way to make an outbound HTTPS call (its model call included), although
  the supervisor's Windows broker ships (hx_agent_client_auth_service #508
  gap 1, `egress_broker::serve_placed_channel`). The shim now adopts the control
  handle named by `$HAAP_EGRESS_BROKER_HANDLE`, asks it for each `host:port`
  (`[0x01][port BE][len][host]`), reads the fixed six-byte reply
  (`[status][socks5 rep][handle BE]`) and speaks raw bytes over the pipe the
  supervisor vends into the process, with TLS end to end through
  `ssl.MemoryBIO` and the caller's own `SSLContext`. `client()` (httpx2, httpx,
  stdlib) and `async_client()` work unchanged.
  Fails closed: an unset or malformed variable, a handle that is not a pipe,
  and a short, oversized or malformed reply all raise, and a failed exchange
  retires the control channel for the rest of the process rather than risk
  reading one request's reply as another's. `requests_session()` raises on
  Windows (urllib3 needs a real socket). A connection-cap refusal raises the
  new `EgressBrokerBusy`. The Unix path is unchanged.

## [0.1.14] - 2026-09-23 (Python surface only)

Also carries the two 0.1.13 fixes below: 0.1.13 was never tagged, so never
published, and PyPI went from 0.1.12 straight to 0.1.14.

- **FIX (#129): a tool call held for step-up (CIBA) approval is no longer cut
  off at 30 s.** One deadline, `HAAP_SDK_IPC_TIMEOUT_SECS` (30 s), governed both
  the Assembler connect/handshake and the wait for a tool call's reply. During a
  hold the Assembler sends nothing for up to 120 s, so on macOS and Linux every
  held call raised `TimeoutError('timed out')` at 30 s while the approval was
  still open. The reply now has its own deadline,
  `HAAP_SDK_TOOL_CALL_TIMEOUT_SECS` (default 180 s: the 120 s hold plus the
  Assembler's 30 s RS request), also settable as
  `AssemblerClient.connect(tool_call_timeout_secs=...)`. The 30 s connect and
  handshake deadline is unchanged.
- **FIX (Windows): the named pipe enforces its timeout.**
  `WindowsPipeSocket.settimeout` stored the value and ignored it, so a Windows
  agent waited forever on a stalled handshake or a held call. Reads and writes
  are now overlapped and cancelled at the deadline, raising `TimeoutError` as a
  socket does. `pipe_win.connect` applies its `timeout_secs` to the handshake,
  as the Unix socket does. The Authenticator control pipe (`HawcxAgent.enroll`)
  gets its 30 s deadline on Windows too, the same as on Unix.
- **FIX: a timed-out tool call cannot answer the next one.** The socket stayed
  open after a timeout, so if the Assembler answered late, the next `invoke()` on
  the same client read that reply as its own answer, and its own request never
  reached the Assembler. Reproduced on 418c74e. A timeout now closes the socket,
  and the next `invoke()` re-dials.

## [0.1.13] - never published; shipped in 0.1.14 (Python surface only)

- **FIX (Windows): the named-pipe dial requests only what a dialer is granted.**
  `pipe_win.connect` opened with `GENERIC_READ | GENERIC_WRITE`. On a pipe
  `GENERIC_WRITE` carries `FILE_CREATE_PIPE_INSTANCE`, the right to add a server
  instance of the name, which the supervisor withholds from principals that only
  dial, so that open is refused against a dial-only grant. It now requests
  `PIPE_DIAL_ACCESS` (`FILE_GENERIC_READ | FILE_WRITE_DATA`), the mask
  `hx_agent_client_auth_service` grants and requests (`peer_identity::PIPE_DIAL_ACCESS`).
  A pipe granting `GENERIC_READ | GENERIC_WRITE` or more admits it too, so every
  deployment that works today is unchanged. This is what lets the supervisor stop
  granting the agent's LLM container create-instance on its Assembler pipe; the
  Node SDK (`net.createConnection`, libuv) cannot request a narrower mask, so that
  narrowing waits on it.
- **FIX (Windows): a failed pipe open raises at `connect`, not at the first write.**
  `INVALID_HANDLE_VALUE` was `-1`, but `CreateFileW` returns it through
  `restype = HANDLE` as the unsigned all-ones value, so the comparison never
  matched. A missing or refused pipe came back as a socket and failed later as
  `WriteFile failed (error 6)`, naming the wrong operation and cause, and the
  `ERROR_PIPE_BUSY` wait never ran.

## [0.1.12] - 2026-09-22 (Python surface only)

- **FIX: the egress transport works in the bundles the SDK itself builds.**
  `hawcx_haap.source_bundle` vendors the nine SDK runtime files and nothing
  else ("offline builds never run pip"), `egress.py` among them — so every
  agent packaged that way shipped an egress transport whose only two backends,
  `httpx2` and `httpx`, could never be present. `client()` raised
  `EgressConfigError` at the agent's first brokered request, which is how this
  surfaced in Hawcx Manager 0.6.2 live mode: *"the egress transport requires
  httpx2 or httpx"*, in a frozen bundle with no way to pip-install into it.
  `client()` now falls back to a **stdlib** flavor (`http.client` + `ssl`) with
  the same broker, CONNECT, end-to-end TLS and `Egress*` error set.
  Strictly additive: precedence is `httpx2` > `httpx` > `stdlib`, so any
  deployment that works today is unchanged. `egress.flavor()` reports
  `"stdlib"`; `async_client()` has no stdlib counterpart and says so.
  Asking for a lineage **by name** that is absent still raises, because a
  caller who named `httpx2` needs `httpx2` (the Anthropic SDK accepts nothing
  else) and quietly substituting would be worse than failing.

## [0.1.9] - unreleased (Python surface only)

- **SECURITY (#119): a downstream fault no longer classifies as an allow.**
  `_classify` returned `Decision(allowed=True)` for any response whose body
  parsed but was not a HAAP reject code or a 401/403 — so a downstream JSON-RPC
  error (`-32602`, `-32601`, `-32603`, …) or the RSV `/proxy` `{"error": ...}`
  failure envelope was reported as a successful tool call, and its error body was
  handed to the model as the resource's answer. Such a fault now **fails closed**
  (`allowed=False`) with `reason_code=None` — denied, but distinct from a HAAP
  policy denial, which keeps its reason code. A well-formed success (no `error`)
  is still the only allow; the HAAP-reject-range and unparseable-body verdicts
  are unchanged. Ordering: this must land before hx_agent_authorizer#271, which
  repairs the gateway passthrough that currently masks this by mangling the
  downstream error into an unparseable body.
- Add a bounded source-only CAA ZIP-to-zipapp builder. It never executes uploaded
  source/build hooks or resolves dependencies, vendors the trusted SDK runtime
  offline, and returns deterministic executable identity plus SDK provenance.
- Keep remote source packaging separate from the existing trusted-local bundle
  command. Reject unsafe archives, unsupported native/bytecode dependencies and
  output overwrite. Repository signing/finalization remains CAA's responsibility.

## Unreleased — runtime distribution

- Align npm, PyPI and image/tarball channels on the already published
  `hawcx-manager` 0.11.8. Package its orchestrator role under a second filename;
  no independently versioned `haap-unseal-orch` install remains.
- Check native role dispatch before packaging, including restored cache entries.
  Compare actual npm tarball and Python wheel runtime bytes before publication.
- This baseline is not the pending UKG custody candidate. See
  [runtime channel matrix](docs/RUNTIME-CHANNELS.md) for remaining acceptance.

## [0.1.6] - unreleased (Python surface only)

`python/pyproject.toml` is bumped to `0.1.6`; nothing is published until a
`python-v0.1.6` tag is pushed.

- **BREAKING (#84, Ask 2): `acting_for_user` is now a required keyword-only
  argument** on `HawcxAgent.invoke`. The silent `= None` default is removed —
  omitting it raises `TypeError`. Pass an explicit `None` for an unprincipled
  call; that reproduces the pre-field wire bytes (no `acting_for_user` key), so
  wire compatibility is preserved. The silent default was the wrong-human
  default when one agent instance is shared across employees; the generator's
  constructor binding (the root defect) moves to per-call via `invoke_for`,
  paired with P0-45.

- **New subcommand `hawcx init`** (#88) — scaffolds both halves of a customer
  agent from one `hawcx/agent-template/v1`: the `@generated`
  `hawcx_tools.py` that `hawcx wrap` already emitted, plus a
  **customer-owned `config.py`** carrying the deployment values the Lane A
  core consumes (`McpTool` per tool, `PROVIDER`, `PRINCIPAL_ALLOWLIST`). With
  the Lane A core in the SDK since 0.1.5, that config was the last thing every
  customer still hand-wrote, and hand-writing it is how a fleet ends up with N
  subtly different shapes of the same file.

  **Why `init` and not `wrap --config`.** The issue left the choice open. The
  two outputs have opposite ownership — the tool module is regenerated freely,
  the config is hand-edited and must never be clobbered — and one `--force`
  cannot serve both. Here `--force` regenerates `hawcx_tools.py` only; the
  config is written when absent and **kept** otherwise, with no flag to
  overwrite it. A single flag governing both would eventually eat a config
  while someone was doing the routine thing to the module.

  **Placeholders that cannot look configured.** Every deployment-specific value
  is emitted as `FILL_ME` and the file ends in a `require_filled()` call, so an
  untouched config raises at **import** and names every unfilled path at once
  (`TOOLS['o365.mail.read'].url`, …) rather than one per traceback. A commented
  `# TODO: your RS URL` would have survived review and reached the Assembler as
  a real target. `FILL_ME` and `require_filled` are new exports on
  `hawcx_haap`, so the check is tested library code rather than a copy inlined
  into every customer's config.

  **`PRINCIPAL_ALLOWLIST` is emitted with no default**, and pinned that way by
  a test. It is the fail-closed gate on `acting_for_user`; `[]` is a real
  answer ("forbid runtime principal switching entirely") and must be a human's
  choice, not the scaffolder's. Not scaffolded on purpose: HTTP method (MCP
  `tools/call` is POST and `Caller.invoke_kwargs` sets it) and per-tool
  provider (a `Caller` carries one provider; two providers means two
  `Caller`s). The generated config imports only `hawcx_haap`, so an agent
  carrying it still bundles with `hawcx bundle`.

- **`hawcx bundle` is now reproducible on Windows** (#92). `pip install
  --target` materialises a console-script launcher per entry point under
  `bin/`. On Windows that launcher is a stub `.exe` with a zip appended, and
  the appended member is stamped with **wall-clock time** — two builds
  seconds apart produced different bytes, so the digest moved for unchanged
  input. `_normalize_mtimes` fixes filesystem mtimes and cannot reach inside
  the bytes of a generated file.

  The launchers are now dropped from the staged tree instead. Nothing is
  lost: a zipapp's exec target is the archive itself and its entry point is
  the staged `__main__.py`, so a launcher inside the archive could never
  have been executed. An agent that ships its own `bin/` keeps it — the tree
  is snapshotted before pip runs and only pip's additions are removed.

  **The bug report understated the problem, and deleting the launcher alone
  would not have fixed it.** The installing distribution's `RECORD` carries
  `sha256=` of the launcher pip generated, so the drift lived in a second
  file too. Measured here on Windows: two builds differed in **58 bytes**
  across `bin/hawcx.exe` *and*
  `hawcx_haap-0.1.5.dist-info/RECORD` — not the two bytes originally
  reported. The matching `RECORD` rows are now dropped with the launcher.

  Verified by rebuilding the same input twice on Windows: identical digest,
  zero differing bytes, and the artifact 108,627 bytes smaller.

- **Digests move with this release.** Dropping the launchers changes the
  archive on every platform, not only Windows — the POSIX text launcher goes
  too. Any bundle digest measured with 0.1.5 must be re-measured, and any
  class manifest naming one re-signed. No digest is pinned in this
  repository; `agent-bundle.yml` recomputes.
## [0.1.5] - unreleased (Python surface only)

`python/pyproject.toml` is bumped to `0.1.5`; nothing is published until a
`python-v0.1.5` tag is pushed. The bundled `hawcx-manager` version is
unchanged at `0.8.8`.

- **New module `hawcx_haap.mcp_caller`** — the Lane A integration core, lifted
  out of a customer agent (`hx_ukg_poc` PR #73) where it had no business being
  per-customer. `Caller`, `McpTool`, `Decision`, `get_agent`, `close_agent`,
  `env_principal_allowlist`, all exported from `hawcx_haap`. It builds the MCP
  JSON-RPC `tools/call` document, routes every call through `agent.invoke()`,
  and classifies the answer as an allow or a deny. Pure-Python, no new
  dependency — a consumer built on it still bundles with `hawcx bundle`.
- **Fixed on the way in: an SSE-framed denial was classified as an ALLOW.**
  Streamable HTTP may answer with an event stream, and the extracted code
  detected one by testing whether the body starts with `data:`. A real frame
  opens with `event: message`, so the check said "not a stream", no JSON-RPC
  error was found, and an HTTP 200 carrying a §45.7.5 rejection came back as a
  successful call. `_json_documents()` now tries the whole body as JSON and
  then scans every `data:` line unconditionally; `test_mcp_caller.py` pins the
  `event: message` case specifically. Written once here so no customer agent
  has to rediscover it.
- **Unclassifiable responses now deny.** A body that yields no JSON-RPC
  document — empty, truncated, HTML error page, non-UTF-8, a top-level array —
  is a `Decision(allowed=False)` rather than an allow. A denial nobody could
  parse must not read as a success. A JSON-RPC error outside the HAAP
  `-32005…-32000` range is still an allow: it is a downstream fault, and
  calling it a policy denial would manufacture a decision nobody made.

## [0.1.5] - unreleased (Node surface only)

`node/package.json` is bumped to `0.1.5`; nothing is published until a
`node-v0.1.5` tag is pushed. (Ravi's Ask-2 answer named `0.1.4`, but the
CHANGELOG dates `0.1.4` as released 2026-06-11, so the breaking change takes a
new version — revert to `0.1.4` if that tag never actually shipped.)

- **BREAKING (#84, Ask 2): `actingForUser` is now a required key** on
  `HawcxAgent.invoke`. The `?` optional is dropped (`actingForUser: string |
  null`) and a missing key throws (`actingForUser is required`). Pass `null` for
  an explicit unprincipled call — that omits the wire field (pre-field bytes),
  so wire compatibility is preserved. Removes the wrong-human default when one
  instance is shared across employees.

## [0.1.4] - 2026-06-11

Bundles **`hawcx-manager` 0.8.8**, a renewal-cadence hardening release on top of
the daemon-first model from 0.1.3 — no surprises across long-running sessions.

- **ASS-23:** root-fixed the autonomous session-renewal cadence. The periodic
  `RenewalTrigger` was anchored to the full session interval, so `since_last`
  landed just under the period on alternate ticks and the loop renewed at half
  the intended rate — long sessions could let a session lapse mid-tool-call.
  The periodic trigger now fires at `4/5` of the interval, so renewal always
  beats the session TTL with margin.
- **ASS-29:** the TQS-JIT child's upstream connect budget is now configurable
  (`HAAP_TQS_UPSTREAM_TIMEOUT_SECS`, falling back to
  `HAAP_ASSEMBLER_UPSTREAM_TIMEOUT_SECS`, default 600s) instead of a hardcoded
  30s — it waits through the JIT precompute warm-up instead of dying before the
  token pool fills.

`HAWCX_MANAGER_VERSION` bumped `0.8.7 → 0.8.8` in lockstep across all three release
workflows.

## [0.1.3] - 2026-06-10

Bundles **`hawcx-manager` 0.8.7**, which makes the **daemon-first** model work:
bring the agent-host up first (`hawcx-manager daemon start` / `haap-supervisor
run`), then `hawcx-manager enroll standard-agent` once — the rest wires itself.

- **ASS-28:** `enroll` now delivers the minted org_token straight to the running
  daemon's control socket (`MSG_REGISTER_REQ`), so the daemon registers itself and
  background renewal takes over — no external delivery script, no manual restart.
- **ASS-29:** the Assembler's upstream (TQS) connect budget is configurable
  (`HAAP_ASSEMBLER_UPSTREAM_TIMEOUT_SECS`, default 600s) instead of a hardcoded
  30s, so it waits through the human-paced device-flow enrollment instead of dying
  before the agent registers.
- **ASS-29:** `HAAP_MANAGER_TOKEN_STORE=file|keyring|auto` override — unattended /
  daemon-first enroll can force the encrypted-file token store, skipping the macOS
  keychain prompt and its duplicate-item collision on repeat enrollments.

- **ASS-29 (0.8.7):** `cfg`-gate the control-socket delivery to Unix + add a Windows
  stub — 0.8.6 used `tokio::net::UnixStream` unconditionally and failed the Windows
  build, so 0.8.6 never shipped through the SDK; 0.8.7 builds on every platform.

`HAWCX_MANAGER_VERSION` bumped `0.8.5 → 0.8.7` in lockstep across all three release
workflows.

## [0.1.1] - 2026-06-09

Bundles **`hawcx-manager` 0.8.5**, which adds the **`daemon`** subcommand
(`install | uninstall | start | stop | status | logs`) — run the agent-host as a
background OS service (launchd/systemd) instead of by hand (ASS-19) — and fixes
a **Windows-only build break** in `haap-assembler-bin` (the `#[cfg(windows)]`
`handle_agent_message` call site was missing the `rs_proxy_url` /
`rs_proxy_auth_token` args added in ASS-15, so the Windows wheels failed to
compile). `HAWCX_MANAGER_VERSION` bumped `0.8.2 → 0.8.5` in lockstep across all
three release workflows. Final (non-prerelease) version, so `pip install
hawcx-haap` / `npm install @hawcx/hawcx-haap` resolve to it without `--pre` or a
version pin.

## [v0.1.0-alpha.10] - 2026-05-22

Re-tag of the alpha.9 content on top of #18's smoke-test fix.

The `v0.1.0-alpha.9` tag was pushed early (at commit `9c3f557`, the
merge of #17) **before** #18 was merged. The resulting release run
succeeded and published 5 tarballs, but those artifacts pre-date the
smoke-test self-skip fix from #18, so the alpha.9 run still showed
the bundle smoke test as red (with the old "denied" error). Rather
than retarget the immutable alpha.9 tag and create an artifact/tag
mismatch, this release supersedes alpha.9 cleanly.

Contents are identical to what alpha.9 intended to ship: PRs #17 +
#18. No protocol, SDK API, or runtime behavior changes vs. alpha.8.

### Build / Release / CI

- **Language-binding test portability** (#17): the `release-node` and
  `release-python` workflows now go green on Windows and Linux.
  - Python (`python/tests/conftest.py`): the `short_sock_path`
    fixture now skips on Windows, matching the existing
    `mock_assembler` precedent. Closes the
    `AttributeError: module 'socket' has no attribute 'AF_UNIX'`
    failures on Windows py3.10–3.13.
  - Node (`node/tests/ipc.test.ts`, `node/tests/agent.test.ts`):
    the UDS-using `describe` blocks are wrapped with
    `describe.skipIf(process.platform === "win32")`, closing the
    Windows `EACCES` failures. The two `AssemblerClient handshake
    validation` tests now create their own per-user temp dirs via
    `fs.mkdtempSync(..., { mode: 0o700 })` instead of dropping
    sockets into `/tmp`, closing the Linux regression introduced by
    the H-3 / M-3 parent-dir hardening in alpha.7.
- **Bundle smoke test signal** (#18): the `bundle_smoke_test` job
  no longer goes red on every release tag. `docker/bundle/smoke-test.sh`
  pre-checks `docker manifest inspect ghcr.io/hawcx/hx-caa:${HAAP_VERSION}`
  before `docker compose pull`. If the matching CAA tag isn't
  published yet, the script exits 0 with a clear explanation. The
  workflow drops `continue-on-error: true`, so any OTHER smoke
  failure (compose syntax, entrypoint break, env validation crash,
  port collision) now correctly blocks the release.

Behavioral matrix for the smoke job after alpha.10:

| Condition | Smoke job |
|---|---|
| SDK tagged; matching `hx-caa` tag not yet published | ✓ (skip message in logs) |
| SDK + `hx-caa` tagged at same version | runs end-to-end; ✓ on success, ✗ on real failure |
| Real structural break at any time | ✗ (blocks the release) |

The next time `hx_agent_client_admin_service` publishes a matching
`hx-caa:v0.1.0-alpha.X` tag and an SDK tag is pushed at the same
version, the smoke job will exercise the bundle end-to-end.

## [v0.1.0-alpha.8] - 2026-05-21

Release-pipeline fixes only. No protocol, SDK API, or runtime
behavior changes vs. alpha.7.

### Build / Release

- **Linux runners** (#15): install `libdbus-1-dev` + `pkg-config`
  before `cargo build`. Closes the alpha.7 build failure where the
  `keyring` crate (used by `haap-keystore`'s `KeyringUakStore` per
  CS v7.2.5 §35.8 — UAK in OS credential storage) transitively
  pulled `libdbus-sys` without the apt package being present.
- **Windows targets** (#16): restored `x86_64-pc-windows-msvc` and
  `aarch64-pc-windows-msvc` to the release matrix. The agent-side
  runtime (supervisor + the 5 protected children: authenticator,
  tqs-precompute, tqs-jit, assembler, eib) now ships Windows
  binaries alongside Linux and macOS. Per-platform IPC trust model:
  - Linux / macOS: UDS + `SO_PEERCRED` / `LOCAL_PEERCRED`
    (CS v7.2.5 §39.12.1).
  - Windows: Named Pipes with DACL restricting to current user SID
    + SYSTEM, `FILE_FLAG_FIRST_PIPE_INSTANCE`,
    `reject_remote_clients(true)` — implementation in
    `haap_ipc::win_dacl` (CS v7.2.5 §39.12.2).
- **`haap-rsv` stays Unix-only** (#16): the MCP server-side
  verifier sidecar continues to ship Linux + macOS only. It uses
  UDS + peer-credential checks for the local-sidecar trust model
  collocated with the MCP server. Windows agents do not need it;
  server operators deploy it as a Linux container.
- **`haap-sdk-ipc` portability** (#16): UDS listener / peer-cred
  modules gated behind `#[cfg(unix)]`. The crate is SDK-internal
  (CLI ↔ helpers, not on the protocol surface per
  `docs/ARCHITECTURE.md` §IPC); on Windows it builds as a stub
  exposing `error` / `framing` / `paths` only. Named-pipe parity
  via `haap_ipc::win_dacl` is a follow-up.

### Per-platform binary set

| Target | Agent-side runtime (supervisor + 5) | `haap-sdk` CLI | `haap-rsv` (MCP sidecar) |
|---|:-:|:-:|:-:|
| x86_64-unknown-linux-gnu | ✓ | ✓ | ✓ |
| aarch64-unknown-linux-gnu | ✓ | ✓ | ✓ |
| aarch64-apple-darwin | ✓ | ✓ | ✓ |
| x86_64-pc-windows-msvc | ✓ | ✓ | ✗ |
| aarch64-pc-windows-msvc | ✓ | ✓ | ✗ |

## [v0.1.0-alpha.7] - 2026-05-21

### Security

- **C-1**: `haap-rsv` HTTP API now requires authentication on every
  endpoint except `GET /healthz`. Default transport is a Unix Domain
  Socket at `$XDG_RUNTIME_DIR/hawcx/rsv.sock` with `SO_PEERCRED` peer
  validation. TCP transport requires `--transport tcp` plus
  `HAAP_RSV_AUTH_TOKEN` (>= 32 bytes); the binary refuses to start
  with a missing or too-short token. See `docs/RSV_HTTP_API.md` for
  the rewritten threat model.
- **C-2**: `Rsv::new(config)` is replaced by `Rsv::new(config, authorizer)`
  — the authorizer is now a required parameter. `Rsv::new_alpha_permissive`
  is the explicitly-named opt-in for dev/test. `Rsv::new_from_env`
  defaults to `strict` (was: `permissive`) when `HAWCX_RSV_AUTHORIZER`
  is unset. **Breaking change** for external embedders.
- **H-1**: `HAAP_AUDIENCE_HASH` is now enforced. `Rsv::verify_and_decrypt*`
  constant-time compares the token's wire `aud_hash` against
  `RsvConfig::audience_hash` before any substrate fetch. New
  `VerifyError::AudienceMismatch` variant.
- **H-2**: `/verify` 401 bodies collapsed to a generic
  `{"error":"unauthorized"}` to close the cascade-step oracle. Full
  rejection reasons logged server-side at `debug` level. Verbose mode
  available via `HAAP_RSV_VERBOSE_ERRORS=1` (forced off under
  `HAAP_PRODUCTION_MODE=true`).
- **H-3 (BREAKING)**: `HawcxAgent.connect()` and `connect_by_agent_id()`
  now require a `principalAllowlist` (Node) / `principal_allowlist`
  (Python) parameter. The SDK validates every `actingForUser` /
  `acting_for_user` against the construction-time allowlist before
  any IPC bytes are written; out-of-list principals throw. Pass `[]`
  to forbid runtime principal switching entirely. See README "Threat
  model — runtime principal" for the full guidance.
- **H-4**: IPC client now verifies peer UID and refuses unsafe socket
  paths. `HAAP_SDK_EXPECTED_PEER_UID` pins the expected peer; the
  default is the file owner of the socket path. The Node and Python
  clients `stat` the socket parent dir and refuse to use it if
  owner-UID or mode-bits are unsafe. `/tmp/hawcx/` fallback now
  requires `HAAP_SDK_ALLOW_TMP_IPC=1` to opt in.

### Migration — H-3 breaking change

Before:

```ts
const agent = await HawcxAgent.connect(endpoint);
await agent.invoke({ actingForUser: someUser, ... });
```

After:

```ts
const agent = await HawcxAgent.connect(endpoint, {
  principalAllowlist: ["alice", "bob"], // closed set from operator config
});
await agent.invoke({ actingForUser: "alice", ... });
```

Python:

```python
with HawcxAgent.connect(endpoint, principal_allowlist=["alice", "bob"]) as agent:
    agent.invoke(target_rs_url=..., acting_for_user="alice")
```

If your deployment does not use runtime principal switching, pass
`principalAllowlist: []` / `principal_allowlist=[]` — any
`actingForUser` then raises.
