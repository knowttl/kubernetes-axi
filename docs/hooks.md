# Optional session guidance

Read Kubernetes resources using isolated credentials and pinned kubectl v1.32.2.
Use --profile <name> to select an AXI identity.
Use native -- <kubectl arguments> for native output; native --profile is upstream profiling and is blocked because it writes files.
Reads are bounded; inspect complete, truncated and continue before treating output as complete.
Native passthrough writes, such as native -- patch, native -- delete and native -- create --raw=<path> -f <file>, are sent directly without preview or confirmation.
Guarded writes use prepare -- <mutation>, preview <request-key>, and confirm <request-key> --digest <preview-digest>.
With no setting both kinds of write are allowed and the API server's RBAC decides.
KUBERNETES_AXI_READ_ONLY=true or 1 refuses every write.
A hosted run, marked by KUBERNETES_AXI_HOSTED=1, keeps the earlier defaults, so writes there need KUBERNETES_AXI_READ_ONLY=false.
Native configuration edits require one explicit source file; follow https://github.com/knowttl/kubernetes-axi#native-identity for the local-write policy.
Preparation reads exact targets; local preview makes no API calls.
Confirmation is one-shot and refuses stale or changed targets.
KUBERNETES_AXI_COLLECTION_DELETE=false refuses guarded bulk deletion and native deletes that do not name exactly one object.
Use server-dry-run -- <mutation> for explicit API validation without persistence.
Exec and attach require preparation and confirmation.
In 0.1.x, interactive exec/attach/debug and standalone watch, follow and port-forward are refused before effects.
Interactive exec and attach are not planned.
Supply credentials through config/profiles or secure references.
Follow streaming support at https://github.com/knowttl/kubernetes-axi/issues/34.
Native Windows support remains pending.
Token issuance requires a duration of at most one hour and --credential-fd <inherited-private-pipe> before confirm, and KUBERNETES_AXI_ACQUIRE_CREDENTIAL=false refuses it.
Issued tokens are delivered once and never retained.
Hosted workspace transfer, byte sessions, followed logs, watches and multi-port forwarding use caller-owned authenticated Artium sessions.
In 0.1.x, run editors, plugins and external render/diff helpers outside the CLI, then prepare the resulting manifest or patch and confirm its preview.
Their execution inside the CLI is refused before effects.
Generic proxy listeners and credential overrides remain refused.
Impersonation with --as, --as-group and --as-uid outside preparation, server dry run and confirmation, --subresource=status, scale or resize on reads, and canonical raw GET routes other than watch, follow, proxy, port-forward, exec, attach and token routes go to the API server, whose RBAC decides.
Secret data stays hidden by default, so native Secret reads and raw Secret routes, writes included, are refused before any request.
Set showSecrets: true on the profile or KUBERNETES_AXI_SHOW_SECRETS=1 to read them, and RBAC then decides.
The selected credential always stays hidden.
Native completion, options, plugin list and version --client=true work without credentials.
In 0.1.x, run diff and its external helpers outside the CLI.
Submit resulting changes through prepare, preview and confirm.
Run kubernetes-axi --help for available commands and kubernetes-axi native -- <command> --help for generated upstream flags.

Install a session hook only with explicit user opt-in.
Claude Code and Codex SessionStart hooks can run `kubernetes-axi` for the bounded home view.
OpenCode can inject the same home view through a user-managed plugin.
Use a PATH-verified binary or the absolute installed executable path.
No hook is installed by package installation, CLI reads or tests.
The installable skill is an alternative when session hooks are unavailable.
