import { encode } from '@toon-format/toon';
import { identity, configPath, profiles, profileShowsSecrets, validateEnvironment } from './credentials.js';
import { Failure } from './errors.js';
import { readCluster } from './runner.js';
import type { NativeOutput } from './runner.js';
import { parse, commandHelp, clientOnly, hosted, markHosted, secretsSetting, SecretRefusal, type Invocation } from './grammar.js';
import { guidance, hostedGuidance } from './metadata-pin.js';
import { Redactor, secretsNotice, withNotice } from './redaction.js';
import { preview } from './mutations.js';
import { nativeConfigPaths } from './native.js';
import { readFile } from 'node:fs/promises';
import type { HostTransport } from './transport.js';

const help = {
  description: guidance,
  commands: ['version', 'get <resource> [name]', 'api-versions', 'api-resources', 'logs <pod>', 'top node', 'top pod', 'describe <resource> <name>', 'explain <resource>', 'rollout history <resource>', 'rollout status <resource> --watch=false', 'auth status', 'profile list', 'config path', 'doctor', 'prepare -- <mutation>', 'preview <request-key>', 'confirm <request-key> --digest <digest> [--context <native-context>]', 'server-dry-run -- <mutation>', 'native -- <arguments>'],
  flags: ['--config <absolute-path>', '--profile <name>', '--namespace <name>', '--native-config <absolute-path|ambient>', '--trust-exec', '--credential-fd <inherited-private-pipe> (confirm only)', '--json', '--help'],
  examples: ['kubernetes-axi version --profile <name>', 'kubernetes-axi get pods --profile <name> --namespace <namespace>'],
};

export async function main(args: string[], host: { transport?: HostTransport } = {}): Promise<void> {
  const redactor = new Redactor();
  if (host.transport) markHosted();
  let native = false;
  const separator = args.indexOf('--');
  const ownArgs = args.slice(0, separator < 0 ? args.length : separator);
  const jsonFlags = ownArgs.filter(arg => arg === '--json');
  const cliArgs = [...ownArgs.filter(arg => arg !== '--json'), ...args.slice(ownArgs.length)];
  let json = jsonFlags.length > 0;
  // The notice is printed once, and never in a hosted run, whose output stays as before.
  const notice = (): boolean => redactor.vendorHidden && !hosted();
  const output = (value: object, hide = false): void => {
    if ('native' in value && value.native === true) {
      const result = value as NativeOutput;
      process.stdout.write(redactor.text(result.stdout));
      const stderr = redactor.text(result.stderr);
      process.stderr.write(notice() ? withNotice(stderr) : stderr);
      process.exitCode = result.exitCode;
    } else {
      const redacted = redactor.value(value, hide) as object;
      const shown = notice() ? { ...redacted, secrets: secretsNotice } : redacted;
      process.stdout.write(`${json ? JSON.stringify(shown) : encode(shown)}\n`);
    }
  };
  try {
    validateEnvironment();
    if (jsonFlags.length > 1) throw new Failure('USAGE', 'Supply --json once.', 2);
    if (cliArgs.length === 1 && cliArgs[0] === '--help') {
      output(hosted() ? { ...help, description: hostedGuidance } : help);
      return;
    }
    let invocation: Invocation;
    try { invocation = parse(cliArgs); }
    catch (error) {
      // A file profile may enable Secret reads, so the refusal waits for its setting.
      if (!(error instanceof SecretRefusal) || !await profileShowsSecrets(error.selection.config, error.selection.profile)) throw error;
      invocation = parse(cliArgs, false, { showSecrets: true });
    }
    validateEnvironment();
    redactor.show = invocation.showSecrets || secretsSetting() === undefined && !invocation.nativeConfig && await profileShowsSecrets(invocation.config, invocation.profile);
    native = invocation.native;
    json ||= invocation.flags.get('output') === 'json';
    if (invocation.help) { output(commandHelp(invocation.command)); return; }
    if (invocation.workflow?.kind === 'preview') { output(await preview(invocation), true); return; }
    if (invocation.versionProbe) { process.stdout.write(`${JSON.parse(await readFile(new URL('../package.json', import.meta.url), 'utf8')).version}\n`); return; }
    if (invocation.command.path === 'config path') { output(invocation.nativeConfig ? { paths: await nativeConfigPaths(invocation.nativeConfig) } : { path: configPath(invocation.config) }); return; }
    if (invocation.command.path === 'profile list') {
      const config = await profiles(invocation.config);
      output({ profiles: Object.keys(config.profiles).map(name => ({ name, default: name === config.defaultProfile })) });
      return;
    }
    const selected = invocation.nativeConfig || clientOnly(invocation) ? undefined : await identity(invocation.config, invocation.profile, ['auth status', 'doctor'].includes(invocation.command.path));
    redactor.register(selected?.secret, selected?.profile.clientCertificate);
    if (selected && ['auth status', 'doctor'].includes(invocation.command.path)) {
      output({ source: selected.source, origin: selected.profile.origin, auth: selected.profile.auth, secretSource: selected.profile.token ?? selected.profile.privateKey ?? { env: `KUBERNETES_AXI_${selected.profile.auth === 'token' ? 'TOKEN' : 'PRIVATE_KEY'}` }, permissions: 'verified', connectivity: 'not checked' });
      return;
    }
    output(await readCluster(selected, invocation, redactor, undefined, host.transport));
  } catch (error) {
    const failure = error instanceof Failure ? error : new Failure('CONFIG_INVALID', 'Check the selected profile, protected files and installed package.');
    output({ error: { code: failure.code, message: failure.message, ...failure.details }, ...(native ? { native: false } : {}) });
    process.exitCode = failure.exitCode;
  }
}
