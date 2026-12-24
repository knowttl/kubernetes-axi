let hostedRun = false;
export function markHosted(): void { hostedRun = true; }
export function hosted(): boolean { return hostedRun || /^(true|1)$/i.test(process.env.KUBERNETES_AXI_HOSTED ?? ''); }
